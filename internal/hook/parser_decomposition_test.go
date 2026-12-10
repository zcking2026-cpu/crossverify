package hook

import (
	"reflect"
	"testing"
)

func TestParseChainStateCloneAndIsolation(t *testing.T) {
	t.Parallel()
	unkBranch := false
	unkMutated := false
	orig := &parseChainState{
		curDir:               "/repo",
		indexFile:            "/repo/.git/index",
		gitDir:               "/repo/.git",
		workTree:             "/repo",
		env:                  map[string]trackedEnvValue{"FOO": {val: "bar", set: true}},
		ignoreEnv:            false,
		dynGitErr:            "",
		overrideToken:        "tok1",
		posixPhysicalCD:      true,
		unknownDirTainted:    false,
		dynUnknownEnv:        false,
		cmdDelayedExp:        true,
		dirStack:             []dirStackEntry{{dir: "/repo/sub", tainted: false}},
		pipedInto:            false,
		inputRedir:           false,
		prevSep:              "&&",
		fromXargs:            false,
		dialect:              DialectPOSIX,
		autoCompat:           true,
		depth:                2,
		substDepth:           1,
		branchHints:          map[string]branchHintState{"r1": {branch: "feat"}},
		unknownBranchTainted: &unkBranch,
		mutatedRepos:         map[string]bool{"m1": true},
		unknownRepoMutated:   &unkMutated,
		repoKeyCache:         map[string]string{"k": "v"},
	}

	t.Run("clone_full_isolation", func(t *testing.T) {
		c := orig.clone()
		c.curDir = "/other"
		c.env["FOO"] = trackedEnvValue{val: "changed", set: true}
		c.env["NEW"] = trackedEnvValue{val: "1", set: true}
		c.dirStack[0].dir = "/changed"
		c.dirStack = append(c.dirStack, dirStackEntry{dir: "/extra", tainted: true})
		c.branchHints["r1"] = branchHintState{detached: true}
		c.branchHints["r2"] = branchHintState{branch: "other"}
		*c.unknownBranchTainted = true
		c.mutatedRepos["m2"] = true
		*c.unknownRepoMutated = true

		if orig.curDir != "/repo" {
			t.Fatalf("orig.curDir mutated: %q", orig.curDir)
		}
		if orig.env["FOO"].val != "bar" || len(orig.env) != 1 {
			t.Fatalf("orig.env mutated: %+v", orig.env)
		}
		if len(orig.dirStack) != 1 || orig.dirStack[0].dir != "/repo/sub" {
			t.Fatalf("orig.dirStack mutated: %+v", orig.dirStack)
		}
		if orig.branchHints["r1"].branch != "feat" || orig.branchHints["r1"].detached || len(orig.branchHints) != 1 {
			t.Fatalf("orig.branchHints mutated: %+v", orig.branchHints)
		}
		if *orig.unknownBranchTainted {
			t.Fatal("orig.unknownBranchTainted mutated")
		}
		if orig.mutatedRepos["m2"] || len(orig.mutatedRepos) != 1 {
			t.Fatalf("orig.mutatedRepos mutated: %+v", orig.mutatedRepos)
		}
		if *orig.unknownRepoMutated {
			t.Fatal("orig.unknownRepoMutated mutated")
		}
		if orig.repoKeyCache["k"] != "v" {
			t.Fatalf("repoKeyCache unexpected: %+v", orig.repoKeyCache)
		}
		c.repoKeyCache["k2"] = "v2"
		if orig.repoKeyCache["k2"] != "v2" {
			t.Fatal("expected repoKeyCache to stay shared across clone()")
		}
	})

	t.Run("cloneFrame_shares_branch_and_mutations_isolates_env_and_dirStack", func(t *testing.T) {
		f := orig.cloneFrame()
		f.curDir = "/frame"
		f.env["FOO"] = trackedEnvValue{val: "frame", set: true}
		f.dirStack[0].dir = "/frame/sub"
		f.branchHints["r3"] = branchHintState{branch: "shared"}
		f.mutatedRepos["m3"] = true

		if orig.curDir != "/repo" || orig.env["FOO"].val != "bar" || orig.dirStack[0].dir != "/repo/sub" {
			t.Fatalf("cloneFrame leaked scalar/env/dirStack mutation to orig")
		}
		if orig.branchHints["r3"].branch != "shared" || !orig.mutatedRepos["m3"] {
			t.Fatalf("cloneFrame did not share branchHints/mutatedRepos with orig")
		}
	})

	t.Run("cloneBranchIsolated_isolates_branch_shares_mutations", func(t *testing.T) {
		b := orig.cloneBranchIsolated()
		b.branchHints["r4"] = branchHintState{branch: "isolated"}
		*b.unknownBranchTainted = true
		b.mutatedRepos["m4"] = true
		*b.unknownRepoMutated = true

		if _, exists := orig.branchHints["r4"]; exists || *orig.unknownBranchTainted {
			t.Fatalf("cloneBranchIsolated leaked branch state to orig")
		}
		if !orig.mutatedRepos["m4"] || !*orig.unknownRepoMutated {
			t.Fatalf("cloneBranchIsolated did not share mutatedRepos/unknownRepoMutated")
		}
	})
}

func TestParseChainStateSequentialVsIsolatedSemantics(t *testing.T) {
	t.Parallel()
	resolver := func(dir string, opts GitTargetOptions) (string, string) {
		effDir := dir
		for _, step := range opts.GitCSteps {
			effDir = resolveDirStep(effDir, step)
		}
		key := "repo:" + effDir + "|" + opts.GitDir + "|" + opts.WorkTree
		return key, key
	}

	t.Run("command_subst_shares_branch_hint_and_mutation", func(t *testing.T) {
		res := ParseCommandWithContext(`echo "$(git checkout feat)" && git push origin HEAD`, ParseContext{
			BaseDir:         "/repo",
			HostDialect:     DialectPOSIX,
			RepoKeyResolver: resolver,
		})
		if res.Status != ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("expected 1 push target, got %+v", res)
		}
		tgt := res.Targets[0]
		if !tgt.mutatedBeforePush || tgt.branchHint != "feat" || tgt.branchHintDetached {
			t.Fatalf("expected mutatedBeforePush=true branchHint=feat, got %+v", tgt)
		}
	})

	t.Run("subshell_isolates_dir_but_records_repo_mutation", func(t *testing.T) {
		res := ParseCommandWithContext(`(cd /other && git -C /repo checkout feat) && git push origin HEAD`, ParseContext{
			BaseDir:         "/repo",
			HostDialect:     DialectPOSIX,
			RepoKeyResolver: resolver,
		})
		if res.Status != ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("expected 1 push target, got %+v", res)
		}
		if res.Targets[0].workDir != "/repo" {
			t.Fatalf("subshell leaked workDir %q, want /repo", res.Targets[0].workDir)
		}
		if !res.Targets[0].mutatedBeforePush || res.Targets[0].branchHint != "feat" {
			t.Fatalf("expected mutatedBeforePush=true and branchHint=feat, got %+v", res.Targets[0])
		}
	})

	t.Run("cmd_if_isolates_branch_hint_but_shares_mutatedRepos", func(t *testing.T) {
		res := ParseCommandWithContext(`if exist a (git checkout feat) & git push origin HEAD`, ParseContext{
			BaseDir:         "/repo",
			HostDialect:     DialectCmd,
			RepoKeyResolver: resolver,
		})
		if res.Status != ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("expected 1 push target, got %+v", res)
		}
		tgt := res.Targets[0]
		if !tgt.mutatedBeforePush {
			t.Fatalf("expected mutatedBeforePush=true after conditional checkout, got %+v", tgt)
		}
		if tgt.branchHint != "" && !tgt.branchHintDetached {
			t.Fatalf("expected isolated conditional branch hint not to leak as trusted, got %+v", tgt)
		}
	})

	t.Run("ps_scriptblock_isolates_branch_hint_shares_mutation", func(t *testing.T) {
		res := ParseCommandWithContext(`& { git checkout feat }; git push origin HEAD`, ParseContext{
			BaseDir:         "/repo",
			HostDialect:     DialectPowerShell,
			RepoKeyResolver: resolver,
		})
		if res.Status != ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("expected 1 push target, got %+v", res)
		}
		tgt := res.Targets[0]
		if !tgt.mutatedBeforePush {
			t.Fatalf("expected mutatedBeforePush=true after PS scriptblock checkout, got %+v", tgt)
		}
		if tgt.branchHint != "" && !tgt.branchHintDetached {
			t.Fatalf("expected PS scriptblock branch hint not to leak unconditionally, got %+v", tgt)
		}
	})

	t.Run("ps_multivariant_command_merges_targets_and_state", func(t *testing.T) {
		res := ParseCommandWithContext(`pwsh -Command git checkout feat '&&' git commit -m "hello world"`, ParseContext{
			BaseDir:         "/repo",
			HostDialect:     DialectPOSIX,
			RepoKeyResolver: resolver,
		})
		if res.Status != ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("expected 1 merged commit target, got %+v", res)
		}
		if res.Targets[0].action != "commit" || res.Targets[0].branchHint != "feat" || res.Targets[0].branchHintDetached {
			t.Fatalf("unexpected PS -Command target: %+v", res.Targets[0])
		}
	})
}

func TestPrefixWrapperTableParity(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name           string
		cmd            string
		dialect        ShellDialect
		wantWrapper    bool
		wantNoCmd      bool
		wantFailCode   DenialCode
		wantChildFirst string
		wantIgnoreEnv  bool
		wantOpaqueCtx  bool
		wantFromXargs  bool
	}{
		{name: "command_p", cmd: "command -p git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "command_v_nocmd", cmd: "command -v git", dialect: DialectPOSIX, wantWrapper: true, wantNoCmd: true},
		{name: "exec_c_clears_env", cmd: "exec -c -l git commit", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git", wantIgnoreEnv: true},
		{name: "nohup_help", cmd: "nohup --help", dialect: DialectPOSIX, wantWrapper: true, wantNoCmd: true},
		{name: "time_attached_long", cmd: "time --output=/tmp/t -p git status", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "timeout_duration", cmd: "timeout -k 5s 10 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "timeout_missing_duration", cmd: "timeout -v", dialect: DialectPOSIX, wantWrapper: true, wantFailCode: DenialUnsupportedSyntax},
		{name: "nice_neg_num", cmd: "nice -n10 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "nice_neg_bare", cmd: "nice -10 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "stdbuf_attached", cmd: "stdbuf -o0 -- git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "setsid_cluster_help", cmd: "setsid -ch git push", dialect: DialectPOSIX, wantWrapper: true, wantNoCmd: true},
		{name: "setsid_single_dash_positional", cmd: "setsid - git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "-"},
		{name: "setsid_unknown_flag", cmd: "setsid -cx git push", dialect: DialectPOSIX, wantWrapper: true, wantFailCode: DenialUnsupportedSyntax},
		{name: "ionice_cluster_val", cmd: "ionice -tc 2 -n0 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "ionice_pid_nocmd", cmd: "ionice -tp 1234", dialect: DialectPOSIX, wantWrapper: true, wantNoCmd: true},
		{name: "ionice_missing_val", cmd: "ionice -tc", dialect: DialectPOSIX, wantWrapper: true, wantFailCode: DenialUnsupportedSyntax},
		{name: "taskset_mask", cmd: "taskset -ac 0x1 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "taskset_pid", cmd: "taskset -cp 1234", dialect: DialectPOSIX, wantWrapper: true, wantNoCmd: true},
		{name: "chrt_prio", cmd: "chrt -f 50 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "chrt_pid", cmd: "chrt -p 1234", dialect: DialectPOSIX, wantWrapper: true, wantNoCmd: true},
		{name: "caffeinate_cluster", cmd: "caffeinate -dit 5 git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "caffeinate_missing_val", cmd: "caffeinate -dt", dialect: DialectPOSIX, wantWrapper: true, wantFailCode: DenialUnsupportedSyntax},
		{name: "fakeroot_eq", cmd: "fakeroot -u --lib=/tmp/f.so git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git"},
		{name: "doas_user", cmd: "doas -u root git push", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git", wantOpaqueCtx: true},
		{name: "doas_s_opaque", cmd: "doas -s", dialect: DialectPOSIX, wantWrapper: true, wantFailCode: DenialSyntaxOpaqueExec, wantOpaqueCtx: true},
		{name: "xargs_cluster", cmd: "xargs -0t -n1 git", dialect: DialectPOSIX, wantWrapper: true, wantChildFirst: "git", wantFromXargs: true},
		{name: "xargs_missing_val", cmd: "xargs -tn", dialect: DialectPOSIX, wantWrapper: true, wantFailCode: DenialUnsupportedSyntax, wantFromXargs: true},
	}

	baseEnv := map[string]trackedEnvValue{"GIT_DIR": {val: "/x", set: true}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			toks, code, errMsg := tokenizeSegmentForDialect(tc.cmd, tc.dialect, false)
			if code != DenialNone {
				t.Fatalf("tokenize(%q): %s %s", tc.cmd, code, errMsg)
			}
			w := unwrapWrapperOrSubshell(toks, tc.dialect, false, "/repo", baseEnv, "/idx", "/gd", "/wt", "ovr", false, "")
			if w.isWrapper != tc.wantWrapper || w.noCommand != tc.wantNoCmd || w.failCode != tc.wantFailCode ||
				w.childIgnoreEnv != tc.wantIgnoreEnv || w.childOpaqueGitContext != tc.wantOpaqueCtx || w.childFromXargs != tc.wantFromXargs {
				t.Fatalf("unexpected wrapperSpec for %q: %+v", tc.cmd, w)
			}
			if tc.wantChildFirst != "" {
				if len(w.childTokens) == 0 || w.childTokens[0].val != tc.wantChildFirst {
					t.Fatalf("childTokens[0] = %+v, want %q", w.childTokens, tc.wantChildFirst)
				}
			}
			if tc.wantIgnoreEnv && !reflect.DeepEqual(w.childEnv, map[string]trackedEnvValue{}) {
				t.Fatalf("expected cleared childEnv, got %+v", w.childEnv)
			}
		})
	}
}
