package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func runPreToolWithOptsJSON(t *testing.T, opts HookOptions, cwd, cmdLine string) (decision string, reason string, raw string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           cwd,
		"toolCall": map[string]any{
			"name": "run_command",
			"args": map[string]any{
				"CommandLine": cmdLine,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var out, errOut bytes.Buffer
	code := RunPreToolWithOptions(bytes.NewReader(payload), &out, &errOut, opts)
	if code != 0 {
		t.Fatalf("RunPreToolWithOptions Antigravity payload exited %d (stderr=%q)", code, errOut.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal response %q: %v", out.String(), err)
	}
	return resp["decision"], resp["reason"], out.String()
}

func saveV2HumanApprovalSessionForRepo(t *testing.T, store *session.Store, auditID, repo string, boundAt time.Time) {
	t.Helper()
	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sess := &persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictEscalate,
		UpdatedAt:     boundAt,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindHumanApproval(sess, &gc, gate.CurrentPolicyVersion, "human approved for TTL test", []string{"F-001"}, boundAt)
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save %s: %v", auditID, err)
	}
}

func writeTestOperatorConfig(t *testing.T, dir string, yamlBody string) string {
	t.Helper()
	p := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(p, []byte(yamlBody), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}
	return p
}

func clearPolicyEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
}

func TestPolicyResolution(t *testing.T) {
	clearPolicyEnv(t)

	t.Run("unmarked_configless_defaults_to_legacy", func(t *testing.T) {
		missingCfg := filepath.Join(t.TempDir(), "does-not-exist.yaml")
		pol, code, msg := ResolveEffectiveHookPolicy(missingCfg)
		if code != DenialNone || msg != "" {
			t.Fatalf("expected clean resolution for missing config, got code=%s msg=%q", code, msg)
		}
		if pol.Mode != config.GitPolicyModeLegacy {
			t.Fatalf("Mode = %q, want %q", pol.Mode, config.GitPolicyModeLegacy)
		}
		if pol.PassTTL != 60*time.Minute || pol.HumanApprovalTTL != 60*time.Minute {
			t.Fatalf("TTLs = (%v, %v), want (60m, 60m)", pol.PassTTL, pol.HumanApprovalTTL)
		}
		if len(pol.ProtectedBranches) != 2 || pol.ProtectedBranches[0] != "main" || pol.ProtectedBranches[1] != "master" {
			t.Fatalf("ProtectedBranches = %v, want [main master]", pol.ProtectedBranches)
		}
		if pol.GateNonProtectedForcePush || pol.GateNonProtectedDeletes {
			t.Fatalf("expected non-protected force/delete gates false in legacy default, got %+v", pol)
		}
	})

	t.Run("explicit_protected_config", func(t *testing.T) {
		cfgPath := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
    - release/*
  protected_ref_patterns:
    - refs/tags/v*
  gate_non_protected_force_push: true
`)
		pol, code, msg := ResolveEffectiveHookPolicy(cfgPath)
		if code != DenialNone || msg != "" {
			t.Fatalf("unexpected error: code=%s msg=%q", code, msg)
		}
		if pol.Mode != config.GitPolicyModeProtected {
			t.Fatalf("Mode = %q, want protected", pol.Mode)
		}
		if pol.PassTTL != 480*time.Minute {
			t.Fatalf("PassTTL = %v, want 480m", pol.PassTTL)
		}
		if pol.HumanApprovalTTL != 60*time.Minute {
			t.Fatalf("HumanApprovalTTL = %v, want 60m", pol.HumanApprovalTTL)
		}
		if !pol.GateNonProtectedForcePush || pol.GateNonProtectedDeletes {
			t.Fatalf("unexpected non-protected gates: %+v", pol)
		}
		if len(pol.ProtectedBranches) != 2 || pol.ProtectedBranches[1] != "release/*" {
			t.Fatalf("ProtectedBranches = %v", pol.ProtectedBranches)
		}
		if len(pol.ProtectedRefPatterns) != 1 || pol.ProtectedRefPatterns[0] != "refs/tags/v*" {
			t.Fatalf("ProtectedRefPatterns = %v", pol.ProtectedRefPatterns)
		}
	})

	t.Run("env_conflict_fails_closed", func(t *testing.T) {
		clearPolicyEnv(t)
		t.Setenv("CROSSVERIFY_HOOK_MODE", "protected")
		t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "1")
		_, code, msg := ResolveEffectiveHookPolicy("")
		if code != DenialConfigConflict || !strings.Contains(msg, "[CONFIG_CONFLICT]") {
			t.Fatalf("expected DenialConfigConflict with [CONFIG_CONFLICT], got code=%s msg=%q", code, msg)
		}
	})

	t.Run("strict_env_non_conflicting", func(t *testing.T) {
		clearPolicyEnv(t)
		t.Setenv("CROSSVERIFY_HOOK_MODE", "STRICT")
		t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "1")
		pol, code, msg := ResolveEffectiveHookPolicy("")
		if code != DenialNone || msg != "" {
			t.Fatalf("expected non-conflicting strict env to succeed, got code=%s msg=%q", code, msg)
		}
		if pol.Mode != config.GitPolicyModeStrict || !pol.GateNonProtectedForcePush || !pol.GateNonProtectedDeletes {
			t.Fatalf("unexpected strict policy: %+v", pol)
		}
	})

	t.Run("invalid_mode_glob_relative_path_and_yaml_fail_closed", func(t *testing.T) {
		clearPolicyEnv(t)
		t.Setenv("CROSSVERIFY_HOOK_MODE", "bogus")
		if _, code, _ := ResolveEffectiveHookPolicy(""); code != DenialConfigInvalid {
			t.Fatalf("invalid CROSSVERIFY_HOOK_MODE expected DenialConfigInvalid, got %s", code)
		}

		clearPolicyEnv(t)
		t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "main,[unclosed")
		if _, code, _ := ResolveEffectiveHookPolicy(""); code != DenialConfigInvalid {
			t.Fatalf("invalid glob in CROSSVERIFY_PROTECTED_BRANCHES expected DenialConfigInvalid, got %s", code)
		}

		clearPolicyEnv(t)
		t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "main,,release/*")
		if _, code, _ := ResolveEffectiveHookPolicy(""); code != DenialConfigInvalid {
			t.Fatalf("empty entry in CROSSVERIFY_PROTECTED_BRANCHES expected DenialConfigInvalid, got %s", code)
		}

		clearPolicyEnv(t)
		if _, code, _ := ResolveEffectiveHookPolicy("relative/config.yaml"); code != DenialConfigInvalid {
			t.Fatalf("relative policyConfigPath expected DenialConfigInvalid, got %s", code)
		}

		badCfg := writeTestOperatorConfig(t, t.TempDir(), "git_policy:\n  mode: invalid_mode\n")
		if _, code, _ := ResolveEffectiveHookPolicy(badCfg); code != DenialConfigInvalid {
			t.Fatalf("invalid operator config.yaml expected DenialConfigInvalid, got %s", code)
		}

		corruptCfg := writeTestOperatorConfig(t, t.TempDir(), ":\t[invalid yaml")
		if _, code, _ := ResolveEffectiveHookPolicy(corruptCfg); code != DenialConfigInvalid {
			t.Fatalf("corrupt YAML config expected DenialConfigInvalid, got %s", code)
		}
	})

	t.Run("max_age_env_overrides_both_ttls", func(t *testing.T) {
		clearPolicyEnv(t)
		cfgPath := writeTestOperatorConfig(t, t.TempDir(), "git_policy:\n  mode: protected\n")
		t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "25")
		pol, code, msg := ResolveEffectiveHookPolicy(cfgPath)
		if code != DenialNone || msg != "" {
			t.Fatalf("unexpected error: code=%s msg=%q", code, msg)
		}
		if pol.PassTTL != 25*time.Minute || pol.HumanApprovalTTL != 25*time.Minute {
			t.Fatalf("expected both TTLs overridden to 25m, got (%v, %v)", pol.PassTTL, pol.HumanApprovalTTL)
		}
	})

	t.Run("custom_sessions_dir_ignores_sibling_and_honors_explicit", func(t *testing.T) {
		clearPolicyEnv(t)
		base := t.TempDir()
		sessDir := filepath.Join(base, "sessions")
		if err := os.MkdirAll(sessDir, 0o700); err != nil {
			t.Fatalf("mkdir sessions: %v", err)
		}
		explicitCfg := writeTestOperatorConfig(t, base, "git_policy:\n  mode: protected\n")
		gotPath, code, msg := resolvePolicyConfigPathForHook(sessDir, "")
		if code != DenialNone || msg != "" {
			t.Fatalf("unexpected error: code=%s msg=%q", code, msg)
		}
		if gotPath != "" {
			t.Fatalf("custom sessionsDir without explicit PolicyConfigPath must not load sibling config, got %q", gotPath)
		}
		gotExplicit, code, msg := resolvePolicyConfigPathForHook(sessDir, explicitCfg)
		if code != DenialNone || msg != "" {
			t.Fatalf("unexpected error on explicit path: code=%s msg=%q", code, msg)
		}
		if filepath.Clean(gotExplicit) != filepath.Clean(explicitCfg) {
			t.Fatalf("explicit path = %q, want %q", gotExplicit, explicitCfg)
		}
	})
}

func TestProtectedModeEndToEnd(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	bareRemote := t.TempDir()
	runGitTestCmd(t, bareRemote, nil, "init", "--bare")
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)

	// Push initial main to remote and create feature, other-feat, and release/v1.0 branches.
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other-feat")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "other feat commit")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/work", "main")
	if err := os.WriteFile(filepath.Join(repo, "feat.go"), []byte("package app\nfunc Feat() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat work commit")
	featSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "release/v1.0", "main")
	if err := os.WriteFile(filepath.Join(repo, "rel.go"), []byte("package app\nfunc Rel() {}\n"), 0o600); err != nil {
		t.Fatalf("write rel.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "rel.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "release commit")
	relSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repo, nil, "tag", "v1.0", relSHA)

	runGitTestCmd(t, repo, nil, "checkout", "main")
	mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zeroSHA := strings.Repeat("0", len(mainSHA))

	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	cfgPath := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
    - master
    - release/*
  protected_ref_patterns:
    - refs/tags/v*
`)
	opts := HookOptions{
		SessionsDir:      sessDir,
		OverrideAuthPath: authPath,
		PolicyConfigPath: cfgPath,
	}

	// 1. Feature branch commit, merge, and push -> ALLOW without PASS (PreToolUse + pre-commit + pre-push).
	runGitTestCmd(t, repo, nil, "checkout", "feat/work")
	if err := os.WriteFile(filepath.Join(repo, "feat_wip.go"), []byte("package app\nfunc FeatWIP() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat_wip.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat_wip.go")

	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "wip feat"`); dec != "allow" {
		t.Fatalf("protected mode feature commit expected allow, got %s", raw)
	}
	var out, errOut bytes.Buffer
	if code := RunGitPreCommitWithOptions(repo, &out, &errOut, opts); code != 0 {
		t.Fatalf("protected mode RunGitPreCommit on feat/work expected exit 0, got %d (%q)", code, errOut.String())
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "allow" {
		t.Fatalf("protected mode feature merge expected allow, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/work`); dec != "allow" {
		t.Fatalf("protected mode feature push expected allow, got %s", raw)
	}
	errOut.Reset()
	prePushFeat := fmt.Sprintf("refs/heads/feat/work %s refs/heads/feat/work %s\n", featSHA, zeroSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushFeat), &out, &errOut, opts); code != 0 {
		t.Fatalf("protected mode RunGitPrePush feature branch expected exit 0, got %d (%q)", code, errOut.String())
	}
	// Non-protected delete is allowed by default in protected mode.
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin --delete feat/work`); dec != "allow" {
		t.Fatalf("protected mode non-protected delete expected allow, got %s", raw)
	}
	// Unstage feat_wip.go so checkout works cleanly.
	runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")

	// 2. Confirmed detached HEAD commit -> ALLOW (PreToolUse + pre-commit), merge on detached HEAD -> DENY!
	runGitTestCmd(t, repo, nil, "checkout", "--detach", "HEAD")
	if err := os.WriteFile(filepath.Join(repo, "detached.go"), []byte("package app\nfunc Det() {}\n"), 0o600); err != nil {
		t.Fatalf("write detached.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "detached.go")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "detached wip"`); dec != "allow" {
		t.Fatalf("protected mode confirmed detached HEAD commit expected allow, got %s", raw)
	}
	errOut.Reset()
	if code := RunGitPreCommitWithOptions(repo, &out, &errOut, opts); code != 0 {
		t.Fatalf("protected mode RunGitPreCommit on confirmed detached HEAD expected exit 0, got %d (%q)", code, errOut.String())
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "deny" {
		t.Fatalf("protected mode merge on detached HEAD expected deny, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")

	// 3. Ambiguous / diverging branch hints MUST DENY even in protected mode!
	runGitTestCmd(t, repo, nil, "checkout", "feat/work")
	for _, ambCmd := range []string{
		`git checkout feat/work && start "echo" git checkout main && git commit -m "ambig"`,
		`git checkout --detach && git commit -m "chained detach"`,
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, ambCmd); dec != "deny" {
			t.Fatalf("protected mode ambiguous/shell-detached branch hint %q MUST deny, got %s", ambCmd, raw)
		}
	}

	// 4. Protected branches (main & custom glob release/*) and protected ref patterns (refs/tags/v*) -> DENY!
	for _, br := range []string{"main", "release/v1.0"} {
		runGitTestCmd(t, repo, nil, "checkout", br)
		if err := os.WriteFile(filepath.Join(repo, "prot.go"), []byte("package app\nfunc Prot() {}\n"), 0o600); err != nil {
			t.Fatalf("write prot.go: %v", err)
		}
		runGitTestCmd(t, repo, nil, "add", "prot.go")
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "prot"`); dec != "deny" {
			t.Fatalf("protected mode commit on %s MUST deny without PASS, got %s", br, raw)
		}
		errOut.Reset()
		if code := RunGitPreCommitWithOptions(repo, &out, &errOut, opts); code != 1 {
			t.Fatalf("protected mode RunGitPreCommit on %s MUST exit 1, got %d", br, code)
		}
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "deny" {
			t.Fatalf("protected mode merge on %s MUST deny without PASS, got %s", br, raw)
		}
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, "git push origin "+br); dec != "deny" {
			t.Fatalf("protected mode push on %s MUST deny without PASS, got %s", br, raw)
		}
		runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")
	}

	// Pre-push protected destinations (main, release/v1.0, refs/tags/v1.0) -> DENY!
	for _, line := range []string{
		fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, zeroSHA),
		fmt.Sprintf("refs/heads/feat/work %s refs/heads/main %s\n", featSHA, mainSHA),
		fmt.Sprintf("refs/heads/release/v1.0 %s refs/heads/release/v1.0 %s\n", relSHA, zeroSHA),
		fmt.Sprintf("refs/tags/v1.0 %s refs/tags/v1.0 %s\n", relSHA, zeroSHA),
	} {
		errOut.Reset()
		if code := RunGitPrePushWithOptions(repo, strings.NewReader(line), &out, &errOut, opts); code != 1 {
			t.Fatalf("protected mode RunGitPrePush %q MUST exit 1, got %d", strings.TrimSpace(line), code)
		}
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin refs/tags/v1.0`); dec != "deny" {
		t.Fatalf("protected mode push to refs/tags/v1.0 MUST deny, got %s", raw)
	}

	// 5. Protected-branch deletion (pure AND mixed feature-update + protected-delete) MUST DENY even when feat/work has a PASS!
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	runGitTestCmd(t, repo, nil, "checkout", "feat/work")
	saveV2PassSessionForRepo(t, store, "aud_feat_pass", repo, time.Now().UTC())

	for _, delCmd := range []string{
		`git push origin --delete main`,
		`git push origin :refs/heads/main`,
		`git push origin --delete release/v1.0`,
		`git push origin feat/work :main`,
		`git push origin feat/work :refs/heads/release/v1.0`,
	} {
		dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, delCmd)
		if dec != "deny" {
			t.Fatalf("protected mode %q MUST deny protected-branch deletion, got %s", delCmd, raw)
		}
		if !strings.Contains(strings.ToLower(reason), "deleting protected ref") {
			t.Fatalf("protected mode %q expected protected-ref deletion reason, got %q", delCmd, reason)
		}
	}

	// Pre-push protected deletions (pure and mixed) MUST DENY!
	for _, stdinLine := range []string{
		fmt.Sprintf("(delete) %s refs/heads/main %s\n", zeroSHA, mainSHA),
		fmt.Sprintf("(delete) %s refs/heads/release/v1.0 %s\n", zeroSHA, relSHA),
		fmt.Sprintf("refs/heads/feat/work %s refs/heads/feat/work %s\n(delete) %s refs/heads/main %s\n", featSHA, zeroSHA, zeroSHA, mainSHA),
	} {
		errOut.Reset()
		if code := RunGitPrePushWithOptions(repo, strings.NewReader(stdinLine), &out, &errOut, opts); code != 1 {
			t.Fatalf("protected mode RunGitPrePush delete %q MUST exit 1, got %d", strings.TrimSpace(stdinLine), code)
		}
		if !strings.Contains(strings.ToLower(errOut.String()), "deleting protected ref") {
			t.Fatalf("protected mode RunGitPrePush delete expected protected-ref message, got %q", errOut.String())
		}
	}

	// Valid push override scoped to refs/heads/main unlocks protected delete, whereas feat/work override does NOT!
	now := time.Now().UTC().Truncate(time.Second)
	if err := session.InitHumanOverrideAuth(authPath, "test-override-passphrase", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, _ := config.NormalizeWorkspacePath(repo)
	normGD, _ := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))
	mainTree := runGitTestCmd(t, repo, nil, "rev-parse", mainSHA+"^{tree}")
	featTree := runGitTestCmd(t, repo, nil, "rev-parse", featSHA+"^{tree}")

	mainDelTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "authorized main delete",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride main: %v", err)
	}
	featOnlyTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "feat only",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{Ref: "refs/heads/feat/work", RemoteRef: "refs/heads/feat/work", CommitSHA: featSHA, TreeSHA: featTree},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride feat: %v", err)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete main", featOnlyTok)); dec != "deny" {
		t.Fatalf("feat-scoped override MUST NOT authorize deleting main, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete main", mainDelTok)); dec != "allow" {
		t.Fatalf("main-scoped push override expected to authorize deleting main, got %s", raw)
	}

	// 6. gate_non_protected_force_push: true gates force push and non-FF updates on feature branches.
	forceCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches: [main]
  gate_non_protected_force_push: true
`)
	forceOpts := HookOptions{
		SessionsDir:      t.TempDir(), // fresh sessionsDir without PASS
		OverrideAuthPath: authPath,
		PolicyConfigPath: forceCfg,
	}
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "feat/work")
	// Fast-forward push (no -f) -> ALLOW.
	if dec, _, raw := runPreToolWithOptsJSON(t, forceOpts, repo, `git push origin feat/work`); dec != "allow" {
		t.Fatalf("fast-forward feature push with gate_non_protected_force_push=true expected allow, got %s", raw)
	}
	// Force-flagged push on feature branch -> DENY.
	for _, forceCmd := range []string{
		`git push -f origin feat/work`,
		`git push --force-with-lease origin feat/work`,
		`git push origin +feat/work:refs/heads/feat/work`,
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, forceOpts, repo, forceCmd); dec != "deny" {
			t.Fatalf("force feature push %q with gate_non_protected_force_push=true MUST deny, got %s", forceCmd, raw)
		}
	}
	// Pre-push stdin fast-forward vs non-fast-forward on feature branch.
	errOut.Reset()
	ffLine := fmt.Sprintf("refs/heads/feat/work %s refs/heads/feat/work %s\n", featSHA, mainSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(ffLine), &out, &errOut, forceOpts); code != 0 {
		t.Fatalf("pre-push fast-forward feature branch expected exit 0, got %d (%q)", code, errOut.String())
	}
	errOut.Reset()
	nonFFLine := fmt.Sprintf("refs/heads/feat/work %s refs/heads/feat/work %s\n", featSHA, relSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(nonFFLine), &out, &errOut, forceOpts); code != 1 {
		t.Fatalf("pre-push non-fast-forward feature branch with gate_non_protected_force_push=true MUST exit 1, got %d", code)
	}

	// 7. CONFIG_CONFLICT fails closed across PreToolUse, pre-commit, and pre-push.
	t.Setenv("CROSSVERIFY_HOOK_MODE", "protected")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "1")
	if dec, reason, _ := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "conflict"`); dec != "deny" || !strings.Contains(reason, "[CONFIG_CONFLICT]") {
		t.Fatalf("CONFIG_CONFLICT PreToolUse expected deny with [CONFIG_CONFLICT], got dec=%s reason=%q", dec, reason)
	}
	errOut.Reset()
	if code := RunGitPreCommitWithOptions(repo, &out, &errOut, opts); code != 1 || !strings.Contains(errOut.String(), "[CONFIG_CONFLICT]") {
		t.Fatalf("CONFIG_CONFLICT RunGitPreCommit expected exit 1 with [CONFIG_CONFLICT], got code=%d err=%q", code, errOut.String())
	}
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushFeat), &out, &errOut, opts); code != 1 || !strings.Contains(errOut.String(), "[CONFIG_CONFLICT]") {
		t.Fatalf("CONFIG_CONFLICT RunGitPrePush expected exit 1 with [CONFIG_CONFLICT], got code=%d err=%q", code, errOut.String())
	}
}

func TestAdvisoryModeStillBlocksSelfApproval(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)
	cfgPath := writeTestOperatorConfig(t, t.TempDir(), "git_policy:\n  mode: advisory\n")
	opts := HookOptions{
		SessionsDir:      t.TempDir(),
		PolicyConfigPath: cfgPath,
	}

	// Git commit, merge, and push on main are not gated in advisory mode.
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "advisory main"`); dec != "allow" {
		t.Fatalf("advisory mode commit expected allow, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin main`); dec != "allow" {
		t.Fatalf("advisory mode push expected allow, got %s", raw)
	}
	var out, errOut bytes.Buffer
	if code := RunGitPreCommitWithOptions(repo, &out, &errOut, opts); code != 0 {
		t.Fatalf("advisory mode RunGitPreCommit expected exit 0, got %d (%q)", code, errOut.String())
	}
	headSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zeroSHA := strings.Repeat("0", len(headSHA))
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, zeroSHA)), &out, &errOut, opts); code != 0 {
		t.Fatalf("advisory mode RunGitPrePush expected exit 0, got %d (%q)", code, errOut.String())
	}

	// Self-approval / self-override MUST STILL be blocked unconditionally in advisory mode!
	for _, forbCmd := range []string{
		`crossverify approve --id aud_1 --reason x`,
		`crossverify override --action push --reason x`,
		`pwsh -Command "crossverify approve --id aud_1 --reason x"`,
		`sh -c "crossverify override --action commit --reason x"`,
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, forbCmd); dec != "deny" {
			t.Fatalf("advisory mode MUST still block %q, got %s", forbCmd, raw)
		}
	}
}

func TestPolicySeparateTTLs(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "ttl.go"), []byte("package app\nfunc TTL() {}\n"), 0o600); err != nil {
		t.Fatalf("write ttl.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "ttl.go")

	twoHoursAgo := time.Now().UTC().Add(-2 * time.Hour)
	thirtyMinsAgo := time.Now().UTC().Add(-30 * time.Minute)

	passSessDir := t.TempDir()
	passStore, err := session.NewStore(passSessDir)
	if err != nil {
		t.Fatalf("NewStore pass: %v", err)
	}
	saveV2PassSessionForRepo(t, passStore, "aud_2h_pass", repo, twoHoursAgo)

	humanSessDir := t.TempDir()
	humanStore, err := session.NewStore(humanSessDir)
	if err != nil {
		t.Fatalf("NewStore human: %v", err)
	}
	saveV2HumanApprovalSessionForRepo(t, humanStore, "aud_2h_human", repo, twoHoursAgo)

	freshHumanSessDir := t.TempDir()
	freshHumanStore, err := session.NewStore(freshHumanSessDir)
	if err != nil {
		t.Fatalf("NewStore fresh human: %v", err)
	}
	saveV2HumanApprovalSessionForRepo(t, freshHumanStore, "aud_30m_human", repo, thirtyMinsAgo)

	protCfg := writeTestOperatorConfig(t, t.TempDir(), "git_policy:\n  mode: protected\n")
	legacyCfg := writeTestOperatorConfig(t, t.TempDir(), "git_policy:\n  mode: legacy\n")
	strictCfg := writeTestOperatorConfig(t, t.TempDir(), "git_policy:\n  mode: strict\n")

	// Protected mode: 2h-old PASS allowed (480m), 2h-old HumanApproval denied (60m), 30m-old HumanApproval allowed.
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: passSessDir, PolicyConfigPath: protCfg}, repo, `git commit -m "ok"`); dec != "allow" {
		t.Fatalf("protected mode 2h-old PASS expected allow (480m TTL), got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: humanSessDir, PolicyConfigPath: protCfg}, repo, `git commit -m "expired ha"`); dec != "deny" {
		t.Fatalf("protected mode 2h-old HumanApproval expected deny (60m TTL), got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: freshHumanSessDir, PolicyConfigPath: protCfg}, repo, `git commit -m "fresh ha"`); dec != "allow" {
		t.Fatalf("protected mode 30m-old HumanApproval expected allow (60m TTL), got %s", raw)
	}

	// Legacy and strict modes: 2h-old PASS denied (60m).
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: passSessDir, PolicyConfigPath: legacyCfg}, repo, `git commit -m "expired legacy"`); dec != "deny" {
		t.Fatalf("legacy mode 2h-old PASS expected deny (60m TTL), got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: passSessDir, PolicyConfigPath: strictCfg}, repo, `git commit -m "expired strict"`); dec != "deny" {
		t.Fatalf("strict mode 2h-old PASS expected deny (60m TTL), got %s", raw)
	}

	// CROSSVERIFY_HOOK_MAX_AGE_MINUTES overrides both TTLs.
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "180")
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: humanSessDir, PolicyConfigPath: protCfg}, repo, `git commit -m "env extended"`); dec != "allow" {
		t.Fatalf("CROSSVERIFY_HOOK_MAX_AGE_MINUTES=180 expected 2h-old HumanApproval allow, got %s", raw)
	}
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "30")
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: passSessDir, PolicyConfigPath: protCfg}, repo, `git commit -m "env shortened"`); dec != "deny" {
		t.Fatalf("CROSSVERIFY_HOOK_MAX_AGE_MINUTES=30 expected 2h-old PASS deny, got %s", raw)
	}
}

func TestPowerShellPredicateExprParser(t *testing.T) {
	clearPolicyEnv(t)
	const baseDir = "/repo"

	positiveCmds := []string{
		`Get-ChildItem -Recurse | Where-Object { $_.Name -notlike '*_test.go' }`,
		`Get-ChildItem | Where-Object { !$_.PSIsContainer -and $_.Length -gt 0 -and $PSItem.Extension -eq '.go' } | ForEach-Object { $_.FullName }`,
		`Get-ChildItem | Where-Object { -not $_.IsReadOnly -or $_.Length -le 1024.5 -and $_.Directory -ne $null -and $_.Exists -eq $true }`,
		`Get-ChildItem | Where-Object { $_.Name -like "main*" }`,
		`Get-ChildItem | ForEach-Object { $_ }`,
		`Get-ChildItem | Where-Object { ! $_.PSIsContainer -xor $psitem.Name -cmatch '^app' }`,
	}
	for _, cmdLine := range positiveCmds {
		for _, dialect := range []ShellDialect{DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: baseDir, HostDialect: dialect})
			if res.Status != ParseOKNonGated {
				t.Fatalf("dialect=%s positive predicate %q expected ParseOKNonGated, got %+v", dialect, cmdLine, res)
			}
		}
	}

	negativeCmds := []struct {
		cmd        string
		expectGate bool // true if git commit is gated in PS mode
	}{
		{cmd: `Get-ChildItem | Where-Object { $_.Delete() }`},
		{cmd: `Get-ChildItem | Where-Object { & $_.Name }`},
		{cmd: `Get-ChildItem | Where-Object { $_.Name -like "$(git commit -m x)" }`},
		{cmd: `Get-ChildItem | Where-Object { $_.Name -eq 'a'; git commit -m x }`, expectGate: true},
		{cmd: `Get-ChildItem | Where-Object { $foo -eq 'bar' }`},
		{cmd: `Get-ChildItem | Where-Object { [System.Diagnostics.Process]::Start('git') }`},
		{cmd: `Get-ChildItem | Where-Object { $_.Name -like "$env:PATH" }`},
		{cmd: `Get-ChildItem | Where-Object { $_.Prop[0] -eq 'a' }`},
		{cmd: `$_.Name -eq 'a'`}, // outside scriptblock must still fail closed
	}
	for _, tc := range negativeCmds {
		for _, dialect := range []ShellDialect{DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: baseDir, HostDialect: dialect})
			if res.Status == ParseOKNonGated {
				t.Fatalf("dialect=%s negative predicate %q MUST NOT return ParseOKNonGated, got %+v", dialect, tc.cmd, res)
			}
			if res.Status != ParseUnsupported && res.Status != ParseOKGated {
				t.Fatalf("dialect=%s negative predicate %q expected ParseUnsupported or ParseOKGated, got %+v", dialect, tc.cmd, res)
			}
			if tc.expectGate && dialect == DialectPowerShell {
				if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
					t.Fatalf("dialect=powershell %q expected ParseOKGated commit target, got %+v", tc.cmd, res)
				}
			}
		}
	}

	// End-to-end PreToolUse verification on a real repo without PASS.
	repo := initTestRepo(t)
	opts := HookOptions{SessionsDir: t.TempDir()}
	for _, cmdLine := range positiveCmds[:2] {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, cmdLine); dec != "allow" {
			t.Fatalf("RunPreToolWithOptions(%q) expected allow, got %s", cmdLine, raw)
		}
	}
	for _, tc := range negativeCmds {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, tc.cmd); dec != "deny" {
			t.Fatalf("RunPreToolWithOptions(%q) MUST deny, got %s", tc.cmd, raw)
		}
	}
}

func TestCustomSessionsDirIgnoresSiblingConfig(t *testing.T) {
	clearPolicyEnv(t)
	root := t.TempDir()
	sessDir := filepath.Join(root, "sessions")
	if err := os.MkdirAll(sessDir, 0o700); err != nil {
		t.Fatalf("mkdir sessions: %v", err)
	}
	// Plant an untrusted sibling config.yaml attempting to downgrade policy to advisory.
	writeTestOperatorConfig(t, root, "git_policy:\n  mode: advisory\n")
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// edit\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, HookOptions{SessionsDir: sessDir}, repo, `git commit -am "bypass"`); dec != "deny" {
		t.Fatalf("custom sessionsDir MUST ignore untrusted sibling config.yaml and stay fail-closed on main commit, got %s", raw)
	}
}
