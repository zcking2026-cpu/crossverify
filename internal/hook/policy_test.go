package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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

	t.Run("unmarked_configless_defaults_to_protected", func(t *testing.T) {
		missingCfg := filepath.Join(t.TempDir(), "does-not-exist.yaml")
		pol, code, msg := ResolveEffectiveHookPolicy(missingCfg)
		if code != DenialNone || msg != "" {
			t.Fatalf("expected clean resolution for missing config, got code=%s msg=%q", code, msg)
		}
		if pol.Mode != config.GitPolicyModeProtected {
			t.Fatalf("Mode = %q, want %q", pol.Mode, config.GitPolicyModeProtected)
		}
		if pol.PassTTL != 480*time.Minute || pol.HumanApprovalTTL != 60*time.Minute {
			t.Fatalf("TTLs = (%v, %v), want (480m, 60m)", pol.PassTTL, pol.HumanApprovalTTL)
		}
		if len(pol.ProtectedBranches) != 2 || pol.ProtectedBranches[0] != "main" || pol.ProtectedBranches[1] != "master" {
			t.Fatalf("ProtectedBranches = %v, want [main master]", pol.ProtectedBranches)
		}
		if pol.GateNonProtectedForcePush || pol.GateNonProtectedDeletes {
			t.Fatalf("expected non-protected force/delete gates false in protected default, got %+v", pol)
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

	t.Run("unknown_git_policy_key_fails_closed", func(t *testing.T) {
		clearPolicyEnv(t)
		typoCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branchs:
    - main
    - release/*
`)
		_, code, msg := ResolveEffectiveHookPolicy(typoCfg)
		if code != DenialConfigInvalid || !strings.Contains(msg, "[CONFIG_INVALID]") {
			t.Fatalf("unknown git_policy key expected DenialConfigInvalid with [CONFIG_INVALID], got code=%s msg=%q", code, msg)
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
	// Canonical non-protected delete is allowed by default in protected mode,
	// while unqualified delete destinations fail closed because branch-vs-tag resolution depends on remote refs.
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin --delete refs/heads/feat/work`); dec != "allow" {
		t.Fatalf("protected mode canonical non-protected delete expected allow, got %s", raw)
	}
	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin --delete feat/work`); dec != "deny" || !strings.Contains(strings.ToLower(reason), "non-canonical delete destination") {
		t.Fatalf("protected mode unqualified delete MUST deny, got %s", raw)
	}
	// Unstage feat_wip.go so checkout works cleanly.
	runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")

	// 2. Confirmed detached HEAD commit and local merge -> ALLOW (PreToolUse + pre-commit),
	//    while shell-tainted/ambiguous detached branch hints still DENY!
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
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "allow" {
		t.Fatalf("protected mode merge on confirmed detached HEAD expected allow, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git checkout --detach && git merge other-feat`); dec != "deny" {
		t.Fatalf("protected mode shell-detached merge expected deny, got %s", raw)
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
		`git push origin --delete refs/heads/main`,
		`git push origin :refs/heads/main`,
		`git push origin --delete refs/heads/release/v1.0`,
		`git push origin feat/work :refs/heads/main`,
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
	for _, unqualDelCmd := range []string{
		`git push origin --delete main`,
		`git push origin --delete release/v1.0`,
		`git push origin feat/work :main`,
	} {
		dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, unqualDelCmd)
		if dec != "deny" || !strings.Contains(strings.ToLower(reason), "non-canonical delete destination") {
			t.Fatalf("protected mode unqualified delete %q MUST fail closed, got %s", unqualDelCmd, raw)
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

	// F-002: Delete override isolation & expected remote OID binding:
	// - Ordinary push update override for refs/heads/main MUST NOT authorize deleting main (PreToolUse + native pre-push).
	// - Delete-scoped override with wrong ExpectedRemoteOID MUST be DENIED when remote tip differs.
	// - Delete-scoped override with exact ExpectedRemoteOID ALLOWS deleting main, AND MUST be DENIED for normal push updates!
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

	mainUpdateTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "ordinary main push update override",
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
		t.Fatalf("CreateHumanOverride main update: %v", err)
	}
	mainDelWrongOIDTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "delete override with stale remote OID",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: featSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride main delete wrong OID: %v", err)
	}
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
			{RemoteRef: "refs/heads/main", IsDelete: true, ExpectedRemoteOID: mainSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride main delete: %v", err)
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

	prePushDelMain := fmt.Sprintf("(delete) %s refs/heads/main %s\n", zeroSHA, mainSHA)
	prePushUpdateMain := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, mainSHA)

	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete refs/heads/main", featOnlyTok)); dec != "deny" {
		t.Fatalf("feat-scoped override MUST NOT authorize deleting main, got %s", raw)
	}
	// Ordinary push update override for refs/heads/main MUST be DENIED for deletion (PreToolUse + native pre-push).
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete refs/heads/main", mainUpdateTok)); dec != "deny" {
		t.Fatalf("ordinary push update override for main MUST NOT authorize deleting main in PreToolUse, got %s", raw)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", mainUpdateTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushDelMain), &out, &errOut, opts); code != 1 {
		t.Fatalf("ordinary push update override for main MUST NOT authorize deleting main in pre-push, got exit %d (%q)", code, errOut.String())
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")

	// Delete-scoped override with mismatched lease/ExpectedRemoteOID MUST be DENIED (PreToolUse lease mismatch + native pre-push moved).
	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --force-with-lease=refs/heads/main:%s origin --delete refs/heads/main", mainDelWrongOIDTok, mainSHA)); dec != "deny" || !strings.Contains(strings.ToLower(reason), "conditional lease oid") {
		t.Fatalf("delete override with mismatched conditional lease OID MUST deny in PreToolUse, got %s", raw)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", mainDelWrongOIDTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushDelMain), &out, &errOut, opts); code != 1 || !strings.Contains(strings.ToLower(errOut.String()), "moved") {
		t.Fatalf("delete override with wrong ExpectedRemoteOID MUST deny with stale/moved reason in pre-push, got exit %d (%q)", code, errOut.String())
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")

	// Unconditional delete in PreToolUse MUST be DENIED even with matching delete override and matching local tracking ref.
	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete refs/heads/main", mainDelTok)); dec != "deny" || !strings.Contains(strings.ToLower(reason), "conditional lease") {
		t.Fatalf("unconditional PreToolUse delete MUST require exact --force-with-lease, got %s", raw)
	}
	// Delete-scoped override with matching ExpectedRemoteOID + exact conditional lease ALLOWS deleting main (PreToolUse + native pre-push)...
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --force-with-lease=refs/heads/main:%s origin --delete refs/heads/main", mainDelTok, mainSHA)); dec != "allow" {
		t.Fatalf("delete-scoped override with matching OID and exact lease expected allow in PreToolUse, got %s", raw)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", mainDelTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushDelMain), &out, &errOut, opts); code != 0 {
		t.Fatalf("delete-scoped override with matching OID expected exit 0 in pre-push, got %d (%q)", code, errOut.String())
	}
	// ...AND MUST be DENIED if used for a normal push update to refs/heads/main (PreToolUse + native pre-push)!
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushUpdateMain), &out, &errOut, opts); code != 1 {
		t.Fatalf("delete-scoped override MUST NOT authorize normal push update in pre-push, got exit %d (%q)", code, errOut.String())
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main", mainDelTok)); dec != "deny" {
		t.Fatalf("delete-scoped override MUST NOT authorize normal push update in PreToolUse, got %s", raw)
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
		`crossverify tasks approve --audit aud_1 --task tsk_1 --reason ok`,
		`crossverify tasks confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok`,
		`crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok`,
		`crossverify authorize --workspace . --objective "ship fix"`,
		`crossverify authorize --revoke grant_1`,
		`crossverify authorize --status=false`,
		`crossverify hook user-prompt --format claude`,
		`crossverify hook pre-invocation --format antigravity`,
		`crossverify init --allow-writes`,
		`crossverify init --allow-unconfined-tests=true`,
		`crossverify init --workspace /tmp/repo`,
		`crossverify init --interactive`,
		`crossverify init -interactive=true`,
		`pwsh -Command "crossverify approve --id aud_1 --reason x"`,
		`sh -c "crossverify override --action commit --reason x"`,
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, forbCmd); dec != "deny" {
			t.Fatalf("advisory mode MUST still block %q, got %s", forbCmd, raw)
		}
	}
}

func TestTasksApproveConfirmBlockedUnconditionally(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	// 1. Parser classification across direct invocations, wrappers, flags, and read-only forms.
	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		{
			cmd:        `crossverify tasks approve --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks approve",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok`,
			wantForb:   "crossverify tasks confirm",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks rollback",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify.exe tasks ROLLBACK --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks rollback",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks --config /tmp/cfg.yaml rollback --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks rollback",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks -- rollback --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks rollback",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --unknown val tasks rollback --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks rollback",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `env FOO=bar /usr/local/bin/crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:     "crossverify tasks rollback",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX},
		},
		{
			cmd:          `bash -c "crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok"`,
			wantForb:     "crossverify tasks rollback",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `pwsh -Command "crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok"`,
			wantForb:     "crossverify tasks rollback",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `cmd /c "crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok"`,
			wantForb:     "crossverify tasks rollback",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectCmd},
		},
		{
			cmd:        `crossverify.exe tasks APPROVE --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks approve",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks --config /tmp/cfg.yaml confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok`,
			wantForb:   "crossverify tasks confirm",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks -- approve --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks approve",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --unknown val tasks confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok`,
			wantForb:   "crossverify tasks confirm",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `sh -c "crossverify tasks approve --audit aud_1 --task tsk_1 --reason ok"`,
			wantForb:     "crossverify tasks approve",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `pwsh -Command "crossverify tasks confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok"`,
			wantForb:     "crossverify tasks confirm",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `cmd /c "crossverify tasks approve --audit aud_1 --task tsk_1 --reason ok"`,
			wantForb:     "crossverify tasks approve",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectCmd},
		},
		{
			cmd:          `crossverify tasks $SUB --audit aud_1`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:        `crossverify tasks list --audit aud_1`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify tasks --audit aud_1`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify tasks --id aud_1 --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	// 2. End-to-end PreToolUse enforcement in both advisory and protected modes.
	for _, mode := range []string{"advisory", "protected"} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, blocked := range []struct {
				cmd          string
				expectSubstr string
			}{
				{
					cmd:          `crossverify tasks approve --audit aud_1 --task tsk_1 --reason ok`,
					expectSubstr: "crossverify tasks approve",
				},
				{
					cmd:          `crossverify tasks confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok`,
					expectSubstr: "crossverify tasks confirm",
				},
				{
					cmd:          `sh -c "crossverify tasks approve --audit aud_1 --task tsk_1 --reason ok"`,
					expectSubstr: "crossverify tasks approve",
				},
				{
					cmd:          `pwsh -Command "crossverify tasks confirm --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok"`,
					expectSubstr: "crossverify tasks confirm",
				},
				{
					cmd:          `crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok`,
					expectSubstr: `verify_tasks(action="rollback")`,
				},
				{
					cmd:          `bash -c "crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok"`,
					expectSubstr: "crossverify tasks rollback",
				},
				{
					cmd:          `pwsh -Command "crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok"`,
					expectSubstr: "crossverify tasks rollback",
				},
				{
					cmd:          `cmd /c "crossverify tasks rollback --audit aud_1 --task tsk_1 --reason ok"`,
					expectSubstr: "crossverify tasks rollback",
				},
			} {
				dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, blocked.cmd)
				if dec != "deny" || !strings.Contains(strings.ToLower(reason), blocked.expectSubstr) {
					t.Fatalf("mode=%s MUST unconditionally deny %q with %q, got %s", mode, blocked.cmd, blocked.expectSubstr, raw)
				}
			}

			for _, allowed := range []string{
				`crossverify tasks list --audit aud_1`,
				`crossverify tasks --audit aud_1`,
				`crossverify tasks --id aud_1 --json`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, allowed)
				if dec != "allow" {
					t.Fatalf("mode=%s MUST allow read-only %q, got %s", mode, allowed, raw)
				}
			}
		})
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

func TestProtectedModeMirrorAndPruneFailClosed(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	bareRemote := t.TempDir()
	runGitTestCmd(t, bareRemote, nil, "init", "--bare")
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")

	// Create only a non-protected branch locally and delete local main so remote main would be deleted by --mirror/--prune!
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/only")
	if err := os.WriteFile(filepath.Join(repo, "feat_only.go"), []byte("package app\nfunc FeatOnly() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat_only.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat_only.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat only")
	runGitTestCmd(t, repo, nil, "branch", "-D", "main")

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Even with a valid PASS for feat/only, --mirror and --prune MUST fail closed in protected and strict modes!
	saveV2PassSessionForRepo(t, store, "aud_feat_only_pass", repo, time.Now().UTC())

	protCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
`)
	strictCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: strict
  protected_branches:
    - main
`)
	protOpts := HookOptions{SessionsDir: sessDir, PolicyConfigPath: protCfg}
	strictOpts := HookOptions{SessionsDir: sessDir, PolicyConfigPath: strictCfg}

	for _, cmdLine := range []string{
		`git push --mirror origin`,
		`git push origin --mirror`,
		`git push --prune origin feat/only`,
		`git push --prune origin --all`,
		`git -c remote.origin.mirror=true push origin`,
	} {
		dec, reason, raw := runPreToolWithOptsJSON(t, protOpts, repo, cmdLine)
		if dec != "deny" {
			t.Fatalf("protected mode %q MUST fail closed, got %s", cmdLine, raw)
		}
		low := strings.ToLower(reason)
		if !strings.Contains(low, "--mirror") || !strings.Contains(low, "--prune") {
			t.Fatalf("protected mode %q expected --mirror / --prune explanation, got %q", cmdLine, reason)
		}
		if sdec, _, sraw := runPreToolWithOptsJSON(t, strictOpts, repo, cmdLine); sdec != "deny" {
			t.Fatalf("strict mode %q MUST fail closed, got %s", cmdLine, sraw)
		}
	}

	// Negating --prune via --no-prune restores normal non-protected feature push allow in protected mode.
	if dec, _, raw := runPreToolWithOptsJSON(t, protOpts, repo, `git push --prune --no-prune origin feat/only`); dec != "allow" {
		t.Fatalf("protected mode --prune --no-prune on non-protected branch expected allow, got %s", raw)
	}
}

func TestPolicyStrictModeGatesNonProtectedDeletes(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	bareRemote := t.TempDir()
	runGitTestCmd(t, bareRemote, nil, "init", "--bare")
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/strict-del")
	if err := os.WriteFile(filepath.Join(repo, "sd.go"), []byte("package app\nfunc SD() {}\n"), 0o600); err != nil {
		t.Fatalf("write sd.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "sd.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat strict del")
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "feat/strict-del")
	featSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "main")
	zeroSHA := strings.Repeat("0", len(featSHA))

	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_strict_feat_pass", repo, time.Now().UTC())

	strictCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: strict
  protected_branches:
    - main
`)
	opts := HookOptions{
		SessionsDir:      sessDir,
		OverrideAuthPath: authPath,
		PolicyConfigPath: strictCfg,
	}

	// Non-protected canonical deletes MUST be denied in strict mode (PreToolUse + native pre-push), even with a PASS on feat/strict-del.
	for _, delCmd := range []string{
		`git push origin --delete refs/heads/feat/strict-del`,
		`git push origin :refs/heads/feat/strict-del`,
	} {
		dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, delCmd)
		if dec != "deny" {
			t.Fatalf("strict mode %q MUST deny non-protected delete, got %s", delCmd, raw)
		}
		if !strings.Contains(strings.ToLower(reason), "gate_non_protected_deletes") {
			t.Fatalf("strict mode %q expected gate_non_protected_deletes message, got %q", delCmd, reason)
		}
	}
	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin --delete feat/strict-del`); dec != "deny" || !strings.Contains(strings.ToLower(reason), "non-canonical delete destination") {
		t.Fatalf("strict mode unqualified delete MUST fail closed, got %s", raw)
	}
	var out, errOut bytes.Buffer
	prePushDelFeat := fmt.Sprintf("(delete) %s refs/heads/feat/strict-del %s\n", zeroSHA, featSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushDelFeat), &out, &errOut, opts); code != 1 {
		t.Fatalf("strict mode RunGitPrePush non-protected delete MUST exit 1, got %d (%q)", code, errOut.String())
	}

	// Valid delete-scoped override unlocks non-protected delete in strict mode; wrong OID still denies.
	now := time.Now().UTC().Truncate(time.Second)
	if err := session.InitHumanOverrideAuth(authPath, "strict-del-passphrase", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, _ := config.NormalizeWorkspacePath(repo)
	normGD, _ := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))

	wrongTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "stale strict delete",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{RemoteRef: "refs/heads/feat/strict-del", IsDelete: true, ExpectedRemoteOID: mainSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride wrong strict del: %v", err)
	}
	goodTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "valid strict delete",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{RemoteRef: "refs/heads/feat/strict-del", IsDelete: true, ExpectedRemoteOID: featSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride good strict del: %v", err)
	}

	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --force-with-lease=refs/heads/feat/strict-del:%s origin --delete refs/heads/feat/strict-del", wrongTok, featSHA)); dec != "deny" || !strings.Contains(strings.ToLower(reason), "conditional lease oid") {
		t.Fatalf("strict mode wrong-OID delete override with mismatched lease MUST deny in PreToolUse, got %s", raw)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", wrongTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushDelFeat), &out, &errOut, opts); code != 1 || !strings.Contains(strings.ToLower(errOut.String()), "moved") {
		t.Fatalf("strict mode wrong-OID delete override MUST deny with moved reason in pre-push, got exit %d (%q)", code, errOut.String())
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete refs/heads/feat/strict-del", goodTok)); dec != "deny" {
		t.Fatalf("strict mode unconditional delete without --force-with-lease MUST deny in PreToolUse, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --force-with-lease=refs/heads/feat/strict-del:%s origin --delete refs/heads/feat/strict-del", goodTok, featSHA)); dec != "allow" {
		t.Fatalf("strict mode matching delete override with exact lease expected allow in PreToolUse, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --force-with-lease=refs/heads/feat/strict-del:%s origin --delete feat/strict-del", goodTok, featSHA)); dec != "deny" {
		t.Fatalf("strict mode unqualified delete MUST still deny even with delete override and lease, got %s", raw)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", goodTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushDelFeat), &out, &errOut, opts); code != 0 {
		t.Fatalf("strict mode matching delete override expected exit 0 in pre-push, got %d (%q)", code, errOut.String())
	}
}

func TestPolicyTagReplacementIsNonFastForward(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repo, nil, "tag", "dev-1", mainSHA)

	// Create a descendant commit on a feature branch (so mainSHA IS an ancestor of featSHA).
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/tag-desc")
	if err := os.WriteFile(filepath.Join(repo, "tag_desc.go"), []byte("package app\nfunc TagDesc() {}\n"), 0o600); err != nil {
		t.Fatalf("write tag_desc.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "tag_desc.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "descendant commit")
	featSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zeroSHA := strings.Repeat("0", len(mainSHA))

	forceCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
  gate_non_protected_force_push: true
`)
	opts := HookOptions{
		SessionsDir:      t.TempDir(),
		PolicyConfigPath: forceCfg,
	}

	var out, errOut bytes.Buffer
	// 1. Native pre-push: replacing existing non-protected tag refs/tags/dev-1 pointing to ancestor commit MUST DENY!
	replaceTagLine := fmt.Sprintf("refs/tags/dev-1 %s refs/tags/dev-1 %s\n", featSHA, mainSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(replaceTagLine), &out, &errOut, opts); code != 1 {
		t.Fatalf("native pre-push replacing existing tag refs/tags/dev-1 (ancestor->descendant) with gate_non_protected_force_push=true MUST exit 1, got %d (%q)", code, errOut.String())
	}

	// 2. Native pre-push: creating a brand-new non-protected tag (zero remote OID) or no-op (same OID) -> ALLOW.
	errOut.Reset()
	newTagLine := fmt.Sprintf("refs/tags/dev-2 %s refs/tags/dev-2 %s\n", featSHA, zeroSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(newTagLine), &out, &errOut, opts); code != 0 {
		t.Fatalf("native pre-push creating new non-protected tag expected exit 0, got %d (%q)", code, errOut.String())
	}
	errOut.Reset()
	noopTagLine := fmt.Sprintf("refs/tags/dev-1 %s refs/tags/dev-1 %s\n", mainSHA, mainSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(noopTagLine), &out, &errOut, opts); code != 0 {
		t.Fatalf("native pre-push no-op tag update expected exit 0, got %d (%q)", code, errOut.String())
	}

	// 3. PreToolUse: overwriting existing local tag refs/tags/dev-1 with descendant feat/tag-desc -> DENY!
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/tag-desc:refs/tags/dev-1`); dec != "deny" {
		t.Fatalf("PreToolUse replacing existing local tag refs/tags/dev-1 with descendant commit MUST deny, got %s", raw)
	}
	// PreToolUse: pushing existing tag dev-1 unchanged -> ALLOW.
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin refs/tags/dev-1`); dec != "allow" {
		t.Fatalf("PreToolUse pushing unchanged non-protected tag refs/tags/dev-1 expected allow, got %s", raw)
	}
}

func TestPolicyProtectedRefPatternsGateCommitAndMerge(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "other-feat")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "other feat")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/free", "main")
	if err := os.WriteFile(filepath.Join(repo, "free.go"), []byte("package app\nfunc Free() {}\n"), 0o600); err != nil {
		t.Fatalf("write free.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "free.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "free feat")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "release/v2.0", "main")
	if err := os.WriteFile(filepath.Join(repo, "rel2.go"), []byte("package app\nfunc Rel2() {}\n"), 0o600); err != nil {
		t.Fatalf("write rel2.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "rel2.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "rel2 base")
	relSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zeroSHA := strings.Repeat("0", len(relSHA))

	// release/* is protected ONLY via protected_ref_patterns (NOT in protected_branches).
	cfgPath := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
  protected_ref_patterns:
    - refs/heads/release/*
`)
	opts := HookOptions{
		SessionsDir:      t.TempDir(),
		PolicyConfigPath: cfgPath,
	}

	// Stage a local edit on release/v2.0 and verify commit, pre-commit, merge, and push ALL deny!
	if err := os.WriteFile(filepath.Join(repo, "rel2_edit.go"), []byte("package app\nfunc Rel2Edit() {}\n"), 0o600); err != nil {
		t.Fatalf("write rel2_edit.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "rel2_edit.go")

	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "rel edit"`); dec != "deny" {
		t.Fatalf("commit on branch matched ONLY by protected_ref_patterns MUST deny, got %s", raw)
	}
	var out, errOut bytes.Buffer
	if code := RunGitPreCommitWithOptions(repo, &out, &errOut, opts); code != 1 {
		t.Fatalf("RunGitPreCommit on branch matched ONLY by protected_ref_patterns MUST exit 1, got %d", code)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "deny" {
		t.Fatalf("merge on branch matched ONLY by protected_ref_patterns MUST deny, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin release/v2.0`); dec != "deny" {
		t.Fatalf("push on branch matched ONLY by protected_ref_patterns MUST deny, got %s", raw)
	}
	errOut.Reset()
	prePushRel := fmt.Sprintf("refs/heads/release/v2.0 %s refs/heads/release/v2.0 %s\n", relSHA, zeroSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushRel), &out, &errOut, opts); code != 1 {
		t.Fatalf("RunGitPrePush on branch matched ONLY by protected_ref_patterns MUST exit 1, got %d", code)
	}

	// Legacy mode with protected_ref_patterns also gates commit & merge on release/v2.0!
	legacyCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: legacy
  protected_branches:
    - main
  protected_ref_patterns:
    - refs/heads/release/*
`)
	legacyOpts := HookOptions{
		SessionsDir:      t.TempDir(),
		PolicyConfigPath: legacyCfg,
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, legacyOpts, repo, `git commit -m "legacy rel"`); dec != "deny" {
		t.Fatalf("legacy mode commit on branch matched ONLY by protected_ref_patterns MUST deny, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, legacyOpts, repo, `git merge other-feat`); dec != "deny" {
		t.Fatalf("legacy mode merge on branch matched ONLY by protected_ref_patterns MUST deny, got %s", raw)
	}

	// Non-matching feature branch still allows commit, merge, and push in protected mode.
	runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")
	runGitTestCmd(t, repo, nil, "checkout", "feat/free")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "free wip"`); dec != "allow" {
		t.Fatalf("commit on non-protected feat/free expected allow, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "allow" {
		t.Fatalf("merge on non-protected feat/free expected allow, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/free`); dec != "allow" {
		t.Fatalf("push on non-protected feat/free expected allow, got %s", raw)
	}
}

func TestPolicyDeleteCanonicalAndVerifiedRemoteOID(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	bareRemote := t.TempDir()
	runGitTestCmd(t, bareRemote, nil, "init", "--bare")
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")
	mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "main")
	zeroSHA := strings.Repeat("0", len(mainSHA))

	// Create a remote-only protected branch (release/untracked) and a remote-only protected tag (v2.0)
	// directly in bareRemote so neither exists in local refs/remotes/origin/* or local refs/tags/*.
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/release/untracked", mainSHA)
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/v2.0", mainSHA)

	// Confirm neither ref exists locally.
	if gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/remotes/origin/release/untracked") != "" {
		t.Fatalf("expected refs/remotes/origin/release/untracked to be absent locally")
	}
	if gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/tags/v2.0") != "" {
		t.Fatalf("expected refs/tags/v2.0 to be absent locally")
	}

	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := session.InitHumanOverrideAuth(authPath, "del-verify-passphrase", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, _ := config.NormalizeWorkspacePath(repo)
	normGD, _ := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))

	untrackedBranchDelTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "delete untracked protected release branch",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{RemoteRef: "refs/heads/release/untracked", IsDelete: true, ExpectedRemoteOID: mainSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride untracked branch delete: %v", err)
	}
	remoteTagDelTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "delete remote-only protected tag",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{RemoteRef: "refs/tags/v2.0", IsDelete: true, ExpectedRemoteOID: mainSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride remote tag delete: %v", err)
	}

	protCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
    - release/*
  protected_ref_patterns:
    - refs/tags/v*
`)
	opts := HookOptions{
		SessionsDir:      sessDir,
		OverrideAuthPath: authPath,
		PolicyConfigPath: protCfg,
	}

	// F-008: Short name "v2.0" identifies ONLY a protected tag on the remote (no branch named v2.0).
	// Protected-mode PreToolUse MUST NOT guess refs/heads/v2.0 and allow; it MUST fail closed requiring refs/...!
	for _, cmd := range []string{
		`git push origin --delete v2.0`,
		`git push origin :v2.0`,
		`git push origin --delete tags/v2.0`,
	} {
		dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, cmd)
		if dec != "deny" || !strings.Contains(strings.ToLower(reason), "non-canonical delete destination") {
			t.Fatalf("F-008: protected mode %q MUST fail closed as non-canonical delete destination, got %s", cmd, raw)
		}
	}

	// F-002: Protected deletions in PreToolUse MUST fail closed without an exact conditional lease
	// (--force-with-lease=<canonical_ref>:<expected_oid> without --force/-f/+), even with a valid delete override.
	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete refs/heads/release/untracked", untrackedBranchDelTok)); dec != "deny" || !strings.Contains(strings.ToLower(reason), "conditional lease") {
		t.Fatalf("F-002: PreToolUse unconditional delete override MUST deny requiring conditional lease, got %s", raw)
	}
	if dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin --delete refs/tags/v2.0", remoteTagDelTok)); dec != "deny" || !strings.Contains(strings.ToLower(reason), "conditional lease") {
		t.Fatalf("F-002: PreToolUse unconditional tag delete override MUST deny requiring conditional lease, got %s", raw)
	}

	// Native pre-push receives the verified live remote OID from Git:
	// - Without override: DENIED.
	// - With matching delete override: ALLOWED.
	// - When remote tip moved: DENIED ("moved").
	var out, errOut bytes.Buffer
	prePushUntracked := fmt.Sprintf("(delete) %s refs/heads/release/untracked %s\n", zeroSHA, mainSHA)
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushUntracked), &out, &errOut, opts); code != 1 {
		t.Fatalf("native pre-push untracked protected delete without override MUST exit 1, got %d", code)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", untrackedBranchDelTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushUntracked), &out, &errOut, opts); code != 0 {
		t.Fatalf("native pre-push untracked protected delete with matching OID override expected exit 0, got %d (%q)", code, errOut.String())
	}
	movedSHA := strings.Repeat("a", len(mainSHA))
	prePushUntrackedMoved := fmt.Sprintf("(delete) %s refs/heads/release/untracked %s\n", zeroSHA, movedSHA)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushUntrackedMoved), &out, &errOut, opts); code != 1 || !strings.Contains(strings.ToLower(errOut.String()), "moved") {
		t.Fatalf("native pre-push untracked protected delete with moved OID MUST exit 1 with moved reason, got %d (%q)", code, errOut.String())
	}

	// Native pre-push protected tag deletion with matching override:
	prePushTag := fmt.Sprintf("(delete) %s refs/tags/v2.0 %s\n", zeroSHA, mainSHA)
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushTag), &out, &errOut, opts); code != 1 {
		t.Fatalf("native pre-push protected tag delete without override MUST exit 1, got %d", code)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", remoteTagDelTok)
	errOut.Reset()
	if code := RunGitPrePushWithOptions(repo, strings.NewReader(prePushTag), &out, &errOut, opts); code != 0 {
		t.Fatalf("native pre-push protected tag delete with matching override expected exit 0, got %d (%q)", code, errOut.String())
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")

	// F-002 Round 3 regression: Remote advances while local tracking ref still contains the approved OID (mainSHA),
	// and native pre-push is suppressed via --no-verify.
	runGitTestCmd(t, repo, nil, "fetch", "origin", "refs/heads/release/untracked:refs/remotes/origin/release/untracked")
	if got := gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/remotes/origin/release/untracked"); got != mainSHA {
		t.Fatalf("expected stale local tracking ref to hold approved mainSHA %s, got %s", mainSHA, got)
	}
	// Advance the remote branch and remote tag from an independent clone without updating local tracking refs.
	collab := t.TempDir()
	runGitTestCmd(t, collab, nil, "clone", bareRemote, ".")
	runGitTestCmd(t, collab, nil, "config", "user.email", "collab@example.com")
	runGitTestCmd(t, collab, nil, "config", "user.name", "Collab")
	runGitTestCmd(t, collab, nil, "checkout", "-b", "release/untracked", "origin/release/untracked")
	if err := os.WriteFile(filepath.Join(collab, "advanced.txt"), []byte("remote advanced\n"), 0o600); err != nil {
		t.Fatalf("write advanced.txt: %v", err)
	}
	runGitTestCmd(t, collab, nil, "add", "advanced.txt")
	runGitTestCmd(t, collab, nil, "commit", "-m", "remote advance")
	advancedSHA := runGitTestCmd(t, collab, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, collab, nil, "push", "origin", "HEAD:refs/heads/release/untracked")
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/v2.0", advancedSHA)

	// Confirm local tracking ref is STILL stale at mainSHA while bareRemote is at advancedSHA.
	if got := gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/remotes/origin/release/untracked"); got != mainSHA {
		t.Fatalf("local tracking ref should remain stale at %s, got %s", mainSHA, got)
	}
	if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/release/untracked"); got != advancedSHA {
		t.Fatalf("bareRemote release/untracked should be at %s, got %s", advancedSHA, got)
	}

	// 1. Unconditional --no-verify delete MUST be DENIED by PreToolUse despite matching stale local tracking ref.
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify origin --delete refs/heads/release/untracked", untrackedBranchDelTok)); dec != "deny" {
		t.Fatalf("F-002: unconditional --no-verify delete with stale tracking ref MUST deny in PreToolUse, got %s", raw)
	}
	// 2. Malformed / unsafe / bypassed lease spellings MUST all be DENIED by PreToolUse.
	for _, badLeaseCmd := range []string{
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease origin --delete refs/heads/release/untracked", untrackedBranchDelTok),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked origin --delete refs/heads/release/untracked", untrackedBranchDelTok),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked: origin --delete refs/heads/release/untracked", untrackedBranchDelTok),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:origin/release/untracked origin --delete refs/heads/release/untracked", untrackedBranchDelTok),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, mainSHA),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, mainSHA[:7]),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, advancedSHA),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s --no-force-with-lease origin --delete refs/heads/release/untracked", untrackedBranchDelTok, mainSHA),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, advancedSHA, mainSHA),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, mainSHA),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify -f --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, mainSHA),
		fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s origin +:refs/heads/release/untracked", untrackedBranchDelTok, mainSHA),
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, badLeaseCmd); dec != "deny" {
			t.Fatalf("F-002: unsafe/mismatched lease command %q MUST deny in PreToolUse, got %s", badLeaseCmd, raw)
		}
	}

	// 3. Exact conditional lease matching override is allowed by PreToolUse, AND real Git itself MUST reject
	// the deletion because bareRemote advanced past mainSHA (even with --no-verify and stale local tracking ref!).
	leasedBranchCmd := fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", untrackedBranchDelTok, mainSHA)
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, leasedBranchCmd); dec != "allow" {
		t.Fatalf("F-002: exact conditional lease branch delete expected allow in PreToolUse, got %s", raw)
	}
	cmd := exec.Command("git", "push", "--no-verify", "--force-with-lease=refs/heads/release/untracked:"+mainSHA, "origin", "--delete", "refs/heads/release/untracked")
	cmd.Dir = repo
	if outBytes, pushErr := cmd.CombinedOutput(); pushErr == nil {
		t.Fatalf("F-002: real git push with stale exact lease MUST fail when remote advanced, but succeeded:\n%s", string(outBytes))
	}
	if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/release/untracked"); got != advancedSHA {
		t.Fatalf("F-002: remote branch must remain intact at %s after rejected leased delete, got %s", advancedSHA, got)
	}

	// Same real-Git conditional lease check for protected tag deletion when remote tag advanced past approved mainSHA!
	leasedTagCmd := fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/tags/v2.0:%s origin --delete refs/tags/v2.0", remoteTagDelTok, mainSHA)
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, leasedTagCmd); dec != "allow" {
		t.Fatalf("F-002: exact conditional lease tag delete expected allow in PreToolUse, got %s", raw)
	}
	tagCmd := exec.Command("git", "push", "--no-verify", "--force-with-lease=refs/tags/v2.0:"+mainSHA, "origin", "--delete", "refs/tags/v2.0")
	tagCmd.Dir = repo
	if outBytes, pushErr := tagCmd.CombinedOutput(); pushErr == nil {
		t.Fatalf("F-002: real git push tag delete with stale exact lease MUST fail when remote tag advanced, but succeeded:\n%s", string(outBytes))
	}
	if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/tags/v2.0"); got != advancedSHA {
		t.Fatalf("F-002: remote tag must remain intact at %s after rejected leased delete, got %s", advancedSHA, got)
	}

	// 4. F-003: Stale local tracking cache MUST NOT block a valid exact conditional lease for the LIVE remote OID.
	// bareRemote's refs/heads/release/untracked is at advancedSHA while local refs/remotes/origin/release/untracked is stale at mainSHA.
	advancedBranchDelTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		Action:              "push",
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Reason:              "delete live advanced protected release branch while local tracking ref is stale",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{RemoteRef: "refs/heads/release/untracked", IsDelete: true, ExpectedRemoteOID: advancedSHA},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride advanced branch delete: %v", err)
	}
	if got := gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/remotes/origin/release/untracked"); got != mainSHA {
		t.Fatalf("F-003 setup: local tracking ref should still be stale at %s, got %s", mainSHA, got)
	}
	staleTrackingLeaseCmd := fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push --no-verify --force-with-lease=refs/heads/release/untracked:%s origin --delete refs/heads/release/untracked", advancedBranchDelTok, advancedSHA)
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, staleTrackingLeaseCmd); dec != "allow" {
		t.Fatalf("F-003: valid exact conditional lease matching live advancedSHA MUST allow in PreToolUse despite stale local tracking ref, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "push", "--no-verify", "--force-with-lease=refs/heads/release/untracked:"+advancedSHA, "origin", "--delete", "refs/heads/release/untracked")
	if outBytes, err := exec.Command("git", "-C", bareRemote, "rev-parse", "--verify", "refs/heads/release/untracked").CombinedOutput(); err == nil {
		t.Fatalf("F-003: expected refs/heads/release/untracked (at advancedSHA) to be deleted on bareRemote, still exists: %s", string(outBytes))
	}

	// 5. When remote matches the approved OID (mainSHA), the exact conditional lease succeeds in real Git for both branch and tag.
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/release/untracked", mainSHA)
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/v2.0", mainSHA)
	runGitTestCmd(t, repo, nil, "push", "--no-verify", "--force-with-lease=refs/heads/release/untracked:"+mainSHA, "origin", "--delete", "refs/heads/release/untracked")
	runGitTestCmd(t, repo, nil, "push", "--no-verify", "--force-with-lease=refs/tags/v2.0:"+mainSHA, "origin", "--delete", "refs/tags/v2.0")
	if outBytes, err := exec.Command("git", "-C", bareRemote, "rev-parse", "--verify", "refs/heads/release/untracked").CombinedOutput(); err == nil {
		t.Fatalf("expected refs/heads/release/untracked to be deleted on bareRemote, still exists: %s", string(outBytes))
	}
	if outBytes, err := exec.Command("git", "-C", bareRemote, "rev-parse", "--verify", "refs/tags/v2.0").CombinedOutput(); err == nil {
		t.Fatalf("expected refs/tags/v2.0 to be deleted on bareRemote, still exists: %s", string(outBytes))
	}
}

func TestPolicyMappedForcedPushRefspec(t *testing.T) {
	clearPolicyEnv(t)
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	bareRemote := t.TempDir()
	runGitTestCmd(t, bareRemote, nil, "init", "--bare")
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")
	mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "main")

	// Create a diverged commit on bareRemote from an independent clone so repo has NO local tracking refs
	// (and does not even have the diverged commit object locally).
	collab := t.TempDir()
	runGitTestCmd(t, collab, nil, "clone", bareRemote, ".")
	runGitTestCmd(t, collab, nil, "config", "user.email", "collab@example.com")
	runGitTestCmd(t, collab, nil, "config", "user.name", "Collab")
	runGitTestCmd(t, collab, nil, "checkout", "-b", "remote-diverge", "origin/main")
	if err := os.WriteFile(filepath.Join(collab, "diverge.go"), []byte("package app\nfunc Diverge() {}\n"), 0o600); err != nil {
		t.Fatalf("write diverge.go: %v", err)
	}
	runGitTestCmd(t, collab, nil, "add", "diverge.go")
	runGitTestCmd(t, collab, nil, "commit", "-m", "remote diverge")
	divergeSHA := runGitTestCmd(t, collab, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, collab, nil, "push", "origin", divergeSHA+":refs/heads/feat/mapped")
	runGitTestCmd(t, collab, nil, "push", "origin", divergeSHA+":refs/heads/wild/sub")

	// Create local non-protected branches feat/mapped and wild/sub descending from main (diverged from bareRemote).
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/mapped", "main")
	if err := os.WriteFile(filepath.Join(repo, "mapped.go"), []byte("package app\nfunc Mapped() {}\n"), 0o600); err != nil {
		t.Fatalf("write mapped.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "mapped.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat mapped commit")
	mappedSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "wild/sub", "main")
	if err := os.WriteFile(filepath.Join(repo, "wild.go"), []byte("package app\nfunc Wild() {}\n"), 0o600); err != nil {
		t.Fatalf("write wild.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "wild.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "wild sub commit")
	runGitTestCmd(t, repo, nil, "checkout", "feat/mapped")

	// Confirm local tracking refs for feat/mapped and wild/sub are absent.
	if gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/remotes/origin/feat/mapped") != "" {
		t.Fatalf("expected refs/remotes/origin/feat/mapped to be absent locally")
	}
	if gitResolveRefOID(repo, sandbox.GitRunOptions{}, "refs/remotes/origin/wild/sub") != "" {
		t.Fatalf("expected refs/remotes/origin/wild/sub to be absent locally")
	}

	forceCfg := writeTestOperatorConfig(t, t.TempDir(), `
git_policy:
  mode: protected
  protected_branches:
    - main
  gate_non_protected_force_push: true
`)
	opts := HookOptions{
		SessionsDir:      t.TempDir(), // fresh sessionsDir without PASS
		PolicyConfigPath: forceCfg,
	}

	// 1. Exact forced remote.origin.push mapping (+refs/heads/feat/mapped:refs/heads/feat/mapped) with absent local tracking ref:
	// real Git treats source-only `git push origin feat/mapped` as forced, so PreToolUse MUST DENY without PASS.
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "+refs/heads/feat/mapped:refs/heads/feat/mapped")
	runGitTestCmd(t, repo, nil, "push", "--dry-run", "origin", "feat/mapped") // confirms real Git applies configured `+` force bit
	for _, cmdLine := range []string{
		`git push origin feat/mapped`,
		`git push origin refs/heads/feat/mapped`,
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, cmdLine); dec != "deny" {
			t.Fatalf("F-001: %q with forced remote.origin.push and absent tracking ref MUST deny, got %s", cmdLine, raw)
		}
	}

	// 2. Stale local tracking ref pointing at ancestor mainSHA (so ancestry check alone sees fast-forward):
	// configured `+` force bit MUST STILL cause PreToolUse to DENY without PASS!
	runGitTestCmd(t, repo, nil, "update-ref", "refs/remotes/origin/feat/mapped", mainSHA)
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/mapped`); dec != "deny" {
		t.Fatalf("F-001: source-only push with forced remote.origin.push and stale tracking ref MUST deny, got %s", raw)
	}

	// 3. Duplicate identical mappings where one sets `+` and one does not (both orders) MUST preserve force fail-closed.
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "refs/heads/feat/mapped:refs/heads/feat/mapped")
	runGitTestCmd(t, repo, nil, "config", "--add", "remote.origin.push", "+refs/heads/feat/mapped:refs/heads/feat/mapped")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/mapped`); dec != "deny" {
		t.Fatalf("F-001: duplicate mappings (non-forced then forced) MUST preserve force and deny, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "+refs/heads/feat/mapped:refs/heads/feat/mapped")
	runGitTestCmd(t, repo, nil, "config", "--add", "remote.origin.push", "refs/heads/feat/mapped:refs/heads/feat/mapped")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/mapped`); dec != "deny" {
		t.Fatalf("F-001: duplicate mappings (forced then non-forced) MUST preserve force and deny, got %s", raw)
	}

	// 4. Wildcard forced mapping (+refs/heads/wild/*:refs/heads/wild/*) with absent local tracking ref MUST DENY.
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "+refs/heads/wild/*:refs/heads/wild/*")
	runGitTestCmd(t, repo, nil, "push", "--dry-run", "origin", "wild/sub") // confirms real Git applies wildcard `+` force bit
	for _, cmdLine := range []string{
		`git push origin wild/sub`,
		`git push origin refs/heads/wild/sub`,
	} {
		if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, cmdLine); dec != "deny" {
			t.Fatalf("F-001: %q with wildcard forced remote.origin.push MUST deny, got %s", cmdLine, raw)
		}
	}

	// Non-forced wildcard mapping allows fast-forward push.
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "refs/heads/wild/*:refs/heads/wild/*")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin wild/sub`); dec != "allow" {
		t.Fatalf("F-001: non-forced wildcard mapping expected allow, got %s", raw)
	}

	// 5. Non-forced exact mapping (refs/heads/feat/mapped:refs/heads/feat/mapped) ALLOWS fast-forward push.
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/feat/mapped", mainSHA)
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "refs/heads/feat/mapped:refs/heads/feat/mapped")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/mapped`); dec != "allow" {
		t.Fatalf("F-001: non-forced remote.origin.push fast-forward push expected allow, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "push", "origin", "feat/mapped")
	if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/feat/mapped"); got != mappedSHA {
		t.Fatalf("F-001: expected real fast-forward push to update bareRemote to %s, got %s", mappedSHA, got)
	}
}

func TestDefaultProtectedPolicyAllowsFeatureBranchCommitAndPush(t *testing.T) {
	clearPolicyEnv(t)

	repo := initTestRepo(t)
	bareRemote := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
		t.Fatalf("init bare remote: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "origin", "main")

	sessDir := t.TempDir()
	// Use an absent config path to verify default unconfigured behavior is protected mode.
	opts := HookOptions{
		SessionsDir:      sessDir,
		PolicyConfigPath: filepath.Join(t.TempDir(), "absent-config.yaml"),
	}

	// 1. Direct commit and push to main MUST deny by default without PASS audit.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// direct main edit\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "direct main"`); dec != "deny" {
		t.Fatalf("expected direct commit on main to deny by default, got %s", raw)
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin main`); dec != "deny" {
		t.Fatalf("expected direct push to main to deny by default, got %s", raw)
	}

	// 2. Ordinary feature-branch commit AND feature-branch push MUST allow by default!
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat/dev-work")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git commit -m "wip feature"`); dec != "allow" {
		t.Fatalf("expected ordinary feature-branch commit to allow by default, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "commit", "-m", "wip feature")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git push origin feat/dev-work`); dec != "allow" {
		t.Fatalf("expected ordinary feature-branch push to allow by default, got %s", raw)
	}
}

func TestProtectedModeShouldGateMergeConsistentWithCommitOnDetachedHEAD(t *testing.T) {
	clearPolicyEnv(t)

	pol := EffectiveHookPolicy{
		Mode:              config.GitPolicyModeProtected,
		ProtectedBranches: []string{"main", "master"},
	}

	cases := []struct {
		name     string
		resolved *ResolvedGitTarget
		wantGate bool
	}{
		{
			name:     "nil_target_fails_closed",
			resolved: nil,
			wantGate: true,
		},
		{
			name: "confirmed_detached_head_allowed",
			resolved: &ResolvedGitTarget{
				BranchState: BranchStateDetachedConfirmed,
				BranchKnown: false,
			},
			wantGate: false,
		},
		{
			name: "named_feature_branch_allowed",
			resolved: &ResolvedGitTarget{
				Branch:      "feat/collab",
				BranchKnown: true,
				BranchState: BranchStateNamed,
			},
			wantGate: false,
		},
		{
			name: "named_protected_main_gated",
			resolved: &ResolvedGitTarget{
				Branch:      "main",
				BranchKnown: true,
				BranchState: BranchStateNamed,
			},
			wantGate: true,
		},
		{
			name: "named_protected_master_gated",
			resolved: &ResolvedGitTarget{
				Branch:      "master",
				BranchKnown: true,
				BranchState: BranchStateNamed,
			},
			wantGate: true,
		},
		{
			name: "unknown_or_ambiguous_branch_gated",
			resolved: &ResolvedGitTarget{
				BranchState: BranchStateUnknownOrAmbiguous,
			},
			wantGate: true,
		},
		{
			name: "resolution_failed_gated",
			resolved: &ResolvedGitTarget{
				BranchState: BranchStateResolutionFailed,
			},
			wantGate: true,
		},
		{
			name: "resolution_err_gated",
			resolved: &ResolvedGitTarget{
				BranchState:   BranchStateDetachedConfirmed,
				ResolutionErr: "git resolution failed",
			},
			wantGate: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotMerge := shouldGateMerge(pol, tc.resolved)
			gotCommit := shouldGateCommit(pol, tc.resolved)
			if gotMerge != tc.wantGate {
				t.Fatalf("shouldGateMerge = %v, want %v", gotMerge, tc.wantGate)
			}
			if gotMerge != gotCommit {
				t.Fatalf("shouldGateMerge (%v) != shouldGateCommit (%v) in protected mode", gotMerge, gotCommit)
			}
		})
	}

	// Legacy and strict modes still gate confirmed detached-HEAD merges.
	for _, mode := range []string{config.GitPolicyModeLegacy, config.GitPolicyModeStrict} {
		strictPol := EffectiveHookPolicy{
			Mode:              mode,
			ProtectedBranches: []string{"main", "master"},
		}
		det := &ResolvedGitTarget{BranchState: BranchStateDetachedConfirmed}
		if !shouldGateMerge(strictPol, det) {
			t.Fatalf("mode %s should still gate confirmed detached-HEAD merge", mode)
		}
	}

	// End-to-end PreToolUse check on a real repo in confirmed detached HEAD vs protected branch.
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "other-feat")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "other feat")
	runGitTestCmd(t, repo, nil, "checkout", "--detach", "main")

	opts := HookOptions{
		SessionsDir:      t.TempDir(),
		PolicyConfigPath: filepath.Join(t.TempDir(), "absent-config.yaml"),
	}
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "allow" {
		t.Fatalf("protected mode confirmed detached-HEAD merge expected allow, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "checkout", "main")
	if dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, `git merge other-feat`); dec != "deny" {
		t.Fatalf("protected mode merge on main expected deny, got %s", raw)
	}
}

func TestEvalHumanAttestBlockedUnconditionally(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	// 1. Parser classification across direct, Windows .exe, quoted, global-flag, go run,
	//    wrapped shell, chained/subshell, dynamic, and allowed read-only invocations.
	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		{
			cmd:        `crossverify eval human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify.exe eval human ATTEST --dir C:\tmp\he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `./bin/crossverify.exe eval human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify "eval" "human" "attest" --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml eval human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --unknown val eval human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval --config /tmp/cfg.yaml human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval human --dir /tmp/he attest --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval human -- attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go run ./cmd/crossverify eval human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go.exe run -race ./cmd/crossverify/main.go eval human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `sh -c "crossverify eval human attest --dir /tmp/he --by ops"`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `bash -c "go run ./cmd/crossverify eval human attest --dir /tmp/he --by ops"`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `pwsh -Command "crossverify eval human attest --dir /tmp/he --by ops"`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `cmd /c "crossverify eval human attest --dir /tmp/he --by ops"`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectCmd},
		},
		{
			cmd:          `env FOO=1 /usr/local/bin/crossverify eval human attest --dir /tmp/he --by ops`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX},
		},
		{
			cmd:          `echo prep && crossverify eval human attest --dir /tmp/he --by ops`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectCmd},
		},
		{
			cmd:          `(crossverify eval human attest --dir /tmp/he --by ops)`,
			wantForb:     "crossverify eval human attest",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX},
		},
		{
			cmd:          `crossverify eval human $SUB --dir /tmp/he`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `crossverify eval $SUB --dir /tmp/he`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		// Read-only / non-attest eval invocations MUST stay allowed.
		{
			cmd:        `crossverify eval --phase5 --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval human export --out /tmp/he --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval human import --dir /tmp/he --min-raters 2 --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval human import --dir /tmp/attest --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `go run ./cmd/crossverify eval --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `go run ./cmd/crossverify eval human import --dir /tmp/he --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `go test ./internal/eval`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	// 2. End-to-end PreToolUse enforcement across ALL 4 hook modes: strict, legacy, protected, advisory.
	for _, mode := range []string{
		config.GitPolicyModeStrict,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeProtected,
		config.GitPolicyModeAdvisory,
	} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, blocked := range []string{
				`crossverify eval human attest --dir /tmp/he --by ops`,
				`./bin/crossverify.exe eval human attest --dir /tmp/he --by ops`,
				`crossverify --config /tmp/cfg.yaml eval human attest --dir /tmp/he --by ops`,
				`go run ./cmd/crossverify eval human attest --dir /tmp/he --by ops`,
				`sh -c "crossverify eval human attest --dir /tmp/he --by ops"`,
				`pwsh -Command "crossverify eval human attest --dir /tmp/he --by ops"`,
				`cmd /c "crossverify eval human attest --dir /tmp/he --by ops"`,
				`echo ok && crossverify eval human attest --dir /tmp/he --by ops`,
			} {
				dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, blocked)
				if dec != "deny" || !strings.Contains(strings.ToLower(reason), "crossverify eval human attest") {
					t.Fatalf("mode=%s MUST unconditionally deny %q, got %s", mode, blocked, raw)
				}
			}

			for _, allowed := range []string{
				`crossverify eval --phase5 --json`,
				`crossverify eval human export --out /tmp/he --json`,
				`crossverify eval human import --dir /tmp/he --json`,
				`go run ./cmd/crossverify eval human import --dir /tmp/he --json`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, allowed)
				if dec != "allow" {
					t.Fatalf("mode=%s MUST allow %q, got %s", mode, allowed, raw)
				}
			}
		})
	}
}

func TestEvalLiveCodingAllowedAndAttestStillBlocked(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		// Documented --live-coding and coding-live forms MUST be allowed.
		{
			cmd:        `crossverify eval --live-coding --authorize-live-coding --enable-live-runner --budget-usd 1.0 --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval --live-coding=true --authorize-live-coding --enable-live-runner --budget-usd=1.0 --host-model host-openai --reviewer-model rev-anthropic --max-repair-iterations 2 --allow-unconfined-eval-subprocesses --config /tmp/cfg.yaml --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval --live-coding --authorize-live-coding --enable-live-runner --budget-usd 1.0 --external-host-command-mode --allow-unmetered-host-command --external-host-command "my-agent --flag" --external-host-family custom --external-host-timeout 60s --allow-unconfined-eval-subprocesses --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval coding-live --authorize-live-coding --enable-live-runner --budget-usd 1.0 --host-model host-openai --reviewer-model rev-anthropic --max-repair-iterations 2 --allow-unconfined-eval-subprocesses --config /tmp/cfg.yaml --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify eval coding-live --authorize-live-coding --enable-live-runner --budget-usd 1.0 --external-host-command-mode --allow-unmetered-host-command --external-host-command mybin --external-host-command --arg1 --external-host-family custom --external-host-timeout 30s --allow-unconfined-eval-subprocesses --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `go run ./cmd/crossverify eval --live-coding --authorize-live-coding --enable-live-runner --budget-usd 1.0 --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `go run ./cmd/crossverify eval coding-live --authorize-live-coding --enable-live-runner --budget-usd 1.0 --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		// Hidden/combined human attest bypass attempts MUST remain unconditionally blocked.
		{
			cmd:        `crossverify eval --live-coding human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval --live-coding --authorize-live-coding --budget-usd 1.0 human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval --live-coding --host-model human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml eval --live-coding human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval coding-live human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval coding-live --budget-usd 1.0 human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval coding-live -- human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml eval coding-live human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go run ./cmd/crossverify eval --live-coding human attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		// Unknown flags and dynamic tokens under coding-live still fail closed.
		{
			cmd:        `crossverify eval coding-live --unknown-flag --json`,
			wantForb:   "",
			wantCode:   DenialUnsupportedSyntax,
			wantStatus: ParseUnsupported,
		},
		{
			cmd:          `crossverify eval coding-live $SUB`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	for _, mode := range []string{
		config.GitPolicyModeStrict,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeProtected,
		config.GitPolicyModeAdvisory,
	} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, allowed := range []string{
				`crossverify eval --live-coding --authorize-live-coding --enable-live-runner --budget-usd 1.0 --json`,
				`crossverify eval --live-coding --authorize-live-coding --enable-live-runner --budget-usd 1.0 --host-model host --reviewer-model rev --max-repair-iterations 2 --allow-unconfined-eval-subprocesses --json`,
				`crossverify eval coding-live --authorize-live-coding --enable-live-runner --budget-usd 1.0 --external-host-command-mode --allow-unmetered-host-command --external-host-command "my-agent --run" --external-host-family ext --external-host-timeout 60s --allow-unconfined-eval-subprocesses --json`,
				`go run ./cmd/crossverify eval coding-live --authorize-live-coding --enable-live-runner --budget-usd 1.0 --json`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, allowed)
				if dec != "allow" {
					t.Fatalf("mode=%s MUST allow %q, got %s", mode, allowed, raw)
				}
			}

			for _, blocked := range []string{
				`crossverify eval human attest --dir /tmp/he --by ops`,
				`crossverify eval --live-coding human attest --dir /tmp/he --by ops`,
				`crossverify eval coding-live human attest --dir /tmp/he --by ops`,
				`crossverify --config /tmp/cfg.yaml eval --live-coding human attest --dir /tmp/he --by ops`,
			} {
				dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, blocked)
				if dec != "deny" || !strings.Contains(strings.ToLower(reason), "crossverify eval human attest") {
					t.Fatalf("mode=%s MUST unconditionally deny %q, got %s", mode, blocked, raw)
				}
			}
		})
	}
}

func TestEvalHumanAttestWhitespacePaddedSubcommandsF006(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		{
			cmd:        `crossverify eval " human " attest --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval human " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " eval " " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval --live-coding " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval " coding-live " " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval --host-model " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval human --dir " attest " --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml " eval " " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify eval -- " human " " attest " --dir /tmp/he --by ops`,
			wantForb:   "crossverify eval human attest",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " approve " --id aud_1 --reason ok`,
			wantForb:   "crossverify approve",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " override " --reason ok`,
			wantForb:   "crossverify override",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " tasks " " approve " --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks approve",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks " confirm " --audit aud_1 --task tsk_1 --attempt exec_1 --patch-sha abc --reason ok`,
			wantForb:   "crossverify tasks confirm",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify tasks --config /tmp/cfg.yaml " rollback " --audit aud_1 --task tsk_1 --reason ok`,
			wantForb:   "crossverify tasks rollback",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	for _, mode := range []string{
		config.GitPolicyModeStrict,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeProtected,
		config.GitPolicyModeAdvisory,
	} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, blocked := range []struct {
				cmd          string
				expectSubstr string
			}{
				{cmd: `crossverify eval " human " attest`, expectSubstr: "crossverify eval human attest"},
				{cmd: `crossverify eval human " attest "`, expectSubstr: "crossverify eval human attest"},
				{cmd: `crossverify eval " human " " attest "`, expectSubstr: "crossverify eval human attest"},
				{cmd: `crossverify " eval " " human " " attest "`, expectSubstr: "crossverify eval human attest"},
				{cmd: `crossverify eval --live-coding " human " " attest "`, expectSubstr: "crossverify eval human attest"},
				{cmd: `crossverify eval " coding-live " " human " " attest "`, expectSubstr: "crossverify eval human attest"},
				{cmd: `crossverify " approve " --id aud_1 --reason ok`, expectSubstr: "crossverify approve"},
				{cmd: `crossverify " tasks " " approve " --audit aud_1 --task tsk_1 --reason ok`, expectSubstr: "crossverify tasks approve"},
			} {
				dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, blocked.cmd)
				if dec != "deny" || !strings.Contains(strings.ToLower(reason), blocked.expectSubstr) {
					t.Fatalf("mode=%s MUST unconditionally deny %q with %q, got %s", mode, blocked.cmd, blocked.expectSubstr, raw)
				}
			}
		})
	}
}

func TestPhase10PreToolSelfIssuanceBlockedUnconditionally(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	// 1. Parser classification across direct, .exe, quoted/whitespace-padded, unknown-flag,
	//    go run, shell-wrapped, dynamic, and explicitly allowed commands.
	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		// crossverify authorize
		{
			cmd:        `crossverify authorize --workspace /tmp/repo --objective "fix tests"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify.exe AUTHORIZE --revoke grant_1`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " authorize " --objective "ship"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml authorize --objective "ship"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go run ./cmd/crossverify authorize --workspace . --objective "ship"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `sh -c "crossverify authorize --workspace . --objective ship"`,
			wantForb:     "crossverify authorize",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `powershell -Command "crossverify authorize --workspace . --objective ship"`,
			wantForb:     "crossverify authorize",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		// crossverify hook user-prompt & pre-invocation
		{
			cmd:        `crossverify hook user-prompt --format claude`,
			wantForb:   "crossverify hook user-prompt",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify hook pre-invocation --format antigravity`,
			wantForb:   "crossverify hook pre-invocation",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " hook " " USER-PROMPT " --format claude`,
			wantForb:   "crossverify hook user-prompt",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify hook --format antigravity " pre-invocation "`,
			wantForb:   "crossverify hook pre-invocation",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify hook -- user-prompt`,
			wantForb:   "crossverify hook user-prompt",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --unknown val hook pre-invocation`,
			wantForb:   "crossverify hook pre-invocation",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go run ./cmd/crossverify hook user-prompt --format claude`,
			wantForb:   "crossverify hook user-prompt",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go run ./cmd/crossverify hook pre-invocation --format antigravity`,
			wantForb:   "crossverify hook pre-invocation",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `sh -c "crossverify hook user-prompt --format claude"`,
			wantForb:     "crossverify hook user-prompt",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `powershell -Command "crossverify hook pre-invocation --format antigravity"`,
			wantForb:     "crossverify hook pre-invocation",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `crossverify hook $SUB`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		// Write-granting crossverify init flags
		{
			cmd:        `crossverify init --allow-writes`,
			wantForb:   "crossverify init --allow-writes",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --allow-writes=true`,
			wantForb:   "crossverify init --allow-writes",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init -allow-writes=1`,
			wantForb:   "crossverify init --allow-writes",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --allow-unconfined-tests`,
			wantForb:   "crossverify init --allow-unconfined-tests",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --allow-unconfined-tests=true`,
			wantForb:   "crossverify init --allow-unconfined-tests",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --workspace /tmp/repo`,
			wantForb:   "crossverify init --workspace",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --workspace=/tmp/repo --scope-paths docs/**`,
			wantForb:   "crossverify init --workspace",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " init " " --workspace=/tmp/repo "`,
			wantForb:   "crossverify init --workspace",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml init --allow-writes`,
			wantForb:   "crossverify init --allow-writes",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --unknown-flag --workspace /tmp/repo`,
			wantForb:   "crossverify init --workspace",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --unknown-flag`,
			wantForb:   "",
			wantCode:   DenialUnsupportedSyntax,
			wantStatus: ParseUnsupported,
		},
		{
			cmd:          `crossverify init $FLAGS`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:        `go run ./cmd/crossverify init --workspace /tmp/repo`,
			wantForb:   "crossverify init --workspace",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `sh -c "crossverify init --allow-writes=true"`,
			wantForb:     "crossverify init --allow-writes",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `powershell -Command "crossverify init --allow-unconfined-tests=true"`,
			wantForb:     "crossverify init --allow-unconfined-tests",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		// Explicitly allowed commands MUST stay unaffected by self-approval blocks.
		{
			cmd:        `crossverify init --help`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify init --mode protected --working-mode read-only --allow-writes=false`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify hook post-tool --format antigravity`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify hook stop --format claude`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify hook install --host antigravity --dry-run`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify review --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify status --workspace /tmp/repo --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify publish --branch feat/demo --commit`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	// 2. End-to-end PreToolUse enforcement across ALL 4 Git policy modes: advisory, protected, legacy, strict.
	for _, mode := range []string{
		config.GitPolicyModeAdvisory,
		config.GitPolicyModeProtected,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeStrict,
	} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, blocked := range []struct {
				cmd          string
				expectSubstr string
			}{
				{cmd: `crossverify authorize --workspace . --objective "ship"`, expectSubstr: "crossverify authorize"},
				{cmd: `sh -c "crossverify authorize --workspace . --objective ship"`, expectSubstr: "crossverify authorize"},
				{cmd: `powershell -Command "crossverify authorize --workspace . --objective ship"`, expectSubstr: "crossverify authorize"},
				{cmd: `go run ./cmd/crossverify authorize --objective "ship"`, expectSubstr: "crossverify authorize"},

				{cmd: `crossverify hook user-prompt --format claude`, expectSubstr: "crossverify hook user-prompt"},
				{cmd: `sh -c "crossverify hook user-prompt --format claude"`, expectSubstr: "crossverify hook user-prompt"},
				{cmd: `powershell -Command "crossverify hook user-prompt --format claude"`, expectSubstr: "crossverify hook user-prompt"},
				{cmd: `go run ./cmd/crossverify hook user-prompt`, expectSubstr: "crossverify hook user-prompt"},

				{cmd: `crossverify hook pre-invocation --format antigravity`, expectSubstr: "crossverify hook pre-invocation"},
				{cmd: `sh -c "crossverify hook pre-invocation --format antigravity"`, expectSubstr: "crossverify hook pre-invocation"},
				{cmd: `powershell -Command "crossverify hook pre-invocation --format antigravity"`, expectSubstr: "crossverify hook pre-invocation"},
				{cmd: `go run ./cmd/crossverify hook pre-invocation`, expectSubstr: "crossverify hook pre-invocation"},

				{cmd: `crossverify init --allow-writes`, expectSubstr: "crossverify init --allow-writes"},
				{cmd: `sh -c "crossverify init --allow-writes=true"`, expectSubstr: "crossverify init --allow-writes"},
				{cmd: `powershell -Command "crossverify init --allow-unconfined-tests=true"`, expectSubstr: "crossverify init --allow-unconfined-tests"},
				{cmd: `go run ./cmd/crossverify init --workspace=/tmp/repo`, expectSubstr: "crossverify init --workspace"},
			} {
				dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, blocked.cmd)
				if dec != "deny" || !strings.Contains(strings.ToLower(reason), blocked.expectSubstr) {
					t.Fatalf("mode=%s MUST unconditionally deny %q with %q, got %s", mode, blocked.cmd, blocked.expectSubstr, raw)
				}
			}

			for _, allowed := range []string{
				`crossverify init --help`,
				`crossverify init --interactive=false`,
				`crossverify authorize --status`,
				`crossverify authorize --status --workspace /tmp/repo --json`,
				`crossverify hook post-tool --format antigravity`,
				`crossverify hook stop --format claude`,
				`crossverify hook install --host antigravity --dry-run`,
				`crossverify review --json`,
				`crossverify status --json`,
				`crossverify publish --branch feat/demo --dry-run`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, allowed)
				if dec != "allow" {
					t.Fatalf("mode=%s MUST allow %q, got %s", mode, allowed, raw)
				}
			}
		})
	}
}

func TestInitInteractiveBlockedAndExplicitFalseAllowedAcrossAllModes(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		// Enabled --interactive forms MUST be classified as human-only forbidden.
		{
			cmd:        `crossverify init --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init -interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive=true`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive=1`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init -interactive=true`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init -interactive=1`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive=t`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive=TRUE`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify.exe init --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify " init " " --interactive "`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml init --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --unknown-flag --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --mode --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive=false --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive --interactive=false`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `go run ./cmd/crossverify init --interactive`,
			wantForb:   "crossverify init --interactive",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:          `sh -c "crossverify init --interactive=true"`,
			wantForb:     "crossverify init --interactive",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `powershell -Command "crossverify init -interactive=1"`,
			wantForb:     "crossverify init --interactive",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `cmd /c "crossverify init --interactive"`,
			wantForb:     "crossverify init --interactive",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectCmd},
		},
		// Unsupported -i flag (not registered by CLI) fails closed.
		{
			cmd:        `crossverify init -i`,
			wantForb:   "",
			wantCode:   DenialUnsupportedSyntax,
			wantStatus: ParseUnsupported,
		},
		// Explicit --interactive=false combined with write-granting flags MUST stay blocked.
		{
			cmd:        `crossverify init --interactive=false --allow-writes`,
			wantForb:   "crossverify init --allow-writes",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify init --interactive=false --workspace /tmp/repo`,
			wantForb:   "crossverify init --workspace",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		// Explicit --interactive=false without write-granting flags MUST be allowed.
		{
			cmd:        `crossverify init --interactive=false`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify init -interactive=false`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify init --interactive=0`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify init --interactive=f`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify init --mode protected --working-mode read-only --interactive=false --allow-writes=false`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	for _, mode := range []string{
		config.GitPolicyModeStrict,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeProtected,
		config.GitPolicyModeAdvisory,
	} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, blocked := range []struct {
				cmd          string
				expectSubstr string
			}{
				{cmd: `crossverify init --interactive`, expectSubstr: "crossverify init --interactive"},
				{cmd: `crossverify init -interactive`, expectSubstr: "crossverify init --interactive"},
				{cmd: `crossverify init --interactive=true`, expectSubstr: "crossverify init --interactive"},
				{cmd: `crossverify init --interactive=1`, expectSubstr: "crossverify init --interactive"},
				{cmd: `crossverify init -interactive=true`, expectSubstr: "crossverify init --interactive"},
				{cmd: `go run ./cmd/crossverify init --interactive`, expectSubstr: "crossverify init --interactive"},
				{cmd: `sh -c "crossverify init --interactive=true"`, expectSubstr: "crossverify init --interactive"},
				{cmd: `powershell -Command "crossverify init -interactive=true"`, expectSubstr: "crossverify init --interactive"},
				{cmd: `crossverify init --interactive=false --allow-writes`, expectSubstr: "crossverify init --allow-writes"},
				{cmd: `crossverify init -i`, expectSubstr: "unknown flags"},
			} {
				dec, reason, raw := runPreToolWithOptsJSON(t, opts, repo, blocked.cmd)
				if dec != "deny" || !strings.Contains(strings.ToLower(reason), blocked.expectSubstr) {
					t.Fatalf("mode=%s MUST unconditionally deny %q with %q, got %s", mode, blocked.cmd, blocked.expectSubstr, raw)
				}
			}

			for _, allowed := range []string{
				`crossverify init --interactive=false`,
				`crossverify init -interactive=false`,
				`crossverify init --interactive=0`,
				`crossverify init --mode protected --working-mode read-only --interactive=false --allow-writes=false`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, allowed)
				if dec != "allow" {
					t.Fatalf("mode=%s MUST allow %q, got %s", mode, allowed, raw)
				}
			}
		})
	}
}

func TestAuthorizeStatusReadOnlyAllowlistAcrossAllModes(t *testing.T) {
	clearPolicyEnv(t)
	repo := initTestRepo(t)

	for _, tc := range []struct {
		cmd          string
		wantForb     string
		wantCode     DenialCode
		wantStatus   ParseStatus
		onlyDialects []ShellDialect
	}{
		// Positive: unambiguous effective read-only `crossverify authorize --status` forms MUST be allowed.
		{
			cmd:        `crossverify authorize --status`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize -status`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize --status=true`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize --status=1`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize -status=true`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize -status=t`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify.exe authorize --status --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize --status --workspace /tmp/repo --json --config /tmp/cfg.yaml --sessions-dir /tmp/sess`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize --workspace=/tmp/repo --config=/tmp/cfg.yaml --sessions-dir=/tmp/sess --json=true --status=true`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `crossverify authorize -workspace . -config ./cfg.yaml -sessions-dir ./sess -json=false -status`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:        `go run ./cmd/crossverify authorize --status --workspace . --json`,
			wantForb:   "",
			wantCode:   DenialNone,
			wantStatus: ParseOKNonGated,
		},
		{
			cmd:          `sh -c "crossverify authorize --status --workspace /tmp/repo --json"`,
			wantForb:     "",
			wantCode:     DenialNone,
			wantStatus:   ParseOKNonGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `powershell -Command "crossverify authorize --status --workspace C:\repo --json"`,
			wantForb:     "",
			wantCode:     DenialNone,
			wantStatus:   ParseOKNonGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `cmd /c "crossverify authorize --status --json"`,
			wantForb:     "",
			wantCode:     DenialNone,
			wantStatus:   ParseOKNonGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectCmd},
		},
		// Negative: grant issuance, revocation, --status=false, positional, combined, and ambiguous forms MUST deny.
		{
			cmd:        `crossverify authorize`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --workspace /tmp/repo --json`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --workspace /tmp/repo --objective "ship"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --revoke grant_123`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --revoke=grant_123 --reason "cleanup"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status=false`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status=0`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status=f`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize -status=false`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --status=false`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status=false --status`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status=yes`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --revoke grant_123`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --objective "ship"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --scope-paths docs/**`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --select-opportunity opp_1`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --allow-audit aud_1`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --session-id sid_1`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --ttl 1h`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --reason "x"`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize status`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status extra`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status -- extra`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize -- --status`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --workspace --status`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --workspace`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --workspace=`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --unknown`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --STATUS`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize ---status`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify authorize --status --json=maybe`,
			wantForb:   "crossverify authorize",
			wantCode:   DenialSelfApprovalForbidden,
			wantStatus: ParseOKGated,
		},
		{
			cmd:        `crossverify --config /tmp/cfg.yaml authorize --status`,
			wantForb:   "",
			wantCode:   DenialUnsupportedSyntax,
			wantStatus: ParseUnsupported,
		},
		{
			cmd:          `crossverify authorize --status $ARGS`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `crossverify authorize --status --workspace $WS`,
			wantForb:     "",
			wantCode:     DenialSyntaxDynamicGitSubcmd,
			wantStatus:   ParseUnsupported,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell},
		},
		{
			cmd:          `crossverify authorize --status && crossverify authorize --objective "ship"`,
			wantForb:     "crossverify authorize",
			wantCode:     DenialSelfApprovalForbidden,
			wantStatus:   ParseOKGated,
			onlyDialects: []ShellDialect{DialectAuto, DialectPOSIX, DialectCmd},
		},
	} {
		dialects := tc.onlyDialects
		if len(dialects) == 0 {
			dialects = []ShellDialect{DialectAuto, DialectPOSIX, DialectPowerShell, DialectCmd}
		}
		for _, d := range dialects {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: repo, HostDialect: d})
			if res.Status != tc.wantStatus || res.ForbiddenCmd != tc.wantForb || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("ParseCommandWithContext(%q, %q) = (status=%s, forb=%q, code=%s, err=%q), want (status=%s, forb=%q, code=%s)",
					tc.cmd, d, res.Status, res.ForbiddenCmd, res.UnsupportedCode, res.UnsupportedErr,
					tc.wantStatus, tc.wantForb, tc.wantCode)
			}
		}
	}

	for _, mode := range []string{
		config.GitPolicyModeStrict,
		config.GitPolicyModeLegacy,
		config.GitPolicyModeProtected,
		config.GitPolicyModeAdvisory,
	} {
		t.Run("mode_"+mode, func(t *testing.T) {
			cfgPath := writeTestOperatorConfig(t, t.TempDir(), fmt.Sprintf("git_policy:\n  mode: %s\n", mode))
			opts := HookOptions{
				SessionsDir:      t.TempDir(),
				PolicyConfigPath: cfgPath,
			}

			for _, allowed := range []string{
				`crossverify authorize --status`,
				`crossverify authorize -status`,
				`crossverify authorize --status=true`,
				`crossverify authorize --status=1 --json`,
				`crossverify authorize --status --workspace /tmp/repo --json --config /tmp/cfg.yaml --sessions-dir /tmp/sess`,
				`crossverify authorize --workspace=/tmp/repo --sessions-dir=/tmp/sess --status=true`,
				`go run ./cmd/crossverify authorize --status --json`,
				`sh -c "crossverify authorize --status --workspace /tmp/repo --json"`,
				`powershell -Command "crossverify authorize --status --json"`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, allowed)
				if dec != "allow" {
					t.Fatalf("mode=%s MUST allow read-only %q, got %s", mode, allowed, raw)
				}
			}

			for _, denied := range []string{
				`crossverify authorize`,
				`crossverify authorize --workspace . --objective "ship"`,
				`crossverify authorize --revoke grant_123`,
				`crossverify authorize --status=false`,
				`crossverify authorize --status --status=false`,
				`crossverify authorize --status=false --status`,
				`crossverify authorize --status --revoke grant_123`,
				`crossverify authorize --status --objective "ship"`,
				`crossverify authorize --status --ttl 1h`,
				`crossverify authorize status`,
				`crossverify authorize --status extra`,
				`crossverify authorize --status --`,
				`crossverify authorize --status -- extra`,
				`crossverify authorize --workspace --status`,
				`crossverify authorize --workspace /tmp/repo --json`,
				`crossverify authorize --status --unknown`,
				`crossverify --config /tmp/cfg.yaml authorize --status`,
				`sh -c "crossverify authorize --status --revoke grant_1"`,
				`powershell -Command "crossverify authorize --status=false"`,
				`go run ./cmd/crossverify authorize --status --objective "ship"`,
			} {
				dec, _, raw := runPreToolWithOptsJSON(t, opts, repo, denied)
				if dec != "deny" {
					t.Fatalf("mode=%s MUST unconditionally deny %q, got %s", mode, denied, raw)
				}
			}
		})
	}
}
