package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func initPhase10CLIGitRepo(t *testing.T, branch string) string {
	t.Helper()
	repo := filepath.Join(t.TempDir(), "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Phase10 Test")
	runGit("config", "user.email", "phase10@example.com")
	runGit("config", "commit.gpgsign", "false")
	if err := os.WriteFile(filepath.Join(repo, "go.mod"), []byte("module example.com/p10cli\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package p10cli\n\nfunc Hello() string { return \"v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	nestedDir := filepath.Join(repo, "pkg", "sub")
	if err := os.MkdirAll(nestedDir, 0o755); err != nil {
		t.Fatalf("mkdir nestedDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedDir, "sub.go"), []byte("package sub\n\nconst Version = 1\n"), 0o600); err != nil {
		t.Fatalf("write sub.go: %v", err)
	}
	runGit("add", ".")
	runGit("commit", "-m", "init")
	if branch != "" && branch != "main" {
		runGit("checkout", "-b", branch)
	}
	return repo
}

func TestPhase10CLIInitNonDestructiveUpgradeAndWorkspaceGrants_F012(t *testing.T) {
	const liveSecret = "sk-proj-Phase10MustNeverSerializeLiveEnvSecret99887766"
	t.Setenv("OPENAI_API_KEY", liveSecret)
	t.Setenv("ANTHROPIC_API_KEY", liveSecret)

	base := t.TempDir()
	ws1 := filepath.Join(base, "workspace-one")
	ws2 := filepath.Join(base, "workspace-two")
	for _, d := range []string{ws1, ws2} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	canonWS1, hashWS1, err := config.WorkspaceIdentity(ws1)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(ws1): %v", err)
	}
	canonWS2, hashWS2, err := config.WorkspaceIdentity(ws2)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(ws2): %v", err)
	}

	cfgPath := filepath.Join(base, "config.yaml")
	existingYAML := fmt.Sprintf(`magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie"
  request_timeout_seconds: 360
providers:
  openai_direct:
    type: openai_compat
    base_url: "https://api.openai.com/v1"
    api_key: "${OPENAI_API_KEY}"
    api_format: openai_chat
    request_timeout_seconds: 120
defaults:
  reviewer_count: 2
  max_rounds: 4
  max_turns_per_round: 24
git_policy:
  mode: protected
  protected_branches:
    - main
    - release/*
  pass_ttl_minutes: 360
  human_approval_ttl_minutes: 90
autonomy:
  mode: collaborative
  allow_writes: false
  authorized_workspaces:
    - workspace_path: %q
      workspace_hash: %q
      granted_at: "2026-01-01T00:00:00Z"
      allowed_scope_paths:
        - "pkg/**"
models:
  - alias: gpt-direct
    family: openai
    provider: openai_direct
    engine: multi-provider
    model: "gpt-5.4"
projects:
  %q:
    trusted_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
    verify_commands:
      go_test:
        cmd: ["go", "test", "./..."]
        timeout_seconds: 90
        execution_safe: true
`, canonWS2, hashWS2, canonWS1)

	if err := os.WriteFile(cfgPath, []byte(existingYAML), 0o600); err != nil {
		t.Fatalf("seed existing config: %v", err)
	}

	// 1. Running `init` WITHOUT --workspace and WITHOUT --force MUST still refuse overwrite!
	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"init", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "--force") {
		t.Fatalf("expected overwrite refusal without --workspace/--force, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	afterRefusal, _ := os.ReadFile(cfgPath)
	if string(afterRefusal) != existingYAML {
		t.Fatalf("refused init modified existing config")
	}

	// 2. Non-destructive upgrade with --workspace + --scope-paths + --sandbox-wrapper + --enable-auto-review=true!
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"init",
		"--config", cfgPath,
		"--workspace", ws1,
		"--scope-paths", "internal/**, cmd/app.go",
		"--sandbox-wrapper", "bwrap --unshare-net",
		"--enable-auto-review=true",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("non-destructive init --workspace failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	gotOut := out.String()
	for _, want := range []string{
		"Workspace & Execution Boundary Summary:",
		"Scoped write boundary:",
		"Test confinement:",
		"Step 8 confirmation:",
		canonWS1,
	} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("init upgrade output missing %q:\n%s", want, gotOut)
		}
	}

	diskBytes, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read upgraded config: %v", err)
	}
	// INV-9: ${OPENAI_API_KEY} placeholder MUST be preserved verbatim and live secret MUST NOT appear!
	if strings.Contains(string(diskBytes), liveSecret) {
		t.Fatalf("INV-9 VIOLATION: upgraded config serialized live env secret:\n%s", string(diskBytes))
	}
	if !strings.Contains(string(diskBytes), "${OPENAI_API_KEY}") {
		t.Fatalf("INV-9 VIOLATION: upgraded config lost ${OPENAI_API_KEY} placeholder:\n%s", string(diskBytes))
	}

	raw, err := config.LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw upgraded config: %v", err)
	}
	// Providers, models, projects/verify_commands, git_policy, and unrelated defaults MUST be preserved!
	if p, ok := raw.Providers["openai_direct"]; !ok || p.APIKey != "${OPENAI_API_KEY}" {
		t.Fatalf("providers.openai_direct corrupted: ok=%v p=%+v", ok, p)
	}
	if len(raw.Models) != 1 || raw.Models[0].Alias != "gpt-direct" {
		t.Fatalf("models corrupted: %+v", raw.Models)
	}
	proj, hasProj := raw.Projects[canonWS1]
	if !hasProj || proj.TrustedRepoSHA256 != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" ||
		!proj.VerifyCommands["go_test"].ExecutionSafe {
		t.Fatalf("projects trusted verify_commands corrupted: has=%v proj=%+v", hasProj, proj)
	}
	if raw.GitPolicy.Mode != config.GitPolicyModeProtected ||
		!slices.Equal(raw.GitPolicy.ProtectedBranches, []string{"main", "release/*"}) ||
		raw.GitPolicy.PassTTLMinutes != 360 || raw.GitPolicy.HumanApprovalTTLMinutes != 90 {
		t.Fatalf("unrelated git_policy was modified: %+v", raw.GitPolicy)
	}
	if raw.Defaults.ReviewerCount != 2 || raw.Defaults.MaxRounds != 4 || raw.Defaults.MaxTurnsPerRound != 24 {
		t.Fatalf("unrelated defaults were modified: %+v", raw.Defaults)
	}
	if raw.Autonomy.AllowWrites {
		t.Fatalf("non-destructive workspace grant must keep global allow_writes=false")
	}
	if !slices.Equal(raw.Autonomy.ExecSandboxWrapper, []string{"bwrap", "--unshare-net"}) {
		t.Fatalf("expected exec_sandbox_wrapper=[bwrap --unshare-net], got %v", raw.Autonomy.ExecSandboxWrapper)
	}
	if !raw.AutoReview.EffectiveAutoReviewEnabled() {
		t.Fatalf("expected auto_review.enabled=true after explicit --enable-auto-review=true")
	}
	// Both ws2 (preserved) and ws1 (added) must exist in AuthorizedWorkspaces!
	if len(raw.Autonomy.AuthorizedWorkspaces) != 2 {
		t.Fatalf("expected 2 authorized workspaces (ws2 preserved + ws1 added), got %+v", raw.Autonomy.AuthorizedWorkspaces)
	}
	if raw.Autonomy.AuthorizedWorkspaces[0].WorkspaceHash != hashWS2 ||
		!slices.Equal(raw.Autonomy.AuthorizedWorkspaces[0].AllowedScopePaths, []string{"pkg/**"}) {
		t.Fatalf("existing ws2 grant was not preserved: %+v", raw.Autonomy.AuthorizedWorkspaces[0])
	}
	if raw.Autonomy.AuthorizedWorkspaces[1].WorkspaceHash != hashWS1 ||
		raw.Autonomy.AuthorizedWorkspaces[1].WorkspacePath != canonWS1 ||
		!slices.Equal(raw.Autonomy.AuthorizedWorkspaces[1].AllowedScopePaths, []string{"internal/**", "cmd/app.go"}) {
		t.Fatalf("new ws1 grant unexpected: %+v", raw.Autonomy.AuthorizedWorkspaces[1])
	}

	// 3. Re-running --workspace on the SAME workspace upserts in place (no duplicate entry) and preserves ws2!
	out.Reset()
	errOut.Reset()
	code = Run(context.Background(), []string{
		"init",
		"--config", cfgPath,
		"--workspace", ws1,
		"--scope-paths", "internal/**",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("upsert init --workspace failed: code=%d err=%q", code, errOut.String())
	}
	raw2, err := config.LoadRaw(cfgPath)
	if err != nil {
		t.Fatalf("LoadRaw after upsert: %v", err)
	}
	if len(raw2.Autonomy.AuthorizedWorkspaces) != 2 ||
		!slices.Equal(raw2.Autonomy.AuthorizedWorkspaces[1].AllowedScopePaths, []string{"internal/**"}) {
		t.Fatalf("upsert did not replace ws1 in place: %+v", raw2.Autonomy.AuthorizedWorkspaces)
	}

	// 4. Validation & flag defaults on fresh init:
	//    - read-only + --workspace rejected (exit 2)
	//    - --scope-paths without --workspace rejected (exit 2)
	//    - fresh collaborative defaults auto_review.enabled=true, explicit --enable-auto-review=false respected
	//    - fresh read-only defaults auto_review.enabled=false
	for _, bad := range [][]string{
		{"init", "--config", filepath.Join(base, "bad1.yaml"), "--working-mode", "read-only", "--workspace", ws1},
		{"init", "--config", filepath.Join(base, "bad2.yaml"), "--scope-paths", "internal/**"},
		{"init", "--config", filepath.Join(base, "bad3.yaml"), "--workspace", ws1, "--scope-paths", "../escape/**"},
	} {
		out.Reset()
		errOut.Reset()
		if c := Run(context.Background(), bad, strings.NewReader(""), &out, &errOut); c != 2 {
			t.Fatalf("bad args %v expected exit 2, got %d (out=%q err=%q)", bad, c, out.String(), errOut.String())
		}
	}

	freshOff := filepath.Join(base, "fresh_ar_off.yaml")
	out.Reset()
	errOut.Reset()
	if c := Run(context.Background(), []string{"init", "--config", freshOff, "--enable-auto-review=false"}, strings.NewReader(""), &out, &errOut); c != 0 {
		t.Fatalf("fresh init --enable-auto-review=false failed: code=%d err=%q", c, errOut.String())
	}
	rawOff, err := config.LoadRaw(freshOff)
	if err != nil {
		t.Fatalf("LoadRaw(fresh_ar_off): %v", err)
	}
	if rawOff.AutoReview.Enabled == nil || *rawOff.AutoReview.Enabled {
		t.Fatalf("expected explicit --enable-auto-review=false to persist false, got %+v", rawOff.AutoReview.Enabled)
	}

	freshRO := filepath.Join(base, "fresh_ro.yaml")
	out.Reset()
	errOut.Reset()
	if c := Run(context.Background(), []string{"init", "--config", freshRO, "--working-mode", "read-only"}, strings.NewReader(""), &out, &errOut); c != 0 {
		t.Fatalf("fresh read-only init failed: code=%d err=%q", c, errOut.String())
	}
	rawRO, err := config.LoadRaw(freshRO)
	if err != nil {
		t.Fatalf("LoadRaw(fresh_ro): %v", err)
	}
	if rawRO.AutoReview.EffectiveAutoReviewEnabled() {
		t.Fatalf("read-only fresh init must default auto_review.enabled=false")
	}

	// 5. --interactive requires TTY (fails closed on non-TTY without writing), succeeds on simulated TTY!
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return false }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	interCfg := filepath.Join(base, "interactive.yaml")
	out.Reset()
	errOut.Reset()
	if c := Run(context.Background(), []string{"init", "--config", interCfg, "--interactive"}, strings.NewReader("\n\n\n"), &out, &errOut); c != 1 || !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY --interactive expected exit 1 TTY error, got code=%d err=%q", c, errOut.String())
	}
	if _, statErr := os.Stat(interCfg); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-TTY --interactive must not write %s", interCfg)
	}

	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	out.Reset()
	errOut.Reset()
	wizardInput := ws1 + "\ninternal/**\nbwrap --unshare-net\nn\n"
	if c := Run(context.Background(), []string{"init", "--config", interCfg, "--interactive"}, strings.NewReader(wizardInput), &out, &errOut); c != 0 {
		t.Fatalf("TTY --interactive failed: code=%d out=%q err=%q", c, out.String(), errOut.String())
	}
	rawInter, err := config.LoadRaw(interCfg)
	if err != nil {
		t.Fatalf("LoadRaw(interactive): %v", err)
	}
	if len(rawInter.Autonomy.AuthorizedWorkspaces) != 1 ||
		rawInter.Autonomy.AuthorizedWorkspaces[0].WorkspaceHash != hashWS1 ||
		!slices.Equal(rawInter.Autonomy.ExecSandboxWrapper, []string{"bwrap", "--unshare-net"}) ||
		rawInter.AutoReview.EffectiveAutoReviewEnabled() {
		t.Fatalf("unexpected interactive wizard config: autonomy=%+v auto_review=%+v", rawInter.Autonomy, rawInter.AutoReview)
	}
}

func TestPhase10CLIAuthorizeTTYMintStatusAndRevoke_F001_F002(t *testing.T) {
	ctx := context.Background()
	repo := initPhase10CLIGitRepo(t, "feat/auth-cli")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	sessDir := filepath.Join(t.TempDir(), "sessions_uncreated")
	cfgPath := filepath.Join(t.TempDir(), "missing_default_config.yaml")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

	// 1. --status works WITHOUT TTY and creates ZERO directories or files!
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return false }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"authorize", "--workspace", repo, "--status", "--sessions-dir", sessDir, "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("authorize --status failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, statErr := os.Stat(sessDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("authorize --status must not create sessions dir %s (statErr=%v)", sessDir, statErr)
	}
	var emptyStatus authorizeStatusJSON
	if err := json.Unmarshal(out.Bytes(), &emptyStatus); err != nil {
		t.Fatalf("decode empty authorize --status JSON: %v\nraw:\n%s", err, out.String())
	}
	if emptyStatus.WorkspaceHash != wsHash || len(emptyStatus.ActiveGrants) != 0 {
		t.Fatalf("unexpected empty status: %+v", emptyStatus)
	}

	// 2. Grant creation fails closed on non-TTY without creating any dirs/files!
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"authorize",
		"--workspace", repo,
		"--objective", "Refactor auth middleware",
		"--scope-paths", "app.go,pkg/**",
		"--sessions-dir", sessDir,
	}, strings.NewReader("AUTHORIZE\n"), &out, &errOut)
	if code != 1 || !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY authorize expected exit 1 TTY error, got code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if _, statErr := os.Stat(sessDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-TTY authorize must not create sessions dir %s (statErr=%v)", sessDir, statErr)
	}

	// 3. Invalid TTL fails closed (exit 2) before touching disk.
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	for _, badTTL := range []string{"1m", "25h"} {
		out.Reset()
		errOut.Reset()
		if c := Run(ctx, []string{
			"authorize", "--workspace", repo, "--objective", "Bad TTL", "--ttl", badTTL, "--sessions-dir", sessDir,
		}, strings.NewReader("AUTHORIZE\n"), &out, &errOut); c != 2 {
			t.Fatalf("--ttl %s expected exit 2, got %d (err=%q)", badTTL, c, errOut.String())
		}
	}

	// 4. Wrong confirmation word ("authorize" lowercase) cancels and writes ZERO files!
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"authorize",
		"--workspace", repo,
		"--objective", "Refactor auth middleware",
		"--sessions-dir", sessDir,
	}, strings.NewReader("authorize\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("lowercase confirmation expected non-zero exit, got 0")
	}
	if _, statErr := os.Stat(sessDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cancelled authorize must not create sessions dir %s (statErr=%v)", sessDir, statErr)
	}

	// 5. Interactive TTY exact "AUTHORIZE" mints digest-verified ObjectiveGrantRecord + bootstraps INV-1-safe aud_obj_* container audit!
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"authorize",
		"--workspace", repo,
		"--objective", "Implement scoped feature changes",
		"--scope-paths", "app.go,pkg/**",
		"--select-opportunity", "opp_1,opp_2",
		"--allow-audit", "aud_existing_1",
		"--session-id", "sess_cli_1",
		"--ttl", "2h",
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader("AUTHORIZE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive authorize failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(errOut.String(), `Type "AUTHORIZE" to authorize scoped development for this objective:`) {
		t.Fatalf("expected interactive AUTHORIZE prompt on stderr under --json, got:\n%s", errOut.String())
	}
	var granted authorizeGrantJSON
	if err := json.Unmarshal(out.Bytes(), &granted); err != nil {
		t.Fatalf("decode authorize JSON: %v\nraw:\n%s", err, out.String())
	}
	if !strings.HasPrefix(granted.ObjectiveGrantID, "objg_") ||
		!strings.HasPrefix(granted.TaskAuditID, "aud_obj_") ||
		granted.IssuedBy != "operator_tty" ||
		granted.HostFormat != "tty" ||
		granted.WorkspacePath != canonWS ||
		granted.ExpiresAt == "" {
		t.Fatalf("unexpected authorize JSON output: %+v", granted)
	}

	// Verify on-disk grant digest & schema.
	leaseStore := session.NewExecutionLeaseStore(sessDir)
	loadedGrant, err := leaseStore.LoadObjectiveGrantArtifactFree(granted.ObjectiveGrantID)
	if err != nil {
		t.Fatalf("LoadObjectiveGrantArtifactFree: %v", err)
	}
	if !session.VerifyObjectiveGrantDigest(loadedGrant) {
		t.Fatalf("persisted grant failed digest verification")
	}
	if loadedGrant.DefaultAuditID != granted.TaskAuditID ||
		loadedGrant.IssuedBy != "operator_tty" ||
		loadedGrant.HostFormat != "tty" ||
		!slices.Equal(loadedGrant.AllowedScopePaths, []string{"app.go", "pkg/**"}) ||
		!slices.Equal(loadedGrant.SelectedOpportunityIDs, []string{"opp_1", "opp_2"}) ||
		!slices.Equal(loadedGrant.AllowedAuditIDs, []string{"aud_existing_1"}) ||
		loadedGrant.HostSessionID != "sess_cli_1" {
		t.Fatalf("persisted ObjectiveGrantRecord mismatch: %+v", loadedGrant)
	}

	// Verify bootstrapped container audit is INV-1 safe (VerdictFail, PassBinding == nil, HumanApproval == nil)!
	store := session.NewStoreLazy(sessDir)
	bootSess, err := store.LoadArtifactFree(granted.TaskAuditID)
	if err != nil {
		t.Fatalf("LoadArtifactFree(%s): %v", granted.TaskAuditID, err)
	}
	if bootSess.LatestVerdict != types.VerdictFail || bootSess.PassBinding != nil || bootSess.HumanApproval != nil {
		t.Fatalf("INV-1 VIOLATION: bootstrapped objective audit must be VerdictFail with nil PassBinding & HumanApproval, got %+v", bootSess)
	}

	// 6. --status lists active grant in both human-readable and JSON forms!
	isInteractiveTerminalHook = func(io.Reader) bool { return false }
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"authorize", "--workspace", repo, "--status", "--sessions-dir", sessDir}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("authorize --status human failed: code=%d err=%q", code, errOut.String())
	}
	for _, want := range []string{granted.ObjectiveGrantID, granted.TaskAuditID, "Implement scoped feature changes", "app.go, pkg/**"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("authorize --status output missing %q:\n%s", want, out.String())
		}
	}

	// 7. --revoke requires TTY; on TTY with exact "REVOKE" it revokes cleanly!
	out.Reset()
	errOut.Reset()
	if c := Run(ctx, []string{"authorize", "--workspace", repo, "--revoke", granted.ObjectiveGrantID, "--sessions-dir", sessDir}, strings.NewReader("REVOKE\n"), &out, &errOut); c != 1 || !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY revoke expected exit 1 TTY error, got code=%d err=%q", c, errOut.String())
	}

	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"authorize",
		"--workspace", repo,
		"--revoke", granted.ObjectiveGrantID,
		"--reason", "objective complete",
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader("REVOKE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive revoke failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	var revOut authorizeRevokeJSON
	if err := json.Unmarshal(out.Bytes(), &revOut); err != nil {
		t.Fatalf("decode revoke JSON: %v\nraw:\n%s", err, out.String())
	}
	if !revOut.Revoked || revOut.ObjectiveGrantID != granted.ObjectiveGrantID || revOut.RevokeReason != "objective complete" {
		t.Fatalf("unexpected revoke JSON: %+v", revOut)
	}

	// Confirm active grants list is now empty!
	activeAfter, err := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
	if err != nil || len(activeAfter) != 0 {
		t.Fatalf("expected 0 active grants after revoke, got len=%d err=%v", len(activeAfter), err)
	}
}

func TestPhase10CLIStatus11Fields5BadgesSubdirAndMCPParity_F010_F011(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")

	repo := initPhase10CLIGitRepo(t, "feat/status-cli")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	// 1. Observational zero-write check (F-010): running `crossverify status` from a nested subdir
	//    with a NON-EXISTENT sessionsDir MUST resolve the Git repo root and write ZERO directories/files!
	neverCreatedSess := filepath.Join(t.TempDir(), "never_created_sessions")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgYAML := fmt.Sprintf(`git_policy:
  mode: protected
  protected_branches:
    - main
    - master
autonomy:
  mode: collaborative
  allow_writes: false
  authorized_workspaces:
    - workspace_path: %q
      workspace_hash: %q
      allowed_scope_paths:
        - "app.go"
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/opus
  - alias: codex-gpt
    family: openai
    engine: magpie-api
    model: codex/gpt-5
`, canonWS, wsHash)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	nestedSubdir := filepath.Join(repo, "pkg", "sub")
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(nestedSubdir); err != nil {
		t.Fatalf("Chdir(nestedSubdir): %v", err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	var subOut, subErr bytes.Buffer
	code := Run(ctx, []string{"status", "--config", cfgPath, "--sessions-dir", neverCreatedSess, "--json"}, strings.NewReader(""), &subOut, &subErr)
	if code != 0 {
		t.Fatalf("status from nested subdir failed: code=%d out=%q err=%q", code, subOut.String(), subErr.String())
	}
	if _, statErr := os.Stat(neverCreatedSess); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("F-010 VIOLATION: crossverify status created sessions dir %s (statErr=%v)", neverCreatedSess, statErr)
	}
	var subStatus types.WorkspaceWorkflowStatus
	if err := json.Unmarshal(subOut.Bytes(), &subStatus); err != nil {
		t.Fatalf("decode nested subdir status JSON: %v\nraw:\n%s", err, subOut.String())
	}
	if subStatus.WorkspacePath != canonWS || subStatus.WorkspaceHash != wsHash {
		t.Fatalf("nested subdir status did not resolve Git repo root: got path=%q hash=%q, want path=%q hash=%q",
			subStatus.WorkspacePath, subStatus.WorkspaceHash, canonWS, wsHash)
	}

	// 2. Seed rich state (active grant, FRESH local review, issues, improvements, disagreements, tasks, single audit)
	//    and verify ALL 11 sections, 5 distinct badges, exact JSON parity with verify_project(action="workflow_status"),
	//    `project review`, `project workflow-status`, and `status --id <audit_id>`!
	sessDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package p10cli\n\n// modified\nfunc Hello() string { return \"v2\" }\n"), 0o600); err != nil {
		t.Fatalf("edit app.go: %v", err)
	}
	now := time.Now().UTC().Round(0)
	leaseStore := session.NewExecutionLeaseStore(sessDir)
	grant, err := leaseStore.SaveObjectiveGrant(&types.ObjectiveGrantRecord{
		WorkspaceHash:     wsHash,
		WorkspacePath:     canonWS,
		ObjectiveSummary:  "Polish status output and badges",
		AllowedScopePaths: []string{"app.go"},
		IssuedBy:          "operator_tty",
		HostFormat:        "tty",
		IssuedAt:          now,
		ExpiresAt:         now.Add(2 * time.Hour),
	})
	if err != nil {
		t.Fatalf("SaveObjectiveGrant: %v", err)
	}

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	liveSnap, err := orchestrator.CollectLocalReviewSnapshot(ctx, sb, nil, config.DefaultAutoReviewMaxDiffBytes)
	if err != nil {
		t.Fatalf("CollectLocalReviewSnapshot: %v", err)
	}
	arStore := session.NewAutoReviewStore(sessDir)
	tok, _, claimed, _, err := arStore.ClaimPendingReview(wsHash, canonWS, liveSnap.CanonicalSnapshotID, os.Getpid(), time.Minute, now)
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview: claimed=%v err=%v", claimed, err)
	}
	if _, _, err := arStore.CompleteClaim(wsHash, tok, &types.AutoReviewReport{
		WorkspaceHash:    wsHash,
		WorkspacePath:    canonWS,
		SnapshotID:       liveSnap.CanonicalSnapshotID,
		Status:           "completed",
		ReasoningStatus:  types.ReasoningStatusMultiModel,
		ModelsUsed:       []string{"claude-opus", "codex-gpt"},
		ProviderFamilies: []string{"anthropic", "openai"},
		ConfirmedIssues: []types.AutoReviewFinding{
			{ID: "AR-1", Severity: "HIGH", Title: "Missing guard", FilePath: "app.go", Line: 4, Grounded: true},
		},
		SuggestedImprovements: []types.AutoReviewFinding{
			{ID: "IMP-1", Category: "valuable_improvement", Title: "Add unit test", Description: "Cover Hello()"},
		},
		Disagreements: []types.AutoReviewDisagreement{
			{Topic: "Return format", Positions: map[string]string{"claude-opus": "struct", "codex-gpt": "string"}, PrimaryResolution: "Keep string"},
		},
		PrimarySynthesis: "One confirmed issue in app.go:4.",
		CreatedAt:        now,
	}, now); err != nil {
		t.Fatalf("CompleteClaim: %v", err)
	}
	if err := arStore.ReleaseClaim(wsHash, tok, false, now); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}

	// Seed a single audit session so we can verify `status --id <audit_id>` keeps single-audit behavior!
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const singleAuditID = "aud_p10_single_status"
	if err := store.Save(&persistence.Session{
		AuditID:       singleAuditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: canonWS,
		LatestVerdict: types.VerdictFail,
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "Single audit summary preserved",
		},
		UpdatedAt: now,
		Reviewers: map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	// 2a. Human-readable `crossverify status` from nested subdirectory displays ALL 11 sections & 5 distinct badges
	//     and hides internal blocker/confirmation plumbing when zero blockers exist!
	var humanOut, humanErr bytes.Buffer
	code = Run(ctx, []string{"status", "--config", cfgPath, "--sessions-dir", sessDir}, strings.NewReader(""), &humanOut, &humanErr)
	if code != 0 {
		t.Fatalf("status human failed: code=%d out=%q err=%q", code, humanOut.String(), humanErr.String())
	}
	gotHuman := humanOut.String()
	for _, want := range []string{
		"CrossVerify Workspace Status: " + canonWS,
		"Objective: Polish status output and badges",
		"Local Changes: branch=feat/status-cli",
		"Models & Host Capabilities:",
		"Local Review: freshness=FRESH | digest_verified=true",
		"Confirmed Issues (1):",
		"AR-1",
		"Suggested Improvements (1):",
		"IMP-1",
		"Disagreements (1):",
		"Return format",
		"Tests Executed (0):",
		"Repairs: total=0",
		"Verification Badges:",
		"1. Local Advisory Review:         FRESH_ISSUES_FOUND",
		"2. Write Authorization:           WORKSPACE_SCOPED_GRANT [scope=app.go]",
		"3. Pending Confirmations:         0 (none)",
		"4. Independent Task Verification: NONE",
		"5. Protected Git Delivery Auth:   NOT_REQUIRED_FEATURE_BRANCH",
		"Git Publication: branch=feat/status-cli",
	} {
		if !strings.Contains(gotHuman, want) {
			t.Fatalf("status human output missing %q:\n%s", want, gotHuman)
		}
	}
	if strings.Contains(gotHuman, "Awaiting confirmation:") || strings.Contains(gotHuman, "Blockers (") {
		t.Fatalf("status output should hide internal blocker/approval plumbing when zero blockers exist:\n%s", gotHuman)
	}
	if strings.Contains(gotHuman, grant.GrantID) {
		t.Fatalf("status human output should hide internal grant_id plumbing when zero blockers exist:\n%s", gotHuman)
	}

	// 2b. Exact JSON parity between CLI `crossverify status --json` (both repo root & nested subdir)
	//     and MCP `verify_project(action="workflow_status")` (F-011)!
	var rootJSONOut, rootJSONErr bytes.Buffer
	code = Run(ctx, []string{"status", "--workspace", repo, "--config", cfgPath, "--sessions-dir", sessDir, "--json"}, strings.NewReader(""), &rootJSONOut, &rootJSONErr)
	if code != 0 {
		t.Fatalf("status --workspace repo --json failed: code=%d err=%q", code, rootJSONErr.String())
	}
	var subdirJSONOut, subdirJSONErr bytes.Buffer
	code = Run(ctx, []string{"status", "--config", cfgPath, "--sessions-dir", sessDir, "--json"}, strings.NewReader(""), &subdirJSONOut, &subdirJSONErr)
	if code != 0 {
		t.Fatalf("status subdir --json failed: code=%d err=%q", code, subdirJSONErr.String())
	}
	var projWSOut, projWSErr bytes.Buffer
	code = Run(ctx, []string{"project", "workflow-status", "--workspace", repo, "--config", cfgPath, "--sessions-dir", sessDir, "--json"}, strings.NewReader(""), &projWSOut, &projWSErr)
	if code != 0 {
		t.Fatalf("project workflow-status --json failed: code=%d err=%q", code, projWSErr.String())
	}

	var cliRootWS, cliSubWS types.WorkspaceWorkflowStatus
	var projResp transport.ProjectResponse
	if err := json.Unmarshal(rootJSONOut.Bytes(), &cliRootWS); err != nil {
		t.Fatalf("unmarshal root status JSON: %v", err)
	}
	if err := json.Unmarshal(subdirJSONOut.Bytes(), &cliSubWS); err != nil {
		t.Fatalf("unmarshal subdir status JSON: %v", err)
	}
	if err := json.Unmarshal(projWSOut.Bytes(), &projResp); err != nil {
		t.Fatalf("unmarshal project workflow-status JSON: %v", err)
	}
	if projResp.WorkflowStatus == nil {
		t.Fatalf("project workflow-status missing WorkflowStatus")
	}

	mcpStatus := *projResp.WorkflowStatus
	cliRootWS.GeneratedAt = time.Time{}
	cliSubWS.GeneratedAt = time.Time{}
	mcpStatus.GeneratedAt = time.Time{}
	if !reflect.DeepEqual(cliRootWS, mcpStatus) {
		t.Fatalf("F-011 parity mismatch between CLI status (root) and project workflow_status:\ncli: %+v\nmcp: %+v", cliRootWS, mcpStatus)
	}
	if !reflect.DeepEqual(cliSubWS, mcpStatus) {
		t.Fatalf("F-011 parity mismatch between CLI status (subdir) and project workflow_status:\ncli: %+v\nmcp: %+v", cliSubWS, mcpStatus)
	}

	// 2c. `crossverify project review` works observationally in both human and JSON forms!
	var revOut, revErr bytes.Buffer
	code = Run(ctx, []string{"project", "review", "--config", cfgPath, "--sessions-dir", sessDir}, strings.NewReader(""), &revOut, &revErr)
	if code != 0 {
		t.Fatalf("project review failed: code=%d out=%q err=%q", code, revOut.String(), revErr.String())
	}
	if !strings.Contains(revOut.String(), "Local Review: freshness=FRESH") || !strings.Contains(revOut.String(), "AR-1") {
		t.Fatalf("project review output missing expected details:\n%s", revOut.String())
	}

	// 2d. `crossverify status --id <audit_id>` preserves 100% existing single-audit behavior!
	var idOut, idErr bytes.Buffer
	code = Run(ctx, []string{"status", "--id", singleAuditID, "--config", cfgPath, "--sessions-dir", sessDir}, strings.NewReader(""), &idOut, &idErr)
	if code != 0 {
		t.Fatalf("status --id failed: code=%d err=%q", code, idErr.String())
	}
	if !strings.Contains(idOut.String(), "Audit ID: "+singleAuditID) || !strings.Contains(idOut.String(), "Single audit summary preserved") {
		t.Fatalf("status --id did not preserve single-audit output:\n%s", idOut.String())
	}
}

func TestPhase10CLIDoctorDisplaysNewSectionsAnd4WayApprovalGuide(t *testing.T) {
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{map[string]any{"id": "claude/claude-opus-4-6"}},
		})
	}))
	defer mock.Close()

	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")

	base := t.TempDir()
	ws := filepath.Join(base, "myrepo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	opHome := filepath.Join(base, "op-home")
	opPath := setIsolatedOperatorHome(t, opHome)
	if err := os.MkdirAll(filepath.Dir(opPath), 0o700); err != nil {
		t.Fatalf("mkdir op dir: %v", err)
	}
	cfgYAML := fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
git_policy:
  mode: legacy
  auto_commit_feature_branches: true
  auto_push_feature_branches: false
  allowed_remote_names:
    - origin
  allowed_branch_patterns:
    - "feat/*"
autonomy:
  mode: collaborative
  allow_writes: false
  authorized_workspaces:
    - workspace_path: %q
      workspace_hash: %q
      allowed_scope_paths:
        - "internal/**"
auto_review:
  enabled: true
  debounce_seconds: 12
  max_budget_usd_per_review: 0.20
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
`, mock.URL, canonWS, wsHash)
	if err := os.WriteFile(opPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write op config: %v", err)
	}
	t.Setenv("CROSSVERIFY_CONFIG", opPath)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(base, "sessions"))

	var out, errOut bytes.Buffer
	code := Run(context.Background(), []string{"doctor"}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("doctor failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	got := out.String()
	for _, want := range []string{
		"Auto-review:   enabled=true, debounce=12s",
		"Authorized workspaces: 1 (" + canonWS + " [scope=internal/**])",
		"Git publication: auto_commit_feature_branches=true, auto_push_feature_branches=false, allowed_remotes=[origin], allowed_branches=[feat/*]",
		"Migration hint: effective git_policy.mode is legacy",
		"Host capabilities:",
		"Antigravity",
		"Claude Code",
		"Codex",
		"Approval & confirmation guide:",
		"1. crossverify approve:",
		"2. crossverify tasks approve:",
		"3. crossverify tasks confirm:",
		"4. GitHub / remote PR review:",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("doctor output missing %q:\n%s", want, got)
		}
	}
}

func TestPhase10CLI4WayApproveAndConfirmClarityHeaders(t *testing.T) {
	ctx := context.Background()

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	// 1. `crossverify approve` header + scope clarity (while preserving CrossVerify Human Sign-Off).
	repo := initPhase10CLIGitRepo(t, "main")
	sessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_p10_approve_header"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictEscalate,
		UpdatedAt:     time.Now().UTC(),
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}
	var out, errOut bytes.Buffer
	_ = Run(ctx, []string{"approve", "--id", auditID, "--reason", "check header"}, strings.NewReader("NO\n"), &out, &errOut)
	for _, want := range []string{
		"CrossVerify Protected Git Delivery Sign-Off",
		"CrossVerify Human Sign-Off",
		"NOT needed for local multi-model review",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("approve preview missing %q:\n%s", want, out.String())
		}
	}

	// 2. `crossverify tasks approve` header + Why Required explanation.
	_, tSessDir, tCfgPath, tAuditID, task := setupPhase4CLITaskFixture(t, "", []string{"app.go"})
	out.Reset()
	errOut.Reset()
	_ = Run(ctx, []string{
		"tasks", "approve",
		"--audit", tAuditID,
		"--task", task.ID,
		"--reason", "check header",
		"--config", tCfgPath,
		"--sessions-dir", tSessDir,
	}, strings.NewReader("NO\n"), &out, &errOut)
	for _, want := range []string{
		"CrossVerify Exceptional Task Authorization",
		"Why Required:",
		"user_authorized_request",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("tasks approve preview missing %q:\n%s", want, out.String())
		}
	}

	// 3. `crossverify tasks confirm` header + Consequential Reasons line.
	autonomyYAML := "autonomy:\n  mode: autonomous\n  allow_writes: true\n  require_confirmation_for:\n    - destructive_ops\n"
	_, cSessDir, cCfgPath, cAuditID, cTask := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go", "other.go"})
	_, svc, _, err := buildTasksService(cCfgPath, true, cSessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          cAuditID,
		TaskID:           cTask.ID,
		ExpectedRevision: cTask.Revision,
		Edits:            []types.FileEditOp{{Path: "other.go", Action: "delete"}},
	})
	if err != nil || execResp.ActiveExecution == nil {
		t.Fatalf("trigger destructive confirm: resp=%+v err=%v", execResp, err)
	}
	out.Reset()
	errOut.Reset()
	_ = Run(ctx, []string{
		"tasks", "confirm",
		"--audit", cAuditID,
		"--task", cTask.ID,
		"--attempt", execResp.ActiveExecution.AttemptID,
		"--patch-sha", execResp.ActiveExecution.StagedPatchSHA256,
		"--reason", "check confirm header",
		"--config", cCfgPath,
		"--sessions-dir", cSessDir,
	}, strings.NewReader("NO\n"), &out, &errOut)
	for _, want := range []string{
		"CrossVerify Consequential Patch Confirmation",
		"Consequential Reasons:",
		"destructive_operations",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("tasks confirm preview missing %q:\n%s", want, out.String())
		}
	}
}

func TestPhase10WorkflowStatusMCPStdioAndCLICrossVerifyHostFamilyParity_Batch3_F004(t *testing.T) {
	ctx := context.Background()
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", "")
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	repo := initPhase10CLIGitRepo(t, "feat/f004-parity")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgYAML := fmt.Sprintf(`git_policy:
  mode: protected
  protected_branches:
    - main
    - master
autonomy:
  mode: collaborative
  allow_writes: false
  authorized_workspaces:
    - workspace_path: %q
      workspace_hash: %q
      allowed_scope_paths:
        - "app.go"
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: claude/claude-opus-4-6
  - alias: codex-gpt
    family: openai
    engine: magpie-api
    model: codex/gpt-5.4
`, canonWS, wsHash)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)

	runMCPAndCLI := func(wantHostFamily string, wantModels []string) {
		t.Helper()
		mcpInput := strings.Join([]string{
			`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"claude-code","version":"1.0.0"}}}`,
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			fmt.Sprintf(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"verify_project","arguments":{"action":"workflow_status","workspace_path":%q}}}`, repo),
			`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"verify_models","arguments":{}}}`,
		}, "\n") + "\n"

		var mcpOut, mcpErr bytes.Buffer
		if code := Run(ctx, []string{"mcp"}, strings.NewReader(mcpInput), &mcpOut, &mcpErr); code != 0 {
			t.Fatalf("crossverify mcp failed: code=%d stdout=%q stderr=%q", code, mcpOut.String(), mcpErr.String())
		}
		lines := strings.Split(strings.TrimSpace(mcpOut.String()), "\n")
		if len(lines) != 3 {
			t.Fatalf("expected 3 JSON-RPC responses (initialize, verify_project, verify_models), got %d:\n%s", len(lines), mcpOut.String())
		}

		byID := make(map[int]string, len(lines))
		for _, line := range lines {
			var resp struct {
				ID     float64 `json:"id"`
				Error  any     `json:"error"`
				Result struct {
					IsError bool `json:"isError"`
					Content []struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"result"`
			}
			if err := json.Unmarshal([]byte(line), &resp); err != nil {
				t.Fatalf("unmarshal MCP response %q: %v", line, err)
			}
			if resp.Error != nil || resp.Result.IsError {
				t.Fatalf("MCP tool call error: %s", line)
			}
			if len(resp.Result.Content) > 0 {
				byID[int(resp.ID)] = resp.Result.Content[0].Text
			}
		}

		var mcpProj map[string]any
		if err := json.Unmarshal([]byte(byID[2]), &mcpProj); err != nil {
			t.Fatalf("unmarshal MCP verify_project response: %v (raw=%q)", err, byID[2])
		}
		mcpWSMap, ok := mcpProj["workflow_status"].(map[string]any)
		if !ok {
			t.Fatalf("MCP response missing workflow_status map: %+v", mcpProj)
		}

		// Verify verify_models over the SAME MCP session STILL infers clientInfo.name="claude-code" -> "anthropic"!
		var mcpModels map[string]any
		if err := json.Unmarshal([]byte(byID[3]), &mcpModels); err != nil {
			t.Fatalf("unmarshal MCP verify_models response: %v (raw=%q)", err, byID[3])
		}
		if gotFam, _ := mcpModels["host_family"].(string); gotFam != "anthropic" {
			t.Fatalf("verify_models must keep clientInfo.name inference (want anthropic, got %q) when CROSSVERIFY_HOST_FAMILY=%q",
				gotFam, os.Getenv("CROSSVERIFY_HOST_FAMILY"))
		}

		var cliOut, cliErr bytes.Buffer
		if code := Run(ctx, []string{"status", "--workspace", repo, "--config", cfgPath, "--sessions-dir", sessDir, "--json"}, strings.NewReader(""), &cliOut, &cliErr); code != 0 {
			t.Fatalf("CLI status --json failed: code=%d out=%q err=%q", code, cliOut.String(), cliErr.String())
		}
		var cliWSMap map[string]any
		if err := json.Unmarshal(cliOut.Bytes(), &cliWSMap); err != nil {
			t.Fatalf("unmarshal CLI status JSON: %v", err)
		}

		// Verify all 11 sections are present, normalize only generated_at, and assert exact JSON parity!
		for _, field := range []string{
			"current_objective",
			"local_changes",
			"participating_models",
			"local_review",
			"confirmed_issues",
			"suggested_improvements",
			"disagreements",
			"tests_executed",
			"repairs_completed",
			"verification_status",
			"git_publication",
		} {
			if _, ok := cliWSMap[field]; !ok {
				t.Fatalf("CLI status missing section %q", field)
			}
			if _, ok := mcpWSMap[field]; !ok {
				t.Fatalf("MCP workflow_status missing section %q", field)
			}
		}

		cliWSMap["generated_at"] = ""
		mcpWSMap["generated_at"] = ""
		if !reflect.DeepEqual(cliWSMap, mcpWSMap) {
			t.Fatalf("F-004 CLI vs MCP workflow_status parity mismatch:\nCLI: %#v\nMCP: %#v", cliWSMap, mcpWSMap)
		}

		pm, _ := cliWSMap["participating_models"].(map[string]any)
		gotHF, _ := pm["host_family"].(string)
		if gotHF != wantHostFamily {
			t.Fatalf("participating_models.host_family = %q, want %q (pm=%+v)", gotHF, wantHostFamily, pm)
		}
		rawExt, _ := pm["configured_external_models"].([]any)
		gotModels := make([]string, 0, len(rawExt))
		for _, item := range rawExt {
			if s, ok := item.(string); ok {
				gotModels = append(gotModels, s)
			}
		}
		if !slices.Equal(gotModels, wantModels) {
			t.Fatalf("participating_models.configured_external_models = %v, want %v", gotModels, wantModels)
		}
	}

	// 1. Unset CROSSVERIFY_HOST_FAMILY: MCP clientInfo.name="claude-code" must NOT filter anthropic reviewer in workflow_status.
	runMCPAndCLI("", []string{"claude-opus", "codex-gpt"})

	// 2. Explicit CROSSVERIFY_HOST_FAMILY=anthropic: BOTH CLI and MCP filter anthropic reviewer identically.
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "anthropic")
	runMCPAndCLI("anthropic", []string{"codex-gpt"})
}
