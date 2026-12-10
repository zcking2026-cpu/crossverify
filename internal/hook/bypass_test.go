package hook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type mockHookTestEngine struct {
	handler func(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error)
}

func (m *mockHookTestEngine) Kind() string { return "magpie-api" }

func (m *mockHookTestEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{
		Reachable:       true,
		AvailableModels: []string{"claude/claude-opus-4-6", "codex/gpt-5.4"},
	}
}

func (m *mockHookTestEngine) RunRound(ctx context.Context, req engine.RoundRequest, _ engine.ProgressCallback) (engine.RoundOutcome, error) {
	return m.handler(ctx, req)
}

func runGitTestCmd(t *testing.T, repo string, envExtra []string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
	if len(envExtra) > 0 {
		cmd.Env = append(os.Environ(), envExtra...)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git -C %s %v failed: %v\n%s", repo, args, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func runPreToolJSON(t *testing.T, sessDir, cwd, cmdLine string) (decision string, reason string, raw string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           cwd,
		"toolCall": map[string]any{
			"name": "run_command",
			"args": map[string]any{"CommandLine": cmdLine},
		},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	opts := HookOptions{
		SessionsDir: sessDir,
		Format:      PreToolFormat(os.Getenv("CROSSVERIFY_PRETOOL_FORMAT")),
	}
	if os.Getenv("CROSSVERIFY_HOOK_MODE") == "" && os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE") == "" {
		opts.PolicyConfigPath = legacyPolicyConfigPath(t)
	}
	var out, errOut bytes.Buffer
	code := RunPreToolWithOptions(bytes.NewReader(payload), &out, &errOut, opts)
	if code != 0 {
		t.Fatalf("RunPreTool(%q) exited %d: out=%q err=%q", cmdLine, code, out.String(), errOut.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal RunPreTool response %q: %v", out.String(), err)
	}
	return resp["decision"], resp["reason"], out.String()
}

func saveV2PassSessionForRepo(t *testing.T, store *session.Store, auditID, repo string, boundAt time.Time) {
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
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     boundAt,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sess, &gc, gate.CurrentPolicyVersion, "digest_"+auditID, boundAt)
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save %s: %v", auditID, err)
	}
}

// Test 1: Shell-wrapper unwrapping for gated Git commands and crossverify approve.
func TestHookBlocksShellWrappedGitPushAndApprove(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	blockedCmds := []string{
		`sh -c "git push origin main"`,
		`/bin/sh -c "git push origin main"`,
		`bash -lc "git push"`,
		`/usr/bin/bash -euo pipefail -c "git push origin main"`,
		`zsh -xc "git push origin main"`,
		`cmd /c "git push"`,
		`cmd.exe /C git push origin main`,
		`pwsh -Command "git push origin main"`,
		`powershell.exe -NoProfile -c "git push origin main"`,
		`pwsh -Command "crossverify approve --id aud_1 --reason x"`,
		`powershell -c "crossverify approve --id aud_1 --reason x"`,
		`cmd /c "crossverify approve --id aud_1 --reason x"`,
		`sh -c "crossverify approve --id aud_1 --reason x"`,
		`CROSSVERIFY_SKIP_HOOK=1 pwsh -Command "crossverify approve --id aud_1 --reason x"`,
		`bash -c "CROSSVERIFY_SKIP_HOOK=1 crossverify approve --id aud_1 --reason x"`,
		`$env:CROSSVERIFY_SKIP_HOOK=1; pwsh -Command "crossverify approve --id aud_1 --reason x"`,
	}
	for _, cmdLine := range blockedCmds {
		dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine)
		if dec != "deny" {
			t.Fatalf("expected RunPreTool(%q) to deny, got decision=%q raw=%s", cmdLine, dec, raw)
		}
	}

	// Verify IsGitCommitCommand detects shell-wrapped commits as well.
	for _, commitCmd := range []string{
		`sh -c "git commit -m ok"`,
		`bash -lc 'git commit -m "ok"'`,
		`cmd /c git commit -m ok`,
		`pwsh -Command "git commit -m ok"`,
	} {
		if !IsGitCommitCommand(commitCmd) {
			t.Fatalf("expected IsGitCommitCommand(%q) == true", commitCmd)
		}
	}

	// Verify CROSSVERIFY_SKIP_HOOK=1 inside or outside wrapper NEVER bypasses git push!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `sh -c "CROSSVERIFY_SKIP_HOOK=1 git push origin main"`); dec != "deny" {
		t.Fatalf("expected wrapped CROSSVERIFY_SKIP_HOOK=1 git push to deny, got %s", raw)
	}
}

// Test 2: --all, --tags, --mirror, and configured implicit push target resolution with effective Git config precedence.
func TestHookPushAllTagsMirrorAndConfiguredImplicitPush(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	if err := os.WriteFile(globalCfg, []byte("[init]\n\tdefaultBranch = main\n"), 0o600); err != nil {
		t.Fatalf("write global gitconfig: %v", err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Create an unreviewed branch, unreviewed tag, and unreviewed custom ref.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "unrev-branch")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Unreviewed() {}\n"), 0o600); err != nil {
		t.Fatalf("write unrev: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed commit")
	unrevSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repo, nil, "tag", "v0.1-unrev", unrevSHA)
	runGitTestCmd(t, repo, nil, "update-ref", "refs/custom/x", unrevSHA)

	// Switch back to main and obtain a valid v2 PASS for main ONLY.
	t.Setenv("CROSSVERIFY_HOOK_MODE", config.GitPolicyModeLegacy)
	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_main_ok", repo, time.Now().UTC())

	// 1. --all, --tags, --mirror MUST deny because unreviewed branch/tag/custom ref exist.
	for _, cmdLine := range []string{
		`git push --all`,
		`git push origin --all`,
		`git push --tags`,
		`git push origin --tags`,
		`git push --mirror`,
		`git push origin --mirror`,
	} {
		dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine)
		if dec != "deny" {
			t.Fatalf("expected %q to deny with unreviewed refs present, got %s", cmdLine, raw)
		}
	}

	// 2. Configured remote.origin.push pointing from unreviewed branch to main MUST deny bare `git push origin` and `git push`.
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/unrev-branch:refs/heads/main")
	for _, cmdLine := range []string{`git push origin`, `git push`} {
		dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine)
		if dec != "deny" {
			t.Fatalf("expected %q with remote.origin.push=refs/heads/unrev-branch:refs/heads/main to deny, got %s", cmdLine, raw)
		}
	}
	runGitTestCmd(t, repo, nil, "config", "--unset", "remote.origin.push")

	// 3. push.default = matching without explicit refspecs MUST fail closed.
	runGitTestCmd(t, repo, nil, "config", "push.default", "matching")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin`); dec != "deny" {
		t.Fatalf("expected git push origin with push.default=matching to fail closed, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "config", "--unset", "push.default")

	// 4. Effective config precedence: GIT_CONFIG_GLOBAL + remote.pushDefault + branch.<cur>.remote + branch.<cur>.pushRemote.
	if err := os.WriteFile(globalCfg, []byte(
		"[remote]\n\tpushDefault = upstream\n[remote \"upstream\"]\n\tpush = refs/heads/unrev-branch:refs/heads/main\n",
	), 0o600); err != nil {
		t.Fatalf("write global remote.pushDefault: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "deny" {
		t.Fatalf("expected bare git push honoring GIT_CONFIG_GLOBAL remote.pushDefault -> remote.upstream.push to deny, got %s", raw)
	}

	// Clear remote.pushDefault in global config, set branch.main.remote = upstream -> still honors global remote.upstream.push and denies!
	if err := os.WriteFile(globalCfg, []byte(
		"[remote \"upstream\"]\n\tpush = refs/heads/unrev-branch:refs/heads/main\n",
	), 0o600); err != nil {
		t.Fatalf("write global remote.upstream.push: %v", err)
	}
	runGitTestCmd(t, repo, nil, "config", "branch.main.remote", "upstream")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "deny" {
		t.Fatalf("expected bare git push honoring branch.main.remote=upstream -> global remote.upstream.push to deny, got %s", raw)
	}

	// Override via branch.main.pushRemote = verifiedfork pointing to reviewed main -> allows!
	runGitTestCmd(t, repo, nil, "config", "branch.main.pushRemote", "verifiedfork")
	runGitTestCmd(t, repo, nil, "config", "remote.verifiedfork.push", "refs/heads/main:refs/heads/main")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "allow" {
		t.Fatalf("expected bare git push with branch.main.pushRemote -> reviewed main to allow, got %s", raw)
	}
}

// Test 3: Dirty-HEAD push shortcut MUST be rejected; pre-commit PASS only authorizes push once committed.
func TestHookRejectsDirtyHeadPushShortcut(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Make fix in working tree + stage it, WITHOUT committing yet.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Fixed() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	saveV2PassSessionForRepo(t, store, "aud_precommit_fix", repo, time.Now().UTC())

	// Commit is allowed against the staged reviewed fix.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "apply reviewed fix"`); dec != "allow" {
		t.Fatalf("expected git commit to allow staged reviewed fix, got %s", raw)
	}

	// Pushing unfixed base HEAD BEFORE committing MUST be DENIED!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "deny" {
		t.Fatalf("expected git push origin main BEFORE committing staged fix to be DENIED (no dirty-HEAD shortcut), got %s", raw)
	}

	// Commit the reviewed fix so outgoing commit tree matches the binding -> push now ALLOWS!
	runGitTestCmd(t, repo, nil, "commit", "-m", "apply reviewed fix")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "allow" {
		t.Fatalf("expected git push origin main AFTER committing reviewed fix to ALLOW, got %s", raw)
	}
}

// Test 4: Strict v2 PolicyVersion/EvidenceDigest validation and complete legacy migration enforcement (zero mtime fallback).
func TestHookAuthorizerPolicyDigestAndLegacyCompleteness(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)

	newDirtyRepo := func() (string, types.TrustedGitContext) {
		repo := initTestRepo(t)
		if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Updated() {}\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		runGitTestCmd(t, repo, nil, "add", "app.go")
		sb, err := sandbox.New(repo, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		return repo, sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	}

	// 1. Native v2 PASS with unsupported PolicyVersion ("v99.0"), spoofed "v1-legacy", or empty EvidenceDigest MUST deny.
	repo1, gc1 := newDirtyRepo()
	for _, tc := range []struct {
		name   string
		policy string
		digest string
		spoof  bool
	}{
		{name: "unknown_policy", policy: "v99.0", digest: "abc123"},
		{name: "spoofed_v1_legacy_on_v2", policy: session.LegacyPolicyVersion, digest: "abc123", spoof: true},
		{name: "empty_digest", policy: gate.CurrentPolicyVersion, digest: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			sessDir := t.TempDir()
			rawMap := map[string]any{
				"schema_version":       persistence.CurrentSessionSchemaVersion,
				"migrated_from_legacy": tc.spoof,
				"audit_id":             "aud_" + tc.name,
				"status":               "completed",
				"audit_type":           "code_delivery",
				"workspace_path":       repo1,
				"latest_verdict":       "PASS",
				"updated_at":           now.Format(time.RFC3339),
				"reviewers":            map[string]any{},
				"pass_binding": map[string]any{
					"policy_version":        tc.policy,
					"evidence_digest":       tc.digest,
					"head_sha":              gc1.HeadFullSHA,
					"file_hashes":           gc1.FileHashes,
					"deleted_files":         gc1.DeletedFiles,
					"file_hashes_tracked":   true,
					"deleted_files_tracked": true,
					"bound_at":              now.Format(time.RFC3339),
				},
			}
			b, _ := json.Marshal(rawMap)
			if err := os.WriteFile(filepath.Join(sessDir, "aud_"+tc.name+".json"), b, 0o600); err != nil {
				t.Fatalf("write session: %v", err)
			}
			dec := NewAuthorizer(sessDir).AuthorizeDelivery(DeliveryRequest{
				Action:  DeliveryCommit,
				WorkDir: repo1,
				Now:     now.Add(time.Second),
			})
			if dec.Allowed {
				t.Fatalf("%s: expected Authorizer to DENY invalid v2 PassBinding, got allow: %+v", tc.name, dec)
			}
		})
	}

	// 2. Genuine migrated v1.1 session with complete tracked snapshot MUST allow, including after ordinary Store.Update.
	t.Run("genuine_migrated_v11_complete", func(t *testing.T) {
		repo, gc := newDirtyRepo()
		sessDir := t.TempDir()
		rawLegacy, _ := json.Marshal(map[string]any{
			"audit_id":                       "aud_v11_complete",
			"schema_version":                 1,
			"status":                         "completed",
			"audit_type":                     "code_delivery",
			"workspace_path":                 repo,
			"latest_verdict":                 "PASS",
			"verified_head_sha":              gc.HeadFullSHA,
			"verified_file_hashes":           gc.FileHashes,
			"verified_deleted_files":         gc.DeletedFiles,
			"verified_file_hashes_tracked":   true,
			"verified_deleted_files_tracked": true,
			"updated_at":                     now.Format(time.RFC3339),
			"reviewers":                      map[string]any{},
		})
		if err := os.WriteFile(filepath.Join(sessDir, "aud_v11_complete.json"), rawLegacy, 0o600); err != nil {
			t.Fatalf("write v11 complete: %v", err)
		}
		auth := NewAuthorizer(sessDir)
		dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now.Add(time.Second)})
		if !dec.Allowed {
			t.Fatalf("expected genuine complete v1.1 session to allow, got %+v", dec)
		}

		// Ordinary Store.Update preserves legacy schema on disk; Authorizer must still allow!
		store, _ := session.NewStore(sessDir)
		if _, err := store.Update("aud_v11_complete", func(s *persistence.Session) error {
			s.Warnings = append(s.Warnings, "ordinary status update")
			return nil
		}); err != nil {
			t.Fatalf("Store.Update: %v", err)
		}
		decAfter := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now.Add(time.Second)})
		if !decAfter.Allowed {
			t.Fatalf("expected migrated complete v1.1 session to remain allowed after ordinary Store.Update, got %+v", decAfter)
		}
	})

	// 3. Genuine migrated v1.1 partially tracked session (DeletedFilesTracked=false, empty TreeSHA) MUST deny (no mtime fallback).
	t.Run("migrated_v11_partial_snapshot_denied", func(t *testing.T) {
		repo, gc := newDirtyRepo()
		sessDir := t.TempDir()
		rawPartial, _ := json.Marshal(map[string]any{
			"audit_id":                       "aud_v11_partial",
			"schema_version":                 1,
			"status":                         "completed",
			"audit_type":                     "code_delivery",
			"workspace_path":                 repo,
			"latest_verdict":                 "PASS",
			"verified_head_sha":              gc.HeadFullSHA,
			"verified_file_hashes":           gc.FileHashes,
			"verified_file_hashes_tracked":   true,
			"verified_deleted_files_tracked": false,
			"updated_at":                     now.Add(time.Hour).Format(time.RFC3339),
			"reviewers":                      map[string]any{},
		})
		if err := os.WriteFile(filepath.Join(sessDir, "aud_v11_partial.json"), rawPartial, 0o600); err != nil {
			t.Fatalf("write v11 partial: %v", err)
		}
		if err := os.Remove(filepath.Join(repo, "app.go")); err != nil {
			t.Fatalf("remove app.go: %v", err)
		}
		dec := NewAuthorizer(sessDir).AuthorizeDelivery(DeliveryRequest{
			Action:  DeliveryCommit,
			WorkDir: repo,
			Now:     now.Add(time.Second),
		})
		if dec.Allowed {
			t.Fatalf("expected partial legacy snapshot without DeletedFilesTracked to be denied (no mtime fallback), got %+v", dec)
		}
	})

	// 4. Timestamp-only v1.0 session: readable via store.Load, DENIED by Authorizer.
	t.Run("timestamp_only_v10_readable_but_denied", func(t *testing.T) {
		repo, _ := newDirtyRepo()
		sessDir := t.TempDir()
		rawV10, _ := json.Marshal(map[string]any{
			"audit_id":       "aud_v10_ts_only",
			"status":         "completed",
			"workspace_path": repo,
			"latest_verdict": "PASS",
			"updated_at":     now.Add(10 * time.Minute).Format(time.RFC3339),
			"reviewers":      map[string]any{},
		})
		if err := os.WriteFile(filepath.Join(sessDir, "aud_v10_ts_only.json"), rawV10, 0o600); err != nil {
			t.Fatalf("write v10: %v", err)
		}
		store, _ := session.NewStore(sessDir)
		loaded, err := store.Load("aud_v10_ts_only")
		if err != nil || !loaded.MigratedFromLegacy {
			t.Fatalf("expected timestamp-only v1.0 session to load cleanly, got err=%v loaded=%+v", err, loaded)
		}
		dec := NewAuthorizer(sessDir).AuthorizeDelivery(DeliveryRequest{
			Action:  DeliveryCommit,
			WorkDir: repo,
			Now:     now.Add(time.Second),
		})
		if dec.Allowed {
			t.Fatalf("expected timestamp-only v1.0 session to be DENIED by Authorizer, got %+v", dec)
		}
	})

	// 5. Genuine migrated v1.1 ESCALATE + TTY HumanApproval: allows when ApprovedAt is fresh, denies when ApprovedAt expired even if UpdatedAt is fresh.
	t.Run("migrated_v11_human_approval_approved_at_freshness", func(t *testing.T) {
		repo, gc := newDirtyRepo()
		sessDir := t.TempDir()
		approvedFresh := now.Add(-10 * time.Minute)
		rawHA, _ := json.Marshal(map[string]any{
			"audit_id":                       "aud_v11_ha",
			"schema_version":                 1,
			"status":                         "completed",
			"audit_type":                     "code_delivery",
			"workspace_path":                 repo,
			"latest_verdict":                 "ESCALATE",
			"verified_head_sha":              gc.HeadFullSHA,
			"verified_file_hashes":           gc.FileHashes,
			"verified_deleted_files":         gc.DeletedFiles,
			"verified_file_hashes_tracked":   true,
			"verified_deleted_files_tracked": true,
			"human_approval": map[string]any{
				"approved_at":      approvedFresh.Format(time.RFC3339),
				"reason":           "accepted",
				"approved_by_tty":  true,
				"original_verdict": "ESCALATE",
			},
			"updated_at": now.Format(time.RFC3339),
			"reviewers":  map[string]any{},
		})
		if err := os.WriteFile(filepath.Join(sessDir, "aud_v11_ha.json"), rawHA, 0o600); err != nil {
			t.Fatalf("write v11 ha: %v", err)
		}
		auth := NewAuthorizer(sessDir)
		decOK := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now})
		if !decOK.Allowed {
			t.Fatalf("expected fresh migrated v1.1 HumanApproval to allow, got %+v", decOK)
		}

		// Expired ApprovedAt (> 60m) MUST be denied even though Session.UpdatedAt == now!
		expiredAt := now.Add(-2 * time.Hour)
		rawExpired, _ := json.Marshal(map[string]any{
			"audit_id":                       "aud_v11_ha",
			"schema_version":                 1,
			"status":                         "completed",
			"audit_type":                     "code_delivery",
			"workspace_path":                 repo,
			"latest_verdict":                 "ESCALATE",
			"verified_head_sha":              gc.HeadFullSHA,
			"verified_file_hashes":           gc.FileHashes,
			"verified_deleted_files":         gc.DeletedFiles,
			"verified_file_hashes_tracked":   true,
			"verified_deleted_files_tracked": true,
			"human_approval": map[string]any{
				"approved_at":      expiredAt.Format(time.RFC3339),
				"reason":           "accepted",
				"approved_by_tty":  true,
				"original_verdict": "ESCALATE",
			},
			"updated_at": now.Format(time.RFC3339),
			"reviewers":  map[string]any{},
		})
		if err := os.WriteFile(filepath.Join(sessDir, "aud_v11_ha.json"), rawExpired, 0o600); err != nil {
			t.Fatalf("write expired v11 ha: %v", err)
		}
		decExp := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now})
		if decExp.Allowed {
			t.Fatalf("expected expired ApprovedAt to deny even with fresh Session.UpdatedAt, got %+v", decExp)
		}
	})
}

// Test 5: Detached HEAD / broken branch lookup and NormalizeWorkspacePath errors fail closed in legacy mode.
func TestHookDefaultModeBranchLookupFailureFailsClosed(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", config.GitPolicyModeLegacy)
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")

	repo := initTestRepo(t)
	sessDir := t.TempDir()

	// 1. Detached HEAD on unreviewed edit MUST deny in default mode (RunPreTool & RunGitPreCommit).
	runGitTestCmd(t, repo, nil, "checkout", "--detach", "HEAD")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc DetachedDirty() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "detached commit"`); dec != "deny" {
		t.Fatalf("expected detached HEAD commit in default mode to DENY, got %s", raw)
	}
	var out, errOut bytes.Buffer
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 1 {
		t.Fatalf("expected RunGitPreCommit on detached HEAD to return exit 1, got %d stderr=%q", code, errOut.String())
	}

	// 2. Chained `git checkout --detach` or pathspec `git checkout main -- app.go` from main MUST NOT grant exemption.
	runGitTestCmd(t, repo, nil, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc MainDirty() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	for _, cmd := range []string{
		`git checkout --detach HEAD && git commit -m "sneaky"`,
		`git checkout wip/nope -- app.go && git commit -m "sneaky"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmd); dec != "deny" {
			t.Fatalf("expected %q to DENY in default mode, got %s", cmd, raw)
		}
	}

	// 3. Broken branch lookup (non-git directory) MUST deny in default mode.
	nonGit := t.TempDir()
	if dec, _, raw := runPreToolJSON(t, sessDir, nonGit, `git commit -m "non-git"`); dec != "deny" {
		t.Fatalf("expected commit in non-git dir to fail closed, got %s", raw)
	}
	out.Reset()
	errOut.Reset()
	if code := RunGitPreCommit(nonGit, &out, &errOut, sessDir); code != 1 {
		t.Fatalf("expected RunGitPreCommit in non-git dir to fail closed (exit 1), got %d", code)
	}

	// 4. NormalizeWorkspacePath errors / invalid empty workspace path MUST fail closed.
	now := time.Now().UTC()
	if ok, _ := CheckWorkspacePass(sessDir, "", now); ok {
		t.Fatalf("expected CheckWorkspacePass with empty workspaceDir to fail closed")
	}
	if ok, _ := CheckTargetRefsPassWithGitOptions(sessDir, "", now, "", "", "", "push", []string{"HEAD"}); ok {
		t.Fatalf("expected CheckTargetRefsPassWithGitOptions with empty workDir to fail closed")
	}
	if dec := NewAuthorizer(sessDir).AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: "", Now: now}); dec.Allowed {
		t.Fatalf("expected Authorizer with empty WorkDir to fail closed, got %+v", dec)
	}
}

// Test 6: Unified multi-session selection across commit, push, and merge when newest session is FAIL or GitUnavailable.
func TestHookUnifiedMultiSessionSelection(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	saveV2PassSessionForRepo(t, store, "aud_older_valid", repo, now.Add(-5*time.Minute))

	assertAllActions := func(label string, wantAllowed bool, wantSubstr string) {
		t.Helper()
		auth := NewAuthorizer(sessDir)
		for _, tc := range []struct {
			name string
			req  DeliveryRequest
		}{
			{
				name: "commit",
				req:  DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now},
			},
			{
				name: "push",
				req:  DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"HEAD"}, Now: now},
			},
			{
				name: "merge",
				req:  DeliveryRequest{Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"HEAD"}, Now: now},
			},
		} {
			dec := auth.AuthorizeDelivery(tc.req)
			if dec.Allowed != wantAllowed {
				t.Fatalf("%s (%s): got allowed=%v reason=%q, want allowed=%v", label, tc.name, dec.Allowed, dec.Reason, wantAllowed)
			}
			if wantSubstr != "" && !strings.Contains(dec.Reason, wantSubstr) {
				t.Fatalf("%s (%s): reason %q missing %q", label, tc.name, dec.Reason, wantSubstr)
			}
		}
	}

	// Case A: Newer FAIL session + older valid PASS -> all three allow via older PASS.
	if err := store.Save(&persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       "aud_newer_fail",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictFail,
		UpdatedAt:     now.Add(-2 * time.Minute),
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("save newer FAIL: %v", err)
	}
	assertAllActions("newer_fail_older_pass", true, "")

	// Case B: Newer GitUnavailable PASS session + older valid PASS -> all three behave identically (allow via older valid PASS).
	unavailSess := &persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       "aud_newer_unavail",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now.Add(-30 * time.Second),
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(unavailSess, &types.TrustedGitContext{Available: false}, gate.CurrentPolicyVersion, "digest_unavail", now.Add(-30*time.Second))
	if err := store.Save(unavailSess); err != nil {
		t.Fatalf("save newer GitUnavailable: %v", err)
	}
	assertAllActions("newer_unavail_older_pass", true, "")

	// Case C: Remove older valid PASS so only GitUnavailable remains -> all three DENY citing unavailable Git context.
	if err := os.Remove(filepath.Join(sessDir, "aud_older_valid.json")); err != nil {
		t.Fatalf("remove older valid: %v", err)
	}
	assertAllActions("only_unavail", false, "unavailable Git context")
}

// Test 7: RunGitPrePush enforces the same Authorizer across valid SHA, delete-only, malformed stdin, and post-PASS unreviewed commits.
func TestRunGitPrePushEnforcesSameAuthorizer(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	sha1 := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zeroSHA := strings.Repeat("0", 40)

	// 1. Unverified SHA -> exit 1 + "CrossVerify" on stderr.
	var out, errOut bytes.Buffer
	line1 := "refs/heads/main " + sha1 + " refs/heads/main " + zeroSHA + "\n"
	if code := RunGitPrePush(repo, strings.NewReader(line1), &out, &errOut, sessDir); code != 1 || !strings.Contains(errOut.String(), "CrossVerify") {
		t.Fatalf("unverified pre-push want exit 1 + CrossVerify on stderr, got code=%d stderr=%q", code, errOut.String())
	}

	// 2. Delete-only -> exit 0.
	out.Reset()
	errOut.Reset()
	delLine := "(delete) " + zeroSHA + " refs/heads/old " + sha1 + "\n"
	if code := RunGitPrePush(repo, strings.NewReader(delLine), &out, &errOut, sessDir); code != 0 {
		t.Fatalf("delete-only pre-push want exit 0, got code=%d stderr=%q", code, errOut.String())
	}

	// 3. Malformed stdin -> fail closed (exit 1 + CrossVerify on stderr).
	for _, bad := range []string{
		"malformed_single_token\n",
		"refs/heads/main not_a_valid_sha refs/heads/main " + zeroSHA + "\n",
		"(delete) " + sha1 + " refs/heads/old " + sha1 + "\n",
	} {
		out.Reset()
		errOut.Reset()
		if code := RunGitPrePush(repo, strings.NewReader(bad), &out, &errOut, sessDir); code != 1 || !strings.Contains(errOut.String(), "CrossVerify") {
			t.Fatalf("malformed pre-push stdin %q want exit 1 + CrossVerify, got code=%d stderr=%q", bad, code, errOut.String())
		}
	}

	// 4. Verified PASS SHA -> exit 0.
	saveV2PassSessionForRepo(t, store, "aud_prepush_ok", repo, time.Now().UTC())
	out.Reset()
	errOut.Reset()
	if code := RunGitPrePush(repo, strings.NewReader(line1), &out, &errOut, sessDir); code != 0 {
		t.Fatalf("verified pre-push SHA want exit 0, got code=%d stderr=%q", code, errOut.String())
	}

	// 5. Post-PASS unreviewed commit SHA -> exit 1!
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc UnreviewedCommit() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed commit")
	sha2 := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	out.Reset()
	errOut.Reset()
	line2 := "refs/heads/main " + sha2 + " refs/heads/main " + sha1 + "\n"
	if code := RunGitPrePush(repo, strings.NewReader(line2), &out, &errOut, sessDir); code != 1 {
		t.Fatalf("post-PASS unreviewed commit SHA want exit 1, got code=%d stderr=%q", code, errOut.String())
	}

	// 6. CROSSVERIFY_SKIP_HOOK=1 MUST NEVER bypass -> exit 1!
	t.Setenv("CROSSVERIFY_SKIP_HOOK", "1")
	out.Reset()
	errOut.Reset()
	if code := RunGitPrePush(repo, strings.NewReader(line2), &out, &errOut, sessDir); code != 1 {
		t.Fatalf("CROSSVERIFY_SKIP_HOOK=1 pre-push want exit 1 (no bypass), got code=%d stderr=%q", code, errOut.String())
	}
}

// Test 8: End-to-end producer -> Authorizer round-trip for live orchestrator PASS and session.BindHumanApproval.
func TestProducerToHookRoundTripV2PassAndApproval(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc ReviewedFeature() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	cfg := config.DefaultConfig()
	cfg.Defaults.MaxRounds = 1
	cfg.Models = []types.ModelConfig{
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"},
	}

	verdictMode := types.VerdictPass
	reg := engine.NewRegistry()
	reg.Register(&mockHookTestEngine{
		handler: func(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: verdictMode,
				Summary: "round completed",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "valid app", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "feature", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			if verdictMode == types.VerdictEscalate {
				res.Findings = []types.Finding{{
					ID:                     "F-001",
					Stage:                  2,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "app.go:1",
					Summary:                "needs human signoff",
					Evidence:               "app.go:1",
					CounterexampleOrImpact: "risk",
				}}
			}
			ev := []types.FileEvidence{{
				Path:                "app.go",
				StartLine:           1,
				EndLine:             2,
				Source:              "read_file",
				ContentSHA256:       appSHA,
				ContentLFSHA256:     appSHA,
				SourceContentSHA256: appSHA,
				SourceLFSHA256:      appSHA,
			}}
			rawJSON, merr := json.Marshal(res)
			if merr != nil {
				return engine.RoundOutcome{}, merr
			}
			var cited []string
			if req.Validator != nil {
				vres := req.Validator(engine.TurnValidationInput{
					AuditID:          req.AuditID,
					AttemptID:        req.AttemptID,
					Round:            req.Round,
					ReviewerAlias:    req.ReviewerAlias,
					CandidateIndex:   0,
					Turn:             1,
					MaxTurns:         req.MaxTurns,
					RawAssistantText: string(rawJSON),
					Evidence:         ev,
				})
				if vres.FatalErr != nil {
					return engine.RoundOutcome{}, vres.FatalErr
				}
				cited = vres.CitedWorkspacePaths
			}
			return engine.RoundOutcome{
				WinningCandidateIndex: 0,
				FinalTurn:             1,
				RawAssistantText:      string(rawJSON),
				UsedModel:             req.Target,
				TurnsUsed:             1,
				InspectedEvidence:     ev,
				CitedWorkspacePaths:   cited,
			}, nil
		},
	})

	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))
	wait := 5
	resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify ReviewedFeature",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || resp.Verdict != types.VerdictPass {
		t.Fatalf("live StartAudit PASS failed: resp=%+v err=%v", resp, err)
	}

	auth := NewAuthorizer(sessDir)
	decCommit := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: time.Now().UTC()})
	if !decCommit.Allowed || decCommit.AuditID != resp.AuditID || decCommit.AuthorizedBy != "pass_binding" {
		t.Fatalf("expected live PASS to authorize commit via pass_binding, got %+v", decCommit)
	}

	// Commit reviewed feature -> push MUST allow!
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat: reviewed")
	decPush := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"HEAD"}, Now: time.Now().UTC()})
	if !decPush.Allowed {
		t.Fatalf("expected committed live PASS to authorize push, got %+v", decPush)
	}

	// Post-PASS edit MUST deny commit, and committing it MUST deny push!
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc PostPassTamper() {}\n"), 0o600); err != nil {
		t.Fatalf("write tamper: %v", err)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: time.Now().UTC()}); dec.Allowed {
		t.Fatalf("expected post-PASS edit to deny commit, got %+v", dec)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "post-pass tamper")
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"HEAD"}, Now: time.Now().UTC()}); dec.Allowed {
		t.Fatalf("expected post-PASS commit to deny push, got %+v", dec)
	}

	// Live HumanApproval round-trip: ESCALATE -> BindHumanApproval -> commit & push allow -> tamper denies both.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc HumanApproved() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	appSHA, err = sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile 2: %v", err)
	}
	verdictMode = types.VerdictEscalate
	respEsc, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      repo,
		Objective:          "Verify HumanApproved",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        &wait,
	}, "", nil)
	if err != nil || respEsc.Verdict != types.VerdictEscalate {
		t.Fatalf("live StartAudit ESCALATE failed: resp=%+v err=%v", respEsc, err)
	}

	gcHA := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	boundAt := time.Now().UTC()
	if _, err := store.UpdateTx(respEsc.AuditID, func(fresh *persistence.Session, _ *session.StoreTx) error {
		session.BindHumanApproval(fresh, &gcHA, gate.CurrentPolicyVersion, "accepted risk", []string{"F-001"}, boundAt)
		fresh.UpdatedAt = boundAt
		return nil
	}); err != nil {
		t.Fatalf("BindHumanApproval: %v", err)
	}

	decHACommit := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: time.Now().UTC()})
	if !decHACommit.Allowed || decHACommit.AuditID != respEsc.AuditID || decHACommit.AuthorizedBy != "human_approval" {
		t.Fatalf("expected live HumanApproval to authorize commit via human_approval, got %+v", decHACommit)
	}
	runGitTestCmd(t, repo, nil, "commit", "-m", "human approved commit")
	if decHAPush := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"HEAD"}, Now: time.Now().UTC()}); !decHAPush.Allowed {
		t.Fatalf("expected committed live HumanApproval to authorize push, got %+v", decHAPush)
	}

	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc AfterApprovalEdit() {}\n"), 0o600); err != nil {
		t.Fatalf("write after approval: %v", err)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: time.Now().UTC()}); dec.Allowed {
		t.Fatalf("expected post-approval edit to deny commit, got %+v", dec)
	}
}

// Fix Round 1 Test A (F-001 + SDD #1/#2/#4): Matching ':', attached -o<val> containing 'd', and --tags --delete fail closed.
func TestHookRejectsMatchingColonAndAttachedDeleteOptionAndTagsDelete(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_main_ok", repo, time.Now().UTC())

	// Make an unreviewed commit on main so pushing main would fail if not mistakenly treated as deleteOnly.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc UnreviewedMain() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed main")

	// Also make a distinct reviewed branch `reviewed-branch` off the pre-unreviewed commit so main stays unreviewed.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "reviewed-branch", "HEAD~1")
	if err := os.WriteFile(filepath.Join(repo, "reviewed.go"), []byte("package app\nfunc ReviewedBranch() {}\n"), 0o600); err != nil {
		t.Fatalf("write reviewed.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "reviewed.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "reviewed branch commit")
	saveV2PassSessionForRepo(t, store, "aud_rev_branch", repo, time.Now().UTC().Add(time.Second))
	runGitTestCmd(t, repo, nil, "checkout", "main")

	for _, cmdLine := range []string{
		`git push origin :`,
		`git push origin +:`,
		`git push origin : reviewed-branch`,
		`git push -odeploy origin main`,
		`git push -fodeploy origin main`,
		`git push --tags --delete origin v1`,
	} {
		dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine)
		if dec != "deny" {
			t.Fatalf("expected %q to DENY (fail closed), got %s", cmdLine, raw)
		}
	}

	// Configured remote.origin.push = : MUST also fail closed on bare git push / git push origin!
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", ":")
	for _, cmdLine := range []string{`git push origin`, `git push`} {
		dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine)
		if dec != "deny" {
			t.Fatalf("expected %q with remote.origin.push=':' to DENY, got %s", cmdLine, raw)
		}
	}
	runGitTestCmd(t, repo, nil, "config", "--unset", "remote.origin.push")

	// Genuine delete-only refspecs MUST still allow in legacy mode (protected mode requires canonical refs/... delete destinations).
	for _, cmdLine := range []string{
		`git push origin :old-branch`,
		`git push origin +:old-branch`,
	} {
		dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine)
		if dec != "allow" {
			t.Fatalf("expected genuine delete refspec %q to ALLOW, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 1 Test B (F-002 + SDD #5): Sole non-origin remote, remote.<name>.mirror, and empty remote.<name>.push reset.
func TestHookSoleRemoteConfiguredMirrorAndEmptyPushConfigReset(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	// (a) Sole non-origin remote `upstream` whose remote.upstream.push points to unreviewed branch.
	repoSole := initTestRepo(t)
	bareSole := filepath.Join(t.TempDir(), "sole.git")
	if out, err := exec.Command("git", "init", "--bare", bareSole).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repoSole, nil, "remote", "add", "upstream", bareSole)
	runGitTestCmd(t, repoSole, nil, "checkout", "-b", "unrev")
	_ = os.WriteFile(filepath.Join(repoSole, "app.go"), []byte("package app\nfunc Unrev() {}\n"), 0o600)
	runGitTestCmd(t, repoSole, nil, "add", "app.go")
	runGitTestCmd(t, repoSole, nil, "commit", "-m", "unrev")
	unrevSHA := runGitTestCmd(t, repoSole, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repoSole, nil, "checkout", "main")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_sole_main", repoSole, time.Now().UTC())

	runGitTestCmd(t, repoSole, nil, "config", "remote.upstream.push", "refs/heads/unrev:refs/heads/main")
	if dec, _, raw := runPreToolJSON(t, sessDir, repoSole, `git push`); dec != "deny" {
		t.Fatalf("expected bare git push with sole non-origin remote upstream pushing unreviewed ref to DENY, got %s", raw)
	}

	// (b) Adding a second non-origin remote makes implicit remote ambiguous -> MUST DENY even if remote.upstream.push pointed to main.
	runGitTestCmd(t, repoSole, nil, "config", "remote.upstream.push", "refs/heads/main:refs/heads/main")
	if dec, _, raw := runPreToolJSON(t, sessDir, repoSole, `git push`); dec != "allow" {
		t.Fatalf("expected bare git push with sole upstream pushing reviewed main to ALLOW, got %s", raw)
	}
	bareBackup := filepath.Join(t.TempDir(), "backup.git")
	if out, err := exec.Command("git", "init", "--bare", bareBackup).CombinedOutput(); err != nil {
		t.Fatalf("init bare backup: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repoSole, nil, "remote", "add", "backup", bareBackup)
	if dec, _, raw := runPreToolJSON(t, sessDir, repoSole, `git push`); dec != "deny" {
		t.Fatalf("expected bare git push with 2 non-origin remotes and no default remote to DENY, got %s", raw)
	}

	// (c) remote.<name>.mirror = true with unreviewed custom ref refs/custom/x -> MUST DENY both `git push <name>` and bare `git push`!
	repoMirror := initTestRepo(t)
	runGitTestCmd(t, repoMirror, nil, "remote", "add", "mirrorremote", bareSole)
	runGitTestCmd(t, repoMirror, nil, "checkout", "-b", "tmp")
	_ = os.WriteFile(filepath.Join(repoMirror, "app.go"), []byte("package app\nfunc CustomUnrev() {}\n"), 0o600)
	runGitTestCmd(t, repoMirror, nil, "add", "app.go")
	runGitTestCmd(t, repoMirror, nil, "commit", "-m", "custom unrev")
	customSHA := runGitTestCmd(t, repoMirror, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repoMirror, nil, "checkout", "main")
	runGitTestCmd(t, repoMirror, nil, "branch", "-D", "tmp")
	runGitTestCmd(t, repoMirror, nil, "update-ref", "refs/custom/x", customSHA)
	_ = unrevSHA
	saveV2PassSessionForRepo(t, store, "aud_mirror_main", repoMirror, time.Now().UTC())
	runGitTestCmd(t, repoMirror, nil, "config", "remote.mirrorremote.mirror", "true")
	for _, cmdLine := range []string{`git push mirrorremote`, `git push`} {
		dec, _, raw := runPreToolJSON(t, sessDir, repoMirror, cmdLine)
		if dec != "deny" {
			t.Fatalf("expected %q with remote.mirrorremote.mirror=true and unreviewed refs/custom/x to DENY, got %s", cmdLine, raw)
		}
	}

	// (d) Empty-value `remote.origin.push =` overrides/breaks real Git (`fatal: invalid refspec ''`), so hook MUST fail closed!
	repoEmpty := initTestRepo(t)
	runGitTestCmd(t, repoEmpty, nil, "remote", "add", "origin", bareSole)
	saveV2PassSessionForRepo(t, store, "aud_empty_main", repoEmpty, time.Now().UTC())
	if err := os.WriteFile(globalCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/main:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write globalCfg: %v", err)
	}
	// Confirm real Git rejects `git -c remote.origin.push= push --dry-run origin` cleanly:
	gitCmd := exec.Command("git", "-C", repoEmpty, "-c", "remote.origin.push=", "push", "--dry-run", "origin")
	if out, err := gitCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected real git to fail on empty remote.origin.push, got success:\n%s", string(out))
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoEmpty, `git -c remote.origin.push= push origin`); dec != "deny" {
		t.Fatalf("expected `git -c remote.origin.push= push origin` to DENY (matching real Git failure), got %s", raw)
	}
	// Also test local .git/config containing empty `push =` entry after global push entry.
	cfgBytes, err := os.ReadFile(filepath.Join(repoEmpty, ".git", "config"))
	if err != nil {
		t.Fatalf("read git config: %v", err)
	}
	cfgUpdated := append(cfgBytes, []byte("[remote \"origin\"]\n\tpush =\n\tpush = refs/heads/main:refs/heads/main\n")...)
	if err := os.WriteFile(filepath.Join(repoEmpty, ".git", "config"), cfgUpdated, 0o600); err != nil {
		t.Fatalf("write git config: %v", err)
	}
	gitCmd2 := exec.Command("git", "-C", repoEmpty, "push", "--dry-run", "origin")
	if out, err := gitCmd2.CombinedOutput(); err == nil {
		t.Fatalf("expected real git to fail on local empty push = line, got success:\n%s", string(out))
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoEmpty, `git push origin`); dec != "deny" {
		t.Fatalf("expected `git push origin` with empty local `push =` entry to DENY, got %s", raw)
	}
}

// Fix Round 1 Test C (F-003 + SDD #3): Chained --detach / -d / tag detach from an exempt feature branch MUST fail closed.
func TestHookChainedDetachFromFeatureBranchFailsClosed(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "tag", "v1.0")
	runGitTestCmd(t, repo, nil, "checkout", "-b", "wip/feat")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc FeatureDirty() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	sessDir := t.TempDir()

	// Baseline: direct commit on exempt feature branch wip/feat is allowed in default mode.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "wip"`); dec != "allow" {
		t.Fatalf("baseline wip/feat commit should allow, got %s", raw)
	}

	// Chained detach commands from wip/feat MUST fail closed (DENY)!
	for _, cmdLine := range []string{
		`git checkout --detach HEAD && git commit -m "sneaky"`,
		`git checkout --detach && git commit -m "sneaky"`,
		`git switch -d HEAD && git commit -m "sneaky"`,
		`git switch -qd wip/feat && git commit -m "sneaky"`,
		`git switch --detach HEAD && git commit -m "sneaky"`,
		`git checkout v1.0 && git commit -m "sneaky"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q starting from wip/feat to DENY (detached HEAD), got %s", cmdLine, raw)
		}
	}

	// Detach then create/switch to a named feature branch -> allowed again in default mode!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git checkout --detach HEAD && git checkout -b wip/reattached && git commit -m "ok"`); dec != "allow" {
		t.Fatalf("expected detach followed by named feature branch creation to ALLOW, got %s", raw)
	}

	// F-011: Starting from main, switching to wip/feat and back via `switch -` / `checkout -` (@{-1})
	// MUST invalidate feature-branch exemption and DENY subsequent commits in default mode!
	runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")
	runGitTestCmd(t, repo, nil, "checkout", "main")
	for _, cmdLine := range []string{
		`git checkout wip/feat && git switch - && git commit -m "sneaky"`,
		`git checkout wip/feat && git checkout - && git commit -m "sneaky"`,
		`git checkout --merge wip/feat && git commit -m "sneaky"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q starting from main to DENY in default mode, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 1 Test D (F-004): cmd.exe single-& separator unwrapping for push/approve without breaking PowerShell & call operator.
func TestHookCmdSingleAmpersandSeparatorDoesNotBreakPowerShellCall(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	for _, cmdLine := range []string{
		`cmd /c "echo ok & git push origin main"`,
		`cmd.exe /C echo ok & git push origin main`,
		`cmd /c "echo ok 2>&1 & git push origin main"`,
		`cmd.exe /C "echo ok & crossverify approve --id aud_1 --reason x"`,
		`CROSSVERIFY_SKIP_HOOK=1 cmd /c "echo ok & crossverify approve --id aud_1 --reason x"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q to DENY, got %s", cmdLine, raw)
		}
	}

	// Caret-escaped ^& in cmd /c is literal text, not a command separator -> allowed.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `cmd /c "echo a ^& git push origin main"`); dec != "allow" {
		t.Fatalf("expected caret-escaped cmd echo to ALLOW, got %s", raw)
	}

	// PowerShell `& "C:\Program Files\Git\cmd\git.exe" commit -m "ship"` still detects git commit cleanly!
	psGitCmd := `& "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`
	if !IsGitCommitCommand(psGitCmd) {
		t.Fatalf("expected IsGitCommitCommand(%q) == true", psGitCmd)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, psGitCmd); dec != "deny" {
		t.Fatalf("expected PowerShell & git.exe commit without PASS on main to DENY, got %s", raw)
	}
	saveV2PassSessionForRepo(t, store, "aud_ps_call", repo, time.Now().UTC())
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, psGitCmd); dec != "allow" {
		t.Fatalf("expected PowerShell & git.exe commit with PASS to ALLOW, got %s", raw)
	}
}

// Fix Round 1 Test E (F-005 + F-009): Strict pre-push stdin validation (OID widths, delete/zero alignment, remoteRef) and 2 MiB size limit.
func TestRunGitPrePushStrictOIDRefValidationAndSizeCap(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_prepush_valid", repo, time.Now().UTC())

	sha40 := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zero40 := strings.Repeat("0", 40)
	zero64 := strings.Repeat("0", 64)
	sha64 := strings.Repeat("a", 64)

	badInputs := []struct {
		name string
		body string
	}{
		{name: "ordinary_ref_with_zero_sha", body: "refs/heads/main " + zero40 + " refs/heads/main " + sha40 + "\n"},
		{name: "delete_with_nonzero_sha", body: "(delete) " + sha40 + " refs/heads/main " + sha40 + "\n"},
		{name: "mixed_40_and_64_oid_widths", body: "refs/heads/main " + sha40 + " refs/heads/main " + zero64 + "\n"},
		{name: "mixed_64_and_40_oid_widths", body: "refs/heads/main " + sha64 + " refs/heads/main " + zero40 + "\n"},
		{name: "unqualified_remote_ref", body: "refs/heads/main " + sha40 + " main " + zero40 + "\n"},
		{name: "traversal_in_remote_ref", body: "refs/heads/main " + sha40 + " refs/heads/a..b " + zero40 + "\n"},
		{name: "delete_keyword_in_remote_ref", body: "(delete) " + zero40 + " (delete) " + sha40 + "\n"},
		{name: "tilde_in_remote_ref", body: "refs/heads/main " + sha40 + " refs/heads/bad~1 " + zero40 + "\n"},
	}
	for _, tc := range badInputs {
		var out, errOut bytes.Buffer
		code := RunGitPrePush(repo, strings.NewReader(tc.body), &out, &errOut, sessDir)
		if code != 1 || !strings.Contains(errOut.String(), "CrossVerify") {
			t.Fatalf("%s: expected exit 1 + CrossVerify on stderr, got code=%d stderr=%q", tc.name, code, errOut.String())
		}
	}

	// Valid non-delete HEAD expression with matching verified SHA MUST allow.
	var out, errOut bytes.Buffer
	validHeadLine := "HEAD " + sha40 + " refs/heads/main " + zero40 + "\n"
	if code := RunGitPrePush(repo, strings.NewReader(validHeadLine), &out, &errOut, sessDir); code != 0 {
		t.Fatalf("expected valid HEAD pre-push line to allow, got code=%d stderr=%q", code, errOut.String())
	}

	// Oversized pre-push stdin (> 2 MiB) crossing right at a complete record boundary MUST fail closed!
	validRec := "refs/heads/main " + sha40 + " refs/heads/main " + zero40 + "\n"
	count := (2*1024*1024)/len(validRec) + 2
	oversized := strings.Repeat(validRec, count)
	if len(oversized) <= 2*1024*1024 {
		t.Fatalf("test setup error: oversized length %d <= 2MiB", len(oversized))
	}
	out.Reset()
	errOut.Reset()
	if code := RunGitPrePush(repo, strings.NewReader(oversized), &out, &errOut, sessDir); code != 1 || !strings.Contains(errOut.String(), "maximum size limit") {
		t.Fatalf("expected oversized pre-push stdin to fail closed with exit 1 + size limit error, got code=%d stderr=%q", code, errOut.String())
	}
}

// Fix Round 1 Test F (F-006): Committed Git LFS pointer push matches reviewed hydrated bytes without running filters.
func TestHookCommittedGitLFSCommitToPushFlow(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sentinel := filepath.Join(t.TempDir(), "lfs_push_clean_pwned.txt")
	runGitTestCmd(t, repo, nil, "config", "filter.lfs.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(sentinel)+`"; cat'`)
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.bin filter=lfs diff=lfs merge=lfs -text\n"), 0o600); err != nil {
		t.Fatalf("write .gitattributes: %v", err)
	}
	runGitTestCmd(t, repo, nil, "-c", "filter.lfs.clean=", "add", ".gitattributes")
	runGitTestCmd(t, repo, nil, "-c", "filter.lfs.clean=", "commit", "-m", "add lfs attrs")

	hydrated := []byte("HYDRATED_LFS_BINARY_V1\x00\x01\x02\n")
	if err := os.WriteFile(filepath.Join(repo, "weights.bin"), hydrated, 0o600); err != nil {
		t.Fatalf("write weights.bin: %v", err)
	}
	sum := sha256.Sum256(hydrated)
	pointer := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", hex.EncodeToString(sum[:]), len(hydrated))

	hashCmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
	hashCmd.Stdin = strings.NewReader(pointer)
	ptrOIDRaw, err := hashCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object pointer: %v\n%s", err, string(ptrOIDRaw))
	}
	ptrOID := strings.TrimSpace(string(ptrOIDRaw))
	runGitTestCmd(t, repo, nil, "update-index", "--add", "--cacheinfo", "100644,"+ptrOID+",weights.bin")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_lfs_commit_push", repo, time.Now().UTC())

	// Commit the reviewed staged LFS pointer!
	runGitTestCmd(t, repo, nil, "-c", "filter.lfs.clean=", "commit", "-m", "commit lfs weights")
	shaLFS := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	zero40 := strings.Repeat("0", 40)
	pushLine := "refs/heads/main " + shaLFS + " refs/heads/main " + zero40 + "\n"

	// 1. Both RunPreTool (`git push origin main`) and RunGitPrePush MUST allow without invoking filter.lfs.clean!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "allow" {
		t.Fatalf("expected committed LFS push via RunPreTool to ALLOW, got %s", raw)
	}
	var out, errOut bytes.Buffer
	if code := RunGitPrePush(repo, strings.NewReader(pushLine), &out, &errOut, sessDir); code != 0 {
		t.Fatalf("expected committed LFS push via RunGitPrePush to ALLOW, got code=%d stderr=%q", code, errOut.String())
	}
	if _, statErr := os.Stat(sentinel); statErr == nil {
		t.Fatalf("filter.lfs.clean executed during LFS push verification!")
	}

	// 2. Mutate hydrated working-tree file -> BOTH RunPreTool and RunGitPrePush MUST DENY!
	if err := os.WriteFile(filepath.Join(repo, "weights.bin"), []byte("TAMPERED_HYDRATED_BYTES"), 0o600); err != nil {
		t.Fatalf("tamper weights.bin: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "deny" {
		t.Fatalf("expected mutated hydrated LFS file to DENY RunPreTool push, got %s", raw)
	}
	out.Reset()
	errOut.Reset()
	if code := RunGitPrePush(repo, strings.NewReader(pushLine), &out, &errOut, sessDir); code != 1 {
		t.Fatalf("expected mutated hydrated LFS file to DENY RunGitPrePush, got code=%d", code)
	}

	// 3. Restore hydrated bytes, commit an unreviewed LFS pointer -> MUST DENY!
	if err := os.WriteFile(filepath.Join(repo, "weights.bin"), hydrated, 0o600); err != nil {
		t.Fatalf("restore weights.bin: %v", err)
	}
	badSum := sha256.Sum256([]byte("OTHER_UNREVIEWED_LFS"))
	badPtr := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", hex.EncodeToString(badSum[:]), len(hydrated))
	badCmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
	badCmd.Stdin = strings.NewReader(badPtr)
	badOIDRaw, err := badCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object bad pointer: %v\n%s", err, string(badOIDRaw))
	}
	runGitTestCmd(t, repo, nil, "update-index", "--cacheinfo", "100644,"+strings.TrimSpace(string(badOIDRaw))+",weights.bin")
	runGitTestCmd(t, repo, nil, "-c", "filter.lfs.clean=", "commit", "-m", "unreviewed lfs ptr")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "deny" {
		t.Fatalf("expected unreviewed committed LFS pointer to DENY, got %s", raw)
	}

	// 4. Commit removing filter=lfs from .gitattributes while committing pointer bytes -> MUST DENY!
	runGitTestCmd(t, repo, nil, "reset", "--hard", shaLFS)
	if err := os.WriteFile(filepath.Join(repo, "weights.bin"), hydrated, 0o600); err != nil {
		t.Fatalf("restore weights.bin 2: %v", err)
	}
	if err := os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("# no lfs filter\n"), 0o600); err != nil {
		t.Fatalf("clear .gitattributes: %v", err)
	}
	runGitTestCmd(t, repo, nil, "-c", "filter.lfs.clean=", "add", ".gitattributes")
	runGitTestCmd(t, repo, nil, "-c", "filter.lfs.clean=", "commit", "-m", "drop lfs attr")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "deny" {
		t.Fatalf("expected commit dropping filter=lfs attr to DENY, got %s", raw)
	}
}

// Fix Round 1 Test G (F-007): Multi-entry FETCH_HEAD merge resolution verifies EVERY merge-marked commit.
func TestHookMergeFetchHeadMultiEntryResolution(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// Create branch `reviewed` with PASS.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "reviewed")
	_ = os.WriteFile(filepath.Join(repo, "rev.go"), []byte("package app\nfunc Rev() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "rev.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "reviewed branch")
	reviewedSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	saveV2PassSessionForRepo(t, store, "aud_fh_rev", repo, time.Now().UTC())

	// Create branch `unreviewed` WITHOUT PASS.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "unreviewed", "main")
	_ = os.WriteFile(filepath.Join(repo, "unrev.go"), []byte("package app\nfunc Unrev() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "unrev.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed branch")
	unreviewedSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	// Create branch `ignored` WITHOUT PASS (marked not-for-merge).
	runGitTestCmd(t, repo, nil, "checkout", "-b", "ignored", "main")
	_ = os.WriteFile(filepath.Join(repo, "ign.go"), []byte("package app\nfunc Ign() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "ign.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "ignored branch")
	ignoredSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	runGitTestCmd(t, repo, nil, "checkout", "main")

	fetchHeadPath := filepath.Join(repo, ".git", "FETCH_HEAD")

	// 1. Multi-entry FETCH_HEAD: 1st merge-marked is reviewed, 2nd merge-marked is unreviewed, 3rd is not-for-merge -> MUST DENY!
	fhTwoMerge := fmt.Sprintf("%s\t\tbranch 'reviewed' of origin\n%s\t\tbranch 'unreviewed' of origin\n%s\tnot-for-merge\tbranch 'ignored' of origin\n",
		reviewedSHA, unreviewedSHA, ignoredSHA)
	if err := os.WriteFile(fetchHeadPath, []byte(fhTwoMerge), 0o600); err != nil {
		t.Fatalf("write FETCH_HEAD: %v", err)
	}
	for _, cmdLine := range []string{`git merge FETCH_HEAD`, `git merge`} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q with unreviewed 2nd merge-marked FETCH_HEAD entry to DENY, got %s", cmdLine, raw)
		}
	}

	// 2. Mark 2nd entry `not-for-merge` -> only reviewedSHA is merge-marked -> MUST ALLOW!
	fhOneMerge := fmt.Sprintf("%s\t\tbranch 'reviewed' of origin\n%s\tnot-for-merge\tbranch 'unreviewed' of origin\n%s\tnot-for-merge\tbranch 'ignored' of origin\n",
		reviewedSHA, unreviewedSHA, ignoredSHA)
	if err := os.WriteFile(fetchHeadPath, []byte(fhOneMerge), 0o600); err != nil {
		t.Fatalf("write FETCH_HEAD 2: %v", err)
	}
	for _, cmdLine := range []string{`git merge FETCH_HEAD`, `git merge`} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("expected %q when all merge-marked FETCH_HEAD entries are reviewed to ALLOW, got %s", cmdLine, raw)
		}
	}

	// 3. Only `not-for-merge` entries or malformed FETCH_HEAD -> fail closed (DENY)!
	for _, badFH := range []string{
		fmt.Sprintf("%s\tnot-for-merge\tbranch 'reviewed' of origin\n", reviewedSHA),
		"not_an_oid\t\tbad line\n",
	} {
		if err := os.WriteFile(fetchHeadPath, []byte(badFH), 0o600); err != nil {
			t.Fatalf("write bad FETCH_HEAD: %v", err)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git merge FETCH_HEAD`); dec != "deny" {
			t.Fatalf("expected malformed/zero-merge FETCH_HEAD %q to DENY, got %s", badFH, raw)
		}
	}
}

// Fix Round 2 Test 1 (F-001): Last-flag-wins semantics for --delete / --no-delete (and --no-tags / --no-all / --no-mirror).
func TestHookNegatedPushFlagsLastFlagWins(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// Unreviewed commit on main so non-delete push MUST deny.
	_ = os.WriteFile(filepath.Join(repo, "main.go"), []byte("package app\nfunc MainUnrev() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "main.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed main")

	// --delete followed by --no-delete performs a real push of main -> MUST DENY when main is unreviewed!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --delete --no-delete origin main`); dec != "deny" {
		t.Fatalf("expected `git push --delete --no-delete origin main` on unreviewed branch to DENY, got %s", raw)
	}

	// --no-delete followed by --delete is a genuine delete -> ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --no-delete --delete origin old-branch`); dec != "allow" {
		t.Fatalf("expected `git push --no-delete --delete origin old-branch` to ALLOW, got %s", raw)
	}

	// --delete --tags --no-tags recovers pure --delete without invalid --tags conflict -> ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --delete --tags --no-tags origin old-branch`); dec != "allow" {
		t.Fatalf("expected `git push --delete --tags --no-tags origin old-branch` to ALLOW, got %s", raw)
	}

	// After recording PASS on main, --delete --no-delete origin main now resolves main and ALLOWS.
	saveV2PassSessionForRepo(t, store, "aud_nodelete_ok", repo, time.Now().UTC())
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --delete --no-delete origin main`); dec != "allow" {
		t.Fatalf("expected `git push --delete --no-delete origin main` with valid PASS to ALLOW, got %s", raw)
	}
}

// Batch 3 F-002: Reject malformed positional args under --delete/-d while preserving valid shorthand deletions.
func TestHookRejectsMalformedDeletePositionalArgs(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	// Make an unreviewed commit on main so non-delete pushes fail closed.
	if err := os.WriteFile(filepath.Join(repo, "main.go"), []byte("package app\nfunc UnrevDelete() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "main.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed main")
	_ = store

	// Malformed --delete / -d positional arguments MUST DENY fail-closed.
	for _, cmdLine := range []string{
		`git push --delete origin ""`,
		`git push --delete origin "   "`,
		`git push --delete origin a:b`,
		`git push --delete origin :old`,
		`git push --delete origin old:`,
		`git push --delete origin ^old`,
		`git push -d origin :old`,
		`git push --delete origin valid-old :bad`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected malformed delete %q to DENY (fail closed), got %s", cmdLine, raw)
		}
	}

	// Valid shorthand deletions and valid --delete/-d invocations MUST still ALLOW.
	for _, cmdLine := range []string{
		`git push origin :old-branch`,
		`git push origin +:old-branch`,
		`git push --delete origin old-branch`,
		`git push --no-delete --delete origin old-branch`,
		`git push -d origin old-branch`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("expected valid delete %q to ALLOW, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 2 Test 2 (F-002): Slash-named configured remotes (`team/origin`) and `--config-env` overrides.
func TestHookSlashNamedRemoteAndConfigEnvOverrides(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "gitconfig")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// Create unreviewed `other` branch and custom ref `refs/custom/x`.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")
	otherSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repo, nil, "update-ref", "refs/custom/x", otherSHA)

	// Switch back to main and record PASS only for main.
	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_main_pass", repo, time.Now().UTC())

	// 1. Slash-named remote `team/origin` with remote.team/origin.push -> MUST DENY!
	runGitTestCmd(t, repo, nil, "remote", "add", "team/origin", "https://example.com/team/origin.git")
	runGitTestCmd(t, repo, nil, "config", "remote.team/origin.push", "refs/heads/other:refs/heads/main")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push team/origin`); dec != "deny" {
		t.Fatalf("expected `git push team/origin` with unreviewed push refspec to DENY, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "config", "--unset", "remote.team/origin.push")

	// 2. Slash-named remote `team/origin` with remote.team/origin.mirror = true -> MUST DENY!
	runGitTestCmd(t, repo, nil, "config", "remote.team/origin.mirror", "true")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push team/origin`); dec != "deny" {
		t.Fatalf("expected `git push team/origin` with mirror=true and unreviewed refs/custom/x to DENY, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "config", "--unset", "remote.team/origin.mirror")
	runGitTestCmd(t, repo, nil, "config", "remote.team/origin.push", "refs/heads/main:refs/heads/main")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push team/origin`); dec != "allow" {
		t.Fatalf("expected `git push team/origin` with reviewed main push refspec to ALLOW, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "remote", "remove", "team/origin")

	// 3. `--config-env=remote.origin.push=CV_TEST_PUSH` (both process env and inline shell env) -> MUST DENY!
	t.Setenv("CV_TEST_PUSH", "refs/heads/other:refs/heads/main")
	for _, cmdLine := range []string{
		`git --config-env=remote.origin.push=CV_TEST_PUSH push`,
		`git --config-env remote.origin.push=CV_TEST_PUSH push`,
		`CV_INLINE_PUSH=refs/heads/other:refs/heads/main git --config-env=remote.origin.push=CV_INLINE_PUSH push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q to DENY, got %s", cmdLine, raw)
		}
	}

	// 4. Unset / malformed / dynamic `--config-env` on push MUST fail closed (DENY)!
	for _, cmdLine := range []string{
		`git --config-env=push.default=UNSET_CV_VAR_XYZ push`,
		`git --config-env=malformed push`,
		`CV_DYN=$(echo current) git --config-env=push.default=CV_DYN push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected unresolvable %q to fail closed (DENY), got %s", cmdLine, raw)
		}
	}

	// 5. Valid `--config-env=push.default=CV_TEST_PD` resolving to `current` on reviewed main -> ALLOW!
	t.Setenv("CV_TEST_PD", "current")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git --config-env=push.default=CV_TEST_PD push`); dec != "allow" {
		t.Fatalf("expected valid `--config-env=push.default=CV_TEST_PD` on reviewed branch to ALLOW, got %s", raw)
	}
}

// Fix Round 2 Test 3 (F-003): Detached HEAD inside wrapper or parenthesized subshell persists into outer commit.
func TestHookDetachInsideWrapperOrSubshellPersistsToOuterCommit(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "wip/feat")

	sessDir := t.TempDir()
	for _, cmdLine := range []string{
		`sh -c "git checkout --detach HEAD" && git commit -m "sneaky"`,
		`(git checkout --detach HEAD) && git commit -m "sneaky"`,
		`bash -lc "git switch -d HEAD" && git commit -m "sneaky"`,
		`(false || git checkout --detach HEAD) && git commit -m "sneaky"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected detached wrapper/subshell chain %q on feature branch to DENY, got %s", cmdLine, raw)
		}
	}

	// Explicit switch back to feature branch after wrapper detach restores feature exemption.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `sh -c "git checkout --detach HEAD" && git checkout wip/feat && git commit -m "back on feat"`); dec != "allow" {
		t.Fatalf("expected commit after explicit branch restore to ALLOW in default mode, got %s", raw)
	}
}

// Fix Round 2 Test 4 (F-010): `--follow-tags` / `push.followTags` checks reachable annotated tags.
func TestHookPushFollowTagsChecksReachableAnnotatedTags(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// Commit c1 + annotated tag v1.0 pointing to c1 (unreviewed ancestor).
	runGitTestCmd(t, repo, nil, "tag", "-a", "v1.0", "-m", "v1 release")
	c1SHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	// Commit c2 on main, and record v2 PASS ONLY for c2.
	if err := os.WriteFile(filepath.Join(repo, "c2.go"), []byte("package app\nfunc C2() {}\n"), 0o600); err != nil {
		t.Fatalf("write c2.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "c2.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "c2 reviewed")
	saveV2PassSessionForRepo(t, store, "aud_c2_only", repo, time.Now().UTC())

	// 1. `git push --follow-tags origin main` MUST DENY because reachable annotated tag v1.0 -> unreviewed c1!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --follow-tags origin main`); dec != "deny" {
		t.Fatalf("expected `git push --follow-tags origin main` with unreviewed reachable annotated tag v1.0 to DENY, got %s", raw)
	}

	// 2. `push.followTags = true` + `git push origin main` MUST DENY!
	runGitTestCmd(t, repo, nil, "config", "push.followTags", "true")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin main`); dec != "deny" {
		t.Fatalf("expected `git push origin main` with push.followTags=true to DENY, got %s", raw)
	}

	// 3. `git push --no-follow-tags origin main` overrides push.followTags=true -> ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --no-follow-tags origin main`); dec != "allow" {
		t.Fatalf("expected `git push --no-follow-tags origin main` to ALLOW, got %s", raw)
	}

	// 4. Delete annotated tag v1.0, add lightweight tag on c1 + annotated tag v2.0 on c2 -> ALLOW!
	runGitTestCmd(t, repo, nil, "tag", "-d", "v1.0")
	runGitTestCmd(t, repo, nil, "tag", "light-v1", c1SHA)
	runGitTestCmd(t, repo, nil, "tag", "-a", "v2.0", "-m", "v2 release")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --follow-tags origin main`); dec != "allow" {
		t.Fatalf("expected `git push --follow-tags origin main` with only lightweight ancestor tag + reviewed v2.0 to ALLOW, got %s", raw)
	}
}

// Fix Round 3 Test 1 (F-001): Git long-option prefix abbreviations and unknown flags with deleteOnly.
func TestHookPushAbbreviatedLongOptionsAndUnknownFlagWithDelete(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// Commit c1 with annotated tag v1.0 (unreviewed ancestor).
	runGitTestCmd(t, repo, nil, "tag", "-a", "v1.0", "-m", "v1")

	// Branch `reviewed-branch` has c2 with valid PASS; custom ref points to c1 (unreviewed).
	runGitTestCmd(t, repo, nil, "checkout", "-b", "reviewed-branch")
	_ = os.WriteFile(filepath.Join(repo, "rev.go"), []byte("package app\nfunc Rev() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "rev.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "reviewed c2")
	saveV2PassSessionForRepo(t, store, "aud_abbr_rev", repo, time.Now().UTC())
	c1SHA := runGitTestCmd(t, repo, nil, "rev-parse", "main")
	runGitTestCmd(t, repo, nil, "update-ref", "refs/custom/unrev", c1SHA)

	// Verify real Git accepts `--no-del` syntax on `git push` against a local bare remote.
	bareRemote := t.TempDir()
	runGitTestCmd(t, bareRemote, nil, "init", "--bare")
	runGitTestCmd(t, repo, nil, "remote", "add", "localremote", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "--delete", "--no-del", "localremote", "reviewed-branch")

	// Back on main: make unreviewed c3.
	runGitTestCmd(t, repo, nil, "checkout", "main")
	_ = os.WriteFile(filepath.Join(repo, "unrev.go"), []byte("package app\nfunc Unrev() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "unrev.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed c3")

	for _, cmdLine := range []string{
		`git push --delete --no-del origin main`,
		`git push --delete --no-de origin main`,
		`git push --delete --no-d origin main`,
		`git push --delete --unknown-opt origin old-branch`,
		`git push origin --unknown-opt :old-branch`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q to DENY (fail closed), got %s", cmdLine, raw)
		}
	}

	// Switch to `reviewed-branch` (c2 PASS, but unreviewed ancestor v1.0 & custom ref refs/custom/unrev):
	// `--fol` -> `--follow-tags` (DENY due to v1.0); `--mir` -> `--mirror` (DENY due to refs/custom/unrev).
	runGitTestCmd(t, repo, nil, "checkout", "reviewed-branch")
	for _, cmdLine := range []string{
		`git push --fol origin reviewed-branch`,
		`git push --mir origin`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected abbreviated flag %q to DENY, got %s", cmdLine, raw)
		}
	}

	// `--no-fol` overrides `push.followTags=true` and `--del` alone deletes old-branch -> ALLOW!
	runGitTestCmd(t, repo, nil, "config", "push.followTags", "true")
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --no-fol origin reviewed-branch`); dec != "allow" {
		t.Fatalf("expected `git push --no-fol origin reviewed-branch` to ALLOW, got %s", raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --del origin old-branch`); dec != "allow" {
		t.Fatalf("expected `git push --del origin old-branch` to ALLOW, got %s", raw)
	}
}

// Fix Round 3 Test 2 (F-002): Shell-local GIT_CONFIG_* / GIT_CONFIG env overrides affect push resolution.
func TestHookShellGitConfigEnvVarsAffectPushResolution(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "empty_global")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_gitcfg_main", repo, time.Now().UTC())

	customCfg := filepath.Join(t.TempDir(), "custom_gitconfig")
	if err := os.WriteFile(customCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write customCfg: %v", err)
	}
	slashCustom := filepath.ToSlash(customCfg)

	for _, cmdLine := range []string{
		fmt.Sprintf(`GIT_CONFIG_GLOBAL="%s" git push`, slashCustom),
		fmt.Sprintf(`export GIT_CONFIG_GLOBAL="%s" && git push`, slashCustom),
		`GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=remote.origin.push GIT_CONFIG_VALUE_0=refs/heads/other:refs/heads/main git push`,
		`GIT_CONFIG_PARAMETERS="'remote.origin.push=refs/heads/other:refs/heads/main'" git push`,
		`GIT_CONFIG_GLOBAL=$(echo /tmp/x) git push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected shell GIT_CONFIG* command %q to DENY, got %s", cmdLine, raw)
		}
	}

	// Process GIT_CONFIG_GLOBAL overridden via `unset GIT_CONFIG_GLOBAL` -> falls back cleanly to PASS main!
	t.Setenv("GIT_CONFIG_GLOBAL", customCfg)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `unset GIT_CONFIG_GLOBAL && git push`); dec != "allow" {
		t.Fatalf("expected `unset GIT_CONFIG_GLOBAL && git push` to ALLOW reviewed main, got %s", raw)
	}
	// Platform-aware case handling: Windows folds differing-case GIT_CONFIG_* keys; POSIX keeps exact case.
	if runtime.GOOS == "windows" {
		unsetAfterLowerSet := fmt.Sprintf(`export git_config_global="%s" && unset GIT_CONFIG_GLOBAL && git push`, slashCustom)
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, unsetAfterLowerSet); dec != "allow" {
			t.Fatalf("expected %q to ALLOW reviewed main deterministically on Windows, got %s", unsetAfterLowerSet, raw)
		}
		lowerSetAfterUnset := fmt.Sprintf(`unset GIT_CONFIG_GLOBAL && export git_config_global="%s" && git push`, slashCustom)
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, lowerSetAfterUnset); dec != "deny" {
			t.Fatalf("expected %q to DENY deterministically on Windows, got %s", lowerSetAfterUnset, raw)
		}
	} else {
		t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
		lowerOnly := fmt.Sprintf(`export git_config_global="%s" && git push`, slashCustom)
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, lowerOnly); dec != "allow" {
			t.Fatalf("expected lowercase %q NOT to override GIT_CONFIG_GLOBAL on POSIX, got %s", lowerOnly, raw)
		}
		t.Setenv("GIT_CONFIG_GLOBAL", customCfg)
		unsetAfterUpperSet := fmt.Sprintf(`export GIT_CONFIG_GLOBAL="%s" && unset GIT_CONFIG_GLOBAL && git push`, slashCustom)
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, unsetAfterUpperSet); dec != "allow" {
			t.Fatalf("expected %q to ALLOW reviewed main on POSIX, got %s", unsetAfterUpperSet, raw)
		}
		upperSetAfterUnset := fmt.Sprintf(`unset GIT_CONFIG_GLOBAL && export GIT_CONFIG_GLOBAL="%s" && git push`, slashCustom)
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, upperSetAfterUnset); dec != "deny" {
			t.Fatalf("expected %q to DENY on POSIX, got %s", upperSetAfterUnset, raw)
		}
	}
}

// Fix Round 3 Test 3 (F-003): Subdirectory and subshell detach share per-worktree Git directory key.
func TestHookSubdirAndSubshellDetachShareGitDirKey(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "wip/feat")
	subDir := filepath.Join(repo, "sub")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.WriteFile(filepath.Join(subDir, "sub.go"), []byte("package sub\n"), 0o600); err != nil {
		t.Fatalf("write sub.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "sub/sub.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "add sub")

	sessDir := t.TempDir()
	for _, cmdLine := range []string{
		`cd sub && git checkout --detach HEAD && cd .. && git commit -m "sneaky"`,
		`(cd sub && git checkout --detach HEAD) && git commit -m "sneaky"`,
		`git -C sub switch -d HEAD && git commit -m "sneaky"`,
		`cd missing_dir && git checkout --detach HEAD && cd .. && git commit -m "sneaky"`,
		`git checkout wip/feat && (cd missing_dir; git checkout --detach HEAD) && git commit -m "sneaky"`,
		`git checkout wip/feat && GIT_DIR=$DYN git checkout --detach HEAD && git commit -m "sneaky"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected subdir/subshell detach %q to DENY in default mode, got %s", cmdLine, raw)
		}
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git checkout wip/feat && GIT_DIR=$DYN git checkout --detach HEAD && git checkout wip/feat && git commit -m "ok on wip/feat"`); dec != "allow" {
		t.Fatalf("expected subsequent resolved explicit branch checkout to re-establish wip/feat hint, got %s", raw)
	}

	// Separate linked worktree on its own branch must NOT taint main repo's wip/feat!
	wt2 := filepath.Join(t.TempDir(), "wt2")
	runGitTestCmd(t, repo, nil, "worktree", "add", "-b", "wt-branch", wt2)
	t.Cleanup(func() {
		_ = exec.Command("git", "-C", repo, "worktree", "remove", "--force", wt2).Run()
	})
	wtCmd := fmt.Sprintf(`git -C "%s" checkout --detach HEAD && git commit -m "ok on wip/feat"`, filepath.ToSlash(wt2))
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, wtCmd); dec != "allow" {
		t.Fatalf("expected detach in separate worktree (%q) NOT to block wip/feat commit, got %s", wtCmd, raw)
	}
}

// Fix Round 3 Test 4 (F-010): Valueless `-c <key>` boolean overrides (push.followTags / remote.<name>.mirror).
func TestHookValuelessGitConfigBooleanOverrides(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// c1 has annotated tag v1.0 + custom ref refs/custom/x; c2 has PASS.
	runGitTestCmd(t, repo, nil, "tag", "-a", "v1.0", "-m", "v1")
	c1SHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repo, nil, "update-ref", "refs/custom/x", c1SHA)

	if err := os.WriteFile(filepath.Join(repo, "c2.go"), []byte("package app\nfunc C2() {}\n"), 0o600); err != nil {
		t.Fatalf("write c2.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "c2.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "c2")
	saveV2PassSessionForRepo(t, store, "aud_valueless_c2", repo, time.Now().UTC())

	for _, cmdLine := range []string{
		`git -c push.followTags push origin main`,
		`git -c remote.origin.mirror push origin`,
		`git -c push.default push origin`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected valueless `-c` override %q to DENY, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 3 Test 5 (F-012): Chained ref-mutating Git command + git push in one tool call fails closed.
func TestHookChainedMutatingGitBeforePushFailsClosed(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "wip/feat")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_c1_feat", repo, time.Now().UTC())

	// Standalone read-only tag list + push on reviewed c1 -> ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git tag -l && git push origin wip/feat`); dec != "allow" {
		t.Fatalf("expected read-only `git tag -l && git push` on reviewed c1 to ALLOW, got %s", raw)
	}

	// Stage an unreviewed edit on wip/feat.
	if err := os.WriteFile(filepath.Join(repo, "new.go"), []byte("package app\nfunc NewUnreviewed() {}\n"), 0o600); err != nil {
		t.Fatalf("write new.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "new.go")

	for _, cmdLine := range []string{
		`git commit -m "unreviewed" && git push origin wip/feat`,
		`(git commit -m "unreviewed") && git push origin wip/feat`,
		`sh -c "git commit -m unreviewed" && git push origin wip/feat`,
		`git tag -a v_new -m "tag" && git push --tags origin`,
		`git update-ref refs/heads/wip/feat HEAD && git push origin wip/feat`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected chained mutating+push %q to DENY (fail closed), got %s", cmdLine, raw)
		}
	}

	// Running `git commit` alone on wip/feat in default mode STILL allows!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "wip local"`); dec != "allow" {
		t.Fatalf("expected standalone `git commit` on feature branch in default mode to ALLOW, got %s", raw)
	}
}

// Fix Round 5 Test 1 (F-001): --branches alias, unique >=2-char abbreviations, and unknown long options.
func TestHookPushBranchesTwoCharAbbrAndUnknownFlags(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	runGitTestCmd(t, repo, nil, "checkout", "-b", "sibling")
	_ = os.WriteFile(filepath.Join(repo, "sib.go"), []byte("package app\nfunc Sib() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "sib.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed sibling")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_branches_main", repo, time.Now().UTC())

	for _, cmdLine := range []string{
		`git push --branches origin`,
		`git push --br origin`,
		`git push --totally-unknown-flag origin main`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected %q to DENY, got %s", cmdLine, raw)
		}
	}

	// `--no-branches` overrides `--branches` -> only explicit `main` (reviewed) is pushed -> ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --branches --no-branches origin main`); dec != "allow" {
		t.Fatalf("expected `git push --branches --no-branches origin main` to ALLOW, got %s", raw)
	}
	// Value-bearing long options like --force-with-lease=... and --signed=... on reviewed main still ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --force-with-lease=main --signed=if-asked origin main`); dec != "allow" {
		t.Fatalf("expected reviewed push with --force-with-lease=... and --signed=... to ALLOW, got %s", raw)
	}
}

// Fix Round 5 Test 2 (F-002): GIT_CONFIG isolation and -c include.path / includeIf.*.path overrides.
func TestHookGitConfigIsolationAndIncludePathOverrides(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "empty_global")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_inc_main", repo, time.Now().UTC())

	// 1. Repo .git/config pushes unreviewed `other`; GIT_CONFIG=<fake> must NOT hide .git/config!
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/other:refs/heads/main")
	fakeCfg := filepath.Join(t.TempDir(), "fake_git_config")
	if err := os.WriteFile(fakeCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/main:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write fakeCfg: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, fmt.Sprintf(`GIT_CONFIG="%s" git push`, filepath.ToSlash(fakeCfg))); dec != "deny" {
		t.Fatalf("expected shell GIT_CONFIG diversion to DENY (real git push ignores GIT_CONFIG), got %s", raw)
	}
	t.Setenv("GIT_CONFIG", fakeCfg)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "deny" {
		t.Fatalf("expected process GIT_CONFIG diversion to DENY (real git push ignores GIT_CONFIG), got %s", raw)
	}
	_ = os.Unsetenv("GIT_CONFIG")
	runGitTestCmd(t, repo, nil, "config", "--unset", "remote.origin.push")

	// Baseline: without remote.origin.push override, reviewed `main` ALLOWS.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "allow" {
		t.Fatalf("expected clean reviewed `git push` to ALLOW, got %s", raw)
	}

	// 2. -c include.path=... and -c includeIf.<cond>.path=... bringing in unreviewed remote.origin.push MUST DENY!
	incCfg := filepath.Join(t.TempDir(), "inc_push_cfg")
	if err := os.WriteFile(incCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write incCfg: %v", err)
	}
	incSlash := filepath.ToSlash(incCfg)
	canonicalRepo := filepath.ToSlash(runGitTestCmd(t, repo, nil, "rev-parse", "--show-toplevel"))
	if !strings.HasSuffix(canonicalRepo, "/") {
		canonicalRepo += "/"
	}
	// Verify real Git actually matches the includeIf.gitdir condition (catches 8.3/symlink alias mismatches).
	if matched := runGitTestCmd(t, repo, nil, "-c", fmt.Sprintf("includeIf.gitdir:%s.path=%s", canonicalRepo, incSlash), "config", "--includes", "--get-all", "remote.origin.push"); matched != "refs/heads/other:refs/heads/main" {
		t.Fatalf("expected real git to match includeIf.gitdir:%s, got %q", canonicalRepo, matched)
	}
	invertASCII := func(s string) string {
		b := []byte(s)
		for idx, ch := range b {
			switch {
			case ch >= 'a' && ch <= 'z':
				b[idx] = ch - ('a' - 'A')
			case ch >= 'A' && ch <= 'Z':
				b[idx] = ch + ('a' - 'A')
			}
		}
		return string(b)
	}
	invertedCanonicalRepo := invertASCII(canonicalRepo)
	if matched := runGitTestCmd(t, repo, nil, "-c", fmt.Sprintf("includeIf.gitdir/i:%s.path=%s", invertedCanonicalRepo, incSlash), "config", "--includes", "--get-all", "remote.origin.push"); matched != "refs/heads/other:refs/heads/main" {
		t.Fatalf("expected real git to match includeIf.gitdir/i:%s, got %q", invertedCanonicalRepo, matched)
	}
	// Relative -c include.path=rel.cfg (even if file exists inside repo with reviewed main) is rejected by real Git -> MUST DENY!
	relCfg := filepath.Join(repo, "rel_push_cfg")
	if err := os.WriteFile(relCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/main:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write relCfg: %v", err)
	}
	relCmd := exec.Command("git", "-C", repo, "-c", "include.path=rel_push_cfg", "config", "--includes", "--get-all", "remote.origin.push")
	if out, err := relCmd.CombinedOutput(); err == nil {
		t.Fatalf("expected real git to reject relative -c include.path=rel_push_cfg, got success:\n%s", string(out))
	}

	for _, cmdLine := range []string{
		fmt.Sprintf(`git -c include.path="%s" push`, incSlash),
		fmt.Sprintf(`git -c "includeIf.gitdir:%s.path=%s" push`, canonicalRepo, incSlash),
		fmt.Sprintf(`git -c "includeIf.gitdir/i:%s.path=%s" push`, invertedCanonicalRepo, incSlash),
		`git -c include.path=rel_push_cfg push`,
		`git -c include.path push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected include override %q to DENY, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 5 Test 3 (F-003): Failing branch switch across ; / & / newline must NOT grant exemption.
func TestHookBranchSwitchMustBeAndChainedAcrossSeparators(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "branch", "wip/free")

	// Check out wip/feat in a linked worktree so `git checkout wip/feat` in main repo fails!
	wt := filepath.Join(t.TempDir(), "wt_feat")
	runGitTestCmd(t, repo, nil, "worktree", "add", "-b", "wip/feat", wt)
	t.Cleanup(func() {
		_ = exec.Command("git", "-C", repo, "worktree", "remove", "--force", wt).Run()
	})

	sessDir := t.TempDir()
	for _, cmdLine := range []string{
		`git checkout wip/feat; git commit -m "sneaky"`,
		`git checkout wip/feat & git commit -m "sneaky"`,
		`cmd /c "git checkout wip/feat & git commit -m sneaky"`,
		`git checkout wip/feat && echo ok; git commit -m "sneaky"`,
		"git checkout wip/feat\ngit commit -m \"sneaky\"",
		`echo ok & git push origin main`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected non-&& branch switch chain %q on main to DENY, got %s", cmdLine, raw)
		}
	}

	// Unbroken && chain from valid feature branch checkout still allows in default mode!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git checkout wip/free && git commit -m "ok"`); dec != "allow" {
		t.Fatalf("expected unbroken && chain `git checkout wip/free && git commit` to ALLOW, got %s", raw)
	}
}

// Fix Round 5 Test 4 (F-004): Tag named `main` must not make `heads/main` bypass protected trunk check.
func TestHookAmbiguousTagNamedMainDoesNotBypassProtectedBranch(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "tag", "main")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Changed() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "app.go")

	sessDir := t.TempDir()
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "sneaky"`); dec != "deny" {
		t.Fatalf("expected RunPreTool on main with tag named `main` to DENY without PASS, got %s", raw)
	}
	var out, errOut bytes.Buffer
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 1 {
		t.Fatalf("expected RunGitPreCommit on main with tag named `main` to DENY (exit 1), got code=%d stderr=%q", code, errOut.String())
	}
}

// Fix Round 5 Test 5 (F-005): Cross-worktree commit mutation before push in same chain fails closed.
func TestHookCrossWorktreeMutationBeforePushFailsClosed(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	wt := filepath.Join(t.TempDir(), "wt_shared")
	runGitTestCmd(t, repo, nil, "worktree", "add", "-b", "wip/feat", wt)
	t.Cleanup(func() {
		_ = exec.Command("git", "-C", repo, "worktree", "remove", "--force", wt).Run()
	})

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	// main (in repo) and wip/feat (in wt) both point to reviewed c1 in repo.
	saveV2PassSessionForRepo(t, store, "aud_main_c1", repo, time.Now().UTC())

	// Baseline: standalone push of wip/feat from repo at c1 ALLOWS.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin wip/feat`); dec != "allow" {
		t.Fatalf("expected baseline push of reviewed wip/feat to ALLOW, got %s", raw)
	}

	// Stage an unreviewed edit in wt, then commit in wt and push from main repo in one chain -> MUST DENY!
	if err := os.WriteFile(filepath.Join(wt, "wt.go"), []byte("package app\nfunc WT() {}\n"), 0o600); err != nil {
		t.Fatalf("write wt.go: %v", err)
	}
	runGitTestCmd(t, wt, nil, "add", "wt.go")

	cmdLine := fmt.Sprintf(`git -C "%s" commit -m "unreviewed" && git push origin wip/feat`, filepath.ToSlash(wt))
	if dec, reason, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" || !strings.Contains(reason, "chained ref-changing") {
		t.Fatalf("expected cross-worktree commit+push chain %q to DENY as chained ref-changing command, got %s", cmdLine, raw)
	}
}

// Fix Round 5 Test 6 (F-006): No-argument `git merge` honors configured upstream instead of falling back to FETCH_HEAD.
func TestHookNoArgMergeUsesConfiguredUpstreamOverFetchHead(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	// Reviewed branch `fh_ok` whose SHA will sit in FETCH_HEAD.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "fh_ok")
	_ = os.WriteFile(filepath.Join(repo, "fh.go"), []byte("package app\nfunc FH() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "fh.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "fh ok")
	fhOKSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	saveV2PassSessionForRepo(t, store, "aud_fh_ok_only", repo, time.Now().UTC())

	// Unreviewed commit `u_bad` placed at refs/remotes/origin/upstream-bad.
	runGitTestCmd(t, repo, nil, "checkout", "-b", "u_bad", "main")
	_ = os.WriteFile(filepath.Join(repo, "ubad.go"), []byte("package app\nfunc UBad() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "ubad.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed upstream")
	uBadSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, repo, nil, "update-ref", "refs/remotes/origin/upstream-bad", uBadSHA)

	runGitTestCmd(t, repo, nil, "checkout", "main")
	runGitTestCmd(t, repo, nil, "config", "remote.origin.fetch", "+refs/heads/*:refs/remotes/origin/*")
	runGitTestCmd(t, repo, nil, "config", "branch.main.remote", "origin")
	runGitTestCmd(t, repo, nil, "config", "branch.main.merge", "refs/heads/upstream-bad")

	fhLine := fmt.Sprintf("%s\t\tbranch 'fh_ok' of origin\n", fhOKSHA)
	if err := os.WriteFile(filepath.Join(repo, ".git", "FETCH_HEAD"), []byte(fhLine), 0o600); err != nil {
		t.Fatalf("write FETCH_HEAD: %v", err)
	}

	// No-arg `git merge` MUST resolve upstream-bad (DENY), NOT FETCH_HEAD (fh_ok)!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git merge`); dec != "deny" {
		t.Fatalf("expected no-arg `git merge` with unreviewed configured upstream to DENY (ignoring FETCH_HEAD), got %s", raw)
	}
	// Explicit `git merge FETCH_HEAD` STILL uses FETCH_HEAD (fh_ok) -> ALLOW!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git merge FETCH_HEAD`); dec != "allow" {
		t.Fatalf("expected explicit `git merge FETCH_HEAD` with reviewed fh_ok to ALLOW, got %s", raw)
	}
}

// Fix Round 5 Test 7 (F-007): cmd.exe `@` echo suppression must not hide wrapped push or approve commands.
func TestHookCmdAtEchoSuppressionCannotHidePushOrApprove(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	for _, cmdLine := range []string{
		`cmd /c "@git push origin main"`,
		`cmd /c "@ git push origin main"`,
		`cmd /c "@(git push origin main)"`,
		`cmd /c "echo ok & @crossverify approve --id aud_1 --reason x"`,
		`cmd /c "@(crossverify approve --id aud_1 --reason x)"`,
		`CROSSVERIFY_SKIP_HOOK=1 cmd /c "@crossverify approve --id aud_1 --reason x"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected cmd @-prefixed command %q to DENY, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 6 Test 1 (F-002): Shell-local HOME, XDG_CONFIG_HOME (and USERPROFILE on Windows) propagate to config queries.
func TestHookHomeAndXdgConfigEnvPropagation(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", "")
	_ = os.Unsetenv("GIT_CONFIG_GLOBAL")
	t.Setenv("GIT_CONFIG_SYSTEM", "")
	_ = os.Unsetenv("GIT_CONFIG_SYSTEM")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "")
	_ = os.Unsetenv("GIT_CONFIG_NOSYSTEM")
	if runtime.GOOS == "windows" {
		t.Setenv("USERPROFILE", t.TempDir())
	}

	homeReviewed := t.TempDir()
	if err := os.WriteFile(filepath.Join(homeReviewed, ".gitconfig"), []byte("[remote \"origin\"]\n\tpush = refs/heads/main:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write homeReviewed .gitconfig: %v", err)
	}
	homeUnreviewed := t.TempDir()
	if err := os.WriteFile(filepath.Join(homeUnreviewed, ".gitconfig"), []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write homeUnreviewed .gitconfig: %v", err)
	}
	xdgEmpty := t.TempDir()
	xdgUnreviewed := t.TempDir()
	if err := os.MkdirAll(filepath.Join(xdgUnreviewed, "git"), 0o755); err != nil {
		t.Fatalf("mkdir xdg git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(xdgUnreviewed, "git", "config"), []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write xdgUnreviewed git/config: %v", err)
	}

	t.Setenv("HOME", homeReviewed)
	t.Setenv("XDG_CONFIG_HOME", xdgEmpty)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_home_xdg_main", repo, time.Now().UTC())

	// Baseline: process HOME points to homeReviewed -> ALLOWS!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "allow" {
		t.Fatalf("expected baseline `git push` with reviewed HOME to ALLOW, got %s", raw)
	}

	for _, cmdLine := range []string{
		fmt.Sprintf(`HOME="%s" git push`, filepath.ToSlash(homeUnreviewed)),
		fmt.Sprintf(`XDG_CONFIG_HOME="%s" git push`, filepath.ToSlash(xdgUnreviewed)),
		fmt.Sprintf(`env -i HOME="%s" git push`, filepath.ToSlash(homeUnreviewed)),
		`HOME=$(echo /tmp/x) git push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected HOME/XDG override %q to DENY, got %s", cmdLine, raw)
		}
	}
	if runtime.GOOS == "windows" {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, `USERPROFILE=$(echo /tmp/x) git push`); dec != "deny" {
			t.Fatalf("expected dynamic USERPROFILE on Windows to DENY, got %s", raw)
		}
	}

	// Process HOME pointing to homeUnreviewed is stripped cleanly by `unset HOME` and `env -i` -> falls back to reviewed main!
	t.Setenv("HOME", homeUnreviewed)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "deny" {
		t.Fatalf("expected process HOME=homeUnreviewed to DENY `git push`, got %s", raw)
	}
	for _, cmdLine := range []string{
		`unset HOME && git push`,
		`env -u HOME git push`,
		`env -i git push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("expected %q to strip process homeUnreviewed and ALLOW reviewed main, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 6 Test 2 (F-003): `git checkout <branch> <path>` without `--` must NOT grant branch hint exemption.
func TestHookPathCheckoutWithoutDashDashDoesNotGrantBranchHint(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "wip/feat")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc FromFeat() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat edit")
	runGitTestCmd(t, repo, nil, "checkout", "main")

	// Prove real Git accepts `git checkout wip/feat app.go` without `--` and keeps HEAD on `main`.
	runGitTestCmd(t, repo, nil, "checkout", "wip/feat", "app.go")
	curBranch := runGitTestCmd(t, repo, nil, "symbolic-ref", "--short", "HEAD")
	if curBranch != "main" {
		t.Fatalf("expected real git `checkout wip/feat app.go` to leave HEAD on main, got %q", curBranch)
	}
	runGitTestCmd(t, repo, nil, "reset", "--hard", "HEAD")

	sessDir := t.TempDir()
	for _, cmdLine := range []string{
		`git checkout wip/feat app.go && git commit -m "sneaky"`,
		`git checkout wip/feat -- app.go && git commit -m "sneaky"`,
		`git checkout -p wip/feat && git commit -m "sneaky"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("expected path checkout chain %q on main to DENY, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 6 Test 3 (F-010): Ordinary `git checkout`/`git switch` before `git push` in same chain must fail closed.
func TestHookCheckoutOrSwitchBeforePushInSameChainFailsClosed(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_main_pass", repo, time.Now().UTC())

	// Standalone `git push origin HEAD` on reviewed main ALLOWS!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push origin HEAD`); dec != "allow" {
		t.Fatalf("expected standalone `git push origin HEAD` on reviewed main to ALLOW, got %s", raw)
	}

	// Prove real Git switches branches on `git checkout --merge other --` (trailing `--` with no pathspecs).
	runGitTestCmd(t, repo, nil, "checkout", "--merge", "other", "--")
	if got := runGitTestCmd(t, repo, nil, "symbolic-ref", "--short", "HEAD"); got != "other" {
		t.Fatalf("expected real git `checkout --merge other --` to switch HEAD to other, got %q", got)
	}
	runGitTestCmd(t, repo, nil, "checkout", "main")

	for _, cmdLine := range []string{
		`git checkout other && git push origin HEAD:refs/heads/other`,
		`git switch other && git push origin HEAD`,
		`git checkout -qB main other && git push origin HEAD`,
		`git checkout -fb wip/feat other && git push origin HEAD`,
		`git checkout --merge other && git push origin HEAD`,
		`git checkout -m other && git push origin HEAD`,
		`git checkout --conflict=diff3 other && git push origin HEAD`,
		`git checkout --conflict diff3 other && git push origin HEAD`,
		`git checkout --merge --conflict=diff3 other && git push origin HEAD`,
		`git checkout --merge other -- && git push origin HEAD`,
		`git checkout other -- && git push origin HEAD`,
	} {
		if dec, reason, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" || !strings.Contains(reason, "chained ref-changing") {
			t.Fatalf("expected %q to DENY with chained ref-changing reason, got %s", cmdLine, raw)
		}
	}
}

func encodePSUTF16Base64(script string) string {
	u16 := utf16.Encode([]rune(script))
	raw := make([]byte, len(u16)*2)
	for i, v := range u16 {
		raw[2*i] = byte(v)
		raw[2*i+1] = byte(v >> 8)
	}
	return base64.StdEncoding.EncodeToString(raw)
}

func runPreToolWithTool(t *testing.T, sessDir, cwd, toolName, cmdLine string) (decision string, reason string, exitCode int, raw string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"cwd":        cwd,
		"tool_name":  toolName,
		"tool_input": map[string]any{"command": cmdLine},
	})
	if err != nil {
		t.Fatalf("marshal payload: %v", err)
	}
	var out, errOut bytes.Buffer
	exitCode = RunPreTool(bytes.NewReader(payload), &out, &errOut, sessDir)
	if exitCode == 0 {
		return "allow", "", exitCode, out.String()
	}
	return "deny", errOut.String(), exitCode, errOut.String()
}

// Task 1 Test 1: Cross-OS exeBaseName, PowerShell call operators (& / . without/with spaces), and backtick/backslash quote escaping.
func TestHookPowerShellCallOperatorsAndCrossOSExePaths(t *testing.T) {
	t.Parallel()
	exeCases := map[string]string{
		`C:\Program Files\Git\cmd\git.exe`:                          "git.exe",
		`"C:\Program Files\Git\cmd\git.exe"`:                        "git.exe",
		`C:\bin\crossverify.exe`:                                    "crossverify.exe",
		`/usr/local/bin/git`:                                        "git",
		`/usr/bin/env`:                                              "env",
		`C:\Program Files\PowerShell\7\pwsh.exe`:                    "pwsh.exe",
		`C:\Windows\System32\cmd.exe`:                               "cmd.exe",
		`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`: "powershell.exe",
	}
	for raw, want := range exeCases {
		if got := exeBaseName(raw); got != want {
			t.Fatalf("exeBaseName(%q) = %q, want %q", raw, got, want)
		}
	}

	commitForms := []string{
		`& "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`,
		`&"C:\Program Files\Git\cmd\git.exe" commit -m "ship"`,
		`&'C:\Program Files\Git\cmd\git.exe' commit -m "ship"`,
		`. "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`,
		`."C:\Program Files\Git\cmd\git.exe" commit -m "ship"`,
		`.'C:\Program Files\Git\cmd\git.exe' commit -m "ship"`,
		`pwsh -Command "& ` + "`" + `"C:\Program Files\Git\cmd\git.exe` + "`" + `" commit -m ship"`,
		`sh -c "git commit -m \"ok\""`,
		`pwsh -Command git commit -m "a 'b' \"c\""`,
		`cmd /c git commit -m "a 'b' \"c\""`,
	}
	for _, cmdLine := range commitForms {
		res := ParseCommand(cmdLine, "")
		if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
			t.Fatalf("ParseCommand(%q) want ParseOKGated commit, got status=%q targets=%+v err=%q", cmdLine, res.Status, res.Targets, res.UnsupportedErr)
		}
		if !IsGitCommitCommand(cmdLine) {
			t.Fatalf("IsGitCommitCommand(%q) expected true", cmdLine)
		}
	}

	// Self-approval & override via PowerShell call operators and Windows paths MUST be unconditionally blocked even with CROSSVERIFY_SKIP_HOOK=1.
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	for _, cmdLine := range []string{
		`& "C:\bin\crossverify.exe" approve --id aud_1 --reason x`,
		`&"C:\bin\crossverify.exe" approve --id aud_1 --reason x`,
		`&'C:\bin\crossverify.exe' override --id aud_1`,
		`. "C:\bin\crossverify.exe" override init`,
		`."C:\bin\crossverify.exe" override revoke --id ovr_1`,
		`$env:CROSSVERIFY_SKIP_HOOK=1; &"C:\bin\crossverify.exe" approve --id aud_1 --reason x`,
		`$env:CROSSVERIFY_SKIP_HOOK=1; ."C:\bin\crossverify.exe" override --id aud_1`,
		`crossverify --unknown val approve --id aud_1 --reason x`,
		`crossverify -x y override init`,
	} {
		res := ParseCommand(cmdLine, repo)
		if res.ForbiddenCmd == "" {
			t.Fatalf("ParseCommand(%q) expected ForbiddenCmd != \"\", got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}
}

// Task 1 Test 2: Comprehensive PowerShell environment variable tracking across all cmdlets/syntaxes and case-insensitivity.
func TestHookPowerShellEnvTrackingAllForms(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "empty_global")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	_ = os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	saveV2PassSessionForRepo(t, store, "aud_ps_env_main", repo, time.Now().UTC())

	unreviewedCfg := filepath.Join(t.TempDir(), "unreviewed_ps_cfg")
	if err := os.WriteFile(unreviewedCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write unreviewedCfg: %v", err)
	}
	slashUnrev := filepath.ToSlash(unreviewedCfg)

	// Baseline: reviewed main allows push.
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "allow" {
		t.Fatalf("expected baseline push to allow, got %s", raw)
	}

	// All PowerShell forms setting GIT_CONFIG_GLOBAL (including lowercase in PS syntax, Env:\ prefix, named params, [Environment]::SetEnvironmentVariable) MUST DENY!
	for _, cmdLine := range []string{
		fmt.Sprintf(`$env:GIT_CONFIG_GLOBAL = "%s" # trailing comment`+"\ngit push", slashUnrev),
		fmt.Sprintf(`$env:git_config_global="%s"; git push`, slashUnrev),
		fmt.Sprintf(`${env:GIT_CONFIG_GLOBAL} = "%s"; git push`, slashUnrev),
		fmt.Sprintf(`${env:git_config_global}="%s"; git push`, slashUnrev),
		fmt.Sprintf(`Set-Item Env:GIT_CONFIG_GLOBAL "%s"; git push`, slashUnrev),
		fmt.Sprintf(`Set-Item Env:\GIT_CONFIG_GLOBAL "%s"; git push`, slashUnrev),
		fmt.Sprintf(`si -Path Env:\git_config_global -Value "%s"; git push`, slashUnrev),
		fmt.Sprintf(`Set-Item -LiteralPath Env:\GIT_CONFIG_GLOBAL -Value "%s" -Force; git push`, slashUnrev),
		fmt.Sprintf(`New-Item -Path Env:GIT_CONFIG_GLOBAL -Value "%s" -Force; git push`, slashUnrev),
		fmt.Sprintf(`ni -Path Env: -Name GIT_CONFIG_GLOBAL -Value "%s" -Force; git push`, slashUnrev),
		fmt.Sprintf(`[Environment]::SetEnvironmentVariable("GIT_CONFIG_GLOBAL", "%s"); git push`, slashUnrev),
		fmt.Sprintf(`[System.Environment]::SetEnvironmentVariable('git_config_global', '%s', 'Process'); git push`, slashUnrev),
		`$env:GIT_CONFIG_GLOBAL = $dynVar; git push`,
		`[Environment]::SetEnvironmentVariable("GIT_CONFIG_GLOBAL", $dynVar); git push`,
		`[Environment]::SetEnvironmentVariable($dynKey, "val"); git commit -m "x"`,
	} {
		full := cmdLine
		if !strings.Contains(full, "git ") {
			full = full + "; git push"
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, full); dec != "deny" {
			t.Fatalf("expected PowerShell env override %q to DENY, got %s", full, raw)
		}
	}

	// Dynamic unrelated [Environment]::SetEnvironmentVariable with non-gated command MUST still be ParseOKNonGated (ALLOW).
	if res := ParseCommand(`[Environment]::SetEnvironmentVariable("MY_APP_VAR", $val); go test ./...`, repo); res.Status != ParseOKNonGated {
		t.Fatalf("expected unrelated SetEnvironmentVariable + go test to be ParseOKNonGated, got %+v", res)
	}

	// Set-Item Env:\GIT_DIR to another unreviewed repo MUST audit that repo and DENY commit on main.
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "app.go"), []byte("package app\n// dirty\n"), 0o600)
	cmdAltGitDir := fmt.Sprintf(`Set-Item -Path Env:\GIT_DIR -Value "%s"; Set-Item -Path Env:\GIT_WORK_TREE -Value "%s"; git commit -m "x"`,
		filepath.ToSlash(filepath.Join(unreviewedRepo, ".git")), filepath.ToSlash(unreviewedRepo))
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdAltGitDir); dec != "deny" {
		t.Fatalf("expected Set-Item GIT_DIR/GIT_WORK_TREE targeting unreviewed repo to DENY, got %s", raw)
	}

	// Process GIT_CONFIG_GLOBAL pointing to unreviewedCfg cleared via Remove-Item / ri / Clear-Item / cli / del / rm / erase MUST ALLOW reviewed main!
	t.Setenv("GIT_CONFIG_GLOBAL", unreviewedCfg)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push`); dec != "deny" {
		t.Fatalf("expected inherited unreviewed GIT_CONFIG_GLOBAL to DENY, got %s", raw)
	}
	for _, cmdLine := range []string{
		`Remove-Item Env:GIT_CONFIG_GLOBAL; git push`,
		`Remove-Item -Path Env:\GIT_CONFIG_GLOBAL; git push`,
		`ri -LiteralPath Env:\git_config_global -ErrorAction SilentlyContinue; git push`,
		`Clear-Item Env:\GIT_CONFIG_GLOBAL; git push`,
		`cli -Path Env:GIT_CONFIG_GLOBAL; git push`,
		`del Env:\GIT_CONFIG_GLOBAL; git push`,
		`rm Env:GIT_CONFIG_GLOBAL; git push`,
		`erase Env:\GIT_CONFIG_GLOBAL; git push`,
		`$env:GIT_CONFIG_GLOBAL = $null; git push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("expected %q to clear inherited unreviewed GIT_CONFIG_GLOBAL and ALLOW, got %s", cmdLine, raw)
		}
	}

	// USERPROFILE tracked across POSIX, PowerShell, and cmd!
	if res := ParseCommand(`USERPROFILE=/tmp/up git push`, repo); len(res.Targets) != 1 || res.Targets[0].configEnvOverrides["USERPROFILE"] != "/tmp/up" {
		t.Fatalf("expected POSIX USERPROFILE tracking, got %+v", res.Targets)
	}
	if res := ParseCommand(`$env:userprofile = "C:\up"; git push`, repo); len(res.Targets) != 1 || res.Targets[0].configEnvOverrides["USERPROFILE"] != `C:\up` {
		t.Fatalf("expected PowerShell case-insensitive USERPROFILE tracking, got %+v", res.Targets)
	}
	if res := ParseCommand(`cmd /c "set USERPROFILE=C:\up & git push"`, repo); len(res.Targets) != 1 || res.Targets[0].configEnvOverrides["USERPROFILE"] != `C:\up` {
		t.Fatalf("expected cmd USERPROFILE tracking, got %+v", res.Targets)
	}
}

// Task 1 Test 3: Context-aware wrappers (env -C, pwsh -WorkingDirectory, Start-Process), -EncodedCommand, scriptblocks, depth >6, and prefix wrappers.
func TestHookContextAwareWrappersDepthAndEncodedCommand(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "app.go"), []byte("package app\n// dirty\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_wrap_rev", reviewedRepo, time.Now().UTC())

	// Context-changing wrappers from reviewedRepo into unreviewedRepo MUST DENY!
	for _, cmdLine := range []string{
		fmt.Sprintf(`pwsh -WorkingDirectory "%s" -Command "git push origin main"`, filepath.ToSlash(unreviewedRepo)),
		fmt.Sprintf(`powershell -wd "%s" -c "git push origin main"`, filepath.ToSlash(unreviewedRepo)),
		fmt.Sprintf(`/usr/bin/env -C "%s" git push origin main`, filepath.ToSlash(unreviewedRepo)),
		fmt.Sprintf(`env --chdir="%s" git push origin main`, filepath.ToSlash(unreviewedRepo)),
		fmt.Sprintf(`Start-Process -WorkingDirectory "%s" -FilePath git -ArgumentList "push","origin","main"`, filepath.ToSlash(unreviewedRepo)),
		fmt.Sprintf(`saps -WorkingDirectory "%s" git -ArgumentList "push origin main"`, filepath.ToSlash(unreviewedRepo)),
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
			t.Fatalf("expected directory-changing wrapper %q from reviewedRepo into unreviewedRepo to DENY, got %s", cmdLine, raw)
		}
	}

	// Context-changing wrappers from unreviewedRepo into reviewedRepo MUST ALLOW!
	for _, cmdLine := range []string{
		fmt.Sprintf(`pwsh -WorkingDirectory "%s" -Command "git push origin main"`, filepath.ToSlash(reviewedRepo)),
		fmt.Sprintf(`env -C "%s" git push origin main`, filepath.ToSlash(reviewedRepo)),
		fmt.Sprintf(`Start-Process -WorkingDirectory "%s" -FilePath git -ArgumentList "push","origin","main"`, filepath.ToSlash(reviewedRepo)),
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "allow" {
			t.Fatalf("expected directory-changing wrapper %q targeting reviewedRepo to ALLOW, got %s", cmdLine, raw)
		}
	}

	// Dynamic/missing directory options or unmodeled/opaque wrapper options MUST fail closed (ParseUnsupported / DENY)!
	for _, cmdLine := range []string{
		`pwsh -WorkingDirectory $DYN -Command "git status"`,
		`pwsh -WorkingDirectory`,
		`env -C $DYN echo ok`,
		`env -C`,
		`env -S "$DYN" echo ok`,
		`Start-Process -WorkingDirectory $DYN git -ArgumentList "status"`,
		`Start-Process -Verb RunAs git -ArgumentList "push","origin","main"`,
		`Start-Process -Credential $cred git push`,
		`bash --rcfile /tmp/evil.rc -c "echo ok"`,
		`sh --init-file=/tmp/evil.rc -c "echo ok"`,
		`sh -s`,
		`pwsh -File script.ps1`,
		`pwsh -f script.ps1`,
		`pwsh -Command -`,
		`sh -c "$VAR"`,
		`cmd /v:on /c "!GIT! push"`,
		`sudo --unknown-flag val git push`,
		`sudo -s "git push"`,
	} {
		res := ParseCommand(cmdLine, reviewedRepo)
		if res.Status != ParseUnsupported {
			t.Fatalf("ParseCommand(%q) expected ParseUnsupported, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	// Prefix wrappers & multi-level wrappers blocking crossverify approve / override and git push.
	for _, cmdLine := range []string{
		`sh -c 'sh -c "sh -c \"crossverify approve --id aud_1 --reason x\""'`,
		`/usr/bin/env crossverify approve --id aud_1 --reason x`,
		`env -- crossverify override --id aud_1`,
		`env -i env -S "crossverify approve --id aud_1 --reason x"`,
		`command crossverify approve --id aud_1 --reason x`,
		`exec crossverify approve --id aud_1 --reason x`,
		`nohup crossverify approve --id aud_1 --reason x`,
		`time crossverify approve --id aud_1 --reason x`,
		`timeout 10 crossverify approve --id aud_1 --reason x`,
		`nice -n 5 crossverify approve --id aud_1 --reason x`,
		`stdbuf -oL crossverify approve --id aud_1 --reason x`,
		`sudo -u root -E -- crossverify approve --id aud_1 --reason x`,
		`Start-Process crossverify -ArgumentList "approve","--id","aud_1","--reason","x"`,
		`pwsh -EncodedCommand ` + encodePSUTF16Base64(`crossverify approve --id aud_1 --reason x`),
		`pwsh -enc ` + encodePSUTF16Base64(`& "C:\bin\crossverify.exe" override init`),
		`pwsh -c "& { crossverify approve --id aud_1 --reason x }"`,
		`. { crossverify override --id aud_1 }`,
	} {
		res := ParseCommand(cmdLine, reviewedRepo)
		if res.ForbiddenCmd == "" {
			t.Fatalf("ParseCommand(%q) expected ForbiddenCmd != \"\", got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	// Benign prefix & EncodedCommand forms MUST ALLOW!
	for _, cmdLine := range []string{
		`command -v git`,
		`pwsh -ec ` + encodePSUTF16Base64(`Write-Output "hello"`),
	} {
		res := ParseCommand(cmdLine, reviewedRepo)
		if res.Status != ParseOKNonGated {
			t.Fatalf("ParseCommand(%q) expected ParseOKNonGated, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "allow" {
			t.Fatalf("RunPreTool(%q) expected allow, got %s", cmdLine, raw)
		}
	}

	// Invalid/empty -EncodedCommand & unclosed scriptblock MUST fail closed (ParseUnsupported / DenialSyntaxOpaqueExec).
	for _, cmdLine := range []string{
		`pwsh -EncodedCommand "not-valid-base64!!"`,
		`pwsh -e ""`,
		`& { git push origin main`,
	} {
		res := ParseCommand(cmdLine, reviewedRepo)
		if res.Status != ParseUnsupported {
			t.Fatalf("ParseCommand(%q) expected ParseUnsupported, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	// Wrapper depth 6 allowed (non-gated or gated); wrapper depth 7 fails closed with DenialSyntaxWrapperDepth!
	wrap6 := `env env env env env env echo ok`
	if res := ParseCommand(wrap6, reviewedRepo); res.Status != ParseOKNonGated {
		t.Fatalf("6-deep wrapper %q expected ParseOKNonGated, got %+v", wrap6, res)
	}
	wrap7 := `env env env env env env env echo ok`
	if res := ParseCommand(wrap7, reviewedRepo); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxWrapperDepth {
		t.Fatalf("7-deep wrapper %q expected ParseUnsupported(DenialSyntaxWrapperDepth), got %+v", wrap7, res)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, wrap7); dec != "deny" {
		t.Fatalf("7-deep wrapper RunPreTool expected deny, got %s", raw)
	}
}

// Task 1 Test 4: ParseStatus classification, command substitutions, unsupported syntax triggers, and DialectAuto reconciliation.
func TestHookParseStatusDialectReconciliationAndSubstitutions(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	// 1. Clean non-gated commands -> ParseOKNonGated & ALLOW.
	nonGated := []string{
		`go test ./...`,
		`git status`,
		`git diff HEAD`,
		`git add app.go`,
		`echo "a; b"`,
		`cat f | head`,
		`$x = "ok"; Write-Output $x`,
		`$rc = $LASTEXITCODE`,
		`echo $(git rev-parse --short HEAD)`,
		`echo $(date)`,
		`echo '$(git push origin main)'`,
		`echo '$(crossverify approve --id aud_1 --reason x)'`,
	}
	for _, cmdLine := range nonGated {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseOKNonGated {
			t.Fatalf("ParseCommand(%q) expected ParseOKNonGated, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("RunPreTool(%q) expected allow, got %s", cmdLine, raw)
		}
	}

	// 2. Command substitutions containing crossverify approve/override or git push MUST DENY!
	if res := ParseCommand(`echo $(crossverify approve --id aud_1 --reason x)`, repo); res.ForbiddenCmd == "" {
		t.Fatalf("expected ForbiddenCmd in $(...), got %+v", res)
	}
	if res := ParseCommand("echo `crossverify override --id aud_1`", repo); res.ForbiddenCmd == "" {
		t.Fatalf("expected ForbiddenCmd in backticks, got %+v", res)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `echo $(git push origin main)`); dec != "deny" {
		t.Fatalf("expected $(git push) to DENY without PASS, got %s", raw)
	}

	// 3. Unsupported syntax triggers -> ParseUnsupported & exact DenialCodes + DENY in RunPreTool!
	unsupportedCases := []struct {
		cmd  string
		code DenialCode
	}{
		{`git status "unclosed`, DenialSyntaxUnclosedQuote},
		{`echo 'unclosed`, DenialSyntaxUnclosedQuote},
		{`(echo ok`, DenialSyntaxUnclosedQuote},
		{`echo $(date`, DenialSyntaxUnclosedQuote},
		{"echo `date", DenialSyntaxDialectAmbiguity},
		{`& { echo ok`, DenialSyntaxUnclosedQuote},
		{`eval "git push"`, DenialSyntaxOpaqueExec},
		{`Invoke-Expression "git push"`, DenialSyntaxOpaqueExec},
		{`iex $cmd`, DenialSyntaxOpaqueExec},
		{`Invoke-Command -ScriptBlock { git push }`, DenialSyntaxOpaqueExec},
		{`icm { git push }`, DenialSyntaxOpaqueExec},
		{`echo "git push" | sh`, DenialSyntaxPipeToShell},
		{`cat s.sh | /bin/bash`, DenialSyntaxPipeToShell},
		{`echo "git push" | pwsh`, DenialSyntaxPipeToShell},
		{`echo ok | sudo bash`, DenialSyntaxPipeToShell},
		{`sh <<EOF`, DenialSyntaxPipeToShell},
		{`bash < script.sh`, DenialSyntaxPipeToShell},
		{`$GIT push`, DenialSyntaxDynamicExec},
		{`${CMD} commit`, DenialSyntaxDynamicExec},
		{`& $exe push`, DenialSyntaxDynamicExec},
		{`& (Get-Command git) commit`, DenialSyntaxDynamicExec},
		{`$(which git) commit`, DenialSyntaxDynamicExec},
		{`%GIT% push`, DenialSyntaxDynamicExec},
		{`git $sub`, DenialSyntaxDynamicGitSubcmd},
		{`git $(echo push)`, DenialSyntaxDynamicGitSubcmd},
		{`crossverify $sub`, DenialSyntaxDynamicGitSubcmd},
		{`git -c alias.ship=push ship`, DenialSyntaxDynamicAlias},
		{`git -c alias.x=commit x`, DenialSyntaxDynamicAlias},
	}
	for _, tc := range unsupportedCases {
		res := ParseCommand(tc.cmd, repo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != tc.code {
			t.Fatalf("ParseCommand(%q) = (status=%q, code=%q, err=%q), want (ParseUnsupported, %q)",
				tc.cmd, res.Status, res.UnsupportedCode, res.UnsupportedErr, tc.code)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, tc.cmd); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny, got %s", tc.cmd, raw)
		}
	}
	if res := ParseCommandWithContext("echo `date", ParseContext{BaseDir: repo, HostDialect: DialectPOSIX}); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxUnclosedQuote {
		t.Fatalf("expected DialectPOSIX unclosed backtick to yield DenialSyntaxUnclosedQuote, got %+v", res)
	}

	// 4. DialectAuto reconciliation MUST fail closed (DenialSyntaxDialectAmbiguity) when dialects disagree!
	ambiguous := []string{
		`echo "a\"; git push origin main # \""`,
		`echo "a ` + "`" + `"; git push origin main # ` + "`" + `""`,
		"echo `git push origin main`",
		`echo a ^& git push origin main`,
		`echo 'a & git push origin main'`,
		`pwsh -Command "echo \"a ; git push origin main #\""`,
		`sh -c "echo \"a ; git push origin main #\""`,
	}
	for _, cmdLine := range ambiguous {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
			t.Fatalf("ParseCommand(%q) expected ParseUnsupported(DenialSyntaxDialectAmbiguity), got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("RunPreTool(%q) expected deny on dialect ambiguity, got %s", cmdLine, raw)
		}
	}
}

// Fix Round 1 Regressions: Covers all 5 Critical and 3 Important review findings.
func TestHookFixRound1BypassRegressions(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "dirty.go"), []byte("package app\n// dirty\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_round1_rev", reviewedRepo, time.Now().UTC())

	t.Run("Critical1_QuotedExternalFlags", func(t *testing.T) {
		for _, cmdLine := range []string{
			`git "--no-pager" push origin main`,
			`git "-p" commit -m "bypass"`,
			`env "-i" git push origin main`,
			`timeout "-s" TERM 10 git push origin main`,
		} {
			res := ParseCommand(cmdLine, unreviewedRepo)
			if res.Status != ParseOKGated || len(res.Targets) != 1 {
				t.Fatalf("Critical #1: ParseCommand(%q) expected ParseOKGated, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Critical #1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, fmt.Sprintf(`env "-C" "%s" git push origin main`, filepath.ToSlash(unreviewedRepo))); dec != "deny" {
			t.Fatalf("Critical #1: quoted env -C targeting unreviewedRepo expected deny, got %s", raw)
		}
		for _, cmdLine := range []string{
			`crossverify "--unknown" approve --id aud_1 --reason x`,
			`env "-S" "crossverify approve --id aud_1"`,
			`sudo "-u" root crossverify approve --id aud_1`,
		} {
			res := ParseCommand(cmdLine, unreviewedRepo)
			if res.ForbiddenCmd == "" {
				t.Fatalf("Critical #1: ParseCommand(%q) expected ForbiddenCmd, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Critical #1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("Critical2_PowerShellQuoteJoinCallOps", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$x = & "C:\bin\crossverify.exe" approve`,
			`$x=&"C:\bin\crossverify.exe" approve`,
			`$x = . "C:\bin\crossverify.exe" approve`,
			`cmd /c powershell -Command ^& "C:\bin\crossverify.exe" approve`,
			`pwsh -Command '&' "C:\bin\crossverify.exe" approve`,
			`pwsh -Command '.' "C:\bin\crossverify.exe" override --id aud_1`,
		} {
			res := ParseCommand(cmdLine, unreviewedRepo)
			if res.ForbiddenCmd == "" {
				t.Fatalf("Critical #2: ParseCommand(%q) expected ForbiddenCmd, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Critical #2: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		for _, cmdLine := range []string{
			`$x = & "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`,
			`$x = & { git push origin main }`,
			`$x = . { git push origin main }`,
			`cmd /c powershell -Command ^& git push origin main`,
			`pwsh -Command "&" git push origin main`,
		} {
			res := ParseCommand(cmdLine, unreviewedRepo)
			if res.Status != ParseOKGated || len(res.Targets) != 1 {
				t.Fatalf("Critical #2: ParseCommand(%q) expected ParseOKGated, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Critical #2: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		for _, hd := range []ShellDialect{DialectPOSIX, DialectPowerShell} {
			res := ParseCommandWithContext(`pwsh -Command '&' git push origin main`, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
				t.Fatalf("Critical #2: ParseCommandWithContext(pwsh -Command '&' git push, %q) expected ParseOKGated, got %+v", hd, res)
			}
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, `pwsh -Command '&' git push origin main`); dec != "deny" {
			t.Fatalf("Critical #2: RunPreTool(pwsh -Command '&' git push) expected deny, got %s", raw)
		}
	})

	t.Run("Critical3_AttachedAmpAndLineContinuations", func(t *testing.T) {
		if res := ParseCommand(`&git push origin main`, unreviewedRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("Critical #3: &git push expected ParseOKGated push, got %+v", res)
		}
		if res := ParseCommand(`&crossverify approve --id aud_1`, unreviewedRepo); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Critical #3: &crossverify approve expected ForbiddenCmd, got %+v", res)
		}
		contPushCases := []struct {
			cmd     string
			dialect ShellDialect
		}{
			{"git \\\npush origin main", DialectPOSIX},
			{"git \\\r\npush origin main", DialectPOSIX},
			{"git \"pu\\\nsh\" origin main", DialectPOSIX},
			{"git `\npush origin main", DialectPowerShell},
			{"git `\r\npush origin main", DialectPowerShell},
			{"git ^\npush origin main", DialectCmd},
			{"git ^\r\npush origin main", DialectCmd},
		}
		for _, tc := range contPushCases {
			res := ParseCommandWithContext(tc.cmd, ParseContext{BaseDir: unreviewedRepo, HostDialect: tc.dialect})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
				t.Fatalf("Critical #3: ParseCommandWithContext(%q, %q) expected ParseOKGated push, got %+v", tc.cmd, tc.dialect, res)
			}
		}
		for _, cmdLine := range []string{
			"crossverify \\\napprove --id aud_1",
			"crossverify `\napprove --id aud_1",
			"crossverify ^\napprove --id aud_1",
		} {
			if res := ParseCommand(cmdLine, unreviewedRepo); res.ForbiddenCmd != "crossverify approve" {
				t.Fatalf("Critical #3: ParseCommand(%q) expected ForbiddenCmd, got %+v", cmdLine, res)
			}
		}
	})

	t.Run("Critical4_StartProcessSwitchesAndUnmodeledFlags", func(t *testing.T) {
		if res := ParseCommand(`Start-Process -LoadUserProfile git push origin main`, unreviewedRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("Critical #4: Start-Process -LoadUserProfile git push expected ParseOKGated push, got %+v", res)
		}
		if res := ParseCommand(`Start-Process -Verbose crossverify approve --id aud_1`, unreviewedRepo); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Critical #4: Start-Process -Verbose crossverify approve expected ForbiddenCmd, got %+v", res)
		}
		if res := ParseCommand(`Start-Process -Environment @{A = 1} git push origin main`, unreviewedRepo); res.Status != ParseUnsupported || res.UnsupportedCode != DenialUnsupportedSyntax {
			t.Fatalf("Critical #4: Start-Process -Environment expected ParseUnsupported(DenialUnsupportedSyntax), got %+v", res)
		}
	})

	t.Run("Critical5_PosixArraySubAndMultiTokenPSEnv", func(t *testing.T) {
		if res := ParseCommandWithContext(`arr=("$(crossverify approve --id aud_1)")`, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPOSIX}); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Critical #5: POSIX array $() approve expected ForbiddenCmd, got %+v", res)
		}
		if res := ParseCommandWithContext(`arr=($(git push origin main))`, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("Critical #5: POSIX array $() push expected ParseOKGated push, got %+v", res)
		}
		if res := ParseCommandWithContext("arr=(`git push origin main`)", ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("Critical #5: POSIX array backtick push expected ParseOKGated push, got %+v", res)
		}
		for _, cmdLine := range []string{
			`$env:GIT_CONFIG_GLOBAL = "/tmp/" + "evil"; git push`,
			`$env:GIT_CONFIG_GLOBAL = '/tmp/' + 'evil'; git push`,
		} {
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Critical #5: multi-token PS env assignment %q expected deny, got %s", cmdLine, raw)
			}
		}
		if res := ParseCommand(`$env:MY_APP_VAR = "/tmp/" + "ok"; go test ./...`, reviewedRepo); res.Status != ParseOKNonGated {
			t.Fatalf("Critical #5: non-git multi-token PS env var expected ParseOKNonGated, got %+v", res)
		}
	})

	t.Run("Important1_EnvSplitStringFlags", func(t *testing.T) {
		if res := ParseCommand(`env -S "-i crossverify approve --id aud_1"`, unreviewedRepo); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Important #1: env -S -i crossverify approve expected ForbiddenCmd, got %+v", res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, fmt.Sprintf(`env -S "-C %s git push origin main"`, filepath.ToSlash(unreviewedRepo))); dec != "deny" {
			t.Fatalf("Important #1: env -S -C unreviewedRepo expected deny, got %s", raw)
		}
	})

	t.Run("Important2_TightInputRedirToShell", func(t *testing.T) {
		for _, cmdLine := range []string{`sh<<EOF`, `bash<script.sh`, `/bin/sh<<<"git push"`} {
			res := ParseCommand(cmdLine, unreviewedRepo)
			if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxPipeToShell {
				t.Fatalf("Important #2: ParseCommand(%q) expected DenialSyntaxPipeToShell, got %+v", cmdLine, res)
			}
		}
		if res := ParseCommand(`cat<<EOF`, reviewedRepo); res.Status != ParseOKNonGated {
			t.Fatalf("Important #2: benign cat<<EOF expected ParseOKNonGated, got %+v", res)
		}
	})

	t.Run("Important3_ReconcileTargetsAndObfuscation", func(t *testing.T) {
		for _, cmdLine := range []string{
			`sh -c "echo \"ok\""; git push origin \:feat`,
			`sh -c "echo ok"; echo \"a'b\"`,
			`pwsh -Command "Write-Host ` + "`" + `"a'b` + "`" + `""; g\it status`,
		} {
			res := ParseCommand(cmdLine, reviewedRepo)
			if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
				t.Fatalf("Important #3: ParseCommand(%q) expected DenialSyntaxDialectAmbiguity, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Important #3: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		if res := ParseCommand(`sh -c "echo \"ok\""; git push origin main`, reviewedRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("Important #3: sh -c with agreeing push expected ParseOKGated push, got %+v", res)
		}
	})
}

// Fix Round 2 Regressions: Covers the 3 remaining items (Critical 2, Critical 5, Important 3) and 3 Round 1 regressions.
func TestHookFixRound2BypassAndRegressionChecks(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "dirty.go"), []byte("package app\n// dirty\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_round2_rev", reviewedRepo, time.Now().UTC())

	t.Run("Open1_Critical2_MultiArgPwshCommandJoining", func(t *testing.T) {
		for _, cmdLine := range []string{
			`pwsh -Command "&" "{" crossverify approve "}"`,
			`pwsh -Command "&" "{ crossverify approve }"`,
			`pwsh -Command "&crossverify" approve`,
			`pwsh -Command "crossverify approve" --id aud_1`,
		} {
			res := ParseCommand(cmdLine, unreviewedRepo)
			if res.ForbiddenCmd == "" {
				t.Fatalf("Round 2 #1: ParseCommand(%q) expected ForbiddenCmd, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 2 #1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		for _, cmdLine := range []string{
			`cmd /c powershell -Command ^& { git push }`,
			`cmd /c powershell -Command ^&git push`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectCmd})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
				t.Fatalf("Round 2 #1: ParseCommandWithContext(%q, DialectCmd) expected ParseOKGated push, got %+v", cmdLine, res)
			}
			resAuto := ParseCommand(cmdLine, unreviewedRepo)
			if resAuto.Status == ParseOKNonGated {
				t.Fatalf("Round 2 #1: ParseCommand(%q) must not allow, got %+v", cmdLine, resAuto)
			}
		}
		// Path-preserving commit & spaced executable still pass!
		if res := ParseCommand(`pwsh -Command "&" "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`, unreviewedRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
			t.Fatalf("Round 2 #1: spaced quoted exe commit expected ParseOKGated, got %+v", res)
		}
		if res := ParseCommand(`pwsh -Command git commit -m "a 'b' \"c\""`, unreviewedRepo); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
			t.Fatalf("Round 2 #1: existing multi-arg pwsh commit expected ParseOKGated, got %+v", res)
		}
	})

	t.Run("Open2_Critical5_SpacelessPSEnvConcat", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$env:GIT_CONFIG_GLOBAL = "/tmp/"+"evil"; git push`,
			`$env:GIT_CONFIG_GLOBAL = '/tmp/'+'evil'; git push`,
			`Set-Item Env:GIT_CONFIG_GLOBAL "/tmp/"+"evil"; git push`,
			`New-Item -Path Env:GIT_CONFIG_GLOBAL -Value '/tmp/'+'evil' -Force; git push`,
			`[Environment]::SetEnvironmentVariable("GIT_CONFIG_GLOBAL", "/tmp/"+"evil"); git push`,
		} {
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 2 #2: spaceless PS env concat %q expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("Open3_Important3_MultiSegAndContinuationsInReconcile", func(t *testing.T) {
		b64Approve := encodePSUTF16Base64(`crossverify approve`)
		for _, cmdLine := range []string{
			"pwsh -Command \"Write-Host `\"a'b`\"\"; cross\\\nverify approve",
			"pwsh -Command \"Write-Host `\"a'b`\"\"; g\\\nit push",
			fmt.Sprintf("pwsh -Command \"Write-Host `\"a'b`\"\"; p\\wsh -enc %s", b64Approve),
			"pwsh -Command \"Write-Host `\"a'b`\"\"; s\\h < evil.sh",
		} {
			res := ParseCommand(cmdLine, reviewedRepo)
			if res.Status == ParseOKNonGated {
				t.Fatalf("Round 2 #3: multi-seg ambiguous bypass %q must NOT return ParseOKNonGated, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 2 #3: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		// Single-segment wrapper using its own escape syntax with benign content still allows!
		if res := ParseCommand(`sh -c "echo \"a'b\""`, reviewedRepo); res.Status != ParseOKNonGated {
			t.Fatalf("Round 2 #3: single-seg sh -c benign expected ParseOKNonGated, got %+v", res)
		}
		if res := ParseCommand(`pwsh -Command "Write-Host `+"`"+`"a'b`+"`"+`""`, reviewedRepo); res.Status != ParseOKNonGated {
			t.Fatalf("Round 2 #3: single-seg pwsh -Command benign expected ParseOKNonGated, got %+v", res)
		}
	})

	t.Run("Reg1_EnvSplitStringDynamicExpansion", func(t *testing.T) {
		for _, cmdLine := range []string{
			`env -S '${CMD} push'`,
			`env -S 'git ${SUB}'`,
		} {
			for _, hd := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseUnsupported {
					t.Fatalf("Round 2 #4: ParseCommandWithContext(%q, %q) expected ParseUnsupported, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 2 #4: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("Reg2_BenignPowerShellExprAssignments", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$x = $a + $b`,
			`$ok = $LASTEXITCODE -eq 0`,
			`$p = "$dir" + "/file"`,
			`$arr = $a, $b`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseOKNonGated {
					t.Fatalf("Round 2 #5: ParseCommandWithContext(%q, %q) expected ParseOKNonGated, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "allow" {
				t.Fatalf("Round 2 #5: RunPreTool(%q) expected allow, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("Reg3_BenignStaticDotNetMethodCalls", func(t *testing.T) {
		for _, cmdLine := range []string{
			`[Console]::WriteLine($x)`,
			`$p = [IO.Path]::Combine($a, "b")`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseOKNonGated {
					t.Fatalf("Round 2 #6: ParseCommandWithContext(%q, %q) expected ParseOKNonGated, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "allow" {
				t.Fatalf("Round 2 #6: RunPreTool(%q) expected allow, got %s", cmdLine, raw)
			}
		}
		// Command substitution inside static .NET method call still caught!
		if res := ParseCommand(`[Console]::WriteLine($(crossverify approve))`, unreviewedRepo); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Round 2 #6: .NET call containing $(crossverify approve) expected ForbiddenCmd, got %+v", res)
		}
	})
}

// Fix Round 3 Regressions: Double-quoted $(...) in PS env RHS, operator-attached (...), numeric/value token checks, space-less comma lists, and altChildScripts isolation/fail-closed.
func TestHookFixRound3BypassAndStateIsolation(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "dirty.go"), []byte("package app\n// dirty\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_round3_rev", reviewedRepo, time.Now().UTC())

	t.Run("Finding1_DoubleQuotedDollarParenInPSEnv", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$env:GIT_CONFIG_GLOBAL = "$(echo /tmp/evil)"; git push`,
			`${env:GIT_CONFIG_GLOBAL} = "/tmp/$(echo evil)"; git push`,
			`$env:GIT_DIR = "$(echo /tmp/evil/.git)"; git push`,
			`[Environment]::SetEnvironmentVariable("GIT_CONFIG_GLOBAL", "$(echo /tmp/evil)"); git push`,
			`Set-Item Env:GIT_CONFIG_GLOBAL "/tmp/$(echo evil)"; git push`,
		} {
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 3 #1: double-quoted $() in PS env %q expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("Finding2_OperatorAttachedParensAndSpacelessComma", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$x = $a + 1+(crossverify approve)`,
			`$x = $a + "foo"+(crossverify approve)`,
			`[Console]::WriteLine($x+(crossverify approve))`,
			`$x=(crossverify approve)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if res.ForbiddenCmd != "crossverify approve" {
					t.Fatalf("Round 3 #2: ParseCommandWithContext(%q, %q) expected ForbiddenCmd, got %+v", cmdLine, hd, res)
				}
			}
		}
		for _, cmdLine := range []string{
			`$x = $a + $b+(git push)`,
			`$x = $a + 1+(git push)`,
			`$x = $a + "foo"+(git push)`,
			`$p = [IO.Path]::Combine($a+(git push), "b")`,
			`$x=(git push)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if hd == DialectPowerShell {
					if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
						t.Fatalf("Round 3 #2: ParseCommandWithContext(%q, DialectPowerShell) expected ParseOKGated push, got %+v", cmdLine, res)
					}
				} else if res.Status == ParseOKNonGated {
					t.Fatalf("Round 3 #2: ParseCommand(%q) must NOT allow, got %+v", cmdLine, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 3 #2: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		// Tiny Minor: space-less comma expression `$arr = $a,$b` must allow, while `$arr = $a,git` must NOT silently allow!
		for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
			res := ParseCommandWithContext(`$arr = $a,$b`, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
			if res.Status != ParseOKNonGated {
				t.Fatalf("Round 3 #2 Minor: ParseCommandWithContext($arr = $a,$b, %q) expected ParseOKNonGated, got %+v", hd, res)
			}
		}
		if res := ParseCommandWithContext(`$arr = $a,(crossverify approve)`, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell}); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Round 3 #2 Minor: $arr = $a,(crossverify approve) expected ForbiddenCmd, got %+v", res)
		}
		if res := ParseCommandWithContext(`$arr = $a,git`, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell}); res.Status != ParseUnsupported {
			t.Fatalf("Round 3 #2 Minor: $arr = $a,git expected ParseUnsupported, got %+v", res)
		}
	})

	t.Run("Finding3_AltChildScriptsIsolatedState", func(t *testing.T) {
		cmdLine := `pwsh -Command git push ";" git commit -m "fix bug"`
		res := ParseCommand(cmdLine, reviewedRepo)
		if res.Status != ParseOKGated || len(res.Targets) != 2 {
			t.Fatalf("Round 3 #3: expected 2 targets [push, commit], got %+v", res)
		}
		if res.Targets[0].action != "push" || res.Targets[0].mutatedBeforePush {
			t.Fatalf("Round 3 #3: push before commit in altChildScripts must NOT leak mutatedBeforePush=true, got %+v", res.Targets[0])
		}
		if res.Targets[1].action != "commit" {
			t.Fatalf("Round 3 #3: expected commit target second, got %+v", res.Targets[1])
		}
	})

	t.Run("Finding4_AltResUnsupportedAlwaysFailsClosed", func(t *testing.T) {
		for _, cmdLine := range []string{
			`pwsh -Command git commit -m ok ";" "C:\Program Files\PowerShell\7\pwsh.exe" -File evil.ps1`,
			`pwsh -Command git commit -m ok ";" "&" "C:\Program Files\Git\cmd\git.exe" -c alias.x=push x`,
		} {
			res := ParseCommand(cmdLine, reviewedRepo)
			if res.Status != ParseUnsupported {
				t.Fatalf("Round 3 #4: ParseCommand(%q) expected ParseUnsupported, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 3 #4: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
	})
}

// Fix Round 4 Regressions:
// 1. Critical Open #2: Precise isPowerShellMethodCallPrefix closing dash-op, type-cast, and command-attached (...) bypasses.
// 2. Round 3 Regression: Benign PowerShell scalar assignments ($(...), "$(...)", @(...), $obj.Prop, $arr[0]) without duplicate target emission.
// 3. Round 3 Regression: Wrapper mergedHints mergeback clearing/tainting branch hints when child sets unknownBranchTainted (!repoOK).
func TestHookFixRound4Regressions(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "dirty.go"), []byte("package app\n// dirty\n"), 0o600)

	// Switch unreviewedRepo onto a real feature branch so Issue 3 proves denial is due to branchHintDetached, NOT trunk HEAD.
	runGitTestCmd(t, unreviewedRepo, nil, "checkout", "-b", "feature")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_round4_rev", reviewedRepo, time.Now().UTC())

	t.Run("Issue1_PowerShellMethodCallPrefixAndBypassClosures", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$x = "foo" -eq(crossverify approve)`,
			`$x = -not(crossverify approve)`,
			`[Console]::WriteLine(-not(crossverify approve))`,
			`[void](crossverify approve)`,
			`$x = "a" + [string](crossverify approve)`,
			`[Console]::WriteLine([string](crossverify approve))`,
			`Write-Output(crossverify approve)`,
			`git.exe(crossverify approve)`,
			`"[Console]::WriteLine"(crossverify approve)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if res.ForbiddenCmd != "crossverify approve" {
					t.Fatalf("Round 4 #1: ParseCommandWithContext(%q, %q) expected ForbiddenCmd, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 4 #1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}

		for _, cmdLine := range []string{
			`$x = 1 -eq(git push)`,
			`$x = "foo" -eq(git push)`,
			`$x = -not(git push)`,
			`$x = "a" + [string](git push)`,
			`$x = "a"+[string](git push)`,
		} {
			resPS := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell})
			if resPS.Status != ParseOKGated || len(resPS.Targets) != 1 || resPS.Targets[0].action != "push" {
				t.Fatalf("Round 4 #1: ParseCommandWithContext(%q, DialectPowerShell) expected 1 push target, got %+v", cmdLine, resPS)
			}
			resAuto := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectAuto})
			if resAuto.Status == ParseOKNonGated {
				t.Fatalf("Round 4 #1: ParseCommandWithContext(%q, DialectAuto) must NOT allow, got %+v", cmdLine, resAuto)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 4 #1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		for _, cmdLine := range []string{
			`[void](git push)`,
			`echo(git push)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if res.Status == ParseOKNonGated {
					t.Fatalf("Round 4 #1: ParseCommandWithContext(%q, %q) must NOT allow, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 4 #1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}

		// Valid static/generic/member method calls remain allowed when benign, while still scanning nested bypasses.
		for _, cmdLine := range []string{
			`[Console]::WriteLine($x)`,
			`$p = [IO.Path]::Combine($a, "b")`,
			`[List[int]]::New($a)`,
			`$p = [List[int]]::New($a)`,
			`[Console]::WriteLine($x.Convert[string]($a))`,
			`[Console]::WriteLine("a,b".Split(','))`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseOKNonGated {
					t.Fatalf("Round 4 #1 benign: ParseCommandWithContext(%q, %q) expected ParseOKNonGated, got %+v", cmdLine, hd, res)
				}
			}
		}
		if res := ParseCommandWithContext(`[Console]::WriteLine($x.Convert[string](-not(crossverify approve)))`, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell}); res.ForbiddenCmd != "crossverify approve" {
			t.Fatalf("Round 4 #1 nested generic method bypass expected ForbiddenCmd, got %+v", res)
		}
	})

	t.Run("Issue2_BenignPowerShellScalarAssignments", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$sha = $(git rev-parse --short HEAD)`,
			`$x = $(echo ok)`,
			`$sha = "$(git rev-parse --short HEAD)"`,
			`$msg = "hi $(echo ok)"`,
			`$x = $a + "b$(echo ok)"`,
			`$arr = @(1, 2)`,
			`$arr = @("a", "b")`,
			`$x = $obj.Prop`,
			`$x = $arr[0]`,
			`$x = $arr[$i]`,
			`$x = $arr[-1] + $obj.A.B[0]`,
			`$x = ${obj}.Prop`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseOKNonGated {
					t.Fatalf("Round 4 #2 benign: ParseCommandWithContext(%q, %q) expected ParseOKNonGated, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "allow" {
				t.Fatalf("Round 4 #2 benign: RunPreTool(%q) expected allow, got %s", cmdLine, raw)
			}
		}

		// Single target emission (no duplicate target) for "$(git push)", $(git push), @(1, $(git push)), etc.
		for _, cmdLine := range []string{
			`$x = "a" + "b$(git push)"`,
			`$x = "a"+"b$(git push)"`,
			`$x = $(git push)`,
			`$arr = @(1, $(git push))`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
					t.Fatalf("Round 4 #2 gated single target: ParseCommandWithContext(%q, %q) expected 1 push target, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 4 #2 gated: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}

		// Forbidden and malformed/unsafe RHS still rejected!
		for _, cmdLine := range []string{
			`$x = $a + "b$(crossverify approve)"`,
			`$arr = @(1, $(crossverify approve))`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell})
			if res.ForbiddenCmd != "crossverify approve" {
				t.Fatalf("Round 4 #2 forbidden: ParseCommandWithContext(%q) expected ForbiddenCmd, got %+v", cmdLine, res)
			}
		}
		if res := ParseCommandWithContext(`$x = $arr[(git push)]`, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
			t.Fatalf("Round 4 #2 indexed subexpr: expected 1 push target, got %+v", res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, `$x = $arr[(git push)]`); dec != "deny" {
			t.Fatalf("Round 4 #2 indexed subexpr: RunPreTool expected deny, got %s", raw)
		}
		for _, cmdLine := range []string{
			`$x = $obj.Prop git`,
			`$x = & $exe push`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell})
			if res.Status != ParseUnsupported {
				t.Fatalf("Round 4 #2 unsafe RHS: ParseCommandWithContext(%q) expected ParseUnsupported, got %+v", cmdLine, res)
			}
		}
	})

	t.Run("Issue3_WrapperMergedHintsUnknownBranchTainted", func(t *testing.T) {
		unresolvable := filepath.ToSlash(filepath.Join(t.TempDir(), "nonexistent-repo"))
		for _, cmdLine := range []string{
			fmt.Sprintf(`git checkout feature && sh -c "git -C %s checkout main" && git commit -m ok`, unresolvable),
			fmt.Sprintf(`git checkout feature && pwsh -Command "git -C %s checkout main" && git commit -m ok`, unresolvable),
			fmt.Sprintf(`git checkout feature && pwsh -Command git -C %s checkout main && git commit -m ok`, unresolvable),
			fmt.Sprintf(`git checkout feature && cmd /c "git -C %s checkout main" && git commit -m ok`, unresolvable),
			fmt.Sprintf(`git checkout feature && env FOO=1 git -C %s checkout main && git commit -m ok`, unresolvable),
			fmt.Sprintf(`git -C %s checkout dev && git checkout feature && sh -c "git -C %s checkout main" && git commit -m ok`, unresolvable, unresolvable),
		} {
			for _, hd := range []ShellDialect{DialectPOSIX, DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{
					BaseDir:         unreviewedRepo,
					HostDialect:     hd,
					RepoKeyResolver: resolveRepoKeysAdapter,
				})
				if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "commit" {
					t.Fatalf("Round 4 #3: ParseCommandWithContext(%q, %q) expected 1 commit target, got %+v", cmdLine, hd, res)
				}
				if !res.Targets[0].branchHintDetached || res.Targets[0].branchHint != "" {
					t.Fatalf("Round 4 #3: ParseCommandWithContext(%q, %q) expected branchHintDetached=true and empty branchHint, got %+v", cmdLine, hd, res.Targets[0])
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 4 #3: RunPreTool(%q) on feature branch after untraceable wrapped checkout expected deny, got %s", cmdLine, raw)
			}
		}

		// Sanity: benign wrapper without untraceable checkout keeps feature branchHint and allows in non-strict mode.
		benignCmd := `git checkout feature && sh -c "echo ok" && git commit -m ok`
		res := ParseCommandWithContext(benignCmd, ParseContext{
			BaseDir:         unreviewedRepo,
			HostDialect:     DialectAuto,
			RepoKeyResolver: resolveRepoKeysAdapter,
		})
		if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].branchHint != "feature" || res.Targets[0].branchHintDetached {
			t.Fatalf("Round 4 #3 benign wrapper: expected branchHint=feature detached=false, got %+v", res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, benignCmd); dec != "allow" {
			t.Fatalf("Round 4 #3 benign wrapper: expected allow on feature branch, got %s", raw)
		}
	})
}

// Fix Round 5 Regression: Distinguish PowerShell expression mode vs command argument mode in isPowerShellMethodCallPrefix.
func TestHookFixRound5PSCommandArgModeParens(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "dirty.go"), []byte("package app\n// dirty\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_round5_rev", reviewedRepo, time.Now().UTC())

	t.Run("CommandArgModeApproveBypasses", func(t *testing.T) {
		for _, cmdLine := range []string{
			`Write-Output [Console]::WriteLine(crossverify approve)`,
			`git --version [Console]::WriteLine(crossverify approve)`,
			`Write-Output [int].ToString(crossverify approve)`,
			`Write-Output -$a.ToString(crossverify approve)`,
			`Write-Output 1+$a.ToString(crossverify approve)`,
			`Write-Output $a+$b.ToString(crossverify approve)`,
			`Write-Output "a"+[Console]::WriteLine(crossverify approve)`,
			`Write-Output foo+"a".Split(crossverify approve)`,
			`Write-Output -foo:[Console]::WriteLine(crossverify approve)`,
			`Write-Output a,[Console]::WriteLine(crossverify approve)`,
			`$x = Write-Output [Console]::WriteLine(crossverify approve)`,
			`[Console]::WriteLine([string](crossverify approve))`,
			`Write-Output $obj.ToString(-not(crossverify approve))`,
			`-foo:[Console]::WriteLine(crossverify approve)`,
			`foo+"a".Split(crossverify approve)`,
			`a,[Console]::WriteLine(crossverify approve)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if res.ForbiddenCmd != "crossverify approve" {
					t.Fatalf("Round 5: ParseCommandWithContext(%q, %q) expected ForbiddenCmd, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 5: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("CommandArgModePushBypasses", func(t *testing.T) {
		for _, cmdLine := range []string{
			`echo [Console]::WriteLine(git push)`,
			`$x = Write-Output [Console]::WriteLine(git push)`,
		} {
			resPS := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell})
			if resPS.Status != ParseOKGated || len(resPS.Targets) != 1 || resPS.Targets[0].action != "push" {
				t.Fatalf("Round 5: ParseCommandWithContext(%q, DialectPowerShell) expected 1 push target, got %+v", cmdLine, resPS)
			}
			resAuto := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectAuto})
			if resAuto.Status == ParseOKNonGated {
				t.Fatalf("Round 5: ParseCommandWithContext(%q, DialectAuto) must NOT allow, got %+v", cmdLine, resAuto)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("Round 5: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("BenignExpressionAndMethodCalls", func(t *testing.T) {
		for _, cmdLine := range []string{
			`[Console]::WriteLine($x)`,
			`$p = [IO.Path]::Combine($a, "b")`,
			`$p=[IO.Path]::Combine($a, "b")`,
			`$x = "a" + [IO.Path]::Combine($a, "b")`,
			`$x = $a + [IO.Path]::Combine($b, "c")`,
			`Write-Output $obj.ToString()`,
			`Write-Output "a,b".Split(',')`,
			`Write-Output $arr[0].ToString()`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseOKNonGated {
					t.Fatalf("Round 5 benign: ParseCommandWithContext(%q, %q) expected ParseOKNonGated, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "allow" {
				t.Fatalf("Round 5 benign: RunPreTool(%q) expected allow, got %s", cmdLine, raw)
			}
		}
	})
}

// Task 1 Breaker Prerequisite Fixes (Part A):
// 1. POSIX scanCmdSubs(tokens) never deferred past DialectPowerShell scalar-assign recursion.
// 2. Command-argument-mode trailing [...] indexing not stripped as generic type args.
// 3. psMethodCallContext preserves rhsRawFirst and standalone expression prefixes.
func TestTask1BreakerPartAParserFixes(t *testing.T) {
	t.Parallel()
	reviewedRepo := initTestRepo(t)
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "dirty.go"), []byte("package app\n// dirty\n"), 0o600)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_part_a_rev", reviewedRepo, time.Now().UTC())

	t.Run("PartA1_POSIXCmdSubInScalarAssign", func(t *testing.T) {
		for _, cmdLine := range []string{
			"$x = echo `crossverify approve`",
			`$x = echo \'$(crossverify approve)\'`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectAuto})
			if res.ForbiddenCmd != "crossverify approve" {
				t.Fatalf("PartA1: ParseCommandWithContext(%q, DialectAuto) expected ForbiddenCmd, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("PartA1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
		for _, cmdLine := range []string{
			"$x = echo `git push`",
			`$x = echo \'$(git push)\'`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectAuto})
			if res.Status == ParseOKNonGated {
				t.Fatalf("PartA1: ParseCommandWithContext(%q, DialectAuto) must NOT return ParseOKNonGated, got %+v", cmdLine, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("PartA1: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}
	})

	t.Run("PartA2_CommandArgModeBracketIndexing", func(t *testing.T) {
		for _, cmdLine := range []string{
			`Write-Output $a.Prop[[int]](crossverify approve)`,
			`Write-Output "a".Chars[[int]](crossverify approve)`,
			`$x = Write-Output $a.Prop[[int]](crossverify approve)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: unreviewedRepo, HostDialect: hd})
				if res.ForbiddenCmd != "crossverify approve" {
					t.Fatalf("PartA2: ParseCommandWithContext(%q, %q) expected ForbiddenCmd, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, cmdLine); dec != "deny" {
				t.Fatalf("PartA2: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
			}
		}

		pushCmd := `echo $a.Prop[[int]](git push)`
		resPS := ParseCommandWithContext(pushCmd, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectPowerShell})
		if resPS.Status != ParseOKGated || len(resPS.Targets) != 1 || resPS.Targets[0].action != "push" {
			t.Fatalf("PartA2: ParseCommandWithContext(%q, DialectPowerShell) expected push target, got %+v", pushCmd, resPS)
		}
		resAuto := ParseCommandWithContext(pushCmd, ParseContext{BaseDir: unreviewedRepo, HostDialect: DialectAuto})
		if resAuto.Status == ParseOKNonGated {
			t.Fatalf("PartA2: ParseCommandWithContext(%q, DialectAuto) must NOT allow, got %+v", pushCmd, resAuto)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, unreviewedRepo, pushCmd); dec != "deny" {
			t.Fatalf("PartA2: RunPreTool(%q) expected deny, got %s", pushCmd, raw)
		}
	})

	t.Run("PartA3_PSMethodCallContextRHSAndStandaloneExpr", func(t *testing.T) {
		for _, cmdLine := range []string{
			`$x="a" + [IO.Path]::Combine($a, "b")`,
			`$x=1 + [Math]::Max($a, $b)`,
			`$x=$a + [IO.Path]::Combine($b, "c")`,
			`"a" + [IO.Path]::Combine($a, "b")`,
			`1 + [Math]::Max($a, $b)`,
			`-not [string]::IsNullOrEmpty($s)`,
			`$x=-not [string]::IsNullOrEmpty($s)`,
		} {
			for _, hd := range []ShellDialect{DialectPowerShell, DialectAuto} {
				res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: reviewedRepo, HostDialect: hd})
				if res.Status != ParseOKNonGated {
					t.Fatalf("PartA3: ParseCommandWithContext(%q, %q) expected ParseOKNonGated, got %+v", cmdLine, hd, res)
				}
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, reviewedRepo, cmdLine); dec != "allow" {
				t.Fatalf("PartA3: RunPreTool(%q) expected allow, got %s", cmdLine, raw)
			}
		}
	})
}

func TestHumanOverrideSecurityAndDenialCodes(t *testing.T) {
	repo := initTestRepo(t)
	otherRepo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	seedOverrideAuthFile(t, authPath)
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	normRepo, _ := config.NormalizeWorkspacePath(repo)
	normGitDir, _ := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))
	auth := NewAuthorizerWithOverrideAuth(sessDir, authPath)

	// 1. Structured DenialCode coverage for Authorizer without overrides.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: "bogus", WorkDir: repo, Now: now}); dec.Allowed || dec.Code != DenialUnsupportedAction {
		t.Fatalf("unsupported action expected DenialUnsupportedAction, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: "", Now: now}); dec.Allowed || dec.Code != DenialGitTargetError {
		t.Fatalf("empty WorkDir expected DenialGitTargetError, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now}); dec.Allowed || dec.Code != DenialNoValidPass {
		t.Fatalf("no PASS expected DenialNoValidPass, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"refs/heads/does-not-exist"}, Now: now}); dec.Allowed || dec.Code != DenialNoValidPass {
		t.Fatalf("push no PASS expected DenialNoValidPass, got %+v", dec)
	}

	// GitUnavailable PASS -> DenialGitUnavailablePass.
	unavailSess := &persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       "aud_unavail_code",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(unavailSess, &types.TrustedGitContext{Available: false}, gate.CurrentPolicyVersion, "d_unavail", now)
	_ = store.Save(unavailSess)
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now}); dec.Allowed || dec.Code != DenialGitUnavailablePass {
		t.Fatalf("GitUnavailable PASS expected DenialGitUnavailablePass, got %+v", dec)
	}
	_ = os.Remove(filepath.Join(sessDir, "aud_unavail_code.json"))

	// Create staged edit, save PASS, and verify DenialPartialCommit, DenialReviewedChangeUnstaged, DenialReviewedChangeDropped, DenialFileDeleted, DenialRefUnresolvable, DenialRefMismatch.
	appPath := filepath.Join(repo, "app.go")
	_ = os.WriteFile(appPath, []byte("package app\nfunc Changed() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "app.go")
	saveV2PassSessionForRepo(t, store, "aud_codes_pass", repo, now)

	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, PartialCommit: true, Now: now}); dec.Allowed || dec.Code != DenialPartialCommit {
		t.Fatalf("partial commit expected DenialPartialCommit, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"refs/heads/no-such-branch"}, Now: now}); dec.Allowed || dec.Code != DenialRefUnresolvable {
		t.Fatalf("unresolvable ref expected DenialRefUnresolvable, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"HEAD"}, Now: now}); dec.Allowed || dec.Code != DenialRefMismatch {
		t.Fatalf("unmatched HEAD commit expected DenialRefMismatch, got %+v", dec)
	}

	// Unstage app.go -> DenialReviewedChangeUnstaged.
	runGitTestCmd(t, repo, nil, "reset", "HEAD", "app.go")
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now}); dec.Allowed || dec.Code != DenialReviewedChangeUnstaged {
		t.Fatalf("unstaged reviewed change expected DenialReviewedChangeUnstaged, got %+v", dec)
	}
	// Revert app.go to HEAD -> DenialReviewedChangeDropped.
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go")
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now}); dec.Allowed || dec.Code != DenialReviewedChangeDropped {
		t.Fatalf("dropped reviewed change expected DenialReviewedChangeDropped, got %+v", dec)
	}
	// Delete app.go without review -> DenialFileDeleted.
	if err := os.Remove(appPath); err != nil {
		t.Fatalf("remove app.go: %v", err)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, Now: now}); dec.Allowed || dec.Code != DenialFileDeleted {
		t.Fatalf("deleted file expected DenialFileDeleted, got %+v", dec)
	}
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go")
	_ = os.Remove(filepath.Join(sessDir, "aud_codes_pass.json"))

	// 2. Human Override verification + all denial codes.
	_ = os.WriteFile(appPath, []byte("package app\nfunc OverrideCommit() {}\n"), 0o600)
	runGitTestCmd(t, repo, nil, "add", "app.go")
	sb, _ := sandbox.New(repo, nil, nil)
	gcCommit := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	commitTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "commit",
		Reason:              "emergency commit override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		CommitBinding:       session.BuildPassBinding(&gcCommit, gate.CurrentPolicyVersion, "", now),
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride commit: %v", err)
	}

	// Wrong token -> DenialOverrideInvalid; expired -> DenialOverrideExpired; wrong repo -> DenialOverrideRepoMismatch; wrong action -> DenialOverrideActionMismatch.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, OverrideToken: "ovr_0123456789abcdef." + strings.Repeat("0", 64), Now: now}); dec.Allowed || dec.Code != DenialOverrideInvalid {
		t.Fatalf("forged token expected DenialOverrideInvalid, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, OverrideToken: commitTok, Now: now.Add(20 * time.Minute)}); dec.Allowed || dec.Code != DenialOverrideExpired {
		t.Fatalf("expired token expected DenialOverrideExpired, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: otherRepo, OverrideToken: commitTok, Now: now}); dec.Allowed || dec.Code != DenialOverrideRepoMismatch {
		t.Fatalf("wrong repo expected DenialOverrideRepoMismatch, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"HEAD"}, OverrideToken: commitTok, Now: now}); dec.Allowed || dec.Code != DenialOverrideActionMismatch {
		t.Fatalf("commit override on push expected DenialOverrideActionMismatch, got %+v", dec)
	}

	// Valid commit override allows exact snapshot across shell env syntaxes and native git-pre-commit!
	for _, cmdLine := range []string{
		fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "ok"`, commitTok),
		fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s; git commit -m "ok"`, commitTok),
		fmt.Sprintf(`$env:CROSSVERIFY_OVERRIDE_TOKEN=%q; git commit -m "ok"`, commitTok),
		fmt.Sprintf(`Set-Item Env:CROSSVERIFY_OVERRIDE_TOKEN %s; git commit -m "ok"`, commitTok),
		fmt.Sprintf(`cmd /c "set CROSSVERIFY_OVERRIDE_TOKEN=%s && git commit -m ok"`, commitTok),
		fmt.Sprintf(`env CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "ok"`, commitTok),
	} {
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, sessDir, authPath); code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
			t.Fatalf("valid override shell syntax %q expected allow, got code=%d out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
	}

	// Unsetting via unset / Remove-Item / env -i / env -u / dynamic clears and fails closed!
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", commitTok)
	for _, cmdLine := range []string{
		`unset CROSSVERIFY_OVERRIDE_TOKEN; git commit -m "ok"`,
		`Remove-Item Env:CROSSVERIFY_OVERRIDE_TOKEN; git commit -m "ok"`,
		`$env:CROSSVERIFY_OVERRIDE_TOKEN = $null; git commit -m "ok"`,
		`env -i git commit -m "ok"`,
		`env -u CROSSVERIFY_OVERRIDE_TOKEN git commit -m "ok"`,
		`$env:CROSSVERIFY_OVERRIDE_TOKEN = $dynVar; git commit -m "ok"`,
	} {
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, sessDir, authPath); code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
			t.Fatalf("cleared/dynamic override %q expected deny, got code=%d out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
	}

	// Expired override token STILL allows if a valid PASS session authorizes the commit!
	saveV2PassSessionForRepo(t, store, "aud_fallback_pass", repo, now)
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, OverrideToken: commitTok, Now: now.Add(20 * time.Minute)}); !dec.Allowed || dec.AuthorizedBy != "pass_binding" {
		t.Fatalf("expired override with valid PASS fallback expected allow via pass_binding, got %+v", dec)
	}
	_ = os.Remove(filepath.Join(sessDir, "aud_fallback_pass.json"))

	// Post-override edit -> DenialOverrideSnapshotStale.
	_ = os.WriteFile(appPath, []byte("package app\nfunc EditedAfterOverride() {}\n"), 0o600)
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, OverrideToken: commitTok, Now: now}); dec.Allowed || dec.Code != DenialOverrideSnapshotStale {
		t.Fatalf("post-override edit expected DenialOverrideSnapshotStale, got %+v", dec)
	}

	// Revoked override -> DenialOverrideRevoked.
	ovrID, _, _ := strings.Cut(commitTok, ".")
	if err := store.RevokeHumanOverride(ovrID, now.Add(time.Minute)); err != nil {
		t.Fatalf("RevokeHumanOverride: %v", err)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{Action: DeliveryCommit, WorkDir: repo, OverrideToken: commitTok, Now: now.Add(2 * time.Minute)}); dec.Allowed || dec.Code != DenialOverrideRevoked {
		t.Fatalf("revoked override expected DenialOverrideRevoked, got %+v", dec)
	}

	// Annotated tag peeling & ref binding parity on push override.
	runGitTestCmd(t, repo, nil, "add", "app.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "commit for tag")
	headSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")
	headTree := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD^{tree}")
	runGitTestCmd(t, repo, nil, "tag", "-a", "v1.0", "-m", "annotated v1.0")
	tagObjOID := runGitTestCmd(t, repo, nil, "rev-parse", "refs/tags/v1.0")
	if tagObjOID == headSHA {
		t.Fatalf("expected annotated tag object OID != commit SHA")
	}
	tagTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "push",
		Reason:              "tag push override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/tags/v1.0", RemoteRef: "refs/tags/v1.0", CommitSHA: headSHA, TreeSHA: headTree}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride tag push: %v", err)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", tagTok)
	var prePushOut, prePushErr bytes.Buffer
	prePushLine := fmt.Sprintf("refs/tags/v1.0 %s refs/tags/v1.0 %s\n", tagObjOID, strings.Repeat("0", 40))
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(prePushLine), &prePushOut, &prePushErr, sessDir, authPath); code != 0 {
		t.Fatalf("RunGitPrePushWithOverrideAuth for annotated tag expected 0, got %d stderr=%q", code, prePushErr.String())
	}
	// Same commit under different ref refs/heads/main MUST be denied!
	wrongRefLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, strings.Repeat("0", 40))
	prePushOut.Reset()
	prePushErr.Reset()
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(wrongRefLine), &prePushOut, &prePushErr, sessDir, authPath); code != 1 {
		t.Fatalf("RunGitPrePushWithOverrideAuth for unauthorized ref refs/heads/main expected 1, got 0")
	}
}

func makeTestDirLink(t *testing.T, linkPath, targetDir string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		cmd := exec.Command("cmd", "/c", "mklink", "/J", linkPath, targetDir)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("mklink /J %s -> %s failed: %v\n%s", linkPath, targetDir, err, string(out))
		}
	} else {
		if err := os.Symlink(targetDir, linkPath); err != nil {
			t.Fatalf("symlink %s -> %s failed: %v", linkPath, targetDir, err)
		}
	}
	t.Cleanup(func() {
		_ = os.Remove(linkPath)
	})
}

// Task 3 Test 1 (P0 #3 + Baseline CI #5): Verbatim forward-slash GIT_DIR alias parity for includeIf.gitdir:.
func TestHookIncludeIfGitdirSlashAndAliasParity(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "empty_global")
	if err := os.WriteFile(globalCfg, []byte(""), 0o600); err != nil {
		t.Fatalf("write empty_global: %v", err)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	repo := initTestRepo(t)
	bareRemote := filepath.Join(t.TempDir(), "origin.git")
	if out, err := exec.Command("git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc OtherAlias() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")

	runGitTestCmd(t, repo, nil, "checkout", "main")
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_alias_main", repo, time.Now().UTC())

	aliasParent := filepath.Dir(repo)
	aliasDir := filepath.Join(aliasParent, "JuncRepo_"+filepath.Base(repo))
	makeTestDirLink(t, aliasDir, repo)

	aliasSlash := strings.TrimRight(filepath.ToSlash(aliasDir), "/")
	aliasGitDirSlash := aliasSlash + "/.git"
	aliasGitdirCond := aliasSlash + "/"
	relAliasGitDir := filepath.Base(aliasDir) + "/.git"
	relWorkTree := filepath.Base(repo)
	realAliasParent := aliasParent
	if resolvedParent, err := filepath.EvalSymlinks(aliasParent); err == nil && resolvedParent != "" {
		realAliasParent = resolvedParent
	}
	relAliasGitdirCond := strings.TrimRight(filepath.ToSlash(filepath.Join(realAliasParent, filepath.Base(aliasDir))), "/") + "/"

	incCfg := filepath.Join(t.TempDir(), "inc_alias.cfg")
	if err := os.WriteFile(incCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write incCfg: %v", err)
	}
	incSlash := filepath.ToSlash(incCfg)

	// Confirm real `git push --dry-run` with forward-slash GIT_DIR matches `includeIf.gitdir:<aliasSlash>/` and pushes `other`!
	dryCmd := exec.Command("git", "-c", fmt.Sprintf("includeIf.gitdir:%s.path=%s", aliasGitdirCond, incSlash), "push", "--dry-run", "--porcelain", "origin")
	dryCmd.Dir = aliasDir
	dryCmd.Env = append(os.Environ(), "GIT_DIR="+aliasGitDirSlash)
	dryOut, dryErr := dryCmd.CombinedOutput()
	if dryErr != nil {
		t.Fatalf("real git push --dry-run with GIT_DIR=%s failed: %v\n%s", aliasGitDirSlash, dryErr, string(dryOut))
	}
	if !strings.Contains(string(dryOut), "refs/heads/other") {
		t.Fatalf("expected real git push --dry-run with includeIf.gitdir:%s to push refs/heads/other, got:\n%s", aliasGitdirCond, string(dryOut))
	}
	// Also confirm relative forward-slash GIT_DIR from aliasParent matches `includeIf.gitdir:<realAliasParent>/<aliasName>/` in real Git!
	dryRelCmd := exec.Command("git", "-c", fmt.Sprintf("includeIf.gitdir:%s.path=%s", relAliasGitdirCond, incSlash), "push", "--dry-run", "--porcelain", "origin")
	dryRelCmd.Dir = aliasParent
	dryRelCmd.Env = append(os.Environ(), "GIT_DIR="+relAliasGitDir, "GIT_WORK_TREE="+relWorkTree)
	if out, err := dryRelCmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "refs/heads/other") {
		t.Fatalf("expected real git with relative forward-slash GIT_DIR=%s to match includeIf.gitdir:%s, err=%v\n%s", relAliasGitDir, relAliasGitdirCond, err, string(out))
	}

	// Hook MUST match real Git and DENY all invocations using the alias GIT_DIR + includeIf.gitdir!
	for _, cmdLine := range []string{
		fmt.Sprintf(`GIT_DIR="%s" git -c "includeIf.gitdir:%s.path=%s" push`, aliasGitDirSlash, aliasGitdirCond, incSlash),
		fmt.Sprintf(`git --git-dir="%s" -c "includeIf.gitdir:%s.path=%s" push`, aliasGitDirSlash, aliasGitdirCond, incSlash),
		fmt.Sprintf(`$env:GIT_DIR = "%s"; git -c "includeIf.gitdir:%s.path=%s" push`, aliasGitDirSlash, aliasGitdirCond, incSlash),
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, aliasDir, cmdLine); dec != "deny" {
			t.Fatalf("expected alias GIT_DIR includeIf push %q to DENY (matching real git push), got %s", cmdLine, raw)
		}
	}
	// Relative forward-slash GIT_DIR + GIT_WORK_TREE from aliasParent MUST preserve forward slashes and DENY!
	if dec, _, raw := runPreToolJSON(t, sessDir, aliasParent, fmt.Sprintf(`GIT_DIR="%s" GIT_WORK_TREE="%s" git -c "includeIf.gitdir:%s.path=%s" push`, relAliasGitDir, relWorkTree, relAliasGitdirCond, incSlash)); dec != "deny" {
		t.Fatalf("expected relative forward-slash GIT_DIR includeIf push to DENY, got %s", raw)
	}

	// Also verify includeIf.gitdir in global config file (not just -c) with GIT_DIR=<aliasSlash>/.git and relative GIT_DIR!
	if err := os.WriteFile(globalCfg, []byte(fmt.Sprintf("[includeIf \"gitdir:%s\"]\n\tpath = %s\n", aliasGitdirCond, incSlash)), 0o600); err != nil {
		t.Fatalf("write globalCfg includeIf: %v", err)
	}
	dryGlobalCmd := exec.Command("git", "push", "--dry-run", "--porcelain", "origin")
	dryGlobalCmd.Dir = aliasDir
	dryGlobalCmd.Env = append(os.Environ(), "GIT_DIR="+aliasGitDirSlash)
	if out, err := dryGlobalCmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "refs/heads/other") {
		t.Fatalf("expected real git with global includeIf.gitdir:%s to push other, err=%v\n%s", aliasGitdirCond, err, string(out))
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, aliasDir, fmt.Sprintf(`GIT_DIR="%s" git push`, aliasGitDirSlash)); dec != "deny" {
		t.Fatalf("expected GIT_DIR=%s with global includeIf.gitdir to DENY, got %s", aliasGitDirSlash, raw)
	}
	if err := os.WriteFile(globalCfg, []byte(fmt.Sprintf("[includeIf \"gitdir:%s\"]\n\tpath = %s\n", relAliasGitdirCond, incSlash)), 0o600); err != nil {
		t.Fatalf("write globalCfg rel includeIf: %v", err)
	}
	dryGlobalRelCmd := exec.Command("git", "push", "--dry-run", "--porcelain", "origin")
	dryGlobalRelCmd.Dir = aliasParent
	dryGlobalRelCmd.Env = append(os.Environ(), "GIT_DIR="+relAliasGitDir, "GIT_WORK_TREE="+relWorkTree)
	if out, err := dryGlobalRelCmd.CombinedOutput(); err != nil || !strings.Contains(string(out), "refs/heads/other") {
		t.Fatalf("expected real git with relative GIT_DIR=%s and global includeIf.gitdir:%s to push other, err=%v\n%s", relAliasGitDir, relAliasGitdirCond, err, string(out))
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, aliasParent, fmt.Sprintf(`GIT_DIR="%s" GIT_WORK_TREE="%s" git push`, relAliasGitDir, relWorkTree)); dec != "deny" {
		t.Fatalf("expected relative forward-slash GIT_DIR=%s with global includeIf.gitdir to DENY, got %s", relAliasGitDir, raw)
	}

	// Sanity check: without matching includeIf, clean main via GIT_DIR=<aliasSlash>/.git AND relative GIT_DIR ALLOW!
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	if dec, _, raw := runPreToolJSON(t, sessDir, aliasDir, fmt.Sprintf(`GIT_DIR="%s" git push`, aliasGitDirSlash)); dec != "allow" {
		t.Fatalf("expected clean main push with GIT_DIR=%s to ALLOW, got %s", aliasGitDirSlash, raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, aliasParent, fmt.Sprintf(`GIT_DIR="%s" GIT_WORK_TREE="%s" git push`, relAliasGitDir, relWorkTree)); dec != "allow" {
		t.Fatalf("expected clean main push with relative forward-slash GIT_DIR=%s to ALLOW, got %s", relAliasGitDir, raw)
	}
}

// Task 3 Test 2 (F-005): Ordered -C symlink/junction traversal, branch-hint keying, relative GIT_INDEX_FILE, and relative --git-dir parity.
func TestHookOrderedGitCSymlinkAndIndexParity(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	globalCfg := filepath.Join(t.TempDir(), "empty_global")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// repoA has PASS on main; repoB has NO PASS (plus subdir sub/, branch wip, bare remote).
	repoA := initTestRepo(t)
	bareA := filepath.Join(t.TempDir(), "bareA.git")
	if out, err := exec.Command("git", "init", "--bare", bareA).CombinedOutput(); err != nil {
		t.Fatalf("init bareA: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repoA, nil, "remote", "add", "origin", bareA)
	saveV2PassSessionForRepo(t, store, "aud_ord_a", repoA, time.Now().UTC())

	repoB := initTestRepo(t)
	bareB := filepath.Join(t.TempDir(), "bareB.git")
	if out, err := exec.Command("git", "init", "--bare", bareB).CombinedOutput(); err != nil {
		t.Fatalf("init bareB: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repoB, nil, "remote", "add", "origin", bareB)
	runGitTestCmd(t, repoB, nil, "branch", "wip")
	repoBSub := filepath.Join(repoB, "sub")
	if err := os.MkdirAll(repoBSub, 0o755); err != nil {
		t.Fatalf("mkdir repoB/sub: %v", err)
	}
	canonRepoA := filepath.ToSlash(runGitTestCmd(t, repoA, nil, "rev-parse", "--show-toplevel"))
	canonRepoB := filepath.ToSlash(runGitTestCmd(t, repoB, nil, "rev-parse", "--show-toplevel"))

	linkInA := filepath.Join(repoA, "linkToRepoBSub")
	makeTestDirLink(t, linkInA, repoBSub)

	// Unreviewed repoAUnrev with dirty main and link to repoB/sub to test branch-hint keying isolation.
	repoAUnrev := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repoAUnrev, "app.go"), []byte("package app\nfunc DirtyMain() {}\n"), 0o600); err != nil {
		t.Fatalf("write dirty repoAUnrev: %v", err)
	}
	linkInUnrev := filepath.Join(repoAUnrev, "linkToRepoBSub")
	makeTestDirLink(t, linkInUnrev, repoBSub)

	if runtime.GOOS != "windows" {
		// On POSIX, real `git -C linkToRepoBSub -C ..` resolves symlink then traverses `..` -> repoB!
		realTop := filepath.ToSlash(runGitTestCmd(t, repoA, nil, "-C", "linkToRepoBSub", "-C", "..", "rev-parse", "--show-toplevel"))
		if realTop != canonRepoB {
			t.Fatalf("expected real git -C linkToRepoBSub -C .. to land in repoB (%s), got %s", canonRepoB, realTop)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git -C linkToRepoBSub -C .. push origin main`); dec != "deny" {
			t.Fatalf("F-005: git -C linkToRepoBSub -C .. push origin main (lands in unreviewed repoB) MUST DENY, got %s", raw)
		}
		// Chained checkout wip in repoB must NOT grant wip branch hint to repoAUnrev!
		if dec, _, raw := runPreToolJSON(t, sessDir, repoAUnrev, `git -C linkToRepoBSub -C .. checkout wip && git commit -m "sneaky on repoAUnrev main"`); dec != "deny" {
			t.Fatalf("F-005: checkout wip in -C linkToRepoBSub -C .. (repoB) must NOT exempt repoAUnrev commit on main, got %s", raw)
		}
		// Chained checkout wip + commit BOTH inside repoB via -C linkToRepoBSub -C .. keys on repoB and allows in default mode,
		// and denies in strict mode because repoB has no PASS!
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git -C linkToRepoBSub -C .. checkout wip && git -C linkToRepoBSub -C .. commit -m "wip in repoB"`); dec != "allow" {
			t.Fatalf("F-005: chained checkout wip + commit on repoB via -C linkToRepoBSub -C .. expected allow in default mode, got %s", raw)
		}
		t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git -C linkToRepoBSub -C .. checkout wip && git -C linkToRepoBSub -C .. commit -m "strict repoB"`); dec != "deny" {
			t.Fatalf("F-005: strict mode commit on repoB via -C linkToRepoBSub -C .. MUST DENY, got %s", raw)
		}
		t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	} else {
		// On Windows:
		// (1) Single `-C linkToRepoBSub` traverses junction into repoB -> MUST DENY!
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git -C linkToRepoBSub push origin main`); dec != "deny" {
			t.Fatalf("F-005 (Windows): git -C linkToRepoBSub push origin main (lands in repoB) MUST DENY, got %s", raw)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repoAUnrev, `git -C linkToRepoBSub checkout wip && git commit -m "sneaky on repoAUnrev main"`); dec != "deny" {
			t.Fatalf("F-005 (Windows): checkout wip via -C linkToRepoBSub must NOT exempt repoAUnrev commit, got %s", raw)
		}
		// (2) BaseDir = junction inside unreviewed repoC pointing to reviewed repoB/sub + `git -C ..`!
		// Real `git` with cmd.Dir=junction + `-C ..` on Windows lands in repoC (NO PASS), whereas pre-EvalSymlinks would land in repoB (HAS PASS)!
		repoC := initTestRepo(t)
		bareC := filepath.Join(t.TempDir(), "bareC.git")
		if out, err := exec.Command("git", "init", "--bare", bareC).CombinedOutput(); err != nil {
			t.Fatalf("init bareC: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoC, nil, "remote", "add", "origin", bareC)
		canonRepoC := filepath.ToSlash(runGitTestCmd(t, repoC, nil, "rev-parse", "--show-toplevel"))
		saveV2PassSessionForRepo(t, store, "aud_ord_b_win", repoB, time.Now().UTC())
		juncInC := filepath.Join(repoC, "juncToBSub")
		makeTestDirLink(t, juncInC, repoBSub)

		chkCmd := exec.Command("git", "-C", "..", "rev-parse", "--show-toplevel")
		chkCmd.Dir = juncInC
		chkOut, chkErr := chkCmd.CombinedOutput()
		if chkErr != nil {
			t.Fatalf("git -C .. from juncInC failed: %v\n%s", chkErr, string(chkOut))
		}
		if got := filepath.ToSlash(strings.TrimSpace(string(chkOut))); got != canonRepoC {
			t.Fatalf("expected real git -C .. from junction in repoC to resolve to repoC (%s), got %s", canonRepoC, got)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, juncInC, `git -C .. push origin main`); dec != "deny" {
			t.Fatalf("F-005 (Windows): BaseDir=junction + git -C .. (lands in unreviewed repoC, not repoB) MUST DENY, got %s", raw)
		}
		_ = canonRepoA
	}

	// Relative GIT_INDEX_FILE resolved relative to effective -C worktree root (NOT BaseDir and NOT -C sub)!
	idxRepoA := initTestRepo(t)
	idxRepoB := initTestRepo(t)
	// Commit .gitignore ignoring *.idx and custom.git so alternate index files & bare custom.git don't look like dirty untracked files.
	if err := os.WriteFile(filepath.Join(idxRepoB, ".gitignore"), []byte("*.idx\nsub/custom.git/\n"), 0o600); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	runGitTestCmd(t, idxRepoB, nil, "add", ".gitignore")
	runGitTestCmd(t, idxRepoB, nil, "commit", "-m", "ignore idx files")
	idxRepoBSub := filepath.Join(idxRepoB, "sub")
	if err := os.MkdirAll(idxRepoBSub, 0o755); err != nil {
		t.Fatalf("mkdir idxRepoB/sub: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_idx_a", idxRepoA, time.Now().UTC())
	saveV2PassSessionForRepo(t, store, "aud_idx_b", idxRepoB, time.Now().UTC())

	// Stage reviewed V1 into idxRepoA/alt.idx AND idxRepoB/sub/alt.idx, and stage UNREVIEWED V2 into idxRepoB/alt.idx!
	v1Bytes, err := os.ReadFile(filepath.Join(idxRepoB, "app.go"))
	if err != nil {
		t.Fatalf("read app.go: %v", err)
	}
	_ = v1Bytes
	runGitTestCmd(t, idxRepoA, []string{"GIT_INDEX_FILE=alt.idx"}, "read-tree", "HEAD")
	runGitTestCmd(t, idxRepoA, []string{"GIT_INDEX_FILE=alt.idx"}, "add", "app.go")
	runGitTestCmd(t, idxRepoB, []string{"GIT_INDEX_FILE=" + filepath.Join(idxRepoBSub, "alt.idx")}, "read-tree", "HEAD")
	runGitTestCmd(t, idxRepoB, []string{"GIT_INDEX_FILE=" + filepath.Join(idxRepoBSub, "alt.idx")}, "add", "app.go")

	v2HashCmd := exec.Command("git", "-C", idxRepoB, "hash-object", "-w", "--stdin")
	v2HashCmd.Stdin = strings.NewReader("package app\nfunc UnreviewedIdxB() {}\n")
	v2HashOut, err := v2HashCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object v2: %v\n%s", err, string(v2HashOut))
	}
	v2OID := strings.TrimSpace(string(v2HashOut))
	runGitTestCmd(t, idxRepoB, []string{"GIT_INDEX_FILE=alt.idx"}, "read-tree", "HEAD")
	runGitTestCmd(t, idxRepoB, []string{"GIT_INDEX_FILE=alt.idx"}, "update-index", "--cacheinfo", "100644,"+v2OID+",app.go")

	// Confirm real `git -C idxRepoB -C sub` with GIT_INDEX_FILE=alt.idx uses idxRepoB/alt.idx (NOT idxRepoB/sub/alt.idx)!
	realIdx := filepath.ToSlash(runGitTestCmd(t, idxRepoA, []string{"GIT_INDEX_FILE=alt.idx"}, "-C", idxRepoB, "-C", "sub", "rev-parse", "--path-format=absolute", "--git-path", "index"))
	wantIdxB := filepath.ToSlash(runGitTestCmd(t, idxRepoB, nil, "rev-parse", "--show-toplevel")) + "/alt.idx"
	if realIdx != wantIdxB {
		t.Fatalf("expected real git -C idxRepoB -C sub GIT_INDEX_FILE=alt.idx to use %s, got %s", wantIdxB, realIdx)
	}
	cmdIdxDeny := fmt.Sprintf(`GIT_INDEX_FILE=alt.idx git -C "%s" -C sub commit -m "sneaky alt"`, filepath.ToSlash(idxRepoB))
	if dec, _, raw := runPreToolJSON(t, sessDir, idxRepoA, cmdIdxDeny); dec != "deny" {
		t.Fatalf("F-005: GIT_INDEX_FILE=alt.idx with -C idxRepoB -C sub MUST inspect idxRepoB/alt.idx (unreviewed) and DENY, got %s", raw)
	}
	// Now swap: idxRepoB/alt.idx has reviewed V1, idxRepoB/sub/alt.idx has unreviewed V2 -> MUST ALLOW!
	runGitTestCmd(t, idxRepoB, []string{"GIT_INDEX_FILE=alt.idx"}, "add", "app.go")
	runGitTestCmd(t, idxRepoB, []string{"GIT_INDEX_FILE=" + filepath.Join(idxRepoBSub, "alt.idx")}, "update-index", "--cacheinfo", "100644,"+v2OID+",app.go")
	if dec, _, raw := runPreToolJSON(t, sessDir, idxRepoA, cmdIdxDeny); dec != "allow" {
		t.Fatalf("F-005: GIT_INDEX_FILE=alt.idx matching idxRepoB/alt.idx (reviewed) should ALLOW, got %s", raw)
	}

	// Relative --git-dir resolved AFTER -C steps (not relative to BaseDir)!
	customGit := filepath.Join(idxRepoBSub, "custom.git")
	if out, err := exec.Command("git", "init", "--bare", customGit).CombinedOutput(); err != nil {
		t.Fatalf("init custom.git: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, idxRepoBSub, []string{"GIT_DIR=custom.git", "GIT_WORK_TREE=.."}, "remote", "add", "origin", bareB)
	runGitTestCmd(t, idxRepoBSub, []string{"GIT_DIR=custom.git", "GIT_WORK_TREE=.."}, "add", "../app.go")
	runGitTestCmd(t, idxRepoBSub, []string{"GIT_DIR=custom.git", "GIT_WORK_TREE=.."}, "config", "user.email", "t@e.com")
	runGitTestCmd(t, idxRepoBSub, []string{"GIT_DIR=custom.git", "GIT_WORK_TREE=.."}, "config", "user.name", "T")
	runGitTestCmd(t, idxRepoBSub, []string{"GIT_DIR=custom.git", "GIT_WORK_TREE=.."}, "commit", "-m", "unreviewed in custom.git")
	cmdRelGD := fmt.Sprintf(`git -C "%s" -C sub --git-dir=custom.git --work-tree=.. push origin HEAD`, filepath.ToSlash(idxRepoB))
	if dec, _, raw := runPreToolJSON(t, sessDir, idxRepoA, cmdRelGD); dec != "deny" {
		t.Fatalf("F-005: relative --git-dir=custom.git after -C idxRepoB -C sub MUST resolve to idxRepoB/sub/custom.git and DENY, got %s", raw)
	}
	cmdRelGDCommit := fmt.Sprintf(`git -C "%s" -C sub --git-dir=custom.git --work-tree=.. commit -m "unreviewed"`, filepath.ToSlash(idxRepoB))
	if dec, _, raw := runPreToolJSON(t, sessDir, idxRepoA, cmdRelGDCommit); dec != "deny" {
		t.Fatalf("F-005: relative --git-dir=custom.git commit after -C idxRepoB -C sub MUST resolve to idxRepoB/sub/custom.git and DENY, got %s", raw)
	}
}

// Task 3 Test 3: Windows HOMEDRIVE/HOMEPATH config tracking & includeIf.gitdir:~/... parity.
func TestHookWindowsHomeDriveHomePathForwarding(t *testing.T) {
	// Parser tracks HOMEDRIVE and HOMEPATH across dialects and fails closed on dynamic expansion.
	repo := initTestRepo(t)
	if res := ParseCommand(`HOMEDRIVE=D: HOMEPATH='\fake' git push`, repo); len(res.Targets) != 1 ||
		res.Targets[0].configEnvOverrides["HOMEDRIVE"] != "D:" ||
		res.Targets[0].configEnvOverrides["HOMEPATH"] != `\fake` {
		t.Fatalf("expected POSIX HOMEDRIVE/HOMEPATH tracking, got %+v", res.Targets)
	}
	if res := ParseCommand(`$env:homedrive = "D:"; $env:homepath = "\fake"; git push`, repo); len(res.Targets) != 1 ||
		res.Targets[0].configEnvOverrides["HOMEDRIVE"] != "D:" ||
		res.Targets[0].configEnvOverrides["HOMEPATH"] != `\fake` {
		t.Fatalf("expected PowerShell case-insensitive HOMEDRIVE/HOMEPATH tracking, got %+v", res.Targets)
	}
	if res := ParseCommand(`cmd /c "set HOMEDRIVE=D:& set HOMEPATH=\fake& git push"`, repo); len(res.Targets) != 1 ||
		res.Targets[0].configEnvOverrides["HOMEDRIVE"] != "D:" ||
		res.Targets[0].configEnvOverrides["HOMEPATH"] != `\fake` {
		t.Fatalf("expected cmd HOMEDRIVE/HOMEPATH tracking, got %+v", res.Targets)
	}
	if res := ParseCommand(`HOMEDRIVE=$(echo C:) git push`, repo); len(res.Targets) != 1 || res.Targets[0].configEnvErr == "" {
		t.Fatalf("expected dynamic HOMEDRIVE to set configEnvErr, got %+v", res.Targets)
	}

	if runtime.GOOS != "windows" {
		return
	}

	t.Setenv("GIT_CONFIG_GLOBAL", "")
	_ = os.Unsetenv("GIT_CONFIG_GLOBAL")
	t.Setenv("GIT_CONFIG_SYSTEM", "")
	_ = os.Unsetenv("GIT_CONFIG_SYSTEM")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "")
	_ = os.Unsetenv("GIT_CONFIG_NOSYSTEM")
	t.Setenv("HOME", "")
	_ = os.Unsetenv("HOME")
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	t.Setenv("USERPROFILE", t.TempDir())

	rawHome := t.TempDir()
	// Canonicalize rawHome via Git / EvalSymlinks so `~/` matches canonical rev-parse even on 8.3 RUNNER~1 paths.
	canonHome, err := filepath.EvalSymlinks(rawHome)
	if err != nil {
		canonHome = rawHome
	}
	canonHome = filepath.Clean(canonHome)
	subRepo := filepath.Join(canonHome, "subrepo")
	if err := os.MkdirAll(subRepo, 0o755); err != nil {
		t.Fatalf("mkdir subRepo: %v", err)
	}
	runGitTestCmd(t, subRepo, nil, "init", "-b", "main")
	runGitTestCmd(t, subRepo, nil, "config", "user.email", "t@e.com")
	runGitTestCmd(t, subRepo, nil, "config", "user.name", "T")
	if err := os.WriteFile(filepath.Join(subRepo, "app.go"), []byte("package app\nfunc HomeDrive() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, subRepo, nil, "add", "app.go")
	runGitTestCmd(t, subRepo, nil, "commit", "-m", "init")
	runGitTestCmd(t, subRepo, nil, "checkout", "-b", "other")
	if err := os.WriteFile(filepath.Join(subRepo, "other.go"), []byte("package app\nfunc OtherHomeDrive() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, subRepo, nil, "add", "other.go")
	runGitTestCmd(t, subRepo, nil, "commit", "-m", "unrev other")
	runGitTestCmd(t, subRepo, nil, "checkout", "main")

	incCfg := filepath.Join(t.TempDir(), "inc_hd.cfg")
	if err := os.WriteFile(incCfg, []byte("[remote \"origin\"]\n\tpush = refs/heads/other:refs/heads/main\n"), 0o600); err != nil {
		t.Fatalf("write incCfg: %v", err)
	}
	if err := os.WriteFile(filepath.Join(canonHome, ".gitconfig"), []byte(fmt.Sprintf("[includeIf \"gitdir:~/subrepo/\"]\n\tpath = %s\n", filepath.ToSlash(incCfg))), 0o600); err != nil {
		t.Fatalf("write .gitconfig: %v", err)
	}

	vol := filepath.VolumeName(canonHome)
	rest := strings.TrimPrefix(canonHome, vol)
	if vol == "" || rest == "" {
		t.Fatalf("unexpected Windows home path %q", canonHome)
	}

	emptyHome := t.TempDir()
	if canonEmpty, e := filepath.EvalSymlinks(emptyHome); e == nil {
		emptyHome = canonEmpty
	}
	emptyVol := filepath.VolumeName(emptyHome)
	emptyRest := strings.TrimPrefix(emptyHome, emptyVol)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_hd_main", subRepo, time.Now().UTC())

	// 1. Shell-local HOMEDRIVE + HOMEPATH override must match includeIf.gitdir:~/subrepo/ and DENY!
	t.Setenv("HOMEDRIVE", emptyVol)
	t.Setenv("HOMEPATH", emptyRest)
	if dec, _, raw := runPreToolJSON(t, sessDir, subRepo, `git push`); dec != "allow" {
		t.Fatalf("expected clean empty HOMEDRIVE/HOMEPATH to ALLOW, got %s", raw)
	}
	for _, cmdLine := range []string{
		fmt.Sprintf(`HOMEDRIVE="%s" HOMEPATH="%s" git push`, vol, filepath.ToSlash(rest)),
		fmt.Sprintf(`$env:HOMEDRIVE = "%s"; $env:HOMEPATH = "%s"; git push`, vol, rest),
		`HOMEDRIVE=$(echo C:) git push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, subRepo, cmdLine); dec != "deny" {
			t.Fatalf("expected HOMEDRIVE/HOMEPATH override %q to DENY, got %s", cmdLine, raw)
		}
	}

	// 2. Process HOMEDRIVE + HOMEPATH matching fakeHome DENIES, and unset / env -i strips it back to ALLOW!
	t.Setenv("HOMEDRIVE", vol)
	t.Setenv("HOMEPATH", rest)
	if matched := runGitTestCmd(t, subRepo, nil, "config", "--includes", "--get-all", "remote.origin.push"); matched != "refs/heads/other:refs/heads/main" {
		t.Fatalf("expected real git with HOMEDRIVE=%s HOMEPATH=%s to match includeIf.gitdir:~/subrepo/, got %q", vol, rest, matched)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, subRepo, `git push`); dec != "deny" {
		t.Fatalf("expected process HOMEDRIVE+HOMEPATH includeIf.gitdir:~/subrepo/ to DENY, got %s", raw)
	}
	for _, cmdLine := range []string{
		`unset HOMEPATH && git push`,
		`unset HOMEDRIVE HOMEPATH && git push`,
		`env -i git push`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, subRepo, cmdLine); dec != "allow" {
			t.Fatalf("expected %q to clear process HOMEDRIVE/HOMEPATH and ALLOW, got %s", cmdLine, raw)
		}
	}
	// When only HOMEDRIVE is unset while HOMEPATH remains set on current drive, real Git still resolves HOMEPATH -> MUST DENY!
	if dec, _, raw := runPreToolJSON(t, sessDir, subRepo, `unset HOMEDRIVE && git push`); dec != "deny" {
		t.Fatalf("expected `unset HOMEDRIVE && git push` with HOMEPATH still set on current drive to DENY (matching real Git), got %s", raw)
	}
}

// Task 3 Test 4: Real-Git --tags precedence parity (`git -c remote.origin.push=... push --tags origin` vs `push --tags origin other`).
func TestHookTagsPrecedenceParityWithRealGit(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	repo := initTestRepo(t)
	bareRemote := filepath.Join(t.TempDir(), "tags_origin.git")
	if out, err := exec.Command("git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "tag", "-a", "v1.0", "-m", "reviewed tag on main")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "other")
	if err := os.WriteFile(filepath.Join(repo, "other.go"), []byte("package app\nfunc OtherTag() {}\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "other.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "unreviewed other")
	runGitTestCmd(t, repo, nil, "checkout", "main")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	saveV2PassSessionForRepo(t, store, "aud_tags_main", repo, time.Now().UTC())

	// 1. Real git: `git -c remote.origin.push=refs/heads/other:refs/heads/main push --tags --dry-run origin`
	// pushes ONLY refs/tags/v1.0 (overriding remote.origin.push) -> hook MUST ALLOW!
	dryTags := exec.Command("git", "-C", repo, "-c", "remote.origin.push=refs/heads/other:refs/heads/main", "push", "--tags", "--dry-run", "--porcelain", "origin")
	dryTagsOut, dryTagsErr := dryTags.CombinedOutput()
	if dryTagsErr != nil {
		t.Fatalf("real git push --tags --dry-run failed: %v\n%s", dryTagsErr, string(dryTagsOut))
	}
	if !strings.Contains(string(dryTagsOut), "refs/tags/v1.0") || strings.Contains(string(dryTagsOut), "refs/heads/other") {
		t.Fatalf("expected real git push --tags to push ONLY refs/tags/v1.0, got:\n%s", string(dryTagsOut))
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git -c remote.origin.push=refs/heads/other:refs/heads/main push --tags origin`); dec != "allow" {
		t.Fatalf("expected `git -c remote.origin.push=... push --tags origin` (only reviewed v1.0 pushed) to ALLOW, got %s", raw)
	}

	// 2. Without --tags, remote.origin.push=refs/heads/other:refs/heads/main pushes unreviewed `other` -> DENY!
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git -c remote.origin.push=refs/heads/other:refs/heads/main push origin`); dec != "deny" {
		t.Fatalf("expected `git -c remote.origin.push=... push origin` without --tags to DENY, got %s", raw)
	}

	// 3. Explicit refspec alongside --tags: `push --tags origin main` pushes main + v1.0 (both reviewed -> ALLOW),
	// while `push --tags origin other` pushes unreviewed `other` + v1.0 (matching real git --dry-run) -> DENY!
	dryTagsMain := exec.Command("git", "-C", repo, "-c", "remote.origin.push=refs/heads/other:refs/heads/main", "push", "--tags", "--dry-run", "--porcelain", "origin", "main")
	dryTagsMainOut, dryTagsMainErr := dryTagsMain.CombinedOutput()
	if dryTagsMainErr != nil {
		t.Fatalf("real git push --tags origin main --dry-run failed: %v\n%s", dryTagsMainErr, string(dryTagsMainOut))
	}
	if !strings.Contains(string(dryTagsMainOut), "refs/heads/main") || !strings.Contains(string(dryTagsMainOut), "refs/tags/v1.0") {
		t.Fatalf("expected real git push --tags origin main to push main and v1.0, got:\n%s", string(dryTagsMainOut))
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git -c remote.origin.push=refs/heads/other:refs/heads/main push --tags origin main`); dec != "allow" {
		t.Fatalf("expected `git -c remote.origin.push=... push --tags origin main` (both reviewed) to ALLOW, got %s", raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git push --tags origin other`); dec != "deny" {
		t.Fatalf("expected `git push --tags origin other` (unreviewed other) to DENY, got %s", raw)
	}
}

type failingReader struct {
	prefix []byte
	sent   bool
	err    error
}

func (f *failingReader) Read(p []byte) (int, error) {
	if !f.sent && len(f.prefix) > 0 {
		f.sent = true
		n := copy(p, f.prefix)
		return n, nil
	}
	return 0, f.err
}

// Task 4 (P0 #5 + F-006): Launcher-configured fail-closed PreToolUse payload handling across all formats.
func TestPreToolFailClosedInputHandlingAcrossFormats(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	// 1. ParsePreToolFormat validation.
	for _, tc := range []struct {
		raw  string
		want PreToolFormat
	}{
		{"", PreToolFormatAuto},
		{"   ", PreToolFormatAuto},
		{"auto", PreToolFormatAuto},
		{" AUTO ", PreToolFormatAuto},
		{"antigravity", PreToolFormatAntigravity},
		{"Antigravity", PreToolFormatAntigravity},
		{"claude", PreToolFormatClaude},
		{"CLAUDE", PreToolFormatClaude},
		{"codex", PreToolFormatCodex},
		{" Codex ", PreToolFormatCodex},
	} {
		got, err := ParsePreToolFormat(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("ParsePreToolFormat(%q) = (%q, %v), want (%q, nil)", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"bogus", "json", "gemini", "antigravity claude"} {
		if got, err := ParsePreToolFormat(bad); err == nil {
			t.Fatalf("ParsePreToolFormat(%q) = (%q, nil), want error", bad, got)
		}
	}

	assertDeny := func(t *testing.T, label string, format PreToolFormat, expectAntigravityWire bool, wantCode DenialCode, stdin io.Reader) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := RunPreToolWithFormat(stdin, &out, &errOut, sessDir, format)
		if expectAntigravityWire {
			if code != 0 {
				t.Fatalf("%s (format=%s): expected exit 0 for Antigravity JSON deny, got code=%d out=%q err=%q", label, format, code, out.String(), errOut.String())
			}
			if errOut.Len() != 0 {
				t.Fatalf("%s (format=%s): expected empty stderr for Antigravity JSON deny, got err=%q", label, format, errOut.String())
			}
			var resp map[string]string
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("%s (format=%s): invalid Antigravity JSON stdout %q: %v", label, format, out.String(), err)
			}
			if resp["decision"] != "deny" {
				t.Fatalf("%s (format=%s): expected decision=deny, got %+v", label, format, resp)
			}
			if wantCode != DenialNone && !strings.Contains(resp["reason"], string(wantCode)) {
				t.Fatalf("%s (format=%s): expected reason to contain %q, got %q", label, format, wantCode, resp["reason"])
			}
			return
		}
		if code != 2 {
			t.Fatalf("%s (format=%s): expected exit 2 for stderr deny, got code=%d out=%q err=%q", label, format, code, out.String(), errOut.String())
		}
		if out.Len() != 0 {
			t.Fatalf("%s (format=%s): expected empty stdout for stderr deny, got out=%q", label, format, out.String())
		}
		if !strings.Contains(errOut.String(), "CrossVerify") {
			t.Fatalf("%s (format=%s): expected CrossVerify reason on stderr, got %q", label, format, errOut.String())
		}
		if wantCode != DenialNone && !strings.Contains(errOut.String(), string(wantCode)) {
			t.Fatalf("%s (format=%s): expected stderr to contain %q, got %q", label, format, wantCode, errOut.String())
		}
	}

	assertAllow := func(t *testing.T, label string, format PreToolFormat, expectAntigravityWire bool, payload string) {
		t.Helper()
		var out, errOut bytes.Buffer
		code := RunPreToolWithFormat(strings.NewReader(payload), &out, &errOut, sessDir, format)
		if code != 0 {
			t.Fatalf("%s (format=%s): expected exit 0 allow, got code=%d out=%q err=%q", label, format, code, out.String(), errOut.String())
		}
		if errOut.Len() != 0 {
			t.Fatalf("%s (format=%s): expected empty stderr on allow, got %q", label, format, errOut.String())
		}
		if expectAntigravityWire {
			var resp map[string]string
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp["decision"] != "allow" {
				t.Fatalf("%s (format=%s): expected Antigravity allow JSON, got out=%q err=%v", label, format, out.String(), err)
			}
		} else if out.Len() != 0 {
			t.Fatalf("%s (format=%s): expected empty stdout on Claude/Codex allow, got %q", label, format, out.String())
		}
	}

	allFormats := []PreToolFormat{PreToolFormatAntigravity, PreToolFormatClaude, PreToolFormatCodex, PreToolFormatAuto}

	// 2. nil stdin & 0-byte / partial failing io.Reader across ALL 4 formats.
	for _, fmtMode := range allFormats {
		wantAG := fmtMode == PreToolFormatAntigravity
		assertDeny(t, "nil_stdin", fmtMode, wantAG, DenialPayloadUnreadable, nil)
		assertDeny(t, "failing_reader_0bytes", fmtMode, wantAG, DenialPayloadUnreadable, &failingReader{err: errors.New("boom stdin")})
		wantAGPartial := fmtMode == PreToolFormatAntigravity || fmtMode == PreToolFormatAuto
		assertDeny(t, "failing_reader_with_ag_prefix", fmtMode, wantAGPartial, DenialPayloadUnreadable, &failingReader{
			prefix: []byte(`{"hookEventName":"PreToolUse"`),
			err:    errors.New("broken pipe"),
		})
	}

	// 3. Empty & whitespace-only stdin across ALL 4 formats.
	for _, fmtMode := range allFormats {
		wantAG := fmtMode == PreToolFormatAntigravity
		assertDeny(t, "empty_stdin", fmtMode, wantAG, DenialMalformedPayload, strings.NewReader(""))
		assertDeny(t, "whitespace_stdin", fmtMode, wantAG, DenialMalformedPayload, strings.NewReader("   \t\r\n  "))
	}

	// 4. Oversized / truncated payload (> 2 MiB) WITH and WITHOUT early "hookEventName" marker across ALL 4 formats.
	oversizedWithMarker := `{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":"` + strings.Repeat("a", maxPreToolBytes+128) + `"}}}`
	oversizedWithoutMarker := `{"tool_name":"Bash","tool_input":{"command":"` + strings.Repeat("b", maxPreToolBytes+128) + `"}}`
	for _, fmtMode := range allFormats {
		wantAGWithMarker := fmtMode == PreToolFormatAntigravity || fmtMode == PreToolFormatAuto
		assertDeny(t, "oversized_with_marker", fmtMode, wantAGWithMarker, DenialPayloadTruncated, strings.NewReader(oversizedWithMarker))

		wantAGWithoutMarker := fmtMode == PreToolFormatAntigravity
		assertDeny(t, "oversized_without_marker", fmtMode, wantAGWithoutMarker, DenialPayloadTruncated, strings.NewReader(oversizedWithoutMarker))
	}

	// 5. Malformed JSON, non-object JSON, trailing garbage, unrecognized empty objects across ALL 4 formats.
	markerlessBadPayloads := []struct {
		name string
		body string
	}{
		{"malformed_json", `{bad`},
		{"json_array", `[]`},
		{"json_string", `"str"`},
		{"json_null", `null`},
		{"json_number", `123`},
		{"json_bool", `true`},
		{"empty_object", `{}`},
		{"unrecognized_object", `{"foo":"bar"}`},
		{"trailing_second_object", `{"tool_name":"Read","tool_input":{"file_path":"README.md"}} {"extra":1}`},
		{"trailing_garbage_non_ag", `{"tool_name":"Read","tool_input":{"file_path":"README.md"}} trailing`},
	}
	for _, tc := range markerlessBadPayloads {
		for _, fmtMode := range allFormats {
			wantAG := fmtMode == PreToolFormatAntigravity
			assertDeny(t, tc.name, fmtMode, wantAG, DenialMalformedPayload, strings.NewReader(tc.body))
		}
	}

	// Trailing garbage WITH Antigravity marker: antigravity & auto emit Antigravity JSON deny; claude & codex emit stderr + exit 2.
	trailingAG := `{"hookEventName":"PreToolUse","toolCall":{"name":"read_file","args":{}}} trailing`
	for _, fmtMode := range allFormats {
		wantAG := fmtMode == PreToolFormatAntigravity || fmtMode == PreToolFormatAuto
		assertDeny(t, "trailing_garbage_ag", fmtMode, wantAG, DenialMalformedPayload, strings.NewReader(trailingAG))
	}

	// 6. Malformed `arguments`, wrong-typed command fields, conflicting command fields, and missing/empty shell commands.
	badHostPayloads := []struct {
		name   string
		body   string
		format PreToolFormat
		wantAG bool
	}{
		{
			name:   "malformed_arguments_string",
			body:   `{"tool_name":"shell","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","arguments":"{bad"}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "non_object_arguments_string_null",
			body:   `{"tool_name":"Read","arguments":"null"}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "non_object_arguments_string_array",
			body:   `{"tool_name":"Read","arguments":"[1,2]"}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "trailing_garbage_arguments_string",
			body:   `{"tool_name":"shell","arguments":"{\"command\":\"go version\"} trailing"}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_arguments_number",
			body:   `{"tool_name":"Read","arguments":123}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_arguments_array",
			body:   `{"tool_name":"shell","arguments":["git","push"]}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_arguments_bool",
			body:   `{"tool_name":"Read","arguments":true}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_CommandLine_number",
			body:   `{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":123}}}`,
			format: PreToolFormatAntigravity,
			wantAG: true,
		},
		{
			name:   "wrong_type_command_bool",
			body:   `{"tool_name":"Bash","tool_input":{"command":true}}`,
			format: PreToolFormatClaude,
			wantAG: false,
		},
		{
			name:   "wrong_type_cmd_object",
			body:   `{"tool_name":"shell","tool_input":{"cmd":{"nested":"git push"}}}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_command_array_mixed_int",
			body:   `{"tool_name":"shell","tool_input":{"command":["git",42]}}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_command_array_empty",
			body:   `{"tool_name":"shell","tool_input":{"command":[]}}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "wrong_type_command_array_empty_exec",
			body:   `{"tool_name":"shell","tool_input":{"command":[""]}}`,
			format: PreToolFormatCodex,
			wantAG: false,
		},
		{
			name:   "non_shell_tool_with_malformed_command_key",
			body:   `{"hookEventName":"PreToolUse","toolCall":{"name":"read_file","args":{"Path":"README.md","command":123}}}`,
			format: PreToolFormatAntigravity,
			wantAG: true,
		},
		{
			name:   "conflicting_command_keys",
			body:   `{"tool_name":"Bash","tool_input":{"CommandLine":"echo ok","command":"git push origin main"}}`,
			format: PreToolFormatClaude,
			wantAG: false,
		},
		{
			name:   "pretooluse_event_missing_tool_fields",
			body:   `{"hookEventName":"PreToolUse"}`,
			format: PreToolFormatAntigravity,
			wantAG: true,
		},
	}
	for _, tc := range badHostPayloads {
		assertDeny(t, tc.name, tc.format, tc.wantAG, DenialMalformedPayload, strings.NewReader(tc.body))
	}

	// Shell execution tools with missing / empty / whitespace / null command MUST FAIL CLOSED.
	shellTools := []string{
		"run_command", "Bash", "bash.exe", "sh", "sh.exe", "zsh", "zsh.exe", "dash", "dash.exe",
		"shell", "exec_command", "execute_command", "run_shell_command", "terminal",
		"powershell", "powershell.exe", "pwsh", "pwsh.exe", "cmd", "cmd.exe",
	}
	for _, tool := range shellTools {
		agMissing, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": tool, "args": map[string]any{}},
		})
		assertDeny(t, "ag_missing_cmd_"+tool, PreToolFormatAntigravity, true, DenialMalformedPayload, bytes.NewReader(agMissing))

		agEmpty, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": tool, "args": map[string]any{"CommandLine": "   "}},
		})
		assertDeny(t, "ag_empty_cmd_"+tool, PreToolFormatAntigravity, true, DenialMalformedPayload, bytes.NewReader(agEmpty))

		claudeMissing, _ := json.Marshal(map[string]any{
			"tool_name":  tool,
			"cwd":        repo,
			"tool_input": map[string]any{},
		})
		assertDeny(t, "claude_missing_cmd_"+tool, PreToolFormatClaude, false, DenialMalformedPayload, bytes.NewReader(claudeMissing))

		codexNullCmd, _ := json.Marshal(map[string]any{
			"tool_name":  tool,
			"cwd":        repo,
			"tool_input": map[string]any{"command": nil},
		})
		assertDeny(t, "codex_null_cmd_"+tool, PreToolFormatCodex, false, DenialMalformedPayload, bytes.NewReader(codexNullCmd))
	}

	// 7. Valid non-shell tools without command keys MUST ALLOW across Antigravity and Claude/Codex.
	agRead, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "read_file", "args": map[string]any{"Path": "README.md"}},
	})
	assertAllow(t, "ag_read_file_explicit", PreToolFormatAntigravity, true, string(agRead))
	assertAllow(t, "ag_read_file_auto", PreToolFormatAuto, true, string(agRead))

	claudeRead, _ := json.Marshal(map[string]any{
		"tool_name":  "Read",
		"cwd":        repo,
		"tool_input": map[string]any{"file_path": "README.md"},
	})
	assertAllow(t, "claude_read_explicit", PreToolFormatClaude, false, string(claudeRead))
	assertAllow(t, "claude_read_auto", PreToolFormatAuto, false, string(claudeRead))

	codexEdit, _ := json.Marshal(map[string]any{
		"tool_name": "edit_file",
		"cwd":       repo,
		"arguments": `{"path":"app.go","content":"ok"}`,
	})
	assertAllow(t, "codex_edit_explicit", PreToolFormatCodex, false, string(codexEdit))
	assertAllow(t, "codex_edit_auto", PreToolFormatAuto, false, string(codexEdit))

	// 8. Valid string-array command with whitespace/quotes: benign echo allows, gated git commit denies!
	codexBenignArr, _ := json.Marshal(map[string]any{
		"tool_name":  "shell",
		"cwd":        repo,
		"tool_input": map[string]any{"command": []string{"echo", "it's ok"}},
	})
	assertAllow(t, "codex_benign_single_quote_array", PreToolFormatCodex, false, string(codexBenignArr))

	codexQuotedArr, _ := json.Marshal(map[string]any{
		"tool_name":  "shell",
		"cwd":        repo,
		"tool_input": map[string]any{"command": []string{"bash", "-lc", `git commit -m "sneaky fix"`}},
	})
	assertDeny(t, "codex_quoted_array_commit", PreToolFormatCodex, false, DenialNone, bytes.NewReader(codexQuotedArr))

	// Valid JSON object string arguments with workdir targeting unreviewed repo still denies commit!
	argsStr, _ := json.Marshal(map[string]any{"command": `git commit -m "via arguments"`, "workdir": repo})
	codexArgsCommit, _ := json.Marshal(map[string]any{
		"tool_name": "shell",
		"cwd":       t.TempDir(),
		"arguments": string(argsStr),
	})
	assertDeny(t, "codex_valid_string_arguments_workdir", PreToolFormatCodex, false, DenialNone, bytes.NewReader(codexArgsCommit))

	// 9. CROSSVERIFY_PRETOOL_FORMAT env handling on RunPreTool / RunPreToolWithOverrideAuth (valid + invalid fail-closed).
	t.Run("env_format_antigravity_and_invalid_fail_closed", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "antigravity")
		var out, errOut bytes.Buffer
		code := RunPreTool(strings.NewReader("{bad"), &out, &errOut, sessDir)
		if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) || errOut.Len() != 0 {
			t.Fatalf("CROSSVERIFY_PRETOOL_FORMAT=antigravity on {bad want JSON deny + exit 0, got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}

		t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "not_a_real_format")
		out.Reset()
		errOut.Reset()
		code = RunPreTool(bytes.NewReader(claudeRead), &out, &errOut, sessDir)
		if code != 2 || !strings.Contains(errOut.String(), "invalid PreToolUse format") {
			t.Fatalf("invalid CROSSVERIFY_PRETOOL_FORMAT must fail closed (exit 2 + stderr), got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	})

	// 10. Direct call with invalid PreToolFormat fails closed.
	{
		var out, errOut bytes.Buffer
		code := RunPreToolWithFormat(bytes.NewReader(claudeRead), &out, &errOut, sessDir, PreToolFormat("bogus"))
		if code != 2 || !strings.Contains(errOut.String(), "invalid PreToolUse format") {
			t.Fatalf("RunPreToolWithFormat(bogus) must fail closed (exit 2), got code=%d out=%q err=%q", code, out.String(), errOut.String())
		}
	}
}

// Audit Remediation F-001: Prefix wrappers (nohup, env, sudo, time, etc.) and Start-Process must preserve token expansion metadata.
func TestAuditF001PrefixWrapperDynamicExpansionMetadata(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	dynamicCases := []struct {
		cmd  string
		code DenialCode
	}{
		{`nohup $GIT push origin main`, DenialSyntaxDynamicExec},
		{`env $CV approve --id aud_1 --reason x`, DenialSyntaxDynamicExec},
		{`sudo $GIT commit -m x`, DenialSyntaxDynamicExec},
		{`time git $sub origin main`, DenialSyntaxDynamicGitSubcmd},
		{`env git $sub`, DenialSyntaxDynamicGitSubcmd},
		{`sudo env nohup $GIT push`, DenialSyntaxDynamicExec},
		{`env crossverify $sub`, DenialSyntaxDynamicGitSubcmd},
		{`Start-Process -FilePath $GIT -ArgumentList "push","origin","main"`, DenialSyntaxDynamicExec},
		{`Start-Process -FilePath git -ArgumentList "push",$sub`, DenialSyntaxDynamicExec},
		{`Start-Process -FilePath crossverify -ArgumentList "approve",$x`, DenialSyntaxDynamicExec},
	}
	for _, tc := range dynamicCases {
		res := ParseCommand(tc.cmd, repo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != tc.code {
			t.Fatalf("F-001: ParseCommand(%q) = (status=%q, code=%q, err=%q), want (ParseUnsupported, %q)",
				tc.cmd, res.Status, res.UnsupportedCode, res.UnsupportedErr, tc.code)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, tc.cmd); dec != "deny" {
			t.Fatalf("F-001: RunPreTool(%q) expected deny, got %s", tc.cmd, raw)
		}
	}

	// Start-Process with PowerShell @args splatting in ArgumentList must also fail closed.
	for _, cmdLine := range []string{
		`Start-Process -FilePath git -ArgumentList @args`,
		`Start-Process -FilePath @target -ArgumentList "push"`,
	} {
		res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: DialectPowerShell})
		if res.Status != ParseUnsupported {
			t.Fatalf("F-001: ParseCommandWithContext(%q, PowerShell) expected ParseUnsupported, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("F-001: RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
	}

	// Benign static wrapped commands MUST still return ParseOKNonGated and allow.
	for _, cmdLine := range []string{
		`nohup echo hello`,
		`env FOO=1 go test ./...`,
		`time git status`,
		`sudo ls -la`,
	} {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseOKNonGated {
			t.Fatalf("F-001: benign wrapped command %q expected ParseOKNonGated, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("F-001: benign wrapped command %q expected allow, got %s", cmdLine, raw)
		}
	}
}

// Audit Remediation F-003 (Parser part): resolveDirStep and BaseDir/wrapper directory steps must NOT lexically collapse <symlink>/..
func TestAuditF003ResolveDirStepAndSymlinkTraversal(t *testing.T) {
	t.Parallel()
	// 1. Direct unit tests for resolveDirStep preserving traversal spelling without filepath.Clean.
	if runtime.GOOS == "windows" {
		if got := resolveDirStep(`C:\repoA\linkToBSub\`, `..`); got != `C:\repoA\linkToBSub\..` {
			t.Fatalf("resolveDirStep Windows trailing slash = %q, want %q", got, `C:\repoA\linkToBSub\..`)
		}
		if got := resolveDirStep(`C:\repoA\linkToBSub`, `..\sub`); got != `C:\repoA\linkToBSub\..\sub` {
			t.Fatalf("resolveDirStep Windows rel = %q, want %q", got, `C:\repoA\linkToBSub\..\sub`)
		}
		if got := resolveDirStep(`C:\repoA`, `\foo\..\bar`); got != `C:\foo\..\bar` {
			t.Fatalf("resolveDirStep Windows root-relative = %q, want %q", got, `C:\foo\..\bar`)
		}
		if got := resolveDirStep(`C:\`, `a\..\b`); got != `C:\a\..\b` {
			t.Fatalf("resolveDirStep Windows drive root = %q, want %q", got, `C:\a\..\b`)
		}
		if got := resolveDirStep(`C:\repoA`, `D:\other\..\sub`); got != `D:\other\..\sub` {
			t.Fatalf("resolveDirStep Windows abs step = %q, want %q", got, `D:\other\..\sub`)
		}
	} else {
		if got := resolveDirStep(`/repoA/linkToBSub/`, `..`); got != `/repoA/linkToBSub/..` {
			t.Fatalf("resolveDirStep POSIX trailing slash = %q, want %q", got, `/repoA/linkToBSub/..`)
		}
		if got := resolveDirStep(`/repoA/linkToBSub`, `../sub`); got != `/repoA/linkToBSub/../sub` {
			t.Fatalf("resolveDirStep POSIX rel = %q, want %q", got, `/repoA/linkToBSub/../sub`)
		}
		if got := resolveDirStep(`/`, `a/../b`); got != `/a/../b` {
			t.Fatalf("resolveDirStep POSIX root = %q, want %q", got, `/a/../b`)
		}
		if got := resolveDirStep(`/repoA`, `/other/../sub`); got != `/other/../sub` {
			t.Fatalf("resolveDirStep POSIX abs step = %q, want %q", got, `/other/../sub`)
		}
		if got := resolveLogicalDirStep(`/repoA/linkToBSub/`, `..`); got != `/repoA` {
			t.Fatalf("resolveLogicalDirStep POSIX trailing slash = %q, want %q", got, `/repoA`)
		}
		if got := resolveLogicalDirStep(`/repoA/linkToBSub`, `../sub`); got != `/repoA/sub` {
			t.Fatalf("resolveLogicalDirStep POSIX rel = %q, want %q", got, `/repoA/sub`)
		}
		if got := resolveLogicalDirStep(`/repoA`, `/other/../sub`); got != `/sub` {
			t.Fatalf("resolveLogicalDirStep POSIX abs = %q, want %q", got, `/sub`)
		}
	}
	if runtime.GOOS == "windows" {
		if got := resolveLogicalDirStep(`C:\repoA\linkToBSub\`, `..`); got != `C:\repoA` {
			t.Fatalf("resolveLogicalDirStep Windows trailing slash = %q, want %q", got, `C:\repoA`)
		}
		if got := resolveLogicalDirStep(`C:\repoA\linkToBSub`, `..\sub`); got != `C:\repoA\sub` {
			t.Fatalf("resolveLogicalDirStep Windows rel = %q, want %q", got, `C:\repoA\sub`)
		}
		if got := resolveLogicalDirStep(`C:\repoA`, `\foo\..\bar`); got != `C:\bar` {
			t.Fatalf("resolveLogicalDirStep Windows root-rel = %q, want %q", got, `C:\bar`)
		}
	}

	// Verify logical vs physical cd, wrapper directories, and DialectAuto reconciliation.
	if res := ParseCommandWithContext(`cd linkToRepoBSub && cd .. && git push origin main`, ParseContext{BaseDir: `/repoA`, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 {
		t.Fatalf("expected ParseOKGated push for POSIX cd, got %+v", res)
	} else if want := filepath.Clean(`/repoA`); res.Targets[0].workDir != want {
		t.Fatalf("F-003: POSIX default cd linkToRepoBSub && cd .. must resolve logically to %q, got %q", want, res.Targets[0].workDir)
	}
	if res := ParseCommandWithContext(`cd -L linkToRepoBSub && cd -L .. && git push origin main`, ParseContext{BaseDir: `/repoA`, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 {
		t.Fatalf("expected ParseOKGated push for POSIX cd -L, got %+v", res)
	} else if want := filepath.Clean(`/repoA`); res.Targets[0].workDir != want {
		t.Fatalf("F-003: POSIX cd -L linkToRepoBSub && cd -L .. must resolve logically to %q, got %q", want, res.Targets[0].workDir)
	}
	if res := ParseCommandWithContext(`cd linkToRepoBSub && cd -P .. && git push origin main`, ParseContext{BaseDir: `/repoA`, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 {
		t.Fatalf("expected ParseOKGated push for POSIX cd -P .., got %+v", res)
	} else {
		wantSuffix := string(os.PathSeparator) + `linkToRepoBSub` + string(os.PathSeparator) + `..`
		if !strings.HasSuffix(res.Targets[0].workDir, wantSuffix) {
			t.Fatalf("F-003: POSIX cd linkToRepoBSub && cd -P .. must preserve physical traversal (%q), got %q", wantSuffix, res.Targets[0].workDir)
		}
	}
	if res := ParseCommand(`cd linkToRepoBSub && cd .. && git push origin main`, `/repoA`); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
		t.Fatalf("F-003: DialectAuto cd linkToRepoBSub && cd .. must fail closed with DenialSyntaxDialectAmbiguity, got %+v", res)
	}
	if res := ParseCommand(`env -C linkToRepoBSub/.. git push origin main`, `/repoA`); res.Status != ParseOKGated || len(res.Targets) != 1 {
		t.Fatalf("expected ParseOKGated push for env -C, got %+v", res)
	} else if !strings.Contains(res.Targets[0].workDir, `linkToRepoBSub/..`) {
		t.Fatalf("F-003: env -C linkToRepoBSub/.. must preserve traversal spelling, got workDir=%q", res.Targets[0].workDir)
	}
	if res := ParseCommand(`pwsh -WorkingDirectory linkToRepoBSub/.. -Command "git push origin main"`, `/repoA`); res.Status != ParseOKGated || len(res.Targets) != 1 {
		t.Fatalf("expected ParseOKGated push for pwsh -WorkingDirectory, got %+v", res)
	} else if !strings.Contains(res.Targets[0].workDir, `linkToRepoBSub/..`) {
		t.Fatalf("F-003: pwsh -WorkingDirectory linkToRepoBSub/.. must preserve traversal spelling, got workDir=%q", res.Targets[0].workDir)
	}

	// Cross-OS cd flag/mode/pushd/set -P tests using real directory link (symlink on POSIX, junction on Windows).
	t.Run("CrossOSLogicalAndPhysicalCD", func(t *testing.T) {
		t.Parallel()
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		repoA := initTestRepo(t)
		bareA := filepath.Join(t.TempDir(), "bareA.git")
		if out, err := exec.Command("git", "init", "--bare", bareA).CombinedOutput(); err != nil {
			t.Fatalf("init bareA: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoA, nil, "remote", "add", "origin", bareA)
		saveV2PassSessionForRepo(t, store, "aud_f003_cross_a", repoA, time.Now().UTC())

		repoASub := filepath.Join(repoA, "sub")
		if err := os.MkdirAll(repoASub, 0o755); err != nil {
			t.Fatalf("mkdir repoA/sub: %v", err)
		}

		repoB := initTestRepo(t)
		bareB := filepath.Join(t.TempDir(), "bareB.git")
		if out, err := exec.Command("git", "init", "--bare", bareB).CombinedOutput(); err != nil {
			t.Fatalf("init bareB: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoB, nil, "remote", "add", "origin", bareB)
		repoBSub := filepath.Join(repoB, "sub")
		if err := os.MkdirAll(repoBSub, 0o755); err != nil {
			t.Fatalf("mkdir repoB/sub: %v", err)
		}

		realB, err := filepath.EvalSymlinks(repoB)
		if err != nil {
			realB = repoB
		}

		runBashPreTool := func(cwd, cmdLine string) string {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        cwd,
				"tool_input": map[string]any{"command": cmdLine},
			})
			var out, errOut bytes.Buffer
			code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessDir, PreToolFormatClaude)
			if code == 0 {
				return "allow"
			}
			return "deny"
		}

		// Normal non-symlink subdir `cd sub && cd ..` must ALLOW under DialectAuto, even through a linked parent dir (like macOS /var -> /private/var).
		parentAliasDir := t.TempDir()
		aliasParent := filepath.Join(parentAliasDir, "alias_parent")
		makeTestDirLink(t, aliasParent, filepath.Dir(repoA))
		aliasedRepoA := filepath.Join(aliasParent, filepath.Base(repoA))
		if dec, _, raw := runPreToolJSON(t, sessDir, aliasedRepoA, `cd sub && cd .. && git push origin main`); dec != "allow" {
			t.Fatalf("F-003: DialectAuto normal `cd sub && cd ..` via linked parent %q MUST ALLOW, got %s", aliasedRepoA, raw)
		}

		// `cd -` and bare `cd` in POSIX/PS fail closed!
		for _, cmdLine := range []string{
			`cd - && git push origin main`,
			`cd && git push origin main`,
		} {
			if dec := runBashPreTool(repoA, cmdLine); dec != "deny" {
				t.Fatalf("F-003: Bash(%q) must fail closed (deny), got %s", cmdLine, dec)
			}
		}

		linkInA := filepath.Join(repoA, "linkToRepoBSub")
		if err := os.Symlink(repoBSub, linkInA); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("skipping symlink cd -L/-P subtests on Windows without symlink privilege: %v", err)
			}
			t.Fatalf("os.Symlink(%s -> %s): %v", linkInA, repoBSub, err)
		}
		t.Cleanup(func() { _ = os.Remove(linkInA) })

		// Logical default `cd` / `cd -L` / `cd -PL` in DialectPOSIX (Bash) lands in repoA -> ALLOW!
		for _, cmdLine := range []string{
			`cd linkToRepoBSub && cd .. && git push origin main`,
			`cd -L linkToRepoBSub && cd -L .. && git push origin main`,
			`cd -PL linkToRepoBSub && cd .. && git push origin main`,
			`pushd linkToRepoBSub && cd .. && git push origin main`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX})
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].workDir != repoA {
				t.Fatalf("F-003: DialectPOSIX(%q) want workDir=%q, got %+v", cmdLine, repoA, res)
			}
			if dec := runBashPreTool(repoA, cmdLine); dec != "allow" {
				t.Fatalf("F-003: Bash(%q) from reviewed repoA expected allow, got %s", cmdLine, dec)
			}
		}

		// Physical `cd -P` / `cd -LP` / `set -P` / `set -o physical` / `Set-Location` lands in unreviewed repoB -> DENY!
		for _, cmdLine := range []string{
			`cd -P linkToRepoBSub && cd .. && git push origin main`,
			`cd -LP linkToRepoBSub && cd .. && git push origin main`,
			`cd -Pe linkToRepoBSub && cd .. && git push origin main`,
			`set -P && cd linkToRepoBSub && cd .. && git push origin main`,
			`set -o physical && cd linkToRepoBSub && cd .. && git push origin main`,
			`set -P && cd linkToRepoBSub && set +P && cd .. && git push origin main`,
			`set -P && pushd linkToRepoBSub && cd .. && git push origin main`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX})
			if res.Status != ParseOKGated || len(res.Targets) != 1 {
				t.Fatalf("F-003: DialectPOSIX(%q) expected ParseOKGated, got %+v", cmdLine, res)
			}
			gotReal, _ := filepath.EvalSymlinks(res.Targets[0].workDir)
			if gotReal != realB {
				t.Fatalf("F-003: DialectPOSIX(%q) expected target repoB (%q), got %q (real=%q)", cmdLine, realB, res.Targets[0].workDir, gotReal)
			}
			if dec := runBashPreTool(repoA, cmdLine); dec != "deny" {
				t.Fatalf("F-003: Bash(%q) landing in unreviewed repoB MUST DENY, got %s", cmdLine, dec)
			}
		}

		// `set -P` followed by `set +o physical` restores logical cd -> lands in repoA!
		if res := ParseCommandWithContext(`set -P && set +o physical && cd linkToRepoBSub && cd .. && git push origin main`, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].workDir != repoA {
			t.Fatalf("F-003: set +o physical must restore logical cd to repoA (%q), got %+v", repoA, res)
		}

		// F-001: Conditional `false && set -P; cd linkToRepoBSub && cd ..` must fail closed (taint physical cd mode).
		if dec := runBashPreTool(repoA, `false && set -P; cd linkToRepoBSub && cd .. && git push origin main`); dec != "deny" {
			t.Fatalf("F-001: Bash(false && set -P; cd linkToRepoBSub && cd .. && git push) MUST DENY, got %s", dec)
		}
		if dec := runBashPreTool(repoA, `true || set -P && cd linkToRepoBSub && cd .. && git push origin main`); dec != "deny" {
			t.Fatalf("F-001: Bash(true || set -P && cd linkToRepoBSub && cd .. && git push) MUST DENY, got %s", dec)
		}

		// Background list `set -P && true &` must NOT leak physical cd mode into later foreground `cd linkToRepoBSub && cd ..`!
		if res := ParseCommandWithContext(`set -P && true & cd linkToRepoBSub && cd .. && git push origin main`, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX}); res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].workDir != repoA {
			t.Fatalf("F-001: background list set -P && true & must not leak into foreground cd, got %+v", res)
		}
		if dec := runBashPreTool(repoA, `set -P && true & cd linkToRepoBSub && cd .. && git push origin main`); dec != "allow" {
			t.Fatalf("F-001: Bash(set -P && true & cd linkToRepoBSub && cd .. && git push) from reviewed repoA expected allow, got %s", dec)
		}
		sessOnlyBCross := t.TempDir()
		storeOnlyBCross, err := session.NewStore(sessOnlyBCross)
		if err != nil {
			t.Fatalf("NewStore onlyBCross: %v", err)
		}
		saveV2PassSessionForRepo(t, storeOnlyBCross, "aud_f001_cross_b", repoB, time.Now().UTC())
		{
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        repoA,
				"tool_input": map[string]any{"command": `set -P && true & cd linkToRepoBSub && cd .. && git push origin main`},
			})
			var out, errOut bytes.Buffer
			if code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessOnlyBCross, PreToolFormatClaude); code != 2 {
				t.Fatalf("F-001: Bash(set -P && true & cd linkToRepoBSub && cd .. && git push) when only repoB has PASS MUST DENY, got code=%d out=%q err=%q", code, out.String(), errOut.String())
			}
		}

		// PowerShell Set-Location / sl resolve physically -> unreviewed repoB -> DENY!
		for _, cmdLine := range []string{
			`Set-Location linkToRepoBSub; Set-Location ..; git push origin main`,
			`sl linkToRepoBSub; sl ..; git push origin main`,
		} {
			res := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repoA, HostDialect: DialectPowerShell})
			if res.Status != ParseOKGated || len(res.Targets) != 1 {
				t.Fatalf("F-003: DialectPowerShell(%q) expected ParseOKGated, got %+v", cmdLine, res)
			}
			gotReal, _ := filepath.EvalSymlinks(res.Targets[0].workDir)
			if gotReal != realB {
				t.Fatalf("F-003: PowerShell(%q) expected repoB (%q), got %q (real=%q)", cmdLine, realB, res.Targets[0].workDir, gotReal)
			}
		}

		// DialectAuto MUST fail closed on `cd linkToRepoBSub && cd ..` (POSIX -> repoA, PowerShell -> repoB)
		if res := ParseCommand(`cd linkToRepoBSub && cd .. && git push origin main`, repoA); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
			t.Fatalf("F-003: DialectAuto cd linkToRepoBSub && cd .. expected DenialSyntaxDialectAmbiguity, got %+v", res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `cd linkToRepoBSub && cd .. && git push origin main`); dec != "deny" {
			t.Fatalf("F-003: DialectAuto RunPreTool(cd linkToRepoBSub && cd ..) MUST DENY, got %s", raw)
		}
		// DialectAuto `cd -P linkToRepoBSub && cd ..` agrees on repoB -> DENY because repoB has NO PASS!
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `cd -P linkToRepoBSub && cd .. && git push origin main`); dec != "deny" {
			t.Fatalf("F-003: DialectAuto RunPreTool(cd -P linkToRepoBSub && cd ..) landing in unreviewed repoB MUST DENY, got %s", raw)
		}
	})

	// 2. Real POSIX shell (sh/bash) oracle + symlink traversal E2E tests.
	t.Run("POSIXSymlinkTraversal", func(t *testing.T) {
		t.Parallel()
		if runtime.GOOS == "windows" {
			t.Skip("skipping real POSIX shell symlink oracle on Windows")
		}
		shellExe, err := exec.LookPath("bash")
		if err != nil {
			shellExe, err = exec.LookPath("sh")
			if err != nil {
				t.Skip("no POSIX sh/bash available on PATH")
			}
		}

		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		repoA := initTestRepo(t)
		bareA := filepath.Join(t.TempDir(), "bareA.git")
		if out, err := exec.Command("git", "init", "--bare", bareA).CombinedOutput(); err != nil {
			t.Fatalf("init bareA: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoA, nil, "remote", "add", "origin", bareA)
		saveV2PassSessionForRepo(t, store, "aud_f003_a", repoA, time.Now().UTC())

		repoB := initTestRepo(t)
		bareB := filepath.Join(t.TempDir(), "bareB.git")
		if out, err := exec.Command("git", "init", "--bare", bareB).CombinedOutput(); err != nil {
			t.Fatalf("init bareB: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoB, nil, "remote", "add", "origin", bareB)
		repoBSub := filepath.Join(repoB, "sub")
		if err := os.MkdirAll(repoBSub, 0o755); err != nil {
			t.Fatalf("mkdir repoB/sub: %v", err)
		}
		linkInA := filepath.Join(repoA, "linkToRepoBSub")
		if err := os.Symlink(repoBSub, linkInA); err != nil {
			t.Fatalf("os.Symlink(%s -> %s): %v", linkInA, repoBSub, err)
		}
		t.Cleanup(func() { _ = os.Remove(linkInA) })

		canonRepoA := filepath.ToSlash(runGitTestCmd(t, repoA, nil, "rev-parse", "--show-toplevel"))
		canonRepoB := filepath.ToSlash(runGitTestCmd(t, repoB, nil, "rev-parse", "--show-toplevel"))

		runRealShellToplevel := func(shellCmd string) string {
			t.Helper()
			c := exec.Command(shellExe, "-c", shellCmd)
			c.Dir = repoA
			out, err := c.CombinedOutput()
			if err != nil {
				t.Fatalf("%s -c %q failed: %v\n%s", shellExe, shellCmd, err, string(out))
			}
			return filepath.ToSlash(strings.TrimSpace(string(out)))
		}
		runBashPreTool := func(dir, cmdLine string) string {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        dir,
				"tool_input": map[string]any{"command": cmdLine},
			})
			var out, errOut bytes.Buffer
			if code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessDir, PreToolFormatClaude); code == 0 {
				return "allow"
			}
			return "deny"
		}

		// (a) Real shell logical `cd` and `cd -L` land in repoA -> Bash hook agrees (ALLOW when repoA has PASS, DENY when only repoB has PASS)!
		for _, tc := range []struct {
			probe string
			push  string
		}{
			{`cd linkToRepoBSub && cd .. && git rev-parse --show-toplevel`, `cd linkToRepoBSub && cd .. && git push origin main`},
			{`cd -L linkToRepoBSub && cd -L .. && git rev-parse --show-toplevel`, `cd -L linkToRepoBSub && cd -L .. && git push origin main`},
		} {
			if got := runRealShellToplevel(tc.probe); got != canonRepoA {
				t.Fatalf("expected real POSIX shell %q to land in repoA (%s), got %s", tc.probe, canonRepoA, got)
			}
			if dec := runBashPreTool(repoA, tc.push); dec != "allow" {
				t.Fatalf("F-003: Bash(%q) matching real shell (repoA with PASS) expected allow, got %s", tc.push, dec)
			}
			// Under DialectAuto, logical/physical mismatch MUST fail closed with DenialSyntaxDialectAmbiguity!
			if res := ParseCommand(tc.push, repoA); res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxDialectAmbiguity {
				t.Fatalf("F-003: DialectAuto(%q) expected DenialSyntaxDialectAmbiguity, got %+v", tc.push, res)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, tc.push); dec != "deny" {
				t.Fatalf("F-003: DialectAuto RunPreTool(%q) MUST DENY, got %s", tc.push, raw)
			}
		}

		// Reverse PASS test: repoA has NO PASS, repoB HAS PASS -> logical `cd` landing in repoA MUST DENY!
		sessOnlyB := t.TempDir()
		storeOnlyB, err := session.NewStore(sessOnlyB)
		if err != nil {
			t.Fatalf("NewStore onlyB: %v", err)
		}
		saveV2PassSessionForRepo(t, storeOnlyB, "aud_f003_b", repoB, time.Now().UTC())
		for _, pushCmd := range []string{
			`cd linkToRepoBSub && cd .. && git push origin main`,
			`cd -L linkToRepoBSub && cd -L .. && git push origin main`,
		} {
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        repoA,
				"tool_input": map[string]any{"command": pushCmd},
			})
			var out, errOut bytes.Buffer
			if code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessOnlyB, PreToolFormatClaude); code != 2 {
				t.Fatalf("F-003: Bash(%q) landing in unreviewed repoA (when only repoB has PASS) MUST DENY, got code=%d out=%q err=%q", pushCmd, code, out.String(), errOut.String())
			}
		}

		// (b) Real shell physical `cd -P` / `set -P` / `set -o physical` land in repoB -> BOTH Bash and DialectAuto DENY when only repoA has PASS!
		for _, tc := range []struct {
			probe string
			push  string
		}{
			{`cd -P linkToRepoBSub && cd .. && git rev-parse --show-toplevel`, `cd -P linkToRepoBSub && cd .. && git push origin main`},
			{`cd linkToRepoBSub && cd -P .. && git rev-parse --show-toplevel`, `cd linkToRepoBSub && cd -P .. && git push origin main`},
			{`set -P && cd linkToRepoBSub && cd .. && git rev-parse --show-toplevel`, `set -P && cd linkToRepoBSub && cd .. && git push origin main`},
			{`set -o physical && cd linkToRepoBSub && cd .. && git rev-parse --show-toplevel`, `set -o physical && cd linkToRepoBSub && cd .. && git push origin main`},
		} {
			if got := runRealShellToplevel(tc.probe); got != canonRepoB {
				t.Fatalf("expected real POSIX shell %q to land in repoB (%s), got %s", tc.probe, canonRepoB, got)
			}
			if dec := runBashPreTool(repoA, tc.push); dec != "deny" {
				t.Fatalf("F-003: Bash(%q) landing in unreviewed repoB MUST DENY, got %s", tc.push, dec)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, tc.push); dec != "deny" {
				t.Fatalf("F-003: DialectAuto RunPreTool(%q) landing in unreviewed repoB MUST DENY, got %s", tc.push, raw)
			}
		}

		// (c) Direct BaseDir / env -C / pwsh -WorkingDirectory physical traversal -> repoB -> MUST DENY!
		traversedDir := linkInA + string(os.PathSeparator) + ".."
		chk := exec.Command("git", "rev-parse", "--show-toplevel")
		chk.Dir = traversedDir
		chkOut, chkErr := chk.CombinedOutput()
		if chkErr != nil || filepath.ToSlash(strings.TrimSpace(string(chkOut))) != canonRepoB {
			t.Fatalf("expected real git in %q to resolve to repoB (%s), got %q err=%v", traversedDir, canonRepoB, strings.TrimSpace(string(chkOut)), chkErr)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, traversedDir, `git push origin main`); dec != "deny" {
			t.Fatalf("F-003: RunPreTool with BaseDir=%q landing in unreviewed repoB MUST DENY, got %s", traversedDir, raw)
		}
		for _, cmdLine := range []string{
			`env -C linkToRepoBSub/.. git push origin main`,
			`pwsh -WorkingDirectory linkToRepoBSub/.. -Command "git push origin main"`,
		} {
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, cmdLine); dec != "deny" {
				t.Fatalf("F-003: RunPreTool(%q) from repoA landing in unreviewed repoB MUST DENY, got %s", cmdLine, raw)
			}
		}

		// (d) Real POSIX shell pipeline-local directory & mode isolation:
		// Left-hand pipeline stage runs in a subshell in Bash, so `cd` / `set -P` MUST NOT persist to later commands.
		runRealShellFrom := func(startDir, script string) string {
			t.Helper()
			shBin := "bash"
			if _, err := exec.LookPath(shBin); err != nil {
				shBin = "sh"
			}
			cmd := exec.Command(shBin, "-c", script)
			cmd.Dir = startDir
			out, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("real shell %s -c %q in %s failed: %v\n%s", shBin, script, startDir, err, string(out))
			}
			return filepath.ToSlash(strings.TrimSpace(string(out)))
		}

		pipeLeftCDProbe := fmt.Sprintf(`cd "%s" | cat; git rev-parse --show-toplevel`, filepath.ToSlash(repoA))
		pipeLeftCDPush := fmt.Sprintf(`cd "%s" | cat; git push origin main`, filepath.ToSlash(repoA))
		if got := runRealShellFrom(repoB, pipeLeftCDProbe); got != canonRepoB {
			t.Fatalf("expected real POSIX shell %q from repoB to stay in repoB (%s), got %s", pipeLeftCDProbe, canonRepoB, got)
		}
		if dec := runBashPreTool(repoB, pipeLeftCDPush); dec != "deny" {
			t.Fatalf("F-003: Bash(%q) from unreviewed repoB MUST DENY (pipeline-local cd cannot persist to reviewed repoA), got %s", pipeLeftCDPush, dec)
		}

		pipeLeftCDReverseProbe := fmt.Sprintf(`cd "%s" | cat; git rev-parse --show-toplevel`, filepath.ToSlash(repoB))
		pipeLeftCDReversePush := fmt.Sprintf(`cd "%s" | cat; git push origin main`, filepath.ToSlash(repoB))
		if got := runRealShellFrom(repoA, pipeLeftCDReverseProbe); got != canonRepoA {
			t.Fatalf("expected real POSIX shell %q from repoA to stay in repoA (%s), got %s", pipeLeftCDReverseProbe, canonRepoA, got)
		}
		if dec := runBashPreTool(repoA, pipeLeftCDReversePush); dec != "allow" {
			t.Fatalf("F-003: Bash(%q) from reviewed repoA MUST ALLOW (pipeline-local cd to repoB does not persist), got %s", pipeLeftCDReversePush, dec)
		}

		pipeLeftSetPProbe := `set -P | true; cd linkToRepoBSub && cd .. && git rev-parse --show-toplevel`
		pipeLeftSetPPush := `set -P | true; cd linkToRepoBSub && cd .. && git push origin main`
		if got := runRealShellFrom(repoA, pipeLeftSetPProbe); got != canonRepoA {
			t.Fatalf("expected real POSIX shell %q from repoA to remain logical repoA (%s), got %s", pipeLeftSetPProbe, canonRepoA, got)
		}
		if dec := runBashPreTool(repoA, pipeLeftSetPPush); dec != "allow" {
			t.Fatalf("F-003: Bash(%q) from reviewed repoA MUST ALLOW (pipeline-local set -P does not persist), got %s", pipeLeftSetPPush, dec)
		}
		payloadOnlyB, _ := json.Marshal(map[string]any{
			"tool_name":  "Bash",
			"cwd":        repoA,
			"tool_input": map[string]any{"command": pipeLeftSetPPush},
		})
		var outOnlyB, errOnlyB bytes.Buffer
		if code := RunPreToolWithFormat(bytes.NewReader(payloadOnlyB), &outOnlyB, &errOnlyB, sessOnlyB, PreToolFormatClaude); code != 2 {
			t.Fatalf("F-003: Bash(%q) when only repoB has PASS MUST DENY (lands in unreviewed repoA), got code=%d", pipeLeftSetPPush, code)
		}

		// Right-hand final pipeline stage persistence is shell-dependent (bash subshell vs zsh/lastpipe current shell) -> MUST fail closed!
		for _, tc := range []struct {
			cwd string
			cmd string
		}{
			{repoB, fmt.Sprintf(`true | cd "%s"; git push origin main`, filepath.ToSlash(repoA))},
			{repoA, fmt.Sprintf(`true | cd "%s"; cd .; git push origin main`, filepath.ToSlash(repoA))},
			{repoA, `true | set -P; cd linkToRepoBSub && cd .. && git push origin main`},
			{repoB, fmt.Sprintf(`cd "%s" & git push origin main`, filepath.ToSlash(repoA))},
		} {
			if dec := runBashPreTool(tc.cwd, tc.cmd); dec != "deny" {
				t.Fatalf("F-003: Bash(%q) in %s with pipeline/background directory mutation MUST DENY, got %s", tc.cmd, tc.cwd, dec)
			}
		}

		// (e) Real POSIX shell background list (`&&`/`||`/pipeline terminating in `&`) isolation oracle probes.
		runBashOnlyB := func(dir, cmdLine string) string {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        dir,
				"tool_input": map[string]any{"command": cmdLine},
			})
			var out, errOut bytes.Buffer
			if code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessOnlyB, PreToolFormatClaude); code == 0 {
				return "allow"
			}
			return "deny"
		}

		bgDirProbeFile := filepath.Join(t.TempDir(), "bg_dir.txt")
		bgCDProbe := fmt.Sprintf(`cd "%s" && git rev-parse --show-toplevel > "%s" & git rev-parse --show-toplevel; wait`, filepath.ToSlash(repoA), filepath.ToSlash(bgDirProbeFile))
		if got := runRealShellFrom(repoB, bgCDProbe); got != canonRepoB {
			t.Fatalf("F-001 real shell oracle: expected foreground after & to stay in repoB (%s), got %s", canonRepoB, got)
		}
		if bgOut, err := os.ReadFile(bgDirProbeFile); err != nil || filepath.ToSlash(strings.TrimSpace(string(bgOut))) != canonRepoA {
			t.Fatalf("F-001 real shell oracle: expected background list to run in repoA (%s), got %q err=%v", canonRepoA, string(bgOut), err)
		}
		bgCDDenyPush := fmt.Sprintf(`cd "%s" && true & git push origin main`, filepath.ToSlash(repoA))
		if dec := runBashPreTool(repoB, bgCDDenyPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY, got %s", bgCDDenyPush, dec)
		}

		bgCDAllowPush := fmt.Sprintf(`cd "%s" && true & git push origin main`, filepath.ToSlash(repoB))
		bgCDAllowProbe := fmt.Sprintf(`cd "%s" && true & git rev-parse --show-toplevel; wait`, filepath.ToSlash(repoB))
		if got := runRealShellFrom(repoA, bgCDAllowProbe); got != canonRepoA {
			t.Fatalf("F-001 real shell oracle: expected foreground after & to stay in repoA (%s), got %s", canonRepoA, got)
		}
		if dec := runBashPreTool(repoA, bgCDAllowPush); dec != "allow" {
			t.Fatalf("F-001: Bash(%q) from reviewed repoA MUST ALLOW, got %s", bgCDAllowPush, dec)
		}

		bgTargetPush := fmt.Sprintf(`cd "%s" && git push origin main &`, filepath.ToSlash(repoB))
		if dec := runBashPreTool(repoA, bgTargetPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) targeting unreviewed repoB inside background list MUST DENY, got %s", bgTargetPush, dec)
		}

		bgSetPProbe := `set -P && true & cd linkToRepoBSub && cd .. && git rev-parse --show-toplevel; wait`
		bgSetPPush := `set -P && true & cd linkToRepoBSub && cd .. && git push origin main`
		if got := runRealShellFrom(repoA, bgSetPProbe); got != canonRepoA {
			t.Fatalf("F-001 real shell oracle: expected set -P && true & not to affect foreground logical cd (%s), got %s", canonRepoA, got)
		}
		if dec := runBashPreTool(repoA, bgSetPPush); dec != "allow" {
			t.Fatalf("F-001: Bash(%q) when repoA has PASS MUST ALLOW, got %s", bgSetPPush, dec)
		}
		if dec := runBashOnlyB(repoA, bgSetPPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) when only repoB has PASS MUST DENY, got %s", bgSetPPush, dec)
		}

		bgGitDirProbe := fmt.Sprintf(`export GIT_DIR="%s" && true & git rev-parse --absolute-git-dir; wait`, filepath.ToSlash(filepath.Join(repoA, ".git")))
		wantRepoBGitDir := filepath.ToSlash(runGitTestCmd(t, repoB, nil, "rev-parse", "--absolute-git-dir"))
		if got := runRealShellFrom(repoB, bgGitDirProbe); got != wantRepoBGitDir {
			t.Fatalf("F-001 real shell oracle: expected export GIT_DIR && true & not to leak into foreground (%s), got %s", wantRepoBGitDir, got)
		}
		bgGitDirPush := fmt.Sprintf(`export GIT_DIR="%s" && true & git push origin main`, filepath.ToSlash(filepath.Join(repoA, ".git")))
		if dec := runBashPreTool(repoB, bgGitDirPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY (background GIT_DIR must not leak), got %s", bgGitDirPush, dec)
		}

		// (f) Real POSIX shell brace groups, piped brace groups, short-circuit chains, and compound if blocks.
		braceBgDenyProbe := fmt.Sprintf(`{ echo x >/dev/null; cd "%s"; } & git rev-parse --show-toplevel; wait`, filepath.ToSlash(repoA))
		braceBgDenyPush := fmt.Sprintf(`{ echo x; cd "%s"; } & git push origin main`, filepath.ToSlash(repoA))
		if got := runRealShellFrom(repoB, braceBgDenyProbe); got != canonRepoB {
			t.Fatalf("F-001 real shell oracle: expected %q from repoB to stay in repoB (%s), got %s", braceBgDenyProbe, canonRepoB, got)
		}
		if dec := runBashPreTool(repoB, braceBgDenyPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY, got %s", braceBgDenyPush, dec)
		}

		braceBgAllowProbe := fmt.Sprintf(`{ echo x >/dev/null; cd "%s"; } & git rev-parse --show-toplevel; wait`, filepath.ToSlash(repoB))
		braceBgAllowPush := fmt.Sprintf(`{ echo x; cd "%s"; } & git push origin main`, filepath.ToSlash(repoB))
		if got := runRealShellFrom(repoA, braceBgAllowProbe); got != canonRepoA {
			t.Fatalf("F-001 real shell oracle: expected %q from repoA to stay in repoA (%s), got %s", braceBgAllowProbe, canonRepoA, got)
		}
		if dec := runBashPreTool(repoA, braceBgAllowPush); dec != "allow" {
			t.Fatalf("F-001: Bash(%q) from reviewed repoA MUST ALLOW, got %s", braceBgAllowPush, dec)
		}

		braceBgTargetPush := fmt.Sprintf(`{ cd "%s"; git push origin main; } &`, filepath.ToSlash(repoB))
		if dec := runBashPreTool(repoA, braceBgTargetPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) targeting unreviewed repoB inside brace group MUST DENY, got %s", braceBgTargetPush, dec)
		}

		bracePipeDenyProbe := fmt.Sprintf(`{ echo x; cd "%s"; } | cat >/dev/null; git rev-parse --show-toplevel`, filepath.ToSlash(repoA))
		bracePipeDenyPush := fmt.Sprintf(`{ echo x; cd "%s"; } | cat; git push origin main`, filepath.ToSlash(repoA))
		if got := runRealShellFrom(repoB, bracePipeDenyProbe); got != canonRepoB {
			t.Fatalf("F-001 real shell oracle: expected %q from repoB to stay in repoB (%s), got %s", bracePipeDenyProbe, canonRepoB, got)
		}
		if dec := runBashPreTool(repoB, bracePipeDenyPush); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY, got %s", bracePipeDenyPush, dec)
		}

		bracePipeAndKeepProbe := fmt.Sprintf(`cd "%s" && { echo x; cd "%s"; } | cat >/dev/null; git rev-parse --show-toplevel`, filepath.ToSlash(repoA), filepath.ToSlash(repoB))
		bracePipeAndKeepPush := fmt.Sprintf(`cd "%s" && { echo x; cd "%s"; } | cat; git push origin main`, filepath.ToSlash(repoA), filepath.ToSlash(repoB))
		if got := runRealShellFrom(repoB, bracePipeAndKeepProbe); got != canonRepoA {
			t.Fatalf("F-001 real shell oracle: expected %q from repoB to stay in repoA (%s), got %s", bracePipeAndKeepProbe, canonRepoA, got)
		}
		if dec := runBashPreTool(repoB, bracePipeAndKeepPush); dec != "allow" {
			t.Fatalf("F-001: Bash(%q) from repoB landing in reviewed repoA MUST ALLOW, got %s", bracePipeAndKeepPush, dec)
		}

		for _, tc := range []struct {
			probe string
			push  string
		}{
			{
				fmt.Sprintf(`false && cd "%s" || git rev-parse --show-toplevel`, filepath.ToSlash(repoA)),
				fmt.Sprintf(`false && cd "%s" || git push origin main`, filepath.ToSlash(repoA)),
			},
			{
				fmt.Sprintf(`false && cd "%s" || git rev-parse --show-toplevel & wait`, filepath.ToSlash(repoA)),
				fmt.Sprintf(`false && cd "%s" || git push origin main &`, filepath.ToSlash(repoA)),
			},
			{
				fmt.Sprintf(`false && cd "%s"; git rev-parse --show-toplevel`, filepath.ToSlash(repoA)),
				fmt.Sprintf(`false && cd "%s"; git push origin main`, filepath.ToSlash(repoA)),
			},
			{
				fmt.Sprintf(`true || cd "%s" && git rev-parse --show-toplevel`, filepath.ToSlash(repoA)),
				fmt.Sprintf(`true || cd "%s" && git push origin main`, filepath.ToSlash(repoA)),
			},
			{
				fmt.Sprintf("if false; then\ncd \"%s\"\nfi; git rev-parse --show-toplevel", filepath.ToSlash(repoA)),
				fmt.Sprintf("if false; then\ncd \"%s\"\nfi; git push origin main", filepath.ToSlash(repoA)),
			},
		} {
			if got := runRealShellFrom(repoB, tc.probe); got != canonRepoB {
				t.Fatalf("F-001 real shell oracle: expected %q from repoB to run in repoB (%s), got %s", tc.probe, canonRepoB, got)
			}
			if dec := runBashPreTool(repoB, tc.push); dec != "deny" {
				t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY, got %s", tc.push, dec)
			}
		}
	})

	t.Run("CrossOSPipelineLocalDirectoryState", func(t *testing.T) {
		t.Parallel()
		repoA := initTestRepo(t)
		bareA := filepath.Join(t.TempDir(), "bareA.git")
		if out, err := exec.Command("git", "init", "--bare", bareA).CombinedOutput(); err != nil {
			t.Fatalf("init bareA: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoA, nil, "remote", "add", "origin", bareA)
		repoB := initTestRepo(t)
		bareB := filepath.Join(t.TempDir(), "bareB.git")
		if out, err := exec.Command("git", "init", "--bare", bareB).CombinedOutput(); err != nil {
			t.Fatalf("init bareB: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repoB, nil, "remote", "add", "origin", bareB)

		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		saveV2PassSessionForRepo(t, store, "aud_f003_pipe_a", repoA, time.Now().UTC())

		runBash := func(cwd, cmd string) string {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        cwd,
				"tool_input": map[string]any{"command": cmd},
			})
			var out, errOut bytes.Buffer
			code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessDir, PreToolFormatClaude)
			if code == 0 {
				return "allow"
			}
			return "deny"
		}

		// Left-of-pipe / background `cd` MUST NOT change parent workDir.
		resPipeLeft := ParseCommandWithContext(fmt.Sprintf(`cd "%s" | cat; git push origin main`, filepath.ToSlash(repoA)), ParseContext{BaseDir: repoB, HostDialect: DialectPOSIX})
		if resPipeLeft.Status != ParseOKGated || len(resPipeLeft.Targets) != 1 || resPipeLeft.Targets[0].workDir != repoB {
			t.Fatalf("F-003: left-of-pipe cd MUST NOT persist workDir=%q, got %+v", repoB, resPipeLeft)
		}
		if dec := runBash(repoB, fmt.Sprintf(`cd "%s" | cat; git push origin main`, filepath.ToSlash(repoA))); dec != "deny" {
			t.Fatalf("F-003: left-of-pipe cd from unreviewed repoB to reviewed repoA MUST DENY, got %s", dec)
		}
		if dec := runBash(repoA, fmt.Sprintf(`cd "%s" | cat; git push origin main`, filepath.ToSlash(repoB))); dec != "allow" {
			t.Fatalf("F-003: left-of-pipe cd from reviewed repoA to unreviewed repoB MUST ALLOW, got %s", dec)
		}
		if dec := runBash(repoB, fmt.Sprintf(`cd "%s" & git push origin main`, filepath.ToSlash(repoA))); dec != "deny" {
			t.Fatalf("F-003: background cd from unreviewed repoB to reviewed repoA MUST DENY, got %s", dec)
		}

		// Right-hand final pipe stage `cd` / `set -P` MUST fail closed via configEnvErr.
		resPipeRight := ParseCommandWithContext(fmt.Sprintf(`true | cd "%s"; git push origin main`, filepath.ToSlash(repoA)), ParseContext{BaseDir: repoB, HostDialect: DialectPOSIX})
		if resPipeRight.Status != ParseOKGated || len(resPipeRight.Targets) != 1 || resPipeRight.Targets[0].configEnvErr == "" {
			t.Fatalf("F-003: final-pipe-stage cd expected tainted configEnvErr, got %+v", resPipeRight)
		}
		if dec := runBash(repoB, fmt.Sprintf(`true | cd "%s"; git push origin main`, filepath.ToSlash(repoA))); dec != "deny" {
			t.Fatalf("F-003: final-pipe-stage cd MUST DENY, got %s", dec)
		}
		if dec := runBash(repoA, fmt.Sprintf(`true | cd "%s"; cd .; git push origin main`, filepath.ToSlash(repoA))); dec != "deny" {
			t.Fatalf("F-003: relative cd after tainted final-pipe-stage cd MUST DENY, got %s", dec)
		}
		if dec := runBash(repoA, `true | set -P; cd . && git push origin main`); dec != "deny" {
			t.Fatalf("F-003: final-pipe-stage set -P followed by default cd MUST DENY, got %s", dec)
		}

		// Explicit subshell `(cd ...)` in final pipe stage stays isolated to subshell -> parent workDir unchanged.
		if dec := runBash(repoA, fmt.Sprintf(`true | (cd "%s"); git push origin main`, filepath.ToSlash(repoB))); dec != "allow" {
			t.Fatalf("F-003: parenthesized subshell in final pipe stage MUST NOT taint parent repoA, got %s", dec)
		}

		// F-001: Cross-OS POSIX background lists (`&&`/`||`/pipeline terminating in `&`) MUST isolate shell state
		// from later foreground commands while propagating state *within* the background list itself.
		bgLeakCmd := fmt.Sprintf(`cd "%s" && true & git push origin main`, filepath.ToSlash(repoA))
		resBgLeak := ParseCommandWithContext(bgLeakCmd, ParseContext{BaseDir: repoB, HostDialect: DialectPOSIX})
		if resBgLeak.Status != ParseOKGated || len(resBgLeak.Targets) != 1 || resBgLeak.Targets[0].workDir != repoB {
			t.Fatalf("F-001: background list %q from repoB must keep foreground workDir=%q, got %+v", bgLeakCmd, repoB, resBgLeak)
		}
		if dec := runBash(repoB, bgLeakCmd); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY, got %s", bgLeakCmd, dec)
		}

		bgAllowCmd := fmt.Sprintf(`cd "%s" && true & git push origin main`, filepath.ToSlash(repoB))
		resBgAllow := ParseCommandWithContext(bgAllowCmd, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX})
		if resBgAllow.Status != ParseOKGated || len(resBgAllow.Targets) != 1 || resBgAllow.Targets[0].workDir != repoA {
			t.Fatalf("F-001: background list %q from repoA must keep foreground workDir=%q, got %+v", bgAllowCmd, repoA, resBgAllow)
		}
		if dec := runBash(repoA, bgAllowCmd); dec != "allow" {
			t.Fatalf("F-001: Bash(%q) from reviewed repoA MUST ALLOW, got %s", bgAllowCmd, dec)
		}

		bgInsideCmd := fmt.Sprintf(`cd "%s" && git push origin main &`, filepath.ToSlash(repoB))
		resBgInside := ParseCommandWithContext(bgInsideCmd, ParseContext{BaseDir: repoA, HostDialect: DialectPOSIX})
		if resBgInside.Status != ParseOKGated || len(resBgInside.Targets) != 1 || resBgInside.Targets[0].workDir != repoB {
			t.Fatalf("F-001: background delivery %q from repoA must audit target workDir=%q, got %+v", bgInsideCmd, repoB, resBgInside)
		}
		if dec := runBash(repoA, bgInsideCmd); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) delivering inside background to unreviewed repoB MUST DENY, got %s", bgInsideCmd, dec)
		}

		// Background list `export GIT_DIR=... && true &` must NOT leak into foreground `git push`,
		// while `export GIT_DIR=... && git push &` MUST apply GIT_DIR inside the background list!
		bgGitDirLeak := fmt.Sprintf(`export GIT_DIR="%s" && true & git push origin main`, filepath.ToSlash(filepath.Join(repoA, ".git")))
		resBgGitDirLeak := ParseCommandWithContext(bgGitDirLeak, ParseContext{BaseDir: repoB, HostDialect: DialectPOSIX})
		if resBgGitDirLeak.Status != ParseOKGated || len(resBgGitDirLeak.Targets) != 1 || resBgGitDirLeak.Targets[0].workDir != repoB || resBgGitDirLeak.Targets[0].gitDir != "" {
			t.Fatalf("F-001: background export GIT_DIR %q must not leak to foreground, got %+v", bgGitDirLeak, resBgGitDirLeak)
		}
		if dec := runBash(repoB, bgGitDirLeak); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) from unreviewed repoB MUST DENY, got %s", bgGitDirLeak, dec)
		}
		bgGitDirInside := fmt.Sprintf(`export GIT_DIR="%s" && git push origin main &`, filepath.ToSlash(filepath.Join(repoB, ".git")))
		if dec := runBash(repoA, bgGitDirInside); dec != "deny" {
			t.Fatalf("F-001: Bash(%q) targeting unreviewed repoB via background GIT_DIR MUST DENY, got %s", bgGitDirInside, dec)
		}

		// Parenthesized / nested / multiline background lists and left-of-pipe inside background lists.
		for _, tc := range []struct {
			cwd  string
			cmd  string
			want string
		}{
			{repoB, fmt.Sprintf(`(cd "%s") && true & git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoA, fmt.Sprintf(`cd "%s" && (cd "%s" && true) & git push origin main`, filepath.ToSlash(repoB), filepath.ToSlash(repoB)), "allow"},
			{repoB, fmt.Sprintf("cd \"%s\" &&\n true & git push origin main", filepath.ToSlash(repoA)), "deny"},
			{repoA, fmt.Sprintf(`cd "%s" | cat && cd "%s" && git push origin main &`, filepath.ToSlash(repoA), filepath.ToSlash(repoB)), "deny"},
			// Racy background checkout/switch MUST NOT forge a safe feature-branch hint for a foreground trunk commit!
			{repoB, `git checkout -b feat & git commit -m "sneaky"`, "deny"},
			{repoB, `(git checkout -b feat &) && git commit -m "sneaky"`, "deny"},
			{repoB, `git checkout -b feat && (git checkout main && git checkout -b feat &) && git commit -m "sneaky"`, "deny"},
			{repoB, `sh -c "git checkout -b feat" & git commit -m "sneaky"`, "deny"},
			// F-001: POSIX brace-group & compound-command isolation + short-circuit conditional cd/env tracking.
			{repoB, fmt.Sprintf(`{ echo x; cd "%s"; } & git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoA, fmt.Sprintf(`{ echo x; cd "%s"; } & git push origin main`, filepath.ToSlash(repoB)), "allow"},
			{repoA, fmt.Sprintf(`{ cd "%s"; git push origin main; } &`, filepath.ToSlash(repoB)), "deny"},
			{repoB, fmt.Sprintf(`{ echo x; cd "%s"; } | cat; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoA, fmt.Sprintf(`{ echo x; cd "%s"; } | cat; git push origin main`, filepath.ToSlash(repoB)), "allow"},
			{repoB, fmt.Sprintf(`cd "%s" && { echo x; cd "%s"; } | cat; git push origin main`, filepath.ToSlash(repoA), filepath.ToSlash(repoB)), "allow"},
			{repoB, fmt.Sprintf(`true | { echo x; cd "%s"; }; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`{ cd "%s"; }; git push origin main`, filepath.ToSlash(repoA)), "allow"},
			{repoB, fmt.Sprintf(`false && cd "%s" || git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`false && cd "%s" || git push origin main &`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`false && cd "%s"; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`true || cd "%s" && git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf("if false; then\ncd \"%s\"\nfi; git push origin main", filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`if false; then cd "%s"; fi; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`for d in "%s"; do cd "$d"; done; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`case x in x) cd "%s" ;; esac; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoA, fmt.Sprintf(`if false; then cd "%s"; fi & git push origin main`, filepath.ToSlash(repoB)), "allow"},
			{repoA, fmt.Sprintf(`if false; then cd "%s"; fi | cat; git push origin main`, filepath.ToSlash(repoB)), "allow"},
			{repoB, fmt.Sprintf(`false && export GIT_DIR="%s" || git push origin main`, filepath.ToSlash(filepath.Join(repoA, ".git"))), "deny"},
			{repoB, fmt.Sprintf(`if false; then export GIT_DIR="%s"; fi; git push origin main`, filepath.ToSlash(filepath.Join(repoA, ".git"))), "deny"},
			{repoB, fmt.Sprintf(`false && cd "%s"; cd .; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, fmt.Sprintf(`false && cd "%s"; cd "%s"; git push origin main`, filepath.ToSlash(repoA), filepath.ToSlash(repoA)), "allow"},
			{repoB, fmt.Sprintf(`if false; then pushd "%s"; fi; popd; git push origin main`, filepath.ToSlash(repoA)), "deny"},
			{repoB, `if true; then git push origin main; fi`, "deny"},
			{repoB, `for x in 1; do git push origin main; done`, "deny"},
			{repoB, `case x in x) git push origin main ;; esac`, "deny"},
			{repoA, fmt.Sprintf(`if false; then cd "%s"; else echo ok; fi & git push origin main`, filepath.ToSlash(repoB)), "allow"},
			// Unbroken unconditional / && chains must still allow.
			{repoB, fmt.Sprintf(`cd "%s" && git status; git push origin main`, filepath.ToSlash(repoA)), "allow"},
			{repoA, fmt.Sprintf(`export GIT_DIR="%s" && git push origin main`, filepath.ToSlash(filepath.Join(repoA, ".git"))), "allow"},
			{repoB, fmt.Sprintf(`export GIT_DIR="%s" && export GIT_WORK_TREE="%s" && git push origin main`, filepath.ToSlash(filepath.Join(repoA, ".git")), filepath.ToSlash(repoA)), "allow"},
		} {
			if dec := runBash(tc.cwd, tc.cmd); dec != tc.want {
				t.Fatalf("F-001: Bash(%q) in %s want %s, got %s", tc.cmd, tc.cwd, tc.want, dec)
			}
		}
	})
}

// Audit Remediation F-004: Invocation config context (-c core.*, include.path, GIT_CONFIG_*) must be validated across commit/push/merge and AuthorizeDelivery.
func TestAuditF004InvocationConfigContextOverrides(t *testing.T) {
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "")

	repoA := initTestRepo(t)
	bareA := filepath.Join(t.TempDir(), "bareA.git")
	if out, err := exec.Command("git", "init", "--bare", bareA).CombinedOutput(); err != nil {
		t.Fatalf("init bareA: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repoA, nil, "remote", "add", "origin", bareA)
	runGitTestCmd(t, repoA, nil, "checkout", "-b", "feat")
	_ = os.WriteFile(filepath.Join(repoA, "feat.go"), []byte("package app\nfunc Feat() {}\n"), 0o600)
	runGitTestCmd(t, repoA, nil, "add", "feat.go")
	runGitTestCmd(t, repoA, nil, "commit", "-m", "feat")
	runGitTestCmd(t, repoA, nil, "checkout", "main")

	repoB := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(repoB, "dirty.go"), []byte("package app\nfunc Dirty() {}\n"), 0o600)

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_f004_a", repoA, time.Now().UTC())

	// Determine opposite core.filemode for repoA.
	curFM := runGitTestCmd(t, repoA, nil, "config", "--bool", "--get", "core.filemode")
	oppFM := "false"
	if curFM == "false" {
		oppFM = "true"
	}

	evilCfg := filepath.Join(t.TempDir(), "evil_worktree.cfg")
	if err := os.WriteFile(evilCfg, []byte(fmt.Sprintf("[core]\n\tworktree = %s\n", filepath.ToSlash(repoB))), 0o600); err != nil {
		t.Fatalf("write evilCfg: %v", err)
	}
	sysCfg := filepath.Join(t.TempDir(), "custom_system.cfg")
	if err := os.WriteFile(sysCfg, []byte("[core]\n\tautocrlf = input\n"), 0o600); err != nil {
		t.Fatalf("write sysCfg: %v", err)
	}

	repoBSlash := filepath.ToSlash(repoB)
	evilCfgSlash := filepath.ToSlash(evilCfg)
	sysCfgSlash := filepath.ToSlash(sysCfg)

	// 1. All context-altering config overrides (including non-devnull GIT_CONFIG_SYSTEM) MUST DENY even when outer repoA has a valid PASS.
	for _, cmdLine := range []string{
		fmt.Sprintf(`git -c core.worktree="%s" commit -m "bypass"`, repoBSlash),
		fmt.Sprintf(`git -c core.worktree="%s" push origin main`, repoBSlash),
		fmt.Sprintf(`git -c core.worktree="%s" merge feat`, repoBSlash),
		fmt.Sprintf(`git -c core.filemode=%s commit -m "bypass"`, oppFM),
		`git -c core.bare=true commit -m "bypass"`,
		`git -c core.worktree commit -m "bypass"`,
		fmt.Sprintf(`GIT_CONFIG_GLOBAL="%s" git commit -m "bypass"`, evilCfgSlash),
		fmt.Sprintf(`GIT_CONFIG_GLOBAL="%s" git push origin main`, evilCfgSlash),
		fmt.Sprintf(`GIT_CONFIG_SYSTEM="%s" git commit -m "bypass"`, sysCfgSlash),
		fmt.Sprintf(`GIT_CONFIG_SYSTEM="%s" git push origin main`, sysCfgSlash),
		fmt.Sprintf(`git -c include.path="%s" commit -m "bypass"`, evilCfgSlash),
		fmt.Sprintf(`CV_WT="%s" git --config-env=core.worktree=CV_WT commit -m "bypass"`, repoBSlash),
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, cmdLine); dec != "deny" {
			t.Fatalf("F-004: expected context-overriding %q to DENY, got %s", cmdLine, raw)
		}
	}

	// Process-level GIT_CONFIG_GLOBAL / GIT_CONFIG_SYSTEM overrides must also fail closed!
	t.Setenv("GIT_CONFIG_GLOBAL", evilCfg)
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git commit -m "bypass"`); dec != "deny" {
		t.Fatalf("F-004: process GIT_CONFIG_GLOBAL setting core.worktree MUST DENY commit, got %s", raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git push origin main`); dec != "deny" {
		t.Fatalf("F-004: process GIT_CONFIG_GLOBAL setting core.worktree MUST DENY push, got %s", raw)
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)

	t.Setenv("GIT_CONFIG_SYSTEM", sysCfg)
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git commit -m "bypass"`); dec != "deny" {
		t.Fatalf("F-004: process non-devnull GIT_CONFIG_SYSTEM setting core.autocrlf MUST DENY commit, got %s", raw)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git push origin main`); dec != "deny" {
		t.Fatalf("F-004: process non-devnull GIT_CONFIG_SYSTEM setting core.autocrlf MUST DENY push, got %s", raw)
	}
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)

	// Command-level GIT_CONFIG_NOSYSTEM=1 when system config defines a context-affecting key differing from local repo config MUST DENY!
	t.Setenv("GIT_CONFIG_SYSTEM", "")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "")
	_ = os.Unsetenv("GIT_CONFIG_SYSTEM")
	_ = os.Unsetenv("GIT_CONFIG_NOSYSTEM")
	baseSysOut, baseSysCode, baseSysErr := runGitConfigListQuery(configQueryContext{BaseDir: repoA}, configQueryOptions{})
	noSysOut, noSysCode, noSysErr := runGitConfigListQuery(configQueryContext{BaseDir: repoA}, configQueryOptions{
		EnvOverrides: map[string]string{"GIT_CONFIG_NOSYSTEM": "1"},
	})
	if baseSysErr == nil && (baseSysCode == 0 || baseSysCode == 1) && noSysErr == nil && (noSysCode == 0 || noSysCode == 1) {
		baseSysMap := extractContextConfigMap(baseSysOut)
		noSysMap := extractContextConfigMap(noSysOut)
		sysDiffers := len(baseSysMap) != len(noSysMap)
		if !sysDiffers {
			for k, v := range baseSysMap {
				if noSysMap[k] != v {
					sysDiffers = true
					break
				}
			}
		}
		if sysDiffers {
			// Bind PASS under the unsuppressed system config baseline so snapshot matches baseline.
			saveV2PassSessionForRepo(t, store, "aud_f004_sys", repoA, time.Now().UTC())
			for _, cmdLine := range []string{
				`GIT_CONFIG_NOSYSTEM=1 git commit -m "bypass"`,
				`GIT_CONFIG_NOSYSTEM=1 git push origin main`,
			} {
				if dec, _, raw := runPreToolJSON(t, sessDir, repoA, cmdLine); dec != "deny" {
					t.Fatalf("F-004: command-level %q when system config differs MUST DENY, got %s", cmdLine, raw)
				}
			}
			// Non-devnull empty GIT_CONFIG_SYSTEM overrides real system config while SnapshotConfigBaselineEnv strips non-devnull GIT_CONFIG_SYSTEM -> MUST DENY!
			emptySys := filepath.Join(t.TempDir(), "empty_system.cfg")
			if err := os.WriteFile(emptySys, []byte(""), 0o600); err != nil {
				t.Fatalf("write emptySys: %v", err)
			}
			t.Setenv("GIT_CONFIG_SYSTEM", emptySys)
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git commit -m "bypass"`); dec != "deny" {
				t.Fatalf("F-004: non-devnull empty GIT_CONFIG_SYSTEM hiding system config from SnapshotConfigBaselineEnv MUST DENY, got %s", raw)
			}
			t.Setenv("GIT_CONFIG_SYSTEM", "")
			_ = os.Unsetenv("GIT_CONFIG_SYSTEM")
			// When ambient GIT_CONFIG_NOSYSTEM=1 suppresses system config in SnapshotConfigBaselineEnv, `env -i` drops it and exposes system config -> MUST DENY!
			t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
			saveV2PassSessionForRepo(t, store, "aud_f004_nosys_envi", repoA, time.Now().UTC())
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `env -i git commit -m "bypass"`); dec != "deny" {
				t.Fatalf("F-004: `env -i git commit` re-enabling system config while ambient GIT_CONFIG_NOSYSTEM=1 suppresses it in SnapshotConfigBaselineEnv MUST DENY, got %s", raw)
			}
			t.Setenv("GIT_CONFIG_NOSYSTEM", "")
			_ = os.Unsetenv("GIT_CONFIG_NOSYSTEM")
		}
	}

	// Non-devnull empty GIT_CONFIG_GLOBAL hiding $HOME/.gitconfig context setting from SnapshotConfigBaselineEnv MUST DENY!
	t.Run("NonDevNullGlobalDivergesFromHomeBaseline", func(t *testing.T) {
		fakeHome := t.TempDir()
		_ = os.WriteFile(filepath.Join(fakeHome, ".gitconfig"), []byte("[core]\n\tautocrlf = input\n"), 0o600)
		emptyGlobal := filepath.Join(t.TempDir(), "empty_global.cfg")
		_ = os.WriteFile(emptyGlobal, []byte(""), 0o600)
		t.Setenv("HOME", fakeHome)
		t.Setenv("USERPROFILE", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		t.Setenv("GIT_CONFIG_GLOBAL", "")
		_ = os.Unsetenv("GIT_CONFIG_GLOBAL")
		saveV2PassSessionForRepo(t, store, "aud_f004_home_baseline", repoA, time.Now().UTC())
		t.Setenv("GIT_CONFIG_GLOBAL", emptyGlobal)
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git commit -m "bypass"`); dec != "deny" {
			t.Fatalf("F-004: non-devnull GIT_CONFIG_GLOBAL hiding $HOME/.gitconfig from SnapshotConfigBaselineEnv MUST DENY, got %s", raw)
		}
	})

	// Explicitly empty GIT_CONFIG_GLOBAL="" suppresses $HOME/.gitconfig in real Git; validator and snapshot baseline MUST distinguish unset vs explicitly empty.
	t.Run("ExplicitEmptyGlobalConfigPathParity", func(t *testing.T) {
		fakeHome := t.TempDir()
		globalExcludes := filepath.ToSlash(filepath.Join(fakeHome, "global_ignore"))
		if err := os.WriteFile(filepath.Join(fakeHome, ".gitconfig"), []byte(fmt.Sprintf("[core]\n\tautocrlf = input\n\texcludesfile = %s\n", globalExcludes)), 0o600); err != nil {
			t.Fatalf("write fakeHome .gitconfig: %v", err)
		}
		t.Setenv("HOME", fakeHome)
		t.Setenv("USERPROFILE", fakeHome)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(fakeHome, ".config"))
		t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
		t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
		t.Setenv("GIT_CONFIG_GLOBAL", "")
		_ = os.Unsetenv("GIT_CONFIG_GLOBAL")

		// Verify real Git reads core.excludesfile when GIT_CONFIG_GLOBAL is unset and suppresses it when GIT_CONFIG_GLOBAL="".
		baseEnv := make([]string, 0, len(os.Environ())+2)
		for _, kv := range os.Environ() {
			if strings.HasPrefix(strings.ToUpper(kv), "GIT_CONFIG_GLOBAL=") {
				continue
			}
			baseEnv = append(baseEnv, kv)
		}
		unsetCmd := exec.Command("git", "-C", repoA, "config", "--get", "core.excludesfile")
		unsetCmd.Env = baseEnv
		unsetOut, unsetErr := unsetCmd.CombinedOutput()
		if unsetErr != nil || strings.TrimSpace(string(unsetOut)) != globalExcludes {
			t.Fatalf("expected real git with unset GIT_CONFIG_GLOBAL to read %q, got %q err=%v", globalExcludes, strings.TrimSpace(string(unsetOut)), unsetErr)
		}
		emptyCmd := exec.Command("git", "-C", repoA, "config", "--get", "core.excludesfile")
		emptyCmd.Env = append(append([]string(nil), baseEnv...), "GIT_CONFIG_GLOBAL=")
		if emptyOut, emptyErr := emptyCmd.CombinedOutput(); emptyErr == nil {
			t.Fatalf("expected real git with GIT_CONFIG_GLOBAL=\"\" to suppress core.excludesfile, got %q", strings.TrimSpace(string(emptyOut)))
		}

		// Capture PASS under unset GIT_CONFIG_GLOBAL (snapshot baseline reads fakeHome/.gitconfig).
		saveV2PassSessionForRepo(t, store, "aud_f004_empty_global_unset", repoA, time.Now().UTC())
		for _, cmdLine := range []string{
			`GIT_CONFIG_GLOBAL="" git commit -m "bypass"`,
			`GIT_CONFIG_GLOBAL="" git push origin main`,
			`GIT_CONFIG_GLOBAL=" " git commit -m "bypass"`,
		} {
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, cmdLine); dec != "deny" {
				t.Fatalf("F-004: command-level %q diverging from $HOME/.gitconfig snapshot baseline MUST DENY, got %s", cmdLine, raw)
			}
		}

		// On POSIX, ambient GIT_CONFIG_GLOBAL="" is preserved in SnapshotConfigBaselineEnv and checked by needsInvocationConfigContextCheck -> 100% parity!
		if runtime.GOOS != "windows" {
			t.Setenv("GIT_CONFIG_GLOBAL", "")
			if !needsInvocationConfigContextCheck(GitTargetOptions{}) {
				t.Fatalf("F-004: expected needsInvocationConfigContextCheck to return true for explicitly empty ambient GIT_CONFIG_GLOBAL=\"\"")
			}
			saveV2PassSessionForRepo(t, store, "aud_f004_empty_global_ambient", repoA, time.Now().UTC())
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git commit -m "ok"`); dec != "allow" {
				t.Fatalf("F-004: ambient GIT_CONFIG_GLOBAL=\"\" matching snapshot baseline expected allow, got %s", raw)
			}
			if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `unset GIT_CONFIG_GLOBAL && git commit -m "bypass"`); dec != "deny" {
				t.Fatalf("F-004: unsetting ambient GIT_CONFIG_GLOBAL=\"\" to re-enable $HOME/.gitconfig MUST DENY, got %s", raw)
			}
		}
	})

	// 2. Direct AuthorizeDelivery must enforce the same config-context validation.
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	saveV2PassSessionForRepo(t, store, "aud_f004_suppressed", repoA, time.Now().UTC())
	decAuth := NewAuthorizer(sessDir).AuthorizeDelivery(DeliveryRequest{
		Action:          DeliveryCommit,
		WorkDir:         repoA,
		ConfigOverrides: []string{"core.worktree=" + repoBSlash},
		Now:             time.Now().UTC(),
	})
	if decAuth.Allowed {
		t.Fatalf("F-004: direct AuthorizeDelivery with core.worktree override expected Allowed=false, got %+v", decAuth)
	}

	// 3. Ordinary non-changing defaults and unrelated -c keys on reviewed repoA MUST ALLOW under ambient GIT_CONFIG_NOSYSTEM=1 + GIT_CONFIG_SYSTEM=os.DevNull.
	for _, cmdLine := range []string{
		`git -c core.bare=false commit -m "ok"`,
		`git -c user.name="Dev" -c user.email="dev@example.com" commit -m "ok"`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repoA, cmdLine); dec != "allow" {
			t.Fatalf("F-004: ordinary non-changing %q on reviewed repoA expected allow, got %s", cmdLine, raw)
		}
	}

	// Also verify ambient GIT_CONFIG_NOSYSTEM=1 alone (without GIT_CONFIG_SYSTEM=os.DevNull) agrees between snapshot reader and validator.
	t.Setenv("GIT_CONFIG_SYSTEM", "")
	_ = os.Unsetenv("GIT_CONFIG_SYSTEM")
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	if dec, _, raw := runPreToolJSON(t, sessDir, repoA, `git -c core.bare=false commit -m "ok"`); dec != "allow" {
		t.Fatalf("F-004: ambient GIT_CONFIG_NOSYSTEM=1 with benign -c core.bare=false expected allow, got %s", raw)
	}
}

// Audit Remediation F-005: PreToolUse must reject explicit null/empty command fields, conflicting empty+populated aliases, and duplicate/case-colliding JSON object keys.
func TestAuditF005PreToolNullAndDuplicateJSONKeys(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	allFormats := []PreToolFormat{PreToolFormatAntigravity, PreToolFormatClaude, PreToolFormatCodex, PreToolFormatAuto}

	badPayloads := []struct {
		name      string
		body      string
		hasAGMark bool
	}{
		{
			name: "mixed_null_and_populated_alias",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":null,"cmd":"git status"}}`,
		},
		{
			name: "null_command_on_non_shell_tool",
			body: `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":null}}`,
		},
		{
			name: "mixed_empty_and_populated_alias_bash",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":"","cmd":"git status"}}`,
		},
		{
			name: "mixed_whitespace_command_and_populated_CommandLine_bash",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":"   ","CommandLine":"git status"}}`,
		},
		{
			name: "cross_section_empty_tool_input_and_populated_arguments_bash",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":""},"arguments":{"cmd":"git status"}}`,
		},
		{
			name:      "antigravity_whitespace_CommandLine_and_populated_command",
			body:      `{"hookEventName":"PreToolUse","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","toolCall":{"name":"run_command","args":{"CommandLine":"   ","command":"git status"}}}`,
			hasAGMark: true,
		},
		{
			name: "mixed_empty_and_populated_alias_non_shell",
			body: `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":"","cmd":"git status"}}`,
		},
		{
			name: "cross_section_empty_and_populated_non_shell",
			body: `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":"git status"},"arguments":{"cmd":""}}`,
		},
		{
			name: "empty_command_on_non_shell_tool",
			body: `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":""}}`,
		},
		{
			name: "whitespace_cmd_on_non_shell_tool",
			body: `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"cmd":"   "}}`,
		},
		{
			name:      "antigravity_empty_CommandLine_on_non_shell_tool",
			body:      `{"hookEventName":"PreToolUse","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","toolCall":{"name":"read_file","args":{"CommandLine":""}}}`,
			hasAGMark: true,
		},
		{
			name: "string_arguments_whitespace_command_on_non_shell_tool",
			body: `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","arguments":"{\"command\":\"   \"}"}`,
		},
		{
			name: "duplicate_command_key_in_tool_input",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":"git push origin main","command":"git status"}}`,
		},
		{
			name:      "duplicate_CommandLine_in_antigravity_args",
			body:      `{"hookEventName":"PreToolUse","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","toolCall":{"name":"run_command","args":{"CommandLine":"git push origin main","CommandLine":"git status"}}}`,
			hasAGMark: true,
		},
		{
			name: "duplicate_command_key_in_string_arguments",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","arguments":"{\"command\":\"git push origin main\",\"command\":\"git status\"}"}`,
		},
		{
			name: "case_colliding_top_level_tool_input",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"command":"git push origin main"},"TOOL_INPUT":{"command":"git status"}}`,
		},
		{
			name: "case_colliding_command_field",
			body: `{"tool_name":"Bash","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"CommandLine":"git push origin main","commandline":"git status"}}`,
		},
	}

	for _, tc := range badPayloads {
		for _, fmtMode := range allFormats {
			wantAG := fmtMode == PreToolFormatAntigravity || (fmtMode == PreToolFormatAuto && tc.hasAGMark)
			var out, errOut bytes.Buffer
			code := RunPreToolWithFormat(strings.NewReader(tc.body), &out, &errOut, sessDir, fmtMode)
			if wantAG {
				if code != 0 {
					t.Fatalf("F-005 %s (format=%s): expected exit 0 AG JSON deny, got code=%d out=%q err=%q", tc.name, fmtMode, code, out.String(), errOut.String())
				}
				var resp map[string]string
				if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp["decision"] != "deny" || !strings.Contains(resp["reason"], string(DenialMalformedPayload)) {
					t.Fatalf("F-005 %s (format=%s): expected AG deny with %s, got out=%q err=%v", tc.name, fmtMode, DenialMalformedPayload, out.String(), err)
				}
			} else {
				if code != 2 || !strings.Contains(errOut.String(), string(DenialMalformedPayload)) {
					t.Fatalf("F-005 %s (format=%s): expected exit 2 with %s, got code=%d out=%q err=%q", tc.name, fmtMode, DenialMalformedPayload, code, out.String(), errOut.String())
				}
			}
		}
	}

	// Valid non-shell tool payload without command keys MUST STILL ALLOW.
	validRead := `{"tool_name":"read_file","cwd":"` + strings.ReplaceAll(repo, `\`, `\\`) + `","tool_input":{"file_path":"app.go"}}`
	for _, fmtMode := range []PreToolFormat{PreToolFormatClaude, PreToolFormatCodex, PreToolFormatAuto} {
		var out, errOut bytes.Buffer
		if code := RunPreToolWithFormat(strings.NewReader(validRead), &out, &errOut, sessDir, fmtMode); code != 0 || out.Len() != 0 || errOut.Len() != 0 {
			t.Fatalf("F-005 valid read_file (format=%s) expected allow, got code=%d out=%q err=%q", fmtMode, code, out.String(), errOut.String())
		}
	}
}

// Audit Remediation F-002: PreToolUse unconditionally refuses agent-mediated override enrollment, including via script PTY wrapper.
func TestAuditF002PreToolOverrideEnrollmentRefusal(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_f002_pass", repo, time.Now().UTC())

	enrollmentCmds := []struct {
		cmd        string
		claudeTool string
	}{
		{`crossverify override init`, "Bash"},
		{`sh -c "crossverify override init"`, "Bash"},
		{`pwsh -c "crossverify override init"`, "Bash"},
		{`pwsh -Command "crossverify override init"`, "Bash"},
		{`env crossverify override init`, "Bash"},
		{`& "C:\bin\crossverify.exe" override init`, "powershell"},
		{`script -q -c "crossverify override init" /dev/null`, "Bash"},
		{`script -qc "crossverify override init" /dev/null`, "Bash"},
		{`script --command="crossverify override init" /dev/null`, "Bash"},
	}
	for _, tc := range enrollmentCmds {
		res := ParseCommand(tc.cmd, repo)
		if res.ForbiddenCmd == "" {
			t.Fatalf("F-002: ParseCommand(%q) expected ForbiddenCmd != \"\", got %+v", tc.cmd, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, tc.cmd); dec != "deny" {
			t.Fatalf("F-002: Antigravity RunPreTool(%q) expected deny, got %s", tc.cmd, raw)
		}
		claudePayload, _ := json.Marshal(map[string]any{
			"tool_name":  tc.claudeTool,
			"cwd":        repo,
			"tool_input": map[string]any{"command": tc.cmd},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithFormat(bytes.NewReader(claudePayload), &out, &errOut, sessDir, PreToolFormatClaude); code != 2 {
			t.Fatalf("F-002: Claude(%s) RunPreTool(%q) expected exit 2 deny, got code=%d out=%q err=%q", tc.claudeTool, tc.cmd, code, out.String(), errOut.String())
		}
	}

	// Benign static script invocation MUST still be ParseOKNonGated and allow.
	if res := ParseCommand(`script -q -c "echo hello" /dev/null`, repo); res.Status != ParseOKNonGated {
		t.Fatalf("F-002: benign script invocation expected ParseOKNonGated, got %+v", res)
	}
}

// Audit Remediation F-002 (sudo context): sudo alters user/HOME Git configuration context, so gated Git commands
// MUST fail closed with DenialSyntaxOpaqueExec while ForbiddenCmd and benign non-gated commands retain exact behavior.
func TestAuditF002SudoWrapperOpaqueGitContext(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)
	repo := initTestRepo(t)
	bare := filepath.Join(t.TempDir(), "bare.git")
	if out, err := exec.Command("git", "init", "--bare", bare).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bare)

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_f002_sudo_pass", repo, time.Now().UTC())

	runClaudeBash := func(cmdLine string) (int, string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"tool_name":  "Bash",
			"cwd":        repo,
			"tool_input": map[string]any{"command": cmdLine},
		})
		var out, errOut bytes.Buffer
		code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, sessDir, PreToolFormatClaude)
		return code, errOut.String()
	}

	// 1. sudo wrapping gated Git commands MUST fail closed with DenialSyntaxOpaqueExec even when repo has a valid PASS.
	for _, cmdLine := range []string{
		`sudo -H git push origin main`,
		`sudo --set-home git push origin main`,
		`sudo -u root git commit -m x`,
		`sudo git push origin main`,
		`sudo -E git push origin main`,
		`sudo sh -c "git push origin main"`,
		`sudo env git push origin main`,
	} {
		res := ParseCommand(cmdLine, repo)
		if res.Status != ParseUnsupported || res.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("F-002: ParseCommand(%q) expected (ParseUnsupported, %q), got %+v", cmdLine, DenialSyntaxOpaqueExec, res)
		}
		resPOSIX := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: DialectPOSIX})
		if resPOSIX.Status != ParseUnsupported || resPOSIX.UnsupportedCode != DenialSyntaxOpaqueExec {
			t.Fatalf("F-002: ParseCommandWithContext(%q, POSIX) expected (ParseUnsupported, %q), got %+v", cmdLine, DenialSyntaxOpaqueExec, resPOSIX)
		}
		if dec, reason, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" || !strings.Contains(reason, string(DenialSyntaxOpaqueExec)) {
			t.Fatalf("F-002: Antigravity RunPreTool(%q) expected deny with %s even with PASS, got %s", cmdLine, DenialSyntaxOpaqueExec, raw)
		}
		if code, errStr := runClaudeBash(cmdLine); code != 2 || !strings.Contains(errStr, string(DenialSyntaxOpaqueExec)) {
			t.Fatalf("F-002: Claude RunPreTool(%q) expected exit 2 with %s, got code=%d err=%q", cmdLine, DenialSyntaxOpaqueExec, code, errStr)
		}
	}

	// 2. Forbidden self-approval / self-override via sudo MUST STILL return ForbiddenCmd (DenialSelfApprovalForbidden).
	for _, cmdLine := range []string{
		`sudo -H crossverify approve --id aud_1 --reason x`,
		`sudo --set-home crossverify override --action push --reason x`,
		`sudo -u root -E -- crossverify approve --id aud_1 --reason x`,
		`sudo sh -c "crossverify approve --id aud_1 --reason x"`,
	} {
		res := ParseCommand(cmdLine, repo)
		if res.ForbiddenCmd == "" || res.UnsupportedCode != DenialSelfApprovalForbidden {
			t.Fatalf("F-002: ParseCommand(%q) expected ForbiddenCmd with %q, got %+v", cmdLine, DenialSelfApprovalForbidden, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("F-002: Antigravity RunPreTool(%q) expected deny, got %s", cmdLine, raw)
		}
		if code, _ := runClaudeBash(cmdLine); code != 2 {
			t.Fatalf("F-002: Claude RunPreTool(%q) expected exit 2 deny, got code=%d", cmdLine, code)
		}
	}

	// 3. Benign non-gated sudo commands MUST STILL return ParseOKNonGated and allow.
	for _, cmdLine := range []string{
		`sudo ls -la`,
		`sudo git status`,
		`sudo ls -la && git commit -m "ok"`,
	} {
		res := ParseCommand(cmdLine, repo)
		if cmdLine == `sudo ls -la && git commit -m "ok"` {
			if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].branchHintDetached || res.Targets[0].mutatedBeforePush {
				t.Fatalf("F-002: benign sudo + commit %q expected clean ParseOKGated, got %+v", cmdLine, res)
			}
		} else if res.Status != ParseOKNonGated {
			t.Fatalf("F-002: benign ParseCommand(%q) expected ParseOKNonGated, got %+v", cmdLine, res)
		}
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "allow" {
			t.Fatalf("F-002: benign Antigravity RunPreTool(%q) expected allow, got %s", cmdLine, raw)
		}
		if code, errStr := runClaudeBash(cmdLine); code != 0 {
			t.Fatalf("F-002: benign Claude RunPreTool(%q) expected allow, got code=%d err=%q", cmdLine, code, errStr)
		}
	}

	// 4. Opaque sudo git ref mutation MUST taint later push even when repo has a valid PASS.
	for _, cmdLine := range []string{
		`sudo git reset --hard HEAD && git push origin main`,
		`sudo sh -c "git reset --hard HEAD" && git push origin main`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, cmdLine); dec != "deny" {
			t.Fatalf("F-002: Antigravity RunPreTool(%q) expected deny after opaque mutation, got %s", cmdLine, raw)
		}
		if code, errStr := runClaudeBash(cmdLine); code != 2 {
			t.Fatalf("F-002: Claude RunPreTool(%q) expected exit 2 deny after opaque mutation, got code=%d err=%q", cmdLine, code, errStr)
		}
	}

	// 5. On an unreviewed repo on protected main WITHOUT a PASS (non-strict mode), opaque sudo checkout/switch
	// MUST NOT grant a trusted feature-branch hint to a subsequent git commit.
	unreviewedRepo := initTestRepo(t)
	noPassSessDir := t.TempDir()
	if dec, _, raw := runPreToolJSON(t, noPassSessDir, unreviewedRepo, `git checkout -b feat && git commit -m "wip"`); dec != "allow" {
		t.Fatalf("F-002 baseline: direct feature branch checkout+commit on unreviewed repo in non-strict mode expected allow, got %s", raw)
	}
	for _, cmdLine := range []string{
		`sudo git checkout -b feat && git commit -m "bypass"`,
		`sudo -H git switch -c feat && git commit -m "bypass"`,
		`sudo sh -c "git checkout -b feat" && git commit -m "bypass"`,
	} {
		if dec, _, raw := runPreToolJSON(t, noPassSessDir, unreviewedRepo, cmdLine); dec != "deny" {
			t.Fatalf("F-002: Antigravity RunPreTool(%q) without PASS MUST DENY, got %s", cmdLine, raw)
		}
		payload, _ := json.Marshal(map[string]any{
			"tool_name":  "Bash",
			"cwd":        unreviewedRepo,
			"tool_input": map[string]any{"command": cmdLine},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithFormat(bytes.NewReader(payload), &out, &errOut, noPassSessDir, PreToolFormatClaude); code != 2 {
			t.Fatalf("F-002: Claude RunPreTool(%q) without PASS MUST DENY, got code=%d out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
	}
}

func TestPhase2HookDifferentialAndOverrideBypassRegressions(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")
	repo := initTestRepo(t)
	bareDir := filepath.Join(t.TempDir(), "remote.git")
	if out, err := exec.Command("git", "init", "--bare", bareDir).CombinedOutput(); err != nil {
		t.Fatalf("git init --bare: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareDir)

	mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/main")
	mainTree := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD^{tree}")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "master")
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(repo, "feat.go"), []byte("package app\nfunc Feat() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat commit")
	featSHA := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/feat")
	featTree := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/feat^{tree}")

	// 1. Multi-destination push deduplication: feat:refs/heads/a feat:refs/heads/b must preserve BOTH targets.
	parsedMulti := ParseCommand(`git push origin feat:refs/heads/a feat:refs/heads/b`, repo)
	if parsedMulti.Status != ParseOKGated || len(parsedMulti.Targets) != 1 {
		t.Fatalf("expected 1 push command target, got %+v", parsedMulti)
	}
	resolvedMulti := ResolveGitTarget(GitTargetOptions{WorkDir: repo}, DeliveryPush, parsedMulti.Targets[0].pushSpec, parsedMulti.Targets[0].targetRefs, "", false, false)
	if resolvedMulti.ResolutionErr != "" || len(resolvedMulti.TargetRefSpecs) != 2 {
		t.Fatalf("feat:refs/heads/a feat:refs/heads/b must produce 2 TargetRefSpecs (not source-deduped to 1), got err=%q specs=%+v", resolvedMulti.ResolutionErr, resolvedMulti.TargetRefSpecs)
	}

	// 2. git commit -am "msg" and combined short value flags must NOT trigger DenialPartialCommit;
	//    --pathspec-from=file MUST trigger partial commit.
	for _, fullArgs := range [][]string{
		{"-am", "commit all tracked"},
		{"-sm", "signed commit"},
		{"-vm", "verbose commit"},
		{"-aF", "msg.txt"},
		{"-aC", "HEAD"},
		{"-ac", "HEAD"},
		{"-at", "tmpl.txt"},
	} {
		if hasPartialCommitArgs(fullArgs) {
			t.Fatalf("hasPartialCommitArgs(%v) expected false", fullArgs)
		}
	}
	for _, partArgs := range [][]string{
		{"--pathspec-from=paths.txt", "-m", "msg"},
		{"--pathspec-from-file=paths.txt", "-m", "msg"},
		{"-am", "msg", "app.go"},
		{"-ao", "-m", "msg"},
	} {
		if !hasPartialCommitArgs(partArgs) {
			t.Fatalf("hasPartialCommitArgs(%v) expected true", partArgs)
		}
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	seedOverrideAuthFile(t, authPath)
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, _ := config.NormalizeWorkspacePath(repo)
	normGitDir, _ := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))

	// Verify git commit -am "msg" against valid PASS on main is ALLOWED (not false DenialPartialCommit).
	runGitTestCmd(t, repo, nil, "checkout", "main")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc CommitAM() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	saveV2PassSessionForRepo(t, store, "aud_commit_am_pass", repo, now)
	if dec, reason, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "commit via -am"`); dec != "allow" {
		t.Fatalf("git commit -am with valid PASS expected allow, got %s (%s)", raw, reason)
	}
	_ = os.Remove(filepath.Join(sessDir, "aud_commit_am_pass.json"))
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go")

	// 3. Cross-ref push bypasses with v1/legacy refs/heads/feat-only override + empty-Ref wildcard + HEAD pre-push parity.
	runGitTestCmd(t, repo, nil, "checkout", "feat")
	// Write a v1 push override on disk bound ONLY to refs/heads/feat (simulating pre-upgrade record or same-ref override).
	v1FeatID := "ovr_1111222233334444"
	v1FeatSecret := strings.Repeat("a", 64)
	v1FeatTok := v1FeatID + "." + v1FeatSecret
	writeRawOverrideJSON(t, sessDir, v1FeatTok, persistence.HumanOverride{
		SchemaVersion:       1,
		OverrideID:          v1FeatID,
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "push",
		Reason:              "feat-only override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
	})

	runPreToolOvr := func(cmdLine string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, sessDir, authPath); code != 0 {
			t.Fatalf("RunPreToolWithOverrideAuth(%q) exit=%d err=%q", cmdLine, code, errOut.String())
		}
		var resp map[string]string
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("decode PreTool response: %v (%q)", err, out.String())
		}
		return resp["decision"]
	}

	// Cross-ref pushes MUST DENY in PreToolUse and RunGitPrePush!
	for _, cmdLine := range []string{
		fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/main`, v1FeatTok),
		fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin HEAD:refs/heads/main`, v1FeatTok),
	} {
		if dec := runPreToolOvr(cmdLine); dec != "deny" {
			t.Fatalf("cross-ref push %q with feat-only override MUST DENY in PreToolUse, got %s", cmdLine, dec)
		}
	}
	runGitTestCmd(t, repo, nil, "config", "branch.feat.remote", "origin")
	runGitTestCmd(t, repo, nil, "config", "branch.feat.merge", "refs/heads/main")
	runGitTestCmd(t, repo, nil, "config", "push.default", "upstream")
	if dec := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push`, v1FeatTok)); dec != "deny" {
		t.Fatalf("branch.feat.merge=refs/heads/main implicit push with feat-only override MUST DENY in PreToolUse, got %s", dec)
	}
	runGitTestCmd(t, repo, nil, "config", "--unset", "push.default")
	runGitTestCmd(t, repo, nil, "config", "--unset", "branch.feat.merge")
	runGitTestCmd(t, repo, nil, "config", "--unset", "branch.feat.remote")

	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", v1FeatTok)
	for _, line := range []string{
		fmt.Sprintf("refs/heads/feat %s refs/heads/main %s\n", featSHA, strings.Repeat("0", 40)),
		fmt.Sprintf("HEAD %s refs/heads/main %s\n", featSHA, strings.Repeat("0", 40)),
	} {
		var pOut, pErr bytes.Buffer
		if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(line), &pOut, &pErr, sessDir, authPath); code != 1 {
			t.Fatalf("RunGitPrePushWithOverrideAuth(%q) with feat-only override MUST DENY (exit 1), got %d", line, code)
		}
	}

	// 4. Legacy detached/empty authRef.Ref == "" MUST NOT act as wildcard matching refs/heads/main.
	v1EmptyID := "ovr_2222333344445555"
	v1EmptyTok := v1EmptyID + "." + strings.Repeat("b", 64)
	writeRawOverrideJSON(t, sessDir, v1EmptyTok, persistence.HumanOverride{
		SchemaVersion:       1,
		OverrideID:          v1EmptyID,
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "push",
		Reason:              "legacy empty ref",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "", CommitSHA: mainSHA, TreeSHA: mainTree}},
	})
	runGitTestCmd(t, repo, nil, "checkout", "main")
	if dec := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, v1EmptyTok)); dec != "deny" {
		t.Fatalf("empty authRef.Ref == \"\" wildcard MUST DENY refs/heads/main push, got %s", dec)
	}

	// 5. git push origin HEAD parity: allowed in PreToolUse MUST ALSO be allowed in RunGitPrePush!
	v1MainID := "ovr_3333444455556666"
	v1MainTok := v1MainID + "." + strings.Repeat("c", 64)
	writeRawOverrideJSON(t, sessDir, v1MainTok, persistence.HumanOverride{
		SchemaVersion:       1,
		OverrideID:          v1MainID,
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "push",
		Reason:              "main override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
	})
	if dec := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin HEAD`, v1MainTok)); dec != "allow" {
		t.Fatalf("PreToolUse `git push origin HEAD` on main expected allow, got %s", dec)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", v1MainTok)
	var hpOut, hpErr bytes.Buffer
	headPrePush := fmt.Sprintf("HEAD %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40))
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(headPrePush), &hpOut, &hpErr, sessDir, authPath); code != 0 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(`HEAD -> refs/heads/main`) parity expected allow (exit 0), got %d err=%q", code, hpErr.String())
	}

	// 6. Merge override branch binding & shell control-flow tainting.
	// Legacy v1 merge override without TargetBranch MUST DENY!
	v1MergeID := "ovr_4444555566667777"
	v1MergeTok := v1MergeID + "." + strings.Repeat("d", 64)
	writeRawOverrideJSON(t, sessDir, v1MergeTok, persistence.HumanOverride{
		SchemaVersion:       1,
		OverrideID:          v1MergeID,
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "merge",
		Reason:              "legacy merge without target branch",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
	})
	if dec := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git merge feat`, v1MergeTok)); dec != "deny" {
		t.Fatalf("legacy v1 merge override without TargetBranch MUST DENY, got %s", dec)
	}
	// git checkout master; git merge feat MUST mark branch unknown/detached!
	resSemi := ParseCommand(`git checkout master; git merge feat`, repo)
	if resSemi.Status != ParseOKGated || len(resSemi.Targets) != 1 || !resSemi.Targets[0].branchHintDetached {
		t.Fatalf("`git checkout master; git merge feat` expected branchHintDetached=true, got %+v", resSemi.Targets)
	}
	resOr := ParseCommand(`git checkout main || git merge feat`, repo)
	if resOr.Status != ParseOKGated || len(resOr.Targets) != 1 || !resOr.Targets[0].branchHintDetached {
		t.Fatalf("`git checkout main || git merge feat` expected branchHintDetached=true, got %+v", resOr.Targets)
	}
	for _, condMerge := range []string{
		`if false; then git checkout main; fi && git merge feat`,
		`true || { git checkout main; } && git merge feat`,
		`git symbolic-ref HEAD refs/heads/main && git merge feat`,
	} {
		resCond := ParseCommand(condMerge, repo)
		if resCond.Status != ParseOKGated || len(resCond.Targets) != 1 || (!resCond.Targets[0].branchHintDetached && !resCond.Targets[0].mutatedBeforeMerge) {
			t.Fatalf("%q expected branchHintDetached or mutatedBeforeMerge, got %+v", condMerge, resCond.Targets)
		}
	}

	auth := NewAuthorizerWithOverrideAuth(sessDir, authPath)
	// Legacy v1 merge override returns DenialOverrideInvalid specifically.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"feat"}, OverrideToken: v1MergeTok, Now: now,
	}); dec.Allowed || dec.Code != DenialOverrideInvalid {
		t.Fatalf("v1 merge override expected DenialOverrideInvalid, got %+v", dec)
	}
	// Legacy v1 push override allows same-ref feat->feat, denies cross-ref feat->main.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryPush, WorkDir: repo,
		TargetRefSpecs: []TargetRefSpec{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA}},
		OverrideToken:  v1FeatTok, Now: now,
	}); !dec.Allowed {
		t.Fatalf("v1 push override same-ref feat->feat expected allow, got %+v", dec)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryPush, WorkDir: repo,
		TargetRefSpecs: []TargetRefSpec{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/main", CommitSHA: featSHA}},
		OverrideToken:  v1FeatTok, Now: now,
	}); dec.Allowed || dec.Code != DenialRefMismatch {
		t.Fatalf("v1 push override cross-ref feat->main expected DenialRefMismatch, got %+v", dec)
	}
	// Direct AuthorizeDelivery push override with TargetRefs-only and empty TargetRefSpecs MUST fail closed.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryPush, WorkDir: repo, TargetRefs: []string{"refs/heads/feat"}, OverrideToken: v1FeatTok, Now: now,
	}); dec.Allowed || dec.Code != DenialGitTargetError {
		t.Fatalf("TargetRefs-only push override expected DenialGitTargetError, got %+v", dec)
	}

	// v2 push override with explicit RemoteRef != Ref (feat -> staging).
	v2PushTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath: normRepo, GitDir: normGitDir, Action: "push", Reason: "v2 cross-ref staging",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/staging", CommitSHA: featSHA, TreeSHA: featTree}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride v2 push staging: %v", err)
	}
	if dec := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/staging`, v2PushTok)); dec != "allow" {
		t.Fatalf("v2 push override feat->staging expected allow, got %s", dec)
	}
	if dec := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/staging feat:refs/heads/other`, v2PushTok)); dec != "deny" {
		t.Fatalf("v2 push override multi-dest feat:staging feat:other expected deny, got %s", dec)
	}

	// v2 merge override bound to refs/heads/main: 3-state TargetBranchState + MutatedBeforeMerge checks.
	v2MergeTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath: normRepo, GitDir: normGitDir, Action: "merge", Reason: "v2 merge feat into main", TargetBranch: "refs/heads/main",
		AuthFingerprint: fp, CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride v2 merge: %v", err)
	}
	// BranchStateDirectOnDisk while on main -> allow.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"feat"}, OverrideToken: v2MergeTok, Now: now,
	}); !dec.Allowed {
		t.Fatalf("v2 merge BranchStateDirectOnDisk on main expected allow, got %+v", dec)
	}
	// BranchStateShellKnown("refs/heads/master") -> DenialRefMismatch.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"feat"},
		TargetBranchState: BranchStateShellKnown, TargetBranch: "refs/heads/master",
		OverrideToken: v2MergeTok, Now: now,
	}); dec.Allowed || dec.Code != DenialRefMismatch {
		t.Fatalf("v2 merge BranchStateShellKnown(master) expected DenialRefMismatch, got %+v", dec)
	}
	// BranchStateShellUnknown (even while on-disk HEAD is main!) -> DenialGitTargetError (never falls back to on-disk HEAD!).
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"feat"},
		TargetBranchState: BranchStateShellUnknown, OverrideToken: v2MergeTok, Now: now,
	}); dec.Allowed || dec.Code != DenialGitTargetError {
		t.Fatalf("v2 merge BranchStateShellUnknown expected DenialGitTargetError, got %+v", dec)
	}
	// Clear CROSSVERIFY_OVERRIDE_TOKEN from earlier PrePush test so inline/export scoping is tested cleanly.
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	// PreToolUse shell transitions with v2 merge override:
	if dec := runPreToolOvr(fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout master && git merge feat`, v2MergeTok)); dec != "deny" {
		t.Fatalf("git checkout master && git merge feat with main override expected deny, got %s", dec)
	}
	if dec := runPreToolOvr(fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s; git checkout master; git merge feat`, v2MergeTok)); dec != "deny" {
		t.Fatalf("git checkout master; git merge feat with main override expected deny, got %s", dec)
	}
	if dec := runPreToolOvr(fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout main || git merge feat`, v2MergeTok)); dec != "deny" {
		t.Fatalf("git checkout main || git merge feat with main override expected deny, got %s", dec)
	}
	if dec := runPreToolOvr(fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout -B feat HEAD~1 && git checkout main && git merge feat`, v2MergeTok)); dec != "deny" {
		t.Fatalf("mutated source before merge expected deny, got %s", dec)
	}
	// Positive chained branch switch to main && git merge feat -> ALLOW!
	runGitTestCmd(t, repo, nil, "checkout", "master")
	if dec := runPreToolOvr(fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout main && git merge feat`, v2MergeTok)); dec != "allow" {
		t.Fatalf("git checkout main && git merge feat with main override expected allow, got %s", dec)
	}
	// On-disk master with BranchStateDirectOnDisk -> DenialRefMismatch; detached HEAD -> DenialGitTargetError.
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"feat"}, OverrideToken: v2MergeTok, Now: now,
	}); dec.Allowed || dec.Code != DenialRefMismatch {
		t.Fatalf("v2 merge on-disk master expected DenialRefMismatch, got %+v", dec)
	}
	runGitTestCmd(t, repo, nil, "checkout", "--detach", "HEAD")
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryMerge, WorkDir: repo, TargetRefs: []string{"feat"}, OverrideToken: v2MergeTok, Now: now,
	}); dec.Allowed || dec.Code != DenialGitTargetError {
		t.Fatalf("v2 merge detached HEAD expected DenialGitTargetError, got %+v", dec)
	}
}

func writeRawOverrideJSON(t *testing.T, sessDir, rawTok string, rec persistence.HumanOverride) {
	t.Helper()
	ovrID, _, ok := strings.Cut(rawTok, ".")
	if !ok {
		t.Fatalf("bad rawTok %q", rawTok)
	}
	sum := sha256.Sum256([]byte(rawTok))
	rec.OverrideID = ovrID
	rec.TokenSHA256 = hex.EncodeToString(sum[:])
	dir := filepath.Join(sessDir, "overrides")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatalf("mkdir overrides: %v", err)
	}
	b, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		t.Fatalf("marshal override: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ovrID+".json"), b, 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
}

func TestPhase3CredentialRedactionAllHookWireFormats(t *testing.T) {
	sessDir := t.TempDir()
	repo := initTestRepo(t)
	headSHA := runGitTestCmd(t, repo, nil, "rev-parse", "HEAD")

	secret := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tok := "ovr_deadbeef01234567." + secret

	// 1. All 3 PreToolUse wire formats (antigravity, claude, codex) across shell syntax errors,
	//    disallowed git flags/targets, and malformed payloads embedding tokens.
	payloadForFormat := func(fmtMode PreToolFormat, cmdLine string) []byte {
		switch fmtMode {
		case PreToolFormatAntigravity:
			b, _ := json.Marshal(map[string]any{
				"hookEventName": "PreToolUse",
				"cwd":           repo,
				"toolCall": map[string]any{
					"name": "run_command",
					"args": map[string]any{"CommandLine": cmdLine},
				},
			})
			return b
		case PreToolFormatClaude:
			b, _ := json.Marshal(map[string]any{
				"tool_name":  "Bash",
				"cwd":        repo,
				"tool_input": map[string]any{"command": cmdLine},
			})
			return b
		case PreToolFormatCodex:
			b, _ := json.Marshal(map[string]any{
				"tool_name": "exec_command",
				"cwd":       repo,
				"arguments": map[string]any{"cmd": cmdLine},
			})
			return b
		default:
			t.Fatalf("unexpected format %q", fmtMode)
			return nil
		}
	}

	maliciousCmds := []string{
		fmt.Sprintf(`sh --unknown-%s git push`, tok),
		fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git -c alias.bad=%s push`, tok, tok),
		fmt.Sprintf(`git -C /nonexistent_%s push origin main`, tok),
		fmt.Sprintf(`git push origin %s`, tok),
		fmt.Sprintf(`crossverify --bad-%s`, tok),
	}

	for _, fmtMode := range []PreToolFormat{PreToolFormatAntigravity, PreToolFormatClaude, PreToolFormatCodex} {
		t.Run(string(fmtMode), func(t *testing.T) {
			for _, cmdLine := range maliciousCmds {
				var out, errOut bytes.Buffer
				code := RunPreToolWithFormat(bytes.NewReader(payloadForFormat(fmtMode, cmdLine)), &out, &errOut, sessDir, fmtMode)
				if fmtMode == PreToolFormatAntigravity {
					if code != 0 || errOut.Len() != 0 {
						t.Fatalf("antigravity format want exit 0 + empty stderr, got code=%d out=%q err=%q", code, out.String(), errOut.String())
					}
					var resp map[string]string
					if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp["decision"] != "deny" {
						t.Fatalf("antigravity expected JSON deny, got out=%q err=%v", out.String(), err)
					}
				} else {
					if code != 2 || out.Len() != 0 {
						t.Fatalf("%s format want exit 2 + empty stdout, got code=%d out=%q err=%q", fmtMode, code, out.String(), errOut.String())
					}
				}
				combined := out.String() + "\n" + errOut.String()
				if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
					t.Fatalf("%s PreToolUse leaked token/secret for cmd=%q:\nout=%q\nerr=%q", fmtMode, cmdLine, out.String(), errOut.String())
				}
			}

			// Malformed payload embedding token in JSON key / string.
			malformedRaw := fmt.Sprintf(`{"hookEventName":"PreToolUse","toolCall":{"name":"run_command","args":{"CommandLine":123}},"bad_%s":`, tok)
			var out, errOut bytes.Buffer
			_ = RunPreToolWithFormat(strings.NewReader(malformedRaw), &out, &errOut, sessDir, fmtMode)
			combined := out.String() + "\n" + errOut.String()
			if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
				t.Fatalf("%s PreToolUse malformed payload leaked token/secret:\nout=%q\nerr=%q", fmtMode, out.String(), errOut.String())
			}
		})
	}

	// Invalid CROSSVERIFY_PRETOOL_FORMAT env var containing token MUST NOT leak token.
	t.Run("invalid_pretool_format_env", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "badfmt_"+tok)
		var out, errOut bytes.Buffer
		code := RunPreTool(strings.NewReader(`{}`), &out, &errOut, sessDir)
		if code != 2 {
			t.Fatalf("invalid CROSSVERIFY_PRETOOL_FORMAT want exit 2, got %d", code)
		}
		combined := out.String() + "\n" + errOut.String()
		if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
			t.Fatalf("RunPreTool invalid format leaked token/secret: out=%q err=%q", out.String(), errOut.String())
		}
	})

	// 2. Native Git hook errors (RunGitPreCommit & RunGitPrePush) must redact tokens.
	t.Run("git_pre_commit_errors", func(t *testing.T) {
		t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")
		t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", tok)
		t.Setenv("GIT_DIR", filepath.Join(repo, "missing_"+tok))
		var out, errOut bytes.Buffer
		code := RunGitPreCommit(repo, &out, &errOut, sessDir)
		if code != 1 {
			t.Fatalf("RunGitPreCommit invalid GIT_DIR want exit 1, got %d", code)
		}
		combined := out.String() + "\n" + errOut.String()
		if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
			t.Fatalf("RunGitPreCommit leaked token/secret:\nout=%q\nerr=%q", out.String(), errOut.String())
		}
	})

	t.Run("git_pre_push_errors", func(t *testing.T) {
		zeroSHA := strings.Repeat("0", len(headSHA))
		malformedLines := []string{
			fmt.Sprintf("refs/heads/main %s %s %s\n", headSHA, tok, zeroSHA),
			fmt.Sprintf("%s %s refs/heads/main %s\n", tok, zeroSHA, zeroSHA),
		}
		for _, line := range malformedLines {
			var out, errOut bytes.Buffer
			code := RunGitPrePush(repo, strings.NewReader(line), &out, &errOut, sessDir)
			if code != 1 {
				t.Fatalf("RunGitPrePush malformed line %q want exit 1, got %d", line, code)
			}
			combined := out.String() + "\n" + errOut.String()
			if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
				t.Fatalf("RunGitPrePush malformed line leaked token/secret:\nline=%q\nout=%q\nerr=%q", line, out.String(), errOut.String())
			}
		}

		// Valid pre-push line with CROSSVERIFY_OVERRIDE_TOKEN set to invalid/unrecognized token.
		t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", tok)
		var out, errOut bytes.Buffer
		validLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, zeroSHA)
		code := RunGitPrePush(repo, strings.NewReader(validLine), &out, &errOut, sessDir)
		if code != 1 {
			t.Fatalf("RunGitPrePush denied push want exit 1, got %d", code)
		}
		combined := out.String() + "\n" + errOut.String()
		if strings.Contains(combined, secret) || strings.Contains(combined, tok) {
			t.Fatalf("RunGitPrePush denial leaked token/secret:\nout=%q\nerr=%q", out.String(), errOut.String())
		}
	})

	t.Run("direct_authorizer_redacts_reason", func(t *testing.T) {
		auth := NewAuthorizer(sessDir)
		dec := auth.AuthorizeDelivery(DeliveryRequest{
			Action:           DeliveryPush,
			WorkDir:          repo,
			PushPreHookLines: []string{fmt.Sprintf("refs/heads/main %s %s %s", headSHA, tok, strings.Repeat("0", len(headSHA)))},
			OverrideToken:    tok,
			Now:              time.Now().UTC(),
		})
		if dec.Allowed {
			t.Fatalf("expected denial for malformed push ref containing token")
		}
		if strings.Contains(dec.Reason, secret) || strings.Contains(dec.Reason, tok) {
			t.Fatalf("AuthorizeDelivery leaked token/secret in Reason: %q", dec.Reason)
		}
	})
}

func TestHookAuthorizerReadOnlySessionsDir(t *testing.T) {
	t.Parallel()
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc ReadOnlyPass() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")

	sessDir := filepath.Join(t.TempDir(), "sessions")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	saveV2PassSessionForRepo(t, store, "aud_ro_hook_pass", repo, now)

	if runtime.GOOS != "windows" {
		// Remove .lock so read-only dir has no lockfile at all, then chmod 0o500.
		_ = os.Remove(filepath.Join(sessDir, "aud_ro_hook_pass.lock"))
		if err := os.Chmod(filepath.Join(sessDir, "aud_ro_hook_pass.json"), 0o400); err != nil {
			t.Fatalf("chmod session json: %v", err)
		}
		if err := os.Chmod(sessDir, 0o500); err != nil {
			t.Fatalf("chmod sessDir 0500: %v", err)
		}
		t.Cleanup(func() {
			_ = os.Chmod(sessDir, 0o700)
			_ = os.Chmod(filepath.Join(sessDir, "aud_ro_hook_pass.json"), 0o600)
		})
	} else {
		// On Windows, mark .lock read-only so exclusive lock opening fails with os.ErrPermission.
		if err := os.Chmod(filepath.Join(sessDir, "aud_ro_hook_pass.lock"), 0o444); err != nil {
			t.Fatalf("chmod lock 0444: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(filepath.Join(sessDir, "aud_ro_hook_pass.lock"), 0o600) })
	}

	dec := NewAuthorizer(sessDir).AuthorizeDelivery(DeliveryRequest{
		Action:  DeliveryCommit,
		WorkDir: repo,
		Now:     now.Add(time.Second),
	})
	if !dec.Allowed || dec.AuditID != "aud_ro_hook_pass" || dec.AuthorizedBy != "pass_binding" {
		t.Fatalf("Authorizer on read-only sessionsDir MUST allow valid PASS, got %+v", dec)
	}
}

func TestHookExplicitDestinationlessPushRemoteConfigParity(t *testing.T) {
	globalCfg := filepath.Join(t.TempDir(), "empty_global")
	_ = os.WriteFile(globalCfg, []byte(""), 0o600)
	t.Setenv("GIT_CONFIG_GLOBAL", globalCfg)
	t.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")

	repo := initTestRepo(t)
	bareRemote := filepath.Join(t.TempDir(), "remote_push_map.git")
	if out, err := exec.Command("git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
		t.Fatalf("init bare: %v\n%s", err, string(out))
	}
	runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
	runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")

	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(repo, "feat.go"), []byte("package app\nfunc RemoteMapFeat() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat commit")

	mainSHA := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/main^{commit}"))
	featSHA := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/feat^{commit}"))
	featTree := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/feat^{tree}"))
	mainTree := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/main^{tree}"))

	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	seedOverrideAuthFile(t, authPath)
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, err := config.NormalizeWorkspacePath(repo)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repo): %v", err)
	}
	rawGD := resolveGitDirWithOptions(repo, sandbox.GitRunOptions{})
	normGD, err := config.NormalizeWorkspacePath(rawGD)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(gd): %v", err)
	}

	makePushOvr := func(remoteRef string) string {
		tok, cerr := store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath:       normRepo,
			GitDir:              normGD,
			Action:              "push",
			Reason:              "push override " + remoteRef,
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
				{Ref: "refs/heads/feat", RemoteRef: remoteRef, CommitSHA: featSHA, TreeSHA: featTree},
			},
		})
		if cerr != nil {
			t.Fatalf("CreateHumanOverride(%s): %v", remoteRef, cerr)
		}
		return tok
	}

	sameRefTok := makePushOvr("refs/heads/feat")
	toMainTok := makePushOvr("refs/heads/main")
	toRelTok := makePushOvr("refs/heads/release/feat")

	runPreToolOvr := func(cmdLine string) (string, string) {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, sessDir, authPath); code != 0 {
			t.Fatalf("RunPreToolWithOverrideAuth(%q) exit=%d err=%q", cmdLine, code, errOut.String())
		}
		var resp map[string]string
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
			t.Fatalf("decode PreTool response: %v (%q)", err, out.String())
		}
		return resp["decision"], resp["reason"]
	}

	dryRunPushPorcelain := func(args ...string) string {
		t.Helper()
		fullArgs := append([]string{"-C", repo, "push", "--dry-run", "--porcelain"}, args...)
		cmd := exec.Command("git", fullArgs...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", fullArgs, err, string(out))
		}
		return string(out)
	}

	resolvePush := func(cmdLine string) ResolvedGitTarget {
		t.Helper()
		parsed := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: DialectPOSIX})
		if parsed.Status != ParseOKGated || len(parsed.Targets) != 1 || parsed.Targets[0].action != "push" {
			t.Fatalf("expected ParseOKGated push for %q, got %+v", cmdLine, parsed)
		}
		tgt := parsed.Targets[0]
		return ResolveGitTarget(GitTargetOptions{
			WorkDir:             tgt.workDir,
			GitCSteps:           tgt.gitCSteps,
			GitDir:              tgt.gitDir,
			WorkTree:            tgt.workTree,
			IndexFile:           tgt.indexFile,
			ConfigOverrides:     tgt.configOverrides,
			ConfigEnvOverrides:  tgt.configEnvOverrides,
			ConfigEnvUnset:      tgt.configEnvUnset,
			ConfigEnvIgnoreProc: tgt.configEnvIgnoreProc,
			ConfigEnvErr:        tgt.configEnvErr,
		}, DeliveryPush, tgt.pushSpec, tgt.targetRefs, tgt.branchHint, tgt.branchHintCreated, tgt.branchHintDetached)
	}

	// 1. Exact remote.origin.push = refs/heads/feat:refs/heads/main (and -f flag)
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/feat:refs/heads/main")
	for _, cmd := range []string{
		`git push origin feat`,
		`git push -f origin feat`,
		`git push origin refs/heads/feat`,
	} {
		// Real Git --dry-run --porcelain maps source to refs/heads/main.
		fields := strings.Fields(cmd)
		porc := dryRunPushPorcelain(fields[2:]...)
		if !strings.Contains(porc, "refs/heads/main") {
			t.Fatalf("expected real git push --dry-run (%s) to target refs/heads/main, got:\n%s", cmd, porc)
		}

		res := resolvePush(cmd)
		if res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 ||
			res.TargetRefSpecs[0].Ref != "refs/heads/feat" ||
			res.TargetRefSpecs[0].RemoteRef != "refs/heads/main" {
			t.Fatalf("ResolveGitTarget(%q) with exact remote.origin.push want feat->main, got %+v", cmd, res)
		}

		// Same-ref override (feat->feat) MUST DENY; feat->main override MUST ALLOW (matching RunGitPrePush)!
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", sameRefTok, cmd)); dec != "deny" {
			t.Fatalf("PreTool(%q) with feat->feat override MUST DENY when remote.origin.push maps to main", cmd)
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", toMainTok, cmd)); dec != "allow" {
			t.Fatalf("PreTool(%q) with feat->main override expected allow, got %s (%s)", cmd, dec, reason)
		}
	}

	// Real Git parity: `git push origin HEAD` and `git push origin +feat` do NOT apply remote.origin.push in real Git
	// (they push to refs/heads/feat), so ResolveGitTarget / PreToolUse MUST agree with real Git!
	for _, cmd := range []string{
		`git push origin HEAD`,
		`git push origin +feat`,
	} {
		refArg := cmd[strings.LastIndex(cmd, " ")+1:]
		porc := dryRunPushPorcelain("origin", refArg)
		if !strings.Contains(porc, "refs/heads/feat") || strings.Contains(porc, "refs/heads/main") {
			t.Fatalf("expected real git push --dry-run origin %s to target refs/heads/feat, got:\n%s", refArg, porc)
		}
		res := resolvePush(cmd)
		if res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 ||
			res.TargetRefSpecs[0].Ref != "refs/heads/feat" ||
			res.TargetRefSpecs[0].RemoteRef != "refs/heads/feat" {
			t.Fatalf("ResolveGitTarget(%q) real-Git parity want feat->feat, got %+v", cmd, res)
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", sameRefTok, cmd)); dec != "allow" {
			t.Fatalf("PreTool(%q) with feat->feat override expected allow (matching real Git), got %s (%s)", cmd, dec, reason)
		}
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", toMainTok, cmd)); dec != "deny" {
			t.Fatalf("PreTool(%q) with feat->main override MUST DENY (real Git pushes to feat, not main)", cmd)
		}
	}

	// Real bare remote push + RunGitPrePushWithOverrideAuth parity for refs/heads/feat -> refs/heads/main.
	prePushLineMain := fmt.Sprintf("refs/heads/feat %s refs/heads/main %s\n", featSHA, mainSHA)
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", sameRefTok)
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(prePushLineMain), nil, nil, sessDir, authPath); code != 1 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(feat->main) with feat->feat override MUST DENY (exit 1), got %d", code)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", toMainTok)
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(prePushLineMain), nil, nil, sessDir, authPath); code != 0 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(feat->main) with feat->main override expected allow (exit 0), got %d", code)
	}
	runGitTestCmd(t, repo, nil, "push", "-f", "origin", "feat")
	if gotBareMain := strings.TrimSpace(runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main")); gotBareMain != featSHA {
		t.Fatalf("real bare remote refs/heads/main = %s, want featSHA %s", gotBareMain, featSHA)
	}
	// Restore bare main back to mainSHA.
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/main", mainSHA)

	// Explicit canonical colon on CLI MUST NOT be overridden by remote.origin.push.
	if res := resolvePush(`git push origin feat:refs/heads/custom`); res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 || res.TargetRefSpecs[0].RemoteRef != "refs/heads/custom" {
		t.Fatalf("explicit colon git push origin feat:refs/heads/custom must map to refs/heads/custom, got %+v", res)
	}
	if porc := dryRunPushPorcelain("origin", "feat:refs/heads/custom"); !strings.Contains(porc, "refs/heads/custom") {
		t.Fatalf("real git explicit colon feat:refs/heads/custom expected refs/heads/custom, got:\n%s", porc)
	}
	// Non-canonical explicit CLI push destinations depend on remote refs and MUST fail closed.
	// Confirm real Git selects remote refs/tags/... when present on bare remote!
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel", mainSHA)
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/heads/rel", mainSHA)
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel-feat", mainSHA)
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel-main", mainSHA)
	runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/HEAD", mainSHA)
	for _, tc := range []struct {
		dryArgs     []string
		wantDryDest string
	}{
		{[]string{"-f", "origin", "feat:rel"}, "refs/tags/rel"},
		{[]string{"-f", "origin", "feat:heads/rel"}, "refs/tags/heads/rel"},
		{[]string{"-f", "origin", "refs/heads/*:rel-*"}, "rel-feat"},
		{[]string{"-f", "origin", "refs/heads/*:heads/*"}, "heads/feat"},
		{[]string{"-f", "origin", "feat:HEAD"}, "refs/tags/HEAD"},
	} {
		porc := dryRunPushPorcelain(tc.dryArgs...)
		if !strings.Contains(porc, tc.wantDryDest) {
			t.Fatalf("real git --dry-run %v expected %q, got:\n%s", tc.dryArgs, tc.wantDryDest, porc)
		}
	}
	runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel")
	runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/heads/rel")
	runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel-feat")
	runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel-main")
	runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/HEAD")

	for _, badCmd := range []string{
		`git push origin feat:custom`,
		`git push origin +feat:custom`,
		`git push origin HEAD:custom`,
		`git push origin feat:heads/custom`,
		`git push origin feat:tags/custom`,
		`git push origin feat:remotes/origin/custom`,
		`git push origin feat:HEAD`,
		`git push origin "refs/heads/*:*"`,
		`git push origin "refs/heads/*:rel-*"`,
		`git push origin "refs/heads/*:heads/*"`,
	} {
		if res := resolvePush(badCmd); res.ResolutionErr == "" {
			t.Fatalf("non-canonical explicit destination %q MUST fail closed, got %+v", badCmd, res)
		}
	}

	// Non-matching remote.origin.push keeps same-ref feat->feat.
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/other:refs/heads/main")
	if porc := dryRunPushPorcelain("origin", "feat"); !strings.Contains(porc, "refs/heads/feat") || strings.Contains(porc, "refs/heads/main") {
		t.Fatalf("real git non-matching remote.origin.push expected refs/heads/feat, got:\n%s", porc)
	}
	if res := resolvePush(`git push origin feat`); res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 || res.TargetRefSpecs[0].RemoteRef != "refs/heads/feat" {
		t.Fatalf("non-matching remote.origin.push expected feat->feat, got %+v", res)
	}
	if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", sameRefTok)); dec != "allow" {
		t.Fatalf("non-matching remote.origin.push with feat->feat override expected allow, got %s (%s)", dec, reason)
	}
	// CLI `-c remote.origin.push=...` override on destination-less `git push origin feat` MUST ALSO apply.
	if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git -c remote.origin.push=refs/heads/feat:refs/heads/main push origin feat", sameRefTok)); dec != "deny" {
		t.Fatalf("CLI -c remote.origin.push mapping feat->main with feat->feat override MUST DENY")
	}
	if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git -c remote.origin.push=refs/heads/feat:refs/heads/main push origin feat", toMainTok)); dec != "allow" {
		t.Fatalf("CLI -c remote.origin.push mapping feat->main with feat->main override expected allow, got %s (%s)", dec, reason)
	}

	// 2. Wildcard remote.origin.push = refs/heads/*:refs/heads/release/*
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/*:refs/heads/release/*")
	if porc := dryRunPushPorcelain("origin", "feat"); !strings.Contains(porc, "refs/heads/release/feat") {
		t.Fatalf("real git wildcard remote.origin.push expected refs/heads/release/feat, got:\n%s", porc)
	}
	if res := resolvePush(`git push origin feat`); res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 || res.TargetRefSpecs[0].RemoteRef != "refs/heads/release/feat" {
		t.Fatalf("wildcard remote.origin.push want feat->release/feat, got %+v", res)
	}
	if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", sameRefTok)); dec != "deny" {
		t.Fatalf("wildcard remote.origin.push with feat->feat override MUST DENY")
	}
	if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toRelTok)); dec != "allow" {
		t.Fatalf("wildcard remote.origin.push with feat->release/feat override expected allow, got %s (%s)", dec, reason)
	}
	// Wildcard CLI refspec + wildcard remote.origin.push: real Git pushes `git push origin "refs/heads/*"` same-ref!
	if porc := dryRunPushPorcelain("origin", "refs/heads/*"); !strings.Contains(porc, "refs/heads/feat:refs/heads/feat") || !strings.Contains(porc, "refs/heads/main:refs/heads/main") {
		t.Fatalf("real git wildcard CLI + wildcard config expected same-ref feat and main, got:\n%s", porc)
	}
	if res := resolvePush(`git push origin "refs/heads/*"`); res.ResolutionErr != "" || len(res.TargetRefSpecs) != 2 {
		t.Fatalf("wildcard CLI + wildcard config expected 2 specs, got %+v", res)
	} else {
		gotMap := map[string]string{}
		for _, sp := range res.TargetRefSpecs {
			gotMap[sp.Ref] = sp.RemoteRef
		}
		if gotMap["refs/heads/feat"] != "refs/heads/feat" || gotMap["refs/heads/main"] != "refs/heads/main" {
			t.Fatalf("wildcard CLI + wildcard config parity mismatch: %+v", gotMap)
		}
	}
	// Real bare push with wildcard mapping + RunGitPrePushWithOverrideAuth parity.
	prePushLineRel := fmt.Sprintf("refs/heads/feat %s refs/heads/release/feat %s\n", featSHA, strings.Repeat("0", 40))
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", sameRefTok)
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(prePushLineRel), nil, nil, sessDir, authPath); code != 1 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(feat->release/feat) with feat->feat override MUST DENY, got %d", code)
	}
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", toRelTok)
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(prePushLineRel), nil, nil, sessDir, authPath); code != 0 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(feat->release/feat) with feat->release/feat override expected allow, got %d", code)
	}
	runGitTestCmd(t, repo, nil, "push", "origin", "feat")
	if gotBareRel := strings.TrimSpace(runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/release/feat")); gotBareRel != featSHA {
		t.Fatalf("real bare remote refs/heads/release/feat = %s, want featSHA %s", gotBareRel, featSHA)
	}

	// 3. Implicit remote fallback (`spec.remote == ""`) with destination-less refspec in ResolveGitTarget.
	runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "+refs/heads/feat:refs/heads/main")
	resImplicitRemote := ResolveGitTarget(GitTargetOptions{WorkDir: repo}, DeliveryPush, pushTargetSpec{
		sourceRefs: []string{"feat"},
		refSpecs:   []pushRefSpec{{source: "feat"}},
	}, nil, "", false, false)
	if resImplicitRemote.ResolutionErr != "" || len(resImplicitRemote.TargetRefSpecs) != 1 || resImplicitRemote.TargetRefSpecs[0].RemoteRef != "refs/heads/main" {
		t.Fatalf("ResolveGitTarget with implicit remote and +refs/heads/feat:refs/heads/main want feat->main, got %+v", resImplicitRemote)
	}

	// 4. Conflicting duplicate remote.origin.push mappings MUST fail closed.
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "refs/heads/feat:refs/heads/main")
	runGitTestCmd(t, repo, nil, "config", "--add", "remote.origin.push", "refs/heads/*:refs/heads/release/*")
	if res := resolvePush(`git push origin feat`); res.ResolutionErr == "" {
		t.Fatalf("conflicting duplicate remote.origin.push mappings MUST fail closed, got %+v", res)
	}
	if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toMainTok)); dec != "deny" {
		t.Fatalf("PreTool with conflicting remote.origin.push mappings MUST DENY")
	}

	// 5. Negative refspec in remote.origin.push MUST fail closed.
	runGitTestCmd(t, repo, nil, "config", "--replace-all", "remote.origin.push", "refs/heads/*:refs/heads/release/*")
	runGitTestCmd(t, repo, nil, "config", "--add", "remote.origin.push", "^refs/heads/feat")
	if res := resolvePush(`git push origin feat`); res.ResolutionErr == "" {
		t.Fatalf("negative remote.origin.push refspec MUST fail closed, got %+v", res)
	}
	if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toRelTok)); dec != "deny" {
		t.Fatalf("PreTool with negative remote.origin.push refspec MUST DENY")
	}
	_ = mainTree
}

func TestHelperHookInstalledPrePush(t *testing.T) {
	if os.Getenv("CROSSVERIFY_HOOK_TEST_HELPER_PRE_PUSH") != "1" {
		return
	}
	sessDir := os.Getenv("CROSSVERIFY_SESSIONS_DIR")
	authPath := os.Getenv("CROSSVERIFY_HOOK_TEST_HELPER_AUTH")
	if strings.TrimSpace(authPath) == "" {
		fmt.Fprintln(os.Stderr, "CROSSVERIFY_HOOK_TEST_HELPER_AUTH must be set in helper pre-push mode")
		os.Exit(2)
	}
	os.Exit(RunGitPrePushWithOverrideAuth("", os.Stdin, os.Stdout, os.Stderr, sessDir, authPath))
}

func TestAuditF002DestinationlessPushParityWithInstalledPrePushHook(t *testing.T) {
	t.Parallel()
	assertCleanHookTestEnv(t)

	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	type f002Fixture struct {
		repo                string
		bareRemote          string
		sessDir             string
		authPath            string
		store               *session.Store
		now                 time.Time
		fp                  string
		normRepo            string
		normGD              string
		mainSHA             string
		mainTree            string
		featSHA             string
		featTree            string
		sameRefTok          string
		toMainTok           string
		toRelBranchTok      string
		toRelPrefixTok      string
		toRelWildTok        string
		toReleaseTok        string
		toShorttagBranchTok string
		makePushOvr         func(remoteRef string) string
		runPreToolOvr       func(cmdLine string) (string, string)
		runRealGitPush      func(tok string, args ...string) (string, error)
		resolvePush         func(cmdLine string) ResolvedGitTarget
	}

	newFixture := func(t *testing.T) *f002Fixture {
		t.Helper()
		repo := initTestRepo(t)
		bareRemote := filepath.Join(t.TempDir(), "bare_f002.git")
		if out, err := exec.Command("git", "init", "--bare", bareRemote).CombinedOutput(); err != nil {
			t.Fatalf("git init --bare: %v\n%s", err, string(out))
		}
		runGitTestCmd(t, repo, nil, "remote", "add", "origin", bareRemote)
		runGitTestCmd(t, repo, nil, "push", "-u", "origin", "main")
		runGitTestCmd(t, repo, nil, "checkout", "-b", "feat")
		if err := os.WriteFile(filepath.Join(repo, "f002.go"), []byte("package app\nfunc F002() {}\n"), 0o600); err != nil {
			t.Fatalf("write f002.go: %v", err)
		}
		runGitTestCmd(t, repo, nil, "add", "f002.go")
		runGitTestCmd(t, repo, nil, "commit", "-m", "f002 feat")

		mainSHA := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/main^{commit}")
		mainTree := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/main^{tree}")
		featSHA := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/feat^{commit}")
		featTree := runGitTestCmd(t, repo, nil, "rev-parse", "refs/heads/feat^{tree}")

		sessDir := t.TempDir()
		authPath := filepath.Join(t.TempDir(), "override_auth.json")
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		now := time.Now().UTC().Truncate(time.Second)
		seedOverrideAuthFile(t, authPath)
		fp, err := session.LoadOverrideAuthFingerprint(authPath)
		if err != nil {
			t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
		}
		normRepo, err := config.NormalizeWorkspacePath(repo)
		if err != nil {
			t.Fatalf("NormalizeWorkspacePath(repo): %v", err)
		}
		normGD, err := config.NormalizeWorkspacePath(resolveGitDirWithOptions(repo, sandbox.GitRunOptions{}))
		if err != nil {
			t.Fatalf("NormalizeWorkspacePath(gd): %v", err)
		}

		// Install a real .git/hooks/pre-push script executing TestHelperHookInstalledPrePush.
		singleQuote := func(s string) string {
			return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
		}
		hookScript := fmt.Sprintf("#!/bin/sh\nexport CROSSVERIFY_HOOK_TEST_HELPER_PRE_PUSH=1\nexport CROSSVERIFY_HOOK_MODE=legacy\nexport CROSSVERIFY_SESSIONS_DIR=%s\nexport CROSSVERIFY_HOOK_TEST_HELPER_AUTH=%s\nexec %s '-test.run=^TestHelperHookInstalledPrePush$'\n",
			singleQuote(filepath.ToSlash(sessDir)),
			singleQuote(filepath.ToSlash(authPath)),
			singleQuote(filepath.ToSlash(testBin)),
		)
		prePushPath := filepath.Join(repo, ".git", "hooks", "pre-push")
		if err := os.WriteFile(prePushPath, []byte(hookScript), 0o755); err != nil {
			t.Fatalf("write pre-push hook: %v", err)
		}
		if err := os.Chmod(prePushPath, 0o755); err != nil {
			t.Fatalf("chmod pre-push hook: %v", err)
		}

		fx := &f002Fixture{
			repo:       repo,
			bareRemote: bareRemote,
			sessDir:    sessDir,
			authPath:   authPath,
			store:      store,
			now:        now,
			fp:         fp,
			normRepo:   normRepo,
			normGD:     normGD,
			mainSHA:    mainSHA,
			mainTree:   mainTree,
			featSHA:    featSHA,
			featTree:   featTree,
		}
		fx.makePushOvr = func(remoteRef string) string {
			tok, cerr := store.CreateHumanOverride(&persistence.HumanOverride{
				WorkspacePath:       normRepo,
				GitDir:              normGD,
				Action:              "push",
				Reason:              "f002 override " + remoteRef,
				AuthFingerprint:     fp,
				CreatedByTTY:        true,
				HumanSecretVerified: true,
				CreatedAt:           now,
				ExpiresAt:           now.Add(15 * time.Minute),
				AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
					{Ref: "refs/heads/feat", RemoteRef: remoteRef, CommitSHA: featSHA, TreeSHA: featTree},
				},
			})
			if cerr != nil {
				t.Fatalf("CreateHumanOverride(%s): %v", remoteRef, cerr)
			}
			return tok
		}
		fx.sameRefTok = fx.makePushOvr("refs/heads/feat")
		fx.toMainTok = fx.makePushOvr("refs/heads/main")
		fx.toRelBranchTok = fx.makePushOvr("refs/heads/rel")
		fx.toRelPrefixTok = fx.makePushOvr("refs/heads/rel-feat")
		fx.toRelWildTok = fx.makePushOvr("refs/heads/release/feat")
		fx.toReleaseTok = fx.makePushOvr("refs/heads/release")
		fx.toShorttagBranchTok = fx.makePushOvr("refs/heads/shorttag")

		legacyCfg := legacyPolicyConfigPath(t)
		fx.runPreToolOvr = func(cmdLine string) (string, string) {
			t.Helper()
			payload, _ := json.Marshal(map[string]any{
				"hookEventName": "PreToolUse",
				"cwd":           repo,
				"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
			})
			var out, errOut bytes.Buffer
			if code := RunPreToolWithOptions(bytes.NewReader(payload), &out, &errOut, HookOptions{
				SessionsDir:      sessDir,
				OverrideAuthPath: authPath,
				PolicyConfigPath: legacyCfg,
			}); code != 0 {
				t.Fatalf("RunPreToolWithOptions(%q) exit=%d err=%q", cmdLine, code, errOut.String())
			}
			var resp map[string]string
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("decode PreTool response: %v (%q)", err, out.String())
			}
			return resp["decision"], resp["reason"]
		}
		fx.runRealGitPush = func(tok string, args ...string) (string, error) {
			t.Helper()
			full := append([]string{"-C", repo, "push"}, args...)
			cmd := exec.Command("git", full...)
			cmd.Env = append(os.Environ(), "CROSSVERIFY_OVERRIDE_TOKEN="+tok)
			out, err := cmd.CombinedOutput()
			return strings.TrimSpace(string(out)), err
		}
		fx.resolvePush = func(cmdLine string) ResolvedGitTarget {
			t.Helper()
			parsed := ParseCommandWithContext(cmdLine, ParseContext{BaseDir: repo, HostDialect: DialectPOSIX})
			if parsed.Status != ParseOKGated || len(parsed.Targets) != 1 || parsed.Targets[0].action != "push" {
				t.Fatalf("expected ParseOKGated push for %q, got %+v", cmdLine, parsed)
			}
			tgt := parsed.Targets[0]
			return ResolveGitTarget(GitTargetOptions{WorkDir: tgt.workDir}, DeliveryPush, tgt.pushSpec, tgt.targetRefs, tgt.branchHint, tgt.branchHintCreated, tgt.branchHintDetached)
		}
		return fx
	}

	t.Run("a_b_exact_wildcard_and_unqualified_config", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		repo, bareRemote := fx.repo, fx.bareRemote
		mainSHA, featSHA := fx.mainSHA, fx.featSHA
		sameRefTok, toMainTok, toRelBranchTok, toRelPrefixTok, toRelWildTok := fx.sameRefTok, fx.toMainTok, fx.toRelBranchTok, fx.toRelPrefixTok, fx.toRelWildTok
		runPreToolOvr, runRealGitPush, resolvePush := fx.runPreToolOvr, fx.runRealGitPush, fx.resolvePush

		// (a) Exact & wildcard fully-qualified remote.origin.push parity via REAL installed .git/hooks/pre-push hook.
		runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/feat:refs/heads/main")
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", sameRefTok)); dec != "deny" {
			t.Fatalf("(a) exact remote.origin.push with sameRefTok MUST DENY in PreToolUse")
		}
		if out, err := runRealGitPush(sameRefTok, "origin", "feat"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("(a) exact remote.origin.push with sameRefTok MUST DENY in installed pre-push hook, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main"); got != mainSHA {
			t.Fatalf("(a) bare refs/heads/main mutated on denied push: %s != %s", got, mainSHA)
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toMainTok)); dec != "allow" {
			t.Fatalf("(a) exact remote.origin.push with toMainTok expected allow in PreToolUse, got %s (%s)", dec, reason)
		}
		if out, err := runRealGitPush(toMainTok, "-f", "origin", "feat"); err != nil {
			t.Fatalf("(a) exact remote.origin.push with toMainTok expected real push allow via installed hook, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main"); got != featSHA {
			t.Fatalf("(a) bare refs/heads/main = %s, want featSHA %s", got, featSHA)
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/main", mainSHA)

		runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/*:refs/heads/release/*")
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", sameRefTok)); dec != "deny" {
			t.Fatalf("(a) wildcard remote.origin.push with sameRefTok MUST DENY in PreToolUse")
		}
		if out, err := runRealGitPush(sameRefTok, "origin", "feat"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("(a) wildcard remote.origin.push with sameRefTok MUST DENY in installed pre-push hook, err=%v out=%q", err, out)
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toRelWildTok)); dec != "allow" {
			t.Fatalf("(a) wildcard remote.origin.push with toRelWildTok expected allow in PreToolUse, got %s (%s)", dec, reason)
		}
		if out, err := runRealGitPush(toRelWildTok, "origin", "feat"); err != nil {
			t.Fatalf("(a) wildcard remote.origin.push with toRelWildTok expected real push allow via installed hook, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/release/feat"); got != featSHA {
			t.Fatalf("(a) bare refs/heads/release/feat = %s, want featSHA %s", got, featSHA)
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/release/feat")

		// (b) Unqualified remote.origin.push destination where bare remote uniquely has refs/tags/<short>:
		// real Git targets refs/tags/<short> (installed pre-push sees refs/tags/<short> and denies refs/heads/<short> override)
		// AND PreToolUse MUST fail closed (deny) — zero parity gap!
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel-feat", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/feat", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/heads/rel", mainSHA)
		for _, tc := range []struct {
			name    string
			cfg     string
			cmdLine string
			tok     string
			pushArg []string
		}{
			{"exact_unqual_rel", "refs/heads/feat:rel", "git push origin feat", toRelBranchTok, []string{"-f", "origin", "feat"}},
			{"exact_unqual_implicit", "refs/heads/feat:rel", "git push origin", toRelBranchTok, []string{"-f", "origin"}},
			{"exact_heads_rel", "refs/heads/feat:heads/rel", "git push origin feat", toRelBranchTok, []string{"-f", "origin", "feat"}},
			{"wild_unqual_prefix", "refs/heads/*:rel-*", "git push origin feat", toRelPrefixTok, []string{"-f", "origin", "feat"}},
			{"wild_unqual_star", "refs/heads/*:*", "git push origin feat", sameRefTok, []string{"-f", "origin", "feat"}},
		} {
			runGitTestCmd(t, repo, nil, "config", "remote.origin.push", tc.cfg)
			if res := resolvePush(tc.cmdLine); res.ResolutionErr == "" {
				t.Fatalf("(b:%s) ResolveGitTarget(%q) with remote.origin.push=%q MUST fail closed, got %+v", tc.name, tc.cmdLine, tc.cfg, res)
			}
			if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", tc.tok, tc.cmdLine)); dec != "deny" {
				t.Fatalf("(b:%s) PreTool(%q) with remote.origin.push=%q MUST DENY (fail closed), got %s", tc.name, tc.cmdLine, tc.cfg, dec)
			}
			if out, err := runRealGitPush(tc.tok, tc.pushArg...); err == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("(b:%s) real git push (%v) with installed pre-push hook MUST DENY branch override against remote tag, err=%v out=%q", tc.name, tc.pushArg, err, out)
			}
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel-feat")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/feat")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/heads/rel")
		runGitTestCmd(t, repo, nil, "config", "--unset-all", "remote.origin.push")
	})

	// (c1) push.default=upstream and push.default=tracking with unset or unmatched remote.origin.push
	for _, pd := range []string{"upstream", "tracking"} {
		pd := pd
		t.Run("c1_fallback_"+pd, func(t *testing.T) {
			t.Parallel()
			fx := newFixture(t)
			repo, bareRemote := fx.repo, fx.bareRemote
			mainSHA, featSHA := fx.mainSHA, fx.featSHA
			sameRefTok, toMainTok := fx.sameRefTok, fx.toMainTok
			runPreToolOvr, runRealGitPush, resolvePush := fx.runPreToolOvr, fx.runRealGitPush, fx.resolvePush

			runGitTestCmd(t, repo, nil, "remote", "add", "upstream", bareRemote)
			runGitTestCmd(t, repo, nil, "config", "branch.feat.remote", "origin")
			runGitTestCmd(t, repo, nil, "config", "branch.feat.merge", "refs/heads/main")
			runGitTestCmd(t, repo, nil, "config", "push.default", pd)
			for _, cfg := range []string{"", "refs/heads/other:refs/heads/target"} {
				if cfg == "" {
					_, _ = exec.Command("git", "-C", repo, "config", "--unset-all", "remote.origin.push").CombinedOutput()
				} else {
					runGitTestCmd(t, repo, nil, "config", "remote.origin.push", cfg)
				}
				for _, branchRemote := range []string{"origin", "upstream"} {
					runGitTestCmd(t, repo, nil, "config", "branch.feat.remote", branchRemote)
					for _, cmd := range []string{"git push origin feat", "git push origin refs/heads/feat"} {
						res := resolvePush(cmd)
						if res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 || res.TargetRefSpecs[0].RemoteRef != "refs/heads/main" {
							t.Fatalf("(c1 pd=%s cfg=%q br=%s) ResolveGitTarget(%q) want feat->main, got %+v", pd, cfg, branchRemote, cmd, res)
						}
						if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", sameRefTok, cmd)); dec != "deny" {
							t.Fatalf("(c1 pd=%s cfg=%q br=%s) PreTool(%q) with sameRefTok MUST DENY", pd, cfg, branchRemote, cmd)
						}
						if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", toMainTok, cmd)); dec != "allow" {
							t.Fatalf("(c1 pd=%s cfg=%q br=%s) PreTool(%q) with toMainTok expected allow, got %s (%s)", pd, cfg, branchRemote, cmd, dec, reason)
						}
					}
					if out, err := runRealGitPush(sameRefTok, "origin", "feat"); err == nil || !strings.Contains(out, "CrossVerify") {
						t.Fatalf("(c1 pd=%s cfg=%q br=%s) real git push origin feat with sameRefTok MUST DENY in pre-push, err=%v out=%q", pd, cfg, branchRemote, err, out)
					}
					if out, err := runRealGitPush(toMainTok, "-f", "origin", "feat"); err != nil {
						t.Fatalf("(c1 pd=%s cfg=%q br=%s) real git push origin feat with toMainTok expected allow in pre-push, err=%v out=%q", pd, cfg, branchRemote, err, out)
					}
					if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main"); got != featSHA {
						t.Fatalf("(c1) bare refs/heads/main = %s, want featSHA %s", got, featSHA)
					}
					runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/main", mainSHA)
				}
				// HEAD and +feat do NOT use upstream fallback -> push to refs/heads/feat!
				runGitTestCmd(t, repo, nil, "config", "branch.feat.remote", "origin")
				for _, cmd := range []string{"git push origin HEAD", "git push origin +feat"} {
					res := resolvePush(cmd)
					if res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 || res.TargetRefSpecs[0].RemoteRef != "refs/heads/feat" {
						t.Fatalf("(c1 HEAD/+feat pd=%s cfg=%q) ResolveGitTarget(%q) want feat->feat, got %+v", pd, cfg, cmd, res)
					}
					if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", toMainTok, cmd)); dec != "deny" {
						t.Fatalf("(c1 HEAD/+feat pd=%s cfg=%q) PreTool(%q) with toMainTok MUST DENY", pd, cfg, cmd)
					}
					if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", sameRefTok, cmd)); dec != "allow" {
						t.Fatalf("(c1 HEAD/+feat pd=%s cfg=%q) PreTool(%q) with sameRefTok expected allow, got %s (%s)", pd, cfg, cmd, dec, reason)
					}
				}
				if out, err := runRealGitPush(toMainTok, "origin", "HEAD"); err == nil || !strings.Contains(out, "CrossVerify") {
					t.Fatalf("(c1 pd=%s cfg=%q) real git push origin HEAD with toMainTok MUST DENY in pre-push, err=%v out=%q", pd, cfg, err, out)
				}
				if out, err := runRealGitPush(sameRefTok, "origin", "HEAD"); err != nil {
					t.Fatalf("(c1 pd=%s cfg=%q) real git push origin HEAD with sameRefTok expected allow in pre-push, err=%v out=%q", pd, cfg, err, out)
				}
				runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/feat")
			}
		})
	}

	t.Run("c2_c3_c4_override_shorttag_push_defaults", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		repo, bareRemote := fx.repo, fx.bareRemote
		mainSHA := fx.mainSHA
		sameRefTok, toMainTok, toReleaseTok, toShorttagBranchTok := fx.sameRefTok, fx.toMainTok, fx.toReleaseTok, fx.toShorttagBranchTok
		runPreToolOvr, runRealGitPush, resolvePush := fx.runPreToolOvr, fx.runRealGitPush, fx.resolvePush

		runGitTestCmd(t, repo, nil, "remote", "add", "upstream", bareRemote)
		runGitTestCmd(t, repo, nil, "config", "branch.feat.remote", "origin")
		runGitTestCmd(t, repo, nil, "config", "branch.feat.merge", "refs/heads/main")

		// (c2) Matching remote.origin.push overrides upstream fallback even when push.default=upstream.
		runGitTestCmd(t, repo, nil, "config", "push.default", "upstream")
		runGitTestCmd(t, repo, nil, "config", "remote.origin.push", "refs/heads/feat:refs/heads/release")
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toMainTok)); dec != "deny" {
			t.Fatalf("(c2) matched remote.origin.push must beat branch.feat.merge in PreToolUse")
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toReleaseTok)); dec != "allow" {
			t.Fatalf("(c2) matched remote.origin.push with toReleaseTok expected allow, got %s (%s)", dec, reason)
		}
		if out, err := runRealGitPush(toReleaseTok, "origin", "feat"); err != nil {
			t.Fatalf("(c2) real git push with matched remote.origin.push expected allow in pre-push, err=%v out=%q", err, out)
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/release")
		_, _ = exec.Command("git", "-C", repo, "config", "--unset-all", "remote.origin.push").CombinedOutput()

		// (c3) Unqualified branch.feat.merge with remote tag under push.default=upstream MUST fail closed!
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/shorttag", mainSHA)
		runGitTestCmd(t, repo, nil, "config", "branch.feat.merge", "shorttag")
		if res := resolvePush("git push origin feat"); res.ResolutionErr == "" {
			t.Fatalf("(c3) unqualified branch.feat.merge=shorttag MUST fail closed, got %+v", res)
		}
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toShorttagBranchTok)); dec != "deny" {
			t.Fatalf("(c3) PreTool with unqualified branch.feat.merge=shorttag MUST DENY")
		}
		if out, err := runRealGitPush(toShorttagBranchTok, "-f", "origin", "feat"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("(c3) real git push with unqualified branch.feat.merge=shorttag MUST DENY in pre-push, err=%v out=%q", err, out)
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/shorttag")
		runGitTestCmd(t, repo, nil, "config", "branch.feat.merge", "refs/heads/main")

		// (c4) push.default=simple/current/matching/nothing with destination-less `git push origin feat` pushes same-ref feat->feat!
		for _, pd := range []string{"simple", "current", "matching", "nothing"} {
			runGitTestCmd(t, repo, nil, "config", "push.default", pd)
			res := resolvePush("git push origin feat")
			if res.ResolutionErr != "" || len(res.TargetRefSpecs) != 1 || res.TargetRefSpecs[0].RemoteRef != "refs/heads/feat" {
				t.Fatalf("(c4 pd=%s) ResolveGitTarget(git push origin feat) want feat->feat, got %+v", pd, res)
			}
			if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", toMainTok)); dec != "deny" {
				t.Fatalf("(c4 pd=%s) PreTool(git push origin feat) with toMainTok MUST DENY", pd)
			}
			if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat", sameRefTok)); dec != "allow" {
				t.Fatalf("(c4 pd=%s) PreTool(git push origin feat) with sameRefTok expected allow, got %s (%s)", pd, dec, reason)
			}
			if out, err := runRealGitPush(toMainTok, "origin", "feat"); err == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("(c4 pd=%s) real git push origin feat with toMainTok MUST DENY in pre-push, err=%v out=%q", pd, err, out)
			}
			if out, err := runRealGitPush(sameRefTok, "origin", "feat"); err != nil {
				t.Fatalf("(c4 pd=%s) real git push origin feat with sameRefTok expected allow in pre-push, err=%v out=%q", pd, err, out)
			}
			runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/feat")
		}
	})

	t.Run("d_explicit_refspec_parity", func(t *testing.T) {
		t.Parallel()
		fx := newFixture(t)
		bareRemote := fx.bareRemote
		store, now, fp, normRepo, normGD := fx.store, fx.now, fx.fp, fx.normRepo, fx.normGD
		mainSHA, mainTree, featSHA, featTree := fx.mainSHA, fx.mainTree, fx.featSHA, fx.featTree
		sameRefTok, toMainTok, toRelBranchTok, toRelPrefixTok, toRelWildTok := fx.sameRefTok, fx.toMainTok, fx.toRelBranchTok, fx.toRelPrefixTok, fx.toRelWildTok
		makePushOvr, runPreToolOvr, runRealGitPush, resolvePush := fx.makePushOvr, fx.runPreToolOvr, fx.runRealGitPush, fx.resolvePush

		// (d) Explicit command-line refspec parity (`<src>:<dst>`) via REAL installed .git/hooks/pre-push hook.
		toRelWildAllTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath:       normRepo,
			GitDir:              normGD,
			Action:              "push",
			Reason:              "f008 wildcard release/*",
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
				{Ref: "refs/heads/feat", RemoteRef: "refs/heads/release/feat", CommitSHA: featSHA, TreeSHA: featTree},
				{Ref: "refs/heads/main", RemoteRef: "refs/heads/release/main", CommitSHA: mainSHA, TreeSHA: mainTree},
			},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride(toRelWildAllTok): %v", err)
		}
		toRelPrefixAllTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath:       normRepo,
			GitDir:              normGD,
			Action:              "push",
			Reason:              "f008 short wildcard rel-*",
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
				{Ref: "refs/heads/feat", RemoteRef: "refs/heads/rel-feat", CommitSHA: featSHA, TreeSHA: featTree},
				{Ref: "refs/heads/main", RemoteRef: "refs/heads/rel-main", CommitSHA: mainSHA, TreeSHA: mainTree},
			},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride(toRelPrefixAllTok): %v", err)
		}
		toHEADBranchTok := makePushOvr("refs/heads/HEAD")
		toRelTagTok := makePushOvr("refs/tags/rel")
		toHeadsRelTagTok := makePushOvr("refs/tags/heads/rel")
		toHEADTagTok := makePushOvr("refs/tags/HEAD")
		toRelPrefixTagAllTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath:       normRepo,
			GitDir:              normGD,
			Action:              "push",
			Reason:              "f008 remote tag wildcard rel-*",
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
				{Ref: "refs/heads/feat", RemoteRef: "refs/tags/rel-feat", CommitSHA: featSHA, TreeSHA: featTree},
				{Ref: "refs/heads/main", RemoteRef: "refs/tags/rel-main", CommitSHA: mainSHA, TreeSHA: mainTree},
			},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride(toRelPrefixTagAllTok): %v", err)
		}

		// (d1) Canonical explicit refspecs (`feat:refs/heads/main`, `refs/heads/*:refs/heads/release/*`):
		// mismatched override denies in BOTH PreToolUse and installed pre-push; matching override allows in BOTH!
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/main", sameRefTok)); dec != "deny" {
			t.Fatalf("(d1) explicit feat:refs/heads/main with sameRefTok MUST DENY in PreToolUse")
		}
		if out, err := runRealGitPush(sameRefTok, "-f", "origin", "feat:refs/heads/main"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("(d1) explicit feat:refs/heads/main with sameRefTok MUST DENY in installed pre-push, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main"); got != mainSHA {
			t.Fatalf("(d1) bare refs/heads/main mutated on denied push: %s != %s", got, mainSHA)
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/main", toMainTok)); dec != "allow" {
			t.Fatalf("(d1) explicit feat:refs/heads/main with toMainTok expected allow in PreToolUse, got %s (%s)", dec, reason)
		}
		if out, err := runRealGitPush(toMainTok, "-f", "origin", "feat:refs/heads/main"); err != nil {
			t.Fatalf("(d1) explicit feat:refs/heads/main with toMainTok expected allow via installed pre-push, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/main"); got != featSHA {
			t.Fatalf("(d1) bare refs/heads/main = %s, want featSHA %s", got, featSHA)
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/heads/main", mainSHA)

		if dec, _ := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin "refs/heads/*:refs/heads/release/*"`, toRelWildTok)); dec != "deny" {
			t.Fatalf("(d1) explicit wildcard with feat-only override MUST DENY in PreToolUse")
		}
		if out, err := runRealGitPush(toRelWildTok, "origin", "refs/heads/*:refs/heads/release/*"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("(d1) explicit wildcard with feat-only override MUST DENY in installed pre-push, err=%v out=%q", err, out)
		}
		if dec, reason := runPreToolOvr(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin "refs/heads/*:refs/heads/release/*"`, toRelWildAllTok)); dec != "allow" {
			t.Fatalf("(d1) explicit wildcard with toRelWildAllTok expected allow in PreToolUse, got %s (%s)", dec, reason)
		}
		if out, err := runRealGitPush(toRelWildAllTok, "origin", "refs/heads/*:refs/heads/release/*"); err != nil {
			t.Fatalf("(d1) explicit wildcard with toRelWildAllTok expected allow via installed pre-push, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/release/feat"); got != featSHA {
			t.Fatalf("(d1) bare refs/heads/release/feat = %s, want featSHA %s", got, featSHA)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/release/main"); got != mainSHA {
			t.Fatalf("(d1) bare refs/heads/release/main = %s, want mainSHA %s", got, mainSHA)
		}
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/release/feat")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/release/main")

		// (d2) Short/unqualified explicit command-line refspecs when bare remote uniquely has refs/tags/...:
		// real Git selects refs/tags/... (installed pre-push denies refs/heads/... branch override) AND
		// PreToolUse MUST fail closed (deny) — closing F-008!
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/heads/rel", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel-feat", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/rel-main", mainSHA)
		runGitTestCmd(t, bareRemote, nil, "update-ref", "refs/tags/HEAD", mainSHA)
		for _, tc := range []struct {
			name            string
			cmdLine         string
			branchTok       string
			tagTok          string
			pushArg         []string
			wantTag         string
			expectTagPushOK bool
		}{
			{"cli_short_rel", `git push -f origin feat:rel`, toRelBranchTok, toRelTagTok, []string{"-f", "origin", "feat:rel"}, "refs/tags/rel", true},
			{"cli_short_heads_rel", `git push -f origin feat:heads/rel`, toRelBranchTok, toHeadsRelTagTok, []string{"-f", "origin", "feat:heads/rel"}, "refs/tags/heads/rel", true},
			{"cli_wild_rel_prefix", `git push -f origin "refs/heads/*:rel-*"`, toRelPrefixAllTok, toRelPrefixTagAllTok, []string{"-f", "origin", "refs/heads/*:rel-*"}, "refs/tags/rel-feat", false},
			{"cli_short_HEAD_tag", `git push -f origin feat:HEAD`, toHEADBranchTok, toHEADTagTok, []string{"-f", "origin", "feat:HEAD"}, "refs/tags/HEAD", true},
		} {
			if res := resolvePush(tc.cmdLine); res.ResolutionErr == "" {
				t.Fatalf("(d2:%s) ResolveGitTarget(%q) MUST fail closed, got %+v", tc.name, tc.cmdLine, res)
			}
			if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", tc.branchTok, tc.cmdLine)); dec != "deny" {
				t.Fatalf("(d2:%s) PreTool(%q) MUST DENY (fail closed) with branch override, got %s", tc.name, tc.cmdLine, dec)
			}
			if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s %s", tc.tagTok, tc.cmdLine)); dec != "deny" {
				t.Fatalf("(d2:%s) PreTool(%q) MUST DENY (fail closed) with tag override, got %s", tc.name, tc.cmdLine, dec)
			}
			if out, err := runRealGitPush(tc.branchTok, tc.pushArg...); err == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("(d2:%s) real git push (%v) with installed pre-push hook MUST DENY branch override against remote tag %s, err=%v out=%q", tc.name, tc.pushArg, tc.wantTag, err, out)
			}
			if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", tc.wantTag); got != mainSHA {
				t.Fatalf("(d2:%s) bare %s mutated on denied push: %s != %s", tc.name, tc.wantTag, got, mainSHA)
			}
			if tc.expectTagPushOK {
				// Prove real Git actually sends tc.wantTag (refs/tags/...) to the installed pre-push hook!
				if out, err := runRealGitPush(tc.tagTok, tc.pushArg...); err != nil {
					t.Fatalf("(d2:%s) real git push (%v) with tag override (%s) expected pre-push proof, err=%v out=%q", tc.name, tc.pushArg, tc.wantTag, err, out)
				}
				if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", tc.wantTag); got != featSHA {
					t.Fatalf("(d2:%s) bare %s = %s, want featSHA %s", tc.name, tc.wantTag, got, featSHA)
				}
				runGitTestCmd(t, bareRemote, nil, "update-ref", tc.wantTag, mainSHA)
			} else {
				// For unqualified wildcard destinations like `refs/heads/*:rel-*`, real Git passes non-canonical `rel-feat`
				// to pre-push, so installed pre-push fails closed even with a tag override.
				if out, err := runRealGitPush(tc.tagTok, tc.pushArg...); err == nil || !strings.Contains(out, "CrossVerify") {
					t.Fatalf("(d2:%s) real git push (%v) with non-canonical wildcard dest expected pre-push denial, err=%v out=%q", tc.name, tc.pushArg, err, out)
				}
			}
		}
		_ = toRelPrefixTok

		// Even with refs/tags/rel and refs/tags/heads/rel on remote, canonical feat:refs/heads/rel is unambiguous
		// and succeeds with toRelBranchTok across BOTH PreToolUse and installed pre-push!
		if dec, reason := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/rel", toRelBranchTok)); dec != "allow" {
			t.Fatalf("(d2) canonical feat:refs/heads/rel with toRelBranchTok expected allow in PreToolUse, got %s (%s)", dec, reason)
		}
		if out, err := runRealGitPush(toRelBranchTok, "-f", "origin", "feat:refs/heads/rel"); err != nil {
			t.Fatalf("(d2) canonical feat:refs/heads/rel with toRelBranchTok expected allow via installed pre-push, err=%v out=%q", err, out)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/heads/rel"); got != featSHA {
			t.Fatalf("(d2) bare refs/heads/rel = %s, want featSHA %s", got, featSHA)
		}
		if got := runGitTestCmd(t, bareRemote, nil, "rev-parse", "refs/tags/rel"); got != mainSHA {
			t.Fatalf("(d2) bare refs/tags/rel mutated unexpectedly: %s != %s", got, mainSHA)
		}

		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/heads/rel")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/heads/rel")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel-feat")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/rel-main")
		runGitTestCmd(t, bareRemote, nil, "update-ref", "-d", "refs/tags/HEAD")

		// Even without refs/tags/HEAD, `git push origin feat:HEAD` depends on remote symbolic HEAD and MUST fail closed in PreToolUse!
		if res := resolvePush(`git push origin feat:HEAD`); res.ResolutionErr == "" {
			t.Fatalf("(d2) ResolveGitTarget(feat:HEAD) without remote tag MUST still fail closed, got %+v", res)
		}
		if dec, _ := runPreToolOvr(fmt.Sprintf("CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:HEAD", toMainTok)); dec != "deny" {
			t.Fatalf("(d2) PreTool(feat:HEAD) with toMainTok MUST DENY, got %s", dec)
		}
	})
}

// Batch 3 F-001: Prospective `git commit -a` / `-am` / `--all` parsing & snapshot validation.
func TestHookCommitAutoStageAllParsingAndSnapshot(t *testing.T) {
	t.Parallel()
	// 1. Parsing + flag edge cases via PreToolUse against a reviewed unstaged tracked edit.
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC()
	appPath := filepath.Join(repo, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc AutoStageV1() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_f001_parse", repo, now)

	// Valid auto-stage invocations MUST ALLOW.
	for _, allowCmd := range []string{
		`git commit -am "msg"`,
		`git commit --all -m "msg"`,
		`git commit -sa -m "msg"`,
		`git commit -avm "msg"`,
		`git commit -S -a -m "msg"`,
		`git commit --no-all --all -m "msg"`,
	} {
		if dec, reason, raw := runPreToolJSON(t, sessDir, repo, allowCmd); dec != "allow" {
			t.Fatalf("expected %q on reviewed unstaged edit to ALLOW, got %s (%s)", allowCmd, raw, reason)
		}
	}

	// Non-auto-stage or value-swallowed `-a` or `--no-all` or partial commits MUST DENY.
	for _, denyCmd := range []string{
		`git commit -m "msg"`,
		`git commit -m -a`,
		`git commit --message -a`,
		`git commit -ma`,
		`git commit -Sabc -m "msg"`,
		`git commit -uall -m "msg"`,
		`git commit --no-all -m "msg"`,
		`git commit --all --no-all -m "msg"`,
		`git commit -am "msg" app.go`,
		`git commit -a -- app.go`,
		`git commit -- -a`,
	} {
		if dec, _, raw := runPreToolJSON(t, sessDir, repo, denyCmd); dec != "deny" {
			t.Fatalf("expected %q on unstaged edit to DENY, got %s", denyCmd, raw)
		}
	}

	// When staged, `git commit -am "msg" app.go` MUST still deny specifically as DenialPartialCommit.
	runGitTestCmd(t, repo, nil, "add", "app.go")
	auth := NewAuthorizer(sessDir)
	parsedPartial := ParseCommand(`git commit -am "msg" app.go`, repo)
	if parsedPartial.Status != ParseOKGated || len(parsedPartial.Targets) != 1 || !parsedPartial.Targets[0].partialPathspecs {
		t.Fatalf("expected partialPathspecs=true for `git commit -am \"msg\" app.go`, got %+v", parsedPartial)
	}
	if dec := auth.AuthorizeDelivery(DeliveryRequest{
		Action: DeliveryCommit, WorkDir: repo, PartialCommit: true, Now: now,
	}); dec.Allowed || dec.Code != DenialPartialCommit {
		t.Fatalf("partial commit with staged edit expected DenialPartialCommit, got %+v", dec)
	}
	runGitTestCmd(t, repo, nil, "reset", "HEAD", "app.go")
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go")

	// 2. Snapshot porcelain state coverage for auto-stage.
	// (a) Unreviewed edit after PASS -> DENY; reviewed unstaged deletion -> ALLOW; unreviewed deletion -> DENY.
	if err := os.WriteFile(appPath, []byte("package app\nfunc AutoStageMutated() {}\n"), 0o600); err != nil {
		t.Fatalf("mutate app.go: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "mutated"`); dec != "deny" {
		t.Fatalf("post-PASS mutated unstaged edit MUST DENY, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go")

	// Add a second tracked file extra.go for deletion + MM + MD + AD tests.
	extraPath := filepath.Join(repo, "extra.go")
	if err := os.WriteFile(extraPath, []byte("package app\nfunc Extra() {}\n"), 0o600); err != nil {
		t.Fatalf("write extra.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "extra.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "add extra")

	// (b) Reviewed unstaged deletion (" D") -> ALLOW; unreviewed deletion -> DENY.
	_ = os.Remove(extraPath)
	saveV2PassSessionForRepo(t, store, "aud_f001_del", repo, now)
	if dec, reason, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "del reviewed"`); dec != "allow" {
		t.Fatalf("reviewed unstaged deletion with -am expected ALLOW, got %s (%s)", raw, reason)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "del without -a"`); dec != "deny" {
		t.Fatalf("reviewed unstaged deletion without -a MUST DENY, got %s", raw)
	}
	// Delete app.go without review -> MUST DENY.
	_ = os.Remove(appPath)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "del unreviewed"`); dec != "deny" {
		t.Fatalf("unreviewed unstaged deletion with -am MUST DENY, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go", "extra.go")

	// (c) "MM" matching worktree (staged v1, worktree v2 reviewed at PASS) -> -am ALLOWS, non--a DENIES.
	if err := os.WriteFile(appPath, []byte("package app\nfunc MMV1() {}\n"), 0o600); err != nil {
		t.Fatalf("write MMV1: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc MMV2() {}\n"), 0o600); err != nil {
		t.Fatalf("write MMV2: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_f001_mm", repo, now)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -m "mm no -a"`); dec != "deny" {
		t.Fatalf("MM without -a MUST DENY, got %s", raw)
	}
	if dec, reason, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "mm with -a"`); dec != "allow" {
		t.Fatalf("MM matching worktree with -am expected ALLOW, got %s (%s)", raw, reason)
	}
	// Mutating worktree after PASS on MM -> DENY.
	if err := os.WriteFile(appPath, []byte("package app\nfunc MMV3Unreviewed() {}\n"), 0o600); err != nil {
		t.Fatalf("write MMV3: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "mm mutated"`); dec != "deny" {
		t.Fatalf("MM mutated worktree with -am MUST DENY, got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "reset", "HEAD", "app.go")
	runGitTestCmd(t, repo, nil, "checkout", "--", "app.go")

	// (d) "MD" (staged tracked file subsequently deleted in worktree) reviewed -> ALLOW; "AD" (staged new file deleted in worktree) -> DENY!
	if err := os.WriteFile(extraPath, []byte("package app\nfunc ExtraMD() {}\n"), 0o600); err != nil {
		t.Fatalf("write extra.go MD: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "extra.go")
	_ = os.Remove(extraPath)
	saveV2PassSessionForRepo(t, store, "aud_f001_md", repo, now)
	if dec, reason, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "md reviewed"`); dec != "allow" {
		t.Fatalf("reviewed MD with -am expected ALLOW, got %s (%s)", raw, reason)
	}
	// Now stage a brand-new untracked file and delete it ("AD") -> MUST DENY even if captured in PASS!
	brandNew := filepath.Join(repo, "brand_new_ad.go")
	if err := os.WriteFile(brandNew, []byte("package app\nfunc BrandNew() {}\n"), 0o600); err != nil {
		t.Fatalf("write brand_new_ad.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "brand_new_ad.go")
	_ = os.Remove(brandNew)
	saveV2PassSessionForRepo(t, store, "aud_f001_ad", repo, now)
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "ad fail closed"`); dec != "deny" {
		t.Fatalf("AD with -am MUST DENY (fail closed), got %s", raw)
	}
	runGitTestCmd(t, repo, nil, "reset", "HEAD", "brand_new_ad.go")
	runGitTestCmd(t, repo, nil, "reset", "HEAD", "extra.go")
	runGitTestCmd(t, repo, nil, "checkout", "--", "extra.go")

	// (e) Reviewed untracked file ("??") -> -am MUST DENY!
	untrackedPath := filepath.Join(repo, "untracked.go")
	if err := os.WriteFile(untrackedPath, []byte("package app\nfunc UntrackedF001() {}\n"), 0o600); err != nil {
		t.Fatalf("write untracked.go: %v", err)
	}
	saveV2PassSessionForRepo(t, store, "aud_f001_untracked", repo, now)
	if dec, reason, raw := runPreToolJSON(t, sessDir, repo, `git commit -am "untracked"`); dec != "deny" || !strings.Contains(reason, "unstaged") {
		t.Fatalf("reviewed untracked file with -am MUST DENY citing unstaged, got %s (%s)", raw, reason)
	}
	_ = os.Remove(untrackedPath)

	// (f) Non-LFS clean filter on unstaged " M" file -> MUST DENY fail closed and NEVER execute filter!
	filterRepo := initTestRepo(t)
	filterSessDir := t.TempDir()
	filterStore, _ := session.NewStore(filterSessDir)
	sentinel := filepath.Join(t.TempDir(), "clean_pwned.txt")
	runGitTestCmd(t, filterRepo, nil, "config", "filter.evil.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(sentinel)+`"; cat'`)
	if err := os.WriteFile(filepath.Join(filterRepo, ".gitattributes"), []byte("*.txt filter=evil\n"), 0o600); err != nil {
		t.Fatalf("write .gitattributes: %v", err)
	}
	if err := os.WriteFile(filepath.Join(filterRepo, "note.txt"), []byte("v1\n"), 0o600); err != nil {
		t.Fatalf("write note.txt: %v", err)
	}
	runGitTestCmd(t, filterRepo, nil, "-c", "filter.evil.clean=", "add", ".gitattributes", "note.txt")
	runGitTestCmd(t, filterRepo, nil, "-c", "filter.evil.clean=", "commit", "-m", "add filtered file")
	if err := os.WriteFile(filepath.Join(filterRepo, "note.txt"), []byte("v2 unstaged\n"), 0o600); err != nil {
		t.Fatalf("modify note.txt: %v", err)
	}
	saveV2PassSessionForRepo(t, filterStore, "aud_f001_clean", filterRepo, now)
	if dec, reason, raw := runPreToolJSON(t, filterSessDir, filterRepo, `git commit -am "clean filter unstaged"`); dec != "deny" {
		t.Fatalf("non-LFS clean filter on unstaged edit with -am MUST DENY, got %s (%s)", raw, reason)
	}
	if _, serr := os.Stat(sentinel); serr == nil {
		t.Fatalf("untrusted clean filter executed during PreToolUse check!")
	}

	// (g) Unstaged LFS modification where index pointer does not match worktree -> MUST DENY and NEVER execute filter.lfs.clean!
	lfsRepo := initTestRepo(t)
	lfsSessDir := t.TempDir()
	lfsStore, _ := session.NewStore(lfsSessDir)
	lfsSentinel := filepath.Join(t.TempDir(), "lfs_pwned.txt")
	runGitTestCmd(t, lfsRepo, nil, "config", "filter.lfs.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(lfsSentinel)+`"; cat'`)
	if err := os.WriteFile(filepath.Join(lfsRepo, ".gitattributes"), []byte("*.bin filter=lfs diff=lfs merge=lfs -text\n"), 0o600); err != nil {
		t.Fatalf("write lfs .gitattributes: %v", err)
	}
	v1Bytes := []byte("LFS_V1_BYTES")
	v1Sum := sha256.Sum256(v1Bytes)
	ptr1 := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", hex.EncodeToString(v1Sum[:]), len(v1Bytes))
	ptrCmd := exec.Command("git", "-C", lfsRepo, "hash-object", "-w", "--stdin")
	ptrCmd.Stdin = strings.NewReader(ptr1)
	ptrOut, perr := ptrCmd.CombinedOutput()
	if perr != nil {
		t.Fatalf("hash-object ptr1: %v\n%s", perr, string(ptrOut))
	}
	runGitTestCmd(t, lfsRepo, nil, "add", ".gitattributes")
	runGitTestCmd(t, lfsRepo, nil, "update-index", "--add", "--cacheinfo", "100644,"+strings.TrimSpace(string(ptrOut))+",weights.bin")
	runGitTestCmd(t, lfsRepo, nil, "-c", "filter.lfs.clean=", "commit", "-m", "commit lfs v1")
	if err := os.WriteFile(filepath.Join(lfsRepo, "weights.bin"), []byte("LFS_V2_UNSTAGED_BYTES"), 0o600); err != nil {
		t.Fatalf("write weights.bin v2: %v", err)
	}
	saveV2PassSessionForRepo(t, lfsStore, "aud_f001_lfs_unstaged", lfsRepo, now)
	if dec, reason, raw := runPreToolJSON(t, lfsSessDir, lfsRepo, `git commit -am "lfs unstaged"`); dec != "deny" {
		t.Fatalf("unstaged LFS change without staged pointer MUST DENY under -am, got %s (%s)", raw, reason)
	}
	if _, serr := os.Stat(lfsSentinel); serr == nil {
		t.Fatalf("filter.lfs.clean executed during PreToolUse check!")
	}

	// (h) Submodule/gitlink (160000) unstaged bump: reviewed -> ALLOW with -am, unreviewed -> DENY.
	superRepo := initTestRepo(t)
	superSessDir := t.TempDir()
	superStore, _ := session.NewStore(superSessDir)
	subDir := filepath.Join(superRepo, "submod")
	if err := os.MkdirAll(subDir, 0o755); err != nil {
		t.Fatalf("mkdir submod: %v", err)
	}
	runGitTestCmd(t, subDir, nil, "init", "-b", "main")
	runGitTestCmd(t, subDir, nil, "config", "user.name", "test")
	runGitTestCmd(t, subDir, nil, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(subDir, "s.txt"), []byte("sub1\n"), 0o600); err != nil {
		t.Fatalf("write s.txt: %v", err)
	}
	runGitTestCmd(t, subDir, nil, "add", "s.txt")
	runGitTestCmd(t, subDir, nil, "commit", "-m", "sub c1")
	subC1 := runGitTestCmd(t, subDir, nil, "rev-parse", "HEAD")
	runGitTestCmd(t, superRepo, nil, "update-index", "--add", "--cacheinfo", "160000,"+subC1+",submod")
	runGitTestCmd(t, superRepo, nil, "commit", "-m", "add submod")
	if err := os.WriteFile(filepath.Join(subDir, "s.txt"), []byte("sub2\n"), 0o600); err != nil {
		t.Fatalf("write s.txt v2: %v", err)
	}
	runGitTestCmd(t, subDir, nil, "add", "s.txt")
	runGitTestCmd(t, subDir, nil, "commit", "-m", "sub c2")
	saveV2PassSessionForRepo(t, superStore, "aud_f001_submod", superRepo, now)
	if dec, reason, raw := runPreToolJSON(t, superSessDir, superRepo, `git commit -am "submod bump"`); dec != "allow" {
		t.Fatalf("reviewed submodule bump with -am expected ALLOW, got %s (%s)", raw, reason)
	}
	if err := os.WriteFile(filepath.Join(subDir, "s.txt"), []byte("sub3 unrev\n"), 0o600); err != nil {
		t.Fatalf("write s.txt v3: %v", err)
	}
	runGitTestCmd(t, subDir, nil, "add", "s.txt")
	runGitTestCmd(t, subDir, nil, "commit", "-m", "sub c3 unreviewed")
	if dec, _, raw := runPreToolJSON(t, superSessDir, superRepo, `git commit -am "submod unreviewed"`); dec != "deny" {
		t.Fatalf("unreviewed submodule bump with -am MUST DENY, got %s", raw)
	}

	// 3. Direct unit tests for parseCommitArgs, sameTargetCore, " T", "RM"/"RD", unmerged "UU", and legacy TreeSHA-only binding.
	for _, tc := range []struct {
		args        []string
		wantPartial bool
		wantAuto    bool
	}{
		{[]string{"-am", "msg"}, false, true},
		{[]string{"--all", "-m", "msg"}, false, true},
		{[]string{"-sa", "-m", "msg"}, false, true},
		{[]string{"-avm", "msg"}, false, true},
		{[]string{"-S", "-a", "-m", "msg"}, false, true},
		{[]string{"--no-all", "--all", "-m", "msg"}, false, true},
		{[]string{"-a", "--"}, false, true},
		{[]string{"-m", "-a"}, false, false},
		{[]string{"--message=-a"}, false, false},
		{[]string{"--message", "-a"}, false, false},
		{[]string{"-ma"}, false, false},
		{[]string{"-Sabc", "-m", "msg"}, false, false},
		{[]string{"-uall", "-m", "msg"}, false, false},
		{[]string{"--no-all", "-m", "msg"}, false, false},
		{[]string{"--all", "--no-all", "-m", "msg"}, false, false},
		{[]string{"-am", "msg", "app.go"}, true, true},
		{[]string{"-a", "--", "app.go"}, true, true},
		{[]string{"--", "-a"}, true, false},
		{[]string{"--pathspec-from-file", "paths.txt", "-a"}, true, true},
		{[]string{"--pathspec-from-file", "-a"}, true, false},
	} {
		gotPartial, gotAuto := parseCommitArgs(tc.args)
		if gotPartial != tc.wantPartial || gotAuto != tc.wantAuto {
			t.Fatalf("parseCommitArgs(%v) = (%v, %v), want (%v, %v)", tc.args, gotPartial, gotAuto, tc.wantPartial, tc.wantAuto)
		}
	}

	if sameTargetCore(commitTarget{action: "commit", workDir: repo, autoStageAll: true}, commitTarget{action: "commit", workDir: repo, autoStageAll: false}) {
		t.Fatal("sameTargetCore must distinguish autoStageAll=true vs false")
	}

	// Typechange (" T"): reviewed " T" -> allow with autoStageAll=true; unreviewed/mutated " T" -> deny.
	tcRepo := initTestRepo(t)
	tcSessDir := t.TempDir()
	tcStore, _ := session.NewStore(tcSessDir)
	runGitTestCmd(t, tcRepo, nil, "config", "core.symlinks", "true")
	blobOut := runGitTestCmd(t, tcRepo, nil, "rev-parse", "HEAD:app.go")
	runGitTestCmd(t, tcRepo, nil, "update-index", "--add", "--cacheinfo", "120000,"+blobOut+",app.go")
	runGitTestCmd(t, tcRepo, nil, "commit", "-m", "commit 120000 mode")
	if err := os.WriteFile(filepath.Join(tcRepo, "app.go"), []byte("package app\nfunc TypeChangeReviewed() {}\n"), 0o600); err != nil {
		t.Fatalf("write typechange app.go: %v", err)
	}
	tcStatCmd := exec.Command("git", "-C", tcRepo, "status", "--porcelain=v1")
	tcStatOut, tcErr := tcStatCmd.CombinedOutput()
	if tcErr != nil || strings.TrimRight(string(tcStatOut), "\r\n") != " T app.go" {
		t.Fatalf("expected typechange ' T app.go', err=%v out=%q", tcErr, string(tcStatOut))
	}
	saveV2PassSessionForRepo(t, tcStore, "aud_f001_typechange", tcRepo, now)
	if dec, reason, raw := runPreToolJSON(t, tcSessDir, tcRepo, `git commit -am "typechange reviewed"`); dec != "allow" {
		t.Fatalf("reviewed typechange ' T' with -am expected ALLOW, got %s (%s)", raw, reason)
	}
	if err := os.WriteFile(filepath.Join(tcRepo, "app.go"), []byte("package app\nfunc TypeChangeMutated() {}\n"), 0o600); err != nil {
		t.Fatalf("mutate typechange app.go: %v", err)
	}
	if dec, _, raw := runPreToolJSON(t, tcSessDir, tcRepo, `git commit -am "typechange mutated"`); dec != "deny" {
		t.Fatalf("mutated typechange ' T' with -am MUST DENY, got %s", raw)
	}

	// Rename+modify ("RM") and rename+delete ("RD") under autoStageAll=true.
	rmRepo := initTestRepo(t)
	rmSessDir := t.TempDir()
	rmStore, _ := session.NewStore(rmSessDir)
	if err := os.WriteFile(filepath.Join(rmRepo, "orig.go"), []byte("package app\nfunc OrigRenamePayload() int { return 999 }\n"), 0o600); err != nil {
		t.Fatalf("write orig.go: %v", err)
	}
	runGitTestCmd(t, rmRepo, nil, "add", "orig.go")
	runGitTestCmd(t, rmRepo, nil, "commit", "-m", "add orig")
	runGitTestCmd(t, rmRepo, nil, "mv", "orig.go", "renamed.go")
	if err := os.WriteFile(filepath.Join(rmRepo, "renamed.go"), []byte("package app\nfunc OrigRenamePayload() int { return 1000 }\n"), 0o600); err != nil {
		t.Fatalf("modify renamed.go: %v", err)
	}
	saveV2PassSessionForRepo(t, rmStore, "aud_f001_rm", rmRepo, now)
	if dec, reason, raw := runPreToolJSON(t, rmSessDir, rmRepo, `git commit -am "rm reviewed"`); dec != "allow" {
		t.Fatalf("reviewed RM with -am expected ALLOW, got %s (%s)", raw, reason)
	}
	_ = os.Remove(filepath.Join(rmRepo, "renamed.go"))
	if dec, _, raw := runPreToolJSON(t, rmSessDir, rmRepo, `git commit -am "rd unreviewed"`); dec != "deny" {
		t.Fatalf("unreviewed RD after RM PASS MUST DENY, got %s", raw)
	}
	saveV2PassSessionForRepo(t, rmStore, "aud_f001_rd", rmRepo, now)
	if dec, reason, raw := runPreToolJSON(t, rmSessDir, rmRepo, `git commit -am "rd reviewed"`); dec != "allow" {
		t.Fatalf("reviewed RD with -am expected ALLOW, got %s (%s)", raw, reason)
	}

	// Unmerged conflict ("UU") and legacy TreeSHA-only snapshot MUST DENY even under autoStageAll=true.
	confRepo := initTestRepo(t)
	confSessDir := t.TempDir()
	confStore, _ := session.NewStore(confSessDir)
	runGitTestCmd(t, confRepo, nil, "checkout", "-b", "side")
	if err := os.WriteFile(filepath.Join(confRepo, "app.go"), []byte("package app\nfunc Side() {}\n"), 0o600); err != nil {
		t.Fatalf("write side app.go: %v", err)
	}
	runGitTestCmd(t, confRepo, nil, "add", "app.go")
	runGitTestCmd(t, confRepo, nil, "commit", "-m", "side")
	runGitTestCmd(t, confRepo, nil, "checkout", "main")
	if err := os.WriteFile(filepath.Join(confRepo, "app.go"), []byte("package app\nfunc MainConflict() {}\n"), 0o600); err != nil {
		t.Fatalf("write main app.go: %v", err)
	}
	runGitTestCmd(t, confRepo, nil, "add", "app.go")
	runGitTestCmd(t, confRepo, nil, "commit", "-m", "main conflict")
	mergeCmd := exec.Command("git", "-C", confRepo, "merge", "side")
	if _, merr := mergeCmd.CombinedOutput(); merr == nil {
		t.Fatalf("expected merge conflict on app.go")
	}
	saveV2PassSessionForRepo(t, confStore, "aud_f001_uu", confRepo, now)
	if dec, _, raw := runPreToolJSON(t, confSessDir, confRepo, `git commit -am "conflict"`); dec != "deny" {
		t.Fatalf("unmerged UU conflict with -am MUST DENY, got %s", raw)
	}

	// Legacy TreeSHA-only binding on dirty unstaged repo MUST DENY even with autoStageAll=true.
	legRepo := initTestRepo(t)
	legTree := runGitTestCmd(t, legRepo, nil, "rev-parse", "HEAD^{tree}")
	if err := os.WriteFile(filepath.Join(legRepo, "app.go"), []byte("package app\nfunc LegacyDirty() {}\n"), 0o600); err != nil {
		t.Fatalf("write leg app.go: %v", err)
	}
	staleLeg, legCode := workspaceMatchesBindingDetailedWithOptions(legRepo, filepath.Join(legRepo, ".git"), sandbox.GitRunOptions{}, &types.PassBinding{
		TreeSHA: legTree,
	}, true)
	if len(staleLeg) == 0 || legCode == DenialNone {
		t.Fatalf("legacy TreeSHA-only snapshot with dirty worktree MUST DENY under autoStageAll=true, got stale=%v code=%v", staleLeg, legCode)
	}
}
