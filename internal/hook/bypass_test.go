package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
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
	var out, errOut bytes.Buffer
	code := RunPreTool(bytes.NewReader(payload), &out, &errOut, sessDir)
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
	sess := &types.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     boundAt,
		Reviewers:     map[string]*types.ReviewerState{},
	}
	session.BindPassSnapshot(sess, &gc, gate.CurrentPolicyVersion, "digest_"+auditID, boundAt)
	if err := store.Save(sess); err != nil {
		t.Fatalf("Save %s: %v", auditID, err)
	}
}

// Test 1: Shell-wrapper unwrapping for gated Git commands and crossverify approve.
func TestHookBlocksShellWrappedGitPushAndApprove(t *testing.T) {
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

	// Verify CROSSVERIFY_SKIP_HOOK=1 inside or outside wrapper still allows git push (never approve).
	if dec, _, raw := runPreToolJSON(t, sessDir, repo, `sh -c "CROSSVERIFY_SKIP_HOOK=1 git push origin main"`); dec != "allow" {
		t.Fatalf("expected wrapped CROSSVERIFY_SKIP_HOOK=1 git push to allow, got %s", raw)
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
				"schema_version":       types.CurrentSessionSchemaVersion,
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
		if _, err := store.Update("aud_v11_complete", func(s *types.Session) error {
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

// Test 5: Detached HEAD / broken branch lookup and NormalizeWorkspacePath errors fail closed in default mode.
func TestHookDefaultModeBranchLookupFailureFailsClosed(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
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
	if err := store.Save(&types.Session{
		SchemaVersion: types.CurrentSessionSchemaVersion,
		AuditID:       "aud_newer_fail",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictFail,
		UpdatedAt:     now.Add(-2 * time.Minute),
		Reviewers:     map[string]*types.ReviewerState{},
	}); err != nil {
		t.Fatalf("save newer FAIL: %v", err)
	}
	assertAllActions("newer_fail_older_pass", true, "")

	// Case B: Newer GitUnavailable PASS session + older valid PASS -> all three behave identically (allow via older valid PASS).
	unavailSess := &types.Session{
		SchemaVersion: types.CurrentSessionSchemaVersion,
		AuditID:       "aud_newer_unavail",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now.Add(-30 * time.Second),
		Reviewers:     map[string]*types.ReviewerState{},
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

	// 6. CROSSVERIFY_SKIP_HOOK=1 -> exit 0.
	t.Setenv("CROSSVERIFY_SKIP_HOOK", "1")
	out.Reset()
	errOut.Reset()
	if code := RunGitPrePush(repo, strings.NewReader(line2), &out, &errOut, sessDir); code != 0 {
		t.Fatalf("CROSSVERIFY_SKIP_HOOK=1 pre-push want exit 0, got code=%d stderr=%q", code, errOut.String())
	}
}

// Test 8: End-to-end producer -> Authorizer round-trip for live orchestrator PASS and session.BindHumanApproval.
func TestProducerToHookRoundTripV2PassAndApproval(t *testing.T) {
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
				Path:            "app.go",
				StartLine:       1,
				EndLine:         2,
				Source:          "read_file",
				ContentSHA256:   appSHA,
				ContentLFSHA256: appSHA,
			}}
			return engine.RoundOutcome{
				Eval: gate.EvalOutput{
					Result:                   res,
					ConsumesSubstantiveRound: true,
					PolicyVersion:            gate.CurrentPolicyVersion,
					EvidenceDigest:           gate.ComputeEvidenceDigest(gate.EvidenceDigestInput{InspectedEvidence: ev, HostCommandOutputs: req.HostCommandOutputs}),
					VerifiedStage1Citations:  []types.VerifiedStage1Citation{{Path: "app.go", StartLine: 1, EndLine: 2, ContentSHA256: appSHA}},
				},
				UsedModel:         req.Target,
				InspectedEvidence: ev,
			}, nil
		},
	})

	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))
	wait := 5
	resp, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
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
	respEsc, err := svc.StartAudit(context.Background(), types.StartAuditRequest{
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
	if _, err := store.UpdateTx(respEsc.AuditID, func(fresh *types.Session, _ *session.StoreTx) error {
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
