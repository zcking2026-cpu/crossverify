package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func runAutoReviewGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(sandbox.HardenedGitEnv(),
		"GIT_AUTHOR_NAME=CrossVerify Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=CrossVerify Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %s in %s failed: %v\n%s", strings.Join(args, " "), dir, err, string(out))
	}
	return string(out)
}

func writeAutoReviewFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

var (
	autoReviewGitSeedOnce sync.Once
	autoReviewGitSeedDir  string
	autoReviewGitSeedErr  error
)

func runAutoReviewSeedGit(dir string, args ...string) error {
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(sandbox.HardenedGitEnv(),
		"GIT_AUTHOR_NAME=CrossVerify Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=CrossVerify Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("git %s in %s failed: %w\n%s", strings.Join(args, " "), dir, err, string(out))
	}
	return nil
}

func ensureAutoReviewGitSeed() (string, error) {
	autoReviewGitSeedOnce.Do(func() {
		repo, err := os.MkdirTemp("", "crossverify-autorev-seed-*")
		if err != nil {
			autoReviewGitSeedErr = fmt.Errorf("mkdirtemp autoreview seed: %w", err)
			return
		}
		registerSeedTempDir(repo)

		for _, args := range [][]string{
			{"init", "-b", "feat/local-review"},
			{"config", "gc.auto", "0"},
			{"config", "maintenance.auto", "false"},
		} {
			if err := runAutoReviewSeedGit(repo, args...); err != nil {
				autoReviewGitSeedErr = err
				return
			}
		}

		seedFiles := []struct {
			rel     string
			content string
		}{
			{"go.mod", "module example.com/autorev\n\ngo 1.24\n"},
			{"pkg/calc/calc.go", strings.Join([]string{
				"package calc",
				"",
				"func Divide(a, b int) int {",
				"\tif b == 0 {",
				"\t\treturn 0",
				"\t}",
				"\treturn a / b",
				"}",
			}, "\n") + "\n"},
			{"pkg/calc/calc_test.go", strings.Join([]string{
				"package calc",
				"",
				"import \"testing\"",
				"",
				"func TestDivide(t *testing.T) {",
				"\tif Divide(10, 2) != 5 {",
				"\t\tt.Fatal(\"unexpected\")",
				"\t}",
				"}",
			}, "\n") + "\n"},
		}
		for _, f := range seedFiles {
			full := filepath.Join(repo, filepath.FromSlash(f.rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				autoReviewGitSeedErr = fmt.Errorf("mkdir %s: %w", f.rel, err)
				return
			}
			if err := os.WriteFile(full, []byte(f.content), 0o600); err != nil {
				autoReviewGitSeedErr = fmt.Errorf("write %s: %w", f.rel, err)
				return
			}
		}

		if err := runAutoReviewSeedGit(repo, "add", "."); err != nil {
			autoReviewGitSeedErr = err
			return
		}
		if err := runAutoReviewSeedGit(repo, "-c", "gc.auto=0", "-c", "maintenance.auto=false", "commit", "-m", "initial"); err != nil {
			autoReviewGitSeedErr = err
			return
		}
		autoReviewGitSeedDir = repo
	})
	return autoReviewGitSeedDir, autoReviewGitSeedErr
}

func initAutoReviewGitRepo(t *testing.T) string {
	t.Helper()
	seedDir, err := ensureAutoReviewGitSeed()
	if err != nil {
		t.Fatalf("init autoreview seed git repo: %v", err)
	}
	repo := t.TempDir()
	if err := copyDirTree(seedDir, repo); err != nil {
		t.Fatalf("copy autoreview seed git repo: %v", err)
	}
	return repo
}

func buildPhase10AutoReviewService(
	t *testing.T,
	openAIURL string,
	anthropicURL string,
	pricing *types.ModelPricing,
) (*Service, *config.Config, string) {
	t.Helper()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if pricing == nil {
		pricing = &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0, FixedPerCallUSD: 0.01}
	}
	cfg := config.DefaultConfig()
	cfg.AutoReview = config.DefaultAutoReviewConfig()
	cfg.AutoReview.Enabled = config.BoolPtr(true)
	cfg.AutoReview.DebounceSeconds = config.IntPtr(15)
	cfg.AutoReview.MinChangedLines = 3
	cfg.AutoReview.MaxReviewers = 2
	cfg.AutoReview.MaxBudgetUSDPerReview = 0.15
	cfg.AutoReview.MaxConcurrentWorkspaces = 2

	cfg.Providers = map[string]config.ProviderConfig{
		"openai_mock": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               openAIURL,
			APIKey:                "test-openai-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
		},
		"anthropic_mock": {
			Type:                  config.ProviderTypeAnthropic,
			BaseURL:               anthropicURL,
			APIKey:                "test-anthropic-key",
			APIFormat:             config.APIFormatAnthropicMessages,
			RequestTimeoutSeconds: 10,
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "gpt-reviewer",
			Family:    "openai",
			Provider:  "openai_mock",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   pricing,
		},
		{
			Alias:     "claude-reviewer",
			Family:    "anthropic",
			Provider:  "anthropic_mock",
			Engine:    "multi-provider",
			Model:     "claude-sonnet-4-6",
			APIFormat: config.APIFormatAnthropicMessages,
			Pricing:   pricing,
		},
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	return New(cfg, store, reg, pb), cfg, sessionsDir
}

func writeOpenAIAutoReviewResp(w http.ResponseWriter, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "stop",
			"message":       map[string]any{"role": "assistant", "content": string(raw)},
		}},
		"usage": map[string]any{
			"prompt_tokens":     100,
			"completion_tokens": 50,
			"total_tokens":      150,
		},
	})
}

func writeAnthropicAutoReviewResp(w http.ResponseWriter, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"stop_reason": "end_turn",
		"content":     []map[string]any{{"type": "text", "text": string(raw)}},
		"usage": map[string]any{
			"input_tokens":  100,
			"output_tokens": 50,
		},
	})
}

func TestLocalReviewSnapshotMixedStagedUnstagedNestedRenameDeleteTruncation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	repo := t.TempDir()
	runAutoReviewGit(t, repo, "init", "-b", "feat/nested-snap")

	// Parent sibling directory (MUST NOT leak into nested workspace snapshot).
	writeAutoReviewFile(t, repo, "sibling/other.go", "package sibling\n\nfunc Other() int { return 1 }\n")

	// Nested workspace root inside parent Git repository.
	writeAutoReviewFile(t, repo, "services/billing/staged_head_match.go", "package billing\n\nfunc Version() string { return \"v1\" }\n")
	writeAutoReviewFile(t, repo, "services/billing/unstaged.go", "package billing\n\nfunc Tax(x int) int { return x / 10 }\n")
	writeAutoReviewFile(t, repo, "services/billing/old_name.go", "package billing\n\nfunc Legacy() string { return \"legacy\" }\n")
	writeAutoReviewFile(t, repo, "services/billing/obsolete.go", "package billing\n\nfunc Obsolete() {}\n")
	runAutoReviewGit(t, repo, "add", ".")
	runAutoReviewGit(t, repo, "commit", "-m", "base")

	nestedRoot := filepath.Join(repo, "services", "billing")
	sb, err := sandbox.New(nestedRoot, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New nested: %v", err)
	}

	// Clean snapshot baseline.
	cleanSnap, err := CollectLocalReviewSnapshot(ctx, sb, nil, 0)
	if err != nil {
		t.Fatalf("clean snapshot failed: %v", err)
	}
	if !cleanSnap.Clean || cleanSnap.Branch != "feat/nested-snap" || cleanSnap.HeadSHA == "" || !strings.HasPrefix(cleanSnap.CanonicalSnapshotID, "revsnap_v1:") {
		t.Fatalf("unexpected clean snapshot: %+v", cleanSnap)
	}
	if !IsTrivialDiff(cleanSnap) {
		t.Fatalf("clean snapshot must be trivial")
	}

	// Modify sibling outside nested root -> nested snapshot MUST remain clean!
	writeAutoReviewFile(t, repo, "sibling/other.go", "package sibling\n\nfunc Other() int { return 999 }\n")
	runAutoReviewGit(t, repo, "add", "sibling/other.go")
	writeAutoReviewFile(t, repo, "sibling/untracked_sib.go", "package sibling\n")
	stillClean, err := CollectLocalReviewSnapshot(ctx, sb, nil, 0)
	if err != nil {
		t.Fatalf("nested snapshot after sibling edit failed: %v", err)
	}
	if !stillClean.Clean {
		t.Fatalf("sibling changes outside nested workspace root must not dirty nested snapshot: %+v", stillClean)
	}

	// F-007: Stage v2 into index, then revert live worktree back to HEAD (v1)!
	// Even though worktree == HEAD, staged_head_match.go MUST appear in StagedDiff and affect CanonicalSnapshotID!
	writeAutoReviewFile(t, repo, "services/billing/staged_head_match.go", "package billing\n\nfunc Version() string { return \"v2-staged\" }\n")
	runAutoReviewGit(t, repo, "add", "services/billing/staged_head_match.go")
	writeAutoReviewFile(t, repo, "services/billing/staged_head_match.go", "package billing\n\nfunc Version() string { return \"v1\" }\n")

	snapV2, err := CollectLocalReviewSnapshot(ctx, sb, nil, 0)
	if err != nil {
		t.Fatalf("snapshot v2 failed: %v", err)
	}
	if snapV2.Clean {
		t.Fatalf("expected non-clean snapshot when index differs from HEAD despite worktree matching HEAD")
	}
	if !strings.Contains(snapV2.StagedDiff, "v2-staged") {
		t.Fatalf("expected StagedDiff to capture staged blob v2-staged even when worktree matches HEAD, got:\n%s", snapV2.StagedDiff)
	}
	if snapV2.CanonicalSnapshotID == cleanSnap.CanonicalSnapshotID {
		t.Fatalf("CanonicalSnapshotID must change when staged index blob changes")
	}

	// Now stage v3 while keeping worktree identical to HEAD (v1) -> CanonicalSnapshotID MUST change again!
	writeAutoReviewFile(t, repo, "services/billing/staged_head_match.go", "package billing\n\nfunc Version() string { return \"v3-staged\" }\n")
	runAutoReviewGit(t, repo, "add", "services/billing/staged_head_match.go")
	writeAutoReviewFile(t, repo, "services/billing/staged_head_match.go", "package billing\n\nfunc Version() string { return \"v1\" }\n")

	snapV3, err := CollectLocalReviewSnapshot(ctx, sb, nil, 0)
	if err != nil {
		t.Fatalf("snapshot v3 failed: %v", err)
	}
	if snapV3.CanonicalSnapshotID == snapV2.CanonicalSnapshotID {
		t.Fatalf("CanonicalSnapshotID MUST change when staged blob changes from v2 to v3 while worktree stays at HEAD")
	}
	if !strings.Contains(snapV3.StagedDiff, "v3-staged") {
		t.Fatalf("expected v3-staged in StagedDiff, got:\n%s", snapV3.StagedDiff)
	}

	// Add mixed unstaged (with secret to verify redaction), rename, delete, untracked, denied (.env), and excludeGlob file.
	writeAutoReviewFile(t, repo, "services/billing/unstaged.go", strings.Join([]string{
		"package billing",
		"",
		"const leaked = \"sk-1234567890abcdefghijklmnop\"",
		"func Tax(x int) int { return x / 5 }",
	}, "\n")+"\n")
	runAutoReviewGit(t, repo, "mv", "services/billing/old_name.go", "services/billing/new_name.go")
	runAutoReviewGit(t, repo, "rm", "services/billing/obsolete.go")
	writeAutoReviewFile(t, repo, "services/billing/fresh.go", "package billing\n\nfunc Fresh(a int) int {\n\treturn a + 42\n}\n")
	writeAutoReviewFile(t, repo, "services/billing/.env", "SUPER_SECRET=sk-envsecret999999999999999\n")
	writeAutoReviewFile(t, repo, "services/billing/gen/auto.pb.go", "package gen\n\n// generated\nvar X = 1\n")

	mixed, err := CollectLocalReviewSnapshot(ctx, sb, []string{"gen/**"}, 49152)
	if err != nil {
		t.Fatalf("mixed snapshot failed: %v", err)
	}
	if IsTrivialDiff(mixed) {
		t.Fatalf("mixed code snapshot must not be trivial")
	}
	if !containsString(mixed.StagedFiles, "staged_head_match.go") || !containsString(mixed.StagedFiles, "new_name.go") {
		t.Fatalf("expected staged files staged_head_match.go and new_name.go, got %v", mixed.StagedFiles)
	}
	if !containsString(mixed.UnstagedFiles, "unstaged.go") {
		t.Fatalf("expected unstaged.go in UnstagedFiles, got %v", mixed.UnstagedFiles)
	}
	if !containsString(mixed.UntrackedFiles, "fresh.go") {
		t.Fatalf("expected fresh.go in UntrackedFiles, got %v", mixed.UntrackedFiles)
	}
	if !containsString(mixed.DeletedFiles, "obsolete.go") {
		t.Fatalf("expected obsolete.go in DeletedFiles, got %v", mixed.DeletedFiles)
	}
	if !containsString(mixed.RenamedFiles, "old_name.go -> new_name.go") {
		t.Fatalf("expected old_name.go -> new_name.go in RenamedFiles, got %v", mixed.RenamedFiles)
	}
	// Denied (.env) and excluded (gen/auto.pb.go) must never leak into ChangedFiles or DiffPayload!
	for _, forbidden := range []string{".env", "gen/auto.pb.go", "sk-1234567890abcdefghijklmnop", "sk-envsecret999999999999999", "sibling/other.go"} {
		if strings.Contains(mixed.DiffPayload, forbidden) {
			t.Fatalf("DiffPayload leaked forbidden content %q:\n%s", forbidden, mixed.DiffPayload)
		}
	}
	if !strings.Contains(mixed.DiffPayload, sandbox.RedactionMarker) {
		t.Fatalf("expected inline secret in unstaged.go to be redacted with %s:\n%s", sandbox.RedactionMarker, mixed.DiffPayload)
	}
	if !containsString(mixed.OmittedFiles, sensitiveOmittedPlaceholder) || !containsString(mixed.OmittedFiles, "gen/auto.pb.go") {
		t.Fatalf("expected OmittedFiles to record sensitive placeholder and gen/auto.pb.go, got %v", mixed.OmittedFiles)
	}
	if !strings.Contains(mixed.IncompleteReason, "excluded by deny/exclude policy") {
		t.Fatalf("expected IncompleteReason to cite deny/exclude policy, got %q", mixed.IncompleteReason)
	}
	if mixed.ChangedLines < 6 {
		t.Fatalf("expected ChangedLines >= 6, got %d", mixed.ChangedLines)
	}

	// Verify strict MaxDiffBytes truncation accounting!
	const tinyCap = 320
	truncSnap, err := CollectLocalReviewSnapshot(ctx, sb, []string{"gen/**"}, tinyCap)
	if err != nil {
		t.Fatalf("truncated snapshot failed: %v", err)
	}
	if !truncSnap.Truncated {
		t.Fatalf("expected Truncated=true for maxDiffBytes=%d", tinyCap)
	}
	if len(truncSnap.DiffPayload) > tinyCap {
		t.Fatalf("DiffPayload length %d exceeded maxDiffBytes %d", len(truncSnap.DiffPayload), tinyCap)
	}
	if len(truncSnap.OmittedFiles) < 2 {
		t.Fatalf("expected truncated files recorded in OmittedFiles, got %v", truncSnap.OmittedFiles)
	}
	if !strings.Contains(truncSnap.IncompleteReason, fmt.Sprintf("truncated at %d bytes", tinyCap)) {
		t.Fatalf("expected IncompleteReason to cite truncation cap, got %q", truncSnap.IncompleteReason)
	}

	// Non-Git directory fallback works gracefully.
	nonGitDir := t.TempDir()
	writeAutoReviewFile(t, nonGitDir, "hello.go", "package main\n\nfunc main() {}\n")
	writeAutoReviewFile(t, nonGitDir, ".env", "SECRET=sk-non-git-secret-1234567890\n")
	ngSB, err := sandbox.New(nonGitDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New non-git: %v", err)
	}
	ngSnap, err := CollectLocalReviewSnapshot(ctx, ngSB, nil, 4096)
	if err != nil {
		t.Fatalf("non-git snapshot failed: %v", err)
	}
	if ngSnap.Clean || !containsString(ngSnap.UntrackedFiles, "hello.go") || !strings.HasPrefix(ngSnap.CanonicalSnapshotID, "revsnap_v1:") {
		t.Fatalf("unexpected non-git snapshot: %+v", ngSnap)
	}
	if strings.Contains(ngSnap.DiffPayload, "sk-non-git-secret") {
		t.Fatalf("non-git snapshot leaked denied .env secret")
	}

	// Trivial diff classification checks.
	trivRepo := t.TempDir()
	runAutoReviewGit(t, trivRepo, "init", "-b", "main")
	writeAutoReviewFile(t, trivRepo, "README.md", "# Title\n\nHelo world\n")
	writeAutoReviewFile(t, trivRepo, "main.go", "package main\n\nfunc Run() int {\n\treturn 1\n}\n")
	runAutoReviewGit(t, trivRepo, "add", ".")
	runAutoReviewGit(t, trivRepo, "commit", "-m", "init")
	trivSB, _ := sandbox.New(trivRepo, nil, nil)

	writeAutoReviewFile(t, trivRepo, "README.md", "# Title\n\nHello world\n")
	mdTypoSnap, err := CollectLocalReviewSnapshot(ctx, trivSB, nil, 0)
	if err != nil || !IsTrivialDiff(mdTypoSnap) {
		t.Fatalf("expected 2-line markdown typo to be trivial (err=%v, lines=%d)", err, mdTypoSnap.ChangedLines)
	}
	writeAutoReviewFile(t, trivRepo, "main.go", "package main\n\nfunc Run() int {\n\treturn 2\n}\n")
	codeEditSnap, err := CollectLocalReviewSnapshot(ctx, trivSB, nil, 0)
	if err != nil || IsTrivialDiff(codeEditSnap) {
		t.Fatalf("expected substantive Go logic edit NOT to be trivial (err=%v, lines=%d)", err, codeEditSnap.ChangedLines)
	}
}

func TestLocalAutoReviewTwoFamiliesSynthesisAndGrounding(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := initAutoReviewGitRepo(t)

	// Make a substantive change introducing a divide-by-zero regression in pkg/calc/calc.go.
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"",
		"func Ratio(a, b int) int {",
		"\treturn (a * 100) / b",
		"}",
	}, "\n")+"\n")

	var openAICalls, anthropicCalls atomic.Int32
	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		openAICalls.Add(1)
		writeOpenAIAutoReviewResp(w, map[string]any{
			"summary": "Detected unguarded division by zero and missing error handling.",
			"confirmed_issues": []map[string]any{
				{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Unguarded division by zero in Divide",
					"description":   "Removing the b == 0 check causes a runtime panic when b is zero.",
					"file_path":     "pkg/calc/calc.go",
					"line":          4,
					"suggested_fix": "Restore the b == 0 guard or return an error.",
				},
				{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Hallucinated nonexistent file bug",
					"description":   "Cites a file that does not exist on disk.",
					"file_path":     "pkg/calc/ghost.go",
					"line":          99,
					"suggested_fix": "Fix ghost file.",
				},
			},
			"suggested_improvements": []map[string]any{
				{
					"severity":      "LOW",
					"category":      "testing",
					"title":         "Add zero-divisor test case",
					"description":   "Cover b == 0 in calc_test.go.",
					"file_path":     "pkg/calc/calc_test.go",
					"line":          5,
					"suggested_fix": "Add t.Run for b==0.",
				},
			},
		})
	}))
	defer openAISrv.Close()

	anthropicSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		anthropicCalls.Add(1)
		writeAnthropicAutoReviewResp(w, map[string]any{
			"summary": "Divide panics on zero divisor; Ratio also lacks overflow/zero guard.",
			"confirmed_issues": []map[string]any{
				{
					"severity":      "CRITICAL",
					"category":      "bug",
					"title":         "Division by zero panic in Divide",
					"description":   "Divide(a, 0) will panic unconditionally.",
					"file_path":     "pkg/calc/calc.go",
					"line":          4,
					"suggested_fix": "Check b == 0 before dividing.",
				},
				{
					"severity":      "HIGH",
					"category":      "correctness",
					"title":         "Integer overflow and zero division in Ratio",
					"description":   "a * 100 can overflow and b == 0 panics in Ratio.",
					"file_path":     "pkg/calc/calc.go",
					"line":          8,
					"suggested_fix": "Guard b == 0 and widen intermediate arithmetic.",
				},
			},
			"suggested_improvements": []map[string]any{},
		})
	}))
	defer anthropicSrv.Close()

	svc, _, sessionsDir := buildPhase10AutoReviewService(t, openAISrv.URL, anthropicSrv.URL, nil)

	// Host is google -> both openai and anthropic external families MUST participate.
	rep, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("RunLocalAutoReview failed: %v", err)
	}
	if openAICalls.Load() != 1 || anthropicCalls.Load() != 1 {
		t.Fatalf("expected 1 call each to openai and anthropic, got openai=%d anthropic=%d", openAICalls.Load(), anthropicCalls.Load())
	}
	if rep.Status != "completed" || rep.ReasoningStatus != types.ReasoningStatusMultiModel {
		t.Fatalf("expected completed/multi_model, got status=%s reasoning=%s why=%s", rep.Status, rep.ReasoningStatus, rep.ReasoningWhy)
	}
	if !rep.DigestVerified || rep.SchemaVersion != types.AutoReviewSchemaVersion || rep.RecordDigest == "" {
		t.Fatalf("expected digest-verified auto_review_v1 report, got %+v", rep)
	}
	if len(rep.ProviderFamilies) != 2 {
		t.Fatalf("expected 2 distinct provider families, got %v", rep.ProviderFamilies)
	}
	// Ungrounded ghost.go:99 MUST be demoted out of ConfirmedIssues into SuggestedImprovements!
	if len(rep.ConfirmedIssues) != 2 {
		t.Fatalf("expected exactly 2 grounded clustered confirmed issues (line 4 merged + line 8), got %+v", rep.ConfirmedIssues)
	}
	for _, iss := range rep.ConfirmedIssues {
		if !iss.Grounded {
			t.Fatalf("all ConfirmedIssues must be grounded on disk, got ungrounded: %+v", iss)
		}
		if iss.FilePath == "pkg/calc/ghost.go" {
			t.Fatalf("hallucinated ghost.go must NOT remain in ConfirmedIssues")
		}
	}
	foundDemotedGhost := false
	for _, imp := range rep.SuggestedImprovements {
		if imp.FilePath == "pkg/calc/ghost.go" && !imp.Grounded {
			foundDemotedGhost = true
		}
	}
	if !foundDemotedGhost {
		t.Fatalf("expected ungrounded ghost.go claim to be demoted into SuggestedImprovements with Grounded=false, got %+v", rep.SuggestedImprovements)
	}
	// Ratio HIGH issue flagged only by anthropic (not openai) -> cross-model disagreement recorded!
	if len(rep.Disagreements) == 0 {
		t.Fatalf("expected cross-model disagreement for single-model HIGH issue on Ratio, got none")
	}

	// INV-1: ZERO PassBinding or audit sessions minted under sessionsDir!
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		t.Fatalf("ReadDir sessionsDir: %v", err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "aud_") && strings.HasSuffix(ent.Name(), ".json") {
			t.Fatalf("INV-1 violated: local auto-review must NEVER create audit session / PassBinding file %s", ent.Name())
		}
	}

	// Advisory formatting stays concise and strictly < 1200 chars.
	adv := FormatAutoReviewAdvisoryText(rep)
	if adv == "" || len(adv) >= 1200 {
		t.Fatalf("expected non-empty advisory < 1200 chars, got len=%d:\n%s", len(adv), adv)
	}

	// Snapshot dedupe (F-005): second review on identical snapshot -> res.CacheHit=true,
	// res.IncrementalCostUSD=0, report unmodified with DigestVerified=true & VerifyAutoReviewReportDigest=true, ZERO extra HTTP calls!
	res2, err := svc.RunLocalAutoReviewDetailed(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("second deduped RunLocalAutoReviewDetailed failed: %v", err)
	}
	if !res2.CacheHit || res2.IncrementalCostUSD != 0 {
		t.Fatalf("expected CacheHit=true and IncrementalCostUSD=0 on identical snapshot, got cache_hit=%v inc_cost=%v", res2.CacheHit, res2.IncrementalCostUSD)
	}
	if res2.Report == nil || !res2.Report.DigestVerified || !session.VerifyAutoReviewReportDigest(res2.Report) {
		t.Fatalf("expected cache-hit report to preserve unmodified canonical SHA-256 digest validity, got %+v", res2.Report)
	}
	if res2.Report.Deduped || res2.Report.CostUSD != rep.CostUSD {
		t.Fatalf("cache-hit report must not mutate persisted Deduped (%v) or CostUSD (%v vs %v)", res2.Report.Deduped, res2.Report.CostUSD, rep.CostUSD)
	}
	if openAICalls.Load() != 1 || anthropicCalls.Load() != 1 {
		t.Fatalf("deduped review must make ZERO additional provider calls, got openai=%d anthropic=%d", openAICalls.Load(), anthropicCalls.Load())
	}

	// RecordHookEditAndPollAdvisory surfaces unread advisory once until MarkAdvisoryDelivered is called (F-018).
	t0 := time.Now().UTC()
	hookRes, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{
		WorkspacePath: ws,
		EditedPaths:   []string{"pkg/calc/calc.go"},
		HostFormat:    "claude",
		Now:           t0,
	})
	if err != nil {
		t.Fatalf("RecordHookEditAndPollAdvisory failed: %v", err)
	}
	if hookRes.UnreadAdvisory == nil || hookRes.UnreadAdvisory.SnapshotID != rep.SnapshotID {
		t.Fatalf("expected unread advisory for snapshot %s, got %+v", rep.SnapshotID, hookRes.UnreadAdvisory)
	}
	if err := svc.AutoReviewStore().MarkAdvisoryDelivered(hookRes.WorkspaceHash, rep.SnapshotID, t0); err != nil {
		t.Fatalf("MarkAdvisoryDelivered failed: %v", err)
	}
	hookRes2, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{
		WorkspacePath: ws,
		EditedPaths:   []string{"pkg/calc/calc.go"},
		HostFormat:    "claude",
		Now:           t0.Add(2 * time.Second),
	})
	if err != nil {
		t.Fatalf("second RecordHookEditAndPollAdvisory failed: %v", err)
	}
	if hookRes2.UnreadAdvisory != nil {
		t.Fatalf("expected delivered snapshot to be suppressed by ring buffer dedupe, got %+v", hookRes2.UnreadAdvisory)
	}
}

func TestLocalAutoReviewDualLedgerPerReviewAndWorkspaceCap(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := initAutoReviewGitRepo(t)

	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Add(a, b int) int { return a + b }",
	}, "\n")+"\n")

	var totalCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		totalCalls.Add(1)
		payload := map[string]any{
			"summary":                "Checked diff.",
			"confirmed_issues":       []any{},
			"suggested_improvements": []any{},
		}
		if strings.Contains(r.URL.Path, "messages") {
			writeAnthropicAutoReviewResp(w, payload)
		} else {
			writeOpenAIAutoReviewResp(w, payload)
		}
	}))
	defer srv.Close()

	// Part A: 2 sequential reviews in the same workspace.
	// Each model costs FixedPerCallUSD=$0.06 -> 2 models = $0.12 per review (<= $0.15 per-review cap).
	// Review 2 MUST succeed even though cumulative workspace spend reaches $0.24 (> $0.15)!
	svc, cfg, _ := buildPhase10AutoReviewService(t, srv.URL, srv.URL, &types.ModelPricing{FixedPerCallUSD: 0.06})
	cfg.AutoReview.MaxBudgetUSDPerReview = 0.15

	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}

	r1, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("sequential review 1 failed: %v", err)
	}
	if r1.Status != "completed" || r1.ReasoningStatus != types.ReasoningStatusMultiModel {
		t.Fatalf("expected review 1 completed/multi_model, got %s/%s (%s)", r1.Status, r1.ReasoningStatus, r1.ReasoningWhy)
	}
	if r1.CostUSD < 0.119 || r1.CostUSD > 0.121 {
		t.Fatalf("expected review 1 CostUSD ~0.12, got %v", r1.CostUSD)
	}
	wsSnap1, err := svc.KnowledgeStore().BudgetSnapshot(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("BudgetSnapshot 1: %v", err)
	}
	if wsSnap1.BudgetUSD != 0 {
		t.Fatalf("F-006 violated: per-review cap $0.15 must NEVER overwrite durable workspace BudgetUSD (got %v)", wsSnap1.BudgetUSD)
	}
	if wsSnap1.SpentUSD < 0.119 || wsSnap1.SpentUSD > 0.121 {
		t.Fatalf("expected workspace SpentUSD ~0.12 after review 1, got %v", wsSnap1.SpentUSD)
	}

	// Edit file so SnapshotID changes for review 2.
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Add(a, b int) int { return a + b + 1 }",
	}, "\n")+"\n")

	r2, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("sequential review 2 failed: %v", err)
	}
	if r2.Status != "completed" || r2.ReasoningStatus != types.ReasoningStatusMultiModel {
		t.Fatalf("review 2 must get fresh $0.15 per-review balance, got %s/%s (%s)", r2.Status, r2.ReasoningStatus, r2.ReasoningWhy)
	}
	wsSnap2, err := svc.KnowledgeStore().BudgetSnapshot(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("BudgetSnapshot 2: %v", err)
	}
	if wsSnap2.BudgetUSD != 0 {
		t.Fatalf("F-006 violated: workspace BudgetUSD must remain 0 after review 2, got %v", wsSnap2.BudgetUSD)
	}
	if wsSnap2.SpentUSD < 0.239 || wsSnap2.SpentUSD > 0.241 {
		t.Fatalf("expected cumulative workspace SpentUSD ~0.24 after 2 reviews, got %v", wsSnap2.SpentUSD)
	}

	// Part B: 2 parallel reviewers within ONE review share a single $0.15 per-review ledger atomically!
	// Raise FixedPerCallUSD to $0.10 -> 1st parallel reviewer reserves $0.10 (admitted), 2nd projects $0.20 > $0.15 (blocked pre-send!).
	expensive := &types.ModelPricing{FixedPerCallUSD: 0.10}
	for i := range cfg.Models {
		cfg.Models[i].Pricing = expensive
	}
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Sub(a, b int) int { return a - b }",
	}, "\n")+"\n")

	callsBefore := totalCalls.Load()
	r3, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("parallel shared-cap review 3 failed: %v", err)
	}
	callsAdded := totalCalls.Load() - callsBefore
	if callsAdded != 1 {
		t.Fatalf("2 parallel reviewers sharing $0.15 cap at $0.10/call MUST issue exactly 1 HTTP call, got %d", callsAdded)
	}
	if r3.Status != "degraded" || r3.ReasoningStatus != types.ReasoningStatusDegraded {
		t.Fatalf("expected degraded status when 2nd parallel reviewer hits shared $0.15 cap, got %s/%s (%s)", r3.Status, r3.ReasoningStatus, r3.ReasoningWhy)
	}
	if r3.CostUSD > 0.15+1e-9 || r3.CostUSD < 0.099 {
		t.Fatalf("expected review 3 CostUSD ~0.10 <= $0.15, got %v", r3.CostUSD)
	}

	// Part C: Durable workspace ceiling enforcement alongside per-review cap.
	// Pre-seed a workspace ceiling of $0.35 (current cumulative workspace spend is ~$0.34, so next $0.10 call exceeds workspace ceiling!).
	_, _, rerr := svc.KnowledgeStore().ReserveBudget(pol.WorkspaceHash, pol.CanonicalWorkspace, 0.35, false, types.CostEntry{
		ReservationID: "seed_ws_cap_1",
		Provider:      "seed",
		Model:         "seed",
		Phase:         "seed",
		ReservedUSD:   0.001,
	})
	if rerr != nil {
		t.Fatalf("seed workspace cap ReserveBudget failed: %v", rerr)
	}
	if _, _, serr := svc.KnowledgeStore().SettleBudget(pol.WorkspaceHash, "seed_ws_cap_1", 0.001, true, true); serr != nil {
		t.Fatalf("seed workspace cap SettleBudget failed: %v", serr)
	}
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Sub(a, b int) int { return a - b - 1 }",
	}, "\n")+"\n")
	callsBeforeWSCap := totalCalls.Load()
	r4, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("workspace-cap review 4 failed: %v", err)
	}
	if totalCalls.Load() != callsBeforeWSCap {
		t.Fatalf("workspace ceiling $0.35 must block $0.10 call before HTTP send (calls %d -> %d)", callsBeforeWSCap, totalCalls.Load())
	}
	if r4.Status != "budget_exhausted" || r4.ReasoningStatus != types.ReasoningStatusBudgetExhausted {
		t.Fatalf("expected budget_exhausted when durable workspace ceiling reached, got %s/%s (%s)", r4.Status, r4.ReasoningStatus, r4.ReasoningWhy)
	}
}

func TestLocalAutoReviewStaleOwnerBeforeSendAbortAndQueueDrain(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	// Part A: Stale owner aborts in BeforeSend BEFORE any billable provider HTTP call (F-005).
	wsStale := initAutoReviewGitRepo(t)
	writeAutoReviewFile(t, wsStale, "pkg/calc/calc.go", "package calc\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Mul(a, b int) int { return a * b }\n")

	var staleHTTPCalls atomic.Int32
	staleSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		staleHTTPCalls.Add(1)
		if strings.Contains(r.URL.Path, "messages") {
			writeAnthropicAutoReviewResp(w, map[string]any{"summary": "ok"})
		} else {
			writeOpenAIAutoReviewResp(w, map[string]any{"summary": "ok"})
		}
	}))
	defer staleSrv.Close()

	svcStale, cfgStale, _ := buildPhase10AutoReviewService(t, staleSrv.URL, staleSrv.URL, nil)
	polStale, err := config.ResolveWorkspacePolicyStrict(cfgStale, wsStale)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}

	now := time.Date(2026, 12, 9, 10, 0, 0, 0, time.UTC)
	var clockMu sync.Mutex
	curTime := now
	svcStale.AutoReviewStore().SetClock(func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	})

	tokA, genA, claimed, _, err := svcStale.AutoReviewStore().ClaimPendingReview(polStale.WorkspaceHash, polStale.CanonicalWorkspace, "snap-1", os.Getpid(), 30*time.Second, time.Time{})
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview tokA failed: claimed=%v err=%v", claimed, err)
	}

	// Advance clock past TTL so tokA expires (and let a new owner reclaim tokB).
	clockMu.Lock()
	curTime = curTime.Add(60 * time.Second)
	clockMu.Unlock()
	_, _, claimedB, _, err := svcStale.AutoReviewStore().ClaimPendingReview(polStale.WorkspaceHash, polStale.CanonicalWorkspace, "snap-1", os.Getpid(), 2*time.Minute, time.Time{})
	if err != nil || !claimedB {
		t.Fatalf("expected tokB to reclaim expired claim: claimed=%v err=%v", claimedB, err)
	}

	// Stale owner tokA MUST abort inside BeforeSend BEFORE sending ANY HTTP request!
	_, runErr := svcStale.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: wsStale,
		Trigger:       "worker",
		OwnerToken:    tokA,
		Generation:    genA,
		CallerFamily:  "google",
	})
	if !errors.Is(runErr, session.ErrAutoReviewOwnershipLost) {
		t.Fatalf("expected ErrAutoReviewOwnershipLost for stale owner tokA, got %v", runErr)
	}
	if staleHTTPCalls.Load() != 0 {
		t.Fatalf("F-005 violated: stale owner MUST abort in BeforeSend with 0 billable HTTP calls, got %d", staleHTTPCalls.Load())
	}

	// Part B: Queue longer than maxPassesPerWorker (4 pending generations + 3 sibling queued-busy workspaces)
	// drains completely to the final generation via spawnSuccessor with ZERO subsequent host/CLI events!
	wsMain := initAutoReviewGitRepo(t)
	wsSib1 := initAutoReviewGitRepo(t)
	wsSib2 := initAutoReviewGitRepo(t)
	for i, w := range []string{wsMain, wsSib1, wsSib2} {
		writeAutoReviewFile(t, w, "pkg/calc/calc.go", fmt.Sprintf("package calc\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Tag() int { return %d }\n", i+1))
	}

	var drainCalls atomic.Int32
	var injectOnceMu sync.Mutex
	mainPassCount := 0
	var svcDrain *Service
	var polMain *config.ResolvedWorkspacePolicy

	drainSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		callNum := drainCalls.Add(1)
		// Inject new local edit generations on wsMain during its first 3 model calls (exceeding maxPassesPerWorker=2!)
		injectOnceMu.Lock()
		if svcDrain != nil && polMain != nil && mainPassCount < 3 {
			mainPassCount++
			genLabel := mainPassCount + 1
			writeAutoReviewFile(t, wsMain, "pkg/calc/calc.go", fmt.Sprintf("package calc\n\nfunc Divide(a, b int) int {\n\treturn a / b\n}\nfunc Gen() int { return %d }\n", genLabel))
			_, _ = svcDrain.AutoReviewStore().RecordLocalChange(
				polMain.WorkspaceHash,
				polMain.CanonicalWorkspace,
				fmt.Sprintf("revsnap_v1:gen_%d", genLabel),
				[]string{"pkg/calc/calc.go"},
				6,
				time.Now().UTC().Add(time.Duration(callNum)*time.Millisecond),
			)
		}
		injectOnceMu.Unlock()

		payload := map[string]any{"summary": fmt.Sprintf("pass-%d", callNum)}
		if strings.Contains(r.URL.Path, "messages") {
			writeAnthropicAutoReviewResp(w, payload)
		} else {
			writeOpenAIAutoReviewResp(w, payload)
		}
	}))
	defer drainSrv.Close()

	svcDrain, cfgDrain, _ := buildPhase10AutoReviewService(t, drainSrv.URL, drainSrv.URL, nil)
	cfgDrain.AutoReview.MaxReviewers = 1
	cfgDrain.AutoReview.MaxConcurrentWorkspaces = 1

	polMain, err = config.ResolveWorkspacePolicyStrict(cfgDrain, wsMain)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict main: %v", err)
	}
	polSib1, err := config.ResolveWorkspacePolicyStrict(cfgDrain, wsSib1)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict sib1: %v", err)
	}
	polSib2, err := config.ResolveWorkspacePolicyStrict(cfgDrain, wsSib2)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict sib2: %v", err)
	}

	baseT := time.Now().UTC().Add(-10 * time.Second)
	_, err = svcDrain.AutoReviewStore().RecordLocalChange(polMain.WorkspaceHash, polMain.CanonicalWorkspace, "revsnap_v1:gen_1", []string{"pkg/calc/calc.go"}, 6, baseT)
	if err != nil {
		t.Fatalf("RecordLocalChange main: %v", err)
	}
	_, err = svcDrain.AutoReviewStore().RecordLocalChange(polSib1.WorkspaceHash, polSib1.CanonicalWorkspace, "revsnap_v1:sib1", []string{"pkg/calc/calc.go"}, 6, baseT.Add(1*time.Second))
	if err != nil {
		t.Fatalf("RecordLocalChange sib1: %v", err)
	}
	_, err = svcDrain.AutoReviewStore().RecordLocalChange(polSib2.WorkspaceHash, polSib2.CanonicalWorkspace, "revsnap_v1:sib2", []string{"pkg/calc/calc.go"}, 6, baseT.Add(2*time.Second))
	if err != nil {
		t.Fatalf("RecordLocalChange sib2: %v", err)
	}

	// Deterministic in-process successor launcher: tracks every automatic wakeup with ZERO external events.
	var spawned []string
	var spawnSuccessor func(nextWS string) error
	spawnSuccessor = func(nextWS string) error {
		spawned = append(spawned, nextWS)
		if len(spawned) > 10 {
			return errors.New("unexpected unbounded successor loop")
		}
		_, err := svcDrain.RunAutoReviewWorkerPass(ctx, nextWS, "", spawnSuccessor)
		return err
	}

	// Launch ONLY the initial worker on wsMain; successor handoff must drain all 4 generations of wsMain + wsSib1 + wsSib2!
	if _, err := svcDrain.RunAutoReviewWorkerPass(ctx, wsMain, "", spawnSuccessor); err != nil {
		t.Fatalf("RunAutoReviewWorkerPass initial failed: %v", err)
	}

	if len(spawned) < 3 {
		t.Fatalf("expected at least 3 automatic successor worker wakeups (gen3/4 on wsMain + sib1 + sib2), got %d: %v", len(spawned), spawned)
	}

	// Verify ALL 3 workspaces reached their final PendingGeneration and ZERO pending work remains!
	for name, pol := range map[string]*config.ResolvedWorkspacePolicy{"main": polMain, "sib1": polSib1, "sib2": polSib2} {
		st, lerr := svcDrain.AutoReviewStore().LoadStateArtifactFree(pol.WorkspaceHash)
		if lerr != nil {
			t.Fatalf("load state %s: %v", name, lerr)
		}
		if st.CompletedGeneration < st.PendingGeneration {
			t.Fatalf("workspace %s stranded: completed=%d < pending=%d", name, st.CompletedGeneration, st.PendingGeneration)
		}
		if st.ActiveClaim != nil || st.QueuedBusy {
			t.Fatalf("workspace %s should have no active claim or queued_busy after drain: claim=%+v busy=%v", name, st.ActiveClaim, st.QueuedBusy)
		}
		if st.LatestReview == nil || !st.LatestReview.DigestVerified || st.LatestReview.Status != "completed" {
			t.Fatalf("workspace %s missing completed digest-verified LatestReview: %+v", name, st.LatestReview)
		}
	}
	if mainState, _ := svcDrain.AutoReviewStore().LoadStateArtifactFree(polMain.WorkspaceHash); mainState.CompletedGeneration != 4 {
		t.Fatalf("expected wsMain to drain all 4 generations (> maxPassesPerWorker=2), got completed=%d pending=%d", mainState.CompletedGeneration, mainState.PendingGeneration)
	}
	if rem, ferr := svcDrain.AutoReviewStore().FindNextPendingWorkspace(time.Now().UTC()); ferr != nil || rem != nil {
		t.Fatalf("expected zero remaining pending workspaces after drain, got rem=%+v err=%v", rem, ferr)
	}
}

func TestLocalAutoReviewEgressLocalOnlyDegradesHonestly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := initAutoReviewGitRepo(t)
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Mod(a, b int) int { return a % b }",
	}, "\n")+"\n")

	var outboundCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outboundCalls.Add(1)
		writeOpenAIAutoReviewResp(w, map[string]any{"summary": "should never be called"})
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase10AutoReviewService(t, srv.URL, srv.URL, nil)
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	cfg.Projects[normWS] = config.ProjectConfig{
		EgressPolicy: &config.EgressPolicy{
			LocalOnly: true,
		},
	}

	rep, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("local_only egress block should degrade honestly without fatal error, got: %v", err)
	}
	if outboundCalls.Load() != 0 {
		t.Fatalf("local_only egress policy MUST block all remote/non-ollama providers with 0 outbound calls, got %d", outboundCalls.Load())
	}
	if rep.Status != "provider_unavailable" {
		t.Fatalf("expected status=provider_unavailable, got %q", rep.Status)
	}
	if rep.ReasoningStatus != types.ReasoningStatusProviderUnavailable || rep.ReasoningStatus.Label() != "Provider Unavailable" {
		t.Fatalf("expected ReasoningStatus Provider Unavailable, got %q (%q)", rep.ReasoningStatus, rep.ReasoningStatus.Label())
	}
	if len(rep.StaticFacts) == 0 {
		t.Fatalf("expected StaticFacts to be preserved when degraded to Provider Unavailable")
	}
	if rep.CostUSD != 0 || !rep.DigestVerified {
		t.Fatalf("expected CostUSD=0 and DigestVerified=true, got cost=%v verified=%v", rep.CostUSD, rep.DigestVerified)
	}
}

func TestLocalAutoReviewDebounceStaticOnlyAndSlotReaping(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := initAutoReviewGitRepo(t)
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Pow(a, b int) int {",
		"\tout := 1",
		"\tfor i := 0; i < b; i++ {",
		"\t\tout *= a",
		"\t}",
		"\treturn out",
		"}",
	}, "\n")+"\n")

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		if strings.Contains(r.URL.Path, "messages") {
			writeAnthropicAutoReviewResp(w, map[string]any{"summary": "ok"})
		} else {
			writeOpenAIAutoReviewResp(w, map[string]any{"summary": "ok"})
		}
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase10AutoReviewService(t, srv.URL, srv.URL, nil)
	cfg.AutoReview.DebounceSeconds = config.IntPtr(15)
	cfg.AutoReview.MinChangedLines = 3
	cfg.AutoReview.MaxConcurrentWorkspaces = 1

	// 1. Debounce scheduling via RecordHookEditAndPollAdvisory (Antigravity host -> external openai + anthropic families):
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h1, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{WorkspacePath: ws, HostFormat: "antigravity", Now: t0})
	if err != nil {
		t.Fatalf("h1 failed: %v", err)
	}
	if !h1.ShouldTriggerWorker || h1.Debounced || h1.Generation != 1 {
		t.Fatalf("expected first edit to trigger worker without debounce, got %+v", h1)
	}
	// Second edit 3s later (< 15s debounce) -> Debounced=true, ShouldTriggerWorker=false!
	h2, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{WorkspacePath: ws, HostFormat: "antigravity", Now: t0.Add(3 * time.Second)})
	if err != nil {
		t.Fatalf("h2 failed: %v", err)
	}
	if !h2.Debounced || h2.ShouldTriggerWorker || h2.Generation != 2 {
		t.Fatalf("expected second edit within 15s cooldown to be debounced, got %+v", h2)
	}
	// Third edit 20s after h2 (>= 15s debounce) -> Debounced=false, ShouldTriggerWorker=true!
	h3, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{WorkspacePath: ws, HostFormat: "antigravity", Now: t0.Add(23 * time.Second)})
	if err != nil {
		t.Fatalf("h3 failed: %v", err)
	}
	if h3.Debounced || !h3.ShouldTriggerWorker || h3.Generation != 3 {
		t.Fatalf("expected third edit after cooldown to trigger worker, got %+v", h3)
	}

	// 2. Explicit StaticOnly=true and AdaptiveProjectReasoning=false stay $0 static_only (0 HTTP calls).
	repStatic, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		StaticOnly:    true,
		Trigger:       "cli_review",
	})
	if err != nil || repStatic.Status != "static_only" || repStatic.ReasoningStatus != types.ReasoningStatusStaticOnly || httpCalls.Load() != 0 {
		t.Fatalf("expected static_only with 0 calls, got rep=%+v calls=%d err=%v", repStatic, httpCalls.Load(), err)
	}
	cfg.Defaults.AdaptiveProjectReasoning = config.BoolPtr(false)
	repDisabledAdapt, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "stop",
		Force:         true,
	})
	if err != nil || repDisabledAdapt.Status != "static_only" || httpCalls.Load() != 0 {
		t.Fatalf("expected AdaptiveProjectReasoning=false to stay static_only with 0 calls, got rep=%+v calls=%d err=%v", repDisabledAdapt, httpCalls.Load(), err)
	}
	cfg.Defaults.AdaptiveProjectReasoning = nil

	// 3. Global slot saturation -> queued_busy; dead-PID slot reaped automatically on next pass!
	livePID := os.Getpid()
	deadPID := 999999
	alivePIDs := map[int]bool{livePID: true, deadPID: true}
	svc.AutoReviewStore().SetPIDAlive(func(pid int) bool { return alivePIDs[pid] })

	acquired, _, err := svc.AutoReviewStore().AcquireGlobalSlot("otherws0001", "/tmp/other", "arw_other001", deadPID, 5*time.Minute, 1, time.Time{})
	if err != nil || !acquired {
		t.Fatalf("pre-occupy global slot failed: acquired=%v err=%v", acquired, err)
	}
	busyRep, err := svc.RunAutoReviewWorkerPass(ctx, ws, "", nil)
	if err != nil {
		t.Fatalf("RunAutoReviewWorkerPass when slot full failed: %v", err)
	}
	if busyRep.Status != "queued_busy" {
		t.Fatalf("expected status=queued_busy when global slot full, got %q", busyRep.Status)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("queued_busy worker must make 0 HTTP calls, got %d", httpCalls.Load())
	}

	// Mark other PID dead -> next RunAutoReviewWorkerPass MUST reap dead slot and complete review!
	alivePIDs[deadPID] = false
	doneRep, err := svc.RunAutoReviewWorkerPass(ctx, ws, "", nil)
	if err != nil {
		t.Fatalf("RunAutoReviewWorkerPass after dead PID reap failed: %v", err)
	}
	if doneRep.Status != "completed" || doneRep.ReasoningStatus != types.ReasoningStatusMultiModel {
		t.Fatalf("expected completed/multi_model after reaping dead slot, got %s/%s (%s)", doneRep.Status, doneRep.ReasoningStatus, doneRep.ReasoningWhy)
	}
	if httpCalls.Load() != 2 {
		t.Fatalf("expected 2 cross-family calls after reaping dead slot, got %d", httpCalls.Load())
	}
}

func TestPhase10AutoReviewOwnershipBusySkipsProviderCalls_F003(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := initAutoReviewGitRepo(t)
	writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
		"package calc",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Double(x int) int { return x * 2 }",
	}, "\n")+"\n")

	var providerCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		payload := map[string]any{"summary": "checked"}
		if strings.Contains(r.URL.Path, "messages") {
			writeAnthropicAutoReviewResp(w, payload)
		} else {
			writeOpenAIAutoReviewResp(w, payload)
		}
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase10AutoReviewService(t, srv.URL, srv.URL, nil)
	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}

	// Another live worker holds workspace ownership.
	tok, _, claimed, _, err := svc.AutoReviewStore().ClaimPendingReview(
		pol.WorkspaceHash,
		pol.CanonicalWorkspace,
		"revsnap_v1:active",
		os.Getpid(),
		2*time.Minute,
		time.Time{},
	)
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview failed: claimed=%v err=%v", claimed, err)
	}

	// Concurrent unowned RunLocalAutoReviewDetailed MUST observe OwnershipBusy=true with ZERO provider calls!
	busyRes, err := svc.RunLocalAutoReviewDetailed(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "cli_review",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("RunLocalAutoReviewDetailed while busy failed: %v", err)
	}
	if !busyRes.OwnershipBusy || busyRes.IncrementalCostUSD != 0 {
		t.Fatalf("expected OwnershipBusy=true and IncrementalCostUSD=0, got %+v", busyRes)
	}
	if busyRes.Report == nil || busyRes.Report.Status != "running" {
		t.Fatalf("expected busy report status=running, got %+v", busyRes.Report)
	}
	if providerCalls.Load() != 0 {
		t.Fatalf("F-003 violated: concurrent RunLocalAutoReviewDetailed while claimed made %d provider call(s), want 0", providerCalls.Load())
	}

	// Legacy RunLocalAutoReview also skips providers cleanly without error.
	busyRep, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "cli_review",
		CallerFamily:  "google",
	})
	if err != nil || busyRep == nil || busyRep.Status != "running" {
		t.Fatalf("expected RunLocalAutoReview busy status=running without error, got rep=%+v err=%v", busyRep, err)
	}
	if providerCalls.Load() != 0 {
		t.Fatalf("F-003 violated: concurrent RunLocalAutoReview made %d provider call(s), want 0", providerCalls.Load())
	}

	// Release active claim -> subsequent unowned RunLocalAutoReviewDetailed claims, executes, and releases cleanly.
	if err := svc.AutoReviewStore().ReleaseClaim(pol.WorkspaceHash, tok, false, time.Time{}); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}
	doneRes, err := svc.RunLocalAutoReviewDetailed(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "cli_review",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("RunLocalAutoReviewDetailed after release failed: %v", err)
	}
	if doneRes.OwnershipBusy || doneRes.Report == nil || doneRes.Report.Status != "completed" {
		t.Fatalf("expected completed review after claim release, got %+v", doneRes)
	}
	if providerCalls.Load() != 2 {
		t.Fatalf("expected 2 provider calls after release, got %d", providerCalls.Load())
	}
	stAfter, err := svc.AutoReviewStore().LoadStateArtifactFree(pol.WorkspaceHash)
	if err != nil || stAfter.ActiveClaim != nil {
		t.Fatalf("expected locally acquired claim to be released after completion, got state=%+v err=%v", stAfter, err)
	}
}

func TestPhase10AutoReviewDetachedWorkerHostFamilyExclusion_F006(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	ctx := context.Background()

	wsClaude := initAutoReviewGitRepo(t)
	wsAntigravity := initAutoReviewGitRepo(t)
	for _, ws := range []string{wsClaude, wsAntigravity} {
		writeAutoReviewFile(t, ws, "pkg/calc/calc.go", strings.Join([]string{
			"package calc",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func Triple(x int) int { return x * 3 }",
		}, "\n")+"\n")
	}

	var mu sync.Mutex
	callsByModel := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&bodyMap)
		modelName, _ := bodyMap["model"].(string)
		mu.Lock()
		callsByModel[modelName]++
		mu.Unlock()
		payload := map[string]any{"summary": "checked by " + modelName}
		if strings.Contains(r.URL.Path, "messages") {
			writeAnthropicAutoReviewResp(w, payload)
		} else {
			writeOpenAIAutoReviewResp(w, payload)
		}
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase10AutoReviewService(t, srv.URL, srv.URL, nil)
	cfg.AutoReview.DebounceSeconds = config.IntPtr(0)
	cfg.AutoReview.MaxReviewers = 2
	cfg.AutoReview.MaxConcurrentWorkspaces = 1
	cfg.Providers["google_mock"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "test-google-key",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 10,
	}
	cfg.Models = append(cfg.Models, types.ModelConfig{
		Alias:     "gemini-reviewer",
		Family:    "google",
		Provider:  "google_mock",
		Engine:    "multi-provider",
		Model:     "gemini-2.5-pro",
		APIFormat: config.APIFormatOpenAIChat,
		Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
	})
	// Re-register aliases on the service engine registry so gemini-reviewer resolves cleanly.
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc = New(cfg, svc.store, reg, pb)

	t0 := time.Date(2026, 12, 9, 14, 0, 0, 0, time.UTC)
	if _, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{
		WorkspacePath: wsClaude,
		EditedPaths:   []string{"pkg/calc/calc.go"},
		HostFormat:    "claude",
		Now:           t0,
	}); err != nil {
		t.Fatalf("RecordHookEditAndPollAdvisory wsClaude: %v", err)
	}
	if _, err := svc.RecordHookEditAndPollAdvisory(ctx, HookEditNotice{
		WorkspacePath: wsAntigravity,
		EditedPaths:   []string{"pkg/calc/calc.go"},
		HostFormat:    "antigravity",
		Now:           t0.Add(time.Second),
	}); err != nil {
		t.Fatalf("RecordHookEditAndPollAdvisory wsAntigravity: %v", err)
	}

	var drained []string
	var spawnSuccessor func(nextWS string) error
	spawnSuccessor = func(nextWS string) error {
		drained = append(drained, nextWS)
		if len(drained) > 4 {
			return errors.New("unexpected successor loop")
		}
		_, err := svc.RunAutoReviewWorkerPass(ctx, nextWS, "", spawnSuccessor)
		return err
	}

	repClaude, err := svc.RunAutoReviewWorkerPass(ctx, wsClaude, "", spawnSuccessor)
	if err != nil {
		t.Fatalf("RunAutoReviewWorkerPass wsClaude failed: %v", err)
	}
	if len(drained) != 1 {
		t.Fatalf("expected 1 successor drain for wsAntigravity, got %v", drained)
	}

	polAG, err := config.ResolveWorkspacePolicyStrict(cfg, wsAntigravity)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict wsAntigravity: %v", err)
	}
	stAG, err := svc.AutoReviewStore().LoadStateArtifactFree(polAG.WorkspaceHash)
	if err != nil || stAG.LatestReview == nil {
		t.Fatalf("expected persisted LatestReview on successor wsAntigravity, got %+v err=%v", stAG, err)
	}
	repAG := stAG.LatestReview

	// Claude workspace MUST exclude anthropic (claude-sonnet-4-6) and include openai + google.
	for _, fam := range repClaude.ProviderFamilies {
		if fam == "anthropic" {
			t.Fatalf("F-006 violated: Claude host workspace included same-family anthropic reviewer: %v", repClaude.ProviderFamilies)
		}
	}
	if !containsString(repClaude.ProviderFamilies, "openai") || !containsString(repClaude.ProviderFamilies, "google") {
		t.Fatalf("expected openai + google on Claude workspace, got %v", repClaude.ProviderFamilies)
	}

	// Antigravity successor workspace MUST exclude google (gemini-2.5-pro) and include openai + anthropic.
	for _, fam := range repAG.ProviderFamilies {
		if fam == "google" {
			t.Fatalf("F-006 violated: Antigravity successor workspace included same-family google reviewer: %v", repAG.ProviderFamilies)
		}
	}
	if !containsString(repAG.ProviderFamilies, "openai") || !containsString(repAG.ProviderFamilies, "anthropic") {
		t.Fatalf("expected openai + anthropic on Antigravity successor workspace, got %v", repAG.ProviderFamilies)
	}

	mu.Lock()
	defer mu.Unlock()
	if callsByModel["claude-sonnet-4-6"] != 1 || callsByModel["gemini-2.5-pro"] != 1 || callsByModel["gpt-5.4"] != 2 {
		t.Fatalf("unexpected model call counts across Claude + Antigravity workspaces: %+v", callsByModel)
	}
}

func TestPhase10AutoReviewDeletedFileLineGrounding_F008(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := initAutoReviewGitRepo(t)

	// Commit two files that will be deleted (one staged via git rm, one unstaged via os.Remove).
	writeAutoReviewFile(t, ws, "pkg/calc/legacy_staged.go", strings.Join([]string{
		"package calc",
		"",
		"func OldStaged() int {",
		"\treturn 42",
		"}",
	}, "\n")+"\n")
	writeAutoReviewFile(t, ws, "pkg/calc/legacy_unstaged.go", strings.Join([]string{
		"package calc",
		"",
		"func OldUnstaged() int {",
		"\treturn 7",
		"}",
	}, "\n")+"\n")
	runAutoReviewGit(t, ws, "add", ".")
	runAutoReviewGit(t, ws, "commit", "-m", "add legacy files")

	runAutoReviewGit(t, ws, "rm", "pkg/calc/legacy_staged.go")
	if err := os.Remove(filepath.Join(ws, "pkg", "calc", "legacy_unstaged.go")); err != nil {
		t.Fatalf("remove unstaged file: %v", err)
	}

	// Verify snapshot captures exact preimage deletion hunk ranges for both deleted files.
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	snap, err := CollectLocalReviewSnapshot(ctx, sb, nil, 0)
	if err != nil {
		t.Fatalf("CollectLocalReviewSnapshot: %v", err)
	}
	if len(snap.DeletedLineRanges["pkg/calc/legacy_staged.go"]) == 0 ||
		len(snap.DeletedLineRanges["pkg/calc/legacy_unstaged.go"]) == 0 {
		t.Fatalf("expected captured DeletedLineRanges for deleted files, got %+v", snap.DeletedLineRanges)
	}

	openAISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeOpenAIAutoReviewResp(w, map[string]any{
			"summary": "Reviewed deleted files.",
			"confirmed_issues": []map[string]any{
				{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Deleted staged helper still had callers",
					"description":   "Cited line 3 inside 5-line deletion hunk.",
					"file_path":     "pkg/calc/legacy_staged.go",
					"line":          3,
					"suggested_fix": "Verify all callers migrated.",
				},
				{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Deleted unstaged helper still had callers",
					"description":   "Cited line 4 inside 5-line unstaged deletion hunk.",
					"file_path":     "pkg/calc/legacy_unstaged.go",
					"line":          4,
					"suggested_fix": "Verify all callers migrated.",
				},
				{
					"severity":      "MEDIUM",
					"category":      "bug",
					"title":         "File-level deletion note",
					"description":   "Line 0 file-level citation on deleted unstaged file.",
					"file_path":     "pkg/calc/legacy_unstaged.go",
					"line":          0,
					"suggested_fix": "Confirm removal is intentional.",
				},
				{
					"severity":      "HIGH",
					"category":      "bug",
					"title":         "Out-of-range deleted line citation",
					"description":   "Line 99 exceeds 5-line deletion hunk.",
					"file_path":     "pkg/calc/legacy_staged.go",
					"line":          99,
					"suggested_fix": "Ignore unsupported line.",
				},
				{
					"severity":      "MEDIUM",
					"category":      "bug",
					"title":         "Negative line citation on deleted file",
					"description":   "Line -2 is unsupported.",
					"file_path":     "pkg/calc/legacy_unstaged.go",
					"line":          -2,
					"suggested_fix": "Ignore negative line.",
				},
			},
			"suggested_improvements": []any{},
		})
	}))
	defer openAISrv.Close()

	svc, cfg, _ := buildPhase10AutoReviewService(t, openAISrv.URL, openAISrv.URL, nil)
	cfg.AutoReview.MaxReviewers = 1

	rep, err := svc.RunLocalAutoReview(ctx, LocalAutoReviewRequest{
		WorkspacePath: ws,
		Trigger:       "cli_review",
		CallerFamily:  "google",
	})
	if err != nil {
		t.Fatalf("RunLocalAutoReview failed: %v", err)
	}

	if len(rep.ConfirmedIssues) != 2 {
		t.Fatalf("expected exactly 2 confirmed deleted-file issues (staged line 3 + unstaged line 4), got %+v", rep.ConfirmedIssues)
	}
	confirmedSet := map[string]bool{}
	for _, iss := range rep.ConfirmedIssues {
		if !iss.Grounded {
			t.Fatalf("confirmed deleted-file issue must be Grounded=true: %+v", iss)
		}
		if iss.Line <= 0 {
			t.Fatalf("confirmed deleted-file issue must require positive line > 0, got %+v", iss)
		}
		confirmedSet[fmt.Sprintf("%s:%d", iss.FilePath, iss.Line)] = true
	}
	if !confirmedSet["pkg/calc/legacy_staged.go:3"] || !confirmedSet["pkg/calc/legacy_unstaged.go:4"] {
		t.Fatalf("expected both staged line 3 and unstaged line 4 in ConfirmedIssues, got %+v", rep.ConfirmedIssues)
	}

	if len(rep.SuggestedImprovements) != 3 {
		t.Fatalf("expected 3 ungrounded deleted-file citations (line 0, line 99, line -2) demoted to SuggestedImprovements, got %+v", rep.SuggestedImprovements)
	}
	demotedSet := map[string]bool{}
	for _, imp := range rep.SuggestedImprovements {
		if imp.Grounded {
			t.Fatalf("demoted deleted-file citation must have Grounded=false: %+v", imp)
		}
		demotedSet[fmt.Sprintf("%s:%d", imp.FilePath, imp.Line)] = true
	}
	for _, want := range []string{
		"pkg/calc/legacy_unstaged.go:0",
		"pkg/calc/legacy_staged.go:99",
		"pkg/calc/legacy_unstaged.go:-2",
	} {
		if !demotedSet[want] {
			t.Fatalf("expected demoted ungrounded citation %s in SuggestedImprovements, got %+v", want, rep.SuggestedImprovements)
		}
	}
}
