package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func runP10FixGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(sandbox.HardenedGitEnv(),
		"GIT_AUTHOR_NAME=CrossVerify Fix Test",
		"GIT_AUTHOR_EMAIL=fix-test@crossverify.local",
		"GIT_COMMITTER_NAME=CrossVerify Fix Test",
		"GIT_COMMITTER_EMAIL=fix-test@crossverify.local",
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return string(out)
}

func writeP10FixFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", full, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", full, err)
	}
	return full
}

func initP10FixGoRepo(t *testing.T, branch string) string {
	t.Helper()
	dir := t.TempDir()
	runP10FixGit(t, dir, "init", "-b", "main")
	runP10FixGit(t, dir, "config", "user.name", "CrossVerify Fix Test")
	runP10FixGit(t, dir, "config", "user.email", "fix-test@crossverify.local")
	runP10FixGit(t, dir, "config", "commit.gpgsign", "false")

	writeP10FixFile(t, dir, "go.mod", "module example.com/p10fix\n\ngo 1.24\n")
	writeP10FixFile(t, dir, "calc.go", strings.Join([]string{
		"package p10fix",
		"",
		"func Divide(a, b int) int {",
		"\tif b == 0 {",
		"\t\treturn 0",
		"\t}",
		"\treturn a / b",
		"}",
	}, "\n")+"\n")
	runP10FixGit(t, dir, "add", ".")
	runP10FixGit(t, dir, "commit", "-m", "initial")
	if branch != "" && branch != "main" {
		runP10FixGit(t, dir, "checkout", "-b", branch)
	}
	return dir
}

func writeP10FixOpenAIResp(w http.ResponseWriter, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"id": "chatcmpl-p10-fix",
		"choices": []map[string]any{{
			"index":         0,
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

func writeP10FixAnthropicResp(w http.ResponseWriter, payload any) {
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

func TestPhase10HookReviewBusyWorkspaceZeroProviderCalls_F003(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")
	repo := initP10FixGoRepo(t, "feat/cli-busy")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
		"package p10fix",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Add(a, b int) int { return a + b }",
	}, "\n")+"\n")

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		writeP10FixOpenAIResp(w, map[string]any{"summary": "ok"})
	}))
	defer srv.Close()

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(cfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:         config.BoolPtr(true),
			MinChangedLines: 2,
			MaxReviewers:    1,
		},
		Providers: map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/v1",
				APIKey:                "test-openai-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		},
		Models: []types.ModelConfig{{
			Alias:     "gpt-rev",
			Family:    "openai",
			Provider:  "openai_mock",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.02},
		}},
	}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	autoStore := session.NewAutoReviewStore(sessDir)
	tok, _, claimed, _, err := autoStore.ClaimPendingReview(wsHash, canonWS, "revsnap_v1:busy", os.Getpid(), 2*time.Minute, time.Time{})
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview failed: claimed=%v err=%v", claimed, err)
	}

	// Concurrent `crossverify review --json` MUST exit cleanly with status="running" and 0 HTTP calls!
	var jsonOut, jsonErr bytes.Buffer
	if code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader(""), &jsonOut, &jsonErr); code != 0 {
		t.Fatalf("busy review --json failed: code=%d stderr=%s", code, jsonErr.String())
	}
	var busyRep types.AutoReviewReport
	if err := json.Unmarshal(jsonOut.Bytes(), &busyRep); err != nil {
		t.Fatalf("unmarshal busy review JSON: %v\n%s", err, jsonOut.String())
	}
	if busyRep.Status != "running" {
		t.Fatalf("expected busy status=running, got %+v", busyRep)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("F-003 violated: busy crossverify review --json made %d HTTP call(s), want 0", httpCalls.Load())
	}

	// Text mode also skips providers cleanly and indicates [BUSY].
	var textOut, textErr bytes.Buffer
	if code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader(""), &textOut, &textErr); code != 0 {
		t.Fatalf("busy review text failed: code=%d stderr=%s", code, textErr.String())
	}
	if !strings.Contains(textOut.String(), "[BUSY]") || !strings.Contains(textOut.String(), "running") {
		t.Fatalf("expected [BUSY] and status=running in text output, got:\n%s", textOut.String())
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("F-003 violated: busy crossverify review text made %d HTTP call(s), want 0", httpCalls.Load())
	}

	// Once released, `crossverify review --json` executes and completes cleanly.
	if err := autoStore.ReleaseClaim(wsHash, tok, false, time.Time{}); err != nil {
		t.Fatalf("ReleaseClaim: %v", err)
	}
	jsonOut.Reset()
	jsonErr.Reset()
	if code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader(""), &jsonOut, &jsonErr); code != 0 {
		t.Fatalf("post-release review --json failed: code=%d stderr=%s", code, jsonErr.String())
	}
	var doneRep types.AutoReviewReport
	if err := json.Unmarshal(jsonOut.Bytes(), &doneRep); err != nil {
		t.Fatalf("unmarshal done review JSON: %v", err)
	}
	if doneRep.Status != "completed" || !doneRep.DigestVerified || httpCalls.Load() != 1 {
		t.Fatalf("expected completed review with 1 HTTP call after release, got rep=%+v calls=%d", doneRep, httpCalls.Load())
	}
}

func TestPhase10HookReviewStopEditDuringRunWakesSuccessor_F004(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

	repo := initP10FixGoRepo(t, "feat/stop-wake")
	canonWS, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
		"package p10fix",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Gen1() int { return 1 }",
	}, "\n")+"\n")

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")

	var spawnedMu sync.Mutex
	type spawnRec struct{ ws, sess, cfg, tok string }
	var spawns []spawnRec
	origSpawn := spawnDetachedWorkerHook
	spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
		spawnedMu.Lock()
		spawns = append(spawns, spawnRec{ws: workspacePath, sess: sDir, cfg: cPath, tok: ownerToken})
		spawnedMu.Unlock()
		return nil
	}
	t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

	origWaitFn := stopHookWaitDurationHook
	stopHookWaitDurationHook = func(waitSeconds int) time.Duration { return 5 * time.Second }
	t.Cleanup(func() { stopHookWaitDurationHook = origWaitFn })

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := httpCalls.Add(1)
		if n == 1 {
			// Simulate a concurrent PostToolUse edit arriving DURING the inline Stop review!
			writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
				"package p10fix",
				"",
				"func Divide(a, b int) int {",
				"\treturn a / b",
				"}",
				"func Gen2() int { return 2 }",
			}, "\n")+"\n")
			ptPayload, _ := json.Marshal(map[string]any{
				"hook_event_name": "PostToolUse",
				"session_id":      "sess-stop-wake",
				"cwd":             repo,
				"tool_name":       "Edit",
				"tool_input":      map[string]any{"file_path": filepath.Join(repo, "calc.go")},
			})
			var ptOut, ptErr bytes.Buffer
			if code := runHookPostTool(context.Background(), []string{
				"--format", "claude",
				"--config", cfgPath,
				"--sessions-dir", sessDir,
			}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
				t.Errorf("mid-stop PostToolUse failed: code=%d err=%s", code, ptErr.String())
			}
		}
		writeP10FixOpenAIResp(w, map[string]any{"summary": "checked"})
	}))
	defer srv.Close()

	if err := config.Save(cfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:                 config.BoolPtr(true),
			DebounceSeconds:         config.IntPtr(0),
			MinChangedLines:         2,
			MaxReviewers:            1,
			HookWaitSeconds:         config.IntPtr(5),
			MaxConcurrentWorkspaces: 1,
		},
		Providers: map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/v1",
				APIKey:                "test-openai-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		},
		Models: []types.ModelConfig{{
			Alias:     "gpt-rev",
			Family:    "openai",
			Provider:  "openai_mock",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
		}},
	}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// 1. Run inline Stop: PostToolUse fired mid-flight (saw live claim, did NOT spawn),
	// and Stop's releaseAndWakePendingAutoReview MUST automatically spawn the successor worker!
	stopPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "Stop",
		"session_id":      "sess-stop-wake",
		"cwd":             repo,
	})
	var stopOut, stopErr bytes.Buffer
	if code := runHookStop(context.Background(), []string{
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(stopPayload), &stopOut, &stopErr); code != 0 {
		t.Fatalf("hook stop failed: code=%d stderr=%s", code, stopErr.String())
	}

	spawnedMu.Lock()
	if len(spawns) != 1 || spawns[0].ws != canonWS {
		spawnedMu.Unlock()
		t.Fatalf("F-004 violated: expected exactly 1 automatic successor spawn for %q after inline Stop edit, got %+v", canonWS, spawns)
	}
	handoff := spawns[0]
	spawns = nil
	spawnedMu.Unlock()

	autoStore := session.NewAutoReviewStore(sessDir)
	stMid, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree after Stop: %v", err)
	}
	if stMid.PendingGeneration <= stMid.CompletedGeneration || stMid.ActiveClaim != nil {
		t.Fatalf("expected PendingGeneration > CompletedGeneration and released ActiveClaim before successor runs, got %+v", stMid)
	}

	// 2. Run the spawned worker -> completes generation 2 cleanly with zero further spawns.
	var wOut, wErr bytes.Buffer
	if code := runHookAutoReviewWorker(context.Background(), []string{
		"--workspace", handoff.ws,
		"--config", handoff.cfg,
		"--sessions-dir", handoff.sess,
	}, &wOut, &wErr); code != 0 {
		t.Fatalf("successor hook auto-review-worker failed: code=%d stderr=%s", code, wErr.String())
	}

	stDone, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree after worker: %v", err)
	}
	if stDone.CompletedGeneration != stDone.PendingGeneration || stDone.CompletedGeneration < 2 {
		t.Fatalf("expected successor worker to drain pending generation >=2, got completed=%d pending=%d", stDone.CompletedGeneration, stDone.PendingGeneration)
	}
	spawnedMu.Lock()
	if len(spawns) != 0 {
		spawnedMu.Unlock()
		t.Fatalf("expected zero further spawns after queue drained, got %+v", spawns)
	}
	spawnedMu.Unlock()

	// 3. Also prove that an edit arriving AFTER CompleteClaim (between CompleteClaim and ReleaseClaim)
	// is caught by releaseAndWakePendingAutoReview without needing NeedsFollowUp=true!
	tok, gen, claimed, _, err := autoStore.ClaimPendingReview(wsHash, canonWS, "revsnap_v1:between", os.Getpid(), time.Minute, time.Time{})
	if err != nil || !claimed {
		t.Fatalf("ClaimPendingReview between test: claimed=%v err=%v", claimed, err)
	}
	needsFU, _, err := autoStore.CompleteClaim(wsHash, tok, &types.AutoReviewReport{
		SchemaVersion:   types.AutoReviewSchemaVersion,
		WorkspaceHash:   wsHash,
		WorkspacePath:   canonWS,
		SnapshotID:      "revsnap_v1:between",
		Generation:      gen,
		Status:          "completed",
		ReasoningStatus: types.ReasoningStatusSingleModel,
		CreatedAt:       time.Now().UTC(),
	}, time.Time{})
	if err != nil || needsFU {
		t.Fatalf("expected CompleteClaim with needsFU=false, got needsFU=%v err=%v", needsFU, err)
	}
	if _, err := autoStore.RecordLocalChangeWithHost(wsHash, canonWS, "revsnap_v1:after_complete", []string{"calc.go"}, 4, "claude-code", "anthropic", time.Now().UTC()); err != nil {
		t.Fatalf("RecordLocalChangeWithHost between CompleteClaim and ReleaseClaim: %v", err)
	}
	if err := releaseAndWakePendingAutoReview(autoStore, wsHash, tok, false, false, true, canonWS, sessDir, cfgPath); err != nil {
		t.Fatalf("releaseAndWakePendingAutoReview: %v", err)
	}
	spawnedMu.Lock()
	defer spawnedMu.Unlock()
	if len(spawns) != 1 || spawns[0].ws != canonWS {
		t.Fatalf("expected releaseAndWakePendingAutoReview to catch post-CompleteClaim edit and wake %q, got %+v", canonWS, spawns)
	}
}

func TestPhase10HookReviewCacheHitPreservesDigest_F005(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "google")
	repo := initP10FixGoRepo(t, "feat/cli-cache-digest")
	writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
		"package p10fix",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Sub(a, b int) int { return a - b }",
	}, "\n")+"\n")

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		writeP10FixOpenAIResp(w, map[string]any{"summary": "Initial verified review."})
	}))
	defer srv.Close()

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(cfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:         config.BoolPtr(true),
			MinChangedLines: 2,
			MaxReviewers:    1,
		},
		Providers: map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/v1",
				APIKey:                "test-openai-key",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		},
		Models: []types.ModelConfig{{
			Alias:     "gpt-rev",
			Family:    "openai",
			Provider:  "openai_mock",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.025},
		}},
	}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	// First `crossverify review --json` runs provider once and writes digest-verified report.
	var out1, err1 bytes.Buffer
	if code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader(""), &out1, &err1); code != 0 {
		t.Fatalf("first review --json failed: code=%d stderr=%s", code, err1.String())
	}
	var rep1 types.AutoReviewReport
	if err := json.Unmarshal(out1.Bytes(), &rep1); err != nil {
		t.Fatalf("unmarshal rep1: %v", err)
	}
	if !rep1.DigestVerified || !session.VerifyAutoReviewReportDigest(&rep1) || httpCalls.Load() != 1 {
		t.Fatalf("expected valid rep1 with 1 HTTP call, got rep1=%+v calls=%d", rep1, httpCalls.Load())
	}

	// Second `crossverify review --json` on identical snapshot MUST hit cache with ZERO provider calls
	// AND preserve identical canonical SHA-256 RecordDigest!
	var out2, err2 bytes.Buffer
	if code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader(""), &out2, &err2); code != 0 {
		t.Fatalf("second review --json failed: code=%d stderr=%s", code, err2.String())
	}
	var rep2 types.AutoReviewReport
	if err := json.Unmarshal(out2.Bytes(), &rep2); err != nil {
		t.Fatalf("unmarshal rep2: %v", err)
	}
	if httpCalls.Load() != 1 {
		t.Fatalf("cache hit must make ZERO additional provider calls, got %d", httpCalls.Load())
	}
	if !rep2.DigestVerified || !session.VerifyAutoReviewReportDigest(&rep2) {
		t.Fatalf("F-005 violated: cached JSON report failed canonical digest verification: %+v", rep2)
	}
	if rep2.Deduped || rep2.RecordDigest != rep1.RecordDigest || rep2.CostUSD != rep1.CostUSD {
		t.Fatalf("F-005 violated: cached report fields were mutated: rep2=%+v vs rep1=%+v", rep2, rep1)
	}

	// Human-readable output on cache hit shows [CACHED], $0.0000 incremental cost, Digest Verified: true.
	var textOut, textErr bytes.Buffer
	if code := Run(context.Background(), []string{
		"review",
		"--workspace", repo,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader(""), &textOut, &textErr); code != 0 {
		t.Fatalf("cached review text failed: code=%d stderr=%s", code, textErr.String())
	}
	txt := textOut.String()
	if !strings.Contains(txt, "[CACHED]") || !strings.Contains(txt, "$0.0000") || !strings.Contains(txt, "Digest Verified: true") {
		t.Fatalf("unexpected cached text output:\n%s", txt)
	}
	if httpCalls.Load() != 1 {
		t.Fatalf("cached text review must make ZERO additional provider calls, got %d", httpCalls.Load())
	}
}

func TestPhase10HookReviewPostToolAndDetachedWorkerHostExclusion_F006(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

	wsClaude := initP10FixGoRepo(t, "feat/host-claude")
	wsAG := initP10FixGoRepo(t, "feat/host-ag")
	for _, ws := range []string{wsClaude, wsAG} {
		writeP10FixFile(t, ws, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func Mul(a, b int) int { return a * b }",
		}, "\n")+"\n")
	}

	canonClaude, hashClaude, err := config.WorkspaceIdentity(wsClaude)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(wsClaude): %v", err)
	}
	canonAG, hashAG, err := config.WorkspaceIdentity(wsAG)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(wsAG): %v", err)
	}

	var mu sync.Mutex
	modelsHitByPath := map[string][]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var bodyMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&bodyMap)
		modelName, _ := bodyMap["model"].(string)
		mu.Lock()
		modelsHitByPath[r.URL.Path] = append(modelsHitByPath[r.URL.Path], modelName)
		mu.Unlock()
		payload := map[string]any{"summary": "ok"}
		if strings.Contains(r.URL.Path, "messages") {
			writeP10FixAnthropicResp(w, payload)
		} else {
			writeP10FixOpenAIResp(w, payload)
		}
	}))
	defer srv.Close()

	sessDir := t.TempDir()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := config.Save(cfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.DefaultAutonomyConfig(),
		AutoReview: config.AutoReviewConfig{
			Enabled:                 config.BoolPtr(true),
			DebounceSeconds:         config.IntPtr(0),
			MinChangedLines:         2,
			MaxReviewers:            2,
			MaxConcurrentWorkspaces: 1,
		},
		Providers: map[string]config.ProviderConfig{
			"openai_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/openai/v1",
				APIKey:                "test-openai",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
			"anthropic_mock": {
				Type:                  config.ProviderTypeAnthropic,
				BaseURL:               srv.URL + "/anthropic",
				APIKey:                "test-anthropic",
				APIFormat:             config.APIFormatAnthropicMessages,
				RequestTimeoutSeconds: 10,
			},
			"google_mock": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               srv.URL + "/google/v1",
				APIKey:                "test-google",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 10,
			},
		},
		Models: []types.ModelConfig{
			{
				Alias:     "gpt-rev",
				Family:    "openai",
				Provider:  "openai_mock",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			},
			{
				Alias:     "claude-rev",
				Family:    "anthropic",
				Provider:  "anthropic_mock",
				Engine:    "multi-provider",
				Model:     "claude-sonnet-4-6",
				APIFormat: config.APIFormatAnthropicMessages,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			},
			{
				Alias:     "gemini-rev",
				Family:    "google",
				Provider:  "google_mock",
				Engine:    "multi-provider",
				Model:     "gemini-2.5-pro",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			},
		},
	}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	var spawnedMu sync.Mutex
	var spawnedNext []string
	origSpawn := spawnDetachedWorkerHook
	spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
		spawnedMu.Lock()
		spawnedNext = append(spawnedNext, workspacePath)
		spawnedMu.Unlock()
		return nil
	}
	t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

	// 1. Claude PostToolUse records claude-code / anthropic provenance.
	ptClaude, _ := json.Marshal(map[string]any{
		"hook_event_name": "PostToolUse",
		"session_id":      "sess-claude-host",
		"cwd":             wsClaude,
		"tool_name":       "Edit",
		"tool_input":      map[string]any{"file_path": filepath.Join(wsClaude, "calc.go")},
	})
	var out, errBuf bytes.Buffer
	if code := runHookPostTool(context.Background(), []string{
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(ptClaude), &out, &errBuf); code != 0 {
		t.Fatalf("Claude PostToolUse failed: code=%d stderr=%s", code, errBuf.String())
	}

	autoStore := session.NewAutoReviewStore(sessDir)
	stClaudeInit, err := autoStore.LoadStateArtifactFree(hashClaude)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree wsClaude: %v", err)
	}
	if stClaudeInit.PendingHostClientName != "claude-code" || stClaudeInit.PendingCallerFamily != "anthropic" {
		t.Fatalf("expected claude-code/anthropic persisted on state, got (%q, %q)", stClaudeInit.PendingHostClientName, stClaudeInit.PendingCallerFamily)
	}

	// Verify detached worker argument builder includes --host-client & --caller-family fallback flags.
	workerArgs := buildDetachedAutoReviewWorkerArgs(canonClaude, sessDir, cfgPath, "", stClaudeInit.PendingHostClientName, stClaudeInit.PendingCallerFamily, 1)
	if !slices.Contains(workerArgs, "--host-client") || !slices.Contains(workerArgs, "claude-code") ||
		!slices.Contains(workerArgs, "--caller-family") || !slices.Contains(workerArgs, "anthropic") {
		t.Fatalf("expected detached worker args to carry host provenance flags, got %v", workerArgs)
	}

	// 2. Antigravity PostToolUse records antigravity / google provenance on wsAG.
	ptAG, _ := json.Marshal(map[string]any{
		"conversationId": "conv-ag-host",
		"workspacePaths": []string{wsAG},
		"hookEventName":  "PostToolUse",
		"toolCall": map[string]any{
			"name": "edit_file",
			"args": map[string]any{"Path": filepath.Join(wsAG, "calc.go")},
		},
	})
	out.Reset()
	errBuf.Reset()
	if code := runHookPostTool(context.Background(), []string{
		"--format", "antigravity",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(ptAG), &out, &errBuf); code != 0 {
		t.Fatalf("Antigravity PostToolUse failed: code=%d stderr=%s", code, errBuf.String())
	}
	stAGInit, err := autoStore.LoadStateArtifactFree(hashAG)
	if err != nil {
		t.Fatalf("LoadStateArtifactFree wsAG: %v", err)
	}
	if stAGInit.PendingHostClientName != "antigravity" || stAGInit.PendingCallerFamily != "google" {
		t.Fatalf("expected antigravity/google persisted on state, got (%q, %q)", stAGInit.PendingHostClientName, stAGInit.PendingCallerFamily)
	}

	// Clear recorded PostToolUse spawns before running detached worker on wsClaude.
	spawnedMu.Lock()
	spawnedNext = nil
	spawnedMu.Unlock()

	// 3. Run detached worker on wsClaude (CROSSVERIFY_HOST_FAMILY is empty!):
	// MUST exclude anthropic AND wake successor wsAG via shared releaseAndWakePendingAutoReview!
	if code := runHookAutoReviewWorker(context.Background(), []string{
		"--workspace", canonClaude,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("worker wsClaude failed: code=%d stderr=%s", code, errBuf.String())
	}

	stClaudeDone, err := autoStore.LoadStateArtifactFree(hashClaude)
	if err != nil || stClaudeDone.LatestReview == nil {
		t.Fatalf("expected LatestReview on wsClaude: %+v err=%v", stClaudeDone, err)
	}
	if slices.Contains(stClaudeDone.LatestReview.ProviderFamilies, "anthropic") {
		t.Fatalf("F-006 violated: Claude worker included anthropic family: %v", stClaudeDone.LatestReview.ProviderFamilies)
	}
	if !slices.Contains(stClaudeDone.LatestReview.ProviderFamilies, "openai") || !slices.Contains(stClaudeDone.LatestReview.ProviderFamilies, "google") {
		t.Fatalf("expected openai + google on Claude worker, got %v", stClaudeDone.LatestReview.ProviderFamilies)
	}

	spawnedMu.Lock()
	if len(spawnedNext) != 1 || spawnedNext[0] != canonAG {
		spawnedMu.Unlock()
		t.Fatalf("expected successor worker spawned for wsAG (%q), got %v", canonAG, spawnedNext)
	}
	spawnedMu.Unlock()

	// 4. Run the successor worker on wsAG -> MUST exclude google!
	if code := runHookAutoReviewWorker(context.Background(), []string{
		"--workspace", canonAG,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, &out, &errBuf); code != 0 {
		t.Fatalf("successor worker wsAG failed: code=%d stderr=%s", code, errBuf.String())
	}

	stAGDone, err := autoStore.LoadStateArtifactFree(hashAG)
	if err != nil || stAGDone.LatestReview == nil {
		t.Fatalf("expected LatestReview on wsAG: %+v err=%v", stAGDone, err)
	}
	if slices.Contains(stAGDone.LatestReview.ProviderFamilies, "google") {
		t.Fatalf("F-006 violated: Antigravity successor worker included google family: %v", stAGDone.LatestReview.ProviderFamilies)
	}
	if !slices.Contains(stAGDone.LatestReview.ProviderFamilies, "openai") || !slices.Contains(stAGDone.LatestReview.ProviderFamilies, "anthropic") {
		t.Fatalf("expected openai + anthropic on Antigravity successor worker, got %v", stAGDone.LatestReview.ProviderFamilies)
	}

	// 5. Fallback flags --host-client / --caller-family work when claim has empty host provenance.
	wsCodex := initP10FixGoRepo(t, "feat/host-codex")
	canonCodex, hashCodex, _ := config.WorkspaceIdentity(wsCodex)
	writeP10FixFile(t, wsCodex, "calc.go", strings.Join([]string{
		"package p10fix",
		"",
		"func Divide(a, b int) int {",
		"\treturn a / b",
		"}",
		"func Rem(a, b int) int { return a % b }",
	}, "\n")+"\n")
	if code := runHookAutoReviewWorker(context.Background(), []string{
		"--workspace", canonCodex,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
		"--host-client", "codex",
		"--caller-family", "openai",
	}, &out, &errBuf); code != 0 {
		t.Fatalf("codex fallback worker failed: code=%d stderr=%s", code, errBuf.String())
	}
	stCodexDone, err := autoStore.LoadStateArtifactFree(hashCodex)
	if err != nil || stCodexDone.LatestReview == nil {
		t.Fatalf("expected LatestReview on wsCodex: %+v err=%v", stCodexDone, err)
	}
	if slices.Contains(stCodexDone.LatestReview.ProviderFamilies, "openai") {
		t.Fatalf("F-006 violated: codex fallback flags failed to exclude openai: %v", stCodexDone.LatestReview.ProviderFamilies)
	}
	if !slices.Contains(stCodexDone.LatestReview.ProviderFamilies, "anthropic") || !slices.Contains(stCodexDone.LatestReview.ProviderFamilies, "google") {
		t.Fatalf("expected anthropic + google on Codex worker, got %v", stCodexDone.LatestReview.ProviderFamilies)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(modelsHitByPath["/openai/v1/chat/completions"]) != 2 {
		t.Fatalf("expected openai called twice (Claude + AG), got %v", modelsHitByPath["/openai/v1/chat/completions"])
	}
	if len(modelsHitByPath["/anthropic/v1/messages"]) != 2 {
		t.Fatalf("expected anthropic called twice (AG + Codex), got %v", modelsHitByPath["/anthropic/v1/messages"])
	}
	if len(modelsHitByPath["/google/v1/chat/completions"]) != 2 {
		t.Fatalf("expected google called twice (Claude + Codex), got %v", modelsHitByPath["/google/v1/chat/completions"])
	}
}

func runProductionMCPVerifyTaskCreate(
	t *testing.T,
	callerSessionID string,
	auditID string,
	grantID string,
	title string,
) (isErr bool, text string, resp transport.TasksResponse) {
	t.Helper()
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", callerSessionID)

	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	var mcpErrBuf bytes.Buffer
	mcpDone := make(chan int, 1)
	go func() {
		defer outW.Close()
		mcpDone <- runMCPWithEnv(ctx, inR, outW, &mcpErrBuf, os.Getenv)
	}()

	reader := bufio.NewReaderSize(outR, 256*1024)
	writeRPC := func(v any) {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal RPC: %v", err)
		}
		if _, err := io.WriteString(inW, string(b)+"\n"); err != nil {
			t.Fatalf("write RPC: %v", err)
		}
	}
	readRPC := func() map[string]any {
		line, err := reader.ReadBytes('\n')
		if err != nil {
			t.Fatalf("read RPC response failed: %v (stderr=%s)", err, mcpErrBuf.String())
		}
		var frame map[string]any
		if uerr := json.Unmarshal(bytes.TrimSpace(line), &frame); uerr != nil {
			t.Fatalf("unmarshal RPC response %q: %v", string(line), uerr)
		}
		return frame
	}

	writeRPC(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "claude-code", "version": "1.0"},
		},
	})
	initFrame := readRPC()
	if initFrame["error"] != nil {
		t.Fatalf("initialize RPC failed: %+v", initFrame)
	}
	writeRPC(map[string]any{
		"jsonrpc": "2.0",
		"method":  "notifications/initialized",
	})

	args := map[string]any{
		"action":            "create",
		"audit_id":          auditID,
		"title":             title,
		"affected_files":    []string{"calc.go"},
		"verification_mode": string(types.TaskVerifyIndependentReviewOnly),
	}
	if strings.TrimSpace(grantID) != "" {
		args["objective_grant_id"] = grantID
	}
	writeRPC(map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":      "verify_tasks",
			"arguments": args,
		},
	})
	callFrame := readRPC()

	_ = inW.Close()
	if code := <-mcpDone; code != 0 {
		t.Fatalf("runMCPWithEnv exited %d (stderr=%s)", code, mcpErrBuf.String())
	}
	_ = outR.Close()

	if callFrame["error"] != nil {
		t.Fatalf("unexpected top-level JSON-RPC error: %+v", callFrame)
	}
	resMap, _ := callFrame["result"].(map[string]any)
	isErr, _ = resMap["isError"].(bool)
	if content, ok := resMap["content"].([]any); ok && len(content) > 0 {
		if first, ok := content[0].(map[string]any); ok {
			text, _ = first["text"].(string)
		}
	}
	if !isErr && strings.TrimSpace(text) != "" {
		if err := json.Unmarshal([]byte(text), &resp); err != nil {
			t.Fatalf("decode TasksResponse %q: %v", text, err)
		}
	}
	return isErr, text, resp
}

func TestPhase10PerSessionHookIssuanceToProductionMCPLaunch_F001(t *testing.T) {
	repo := initP10FixGoRepo(t, "feat/f001-per-session-mcp")
	_, wsHash, err := config.WorkspaceIdentity(repo)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	sessDir := t.TempDir()
	cfgDir := t.TempDir()
	cfgPath := filepath.Join(cfgDir, "config.yaml")

	const secret = "f001-launcher-hook-secret"
	sum := sha256.Sum256([]byte(secret))
	secretSHA := hex.EncodeToString(sum[:])

	if err := config.Save(cfgPath, &config.RawConfig{
		Defaults: config.DefaultConfig().Defaults,
		Autonomy: config.AutonomyConfig{
			Mode:                     config.AutonomyModeCollaborative,
			TrustedHookHosts:         []string{"claude", "antigravity"},
			TrustedHookAuthSHA256:    secretSHA,
			ObjectiveGrantTTLMinutes: 120,
		},
	}); err != nil {
		t.Fatalf("config.Save: %v", err)
	}

	origOpPathFn := operatorConfigPathForLifecycleHook
	operatorConfigPathForLifecycleHook = func() (string, error) { return cfgPath, nil }
	t.Cleanup(func() { operatorConfigPathForLifecycleHook = origOpPathFn })

	origTTYHook := isInteractiveTerminalHook
	t.Cleanup(func() { isInteractiveTerminalHook = origTTYHook })

	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", "")
	t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", secret)

	// 1. Trusted launcher invokes `hook user-prompt --format claude` with session_id="sess-launch-42".
	claudePayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"session_id":      "sess-launch-42",
		"cwd":             repo,
		"prompt":          "Fix zero-division bug in calc.go",
	})
	var hookOut, hookErr bytes.Buffer
	if code := Run(context.Background(), []string{
		"hook", "user-prompt",
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(claudePayload), &hookOut, &hookErr); code != 0 {
		t.Fatalf("hook user-prompt failed: code=%d stderr=%s", code, hookErr.String())
	}

	leaseStore := session.NewExecutionLeaseStore(sessDir)
	grants, err := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
	if err != nil || len(grants) != 1 {
		t.Fatalf("expected 1 Claude session grant, got len=%d err=%v", len(grants), err)
	}
	claudeGrant := grants[0]
	if claudeGrant.HostSessionID != "sess-launch-42" || claudeGrant.IssuedBy != "host_authenticated_launcher" {
		t.Fatalf("unexpected Claude grant: %+v", claudeGrant)
	}

	// (a) Matching CROSSVERIFY_CALLER_SESSION_ID="sess-launch-42" -> SUCCEEDS as user_authorized_request.
	isErr, txt, resp := runProductionMCPVerifyTaskCreate(t, "sess-launch-42", claudeGrant.DefaultAuditID, claudeGrant.GrantID, "Task A matching session")
	if isErr || resp.Task == nil ||
		resp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
		resp.Task.ObjectiveGrantID != claudeGrant.GrantID {
		t.Fatalf("(a) expected user_authorized_request with matching session, got isErr=%v txt=%q resp=%+v", isErr, txt, resp)
	}

	// (b) Mismatched CROSSVERIFY_CALLER_SESSION_ID="sess-other" -> REJECTED.
	isErr, txt, _ = runProductionMCPVerifyTaskCreate(t, "sess-other", claudeGrant.DefaultAuditID, claudeGrant.GrantID, "Task B mismatched session")
	if !isErr || !strings.Contains(strings.ToLower(txt), "host session") {
		t.Fatalf("(b) expected host session rejection for mismatched session, got isErr=%v txt=%q", isErr, txt)
	}

	// (c) Missing CROSSVERIFY_CALLER_SESSION_ID="" -> REJECTED for session-bound grant.
	isErr, txt, _ = runProductionMCPVerifyTaskCreate(t, "", claudeGrant.DefaultAuditID, claudeGrant.GrantID, "Task C missing session")
	if !isErr || !strings.Contains(strings.ToLower(txt), "host session") {
		t.Fatalf("(c) expected host session rejection when CROSSVERIFY_CALLER_SESSION_ID is empty, got isErr=%v txt=%q", isErr, txt)
	}

	// (d) Workspace-bound TTY grant (HostSessionID == "") with CROSSVERIFY_CALLER_SESSION_ID="" -> SUCCEEDS.
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	var authOut, authErr bytes.Buffer
	if code := Run(context.Background(), []string{
		"authorize",
		"--workspace", repo,
		"--objective", "Workspace-bound TTY objective for calc.go",
		"--sessions-dir", sessDir,
		"--json",
	}, strings.NewReader("AUTHORIZE\n"), &authOut, &authErr); code != 0 {
		t.Fatalf("authorize TTY failed: code=%d stderr=%s", code, authErr.String())
	}
	var authJSON authorizeGrantJSON
	if uerr := json.Unmarshal(authOut.Bytes(), &authJSON); uerr != nil {
		t.Fatalf("unmarshal authorize JSON: %v\n%s", uerr, authOut.String())
	}
	ttyGrant, err := leaseStore.LoadObjectiveGrantArtifactFree(authJSON.ObjectiveGrantID)
	if err != nil || ttyGrant.HostSessionID != "" {
		t.Fatalf("expected workspace-bound TTY grant (HostSessionID empty), got %+v err=%v", ttyGrant, err)
	}
	isErr, txt, resp = runProductionMCPVerifyTaskCreate(t, "", ttyGrant.DefaultAuditID, ttyGrant.GrantID, "Task D workspace TTY grant")
	if isErr || resp.Task == nil ||
		resp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
		resp.Task.ObjectiveGrantID != ttyGrant.GrantID {
		t.Fatalf("(d) expected workspace-bound TTY grant to succeed with empty caller session, got isErr=%v txt=%q resp=%+v", isErr, txt, resp)
	}

	// 2. Antigravity `hook pre-invocation --format antigravity` with conversationId="conv-agy-99"
	//    -> production runMCPWithEnv with CROSSVERIFY_CALLER_SESSION_ID="conv-agy-99" succeeds.
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", "")
	agPayload, _ := json.Marshal(map[string]any{
		"conversationId": "conv-agy-99",
		"workspacePaths": []string{repo},
		"lastUserInput":  "Review and update calc.go error handling",
		"hookEventName":  "PreInvocation",
		"invocationNum":  0,
	})
	hookOut.Reset()
	hookErr.Reset()
	if code := Run(context.Background(), []string{
		"hook", "pre-invocation",
		"--format", "antigravity",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(agPayload), &hookOut, &hookErr); code != 0 {
		t.Fatalf("hook pre-invocation failed: code=%d stderr=%s", code, hookErr.String())
	}
	grants, err = leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
	if err != nil {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree: %v", err)
	}
	var agGrant *types.ObjectiveGrantRecord
	for _, g := range grants {
		if g.HostSessionID == "conv-agy-99" {
			agGrant = g
			break
		}
	}
	if agGrant == nil || agGrant.HostFormat != "antigravity" {
		t.Fatalf("expected Antigravity grant for conv-agy-99, got %+v", grants)
	}
	isErr, txt, resp = runProductionMCPVerifyTaskCreate(t, "conv-agy-99", agGrant.DefaultAuditID, agGrant.GrantID, "Task E Antigravity conv-agy-99")
	if isErr || resp.Task == nil ||
		resp.Task.TaskOriginClass != types.TaskOriginUserAuthorizedRequest ||
		resp.Task.ObjectiveGrantID != agGrant.GrantID {
		t.Fatalf("expected Antigravity conv-agy-99 grant to succeed via runMCPWithEnv, got isErr=%v txt=%q resp=%+v", isErr, txt, resp)
	}
	isErr, txt, _ = runProductionMCPVerifyTaskCreate(t, "conv-wrong", agGrant.DefaultAuditID, agGrant.GrantID, "Task E2 wrong conv")
	if !isErr || !strings.Contains(strings.ToLower(txt), "host session") {
		t.Fatalf("expected host session rejection for mismatched Antigravity session, got isErr=%v txt=%q", isErr, txt)
	}

	// 3. Authenticated prompt hook omitting session_id falls back to CROSSVERIFY_CALLER_SESSION_ID,
	//    while unauthenticated prompt hook with CROSSVERIFY_CALLER_SESSION_ID mints zero grants.
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", "sess-env-fallback-77")
	noSessPayload, _ := json.Marshal(map[string]any{
		"hook_event_name": "UserPromptSubmit",
		"cwd":             repo,
		"prompt":          "Launcher injected session fallback objective",
	})
	hookOut.Reset()
	hookErr.Reset()
	if code := Run(context.Background(), []string{
		"hook", "user-prompt",
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(noSessPayload), &hookOut, &hookErr); code != 0 {
		t.Fatalf("hook user-prompt fallback failed: code=%d stderr=%s", code, hookErr.String())
	}
	grants, err = leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
	if err != nil {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree after fallback: %v", err)
	}
	var fbGrant *types.ObjectiveGrantRecord
	for _, g := range grants {
		if g.HostSessionID == "sess-env-fallback-77" {
			fbGrant = g
			break
		}
	}
	if fbGrant == nil {
		t.Fatalf("expected authenticated hook omitting session_id to fall back to CROSSVERIFY_CALLER_SESSION_ID, got %+v", grants)
	}
	isErr, txt, resp = runProductionMCPVerifyTaskCreate(t, "sess-env-fallback-77", fbGrant.DefaultAuditID, fbGrant.GrantID, "Task F fallback session")
	if isErr || resp.Task == nil || resp.Task.ObjectiveGrantID != fbGrant.GrantID {
		t.Fatalf("expected fallback session grant to succeed with matching session, got isErr=%v txt=%q resp=%+v", isErr, txt, resp)
	}

	// Unauthenticated hook with CROSSVERIFY_CALLER_SESSION_ID must NOT mint any grant.
	t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", "")
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", "sess-unauth-env-99")
	hookOut.Reset()
	hookErr.Reset()
	if code := Run(context.Background(), []string{
		"hook", "user-prompt",
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, bytes.NewReader(noSessPayload), &hookOut, &hookErr); code != 0 {
		t.Fatalf("unauthenticated hook user-prompt failed: code=%d stderr=%s", code, hookErr.String())
	}
	grantsAfterUnauth, err := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
	if err != nil {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree after unauth: %v", err)
	}
	for _, g := range grantsAfterUnauth {
		if g.HostSessionID == "sess-unauth-env-99" {
			t.Fatalf("unauthenticated hook MUST NOT fall back to CROSSVERIFY_CALLER_SESSION_ID or mint grant: %+v", g)
		}
	}

	// 4. Authenticated hook with NEITHER payload session_id NOR CROSSVERIFY_CALLER_SESSION_ID
	//    must NOT mint any sessionless ObjectiveGrant or objective audit (falls back to advisory hint).
	emptySessDir := t.TempDir()
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", emptySessDir)
	t.Setenv("CROSSVERIFY_HOOK_AUTH_SECRET", secret)
	t.Setenv("CROSSVERIFY_CALLER_SESSION_ID", "")
	hookOut.Reset()
	hookErr.Reset()
	if code := Run(context.Background(), []string{
		"hook", "user-prompt",
		"--format", "claude",
		"--config", cfgPath,
		"--sessions-dir", emptySessDir,
	}, bytes.NewReader(noSessPayload), &hookOut, &hookErr); code != 0 {
		t.Fatalf("authenticated sessionless hook user-prompt failed: code=%d stderr=%s", code, hookErr.String())
	}
	emptyLeaseStore := session.NewExecutionLeaseStore(emptySessDir)
	emptyGrants, err := emptyLeaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, time.Now().UTC())
	if err != nil {
		t.Fatalf("FindActiveObjectiveGrantsArtifactFree(emptySessDir): %v", err)
	}
	if len(emptyGrants) != 0 {
		t.Fatalf("expected ZERO grants when authenticated hook provides neither payload session_id nor CROSSVERIFY_CALLER_SESSION_ID, got %+v", emptyGrants)
	}
	entries, err := os.ReadDir(emptySessDir)
	if err != nil {
		t.Fatalf("ReadDir(emptySessDir): %v", err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "aud_") && strings.HasSuffix(ent.Name(), ".json") {
			t.Fatalf("expected ZERO objective audits when authenticated hook has no resolved session ID, found %q", ent.Name())
		}
	}
	hint, err := emptyLeaseStore.LoadAdvisoryObjectiveHintArtifactFree(wsHash)
	if err != nil || hint == nil || strings.TrimSpace(hint.Summary) == "" {
		t.Fatalf("expected advisory hint fallback when session ID is empty, got hint=%+v err=%v", hint, err)
	}
}

func TestPhase10ManualReviewReleaseWakesNewerAutoReviewGeneration_F009(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_IN_SUBPROCESS", "")

	type spawnRec struct{ ws, sess, cfg, tok string }

	t.Run("enabled_auto_review_wakes_newer_generation_after_manual_review", func(t *testing.T) {
		repo := initP10FixGoRepo(t, "feat/manual-wake-enabled")
		canonWS, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func Gen1() int { return 1 }",
		}, "\n")+"\n")

		sessDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.yaml")

		var spawnedMu sync.Mutex
		var spawns []spawnRec
		origSpawn := spawnDetachedWorkerHook
		spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
			spawnedMu.Lock()
			spawns = append(spawns, spawnRec{ws: workspacePath, sess: sDir, cfg: cPath, tok: ownerToken})
			spawnedMu.Unlock()
			return nil
		}
		t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

		manualStartedCh := make(chan struct{})
		unblockManualCh := make(chan struct{})
		stopHandlersCh := make(chan struct{})
		var manualStartedOnce sync.Once
		var unblockOnce sync.Once
		var stopHandlersOnce sync.Once
		var httpCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := httpCalls.Add(1)
			if n == 1 {
				manualStartedOnce.Do(func() { close(manualStartedCh) })
				select {
				case <-unblockManualCh:
				case <-stopHandlersCh:
					return
				case <-r.Context().Done():
					return
				}
				writeP10FixOpenAIResp(w, map[string]any{"summary": "manual-gen-1"})
				return
			}
			writeP10FixOpenAIResp(w, map[string]any{"summary": "worker-gen-2"})
		}))
		defer srv.Close()
		defer stopHandlersOnce.Do(func() { close(stopHandlersCh) })
		defer unblockOnce.Do(func() { close(unblockManualCh) })

		if err := config.Save(cfgPath, &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.DefaultAutonomyConfig(),
			AutoReview: config.AutoReviewConfig{
				Enabled:                 config.BoolPtr(true),
				DebounceSeconds:         config.IntPtr(0),
				MinChangedLines:         2,
				MaxReviewers:            1,
				MaxConcurrentWorkspaces: 1,
			},
			Providers: map[string]config.ProviderConfig{
				"openai_mock": {
					Type:                  config.ProviderTypeOpenAICompat,
					BaseURL:               srv.URL + "/v1",
					APIKey:                "test-openai-key",
					APIFormat:             config.APIFormatOpenAIChat,
					RequestTimeoutSeconds: 10,
				},
			},
			Models: []types.ModelConfig{{
				Alias:     "gpt-rev",
				Family:    "openai",
				Provider:  "openai_mock",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			}},
		}); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		var revOut, revErr bytes.Buffer
		revDone := make(chan int, 1)
		go func() {
			revDone <- Run(context.Background(), []string{
				"review",
				"--workspace", repo,
				"--config", cfgPath,
				"--sessions-dir", sessDir,
				"--json",
			}, strings.NewReader(""), &revOut, &revErr)
		}()

		select {
		case <-manualStartedCh:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for manual crossverify review to enter provider call")
		}

		autoStore := session.NewAutoReviewStore(sessDir)
		stDuring, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil || stDuring.ActiveClaim == nil {
			unblockOnce.Do(func() { close(unblockManualCh) })
			<-revDone
			t.Fatalf("expected manual review to hold ActiveClaim while blocked, got st=%+v err=%v", stDuring, err)
		}

		// Edit workspace and run hook post-tool while manual review holds the claim.
		writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func Gen2() int { return 2 }",
			"func Gen2Extra() int { return 22 }",
		}, "\n")+"\n")
		ptPayload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse",
			"session_id":      "sess-f009-edit",
			"cwd":             repo,
			"tool_name":       "Edit",
			"tool_input":      map[string]any{"file_path": filepath.Join(repo, "calc.go")},
		})
		var ptOut, ptErr bytes.Buffer
		if code := Run(context.Background(), []string{
			"hook", "post-tool",
			"--format", "claude",
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
			unblockOnce.Do(func() { close(unblockManualCh) })
			<-revDone
			t.Fatalf("mid-manual PostToolUse failed: code=%d stderr=%s", code, ptErr.String())
		}

		stAfterEdit, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil {
			unblockOnce.Do(func() { close(unblockManualCh) })
			<-revDone
			t.Fatalf("LoadStateArtifactFree after PostToolUse: %v", err)
		}
		if stAfterEdit.PendingGeneration != 2 || stAfterEdit.ActiveClaim == nil {
			unblockOnce.Do(func() { close(unblockManualCh) })
			<-revDone
			t.Fatalf("expected PendingGeneration=2 with ActiveClaim still held, got %+v", stAfterEdit)
		}
		spawnedMu.Lock()
		if len(spawns) != 0 {
			spawnedMu.Unlock()
			unblockOnce.Do(func() { close(unblockManualCh) })
			<-revDone
			t.Fatalf("expected PostToolUse NOT to spawn while manual review holds claim, got %+v", spawns)
		}
		spawnedMu.Unlock()

		// Unblock manual review -> completes gen 1, releases claim, wakes successor worker automatically!
		unblockOnce.Do(func() { close(unblockManualCh) })
		if code := <-revDone; code != 0 {
			t.Fatalf("manual crossverify review failed: code=%d stderr=%s", code, revErr.String())
		}
		var manualRep types.AutoReviewReport
		if uerr := json.Unmarshal(revOut.Bytes(), &manualRep); uerr != nil {
			t.Fatalf("unmarshal manual review report: %v\n%s", uerr, revOut.String())
		}
		if manualRep.Status != "completed" || manualRep.Generation != 1 {
			t.Fatalf("expected manual review completed for gen 1, got %+v", manualRep)
		}

		stPostManual, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil {
			t.Fatalf("LoadStateArtifactFree post manual review: %v", err)
		}
		if stPostManual.ActiveClaim != nil {
			t.Fatalf("expected manual review to release ActiveClaim before returning, got %+v", stPostManual.ActiveClaim)
		}
		if stPostManual.PendingGeneration != 2 || stPostManual.CompletedGeneration != 1 {
			t.Fatalf("expected pending=2 completed=1 post manual review, got %+v", stPostManual)
		}

		spawnedMu.Lock()
		if len(spawns) != 1 || spawns[0].ws != canonWS {
			spawnedMu.Unlock()
			t.Fatalf("F-009 violated: expected exactly 1 successor worker spawn for %q after manual review release, got %+v", canonWS, spawns)
		}
		handoff := spawns[0]
		spawns = nil
		spawnedMu.Unlock()

		// Execute the exact spawned worker args so generation 2 completes without any additional host event.
		workerArgs := buildDetachedAutoReviewWorkerArgs(
			handoff.ws,
			handoff.sess,
			handoff.cfg,
			handoff.tok,
			stPostManual.PendingHostClientName,
			stPostManual.PendingCallerFamily,
			1,
		)
		var wOut, wErr bytes.Buffer
		if code := Run(context.Background(), workerArgs, strings.NewReader(""), &wOut, &wErr); code != 0 {
			t.Fatalf("spawned auto-review-worker failed: code=%d args=%v stderr=%s", code, workerArgs, wErr.String())
		}

		stDone, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil {
			t.Fatalf("LoadStateArtifactFree after spawned worker: %v", err)
		}
		if stDone.CompletedGeneration != 2 || stDone.PendingGeneration != 2 || stDone.ActiveClaim != nil {
			t.Fatalf("expected generation 2 drained cleanly, got %+v", stDone)
		}
		if stDone.LatestReview == nil || !stDone.LatestReview.DigestVerified || stDone.LatestReview.SnapshotID == manualRep.SnapshotID {
			t.Fatalf("expected newer generation 2 review report on updated snapshot, got %+v (manual=%s)", stDone.LatestReview, manualRep.SnapshotID)
		}
		if httpCalls.Load() != 2 {
			t.Fatalf("expected 2 total provider calls (manual gen 1 + worker gen 2), got %d", httpCalls.Load())
		}
		spawnedMu.Lock()
		if len(spawns) != 0 {
			spawnedMu.Unlock()
			t.Fatalf("expected zero further spawns after draining gen 2, got %+v", spawns)
		}
		spawnedMu.Unlock()
	})

	t.Run("enabled_auto_review_wakes_newer_generation_even_when_manual_review_errors", func(t *testing.T) {
		repo := initP10FixGoRepo(t, "feat/manual-wake-err")
		canonWS, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func ErrGen1() int { return 1 }",
		}, "\n")+"\n")

		sessDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.yaml")

		var spawnedMu sync.Mutex
		var spawns []spawnRec
		origSpawn := spawnDetachedWorkerHook
		spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
			spawnedMu.Lock()
			spawns = append(spawns, spawnRec{ws: workspacePath, sess: sDir, cfg: cPath, tok: ownerToken})
			spawnedMu.Unlock()
			return nil
		}
		t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

		manualStartedCh := make(chan struct{})
		stopHandlersCh := make(chan struct{})
		var manualStartedOnce sync.Once
		var stopHandlersOnce sync.Once
		var httpCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := httpCalls.Add(1)
			if n == 1 {
				manualStartedOnce.Do(func() { close(manualStartedCh) })
				select {
				case <-stopHandlersCh:
				case <-r.Context().Done():
				}
				return
			}
			writeP10FixOpenAIResp(w, map[string]any{"summary": "recovered-gen-2"})
		}))
		defer srv.Close()
		defer stopHandlersOnce.Do(func() { close(stopHandlersCh) })

		if err := config.Save(cfgPath, &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.DefaultAutonomyConfig(),
			AutoReview: config.AutoReviewConfig{
				Enabled:                 config.BoolPtr(true),
				DebounceSeconds:         config.IntPtr(0),
				MinChangedLines:         2,
				MaxReviewers:            1,
				MaxConcurrentWorkspaces: 1,
			},
			Providers: map[string]config.ProviderConfig{
				"openai_mock": {
					Type:                  config.ProviderTypeOpenAICompat,
					BaseURL:               srv.URL + "/v1",
					APIKey:                "test-openai-key",
					APIFormat:             config.APIFormatOpenAIChat,
					RequestTimeoutSeconds: 10,
				},
			},
			Models: []types.ModelConfig{{
				Alias:     "gpt-rev",
				Family:    "openai",
				Provider:  "openai_mock",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			}},
		}); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		manualCtx, manualCancel := context.WithCancel(context.Background())
		defer manualCancel()
		var revOut, revErr bytes.Buffer
		revDone := make(chan int, 1)
		go func() {
			revDone <- Run(manualCtx, []string{
				"review",
				"--workspace", repo,
				"--config", cfgPath,
				"--sessions-dir", sessDir,
				"--json",
			}, strings.NewReader(""), &revOut, &revErr)
		}()

		select {
		case <-manualStartedCh:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for manual review provider call")
		}

		writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func ErrGen2() int { return 2 }",
		}, "\n")+"\n")
		ptPayload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse",
			"session_id":      "sess-f009-err",
			"cwd":             repo,
			"tool_name":       "Edit",
			"tool_input":      map[string]any{"file_path": filepath.Join(repo, "calc.go")},
		})
		var ptOut, ptErr bytes.Buffer
		if code := Run(context.Background(), []string{
			"hook", "post-tool",
			"--format", "claude",
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
			manualCancel()
			<-revDone
			t.Fatalf("PostToolUse failed: code=%d stderr=%s", code, ptErr.String())
		}

		// Cancel manual review while holding claim -> returns error exit 1, releases claim, STILL wakes gen 2!
		manualCancel()
		code := <-revDone
		stopHandlersOnce.Do(func() { close(stopHandlersCh) })
		if code == 0 {
			t.Fatalf("expected non-zero exit when manual review context canceled")
		}

		autoStore := session.NewAutoReviewStore(sessDir)
		stAfterCancel, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil {
			t.Fatalf("LoadStateArtifactFree after cancel: %v", err)
		}
		if stAfterCancel.ActiveClaim != nil {
			t.Fatalf("expected defer to release ActiveClaim on manual review error, got %+v", stAfterCancel.ActiveClaim)
		}
		if stAfterCancel.LatestReview != nil {
			t.Fatalf("canceled manual review must not overwrite LatestReview with provider_unavailable, got %+v", stAfterCancel.LatestReview)
		}
		spawnedMu.Lock()
		if len(spawns) != 1 || spawns[0].ws != canonWS {
			spawnedMu.Unlock()
			t.Fatalf("expected successor spawn on manual review error when pending gen 2 exists, got %+v", spawns)
		}
		handoff := spawns[0]
		spawns = nil
		spawnedMu.Unlock()

		workerArgs := buildDetachedAutoReviewWorkerArgs(
			handoff.ws,
			handoff.sess,
			handoff.cfg,
			handoff.tok,
			stAfterCancel.PendingHostClientName,
			stAfterCancel.PendingCallerFamily,
			1,
		)
		var wOut, wErr bytes.Buffer
		if code := Run(context.Background(), workerArgs, strings.NewReader(""), &wOut, &wErr); code != 0 {
			t.Fatalf("worker after errored manual review failed: code=%d stderr=%s", code, wErr.String())
		}
		stDone, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil {
			t.Fatalf("LoadStateArtifactFree after worker: %v", err)
		}
		if stDone.CompletedGeneration != 2 || stDone.LatestReview == nil || !stDone.LatestReview.DigestVerified {
			t.Fatalf("expected generation 2 completed after errored manual review wakeup, got %+v", stDone)
		}
	})

	t.Run("disabled_auto_review_does_not_spawn_successor", func(t *testing.T) {
		repo := initP10FixGoRepo(t, "feat/manual-wake-disabled")
		_, wsHash, err := config.WorkspaceIdentity(repo)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func Dis1() int { return 1 }",
		}, "\n")+"\n")

		sessDir := t.TempDir()
		cfgPath := filepath.Join(t.TempDir(), "config.yaml")

		var spawnedMu sync.Mutex
		var spawns []spawnRec
		origSpawn := spawnDetachedWorkerHook
		spawnDetachedWorkerHook = func(workspacePath, sDir, cPath, ownerToken string) error {
			spawnedMu.Lock()
			spawns = append(spawns, spawnRec{ws: workspacePath, sess: sDir, cfg: cPath, tok: ownerToken})
			spawnedMu.Unlock()
			return nil
		}
		t.Cleanup(func() { spawnDetachedWorkerHook = origSpawn })

		manualStartedCh := make(chan struct{})
		unblockManualCh := make(chan struct{})
		stopHandlersCh := make(chan struct{})
		var manualStartedOnce sync.Once
		var unblockOnce sync.Once
		var stopHandlersOnce sync.Once
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			manualStartedOnce.Do(func() { close(manualStartedCh) })
			select {
			case <-unblockManualCh:
			case <-stopHandlersCh:
				return
			case <-r.Context().Done():
				return
			}
			writeP10FixOpenAIResp(w, map[string]any{"summary": "manual-disabled-auto"})
		}))
		defer srv.Close()
		defer stopHandlersOnce.Do(func() { close(stopHandlersCh) })
		defer unblockOnce.Do(func() { close(unblockManualCh) })

		if err := config.Save(cfgPath, &config.RawConfig{
			Defaults: config.DefaultConfig().Defaults,
			Autonomy: config.DefaultAutonomyConfig(),
			AutoReview: config.AutoReviewConfig{
				Enabled:         config.BoolPtr(false),
				DebounceSeconds: config.IntPtr(0),
				MinChangedLines: 2,
				MaxReviewers:    1,
			},
			Providers: map[string]config.ProviderConfig{
				"openai_mock": {
					Type:                  config.ProviderTypeOpenAICompat,
					BaseURL:               srv.URL + "/v1",
					APIKey:                "test-openai-key",
					APIFormat:             config.APIFormatOpenAIChat,
					RequestTimeoutSeconds: 10,
				},
			},
			Models: []types.ModelConfig{{
				Alias:     "gpt-rev",
				Family:    "openai",
				Provider:  "openai_mock",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.01},
			}},
		}); err != nil {
			t.Fatalf("config.Save: %v", err)
		}

		var revOut, revErr bytes.Buffer
		revDone := make(chan int, 1)
		go func() {
			revDone <- Run(context.Background(), []string{
				"review",
				"--workspace", repo,
				"--config", cfgPath,
				"--sessions-dir", sessDir,
				"--json",
			}, strings.NewReader(""), &revOut, &revErr)
		}()

		select {
		case <-manualStartedCh:
		case <-time.After(10 * time.Second):
			t.Fatalf("timed out waiting for disabled-auto-review manual call")
		}

		// Edit and fire PostToolUse while manual review runs (still bumps PendingGeneration, zero worker spawn).
		writeP10FixFile(t, repo, "calc.go", strings.Join([]string{
			"package p10fix",
			"",
			"func Divide(a, b int) int {",
			"\treturn a / b",
			"}",
			"func Dis2() int { return 2 }",
		}, "\n")+"\n")
		ptPayload, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse",
			"session_id":      "sess-f009-disabled",
			"cwd":             repo,
			"tool_name":       "Edit",
			"tool_input":      map[string]any{"file_path": filepath.Join(repo, "calc.go")},
		})
		var ptOut, ptErr bytes.Buffer
		if code := Run(context.Background(), []string{
			"hook", "post-tool",
			"--format", "claude",
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, bytes.NewReader(ptPayload), &ptOut, &ptErr); code != 0 {
			unblockOnce.Do(func() { close(unblockManualCh) })
			<-revDone
			t.Fatalf("PostToolUse failed: code=%d stderr=%s", code, ptErr.String())
		}

		unblockOnce.Do(func() { close(unblockManualCh) })
		if code := <-revDone; code != 0 {
			t.Fatalf("manual review failed: code=%d stderr=%s", code, revErr.String())
		}

		autoStore := session.NewAutoReviewStore(sessDir)
		stDone, err := autoStore.LoadStateArtifactFree(wsHash)
		if err != nil {
			t.Fatalf("LoadStateArtifactFree: %v", err)
		}
		if stDone.ActiveClaim != nil || stDone.PendingGeneration != 2 || stDone.CompletedGeneration != 1 {
			t.Fatalf("unexpected state after disabled auto_review manual run: %+v", stDone)
		}
		spawnedMu.Lock()
		defer spawnedMu.Unlock()
		if len(spawns) != 0 {
			t.Fatalf("when auto_review.enabled=false, manual review MUST NOT spawn successor worker, got %+v", spawns)
		}
	})
}
