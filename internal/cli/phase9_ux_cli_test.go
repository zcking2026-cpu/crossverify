package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type progressNotifyingBuffer struct {
	mu    sync.Mutex
	buf   bytes.Buffer
	once  sync.Once
	ready chan struct{}
}

func newProgressNotifyingBuffer() *progressNotifyingBuffer {
	return &progressNotifyingBuffer{ready: make(chan struct{})}
}

func (b *progressNotifyingBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	nonEmpty := b.buf.Len() > 0
	b.mu.Unlock()
	if nonEmpty {
		b.once.Do(func() { close(b.ready) })
	}
	return n, err
}

func (b *progressNotifyingBuffer) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

func (b *progressNotifyingBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestPhase9CLIFocusPathsAndDeepModeFlags(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	origProgressInterval := cliProgressMinInterval
	cliProgressMinInterval = 10 * time.Millisecond
	t.Cleanup(func() { cliProgressMinInterval = origProgressInterval })

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/phase9cli\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg_app.go"), []byte("package main\n\nfunc Run() error {\n\treturn nil\n}\n"), 0o600); err != nil {
		t.Fatalf("write pkg_app.go: %v", err)
	}

	defErr := newProgressNotifyingBuffer()

	var httpCalls atomic.Int32
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		// Synchronize on stderr progress emission with a bounded fallback timeout instead of blind sleeping.
		select {
		case <-defErr.ready:
		case <-r.Context().Done():
			return
		case <-time.After(2 * time.Second):
		}
		w.Header().Set("Content-Type", "application/json")
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		content := `{"proposals":[{"id":"p1","title":"Add Run smoke test","perspective":"reliability","recommendation_bucket":"valuable_improvement","action_tier":"optional_improvement","problem":"pkg_app.go lacks test coverage","why_worth_handling":"Catches regressions in Run","impact_scope":"pkg_app.go","recommended_solution":"Add pkg_app_test.go exercising Run.","alternatives":["Manual check"],"estimated_cost":"low","potential_side_effects":["Minimal test upkeep"],"verification_method":"go test ./...","evidence_refs":["pkg_app.go:3"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`
		if strings.Contains(string(raw), "Primary Adjudication") {
			content = `{"adjudications":[{"proposal_id":"p1","title":"Add Run smoke test","disposition":"accepted","rationale":"Verified pkg_app.go:3 has no test.","evidence_refs":["pkg_app.go:3"],"recommendation_bucket":"valuable_improvement"}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"message": map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 40, "total_tokens": 90},
		})
	}))
	defer mock.Close()

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgYAML := fmt.Sprintf(`defaults:
  deep_improve_default: true
  adaptive_project_reasoning: false
  project_reasoning_budget_usd: 0.25
providers:
  mock_oai:
    type: openai_compat
    api_format: openai_chat
    base_url: "%s"
    api_key: test-key-placeholder
    request_timeout_seconds: 5
    fallback_pricing_per_1m:
      input_per_1m: 1.0
      output_per_1m: 2.0
models:
  - alias: gpt-rev
    provider: mock_oai
    family: openai
    engine: multi-provider
    model: gpt-5.4
    api_format: openai_chat
`, mock.URL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config.yaml: %v", err)
	}

	sessDir := filepath.Join(t.TempDir(), "sessions")

	// 1. Positive control: omitted --focus-paths scans workspace modules normally.
	var out, errBuf bytes.Buffer
	code := runProject(context.Background(), []string{
		"understand", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, "--disable-model", "--json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("omitted --focus-paths understand failed: code=%d err=%s", code, errBuf.String())
	}
	var posResp transport.ProjectResponse
	if err := json.Unmarshal(out.Bytes(), &posResp); err != nil {
		t.Fatalf("decode positive understand JSON: %v", err)
	}
	if posResp.Understanding == nil || len(posResp.Understanding.Modules) == 0 {
		t.Fatalf("omitted --focus-paths should scan workspace modules, got %+v", posResp.Understanding)
	}
	if posResp.ReasoningStatus != types.ReasoningStatusStaticOnly {
		t.Fatalf("expected Static Only status, got %q", posResp.ReasoningStatus)
	}

	// 2. Explicit empty --focus-paths "" and whitespace/comma --focus-paths " , " short-circuit
	//    with 0 HTTP calls even when defaults.deep_improve_default=true!
	for _, rawFocus := range []string{"", " , "} {
		t.Run("empty_focus_"+strings.ReplaceAll(rawFocus, " ", "_"), func(t *testing.T) {
			before := httpCalls.Load()
			var fOut, fErr bytes.Buffer
			fCode := runProject(context.Background(), []string{
				"understand", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath,
				"--focus-paths", rawFocus, "--json",
			}, &fOut, &fErr)
			if fCode != 0 {
				t.Fatalf("understand empty focus failed: code=%d err=%s", fCode, fErr.String())
			}
			var fResp transport.ProjectResponse
			if err := json.Unmarshal(fOut.Bytes(), &fResp); err != nil {
				t.Fatalf("decode empty focus understand JSON: %v", err)
			}
			if fResp.Understanding == nil || fResp.Understanding.BusinessWorkflows == nil ||
				!fResp.Understanding.BusinessWorkflows.CoverageIncomplete ||
				fResp.Understanding.BusinessWorkflows.ScanCoverage == nil ||
				!fResp.Understanding.BusinessWorkflows.ScanCoverage.FocusInvalidOrEmpty {
				t.Fatalf("expected CoverageIncomplete & FocusInvalidOrEmpty=true, got %+v", fResp.Understanding)
			}
			if httpCalls.Load() != before {
				t.Fatalf("empty focus must execute 0 HTTP calls")
			}

			// Also verify improve with defaults.deep_improve_default=true short-circuits with 0 HTTP calls.
			fOut.Reset()
			fErr.Reset()
			iCode := runProject(context.Background(), []string{
				"improve", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath,
				"--focus-paths", rawFocus, "--json",
			}, &fOut, &fErr)
			if iCode != 0 {
				t.Fatalf("improve empty focus failed: code=%d err=%s", iCode, fErr.String())
			}
			if httpCalls.Load() != before {
				t.Fatalf("improve with empty --focus-paths must execute 0 HTTP calls even under deep_improve_default=true")
			}
		})
	}

	// 3. Explicit --deep-mode=false and --deep=false override defaults.deep_improve_default=true -> 0 HTTP calls, Static Only.
	for _, flagArg := range []string{"--deep-mode=false", "--deep=false"} {
		t.Run("override_"+flagArg, func(t *testing.T) {
			before := httpCalls.Load()
			var oOut, oErr bytes.Buffer
			oCode := runProject(context.Background(), []string{
				"improve", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath, flagArg, "--json",
			}, &oOut, &oErr)
			if oCode != 0 {
				t.Fatalf("%s failed: code=%d err=%s", flagArg, oCode, oErr.String())
			}
			var oResp transport.ProjectResponse
			if err := json.Unmarshal(oOut.Bytes(), &oResp); err != nil {
				t.Fatalf("decode %s JSON: %v", flagArg, err)
			}
			if httpCalls.Load() != before {
				t.Fatalf("%s must override defaults.deep_improve_default=true with 0 HTTP calls", flagArg)
			}
			if oResp.ReasoningStatus != types.ReasoningStatusStaticOnly || oResp.Improvement == nil || oResp.Improvement.DeepModeExecuted {
				t.Fatalf("%s expected Static Only & deep_mode=false, got status=%s imp=%+v", flagArg, oResp.ReasoningStatus, oResp.Improvement)
			}
		})
	}

	// 4. Omitted --deep under defaults.deep_improve_default=true runs Deep Improvement AND emits progress on stderr!
	var defOut bytes.Buffer
	defCode := runProject(context.Background(), []string{
		"improve", "-w", ws, "--sessions-dir", sessDir, "--config", cfgPath,
	}, &defOut, defErr)
	if defCode != 0 {
		t.Fatalf("default deep improve failed: code=%d err=%s", defCode, defErr.String())
	}
	if httpCalls.Load() == 0 {
		t.Fatalf("expected defaults.deep_improve_default=true to execute model calls")
	}
	if !strings.Contains(defOut.String(), "Reasoning Status: Deep Improvement") {
		t.Fatalf("expected top-down Reasoning Status: Deep Improvement in human output, got:\n%s", defOut.String())
	}
	if defErr.Len() == 0 {
		t.Fatalf("expected progress output on stderr under defaults.deep_improve_default=true (matching explicit --deep)")
	}
}

func TestPhase9CLIRenderingReasoningStatusFilteredAndSecretRedaction(t *testing.T) {
	const (
		skSecret     = "sk-proj-Phase9SecretOpenAIKey9876543210AB"
		ghpSecret    = "ghp_Phase9SecretGitHubToken9876543210"
		aizaSecret   = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_9phase9key"
		bearerSecret = "Authorization: Bearer Phase9SecretBearerToken1234567890"
	)
	sentinels := []string{skSecret, ghpSecret, aizaSecret, "Phase9SecretBearerToken1234567890"}

	resp := &transport.ProjectResponse{
		Action:                     transport.ProjectActionImprove,
		WorkspaceHash:              "ws_hash_phase9",
		ReasoningStatus:            types.ReasoningStatusDegraded,
		ReasoningStatusLabel:       types.ReasoningStatusDegraded.Label(),
		ReasoningStatusExplanation: "Partial Deep Improvement degraded due to provider auth error " + skSecret,
		DeeperReasoningHint:        "Rotate token " + ghpSecret + " and re-run with --deep-mode.",
		DeveloperSummary: &types.EngineeringSummary{
			Understood:                 "Evaluated workspace with partial Deep Improvement.",
			ContributingModels:         []string{"gemini-primary (google)"},
			VerifiedCount:              1,
			InferredCount:              1,
			ReasoningStatus:            types.ReasoningStatusDegraded,
			ReasoningStatusLabel:       types.ReasoningStatusDegraded.Label(),
			ReasoningStatusExplanation: "Partial failure with " + skSecret,
			DeeperReasoningHint:        "Retry after fixing " + ghpSecret,
		},
		Improvement: &types.ImprovementReport{
			WorkspaceHash:              "ws_hash_phase9",
			ReadOnly:                   true,
			AdvisoryOnly:               true,
			DeepModeExecuted:           true,
			ReasoningStatus:            types.ReasoningStatusDegraded,
			ReasoningStatusLabel:       types.ReasoningStatusDegraded.Label(),
			ReasoningStatusExplanation: "Degraded on " + skSecret,
			DeeperReasoningHint:        "Fix " + ghpSecret,
			RankingSummary: &types.DiscoveryRankingSummary{
				ValuableImprovements: 1,
				OptionalImprovements: 1,
			},
			Items: []types.ImprovementItem{{
				ID:                 "imp_1",
				Category:           "simplification",
				Title:              "Remove redundant wrapper",
				ActionTier:         types.ActionTierOptionalImprovement,
				Bucket:             types.BucketValuableImprovement,
				EpistemicTier:      types.EpistemicInferred,
				Summary:            "Wrapper adds indirection without value.",
				RecommendedAction:  "Inline wrapper calls.",
				SimplerAlternative: "Keep direct helper call (" + aizaSecret + ")",
				Disposition:        "recommended",
				DispositionReason:  "High value vs low cost (" + bearerSecret + ")",
				PriorityScore:      75.0,
			}},
			FilteredOpportunities: []types.FilteredOpportunityDecision{
				{
					ID:                 "opp_def_1",
					Title:              "Build custom plugin cache",
					Bucket:             types.BucketProductOpportunity,
					Disposition:        "deferred",
					ReasonCodes:        []string{"primary_adjudication_deferred", "defer_until_needed"},
					Rationale:          "Defer until traffic justifies caching; avoid leaking " + aizaSecret,
					SimplerAlternative: "Use stdlib sync.Map without " + bearerSecret,
					OverlappingRefs:    []string{"internal/cache/store.go"},
				},
				{
					ID:          "opp_rej_1",
					Title:       "Rewrite CLI parser from scratch",
					Bucket:      types.BucketSpeculativeIdea,
					Disposition: "rejected",
					ReasonCodes: []string{"primary_adjudication_rejected"},
					Rationale:   "Existing flag parser is sufficient (" + skSecret + ")",
				},
			},
		},
		ReasoningTrace: []types.ReasoningLayerRecord{
			{Layer: "static_graph", Status: "executed", DurationMs: 5},
			{Layer: "primary_analysis", Status: "executed", ModelsUsed: []string{"gemini-primary"}},
		},
	}

	// 1. Human-readable output checks: top-down Reasoning Status + Filtered/Deferred Opportunities + zero secret leaks.
	var humanBuf bytes.Buffer
	printProjectResult(&humanBuf, resp, "full", false)
	humanOut := humanBuf.String()

	idxStatus := strings.Index(humanOut, "Reasoning Status: Degraded")
	idxHint := strings.Index(humanOut, "Deeper Reasoning Hint:")
	idxDev := strings.Index(humanOut, "Developer Summary:")
	idxImprove := strings.Index(humanOut, "Improvement Scan:")
	idxFiltered := strings.Index(humanOut, "Filtered/Deferred Opportunities (2):")
	idxTrace := strings.Index(humanOut, "Reasoning Trace:")
	if idxStatus < 0 || idxHint < 0 || idxDev < 0 || idxImprove < 0 || idxFiltered < 0 || idxTrace < 0 {
		t.Fatalf("missing required sections in human output:\n%s", humanOut)
	}
	if !(idxStatus < idxDev && idxDev < idxImprove && idxImprove < idxFiltered && idxFiltered < idxTrace) {
		t.Fatalf("top-down section order violated (status=%d dev=%d improve=%d filtered=%d trace=%d):\n%s",
			idxStatus, idxDev, idxImprove, idxFiltered, idxTrace, humanOut)
	}
	for _, want := range []string{
		"primary_adjudication_deferred",
		"primary_adjudication_rejected",
		"simpler_alternative: Use stdlib sync.Map",
		"overlapping_refs: internal/cache/store.go",
		sandbox.RedactionMarker,
	} {
		if !strings.Contains(humanOut, want) {
			t.Fatalf("human output missing %q:\n%s", want, humanOut)
		}
	}
	for _, sec := range sentinels {
		if strings.Contains(humanOut, sec) {
			t.Fatalf("secret sentinel %q leaked in human output:\n%s", sec, humanOut)
		}
	}

	// 2. JSON output redaction check: zero secret leaks across ALL new Phase 9 fields!
	var jsonBuf bytes.Buffer
	printProjectResult(&jsonBuf, resp, "full", true)
	jsonOut := jsonBuf.String()
	if !strings.Contains(jsonOut, sandbox.RedactionMarker) {
		t.Fatalf("expected redaction marker in JSON output:\n%s", jsonOut)
	}
	for _, sec := range sentinels {
		if strings.Contains(jsonOut, sec) {
			t.Fatalf("secret sentinel %q leaked in JSON output:\n%s", sec, jsonOut)
		}
	}
	var decoded transport.ProjectResponse
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("unmarshal redacted JSON: %v", err)
	}
	if decoded.ReasoningStatus != types.ReasoningStatusDegraded || len(decoded.Improvement.FilteredOpportunities) != 2 {
		t.Fatalf("unexpected decoded JSON response: status=%s filtered=%d", decoded.ReasoningStatus, len(decoded.Improvement.FilteredOpportunities))
	}
}
