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
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase7CLIProjectFlagsRedactionAndRendering(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/clidemo\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	sessDir := t.TempDir()

	// 1. --adaptive=true without configured providers degrades gracefully to static_only_degraded
	//    and renders DeveloperSummary + ModelReasoning in human output.
	var out, errBuf bytes.Buffer
	code := runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--sessions-dir", sessDir,
		"--task-type", "FEATURE_IMPLEMENTATION",
		"--objective", "Check missing workflows",
		"--adaptive=true",
		"--max-model-calls", "2",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected adaptive discover exit 0, got %d stderr=%s", code, errBuf.String())
	}
	humanOut := out.String()
	if !strings.Contains(humanOut, "Model Reasoning: mode=static_only_degraded") {
		t.Fatalf("expected degraded Model Reasoning line in CLI output, got:\n%s", humanOut)
	}
	if !strings.Contains(humanOut, "Developer Summary:") {
		t.Fatalf("expected Developer Summary section in CLI output, got:\n%s", humanOut)
	}

	// 2. Explicit --use-model=false overrides --adaptive=true -> strictly static (no ModelReasoning).
	out.Reset()
	errBuf.Reset()
	code = runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--sessions-dir", sessDir,
		"--task-type", "ARCHITECTURE_REVIEW",
		"--adaptive=true",
		"--use-model=false",
		"--json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected --use-model=false exit 0, got %d stderr=%s", code, errBuf.String())
	}
	var resp transport.ProjectResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("decode json response: %v\nraw=%s", err, out.String())
	}
	if resp.ModelReasoning != nil {
		t.Fatalf("explicit --use-model=false must disable model reasoning even with --adaptive=true, got %+v", resp.ModelReasoning)
	}
	if len(resp.ReasoningTrace) < 2 || resp.ReasoningTrace[1].Reason != "disabled_by_caller" {
		t.Fatalf("expected disabled_by_caller trace, got %+v", resp.ReasoningTrace)
	}

	// 3. Contradictory --use-model=true and --disable-model fails validation with exit 2.
	out.Reset()
	errBuf.Reset()
	code = runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--use-model=true",
		"--disable-model",
	}, &out, &errBuf)
	if code != 2 {
		t.Fatalf("expected validation error exit 2 for contradictory flags, got %d stderr=%s", code, errBuf.String())
	}

	// 4. Secret redaction covers ModelReasoning, ReasoningTrace, and DeveloperSummary.
	secretToken := "sk-proj-secret1234567890abcdef1234567890"
	redacted := redactProjectResponseForCLI(&transport.ProjectResponse{
		Action: "discover",
		ModelReasoning: &types.ModelReasoningSummary{
			Mode:              "single_model",
			DegradedReason:    "token " + secretToken,
			SynthesisGuidance: "guidance with " + secretToken,
			Rebuttals: []types.ModelRebuttalNote{{
				ReviewerAlias: "gpt",
				TargetID:      "m1",
				Stance:        "REFINE",
				Rationale:     "leaked " + secretToken,
			}},
		},
		ReasoningTrace: []types.ReasoningLayerRecord{{
			Layer:  "model_reasoning",
			Status: "degraded",
			Reason: "bearer " + secretToken,
		}},
		DeveloperSummary: &types.EngineeringSummary{
			Understood: "summary " + secretToken,
			Recommendations: []types.ActionableRecommendation{{
				Title: "rec " + secretToken,
				Why:   "why " + secretToken,
			}},
			Uncertainties: []string{"uncertain " + secretToken},
		},
	})
	rawRedacted, _ := json.Marshal(redacted)
	if strings.Contains(string(rawRedacted), secretToken) {
		t.Fatalf("secret leaked in redacted ProjectResponse: %s", string(rawRedacted))
	}

	// 5. `project improve` runs read-only continuous improvement scan and prints DeveloperSummary + KnowledgeQuality.
	out.Reset()
	errBuf.Reset()
	code = runProject(context.Background(), []string{
		"improve",
		"-w", ws,
		"--sessions-dir", sessDir,
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("project improve failed (code=%d): stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "Improvement Scan: read_only=true | advisory_only=true") {
		t.Fatalf("expected read_only/advisory_only Improvement Scan summary, got:\n%s", out.String())
	}
	if !strings.Contains(out.String(), "Knowledge Quality:") {
		t.Fatalf("expected Knowledge Quality line in project improve output, got:\n%s", out.String())
	}
}

func TestPhase7CLIProjectHumanReasoningTraceAndRedaction(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/tracedemo\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	sessDir := t.TempDir()

	// 1. Human-readable opt-out flows (ModelReasoning == nil, ReasoningTrace populated)
	//    across discover (--use-model=false and --disable-model), understand, impact, and improve.
	optOutCases := []struct {
		name       string
		args       []string
		wantReason string
	}{
		{
			name: "discover_use_model_false",
			args: []string{
				"discover",
				"-w", ws,
				"--sessions-dir", sessDir,
				"--task-type", "ARCHITECTURE_REVIEW",
				"--adaptive=true",
				"--use-model=false",
			},
			wantReason: "disabled_by_caller",
		},
		{
			name: "discover_disable_model",
			args: []string{
				"discover",
				"-w", ws,
				"--sessions-dir", sessDir,
				"--disable-model",
			},
			wantReason: "disabled_by_caller",
		},
		{
			name: "understand_use_model_false",
			args: []string{
				"understand",
				"-w", ws,
				"--sessions-dir", sessDir,
				"--use-model=false",
			},
			wantReason: "disabled_by_caller",
		},
		{
			name: "impact_use_model_false",
			args: []string{
				"impact",
				"-w", ws,
				"--sessions-dir", sessDir,
				"--target-paths", "main.go",
				"--use-model=false",
			},
			wantReason: "disabled_by_caller",
		},
		{
			name: "improve_static_scan",
			args: []string{
				"improve",
				"-w", ws,
				"--sessions-dir", sessDir,
			},
			wantReason: "static_continuous_improvement_scan",
		},
	}

	for _, tc := range optOutCases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runProject(context.Background(), tc.args, &out, &errBuf)
			if code != 0 {
				t.Fatalf("%s failed (code=%d): stderr=%s", tc.name, code, errBuf.String())
			}
			humanOut := out.String()
			if strings.Contains(humanOut, "Model Reasoning:") {
				t.Fatalf("%s unexpectedly rendered Model Reasoning section in static opt-out mode:\n%s", tc.name, humanOut)
			}
			for _, want := range []string{
				"Reasoning Trace:",
				"- static_graph [executed]",
				"- model_reasoning [skipped]",
				"reason=" + tc.wantReason,
			} {
				if !strings.Contains(humanOut, want) {
					t.Fatalf("%s human output missing %q:\n%s", tc.name, want, humanOut)
				}
			}
		})
	}

	// 2. Fallback to ModelReasoning.ExecutedLayers when ReasoningTrace is empty,
	//    verifying layer name, status, optional models, duration (>0 only), and reason.
	var fallbackBuf bytes.Buffer
	printProjectResult(&fallbackBuf, &transport.ProjectResponse{
		Action:        transport.ProjectActionDiscover,
		WorkspaceHash: "ws_trace_fallback",
		ModelReasoning: &types.ModelReasoningSummary{
			Mode:           "multi_model",
			TriggerMode:    "explicit",
			ReasoningDepth: "deep",
			CallsUsed:      2,
			ExecutedLayers: []types.ReasoningLayerRecord{
				{
					Layer:      "static_graph",
					Status:     "executed",
					DurationMs: 0, // omitted when <= 0
				},
				{
					Layer:      "primary_model",
					Status:     "executed",
					ModelsUsed: []string{"gpt-5.4", "claude-4"},
					DurationMs: 325,
				},
				{
					Layer:  "evidence_rebuttal",
					Status: "skipped",
					Reason: "max_model_calls_cap",
				},
			},
		},
	}, "full", false)
	fallbackOut := fallbackBuf.String()
	for _, want := range []string{
		"Reasoning Trace:",
		"  - static_graph [executed]\n",
		"  - primary_model [executed] | models=gpt-5.4, claude-4 | duration=325ms\n",
		"  - evidence_rebuttal [skipped] | reason=max_model_calls_cap\n",
	} {
		if !strings.Contains(fallbackOut, want) {
			t.Fatalf("fallback human output missing %q:\n%s", want, fallbackOut)
		}
	}
	if strings.Contains(fallbackOut, "duration=0ms") {
		t.Fatalf("duration=0ms must be omitted when DurationMs <= 0:\n%s", fallbackOut)
	}
	if strings.Count(fallbackOut, "Reasoning Trace:") != 1 {
		t.Fatalf("expected exactly one Reasoning Trace section:\n%s", fallbackOut)
	}

	// 3. Prefer ReasoningTrace over ModelReasoning.ExecutedLayers when both are present (no duplication).
	var preferBuf bytes.Buffer
	printProjectResult(&preferBuf, &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_trace_prefer",
		ReasoningTrace: []types.ReasoningLayerRecord{
			{Layer: "top_level_layer", Status: "cached", ModelsUsed: []string{"rA"}, DurationMs: 12},
		},
		ModelReasoning: &types.ModelReasoningSummary{
			Mode: "single_model",
			ExecutedLayers: []types.ReasoningLayerRecord{
				{Layer: "fallback_only_layer", Status: "executed"},
			},
		},
	}, "compact", false)
	preferOut := preferBuf.String()
	if !strings.Contains(preferOut, "top_level_layer [cached] | models=rA | duration=12ms") {
		t.Fatalf("expected top-level ReasoningTrace to render:\n%s", preferOut)
	}
	if strings.Contains(preferOut, "fallback_only_layer") {
		t.Fatalf("expected ReasoningTrace to take precedence over ModelReasoning.ExecutedLayers:\n%s", preferOut)
	}

	// 4. Secret redaction in human-readable Reasoning Trace across all text fields
	//    (both direct ReasoningTrace and fallback ExecutedLayers).
	const (
		skSentinel     = "sk-proj-TraceSecretOpenAIKey1234567890AB"
		ghpSentinel    = "ghp_TraceSecretGitHubToken1234567890"
		bearerSentinel = "TraceSecretBearerToken987654321"
		pemBody        = "MIIEpAIBAAKCAQEA0123456789abcdefTRACEKEY"
		pemSentinel    = "-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----"
	)
	sentinels := []string{skSentinel, ghpSentinel, bearerSentinel, pemBody}

	redactionCases := []struct {
		name string
		resp *transport.ProjectResponse
	}{
		{
			name: "direct_reasoning_trace",
			resp: &transport.ProjectResponse{
				Action:        transport.ProjectActionDiscover,
				WorkspaceHash: "ws_redact_direct",
				ReasoningTrace: []types.ReasoningLayerRecord{
					{
						Layer:      "layer-" + ghpSentinel,
						Status:     "degraded-" + skSentinel,
						ModelsUsed: []string{"model-" + skSentinel, "Authorization: Bearer " + bearerSentinel},
						DurationMs: 42,
						Reason:     "provider failed with " + skSentinel + " and Authorization: Bearer " + bearerSentinel + "\n" + pemSentinel,
					},
				},
			},
		},
		{
			name: "fallback_executed_layers",
			resp: &transport.ProjectResponse{
				Action:        transport.ProjectActionImpact,
				WorkspaceHash: "ws_redact_fallback",
				ModelReasoning: &types.ModelReasoningSummary{
					Mode: "static_only_degraded",
					ExecutedLayers: []types.ReasoningLayerRecord{
						{
							Layer:      "model_reasoning",
							Status:     "degraded",
							ModelsUsed: []string{"alias-" + ghpSentinel},
							DurationMs: 17,
							Reason:     "upstream error: " + skSentinel + "\n" + pemSentinel,
						},
					},
				},
			},
		},
	}

	for _, tc := range redactionCases {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			printProjectResult(&buf, tc.resp, "full", false)
			got := buf.String()
			if !strings.Contains(got, "Reasoning Trace:") {
				t.Fatalf("%s expected Reasoning Trace section:\n%s", tc.name, got)
			}
			if !strings.Contains(got, sandbox.RedactionMarker) {
				t.Fatalf("%s expected %s marker in human output:\n%s", tc.name, sandbox.RedactionMarker, got)
			}
			for _, secret := range sentinels {
				if strings.Contains(got, secret) {
					t.Fatalf("%s leaked sentinel secret %q in human output:\n%s", tc.name, secret, got)
				}
			}
		})
	}
}

func TestPhase7CLIProjectImproveStaticOnlyValidationAndHelp(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/improveguard\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	base := t.TempDir()
	nonexistentSess := filepath.Join(base, "never_created_sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(base, "nonexistent_config.yaml"))

	// 1. Disallowed model flags fail fast at shared validation (exit 2) before touching config or store:
	//    - sync|invalidate|query remain strictly static-only and reject model flags.
	//    - contradictory improve --deep --disable-model and --use-model --disable-model fail closed.
	//    - --deep on non-improve actions fails closed.
	rejectCases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{
			name:    "sync_use_model",
			args:    []string{"sync", "-w", ws, "--sessions-dir", nonexistentSess, "--use-model"},
			wantSub: `action "sync" is strictly static and does not support use_model=true`,
		},
		{
			name:    "invalidate_adaptive_true",
			args:    []string{"invalidate", "-w", ws, "--sessions-dir", nonexistentSess, "--adaptive=true"},
			wantSub: `action "invalidate" is strictly static and does not support adaptive_reasoning=true`,
		},
		{
			name:    "query_max_model_calls",
			args:    []string{"query", "-w", ws, "--sessions-dir", nonexistentSess, "--query-kind", "blast_radius", "--target", "main.go", "--max-model-calls", "1"},
			wantSub: `action "query" is strictly static and does not support max_model_calls`,
		},
		{
			name:    "improve_deep_disable_model_conflict",
			args:    []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--deep", "--disable-model"},
			wantSub: `deep_mode=true and disable_model=true cannot both be set`,
		},
		{
			name:    "improve_use_model_disable_model_conflict",
			args:    []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--use-model", "--disable-model"},
			wantSub: `use_model=true and disable_model=true cannot both be set`,
		},
		{
			name:    "discover_deep_rejected",
			args:    []string{"discover", "-w", ws, "--sessions-dir", nonexistentSess, "--deep"},
			wantSub: `deep_mode is only supported for action="improve"`,
		},
	}
	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runProject(context.Background(), tc.args, &out, &errBuf)
			if code != 2 {
				t.Fatalf("%s: expected exit 2, got %d (out=%q err=%q)", tc.name, code, out.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), tc.wantSub) {
				t.Fatalf("%s: stderr %q missing expected %q", tc.name, errBuf.String(), tc.wantSub)
			}
			if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
				t.Fatalf("%s: rejected invocation must not create sessions dir %s (stat err=%v)", tc.name, nonexistentSess, err)
			}
		})
	}

	// 1b. improve opting into model execution without a config file fails closed (exit 1) before creating store dirs.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{name: "improve_deep_no_config", args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--deep"}},
		{name: "improve_use_model_no_config", args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--use-model"}},
		{name: "improve_adaptive_true_no_config", args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--adaptive=true"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runProject(context.Background(), tc.args, &out, &errBuf)
			if code != 1 {
				t.Fatalf("%s: expected exit 1 (missing config), got %d (out=%q err=%q)", tc.name, code, out.String(), errBuf.String())
			}
			if !strings.Contains(errBuf.String(), "project config error:") {
				t.Fatalf("%s: expected project config error on stderr, got %q", tc.name, errBuf.String())
			}
			if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
				t.Fatalf("%s: config-error invocation must not create sessions dir %s (stat err=%v)", tc.name, nonexistentSess, err)
			}
		})
	}

	// 2. Default improve and static opt-out flags succeed at $0 without config file and without writing persistent graph state.
	for _, tc := range []struct {
		name string
		args []string
	}{
		{
			name: "improve_default",
			args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess},
		},
		{
			name: "improve_use_model_false",
			args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--use-model=false"},
		},
		{
			name: "improve_disable_model",
			args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--disable-model"},
		},
		{
			name: "improve_deep_adaptive_false_opt_out",
			args: []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--deep", "--adaptive=false"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runProject(context.Background(), tc.args, &out, &errBuf)
			if code != 0 {
				t.Fatalf("%s: expected exit 0, got %d (out=%q err=%q)", tc.name, code, out.String(), errBuf.String())
			}
			if !strings.Contains(out.String(), "Improvement Scan: read_only=true | advisory_only=true | deep_mode=false") {
				t.Fatalf("%s: expected read-only static Improvement Scan output, got:\n%s", tc.name, out.String())
			}
			if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
				t.Fatalf("%s: improve must not write persistent graph/session dirs on disk (%s stat err=%v)", tc.name, nonexistentSess, err)
			}
		})
	}

	// 2b. `improve --deep` works when configured with providers, activates progress reporting,
	//     executes deep stages, and still writes zero persistent graph state on disk.
	t.Run("improve_deep_configured_executes_read_only", func(t *testing.T) {
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			var reqBody map[string]any
			_ = json.NewDecoder(r.Body).Decode(&reqBody)
			rawReqJSON, _ := json.Marshal(reqBody)
			reqStr := string(rawReqJSON)

			content := `{"proposals":[{"id":"p1","title":"Add startup smoke test","perspective":"reliability","recommendation_bucket":"valuable_improvement","action_tier":"optional_improvement","problem":"main.go has no startup test","why_worth_handling":"Prevents regressions in main.go","impact_scope":"main.go","recommended_solution":"Add main_test.go covering startup.","alternatives":["Manual smoke test"],"estimated_cost":"low","potential_side_effects":["Minimal test maintenance"],"verification_method":"go test -race ./...","evidence_refs":["main.go:1"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`
			if strings.Contains(reqStr, `"adjudications"`) || strings.Contains(strings.ToLower(reqStr), "adjudicate") {
				content = `{"adjudications":[{"proposal_id":"p1","title":"Add startup smoke test","proposed_by":"gpt-rev","disposition":"accepted","rationale":"Verified main.go:1 lacks tests.","evidence_refs":["main.go:1"],"recommendation_bucket":"valuable_improvement","action_tier":"optional_improvement"}]}`
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": content,
					},
				}},
				"usage": map[string]any{"prompt_tokens": 80, "completion_tokens": 50, "total_tokens": 130},
			})
		}))
		defer mock.Close()

		deepCfgPath := filepath.Join(t.TempDir(), "deep_improve_config.yaml")
		cfgYAML := fmt.Sprintf(`defaults:
  adaptive_project_reasoning: false
  project_reasoning_budget_usd: 0.25
providers:
  mock-openai:
    type: openai_compat
    base_url: "%s"
    api_key: test-key
    api_format: openai_chat
    request_timeout_seconds: 5
    fallback_pricing_per_1m:
      input_per_1m: 1.0
      output_per_1m: 2.0
models:
  - alias: gpt-rev
    provider: mock-openai
    engine: multi-provider
    model: gpt-reviewer
    family: openai
    api_format: openai_chat
`, mock.URL)
		if err := os.WriteFile(deepCfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write deep_improve_config.yaml: %v", err)
		}

		deepSess := filepath.Join(t.TempDir(), "deep_never_created_sessions")
		var out, errBuf bytes.Buffer
		code := runProject(context.Background(), []string{
			"improve",
			"-w", ws,
			"--sessions-dir", deepSess,
			"--config", deepCfgPath,
			"--deep",
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("improve --deep failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		got := out.String()
		for _, want := range []string{
			"Developer Summary:",
			"Deep Mode: executed=true",
			"Deep Mode Stages (",
			"primary_analysis [executed]",
			"Improvement Scan: read_only=true | advisory_only=true | deep_mode=true",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("improve --deep output missing %q:\n%s", want, got)
			}
		}
		if !strings.Contains(errBuf.String(), "[round ") {
			t.Fatalf("expected progress output on stderr for improve --deep, got stderr=%q", errBuf.String())
		}
		// Deep mode may persist CostLedger spend tracking, but MUST NEVER persist KG Graph or bump Generation,
		// and MUST NEVER modify workspace files.
		_, wsHash, idErr := config.WorkspaceIdentity(ws)
		if idErr != nil {
			t.Fatalf("WorkspaceIdentity(%s): %v", ws, idErr)
		}
		if krec, lerr := session.NewKnowledgeStore(deepSess).Load(wsHash); lerr == nil && krec != nil {
			if krec.Graph != nil || krec.Generation != 0 {
				t.Fatalf("improve --deep must NEVER persist KG Graph or bump Generation, got gen=%d graph=%v", krec.Generation, krec.Graph != nil)
			}
		}
		wsEntries, rdErr := os.ReadDir(ws)
		if rdErr != nil || len(wsEntries) != 2 {
			t.Fatalf("improve --deep must not modify workspace files, got entries=%v err=%v", wsEntries, rdErr)
		}
	})

	// 3. `project --help` documents improve's default $0 static read-only scan, in-memory auto-sync, and opt-in --deep flag.
	var helpOut, helpErr bytes.Buffer
	code := runProject(context.Background(), []string{"--help"}, &helpOut, &helpErr)
	if code != 0 || helpErr.Len() != 0 {
		t.Fatalf("project --help failed: code=%d err=%q", code, helpErr.String())
	}
	helpText := helpOut.String()
	for _, want := range []string{
		"improve",
		"strictly read-only",
		"defaults to $0 static",
		"--deep",
		"Deep Improvement Mode",
		"in-memory auto-sync",
		"never writes persistent graph state",
	} {
		if !strings.Contains(helpText, want) {
			t.Fatalf("project --help missing %q:\n%s", want, helpText)
		}
	}
}

func TestPhase72CLIProjectNestedFieldsRenderingAndRedaction(t *testing.T) {
	const (
		skSentinel     = "sk-proj-Phase72ProjectOpenAIKey1234567890AB"
		ghpSentinel    = "ghp_Phase72ProjectGitHubToken1234567890"
		aizaSentinel   = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"
		bearerSentinel = "Phase72ProjectBearerToken987654321"
		pemBody        = "MIIEpAIBAAKCAQEA0123456789abcdefPROJ72KEY"
		pemSentinel    = "-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----"
	)
	sentinels := []string{skSentinel, ghpSentinel, aizaSentinel, bearerSentinel, pemBody}
	assertCleanRedacted := func(t *testing.T, label, out string) {
		t.Helper()
		if !strings.Contains(out, sandbox.RedactionMarker) {
			t.Fatalf("%s missing %s marker:\n%s", label, sandbox.RedactionMarker, out)
		}
		for _, secret := range sentinels {
			if strings.Contains(out, secret) {
				t.Fatalf("%s leaked sentinel secret %q:\n%s", label, secret, out)
			}
		}
	}

	// 1. Understand response with secrets in ModuleSummary.Owners, Responsibility, and BusinessWorkflows.
	origUnderstand := &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_phase72_understand",
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_phase72_understand",
			Modules: []types.ModuleSummary{{
				Module:          "internal/orders",
				Language:        "go",
				FileCount:       3,
				TestFileCount:   1,
				ExportedSymbols: 4,
				Owners:          []string{"@team-checkout-" + skSentinel, "codeowners-" + ghpSentinel},
				Responsibility:  "Handles order billing with Authorization: Bearer " + bearerSentinel + "\n" + pemSentinel,
			}},
			BusinessWorkflows: &types.BusinessWorkflowMap{
				Entities: []types.BusinessEntitySummary{{
					ID:            "ent_1",
					Name:          "Order-" + skSentinel,
					Module:        "internal/orders-" + aizaSentinel,
					Path:          "internal/orders/model.go",
					Fields:        []string{"Token-" + ghpSentinel},
					StatusFields:  []string{"Status-" + skSentinel},
					States:        []string{"PENDING", "PAID-" + aizaSentinel},
					LifecycleOps:  []string{"Charge-" + ghpSentinel},
					EvidenceRefs:  []string{"internal/orders/model.go:10 Authorization: Bearer " + bearerSentinel},
					EpistemicTier: types.EpistemicStronglySupported,
				}},
				StateTransitions: []types.BusinessStateTransition{{
					Entity:        "Order-" + skSentinel,
					FromState:     "PENDING",
					ToState:       "PAID-" + ghpSentinel,
					TriggerSymbol: "PayOrder-" + aizaSentinel,
					GuardSummary:  "Authorization: Bearer " + bearerSentinel,
					EvidenceRef:   "internal/orders/service.go:20\n" + pemSentinel,
					EpistemicTier: types.EpistemicStronglySupported,
				}},
				Workflows: []types.BusinessWorkflow{{
					ID:         "wf_checkout",
					Name:       "Checkout-" + aizaSentinel,
					Entrypoint: "POST /checkout?key=" + skSentinel,
					Entities:   []string{"Order-" + ghpSentinel},
					Steps: []types.BusinessWorkflowStep{{
						Symbol:      "ChargeGateway-" + ghpSentinel,
						Module:      "internal/billing-" + aizaSentinel,
						Kind:        "external_call",
						EvidenceRef: "internal/billing/pay.go:42 Authorization: Bearer " + bearerSentinel,
					}},
					CrossModulePath:           []string{"internal/api", "internal/orders-" + skSentinel},
					ErrorAndCompensationPaths: []string{"Refund-" + pemSentinel},
					RelevantTests:             []string{"internal/orders/service_test.go#" + ghpSentinel},
					EpistemicTier:             types.EpistemicStronglySupported,
				}},
				Gaps: []types.BusinessWorkflowGap{{
					ID:             "gap_1",
					Kind:           types.WorkflowGapMissingIdempotency,
					WorkflowID:     "wf_checkout",
					Entity:         "Order-" + skSentinel,
					Title:          "Missing idempotency guard " + aizaSentinel,
					Severity:       "high",
					EpistemicTier:  types.EpistemicInferred,
					EvidenceRefs:   []string{"internal/orders/service.go:30 " + ghpSentinel},
					RecommendedFix: "Require idempotency key instead of Authorization: Bearer " + bearerSentinel + "\n" + pemSentinel,
				}},
				CoverageIncomplete: true,
				ScannedFileCount:   19,
				AbstainedDetectors: []string{"detector-" + skSentinel},
				Warnings:           []string{"workflow warning " + ghpSentinel},
			},
		},
	}

	for _, tc := range []struct {
		name   string
		detail string
		asJSON bool
	}{
		{name: "understand_text_full", detail: "full", asJSON: false},
		{name: "understand_text_compact", detail: "compact", asJSON: false},
		{name: "understand_json", detail: "full", asJSON: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			printProjectResult(&buf, origUnderstand, tc.detail, tc.asJSON)
			out := buf.String()
			assertCleanRedacted(t, tc.name, out)
			if tc.asJSON {
				var parsed transport.ProjectResponse
				if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
					t.Fatalf("%s invalid JSON: %v\n%s", tc.name, err, out)
				}
				if parsed.Understanding == nil || parsed.Understanding.BusinessWorkflows == nil {
					t.Fatalf("%s missing BusinessWorkflows in JSON: %+v", tc.name, parsed.Understanding)
				}
				if len(parsed.Understanding.Modules) != 1 || !strings.Contains(parsed.Understanding.Modules[0].Responsibility, sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted ModuleSummary.Responsibility: %+v", tc.name, parsed.Understanding.Modules)
				}
				if !strings.Contains(parsed.Understanding.BusinessWorkflows.Entities[0].Name, sandbox.RedactionMarker) ||
					!strings.Contains(parsed.Understanding.BusinessWorkflows.Workflows[0].Steps[0].Symbol, sandbox.RedactionMarker) ||
					!strings.Contains(parsed.Understanding.BusinessWorkflows.Gaps[0].RecommendedFix, sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted BusinessWorkflows fields: %+v", tc.name, parsed.Understanding.BusinessWorkflows)
				}
			} else {
				for _, want := range []string{
					"owners=",
					"responsibility:",
					"Business Workflows: entities=1 | transitions=1 | workflows=1 | gaps=1 | scanned_files=19 | coverage_incomplete=true",
					"State Transitions (1/1):",
					"Top Workflows (1/1):",
					"Workflow Gaps (1/1):",
					"fix:",
					"Abstained Detectors:",
					"Workflow Warning:",
				} {
					if !strings.Contains(out, want) {
						t.Fatalf("%s text output missing %q:\n%s", tc.name, want, out)
					}
				}
				if tc.detail == "full" {
					for _, wantFull := range []string{
						"Entities (1):",
						"fields:",
						"status_fields:",
						"lifecycle_ops:",
						"internal/orders/model.go:10",
						"PENDING -> PAID-",
						"via PayOrder-",
						"[guard=",
						"internal/orders/service.go:20",
						"entities:",
						"(external_call) [internal/billing/pay.go:42",
						"cross_module_path: internal/api -> internal/orders-",
						"error_and_compensation_paths: Refund-",
						"relevant_tests: internal/orders/service_test.go#",
						"internal/orders/service.go:30",
					} {
						if !strings.Contains(out, wantFull) {
							t.Fatalf("%s full text output missing %q:\n%s", tc.name, wantFull, out)
						}
					}
				} else {
					for _, forbiddenCompact := range []string{
						"cross_module_path:",
						"error_and_compensation_paths:",
						"relevant_tests:",
					} {
						if strings.Contains(out, forbiddenCompact) {
							t.Fatalf("%s compact text output unexpectedly rendered verbose field %q:\n%s", tc.name, forbiddenCompact, out)
						}
					}
				}
			}
		})
	}
	if !strings.Contains(origUnderstand.Understanding.Modules[0].Owners[0], skSentinel) ||
		!strings.Contains(origUnderstand.Understanding.BusinessWorkflows.Workflows[0].Steps[0].Symbol, ghpSentinel) {
		t.Fatal("printProjectResult mutated caller ProjectUnderstanding/BusinessWorkflows")
	}

	// 2. Improve response with secrets in KnowledgeQualityReport Phase 7.2 fields and SuppressedRecommendation.RejectionReason.
	origImprove := &transport.ProjectResponse{
		Action:        transport.ProjectActionImprove,
		WorkspaceHash: "ws_phase72_improve",
		Improvement: &types.ImprovementReport{
			WorkspaceHash: "ws_phase72_improve",
			ReadOnly:      true,
			AdvisoryOnly:  true,
			SuppressedRecommendations: []types.SuppressedRecommendation{{
				OpportunityID:          "opp_1",
				Title:                  "Use direct DB write",
				SuppressedByDecisionID: "dec_prev",
				Reason:                 "previously rejected",
				RejectedAlternative:    "direct-write-" + skSentinel,
				RejectionReason:        "conflicts with Authorization: Bearer " + bearerSentinel + " and " + aizaSentinel + "\n" + pemSentinel,
			}},
			KnowledgeQuality: types.KnowledgeQualityReport{
				SemanticEdgeCount:                12,
				SemanticEdgeDensity:              0.75,
				TotalDecisions:                   4,
				StaleDecisionCount:               1,
				SupersededDecisionCount:          1,
				RegressedTaskCount:               3,
				RequirementsDriftedDecisionCount: 2,
				RequirementDriftWarnings:         []string{"docs/spec.md drifted with " + skSentinel},
				DefectHotspotModules:             []string{"internal/billing-" + ghpSentinel},
				HistoricalTradeoffs: []types.HistoricalTradeoffSummary{{
					DecisionID:              "dec_tradeoff_1",
					Outcome:                 "PARTIAL_ACCEPT",
					SafePaths:               []string{"internal/billing/" + aizaSentinel},
					AcceptedRecommendations: []string{"add retry backoff " + skSentinel},
					RejectedAlternatives:    []string{"global mutex Authorization: Bearer " + bearerSentinel},
					Stale:                   true,
					StaleReason:             "changed contract\n" + pemSentinel,
					ContractChanged:         true,
					RequirementsChanged:     true,
				}},
			},
		},
	}

	for _, tc := range []struct {
		name   string
		detail string
		asJSON bool
	}{
		{name: "improve_text_full", detail: "full", asJSON: false},
		{name: "improve_text_compact", detail: "compact", asJSON: false},
		{name: "improve_json", detail: "full", asJSON: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			printProjectResult(&buf, origImprove, tc.detail, tc.asJSON)
			out := buf.String()
			assertCleanRedacted(t, tc.name, out)
			if tc.asJSON {
				var parsed transport.ProjectResponse
				if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
					t.Fatalf("%s invalid JSON: %v\n%s", tc.name, err, out)
				}
				if parsed.Improvement == nil {
					t.Fatalf("%s missing Improvement in JSON", tc.name)
				}
				if !strings.Contains(parsed.Improvement.SuppressedRecommendations[0].RejectionReason, sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted RejectionReason: %+v", tc.name, parsed.Improvement.SuppressedRecommendations)
				}
				kq := parsed.Improvement.KnowledgeQuality
				if kq.RegressedTaskCount != 3 ||
					!strings.Contains(kq.RequirementDriftWarnings[0], sandbox.RedactionMarker) ||
					!strings.Contains(kq.DefectHotspotModules[0], sandbox.RedactionMarker) ||
					!strings.Contains(kq.HistoricalTradeoffs[0].AcceptedRecommendations[0], sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted KnowledgeQuality Phase 7.2 fields: %+v", tc.name, kq)
				}
			} else {
				for _, want := range []string{
					"regressed_tasks=3",
					"Requirement Drift Warnings:",
					"Defect Hotspot Modules:",
					"Historical Tradeoffs (1):",
					"rejection_reason:",
				} {
					if !strings.Contains(out, want) {
						t.Fatalf("%s text output missing %q:\n%s", tc.name, want, out)
					}
				}
			}
		})
	}
	if !strings.Contains(origImprove.Improvement.SuppressedRecommendations[0].RejectionReason, bearerSentinel) ||
		!strings.Contains(origImprove.Improvement.KnowledgeQuality.DefectHotspotModules[0], ghpSentinel) {
		t.Fatal("printProjectResult mutated caller ImprovementReport")
	}
}

func TestPhase7CLIProjectAdaptiveOptOutPrecheckProgressAndHelp(t *testing.T) {
	isolateCLIGCOperatorEnv(t)

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f001demo\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	sessDir := t.TempDir()

	// 1. Batch 1 F-001 CLI precheck alignment: explicit --adaptive-reasoning=false (and --adaptive=false)
	//    combined with --use-model MUST NOT fail early requiring model config even when default config.yaml
	//    does not exist, and MUST return $0 static_only with disabled_by_caller.
	missingCfg := filepath.Join(t.TempDir(), "does_not_exist_config.yaml")
	t.Setenv("CROSSVERIFY_CONFIG", missingCfg)

	for _, tc := range []struct {
		name string
		flag string
	}{
		{name: "adaptive_reasoning_alias_false_with_use_model", flag: "--adaptive-reasoning=false"},
		{name: "adaptive_false_with_use_model", flag: "--adaptive=false"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runProject(context.Background(), []string{
				"discover",
				"-w", ws,
				"--sessions-dir", sessDir,
				tc.flag,
				"--use-model",
				"--json",
			}, &out, &errBuf)
			if code != 0 {
				t.Fatalf("%s expected exit 0 without config file, got %d stdout=%s stderr=%s", tc.name, code, out.String(), errBuf.String())
			}
			var resp transport.ProjectResponse
			if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
				t.Fatalf("%s invalid JSON: %v\nraw=%s", tc.name, err, out.String())
			}
			if resp.ModelReasoning != nil {
				t.Fatalf("%s expected ModelReasoning=nil (static_only), got %+v", tc.name, resp.ModelReasoning)
			}
			if len(resp.ReasoningTrace) < 2 || resp.ReasoningTrace[1].Reason != "disabled_by_caller" {
				t.Fatalf("%s expected disabled_by_caller trace, got %+v", tc.name, resp.ReasoningTrace)
			}
		})
	}

	// 2. Batch 1 F-003 CLI help text accuracy.
	t.Run("project_help_accuracy", func(t *testing.T) {
		var helpOut, helpErr bytes.Buffer
		code := runProject(context.Background(), []string{"--help"}, &helpOut, &helpErr)
		if code != 0 || helpErr.Len() != 0 {
			t.Fatalf("project --help failed: code=%d err=%q", code, helpErr.String())
		}
		helpText := helpOut.String()
		for _, want := range []string{
			"defaults.adaptive_project_reasoning: true",
			"$0.25",
			"defaults.project_reasoning_budget_usd",
			"read-only",
			"$0 static-first",
			"--disable-model",
			"--use-model=false",
			"--adaptive=false",
			"--adaptive-reasoning=false",
			"takes precedence over --use-model=true",
			"disabled_by_caller",
			"durable workspace",
			"cost_budget_usd",
			"apply atomically",
			"business_workflows",
		} {
			if !strings.Contains(helpText, want) {
				t.Fatalf("project --help missing %q:\n%s", want, helpText)
			}
		}
	})

	// 3. Batch 1 F-004 CLI progress callback for config-driven adaptive reasoning (NO explicit --use-model or --adaptive flag).
	t.Run("config_driven_adaptive_progress_on_non_json", func(t *testing.T) {
		mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"opportunities":[{"id":"m1","perspective":"reliability","title":"Add config validation","what_is_missing":"Validation","why_it_matters":"Prevents bad state","affected_workflow":"startup","consequence_if_unresolved":"Crash on startup","recommended_solution":"Validate inputs","estimated_cost":"low","expected_benefit":"Safer startup","evidence_refs":["main.go:1"],"epistemic_tier":"INFERRED","user_value":4,"engineering_impact":4,"implementation_cost":2,"technical_risk":1,"confidence":0.85}]}`,
					},
				}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
			})
		}))
		defer mock.Close()

		cfgPath := filepath.Join(t.TempDir(), "adaptive_config.yaml")
		cfgYAML := fmt.Sprintf(`defaults:
  adaptive_project_reasoning: true
  project_reasoning_budget_usd: 0.25
providers:
  mock-openai:
    type: openai_compat
    base_url: "%s"
    api_key: test-key
    api_format: openai_chat
    request_timeout_seconds: 5
    fallback_pricing_per_1m:
      input_per_1m: 1.0
      output_per_1m: 2.0
models:
  - alias: gpt-rev
    provider: mock-openai
    engine: multi-provider
    model: gpt-reviewer
    family: openai
    api_format: openai_chat
`, mock.URL)
		if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
			t.Fatalf("write adaptive_config.yaml: %v", err)
		}

		// Non-JSON mode reports progress to stderr even without explicit --use-model or --adaptive flags.
		var out, errBuf bytes.Buffer
		code := runProject(context.Background(), []string{
			"discover",
			"-w", ws,
			"--sessions-dir", sessDir,
			"--config", cfgPath,
			"--task-type", "FEATURE_IMPLEMENTATION",
			"--objective", "Check startup resilience",
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("config-driven adaptive discover (text) failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if !strings.Contains(errBuf.String(), "[round ") {
			t.Fatalf("expected CLI progress output on stderr for config-driven adaptive reasoning, got stderr=%q stdout=%s", errBuf.String(), out.String())
		}

		// JSON mode must NOT emit progress lines to stderr.
		out.Reset()
		errBuf.Reset()
		code = runProject(context.Background(), []string{
			"discover",
			"-w", ws,
			"--sessions-dir", sessDir,
			"--config", cfgPath,
			"--task-type", "ARCHITECTURE_REVIEW",
			"--objective", "Inspect JSON mode progress silence",
			"--json",
		}, &out, &errBuf)
		if code != 0 {
			t.Fatalf("config-driven adaptive discover (json) failed: code=%d out=%s err=%s", code, out.String(), errBuf.String())
		}
		if strings.Contains(errBuf.String(), "[round ") {
			t.Fatalf("expected no CLI progress lines in --json mode, got stderr=%q", errBuf.String())
		}
	})
}

func TestPhase72CLIProjectBusinessWorkflowsFullVsCompactCaps(t *testing.T) {
	entities := make([]types.BusinessEntitySummary, 12)
	for i := range entities {
		entities[i] = types.BusinessEntitySummary{
			ID:            fmt.Sprintf("ent_%02d", i),
			Name:          fmt.Sprintf("OrderEntity%02d", i),
			Module:        "internal/orders",
			Path:          fmt.Sprintf("internal/orders/entity_%02d.go", i),
			Fields:        []string{fmt.Sprintf("Field%02d", i)},
			StatusFields:  []string{"Status"},
			States:        []string{"DRAFT", "SETTLED"},
			LifecycleOps:  []string{fmt.Sprintf("Settle%02d", i)},
			EvidenceRefs:  []string{fmt.Sprintf("internal/orders/entity_%02d.go:10", i)},
			EpistemicTier: types.EpistemicStronglySupported,
		}
	}
	transitions := make([]types.BusinessStateTransition, 12)
	for i := range transitions {
		transitions[i] = types.BusinessStateTransition{
			Entity:        fmt.Sprintf("OrderEntity%02d", i),
			FromState:     fmt.Sprintf("S%02d", i),
			ToState:       fmt.Sprintf("S%02d", i+1),
			TriggerSymbol: fmt.Sprintf("Advance%02d", i),
			GuardSummary:  fmt.Sprintf("guard_%02d", i),
			EvidenceRef:   fmt.Sprintf("internal/orders/trans.go:%d", i+1),
			EpistemicTier: types.EpistemicStronglySupported,
		}
	}
	workflows := make([]types.BusinessWorkflow, 10)
	for i := range workflows {
		steps := make([]types.BusinessWorkflowStep, 9)
		for s := range steps {
			steps[s] = types.BusinessWorkflowStep{
				Symbol:      fmt.Sprintf("WF%02dStep%02d", i, s),
				Module:      "internal/orders",
				Kind:        "business_logic",
				EvidenceRef: fmt.Sprintf("internal/orders/wf_%02d.go:%d", i, s+1),
			}
		}
		workflows[i] = types.BusinessWorkflow{
			ID:              fmt.Sprintf("wf_%02d", i),
			Name:            fmt.Sprintf("CheckoutWorkflow%02d", i),
			Entrypoint:      fmt.Sprintf("POST /orders/%02d", i),
			Entities:        []string{fmt.Sprintf("OrderEntity%02d", i)},
			Steps:           steps,
			CrossModulePath: []string{"internal/api", fmt.Sprintf("internal/svc_%02d", i)},
			StateTransitions: []types.BusinessStateTransition{{
				Entity:        "Order",
				FromState:     "OPEN",
				ToState:       "CLOSED",
				TriggerSymbol: fmt.Sprintf("CloseWF%02d", i),
				EvidenceRef:   fmt.Sprintf("internal/orders/close_%02d.go:7", i),
				EpistemicTier: types.EpistemicInferred,
			}},
			ErrorAndCompensationPaths: []string{fmt.Sprintf("Compensate%02d", i)},
			RelevantTests:             []string{fmt.Sprintf("internal/orders/wf_%02d_test.go", i)},
			EpistemicTier:             types.EpistemicStronglySupported,
		}
	}
	gaps := make([]types.BusinessWorkflowGap, 12)
	for i := range gaps {
		gaps[i] = types.BusinessWorkflowGap{
			ID:             fmt.Sprintf("gap_%02d", i),
			Kind:           types.WorkflowGapMissingIdempotency,
			WorkflowID:     "wf_00",
			Entity:         "OrderEntity00",
			Title:          fmt.Sprintf("Missing idempotency guard %02d", i),
			Severity:       "high",
			EpistemicTier:  types.EpistemicInferred,
			EvidenceRefs:   []string{fmt.Sprintf("internal/orders/gap_%02d.go:15", i)},
			RecommendedFix: fmt.Sprintf("Require idempotency key %02d", i),
		}
	}

	resp := &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_bw_caps",
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_bw_caps",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				Entities:         entities,
				StateTransitions: transitions,
				Workflows:        workflows,
				Gaps:             gaps,
				ScannedFileCount: 42,
			},
		},
	}

	// 1. Full text mode renders ALL items and ALL extracted fields without truncation.
	var fullBuf bytes.Buffer
	printProjectResult(&fullBuf, resp, "full", false)
	fullOut := fullBuf.String()
	for _, want := range []string{
		"Entities (12):",
		"OrderEntity11",
		"Field11",
		"internal/orders/entity_11.go:10",
		"State Transitions (12/12):",
		"OrderEntity11: S11 -> S12 via Advance11 [guard=guard_11] (internal/orders/trans.go:12)",
		"Top Workflows (10/10):",
		"CheckoutWorkflow09",
		"WF09Step08(business_logic) [internal/orders/wf_09.go:9]",
		"cross_module_path: internal/api -> internal/svc_09",
		"transitions: Order: OPEN -> CLOSED via CloseWF09 (internal/orders/close_09.go:7)",
		"error_and_compensation_paths: Compensate09",
		"relevant_tests: internal/orders/wf_09_test.go",
		"Workflow Gaps (12/12):",
		"gap_11",
		"internal/orders/gap_11.go:15",
		"Require idempotency key 11",
	} {
		if !strings.Contains(fullOut, want) {
			t.Fatalf("full text output missing %q:\n%s", want, fullOut)
		}
	}
	if strings.Contains(fullOut, " more)") {
		t.Fatalf("full text output must not truncate items with '(+N more)':\n%s", fullOut)
	}

	// 2. Compact text mode applies concise caps cleanly.
	var compactBuf bytes.Buffer
	printProjectResult(&compactBuf, resp, "compact", false)
	compactOut := compactBuf.String()
	for _, want := range []string{
		"Entities: OrderEntity00",
		"(+7 more)",
		"State Transitions (5/12):",
		"Advance04",
		"Top Workflows (4/10):",
		"CheckoutWorkflow03",
		"(+3 more)",
		"Workflow Gaps (5/12):",
		"gap_04",
	} {
		if !strings.Contains(compactOut, want) {
			t.Fatalf("compact text output missing %q:\n%s", want, compactOut)
		}
	}
	for _, forbidden := range []string{
		"OrderEntity05",
		"Advance05",
		"CheckoutWorkflow04",
		"WF00Step06",
		"gap_05",
		"cross_module_path:",
		"error_and_compensation_paths:",
		"relevant_tests:",
	} {
		if strings.Contains(compactOut, forbidden) {
			t.Fatalf("compact text output unexpectedly included capped/verbose item %q:\n%s", forbidden, compactOut)
		}
	}

	// 3. Non-mutation check.
	if len(resp.Understanding.BusinessWorkflows.Entities) != 12 ||
		len(resp.Understanding.BusinessWorkflows.StateTransitions) != 12 ||
		len(resp.Understanding.BusinessWorkflows.Workflows) != 10 ||
		len(resp.Understanding.BusinessWorkflows.Workflows[0].Steps) != 9 ||
		len(resp.Understanding.BusinessWorkflows.Gaps) != 12 {
		t.Fatal("printProjectResult mutated caller BusinessWorkflowMap")
	}
}

func TestPhase8CLIProjectTopDownLayoutBucketsNineFieldsAndRedaction(t *testing.T) {
	const (
		skSentinel     = "sk-proj-Phase8CLISecretOpenAIKey1234567890"
		ghpSentinel    = "ghp_Phase8CLISecretGitHubToken1234567890"
		aizaSentinel   = "AIzaSyPhase8CLISecretGoogleKey123456789"
		bearerSentinel = "Phase8CLISecretBearerToken987654321"
	)
	sentinels := []string{skSentinel, ghpSentinel, aizaSentinel, bearerSentinel}
	assertNoSecretLeak := func(t *testing.T, label, out string) {
		t.Helper()
		if !strings.Contains(out, sandbox.RedactionMarker) {
			t.Fatalf("%s missing %s marker:\n%s", label, sandbox.RedactionMarker, out)
		}
		for _, s := range sentinels {
			if strings.Contains(out, s) {
				t.Fatalf("%s leaked sentinel secret %q:\n%s", label, s, out)
			}
		}
	}

	costVal := 0.0315
	improveResp := &transport.ProjectResponse{
		Action:        transport.ProjectActionImprove,
		WorkspaceHash: "ws_phase8_topdown",
		GraphSummary: &types.KnowledgeGraphSummary{
			WorkspaceHash:            "ws_phase8_topdown",
			Generation:               5,
			DenyPolicyDigest:         "sha256:phase8denypolicy",
			Complete:                 true,
			AuthoritativeEnumeration: true,
			FileCount:                24,
			NodeCount:                110,
			EdgeCount:                85,
		},
		DeveloperSummary: &types.EngineeringSummary{
			Understood:             "Analyzed checkout and billing flows with token " + skSentinel,
			ContributingModels:     []string{"claude-opus (anthropic)", "codex-gpt (openai)"},
			VerifiedCount:          2,
			StronglySupportedCount: 3,
			InferredCount:          4,
			SpeculativeCount:       1,
			DisagreementHighlights: []string{"[CHALLENGE] Backoff strategy (" + ghpSentinel + ")"},
			AdjudicationHighlights: []string{"imp_2 [refined, verified=true]: Adopted jitter Authorization: Bearer " + bearerSentinel},
			Uncertainties:          []string{"Async queue retry behavior uncertain"},
			NextExecutableTasks:    []string{"Create task for imp_1 via verify_tasks"},
		},
		Improvement: &types.ImprovementReport{
			WorkspaceHash:    "ws_phase8_topdown",
			ReadOnly:         true,
			AdvisoryOnly:     true,
			DeepModeExecuted: true,
			RankingSummary: &types.DiscoveryRankingSummary{
				MandatoryCorrections: 1,
				OptionalImprovements: 2,
				ValuableImprovements: 1,
				ProductOpportunities: 1,
				SpeculativeIdeas:     1,
				PrunedLowValueCount:  2,
			},
			DeepModeStages: []types.DeepImproveStageStatus{
				{Stage: "primary_analysis", Status: "executed", ModelAlias: "claude-opus", ModelFamily: "anthropic", ItemsProduced: 2, Reason: "ref " + skSentinel},
				{Stage: "peer_analysis", Status: "executed", ModelAlias: "codex-gpt", ModelFamily: "openai", ItemsProduced: 2},
				{Stage: "cross_model_discussion", Status: "executed", ItemsProduced: 1},
				{Stage: "primary_adjudication", Status: "executed", ModelAlias: "claude-opus", ModelFamily: "anthropic", ItemsProduced: 3},
			},
			ModelDisagreements: []types.ModelDisagreement{{
				ID:              "dis_1",
				Topic:           "Idempotency key enforcement " + ghpSentinel,
				TargetID:        "imp_1",
				Stance:          "CHALLENGE",
				PrimaryModel:    "claude-opus",
				PeerModel:       "codex-gpt",
				PrimaryPosition: "Guard at handler Authorization: Bearer " + bearerSentinel,
				PeerPosition:    "Enforce unique key in storage " + aizaSentinel,
				EvidenceRefs:    []string{"internal/orders/pay.go:42", "internal/orders/store.go:18"},
				Resolution:      "Enforce at storage with handler precheck " + skSentinel,
			}},
			PrimaryAdjudications: []types.ProposalAdjudication{{
				ProposalID:             "imp_1",
				Title:                  "Enforce payment idempotency " + ghpSentinel,
				ProposedBy:             "codex-gpt",
				Disposition:            "refined",
				Rationale:              "Verified double-charge window with Authorization: Bearer " + bearerSentinel,
				EvidenceVerified:       true,
				EvidenceRefs:           []string{"internal/orders/pay.go:42"},
				ResolvedDisagreementID: "dis_1",
				Bucket:                 types.BucketMandatoryCorrection,
				ActionTier:             types.ActionTierMandatoryCorrection,
			}},
			Items: []types.ImprovementItem{
				{
					ID:                       "imp_1",
					Category:                 "repeated_defect",
					Title:                    "Fix duplicate charge race in PayOrder",
					ActionTier:               types.ActionTierMandatoryCorrection,
					Bucket:                   types.BucketMandatoryCorrection,
					EpistemicTier:            types.EpistemicConfirmed,
					Summary:                  "Concurrent retries charge twice.",
					Problem:                  "Missing idempotency guard on PayOrder (" + skSentinel + ")",
					ImpactScope:              "internal/orders checkout path",
					WhyWorthHandling:         "Prevents customer double-billing",
					EvidenceRefs:             []string{"internal/orders/pay.go:42", "internal/orders/store.go:18"},
					RecommendedAction:        "Add unique idempotency key constraint before charge (" + ghpSentinel + ")",
					Alternatives:             []string{"Redis lock", "DB unique key with Authorization: Bearer " + bearerSentinel},
					ImplementationCost:       2,
					EstimatedCost:            "Low (0.5 day)",
					PotentialSideEffects:     []string{"Requires index migration " + aizaSentinel},
					VerificationMethod:       "Run `go test -race ./internal/orders/...` with concurrent retry test",
					PriorityScore:            94.5,
					ReconsiderationJustified: true,
					ReconsiderationReason:    "Contract changed in internal/orders/pay.go (" + skSentinel + ")",
				},
				{
					ID:                "imp_2",
					Category:          "missing_tests",
					Title:             "Add retry jitter tests",
					ActionTier:        types.ActionTierOptionalImprovement,
					Bucket:            types.BucketValuableImprovement,
					EpistemicTier:     types.EpistemicStronglySupported,
					Summary:           "Retry loop untested.",
					EvidenceRefs:      []string{"internal/client/retry.go:15"},
					RecommendedAction: "Add deterministic backoff test suite.",
					PriorityScore:     78.0,
				},
				{
					ID:                "imp_3",
					Category:          "product_gap",
					Title:             "Support bulk invoice export",
					ActionTier:        types.ActionTierOptionalImprovement,
					Bucket:            types.BucketProductOpportunity,
					EpistemicTier:     types.EpistemicInferred,
					Summary:           "Users export invoices one by one.",
					EvidenceRefs:      []string{"internal/api/invoice.go:9"},
					RecommendedAction: "Add paginated bulk export endpoint.",
					PriorityScore:     66.0,
				},
				{
					ID:                "imp_4",
					Category:          "simplification",
					Title:             "Explore plugin hook DSL",
					ActionTier:        types.ActionTierSpeculativeIdea,
					Bucket:            types.BucketSpeculativeIdea,
					EpistemicTier:     types.EpistemicSpeculative,
					Summary:           "Future extensibility idea.",
					EvidenceRefs:      []string{"internal/hooks/dsl.go:1"},
					RecommendedAction: "Prototype declarative hook rules.",
					PriorityScore:     41.0,
				},
			},
			SuggestedTasks: []types.SuggestedImprovementTask{{
				Title:                 "Implement PayOrder idempotency key " + ghpSentinel,
				Description:           "Guard PayOrder with storage constraint Authorization: Bearer " + bearerSentinel,
				AffectedFiles:         []string{"internal/orders/pay.go", "internal/orders/store.go"},
				FindingIDs:            []string{"F-001"},
				DecisionID:            "dec_orders_1",
				PriorityScore:         94.5,
				ActionTier:            types.ActionTierMandatoryCorrection,
				Bucket:                types.BucketMandatoryCorrection,
				VerificationMethod:    "go test -race ./internal/orders/... # " + skSentinel,
				DependsOnSuggestedIDs: []string{"imp_prep_schema-" + aizaSentinel},
			}},
			SuppressedRecommendations: []types.SuppressedRecommendation{
				{
					OpportunityID:          "opp_rej_1",
					Title:                  "Use global process lock",
					SuppressedByDecisionID: "dec_rej_1",
					Reason:                 "suppressed_by_verified_unchanged_rejection",
					RejectedAlternative:    "global-lock",
					RejectionReason:        "Serializes unrelated tenants (" + skSentinel + ")",
				},
				{
					OpportunityID:          "opp_acc_1",
					Title:                  "Adopt exponential backoff",
					SuppressedByDecisionID: "dec_acc_1",
					Reason:                 "suppressed_by_accepted_decision",
					AcceptanceReason:       "Already tracked via task_123 (Authorization: Bearer " + bearerSentinel + ")",
				},
			},
			KnowledgeQuality: types.KnowledgeQualityReport{
				SemanticEdgeCount:                 30,
				SemanticEdgeDensity:               0.82,
				TotalDecisions:                    5,
				StaleDecisionCount:                1,
				SupersededDecisionCount:           1,
				RepeatedDefectClusterCount:        2,
				RolledBackTaskCount:               3,
				RepeatedRollbackTaskCount:         2,
				RollbackConflictCount:             1,
				RegressedTaskCount:                1,
				BaselineDriftCount:                2,
				RollbackHotspotModules:            []string{"internal/orders-" + ghpSentinel},
				UnimplementedBaselineRequirements: []string{"REQ-009 webhook signature verification " + skSentinel},
				ArchitecturalTrend: &types.ArchitecturalTrendSummary{
					Status:                   "degrading",
					SnapshotsCompared:        4,
					OversizedFileDelta:       2,
					HighCouplingModuleDelta:  1,
					UntestedModuleRatioDelta: 0.15,
					UnresolvedImportDelta:    0.05,
					Summary:                  "Coupling increased in billing Authorization: Bearer " + bearerSentinel,
				},
				RecurringRootCauses: []types.RecurringRootCauseSummary{{
					RootCause:     "unchecked nil transaction " + aizaSentinel,
					Category:      "RELIABILITY",
					Occurrences:   3,
					AffectedPaths: []string{"internal/orders/pay.go"},
					Module:        "internal/orders",
				}},
				HistoricalTradeoffs: []types.HistoricalTradeoffSummary{{
					DecisionID:              "dec_acc_1",
					Outcome:                 "PARTIAL_ACCEPT",
					Rationale:               "Keep DB authoritative (" + skSentinel + ")",
					AcceptedRecommendations: []string{"db-idempotency"},
					AcceptanceReasons:       map[string]string{"db-idempotency": "atomic under retry Authorization: Bearer " + bearerSentinel},
					RejectedAlternatives:    []string{"global-lock"},
					RejectionReasons:        map[string]string{"global-lock": "hurts latency " + ghpSentinel},
					SafePaths:               []string{"internal/orders/pay.go"},
				}},
			},
		},
		ModelReasoning: &types.ModelReasoningSummary{
			Mode:                 "independent_multi_model",
			TriggerMode:          "explicit_model",
			ReasoningDepth:       "deep",
			NoveltyKey:           "nov_phase8_cli_keep",
			StaticConfirmedCount: 2,
			ModelInferredCount:   2,
			CallsUsed:            4,
		},
		ReasoningTrace: []types.ReasoningLayerRecord{
			{Layer: "static_graph", Status: "executed", DurationMs: 25},
			{Layer: "primary_analysis", Status: "executed", ModelsUsed: []string{"claude-opus"}, DurationMs: 120},
		},
		CostLedger: &types.CostLedgerSnapshot{
			BudgetUSD: 0.25,
			SpentUSD:  costVal,
			Entries: []types.CostEntry{{
				AttemptID:   "att_p8",
				Provider:    "anthropic",
				Model:       "claude-opus",
				ActualUSD:   costVal,
				ReservedUSD: 0.05,
			}},
		},
		EstimatedCostUSD: &costVal,
	}

	// 1. Full text mode: Top-down layout + all 4 buckets + all 9 fields + disagreements/adjudications/stages
	//    + rich suggested tasks + reconsideration + separated suppressions + KnowledgeQuality Phase 8 + redaction.
	var fullBuf bytes.Buffer
	printProjectResult(&fullBuf, improveResp, "full", false)
	fullOut := fullBuf.String()
	assertNoSecretLeak(t, "phase8_improve_full", fullOut)

	// Verify Top-Down ordering: Developer Summary BEFORE detailed Improvement Scan AND BEFORE footer plumbing.
	idxDev := strings.Index(fullOut, "Developer Summary:")
	idxScan := strings.Index(fullOut, "Improvement Scan:")
	idxTrace := strings.Index(fullOut, "Reasoning Trace:")
	idxGraph := strings.Index(fullOut, "Graph: gen=")
	idxHash := strings.Index(fullOut, "Workspace Hash: ws_phase8_topdown")
	idxCost := strings.Index(fullOut, "Cost Ledger:")
	if idxDev < 0 || idxScan < 0 || idxTrace < 0 || idxGraph < 0 || idxHash < 0 || idxCost < 0 {
		t.Fatalf("missing expected layout anchors (dev=%d scan=%d trace=%d graph=%d hash=%d cost=%d):\n%s",
			idxDev, idxScan, idxTrace, idxGraph, idxHash, idxCost, fullOut)
	}
	if !(idxDev < idxScan && idxScan < idxTrace && idxTrace < idxGraph && idxGraph < idxHash && idxHash < idxCost) {
		t.Fatalf("expected top-down ordering DeveloperSummary(%d) < ImprovementScan(%d) < ReasoningTrace(%d) < Graph(%d) < WorkspaceHash(%d) < CostLedger(%d):\n%s",
			idxDev, idxScan, idxTrace, idxGraph, idxHash, idxCost, fullOut)
	}

	for _, want := range []string{
		"Facts vs Inferences: Verified (CONFIRMED): 2 | Strongly Supported: 3 | Inferred: 4 | Speculative: 1",
		"Prioritized Conclusions: Mandatory Corrections=1 | Valuable Improvements=1 | Product Opportunities=1 | Speculative Ideas=1 | Pruned Low-Value=2",
		"Mandatory Corrections (1):",
		"Valuable Improvements (1):",
		"Product Opportunities (1):",
		"Speculative Ideas (1):",
		"Deep Mode: executed=true",
		"Deep Mode Stages (4):",
		"Disagreement Highlights (1):",
		"Model Disagreements (1):",
		"Adjudication Highlights (1):",
		"Primary Adjudications (1):",
		"[refined|verified=true|mandatory_correction]",
		"Suggested Tasks (1):",
		"affected_files: internal/orders/pay.go, internal/orders/store.go",
		"verification_method: go test -race ./internal/orders/...",
		"depends_on: imp_prep_schema-",
		"[RECONSIDERED]",
		"RECONSIDERATION JUSTIFIED:",
		"problem: Missing idempotency guard",
		"evidence: internal/orders/pay.go:42, internal/orders/store.go:18",
		"impact_scope: internal/orders checkout path",
		"why_worth_handling: Prevents customer double-billing",
		"recommendation: Add unique idempotency key constraint",
		"alternatives: Redis lock; DB unique key",
		"cost: 2/5 (Low (0.5 day))",
		"potential_side_effects: Requires index migration",
		"verification_method: Run `go test -race ./internal/orders/...`",
		"repeated_rollbacks=2",
		"baseline_drift=2",
		"Architectural Trend: status=degrading (snapshots=4",
		"Rollback Hotspot Modules: internal/orders-",
		"Unimplemented Baseline Requirements (1):",
		"Recurring Root Causes (1):",
		"rationale: Keep DB authoritative",
		"acceptance_reasons: db-idempotency=atomic under retry",
		"rejection_reasons: global-lock=hurts latency",
		"Suppressed by Unchanged Rejection (1):",
		"rejection_reason: Serializes unrelated tenants",
		"Suppressed by Accepted Decision (1):",
		"acceptance_reason: Already tracked via task_123",
	} {
		if !strings.Contains(fullOut, want) {
			t.Fatalf("phase8_improve_full missing %q:\n%s", want, fullOut)
		}
	}

	// 2. Compact text mode retains concise 1-line recommendation + top evidence + reconsideration.
	var compactBuf bytes.Buffer
	printProjectResult(&compactBuf, improveResp, "compact", false)
	compactOut := compactBuf.String()
	assertNoSecretLeak(t, "phase8_improve_compact", compactOut)
	for _, want := range []string{
		"Developer Summary:",
		"RECONSIDERATION JUSTIFIED:",
		"recommendation: Add unique idempotency key constraint",
		"evidence: internal/orders/pay.go:42, internal/orders/store.go:18",
		"Suppressed by Unchanged Rejection (1):",
		"Suppressed by Accepted Decision (1):",
	} {
		if !strings.Contains(compactOut, want) {
			t.Fatalf("phase8_improve_compact missing %q:\n%s", want, compactOut)
		}
	}
	for _, verboseOnly := range []string{
		"potential_side_effects:",
		"alternatives:",
	} {
		if strings.Contains(compactOut, verboseOnly) {
			t.Fatalf("phase8_improve_compact unexpectedly rendered full-only field %q:\n%s", verboseOnly, compactOut)
		}
	}

	// 3. JSON output redacts every new Phase 8 field, preserves F-007 & F-014 fields, and never mutates caller struct.
	var jsonBuf bytes.Buffer
	printProjectResult(&jsonBuf, improveResp, "compact", true)
	jsonOut := jsonBuf.String()
	assertNoSecretLeak(t, "phase8_improve_json", jsonOut)

	var rawMap map[string]any
	if err := json.Unmarshal(jsonBuf.Bytes(), &rawMap); err != nil {
		t.Fatalf("phase8_improve_json invalid JSON: %v\n%s", err, jsonOut)
	}
	clMap, _ := rawMap["cost_ledger"].(map[string]any)
	if entries, _ := clMap["entries"].([]any); len(entries) != 1 {
		t.Fatalf("F-014 JSON missing cost_ledger.entries: %+v", clMap)
	}
	gsMap, _ := rawMap["graph_summary"].(map[string]any)
	if gsMap["deny_policy_digest"] != "sha256:phase8denypolicy" {
		t.Fatalf("F-014 JSON missing graph_summary.deny_policy_digest: %+v", gsMap)
	}
	mrMap, _ := rawMap["model_reasoning"].(map[string]any)
	if mrMap["novelty_key"] != "nov_phase8_cli_keep" {
		t.Fatalf("F-014 JSON missing model_reasoning.novelty_key: %+v", mrMap)
	}
	impMap, _ := rawMap["improvement"].(map[string]any)
	rsMap, _ := impMap["ranking_summary"].(map[string]any)
	if rsMap["optional_improvements"] != float64(2) ||
		rsMap["valuable_improvements"] != float64(1) ||
		rsMap["product_opportunities"] != float64(1) {
		t.Fatalf("F-007 JSON ranking_summary mismatch: %+v", rsMap)
	}
	if !strings.Contains(improveResp.Improvement.Items[0].Problem, skSentinel) ||
		!strings.Contains(improveResp.Improvement.ModelDisagreements[0].Topic, ghpSentinel) {
		t.Fatal("printProjectResult mutated caller Phase 8 ImprovementReport")
	}

	// 4. WorkflowScanCoverage rendering + lower-bound deny note + abstained reasons + redaction (zero denied path leakage).
	covResp := &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_phase8_coverage",
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_phase8_coverage",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				CoverageIncomplete: true,
				ScannedFileCount:   18,
				ScanCoverage: &types.WorkflowScanCoverage{
					TotalCandidateFiles:          25,
					ScannedFileCount:             18,
					ScannedByLanguage:            map[string]int{"go": 12, "ts": 6},
					UnsupportedLanguageFileCount: 3,
					SkippedByDenyCount:           4,
					DeniedSubtreePruned:          true,
					ParseFailuresTotal:           2,
					ParseFailuresByLanguage:      map[string]int{"ts": 2},
					UnresolvedCallSiteCount:      5,
					InterfaceCallCount:           3,
					DynamicCallCount:             2,
					AsyncBoundaryCount:           4,
					ExternalServiceCallCount:     6,
					TruncatedChainCount:          1,
					OutputTruncated:              true,
					AbstainedByDetector: map[string]string{
						"operation_race_condition": "coverage_incomplete Authorization: Bearer " + bearerSentinel,
					},
				},
				Workflows: []types.BusinessWorkflow{{
					ID:                "wf_1",
					Name:              "Checkout",
					EpistemicTier:     types.EpistemicInferred,
					ChainTruncated:    true,
					BoundaryCrossings: []string{"external_service", "async"},
					Uncertainties:     []string{"dynamic dispatch " + skSentinel},
					Steps: []types.BusinessWorkflowStep{{
						Symbol:       "CallGateway",
						Kind:         "external_call",
						BoundaryKind: "external_service",
						EvidenceRef:  "pay.go:10",
					}},
				}},
			},
		},
	}
	var covTextBuf, covJSONBuf bytes.Buffer
	printProjectResult(&covTextBuf, covResp, "full", false)
	printProjectResult(&covJSONBuf, covResp, "full", true)
	covText := covTextBuf.String()
	covJSON := covJSONBuf.String()
	assertNoSecretLeak(t, "phase8_coverage_text", covText)
	assertNoSecretLeak(t, "phase8_coverage_json", covJSON)
	for _, want := range []string{
		"Scan Coverage: scanned=18/25 | unsupported_lang=3 | parse_failures=2 | skipped_deny=4 (lower bound; denied subtree pruned)",
		"langs=go:12,ts:6",
		"parse_failures_by_lang=ts:2",
		"Call/Boundary Coverage: unresolved=5 | interface=3 | dynamic=2 | async=4 | external=6 | truncated_chains=1 | output_truncated=true",
		"Abstained Detectors: operation_race_condition=coverage_incomplete",
		"[chain_truncated]",
		"<external_service>",
		"boundary_crossings: external_service, async",
	} {
		if !strings.Contains(covText, want) {
			t.Fatalf("phase8_coverage_text missing %q:\n%s", want, covText)
		}
	}

	// 5. Real end-to-end CLI `discover --detail compact --json` & `--detail full --json` verify F-007 & F-014 compact/full parity.
	isolateCLIGCOperatorEnv(t)
	ws := createSyntheticGoRepo(t)
	sessDir := t.TempDir()
	var discOut, discErr bytes.Buffer
	code := runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--sessions-dir", sessDir,
		"--detail", "compact",
		"--json",
	}, &discOut, &discErr)
	if code != 0 {
		t.Fatalf("discover --detail compact --json failed: code=%d err=%s", code, discErr.String())
	}
	var discResp transport.ProjectResponse
	if err := json.Unmarshal(discOut.Bytes(), &discResp); err != nil {
		t.Fatalf("unmarshal compact discover JSON: %v\n%s", err, discOut.String())
	}
	if discResp.GraphSummary == nil || strings.TrimSpace(discResp.GraphSummary.DenyPolicyDigest) != "" {
		t.Fatalf("F-014 CLI compact discover must omit deny_policy_digest: %+v", discResp.GraphSummary)
	}
	if discResp.DiscoverySummary == nil ||
		discResp.DiscoverySummary.OptionalImprovements != discResp.DiscoverySummary.ValuableImprovements+discResp.DiscoverySummary.ProductOpportunities {
		t.Fatalf("F-007 CLI compact discover summary mismatch: %+v", discResp.DiscoverySummary)
	}
	if len(discResp.Opportunities) == 0 {
		t.Fatalf("expected non-empty opportunities in compact discover JSON")
	}
	if !discResp.Opportunities[0].Bucket.IsValid() || !discResp.Opportunities[0].ActionTier.IsValid() ||
		len(discResp.Opportunities[0].EvidenceRefs) == 0 || strings.TrimSpace(discResp.Opportunities[0].RecommendedSolution) == "" {
		t.Fatalf("F-007/F-014 CLI compact discover opportunity missing expected fields: %+v", discResp.Opportunities[0])
	}
	var discFullOut, discFullErr bytes.Buffer
	fullCode := runProject(context.Background(), []string{
		"discover",
		"-w", ws,
		"--sessions-dir", sessDir,
		"--detail", "full",
		"--json",
	}, &discFullOut, &discFullErr)
	if fullCode != 0 {
		t.Fatalf("discover --detail full --json failed: code=%d err=%s", fullCode, discFullErr.String())
	}
	var discFullResp transport.ProjectResponse
	if err := json.Unmarshal(discFullOut.Bytes(), &discFullResp); err != nil {
		t.Fatalf("unmarshal full discover JSON: %v\n%s", err, discFullOut.String())
	}
	if discFullResp.GraphSummary == nil || strings.TrimSpace(discFullResp.GraphSummary.DenyPolicyDigest) == "" {
		t.Fatalf("F-014 CLI full discover must retain deny_policy_digest: %+v", discFullResp.GraphSummary)
	}
}
