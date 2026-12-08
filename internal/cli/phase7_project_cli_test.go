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

	"crossverify/internal/sandbox"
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

	// 1. Disallowed model flags fail fast at shared validation (exit 2) before touching config or store.
	rejectCases := []struct {
		name    string
		args    []string
		wantSub string
	}{
		{
			name:    "improve_use_model",
			args:    []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--use-model"},
			wantSub: `action "improve" is strictly static and does not support use_model=true`,
		},
		{
			name:    "improve_adaptive_true",
			args:    []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--adaptive=true"},
			wantSub: `action "improve" is strictly static and does not support adaptive_reasoning=true`,
		},
		{
			name:    "improve_max_model_calls",
			args:    []string{"improve", "-w", ws, "--sessions-dir", nonexistentSess, "--max-model-calls", "1"},
			wantSub: `action "improve" is strictly static and does not support max_model_calls`,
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

	// 2. Static opt-out flags and omitted model options succeed without model config and without writing persistent graph state.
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out, errBuf bytes.Buffer
			code := runProject(context.Background(), tc.args, &out, &errBuf)
			if code != 0 {
				t.Fatalf("%s: expected exit 0, got %d (out=%q err=%q)", tc.name, code, out.String(), errBuf.String())
			}
			if !strings.Contains(out.String(), "Improvement Scan: read_only=true | advisory_only=true") {
				t.Fatalf("%s: expected read-only Improvement Scan output, got:\n%s", tc.name, out.String())
			}
			if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
				t.Fatalf("%s: improve must not write persistent graph/session dirs on disk (%s stat err=%v)", tc.name, nonexistentSess, err)
			}
		})
	}

	// 3. `project --help` documents improve's strictly read-only, static $0 scan and in-memory auto-sync.
	var helpOut, helpErr bytes.Buffer
	code := runProject(context.Background(), []string{"--help"}, &helpOut, &helpErr)
	if code != 0 || helpErr.Len() != 0 {
		t.Fatalf("project --help failed: code=%d err=%q", code, helpErr.String())
	}
	helpText := helpOut.String()
	for _, want := range []string{
		"improve",
		"strictly read-only, static ($0)",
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
