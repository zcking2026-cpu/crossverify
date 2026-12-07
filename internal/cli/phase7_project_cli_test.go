package cli

import (
	"bytes"
	"context"
	"encoding/json"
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
