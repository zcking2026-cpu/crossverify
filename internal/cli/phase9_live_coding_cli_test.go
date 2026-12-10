package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/eval"
)

const phase9LiveBuggyInvoiceGo = `package invoice

// CalculateTotal has intentional first-pass bugs (missing negative check and floor rounding).
func CalculateTotal(subtotalCents int, discountPercent int, taxBps int) (int, error) {
	if discountPercent > 100 {
		discountPercent = 100
	}
	discounted := subtotalCents - (subtotalCents*discountPercent)/100
	tax := (discounted * taxBps) / 10000
	return discounted + tax, nil
}
`

const phase9LiveFixedInvoiceGo = `package invoice

import "errors"

// CalculateTotal returns the final invoice amount in cents after validating inputs,
// clamping discounts above 100%, and applying half-up basis-point tax rounding.
func CalculateTotal(subtotalCents int, discountPercent int, taxBps int) (int, error) {
	if subtotalCents < 0 || discountPercent < 0 || taxBps < 0 {
		return 0, errors.New("invoice inputs must be non-negative")
	}
	if discountPercent > 100 {
		discountPercent = 100
	}
	discounted := subtotalCents - (subtotalCents*discountPercent)/100
	tax := (discounted*taxBps + 5000) / 10000
	return discounted + tax, nil
}
`

func phase9OpenAIChatResponse(content string, promptTok, compTok int) map[string]any {
	return map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "stop",
			"message": map[string]any{
				"role":    "assistant",
				"content": content,
			},
		}},
		"usage": map[string]any{
			"prompt_tokens":     promptTok,
			"completion_tokens": compTok,
			"total_tokens":      promptTok + compTok,
		},
	}
}

func phase9OpenAIToolCallsResponse(toolCalls []map[string]any, promptTok, compTok int) map[string]any {
	return map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "tool_calls",
			"message": map[string]any{
				"role":       "assistant",
				"content":    "",
				"tool_calls": toolCalls,
			},
		}},
		"usage": map[string]any{
			"prompt_tokens":     promptTok,
			"completion_tokens": compTok,
			"total_tokens":      promptTok + compTok,
		},
	}
}

func newPhase9ControlledLiveCodingServers(t *testing.T, buggyFirstPass bool) (*httptest.Server, *httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var hostHits, revHits atomic.Int32

	hostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hostHits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Messages []map[string]any `json:"messages"`
		}
		_ = json.Unmarshal(raw, &req)
		userText := ""
		for _, m := range req.Messages {
			if role, _ := m["role"].(string); role == "user" {
				userText, _ = m["content"].(string)
			}
		}
		var payload map[string]any
		_ = json.Unmarshal([]byte(userText), &payload)
		phase, _ := payload["phase"].(string)

		w.Header().Set("Content-Type", "application/json")
		switch phase {
		case "plan":
			out, _ := json.Marshal(eval.HostPlanOutput{
				PlanSummary: "Update invoice.CalculateTotal in invoice.go to validate negative inputs, clamp discountPercent > 100, and round basis-point taxes half-up.",
				TargetFiles: []string{"invoice.go"},
				Steps:       []string{"Validate negative inputs", "Clamp discountPercent at 100", "Apply half-up rounding"},
			})
			_ = json.NewEncoder(w).Encode(phase9OpenAIChatResponse(string(out), 110, 45))
		case "generate_code":
			content := phase9LiveFixedInvoiceGo
			if buggyFirstPass {
				content = phase9LiveBuggyInvoiceGo
			}
			out, _ := json.Marshal(eval.HostCodeOutput{
				Summary: "Implemented invoice.CalculateTotal in invoice.go",
				Edits:   []eval.HostFileEdit{{Path: "invoice.go", Action: "modify", Content: content}},
			})
			_ = json.NewEncoder(w).Encode(phase9OpenAIChatResponse(string(out), 210, 140))
		case "diagnose_and_repair":
			out, _ := json.Marshal(eval.HostRepairOutput{
				Diagnosis: "Observed go test failure showed negative inputs were accepted and tax used floor division instead of half-up rounding.",
				RootCause: "Missing negative input guard and +5000 half-up term in tax calculation.",
				Edits:     []eval.HostFileEdit{{Path: "invoice.go", Action: "modify", Content: phase9LiveFixedInvoiceGo}},
			})
			_ = json.NewEncoder(w).Encode(phase9OpenAIChatResponse(string(out), 240, 150))
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))

	revSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		revHits.Add(1)
		raw, _ := io.ReadAll(r.Body)
		var req struct {
			Messages []map[string]any `json:"messages"`
		}
		_ = json.Unmarshal(raw, &req)
		hasToolResult := false
		for _, m := range req.Messages {
			if role, _ := m["role"].(string); role == "tool" {
				hasToolResult = true
				break
			}
		}

		w.Header().Set("Content-Type", "application/json")
		lowerAll := strings.ToLower(string(raw))
		if strings.Contains(lowerAll, "analysisbaseline") || strings.Contains(lowerAll, "requirements baseline") {
			baselineJSON, _ := json.Marshal(map[string]any{
				"summary": "Invoice calculation baseline requirements",
				"items": []map[string]any{
					{
						"id":          "REQ-001",
						"title":       "Reject negative invoice inputs",
						"description": "CalculateTotal must return an error when subtotalCents, discountPercent, or taxBps is negative.",
						"class":       "EXPLICIT",
					},
					{
						"id":          "REQ-002",
						"title":       "Clamp discounts above 100%",
						"description": "CalculateTotal must cap discountPercent > 100 to 100 so totals are never negative.",
						"class":       "EXPLICIT",
					},
					{
						"id":          "REQ-003",
						"title":       "Half-up basis point tax rounding",
						"description": "CalculateTotal must compute tax using (discounted*taxBps + 5000) / 10000.",
						"class":       "EXPLICIT",
					},
				},
			})
			_ = json.NewEncoder(w).Encode(phase9OpenAIChatResponse(string(baselineJSON), 100, 90))
			return
		}

		if !hasToolResult {
			_ = json.NewEncoder(w).Encode(phase9OpenAIToolCallsResponse([]map[string]any{{
				"id":   "call_read_invoice",
				"type": "function",
				"function": map[string]any{
					"name":      "read_file",
					"arguments": `{"path":"invoice.go","start_line":1,"end_line":100}`,
				},
			}}, 110, 30))
			return
		}

		passJSON, _ := json.Marshal(map[string]any{
			"verdict": "PASS",
			"summary": "Verified invoice.CalculateTotal satisfies all requirements and confined tests passed cleanly.",
			"derived_invariants": []map[string]any{{
				"id":          "INV-1",
				"description": "CalculateTotal rejects negative inputs, caps discounts at 100%, and applies half-up tax rounding",
				"source_ref":  "invoice.go:1-20",
			}},
			"stage1_plan_checks": []map[string]any{{
				"requirement": "Validate negative inputs, clamp discount > 100, and round tax half-up",
				"status":      "IMPLEMENTED",
				"evidence":    "invoice.go:1-20",
			}},
			"stage2_code_and_tests": map[string]any{
				"test_integrity_status":   "SOLID",
				"commands_run":            []any{},
				"requested_host_commands": []any{},
				"findings":                []any{},
			},
			"stage3_security_invariants": map[string]any{
				"findings": []any{},
			},
			"findings": []any{},
		})
		_ = json.NewEncoder(w).Encode(phase9OpenAIChatResponse(string(passJSON), 160, 110))
	}))

	return hostSrv, revSrv, &hostHits, &revHits
}

func writePhase9LiveCodingOperatorConfig(t *testing.T, hostURL, revURL string) string {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "operator_config.yaml")
	cfgYAML := fmt.Sprintf(`defaults:
  allow_same_family: false
  max_turns_per_round: 8
  wait_seconds: 20
providers:
  hostprov:
    type: openai_compat
    api_format: openai_chat
    base_url: %q
    api_key: "sk-test-host-live"
    request_timeout_seconds: 15
  revprov:
    type: openai_compat
    api_format: openai_chat
    base_url: %q
    api_key: "sk-test-rev-live"
    request_timeout_seconds: 15
models:
  - alias: host-openai
    family: openai
    engine: multi-provider
    provider: hostprov
    model: "gpt-host-mock"
    api_format: openai_chat
    pricing:
      input_per_1m: 1.0
      output_per_1m: 1.0
  - alias: rev-anthropic
    family: anthropic
    engine: multi-provider
    provider: revprov
    model: "claude-rev-mock"
    api_format: openai_chat
    pricing:
      input_per_1m: 1.0
      output_per_1m: 1.0
`, hostURL, revURL)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write operator config: %v", err)
	}
	return cfgPath
}

func decodeLiveCodingReportJSON(t *testing.T, raw []byte) eval.LiveCodingEvalReport {
	t.Helper()
	var rep eval.LiveCodingEvalReport
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatalf("decode LiveCodingEvalReport JSON: %v\nraw stdout:\n%s", err, string(raw))
	}
	return rep
}

func TestPhase9LiveCodingCLIFailClosedAdmissionGates(t *testing.T) {
	isolateCLIGCOperatorEnv(t)
	ctx := context.Background()

	hostSrv, revSrv, hostHits, revHits := newPhase9ControlledLiveCodingServers(t, false)
	defer hostSrv.Close()
	defer revSrv.Close()
	cfgPath := writePhase9LiveCodingOperatorConfig(t, hostSrv.URL, revSrv.URL)

	cases := []struct {
		name               string
		args               []string
		wantDenialSubstr   string
		wantBudgetContract string
	}{
		{
			name:               "coding_live_missing_authorize",
			args:               []string{"eval", "coding-live", "--json"},
			wantDenialSubstr:   "--authorize-live-coding",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "eval_flag_live_coding_missing_authorize",
			args:               []string{"eval", "--live-coding", "--json"},
			wantDenialSubstr:   "--authorize-live-coding",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "missing_enable_live_runner",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--budget-usd", "1.0", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "--enable-live-runner",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "omitted_budget_usd_on_subcommand",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "budget_usd > 0",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "omitted_budget_usd_on_live_coding_flag_does_not_inherit_legacy_default",
			args:               []string{"eval", "--live-coding", "--authorize-live-coding", "--enable-live-runner", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "budget_usd > 0",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "zero_budget_usd",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "0", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "budget_usd > 0",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "negative_budget_usd",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "-2.5", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "budget_usd > 0",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "nan_budget_usd",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "NaN", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "budget_usd > 0",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "external_command_without_external_mode",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "1.0", "--external-host-command", "echo hello", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "--external-host-command-mode",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "external_mode_without_allow_unmetered",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "1.0", "--external-host-command-mode", "--external-host-command", "echo hello", "--external-host-timeout", "30s", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "--allow-unmetered-host-command",
			wantBudgetContract: eval.SuiteBudgetContractExternalHostUnmetered,
		},
		{
			name:               "external_mode_without_timeout",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "1.0", "--external-host-command-mode", "--allow-unmetered-host-command", "--external-host-command", "echo hello", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "external_host_timeout",
			wantBudgetContract: eval.SuiteBudgetContractExternalHostUnmetered,
		},
		{
			name:               "missing_explicit_config_fails_closed_with_structured_json",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "1.0", "--config", filepath.Join(t.TempDir(), "does_not_exist.yaml"), "--json"},
			wantDenialSubstr:   "load operator config",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
		{
			name:               "confinement_denied_without_sandbox_wrapper_or_allow_unconfined",
			args:               []string{"eval", "coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "1.0", "--config", cfgPath, "--json"},
			wantDenialSubstr:   "unconfined",
			wantBudgetContract: eval.SuiteBudgetContractSharedLedger,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			beforeHost := hostHits.Load()
			beforeRev := revHits.Load()

			var out, errOut bytes.Buffer
			code := Run(ctx, tc.args, strings.NewReader(""), &out, &errOut)
			if code == 0 {
				t.Fatalf("expected non-zero exit code for %v, got 0\nstdout:\n%s\nstderr:\n%s", tc.args, out.String(), errOut.String())
			}
			rep := decodeLiveCodingReportJSON(t, out.Bytes())
			if rep.Status != eval.LiveCodingStatusDenied {
				t.Fatalf("status = %q, want %q", rep.Status, eval.LiveCodingStatusDenied)
			}
			if rep.Executed {
				t.Fatalf("executed = true, want false")
			}
			if rep.Passed {
				t.Fatalf("passed = true, want false")
			}
			if !rep.DependsOnHostCodingAgent {
				t.Fatalf("depends_on_host_coding_agent = false, want true")
			}
			if rep.ExecutionMode != eval.LiveCodingExecutionModeLiveProvider {
				t.Fatalf("execution_mode = %q, want %q", rep.ExecutionMode, eval.LiveCodingExecutionModeLiveProvider)
			}
			if rep.SuiteBudgetContract != tc.wantBudgetContract {
				t.Fatalf("suite_budget_contract = %q, want %q", rep.SuiteBudgetContract, tc.wantBudgetContract)
			}
			if !strings.Contains(strings.ToLower(rep.DenialReason), strings.ToLower(tc.wantDenialSubstr)) {
				t.Fatalf("denial_reason = %q, want substring %q", rep.DenialReason, tc.wantDenialSubstr)
			}
			if hostHits.Load() != beforeHost || revHits.Load() != beforeRev {
				t.Fatalf("denied case must perform ZERO HTTP requests (host delta=%d rev delta=%d)", hostHits.Load()-beforeHost, revHits.Load()-beforeRev)
			}
		})
	}
}

func TestPhase9LiveCodingCLIEndToEndControlledHTTP(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy full-corpus benchmark/E2E in -short mode; covered by linux-full & ci-full")
	}
	isolateCLIGCOperatorEnv(t)
	ctx := context.Background()

	// Exercise the full 10-stage pipeline including intentional first-pass failure -> diagnosis -> repair -> review PASS -> KG update.
	hostSrv, revSrv, hostHits, revHits := newPhase9ControlledLiveCodingServers(t, true)
	defer hostSrv.Close()
	defer revSrv.Close()
	cfgPath := writePhase9LiveCodingOperatorConfig(t, hostSrv.URL, revSrv.URL)

	t.Run("coding_live_subcommand_json_end_to_end", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := Run(ctx, []string{
			"eval", "coding-live",
			"--authorize-live-coding",
			"--enable-live-runner",
			"--budget-usd", "1.0",
			"--host-model", "host-openai",
			"--reviewer-model", "rev-anthropic",
			"--max-repair-iterations", "2",
			"--allow-unconfined-eval-subprocesses",
			"--config", cfgPath,
			"--json",
		}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("expected exit 0 on end-to-end controlled HTTP coding-live run, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
		}
		rep := decodeLiveCodingReportJSON(t, out.Bytes())
		if rep.Status != eval.LiveCodingStatusCompleted {
			t.Fatalf("status = %q, want %q (error=%q)", rep.Status, eval.LiveCodingStatusCompleted, rep.Error)
		}
		if !rep.Executed || !rep.Passed {
			t.Fatalf("expected executed=true passed=true, got executed=%t passed=%t", rep.Executed, rep.Passed)
		}
		if !rep.DependsOnHostCodingAgent {
			t.Fatalf("depends_on_host_coding_agent = false, want true")
		}
		if rep.ExecutionMode != eval.LiveCodingExecutionModeLiveProvider {
			t.Fatalf("execution_mode = %q, want %q", rep.ExecutionMode, eval.LiveCodingExecutionModeLiveProvider)
		}
		if rep.SuiteBudgetContract != eval.SuiteBudgetContractSharedLedger || !rep.BudgetFullyEnforced {
			t.Fatalf("unexpected suite budget contract=%q fully_enforced=%t", rep.SuiteBudgetContract, rep.BudgetFullyEnforced)
		}
		if hostHits.Load() < 3 || revHits.Load() < 3 {
			t.Fatalf("expected real host (>=3) and reviewer (>=3) HTTP calls, got host=%d rev=%d", hostHits.Load(), revHits.Load())
		}
		if rep.HostAgentMetrics.PlanCalls != 1 || rep.HostAgentMetrics.GenerationCalls != 1 || rep.HostAgentMetrics.DiagnosisCalls != 1 || rep.HostAgentMetrics.RepairIterationsTotal != 1 {
			t.Fatalf("unexpected host agent metrics: %+v", rep.HostAgentMetrics)
		}
		if !rep.HostAgentMetrics.MeteredBySuiteLedger {
			t.Fatalf("expected host agent to be metered by suite ledger")
		}
		if rep.OrchestrationMetrics.ScenariosPassed != 1 || rep.OrchestrationMetrics.ObservedFailuresCaught != 1 ||
			rep.OrchestrationMetrics.IndependentReviewPassed != 1 || !rep.OrchestrationMetrics.CrossFamilyEnforced ||
			!rep.OrchestrationMetrics.ReviewerCommandsConfined || rep.OrchestrationMetrics.KnowledgeGraphUpdated != 1 ||
			rep.OrchestrationMetrics.SuiteBudgetSpentUSD <= 0 || rep.OrchestrationMetrics.SuiteBoundViolated {
			t.Fatalf("unexpected orchestration metrics: %+v", rep.OrchestrationMetrics)
		}
		if len(rep.Scenarios) != 1 || len(rep.Scenarios[0].Stages) != 10 {
			t.Fatalf("expected 1 scenario with 10 stages, got %d scenario(s)", len(rep.Scenarios))
		}
	})

	t.Run("eval_live_coding_flag_text_end_to_end", func(t *testing.T) {
		var out, errOut bytes.Buffer
		code := Run(ctx, []string{
			"eval", "--live-coding",
			"--authorize-live-coding",
			"--enable-live-runner",
			"--budget-usd", "1.0",
			"--allow-unconfined-eval-subprocesses",
			"--config", cfgPath,
		}, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("expected exit 0 on eval --live-coding text run, got %d\nstdout:\n%s\nstderr:\n%s", code, out.String(), errOut.String())
		}
		text := out.String()
		for _, want := range []string{
			"CrossVerify Live Coding Agent E2E Evaluation",
			"Status:                 completed (executed=true, passed=true)",
			"Execution Mode:         live_provider_authorized",
			"Depends On Host Agent:  true",
			"Host Coding Agent Metrics",
			"CrossVerify Orchestration & Verification Metrics",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("expected text report to contain %q, got:\n%s", want, text)
			}
		}
	})
}

func TestPhase9LiveCodingCLIHelpFlagValidationAndCommandParsing(t *testing.T) {
	isolateCLIGCOperatorEnv(t)
	ctx := context.Background()

	// 1. Help text for both `eval --help` and `eval coding-live --help`.
	for _, tc := range []struct {
		args  []string
		wants []string
	}{
		{
			args:  []string{"eval", "--help"},
			wants: []string{"crossverify eval coding-live", "--live-coding", "--authorize-live-coding", "--allow-unconfined-eval-subprocesses"},
		},
		{
			args:  []string{"eval", "coding-live", "--help"},
			wants: []string{"crossverify eval coding-live", "--authorize-live-coding", "--enable-live-runner", "--budget-usd", "--external-host-command", "--max-repair-iterations"},
		},
	} {
		var out, errOut bytes.Buffer
		code := Run(ctx, tc.args, strings.NewReader(""), &out, &errOut)
		if code != 0 || errOut.Len() != 0 {
			t.Fatalf("%v failed: code=%d stdout=%q stderr=%q", tc.args, code, out.String(), errOut.String())
		}
		for _, want := range tc.wants {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("%v help missing %q:\n%s", tc.args, want, out.String())
			}
		}
		if strings.Contains(out.String(), "CROSSVERIFY_ENABLE_LIVE_BENCHMARK") {
			t.Fatalf("%v help must not mention CROSSVERIFY_ENABLE_LIVE_BENCHMARK", tc.args)
		}
	}

	// 2. CLI usage / flag validation errors exit 2.
	badArgs := [][]string{
		{"eval", "--live", "--live-coding"},
		{"eval", "--authorize-live-coding"},
		{"eval", "--live-coding", "--config", ""},
		{"eval", "coding-live", "--config", ""},
		{"eval", "coding-live", "--max-repair-iterations", "-1"},
		{"eval", "coding-live", "--unknown-flag"},
		{"eval", "coding-live", "extra-positional"},
		{"eval", "coding-live", "--external-host-command", `"unterminated`},
	}
	for _, args := range badArgs {
		var out, errOut bytes.Buffer
		code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
		if code != 2 {
			t.Errorf("args=%v got exit %d, want 2 (stdout=%q stderr=%q)", args, code, out.String(), errOut.String())
		}
		if errOut.Len() == 0 {
			t.Errorf("args=%v expected stderr error message", args)
		}
	}

	// 3. Unit tests for --external-host-command parsing (repeated argv, space/quoted Windows paths, CSV).
	parseCases := []struct {
		name    string
		raw     []string
		want    []string
		wantErr bool
	}{
		{
			name: "empty",
			raw:  nil,
			want: nil,
		},
		{
			name: "repeated_argv_verbatim",
			raw:  []string{`C:\Program Files\agent\cli.exe`, "--phase", "{phase}"},
			want: []string{`C:\Program Files\agent\cli.exe`, "--phase", "{phase}"},
		},
		{
			name: "single_space_separated_windows_path",
			raw:  []string{`C:\tools\agent.exe --phase {phase} --req {request_file}`},
			want: []string{`C:\tools\agent.exe`, "--phase", "{phase}", "--req", "{request_file}"},
		},
		{
			name: "single_quoted_path_with_spaces",
			raw:  []string{`"C:\Program Files\my agent\cli.exe" --phase '{phase}'`},
			want: []string{`C:\Program Files\my agent\cli.exe`, "--phase", "{phase}"},
		},
		{
			name: "single_csv_compact",
			raw:  []string{"my-agent,--phase,{phase},--req,{request_file}"},
			want: []string{"my-agent", "--phase", "{phase}", "--req", "{request_file}"},
		},
		{
			name: "single_csv_with_spaces",
			raw:  []string{"my-agent, --phase, {phase}"},
			want: []string{"my-agent", "--phase", "{phase}"},
		},
		{
			name: "space_separated_with_comma_inside_arg",
			raw:  []string{"my-agent --tags a,b --phase {phase}"},
			want: []string{"my-agent", "--tags", "a,b", "--phase", "{phase}"},
		},
		{
			name:    "unterminated_quote",
			raw:     []string{`"C:\Program Files\agent.exe`},
			wantErr: true,
		},
	}
	for _, tc := range parseCases {
		t.Run("parse_"+tc.name, func(t *testing.T) {
			got, err := parseExternalHostCommandFlags(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error for %v, got nil (%v)", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error for %v: %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("parseExternalHostCommandFlags(%v) = %#v, want %#v", tc.raw, got, tc.want)
			}
		})
	}
}
