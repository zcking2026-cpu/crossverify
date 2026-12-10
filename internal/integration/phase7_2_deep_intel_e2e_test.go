package integration

import (
	"bufio"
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
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/cli"
	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/eval"
	"crossverify/internal/hook"
	"crossverify/internal/intel"
	"crossverify/internal/mcp"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func p72WriteFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return full
}

func p72IsolateEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "isolated_config.yaml"))
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(t.TempDir(), "isolated_sessions"))
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "")
}

func p72NewService(t *testing.T, cfg *config.Config, sessionsDir string) (*orchestrator.Service, *session.Store) {
	t.Helper()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("session.NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	multi := engine.NewMultiProviderEngineWithRegistry(cfg, reg.Providers(), pb)
	reg.Register(multi)
	multi.RegisterAliases(reg)
	return orchestrator.New(cfg, store, reg, pb), store
}

func p72BoolPtr(v bool) *bool { return &v }
func p72IntPtr(v int) *int    { return &v }

func p72RunGit(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func p72RunPreToolAntigravity(t *testing.T, opts hook.HookOptions, cwd, cmdLine string) (string, string) {
	t.Helper()
	payload, err := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           cwd,
		"toolCall": map[string]any{
			"name": "run_command",
			"args": map[string]any{
				"CommandLine": cmdLine,
			},
		},
	})
	if err != nil {
		t.Fatalf("marshal PreToolUse payload: %v", err)
	}
	var stdout, stderr bytes.Buffer
	code := hook.RunPreToolWithOptions(bytes.NewReader(payload), &stdout, &stderr, opts)
	if code != 0 {
		t.Fatalf("RunPreToolWithOptions exited %d (stderr=%q)", code, stderr.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal PreToolUse response %q: %v", stdout.String(), err)
	}
	return resp["decision"], resp["reason"]
}

// TestHelperPhase72DriftCommand is invoked ONLY as a subprocess verify_command during
// TestPhase72E2E_LongTermFeedbackLoop to simulate an external live-workspace file mutation
// between verification command execution and commit recheck, triggering genuine TaskRegressed.
func TestHelperPhase72DriftCommand(t *testing.T) {
	if os.Getenv("CROSSVERIFY_P72_DRIFT_HELPER") != "1" {
		return
	}
	target := os.Getenv("CROSSVERIFY_P72_DRIFT_TARGET")
	marker := os.Getenv("CROSSVERIFY_P72_DRIFT_MARKER")
	if target != "" {
		shouldMutate := true
		if marker != "" {
			f, err := os.OpenFile(marker, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
			if err != nil {
				shouldMutate = false
			} else {
				_ = f.Close()
			}
		}
		if shouldMutate {
			mutated := "package orders\n\nfunc HelperTag() string { return \"drifted_mid_verify\" }\n"
			if err := os.WriteFile(target, []byte(mutated), 0o600); err != nil {
				fmt.Fprintf(os.Stderr, "drift write error: %v\n", err)
				os.Exit(5)
			}
		}
	}
	fmt.Fprintln(os.Stdout, "p72 drift helper ok")
	os.Exit(0)
}

// =============================================================================
// Scenario 1: Fresh Collaborative Default vs Legacy Backward Compatibility,
//             Task-Gated Adaptive Escalation, Dual-Ledger Budget & Explicit Opt-Out
// =============================================================================

func TestPhase72E2E_AdaptiveDefaultPolicyAndBudget(t *testing.T) {
	p72IsolateEnv(t)
	ctx := context.Background()

	// 1. Fresh `crossverify init` in default Collaborative mode persists
	//    adaptive_project_reasoning=true and project_reasoning_budget_usd=0.25.
	freshCfgPath := filepath.Join(t.TempDir(), "fresh_config.yaml")
	var initOut, initErr bytes.Buffer
	code := cli.Run(ctx, []string{"init", "--config", freshCfgPath}, nil, &initOut, &initErr)
	if code != 0 {
		t.Fatalf("crossverify init failed (code=%d): stderr=%s", code, initErr.String())
	}
	freshRaw, err := config.LoadRaw(freshCfgPath)
	if err != nil {
		t.Fatalf("LoadRaw(fresh): %v", err)
	}
	if freshRaw.Defaults.AdaptiveProjectReasoning == nil || !*freshRaw.Defaults.AdaptiveProjectReasoning {
		t.Fatalf("expected fresh init defaults.adaptive_project_reasoning=true, got %+v", freshRaw.Defaults)
	}
	if freshRaw.Defaults.ProjectReasoningBudgetUSD != 0.25 {
		t.Fatalf("expected fresh init defaults.project_reasoning_budget_usd=0.25, got %v", freshRaw.Defaults.ProjectReasoningBudgetUSD)
	}
	if freshRaw.Autonomy.Mode != config.AutonomyModeCollaborative || freshRaw.GitPolicy.Mode != config.GitPolicyModeProtected {
		t.Fatalf("expected collaborative + protected defaults, got autonomy=%+v git_policy=%+v", freshRaw.Autonomy, freshRaw.GitPolicy)
	}
	freshDefaultCfg := config.DefaultFreshConfig()
	if !freshDefaultCfg.Defaults.EffectiveAdaptiveProjectReasoning() || freshDefaultCfg.Defaults.ProjectReasoningBudgetUSD != 0.25 {
		t.Fatalf("config.DefaultFreshConfig mismatch: adaptive=%v budget=%v",
			freshDefaultCfg.Defaults.EffectiveAdaptiveProjectReasoning(), freshDefaultCfg.Defaults.ProjectReasoningBudgetUSD)
	}

	// Read-only init keeps adaptive reasoning off and $0 budget by default.
	roCfgPath := filepath.Join(t.TempDir(), "readonly_config.yaml")
	initOut.Reset()
	initErr.Reset()
	code = cli.Run(ctx, []string{"init", "--working-mode", "read-only", "--config", roCfgPath}, nil, &initOut, &initErr)
	if code != 0 {
		t.Fatalf("crossverify init --working-mode read-only failed (code=%d): stderr=%s", code, initErr.String())
	}
	roCfg, err := config.Load(roCfgPath)
	if err != nil {
		t.Fatalf("Load(readonly): %v", err)
	}
	if roCfg.Defaults.EffectiveAdaptiveProjectReasoning() || roCfg.Defaults.ProjectReasoningBudgetUSD != 0 {
		t.Fatalf("expected read-only init adaptive=false budget=0, got adaptive=%t budget=%v",
			roCfg.Defaults.EffectiveAdaptiveProjectReasoning(), roCfg.Defaults.ProjectReasoningBudgetUSD)
	}

	// Construct a clean low-blast-radius Go workspace for deterministic adaptive gating tests.
	ws := filepath.Join(t.TempDir(), "adaptive_orders")
	p72WriteFile(t, ws, "go.mod", "module example.com/adaptiveorders\n\ngo 1.24\n")
	p72WriteFile(t, ws, "orders/service.go", `package orders

import "errors"

type Order struct {
	ID     string
	Amount int
}

func CreateOrder(id string, amount int) (*Order, error) {
	if id == "" || amount <= 0 {
		return nil, errors.New("invalid order")
	}
	return &Order{ID: id, Amount: amount}, nil
}
`)
	p72WriteFile(t, ws, "orders/service_test.go", `package orders

import "testing"

func TestCreateOrder(t *testing.T) {
	if _, err := CreateOrder("ord_1", 100); err != nil {
		t.Fatalf("CreateOrder: %v", err)
	}
}
`)

	// Mock cross-family HTTP provider serving OpenAI + Anthropic models.
	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		payload := map[string]any{
			"opportunities": []map[string]any{
				{
					"id":                        "m_p72_idempotency",
					"title":                     "Enforce idempotency key validation in orders/service.go",
					"perspective":               "functional_completeness",
					"epistemic_tier":            "INFERRED",
					"what_is_missing":           "CreateOrder lacks duplicate request idempotency protection",
					"why_it_matters":            "Retried submissions may create duplicate customer orders",
					"affected_workflow":         "order creation",
					"evidence_refs":             []string{"orders/service.go:10"},
					"consequence_if_unresolved": "Duplicate orders on client retries",
					"recommended_solution":      "Require an idempotency key and deduplicate in storage",
					"estimated_cost":            "low",
					"expected_benefit":          "Safe client retries",
					"user_value":                4,
					"engineering_impact":        4,
					"implementation_cost":       2,
					"technical_risk":            1,
					"confidence":                0.85,
				},
			},
			"evolution_risks": []any{},
		}
		contentBytes, _ := json.Marshal(payload)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-p72-adapt",
			"choices": []map[string]any{
				{
					"index":         0,
					"message":       map[string]any{"role": "assistant", "content": string(contentBytes)},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     120,
				"completion_tokens": 60,
				"total_tokens":      180,
			},
		})
	}))
	defer srv.Close()

	// 2. Legacy YAML config omitting adaptive_project_reasoning preserves $0 static-first default.
	legacyCfgPath := filepath.Join(t.TempDir(), "legacy_config.yaml")
	legacyYAML := fmt.Sprintf(`providers:
  mock-openai:
    type: openai_compat
    base_url: %q
    api_key: sk-p72-legacy-test
    api_format: openai_chat
defaults:
  wait_seconds: 15
  max_rounds: 3
  max_turns_per_round: 12
  reviewer_count: 1
models:
  - alias: openai-rev
    family: openai
    engine: multi-provider
    provider: mock-openai
    model: gpt-5.4
    api_format: openai_chat
    pricing:
      fixed_per_call_usd: 0.15
  - alias: claude-rev
    family: anthropic
    engine: multi-provider
    provider: mock-openai
    model: claude-opus-4-6
    api_format: openai_chat
    pricing:
      fixed_per_call_usd: 0.15
`, srv.URL+"/v1")
	if err := os.WriteFile(legacyCfgPath, []byte(legacyYAML), 0o600); err != nil {
		t.Fatalf("write legacy config: %v", err)
	}
	legacyCfg, err := config.Load(legacyCfgPath)
	if err != nil {
		t.Fatalf("config.Load(legacy): %v", err)
	}
	if legacyCfg.Defaults.AdaptiveProjectReasoning != nil {
		t.Fatalf("expected nil AdaptiveProjectReasoning on legacy YAML, got %v", *legacyCfg.Defaults.AdaptiveProjectReasoning)
	}
	if legacyCfg.Defaults.EffectiveAdaptiveProjectReasoning() {
		t.Fatalf("expected legacy config EffectiveAdaptiveProjectReasoning()==false")
	}

	legacySvc, _ := p72NewService(t, legacyCfg, t.TempDir())
	legacyResp, err := legacySvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement order cancellation workflow",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("legacy discover failed: %v", err)
	}
	if httpCalls.Load() != 0 || legacyResp.ModelReasoning != nil || legacyResp.CostLedger != nil {
		t.Fatalf("legacy config must remain $0 static default: calls=%d mr=%+v cost=%+v",
			httpCalls.Load(), legacyResp.ModelReasoning, legacyResp.CostLedger)
	}
	if len(legacyResp.ReasoningTrace) < 2 || legacyResp.ReasoningTrace[0].Layer != "static_graph" ||
		legacyResp.ReasoningTrace[0].Status != "executed" || legacyResp.ReasoningTrace[1].Status != "skipped" {
		t.Fatalf("expected recorded static-only ReasoningTrace on legacy config, got %+v", legacyResp.ReasoningTrace)
	}

	// 3. Fresh Collaborative config (loaded from init YAML + mock cross-family models with $0.15/call pricing).
	freshCfg, err := config.Load(freshCfgPath)
	if err != nil {
		t.Fatalf("config.Load(fresh): %v", err)
	}
	freshCfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p72-fresh-test",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	freshCfg.Models = []types.ModelConfig{
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.15},
		},
		{
			Alias:     "claude-rev",
			Family:    "anthropic",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "claude-opus-4-6",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{FixedPerCallUSD: 0.15},
		},
	}

	freshSvc, _ := p72NewService(t, freshCfg, t.TempDir())

	// 3a. BUG_FIX remains static-first (0 model calls) even on fresh Collaborative config.
	bugResp, err := freshSvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskBugFix,
		Objective:     "Fix validation error message for zero amount",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("BUG_FIX discover failed: %v", err)
	}
	if httpCalls.Load() != 0 || bugResp.ModelReasoning != nil {
		t.Fatalf("BUG_FIX must stay static-first (0 calls), got calls=%d mr=%+v", httpCalls.Load(), bugResp.ModelReasoning)
	}
	if len(bugResp.ReasoningTrace) < 2 || bugResp.ReasoningTrace[1].Layer != "model_reasoning" || bugResp.ReasoningTrace[1].Status != "skipped" {
		t.Fatalf("expected skipped model_reasoning layer on BUG_FIX trace, got %+v", bugResp.ReasoningTrace)
	}

	// 3b. FEATURE_IMPLEMENTATION executes bounded adaptive model reasoning under fresh $0.25 per-request cap.
	featImplResp, err := freshSvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement customer checkout idempotency",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("FEATURE_IMPLEMENTATION discover failed: %v", err)
	}
	if httpCalls.Load() != 1 || featImplResp.ModelReasoning == nil || featImplResp.ModelReasoning.Degraded || featImplResp.ModelReasoning.CallsUsed != 1 {
		t.Fatalf("expected 1 active adaptive call on FEATURE_IMPLEMENTATION, calls=%d mr=%+v", httpCalls.Load(), featImplResp.ModelReasoning)
	}
	if len(featImplResp.ReasoningTrace) < 2 || featImplResp.ReasoningTrace[0].Layer != "static_graph" || featImplResp.ReasoningTrace[0].Status != "executed" {
		t.Fatalf("expected executed ReasoningTrace layers on FEATURE_IMPLEMENTATION, got %+v", featImplResp.ReasoningTrace)
	}
	if featImplResp.CostLedger == nil || featImplResp.CostLedger.BudgetUSD != 0 || featImplResp.CostLedger.SpentUSD < 0.14 || featImplResp.CostLedger.SpentUSD > 0.16 {
		t.Fatalf("expected cumulative workspace spend ~$0.15 with uncapped BudgetUSD=0, got %+v", featImplResp.CostLedger)
	}

	// 3c. FEATURE_EXTENSION gets a fresh $0.25 per-request balance while cumulative workspace spend reaches ~$0.30 (> $0.25).
	featExtResp, err := freshSvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureExtension,
		Objective:     "Extend orders with scheduled recurring billing",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("FEATURE_EXTENSION discover failed: %v", err)
	}
	if httpCalls.Load() != 2 || featExtResp.ModelReasoning == nil || featExtResp.ModelReasoning.Degraded {
		t.Fatalf("expected fresh $0.25 per-request headroom on FEATURE_EXTENSION, calls=%d mr=%+v", httpCalls.Load(), featExtResp.ModelReasoning)
	}
	if featExtResp.CostLedger == nil || featExtResp.CostLedger.SpentUSD < 0.29 || featExtResp.CostLedger.SpentUSD > 0.32 {
		t.Fatalf("expected cumulative workspace spend ~$0.30 across 2 requests, got %+v", featExtResp.CostLedger)
	}

	// 3d. Tight per-request cap ($0.10 < $0.15 per call) blocks HTTP send atomically before provider dispatch and degrades cleanly.
	freshCfg.Defaults.ProjectReasoningBudgetUSD = 0.10
	callsBeforeReqCap := httpCalls.Load()
	reqCapResp, err := freshSvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement invoice CSV export",
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive request exceeding per-request cap should degrade gracefully: %v", err)
	}
	if httpCalls.Load() != callsBeforeReqCap || reqCapResp.ModelReasoning == nil || !reqCapResp.ModelReasoning.Degraded {
		t.Fatalf("per-request $0.10 cap must block $0.15 call before HTTP send and degrade, calls=%d->%d mr=%+v",
			callsBeforeReqCap, httpCalls.Load(), reqCapResp.ModelReasoning)
	}

	// 3e. Explicit workspace budget cap ($0.20 <= already-spent ~$0.30) also blocks HTTP send atomically.
	freshCfg.Defaults.ProjectReasoningBudgetUSD = 0.25
	callsBeforeWSCap := httpCalls.Load()
	wsCapResp, err := freshSvc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Implement webhook signing verification",
		CostBudgetUSD: 0.20,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("adaptive request exceeding workspace budget cap should degrade gracefully: %v", err)
	}
	if httpCalls.Load() != callsBeforeWSCap || wsCapResp.ModelReasoning == nil || !wsCapResp.ModelReasoning.Degraded {
		t.Fatalf("workspace budget cap $0.20 (spent ~$0.30) must block HTTP send, calls=%d->%d mr=%+v",
			callsBeforeWSCap, httpCalls.Load(), wsCapResp.ModelReasoning)
	}

	// 3f. All three explicit opt-out controls result in 0 model calls with recorded ReasoningTrace:
	//     disable_model=true, adaptive_reasoning=false, and explicit use_model=false.
	optOutCases := []struct {
		name string
		req  func() transport.ProjectRequest
	}{
		{
			name: "disable_model_true",
			req: func() transport.ProjectRequest {
				return transport.ProjectRequest{
					Action:            transport.ProjectActionDiscover,
					WorkspacePath:     ws,
					TaskType:          types.TaskFeatureImplementation,
					Objective:         "Opt-out check via disable_model",
					AdaptiveReasoning: p72BoolPtr(true),
					DisableModel:      true,
				}
			},
		},
		{
			name: "adaptive_reasoning_false",
			req: func() transport.ProjectRequest {
				return transport.ProjectRequest{
					Action:            transport.ProjectActionDiscover,
					WorkspacePath:     ws,
					TaskType:          types.TaskFeatureExtension,
					Objective:         "Opt-out check via adaptive_reasoning=false",
					AdaptiveReasoning: p72BoolPtr(false),
				}
			},
		},
		{
			name: "use_model_explicit_false",
			req: func() transport.ProjectRequest {
				r := transport.ProjectRequest{
					Action:            transport.ProjectActionDiscover,
					WorkspacePath:     ws,
					TaskType:          types.TaskFeatureImplementation,
					Objective:         "Opt-out check via explicit use_model=false",
					AdaptiveReasoning: p72BoolPtr(true),
				}
				r.SetUseModelExplicitFalse()
				return r
			},
		},
	}

	for _, tc := range optOutCases {
		t.Run(tc.name, func(t *testing.T) {
			before := httpCalls.Load()
			resp, err := freshSvc.ProjectWithHost(ctx, tc.req(), "google-host", nil)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if httpCalls.Load() != before {
				t.Fatalf("%s made unexpected outbound HTTP calls: %d -> %d", tc.name, before, httpCalls.Load())
			}
			if resp.ModelReasoning != nil {
				t.Fatalf("%s expected nil ModelReasoning, got %+v", tc.name, resp.ModelReasoning)
			}
			if len(resp.ReasoningTrace) < 2 ||
				resp.ReasoningTrace[0].Layer != "static_graph" || resp.ReasoningTrace[0].Status != "executed" ||
				resp.ReasoningTrace[1].Layer != "model_reasoning" || resp.ReasoningTrace[1].Status != "skipped" ||
				strings.TrimSpace(resp.ReasoningTrace[1].Reason) == "" {
				t.Fatalf("%s expected recorded skipped ReasoningTrace, got %+v", tc.name, resp.ReasoningTrace)
			}
		})
	}
}

// =============================================================================
// Scenario 2: Dynamic Business Workflow Understanding, CODEOWNERS, doc.go,
//             INV-13 Epistemic Ceiling, and Zero-FP Clean Control
// =============================================================================

func TestPhase72E2E_BusinessWorkflowUnderstandingAndControls(t *testing.T) {
	p72IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "polyglot_commerce")
	p72WriteFile(t, ws, "go.mod", "module example.com/commerce\n\ngo 1.24\n")
	p72WriteFile(t, ws, ".github/CODEOWNERS", `* @platform-default
api/* @api-team
orders/* @orders-team
billing/* @billing-team
cleancontrol/* @quality-control-team
`)
	p72WriteFile(t, ws, "orders/doc.go", `// Package orders manages customer order lifecycle, state transitions, and fulfillment orchestration.
package orders
`)
	p72WriteFile(t, ws, "orders/order.go", `package orders

import "example.com/commerce/billing"

type OrderStatus string

const (
	StatusPending   OrderStatus = "PENDING"
	StatusPaid      OrderStatus = "PAID"
	StatusShipped   OrderStatus = "SHIPPED"
	StatusCancelled OrderStatus = "CANCELLED"
)

type Order struct {
	ID     string
	Status OrderStatus
	Amount int
}

type OrderRepo interface {
	SaveOrder(o *Order) error
}

func NewOrder(id string, amount int) *Order {
	return &Order{ID: id, Status: StatusPending, Amount: amount}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}

func MarkShipped(o *Order) {
	o.Status = StatusShipped
}

// ProcessOrderCheckout updates state, discards repo save error, and calls external billing.
func ProcessOrderCheckout(o *Order, repo OrderRepo, gatewayURL string) error {
	MarkPaid(o)
	_ = repo.SaveOrder(o)
	return billing.DispatchBillingCharge(gatewayURL, o.ID)
}
`)
	p72WriteFile(t, ws, "orders/order_test.go", `package orders

import "testing"

func TestNewOrderAndMarkPaid(t *testing.T) {
	o := NewOrder("ord_1", 2500)
	if o.Status != StatusPending {
		t.Fatalf("status=%s", o.Status)
	}
	MarkPaid(o)
	if o.Status != StatusPaid {
		t.Fatalf("status=%s", o.Status)
	}
}
`)
	p72WriteFile(t, ws, "billing/doc.go", `// Package billing dispatches external payment gateway charges and ledger persistence.
package billing
`)
	p72WriteFile(t, ws, "billing/gateway.go", `package billing

import "net/http"

type LedgerRepo struct{}

func (r *LedgerRepo) InsertCharge(orderID string) error { return nil }
func (r *LedgerRepo) UpdateLedger(orderID string) error { return nil }

func DispatchBillingCharge(url, orderID string) error {
	repo := &LedgerRepo{}
	if err := repo.InsertCharge(orderID); err != nil {
		return err
	}
	if err := repo.UpdateLedger(orderID); err != nil {
		return err
	}
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
`)
	p72WriteFile(t, ws, "api/doc.go", `// Package api exposes HTTP endpoints for customer checkout requests.
package api
`)
	p72WriteFile(t, ws, "api/handler.go", `package api

import (
	"net/http"

	"example.com/commerce/orders"
)

type memRepo struct{}

func (m *memRepo) SaveOrder(o *orders.Order) error { return nil }

func HandleOrderCheckout(w http.ResponseWriter, r *http.Request) {
	o := orders.NewOrder("ord_42", 5000)
	repo := &memRepo{}
	if err := orders.ProcessOrderCheckout(o, repo, "https://billing.example.invalid/charge"); err != nil {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	w.WriteHeader(http.StatusOK)
}
`)
	// Clean control module: proper error handling, idempotency key guard, transaction + rollback,
	// complete state transitions including CANCELLED, timeout + retry recovery, and full unit tests.
	p72WriteFile(t, ws, "cleancontrol/doc.go", `// Package cleancontrol implements guarded, idempotent, transactional settlement controls.
package cleancontrol
`)
	p72WriteFile(t, ws, "cleancontrol/settlement.go", `package cleancontrol

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"
)

type SettlementStatus string

const (
	SettlementPending   SettlementStatus = "PENDING"
	SettlementSettled   SettlementStatus = "SETTLED"
	SettlementCancelled SettlementStatus = "CANCELLED"
)

type Settlement struct {
	ID     string
	Status SettlementStatus
	Amount int
}

type SettlementStore struct {
	mu      sync.Mutex
	records map[string]*Settlement
}

func NewSettlementStore() *SettlementStore {
	return &SettlementStore{records: map[string]*Settlement{}}
}

func (s *SettlementStore) BeginTx() error                                { return nil }
func (s *SettlementStore) Rollback() error                               { return nil }
func (s *SettlementStore) UpsertByIdempotencyKey(key string, st *Settlement) error {
	s.records[key] = st
	return nil
}

func NewSettlement(id string, amount int) *Settlement {
	return &Settlement{ID: id, Status: SettlementPending, Amount: amount}
}

func CompleteSettlement(st *Settlement) error {
	if st.Status != SettlementPending {
		return errors.New("invalid settlement state")
	}
	st.Status = SettlementSettled
	return nil
}

func CancelSettlement(st *Settlement) error {
	if st.Status != SettlementPending {
		return errors.New("invalid settlement state")
	}
	st.Status = SettlementCancelled
	return nil
}

func retryWithBackoff(fn func() error) error {
	return fn()
}

func HandleSafeSettlement(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	if idempotencyKey == "" {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	_ = ctx
	store := NewSettlementStore()
	store.mu.Lock()
	defer store.mu.Unlock()
	if err := store.BeginTx(); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	st := NewSettlement("stl_1", 1000)
	if err := CompleteSettlement(st); err != nil {
		_ = store.Rollback()
		w.WriteHeader(http.StatusConflict)
		return
	}
	if err := retryWithBackoff(func() error {
		return store.UpsertByIdempotencyKey(idempotencyKey, st)
	}); err != nil {
		_ = store.Rollback()
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusOK)
}
`)
	p72WriteFile(t, ws, "cleancontrol/settlement_test.go", `package cleancontrol

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSafeSettlementLifecycle(t *testing.T) {
	st := NewSettlement("stl_1", 500)
	if err := CompleteSettlement(st); err != nil || st.Status != SettlementSettled {
		t.Fatalf("CompleteSettlement failed: %v %s", err, st.Status)
	}
	st2 := NewSettlement("stl_2", 500)
	if err := CancelSettlement(st2); err != nil || st2.Status != SettlementCancelled {
		t.Fatalf("CancelSettlement failed: %v %s", err, st2.Status)
	}
	req := httptest.NewRequest(http.MethodPost, "/settlements", nil)
	req.Header.Set("Idempotency-Key", "idem-1")
	rec := httptest.NewRecorder()
	HandleSafeSettlement(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
}
`)
	// TypeScript & Python modules to verify polyglot extraction and INV-13 epistemic ceiling (< CONFIRMED).
	p72WriteFile(t, ws, "web/cart.ts", `export enum CartStatus {
  Pending = "PENDING",
  Paid = "PAID",
  Refunded = "REFUNDED"
}

export interface CartOrder {
  id: string;
  status: CartStatus;
  amount: number;
}

export async function submitCart(repo: any, id: string): Promise<void> {
  const cart = { id, status: CartStatus.Pending, amount: 100 };
  cart.status = CartStatus.Paid;
  try {
    await fetch("https://billing.example.invalid/web-charge");
    await repo.save(cart);
  } catch (err) {}
}
`)
	p72WriteFile(t, ws, "worker/billing_worker.py", `from enum import Enum

class PayoutStatus(Enum):
    PENDING = "pending"
    PAID = "paid"
    FAILED = "failed"

class PayoutOrder:
    payout_id: str
    status: str

def process_payout(repo, payout_id):
    payout = repo.load(payout_id)
    payout.status = PayoutStatus.PENDING
    try:
        payout.status = PayoutStatus.PAID
        requests.post("https://billing.example.invalid/payout")
        repo.save(payout)
    except Exception:
        pass
`)

	cfg := config.DefaultConfig()
	svc, _ := p72NewService(t, cfg, t.TempDir())

	// 1. verify_project(action="understand")
	uResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("Project(understand) failed: %v", err)
	}
	if uResp.Understanding == nil || uResp.Understanding.BusinessWorkflows == nil {
		t.Fatalf("expected BusinessWorkflows in ProjectUnderstanding, got %+v", uResp.Understanding)
	}
	bw := uResp.Understanding.BusinessWorkflows

	// Verify Order entity & all 4 states discovered.
	var orderEnt *types.BusinessEntitySummary
	for i := range bw.Entities {
		if bw.Entities[i].Name == "Order" && bw.Entities[i].Path == "orders/order.go" {
			orderEnt = &bw.Entities[i]
			break
		}
	}
	if orderEnt == nil {
		t.Fatalf("expected Order entity from orders/order.go, got entities=%+v", bw.Entities)
	}
	joinedStates := strings.ToUpper(strings.Join(orderEnt.States, ","))
	for _, wantState := range []string{"PENDING", "PAID", "SHIPPED", "CANCELLED"} {
		if !strings.Contains(joinedStates, wantState) {
			t.Fatalf("expected Order entity state %q in %v", wantState, orderEnt.States)
		}
	}
	if len(bw.StateTransitions) < 2 {
		t.Fatalf("expected >= 2 extracted state transitions, got %+v", bw.StateTransitions)
	}

	// Verify multi-hop workflow, cross-module path (api -> orders -> billing), relevant tests, and INV-13.
	sawMultiHop := false
	sawRelevantTests := false
	for _, wf := range bw.Workflows {
		if len(wf.CrossModulePath) >= 2 {
			sawMultiHop = true
			if wf.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: multi-hop workflow %+v MUST be capped below CONFIRMED", wf)
			}
		}
		if len(wf.RelevantTests) > 0 {
			sawRelevantTests = true
		}
		if strings.Contains(wf.Entrypoint, "web/") || strings.Contains(wf.Entrypoint, "worker/") {
			if wf.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: non-Go workflow %+v MUST be capped below CONFIRMED", wf)
			}
		}
	}
	if !sawMultiHop {
		t.Fatalf("expected at least one multi-hop cross-module workflow (api -> orders -> billing), got workflows=%+v", bw.Workflows)
	}
	if !sawRelevantTests {
		t.Fatalf("expected at least one workflow with RelevantTests populated, got workflows=%+v", bw.Workflows)
	}

	// Verify INV-13 on TS/Python entities, transitions, and gaps.
	for _, ent := range bw.Entities {
		if (strings.HasPrefix(ent.Path, "web/") || strings.HasPrefix(ent.Path, "worker/")) && ent.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("INV-13 violation: non-Go entity %+v MUST NOT be CONFIRMED", ent)
		}
	}
	for _, tr := range bw.StateTransitions {
		if (strings.HasPrefix(tr.EvidenceRef, "web/") || strings.HasPrefix(tr.EvidenceRef, "worker/")) && tr.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("INV-13 violation: non-Go transition %+v MUST NOT be CONFIRMED", tr)
		}
	}

	// Verify >= 2 distinct real workflow gap kinds AND ZERO false positives on cleancontrol/settlement.go.
	gapKinds := map[types.BusinessWorkflowGapKind]bool{}
	for _, g := range bw.Gaps {
		gapKinds[g.Kind] = true
		for _, ref := range g.EvidenceRefs {
			p := intel.ParseCitationPath(ref)
			if strings.HasPrefix(p, "cleancontrol/") {
				t.Fatalf("false positive workflow gap on clean control module: %+v", g)
			}
			if (strings.HasPrefix(p, "web/") || strings.HasPrefix(p, "worker/")) && g.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: non-Go workflow gap %+v MUST NOT be CONFIRMED", g)
			}
		}
	}
	if len(gapKinds) < 2 {
		t.Fatalf("expected >= 2 distinct real workflow gap kinds, got %+v (gaps=%+v)", gapKinds, bw.Gaps)
	}

	// Verify ModuleSummary.Owners (from .github/CODEOWNERS) and Responsibility (from doc.go).
	modByName := map[string]types.ModuleSummary{}
	for _, m := range uResp.Understanding.Modules {
		modByName[m.Module] = m
	}
	for modName, wantOwner := range map[string]string{
		"orders":       "@orders-team",
		"billing":      "@billing-team",
		"api":          "@api-team",
		"cleancontrol": "@quality-control-team",
	} {
		m, ok := modByName[modName]
		if !ok {
			t.Fatalf("missing module %q in Understanding.Modules: %+v", modName, uResp.Understanding.Modules)
		}
		if !slices.Contains(m.Owners, wantOwner) {
			t.Fatalf("module %q owners=%v missing expected CODEOWNERS owner %q", modName, m.Owners, wantOwner)
		}
		if strings.TrimSpace(m.Responsibility) == "" {
			t.Fatalf("module %q missing Responsibility populated from doc.go/domain", modName)
		}
	}
	if !strings.Contains(strings.ToLower(modByName["orders"].Responsibility), "order") {
		t.Fatalf("expected orders Responsibility to reflect doc.go domain, got %q", modByName["orders"].Responsibility)
	}

	// 2. verify_project(action="discover") surfaces workflow gaps and maintains ZERO FPs on cleancontrol.
	dResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:           transport.ProjectActionDiscover,
		WorkspacePath:    ws,
		MaxOpportunities: 50,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("Project(discover) failed: %v", err)
	}
	wfDiscCount := 0
	for _, opp := range dResp.Opportunities {
		if strings.HasPrefix(opp.ID, "disc:workflow:") {
			wfDiscCount++
		}
		for _, ref := range opp.EvidenceRefs {
			p := intel.ParseCitationPath(ref)
			if strings.HasPrefix(p, "cleancontrol/") {
				isDefectOrQuality := opp.Classification == types.DiscoveryConfirmedDefect ||
					opp.Classification == types.DiscoveryRequiredOmission ||
					opp.Perspective == types.PerspectiveReliability ||
					opp.Perspective == types.PerspectiveCodeQuality ||
					opp.Perspective == types.PerspectiveFunctionalCompleteness
				if isDefectOrQuality || strings.HasPrefix(opp.ID, "disc:workflow:") {
					t.Fatalf("false positive discovery opportunity on clean control module: %+v", opp)
				}
			}
		}
	}
	if wfDiscCount < 2 {
		t.Fatalf("expected discover to surface >= 2 workflow opportunities, got %d (opps=%+v)", wfDiscCount, dResp.Opportunities)
	}
}

// =============================================================================
// Scenario 3: 9-Dimension Decision Intelligence, Rejection Reasons &
//             4-Level Freshness (CHANGELOG safe, SPEC drift, uncited Go drift)
// =============================================================================

func TestPhase72E2E_DecisionIntelligenceAndFreshness(t *testing.T) {
	p72IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "decision_intel_repo")
	p72WriteFile(t, ws, "go.mod", "module example.com/decintel\n\ngo 1.24\n")
	p72WriteFile(t, ws, "SPEC.md", "# Orders Spec\n- Orders must validate customer IDs.\n")
	p72WriteFile(t, ws, "CHANGELOG.md", "# Changelog\n## v1.0.0\n- Initial release.\n")
	p72WriteFile(t, ws, "orders/handler.go", `package orders

type Store interface{ Save(id string) error }

func CreateOrder(store Store, id string) {
	_ = store.Save(id)
}
`)
	p72WriteFile(t, ws, "orders/helper.go", `package orders

func HelperVersion() string {
	return "v1"
}
`)

	// Mock cross-family HTTP reviewer for genuine verify_start -> FAIL audit session.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		raw, _ := io.ReadAll(r.Body)
		if !strings.Contains(string(raw), `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "call_read_handler",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":"orders/handler.go"}`,
							},
						}},
					},
				}},
			})
			return
		}
		resJSON := `{"verdict":"FAIL","summary":"CreateOrder discards store.Save error","derived_invariants":[{"id":"INV-SAVE","description":"Save errors must be propagated","source_ref":"orders/handler.go:5"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","location":"orders/handler.go:6","summary":"store.Save error is discarded","evidence":"_ = store.Save(id)","counterexample_or_impact":"Silent persistence loss","minimal_fix":"Return error from CreateOrder","status":"OPEN"}]}`
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": resJSON},
			}},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 80, "total_tokens": 200},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p72-dec-test",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
		},
	}

	svc, _ := p72NewService(t, cfg, t.TempDir())

	// Discover a real static opportunity on orders/handler.go to bind into RejectedAlternatives.
	discInit, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil || len(discInit.Opportunities) == 0 {
		t.Fatalf("initial discover failed: resp=%+v err=%v", discInit, err)
	}
	var targetOpp types.DiscoveryOpportunity
	for _, o := range discInit.Opportunities {
		for _, ref := range o.EvidenceRefs {
			if intel.ParseCitationPath(ref) == "orders/handler.go" {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID != "" {
			break
		}
	}
	if targetOpp.ID == "" {
		t.Fatalf("expected static opportunity citing orders/handler.go, got %+v", discInit.Opportunities)
	}
	solKey := intel.RecommendationRejectionKey(targetOpp)

	// 1. Run real StartAudit -> FAIL with F-1.
	auditResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit orders/handler.go persistence error handling",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"orders/handler.go"},
		CallerFamily:  "google",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p72IntPtr(20),
	}, "", nil)
	if err != nil || auditResp.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit expected FAIL, got resp=%+v err=%v", auditResp, err)
	}
	auditID := auditResp.AuditID

	// 2. Run verify_discuss with 2 competing proposals carrying all 9 canonical dimensions.
	p1Start, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Compare persistence error propagation designs",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Proposal A: Direct error return",
			Summary:       "Return store.Save error directly to callers",
			Approach:      "Change CreateOrder signature to return error",
			AffectedFiles: []string{"orders/handler.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					Correctness:            5,
					FunctionalCompleteness: 5,
					Simplicity:             5,
					Maintainability:        5,
					Extensibility:          3,
					Performance:            5,
					Compatibility:          4,
					OperationalCost:        5,
					ImplementationEffort:   5,
				},
				SupportingEvidence: []string{"orders/handler.go:6"},
				Advantages:         []string{"idiomatic Go error handling"},
				Confidence:         0.92,
			},
		},
	}, nil)
	if err != nil || p1Start.Thread == nil || len(p1Start.Proposals) == 0 {
		t.Fatalf("Discuss(start) failed: resp=%+v err=%v", p1Start, err)
	}
	threadID := p1Start.Thread.ID
	p1ID := p1Start.Proposals[0].ID

	p2Resp, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: threadID,
		Stance:   "COUNTER",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Proposal B: Async retry outbox daemon",
			Summary:       "Queue failed saves in an outbox worker",
			Approach:      "Add background outbox queue and replay service",
			AffectedFiles: []string{"orders/handler.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					Correctness:            4,
					FunctionalCompleteness: 4,
					Simplicity:             2,
					Maintainability:        3,
					Extensibility:          5,
					Performance:            3,
					Compatibility:          4,
					OperationalCost:        2,
					ImplementationEffort:   1,
				},
				SupportingEvidence: []string{"orders/handler.go:6"},
				Advantages:         []string{"decouples transient store outages"},
				Disadvantages:      []string{"high operational complexity"},
				Confidence:         0.75,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond) failed: %v", err)
	}
	var p2ID string
	for _, p := range p2Resp.Proposals {
		if p.ID != p1ID {
			p2ID = p.ID
		}
	}
	if p2ID == "" {
		t.Fatalf("expected second proposal ID in %+v", p2Resp.Proposals)
	}

	// 3. Record decision with accepted_recommendations, rejected_alternative_reasons, and idempotency_key.
	wantAcc := []string{"direct_error_return_v1"}
	wantRejReasons := map[string]string{
		solKey: "deferred until v2 storage refactor",
	}
	decReq := transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ThreadID:    threadID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
			p2ID: "REJECTED",
		},
		Outcome:                    types.DecisionPartialAccept,
		Rationale:                  "Adopt Proposal A for simplicity and correctness; reject Proposal B outbox complexity.",
		AcceptedRecommendations:    wantAcc,
		RejectedAlternatives:       []string{solKey},
		RejectedAlternativeReasons: wantRejReasons,
		IdempotencyKey:             "p72-dec-idemp-key-1",
	}
	decResp, err := svc.Decide(ctx, decReq)
	if err != nil || decResp.Decision == nil {
		t.Fatalf("Decide(record) failed: resp=%+v err=%v", decResp, err)
	}

	// Verify 9 ordered tradeoff rows + deterministic LeadingProposalID + host_or_human_only authority.
	wantDimLeaders := []struct {
		dim    string
		leader string
	}{
		{"correctness", p1ID},
		{"functional_completeness", p1ID},
		{"simplicity", p1ID},
		{"maintainability", p1ID},
		{"extensibility", p2ID},
		{"performance", p1ID},
		{"compatibility", "tie"},
		{"operational_cost", p1ID},
		{"implementation_effort", p1ID},
	}
	assertBrief := func(label string, brief *types.DecisionBrief) {
		t.Helper()
		if brief == nil {
			t.Fatalf("%s: expected non-nil DecisionBrief", label)
		}
		if brief.DecisionAuthority != "host_or_human_only" {
			t.Fatalf("%s: DecisionAuthority=%q, want host_or_human_only", label, brief.DecisionAuthority)
		}
		if len(brief.TradeoffComparison) != len(wantDimLeaders) {
			t.Fatalf("%s: expected %d TradeoffComparison rows, got %d: %+v",
				label, len(wantDimLeaders), len(brief.TradeoffComparison), brief.TradeoffComparison)
		}
		for i, want := range wantDimLeaders {
			got := brief.TradeoffComparison[i]
			if got.Dimension != want.dim || got.LeadingProposalID != want.leader {
				t.Fatalf("%s: row[%d] = (%s, leader=%s), want (%s, leader=%s)",
					label, i, got.Dimension, got.LeadingProposalID, want.dim, want.leader)
			}
		}
		if !reflect.DeepEqual(brief.AcceptedRecommendations, wantAcc) {
			t.Fatalf("%s: Brief.AcceptedRecommendations=%v, want %v", label, brief.AcceptedRecommendations, wantAcc)
		}
		if !reflect.DeepEqual(brief.RejectedAlternativeReasons, wantRejReasons) {
			t.Fatalf("%s: Brief.RejectedAlternativeReasons=%v, want %v", label, brief.RejectedAlternativeReasons, wantRejReasons)
		}
	}
	assertBrief("record", decResp.DecisionBrief)
	if !reflect.DeepEqual(decResp.Decision.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(decResp.Decision.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("recorded Decision missing accepted/rejected fields: %+v", decResp.Decision)
	}

	// Verify persistence across idempotent replay, get, and list.
	replayResp, err := svc.Decide(ctx, decReq)
	if err != nil || !replayResp.Replayed || replayResp.Decision.ID != decResp.Decision.ID {
		t.Fatalf("expected idempotent replay, resp=%+v err=%v", replayResp, err)
	}
	assertBrief("replay", replayResp.DecisionBrief)
	if !reflect.DeepEqual(replayResp.Decision.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(replayResp.Decision.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("replayed Decision mismatch: %+v", replayResp.Decision)
	}

	getResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: decResp.Decision.ID,
	})
	if err != nil || getResp.Decision == nil {
		t.Fatalf("Decide(get) failed: resp=%+v err=%v", getResp, err)
	}
	assertBrief("get", getResp.DecisionBrief)
	if !reflect.DeepEqual(getResp.Decision.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(getResp.Decision.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("get Decision mismatch: %+v", getResp.Decision)
	}

	listResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:  "list",
		AuditID: auditID,
	})
	if err != nil || len(listResp.Decisions) != 1 {
		t.Fatalf("Decide(list) failed: resp=%+v err=%v", listResp, err)
	}
	assertBrief("list", listResp.DecisionBrief)
	if !reflect.DeepEqual(listResp.Decisions[0].AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(listResp.Decisions[0].RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("list Decision mismatch: %+v", listResp.Decisions[0])
	}

	// 4. Unrelated doc edit (CHANGELOG.md) keeps FreshnessVerified=true and ReconsiderationJustified=false.
	p72WriteFile(t, ws, "CHANGELOG.md", "# Changelog\n## v1.0.1\n- Fix typo in release notes.\n")
	listDoc, err := svc.Decide(ctx, transport.DecideRequest{Action: "list", AuditID: auditID})
	if err != nil || listDoc.Freshness == nil || len(listDoc.Freshness.Entries) != 1 {
		t.Fatalf("Decide(list) after CHANGELOG edit failed: %+v err=%v", listDoc, err)
	}
	stDoc := listDoc.Freshness.Entries[0]
	if stDoc.Stale || !stDoc.FreshnessVerified || stDoc.RequirementComparison != "unchanged" || stDoc.CodeInventoryComparison != "unchanged" {
		t.Fatalf("CHANGELOG.md edit must keep FreshnessVerified=true and Stale=false, got %+v", stDoc)
	}
	discDoc, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil {
		t.Fatalf("discover after CHANGELOG edit: %v", err)
	}
	for _, o := range discDoc.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified {
			t.Fatalf("CHANGELOG.md edit must NOT trigger ReconsiderationJustified, got %+v", o)
		}
	}
	foundSup := false
	for _, s := range discDoc.SuppressedRecommendations {
		if s.OpportunityID == targetOpp.ID && s.RejectionReason == "deferred until v2 storage refactor" {
			foundSup = true
			break
		}
	}
	if !foundSup {
		t.Fatalf("expected targetOpp suppressed with RejectionReason after CHANGELOG edit, got %+v", discDoc.SuppressedRecommendations)
	}

	// 5. Editing SPEC.md triggers RequirementsChanged=true and ReconsiderationJustified=true!
	p72WriteFile(t, ws, "SPEC.md", "# Orders Spec\n- Orders must validate customer IDs.\n- Persistence failures MUST never be silently ignored.\n")
	listSpec, err := svc.Decide(ctx, transport.DecideRequest{Action: "list", AuditID: auditID})
	if err != nil || listSpec.Freshness == nil || len(listSpec.Freshness.Entries) != 1 {
		t.Fatalf("Decide(list) after SPEC edit failed: %+v err=%v", listSpec, err)
	}
	stSpec := listSpec.Freshness.Entries[0]
	if !stSpec.RequirementsChanged || !stSpec.Stale || stSpec.FreshnessVerified || stSpec.RequirementComparison != "changed" {
		t.Fatalf("SPEC.md edit must trigger RequirementsChanged=true & Stale=true, got %+v", stSpec)
	}
	discSpec, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil {
		t.Fatalf("discover after SPEC edit: %v", err)
	}
	reopenedSpec := false
	for _, o := range discSpec.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified && strings.Contains(strings.ToLower(o.ReconsiderationReason), "requirements") {
			reopenedSpec = true
			break
		}
	}
	if !reopenedSpec {
		t.Fatalf("SPEC.md edit must reopen targetOpp with ReconsiderationJustified=true, opps=%+v sup=%+v",
			discSpec.Opportunities, discSpec.SuppressedRecommendations)
	}

	// 6. Supersede under updated SPEC.md, then edit uncited orders/helper.go ->
	//    CodeInventoryComparison="changed" and ReconsiderationJustified=true!
	dec2, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Re-affirm rejection under updated SPEC.md.",
		RejectedAlternatives: []string{solKey},
		SupersedesDecisionID: decResp.Decision.ID,
	})
	if err != nil || dec2.Decision == nil {
		t.Fatalf("Decide(record dec2) failed: %v", err)
	}
	p72WriteFile(t, ws, "orders/helper.go", `package orders

func HelperVersion() string {
	return "v2-uncited-code-change"
}
`)
	getAfterCode, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: dec2.Decision.ID,
	})
	if err != nil || getAfterCode.Freshness == nil || len(getAfterCode.Freshness.Entries) != 1 {
		t.Fatalf("Decide(get dec2) after uncited edit failed: %+v err=%v", getAfterCode, err)
	}
	stCode := getAfterCode.Freshness.Entries[0]
	if stCode.CodeInventoryComparison != "changed" || !stCode.Stale || stCode.FreshnessVerified {
		t.Fatalf("uncited Go edit must trigger CodeInventoryComparison=changed and Stale=true, got %+v", stCode)
	}
	discCode, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil {
		t.Fatalf("discover after uncited Go edit: %v", err)
	}
	reopenedCode := false
	for _, o := range discCode.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified {
			reopenedCode = true
			break
		}
	}
	if !reopenedCode {
		t.Fatalf("uncited Go edit must reopen targetOpp with ReconsiderationJustified=true, opps=%+v sup=%+v",
			discCode.Opportunities, discCode.SuppressedRecommendations)
	}
}

// =============================================================================
// Scenario 4: 8-Signal Long-Term Knowledge Feedback Loop & Live-Code Authority
// =============================================================================

func TestPhase72E2E_LongTermFeedbackLoop(t *testing.T) {
	p72IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "feedback_loop_repo")
	p72WriteFile(t, ws, "go.mod", "module example.com/feedbackloop\n\ngo 1.24\n")
	p72WriteFile(t, ws, "SPEC.md", "# Orders Spec\n- Support pending, paid, and cancelled order states.\n")
	origOrderGo := `package orders

type OrderStatus string

const (
	StatusPending   OrderStatus = "PENDING"
	StatusPaid      OrderStatus = "PAID"
	StatusCancelled OrderStatus = "CANCELLED"
)

type Order struct {
	ID     string
	Status OrderStatus
}

type Store interface {
	SaveOrder(o *Order) error
}

func NewOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func PayOrder(o *Order, store Store) {
	o.Status = StatusPaid
	_ = store.SaveOrder(o)
}
`
	p72WriteFile(t, ws, "orders/order.go", origOrderGo)
	p72WriteFile(t, ws, "orders/order_test.go", `package orders

import "testing"

type stubStore struct{}

func (s *stubStore) SaveOrder(o *Order) error { return nil }

func TestPayOrder(t *testing.T) {
	o := NewOrder("o1")
	PayOrder(o, &stubStore{})
	if o.Status != StatusPaid {
		t.Fatalf("got %s", o.Status)
	}
}
`)
	helperPath := p72WriteFile(t, ws, "orders/helper.go", `package orders

func HelperTag() string {
	return "v1"
}
`)

	// Mock reviewer serving FAIL findings for audit1 & audit2 (creating a 2-finding defect hotspot in orders/),
	// and PASS for the independent re-review of helper.go v2.
	var auditNum atomic.Int32
	var regTaskIDVal atomic.Value
	regTaskIDVal.Store("")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		raw, _ := io.ReadAll(r.Body)
		bodyStr := string(raw)
		if !strings.Contains(bodyStr, `"role":"tool"`) {
			targetRead := "orders/order.go"
			if strings.Contains(bodyStr, "orders/helper.go") {
				targetRead = "orders/helper.go"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "call_read_p72",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": fmt.Sprintf(`{"path":%q}`, targetRead),
							},
						}},
					},
				}},
			})
			return
		}
		var content string
		if strings.Contains(bodyStr, "Re-review helper v2") {
			tID, _ := regTaskIDVal.Load().(string)
			content = `{"verdict":"PASS","summary":"helper.go v2 verified","derived_invariants":[{"id":"INV-H","description":"Helper returns v2","source_ref":"orders/helper.go:3"}],"stage1_plan_checks":[{"requirement":"Task ` + tID + ` (F-2): Update orders helper tag to v2","status":"IMPLEMENTED","evidence":"orders/helper.go:3"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`
		} else if auditNum.Add(1) == 1 {
			content = `{"verdict":"FAIL","summary":"Order lifecycle and save error handling gaps","derived_invariants":[{"id":"INV-1","description":"Save errors handled","source_ref":"orders/order.go:24"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","location":"orders/order.go:25","summary":"PayOrder discards SaveOrder error","evidence":"_ = store.SaveOrder(o)","status":"OPEN"}]}`
		} else {
			content = `{"verdict":"FAIL","summary":"Order state cancellation gap","derived_invariants":[{"id":"INV-2","description":"Cancelled state reachable","source_ref":"orders/order.go:8"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-2","stage":2,"severity":"HIGH","location":"orders/order.go:8","summary":"StatusCancelled has no transition","evidence":"StatusCancelled OrderStatus = \"CANCELLED\"","status":"OPEN"}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 70, "total_tokens": 180},
		})
	}))
	defer srv.Close()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	driftMarker := filepath.Join(t.TempDir(), "p72_drift_once")
	t.Setenv("CROSSVERIFY_P72_DRIFT_HELPER", "1")
	t.Setenv("CROSSVERIFY_P72_DRIFT_TARGET", helperPath)
	t.Setenv("CROSSVERIFY_P72_DRIFT_MARKER", driftMarker)

	cfg := config.DefaultFreshConfig()
	cfg.Defaults.AdaptiveProjectReasoning = config.BoolPtr(false)
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p72-fb-test",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
		},
	}
	canonWS, _, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	cfg.Projects = map[string]config.ProjectConfig{
		canonWS: {
			VerifyCommands: map[string]types.VerifyCommand{
				"go_test": {
					Cmd:            []string{"go", "test", "-count=1", "./..."},
					TimeoutSeconds: 60,
					ExecutionSafe:  true,
				},
				"drift_check": {
					Cmd:            []string{exePath, "-test.run=^TestHelperPhase72DriftCommand$"},
					TimeoutSeconds: 20,
					ExecutionSafe:  true,
				},
			},
		},
	}

	svc, _ := p72NewService(t, cfg, t.TempDir())

	// 1. Discover TWO distinct workflow opportunities on orders/order.go:
	//    one for missing_state_transition (will be ACCEPTED & task-bound),
	//    one for incomplete_failure_handling (will be REJECTED with RejectionReason).
	discInit, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:           transport.ProjectActionDiscover,
		WorkspacePath:    ws,
		MaxOpportunities: 30,
	}, "google", nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	var oppAcc, oppRej types.DiscoveryOpportunity
	for _, o := range discInit.Opportunities {
		if strings.HasPrefix(o.ID, "disc:workflow:missing_state_transition:") {
			oppAcc = o
		}
		if strings.HasPrefix(o.ID, "disc:workflow:incomplete_failure_handling:") {
			oppRej = o
		}
	}
	if oppAcc.ID == "" || oppRej.ID == "" {
		t.Fatalf("expected both missing_state_transition and incomplete_failure_handling opportunities, got %+v", discInit.Opportunities)
	}
	accKey := intel.RecommendationRejectionKey(oppAcc)
	rejKey := intel.RecommendationRejectionKey(oppRej)

	// 2. Run 2 real audits citing orders/order.go so orders/ becomes a DefectHotspotModule (>=2 findings).
	audit1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit orders/order.go persistence path",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"orders/order.go"},
		CallerFamily:  "google",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p72IntPtr(20),
	}, "", nil)
	if err != nil || audit1.Verdict != types.VerdictFail {
		t.Fatalf("audit1 expected FAIL: resp=%+v err=%v", audit1, err)
	}
	audit2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit orders/order.go state machine coverage",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"orders/order.go"},
		CallerFamily:  "google",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p72IntPtr(20),
	}, "", nil)
	if err != nil || audit2.Verdict != types.VerdictFail {
		t.Fatalf("audit2 expected FAIL: resp=%+v err=%v", audit2, err)
	}
	// Ensure audit2 collab state ingests F-2.
	if _, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: audit2.AuditID}); err != nil {
		t.Fatalf("Findings(list audit2): %v", err)
	}

	// 3. Record verified DecisionRecord with 1 accepted recommendation + 1 rejected alternative with reason.
	const rejReasonText = "deferred until storage layer v2 migration"
	dec1, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 audit1.AuditID,
		FindingIDs:              []string{"F-1"},
		Outcome:                 types.DecisionPartialAccept,
		Rationale:               "Accept state transition fix now; defer save error refactor to storage v2.",
		AcceptedRecommendations: []string{accKey},
		RejectedAlternatives:    []string{rejKey},
		RejectedAlternativeReasons: map[string]string{
			rejKey: rejReasonText,
		},
	})
	if err != nil || dec1.Decision == nil {
		t.Fatalf("Decide(record dec1): %v", err)
	}

	// 4. Create ImprovementTask bound to dec1 via single-recommendation auto-inference,
	//    and verify explicit accepted_solution_keys rejection on unknown key.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              audit1.AuditID,
		DecisionID:           dec1.Decision.ID,
		Title:                "Invalid key task",
		AffectedFiles:        []string{"orders/order.go"},
		AcceptedSolutionKeys: []string{"not-in-decision"},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	}); err == nil {
		t.Fatalf("expected Tasks(create) with unknown accepted_solution_keys to fail")
	}

	tskAccResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          audit1.AuditID,
		DecisionID:       dec1.Decision.ID,
		FindingIDs:       []string{"F-1"},
		Title:            "Implement order cancellation transition",
		AffectedFiles:    []string{"orders/order.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || tskAccResp.Task == nil {
		t.Fatalf("Tasks(create tskAcc): resp=%+v err=%v", tskAccResp, err)
	}
	if !reflect.DeepEqual(tskAccResp.Task.AcceptedSolutionKeys, []string{accKey}) {
		t.Fatalf("expected single-rec auto-inferred AcceptedSolutionKeys=%v, got %v",
			[]string{accKey}, tskAccResp.Task.AcceptedSolutionKeys)
	}

	// 5. While fresh: BOTH accepted solution AND rejected recommendation (with RejectionReason)
	//    are suppressed in discover AND improve!
	for _, action := range []string{transport.ProjectActionDiscover, transport.ProjectActionImprove} {
		resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        action,
			WorkspacePath: ws,
		}, "google", nil)
		if err != nil {
			t.Fatalf("Project(%s) fresh failed: %v", action, err)
		}
		supByID := map[string]types.SuppressedRecommendation{}
		for _, s := range resp.SuppressedRecommendations {
			supByID[s.OpportunityID] = s
		}
		sa, hasAcc := supByID[oppAcc.ID]
		if !hasAcc || sa.SuppressedByDecisionID != dec1.Decision.ID || sa.Reason != "suppressed_by_accepted_decision" {
			t.Fatalf("%s fresh: expected accepted %s suppressed by %s, got %+v", action, oppAcc.ID, dec1.Decision.ID, resp.SuppressedRecommendations)
		}
		sr, hasRej := supByID[oppRej.ID]
		if !hasRej || sr.SuppressedByDecisionID != dec1.Decision.ID || sr.RejectionReason != rejReasonText {
			t.Fatalf("%s fresh: expected rejected %s suppressed with RejectionReason=%q, got %+v", action, oppRej.ID, rejReasonText, resp.SuppressedRecommendations)
		}
	}

	// 6. Execute tskAcc (staged edit + real `go test ./...`) -> IMPLEMENTED, then real rollback ->
	//    restores exact original orders/order.go bytes -> accepted solution REOPENS while fresh rejected stays suppressed!
	editedOrderGo := origOrderGo + "\n// staged attempt note before rollback\n"
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          audit1.AuditID,
		TaskID:           tskAccResp.Task.ID,
		ExpectedRevision: tskAccResp.Task.Revision,
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{
			{Path: "orders/order.go", Action: "modify", Content: editedOrderGo},
		},
	})
	if err != nil || execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("Tasks(execute tskAcc) failed: resp=%+v err=%v", execResp, err)
	}
	rbResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          audit1.AuditID,
		TaskID:           tskAccResp.Task.ID,
		ExpectedRevision: execResp.Task.Revision,
		Reason:           "Rollback staged order edit after regression check",
	})
	if err != nil || rbResp.ActiveExecution == nil || rbResp.ActiveExecution.Status != types.TaskExecRolledBack {
		t.Fatalf("Tasks(rollback tskAcc) failed: resp=%+v err=%v", rbResp, err)
	}

	discAfterRB, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil {
		t.Fatalf("discover after rollback: %v", err)
	}
	reopenedAcc := false
	for _, o := range discAfterRB.Opportunities {
		if o.ID == oppAcc.ID && o.ReconsiderationJustified && strings.Contains(strings.ToLower(o.ReconsiderationReason), "rolled back") {
			reopenedAcc = true
			break
		}
	}
	if !reopenedAcc {
		t.Fatalf("rolled-back accepted solution %s must reopen with ReconsiderationJustified=true, opps=%+v sup=%+v",
			oppAcc.ID, discAfterRB.Opportunities, discAfterRB.SuppressedRecommendations)
	}
	rejStillSup := false
	for _, s := range discAfterRB.SuppressedRecommendations {
		if s.OpportunityID == oppRej.ID && s.RejectionReason == rejReasonText {
			rejStillSup = true
			break
		}
	}
	if !rejStillSup {
		t.Fatalf("fresh rejected solution %s should remain suppressed with RejectionReason after rollback restored baseline bytes, sup=%+v",
			oppRej.ID, discAfterRB.SuppressedRecommendations)
	}

	// 7. Edit SPEC.md -> rejected recommendation REOPENS with requirement drift reason!
	p72WriteFile(t, ws, "SPEC.md", "# Orders Spec\n- Support pending, paid, and cancelled order states.\n- All storage errors MUST be handled immediately.\n")
	discAfterSpec, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil {
		t.Fatalf("discover after SPEC drift: %v", err)
	}
	reopenedRej := false
	for _, o := range discAfterSpec.Opportunities {
		if o.ID == oppRej.ID && o.ReconsiderationJustified && strings.Contains(strings.ToLower(o.ReconsiderationReason), "requirements") {
			reopenedRej = true
			break
		}
	}
	if !reopenedRej {
		t.Fatalf("SPEC.md drift must reopen rejected recommendation %s, opps=%+v sup=%+v",
			oppRej.ID, discAfterSpec.Opportunities, discAfterSpec.SuppressedRecommendations)
	}

	// 8. Trigger a genuine server-owned TaskRegressed via commit-time workspace drift during verify_tasks(verify).
	dec2, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    audit2.AuditID,
		FindingIDs: []string{"F-2"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept follow-up remediation task on orders helper.",
	})
	if err != nil || dec2.Decision == nil {
		t.Fatalf("Decide(record dec2): %v", err)
	}
	tskRegResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          audit2.AuditID,
		DecisionID:       dec2.Decision.ID,
		FindingIDs:       []string{"F-2"},
		Title:            "Update orders helper tag",
		AffectedFiles:    []string{"orders/helper.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"drift_check"},
	})
	if err != nil || tskRegResp.Task == nil {
		t.Fatalf("Tasks(create tskReg): %v", err)
	}
	regTaskIDVal.Store(tskRegResp.Task.ID)
	p72WriteFile(t, ws, "orders/helper.go", "package orders\n\nfunc HelperTag() string {\n\treturn \"v2\"\n}\n")
	implRegResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          audit2.AuditID,
		TaskID:           tskRegResp.Task.ID,
		ExpectedRevision: tskRegResp.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks(update IMPLEMENTED): %v", err)
	}
	rrAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review helper v2 for task " + tskRegResp.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"orders/helper.go"},
		CallerFamily:  "google",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p72IntPtr(20),
	}, "", nil)
	if err != nil || rrAudit.Verdict != types.VerdictPass {
		t.Fatalf("re-review StartAudit failed: resp=%+v err=%v", rrAudit, err)
	}
	_, verifyErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          audit2.AuditID,
		TaskID:           tskRegResp.Task.ID,
		ExpectedRevision: implRegResp.Task.Revision,
		ReReviewAuditID:  rrAudit.AuditID,
	})
	if !errors.Is(verifyErr, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch triggering TaskRegressed, got %v", verifyErr)
	}
	regTaskGet, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: audit2.AuditID,
		TaskID:  tskRegResp.Task.ID,
	})
	if err != nil || regTaskGet.Task == nil || regTaskGet.Task.Status != types.TaskRegressed {
		t.Fatalf("expected persisted TaskRegressed status, got resp=%+v err=%v", regTaskGet, err)
	}

	// 9. Run read-only advisory verify_project(action="improve") and assert all 8-signal
	//    KnowledgeQualityReport fields + INV-10 live-code authority!
	impResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil {
		t.Fatalf("Project(improve) final failed: %v", err)
	}
	if impResp.Improvement == nil || !impResp.Improvement.ReadOnly || !impResp.Improvement.AdvisoryOnly {
		t.Fatalf("expected read-only advisory ImprovementReport, got %+v", impResp.Improvement)
	}
	kq := impResp.KnowledgeQuality
	if kq == nil {
		t.Fatalf("expected non-nil KnowledgeQualityReport")
	}
	if kq.RequirementsDriftedDecisionCount < 1 || len(kq.RequirementDriftWarnings) == 0 {
		t.Fatalf("expected RequirementDriftWarnings populated, got %+v", kq)
	}
	if kq.RegressedTaskCount < 1 || kq.RolledBackTaskCount < 1 {
		t.Fatalf("expected RegressedTaskCount >= 1 and RolledBackTaskCount >= 1, got %+v", kq)
	}
	if !slices.Contains(kq.DefectHotspotModules, "orders") {
		t.Fatalf("expected DefectHotspotModules to contain \"orders\", got %v", kq.DefectHotspotModules)
	}
	foundDec1Tradeoff := false
	for _, ht := range kq.HistoricalTradeoffs {
		if ht.DecisionID == dec1.Decision.ID {
			foundDec1Tradeoff = true
			if !ht.RequirementsChanged || !slices.Contains(ht.AcceptedRecommendations, accKey) || !slices.Contains(ht.RejectedAlternatives, rejKey) {
				t.Fatalf("unexpected HistoricalTradeoff entry for %s: %+v", dec1.Decision.ID, ht)
			}
		}
	}
	if !foundDec1Tradeoff {
		t.Fatalf("expected HistoricalTradeoffs to contain %s, got %+v", dec1.Decision.ID, kq.HistoricalTradeoffs)
	}

	// Verify INV-10: live code remains authoritative over historical decisions.
	dec1Check, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    audit1.AuditID,
		DecisionID: dec1.Decision.ID,
	})
	if err != nil || dec1Check.Freshness == nil || !dec1Check.Freshness.LiveCodeAuthoritative {
		t.Fatalf("expected LiveCodeAuthoritative=true (INV-10), got %+v err=%v", dec1Check, err)
	}
}

// =============================================================================
// Scenario 5: Practical Collaborative Coding Workflow & INV-1 / INV-4 Guarantees
// =============================================================================

func TestPhase72E2E_CollaborativeWorkflowAndINV1(t *testing.T) {
	p72IsolateEnv(t)
	ctx := context.Background()

	// 1. Fresh Collaborative config via `crossverify init --allow-writes --allow-unconfined-tests`.
	opCfgPath := filepath.Join(t.TempDir(), "operator_config.yaml")
	var initOut, initErr bytes.Buffer
	code := cli.Run(ctx, []string{
		"init",
		"--config", opCfgPath,
		"--allow-writes",
		"--allow-unconfined-tests",
	}, nil, &initOut, &initErr)
	if code != 0 {
		t.Fatalf("crossverify init failed (code=%d): %s", code, initErr.String())
	}
	cfg, err := config.Load(opCfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	if cfg.GitPolicy.Mode != config.GitPolicyModeProtected {
		t.Fatalf("expected git_policy.mode=protected, got %q", cfg.GitPolicy.Mode)
	}
	if cfg.Autonomy.Mode != config.AutonomyModeCollaborative || !cfg.Autonomy.AllowWrites {
		t.Fatalf("expected collaborative mode with allow_writes=true, got %+v", cfg.Autonomy)
	}

	// 2. Construct a real Git repo with bare remote, `main` baseline, and feature branch `feat/collab-flow`.
	bareDir := filepath.Join(t.TempDir(), "origin.git")
	if err := os.MkdirAll(bareDir, 0o755); err != nil {
		t.Fatalf("mkdir bare: %v", err)
	}
	p72RunGit(t, bareDir, "init", "--bare")

	ws := filepath.Join(t.TempDir(), "collab_repo")
	p72WriteFile(t, ws, "go.mod", "module example.com/collabflow\n\ngo 1.24\n")
	p72WriteFile(t, ws, "calc/calc.go", `package calc

func Double(x int) int {
	return x + 1 // deliberate bug to fix via task
}
`)
	p72WriteFile(t, ws, "calc/calc_test.go", `package calc

import "testing"

func TestDouble(t *testing.T) {
	if got := Double(4); got != 8 {
		t.Fatalf("Double(4) = %d, want 8", got)
	}
}
`)
	p72RunGit(t, ws, "init", "-b", "main")
	p72RunGit(t, ws, "config", "user.name", "Phase72 Test")
	p72RunGit(t, ws, "config", "user.email", "phase72@example.com")
	p72RunGit(t, ws, "remote", "add", "origin", bareDir)
	p72RunGit(t, ws, "add", ".")
	p72RunGit(t, ws, "commit", "-m", "initial commit on main")
	p72RunGit(t, ws, "push", "-u", "origin", "main")
	p72RunGit(t, ws, "checkout", "-b", "feat/collab-flow")

	// Mock cross-family reviewer returning FAIL on initial buggy code and PASS on fixed code.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		raw, _ := io.ReadAll(r.Body)
		bodyStr := string(raw)
		if !strings.Contains(bodyStr, `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "call_read_calc",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":"calc/calc.go"}`,
							},
						}},
					},
				}},
			})
			return
		}
		var content string
		if strings.Contains(bodyStr, "return x * 2") {
			content = `{"verdict":"PASS","summary":"Double now returns x * 2 with passing go test","derived_invariants":[{"id":"INV-DBL","description":"Double(x) == 2*x","source_ref":"calc/calc.go:3"}],"stage1_plan_checks":[{"requirement":"Fix Double to return x * 2","status":"IMPLEMENTED","evidence":"calc/calc.go:4"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`
		} else {
			content = `{"verdict":"FAIL","summary":"Double returns x + 1 instead of x * 2","derived_invariants":[{"id":"INV-DBL","description":"Double(x) == 2*x","source_ref":"calc/calc.go:3"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","location":"calc/calc.go:4","summary":"Double returns x + 1","evidence":"return x + 1","status":"OPEN"}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 60, "total_tokens": 160},
		})
	}))
	defer srv.Close()

	cfg.Defaults.AdaptiveProjectReasoning = config.BoolPtr(false)
	cfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p72-collab-test",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
		},
	}
	canonWS, _, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	cfg.Projects = map[string]config.ProjectConfig{
		canonWS: {
			VerifyCommands: map[string]types.VerifyCommand{
				"go_test": {
					Cmd:            []string{"go", "test", "-count=1", "./..."},
					TimeoutSeconds: 60,
					ExecutionSafe:  true,
				},
			},
		},
	}

	sessionsDir := t.TempDir()
	svc, store := p72NewService(t, cfg, sessionsDir)

	// 3. Advisory verify_project + verify_decide outputs NEVER mint PassBinding (INV-1).
	for _, action := range []string{
		transport.ProjectActionSync,
		transport.ProjectActionUnderstand,
		transport.ProjectActionDiscover,
		transport.ProjectActionImprove,
	} {
		if _, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        action,
			WorkspacePath: ws,
		}, "google", nil); err != nil {
			t.Fatalf("Project(%s): %v", action, err)
		}
	}

	failAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit calc.Double implementation",
		AuditType:     types.AuditCodeDelivery,
		CallerFamily:  "google",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p72IntPtr(20),
	}, "", nil)
	if err != nil || failAudit.Verdict != types.VerdictFail {
		t.Fatalf("initial StartAudit expected FAIL: resp=%+v err=%v", failAudit, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    failAudit.AuditID,
		FindingIDs: []string{"F-1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix Double to return x * 2.",
	})
	if err != nil || decResp.Decision == nil {
		t.Fatalf("Decide(record): %v", err)
	}

	// Assert INV-1: no PassBinding exists in store after verify_project and verify_decide.
	sessAfterDecide, err := store.Load(failAudit.AuditID)
	if err != nil {
		t.Fatalf("store.Load(%s): %v", failAudit.AuditID, err)
	}
	if sessAfterDecide.PassBinding != nil {
		t.Fatalf("INV-1 violation: advisory verify_project/verify_decide minted PassBinding: %+v", sessAfterDecide.PassBinding)
	}

	// 4. Hook policy check under fresh Collaborative `git_policy.mode == protected`:
	//    - Feature-branch commit & push are ALLOWED without approval!
	//    - Protected-branch push to `main` is DENIED (no PassBinding minted by advisory calls)!
	hookOpts := hook.HookOptions{
		SessionsDir:      sessionsDir,
		PolicyConfigPath: opCfgPath,
		Format:           hook.PreToolFormatAntigravity,
	}
	if dec, reason := p72RunPreToolAntigravity(t, hookOpts, ws, `git commit -m "wip on feature branch"`); dec != "allow" {
		t.Fatalf("expected feature-branch commit ALLOWED under protected mode, got %q (%s)", dec, reason)
	}
	if dec, reason := p72RunPreToolAntigravity(t, hookOpts, ws, `git push origin feat/collab-flow`); dec != "allow" {
		t.Fatalf("expected feature-branch push ALLOWED under protected mode, got %q (%s)", dec, reason)
	}
	if dec, _ := p72RunPreToolAntigravity(t, hookOpts, ws, `git push origin HEAD:main`); dec != "deny" {
		t.Fatalf("INV-1 violation: protected-branch push to main MUST be DENIED without formal code_delivery PASS, got %q", dec)
	}

	// 5. Staged task execution transitions strictly to IMPLEMENTED (NEVER VERIFIED, INV-4)
	//    and still NEVER mints PassBinding (INV-1).
	tskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          failAudit.AuditID,
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-1"},
		Title:            "Fix Double to return x * 2",
		AffectedFiles:    []string{"calc/calc.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || tskResp.Task == nil {
		t.Fatalf("Tasks(create): %v", err)
	}
	fixedCalc := "package calc\n\nfunc Double(x int) int {\n\treturn x * 2\n}\n"
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          failAudit.AuditID,
		TaskID:           tskResp.Task.ID,
		ExpectedRevision: tskResp.Task.Revision,
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{
			{Path: "calc/calc.go", Action: "modify", Content: fixedCalc},
		},
	})
	if err != nil || execResp.Task == nil {
		t.Fatalf("Tasks(execute): resp=%+v err=%v", execResp, err)
	}
	if execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("INV-4 violation: staged promotion MUST transition strictly to IMPLEMENTED, got %s", execResp.Task.Status)
	}
	if execResp.ActiveExecution == nil || len(execResp.ActiveExecution.CommandResults) == 0 || execResp.ActiveExecution.CommandResults[0].ExitCode != 0 {
		t.Fatalf("expected real `go test ./...` exit 0 during staged execution, got %+v", execResp.ActiveExecution)
	}

	// Direct caller attempt to self-verify task via action="update" MUST fail (VERIFIED is server-owned).
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          failAudit.AuditID,
		TaskID:           tskResp.Task.ID,
		ExpectedRevision: execResp.Task.Revision,
		Status:           types.TaskVerified,
	}); err == nil {
		t.Fatalf("INV-4 violation: action=update must NEVER directly transition a task to VERIFIED")
	}

	// Even after task promotion to IMPLEMENTED, protected-branch push to main is STILL DENIED (INV-1)!
	if dec, _ := p72RunPreToolAntigravity(t, hookOpts, ws, `git push origin HEAD:main`); dec != "deny" {
		t.Fatalf("INV-1 violation: staged task promotion must NOT unlock protected-branch push without formal PASS audit, got %q", dec)
	}
}

// =============================================================================
// Scenario 6: Disjoint 4-Cohort Benchmark, MCP Exact 11 Tools & Compact Truncation,
//             and CLI Redaction (Text & --json)
// =============================================================================

func TestPhase72E2E_BenchmarkCohortsAndMCPCLIBoundary(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p72IsolateEnv(t)
	ctx := context.Background()

	// -------------------------------------------------------------------------
	// Part A: Disjoint 4-Cohort Independent Real-World Benchmark Verification
	// -------------------------------------------------------------------------
	t.Run("disjoint_4_cohort_benchmark", func(t *testing.T) {
		repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
		if err != nil {
			t.Fatalf("resolve repo root: %v", err)
		}
		indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")
		rep, err := eval.RunIndependentIntelligenceBenchmark(ctx, indDir, repoRoot)
		if err != nil {
			t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
		}
		if rep.EvaluationMode != eval.EvaluationModeIndependentRealWorld {
			t.Fatalf("EvaluationMode = %q, want %q", rep.EvaluationMode, eval.EvaluationModeIndependentRealWorld)
		}
		if rep.CuratedFixtures == nil || rep.ExternalRepos == nil || rep.LiveInternalRepos == nil {
			t.Fatalf("missing cohort summaries: curated=%v external=%v live=%v",
				rep.CuratedFixtures, rep.ExternalRepos, rep.LiveInternalRepos)
		}
		if rep.CuratedFixtures.ProjectCount != 5 || rep.ExternalRepos.ProjectCount != 5 || rep.LiveInternalRepos.ProjectCount != 2 {
			t.Fatalf("unexpected cohort counts: curated=%d external=%d live=%d (want 5, 5, 2)",
				rep.CuratedFixtures.ProjectCount, rep.ExternalRepos.ProjectCount, rep.LiveInternalRepos.ProjectCount)
		}
		seen := map[string]string{}
		for name, ids := range map[string][]string{
			"CuratedFixtures":   rep.CuratedFixtures.ProjectIDs,
			"ExternalRepos":     rep.ExternalRepos.ProjectIDs,
			"LiveInternalRepos": rep.LiveInternalRepos.ProjectIDs,
		} {
			for _, id := range ids {
				if prev, dup := seen[id]; dup {
					t.Fatalf("cohort overlap: %q in both %s and %s", id, prev, name)
				}
				seen[id] = name
			}
		}
		if len(seen) != 12 || len(rep.Projects) != 12 {
			t.Fatalf("disjoint union=%d len(Projects)=%d, want 12", len(seen), len(rep.Projects))
		}
		if rep.ModelAssisted == nil || rep.ModelAssisted.Executed || rep.ModelAssisted.RegressionPairedApplicable {
			t.Fatalf("expected offline ModelAssisted Executed=false & RegressionPairedApplicable=false, got %+v", rep.ModelAssisted)
		}
		if rep.ModelAssisted.RegressionPairedNote != eval.RegressionPairedStaticOnlyNote {
			t.Fatalf("unexpected RegressionPairedNote: %q", rep.ModelAssisted.RegressionPairedNote)
		}
		if rep.HumanEvaluation == nil || rep.HumanEvaluation.Executed || rep.HumanEvaluation.Status != "not_conducted" {
			t.Fatalf("expected HumanEvaluation Executed=false Status=not_conducted, got %+v", rep.HumanEvaluation)
		}
	})

	// -------------------------------------------------------------------------
	// Part B: MCP Exact 11 Tools & Compact BusinessWorkflows Truncation (No Mutation)
	// -------------------------------------------------------------------------
	t.Run("mcp_exact_11_tools_and_compact_truncation", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "oversized_workflows")
		p72WriteFile(t, ws, "go.mod", "module example.com/bigwf\n\ngo 1.24\n")

		// Generate 12 modules, each with a domain entity, 3 states (missing CANCELLED),
		// an HTTP handler workflow with >6 steps and >=2 transitions, and verifiable gaps.
		for i := 1; i <= 12; i++ {
			mod := fmt.Sprintf("svc%02d", i)
			extraSteps := ""
			if i == 1 {
				// Ensure svc01 workflow exceeds both mcpCompactMaxWorkflowSteps (6) and
				// mcpCompactMaxWorkflowLocalTransitions (6).
				extraSteps = `
	o.Status = StatusPending
	o.Status = StatusPaid
	o.Status = StatusShipped
	o.Status = StatusPending
	o.Status = StatusPaid
	o.Status = StatusShipped
	o.Status = StatusPaid
	_ = repo.SaveOrder(o)
	_ = repo.UpdateLedger(o)
`
			}
			src := fmt.Sprintf(`package %s

import "net/http"

type Order%02dStatus string

const (
	StatusPending   Order%02dStatus = "PENDING"
	StatusPaid      Order%02dStatus = "PAID"
	StatusShipped   Order%02dStatus = "SHIPPED"
	StatusCancelled Order%02dStatus = "CANCELLED"
)

type Order%02d struct {
	ID     string
	Status Order%02dStatus
}

type Repo%02d struct{}

func (r *Repo%02d) SaveOrder(o *Order%02d) error    { return nil }
func (r *Repo%02d) UpdateLedger(o *Order%02d) error { return nil }

func HandleOrder%02d(w http.ResponseWriter, r *http.Request) {
	repo := &Repo%02d{}
	o := &Order%02d{ID: "ord_%02d", Status: StatusPending}
	o.Status = StatusPaid
	o.Status = StatusShipped
%s	_ = repo.SaveOrder(o)
	resp, err := http.Post("https://billing.example.invalid/%s", "application/json", nil)
	if err == nil {
		resp.Body.Close()
	}
	w.WriteHeader(http.StatusOK)
}
`, mod, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, i, extraSteps, mod)
			p72WriteFile(t, ws, fmt.Sprintf("%s/order.go", mod), src)
		}

		cfg := config.DefaultConfig()
		svc, _ := p72NewService(t, cfg, t.TempDir())
		mcpSrv := mcp.NewServer(svc, "2.0.0-p72")

		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		serveCtx, serveCancel := context.WithCancel(ctx)
		serveDone := make(chan error, 1)
		go func() {
			err := mcpSrv.Serve(serveCtx, inR, outW)
			_ = outW.Close()
			serveDone <- err
		}()
		reader := bufio.NewReader(outR)

		t.Cleanup(func() {
			_ = inW.Close()
			serveCancel()
			_, _ = io.Copy(io.Discard, reader)
			<-serveDone
		})

		sendRPC := func(id int, method string, params any) map[string]any {
			t.Helper()
			req := map[string]any{
				"jsonrpc": "2.0",
				"id":      id,
				"method":  method,
			}
			if params != nil {
				req["params"] = params
			}
			b, err := json.Marshal(req)
			if err != nil {
				t.Fatalf("marshal rpc %s: %v", method, err)
			}
			if _, err := inW.Write(append(b, '\n')); err != nil {
				t.Fatalf("write rpc %s: %v", method, err)
			}
			wantID := strconv.Itoa(id)
			for {
				line, err := reader.ReadBytes('\n')
				if err != nil {
					t.Fatalf("read rpc %s response: %v", method, err)
				}
				var msg map[string]any
				if err := json.Unmarshal(bytes.TrimSpace(line), &msg); err != nil {
					t.Fatalf("unmarshal rpc frame: %v\nraw=%s", err, string(line))
				}
				if m, _ := msg["method"].(string); m == "notifications/progress" {
					continue
				}
				gotID := strings.TrimSpace(fmt.Sprintf("%v", msg["id"]))
				if gotID != wantID {
					t.Fatalf("rpc response id=%q, want %q (frame=%+v)", gotID, wantID, msg)
				}
				return msg
			}
		}

		decodeProjectToolResp := func(frame map[string]any) transport.ProjectResponse {
			t.Helper()
			if frame["error"] != nil {
				t.Fatalf("unexpected JSON-RPC error: %+v", frame["error"])
			}
			res := frame["result"].(map[string]any)
			if isErr, _ := res["isError"].(bool); isErr {
				t.Fatalf("MCP tool returned isError=true: %+v", res)
			}
			content := res["content"].([]any)
			txt := content[0].(map[string]any)["text"].(string)
			var pr transport.ProjectResponse
			if err := json.Unmarshal([]byte(txt), &pr); err != nil {
				t.Fatalf("unmarshal MCP ProjectResponse: %v\nraw=%s", err, txt)
			}
			return pr
		}

		// 1. initialize + tools/list -> assert exact 11 tools.
		initMsg := sendRPC(1, "initialize", map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "2.0"},
		})
		if initMsg["error"] != nil {
			t.Fatalf("MCP initialize error: %+v", initMsg["error"])
		}
		listMsg := sendRPC(2, "tools/list", nil)
		rawTools, ok := listMsg["result"].(map[string]any)["tools"].([]any)
		if !ok {
			t.Fatalf("missing tools array in tools/list: %+v", listMsg)
		}
		gotTools := make([]string, 0, len(rawTools))
		for _, rt := range rawTools {
			name, _ := rt.(map[string]any)["name"].(string)
			gotTools = append(gotTools, name)
		}
		wantTools := []string{
			"verify_start",
			"verify_status",
			"verify_reverify",
			"verify_cancel",
			"verify_models",
			"verify_baseline",
			"verify_findings",
			"verify_discuss",
			"verify_decide",
			"verify_tasks",
			"verify_project",
		}
		if len(gotTools) != 11 || !reflect.DeepEqual(gotTools, wantTools) {
			t.Fatalf("MCP tools/list = %v (len=%d), want exact 11 tools %v", gotTools, len(gotTools), wantTools)
		}

		// 2. Full understand -> confirm BusinessWorkflows exceeds compact limits.
		full1 := decodeProjectToolResp(sendRPC(3, "tools/call", map[string]any{
			"name": "verify_project",
			"arguments": map[string]any{
				"action":         "understand",
				"workspace_path": ws,
				"detail":         "full",
			},
		}))
		if full1.Understanding == nil || full1.Understanding.BusinessWorkflows == nil {
			t.Fatalf("full understand missing BusinessWorkflows")
		}
		bwFull1 := full1.Understanding.BusinessWorkflows
		if len(bwFull1.Entities) <= 10 || len(bwFull1.StateTransitions) <= 15 ||
			len(bwFull1.Workflows) <= 8 || len(bwFull1.Gaps) <= 10 {
			t.Fatalf("expected oversized full BusinessWorkflows (>10 entities, >15 transitions, >8 workflows, >10 gaps), got entities=%d transitions=%d workflows=%d gaps=%d",
				len(bwFull1.Entities), len(bwFull1.StateTransitions), len(bwFull1.Workflows), len(bwFull1.Gaps))
		}
		sawOversizedSteps := false
		sawOversizedLocalTrans := false
		for _, wf := range bwFull1.Workflows {
			if len(wf.Steps) > 6 {
				sawOversizedSteps = true
			}
			if len(wf.StateTransitions) > 6 {
				sawOversizedLocalTrans = true
			}
		}
		if !sawOversizedSteps || !sawOversizedLocalTrans {
			t.Fatalf("expected at least one workflow exceeding compact step (>6) and local transition (>6) bounds")
		}

		// 3. Compact understand -> strictly capped to unified orchestrator compact bounds (5, 5, 4, 5).
		compact := decodeProjectToolResp(sendRPC(4, "tools/call", map[string]any{
			"name": "verify_project",
			"arguments": map[string]any{
				"action":         "understand",
				"workspace_path": ws,
				"detail":         "compact",
			},
		}))
		if compact.Understanding == nil || compact.Understanding.BusinessWorkflows == nil {
			t.Fatalf("compact understand missing BusinessWorkflows")
		}
		bwCmp := compact.Understanding.BusinessWorkflows
		if len(bwCmp.Entities) != 5 || len(bwCmp.StateTransitions) != 5 ||
			len(bwCmp.Workflows) != 4 || len(bwCmp.Gaps) != 5 {
			t.Fatalf("expected compact truncation to (5, 5, 4, 5), got entities=%d transitions=%d workflows=%d gaps=%d",
				len(bwCmp.Entities), len(bwCmp.StateTransitions), len(bwCmp.Workflows), len(bwCmp.Gaps))
		}
		for _, wf := range bwCmp.Workflows {
			if len(wf.Steps) > 6 || len(wf.StateTransitions) > 3 {
				t.Fatalf("compact workflow exceeded step/transition cap (<=6/<=3): steps=%d transitions=%d (%+v)",
					len(wf.Steps), len(wf.StateTransitions), wf)
			}
		}

		// 4. Subsequent full understand -> proves compact did NOT mutate persisted/full state.
		full2 := decodeProjectToolResp(sendRPC(5, "tools/call", map[string]any{
			"name": "verify_project",
			"arguments": map[string]any{
				"action":         "understand",
				"workspace_path": ws,
				"detail":         "full",
			},
		}))
		bwFull2 := full2.Understanding.BusinessWorkflows
		if len(bwFull2.Entities) != len(bwFull1.Entities) ||
			len(bwFull2.StateTransitions) != len(bwFull1.StateTransitions) ||
			len(bwFull2.Workflows) != len(bwFull1.Workflows) ||
			len(bwFull2.Gaps) != len(bwFull1.Gaps) {
			t.Fatalf("compact call mutated full BusinessWorkflows state: before=(%d,%d,%d,%d) after=(%d,%d,%d,%d)",
				len(bwFull1.Entities), len(bwFull1.StateTransitions), len(bwFull1.Workflows), len(bwFull1.Gaps),
				len(bwFull2.Entities), len(bwFull2.StateTransitions), len(bwFull2.Workflows), len(bwFull2.Gaps))
		}
	})

	// -------------------------------------------------------------------------
	// Part C: CLI Rendering Redaction (Text & --json) Across Owners, Responsibility,
	//         BusinessWorkflows, RejectedAlternativeReasons, and HistoricalTradeoffs
	// -------------------------------------------------------------------------
	t.Run("cli_rendering_redaction_text_and_json", func(t *testing.T) {
		const (
			ownerGHP     = "ghp_Phase72E2EOwnerSecret1234567890"
			docSK        = "sk-proj-Phase72E2EDocSecret1234567890AB"
			wfAIZA       = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"
			reasonBearer = "Phase72E2EReasonBearerToken987654321"
			tradeoffSK   = "sk-proj-Phase72E2ETradeoff1234567890AB"
			tradeoffGHP  = "ghp_Phase72E2ETradeoffSecret1234567890"
		)
		allSecrets := []string{ownerGHP, docSK, wfAIZA, reasonBearer, tradeoffSK, tradeoffGHP}

		ws := filepath.Join(t.TempDir(), "cli_redact_repo")
		p72WriteFile(t, ws, "go.mod", "module example.com/cliredact\n\ngo 1.24\n")
		p72WriteFile(t, ws, ".github/CODEOWNERS", fmt.Sprintf("orders/* @orders-team %s\n", ownerGHP))
		p72WriteFile(t, ws, "orders/doc.go", fmt.Sprintf("// Package orders manages billing using key %s for checkout.\npackage orders\n", docSK))
		p72WriteFile(t, ws, "orders/order.go", fmt.Sprintf(`package orders

type Order struct {
	ID     string
	Status string
}

type Store interface {
	SaveOrder(o *Order) error
}

func PayOrder(o *Order, store Store) {
	if o.Status != "pending" {
		return
	}
	o.Status = "paid-%s"
	_ = store.SaveOrder(o)
}
`, wfAIZA))

		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)

		// Mock reviewer to produce a real audit so we can record a real DecisionRecord with secrets in
		// AcceptedRecommendations, RejectedAlternatives, and RejectedAlternativeReasons.
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			raw, _ := io.ReadAll(r.Body)
			if !strings.Contains(string(raw), `"role":"tool"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":   "call_read_red",
								"type": "function",
								"function": map[string]any{
									"name":      "read_file",
									"arguments": `{"path":"orders/order.go"}`,
								},
							}},
						},
					}},
				})
				return
			}
			content := `{"verdict":"FAIL","summary":"Discarded save error in PayOrder","derived_invariants":[{"id":"INV-R","description":"Errors checked","source_ref":"orders/order.go:17"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","location":"orders/order.go:17","summary":"PayOrder discards SaveOrder error","evidence":"_ = store.SaveOrder(o)","status":"OPEN"}]}`
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": content},
				}},
				"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 50, "total_tokens": 140},
			})
		}))
		defer srv.Close()

		cfg := config.DefaultConfig()
		cfg.Providers["mock-openai"] = config.ProviderConfig{
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL + "/v1",
			APIKey:                "sk-p72-cli-redact",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 15,
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:     "openai-rev",
				Family:    "openai",
				Engine:    "multi-provider",
				Provider:  "mock-openai",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
			},
		}
		svc, _ := p72NewService(t, cfg, sessDir)

		discResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
		}, "google", nil)
		if err != nil || len(discResp.Opportunities) == 0 {
			t.Fatalf("discover for CLI redaction test failed: %+v err=%v", discResp, err)
		}
		var targetOpp types.DiscoveryOpportunity
		for _, o := range discResp.Opportunities {
			if strings.HasPrefix(o.ID, "disc:workflow:incomplete_failure_handling:") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID == "" {
			targetOpp = discResp.Opportunities[0]
		}
		solKey := intel.RecommendationRejectionKey(targetOpp)

		auditResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Audit orders/order.go error handling",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"orders/order.go"},
			CallerFamily:  "google",
			Models:        []string{"openai-rev"},
			WaitSeconds:   p72IntPtr(20),
		}, "", nil)
		if err != nil || auditResp.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit expected FAIL: resp=%+v err=%v", auditResp, err)
		}

		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:                  "record",
			AuditID:                 auditResp.AuditID,
			FindingIDs:              []string{"F-1"},
			Outcome:                 types.DecisionPartialAccept,
			Rationale:               "Record tradeoff with sensitive tokens to verify CLI redaction.",
			AcceptedRecommendations: []string{"adopt retry backoff " + tradeoffSK},
			RejectedAlternatives:    []string{solKey, "global lock " + tradeoffGHP},
			RejectedAlternativeReasons: map[string]string{
				solKey: "blocked by Authorization: Bearer " + reasonBearer,
			},
		}); err != nil {
			t.Fatalf("Decide(record): %v", err)
		}

		assertNoSecretLeaked := func(label, out, errOut string) {
			t.Helper()
			combined := out + "\n" + errOut
			if !strings.Contains(out, sandbox.RedactionMarker) {
				t.Fatalf("%s expected %s redaction marker in output:\n%s", label, sandbox.RedactionMarker, out)
			}
			for _, secret := range allSecrets {
				if strings.Contains(combined, secret) {
					t.Fatalf("%s leaked secret %q!\nstdout:\n%s\nstderr:\n%s", label, secret, out, errOut)
				}
			}
		}

		// 1. `crossverify project understand` (text & --json): redacts Owners, Responsibility, BusinessWorkflows.
		for _, asJSON := range []bool{false, true} {
			args := []string{"project", "understand", "-w", ws, "--sessions-dir", sessDir}
			label := "project_understand_text"
			if asJSON {
				args = append(args, "--json")
				label = "project_understand_json"
			}
			var out, errBuf bytes.Buffer
			if code := cli.Run(ctx, args, nil, &out, &errBuf); code != 0 {
				t.Fatalf("%s exited %d: stderr=%s", label, code, errBuf.String())
			}
			assertNoSecretLeaked(label, out.String(), errBuf.String())
			if asJSON {
				var parsed transport.ProjectResponse
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					t.Fatalf("%s invalid JSON: %v\n%s", label, err, out.String())
				}
				if parsed.Understanding == nil || parsed.Understanding.BusinessWorkflows == nil || len(parsed.Understanding.Modules) == 0 {
					t.Fatalf("%s missing Understanding/Modules/BusinessWorkflows", label)
				}
				ordersMod := parsed.Understanding.Modules[0]
				for _, m := range parsed.Understanding.Modules {
					if m.Module == "orders" {
						ordersMod = m
						break
					}
				}
				if !strings.Contains(strings.Join(ordersMod.Owners, " "), sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted Owners containing %s, got %v", label, sandbox.RedactionMarker, ordersMod.Owners)
				}
				if !strings.Contains(ordersMod.Responsibility, sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted Responsibility containing %s, got %q", label, sandbox.RedactionMarker, ordersMod.Responsibility)
				}
				bwJSON, _ := json.Marshal(parsed.Understanding.BusinessWorkflows)
				if !strings.Contains(string(bwJSON), sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted BusinessWorkflows containing %s, got %s", label, sandbox.RedactionMarker, string(bwJSON))
				}
			} else {
				for _, want := range []string{"owners=", "responsibility:", "Business Workflows:"} {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("%s missing %q:\n%s", label, want, out.String())
					}
				}
			}
		}

		// 2. `crossverify project improve` (text & --json): redacts SuppressedRecommendations.RejectionReason & HistoricalTradeoffs.
		for _, asJSON := range []bool{false, true} {
			args := []string{"project", "improve", "-w", ws, "--sessions-dir", sessDir}
			label := "project_improve_text"
			if asJSON {
				args = append(args, "--json")
				label = "project_improve_json"
			}
			var out, errBuf bytes.Buffer
			if code := cli.Run(ctx, args, nil, &out, &errBuf); code != 0 {
				t.Fatalf("%s exited %d: stderr=%s", label, code, errBuf.String())
			}
			assertNoSecretLeaked(label, out.String(), errBuf.String())
			if asJSON {
				var parsed transport.ProjectResponse
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					t.Fatalf("%s invalid JSON: %v\n%s", label, err, out.String())
				}
				if parsed.Improvement == nil || len(parsed.Improvement.SuppressedRecommendations) == 0 || len(parsed.Improvement.KnowledgeQuality.HistoricalTradeoffs) == 0 {
					t.Fatalf("%s missing SuppressedRecommendations or HistoricalTradeoffs: %+v", label, parsed.Improvement)
				}
				if !strings.Contains(parsed.Improvement.SuppressedRecommendations[0].RejectionReason, sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted RejectionReason, got %+v", label, parsed.Improvement.SuppressedRecommendations)
				}
				htJSON, _ := json.Marshal(parsed.Improvement.KnowledgeQuality.HistoricalTradeoffs)
				if !strings.Contains(string(htJSON), sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted HistoricalTradeoffs, got %s", label, string(htJSON))
				}
			} else {
				for _, want := range []string{"Historical Tradeoffs", "rejection_reason:"} {
					if !strings.Contains(out.String(), want) {
						t.Fatalf("%s missing %q:\n%s", label, want, out.String())
					}
				}
			}
		}

		// 3. `crossverify decisions --id <auditID>` (text & --json): redacts RejectedAlternativeReasons on Decision & DecisionBrief.
		for _, asJSON := range []bool{false, true} {
			args := []string{"decisions", "--id", auditResp.AuditID}
			label := "decisions_text"
			if asJSON {
				args = append(args, "--json")
				label = "decisions_json"
			}
			var out, errBuf bytes.Buffer
			if code := cli.Run(ctx, args, nil, &out, &errBuf); code != 0 {
				t.Fatalf("%s exited %d: stderr=%s", label, code, errBuf.String())
			}
			assertNoSecretLeaked(label, out.String(), errBuf.String())
			if asJSON {
				var parsed transport.DecideResponse
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					t.Fatalf("%s invalid JSON: %v\n%s", label, err, out.String())
				}
				if len(parsed.Decisions) == 0 || !strings.Contains(parsed.Decisions[0].RejectedAlternativeReasons[solKey], sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted RejectedAlternativeReasons on Decision, got %+v", label, parsed.Decisions)
				}
				if parsed.DecisionBrief == nil || !strings.Contains(parsed.DecisionBrief.RejectedAlternativeReasons[solKey], sandbox.RedactionMarker) {
					t.Fatalf("%s expected redacted RejectedAlternativeReasons on DecisionBrief, got %+v", label, parsed.DecisionBrief)
				}
			}
		}
	})
}
