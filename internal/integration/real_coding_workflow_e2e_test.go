package integration

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// TestPhase6RealEndToEndCodingWorkflow12Steps validates the full 12-step real coding
// workflow end-to-end on a representative multi-package Go project ("orderledger")
// using CrossVerify's real Knowledge Graph, adaptive model reasoning, pre-rationale
// baseline, two-way blind option_selection, immutable decision ledger, Collaborative
// Development staged task execution with REAL `go test ./...`, failure diagnosis &
// repair, independent cross-family code_delivery verification, Knowledge Graph refresh,
// and deferred improvement tracking.
//
// Attribution boundary (never conflated):
//   - [HOST_CODING_AGENT]: receives user feature request, authors candidate designs,
//     selects final solution, writes/repairs source code & tests, and records decisions.
//   - [CROSSVERIFY]: indexes workspace Knowledge Graph, discovers overlooked requirements
//     (static + cross-family model reasoning), runs blind option evaluation, stages edits,
//     executes real `go test ./...` via staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper),
//     enforces INV-4 (IMPLEMENTED != VERIFIED),
//     performs independent cross-family verification, updates Knowledge Graph across
//     sessions, and tracks remaining improvement tasks.
func TestPhase6RealEndToEndCodingWorkflow12Steps(t *testing.T) {
	ctx := context.Background()

	// Create a realistic multi-package Go repository ("orderledger") in an isolated temp dir.
	ws := filepath.Join(t.TempDir(), "orderledger")
	writeWS := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	writeWS("go.mod", "module example.com/orderledger\n\ngo 1.24\n")
	writeWS("docs/requirements.md", `# OrderLedger Requirements
- Record settled customer charges in integer cents using pkg/money.
- Support partial refunds with idempotency keys and over-refund protection.
- Support optional CSV audit trail export for finance reconciliation.
`)
	writeWS("pkg/money/money.go", `package money

import "errors"

var ErrInvalidAmount = errors.New("amount must be positive")

type Cents int64

func NewCents(v int64) (Cents, error) {
	if v <= 0 {
		return 0, ErrInvalidAmount
	}
	return Cents(v), nil
}
`)
	writeWS("pkg/money/money_test.go", `package money

import "testing"

func TestNewCents(t *testing.T) {
	if _, err := NewCents(0); err == nil {
		t.Fatalf("expected error for zero cents")
	}
	c, err := NewCents(250)
	if err != nil || c != 250 {
		t.Fatalf("got (%d, %v), want (250, nil)", c, err)
	}
}
`)
	writeWS("pkg/ledger/ledger.go", `package ledger

import (
	"errors"

	"example.com/orderledger/pkg/money"
)

var (
	ErrChargeNotFound = errors.New("charge not found")
	ErrOverRefund     = errors.New("refund exceeds remaining charge balance")
)

type Charge struct {
	ID            string
	Amount        money.Cents
	RefundedTotal money.Cents
}

type Store struct {
	charges map[string]*Charge
}

func NewStore() *Store {
	return &Store{charges: map[string]*Charge{}}
}

func (s *Store) RecordCharge(id string, amount money.Cents) error {
	if id == "" || amount <= 0 {
		return money.ErrInvalidAmount
	}
	s.charges[id] = &Charge{ID: id, Amount: amount}
	return nil
}

func (s *Store) Remaining(id string) (money.Cents, error) {
	c, ok := s.charges[id]
	if !ok {
		return 0, ErrChargeNotFound
	}
	return c.Amount - c.RefundedTotal, nil
}

// TODO: implement partial refund with idempotency key and over-refund guard.
func (s *Store) Refund(chargeID, idempotencyKey string, amount money.Cents) (money.Cents, error) {
	panic("not implemented")
}
`)
	writeWS("pkg/ledger/ledger_test.go", `package ledger

import (
	"testing"

	"example.com/orderledger/pkg/money"
)

func TestRecordChargeAndRemaining(t *testing.T) {
	s := NewStore()
	if err := s.RecordCharge("chg_1", money.Cents(1000)); err != nil {
		t.Fatalf("RecordCharge: %v", err)
	}
	rem, err := s.Remaining("chg_1")
	if err != nil || rem != 1000 {
		t.Fatalf("Remaining = (%d, %v), want (1000, nil)", rem, err)
	}
}
`)
	writeWS("cmd/ledgerd/main.go", `package main

import (
	"fmt"

	"example.com/orderledger/pkg/ledger"
	"example.com/orderledger/pkg/money"
)

func main() {
	s := ledger.NewStore()
	_ = s.RecordCharge("chg_demo", money.Cents(500))
	rem, _ := s.Remaining("chg_demo")
	fmt.Println("remaining:", rem)
}
`)

	// Initialize a real Git repository on a feature branch with an initial baseline commit.
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "feat/partial-refunds")
	runGit("config", "user.name", "Workflow Test")
	runGit("config", "user.email", "workflow@example.com")
	runGit("add", ".")
	runGit("commit", "-m", "initial orderledger baseline")

	// Cross-family HTTP mock provider serving two distinct model families (openai + anthropic)
	// while the Host Coding Agent identifies as google.
	var (
		baselineCalls      atomic.Int32
		intelModelCalls    atomic.Int32
		optionSelectCalls  atomic.Int32
		codeDeliveryCalls  atomic.Int32
		sawRefundPatchCode atomic.Bool
		verifyTaskID       atomic.Value
	)
	verifyTaskID.Store("")
	mockProvider := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/models" || r.URL.Path == "/models" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"data": []any{
					map[string]any{"id": "gpt-5.4"},
					map[string]any{"id": "claude-opus-4-6"},
				},
			})
			return
		}
		raw, _ := io.ReadAll(r.Body)
		var wire struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content any    `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(raw, &wire)

		var allText strings.Builder
		hasToolMsg := false
		for _, m := range wire.Messages {
			if m.Role == "tool" {
				hasToolMsg = true
			}
			if s, ok := m.Content.(string); ok {
				allText.WriteString(s)
				allText.WriteByte('\n')
				if m.Role == "tool" && strings.Contains(s, "refundsByKey") {
					sawRefundPatchCode.Store(true)
				}
			}
		}
		promptBlob := allText.String()

		var content string
		switch {
		case strings.Contains(promptBlob, "AnalysisBaseline") || strings.Contains(promptBlob, "pre-rationale"):
			baselineCalls.Add(1)
			content = `{"summary":"Partial refund feature functional requirements","items":[
				{"id":"REQ-001","title":"Partial refund reduces remaining charge balance","description":"Allow multiple partial refunds up to the original charge amount","class":"EXPLICIT","acceptance_criteria":["Remaining balance decreases by each accepted refund"]},
				{"id":"REQ-002","title":"Reject over-refund beyond remaining balance","description":"Return ErrOverRefund without mutating balance when refund exceeds remaining balance","class":"EXPLICIT","acceptance_criteria":["Over-refund returns ErrOverRefund"]},
				{"id":"REQ-003","title":"Idempotent retry handling per idempotency key","description":"Replaying the same idempotency key returns prior result without double-refunding; reusing a key with a different payload must fail","class":"IMPLIED","acceptance_criteria":["Duplicate key returns cached remaining balance","Mismatched amount for same key returns error"]},
				{"id":"REQ-004","title":"CSV finance audit trail export","description":"Optional CSV export of charge and refund history","class":"OPTIONAL","acceptance_criteria":["Exported CSV lists settled charges and refunds"]}
			]}`

		case strings.Contains(promptBlob, "TASK OBJECTIVE:") || strings.Contains(promptBlob, "Adaptive Task Focus"):
			intelModelCalls.Add(1)
			content = `{"opportunities":[
				{"id":"m_idem_conflict","perspective":"reliability","title":"Detect idempotency key payload mismatch on partial refund retries","what_is_missing":"Refund stub does not record idempotency key + amount tuples to reject conflicting retries","why_it_matters":"Retrying an existing idempotency key with a different refund amount can silently mask caller bugs or double-refund","affected_workflow":"partial_refund","consequence_if_unresolved":"Financial ledger divergence under client retry bugs","recommended_solution":"Store per-key refund receipt (chargeID, amount, remainingAfter) and fail closed on mismatch","estimated_cost":"low","expected_benefit":"Exact-once refund semantics with conflict detection","evidence_refs":["pkg/ledger/ledger.go:45"],"epistemic_tier":"STRONGLY_SUPPORTED","user_value":5,"engineering_impact":5,"implementation_cost":2,"technical_risk":1,"dependency_impact":4,"long_term_maintenance_benefit":5,"confidence":0.92},
				{"id":"m_csv_export","perspective":"product_opportunities","title":"Add optional CSV audit export endpoint for finance reconciliation","what_is_missing":"Documented optional CSV audit trail export is not yet exposed","why_it_matters":"Finance teams reconcile refunds periodically","affected_workflow":"finance_reconciliation","consequence_if_unresolved":"Manual reconciliation until export is built","recommended_solution":"Add a dedicated pkg/export CSV formatter as a follow-up task","estimated_cost":"medium","expected_benefit":"Automated finance exports","evidence_refs":["docs/requirements.md:4"],"epistemic_tier":"INFERRED","user_value":3,"engineering_impact":3,"implementation_cost":3,"technical_risk":1,"dependency_impact":2,"long_term_maintenance_benefit":3,"confidence":0.78}
			]}`

		case strings.Contains(promptBlob, "option_selection") || strings.Contains(promptBlob, "OPTION_A") || strings.Contains(promptBlob, "opt-receipt-map"):
			if !hasToolMsg {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":   "call_opt_read_ledger",
								"type": "function",
								"function": map[string]any{
									"name":      "read_file",
									"arguments": `{"path":"pkg/ledger/ledger.go"}`,
								},
							}},
						},
					}},
				})
				return
			}
			optionSelectCalls.Add(1)
			content = `{"verdict":"PASS","summary":"opt-receipt-map provides exact-once idempotency and clean conflict detection without external lock contention","derived_invariants":[{"id":"INV-REFUND-1","description":"RefundedTotal must never exceed Charge.Amount","source_ref":"pkg/ledger/ledger.go:17"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"opt-receipt-map","rationale":"Structured per-key receipts preserve idempotency and detect mismatched retries cleanly with O(1) lookup","options":[{"option_id":"opt-append-scan","title":"Linear refund slice scan","feasibility":"RISKY","pros":["Simple slice append"],"cons":["O(n) scan per refund and awkward key conflict checks"],"dealbreakers":[],"codebase_evidence":["pkg/ledger/ledger.go:22"]},{"option_id":"opt-receipt-map","title":"Per-key refund receipt ledger with mutex guard","feasibility":"VIABLE","pros":["O(1) idempotency replay","Explicit key payload conflict detection","Thread-safe balance checks"],"cons":["Small per-key memory footprint"],"dealbreakers":[],"codebase_evidence":["pkg/ledger/ledger.go:22"]}]},"findings":[]}`

		default:
			// Independent code_delivery verification by claude-rev (inspects real disk file via read_file tool first).
			if !hasToolMsg {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{
								map[string]any{
									"id":   "call_read_ledger",
									"type": "function",
									"function": map[string]any{
										"name":      "read_file",
										"arguments": `{"path":"pkg/ledger/ledger.go"}`,
									},
								},
								map[string]any{
									"id":   "call_read_ledger_test",
									"type": "function",
									"function": map[string]any{
										"name":      "read_file",
										"arguments": `{"path":"pkg/ledger/ledger_test.go"}`,
									},
								},
							},
						},
					}},
				})
				return
			}
			codeDeliveryCalls.Add(1)
			tID, _ := verifyTaskID.Load().(string)
			content = `{"verdict":"PASS","summary":"Partial refund implementation verified with idempotency receipts, conflict guard, over-refund protection, and passing real go test ./...","derived_invariants":[{"id":"INV-REFUND-1","description":"RefundedTotal never exceeds Charge.Amount","source_ref":"pkg/ledger/ledger.go:17"}],"stage1_plan_checks":[{"requirement":"Task ` + tID + `: Partial refunds with idempotency key, conflict guard, and over-refund protection","status":"IMPLEMENTED","evidence":"pkg/ledger/ledger.go:55"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`
		}

		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": content,
				},
			}},
			"usage": map[string]any{
				"prompt_tokens":     150,
				"completion_tokens": 90,
				"total_tokens":      240,
			},
		})
	}))
	defer mockProvider.Close()

	// Configure CrossVerify in Collaborative Development mode with explicit allow_writes=true
	// and a trusted execution_safe `go test ./...` verification command in operator config.
	// Uses staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper).
	sessionsDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cfg.Autonomy.RestrictedPaths = []string{"billing/prod_keys/**"}
	cfg.Providers = map[string]config.ProviderConfig{
		"mockopenai": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               mockProvider.URL + "/v1",
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 15,
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "openai-rev",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mockopenai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
		{
			Alias:     "claude-rev",
			Family:    "anthropic",
			Engine:    "multi-provider",
			Provider:  "mockopenai",
			Model:     "claude-opus-4-6",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}
	canonWS, _, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity(%q): %v", ws, err)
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

	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("session.NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	multi := engine.NewMultiProviderEngineWithRegistry(cfg, reg.Providers(), pb)
	reg.Register(multi)
	multi.RegisterAliases(reg)
	svc := orchestrator.New(cfg, store, reg, pb)

	// =========================================================================
	// STEP 1: Understand the existing project [CROSSVERIFY]
	// =========================================================================
	syncResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "sync",
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil || syncResp.GraphSummary == nil || syncResp.GraphSummary.FileCount < 5 {
		t.Fatalf("Step 1 Project(sync) failed: resp=%+v err=%v", syncResp, err)
	}
	understandResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "understand",
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     "Understand orderledger charge/money architecture before adding partial refunds",
	}, "google", nil)
	if err != nil || understandResp.Understanding == nil || len(understandResp.Understanding.Modules) < 2 {
		t.Fatalf("Step 1 Project(understand) failed: resp=%+v err=%v", understandResp, err)
	}
	t.Logf("Step 1 [CROSSVERIFY] Project understood: files=%d modules=%d workflow_depth=%s",
		syncResp.GraphSummary.FileCount, len(understandResp.Understanding.Modules), understandResp.WorkflowPlan.Depth)

	// =========================================================================
	// STEP 2: Receive a feature request [HOST_CODING_AGENT]
	// =========================================================================
	featureRequest := "Implement Store.Refund(chargeID, idempotencyKey string, amount money.Cents) supporting partial refunds, over-refund protection, and idempotent retries."
	t.Logf("Step 2 [HOST_CODING_AGENT] Feature request received: %s", featureRequest)

	// =========================================================================
	// STEP 3: Discover overlooked requirements [CROSSVERIFY]
	// =========================================================================
	staticDisc, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "discover",
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     featureRequest,
	}, "google", nil)
	if err != nil || len(staticDisc.Opportunities) == 0 || staticDisc.DiscoverySummary == nil {
		t.Fatalf("Step 3 static discover failed: resp=%+v err=%v", staticDisc, err)
	}
	bslResp, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    ws,
		RequirementsText: featureRequest + "\nRefer to docs/requirements.md for partial refunds and optional CSV audit trail export.",
		Models:           []string{"openai-rev"},
		CallerFamily:     "google",
	}, "", nil)
	if err != nil || bslResp.Baseline == nil || len(bslResp.Baseline.Items) < 3 {
		t.Fatalf("Step 3 Baseline(create) failed: resp=%+v err=%v", bslResp, err)
	}
	t.Logf("Step 3 [CROSSVERIFY] Discovered static_opps=%d (mandatory=%d optional=%d speculative=%d) + baseline=%s (%d requirements)",
		len(staticDisc.Opportunities),
		staticDisc.DiscoverySummary.MandatoryCorrections,
		staticDisc.DiscoverySummary.OptionalImprovements,
		staticDisc.DiscoverySummary.SpeculativeIdeas,
		bslResp.BaselineID,
		len(bslResp.Baseline.Items),
	)

	// =========================================================================
	// STEP 4: Obtain independent model analysis [CROSSVERIFY]
	// =========================================================================
	modelDisc, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "discover",
		WorkspacePath: ws,
		TaskType:      types.TaskFeatureImplementation,
		Objective:     featureRequest,
		UseModel:      true,
		CostBudgetUSD: 0.50,
	}, "google", nil)
	if err != nil || modelDisc.ModelReasoning == nil || len(modelDisc.ModelReasoning.IndependentAnalyses) == 0 {
		t.Fatalf("Step 4 model-assisted discover failed: resp=%+v err=%v", modelDisc, err)
	}
	if modelDisc.ModelReasoning.ReasoningDepth != "standard" {
		t.Fatalf("Step 4 expected adaptive FEATURE_IMPLEMENTATION reasoning_depth=standard, got %q", modelDisc.ModelReasoning.ReasoningDepth)
	}
	foundIdemOpp := false
	for _, opp := range modelDisc.Opportunities {
		if strings.Contains(strings.ToLower(opp.Title), "idempotency key payload mismatch") {
			foundIdemOpp = true
			if opp.DependencyImpact < 1 || opp.LongTermMaintenanceBenefit < 1 || !opp.ActionTier.IsValid() {
				t.Fatalf("Step 4 model opportunity missing 7-factor/action-tier metadata: %+v", opp)
			}
		}
	}
	if !foundIdemOpp || intelModelCalls.Load() == 0 {
		t.Fatalf("Step 4 expected independent model reasoning to surface idempotency mismatch opportunity (calls=%d, opps=%d)", intelModelCalls.Load(), len(modelDisc.Opportunities))
	}
	modelCost := 0.0
	if modelDisc.EstimatedCostUSD != nil {
		modelCost = *modelDisc.EstimatedCostUSD
	}
	t.Logf("Step 4 [CROSSVERIFY] Independent model analysis complete: mode=%s analyses=%d depth=%s cost=$%.4f total_opps=%d",
		modelDisc.ModelReasoning.Mode, len(modelDisc.ModelReasoning.IndependentAnalyses), modelDisc.ModelReasoning.ReasoningDepth, modelCost, len(modelDisc.Opportunities))

	// =========================================================================
	// STEP 5: Compare implementation approaches blindly [CROSSVERIFY] + [HOST_CODING_AGENT]
	// =========================================================================
	hostPrivatePick := "opt-receipt-map"
	waitSec := 30
	optResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Evaluate two neutral designs for partial refund idempotency in pkg/ledger",
		AuditType:     types.AuditOptionSelection,
		TaskType:      types.TaskFeatureImplementation,
		BaselineID:    bslResp.BaselineID,
		Models:        []string{"openai-rev"},
		CallerFamily:  "google",
		WaitSeconds:   &waitSec,
		Options: []types.CandidateOption{
			{ID: "opt-append-scan", Title: "Linear refund slice scan", Summary: "Append refund entries to a slice on Charge and scan on each refund call."},
			{ID: "opt-receipt-map", Title: "Per-key refund receipt map with mutex", Summary: "Track refund receipts keyed by idempotency key with payload mismatch detection and mutex protection."},
		},
	}, "", nil)
	if err != nil || optResp.Verdict != types.VerdictPass {
		t.Fatalf("Step 5 option_selection failed: resp=%+v err=%v", optResp, err)
	}
	var optEval *types.OptionEvaluation
	if optResp.Report != nil && optResp.Report.OptionEvaluation != nil {
		optEval = optResp.Report.OptionEvaluation
	} else if optResp.CompactSummary != nil && optResp.CompactSummary.OptionEvaluation != nil {
		optEval = optResp.CompactSummary.OptionEvaluation
	}
	if optEval == nil {
		t.Fatalf("Step 5 option_selection missing OptionEvaluation: resp=%+v", optResp)
	}
	reviewerPick := optEval.RecommendedOption
	if reviewerPick != "opt-receipt-map" || optionSelectCalls.Load() == 0 {
		t.Fatalf("Step 5 expected reviewer pick opt-receipt-map, got %q (calls=%d)", reviewerPick, optionSelectCalls.Load())
	}
	t.Logf("Step 5 [HOST_CODING_AGENT + CROSSVERIFY] Blind option comparison aligned: host=%s reviewer=%s audit=%s",
		hostPrivatePick, reviewerPick, optResp.AuditID)

	// =========================================================================
	// STEP 6: Select a solution and record decision [HOST_CODING_AGENT -> CROSSVERIFY]
	// =========================================================================
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              optResp.AuditID,
		Outcome:              types.DecisionAccept,
		Rationale:            "Adopt opt-receipt-map (per-key idempotency receipt map + mutex) in pkg/ledger/ledger.go for O(1) retry replay and mismatch detection.",
		RejectedAlternatives: []string{"opt-append-scan: O(n) linear scan and weaker conflict semantics"},
		Author:               "host_coding_agent",
	})
	if err != nil || decResp.Decision == nil || decResp.Decision.RecordDigest == "" {
		t.Fatalf("Step 6 Decide(record) failed: resp=%+v err=%v", decResp, err)
	}
	t.Logf("Step 6 [HOST_CODING_AGENT -> CROSSVERIFY] Selected opt-receipt-map and persisted digest-bound DecisionRecord %s", decResp.Decision.ID)

	// =========================================================================
	// STEP 7: Generate and stage code edits [HOST_CODING_AGENT generates; CROSSVERIFY stages]
	// Deliberate bug in first draft: allows over-refunding when amount > remaining and skips key conflict check!
	// =========================================================================
	taskCreateResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          optResp.AuditID,
		DecisionID:       decResp.Decision.ID,
		Title:            "Implement partial refunds with idempotency receipts",
		Description:      "Replace Refund stub in pkg/ledger/ledger.go and add unit tests covering partial refunds, over-refund rejection, and idempotency key conflicts.",
		AffectedFiles:    []string{"pkg/ledger/ledger.go", "pkg/ledger/ledger_test.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || taskCreateResp.Task == nil {
		t.Fatalf("Step 7 Tasks(create) failed: resp=%+v err=%v", taskCreateResp, err)
	}
	implTask := taskCreateResp.Task

	// Host Coding Agent generates draft 1 (with realistic over-refund bug) + real unit test suite.
	hostDraft1Ledger := `package ledger

import (
	"errors"
	"sync"

	"example.com/orderledger/pkg/money"
)

var (
	ErrChargeNotFound      = errors.New("charge not found")
	ErrOverRefund          = errors.New("refund exceeds remaining charge balance")
	ErrIdempotencyConflict = errors.New("idempotency key reused with conflicting refund payload")
)

type Charge struct {
	ID            string
	Amount        money.Cents
	RefundedTotal money.Cents
}

type refundReceipt struct {
	chargeID       string
	amount         money.Cents
	remainingAfter money.Cents
}

type Store struct {
	mu           sync.Mutex
	charges      map[string]*Charge
	refundsByKey map[string]refundReceipt
}

func NewStore() *Store {
	return &Store{
		charges:      map[string]*Charge{},
		refundsByKey: map[string]refundReceipt{},
	}
}

func (s *Store) RecordCharge(id string, amount money.Cents) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if id == "" || amount <= 0 {
		return money.ErrInvalidAmount
	}
	s.charges[id] = &Charge{ID: id, Amount: amount}
	return nil
}

func (s *Store) Remaining(id string) (money.Cents, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, ok := s.charges[id]
	if !ok {
		return 0, ErrChargeNotFound
	}
	return c.Amount - c.RefundedTotal, nil
}

func (s *Store) Refund(chargeID, idempotencyKey string, amount money.Cents) (money.Cents, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if amount <= 0 || idempotencyKey == "" {
		return 0, money.ErrInvalidAmount
	}
	c, ok := s.charges[chargeID]
	if !ok {
		return 0, ErrChargeNotFound
	}
	// BUG in draft 1: forgets idempotency lookup and over-refund guard!
	c.RefundedTotal += amount
	return c.Amount - c.RefundedTotal, nil
}
`
	hostRefundTests := `package ledger

import (
	"errors"
	"testing"

	"example.com/orderledger/pkg/money"
)

func TestRecordChargeAndRemaining(t *testing.T) {
	s := NewStore()
	if err := s.RecordCharge("chg_1", money.Cents(1000)); err != nil {
		t.Fatalf("RecordCharge: %v", err)
	}
	rem, err := s.Remaining("chg_1")
	if err != nil || rem != 1000 {
		t.Fatalf("Remaining = (%d, %v), want (1000, nil)", rem, err)
	}
}

func TestPartialRefundIdempotencyAndOverRefundGuard(t *testing.T) {
	s := NewStore()
	if err := s.RecordCharge("chg_1", money.Cents(1000)); err != nil {
		t.Fatalf("RecordCharge: %v", err)
	}
	rem1, err := s.Refund("chg_1", "key-1", money.Cents(400))
	if err != nil || rem1 != 600 {
		t.Fatalf("first partial refund = (%d, %v), want (600, nil)", rem1, err)
	}
	// Replay same idempotency key -> exact-once result without double deducting.
	remReplay, err := s.Refund("chg_1", "key-1", money.Cents(400))
	if err != nil || remReplay != 600 {
		t.Fatalf("idempotent replay = (%d, %v), want (600, nil)", remReplay, err)
	}
	// Reuse same idempotency key with different amount -> conflict error.
	if _, err := s.Refund("chg_1", "key-1", money.Cents(300)); !errors.Is(err, ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", err)
	}
	// Exceed remaining 600 -> ErrOverRefund without mutating remaining balance.
	if _, err := s.Refund("chg_1", "key-2", money.Cents(700)); !errors.Is(err, ErrOverRefund) {
		t.Fatalf("expected ErrOverRefund, got %v", err)
	}
	remFinal, err := s.Remaining("chg_1")
	if err != nil || remFinal != 600 {
		t.Fatalf("Remaining after rejected over-refund = (%d, %v), want (600, nil)", remFinal, err)
	}
}
`
	planResp1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          optResp.AuditID,
		TaskID:           implTask.ID,
		ExpectedRevision: implTask.Revision,
		Reason:           "Stage Host Coding Agent draft 1 for partial refunds",
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{
			{Path: "pkg/ledger/ledger.go", Action: "modify", Content: hostDraft1Ledger},
			{Path: "pkg/ledger/ledger_test.go", Action: "modify", Content: hostRefundTests},
		},
	})
	if err != nil || planResp1.ExecutionPlan == nil || planResp1.ConfirmationRequired {
		t.Fatalf("Step 7 Tasks(plan) failed or unexpectedly required confirmation for routine scoped edit: resp=%+v err=%v", planResp1, err)
	}
	t.Logf("Step 7 [HOST_CODING_AGENT -> CROSSVERIFY] Host authored draft 1 edits; CrossVerify planned attempt=%s (confirmation_required=%t)",
		planResp1.ExecutionPlan.AttemptID, planResp1.ConfirmationRequired)

	// =========================================================================
	// STEP 8: Run real `go test ./...` via staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper) -> FAILS on draft 1 [CROSSVERIFY]
	// =========================================================================
	_, failExecErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          optResp.AuditID,
		TaskID:           implTask.ID,
		ExpectedRevision: planResp1.Task.Revision,
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{
			{Path: "pkg/ledger/ledger.go", Action: "modify", Content: hostDraft1Ledger},
			{Path: "pkg/ledger/ledger_test.go", Action: "modify", Content: hostRefundTests},
		},
	})
	if failExecErr == nil {
		t.Fatalf("Step 8 expected real `go test ./...` to fail on draft 1 bug, but execute succeeded")
	}
	// Verify live workspace was NEVER corrupted by the failing draft!
	liveLedgerAfterFail, _ := os.ReadFile(filepath.Join(ws, "pkg", "ledger", "ledger.go"))
	if !strings.Contains(string(liveLedgerAfterFail), `panic("not implemented")`) {
		t.Fatalf("Step 8 failed attempt leaked edits into live workspace!")
	}
	failedTaskSnap, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: optResp.AuditID,
		TaskID:  implTask.ID,
	})
	if err != nil || failedTaskSnap.Task == nil || failedTaskSnap.Task.ActiveExecution == nil ||
		len(failedTaskSnap.Task.ActiveExecution.CommandResults) == 0 ||
		failedTaskSnap.Task.ActiveExecution.CommandResults[0].ExitCode == 0 {
		t.Fatalf("Step 8 expected recorded non-zero `go test` failure output, got %+v err=%v", failedTaskSnap, err)
	}
	failedTestOutput := failedTaskSnap.Task.ActiveExecution.CommandResults[0].Output
	if !strings.Contains(failedTestOutput, "TestPartialRefundIdempotencyAndOverRefundGuard") {
		t.Fatalf("Step 8 expected failing test name in real go test output, got:\n%s", failedTestOutput)
	}
	if !strings.Contains(strings.Join(failedTaskSnap.Task.ActiveExecution.Warnings, "\n"), "unconfined_test_subprocess") {
		t.Fatalf("Step 8 expected unconfined_test_subprocess warning on staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper), got warnings=%v",
			failedTaskSnap.Task.ActiveExecution.Warnings)
	}
	t.Logf("Step 8 [CROSSVERIFY] Real `go test ./...` via staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper) caught draft 1 defect (exit=%d) and kept live workspace clean",
		failedTaskSnap.Task.ActiveExecution.CommandResults[0].ExitCode)

	// =========================================================================
	// STEP 9: Diagnose and repair failures [HOST_CODING_AGENT diagnoses/fixes; CROSSVERIFY tests/promotes]
	// =========================================================================
	hostRepairedLedger := strings.Replace(hostDraft1Ledger,
		`	// BUG in draft 1: forgets idempotency lookup and over-refund guard!
	c.RefundedTotal += amount
	return c.Amount - c.RefundedTotal, nil`,
		`	if prev, exists := s.refundsByKey[idempotencyKey]; exists {
		if prev.chargeID != chargeID || prev.amount != amount {
			return 0, ErrIdempotencyConflict
		}
		return prev.remainingAfter, nil
	}
	if c.RefundedTotal+amount > c.Amount {
		return 0, ErrOverRefund
	}
	c.RefundedTotal += amount
	remaining := c.Amount - c.RefundedTotal
	s.refundsByKey[idempotencyKey] = refundReceipt{
		chargeID:       chargeID,
		amount:         amount,
		remainingAfter: remaining,
	}
	return remaining, nil`,
		1,
	)

	execPassResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          optResp.AuditID,
		TaskID:           implTask.ID,
		ExpectedRevision: failedTaskSnap.Task.Revision,
		VerifyCommandIDs: []string{"go_test"},
		Edits: []types.FileEditOp{
			{Path: "pkg/ledger/ledger.go", Action: "modify", Content: hostRepairedLedger},
			{Path: "pkg/ledger/ledger_test.go", Action: "modify", Content: hostRefundTests},
		},
	})
	if err != nil {
		t.Fatalf("Step 9 repaired Tasks(execute) failed: %v", err)
	}
	// INV-4: Promotion MUST transition strictly to IMPLEMENTED, NEVER directly to VERIFIED!
	if execPassResp.Task == nil || execPassResp.Task.Status != types.TaskImplemented {
		t.Fatalf("Step 9 expected promoted task status=IMPLEMENTED (INV-4), got %+v", execPassResp.Task)
	}
	if execPassResp.ActiveExecution == nil || len(execPassResp.ActiveExecution.CommandResults) == 0 ||
		execPassResp.ActiveExecution.CommandResults[0].ExitCode != 0 {
		t.Fatalf("Step 9 expected exit_code=0 from real `go test ./...` via staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper), got %+v", execPassResp.ActiveExecution)
	}
	if !strings.Contains(strings.Join(execPassResp.Warnings, "\n"), "unconfined_test_subprocess") ||
		!strings.Contains(strings.Join(execPassResp.ActiveExecution.Warnings, "\n"), "unconfined_test_subprocess") {
		t.Fatalf("Step 9 expected unconfined_test_subprocess warning in response and ActiveExecution warnings, got resp=%v exec=%v",
			execPassResp.Warnings, execPassResp.ActiveExecution.Warnings)
	}
	t.Logf("Step 9 [HOST_CODING_AGENT -> CROSSVERIFY] Host repaired Refund; CrossVerify passed real `go test ./...` via staged execution (AllowUnconfinedTestSubprocesses=true; no OS sandbox wrapper) and promoted atomically to %s (INV-4 preserved)",
		execPassResp.Task.Status)

	// =========================================================================
	// STEP 10: Independently verify results [CROSSVERIFY]
	// Uses distinct cross-family reviewer model `claude-rev` (anthropic) != `openai-rev` (openai)
	// =========================================================================
	verifyTaskID.Store(implTask.ID)
	reReviewResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independently verify task " + implTask.ID + " partial refund implementation and real tests in pkg/ledger",
		PlanText:      "Task " + implTask.ID + ": Implement partial refunds with idempotency receipts, conflict guard, and over-refund protection in pkg/ledger/ledger.go and pkg/ledger/ledger_test.go.",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		TaskType:      types.TaskFeatureImplementation,
		Models:        []string{"claude-rev"},
		CallerFamily:  "google",
		WaitSeconds:   &waitSec,
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test -count=1 ./...", ExitCode: 0, Output: execPassResp.ActiveExecution.CommandResults[0].Output},
		},
	}, "", nil)
	if err != nil || reReviewResp.Verdict != types.VerdictPass || !sawRefundPatchCode.Load() || codeDeliveryCalls.Load() == 0 {
		t.Fatalf("Step 10 independent code_delivery audit failed: resp=%+v sawRefundCode=%t calls=%d err=%v",
			reReviewResp, sawRefundPatchCode.Load(), codeDeliveryCalls.Load(), err)
	}

	verifyTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          optResp.AuditID,
		TaskID:           implTask.ID,
		ExpectedRevision: execPassResp.Task.Revision,
		ReReviewAuditID:  reReviewResp.AuditID,
		ReReviewRound:    1,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || verifyTaskResp.Task == nil || verifyTaskResp.Task.Status != types.TaskVerified {
		t.Fatalf("Step 10 server-owned Tasks(verify) failed: resp=%+v err=%v", verifyTaskResp, err)
	}
	t.Logf("Step 10 [CROSSVERIFY] Independent audit %s (claude-rev) PASSED; server-owned verification closed task %s -> %s",
		reReviewResp.AuditID, verifyTaskResp.Task.ID, verifyTaskResp.Task.Status)

	// =========================================================================
	// STEP 11: Update project knowledge across sessions [CROSSVERIFY]
	// =========================================================================
	resyncResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "sync",
		WorkspacePath: ws,
	}, "google", nil)
	if err != nil || resyncResp.GraphSummary == nil {
		t.Fatalf("Step 11 Project(sync) failed: resp=%+v err=%v", resyncResp, err)
	}
	// Verify cross-session DecisionRecord was indexed into the Knowledge Graph (INV-10).
	decQuery, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "query",
		WorkspacePath: ws,
		QueryKind:     "decisions_for_scope",
		Target:        "pkg/ledger/ledger.go",
	}, "google", nil)
	if err != nil || decQuery.QueryResult == nil || len(decQuery.QueryResult.Nodes) == 0 {
		t.Fatalf("Step 11 expected indexed DecisionRecord for pkg/ledger/ledger.go in Knowledge Graph, got resp=%+v err=%v", decQuery, err)
	}
	wantDecisionNodeID := "decision:" + optResp.AuditID + ":" + decResp.Decision.ID
	foundDecisionNode := false
	for _, n := range decQuery.QueryResult.Nodes {
		if n.Kind == types.NodeDecision && n.ID == wantDecisionNodeID && n.Metadata["decision_id"] == decResp.Decision.ID {
			foundDecisionNode = true
			break
		}
	}
	if !foundDecisionNode {
		t.Fatalf("Step 11 expected DecisionRecord node %s (decision_id=%s) in QueryResult.Nodes, got %+v",
			wantDecisionNodeID, decResp.Decision.ID, decQuery.QueryResult.Nodes)
	}
	foundDecisionRef := false
	for _, ref := range decQuery.QueryResult.CrossSessionRefs {
		if ref.Kind == "decision" && ref.CanonicalID == decResp.Decision.ID && ref.SourceAuditID == optResp.AuditID {
			foundDecisionRef = true
			break
		}
	}
	if !foundDecisionRef {
		t.Fatalf("Step 11 expected DecisionRecord %s (audit=%s) in QueryResult.CrossSessionRefs, got %+v",
			decResp.Decision.ID, optResp.AuditID, decQuery.QueryResult.CrossSessionRefs)
	}
	t.Logf("Step 11 [CROSSVERIFY] Knowledge Graph refreshed (files=%d nodes=%d) with exact DecisionRecord %s (nodes=%d refs=%d)",
		resyncResp.GraphSummary.FileCount, resyncResp.GraphSummary.NodeCount, decResp.Decision.ID,
		len(decQuery.QueryResult.Nodes), len(decQuery.QueryResult.CrossSessionRefs))

	// =========================================================================
	// STEP 12: Record remaining improvement opportunities [HOST_CODING_AGENT -> CROSSVERIFY]
	// =========================================================================
	deferDec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:    "record",
		AuditID:   reReviewResp.AuditID,
		Outcome:   types.DecisionDefer,
		Rationale: "Defer optional CSV finance audit trail export (docs/requirements.md) to a dedicated follow-up task after core partial refund verification.",
		Author:    "host_coding_agent",
	})
	if err != nil || deferDec.Decision == nil {
		t.Fatalf("Step 12 Decide(DEFER) failed: resp=%+v err=%v", deferDec, err)
	}
	followUpTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          reReviewResp.AuditID,
		DecisionID:       deferDec.Decision.ID,
		Title:            "Follow-up: Add CSV finance audit trail export",
		Description:      "Implement optional CSV export of settled charges and refunds discovered in Step 3/4.",
		AffectedFiles:    []string{"docs/requirements.md", "pkg/ledger/ledger.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || followUpTask.Task == nil || followUpTask.Task.Status != types.TaskOpen {
		t.Fatalf("Step 12 follow-up Tasks(create) failed: resp=%+v err=%v", followUpTask, err)
	}
	// Sync KG again and verify the deferred follow-up task is queryable across sessions!
	if _, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{Action: "sync", WorkspacePath: ws}, "google", nil); err != nil {
		t.Fatalf("Step 12 Project(sync) after follow-up task: %v", err)
	}
	openTasksQuery, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        "query",
		WorkspacePath: ws,
		QueryKind:     "open_tasks_for_scope",
		Target:        "pkg/ledger/ledger.go",
	}, "google", nil)
	if err != nil || openTasksQuery.QueryResult == nil || len(openTasksQuery.QueryResult.CrossSessionRefs) == 0 {
		t.Fatalf("Step 12 expected deferred open follow-up task indexed in Knowledge Graph, got resp=%+v err=%v", openTasksQuery, err)
	}
	foundFollowUpRef := false
	for _, ref := range openTasksQuery.QueryResult.CrossSessionRefs {
		if ref.CanonicalID == followUpTask.Task.ID {
			foundFollowUpRef = true
			break
		}
	}
	if !foundFollowUpRef {
		t.Fatalf("Step 12 expected follow-up task %s in CrossSessionRefs, got %+v", followUpTask.Task.ID, openTasksQuery.QueryResult.CrossSessionRefs)
	}
	t.Logf("Step 12 [HOST_CODING_AGENT -> CROSSVERIFY] Deferred improvement recorded (decision=%s, follow-up task=%s) and queryable in Knowledge Graph (open_tasks=%d)",
		deferDec.Decision.ID, followUpTask.Task.ID, len(openTasksQuery.QueryResult.CrossSessionRefs))

	// Sanity check all cross-family provider interactions occurred cleanly.
	if baselineCalls.Load() < 1 || intelModelCalls.Load() < 1 || optionSelectCalls.Load() < 1 || codeDeliveryCalls.Load() < 1 {
		t.Fatalf("expected all cross-family stages exercised: baseline=%d intel=%d option=%d code=%d",
			baselineCalls.Load(), intelModelCalls.Load(), optionSelectCalls.Load(), codeDeliveryCalls.Load())
	}
}
