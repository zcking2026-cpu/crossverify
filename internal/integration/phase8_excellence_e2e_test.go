package integration

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/cli"
	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/eval"
	"crossverify/internal/intel"
	"crossverify/internal/mcp"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func p8WriteFile(t *testing.T, root, rel, content string) string {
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

func p8IsolateEnv(t *testing.T) {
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

func p8NewService(t *testing.T, cfg *config.Config, sessionsDir string) (*orchestrator.Service, *session.Store) {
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

func p8BoolPtr(v bool) *bool { return &v }
func p8IntPtr(v int) *int    { return &v }

func p8HashWorkspaceFiles(t *testing.T, root string) map[string]string {
	t.Helper()
	hashes := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		hashes[filepath.ToSlash(rel)] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatalf("walk workspace %s: %v", root, err)
	}
	return hashes
}

func p8ListFilesWithSuffix(t *testing.T, root, suffix string) []string {
	t.Helper()
	var found []string
	if _, err := os.Stat(root); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), strings.ToLower(suffix)) {
			rel, rerr := filepath.Rel(root, p)
			if rerr == nil {
				found = append(found, filepath.ToSlash(rel))
			} else {
				found = append(found, p)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s for suffix %q: %v", root, suffix, err)
	}
	return found
}

// =============================================================================
// Scenario 1: Business Workflow Epistemic Rigor, False-Positive Immunity,
//             Scan Coverage Transparency & Zero Denied-Path Leakage
// =============================================================================

func TestPhase8E2E_BusinessWorkflowEpistemicRigorAndCoverage(t *testing.T) {
	p8IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "phase8_wf_epistemic")
	p8WriteFile(t, ws, "go.mod", "module example.com/p8wf\n\ngo 1.24\n")

	// Tested module with:
	// 1. OrderStatus enum missing CANCELLED recovery state transition (PENDING -> PAID -> SHIPPED).
	// 2. Idiomatic error-path cleanup: `if err != nil { _ = f.Close(); return err }`.
	// 3. Infallible crypto/sha256 hash.Hash writer: `_, _ = h.Write(...)`.
	p8WriteFile(t, ws, "orders/order.go", `package orders

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
)

type OrderStatus string

const (
	OrderPending   OrderStatus = "PENDING"
	OrderPaid      OrderStatus = "PAID"
	OrderShipped   OrderStatus = "SHIPPED"
	OrderCancelled OrderStatus = "CANCELLED"
)

type Order struct {
	ID     string
	Status OrderStatus
	Digest string
}

func AdvanceOrder(o *Order, receiptPath string, payload []byte) error {
	if o.Status == "" {
		o.Status = OrderPending
	}
	if o.Status == OrderPending {
		o.Status = OrderPaid
	}
	if o.Status == OrderPaid {
		o.Status = OrderShipped
	}

	h := sha256.New()
	_, _ = h.Write(payload)
	o.Digest = hex.EncodeToString(h.Sum(nil))

	f, err := os.Create(receiptPath)
	if err != nil {
		return err
	}
	if _, err := f.Write(payload); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
`)
	p8WriteFile(t, ws, "orders/order_test.go", `package orders

import "testing"

func TestAdvanceOrderSmoke(t *testing.T) {
	o := &Order{ID: "ord-1"}
	if err := AdvanceOrder(o, t.TempDir()+"/receipt.bin", []byte("ok")); err != nil {
		t.Fatalf("AdvanceOrder: %v", err)
	}
	if o.Status != OrderShipped {
		t.Fatalf("status=%s, want %s", o.Status, OrderShipped)
	}
}
`)

	// Untested module: produces `gap:untested_module` in BuildUnderstanding.
	p8WriteFile(t, ws, "billing/invoice.go", `package billing

type Invoice struct {
	ID     string
	Amount int
}

func FormatTotal(inv Invoice) int {
	return inv.Amount
}
`)

	// Phase 1A: Complete clean Go workspace (before adding denied dir + .rs file) so
	// missing_state_transition actually fires (does not abstain) and proves the unconditional
	// absence epistemic ceiling (!= CONFIRMED) alongside gap:untested_module and FP immunity.
	sbClean, err := sandbox.New(ws, nil, []string{"secrets/**"})
	if err != nil {
		t.Fatalf("sandbox.New clean: %v", err)
	}
	gClean, err := intel.SyncGraph(ctx, sbClean, nil, intel.SyncOptions{
		WorkspaceHash: "p8-wf-clean",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph clean: %v", err)
	}
	undClean, err := intel.BuildUnderstanding(sbClean, gClean, nil, nil, transport.DefaultProjectMaxFiles)
	if err != nil {
		t.Fatalf("BuildUnderstanding clean: %v", err)
	}
	wfClean := intel.AnalyzeBusinessWorkflows(sbClean, gClean, nil)
	if wfClean == nil {
		t.Fatalf("AnalyzeBusinessWorkflows clean returned nil")
	}

	sawMissingTrans := false
	for _, gap := range wfClean.Gaps {
		if gap.Kind == types.WorkflowGapMissingStateTransition {
			sawMissingTrans = true
			if gap.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("F-001 violation: missing_state_transition must NEVER be CONFIRMED, got %+v", gap)
			}
		}
		if gap.Kind == types.WorkflowGapIncompleteFailureHandling {
			t.Fatalf("FP violation: idiomatic error-path Close() and infallible sha256.New() must NOT fire incomplete_failure_handling, got %+v", gap)
		}
	}
	if !sawMissingTrans {
		t.Fatalf("expected missing_state_transition gap on clean workspace with missing CANCELLED transition, got gaps=%+v abstained=%v", wfClean.Gaps, wfClean.AbstainedDetectors)
	}

	sawUntestedGap := false
	for _, kg := range undClean.KnownGaps {
		if strings.HasPrefix(kg.ID, "gap:untested_module:") {
			sawUntestedGap = true
			if kg.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("F-001 violation: gap:untested_module must NEVER be CONFIRMED, got %+v", kg)
			}
		}
	}
	if !sawUntestedGap {
		t.Fatalf("expected gap:untested_module for untested billing module, got KnownGaps=%+v", undClean.KnownGaps)
	}

	// Phase 1B: Add denied directory `secrets/token.key` and unsupported `.rs` file.
	const deniedSecret = "ghp_Phase8E2EDeniedSubtreeSecret9876543210"
	p8WriteFile(t, ws, "secrets/token.key", "API_TOKEN="+deniedSecret+"\n")
	p8WriteFile(t, ws, "native/worker.rs", "pub fn checksum(input: &[u8]) -> usize { input.len() }\n")

	sbDenied, err := sandbox.New(ws, nil, []string{"secrets/**"})
	if err != nil {
		t.Fatalf("sandbox.New denied: %v", err)
	}
	gDenied, err := intel.SyncGraph(ctx, sbDenied, nil, intel.SyncOptions{
		WorkspaceHash: "p8-wf-denied",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph denied: %v", err)
	}
	undDenied, err := intel.BuildUnderstanding(sbDenied, gDenied, nil, nil, transport.DefaultProjectMaxFiles)
	if err != nil {
		t.Fatalf("BuildUnderstanding denied: %v", err)
	}
	wfDenied := intel.AnalyzeBusinessWorkflows(sbDenied, gDenied, nil)
	if wfDenied == nil || wfDenied.ScanCoverage == nil {
		t.Fatalf("AnalyzeBusinessWorkflows denied returned nil map or scan coverage: %+v", wfDenied)
	}

	cov := wfDenied.ScanCoverage
	if !cov.DeniedSubtreePruned {
		t.Fatalf("expected ScanCoverage.DeniedSubtreePruned=true, got %+v", cov)
	}
	if cov.SkippedByDenyCount < 1 {
		t.Fatalf("expected ScanCoverage.SkippedByDenyCount >= 1, got %d (%+v)", cov.SkippedByDenyCount, cov)
	}
	if cov.UnsupportedLanguageFileCount < 1 {
		t.Fatalf("expected ScanCoverage.UnsupportedLanguageFileCount >= 1, got %d (%+v)", cov.UnsupportedLanguageFileCount, cov)
	}
	if !wfDenied.CoverageIncomplete {
		t.Fatalf("expected BusinessWorkflowMap.CoverageIncomplete=true when denied subtree and .rs file exist")
	}

	// Verify absence gaps and untested_module gaps are STILL never CONFIRMED and no FPs fire.
	for _, gap := range wfDenied.Gaps {
		if gap.Kind == types.WorkflowGapMissingStateTransition && gap.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("F-001 violation on denied workspace: missing_state_transition must NEVER be CONFIRMED: %+v", gap)
		}
		if gap.Kind == types.WorkflowGapIncompleteFailureHandling {
			t.Fatalf("FP violation on denied workspace: idiomatic error-path Close() and sha256.New() fired incomplete_failure_handling: %+v", gap)
		}
	}
	for _, kg := range undDenied.KnownGaps {
		if strings.HasPrefix(kg.ID, "gap:untested_module:") && kg.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("F-001 violation on denied workspace: gap:untested_module must NEVER be CONFIRMED: %+v", kg)
		}
	}

	// Verify ZERO denied path strings or secret payloads leak anywhere in serialized outputs.
	undRaw, err := json.Marshal(undDenied)
	if err != nil {
		t.Fatalf("marshal undDenied: %v", err)
	}
	wfRaw, err := json.Marshal(wfDenied)
	if err != nil {
		t.Fatalf("marshal wfDenied: %v", err)
	}
	combinedOut := strings.ToLower(string(undRaw) + "\n" + string(wfRaw))
	for _, forbidden := range []string{"secrets/token.key", "token.key", "secrets/", strings.ToLower(deniedSecret)} {
		if strings.Contains(combinedOut, forbidden) {
			t.Fatalf("denied path/secret %q leaked into output:\nunderstanding=%s\nworkflows=%s", forbidden, string(undRaw), string(wfRaw))
		}
	}
}

// =============================================================================
// Scenario 2: Proactive 4-Bucket / 9-Field Recommendations, $0 Default Improve,
//             Opt-In Deep Mode Cross-Family Pipeline & Hard Opt-Out Controls
// =============================================================================

func TestPhase8E2E_ProactiveFourBucketsNineFieldsAndDeepImprove(t *testing.T) {
	p8IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "phase8_deep_improve")
	p8WriteFile(t, ws, "go.mod", "module example.com/p8deep\n\ngo 1.24\n")
	p8WriteFile(t, ws, "orders/order.go", `package orders

import "errors"

type Order struct {
	ID     string
	Amount int
	Status string
}

func ProcessOrder(o *Order) error {
	if o == nil || o.Amount <= 0 {
		return errors.New("invalid order")
	}
	o.Status = "processed"
	return nil
}

func CancelOrder(o *Order) error {
	panic("not implemented")
}
`)
	p8WriteFile(t, ws, "orders/order_test.go", `package orders

import "testing"

func TestProcessOrder(t *testing.T) {
	o := &Order{ID: "o1", Amount: 100}
	if err := ProcessOrder(o); err != nil {
		t.Fatalf("ProcessOrder: %v", err)
	}
}
`)
	p8WriteFile(t, ws, "payments/charge.go", `package payments

import "errors"

type ChargeRequest struct {
	OrderID string
	Cents   int
}

func ExecuteCharge(req ChargeRequest) error {
	if req.Cents <= 0 {
		return errors.New("amount must be positive")
	}
	return nil
}
`)
	p8WriteFile(t, ws, "unrelated/notes.go", `package unrelated

func StaticBanner() string {
	return "isolated-helper"
}
`)

	var providerCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		providerCalls.Add(1)
		bodyBytes, _ := io.ReadAll(r.Body)
		bodyStr := string(bodyBytes)

		var content string
		switch {
		case strings.Contains(bodyStr, "Role: primary"):
			// Includes 1 valid mandatory proposal claiming CONFIRMED (must be capped to INFERRED),
			// 1 out-of-bounds line anchor proposal (must be rejected),
			// and 1 unrelated-file claim-locality violation (must be rejected).
			content = `{
  "proposals": [
    {
      "id": "prop_primary_valid",
      "title": "Enforce explicit order state transition validation before marking processed",
      "perspective": "reliability",
      "recommendation_bucket": "mandatory_correction",
      "epistemic_tier": "CONFIRMED",
      "what_is_missing": "ProcessOrder directly assigns Status to processed without guarding against already-cancelled or already-processed orders.",
      "why_it_matters": "Unchecked state transitions allow duplicate processing and violate order lifecycle invariants.",
      "problem": "ProcessOrder mutates o.Status unconditionally in orders/order.go without validating prior state.",
      "impact_scope": "Module orders (orders/order.go) and all callers invoking ProcessOrder.",
      "why_worth_handling": "Prevents duplicate billing and inconsistent order statuses during retries.",
      "affected_workflow": "Order processing lifecycle in orders/order.go",
      "evidence_refs": ["orders/order.go:11-17"],
      "consequence_if_unresolved": "Retried order requests can overwrite terminal states silently.",
      "recommended_solution": "Validate o.Status is empty or pending before transitioning to processed and return a typed sentinel error otherwise.",
      "alternatives": [
        "Guard transitions explicitly inside ProcessOrder with a switch on o.Status",
        "Extract a centralized OrderStateMachine transition table for all status changes"
      ],
      "estimated_cost": "Low (<0.5 day to add state transition checks and table-driven unit tests)",
      "expected_benefit": "Guarantees monotonic order state transitions across retries.",
      "potential_side_effects": [
        "Callers relying on re-processing already-processed orders will receive an error until updated"
      ],
      "verification_method": "Run go test -race ./orders/... with tests covering repeated and invalid transitions",
      "user_value": 5,
      "engineering_impact": 5,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.90
    },
    {
      "id": "prop_primary_bad_line",
      "title": "Reject out-of-bounds line citation in pre-merge validation",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Out-of-bounds line citation test.",
      "why_it_matters": "Should be rejected because line 9999 does not exist.",
      "problem": "Fabricated line anchor test.",
      "impact_scope": "orders/order.go",
      "why_worth_handling": "Should never survive pre-merge validation.",
      "evidence_refs": ["orders/order.go:9999"],
      "recommended_solution": "Should be dropped before merge.",
      "alternatives": ["Drop invalid line anchors deterministically before merge"],
      "estimated_cost": "Low (<1 hour)",
      "potential_side_effects": ["None because this invalid proposal is dropped"],
      "verification_method": "Verify pre-merge validator rejects out-of-bounds line citations",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.80
    },
    {
      "id": "prop_primary_nonlocal",
      "title": "Claim about orders citing completely unrelated package",
      "perspective": "architecture",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Cross-module unrelated citation test.",
      "why_it_matters": "Should be rejected by claim-locality validator.",
      "problem": "Claims impact on orders/order.go while only citing unrelated/notes.go.",
      "impact_scope": "orders/order.go processing flow",
      "why_worth_handling": "Must be rejected due to non-local citation.",
      "evidence_refs": ["unrelated/notes.go:1-5"],
      "recommended_solution": "Cite the actual orders/order.go file instead of unrelated/notes.go.",
      "alternatives": ["Re-anchor citation to orders/order.go directly"],
      "estimated_cost": "Low (<1 hour)",
      "potential_side_effects": ["None because this non-local proposal is rejected"],
      "verification_method": "Verify claim-locality validator rejects unrelated package citations",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.75
    }
  ]
}`
		case strings.Contains(bodyStr, "Role: peer"):
			// Peer produces valuable_improvement, product_opportunity, speculative_idea,
			// plus a proposal whose adjudication will deliberately use an unrelated citation.
			content = `{
  "proposals": [
    {
      "id": "prop_peer_valuable",
      "title": "Add structured validation error types for order rejections",
      "perspective": "code_quality",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "STRONGLY_SUPPORTED",
      "what_is_missing": "ProcessOrder returns an untyped errors.New value making programmatic caller classification brittle.",
      "why_it_matters": "Typed sentinel errors allow API layers to map validation errors to 400 responses reliably.",
      "problem": "Untyped error string in orders/order.go hinders structured HTTP error mapping.",
      "impact_scope": "Module orders (orders/order.go) and downstream API handlers.",
      "why_worth_handling": "Enables errors.Is classification without fragile string matching.",
      "affected_workflow": "Order input validation in orders/order.go",
      "evidence_refs": ["orders/order.go:11-17"],
      "consequence_if_unresolved": "Callers cannot reliably distinguish invalid input from internal faults.",
      "recommended_solution": "Export ErrInvalidOrder sentinel error and wrap validation failures with fmt.Errorf.",
      "alternatives": [
        "Introduce exported sentinel errors in orders package",
        "Return a structured ValidationError struct carrying field details"
      ],
      "estimated_cost": "Low (<0.5 day to define sentinel errors and update tests)",
      "expected_benefit": "Clean programmatic error handling across service boundaries.",
      "potential_side_effects": [
        "Callers checking exact error message strings may need minor test adjustments"
      ],
      "verification_method": "Run go test -race ./orders/... asserting errors.Is(err, ErrInvalidOrder)",
      "user_value": 3,
      "engineering_impact": 4,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.85
    },
    {
      "id": "prop_peer_product",
      "title": "Support idempotency keys on ExecuteCharge requests",
      "perspective": "product_opportunities",
      "recommendation_bucket": "product_opportunity",
      "epistemic_tier": "STRONGLY_SUPPORTED",
      "what_is_missing": "ChargeRequest lacks an IdempotencyKey field for client-safe retry deduplication.",
      "why_it_matters": "Checkout clients need safe automatic retries across mobile network drops without double-charging.",
      "problem": "payments/charge.go accepts ChargeRequest without an idempotency token.",
      "impact_scope": "Module payments (payments/charge.go) and external checkout integrations.",
      "why_worth_handling": "Directly improves merchant and end-user trust during payment retries.",
      "affected_workflow": "Payment capture workflow in payments/charge.go",
      "evidence_refs": ["payments/charge.go:5-15"],
      "consequence_if_unresolved": "Clients risk duplicate charges when retrying timed-out requests.",
      "recommended_solution": "Add an optional IdempotencyKey field to ChargeRequest and deduplicate repeated submissions.",
      "alternatives": [
        "Accept IdempotencyKey on ChargeRequest backed by an in-memory or DB ledger",
        "Derive deterministic keys from OrderID and attempt counter at the gateway boundary"
      ],
      "estimated_cost": "Medium (1-2 days including storage backing and retry tests)",
      "expected_benefit": "Safe payment retries with zero duplicate billing.",
      "potential_side_effects": [
        "Requires key expiration policy and replay storage management"
      ],
      "verification_method": "Run unit tests in payments verifying repeated ChargeRequest with identical key charges once",
      "user_value": 5,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.82
    },
    {
      "id": "prop_peer_speculative",
      "title": "Explore multi-currency settlement ledger abstraction",
      "perspective": "extensibility",
      "recommendation_bucket": "speculative_idea",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "ChargeRequest models integer cents without currency ISO codes.",
      "why_it_matters": "International expansion will eventually require currency-aware monetary types.",
      "problem": "payments/charge.go assumes a single implicit currency.",
      "impact_scope": "Module payments (payments/charge.go) for future multi-currency expansion.",
      "why_worth_handling": "Early awareness helps avoid baking single-currency assumptions into public DTOs.",
      "affected_workflow": "Future international payment flows in payments/charge.go",
      "evidence_refs": ["payments/charge.go:5-8"],
      "consequence_if_unresolved": "Future multi-currency rollout may require a v2 ChargeRequest schema.",
      "recommended_solution": "Evaluate introducing an ISO-4217 currency code field when international requirements materialize.",
      "alternatives": [
        "Keep USD-only for v1 and add CurrencyCode in v2",
        "Adopt a Money{Amount, Currency} value object early"
      ],
      "estimated_cost": "Medium (1-3 days across API and ledger schemas)",
      "expected_benefit": "Reduces future international migration friction.",
      "potential_side_effects": [
        "Premature abstraction adds complexity before multi-currency demand is confirmed"
      ],
      "verification_method": "Validate currency normalization tests once multi-currency spec is approved",
      "user_value": 2,
      "engineering_impact": 3,
      "implementation_cost": 3,
      "technical_risk": 2,
      "confidence": 0.55
    },
    {
      "id": "prop_peer_bad_adj_cite",
      "title": "Validate non-empty OrderID in ExecuteCharge",
      "perspective": "reliability",
      "recommendation_bucket": "valuable_improvement",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "ExecuteCharge checks Cents > 0 but does not reject empty OrderID.",
      "why_it_matters": "Orphan charges without OrderID complicate reconciliation.",
      "problem": "payments/charge.go omits empty-string validation on req.OrderID.",
      "impact_scope": "Module payments (payments/charge.go).",
      "why_worth_handling": "Prevents orphaned charge records with minimal code.",
      "affected_workflow": "Payment validation in payments/charge.go",
      "evidence_refs": ["payments/charge.go:10-15"],
      "consequence_if_unresolved": "Charges cannot be linked back to orders during reconciliation.",
      "recommended_solution": "Reject requests with empty trimmed OrderID inside ExecuteCharge.",
      "alternatives": [
        "Validate strings.TrimSpace(req.OrderID) != empty at function entry",
        "Validate ChargeRequest via a dedicated Validate() method"
      ],
      "estimated_cost": "Low (<0.5 day)",
      "expected_benefit": "Ensures every charge maps to a valid order.",
      "potential_side_effects": [
        "Synthetic tests omitting OrderID will need explicit fixture IDs"
      ],
      "verification_method": "Add unit test passing empty OrderID to ExecuteCharge and asserting error",
      "user_value": 3,
      "engineering_impact": 3,
      "implementation_cost": 1,
      "technical_risk": 1,
      "confidence": 0.80
    }
  ]
}`
		case strings.Contains(bodyStr, "# Cross-Model Discussion Round 1"):
			// Includes 1 valid claim-local disagreement and 1 invalid disagreement citing unrelated/notes.go.
			content = `{
  "disagreements": [
    {
      "id": "dis_order_guard",
      "topic": "Inline transition guard vs full state-machine abstraction in orders",
      "target_id": "prop_primary_valid",
      "stance": "REFINE",
      "primary_position": "Guard ProcessOrder transitions with a strict state-machine abstraction immediately.",
      "peer_position": "Start with a minimal inline status guard in ProcessOrder to avoid over-engineering a single-transition package.",
      "evidence_refs": ["orders/order.go:11-17"],
      "resolution": "Adopt a minimal inline guard now and extract a table only when additional lifecycle states are introduced."
    },
    {
      "id": "dis_invalid_unrelated",
      "topic": "Unrelated file citation must be dropped",
      "target_id": "prop_primary_valid",
      "stance": "CHALLENGE",
      "primary_position": "Primary says orders/order.go needs guard.",
      "peer_position": "Peer cites unrelated/notes.go which is not imported by orders.",
      "evidence_refs": ["unrelated/notes.go:1-5"],
      "resolution": "Must be dropped by F-015 claim-locality validation."
    }
  ],
  "refined_proposals": [],
  "no_novelty": false
}`
		case strings.Contains(bodyStr, "# Cross-Model Discussion Round 2"):
			content = `{"disagreements":[],"refined_proposals":[],"no_novelty":true}`
		case strings.Contains(bodyStr, "# Primary Adjudication"):
			// Includes valid adjudications, 1 unknown proposal_id (must be rejected),
			// and 1 unrelated-file citation on prop_peer_bad_adj_cite (must be rejected).
			content = `{
  "adjudications": [
    {
      "proposal_id": "prop_primary_valid",
      "disposition": "accepted",
      "rationale": "Confirmed ProcessOrder assigns Status unconditionally; adopt minimal inline guard per dis_order_guard.",
      "evidence_refs": ["orders/order.go:11-17"],
      "resolved_disagreement_id": "dis_order_guard",
      "recommendation_bucket": "mandatory_correction"
    },
    {
      "proposal_id": "prop_peer_valuable",
      "disposition": "refined",
      "rationale": "Sentinel errors are low-cost and improve caller ergonomics in orders/order.go.",
      "evidence_refs": ["orders/order.go:11-17"],
      "recommendation_bucket": "valuable_improvement"
    },
    {
      "proposal_id": "prop_peer_product",
      "disposition": "accepted",
      "rationale": "Idempotency keys on ChargeRequest address a clear product reliability opportunity.",
      "evidence_refs": ["payments/charge.go:5-15"],
      "recommendation_bucket": "product_opportunity"
    },
    {
      "proposal_id": "prop_peer_speculative",
      "disposition": "deferred",
      "rationale": "Multi-currency abstraction is speculative until international roadmap is confirmed.",
      "evidence_refs": ["payments/charge.go:5-8"],
      "recommendation_bucket": "speculative_idea"
    },
    {
      "proposal_id": "prop_unknown_hallucinated_id",
      "disposition": "accepted",
      "rationale": "Unknown target ID must be rejected deterministically before merge.",
      "evidence_refs": ["orders/order.go:11-17"],
      "recommendation_bucket": "mandatory_correction"
    },
    {
      "proposal_id": "prop_peer_bad_adj_cite",
      "disposition": "accepted",
      "rationale": "Adjudication citing unrelated/notes.go for a payments proposal must be rejected.",
      "evidence_refs": ["unrelated/notes.go:1-5"],
      "recommendation_bucket": "valuable_improvement"
    }
  ]
}`
		default:
			content = `{"opportunities":[],"evolution_risks":[]}`
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 120, "completion_tokens": 90, "total_tokens": 210},
		})
	}))
	defer srv.Close()

	sessDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Defaults.AdaptiveProjectReasoning = p8BoolPtr(true)
	cfg.Defaults.ProjectReasoningBudgetUSD = 0.50
	cfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p8-deep-openai",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	cfg.Providers["mock-google"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p8-deep-google",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "primary-openai",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 2.0, OutputPer1M: 8.0},
		},
		{
			Alias:     "peer-google",
			Family:    "google",
			Engine:    "multi-provider",
			Provider:  "mock-google",
			Model:     "gemini-2.5-pro",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1.5, OutputPer1M: 6.0},
		},
	}

	svc, _ := p8NewService(t, cfg, sessDir)

	// Step 2A: Default `verify_project(action="improve")` stays $0 static read-only and artifact-free
	// (zero `<sessionsDir>/knowledge/` files created) even with defaults.adaptive_project_reasoning=true!
	defaultResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		CallerFamily:  "anthropic",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("default improve failed: %v", err)
	}
	if providerCalls.Load() != 0 {
		t.Fatalf("default improve must be $0 static-only even with adaptive_project_reasoning=true, got %d provider calls", providerCalls.Load())
	}
	if defaultResp.Improvement == nil || defaultResp.Improvement.DeepModeExecuted || !defaultResp.Improvement.ReadOnly || !defaultResp.Improvement.AdvisoryOnly {
		t.Fatalf("unexpected default improve flags: %+v", defaultResp.Improvement)
	}
	if _, statErr := os.Stat(filepath.Join(sessDir, "knowledge")); !errors.Is(statErr, os.ErrNotExist) {
		entries, _ := os.ReadDir(filepath.Join(sessDir, "knowledge"))
		t.Fatalf("default improve must stay artifact-free with zero <sessionsDir>/knowledge/ files, statErr=%v entries=%v", statErr, entries)
	}

	// Sync KG once so we can verify opt-in Deep Mode NEVER mutates KG Graph or Generation!
	syncResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, "claude-code", nil)
	if err != nil || syncResp.GraphSummary == nil {
		t.Fatalf("sync failed: resp=%+v err=%v", syncResp, err)
	}
	ks := session.NewKnowledgeStore(sessDir)
	kgBefore, err := ks.Load(syncResp.WorkspaceHash)
	if err != nil || kgBefore == nil || kgBefore.Graph == nil {
		t.Fatalf("load KG before deep mode: %v", err)
	}
	kgGenBefore := kgBefore.Generation
	kgGraphJSONBefore, err := json.Marshal(kgBefore.Graph)
	if err != nil {
		t.Fatalf("marshal KG graph before: %v", err)
	}
	wsHashesBefore := p8HashWorkspaceFiles(t, ws)

	// Step 2B: Opt-in deep_mode=true exercises primary -> peer -> bounded discussion ->
	// deterministic pre-merge validation -> primary adjudication.
	deepResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		CallerFamily:  "anthropic",
		Models:        []string{"primary-openai", "peer-google"},
		CostBudgetUSD: 0.50,
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("deep_mode improve failed: %v", err)
	}
	if deepResp.Improvement == nil {
		t.Fatalf("deep_mode response missing Improvement report")
	}
	imp := deepResp.Improvement
	if !imp.DeepModeExecuted {
		t.Fatalf("expected DeepModeExecuted=true, got false (stages=%+v warnings=%v)", imp.DeepModeStages, deepResp.Warnings)
	}
	stageStatus := map[string]string{}
	for _, st := range imp.DeepModeStages {
		stageStatus[st.Stage] = st.Status
	}
	for _, wantStage := range []string{"primary_analysis", "peer_analysis", "cross_model_discussion", "primary_adjudication"} {
		if stageStatus[wantStage] != "executed" {
			t.Fatalf("expected deep stage %q status=executed, got %q (all stages=%+v)", wantStage, stageStatus[wantStage], imp.DeepModeStages)
		}
	}

	// Verify valid disagreement survived and unrelated-citation disagreement was rejected.
	sawValidDis := false
	for _, d := range imp.ModelDisagreements {
		if d.ID == "dis_order_guard" {
			sawValidDis = true
		}
		if d.ID == "dis_invalid_unrelated" {
			t.Fatalf("pre-merge validator failed to reject unrelated-citation disagreement: %+v", d)
		}
	}
	if !sawValidDis {
		t.Fatalf("expected validated disagreement dis_order_guard in ModelDisagreements, got %+v", imp.ModelDisagreements)
	}

	// Verify valid adjudications survived and unknown-target + unrelated-citation adjudications were rejected.
	adjByID := map[string]types.ProposalAdjudication{}
	for _, a := range imp.PrimaryAdjudications {
		adjByID[a.ProposalID] = a
		if !a.EvidenceVerified {
			t.Fatalf("expected EvidenceVerified=true on every accepted adjudication, got %+v", a)
		}
	}
	for _, mustExist := range []string{"prop_primary_valid", "prop_peer_valuable", "prop_peer_product", "prop_peer_speculative"} {
		if _, ok := adjByID[mustExist]; !ok {
			t.Fatalf("expected adjudication for %q, got %+v", mustExist, imp.PrimaryAdjudications)
		}
	}
	for _, mustReject := range []string{"prop_unknown_hallucinated_id", "prop_peer_bad_adj_cite"} {
		if bad, ok := adjByID[mustReject]; ok {
			t.Fatalf("pre-merge validator failed to reject invalid adjudication %q: %+v", mustReject, bad)
		}
	}

	// Verify invalid proposals were dropped, all 4 buckets exist, legacy OptionalImprovements holds,
	// all 9 recommendation fields are populated, and model outputs are capped at INFERRED/SPECULATIVE.
	if imp.RankingSummary == nil {
		t.Fatalf("expected non-nil RankingSummary")
	}
	rs := imp.RankingSummary
	if rs.MandatoryCorrections < 1 || rs.ValuableImprovements < 1 || rs.ProductOpportunities < 1 || rs.SpeculativeIdeas < 1 {
		t.Fatalf("expected all 4 buckets populated in RankingSummary, got %+v", rs)
	}
	if rs.OptionalImprovements != rs.ValuableImprovements+rs.ProductOpportunities {
		t.Fatalf("legacy compatibility invariant violated: OptionalImprovements=%d != Valuable(%d) + Product(%d)",
			rs.OptionalImprovements, rs.ValuableImprovements, rs.ProductOpportunities)
	}

	for _, it := range imp.Items {
		if it.ID == "prop_primary_bad_line" || it.ID == "prop_primary_nonlocal" {
			t.Fatalf("pre-merge validator failed to drop invalid proposal %q: %+v", it.ID, it)
		}
		// Verify all 9 structured recommendation fields on every item.
		if strings.TrimSpace(it.Problem) == "" ||
			strings.TrimSpace(it.ImpactScope) == "" ||
			strings.TrimSpace(it.WhyWorthHandling) == "" ||
			len(it.EvidenceRefs) == 0 ||
			strings.TrimSpace(it.RecommendedAction) == "" ||
			len(it.Alternatives) == 0 ||
			strings.TrimSpace(it.EstimatedCost) == "" ||
			len(it.PotentialSideEffects) == 0 ||
			strings.TrimSpace(it.VerificationMethod) == "" {
			t.Fatalf("item %q missing one of the 9 required recommendation fields: %+v", it.ID, it)
		}
		if it.SourceKind == "model_inference" || it.SourceKind == "cross_model_synthesized" {
			if it.EpistemicTier != types.EpistemicInferred && it.EpistemicTier != types.EpistemicSpeculative {
				t.Fatalf("model proposal %q exceeded epistemic cap (must be INFERRED/SPECULATIVE), got %s", it.ID, it.EpistemicTier)
			}
		}
	}

	// Verify workspace files are completely untouched and KG Graph/Generation never persisted model guesses!
	wsHashesAfter := p8HashWorkspaceFiles(t, ws)
	if !reflect.DeepEqual(wsHashesBefore, wsHashesAfter) {
		t.Fatalf("deep_mode modified workspace files! before=%v after=%v", wsHashesBefore, wsHashesAfter)
	}
	kgAfter, err := ks.Load(syncResp.WorkspaceHash)
	if err != nil || kgAfter == nil || kgAfter.Graph == nil {
		t.Fatalf("load KG after deep mode: %v", err)
	}
	if kgAfter.Generation != kgGenBefore {
		t.Fatalf("deep_mode mutated KG Generation: before=%d after=%d", kgGenBefore, kgAfter.Generation)
	}
	kgGraphJSONAfter, err := json.Marshal(kgAfter.Graph)
	if err != nil {
		t.Fatalf("marshal KG graph after: %v", err)
	}
	if !bytes.Equal(kgGraphJSONBefore, kgGraphJSONAfter) {
		t.Fatalf("deep_mode mutated persisted KG Graph!")
	}
	if strings.Contains(string(kgGraphJSONAfter), "prop_primary_valid") || strings.Contains(string(kgGraphJSONAfter), "prop_peer_product") {
		t.Fatalf("deep_mode leaked model guesses into persisted KG Graph")
	}

	// Step 2C: Verify disable_model=true and adaptive_reasoning=false force $0 static-only cleanly.
	callsBeforeOptOut := providerCalls.Load()
	disableResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DisableModel:  true,
		CallerFamily:  "anthropic",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("disable_model=true improve failed: %v", err)
	}
	if disableResp.Improvement == nil || disableResp.Improvement.DeepModeExecuted {
		t.Fatalf("expected DeepModeExecuted=false for disable_model=true")
	}

	adaptFalseResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:            transport.ProjectActionImprove,
		WorkspacePath:     ws,
		DeepMode:          true,
		AdaptiveReasoning: p8BoolPtr(false),
		CallerFamily:      "anthropic",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("adaptive_reasoning=false improve failed: %v", err)
	}
	if adaptFalseResp.Improvement == nil || adaptFalseResp.Improvement.DeepModeExecuted {
		t.Fatalf("expected DeepModeExecuted=false when adaptive_reasoning=false overrides deep_mode")
	}
	if providerCalls.Load() != callsBeforeOptOut {
		t.Fatalf("disable_model/adaptive_reasoning=false must make 0 outbound calls, delta=%d", providerCalls.Load()-callsBeforeOptOut)
	}
	sawDisabledReason := false
	for _, layer := range adaptFalseResp.ReasoningTrace {
		if layer.Layer == "model_reasoning" && layer.Status == "skipped" && layer.Reason == "disabled_by_caller" {
			sawDisabledReason = true
		}
	}
	if !sawDisabledReason {
		t.Fatalf("expected model_reasoning skipped with disabled_by_caller in ReasoningTrace, got %+v", adaptFalseResp.ReasoningTrace)
	}
}

// =============================================================================
// Scenario 3: Collaborative 3-Milestone Verification, Host Lifecycle Pause/Resume,
//             AllowWrites=false Guard, Task DAG Unblocking & Live Drift Invalidation
// =============================================================================

func TestPhase8E2E_CollaborativeThreeMilestonesHostLifecycleAndDAG(t *testing.T) {
	p8IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "phase8_collab_tasks")
	p8WriteFile(t, ws, "go.mod", "module example.com/p8tasks\n\ngo 1.24\n")
	p8WriteFile(t, ws, "pricing/discount.go", `package pricing

func ApplyDiscount(cents int, percent int) int {
	if cents <= 0 || percent <= 0 {
		return cents
	}
	return cents - (cents*percent)/100
}
`)
	p8WriteFile(t, ws, "pricing/discount_test.go", `package pricing

import "testing"

func TestApplyDiscount(t *testing.T) {
	if got := ApplyDiscount(1000, 20); got != 800 {
		t.Fatalf("got %d, want 800", got)
	}
	if got := ApplyDiscount(1000, 150); got != 0 {
		t.Fatalf("over-100 discount got %d, want 0", got)
	}
}
`)
	p8WriteFile(t, ws, "pricing/summary.go", `package pricing

func SummaryLabel(cents int) string {
	return "total"
}
`)

	var passNextAudit atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		bodyStr := string(raw)
		w.Header().Set("Content-Type", "application/json")

		// Turn 1: always inspect pricing/discount.go via read_file so evaluated SHA-256 binds to live bytes!
		if !strings.Contains(bodyStr, `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":   "call_read_discount",
							"type": "function",
							"function": map[string]any{
								"name":      "read_file",
								"arguments": `{"path":"pricing/discount.go"}`,
							},
						}},
					},
				}},
			})
			return
		}

		var content string
		if passNextAudit.Load() {
			reqLabel := "F-1: Cap discount percentage at 100 in pricing/discount.go"
			for _, tok := range strings.FieldsFunc(bodyStr, func(r rune) bool {
				return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_')
			}) {
				if strings.HasPrefix(tok, "tsk_") && len(tok) > len("tsk_") {
					reqLabel = fmt.Sprintf("%s (F-1): Cap discount percentage at 100 in pricing/discount.go", tok)
					break
				}
			}
			content = fmt.Sprintf(`{"verdict":"PASS","summary":"Verified percent >= 100 cap in pricing/discount.go","derived_invariants":[{"id":"INV-P8","description":"Discount never produces negative cents","source_ref":"pricing/discount.go:7"}],"stage1_plan_checks":[{"requirement":%q,"status":"IMPLEMENTED","evidence":"pricing/discount.go:7"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`, reqLabel)
		} else {
			content = `{"verdict":"FAIL","summary":"ApplyDiscount returns negative cents when percent > 100","derived_invariants":[{"id":"INV-P8","description":"Discount never produces negative cents","source_ref":"pricing/discount.go:7"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","location":"pricing/discount.go:7","summary":"ApplyDiscount returns negative cents when percent > 100","evidence":"return cents - (cents*percent)/100","status":"OPEN"}]}`
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"finish_reason": "stop",
				"message":       map[string]any{"role": "assistant", "content": content},
			}},
			"usage": map[string]any{"prompt_tokens": 100, "completion_tokens": 70, "total_tokens": 170},
		})
	}))
	defer srv.Close()

	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}

	sessDir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Autonomy.Mode = config.AutonomyModeCollaborative
	cfg.Autonomy.AllowWrites = false
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"go_test": {
				Cmd:            []string{"go", "test", "-count=1", "./..."},
				TimeoutSeconds: 45,
				ExecutionSafe:  true,
			},
		},
	}
	cfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               srv.URL + "/v1",
		APIKey:                "sk-p8-tasks-openai",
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

	svc, _ := p8NewService(t, cfg, sessDir)

	// 1. Initial audit -> FAIL with F-1, then record ACCEPT decision.
	initAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit pricing/discount.go bounds handling",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"pricing/discount.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p8IntPtr(20),
	}, "", nil)
	if err != nil || initAudit.Verdict != types.VerdictFail {
		t.Fatalf("initial StartAudit expected FAIL: resp=%+v err=%v", initAudit, err)
	}
	auditID := initAudit.AuditID

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept bounded cap fix in pricing/discount.go",
	})
	if err != nil || decResp.Decision == nil {
		t.Fatalf("Decide(ACCEPT): resp=%+v err=%v", decResp, err)
	}

	// 2. Create dependent tasks: taskB depends on taskA.
	createA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Cap discount percentage at 100 in pricing/discount.go",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-1"},
		AffectedFiles:    []string{"pricing/discount.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || createA.Task == nil {
		t.Fatalf("Tasks(create taskA): resp=%+v err=%v", createA, err)
	}
	taskA := *createA.Task

	createB, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Update pricing summary label after discount cap",
		DecisionID:       decResp.Decision.ID,
		DependsOnTaskIDs: []string{taskA.ID},
		AffectedFiles:    []string{"pricing/summary.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || createB.Task == nil {
		t.Fatalf("Tasks(create taskB): resp=%+v err=%v", createB, err)
	}
	taskB := *createB.Task

	// 3. Verify WorkflowCoordination DAG fields (ReadyTaskIDs, BlockedTasks, TopologicalOrder, PerTaskGuidance).
	listResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "list",
		AuditID: auditID,
	})
	if err != nil || listResp.WorkflowCoordination == nil {
		t.Fatalf("Tasks(list) missing WorkflowCoordination: resp=%+v err=%v", listResp, err)
	}
	wc := listResp.WorkflowCoordination
	if !slices.Contains(wc.ReadyTaskIDs, taskA.ID) || slices.Contains(wc.ReadyTaskIDs, taskB.ID) {
		t.Fatalf("expected ReadyTaskIDs to contain %s and not %s, got %v", taskA.ID, taskB.ID, wc.ReadyTaskIDs)
	}
	if !slices.Contains(wc.BlockedTasks[taskB.ID], taskA.ID) {
		t.Fatalf("expected BlockedTasks[%s] to contain %s, got %+v", taskB.ID, taskA.ID, wc.BlockedTasks)
	}
	idxA := slices.Index(wc.TopologicalOrder, taskA.ID)
	idxB := slices.Index(wc.TopologicalOrder, taskB.ID)
	if idxA < 0 || idxB < 0 || idxA >= idxB {
		t.Fatalf("expected TopologicalOrder %s before %s, got %v", taskA.ID, taskB.ID, wc.TopologicalOrder)
	}
	guidanceA, ok := wc.PerTaskGuidance[taskA.ID]
	if !ok || strings.TrimSpace(guidanceA.ReReviewPlanText) == "" {
		t.Fatalf("expected non-empty ReReviewPlanText in PerTaskGuidance[%s], got %+v", taskA.ID, wc.PerTaskGuidance)
	}

	// 4. With allow_writes=false: exercise metadata-only host pause -> resume under expected_revision CAS;
	// verify staged execute is STILL blocked.
	pauseResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision,
		Reason:           "pausing host edit while confirming edge cases",
	})
	if err != nil || pauseResp.Task == nil {
		t.Fatalf("metadata-only pause failed under allow_writes=false: resp=%+v err=%v", pauseResp, err)
	}
	if pauseResp.Task.HostLifecycleStatus != "paused" || pauseResp.Task.Revision != taskA.Revision+1 {
		t.Fatalf("expected paused lifecycle and revision=%d, got status=%q rev=%d", taskA.Revision+1, pauseResp.Task.HostLifecycleStatus, pauseResp.Task.Revision)
	}

	// Stale expected_revision must fail CAS cleanly on resume.
	if _, casErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision, // stale!
		Reason:           "stale CAS check",
	}); !errors.Is(casErr, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch on stale resume CAS, got %v", casErr)
	}

	resumeResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: pauseResp.Task.Revision,
		Reason:           "resuming host edit to apply discount cap",
	})
	if err != nil || resumeResp.Task == nil {
		t.Fatalf("metadata-only resume failed under allow_writes=false: resp=%+v err=%v", resumeResp, err)
	}
	if resumeResp.Task.HostLifecycleStatus != "active" || resumeResp.Task.Revision != pauseResp.Task.Revision+1 {
		t.Fatalf("expected active lifecycle and revision=%d, got status=%q rev=%d", pauseResp.Task.Revision+1, resumeResp.Task.HostLifecycleStatus, resumeResp.Task.Revision)
	}

	// Staged execute must remain blocked when allow_writes=false.
	if _, execErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: resumeResp.Task.Revision,
		Edits: []types.FileEditOp{
			{Path: "pricing/discount.go", Action: "modify", Content: "package pricing\n"},
		},
	}); execErr == nil {
		t.Fatalf("expected staged execute to be blocked when autonomy.allow_writes=false")
	}

	// 5. Apply real Go fix on disk -> update(IMPLEMENTED) -> verify initial milestone state.
	fixedDiscount := `package pricing

func ApplyDiscount(cents int, percent int) int {
	if cents <= 0 || percent <= 0 {
		return cents
	}
	if percent >= 100 {
		return 0
	}
	return cents - (cents*percent)/100
}
`
	p8WriteFile(t, ws, "pricing/discount.go", fixedDiscount)

	implResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: resumeResp.Task.Revision,
		Status:           types.TaskImplemented,
		Reason:           "applied discount cap fix locally on host",
	})
	if err != nil || implResp.Task == nil {
		t.Fatalf("Tasks(update IMPLEMENTED): resp=%+v err=%v", implResp, err)
	}
	if implResp.Task.Milestones == nil ||
		!implResp.Task.Milestones.CodeModified ||
		implResp.Task.Milestones.TestsPassed ||
		implResp.Task.Milestones.IndependentReviewPassed {
		t.Fatalf("expected Milestones(CodeModified=true, TestsPassed=false, IndependentReviewPassed=false) after IMPLEMENTED, got %+v", implResp.Task.Milestones)
	}

	// 6. Call verify WITHOUT passing re-review -> Proof 1+2 partial milestone persists while strictly refusing VERIFIED (INV-4)!
	partialResp, partialErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: implResp.Task.Revision,
	})
	if partialErr == nil {
		t.Fatalf("INV-4 violation: verify without passing re-review must fail and refuse VERIFIED, got resp=%+v", partialResp)
	}

	afterPartialGet, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: auditID,
		TaskID:  taskA.ID,
	})
	if err != nil || afterPartialGet.Task == nil {
		t.Fatalf("Tasks(get after partial verify): %v", err)
	}
	if afterPartialGet.Task.Status == types.TaskVerified {
		t.Fatalf("INV-4 violation: taskA must NOT be VERIFIED without independent re-review")
	}
	pm := afterPartialGet.Task.Milestones
	if pm == nil || !pm.CodeModified || pm.TestsStatus != "passed" || !pm.TestsPassed || pm.IndependentReviewPassed {
		t.Fatalf("expected persisted partial milestones (CodeModified=true, TestsStatus=passed, IndependentReviewPassed=false), got %+v", pm)
	}

	// 7. Run independent cross-family StartAudit PASS using WorkflowCoordination.PerTaskGuidance[taskA].ReReviewPlanText.
	planText := guidanceA.ReReviewPlanText
	if afterPartialGet.WorkflowCoordination != nil {
		if g, okG := afterPartialGet.WorkflowCoordination.PerTaskGuidance[taskA.ID]; okG && strings.TrimSpace(g.ReReviewPlanText) != "" {
			planText = g.ReReviewPlanText
		}
	}
	passNextAudit.Store(true)
	rrAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent cross-family re-review for " + taskA.ID,
		PlanText:      planText,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"pricing/discount.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"openai-rev"},
		WaitSeconds:   p8IntPtr(20),
	}, "", nil)
	if err != nil || rrAudit.Verdict != types.VerdictPass {
		t.Fatalf("independent re-review StartAudit expected PASS: resp=%+v err=%v", rrAudit, err)
	}

	// 8. Call verify with passing re-review -> transitions taskA to VERIFIED with all 3 milestones bound and unblocks taskB!
	verResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           taskA.ID,
		ExpectedRevision: afterPartialGet.Task.Revision,
		ReReviewAuditID:  rrAudit.AuditID,
	})
	if err != nil || verResp.Task == nil {
		t.Fatalf("Tasks(verify with PASS re-review) failed: resp=%+v err=%v", verResp, err)
	}
	if verResp.Task.Status != types.TaskVerified {
		t.Fatalf("expected taskA Status=VERIFIED, got %s", verResp.Task.Status)
	}
	vm := verResp.Task.Milestones
	if vm == nil ||
		!vm.CodeModified || vm.CodeModifiedSnapshotSHA == "" || vm.CodeModifiedRevision <= 0 ||
		!vm.TestsPassed || vm.TestsStatus != "passed" || vm.TestsSnapshotSHA == "" || vm.TestsRevision <= 0 ||
		!vm.IndependentReviewPassed || vm.ReReviewAuditID != rrAudit.AuditID || vm.ReviewSnapshotSHA == "" || vm.ReviewRevision <= 0 {
		t.Fatalf("expected all 3 milestones bound to snapshot and revision, got %+v", vm)
	}
	if verResp.WorkflowCoordination == nil || !slices.Contains(verResp.WorkflowCoordination.ReadyTaskIDs, taskB.ID) {
		t.Fatalf("expected verifying taskA to unblock taskB (%s) in ReadyTaskIDs, got %+v", taskB.ID, verResp.WorkflowCoordination)
	}
	if len(verResp.WorkflowCoordination.BlockedTasks[taskB.ID]) != 0 {
		t.Fatalf("expected taskB to have zero remaining blockers, got %v", verResp.WorkflowCoordination.BlockedTasks[taskB.ID])
	}

	// 9. Mutate fixed file on disk -> live drift transitions taskA to RE_REVIEW_PENDING and invalidates milestones cleanly!
	p8WriteFile(t, ws, "pricing/discount.go", fixedDiscount+"\n// post-verification drift\n")
	driftedGet, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: auditID,
		TaskID:  taskA.ID,
	})
	if err != nil || driftedGet.Task == nil {
		t.Fatalf("Tasks(get after drift): %v", err)
	}
	if driftedGet.Task.Status != types.TaskReReviewPending || !driftedGet.Task.DriftDetected {
		t.Fatalf("expected live drift to transition taskA to RE_REVIEW_PENDING with DriftDetected=true, got status=%s drift=%t",
			driftedGet.Task.Status, driftedGet.Task.DriftDetected)
	}
	dm := driftedGet.Task.Milestones
	if dm == nil || dm.TestsPassed || dm.IndependentReviewPassed || strings.TrimSpace(dm.InvalidatedReason) == "" {
		t.Fatalf("expected live drift to invalidate TestsPassed/IndependentReviewPassed with non-empty InvalidatedReason, got %+v", dm)
	}
}

// =============================================================================
// Scenario 4: Long-Term Memory Reasons, Recurring Root Causes, Architectural
//             Degradation Trends & Artifact-Free Baseline Drift Projection
// =============================================================================

func TestPhase8E2E_LongTermMemoryReasonsRootCausesTrendsAndBaselineDrift(t *testing.T) {
	p8IsolateEnv(t)
	ctx := context.Background()

	// -------------------------------------------------------------------------
	// Part A: Decision Accepted/Rejected Reasons, Digest Integrity, Unchanged
	//         Suppression, Reopening (ReconsiderationJustified=true) & Root Causes
	// -------------------------------------------------------------------------
	t.Run("decision_reasons_memory_suppression_reopen_and_root_causes", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "phase8_memory_repo")
		p8WriteFile(t, ws, "go.mod", "module example.com/p8mem\n\ngo 1.24\n")
		p8WriteFile(t, ws, "SPEC.md", "# Orders Spec\n\n- Persist order payment state cleanly.\n")
		p8WriteFile(t, ws, "orders/order.go", `package orders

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
	o.Status = "paid"
	_ = store.SaveOrder(o)
}
`)

		var auditCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(r.Body)
			w.Header().Set("Content-Type", "application/json")
			if !strings.Contains(string(raw), `"role":"tool"`) {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":   "call_read_mem",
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
			n := auditCount.Add(1)
			fid := fmt.Sprintf("F-%d", n)
			content := fmt.Sprintf(`{"verdict":"FAIL","summary":"Discarded persistence error in PayOrder","derived_invariants":[{"id":"INV-M","description":"Persistence errors must propagate","source_ref":"orders/order.go:17"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":%q,"stage":2,"severity":"HIGH","category":"reliability","root_cause":"ignored persistence error return value","location":"orders/order.go:17","summary":"PayOrder discards SaveOrder error","evidence":"_ = store.SaveOrder(o)","status":"OPEN"}]}`, fid)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": content},
				}},
				"usage": map[string]any{"prompt_tokens": 90, "completion_tokens": 60, "total_tokens": 150},
			})
		}))
		defer srv.Close()

		sessDir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Providers["mock-openai"] = config.ProviderConfig{
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL + "/v1",
			APIKey:                "sk-p8-mem-openai",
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
		svc, _ := p8NewService(t, cfg, sessDir)

		// Discover baseline opportunity & compute exact solution-bound rejection key.
		disc1, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
			DisableModel:  true,
		}, "anthropic", nil)
		if err != nil || len(disc1.Opportunities) == 0 {
			t.Fatalf("initial discover failed: resp=%+v err=%v", disc1, err)
		}
		var targetOpp types.DiscoveryOpportunity
		for _, o := range disc1.Opportunities {
			if strings.HasPrefix(o.ID, "disc:workflow:incomplete_failure_handling:") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID == "" {
			t.Fatalf("expected workflow incomplete_failure_handling opportunity, got %+v", disc1.Opportunities)
		}
		solKey := intel.RecommendationRejectionKey(targetOpp)

		// Run two audits sharing the same root cause to exercise RecurringRootCauses too.
		a1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Audit 1 on orders/order.go error handling",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"orders/order.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"openai-rev"},
			WaitSeconds:   p8IntPtr(20),
		}, "", nil)
		if err != nil || a1.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit 1 failed: resp=%+v err=%v", a1, err)
		}
		a2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Audit 2 on orders/order.go error handling",
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"orders/order.go"},
			CallerFamily:  "anthropic",
			Models:        []string{"openai-rev"},
			WaitSeconds:   p8IntPtr(20),
		}, "", nil)
		if err != nil || a2.Verdict != types.VerdictFail {
			t.Fatalf("StartAudit 2 failed: resp=%+v err=%v", a2, err)
		}

		// Record verify_decide with AcceptedRecommendationReasons and RejectedAlternativeReasons.
		const (
			accKey    = "bounded_retry_queue"
			accReason = "Bounded exponential retry preserves latency SLA under transient DB contention"
			rejReason = "Deferred synchronous SaveOrder error refactor until storage v2 interface ships"
		)
		decResp, err := svc.Decide(ctx, transport.DecideRequest{
			Action:                  "record",
			AuditID:                 a1.AuditID,
			FindingIDs:              []string{"F-1"},
			Outcome:                 types.DecisionPartialAccept,
			Rationale:               "Accept bounded retry queue while temporarily deferring SaveOrder signature change.",
			AcceptedRecommendations: []string{accKey},
			AcceptedRecommendationReasons: map[string]string{
				accKey: accReason,
			},
			RejectedAlternatives: []string{solKey},
			RejectedAlternativeReasons: map[string]string{
				solKey: rejReason,
			},
		})
		if err != nil || decResp.Decision == nil {
			t.Fatalf("Decide(record) failed: resp=%+v err=%v", decResp, err)
		}
		if err := collab.VerifyDecisionDigest(*decResp.Decision); err != nil {
			t.Fatalf("VerifyDecisionDigest failed on valid record: %v", err)
		}
		tampered := types.CloneDecisionRecord(*decResp.Decision)
		tampered.AcceptedRecommendationReasons[accKey] = "tampered reason"
		if err := collab.VerifyDecisionDigest(tampered); err == nil {
			t.Fatalf("expected VerifyDecisionDigest to reject tampered AcceptedRecommendationReasons")
		}

		// Record second audit finding decision so both audits are indexed cleanly & recurring root causes surface.
		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    a2.AuditID,
			FindingIDs: []string{"F-2"},
			Outcome:    types.DecisionDefer,
			Rationale:  "Track repeated ignored persistence error finding across audits.",
		}); err != nil {
			t.Fatalf("Decide(record audit 2): %v", err)
		}

		// Unchanged workspace: verify HistoricalTradeoffs surfaces BOTH reasons, targetOpp is suppressed
		// with RejectionReason, and RecurringRootCauses captures repeated defect root cause!
		impUnchanged, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, "anthropic", nil)
		if err != nil || impUnchanged.Improvement == nil {
			t.Fatalf("improve unchanged failed: resp=%+v err=%v", impUnchanged, err)
		}
		kq := impUnchanged.Improvement.KnowledgeQuality
		sawTradeoffReasons := false
		for _, ht := range kq.HistoricalTradeoffs {
			if ht.DecisionID == decResp.Decision.ID {
				if ht.AcceptanceReasons[accKey] == accReason && ht.RejectionReasons[solKey] == rejReason {
					sawTradeoffReasons = true
				}
			}
		}
		if !sawTradeoffReasons {
			t.Fatalf("expected HistoricalTradeoffs to surface AcceptanceReasons and RejectionReasons, got %+v", kq.HistoricalTradeoffs)
		}
		if kq.RepeatedDefectClusterCount < 1 || len(kq.RecurringRootCauses) == 0 {
			t.Fatalf("expected RecurringRootCauses >= 1 from repeated findings across audits, got count=%d causes=%+v",
				kq.RepeatedDefectClusterCount, kq.RecurringRootCauses)
		}

		discUnchanged, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
			DisableModel:  true,
		}, "anthropic", nil)
		if err != nil {
			t.Fatalf("discover unchanged failed: %v", err)
		}
		sawSuppressed := false
		for _, s := range discUnchanged.SuppressedRecommendations {
			if s.OpportunityID == targetOpp.ID && s.SuppressedByDecisionID == decResp.Decision.ID && s.RejectionReason == rejReason {
				sawSuppressed = true
			}
		}
		if !sawSuppressed {
			t.Fatalf("expected targetOpp %q to be suppressed with rejection reason while unchanged, got suppressed=%+v",
				targetOpp.ID, discUnchanged.SuppressedRecommendations)
		}
		for _, o := range discUnchanged.Opportunities {
			if o.ID == targetOpp.ID {
				t.Fatalf("targetOpp %q should be suppressed while unchanged, yet appeared in Opportunities", targetOpp.ID)
			}
		}

		// Also verify AcceptedMemory + RejectionMemory direct reason propagation via intel.ApplyDecisionFeedback.
		accMem := []types.AcceptedMemoryEntry{{
			DecisionID:              decResp.Decision.ID,
			Outcome:                 string(types.DecisionAccept),
			AcceptedRecommendations: []string{solKey},
			AcceptanceReason:        accReason,
			LatestTaskStatus:        string(types.TaskVerified),
			FreshnessVerified:       true,
		}}
		_, accSup := intel.ApplyDecisionFeedback([]types.DiscoveryOpportunity{targetOpp}, nil, accMem)
		if len(accSup) != 1 || accSup[0].AcceptanceReason != accReason {
			t.Fatalf("expected AcceptedMemory suppression to preserve AcceptanceReason %q, got %+v", accReason, accSup)
		}

		// Mutate SPEC.md so requirements drift triggers automatic reopening (ReconsiderationJustified=true)!
		p8WriteFile(t, ws, "SPEC.md", "# Orders Spec\n\n- Persist order payment state cleanly.\n- Propagate all SaveOrder persistence errors to callers synchronously.\n")

		discReopened, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
			DisableModel:  true,
		}, "anthropic", nil)
		if err != nil {
			t.Fatalf("discover after SPEC.md change failed: %v", err)
		}
		sawReopened := false
		for _, o := range discReopened.Opportunities {
			if o.ID == targetOpp.ID {
				sawReopened = true
				if !o.ReconsiderationJustified || strings.TrimSpace(o.ReconsiderationReason) == "" {
					t.Fatalf("expected reopened targetOpp to carry ReconsiderationJustified=true and reason, got %+v", o)
				}
			}
		}
		if !sawReopened {
			t.Fatalf("expected targetOpp %q to reopen after SPEC.md change, got opportunities=%+v suppressed=%+v",
				targetOpp.ID, discReopened.Opportunities, discReopened.SuppressedRecommendations)
		}
	})

	// -------------------------------------------------------------------------
	// Part B: Persisted SyncGraph Rolling QualityHistory Architectural Degradation
	// -------------------------------------------------------------------------
	t.Run("persisted_sync_quality_history_degrading_trend", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "phase8_trend_repo")
		p8WriteFile(t, ws, "go.mod", "module example.com/p8trend\n\ngo 1.24\n")
		p8WriteFile(t, ws, "core/core.go", "package core\n\nfunc Healthy(x int) int { return x + 1 }\n")
		p8WriteFile(t, ws, "core/core_test.go", "package core\n\nimport \"testing\"\n\nfunc TestHealthy(t *testing.T) { if Healthy(1) != 2 { t.Fatal(\"bad\") } }\n")

		sessDir := t.TempDir()
		svc, _ := p8NewService(t, config.DefaultConfig(), sessDir)

		// Snapshot 1: clean, small, 100% tested.
		sync1, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, "", nil)
		if err != nil {
			t.Fatalf("Sync 1 failed: %v", err)
		}

		// Degrade architecture: add an oversized (>25 KiB) untested module + a second untested module.
		var bigBuf strings.Builder
		bigBuf.WriteString("package legacy\n\n")
		for i := 0; i < 650; i++ {
			fmt.Fprintf(&bigBuf, "func MonolithStep%03d(v int) int { return v + %d }\n", i, i)
		}
		p8WriteFile(t, ws, "legacy/monolith.go", bigBuf.String())
		p8WriteFile(t, ws, "untested2/extra.go", "package untested2\n\nfunc UntestedHelper(v int) int { return v * 2 }\n")

		// Snapshot 2: degrading quality metrics persisted into rolling QualityHistory.
		sync2, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, "", nil)
		if err != nil {
			t.Fatalf("Sync 2 failed: %v", err)
		}

		ks := session.NewKnowledgeStore(sessDir)
		rec, err := ks.Load(sync2.WorkspaceHash)
		if err != nil || rec == nil || rec.Graph == nil {
			t.Fatalf("load persisted KG: %v", err)
		}
		if len(rec.Graph.QualityHistory) < 2 {
			t.Fatalf("expected persisted QualityHistory len >= 2, got %d (sync1=%d sync2=%d)",
				len(rec.Graph.QualityHistory), sync1.GraphSummary.Generation, sync2.GraphSummary.Generation)
		}

		impResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, "", nil)
		if err != nil || impResp.Improvement == nil {
			t.Fatalf("improve after degradation failed: resp=%+v err=%v", impResp, err)
		}
		trend := impResp.Improvement.KnowledgeQuality.ArchitecturalTrend
		if trend == nil || trend.Status != "degrading" {
			t.Fatalf("expected ArchitecturalTrend.Status == \"degrading\", got %+v", trend)
		}
		if trend.OversizedFileDelta < 1 || trend.UntestedModuleRatioDelta <= 0 {
			t.Fatalf("expected positive oversized & untested deltas on degrading trend, got %+v", trend)
		}
	})

	// -------------------------------------------------------------------------
	// Part C: Standalone Baseline 2-Criterion Partial Implementation Drift
	//         (candidate_match_only) + Zero New .lock Sidecar Files on $0 Improve
	// -------------------------------------------------------------------------
	t.Run("standalone_baseline_candidate_match_only_and_zero_lock_sidecars", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "phase8_baseline_drift")
		p8WriteFile(t, ws, "go.mod", "module example.com/p8bsl\n\ngo 1.24\n")
		// Wired Go handler implements criterion 1 (status update to cancelled) while completely
		// omitting criterion 2 (releasing the worker lease).
		p8WriteFile(t, ws, "jobs/cancel.go", `package jobs

import "net/http"

type Job struct {
	ID     string
	Status string
}

type JobRepo struct {
	jobs map[string]*Job
}

func (r *JobRepo) HandleCancelJob(w http.ResponseWriter, req *http.Request) {
	id := req.URL.Query().Get("id")
	if j, ok := r.jobs[id]; ok {
		j.Status = "cancelled"
	}
	w.WriteHeader(http.StatusOK)
}
`)

		normWS, err := config.NormalizeWorkspacePath(ws)
		if err != nil {
			t.Fatalf("NormalizeWorkspacePath: %v", err)
		}
		sessDir := t.TempDir()
		bs := session.NewBaselineStore(sessDir)

		now := time.Now().UTC()
		parsed := &types.AnalysisBaseline{
			Summary: "Job cancellation requirements baseline",
			Items: []types.BaselineRequirementItem{
				{
					ID:                  "REQ-CANCEL-01",
					Title:               "Cancel running job cleanly",
					Description:         "Cancelling a running job must update job status to cancelled and release the active worker lease.",
					Class:               types.ReqExplicit,
					DerivationRationale: "Explicit lifecycle invariant preventing orphaned worker leases.",
					AcceptanceCriteria: []string{
						"Update job status to cancelled",
						"Release active worker lease immediately",
					},
				},
			},
		}
		bsl, err := collab.BuildAnalysisBaseline(
			parsed,
			normWS,
			"",
			"Cancelling a running job must update job status to cancelled and release the active worker lease.",
			"inline",
			"v2:baseline-snap",
			"gpt-5.4",
			"openai",
			now,
		)
		if err != nil {
			t.Fatalf("BuildAnalysisBaseline: %v", err)
		}
		if err := bs.SaveNew(&persistence.StandaloneBaselineRecord{
			BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
			Baseline:              bsl,
			CreatedAt:             now,
			UpdatedAt:             now,
		}); err != nil {
			t.Fatalf("BaselineStore.SaveNew: %v", err)
		}

		// Delete every .lock sidecar created during SaveNew so we can strictly assert ZERO new
		// .lock files are created by default $0 read-only improve!
		baselinesDir := filepath.Join(sessDir, "baselines")
		for _, lockRel := range p8ListFilesWithSuffix(t, baselinesDir, ".lock") {
			if err := os.Remove(filepath.Join(baselinesDir, filepath.FromSlash(lockRel))); err != nil {
				t.Fatalf("remove pre-existing lock %s: %v", lockRel, err)
			}
		}
		if locks := p8ListFilesWithSuffix(t, sessDir, ".lock"); len(locks) != 0 {
			t.Fatalf("expected 0 pre-existing lock files before improve, found %v", locks)
		}

		svc, _ := p8NewService(t, config.DefaultConfig(), sessDir)
		impResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, "", nil)
		if err != nil || impResp.Improvement == nil {
			t.Fatalf("default improve on baseline drift failed: resp=%+v err=%v", impResp, err)
		}

		kq := impResp.Improvement.KnowledgeQuality
		if kq.BaselineDriftCount < 1 {
			t.Fatalf("expected BaselineDriftCount >= 1, got %d (unimplemented=%v)", kq.BaselineDriftCount, kq.UnimplementedBaselineRequirements)
		}
		sawCandidateMatch := false
		for _, label := range kq.UnimplementedBaselineRequirements {
			if strings.Contains(label, "REQ-CANCEL-01") && strings.Contains(label, "candidate_match_only") {
				sawCandidateMatch = true
				break
			}
		}
		if !sawCandidateMatch {
			t.Fatalf("expected UnimplementedBaselineRequirements to report REQ-CANCEL-01 with candidate_match_only, got %v",
				kq.UnimplementedBaselineRequirements)
		}

		if newLocks := p8ListFilesWithSuffix(t, sessDir, ".lock"); len(newLocks) != 0 {
			t.Fatalf("read-only default improve must create ZERO .lock sidecar files, found %v", newLocks)
		}
	})
}

// =============================================================================
// Scenario 5: Three-Arm Benchmark Suite, Workflow Accuracy, Coding Task Quality
//             & Tamper-Proof Blind Human Evaluation Export/Import/Scoring
// =============================================================================

func TestPhase8E2E_ThreeArmBenchmarkWorkflowAccuracyAndHumanEval(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p8IsolateEnv(t)
	ctx := context.Background()

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")

	// 1. Run BusinessWorkflowAccuracyBenchmark and verify all 7 detectors, zero absence-confirmed
	//    violations, explicit denominators, and RecallOverAllPositives / RecallOverEvaluatedPositives.
	wfRep, err := eval.RunBusinessWorkflowAccuracyBenchmark(indDir)
	if err != nil {
		t.Fatalf("RunBusinessWorkflowAccuracyBenchmark: %v", err)
	}
	if wfRep == nil {
		t.Fatalf("RunBusinessWorkflowAccuracyBenchmark returned nil")
	}
	for _, kind := range types.AllBusinessWorkflowGapKinds() {
		dm, ok := wfRep.ByDetector[string(kind)]
		if !ok {
			t.Fatalf("missing detector %q in ByDetector", kind)
		}
		if dm.PositivesTotal < 1 {
			t.Fatalf("detector %q has PositivesTotal=%d, want >= 1", kind, dm.PositivesTotal)
		}
		if dm.NegativesTotal < 1 {
			t.Fatalf("detector %q has NegativesTotal=%d, want >= 1", kind, dm.NegativesTotal)
		}
		if dm.AbsenceConfirmedViolations != 0 {
			t.Fatalf("detector %q reported AbsenceConfirmedViolations=%d, want 0", kind, dm.AbsenceConfirmedViolations)
		}
		if dm.PositivesEvaluated > dm.PositivesTotal {
			t.Fatalf("detector %q invalid denominators: PositivesEvaluated(%d) > PositivesTotal(%d)",
				kind, dm.PositivesEvaluated, dm.PositivesTotal)
		}
	}
	agg := wfRep.Aggregate
	if agg.AbsenceConfirmedViolations != 0 {
		t.Fatalf("Aggregate.AbsenceConfirmedViolations=%d, want 0", agg.AbsenceConfirmedViolations)
	}
	if !agg.RecallAllApplicable || !agg.RecallEvaluatedApplicable || agg.PositivesTotal < 7 || agg.PositivesEvaluated < 1 || agg.NegativesTotal < 1 {
		t.Fatalf("unexpected aggregate denominators/applicability: %+v", agg)
	}
	if agg.RecallOverAllPositives <= 0 || agg.RecallOverAllPositives > 1.0 ||
		agg.RecallOverEvaluatedPositives < agg.RecallOverAllPositives || agg.RecallOverEvaluatedPositives > 1.0 {
		t.Fatalf("invalid recall bounds: RecallOverAllPositives=%.4f RecallOverEvaluatedPositives=%.4f",
			agg.RecallOverAllPositives, agg.RecallOverEvaluatedPositives)
	}

	// 2. Run CodingTaskQualityBenchmark (real isolated Go lifecycle + negative control).
	cqRep, err := eval.RunCodingTaskQualityBenchmark()
	if err != nil {
		t.Fatalf("RunCodingTaskQualityBenchmark: %v", err)
	}
	if cqRep == nil || cqRep.TasksVerified < 1 || !cqRep.NegativeControlCaught || cqRep.MilestoneCompletenessRate != 1.0 || !cqRep.ScriptedReviewerOffline {
		t.Fatalf("unexpected CodingTaskQualityReport: TasksVerified=%d NegativeControlCaught=%t MilestoneCompletenessRate=%.2f ScriptedReviewerOffline=%t (full=%+v)",
			cqRep.TasksVerified, cqRep.NegativeControlCaught, cqRep.MilestoneCompletenessRate, cqRep.ScriptedReviewerOffline, cqRep)
	}

	// 3. F-005 / F-001 / F-002: Drive ExportHumanEvalBlindPackets from a REAL 3-arm
	//    RunLiveIndependentIntelligenceBenchmark report (StaticOnly + SingleModel + MultiModel
	//    across two distinct model families via controlled local httptest.Server), verify fail-closed
	//    rejection of unattested/raw-template/LLM/tampered-packet/tampered-sealed-map vectors,
	//    then import 2 operator-attested overlapping human raters and verify unblinded scoring!
	liveBenchRoot := t.TempDir()
	liveIndDir := filepath.Join(liveBenchRoot, "ind")
	liveOrcDir := filepath.Join(liveBenchRoot, "ind_oracles")
	srcProjDir := filepath.Join(indDir, "01_go_invoice_service")
	dstProjDir := filepath.Join(liveIndDir, "01_go_invoice_service")
	if err := filepath.WalkDir(srcProjDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(srcProjDir, p)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dstProjDir, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		return os.WriteFile(target, raw, 0o600)
	}); err != nil {
		t.Fatalf("copy 01_go_invoice_service fixture: %v", err)
	}
	if err := os.MkdirAll(liveOrcDir, 0o755); err != nil {
		t.Fatalf("mkdir liveOrcDir: %v", err)
	}
	srcOraclePath := filepath.Join(filepath.Dir(indDir), "benchmarks_independent_oracles", "01_go_invoice_service.json")
	srcOracleBytes, err := os.ReadFile(srcOraclePath)
	if err != nil {
		t.Fatalf("read 01_go_invoice_service oracle: %v", err)
	}
	if err := os.WriteFile(filepath.Join(liveOrcDir, "01_go_invoice_service.json"), srcOracleBytes, 0o600); err != nil {
		t.Fatalf("write live oracle: %v", err)
	}

	var live3ArmCalls atomic.Int32
	live3ArmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		live3ArmCalls.Add(1)
		var reqBody struct {
			Model    string `json:"model"`
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&reqBody)

		var promptJoined strings.Builder
		for _, m := range reqBody.Messages {
			promptJoined.WriteString(m.Content)
			promptJoined.WriteByte('\n')
		}
		promptText := promptJoined.String()

		var contentBytes []byte
		switch {
		case strings.Contains(promptText, `"rebuttals"`) || strings.Contains(strings.ToLower(promptText), "rebut"):
			contentBytes, _ = json.Marshal(map[string]any{
				"rebuttals": []map[string]any{
					{
						"target_id":     "e2e-claude-proration",
						"stance":        "REFINE",
						"rationale":     "Ensure refund proration checks minor-unit rounding invariants consistently",
						"evidence_refs": []string{"pkg/domain/invoice.go:1"},
					},
				},
			})
		case strings.Contains(reqBody.Model, "gpt"):
			contentBytes, _ = json.Marshal(map[string]any{
				"opportunities": []map[string]any{
					{
						"id":                        "e2e-openai-idempotency",
						"title":                     "Enforce idempotency key validation in HandleRefund",
						"perspective":               "reliability",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "HTTP refund handler lacks request idempotency deduplication",
						"why_it_matters":            "Prevents duplicate refund execution on client retries",
						"affected_workflow":         "Invoice refund HTTP endpoint",
						"evidence_refs":             []string{"pkg/transport/http_handler.go:1"},
						"consequence_if_unresolved": "Double refunds during transient client retries",
						"recommended_solution":      "Require an Idempotency-Key header and deduplicate in storage",
						"estimated_cost":            "Low",
						"expected_benefit":          "Safe retry semantics",
						"user_value":                4,
						"engineering_impact":        4,
						"implementation_cost":       2,
						"technical_risk":            1,
						"confidence":                0.85,
					},
				},
				"evolution_risks": []any{},
			})
		default:
			contentBytes, _ = json.Marshal(map[string]any{
				"opportunities": []map[string]any{
					{
						"id":                        "e2e-claude-proration",
						"title":                     "Implement partial refund proration validation in invoice domain",
						"perspective":               "functional_completeness",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "Partial refund proration calculation is unfinished in domain invoice logic",
						"why_it_matters":            "Required for accurate partial refund settlements",
						"affected_workflow":         "Invoice domain settlement",
						"evidence_refs":             []string{"pkg/domain/invoice.go:1"},
						"consequence_if_unresolved": "Incorrect customer refund totals",
						"recommended_solution":      "Compute pro-rata refund cents using integer minor units and cover edge cases",
						"estimated_cost":            "Low",
						"expected_benefit":          "Complete domain refund behavior",
						"user_value":                5,
						"engineering_impact":        4,
						"implementation_cost":       2,
						"technical_risk":            1,
						"confidence":                0.88,
					},
				},
				"evolution_risks": []any{},
			})
		}

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "chatcmpl-p8-e2e-3arm",
			"choices": []map[string]any{
				{
					"index": 0,
					"message": map[string]any{
						"role":    "assistant",
						"content": string(contentBytes),
					},
					"finish_reason": "stop",
				},
			},
			"usage": map[string]any{
				"prompt_tokens":     500,
				"completion_tokens": 110,
				"total_tokens":      610,
			},
		})
	}))
	defer live3ArmSrv.Close()

	live3ArmCfg := config.DefaultConfig()
	live3ArmCfg.Providers = map[string]config.ProviderConfig{
		"mock-3arm": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               live3ArmSrv.URL,
			APIKey:                "sk-p8-e2e-3arm",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 15,
		},
	}
	live3ArmCfg.Models = []types.ModelConfig{
		{
			Alias:     "mock-claude",
			Family:    "anthropic",
			Provider:  "mock-3arm",
			Model:     "claude-sonnet-4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 1.0, FixedPerCallUSD: 0.01},
		},
		{
			Alias:     "mock-gpt",
			Family:    "openai",
			Provider:  "mock-3arm",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 1.0, FixedPerCallUSD: 0.01},
		},
	}

	indReport, err := eval.RunLiveIndependentIntelligenceBenchmarkWithOptions(ctx, liveIndDir, "", live3ArmCfg, 5.0, eval.IndependentBenchmarkOptions{
		SkipWorkflowAccuracy:  true,
		SkipCodingTaskQuality: true,
	})
	if err != nil {
		t.Fatalf("RunLiveIndependentIntelligenceBenchmark (Scenario 5 real 3-arm): %v", err)
	}
	if indReport.ModelAssisted == nil || !indReport.ModelAssisted.Executed ||
		indReport.ModelAssisted.SingleModel == nil || !indReport.ModelAssisted.SingleModel.Executed ||
		indReport.ModelAssisted.MultiModel == nil || !indReport.ModelAssisted.MultiModel.Executed {
		t.Fatalf("expected all 3 arms genuinely executed by RunLiveIndependentIntelligenceBenchmark, got %+v", indReport.ModelAssisted)
	}
	if len(indReport.ModelAssisted.QualifiedSingleProjectIDs) != 1 || len(indReport.ModelAssisted.QualifiedMultiProjectIDs) != 1 {
		t.Fatalf("expected 1 qualified project per live arm, got single=%v multi=%v incomplete=%+v",
			indReport.ModelAssisted.QualifiedSingleProjectIDs, indReport.ModelAssisted.QualifiedMultiProjectIDs, indReport.ModelAssisted.IncompleteArmProjects)
	}
	if live3ArmCalls.Load() < 3 {
		t.Fatalf("expected >= 3 live provider calls across SingleModel + MultiModel arms, got %d", live3ArmCalls.Load())
	}

	evalOutDir := filepath.Join(t.TempDir(), "human_eval_pkg")
	expSum, err := eval.ExportHumanEvalBlindPackets(indReport, evalOutDir)
	if err != nil {
		t.Fatalf("ExportHumanEvalBlindPackets: %v", err)
	}
	wantArms := []string{"static_only", "single_model", "multi_model"}
	if expSum.PacketsExported != 1 || !reflect.DeepEqual(expSum.ArmsIncluded, wantArms) {
		t.Fatalf("unexpected export summary: %+v (want 1 packet, arms=%v)", expSum, wantArms)
	}

	// Read exported blind packet and sealed key map.
	pktPath := filepath.Join(evalOutDir, "packets", "pkt_01_go_invoice_service.json")
	pktRaw, err := os.ReadFile(pktPath)
	if err != nil {
		t.Fatalf("read exported packet: %v", err)
	}
	var pkt eval.HumanEvalPacket
	if err := json.Unmarshal(pktRaw, &pkt); err != nil {
		t.Fatalf("unmarshal exported packet: %v", err)
	}
	if len(pkt.Arms) != 3 || strings.TrimSpace(pkt.ArmMapCommitmentSHA256) == "" {
		t.Fatalf("expected 3 blinded arms with arm_map_commitment_sha256 in packet, got arms=%d commitment=%q", len(pkt.Arms), pkt.ArmMapCommitmentSHA256)
	}

	keyMapRaw, err := os.ReadFile(expSum.KeyMapPath)
	if err != nil {
		t.Fatalf("read sealed key map: %v", err)
	}
	var keyMap eval.HumanEvalKeyMap
	if err := json.Unmarshal(keyMapRaw, &keyMap); err != nil {
		t.Fatalf("unmarshal sealed key map: %v", err)
	}
	multiBlindID := ""
	for blindID, trueArm := range keyMap.Packets[pkt.PacketID] {
		if trueArm == "multi_model" {
			multiBlindID = blindID
			break
		}
	}
	if multiBlindID == "" {
		t.Fatalf("multi_model not found in sealed key map: %+v", keyMap.Packets[pkt.PacketID])
	}

	subsDir := filepath.Join(evalOutDir, "submissions")
	writeSub := func(name string, sub eval.HumanEvalSubmission) string {
		t.Helper()
		b, merr := json.MarshalIndent(sub, "", "  ")
		if merr != nil {
			t.Fatalf("marshal submission %s: %v", name, merr)
		}
		p := filepath.Join(subsDir, name)
		if werr := os.WriteFile(p, b, 0o600); werr != nil {
			t.Fatalf("write submission %s: %v", name, werr)
		}
		return p
	}
	attestSubs := func(roster []string) {
		t.Helper()
		if _, _, aerr := eval.WriteHumanEvalOperatorAttestation(evalOutDir, "e2e-lead-operator", roster, "Scenario 5 E2E intake"); aerr != nil {
			t.Fatalf("WriteHumanEvalOperatorAttestation: %v", aerr)
		}
	}

	// Reject missing attestation.json.
	badLLMPath := writeSub("bad_llm.json", eval.HumanEvalSubmission{
		SchemaVersion: eval.HumanEvalPacketSchemaVersion,
		PacketID:      pkt.PacketID,
		PacketSHA256:  pkt.PacketSHA256,
		BlindArmID:    pkt.Arms[0].BlindArmID,
		EvaluatorType: "llm",
		EvaluatorID:   "gpt-judge",
		EvaluatedAt:   time.Now().UTC().Format(time.RFC3339),
		Scores: map[string]any{
			"business_workflow_accuracy": 5,
		},
	})
	if _, err := eval.ImportAndScoreHumanEval(evalOutDir, 1); err == nil || !strings.Contains(err.Error(), "attestation.json") {
		t.Fatalf("expected ImportAndScoreHumanEval to reject missing attestation.json, got %v", err)
	}
	// With attestation, still reject evaluator_type="llm".
	attestSubs(nil)
	if _, err := eval.ImportAndScoreHumanEval(evalOutDir, 1); err == nil || !strings.Contains(err.Error(), `evaluator_type must strictly equal "human"`) {
		t.Fatalf("expected ImportAndScoreHumanEval to reject evaluator_type=\"llm\", got %v", err)
	}
	_ = os.Remove(badLLMPath)
	_ = os.Remove(filepath.Join(evalOutDir, "attestation.json"))

	// Reject tampered packet_sha256.
	badHashPath := writeSub("bad_hash.json", eval.HumanEvalSubmission{
		SchemaVersion: eval.HumanEvalPacketSchemaVersion,
		PacketID:      pkt.PacketID,
		PacketSHA256:  strings.Repeat("0", 64),
		BlindArmID:    pkt.Arms[0].BlindArmID,
		EvaluatorType: "human",
		EvaluatorID:   "eng-alice",
		EvaluatedAt:   time.Now().UTC().Format(time.RFC3339),
		Scores: map[string]any{
			"business_workflow_accuracy": 4,
		},
	})
	attestSubs([]string{"eng-alice"})
	if _, err := eval.ImportAndScoreHumanEval(evalOutDir, 1); err == nil || !strings.Contains(err.Error(), "does not match canonical packet hash") {
		t.Fatalf("expected ImportAndScoreHumanEval to reject tampered packet_sha256, got %v", err)
	}
	_ = os.Remove(badHashPath)
	_ = os.Remove(filepath.Join(evalOutDir, "attestation.json"))

	// Write 2 overlapping valid human evaluators across all 3 blinded arms.
	raters := []struct {
		id         string
		baseLikert int
	}{
		{id: "eng-alice", baseLikert: 4},
		{id: "eng-bob", baseLikert: 5},
	}
	for _, rater := range raters {
		for _, arm := range pkt.Arms {
			trueArm := keyMap.Packets[pkt.PacketID][arm.BlindArmID]
			ratings := make([]eval.HumanEvalItemRating, 0, len(arm.Items))
			for idx, it := range arm.Items {
				isFP := trueArm == "static_only" && idx == 0
				verdict := "valid_useful"
				if isFP {
					verdict = "false_positive"
				}
				ratings = append(ratings, eval.HumanEvalItemRating{
					ItemRef:       it.ItemRef,
					Verdict:       verdict,
					Useful:        !isFP,
					Actionable:    !isFP,
					EvidenceValid: true,
					FalsePositive: isFP,
				})
			}
			var missed []string
			if trueArm == "static_only" {
				missed = []string{"Missed cross-service invoice reconciliation edge case"}
			}
			writeSub(fmt.Sprintf("%s_%s.json", rater.id, arm.BlindArmID), eval.HumanEvalSubmission{
				SchemaVersion: eval.HumanEvalPacketSchemaVersion,
				PacketID:      pkt.PacketID,
				PacketSHA256:  pkt.PacketSHA256,
				BlindArmID:    arm.BlindArmID,
				EvaluatorType: "human",
				EvaluatorID:   rater.id,
				EvaluatedAt:   time.Now().UTC().Format(time.RFC3339),
				Scores: map[string]any{
					"requirement_omission_relevance": rater.baseLikert,
					"business_workflow_accuracy":     rater.baseLikert,
					"architecture_tradeoff_quality":  4,
					"recommendation_actionability":   rater.baseLikert,
					"false_positive_burden":          4,
				},
				ItemRatings:             ratings,
				MissedIssueDescriptions: missed,
				PreferredBlindArmID:     multiBlindID,
			})
		}
	}
	attestSubs([]string{"eng-alice", "eng-bob"})

	// F-002: Tampering sealed/arm_key_map.json (swapping two arms) MUST fail closed even with valid attested submissions.
	{
		var swappedMap eval.HumanEvalKeyMap
		_ = json.Unmarshal(keyMapRaw, &swappedMap)
		m := swappedMap.Packets[pkt.PacketID]
		m["arm_a"], m["arm_b"] = m["arm_b"], m["arm_a"]
		swappedBytes, _ := json.MarshalIndent(swappedMap, "", "  ")
		if err := os.WriteFile(expSum.KeyMapPath, swappedBytes, 0o600); err != nil {
			t.Fatalf("write swapped key map: %v", err)
		}
		if _, err := eval.ImportAndScoreHumanEval(evalOutDir, 2); err == nil || !strings.Contains(strings.ToLower(err.Error()), "commitment mismatch") {
			t.Fatalf("expected commitment mismatch on tampered sealed/arm_key_map.json, got %v", err)
		}
		if err := os.WriteFile(expSum.KeyMapPath, keyMapRaw, 0o600); err != nil {
			t.Fatalf("restore sealed key map: %v", err)
		}
	}

	heRep, err := eval.ImportAndScoreHumanEval(evalOutDir, 2)
	if err != nil {
		t.Fatalf("ImportAndScoreHumanEval valid 2-rater set failed: %v", err)
	}
	if !heRep.Executed || heRep.Status != "completed" || heRep.UniqueEvaluators != 2 || heRep.SubmissionsCount != 6 {
		t.Fatalf("unexpected HumanEvaluationReport status/counts: %+v", heRep)
	}
	if heRep.ProvenanceMode != eval.HumanEvalProvenanceModeOperatorAttested || heRep.AttestedBy != "e2e-lead-operator" || heRep.AttestedAt == "" || !heRep.EnrolledRosterUsed {
		t.Fatalf("expected operator-attested provenance metadata on E2E HumanEvaluationReport, got %+v", heRep)
	}
	if !heRep.InterRaterApplicable || heRep.InterRaterAgreement <= 0.5 {
		t.Fatalf("expected InterRaterApplicable=true with positive agreement, got applicable=%t agr=%.4f",
			heRep.InterRaterApplicable, heRep.InterRaterAgreement)
	}
	if heRep.HumanLoggedFNCount != 2 {
		t.Fatalf("expected HumanLoggedFNCount=2, got %d", heRep.HumanLoggedFNCount)
	}
	for _, armName := range wantArms {
		am, ok := heRep.ByArm[armName]
		if !ok {
			t.Fatalf("missing unblinded arm %q in ByArm: %+v", armName, heRep.ByArm)
		}
		if am.SubmissionsCount != 2 || am.EvaluatedPackets != 1 {
			t.Fatalf("unexpected arm %q counts: %+v", armName, am)
		}
	}
	if heRep.ByArm["static_only"].FalsePositiveRate <= 0 {
		t.Fatalf("expected non-zero FPR on static_only arm, got %+v", heRep.ByArm["static_only"])
	}
	if heRep.ByArm["multi_model"].UsefulItemRate != 1.0 || heRep.ByArm["multi_model"].WinRate != 1.0 || heRep.ByArm["multi_model"].WinCount != 2 {
		t.Fatalf("expected multi_model UsefulItemRate=1.0 WinRate=1.0 WinCount=2, got %+v", heRep.ByArm["multi_model"])
	}
}

// =============================================================================
// Scenario 6: Exact 11 MCP Tools over Stdio, F-014 Compact JSON Contract,
//             F-007 4-Bucket/Legacy Fields & CLI Top-Down Redaction
// =============================================================================

func TestPhase8E2E_MCPCompactContractAndCLITopDownRedaction(t *testing.T) {
	p8IsolateEnv(t)
	ctx := context.Background()

	// -------------------------------------------------------------------------
	// Part A: Exact 11 MCP Tools over Stdio & F-014 Compact JSON Contract
	// -------------------------------------------------------------------------
	t.Run("mcp_11_tools_f014_compact_and_f007_four_bucket", func(t *testing.T) {
		ws := filepath.Join(t.TempDir(), "phase8_mcp_compact")
		p8WriteFile(t, ws, "go.mod", "module example.com/p8mcp\n\ngo 1.24\n")
		p8WriteFile(t, ws, "README.md", "# P8 MCP Service\n\n- Support automated settlement reconciliation export.\n")

		// Generate 7 modules so business_workflows exceeds orchestrator compact caps (>5 entities,
		// >5 transitions, >4 workflows, >5 gaps) and exercises concise evidence_refs.
		for i := 1; i <= 7; i++ {
			mod := fmt.Sprintf("svc%02d", i)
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

func (r *Repo%02d) SaveOrder(o *Order%02d) error { return nil }

func HandleOrder%02d(w http.ResponseWriter, r *http.Request) {
	repo := &Repo%02d{}
	o := &Order%02d{ID: "ord_%02d", Status: StatusPending}
	o.Status = StatusPaid
	o.Status = StatusShipped
	_ = repo.SaveOrder(o)
	w.WriteHeader(http.StatusOK)
}
`, mod, i, i, i, i, i, i, i, i, i, i, i, i, i, i)
			p8WriteFile(t, ws, fmt.Sprintf("%s/order.go", mod), src)
		}

		// Mock provider returns a valid model discovery item with >3 evidence_refs and all 4-bucket metadata
		// so compact JSON verifies: cost_ledger.entries, graph_summary.deny_policy_digest,
		// model_reasoning.novelty_key, concise evidence_refs (<=3), and F-007 4-bucket + legacy fields!
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			content := `{
  "opportunities": [
    {
      "id": "mod_disc_compact_1",
      "title": "Unify shared order handler validation middleware across services",
      "perspective": "product_opportunities",
      "recommendation_bucket": "product_opportunity",
      "epistemic_tier": "INFERRED",
      "what_is_missing": "Repeated order handlers duplicate status transition logic without shared middleware.",
      "why_it_matters": "Centralizing validation guarantees consistent API semantics across all service endpoints.",
      "problem": "Multiple svc handlers duplicate transition and persistence handling.",
      "impact_scope": "Services svc01 through svc05 handlers.",
      "why_worth_handling": "Reduces duplicated handler defects and enables consistent observability.",
      "evidence_refs": ["svc01/order.go:24", "svc02/order.go:24", "svc03/order.go:24", "svc04/order.go:24", "svc05/order.go:24"],
      "recommended_solution": "Extract a shared order processing helper used across svc01..svc05 HTTP handlers.",
      "alternatives": [
        "Extract a shared internal/orderflow helper package",
        "Generate handler wrappers from a shared service interface"
      ],
      "estimated_cost": "Medium (1-2 days across service handlers)",
      "potential_side_effects": [
        "Shared helper requires careful versioning when individual services diverge"
      ],
      "verification_method": "Run go test -race ./svc01/... ./svc02/... verifying identical status codes",
      "user_value": 4,
      "engineering_impact": 4,
      "implementation_cost": 2,
      "technical_risk": 1,
      "confidence": 0.85
    }
  ],
  "evolution_risks": [
    {
      "id": "mod_risk_compact_1",
      "title": "Divergent handler state transitions as service count grows",
      "perspective": "extensibility",
      "recommendation_bucket": "speculative_idea",
      "evolution_category": "maintainability",
      "epistemic_tier": "SPECULATIVE",
      "what_is_missing": "No shared contract constrains state enum evolution across services.",
      "why_it_matters": "Future workflow additions may drift between sibling service modules.",
      "problem": "Per-service duplicated enums risk behavioral drift over time.",
      "impact_scope": "All svcXX modules.",
      "why_worth_handling": "Prevents gradual divergence across service packages.",
      "evidence_refs": ["svc01/order.go:5", "svc02/order.go:5", "svc03/order.go:5", "svc04/order.go:5"],
      "recommended_solution": "Consider consolidating shared order lifecycle types once schemas stabilize.",
      "alternatives": [
        "Document shared state invariants in a central contract package"
      ],
      "estimated_cost": "Medium (1-2 days)",
      "potential_side_effects": [
        "Shared domain package creates cross-service coupling"
      ],
      "verification_method": "Add contract tests checking enum compatibility across services",
      "user_value": 2,
      "engineering_impact": 3,
      "implementation_cost": 2,
      "technical_risk": 2,
      "confidence": 0.60
    }
  ]
}`
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"finish_reason": "stop",
					"message":       map[string]any{"role": "assistant", "content": content},
				}},
				"usage": map[string]any{"prompt_tokens": 150, "completion_tokens": 110, "total_tokens": 260},
			})
		}))
		defer srv.Close()

		sessDir := t.TempDir()
		cfg := config.DefaultConfig()
		cfg.Providers["mock-openai"] = config.ProviderConfig{
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL + "/v1",
			APIKey:                "sk-p8-mcp-openai",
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
				Pricing:   &types.ModelPricing{InputPer1M: 2.0, OutputPer1M: 8.0},
			},
		}
		svc, _ := p8NewService(t, cfg, sessDir)
		mcpSrv := mcp.NewServer(svc, "2.0.0-p8")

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

		var cleanupOnce sync.Once
		t.Cleanup(func() {
			cleanupOnce.Do(func() {
				_ = inW.Close()
				serveCancel()
				_, _ = io.Copy(io.Discard, reader)
				<-serveDone
			})
		})

		sendRPC := func(id int, method string, params any) map[string]any {
			t.Helper()
			req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method}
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
				if gotID := strings.TrimSpace(fmt.Sprintf("%v", msg["id"])); gotID != wantID {
					t.Fatalf("rpc response id=%q, want %q", gotID, wantID)
				}
				return msg
			}
		}

		decodeProject := func(frame map[string]any) (transport.ProjectResponse, map[string]any) {
			t.Helper()
			if frame["error"] != nil {
				t.Fatalf("JSON-RPC error: %+v", frame["error"])
			}
			res := frame["result"].(map[string]any)
			if isErr, _ := res["isError"].(bool); isErr {
				t.Fatalf("MCP tool returned isError=true: %+v", res)
			}
			txt := res["content"].([]any)[0].(map[string]any)["text"].(string)
			var pr transport.ProjectResponse
			if err := json.Unmarshal([]byte(txt), &pr); err != nil {
				t.Fatalf("unmarshal ProjectResponse: %v\nraw=%s", err, txt)
			}
			var rawObj map[string]any
			if err := json.Unmarshal([]byte(txt), &rawObj); err != nil {
				t.Fatalf("unmarshal raw ProjectResponse map: %v", err)
			}
			return pr, rawObj
		}

		// 1. initialize + tools/list -> assert EXACT 11 tools.
		initResp := sendRPC(1, "initialize", map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "claude-code", "version": "1.0"},
		})
		if initResp["error"] != nil {
			t.Fatalf("MCP initialize failed: %+v", initResp["error"])
		}
		listResp := sendRPC(2, "tools/list", nil)
		rawTools := listResp["result"].(map[string]any)["tools"].([]any)
		gotTools := make([]string, 0, len(rawTools))
		for _, rt := range rawTools {
			gotTools = append(gotTools, rt.(map[string]any)["name"].(string))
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

		// 2. Compact `understand` -> verifies compacted business_workflows and trimmed deny_policy_digest (Batch 2 F-003).
		undCompact, _ := decodeProject(sendRPC(3, "tools/call", map[string]any{
			"name": "verify_project",
			"arguments": map[string]any{
				"action":         "understand",
				"workspace_path": ws,
				"disable_model":  true,
				"detail":         "compact",
			},
		}))
		if undCompact.GraphSummary == nil || strings.TrimSpace(undCompact.GraphSummary.DenyPolicyDigest) != "" {
			t.Fatalf("compact understand must omit graph_summary.deny_policy_digest: %+v", undCompact.GraphSummary)
		}
		if undCompact.Understanding == nil || undCompact.Understanding.BusinessWorkflows == nil {
			t.Fatalf("compact understand missing BusinessWorkflows")
		}
		bw := undCompact.Understanding.BusinessWorkflows
		if len(bw.Entities) > 5 || len(bw.StateTransitions) > 5 || len(bw.Workflows) > 4 || len(bw.Gaps) > 5 {
			t.Fatalf("compact understand did not bound business_workflows (<=5,<=5,<=4,<=5): got (%d,%d,%d,%d)",
				len(bw.Entities), len(bw.StateTransitions), len(bw.Workflows), len(bw.Gaps))
		}

		// 3. Compact `discover` with use_model=true -> verifies Batch 2 F-003 compact trimming
		//    (cost_ledger.entries, graph_summary.deny_policy_digest, model_reasoning.novelty_key omitted in compact),
		//    concise evidence_refs (<=3), AND F-007 4-bucket & legacy fields; then verifies `detail="full"` retains all 3!
		discCompact, rawDisc := decodeProject(sendRPC(4, "tools/call", map[string]any{
			"name": "verify_project",
			"arguments": map[string]any{
				"action":          "discover",
				"workspace_path":  ws,
				"use_model":       true,
				"caller_family":   "anthropic",
				"models":          []string{"openai-rev"},
				"cost_budget_usd": 0.50,
				"detail":          "compact",
			},
		}))
		if discCompact.CostLedger == nil || len(discCompact.CostLedger.Entries) != 0 || discCompact.CostLedger.SpentUSD <= 0 {
			t.Fatalf("compact discover must trim cost_ledger.entries while keeping aggregate totals: %+v", discCompact.CostLedger)
		}
		if discCompact.GraphSummary == nil || strings.TrimSpace(discCompact.GraphSummary.DenyPolicyDigest) != "" {
			t.Fatalf("compact discover must omit graph_summary.deny_policy_digest: %+v", discCompact.GraphSummary)
		}
		if discCompact.ModelReasoning == nil || strings.TrimSpace(discCompact.ModelReasoning.NoveltyKey) != "" {
			t.Fatalf("compact discover must omit model_reasoning.novelty_key: %+v", discCompact.ModelReasoning)
		}
		if discCompact.DiscoverySummary == nil {
			t.Fatalf("F-007 violation: compact discover missing discovery_summary")
		}
		ds := discCompact.DiscoverySummary
		if ds.OptionalImprovements != ds.ValuableImprovements+ds.ProductOpportunities {
			t.Fatalf("F-007 violation: OptionalImprovements(%d) != Valuable(%d)+Product(%d)",
				ds.OptionalImprovements, ds.ValuableImprovements, ds.ProductOpportunities)
		}
		// Verify JSON wire keys for F-007 4-bucket and legacy fields exist on the compact payload.
		dsRaw, ok := rawDisc["discovery_summary"].(map[string]any)
		if !ok {
			t.Fatalf("missing discovery_summary JSON object in compact payload")
		}
		for _, k := range []string{"mandatory_corrections", "optional_improvements", "valuable_improvements", "product_opportunities", "speculative_ideas"} {
			if _, exists := dsRaw[k]; !exists {
				t.Fatalf("F-007 violation: compact discovery_summary JSON missing key %q: %+v", k, dsRaw)
			}
		}
		// Verify concise evidence_refs (<=3) and preserved bucket/action_tier on compacted opportunities.
		for _, opp := range append(append([]types.DiscoveryOpportunity(nil), discCompact.Opportunities...), discCompact.EvolutionRisks...) {
			if len(opp.EvidenceRefs) > 3 {
				t.Fatalf("F-014 violation: compact opportunity %q exceeded concise evidence_refs cap (<=3): %v", opp.ID, opp.EvidenceRefs)
			}
			if !opp.Bucket.IsValid() || !opp.ActionTier.IsValid() {
				t.Fatalf("F-007 violation: compact opportunity %q missing valid bucket/action_tier: bucket=%q tier=%q", opp.ID, opp.Bucket, opp.ActionTier)
			}
		}

		// Verify `detail="full"` retains cost_ledger.entries, graph_summary.deny_policy_digest, and model_reasoning.novelty_key.
		discFull, _ := decodeProject(sendRPC(5, "tools/call", map[string]any{
			"name": "verify_project",
			"arguments": map[string]any{
				"action":          "discover",
				"workspace_path":  ws,
				"objective":       "Verify full detail retains telemetry fields",
				"use_model":       true,
				"caller_family":   "anthropic",
				"models":          []string{"openai-rev"},
				"cost_budget_usd": 0.50,
				"detail":          "full",
			},
		}))
		if discFull.CostLedger == nil || len(discFull.CostLedger.Entries) < 1 {
			t.Fatalf("full discover must retain cost_ledger.entries: %+v", discFull.CostLedger)
		}
		if discFull.GraphSummary == nil || strings.TrimSpace(discFull.GraphSummary.DenyPolicyDigest) == "" {
			t.Fatalf("full discover must retain graph_summary.deny_policy_digest: %+v", discFull.GraphSummary)
		}
		if discFull.ModelReasoning == nil || strings.TrimSpace(discFull.ModelReasoning.NoveltyKey) == "" {
			t.Fatalf("full discover must retain model_reasoning.novelty_key: %+v", discFull.ModelReasoning)
		}
	})

	// -------------------------------------------------------------------------
	// Part B: CLI Top-Down Developer Summary Ordering, 4-Bucket Rendering &
	//         Zero Secret Leakage Across Text and --json
	// -------------------------------------------------------------------------
	t.Run("cli_top_down_developer_summary_four_buckets_and_redaction", func(t *testing.T) {
		const (
			ownerGHP = "ghp_Phase8E2ECLIOwnerSecret1234567890"
			docSK    = "sk-proj-Phase8E2ECLIDocSecret1234567890AB"
			wfAIZA   = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeP8"
		)
		secrets := []string{ownerGHP, docSK, wfAIZA}

		ws := filepath.Join(t.TempDir(), "phase8_cli_topdown")
		p8WriteFile(t, ws, "go.mod", "module example.com/p8cli\n\ngo 1.24\n")
		p8WriteFile(t, ws, "README.md", "# P8 CLI Demo\n\n- Export signed audit bundle archives on demand.\n")
		p8WriteFile(t, ws, ".github/CODEOWNERS", fmt.Sprintf("orders/* @orders-team %s\n", ownerGHP))
		p8WriteFile(t, ws, "orders/doc.go", fmt.Sprintf("// Package orders processes billing using %s.\npackage orders\n", docSK))
		p8WriteFile(t, ws, "orders/order.go", fmt.Sprintf(`package orders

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
		// Internal rich domain module without HTTP entrypoint triggers product_opportunity bucket.
		p8WriteFile(t, ws, "analytics/metrics.go", `package analytics

type MetricSnapshot struct {
	Name  string
	Value int
}

func ComputeDaily(v int) MetricSnapshot   { return MetricSnapshot{Name: "daily", Value: v} }
func ComputeWeekly(v int) MetricSnapshot  { return MetricSnapshot{Name: "weekly", Value: v * 7} }
func ComputeMonthly(v int) MetricSnapshot { return MetricSnapshot{Name: "monthly", Value: v * 30} }
`)

		sessDir := t.TempDir()
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)

		assertNoSecrets := func(label, out, errOut string) {
			t.Helper()
			combined := out + "\n" + errOut
			for _, sec := range secrets {
				if strings.Contains(combined, sec) {
					t.Fatalf("%s leaked raw secret %q!\nstdout:\n%s\nstderr:\n%s", label, sec, out, errOut)
				}
			}
		}

		// 1. Text mode `crossverify project discover --disable-model`: verify top-down Developer Summary ordering,
		//    4-bucket Prioritized Conclusions rendering, and zero secret leakage.
		var discTextOut, discTextErr bytes.Buffer
		if code := cli.Run(ctx, []string{"project", "discover", "-w", ws, "--sessions-dir", sessDir, "--disable-model"}, nil, &discTextOut, &discTextErr); code != 0 {
			t.Fatalf("cli project discover text exited %d: stderr=%s", code, discTextErr.String())
		}
		textStr := discTextOut.String()
		assertNoSecrets("cli_discover_text", textStr, discTextErr.String())

		idxAction := strings.Index(textStr, "Project Action:")
		idxDevSum := strings.Index(textStr, "Developer Summary:")
		idxBuckets := strings.Index(textStr, "Prioritized Conclusions: Mandatory Corrections=")
		idxRanking := strings.Index(textStr, "Ranking Summary:")
		idxFooter := strings.Index(textStr, "Workspace Hash:")
		if idxAction < 0 || idxDevSum < 0 || idxBuckets < 0 || idxRanking < 0 || idxFooter < 0 {
			t.Fatalf("missing expected top-down sections in CLI discover text output:\n%s", textStr)
		}
		if !(idxAction < idxDevSum && idxDevSum < idxBuckets && idxBuckets < idxRanking && idxRanking < idxFooter) {
			t.Fatalf("CLI text output violated top-down Developer Summary ordering: action=%d devSum=%d buckets=%d ranking=%d footer=%d\n%s",
				idxAction, idxDevSum, idxBuckets, idxRanking, idxFooter, textStr)
		}
		for _, wantBucketText := range []string{
			"Mandatory Corrections=",
			"Valuable Improvements=",
			"Product Opportunities=",
			"Speculative Ideas=",
		} {
			if !strings.Contains(textStr, wantBucketText) {
				t.Fatalf("CLI discover text missing 4-bucket token %q:\n%s", wantBucketText, textStr)
			}
		}

		// 2. JSON mode `crossverify project discover --disable-model --json`: verify valid JSON,
		//    4-bucket + legacy counts, and zero secret leakage.
		var discJSONOut, discJSONErr bytes.Buffer
		if code := cli.Run(ctx, []string{"project", "discover", "-w", ws, "--sessions-dir", sessDir, "--disable-model", "--json"}, nil, &discJSONOut, &discJSONErr); code != 0 {
			t.Fatalf("cli project discover json exited %d: stderr=%s", code, discJSONErr.String())
		}
		assertNoSecrets("cli_discover_json", discJSONOut.String(), discJSONErr.String())
		var discParsed transport.ProjectResponse
		if err := json.Unmarshal(discJSONOut.Bytes(), &discParsed); err != nil {
			t.Fatalf("unmarshal CLI discover JSON: %v\n%s", err, discJSONOut.String())
		}
		if discParsed.DiscoverySummary == nil {
			t.Fatalf("CLI discover JSON missing DiscoverySummary")
		}
		if discParsed.DiscoverySummary.OptionalImprovements != discParsed.DiscoverySummary.ValuableImprovements+discParsed.DiscoverySummary.ProductOpportunities {
			t.Fatalf("CLI discover JSON violated legacy bucket sum invariant: %+v", discParsed.DiscoverySummary)
		}

		// 3. Text & JSON mode `crossverify project understand`: explicitly confirm secrets in CODEOWNERS,
		//    doc.go, and order.go are actively redacted with sandbox.RedactionMarker and never leaked!
		for _, asJSON := range []bool{false, true} {
			args := []string{"project", "understand", "-w", ws, "--sessions-dir", sessDir, "--disable-model"}
			label := "cli_understand_text"
			if asJSON {
				args = append(args, "--json")
				label = "cli_understand_json"
			}
			var outBuf, errBuf bytes.Buffer
			if code := cli.Run(ctx, args, nil, &outBuf, &errBuf); code != 0 {
				t.Fatalf("%s exited %d: stderr=%s", label, code, errBuf.String())
			}
			assertNoSecrets(label, outBuf.String(), errBuf.String())
			if !strings.Contains(outBuf.String(), sandbox.RedactionMarker) {
				t.Fatalf("%s expected redaction marker %s in output:\n%s", label, sandbox.RedactionMarker, outBuf.String())
			}
			if !asJSON {
				idxDev := strings.Index(outBuf.String(), "Developer Summary:")
				idxUnd := strings.Index(outBuf.String(), "\nUnderstanding:")
				if idxDev < 0 || idxUnd < 0 || idxDev >= idxUnd {
					t.Fatalf("%s expected top-down Developer Summary before Understanding section (dev=%d und=%d):\n%s",
						label, idxDev, idxUnd, outBuf.String())
				}
			}
		}
	})
}
