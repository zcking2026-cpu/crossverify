package intel

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func wfSetupWorkspaceWithDeny(t *testing.T, denyGlobs []string, files map[string]string) (*sandbox.Sandbox, *types.ProjectKnowledgeGraph, string) {
	t.Helper()
	ws := t.TempDir()
	for rel, body := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	sb, err := sandbox.New(ws, nil, denyGlobs)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_wf_phase8",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	return sb, g, ws
}

func wfFindAllGaps(gaps []types.BusinessWorkflowGap, kind types.BusinessWorkflowGapKind) []types.BusinessWorkflowGap {
	var out []types.BusinessWorkflowGap
	for _, g := range gaps {
		if g.Kind == kind {
			out = append(out, g)
		}
	}
	return out
}

func TestPhase8AbsenceCeilingDiscardedErrorPrecisionAndBoundaries(t *testing.T) {
	// F-001: Absence-derived missing_state_transition MUST NEVER be CONFIRMED,
	// carries explicit uncertainty, and abstains on reflection/setattr dynamic writers.
	t.Run("missing_state_transition_absence_ceiling_and_reflect_abstention", func(t *testing.T) {
		sbPos, gPos, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8abs\n\ngo 1.22\n",
			"orders/order.go": `package orders

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}
`,
		})
		wfPos := AnalyzeBusinessWorkflows(sbPos, gPos, nil)
		gap, ok := wfFindGap(wfPos.Gaps, types.WorkflowGapMissingStateTransition)
		if !ok {
			t.Fatalf("expected missing_state_transition gap, got gaps=%+v abstained=%+v", wfPos.Gaps, wfPos.AbstainedDetectors)
		}
		if gap.EpistemicTier != types.EpistemicStronglySupported {
			t.Fatalf("F-001 violation: absence-derived missing_state_transition must cap at STRONGLY_SUPPORTED, got %s", gap.EpistemicTier)
		}
		if len(gap.Uncertainties) == 0 || !strings.Contains(strings.ToLower(strings.Join(gap.Uncertainties, " ")), "absence") {
			t.Fatalf("expected explicit uncertainty marker on absence gap, got %+v", gap.Uncertainties)
		}
		if gap.WorkflowID == "" {
			t.Fatalf("expected WorkflowID populated on missing_state_transition gap, got empty")
		}

		// Reflection mutation in same module MUST suppress missing_state_transition and abstain cleanly.
		sbReflect, gReflect, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8reflect\n\ngo 1.22\n",
			"orders/order.go": `package orders

import "reflect"

type OrderStatus string

const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func CreateOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}

func DynamicPatch(o *Order, target string) {
	reflect.ValueOf(o).Elem().FieldByName("Status").SetString(target)
}
`,
		})
		wfRefl := AnalyzeBusinessWorkflows(sbReflect, gReflect, nil)
		if gFound, has := wfFindGap(wfRefl.Gaps, types.WorkflowGapMissingStateTransition); has {
			t.Fatalf("expected reflect.SetString to suppress missing_state_transition, got %+v", gFound)
		}
		if wfRefl.ScanCoverage == nil || wfRefl.ScanCoverage.DynamicCallCount == 0 {
			t.Fatalf("expected ScanCoverage.DynamicCallCount > 0 on reflect call, got %+v", wfRefl.ScanCoverage)
		}
		if wfRefl.ScanCoverage.AbstainedByDetector[string(types.WorkflowGapMissingStateTransition)] == "" {
			t.Fatalf("expected AbstainedByDetector[missing_state_transition] reason, got %+v", wfRefl.ScanCoverage.AbstainedByDetector)
		}
	})

	// F-002: Go discarded error precision (_ = call(...)) + TS/Py caps + Sub-path 2b.
	t.Run("incomplete_failure_handling_f002_error_slot_shadowing_and_subpath2b", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8err\n\ngo 1.22\n",
			"billing/svc.go": `package billing

import (
	"fmt"
	"io"
	"os"
	osalias "os"
)

type Store interface {
	Save(id string) error
}

type Order struct {
	ID     string
	Status string
}

type FakeOS struct{}
func (FakeOS) WriteFile(name string, data []byte, perm int) error { return nil }

func saveLocal(id string) error { return nil }
func saveWithCount(id string) (int, error) { return 1, nil }
func saveReturningValueAndErr(id string) (string, error) { return id, nil }
func pureIntCompute(id string) (int, bool) { return len(id), true }

func ConfirmedStdlibAndSamePkg(w io.Writer, store Store, id string) {
	_ = saveLocal(id)
	_, _ = fmt.Fprintf(w, "%s", id)
	_, _ = saveWithCount(id)
	_ = store.Save(id)
	_ = os.TempDir()
}

func ShadowedOrAliased(id string) {
	_ = osalias.WriteFile("a.txt", []byte(id), 0o644)
	os := FakeOS{}
	_ = os.WriteFile("b.txt", []byte(id), 0)
}

func NonErrorSlotClean(id string) error {
	_, err := fmt.Fprintf(io.Discard, "%s", id)
	_, ok := pureIntCompute(id)
	_ = ok
	_, err2 := saveReturningValueAndErr(id)
	if err != nil {
		return err
	}
	return err2
}

func MutateThenUncheckedSave(store Store, o *Order) {
	o.Status = "paid"
	store.Save(o.ID)
}
`,
			"billing/concrete_mut.go": `package billing

type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }

func MutateThenUncheckedConcrete(repo *Repo, o *Order) {
	o.Status = "paid"
	repo.SaveOrder(o.ID)
}
`,
			"web/handler.ts": `export async function saveClient(repo: any): Promise<void> {
  try {
    await repo.save({ id: "1" });
  } catch (err) {}
}
`,
			"py/job.py": `def run_job(repo):
    try:
        repo.save({"id": "1"})
    except ValueError as err:
        pass
`,
		})

		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		allErrGaps := wfFindAllGaps(wf.Gaps, types.WorkflowGapIncompleteFailureHandling)
		if len(allErrGaps) == 0 {
			t.Fatalf("expected incomplete_failure_handling gaps, got none")
		}

		confirmedCount := 0
		aliasedOrShadowCapped := 0
		sawNonErrorFalsePos := false
		sawMutConcrete := false
		sawTS := false
		sawPy := false
		for _, gap := range allErrGaps {
			ref := gap.EvidenceRefs[0]
			if strings.HasPrefix(ref, "billing/svc.go:") {
				switch {
				case strings.Contains(gap.Title, "ConfirmedStdlibAndSamePkg"):
					if gap.EpistemicTier != types.EpistemicConfirmed {
						t.Fatalf("expected ConfirmedStdlibAndSamePkg gap to be CONFIRMED, got %s (%+v)", gap.EpistemicTier, gap)
					}
					confirmedCount++
				case strings.Contains(gap.Title, "ShadowedOrAliased"):
					if gap.EpistemicTier != types.EpistemicStronglySupported {
						t.Fatalf("expected shadowed/aliased _ = call to cap at STRONGLY_SUPPORTED (< CONFIRMED), got %s (%+v)", gap.EpistemicTier, gap)
					}
					aliasedOrShadowCapped++
				case strings.Contains(gap.Title, "NonErrorSlotClean"):
					sawNonErrorFalsePos = true
				case strings.Contains(gap.Title, "MutateThenUncheckedSave"):
					// MutateThenUncheckedSave uses an interface `Store` without direct abstention blocking? Wait: interface call abstains Sub-path 2b cleanly!
					t.Fatalf("expected MutateThenUncheckedSave (interface Store) to abstain on Sub-path 2b, got %+v", gap)
				}
			}
			if strings.HasPrefix(ref, "billing/concrete_mut.go:") && strings.Contains(gap.ID, ":mut:") {
				sawMutConcrete = true
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("F-001 violation: absence-derived Sub-path 2b gap must NEVER be CONFIRMED, got %+v", gap)
				}
			}
			if strings.HasPrefix(ref, "web/handler.ts:") {
				sawTS = true
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("INV-13 violation: TS empty_catch must stay below CONFIRMED, got %+v", gap)
				}
			}
			if strings.HasPrefix(ref, "py/job.py:") {
				sawPy = true
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("INV-13 violation: Python except ValueError as err: pass must stay below CONFIRMED, got %+v", gap)
				}
			}
		}
		if confirmedCount != 4 {
			t.Fatalf("expected 4 CONFIRMED discards in ConfirmedStdlibAndSamePkg, got %d (gaps=%+v)", confirmedCount, allErrGaps)
		}
		if aliasedOrShadowCapped != 2 {
			t.Fatalf("expected 2 STRONGLY_SUPPORTED discards in ShadowedOrAliased, got %d (gaps=%+v)", aliasedOrShadowCapped, allErrGaps)
		}
		if sawNonErrorFalsePos {
			t.Fatalf("unexpected incomplete_failure_handling false positive in NonErrorSlotClean: %+v", allErrGaps)
		}
		if !sawMutConcrete {
			t.Fatalf("expected Sub-path 2b gap for MutateThenUncheckedConcrete, got %+v (abstained=%+v)", allErrGaps, wf.AbstainedDetectors)
		}
		if !sawTS || !sawPy {
			t.Fatalf("expected TS (%t) and Python (%t) except ValueError as err: pass gaps, got %+v", sawTS, sawPy, allErrGaps)
		}
	})
}

func TestPhase8AsyncDynamicCustomHTTPAndPythonDecoratorBoundaries(t *testing.T) {
	// 1. Go async goroutines, indirect dynamic calls, custom http.Client{Timeout}, unexported race abstention.
	sbGo, gGo, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p8bnd\n\ngo 1.22\n",
		"svc/flows.go": `package svc

import (
	"net/http"
	"time"
)

type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }
func (r *Repo) ChargeCard(id string) error { return nil }

type Wallet struct {
	Balance int
}

type WalletStore struct{}
func (s *WalletStore) LoadWallet(id string) (*Wallet, error) { return &Wallet{}, nil }
func (s *WalletStore) SaveWallet(w *Wallet) error { return nil }

// Async boundary after a single write MUST abstain on partial_transaction_failure.
func CheckoutAsync(repo *Repo, id string) error {
	if err := repo.SaveOrder(id); err != nil {
		return err
	}
	go func() {
		_ = repo.ChargeCard(id)
	}()
	return nil
}

// Dynamic call handlers[k]() after write MUST set DynamicCallCount and abstain.
func CheckoutDynamic(repo *Repo, handlers map[string]func(string) error, k string, id string) error {
	if err := repo.SaveOrder(id); err != nil {
		return err
	}
	return handlers[k](id)
}

// Custom http.Client WITH Timeout MUST be recognized as timed (no retry_recovery_gap).
type TimedGateway struct {
	client *http.Client
}

func NewTimedGateway() *TimedGateway {
	return &TimedGateway{client: &http.Client{Timeout: 5 * time.Second}}
}

func (g *TimedGateway) NotifyTimeoutOK(url string) error {
	req, _ := http.NewRequest("POST", url, nil)
	resp, err := g.client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Custom http.Client WITHOUT Timeout MUST trigger retry_recovery_gap.
func UntimedCustomClient(url string) error {
	c := &http.Client{}
	req, _ := http.NewRequest("POST", url, nil)
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

// Unexported helper doing RMW without synchronized caller MUST abstain on operation_race_condition.
func unexportedDebit(store *WalletStore, id string, amt int) error {
	w, err := store.LoadWallet(id)
	if err != nil {
		return err
	}
	w.Balance -= amt
	return store.SaveWallet(w)
}
`,
	})
	wfGo := AnalyzeBusinessWorkflows(sbGo, gGo, nil)
	if wfGo.ScanCoverage == nil || wfGo.ScanCoverage.AsyncBoundaryCount == 0 || wfGo.ScanCoverage.DynamicCallCount == 0 {
		t.Fatalf("expected async (%v) and dynamic (%v) counts > 0", wfGo.ScanCoverage.AsyncBoundaryCount, wfGo.ScanCoverage.DynamicCallCount)
	}
	if gap, ok := wfFindGap(wfGo.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
		t.Fatalf("expected CheckoutAsync/CheckoutDynamic NOT to emit partial_transaction_failure, got %+v", gap)
	}
	if wfGo.ScanCoverage.AbstainedByDetector[string(types.WorkflowGapPartialTransactionFailure)] == "" {
		t.Fatalf("expected partial_transaction_failure abstention reason, got %+v", wfGo.ScanCoverage.AbstainedByDetector)
	}
	retryGaps := wfFindAllGaps(wfGo.Gaps, types.WorkflowGapRetryRecoveryGap)
	if len(retryGaps) != 1 || !strings.Contains(retryGaps[0].Title, "UntimedCustomClient") {
		t.Fatalf("expected ONLY UntimedCustomClient retry_recovery_gap (TimedGateway must be clean), got %+v", retryGaps)
	}
	if _, hasRace := wfFindGap(wfGo.Gaps, types.WorkflowGapOperationRaceCondition); hasRace {
		t.Fatalf("expected unexportedDebit without synchronized caller to abstain on operation_race_condition")
	}
	if !wfContainsString(wfGo.AbstainedDetectors, string(types.WorkflowGapOperationRaceCondition)) {
		t.Fatalf("expected operation_race_condition in AbstainedDetectors, got %+v", wfGo.AbstainedDetectors)
	}

	// Verify CheckoutAsync BusinessWorkflow has async step + boundary crossing + below-CONFIRMED tier.
	foundAsyncStep := false
	for _, w := range wfGo.Workflows {
		if strings.Contains(w.Entrypoint, "CheckoutAsync") {
			if w.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("CheckoutAsync workflow with goroutine must cap below CONFIRMED, got %+v", w)
			}
			if !wfContainsString(w.BoundaryCrossings, "async") {
				t.Fatalf("expected async in CheckoutAsync BoundaryCrossings, got %v", w.BoundaryCrossings)
			}
			for _, st := range w.Steps {
				if st.Kind == "async" && st.BoundaryKind == "async" && len(st.Uncertainties) > 0 {
					foundAsyncStep = true
				}
			}
		}
	}
	if !foundAsyncStep {
		t.Fatalf("expected async workflow step with BoundaryKind=async and Uncertainties in CheckoutAsync")
	}

	// 2. Python @decorator inclusion (@transaction.atomic, @tenacity.retry, @idempotent) & TS/Py non-RMW >= comparison.
	sbLang, gLang, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p8pydec\n\ngo 1.22\n",
		"py/orders.py": `@idempotent
@transaction.atomic
def checkout_order(repo, order_id):
    order = repo.load_order(order_id)
    if order.balance >= 10:
        repo.save_order(order)
    repo.save_ledger(order_id)

@tenacity.retry
def dispatch_webhook(url):
    requests.post(url)
`,
		"ts/check.ts": `export function checkBalance(repo: any, id: string): boolean {
  const wallet = repo.findWallet(id);
  if (wallet.balance >= 100) {
    repo.saveAudit(id);
    return true;
  }
  return false;
}
`,
	})
	wfLang := AnalyzeBusinessWorkflows(sbLang, gLang, nil)
	if len(wfLang.Gaps) != 0 {
		t.Fatalf("expected Python @idempotent/@transaction.atomic/@tenacity.retry and >= balance check controls to produce 0 gaps, got %+v", wfLang.Gaps)
	}

	// 3. Hop-depth truncation (>3 hops) abstains in partial_transaction_failure even with 1 write in hops 0..3.
	sbHop, gHop, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p8hop\n\ngo 1.22\n",
		"chain/chain.go": `package chain

type Repo struct{}
func (r *Repo) SaveStep1() error { return nil }
func (r *Repo) SaveDeep() error  { return nil }

func EntryCheckout(r *Repo) error {
	if err := r.SaveStep1(); err != nil {
		return err
	}
	return hop1(r)
}
func hop1(r *Repo) error { return hop2(r) }
func hop2(r *Repo) error { return hop3(r) }
func hop3(r *Repo) error { return hop4(r) }
func hop4(r *Repo) error { return r.SaveDeep() }
`,
	})
	wfHop := AnalyzeBusinessWorkflows(sbHop, gHop, nil)
	if _, hasPT := wfFindGap(wfHop.Gaps, types.WorkflowGapPartialTransactionFailure); hasPT {
		t.Fatalf("expected 4-hop chain truncation to abstain rather than emit partial_transaction_failure")
	}
	if !wfContainsString(wfHop.AbstainedDetectors, string(types.WorkflowGapPartialTransactionFailure)) {
		t.Fatalf("expected partial_transaction_failure abstention on hop truncation, got %v", wfHop.AbstainedDetectors)
	}
	sawTruncatedWF := false
	for _, w := range wfHop.Workflows {
		if strings.Contains(w.Entrypoint, "EntryCheckout") && w.ChainTruncated {
			sawTruncatedWF = true
		}
	}
	if !sawTruncatedWF || wfHop.ScanCoverage == nil || wfHop.ScanCoverage.TruncatedChainCount == 0 {
		t.Fatalf("expected ChainTruncated workflow and TruncatedChainCount > 0, workflows=%+v cov=%+v", wfHop.Workflows, wfHop.ScanCoverage)
	}
}

func TestPhase8SeparateEntityTransitionWorkflowCeilingsF013AndCrossLanguage(t *testing.T) {
	// 1. Verify stale Go AST bug fix (stale -> INFERRED across Entity, Transition, Workflow),
	// cross-entity isolation, interface/edge non-confirmation, and cross-language isolation.
	sb, g, ws := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p8f013\n\ngo 1.22\n",
		"orders/entity.go": `package orders

type OrderStatus string
const (
	StatusPending OrderStatus = "pending"
	StatusPaid    OrderStatus = "paid"
)

type Order struct {
	ID     string
	Status OrderStatus
}

type AuditLog struct {
	ID     string
	Status string
}

func NewOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func PayOrder(o *Order) {
	o.Status = StatusPaid
}

func RecordAudit(a *AuditLog) {
	a.Status = "logged"
}
`,
		"orders/stale.go": `package orders

type Invoice struct {
	ID     string
	Status string
}

func PayInvoice(inv *Invoice) {
	inv.Status = "paid"
}
`,
		"orders/api_entry.go": `package orders

import "net/http"

func HandleCreate(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(200)
}
`,
		"ts/helper.ts": `export function syncState(x: any) { x.status = "ts"; }
`,
		"py/helper.py": `def call_same():
    syncState()
`,
	})

	// Modify orders/stale.go on disk after SyncGraph to make it stale!
	staleDisk := filepath.Join(ws, "orders", "stale.go")
	if err := os.WriteFile(staleDisk, []byte(`package orders

type Invoice struct {
	ID     string
	Status string
}

func PayInvoice(inv *Invoice) {
	inv.Status = "paid_v2"
}
`), 0o644); err != nil {
		t.Fatalf("write stale.go: %v", err)
	}

	// Inject non-authoritative API->HandleCreate EdgeCalls and symbol-level EdgeTests.
	g.Nodes["api:orders/api_entry.go:/create"] = types.KnowledgeNode{
		ID:     "api:orders/api_entry.go:/create",
		Kind:   types.NodeAPI,
		Name:   "/create",
		Module: "orders",
		Path:   "orders/api_entry.go",
	}
	g.Edges = append(g.Edges,
		types.KnowledgeEdge{
			ID:     "edge:api->handle",
			Kind:   types.EdgeCalls,
			FromID: "api:orders/api_entry.go:/create",
			ToID:   "func:orders/api_entry.go:HandleCreate",
			Metadata: map[string]string{
				"extractor":     ExtractorGoAST,
				"authoritative": "false",
			},
		},
		types.KnowledgeEdge{
			ID:     "edge:symtest->pay",
			Kind:   types.EdgeTests,
			FromID: "test:orders/order_test.go:TestPayOrder",
			ToID:   "func:orders/entity.go:PayOrder",
			Metadata: map[string]string{
				"extractor":     ExtractorGoAST,
				"target_kind":   "symbol",
				"authoritative": "false",
			},
		},
	)
	g.Nodes["test:orders/order_test.go:TestPayOrder"] = types.KnowledgeNode{
		ID:     "test:orders/order_test.go:TestPayOrder",
		Kind:   types.NodeTest,
		Name:   "TestPayOrder",
		Module: "orders",
		Path:   "orders/order_test.go",
	}

	wf := AnalyzeBusinessWorkflows(sb, g, nil)

	// Stale Invoice entity, transition, and workflow MUST all cap at INFERRED (fixing stale Go AST bug).
	for _, ent := range wf.Entities {
		if ent.Name == "Invoice" && ent.EpistemicTier != types.EpistemicInferred {
			t.Fatalf("expected stale Go entity Invoice to cap at INFERRED, got %s (%+v)", ent.EpistemicTier, ent)
		}
		if ent.Name == "Order" {
			// Order should NOT be polluted with AuditLog's "logged" state or RecordAudit op!
			if slices.Contains(ent.States, "logged") || slices.Contains(ent.LifecycleOps, "RecordAudit") {
				t.Fatalf("cross-entity pollution leaked AuditLog into Order: %+v", ent)
			}
			// Notice orders module also contains RecordAudit (AuditLog), PayInvoice (stale file), etc.
			// Direct verified Order entity uses OrderStatus enum + NewOrder + PayOrder.
			if ent.EpistemicTier != types.EpistemicConfirmed {
				t.Fatalf("expected directly verified fresh Go entity Order to be CONFIRMED, got %s (%+v)", ent.EpistemicTier, ent)
			}
		}
	}
	for _, tr := range wf.StateTransitions {
		if tr.Entity == "Invoice" && tr.EpistemicTier != types.EpistemicInferred {
			t.Fatalf("expected stale Go transition on Invoice to cap at INFERRED, got %s", tr.EpistemicTier)
		}
		if tr.TriggerSymbol == "PayOrder" && tr.EpistemicTier != types.EpistemicConfirmed {
			t.Fatalf("expected direct Go AST transition PayOrder to be CONFIRMED, got %s", tr.EpistemicTier)
		}
	}
	for _, w := range wf.Workflows {
		if strings.Contains(w.Entrypoint, "PayInvoice") {
			if w.EpistemicTier != types.EpistemicInferred || !w.Stale {
				t.Fatalf("expected stale PayInvoice workflow to be INFERRED and Stale=true, got %+v", w)
			}
		}
		if strings.Contains(w.Entrypoint, "HandleCreate") && w.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("workflow anchored by non-authoritative API EdgeCalls MUST NOT be CONFIRMED, got %+v", w)
		}
		if strings.Contains(w.Entrypoint, "PayOrder") && w.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("workflow with symbol-level non-authoritative EdgeTests MUST NOT be CONFIRMED, got %+v", w)
		}
	}

	// Verify Understanding preserves 4 tiers & never promotes untested module gap to CONFIRMED.
	u, err := BuildUnderstanding(sb, g, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}
	sawStronglyWorkflowClaim := false
	for _, claim := range u.InferredRequirements {
		if strings.Contains(claim.Statement, "PayOrder") && claim.EpistemicTier == types.EpistemicStronglySupported {
			sawStronglyWorkflowClaim = true
		}
	}
	if !sawStronglyWorkflowClaim {
		t.Fatalf("expected STRONGLY_SUPPORTED workflow claim preserved in InferredRequirements, got %+v", u.InferredRequirements)
	}
}

func TestPhase8ScanCoverageDenyStatsUnsupportedParseFailuresAndDiscovery(t *testing.T) {
	sb, g, _ := wfSetupWorkspaceWithDeny(t, []string{"secrets/**", ".env"}, map[string]string{
		"go.mod": "module example.com/p8cov\n\ngo 1.22\n",
		"README.md": `# Docs
- Must keep secrets hidden.
`,
		"secrets/hidden.go": `package secrets
type SecretOrder struct{ Status string }
func LeakyFn() { _ = LeakyFn }
`,
		".env": "API_KEY=sk_live_secret_value_1234567890",
		"orders/order.go": `package orders

type Status string
const (
	StatusPending  Status = "pending"
	StatusPaid     Status = "paid"
	StatusRefunded Status = "refunded"
)

type Order struct { Status Status }

func Pay(o *Order) {
	o.Status = StatusPaid
}
`,
		"rust/engine.rs": `pub fn process_order() {}`,
		"bad/broken.ts": `export function broken(x: any) {
  if (x) {
    return x;
`,
		"bad/broken.py": `def bad_indent(x):
    y = 1
        z = 2
`,
		"clean/err.go": `package clean
type Saver interface{ Save(x string) error }
func SaveItem(s Saver) {
	_ = s.Save("x")
}
`,
	})

	wf := AnalyzeBusinessWorkflows(sb, g, []string{"orders/order.go", "secrets/hidden.go", "bad/broken.ts", "bad/broken.py", "clean/err.go"})
	cov := wf.ScanCoverage
	if cov == nil {
		t.Fatalf("expected ScanCoverage populated")
	}
	if !wf.CoverageIncomplete {
		t.Fatalf("expected CoverageIncomplete=true on denied/unsupported/parse-failed workspace")
	}
	if cov.SkippedByDenyCount == 0 || !cov.DeniedSubtreePruned {
		t.Fatalf("expected SkippedByDenyCount > 0 and DeniedSubtreePruned=true, got %+v", cov)
	}
	if cov.UnsupportedLanguageFileCount != 1 {
		t.Fatalf("expected UnsupportedLanguageFileCount == 1 (.rs only, excluding go.mod/README.md/.env), got %d", cov.UnsupportedLanguageFileCount)
	}
	if cov.ParseFailuresTotal < 2 || cov.ParseFailuresByLanguage["typescript"] == 0 || cov.ParseFailuresByLanguage["python"] == 0 {
		t.Fatalf("expected TS & Python parse failures recorded in ScanCoverage, got total=%d byLang=%+v", cov.ParseFailuresTotal, cov.ParseFailuresByLanguage)
	}
	if cov.ScannedByLanguage["go"] == 0 {
		t.Fatalf("expected ScannedByLanguage[go] > 0, got %+v", cov.ScannedByLanguage)
	}
	for _, w := range wf.Warnings {
		if strings.Contains(w, "secrets/hidden.go") || strings.Contains(w, ".env") {
			t.Fatalf("denied path leaked in ScanCoverage warning: %q", w)
		}
	}
	// Confirmed positive error discard remains reportable even when CoverageIncomplete=true,
	// and workflowGapsToDiscoveryOpportunities populates Bucket + 9 rich fields + F-001 guard.
	if _, hasErr := wfFindGap(wf.Gaps, types.WorkflowGapIncompleteFailureHandling); !hasErr {
		t.Fatalf("expected positive _ = s.Save gap to remain reportable, got %+v", wf.Gaps)
	}

	// Verify discovery_workflow.go populates Bucket + 9 fields and enforces F-001 guard.
	syntheticMap := &types.BusinessWorkflowMap{
		Gaps: []types.BusinessWorkflowGap{
			{
				ID:             "wf:gap:incomplete_failure_handling:clean/err.go:4",
				Kind:           types.WorkflowGapIncompleteFailureHandling,
				Entity:         "Saver",
				Title:          "Discarded error on s.Save in SaveItem",
				Severity:       "high",
				EpistemicTier:  types.EpistemicConfirmed,
				EvidenceRefs:   []string{"clean/err.go:4"},
				RecommendedFix: "Check and return s.Save error.",
			},
			{
				ID:             "wf:gap:missing_state_transition:orders/order.go:Status",
				Kind:           types.WorkflowGapMissingStateTransition,
				Entity:         "Status",
				Title:          "Unused terminal state StatusRefunded",
				Severity:       "medium",
				EpistemicTier:  types.EpistemicConfirmed, // deliberately adversarial CONFIRMED on absence
				EvidenceRefs:   []string{"orders/order.go:3"},
				RecommendedFix: "Add RefundOrder transition.",
			},
			{
				ID:             "wf:gap:partial_transaction_failure:orders/order.go:Pay",
				Kind:           types.WorkflowGapPartialTransactionFailure,
				Entity:         "Order",
				Title:          "Sequential writes without tx",
				Severity:       "high",
				EpistemicTier:  types.EpistemicStronglySupported,
				EvidenceRefs:   []string{"orders/order.go:12"},
				RecommendedFix: "Wrap in BeginTx.",
			},
			{
				ID:             "wf:gap:retry_recovery_gap:orders/order.go:13",
				Kind:           types.WorkflowGapRetryRecoveryGap,
				Entity:         "Order",
				Title:          "Speculative retry enhancement",
				Severity:       "low",
				EpistemicTier:  types.EpistemicSpeculative,
				EvidenceRefs:   []string{"orders/order.go:13"},
				RecommendedFix: "Add backoff.",
			},
		},
	}
	opps := workflowGapsToDiscoveryOpportunities(sb, g, syntheticMap, nil)
	if len(opps) != 4 {
		t.Fatalf("expected 4 discovery opportunities, got %d", len(opps))
	}
	for _, opp := range opps {
		assertNineRecommendationFieldsPopulated(t, opp.ID, opp.Problem, opp.EvidenceRefs, opp.ImpactScope,
			opp.WhyWorthHandling, opp.RecommendedSolution, opp.Alternatives, opp.ImplementationCost,
			opp.EstimatedCost, opp.PotentialSideEffects, opp.VerificationMethod)
		switch {
		case strings.Contains(opp.ID, "incomplete_failure_handling"):
			if opp.Bucket != types.BucketMandatoryCorrection {
				t.Fatalf("expected CONFIRMED incomplete_failure_handling -> BucketMandatoryCorrection, got %s", opp.Bucket)
			}
		case strings.Contains(opp.ID, "missing_state_transition"):
			if opp.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("F-001 violation: discovery_workflow boosted absence gap to CONFIRMED")
			}
		case strings.Contains(opp.ID, "partial_transaction_failure"):
			if opp.Bucket != types.BucketValuableImprovement {
				t.Fatalf("expected STRONGLY_SUPPORTED partial_transaction_failure -> BucketValuableImprovement, got %s", opp.Bucket)
			}
		case strings.Contains(opp.ID, "retry_recovery_gap"):
			if opp.Bucket != types.BucketSpeculativeIdea {
				t.Fatalf("expected SPECULATIVE gap -> BucketSpeculativeIdea, got %s", opp.Bucket)
			}
		}
	}

	// Untested Go module in BuildUnderstanding must never be CONFIRMED (capped at STRONGLY_SUPPORTED).
	sbUndet, gUndet, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p8untested\n\ngo 1.22\n",
		"pkg/billing/bill.go": `package billing
func Charge() error { return nil }
`,
		"pkg/billing/bill_extra.go": `package billing
func Refund() error { return nil }
`,
	})
	u, err := BuildUnderstanding(sbUndet, gUndet, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}
	foundUntested := false
	for _, kg := range u.KnownGaps {
		if strings.Contains(kg.ID, "untested_module") || strings.Contains(kg.Statement, "pkg/billing") {
			foundUntested = true
			if kg.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("F-001 violation: absence-derived untested module KnownGap must NEVER be CONFIRMED, got %+v", kg)
			}
			if kg.EpistemicTier != types.EpistemicStronglySupported {
				t.Fatalf("expected untested module on clean exhaustive Go scan to be STRONGLY_SUPPORTED, got %s", kg.EpistemicTier)
			}
		}
	}
	if !foundUntested {
		t.Fatalf("expected untested_module KnownGap for pkg/billing, got %+v", u.KnownGaps)
	}
}

func TestPhase8GoIdiomaticCleanupAndInfallibleWriterNoFP(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p8cleanup\n\ngo 1.22\n",
		"pkg/auditlog/logger.go": `package auditlog

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"strings"
)

type Logger struct {
	file *os.File
	buf  *bufio.Writer
}

func (l *Logger) Close() error {
	if err := l.buf.Flush(); err != nil {
		_ = l.file.Close()
		return err
	}
	return l.file.Close()
}

func DigestInputs(k, v string) string {
	h := sha256.New()
	_, _ = io.WriteString(h, k)
	_, _ = fmt.Fprintf(h, "=%s\n", v)
	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "%s:%s", k, v)
	var buf bytes.Buffer
	_, _ = fmt.Fprintln(&buf, b.String())
	return buf.String()
}
`,
	})
	wfMap := AnalyzeBusinessWorkflows(sb, g, nil)
	for _, gap := range wfMap.Gaps {
		if gap.Kind == types.WorkflowGapIncompleteFailureHandling {
			t.Fatalf("idiomatic Go error-path Close() and infallible hash/Builder/Buffer writers must not fire incomplete_failure_handling FP: %+v", gap)
		}
	}
}

func TestPhase8Batch1ShadowedLocalTypeIODiscardAliasPySuiteAndFocusCoverage(t *testing.T) {
	// F-001: Block-local TypeSpec shadowing a package-level receiver type MUST withhold CONFIRMED
	// and restore outer package type resolution on scope exit.
	t.Run("f001_shadowed_local_receiver_type_withholds_confirmed", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8f001\n\ngo 1.22\n",
			"billing/shadow.go": `package billing

type innerNonErr struct{}
func (innerNonErr) Save(id string) int { return len(id) }

type Store struct{}
func (Store) Save(id string) error { return nil }

func ShadowedLocalStore(id string) {
	type Store struct{ innerNonErr }
	var s Store
	_ = s.Save(id)
	s2 := Store{}
	_ = s2.Save(id)
}

func ScopedShadowThenPkgStore(pkgStore Store, id string) {
	{
		type Store struct{ innerNonErr }
		var localS Store
		_ = localS.Save(id)
	}
	_ = pkgStore.Save(id)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		allErrGaps := wfFindAllGaps(wf.Gaps, types.WorkflowGapIncompleteFailureHandling)
		sawOuterConfirmed := false
		for _, gap := range allErrGaps {
			if strings.Contains(gap.Title, "ShadowedLocalStore") {
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("F-001 violation: locally shadowed type Store must NOT emit CONFIRMED, got %+v", gap)
				}
			}
			if strings.Contains(gap.Title, "ScopedShadowThenPkgStore") {
				ref := gap.EvidenceRefs[0]
				if strings.HasSuffix(ref, ":21") {
					if gap.EpistemicTier == types.EpistemicConfirmed {
						t.Fatalf("F-001 violation: inner-block shadowed Store call at line 21 must NOT emit CONFIRMED, got %+v", gap)
					}
				}
				if strings.HasSuffix(ref, ":23") {
					if gap.EpistemicTier != types.EpistemicConfirmed {
						t.Fatalf("expected outer pkgStore.Save after scope exit (line 23) to remain CONFIRMED, got %s (%+v)", gap.EpistemicTier, gap)
					}
					sawOuterConfirmed = true
				}
			}
		}
		if !sawOuterConfirmed {
			t.Fatalf("expected CONFIRMED gap for outer pkgStore.Save after shadowed block exits, got gaps=%+v", allErrGaps)
		}
	})

	// F-002: Local alias of io.Discard suppresses FP on io.WriteString/fmt.Fprint*,
	// clears on reassignment (including conditional branch reassignment), and restores on scope exit.
	t.Run("f002_io_discard_local_alias_reassignment_and_scope", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8f002\n\ngo 1.22\n",
			"sink/writer.go": `package sink

import (
	"fmt"
	"io"
	"os"
)

type fakeIO struct {
	Discard *os.File
}

func AliasDiscardClean(id string) {
	w := io.Discard
	_, _ = io.WriteString(w, id)
	var w2 = io.Discard
	_, _ = fmt.Fprintf(w2, "%s", id)
	w3 := w
	_, _ = io.WriteString(w3, id)
}

func AliasDiscardThenReassign(f *os.File, id string) {
	w := io.Discard
	_, _ = io.WriteString(w, id)
	w = f
	_, _ = io.WriteString(w, id)
}

func AliasDiscardConditionalReassign(f *os.File, cond bool, id string) {
	w := io.Discard
	if cond {
		w = f
	}
	_, _ = io.WriteString(w, id)
}

func AliasDiscardScopedShadow(f *os.File, id string) {
	w := io.Discard
	{
		w := f
		_, _ = io.WriteString(w, id)
	}
	_, _ = io.WriteString(w, id)
}

func ShadowedIOImport(f *os.File, id string) {
	io := fakeIO{Discard: f}
	_, _ = fmt.Fprintf(io.Discard, "%s", id)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		allErrGaps := wfFindAllGaps(wf.Gaps, types.WorkflowGapIncompleteFailureHandling)

		gotLines := map[string]bool{}
		for _, gap := range allErrGaps {
			if len(gap.EvidenceRefs) > 0 {
				gotLines[gap.EvidenceRefs[0]] = true
			}
			if strings.Contains(gap.Title, "AliasDiscardClean") {
				t.Fatalf("F-002 violation: io.Discard local alias must NOT emit false positive, got %+v", gap)
			}
		}
		// Line 24 (w := io.Discard; io.WriteString(w, id)) must be clean; line 26 (after w = f) must be caught.
		if gotLines["sink/writer.go:24"] {
			t.Fatalf("F-002 violation: io.Discard alias at line 24 should not fire, got %+v", allErrGaps)
		}
		if !gotLines["sink/writer.go:26"] {
			t.Fatalf("F-002 violation: reassigned w = f at line 26 MUST be caught, got %+v", allErrGaps)
		}
		// Line 34 (after conditional `if cond { w = f }`) must be caught.
		if !gotLines["sink/writer.go:34"] {
			t.Fatalf("F-002 violation: conditionally reassigned w at line 34 MUST be caught, got %+v", allErrGaps)
		}
		// Line 41 (inner block `w := f`) must be caught; line 43 (outer restored `io.Discard`) must be clean.
		if !gotLines["sink/writer.go:41"] {
			t.Fatalf("F-002 violation: inner-block shadowed w := f at line 41 MUST be caught, got %+v", allErrGaps)
		}
		if gotLines["sink/writer.go:43"] {
			t.Fatalf("F-002 violation: outer restored io.Discard at line 43 must NOT fire, got %+v", allErrGaps)
		}
		// Line 48 (shadowed `io` local variable) must still be caught.
		if !gotLines["sink/writer.go:48"] {
			t.Fatalf("F-002 violation: shadowed local `io.Discard` at line 48 MUST still be caught, got %+v", allErrGaps)
		}
	})

	// F-003: Dedented module-level call between two decorated Python functions MUST NOT
	// be attributed to the preceding function, while decorator metadata stays preserved.
	t.Run("f003_python_decorated_func_excludes_dedented_module_call", func(t *testing.T) {
		pySrc := `@transaction.atomic
def save_primary(repo, order):
    repo.save_order(order)

requests.post("https://hooks.example.com/module-init")

@tenacity.retry
def send_alert(url):
    requests.post(url)
`
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod":        "module example.com/p8f003\n\ngo 1.22\n",
			"py/service.py": pySrc,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if retryGaps := wfFindAllGaps(wf.Gaps, types.WorkflowGapRetryRecoveryGap); len(retryGaps) != 0 {
			t.Fatalf("F-003 violation: dedented module-level requests.post leaked into preceding function (or @tenacity.retry lost): %+v", retryGaps)
		}
		for _, w := range wf.Workflows {
			if strings.Contains(w.Entrypoint, "save_primary") {
				for _, step := range w.Steps {
					if strings.Contains(strings.ToLower(step.Symbol), "requests.post") || strings.HasSuffix(step.EvidenceRef, ":5") {
						t.Fatalf("F-003 violation: dedented module-level call attributed to save_primary workflow: %+v", w)
					}
				}
			}
		}
		// Direct AST/extractor verification of SuiteEndLine and decorator metadata split.
		stPy := &wfWorkspaceState{
			funcsByKey:          map[string]*wfFuncFact{},
			funcsByName:         map[string][]*wfFuncFact{},
			funcsByModuleName:   map[string][]*wfFuncFact{},
			scannedByLanguage:   map[string]int{},
			parseFailuresByLang: map[string]int{},
		}
		stPy.extractPythonWorkflowFacts("py/service.py", []byte(pySrc), false)
		saveFn := stPy.funcsByKey["func:py/service.py:save_primary"]
		sendFn := stPy.funcsByKey["func:py/service.py:send_alert"]
		if saveFn == nil || sendFn == nil {
			t.Fatalf("expected both save_primary and send_alert extracted, got keys=%+v", stPy.funcsByKey)
		}
		if saveFn.Line != 2 || saveFn.EndLine != 3 || !saveFn.HasTxBoundary || len(saveFn.OutboundHTTPCalls) != 0 || len(saveFn.WriteCalls) != 1 {
			t.Fatalf("F-003 violation: save_primary facts mismatch: line=%d end=%d tx=%t http=%+v writes=%+v",
				saveFn.Line, saveFn.EndLine, saveFn.HasTxBoundary, saveFn.OutboundHTTPCalls, saveFn.WriteCalls)
		}
		if sendFn.Line != 8 || sendFn.EndLine != 9 || !sendFn.HasRetryOrRecovery || len(sendFn.OutboundHTTPCalls) != 1 {
			t.Fatalf("F-003 violation: send_alert facts mismatch: line=%d end=%d retry=%t http=%+v",
				sendFn.Line, sendFn.EndLine, sendFn.HasRetryOrRecovery, sendFn.OutboundHTTPCalls)
		}
	})

	// F-004: Non-empty focus list normalizing to zero usable targets with zero denied paths
	// MUST set CoverageIncomplete=true while preserving the path-free warning.
	t.Run("f004_rejected_focus_selection_marks_coverage_incomplete", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8f004\n\ngo 1.22\n",
			"orders/svc.go": `package orders
func Process() error { return nil }
`,
		})
		for _, tc := range []struct {
			name  string
			focus []string
		}{
			{name: "blank_focus", focus: []string{"   "}},
			{name: "dot_focus", focus: []string{"."}},
			{name: "outside_workspace_focus", focus: []string{"../outside/ghost.go"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wf := AnalyzeBusinessWorkflows(sb, g, tc.focus)
				if !wf.CoverageIncomplete {
					t.Fatalf("F-004 violation: expected CoverageIncomplete=true for rejected focus %v, got false", tc.focus)
				}
				if wf.ScanCoverage == nil || wf.ScanCoverage.SkippedByDenyCount != 0 {
					t.Fatalf("expected SkippedByDenyCount == 0 with no denied paths, got %+v", wf.ScanCoverage)
				}
				if !wfContainsString(wf.Warnings, "no valid non-sensitive focus paths remained after filtering") {
					t.Fatalf("expected path-free warning preserved, got %+v", wf.Warnings)
				}
				for _, w := range wf.Warnings {
					if strings.Contains(w, "ghost.go") || strings.Contains(w, "../") {
						t.Fatalf("focus path leaked into warning: %q", w)
					}
				}
			})
		}
	})

	// F-001 (Round 3): Function type parameters and generic receiver type parameters colliding
	// with package-level types MUST withhold CONFIRMED while actual package-typed calls remain CONFIRMED.
	t.Run("f001_generic_type_params_withhold_confirmed", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p8f001gen\n\ngo 1.22\n",
			"billing/generic_shadow.go": `package billing

type Store struct{}
func (Store) Save() error { return nil }

type Saver interface{ Save() error }

type Box[T Saver] struct{}

func Run[Store interface{ Save() error }](s Store) {
	_ = s.Save()
}

func (b *Box[Store]) RunRecv(s Store) {
	_ = s.Save()
}

func CallActualPkgStore(s Store) {
	_ = s.Save()
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		allErrGaps := wfFindAllGaps(wf.Gaps, types.WorkflowGapIncompleteFailureHandling)
		sawPositiveConfirmed := false
		for _, gap := range allErrGaps {
			switch {
			case strings.Contains(gap.Title, "RunRecv"):
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("F-001 violation: generic receiver type param Store in RunRecv must NOT emit CONFIRMED, got %+v", gap)
				}
			case strings.Contains(gap.Title, "workflow function Run ("):
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("F-001 violation: function type param Store in Run must NOT emit CONFIRMED, got %+v", gap)
				}
			case strings.Contains(gap.Title, "CallActualPkgStore"):
				if gap.EpistemicTier != types.EpistemicConfirmed {
					t.Fatalf("expected positive control CallActualPkgStore(s Store) to remain CONFIRMED, got %s (%+v)", gap.EpistemicTier, gap)
				}
				sawPositiveConfirmed = true
			}
		}
		if !sawPositiveConfirmed {
			t.Fatalf("expected positive control CallActualPkgStore CONFIRMED gap, got %+v", allErrGaps)
		}
	})

	// F-007: Multiline Python `def` headers preserve decorator metadata & workflow recognition,
	// and uncalled nested `def`/`async def`/`class` blocks are excluded from the enclosing function's body facts.
	t.Run("f007_python_multiline_def_and_uncalled_nested_helper", func(t *testing.T) {
		pySrc := `@app.post("/pay")
@transaction.atomic
def handle_pay(
    req,
    db,
) -> None:
    db.save_payment(req)

def fetch_order(db, order_id):
    def helper(): db.execute("DELETE FROM audit")

    @tenacity.retry
    async def async_helper(
        x: int,
    ) -> None:
        db.save_shadow(x)
        requests.post("https://hooks.example.com/nested")

    class LocalBox:
        def flush(self):
            db.save_local()

    return db.load_order(order_id)
`
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod":       "module example.com/p8f007\n\ngo 1.22\n",
			"py/routes.py": pySrc,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)

		// (a) Multiline decorated handler recognized as a workflow with its decorator metadata.
		foundPayWF := false
		for _, w := range wf.Workflows {
			if w.Entrypoint == "func:py/routes.py:handle_pay" {
				foundPayWF = true
				if w.Name != "POST /pay" {
					t.Fatalf("F-007 violation: expected multiline handler workflow name POST /pay, got %q (%+v)", w.Name, w)
				}
				foundSave := false
				for _, step := range w.Steps {
					if strings.Contains(step.Symbol, "db.save_payment") {
						foundSave = true
					}
				}
				if !foundSave {
					t.Fatalf("F-007 violation: expected db.save_payment step inside multiline handle_pay workflow, got %+v", w.Steps)
				}
			}
			if w.Entrypoint == "func:py/routes.py:fetch_order" {
				t.Fatalf("F-007 violation: read-only fetch_order with uncalled nested helper must not be promoted as mutating workflow: %+v", w)
			}
		}
		if !foundPayWF {
			t.Fatalf("F-007 violation: multiline decorated handler handle_pay not recognized as workflow, got %+v", wf.Workflows)
		}

		// Direct extractor verification of multiline header + nested helper exclusion.
		stPy := &wfWorkspaceState{
			funcsByKey:          map[string]*wfFuncFact{},
			funcsByName:         map[string][]*wfFuncFact{},
			funcsByModuleName:   map[string][]*wfFuncFact{},
			scannedByLanguage:   map[string]int{},
			parseFailuresByLang: map[string]int{},
		}
		stPy.extractPythonWorkflowFacts("py/routes.py", []byte(pySrc), false)
		payFn := stPy.funcsByKey["func:py/routes.py:handle_pay"]
		if payFn == nil {
			t.Fatalf("F-007 violation: handle_pay not extracted, keys=%+v", stPy.funcsByKey)
		}
		if !payFn.IsHTTPHandler || payFn.HTTPMethod != "POST" || payFn.RoutePath != "/pay" || !payFn.HasTxBoundary ||
			payFn.Line != 3 || payFn.EndLine != 7 || len(payFn.WriteCalls) != 1 || payFn.WriteCalls[0].Line != 7 {
			t.Fatalf("F-007 violation: handle_pay facts mismatch: %+v", payFn)
		}
		fetchFn := stPy.funcsByKey["func:py/routes.py:fetch_order"]
		if fetchFn == nil {
			t.Fatalf("F-007 violation: fetch_order not extracted, keys=%+v", stPy.funcsByKey)
		}
		if len(fetchFn.WriteCalls) != 0 || len(fetchFn.OutboundHTTPCalls) != 0 || fetchFn.HasRetryOrRecovery || len(fetchFn.ReadCalls) != 1 {
			t.Fatalf("F-007 violation: nested helper calls/decorators leaked into fetch_order: writes=%+v http=%+v retry=%t reads=%+v",
				fetchFn.WriteCalls, fetchFn.OutboundHTTPCalls, fetchFn.HasRetryOrRecovery, fetchFn.ReadCalls)
		}
	})

	// F-008: Decorated Python one-line function suites (`def pay(req): db.insert(...)`) MUST
	// preserve the executable suffix after the header's suite colon at its original source line.
	t.Run("f008_python_one_line_decorated_route_suite", func(t *testing.T) {
		ws := t.TempDir()
		pySrc := strings.Join([]string{
			"@app.post('/quick-pay')",
			"def quick_pay(req: dict, db) -> dict: return db.insert_payment(req)",
		}, "\n") + "\n"
		writeTestFiles(t, ws, map[string]string{
			"py/quick.py": pySrc,
		})
		sb := newTestSandbox(t, ws, nil)
		g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{ForceFull: true})
		if err != nil {
			t.Fatalf("SyncGraph: %v", err)
		}
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		foundWF := false
		for _, w := range wf.Workflows {
			if w.Entrypoint == "func:py/quick.py:quick_pay" {
				foundWF = true
				foundWrite := false
				for _, step := range w.Steps {
					if strings.Contains(step.Symbol, "db.insert_payment") && step.EvidenceRef == "py/quick.py:2" {
						foundWrite = true
					}
				}
				if !foundWrite {
					t.Fatalf("F-008 violation: expected db.insert_payment step cited at py/quick.py:2 in one-line route workflow, got %+v", w.Steps)
				}
			}
		}
		if !foundWF {
			t.Fatalf("F-008 violation: one-line decorated Python route quick_pay missing from workflows, got %+v", wf.Workflows)
		}
	})
}
