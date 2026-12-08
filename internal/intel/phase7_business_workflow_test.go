package intel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func wfSetupWorkspace(t *testing.T, files map[string]string) (*sandbox.Sandbox, *types.ProjectKnowledgeGraph, string) {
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
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_wf_test",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	return sb, g, ws
}

func wfFindGap(gaps []types.BusinessWorkflowGap, kind types.BusinessWorkflowGapKind) (types.BusinessWorkflowGap, bool) {
	for _, g := range gaps {
		if g.Kind == kind {
			return g, true
		}
	}
	return types.BusinessWorkflowGap{}, false
}

func wfContainsString(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func TestPhase7BusinessWorkflowAllSevenGapDetectorsGoPositiveAndCleanControls(t *testing.T) {
	// Case 1: missing_state_transition (positive vs clean control)
	t.Run("missing_state_transition", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/orders\n\ngo 1.22\n",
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

func NewOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		gap, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapMissingStateTransition)
		if !ok {
			t.Fatalf("expected missing_state_transition gap, got gaps=%+v abstained=%v", wfBad.Gaps, wfBad.AbstainedDetectors)
		}
		if gap.EpistemicTier != types.EpistemicStronglySupported {
			t.Fatalf("expected fresh Go AST missing_state_transition gap to cap at STRONGLY_SUPPORTED (never CONFIRMED on absence), got %s", gap.EpistemicTier)
		}
		if len(gap.Uncertainties) == 0 {
			t.Fatalf("expected missing_state_transition absence gap to carry explicit uncertainty marker, got %+v", gap)
		}
		if len(wfBad.Entities) == 0 || len(wfBad.StateTransitions) < 2 {
			t.Fatalf("expected extracted Order entity and transitions, entities=%+v trans=%+v", wfBad.Entities, wfBad.StateTransitions)
		}

		// Clean control: recovery state IS reachable (plus dynamic transition check).
		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/orders\n\ngo 1.22\n",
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

func NewOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func MarkPaid(o *Order) {
	o.Status = StatusPaid
}

func RefundOrder(o *Order) {
	o.Status = StatusRefunded
}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapMissingStateTransition); hasGap {
			t.Fatalf("clean control with RefundOrder must NOT emit missing_state_transition, got %+v", wfClean.Gaps)
		}
	})

	// Case 2: incomplete_failure_handling
	t.Run("incomplete_failure_handling", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/billing\n\ngo 1.22\n",
			"billing/svc.go": `package billing

type Store interface{ Save(x string) error }

func RecordCharge(store Store, id string) {
	_ = store.Save(id)
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		gap, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapIncompleteFailureHandling)
		if !ok {
			t.Fatalf("expected incomplete_failure_handling gap on ignored save error, got %+v", wfBad.Gaps)
		}
		if gap.EpistemicTier != types.EpistemicConfirmed {
			t.Fatalf("expected direct Go AST error discard to be CONFIRMED, got %s", gap.EpistemicTier)
		}

		// Clean control: error checked or propagated cleanly.
		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/billing\n\ngo 1.22\n",
			"billing/svc.go": `package billing

type Store interface{ Save(x string) error }

func RecordCharge(store Store, id string) error {
	return store.Save(id)
}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapIncompleteFailureHandling); hasGap {
			t.Fatalf("clean control returning store.Save error must NOT emit incomplete_failure_handling, got %+v", wfClean.Gaps)
		}
	})

	// Case 3: inconsistent_business_rule
	t.Run("inconsistent_business_rule", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/orders\n\ngo 1.22\n",
			"orders/rules.go": `package orders

import "errors"

type Order struct {
	ID     string
	Status string
}

func ApproveOrder(order *Order) error {
	if order.Status != "pending" {
		return errors.New("invalid transition")
	}
	order.Status = "approved"
	return nil
}

func AdminForceApprove(order *Order) error {
	order.Status = "approved"
	return nil
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		if _, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapInconsistentBusinessRule); !ok {
			t.Fatalf("expected inconsistent_business_rule gap, got gaps=%+v abstained=%v", wfBad.Gaps, wfBad.AbstainedDetectors)
		}

		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/orders\n\ngo 1.22\n",
			"orders/rules.go": `package orders

import "errors"

type Order struct {
	ID     string
	Status string
}

func ApproveOrder(order *Order) error {
	if order.Status != "pending" {
		return errors.New("invalid transition")
	}
	order.Status = "approved"
	return nil
}

func RejectOrder(order *Order) error {
	if order.Status != "pending" {
		return errors.New("invalid transition")
	}
	order.Status = "rejected"
	return nil
}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapInconsistentBusinessRule); hasGap {
			t.Fatalf("clean control enforcing precondition in both mutators must NOT emit inconsistent_business_rule, got %+v", wfClean.Gaps)
		}
	})

	// Case 4: missing_idempotency
	t.Run("missing_idempotency", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/pay\n\ngo 1.22\n",
			"pay/handler.go": `package pay

import "net/http"

type Ledger struct{}

func (l *Ledger) Create(id string) error { return nil }

func HandlePayment(w http.ResponseWriter, r *http.Request) {
	l := &Ledger{}
	if err := l.Create("p1"); err != nil {
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(200)
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		if _, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapMissingIdempotency); !ok {
			t.Fatalf("expected missing_idempotency gap, got gaps=%+v abstained=%v", wfBad.Gaps, wfBad.AbstainedDetectors)
		}

		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/pay\n\ngo 1.22\n",
			"pay/handler.go": `package pay

import "net/http"

type Ledger struct{}

func (l *Ledger) UpsertByIdempotencyKey(key string) error { return nil }

func HandlePayment(w http.ResponseWriter, r *http.Request) {
	idempotencyKey := r.Header.Get("Idempotency-Key")
	l := &Ledger{}
	if err := l.UpsertByIdempotencyKey(idempotencyKey); err != nil {
		w.WriteHeader(500)
		return
	}
	w.WriteHeader(200)
}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapMissingIdempotency); hasGap {
			t.Fatalf("clean control with idempotency key must NOT emit missing_idempotency, got %+v", wfClean.Gaps)
		}
	})

	// Case 5: partial_transaction_failure
	t.Run("partial_transaction_failure", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/checkout\n\ngo 1.22\n",
			"checkout/svc.go": `package checkout

type Repo struct{}

func (r *Repo) InsertOrder(id string) error { return nil }
func (r *Repo) SaveLedger(id string) error  { return nil }

func CompleteCheckout(repo *Repo, id string) error {
	if err := repo.InsertOrder(id); err != nil {
		return err
	}
	if err := repo.SaveLedger(id); err != nil {
		return err
	}
	return nil
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		if _, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapPartialTransactionFailure); !ok {
			t.Fatalf("expected partial_transaction_failure gap, got gaps=%+v abstained=%v", wfBad.Gaps, wfBad.AbstainedDetectors)
		}

		// Clean control: wrapped with BeginTx AND builtin delete(m, k) is not miscounted.
		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/checkout\n\ngo 1.22\n",
			"checkout/svc.go": `package checkout

type Repo struct{}

func (r *Repo) BeginTx() error              { return nil }
func (r *Repo) InsertOrder(id string) error { return nil }
func (r *Repo) SaveLedger(id string) error  { return nil }

func CompleteCheckout(repo *Repo, m map[string]string, id string) error {
	if err := repo.BeginTx(); err != nil {
		return err
	}
	delete(m, id)
	delete(m, "tmp")
	if err := repo.InsertOrder(id); err != nil {
		return err
	}
	return repo.SaveLedger(id)
}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapPartialTransactionFailure); hasGap {
			t.Fatalf("clean control with BeginTx/delete must NOT emit partial_transaction_failure, got %+v", wfClean.Gaps)
		}
	})

	// Case 6: retry_recovery_gap
	t.Run("retry_recovery_gap", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/webhook\n\ngo 1.22\n",
			"webhook/notify.go": `package webhook

import "net/http"

func DispatchWebhook(url string) error {
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		if _, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapRetryRecoveryGap); !ok {
			t.Fatalf("expected retry_recovery_gap on unguarded http.Post, got gaps=%+v", wfBad.Gaps)
		}

		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/webhook\n\ngo 1.22\n",
			"webhook/notify.go": `package webhook

import (
	"context"
	"net/http"
	"time"
)

func DispatchWebhook(ctx context.Context, url string) error {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	_ = retryWithBackoff
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}

func retryWithBackoff() {}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapRetryRecoveryGap); hasGap {
			t.Fatalf("clean control with WithTimeout + retryWithBackoff must NOT emit retry_recovery_gap, got %+v", wfClean.Gaps)
		}
	})

	// Case 7: operation_race_condition
	t.Run("operation_race_condition", func(t *testing.T) {
		sbBad, gBad, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/wallet\n\ngo 1.22\n",
			"wallet/acct.go": `package wallet

type Wallet struct {
	ID      string
	Balance int
}

type WalletStore struct{}

func (s *WalletStore) LoadWallet(id string) (*Wallet, error) { return &Wallet{ID: id}, nil }
func (s *WalletStore) SaveWallet(w *Wallet) error            { return nil }

func DebitWallet(store *WalletStore, id string, amt int) error {
	w, err := store.LoadWallet(id)
	if err != nil {
		return err
	}
	w.Balance -= amt
	return store.SaveWallet(w)
}
`,
		})
		wfBad := AnalyzeBusinessWorkflows(sbBad, gBad, nil)
		if _, ok := wfFindGap(wfBad.Gaps, types.WorkflowGapOperationRaceCondition); !ok {
			t.Fatalf("expected operation_race_condition gap on RMW without lock/CAS/tx, got gaps=%+v abstained=%v", wfBad.Gaps, wfBad.AbstainedDetectors)
		}

		// Clean control: protected by mutex.Lock OR expected_version CAS OR synchronized caller.
		sbClean, gClean, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/wallet\n\ngo 1.22\n",
			"wallet/acct.go": `package wallet

import "sync"

type Wallet struct {
	ID      string
	Balance int
}

type WalletStore struct{ mu sync.Mutex }

func (s *WalletStore) LoadWallet(id string) (*Wallet, error) { return &Wallet{ID: id}, nil }
func (s *WalletStore) SaveWallet(w *Wallet) error            { return nil }

func SafeDebitWallet(store *WalletStore, id string, amt int) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	w, err := store.LoadWallet(id)
	if err != nil {
		return err
	}
	w.Balance -= amt
	return store.SaveWallet(w)
}
`,
		})
		wfClean := AnalyzeBusinessWorkflows(sbClean, gClean, nil)
		if _, hasGap := wfFindGap(wfClean.Gaps, types.WorkflowGapOperationRaceCondition); hasGap {
			t.Fatalf("clean control with mutex Lock must NOT emit operation_race_condition, got %+v", wfClean.Gaps)
		}
	})

	// Skipped files: *_test.go, generated files, and read-only Get* getters MUST NOT emit gaps.
	t.Run("skips_tests_generated_and_getters", func(t *testing.T) {
		sbSkip, gSkip, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/skip\n\ngo 1.22\n",
			"skip/order.go": `package skip

import "net/http"

func GetCachedOrder(url string) error {
	resp, err := http.Get(url)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
`,
			"skip/order_test.go": `package skip

import (
	"net/http"
	"testing"
)

func TestSomething(t *testing.T) {
	_, _ = http.Post("https://example.invalid", "application/json", nil)
}
`,
			"skip/types.pb.go": `// Code generated by protoc-gen-go. DO NOT EDIT.
package skip

import "net/http"

func GeneratedCall(url string) {
	_, _ = http.Post(url, "application/json", nil)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sbSkip, gSkip, nil)
		if len(wf.Gaps) != 0 {
			t.Fatalf("expected zero workflow gaps on getter/test/generated files, got %+v", wf.Gaps)
		}
	})
}

func TestPhase7BusinessWorkflowTypeScriptPythonAndINV13Ceiling(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/poly\n\ngo 1.22\n",
		"ts/invoice.ts": `export enum InvoiceStatus {
  Pending = "PENDING",
  Paid = "PAID",
  Refunded = "REFUNDED"
}

export interface Invoice {
  id: string;
  status: InvoiceStatus;
  balance: number;
}

export async function createInvoice(repo: any): Promise<void> {
  const inv = { id: "1", status: InvoiceStatus.Pending, balance: 100 };
  inv.status = InvoiceStatus.Pending;
  try {
    await repo.save(inv);
  } catch (err) {}
}

export async function payInvoice(repo: any, id: string): Promise<void> {
  const inv = await repo.find(id);
  inv.status = InvoiceStatus.Paid;
  await fetch("https://billing.example.com/hook");
  await repo.save(inv);
}
`,
		"py/worker.py": `from enum import Enum

class JobStatus(Enum):
    QUEUED = "queued"
    RUNNING = "running"
    FAILED = "failed"

class JobRecord:
    job_id: str
    status: str

def start_job(repo, job_id):
    job = repo.load(job_id)
    job.status = JobStatus.QUEUED
    try:
        job.status = JobStatus.RUNNING
        requests.post("https://hooks.example.com/start")
        repo.save(job)
    except Exception:
        pass
`,
		"goapi/handler.go": `package goapi

import "example.com/poly/godomain"

func HandleCheckout(orderID string) error {
	return godomain.ProcessOrder(orderID)
}
`,
		"godomain/order.go": `package godomain

type Order struct {
	ID     string
	Status string
}

func ProcessOrder(orderID string) error {
	o := &Order{ID: orderID}
	o.Status = "paid"
	return nil
}
`,
	})

	wf := AnalyzeBusinessWorkflows(sb, g, nil)
	if len(wf.Entities) == 0 || len(wf.StateTransitions) == 0 {
		t.Fatalf("expected entities & state transitions across polyglot files, entities=%+v trans=%+v", wf.Entities, wf.StateTransitions)
	}

	// Verify TS & Python detectors fired AND strictly enforce INV-13 (< CONFIRMED).
	sawTSMissing := false
	sawTSEmptyCatch := false
	sawPyExceptPass := false
	sawRetryGap := false
	for _, gap := range wf.Gaps {
		if strings.HasPrefix(gap.EvidenceRefs[0], "ts/") || strings.HasPrefix(gap.EvidenceRefs[0], "py/") {
			if gap.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: non-Go workflow gap %+v MUST NEVER be CONFIRMED", gap)
			}
		}
		if gap.Kind == types.WorkflowGapMissingStateTransition && strings.HasPrefix(gap.EvidenceRefs[0], "ts/") {
			sawTSMissing = true
		}
		if gap.Kind == types.WorkflowGapIncompleteFailureHandling && strings.HasPrefix(gap.EvidenceRefs[0], "ts/") {
			sawTSEmptyCatch = true
		}
		if gap.Kind == types.WorkflowGapIncompleteFailureHandling && strings.HasPrefix(gap.EvidenceRefs[0], "py/") {
			sawPyExceptPass = true
		}
		if gap.Kind == types.WorkflowGapRetryRecoveryGap {
			sawRetryGap = true
		}
	}
	if !sawTSMissing || !sawTSEmptyCatch || !sawPyExceptPass || !sawRetryGap {
		t.Fatalf("expected TS missing/empty_catch, Python except_pass, and retry_recovery_gap, got gaps=%+v", wf.Gaps)
	}

	// Verify multi-hop Go workflow & TS/Python workflows obey INV-13 (< CONFIRMED).
	sawCrossModuleNonConfirmed := false
	for _, item := range wf.Workflows {
		if strings.HasPrefix(item.Entrypoint, "func:ts/") || strings.HasPrefix(item.Entrypoint, "func:py/") {
			if item.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: TS/Python workflow %+v MUST NOT be CONFIRMED", item)
			}
		}
		if len(item.CrossModulePath) > 1 {
			if item.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: multi-hop cross-module workflow %+v MUST NOT be CONFIRMED", item)
			}
			sawCrossModuleNonConfirmed = true
		}
	}
	if !sawCrossModuleNonConfirmed {
		t.Fatalf("expected at least one multi-hop Go workflow (HandleCheckout -> ProcessOrder), got workflows=%+v", wf.Workflows)
	}
	for _, ent := range wf.Entities {
		if strings.HasPrefix(ent.Path, "ts/") || strings.HasPrefix(ent.Path, "py/") {
			if ent.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("INV-13 violation: TS/Python entity %+v MUST NOT be CONFIRMED", ent)
			}
		}
	}
}

func TestPhase7BusinessWorkflowFocusBudgetOversizeSkipAndAbstention(t *testing.T) {
	t.Run("focus_first_250_budget_and_abstention", func(t *testing.T) {
		files := map[string]string{
			"go.mod": "module example.com/big\n\ngo 1.22\n",
			"zz/focus_order.go": `package zz

type FocusStatus string

const (
	FocusPending  FocusStatus = "pending"
	FocusDone     FocusStatus = "done"
	FocusRefunded FocusStatus = "refunded"
)

type Store interface{ Save(x string) error }

type FocusOrder struct {
	ID     string
	Status FocusStatus
}

func TouchFocusOrder(store Store) {
	o := &FocusOrder{ID: "1", Status: FocusPending}
	o.Status = FocusDone
	_ = store.Save(o.ID)
}
`,
		}
		for i := 0; i < 258; i++ {
			rel := fmt.Sprintf("bulk/f%03d.go", i)
			files[rel] = fmt.Sprintf("package bulk\n\nfunc Helper%03d() int { return %d }\n", i, i)
		}
		sb, g, _ := wfSetupWorkspace(t, files)

		wf := AnalyzeBusinessWorkflows(sb, g, []string{"zz/focus_order.go"})
		if !wf.CoverageIncomplete {
			t.Fatalf("expected CoverageIncomplete=true on >250 file repo, got false")
		}
		if wf.ScannedFileCount > maxWorkflowScanFiles {
			t.Fatalf("expected ScannedFileCount <= %d, got %d", maxWorkflowScanFiles, wf.ScannedFileCount)
		}
		foundFocusEntity := false
		for _, ent := range wf.Entities {
			if ent.Path == "zz/focus_order.go" && ent.Name == "FocusOrder" {
				foundFocusEntity = true
			}
		}
		if !foundFocusEntity {
			t.Fatalf("expected FocusPaths to get first claim on 250-file budget and analyze zz/focus_order.go, got entities=%+v", wf.Entities)
		}
		// Absence-based detectors MUST abstain when CoverageIncomplete=true.
		if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
			t.Fatalf("expected missing_state_transition in AbstainedDetectors when coverage incomplete, got %v", wf.AbstainedDetectors)
		}
		if _, hasMissing := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition); hasMissing {
			t.Fatalf("expected missing_state_transition NOT to emit when coverage is incomplete")
		}
		// Directly observed positive defect (_ = store.Save(...)) MUST STILL be reportable!
		if _, hasIgnored := wfFindGap(wf.Gaps, types.WorkflowGapIncompleteFailureHandling); !hasIgnored {
			t.Fatalf("expected directly observed _ = store.Save to remain reportable despite incomplete coverage, gaps=%+v", wf.Gaps)
		}
	})

	t.Run("oversized_256kib_file_skipped_sets_incomplete", func(t *testing.T) {
		hugePad := strings.Repeat("// padding line for 256KiB cap enforcement test\n", 6000) // > 260 KiB
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod":      "module example.com/huge\n\ngo 1.22\n",
			"huge/big.go": "package huge\n\n" + hugePad + "func BigFn() {}\n",
			"small/ok.go": `package small

type Status string
const (
	StatusNew      Status = "new"
	StatusActive   Status = "active"
	StatusCancelled Status = "cancelled"
)
type Order struct{ Status Status }
func Start(o *Order) { o.Status = StatusNew; o.Status = StatusActive }
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if !wf.CoverageIncomplete {
			t.Fatalf("expected CoverageIncomplete=true when >256KiB file is skipped")
		}
		if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
			t.Fatalf("expected missing_state_transition abstention after skipping >256KiB file, got %v", wf.AbstainedDetectors)
		}
	})

	t.Run("unresolved_delegation_abstains", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/del\n\ngo 1.22\n",
			"del/svc.go": `package del

type ExternalGateway interface {
	ValidateAndDebit(id string) error
}

type Order struct {
	ID     string
	Status string
}

func GuardedFlow(o *Order) {
	if o.Status != "new" {
		return
	}
	o.Status = "paid"
}

func DelegatedFlow(gw ExternalGateway, o *Order) error {
	if err := gw.ValidateAndDebit(o.ID); err != nil {
		return err
	}
	o.Status = "paid"
	return nil
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if _, hasInconsistent := wfFindGap(wf.Gaps, types.WorkflowGapInconsistentBusinessRule); hasInconsistent {
			t.Fatalf("expected inconsistent_business_rule to abstain on unresolved ExternalGateway delegation, got %+v", wf.Gaps)
		}
		if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapInconsistentBusinessRule)) {
			t.Fatalf("expected inconsistent_business_rule in AbstainedDetectors, got %v", wf.AbstainedDetectors)
		}
	})
}

func TestPhase7UnderstandingWorkflowsCodeownersAndDiscoveryIntegration(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/app\n\ngo 1.22\n",
		".github/CODEOWNERS": `* @default-team
orders/* @orders-team ghp_abcdefghijklmnopqrstuvwxyz123456
payments/ @payments-core
payments/legacy.go @payments-legacy
.env @ops-secret-team
`,
		"orders/doc.go": `// Package orders manages customer order lifecycle and fulfillment transitions.
package orders
`,
		"orders/order.go": `package orders

import "net/http"

type OrderStatus string

const (
	StatusPending   OrderStatus = "pending"
	StatusPaid      OrderStatus = "paid"
	StatusCancelled OrderStatus = "cancelled"
)

type Order struct {
	ID     string
	Status OrderStatus
}

func NewOrder(id string) *Order {
	return &Order{ID: id, Status: StatusPending}
}

func PayOrder(o *Order) {
	o.Status = StatusPaid
}

func SyncWebhook(url string) error {
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
`,
		"payments/pay.go": `package payments

type Payment struct {
	ID     string
	Amount int
}

func ChargeCustomer(id string) error { return nil }
`,
		"payments/legacy.go": `package payments

func LegacyHelper() {}
`,
	})

	u, err := BuildUnderstanding(sb, g, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}
	if u.BusinessWorkflows == nil || len(u.BusinessWorkflows.Entities) == 0 {
		t.Fatalf("expected BusinessWorkflows populated on ProjectUnderstanding, got %+v", u.BusinessWorkflows)
	}

	modByName := map[string]types.ModuleSummary{}
	for _, m := range u.Modules {
		modByName[m.Module] = m
	}

	ordersMod, ok := modByName["orders"]
	if !ok {
		t.Fatalf("expected orders module in Understanding.Modules, got %+v", u.Modules)
	}
	if !wfContainsString(ordersMod.Owners, "@orders-team") {
		t.Fatalf("expected @orders-team owner from .github/CODEOWNERS, got %v", ordersMod.Owners)
	}
	if strings.Contains(strings.Join(ordersMod.Owners, " "), "ghp_") {
		t.Fatalf("expected secret token redacted from CODEOWNERS owners, got %v", ordersMod.Owners)
	}
	if ordersMod.Responsibility == "" || !strings.Contains(strings.ToLower(ordersMod.Responsibility), "order") {
		t.Fatalf("expected orders Responsibility populated from doc comment/models, got %q", ordersMod.Responsibility)
	}

	payMod, ok := modByName["payments"]
	if !ok {
		t.Fatalf("expected payments module in Understanding.Modules")
	}
	// payments/ matches pay.go (@payments-core) and legacy.go overrides to last match @payments-legacy.
	if !wfContainsString(payMod.Owners, "@payments-core") || !wfContainsString(payMod.Owners, "@payments-legacy") {
		t.Fatalf("expected both @payments-core and last-match @payments-legacy on payments module, got %v", payMod.Owners)
	}

	// Check RunDiscovery integration & Perspective filtering.
	dResAll, err := RunDiscovery(sb, g, DiscoverOptions{MaxOpportunities: 30})
	if err != nil {
		t.Fatalf("RunDiscovery all: %v", err)
	}
	sawWFMissing := false
	sawWFRetry := false
	for _, opp := range dResAll.Opportunities {
		if strings.HasPrefix(opp.ID, "disc:workflow:missing_state_transition:") {
			sawWFMissing = true
			if opp.Perspective != types.PerspectiveFunctionalCompleteness {
				t.Fatalf("unexpected perspective for missing_state_transition: %s", opp.Perspective)
			}
		}
		if strings.HasPrefix(opp.ID, "disc:workflow:retry_recovery_gap:") {
			sawWFRetry = true
			if opp.Perspective != types.PerspectiveReliability {
				t.Fatalf("unexpected perspective for retry_recovery_gap: %s", opp.Perspective)
			}
		}
	}
	if !sawWFMissing || !sawWFRetry {
		t.Fatalf("expected RunDiscovery to surface workflow opportunities (missing=%t retry=%t), opps=%+v", sawWFMissing, sawWFRetry, dResAll.Opportunities)
	}

	// Narrow Perspective filter to Maintainability ONLY -> workflow gaps (functional_completeness/reliability) must be excluded.
	dResMaint, err := RunDiscovery(sb, g, DiscoverOptions{
		Perspectives:     []types.DiscoveryPerspective{types.PerspectiveMaintainability},
		MaxOpportunities: 20,
	})
	if err != nil {
		t.Fatalf("RunDiscovery narrowed: %v", err)
	}
	for _, opp := range dResMaint.Opportunities {
		if strings.HasPrefix(opp.ID, "disc:workflow:") {
			t.Fatalf("expected workflow opportunities filtered out when Perspectives=[maintainability], got %+v", opp)
		}
	}
}

func TestPhase7BusinessWorkflowOversizedFocusPathLimitedRead(t *testing.T) {
	hugePad := strings.Repeat("// oversized focus padding line to exceed 256KiB cap\n", 6000) // > 300 KiB
	files := map[string]string{
		"go.mod": "module example.com/focuscap\n\ngo 1.22\n",
		"zz/huge_focus.go": "package zz\n\n" + hugePad + `
type FocusStatus string
const (
	FocusNew       FocusStatus = "new"
	FocusCompleted FocusStatus = "completed"
	FocusCancelled FocusStatus = "cancelled"
)
type FocusOrder struct {
	ID     string
	Status FocusStatus
}
func RunHugeFocus(o *FocusOrder) { o.Status = FocusCompleted }
`,
		"aa/small.go": `package aa

type SmallStatus string
const (
	SmallNew       SmallStatus = "new"
	SmallActive    SmallStatus = "active"
	SmallCancelled SmallStatus = "cancelled"
)
type SmallOrder struct { Status SmallStatus }
func StartSmall(o *SmallOrder) { o.Status = SmallNew; o.Status = SmallActive }
`,
	}
	for i := 0; i < 260; i++ {
		rel := fmt.Sprintf("bulk/f%03d.go", i)
		files[rel] = fmt.Sprintf("package bulk\n\nfunc BulkFn%03d() int { return %d }\n", i, i)
	}
	sb, g, _ := wfSetupWorkspace(t, files)

	// Confirm zz/huge_focus.go is absent from the bounded 250-file walk inventory.
	walkEntries, truncated, err := sb.WalkWorkspaceFiles(maxWorkflowScanFiles)
	if err != nil {
		t.Fatalf("WalkWorkspaceFiles: %v", err)
	}
	if !truncated {
		t.Fatalf("expected WalkWorkspaceFiles(%d) to truncate on >260 files", maxWorkflowScanFiles)
	}
	for _, e := range walkEntries {
		if e.RelPath == "zz/huge_focus.go" {
			t.Fatalf("expected zz/huge_focus.go to be absent from initial 250-file walk inventory")
		}
	}

	// Direct check on ReadWorkspaceBytesLimited: rejects >256 KiB cleanly with tooLarge=true, err=nil.
	data, _, _, tooLarge, lerr := sb.ReadWorkspaceBytesLimited("zz/huge_focus.go", maxWorkflowFileBytes)
	if lerr != nil || !tooLarge || data != nil {
		t.Fatalf("expected ReadWorkspaceBytesLimited to reject >256KiB file with tooLarge=true, err=nil; got len=%d tooLarge=%t err=%v",
			len(data), tooLarge, lerr)
	}

	// Passing zz/huge_focus.go via explicit focusPaths MUST still enforce the 256 KiB cap and set CoverageIncomplete=true.
	wf := AnalyzeBusinessWorkflows(sb, g, []string{"zz/huge_focus.go"})
	if !wf.CoverageIncomplete {
		t.Fatalf("expected CoverageIncomplete=true when oversized explicit focusPath is skipped")
	}
	for _, ent := range wf.Entities {
		if ent.Path == "zz/huge_focus.go" {
			t.Fatalf("expected oversized focus file zz/huge_focus.go NOT to be parsed into entities, got %+v", ent)
		}
	}
	foundOversizeWarning := false
	for _, w := range wf.Warnings {
		if strings.Contains(w, "zz/huge_focus.go") && strings.Contains(w, "oversized") {
			foundOversizeWarning = true
			break
		}
	}
	if !foundOversizeWarning {
		t.Fatalf("expected oversized skip warning for zz/huge_focus.go, got warnings=%v", wf.Warnings)
	}
	if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
		t.Fatalf("expected absence-based detector abstention when oversized focus file skipped, got %v", wf.AbstainedDetectors)
	}
}

func TestPhase7BusinessWorkflowStatusGuardPolarityAndReceiverMatching(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/polarity\n\ngo 1.22\n",
		"orders/polarity.go": `package orders

import "errors"

type Order struct {
	ID     string
	Status string
}

func reloadOrder() *Order {
	return &Order{ID: "reloaded"}
}

func RejectIfCancelled(order *Order) error {
	if order.Status == "CANCELLED" {
		return errors.New("already cancelled")
	}
	order.Status = "PAID"
	return nil
}

func RequirePending(order *Order) error {
	if order.Status != "PENDING" {
		return errors.New("must be pending")
	}
	order.Status = "PAID"
	return nil
}

func GuardOtherObject(order *Order, other *Order) error {
	if other.Status != "ACTIVE" {
		return errors.New("other inactive")
	}
	order.Status = "PAID"
	return nil
}

func BranchEqElse(order *Order) {
	if order.Status == "PENDING" {
		order.Status = "PAID"
	} else {
		order.Status = "FAILED"
	}
}

func BranchNeqElse(order *Order) {
	if order.Status != "PENDING" {
		order.Status = "FAILED"
	} else {
		order.Status = "PAID"
	}
}

func CompoundMultiSourceGuard(order *Order) error {
	if order.Status != "PENDING" && order.Status != "NEW" {
		return errors.New("invalid")
	}
	order.Status = "PAID"
	return nil
}

func ReassignedBeforeMutate(order *Order) error {
	if order.Status != "PENDING" {
		return errors.New("invalid")
	}
	order = reloadOrder()
	order.Status = "PAID"
	return nil
}
`,
	})

	wf := AnalyzeBusinessWorkflows(sb, g, nil)
	byTrigger := map[string][]types.BusinessStateTransition{}
	for _, tr := range wf.StateTransitions {
		byTrigger[tr.TriggerSymbol] = append(byTrigger[tr.TriggerSymbol], tr)
	}

	assertTrans := func(trigger string, check func([]types.BusinessStateTransition)) {
		t.Helper()
		trs := byTrigger[trigger]
		if len(trs) == 0 {
			t.Fatalf("expected transitions for %s, got none (all=%+v)", trigger, wf.StateTransitions)
		}
		check(trs)
	}

	assertTrans("RejectIfCancelled", func(trs []types.BusinessStateTransition) {
		for _, tr := range trs {
			if tr.FromState == "CANCELLED" {
				t.Fatalf("F-001 violation: `if order.Status == \"CANCELLED\" { return err }` MUST NOT emit FromState=CANCELLED, got %+v", tr)
			}
			if tr.ToState != "PAID" {
				t.Fatalf("expected ToState=PAID in RejectIfCancelled, got %+v", tr)
			}
		}
	})

	assertTrans("RequirePending", func(trs []types.BusinessStateTransition) {
		if len(trs) != 1 || trs[0].FromState != "PENDING" || trs[0].ToState != "PAID" {
			t.Fatalf("expected PENDING -> PAID for RequirePending, got %+v", trs)
		}
	})

	assertTrans("GuardOtherObject", func(trs []types.BusinessStateTransition) {
		for _, tr := range trs {
			if tr.FromState != "" {
				t.Fatalf("expected empty FromState when guard checked different object `other`, got %+v", tr)
			}
		}
	})

	assertTrans("BranchEqElse", func(trs []types.BusinessStateTransition) {
		sawPaid := false
		sawFailed := false
		for _, tr := range trs {
			if tr.ToState == "PAID" {
				sawPaid = true
				if tr.FromState != "PENDING" {
					t.Fatalf("expected `then` branch (== PENDING) to emit PENDING -> PAID, got %+v", tr)
				}
			}
			if tr.ToState == "FAILED" {
				sawFailed = true
				if tr.FromState != "" {
					t.Fatalf("expected `else` branch of `== PENDING` NOT to emit FromState=PENDING, got %+v", tr)
				}
			}
		}
		if !sawPaid || !sawFailed {
			t.Fatalf("expected both PAID and FAILED transitions in BranchEqElse, got %+v", trs)
		}
	})

	assertTrans("BranchNeqElse", func(trs []types.BusinessStateTransition) {
		sawPaid := false
		sawFailed := false
		for _, tr := range trs {
			if tr.ToState == "FAILED" {
				sawFailed = true
				if tr.FromState != "" {
					t.Fatalf("expected `then` branch (!= PENDING) NOT to emit FromState=PENDING, got %+v", tr)
				}
			}
			if tr.ToState == "PAID" {
				sawPaid = true
				if tr.FromState != "PENDING" {
					t.Fatalf("expected `else` branch of `!= PENDING` to emit PENDING -> PAID, got %+v", tr)
				}
			}
		}
		if !sawPaid || !sawFailed {
			t.Fatalf("expected both FAILED and PAID transitions in BranchNeqElse, got %+v", trs)
		}
	})

	assertTrans("CompoundMultiSourceGuard", func(trs []types.BusinessStateTransition) {
		for _, tr := range trs {
			if tr.FromState != "" {
				t.Fatalf("expected empty FromState when guard permits multiple source states, got %+v", tr)
			}
		}
	})

	assertTrans("ReassignedBeforeMutate", func(trs []types.BusinessStateTransition) {
		for _, tr := range trs {
			if tr.FromState != "" {
				t.Fatalf("expected empty FromState after object reassignment, got %+v", tr)
			}
		}
	})
}

func TestPhase7BusinessWorkflowGraphResolvedStepsAndServiceProvenance(t *testing.T) {
	t.Run("service_calls_edge_enters_steps_and_caps_inv13", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/svcmap\n\ngo 1.22\n",
			"gateway/client.go": `package gateway

import "net/http"

func SubmitCheckout(url string) error {
	resp, err := http.Post(url, "application/json", nil)
	if err != nil {
		return err
	}
	resp.Body.Close()
	return nil
}
`,
			"orders/handler.go": `package orders

type Order struct {
	ID     string
	Status string
}

func HandleRemoteOrder(o *Order) error {
	o.Status = "confirmed"
	return nil
}
`,
			"orders/handler_test.go": `package orders

import "testing"

func TestHandleRemoteOrder(t *testing.T) {
	_ = HandleRemoteOrder(&Order{ID: "1"})
}
`,
		})

		srcID := "func:gateway/client.go:SubmitCheckout"
		dstID := "func:orders/handler.go:HandleRemoteOrder"
		// Inject a graph service_calls edge that local name matching alone cannot discover.
		g.Edges = append(g.Edges, types.KnowledgeEdge{
			ID:          "edge:service:submit->orders",
			Kind:        types.GraphEdgeKind("service_calls"),
			FromID:      srcID,
			ToID:        dstID,
			Confidence:  0.75,
			SourcePaths: []string{"gateway/client.go", "orders/handler.go"},
			Metadata: map[string]string{
				"protocol": "http",
			},
		})

		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		var checkoutWF *types.BusinessWorkflow
		for i := range wf.Workflows {
			if wf.Workflows[i].Entrypoint == srcID {
				checkoutWF = &wf.Workflows[i]
				break
			}
		}
		if checkoutWF == nil {
			t.Fatalf("expected workflow with Entrypoint=%q, got %+v", srcID, wf.Workflows)
		}
		if checkoutWF.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("INV-13 violation: service-edge workflow MUST be capped below CONFIRMED, got %s", checkoutWF.EpistemicTier)
		}
		foundDownstreamStep := false
		for _, step := range checkoutWF.Steps {
			if step.Symbol == "HandleRemoteOrder" && step.Module == "orders" {
				foundDownstreamStep = true
				break
			}
		}
		if !foundDownstreamStep {
			t.Fatalf("expected graph-linked HandleRemoteOrder in Workflow.Steps, got steps=%+v", checkoutWF.Steps)
		}
		if !wfContainsString(checkoutWF.CrossModulePath, "orders") {
			t.Fatalf("expected orders in CrossModulePath, got %v", checkoutWF.CrossModulePath)
		}
		if !wfContainsString(checkoutWF.RelevantTests, "orders/handler_test.go") {
			t.Fatalf("expected orders/handler_test.go in RelevantTests, got %v", checkoutWF.RelevantTests)
		}
	})

	t.Run("ambiguous_symbol_resolved_by_graph_edge_enters_steps", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/ambig\n\ngo 1.22\n",
			"api/checkout.go": `package api

type Dispatcher interface{ Send(id string) error }

func RunCheckout(d Dispatcher, id string) error {
	return d.Send(id)
}
`,
			"billing/svc.go": `package billing

type Invoice struct{ Status string }

func Process(inv *Invoice) error {
	inv.Status = "billed"
	return nil
}
`,
			"shipping/svc.go": `package shipping

type Shipment struct{ Status string }

func Process(s *Shipment) error {
	s.Status = "shipped"
	return nil
}
`,
		})

		srcID := "func:api/checkout.go:RunCheckout"
		billingID := "func:billing/svc.go:Process"
		g.Edges = append(g.Edges, types.KnowledgeEdge{
			ID:          "edge:calls:checkout->billing_process",
			Kind:        types.EdgeCalls,
			FromID:      srcID,
			ToID:        billingID,
			Confidence:  0.80,
			SourcePaths: []string{"api/checkout.go", "billing/svc.go"},
			Metadata: map[string]string{
				"extractor":     ExtractorGoAST,
				"authoritative": "false",
			},
		})

		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		var runWF *types.BusinessWorkflow
		for i := range wf.Workflows {
			if wf.Workflows[i].Entrypoint == srcID {
				runWF = &wf.Workflows[i]
				break
			}
		}
		if runWF == nil {
			t.Fatalf("expected workflow with Entrypoint=%q, got %+v", srcID, wf.Workflows)
		}
		if runWF.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("INV-13 violation: cross-module graph-edge workflow MUST NOT be CONFIRMED, got %s", runWF.EpistemicTier)
		}
		foundBillingStep := false
		for _, step := range runWF.Steps {
			if step.Symbol == "Process" && step.Module == "billing" {
				foundBillingStep = true
			}
			if step.Symbol == "Process" && step.Module == "shipping" {
				t.Fatalf("unexpected shipping.Process step when graph edge only points to billing.Process: %+v", runWF.Steps)
			}
		}
		if !foundBillingStep {
			t.Fatalf("expected graph-linked billing.Process in Workflow.Steps, got %+v", runWF.Steps)
		}
	})
}

func TestPhase7BusinessWorkflowPartialTransactionBranchLineage(t *testing.T) {
	t.Run("mutually_exclusive_if_else_produces_zero_gaps", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/branch1\n\ngo 1.22\n",
			"svc/store.go": `package svc

type Repo struct{}
func (r *Repo) SaveA(id string) error { return nil }
func (r *Repo) SaveB(id string) error { return nil }

func PersistChoice(repo *Repo, cond bool, id string) error {
	if cond {
		return repo.SaveA(id)
	} else {
		return repo.SaveB(id)
	}
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("mutually exclusive if/else writes must produce 0 partial_transaction_failure gaps, got %+v", gap)
		}
	})

	t.Run("early_return_branch_produces_zero_gaps", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/branch2\n\ngo 1.22\n",
			"svc/store.go": `package svc

type Repo struct{}
func (r *Repo) SaveFast(id string) error { return nil }
func (r *Repo) SaveSlow(id string) error { return nil }

func PersistWithFastPath(repo *Repo, fast bool, id string) error {
	if fast {
		repo.SaveFast(id)
		return nil
	}
	return repo.SaveSlow(id)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("early-return branch writes must produce 0 partial_transaction_failure gaps, got %+v", gap)
		}
	})

	t.Run("mutually_exclusive_switch_and_cross_func_branches_produce_zero_gaps", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/branch3\n\ngo 1.22\n",
			"svc/store.go": `package svc

type Repo struct{}
func (r *Repo) SaveA(id string) error { return nil }
func (r *Repo) SaveB(id string) error { return nil }

func saveHelperA(repo *Repo, id string) error { return repo.SaveA(id) }
func saveHelperB(repo *Repo, id string) error { return repo.SaveB(id) }

func PersistByMode(repo *Repo, mode string, id string) error {
	switch mode {
	case "a":
		return repo.SaveA(id)
	case "b":
		return repo.SaveB(id)
	default:
		return nil
	}
}

func PersistViaHelpers(repo *Repo, fast bool, id string) error {
	if fast {
		return saveHelperA(repo, id)
	}
	return saveHelperB(repo, id)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("switch and cross-function mutually exclusive writes must produce 0 partial_transaction_failure gaps, got %+v", gap)
		}
	})

	t.Run("genuine_sequential_writes_still_flags_partial_transaction_failure", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/branch4\n\ngo 1.22\n",
			"svc/checkout.go": `package svc

type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(id string) error  { return nil }
func (b *Billing) Charge(id string) error { return nil }

func ExecuteOrder(repo *Repo, billing *Billing, id string) error {
	if err := repo.SaveOrder(id); err != nil {
		return err
	}
	return billing.Charge(id)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if _, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); !ok {
			t.Fatalf("expected sequential repo.SaveOrder + billing.Charge to flag partial_transaction_failure, got gaps=%+v abstained=%v",
				wf.Gaps, wf.AbstainedDetectors)
		}
	})

	t.Run("ts_and_python_mutually_exclusive_branches", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/branchlang\n\ngo 1.22\n",
			"ts/choice.ts": `export async function persistChoice(repo: any, fast: boolean, id: string): Promise<void> {
  if (fast) {
    await repo.saveFast(id);
    return;
  }
  await repo.saveSlow(id);
}
export async function persistElse(repo: any, cond: boolean, id: string): Promise<void> {
  if (cond) {
    await repo.saveA(id);
  } else {
    await repo.saveB(id);
  }
}
`,
			"py/choice.py": `def persist_choice(repo, fast, item_id):
    if fast:
        repo.save_fast(item_id)
        return
    repo.save_slow(item_id)

def persist_else(repo, cond, item_id):
    if cond:
        repo.save_a(item_id)
    else:
        repo.save_b(item_id)
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("mutually exclusive TS/Python branches must produce 0 partial_transaction_failure gaps, got %+v", gap)
		}
	})

	t.Run("initial_write_before_early_return_arm_flags_partial_transaction_failure", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/earlyretpos\n\ngo 1.22\n",
			"svc/checkout.go": `package svc

type Order struct {
	ID      string
	Express bool
}
type Repo struct{}
type Billing struct{}

func (r *Repo) SaveOrder(o *Order) error    { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }

func CheckoutEarlyReturnSecondWrite(repo *Repo, billing *Billing, order *Order) error {
	if err := repo.SaveOrder(order); err != nil {
		return err
	}
	if order.Express {
		billing.ChargeCard(order)
		return nil
	}
	return nil
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure)
		if !ok {
			t.Fatalf("F-003 violation: expected initial write + early-return second write to flag partial_transaction_failure, got gaps=%+v abstained=%v",
				wf.Gaps, wf.AbstainedDetectors)
		}
		if gap.EpistemicTier != types.EpistemicStronglySupported {
			t.Fatalf("expected direct Go AST partial_transaction_failure to be STRONGLY_SUPPORTED, got %s", gap.EpistemicTier)
		}
	})

	t.Run("cross_func_preceding_write_and_callee_early_return_continuation_flag_partial_tx", func(t *testing.T) {
		sb1, g1, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/earlyretcross1\n\ngo 1.22\n",
			"svc/checkout.go": `package svc

type Order struct {
	ID      string
	Express bool
}
type Repo struct{}
type Billing struct{}

func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }

func saveOrderHelper(repo *Repo, o *Order) error     { return repo.SaveOrder(o) }
func chargeCardHelper(billing *Billing, o *Order) error { return billing.ChargeCard(o) }

func CheckoutViaHelpers(repo *Repo, billing *Billing, order *Order) error {
	if err := saveOrderHelper(repo, order); err != nil {
		return err
	}
	if order.Express {
		chargeCardHelper(billing, order)
		return nil
	}
	return nil
}
`,
		})
		wf1 := AnalyzeBusinessWorkflows(sb1, g1, nil)
		if _, ok := wfFindGap(wf1.Gaps, types.WorkflowGapPartialTransactionFailure); !ok {
			t.Fatalf("expected cross-function initial write + early-return second write to flag partial_transaction_failure, got gaps=%+v abstained=%v",
				wf1.Gaps, wf1.AbstainedDetectors)
		}

		// Callee returning early exits only the callee; caller continuation after callee still executes.
		sb2, g2, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/earlyretcross2\n\ngo 1.22\n",
			"svc/checkout.go": `package svc

type Repo struct{}
type Billing struct{}

func (r *Repo) SaveOrder(id string) error     { return nil }
func (b *Billing) ChargeCard(id string) error { return nil }

func maybeCharge(billing *Billing, express bool, id string) error {
	if express {
		billing.ChargeCard(id)
		return nil
	}
	return nil
}

func CheckoutThenSave(repo *Repo, billing *Billing, express bool, id string) error {
	maybeCharge(billing, express, id)
	return repo.SaveOrder(id)
}
`,
		})
		wf2 := AnalyzeBusinessWorkflows(sb2, g2, nil)
		foundCallerGap := false
		for _, gap := range wf2.Gaps {
			if gap.Kind == types.WorkflowGapPartialTransactionFailure && strings.Contains(gap.ID, "CheckoutThenSave") {
				foundCallerGap = true
				break
			}
		}
		if !foundCallerGap {
			t.Fatalf("expected CheckoutThenSave to flag partial_transaction_failure after callee early return, got gaps=%+v abstained=%v",
				wf2.Gaps, wf2.AbstainedDetectors)
		}
	})

	t.Run("ts_and_python_initial_write_before_early_return_flag_partial_tx", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/earlyretlang\n\ngo 1.22\n",
			"ts/checkout.ts": `export async function checkoutExpress(repo: any, billing: any, order: any): Promise<void> {
  await repo.saveOrder(order.id);
  if (order.express) {
    await billing.chargeCard(order.id);
    return;
  }
}
`,
			"py/checkout.py": `def checkout_express(repo, billing, order):
    repo.save_order(order.id)
    if order.express:
        billing.charge_card(order.id)
        return
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		sawTS := false
		sawPy := false
		for _, gap := range wf.Gaps {
			if gap.Kind != types.WorkflowGapPartialTransactionFailure {
				continue
			}
			if strings.Contains(gap.ID, "ts/checkout.ts") {
				sawTS = true
			}
			if strings.Contains(gap.ID, "py/checkout.py") {
				sawPy = true
			}
		}
		if !sawTS || !sawPy {
			t.Fatalf("expected partial_transaction_failure in both TS and Python for initial write + early-return second write, got gaps=%+v abstained=%v",
				wf.Gaps, wf.AbstainedDetectors)
		}
	})

	t.Run("unresolved_order_on_early_exit_abstains", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/unresolvedorder\n\ngo 1.22\n",
			"svc/noop.go": `package svc
func Placeholder() {}
`,
		})
		st := &wfWorkspaceState{
			funcsByKey:        map[string]*wfFuncFact{},
			funcsByName:       map[string][]*wfFuncFact{},
			funcsByModuleName: map[string][]*wfFuncFact{},
			staleFiles:        map[string]bool{},
			fileLineCounts:    map[string]int{},
			interfaceTypes:    map[string]bool{},
			abstained:         map[string]bool{},
		}
		fk := "func:svc/checkout.go:AmbiguousOrderCheckout"
		ff := &wfFuncFact{
			Key:        fk,
			Name:       "AmbiguousOrderCheckout",
			Module:     "svc",
			Path:       "svc/checkout.go",
			Line:       1,
			EndLine:    12,
			Lang:       "go",
			IsExported: true,
			FromGoAST:  true,
			WriteCalls: []wfCallSite{
				{
					FuncKey: fk,
					Name:    "repo.SaveOrder",
					Line:    4,
					Order:   0, // unresolved order
				},
				{
					FuncKey: fk,
					Name:    "billing.ChargeCard",
					Line:    7,
					Order:   0, // unresolved order
					BranchPath: []wfBranchFrame{
						{GroupID: 1, Arm: 0, ExitsEarly: true, OwnerFuncKey: fk, StartOrder: 0, EndOrder: 0},
					},
				},
			},
		}
		st.funcsByKey[fk] = ff
		st.funcsByName[ff.Name] = []*wfFuncFact{ff}
		st.funcsByModuleName["svc::"+ff.Name] = []*wfFuncFact{ff}

		gaps := st.detectWorkflowGaps(sb, g, nil, nil)
		if gap, ok := wfFindGap(gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("unresolved early-exit order MUST abstain rather than emit partial_transaction_failure, got %+v", gap)
		}
		if !st.abstained[string(types.WorkflowGapPartialTransactionFailure)] {
			t.Fatalf("expected partial_transaction_failure abstention when early-exit order is unresolved, got abstained=%v", st.abstained)
		}
	})
}

func TestPhase7BusinessWorkflowShadowedLexicalBlockFacts(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/shadow\n\ngo 1.22\n",
		"orders/shadow.go": `package orders

import "errors"

type Order struct {
	ID     string
	Status string
}

func getShadow() *Order {
	return &Order{ID: "shadow"}
}

func getShadowWithErr() (*Order, error) {
	return &Order{ID: "shadow"}, nil
}

func OuterExcludedInnerShadowGuard(order *Order) error {
	if order.Status == "CANCELLED" {
		return errors.New("already cancelled")
	}
	{
		order := &Order{}
		if order.Status != "CANCELLED" {
			return errors.New("inner must be cancelled")
		}
		_ = order
	}
	order.Status = "PAID"
	return nil
}

func OuterNotPollutedByInnerShadowMutation(order *Order) error {
	if order.Status == "CANCELLED" {
		return errors.New("already cancelled")
	}
	{
		order := &Order{Status: "NEW"}
		if order.Status != "NEW" {
			return errors.New("invalid")
		}
		order.Status = "SHIPPED"
	}
	order.Status = "PAID"
	return nil
}

func OuterPendingPreservedAcrossInnerShadow(order *Order) error {
	if order.Status != "PENDING" {
		return errors.New("must be pending")
	}
	{
		order := &Order{Status: "CANCELLED"}
		order.Status = "SHIPPED"
	}
	order.Status = "PAID"
	return nil
}

func InitClauseShadowDoesNotLeakToOuter(order *Order) error {
	if order.Status == "CANCELLED" {
		return errors.New("already cancelled")
	}
	if order := getShadow(); order.Status != "CANCELLED" {
		return nil
	}
	order.Status = "PAID"
	return nil
}

func InitClauseShadowPreservesOuterKnownState(order *Order) error {
	if order.Status != "PENDING" {
		return errors.New("must be pending")
	}
	if order := getShadow(); order.Status != "CANCELLED" {
		return nil
	}
	order.Status = "PAID"
	return nil
}

func MultiAssignSwitchAndRangeShadow(order *Order, items []*Order) error {
	if order.Status == "CANCELLED" {
		return errors.New("already cancelled")
	}
	if true {
		order, err := getShadowWithErr()
		if err != nil {
			return err
		}
		if order.Status != "CANCELLED" {
			return nil
		}
		order.Status = "DRAFT"
	}
	switch order := getShadow(); order.Status {
	case "CANCELLED":
		order.Status = "ARCHIVED"
	}
	for _, order := range items {
		if order.Status == "CANCELLED" {
			order.Status = "REOPENED"
		}
	}
	order.Status = "PAID"
	return nil
}

func NonShadowedBlockMutationPropagates(order *Order) error {
	if order.Status != "PENDING" {
		return errors.New("must be pending")
	}
	{
		order.Status = "AUTHORIZED"
	}
	order.Status = "PAID"
	return nil
}
`,
	})

	wf := AnalyzeBusinessWorkflows(sb, g, nil)
	byTrigger := map[string][]types.BusinessStateTransition{}
	for _, tr := range wf.StateTransitions {
		byTrigger[tr.TriggerSymbol] = append(byTrigger[tr.TriggerSymbol], tr)
	}

	lastTransitionTo := func(trigger, toState string) types.BusinessStateTransition {
		t.Helper()
		trs := byTrigger[trigger]
		for i := len(trs) - 1; i >= 0; i-- {
			if trs[i].ToState == toState {
				return trs[i]
			}
		}
		t.Fatalf("expected transition to %s in %s, got %+v", toState, trigger, trs)
		return types.BusinessStateTransition{}
	}

	t.Run("outer_excluded_inner_shadow_guard", func(t *testing.T) {
		tr := lastTransitionTo("OuterExcludedInnerShadowGuard", "PAID")
		if tr.FromState != "" {
			t.Fatalf("F-001 violation: shadowed inner order must not leak FromState=%q to outer assignment: %+v", tr.FromState, tr)
		}
	})

	t.Run("outer_not_polluted_by_inner_shadow_mutation", func(t *testing.T) {
		inner := lastTransitionTo("OuterNotPollutedByInnerShadowMutation", "SHIPPED")
		if inner.FromState != "NEW" {
			t.Fatalf("expected inner order SHIPPED transition FromState=NEW, got %+v", inner)
		}
		outer := lastTransitionTo("OuterNotPollutedByInnerShadowMutation", "PAID")
		if outer.FromState != "" {
			t.Fatalf("F-001 violation: outer PAID transition must have empty FromState after shadowed mutation, got %+v", outer)
		}
	})

	t.Run("outer_pending_preserved_across_inner_shadow", func(t *testing.T) {
		inner := lastTransitionTo("OuterPendingPreservedAcrossInnerShadow", "SHIPPED")
		if inner.FromState != "CANCELLED" {
			t.Fatalf("expected inner order SHIPPED transition FromState=CANCELLED, got %+v", inner)
		}
		outer := lastTransitionTo("OuterPendingPreservedAcrossInnerShadow", "PAID")
		if outer.FromState != "PENDING" {
			t.Fatalf("expected outer PAID transition to preserve FromState=PENDING across shadowed inner block, got %+v", outer)
		}
	})

	t.Run("init_clause_shadow_on_if", func(t *testing.T) {
		outerExcluded := lastTransitionTo("InitClauseShadowDoesNotLeakToOuter", "PAID")
		if outerExcluded.FromState != "" {
			t.Fatalf("F-001 violation: if-init shadowed order must not leak FromState=%q to outer PAID: %+v", outerExcluded.FromState, outerExcluded)
		}
		outerKnown := lastTransitionTo("InitClauseShadowPreservesOuterKnownState", "PAID")
		if outerKnown.FromState != "PENDING" {
			t.Fatalf("expected outer PENDING preserved across if-init shadow, got %+v", outerKnown)
		}
	})

	t.Run("multi_assign_switch_and_range_shadow", func(t *testing.T) {
		outer := lastTransitionTo("MultiAssignSwitchAndRangeShadow", "PAID")
		if outer.FromState != "" {
			t.Fatalf("F-001 violation: shadowed multi-assign/switch/range order leaked FromState=%q to outer PAID: %+v", outer.FromState, outer)
		}
	})

	t.Run("non_shadowed_block_mutation_still_propagates", func(t *testing.T) {
		outer := lastTransitionTo("NonShadowedBlockMutationPropagates", "PAID")
		if outer.FromState != "AUTHORIZED" {
			t.Fatalf("expected non-shadowed block mutation AUTHORIZED -> PAID, got %+v", outer)
		}
	})
}

func TestPhase7BusinessWorkflowSwitchFallthroughSourceStateF008(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/fallthrough\n\ngo 1.22\n",
		"orders/switch.go": `package orders

type Order struct {
	ID     string
	Status string
}

func SwitchFallthroughDiffStates(order *Order) {
	switch order.Status {
	case "PENDING":
		fallthrough
	case "PAID":
		order.Status = "SHIPPED"
	case "AUTHORIZED":
		order.Status = "SETTLED"
	}
}

func SwitchFallthroughSameState(order *Order) {
	switch order.Status {
	case "PENDING":
		order.Status = "PAID"
		fallthrough
	case "PAID":
		order.Status = "SHIPPED"
	}
}
`,
	})
	bw := AnalyzeBusinessWorkflows(sb, g, nil)
	if bw == nil {
		t.Fatal("expected non-nil BusinessWorkflowMap")
	}
	find := func(trigger, to string) types.BusinessStateTransition {
		t.Helper()
		for i := len(bw.StateTransitions) - 1; i >= 0; i-- {
			tr := bw.StateTransitions[i]
			if tr.TriggerSymbol == trigger && tr.ToState == to {
				return tr
			}
		}
		t.Fatalf("missing transition trigger=%s to=%s in %+v", trigger, to, bw.StateTransitions)
		return types.BusinessStateTransition{}
	}

	// Fallthrough from PENDING into case "PAID" must clear the case-derived PAID source state.
	trDiff := find("SwitchFallthroughDiffStates", "SHIPPED")
	if trDiff.FromState != "" {
		t.Fatalf("F-008 violation: fallthrough case must NOT produce FromState=%q (got %+v)", trDiff.FromState, trDiff)
	}
	// Non-fallthrough sibling case AUTHORIZED -> SETTLED still preserves its confirmed source state.
	trNormal := find("SwitchFallthroughDiffStates", "SETTLED")
	if trNormal.FromState != "AUTHORIZED" {
		t.Fatalf("expected non-fallthrough case AUTHORIZED -> SETTLED, got %+v", trNormal)
	}
	// When both incoming paths establish the exact same source state (PAID), FromState=PAID is preserved.
	trSame := find("SwitchFallthroughSameState", "SHIPPED")
	if trSame.FromState != "PAID" {
		t.Fatalf("expected fallthrough with identical incoming state PAID -> SHIPPED, got %+v", trSame)
	}
}

func TestPhase7BusinessWorkflowPredicateWritesAndShortCircuitAbstention(t *testing.T) {
	t.Run("predicate_and_switch_tag_writes_before_branch_write_flag_partial_tx", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			code string
		}{
			{
				name: "if_init_write_then_branch_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutInit(repo *Repo, billing *Billing, o *Order) error {
	if err := repo.SaveOrder(o); err == nil {
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "if_cond_direct_predicate_write_then_branch_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutDirectPred(repo *Repo, billing *Billing, o *Order) error {
	if repo.SaveOrder(o) == nil {
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "switch_tag_write_then_case_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutSwitchTag(repo *Repo, billing *Billing, o *Order) error {
	switch repo.SaveOrder(o) {
	case nil:
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "switch_first_case_expr_write_then_case_body_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutSwitchCaseExpr(repo *Repo, billing *Billing, o *Order) error {
	switch {
	case repo.SaveOrder(o) == nil:
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "for_cond_write_then_body_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutForCond(repo *Repo, billing *Billing, o *Order) error {
	for repo.SaveOrder(o) == nil {
		billing.ChargeCard(o)
		break
	}
	return nil
}
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sb, g, _ := wfSetupWorkspace(t, map[string]string{
					"go.mod":          "module example.com/predwrite\n\ngo 1.22\n",
					"svc/checkout.go": tc.code,
				})
				wf := AnalyzeBusinessWorkflows(sb, g, nil)
				if _, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); !ok {
					t.Fatalf("%s: expected partial_transaction_failure gap, got gaps=%+v abstained=%v",
						tc.name, wf.Gaps, wf.AbstainedDetectors)
				}
			})
		}
	})

	t.Run("ambiguous_short_circuit_and_secondary_case_writes_abstain", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			code string
		}{
			{
				name: "short_circuit_or_rhs_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutShortCircuitOr(repo *Repo, billing *Billing, o *Order, skip bool) error {
	if skip || repo.SaveOrder(o) == nil {
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "short_circuit_and_rhs_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutShortCircuitAnd(repo *Repo, billing *Billing, o *Order, ok bool) error {
	if ok && repo.SaveOrder(o) == nil {
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "short_circuit_or_rhs_callee_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func saveOrderHelper(repo *Repo, o *Order) error { return repo.SaveOrder(o) }
func CheckoutShortCircuitHelper(repo *Repo, billing *Billing, o *Order, skip bool) error {
	if skip || saveOrderHelper(repo, o) == nil {
		billing.ChargeCard(o)
		return nil
	}
	return nil
}
`,
			},
			{
				name: "secondary_switch_case_expr_write",
				code: `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutSecondaryCase(repo *Repo, billing *Billing, o *Order, fast bool) error {
	switch {
	case fast:
		billing.ChargeCard(o)
	case repo.SaveOrder(o) == nil:
		return nil
	}
	return nil
}
`,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				sb, g, _ := wfSetupWorkspace(t, map[string]string{
					"go.mod":          "module example.com/shortcircuit\n\ngo 1.22\n",
					"svc/checkout.go": tc.code,
				})
				wf := AnalyzeBusinessWorkflows(sb, g, nil)
				if gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
					t.Fatalf("%s: expected abstention rather than partial_transaction_failure gap, got %+v", tc.name, gap)
				}
				if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapPartialTransactionFailure)) {
					t.Fatalf("%s: expected partial_transaction_failure in AbstainedDetectors, got %v", tc.name, wf.AbstainedDetectors)
				}
			})
		}
	})

	t.Run("mutually_exclusive_else_if_and_pure_short_circuit_predicate", func(t *testing.T) {
		// Mutually exclusive else-if predicate write must produce 0 gaps without false abstention.
		sbExcl, gExcl, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/elseifexcl\n\ngo 1.22\n",
			"svc/checkout.go": `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutElseIfExclusive(repo *Repo, billing *Billing, o *Order, fast bool) error {
	if fast {
		return repo.SaveOrder(o)
	} else if billing.ChargeCard(o) == nil {
		return nil
	}
	return nil
}
`,
		})
		wfExcl := AnalyzeBusinessWorkflows(sbExcl, gExcl, nil)
		if gap, ok := wfFindGap(wfExcl.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("mutually exclusive else-if write must produce 0 partial_transaction_failure gaps, got %+v", gap)
		}

		// Pure predicate helper in short-circuit RHS must NOT prevent flagging genuine sequential writes.
		sbPure, gPure, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/purepred\n\ngo 1.22\n",
			"svc/checkout.go": `package svc
type Order struct{ ID string; Ready bool }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func isOrderReady(o *Order) bool             { return o != nil && o.Ready }
func CheckoutPureShortCircuit(repo *Repo, billing *Billing, o *Order, ok bool) error {
	if ok && isOrderReady(o) {
		if err := repo.SaveOrder(o); err != nil {
			return err
		}
		return billing.ChargeCard(o)
	}
	return nil
}
`,
		})
		wfPure := AnalyzeBusinessWorkflows(sbPure, gPure, nil)
		if _, ok := wfFindGap(wfPure.Gaps, types.WorkflowGapPartialTransactionFailure); !ok {
			t.Fatalf("pure short-circuit predicate helper must still allow flagging sequential writes, got gaps=%+v abstained=%v",
				wfPure.Gaps, wfPure.AbstainedDetectors)
		}
	})

	t.Run("for_loop_post_statement_reachability_F005", func(t *testing.T) {
		// 1. Unreachable post due to unconditional break -> MUST produce 0 partial_transaction_failure gaps.
		sbUnreachBreak, gUnreachBreak, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/postbreak\n\ngo 1.22\n",
			"svc/checkout.go": `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutUnreachablePostBreak(repo *Repo, billing *Billing, o *Order) error {
	for i := 0; i < 1; billing.ChargeCard(o) {
		if err := repo.SaveOrder(o); err != nil {
			return err
		}
		break
	}
	return nil
}
`,
		})
		wfUnreachBreak := AnalyzeBusinessWorkflows(sbUnreachBreak, gUnreachBreak, nil)
		if gap, ok := wfFindGap(wfUnreachBreak.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("F-005 violation: unreachable post after unconditional break must NOT emit partial_transaction_failure, got %+v", gap)
		}

		// 2. Reachable post (normal loop iteration falls through to post) -> MUST flag partial_transaction_failure.
		sbReach, gReach, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/postreach\n\ngo 1.22\n",
			"svc/checkout.go": `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutReachablePost(repo *Repo, billing *Billing, o *Order) error {
	for i := 0; i < 1; billing.ChargeCard(o) {
		repo.SaveOrder(o)
		i++
	}
	return nil
}
`,
		})
		wfReach := AnalyzeBusinessWorkflows(sbReach, gReach, nil)
		if _, ok := wfFindGap(wfReach.Gaps, types.WorkflowGapPartialTransactionFailure); !ok {
			t.Fatalf("expected partial_transaction_failure for reachable loop post write, got gaps=%+v abstained=%v",
				wfReach.Gaps, wfReach.AbstainedDetectors)
		}

		// 3. Conditional break before post -> MUST abstain rather than overclaim.
		sbCond, gCond, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/postcond\n\ngo 1.22\n",
			"svc/checkout.go": `package svc
type Order struct{ ID string }
type Repo struct{}
type Billing struct{}
func (r *Repo) SaveOrder(o *Order) error     { return nil }
func (b *Billing) ChargeCard(o *Order) error { return nil }
func CheckoutConditionalPost(repo *Repo, billing *Billing, o *Order, done bool) error {
	for i := 0; i < 2; billing.ChargeCard(o) {
		repo.SaveOrder(o)
		if done {
			break
		}
		i++
	}
	return nil
}
`,
		})
		wfCond := AnalyzeBusinessWorkflows(sbCond, gCond, nil)
		if gap, ok := wfFindGap(wfCond.Gaps, types.WorkflowGapPartialTransactionFailure); ok {
			t.Fatalf("conditional loop post write must abstain rather than emit partial_transaction_failure, got %+v", gap)
		}
		foundAbstain := false
		for _, a := range wfCond.AbstainedDetectors {
			if a == string(types.WorkflowGapPartialTransactionFailure) {
				foundAbstain = true
				break
			}
		}
		if !foundAbstain {
			t.Fatalf("expected partial_transaction_failure abstention on conditional loop post, got abstained=%v", wfCond.AbstainedDetectors)
		}
	})
}
