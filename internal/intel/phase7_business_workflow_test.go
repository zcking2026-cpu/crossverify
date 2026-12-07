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
		if gap.EpistemicTier != types.EpistemicConfirmed {
			t.Fatalf("expected fresh Go AST missing_state_transition gap to have CONFIRMED tier, got %s", gap.EpistemicTier)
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
			"go.mod": "module example.com/huge\n\ngo 1.22\n",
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
