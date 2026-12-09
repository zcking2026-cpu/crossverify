package intel

import (
	"slices"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestPhase9ExtensionPartitionParityAndEpistemicGuardrails(t *testing.T) {
	t.Run("exhaustive_disjoint_extension_partition_parity", func(t *testing.T) {
		legacyExts := []string{
			".java", ".kt", ".kts", ".scala", ".groovy",
			".rs", ".rb", ".cs", ".fs", ".vb", ".php",
			".swift", ".m", ".mm", ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
			".sql", ".proto", ".graphql", ".gql",
			".ex", ".exs", ".erl", ".hrl", ".hs", ".clj", ".cljs",
			".lua", ".r", ".jl", ".dart", ".zig", ".nim",
			".pl", ".pm", ".sh", ".bash", ".zsh", ".ps1",
			".vue", ".svelte", ".astro", ".sol",
		}
		for _, ext := range legacyExts {
			inRuntime := unsupportedRuntimeLanguageExts[ext]
			inSchema := schemaOrInfraFileExts[ext]
			if !inRuntime && !inSchema {
				t.Fatalf("legacy extension %q dropped from partition", ext)
			}
			if inRuntime && inSchema {
				t.Fatalf("extension %q appears in BOTH unsupportedRuntimeLanguageExts and schemaOrInfraFileExts", ext)
			}
		}
		for _, newExt := range []string{".tf", ".hcl", ".prisma"} {
			if !schemaOrInfraFileExts[newExt] {
				t.Fatalf("expected new schema/infra extension %q in schemaOrInfraFileExts", newExt)
			}
			if unsupportedRuntimeLanguageExts[newExt] {
				t.Fatalf("extension %q must not be in unsupportedRuntimeLanguageExts", newExt)
			}
		}
		for ext := range unsupportedRuntimeLanguageExts {
			if schemaOrInfraFileExts[ext] {
				t.Fatalf("disjointness violation: %q in both maps", ext)
			}
			if isWorkflowCodeFile("a" + ext) {
				t.Fatalf("runtime unsupported ext %q overlaps supported workflow code ext", ext)
			}
		}
		for ext := range schemaOrInfraFileExts {
			if isWorkflowCodeFile("a" + ext) {
				t.Fatalf("schema/infra ext %q overlaps supported workflow code ext", ext)
			}
		}
	})

	t.Run("declarative_schema_caps_tier_without_blind_abstention_cliff", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p9decl\n\ngo 1.22\n",
			"proto/order.proto": `syntax = "proto3";
package orders;
message Order { string id = 1; string status = 2; }
`,
			"schema/schema.prisma": `model Order {
  id     String @id
  status String
}
`,
			"infra/main.tf": `resource "aws_sqs_queue" "orders" { name = "orders" }`,
			"migrations/001_init.sql": `CREATE TABLE orders (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL
);
`,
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

		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		cov := wf.ScanCoverage
		if cov == nil {
			t.Fatal("expected ScanCoverage populated")
		}
		if cov.UnsupportedLanguageFileCount != 0 {
			t.Fatalf("expected UnsupportedLanguageFileCount=0 for declarative schema/infra files, got %d", cov.UnsupportedLanguageFileCount)
		}
		if cov.SchemaOrInfraFileCount != 4 || !cov.HasUninspectedSchemaOrInfra {
			t.Fatalf("expected SchemaOrInfraFileCount=4 and HasUninspectedSchemaOrInfra=true, got %+v", cov)
		}
		if cov.SchemaOrInfraMayAffectWorkflow {
			t.Fatalf("pure declarative DDL/proto/prisma/tf must NOT set SchemaOrInfraMayAffectWorkflow=true")
		}
		if wf.CoverageIncomplete {
			t.Fatalf("pure declarative schema/infra files must NOT force CoverageIncomplete=true")
		}
		if cov.TotalCandidateFiles < cov.ScannedFileCount+cov.SchemaOrInfraFileCount {
			t.Fatalf("expected TotalCandidateFiles (%d) to include SchemaOrInfraFileCount (%d)", cov.TotalCandidateFiles, cov.SchemaOrInfraFileCount)
		}
		// Workflows MUST stay capped below CONFIRMED (STRONGLY_SUPPORTED).
		for _, w := range wf.Workflows {
			if w.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("epistemic ceiling violation: workflow %s promoted to CONFIRMED despite SchemaOrInfraFileCount=%d", w.Entrypoint, cov.SchemaOrInfraFileCount)
			}
		}
		// Runtime Go D1 detector MUST still fire (no blind abstention cliff).
		gap, ok := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition)
		if !ok {
			t.Fatalf("expected Go D1 missing_state_transition to still fire alongside pure declarative schema files, abstained=%v", wf.AbstainedDetectors)
		}
		if gap.EpistemicTier == types.EpistemicConfirmed {
			t.Fatalf("absence gap must never be CONFIRMED, got %+v", gap)
		}
	})

	t.Run("sql_trigger_and_shell_script_trigger_conservative_abstention", func(t *testing.T) {
		cases := []struct {
			name string
			path string
			body string
		}{
			{
				name: "sql_create_trigger",
				path: "db/triggers.sql",
				body: "CREATE OR REPLACE TRIGGER trg_order_refund AFTER UPDATE ON orders BEGIN UPDATE orders SET status='refunded'; END;",
			},
			{
				name: "sql_create_function",
				path: "db/funcs.sql",
				body: "create function archive_order() returns trigger as $$ begin return new; end; $$ language plpgsql;",
			},
			{
				name: "shell_script",
				path: "scripts/reconcile.sh",
				body: "#!/usr/bin/env bash\npsql -c \"UPDATE orders SET status='refunded'\"\n",
			},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				sb, g, _ := wfSetupWorkspace(t, map[string]string{
					"go.mod": "module example.com/p9trig\n\ngo 1.22\n",
					tc.path:  tc.body,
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

func CreateOrder(id string) *Order { return &Order{ID: id, Status: StatusPending} }
func MarkPaid(o *Order)            { o.Status = StatusPaid }
`,
				})
				wf := AnalyzeBusinessWorkflows(sb, g, nil)
				if wf.ScanCoverage == nil || !wf.ScanCoverage.SchemaOrInfraMayAffectWorkflow || !wf.CoverageIncomplete {
					t.Fatalf("expected SchemaOrInfraMayAffectWorkflow=true and CoverageIncomplete=true for %s, got cov=%+v", tc.name, wf.ScanCoverage)
				}
				if _, hasD1 := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition); hasD1 {
					t.Fatalf("expected D1 missing_state_transition to abstain on %s", tc.name)
				}
				if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
					t.Fatalf("expected missing_state_transition in AbstainedDetectors for %s, got %v", tc.name, wf.AbstainedDetectors)
				}
			})
		}
	})

	t.Run("sql_expanded_routine_headers_and_string_comment_safety", func(t *testing.T) {
		// Verify stripSQLComments strips -- and ordinary /* ... */ while preserving single-quoted
		// literals and unwrapping MySQL executable comments (`/*! ... */`, `/*!50003 ... */`).
		stripped := stripSQLComments([]byte("INSERT INTO cfg VALUES ('-- keep', '/* keep */'); -- CREATE TRIGGER nope\n/* CREATE FUNCTION nope() */\n/* /*!50003 CREATE TRIGGER nested_nope */ */\n/*!50003 CREATE DEFINER='root'@'localhost' TRIGGER ok_trig /* inner nope */ AFTER INSERT ON orders FOR EACH ROW BEGIN SET @x = '*/'; END */;;\nCREATE TEMP FUNCTION ok() RETURNS INT AS $$ SELECT 1 $$ LANGUAGE SQL;"))
		if !strings.Contains(stripped, "'-- keep'") || !strings.Contains(stripped, "'/* keep */'") || !strings.Contains(stripped, "'*/'") {
			t.Fatalf("stripSQLComments mangled single-quoted string literals: %q", stripped)
		}
		if strings.Contains(stripped, "nope") {
			t.Fatalf("stripSQLComments left comment content behind: %q", stripped)
		}
		if !strings.Contains(stripped, "TRIGGER ok_trig") {
			t.Fatalf("stripSQLComments failed to unwrap MySQL executable comment: %q", stripped)
		}
		if strings.Contains(stripped, "/*!50003") || strings.Contains(stripped, "END */") {
			t.Fatalf("stripSQLComments left MySQL executable comment delimiters behind: %q", stripped)
		}

		// (a) Executable SQL routine/trigger headers that previously missed must set
		// SchemaOrInfraMayAffectWorkflow=true & CoverageIncomplete=true and abstain D1.
		execCases := []struct {
			name string
			path string
			body string
		}{
			{
				name: "mysql_definer_spaced_trigger",
				path: "db/001_definer_trigger.sql",
				body: "CREATE DEFINER = 'root' @ 'localhost' TRIGGER trg_orders_after AFTER UPDATE ON orders FOR EACH ROW SET NEW.status = 'refunded';",
			},
			{
				name: "temp_function",
				path: "db/002_temp_fn.sql",
				body: "CREATE TEMP FUNCTION sync_order_status() RETURNS void AS $$ BEGIN UPDATE orders SET status='refunded'; END; $$ LANGUAGE plpgsql;",
			},
			{
				name: "temporary_or_replace_function",
				path: "db/003_temporary_fn.sql",
				body: "CREATE OR REPLACE TEMPORARY FUNCTION calc_refund(id TEXT) RETURNS INT AS $$ SELECT 1 $$ LANGUAGE SQL;",
			},
			{
				name: "event_trigger",
				path: "db/004_event_trigger.sql",
				body: "CREATE EVENT TRIGGER trg_ddl_audit ON ddl_command_end EXECUTE FUNCTION log_ddl();",
			},
			{
				name: "procedure_after_string_with_comment_markers",
				path: "db/005_proc_after_str.sql",
				body: "INSERT INTO notes(msg) VALUES ('/* not a comment -- still string');\nCREATE OR REPLACE PROCEDURE sp_reconcile_orders() LANGUAGE plpgsql AS $$ BEGIN UPDATE orders SET status='refunded'; END; $$;",
			},
			{
				name: "postgres_do_dollar_block",
				path: "db/006_do_block.sql",
				body: "DO $$ BEGIN UPDATE orders SET status = 'refunded' WHERE status = 'paid'; END $$;",
			},
			{
				name: "postgres_do_tagged_dollar_block",
				path: "db/007_do_tagged.sql",
				body: "DO $mig$ BEGIN UPDATE orders SET status = 'refunded'; END $mig$;",
			},
			{
				name: "postgres_do_single_quoted_block",
				path: "db/008_do_quoted.sql",
				body: "DO LANGUAGE plpgsql 'BEGIN UPDATE orders SET status = ''refunded''; END;';",
			},
			{
				name: "mysqldump_executable_comment_trigger",
				path: "db/009_mysqldump_trigger.sql",
				body: "/*!50003 CREATE DEFINER='root'@'localhost' TRIGGER trg_orders_after_ins AFTER INSERT ON orders FOR EACH ROW BEGIN UPDATE orders SET status = 'refunded' WHERE id = NEW.id; END */;;",
			},
			{
				name: "mysql_unversioned_executable_comment_function",
				path: "db/010_mysql_exec_fn.sql",
				body: "/*! CREATE FUNCTION fn_sync_order_status(p_id TEXT) RETURNS INT DETERMINISTIC BEGIN RETURN 1; END */;",
			},
		}
		for _, tc := range execCases {
			t.Run(tc.name, func(t *testing.T) {
				sb, g, _ := wfSetupWorkspace(t, map[string]string{
					"go.mod": "module example.com/p9sqlexec\n\ngo 1.22\n",
					tc.path:  tc.body,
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

func CreateOrder(id string) *Order { return &Order{ID: id, Status: StatusPending} }
func MarkPaid(o *Order)            { o.Status = StatusPaid }
`,
				})
				wf := AnalyzeBusinessWorkflows(sb, g, nil)
				if wf.ScanCoverage == nil || !wf.ScanCoverage.SchemaOrInfraMayAffectWorkflow || !wf.CoverageIncomplete {
					t.Fatalf("%s: expected SchemaOrInfraMayAffectWorkflow=true and CoverageIncomplete=true, got incomplete=%t cov=%+v",
						tc.name, wf.CoverageIncomplete, wf.ScanCoverage)
				}
				if _, hasD1 := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition); hasD1 {
					t.Fatalf("%s: expected D1 missing_state_transition to abstain", tc.name)
				}
				if !wfContainsString(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
					t.Fatalf("%s: expected missing_state_transition in AbstainedDetectors, got %v", tc.name, wf.AbstainedDetectors)
				}
			})
		}

		// (b) Declarative DDL migration containing commented-out triggers/functions/DO blocks
		// must keep SchemaOrInfraMayAffectWorkflow=false and NOT falsely trigger conservative abstention.
		t.Run("commented_sql_routines_do_not_trigger_abstention", func(t *testing.T) {
			sb, g, _ := wfSetupWorkspace(t, map[string]string{
				"go.mod": "module example.com/p9sqlcomment\n\ngo 1.22\n",
				"migrations/002_comments_only.sql": `-- CREATE TRIGGER trg_fake AFTER UPDATE ON orders BEGIN END;
-- DO $$ BEGIN UPDATE orders SET status='refunded'; END $$;
/* CREATE FUNCTION fn_fake() RETURNS trigger AS $$ BEGIN RETURN NEW; END; $$ LANGUAGE plpgsql; */
/* outer /* nested */ CREATE DEFINER='root'@'localhost' PROCEDURE sp_fake() BEGIN END; */
/* /*!50003 CREATE TRIGGER trg_nested_fake AFTER INSERT ON orders FOR EACH ROW BEGIN END */ */
/*!40101 SET NAMES utf8mb4 */;
CREATE TABLE orders (
    id TEXT PRIMARY KEY,
    status TEXT NOT NULL
);
COMMENT ON TABLE orders IS 'Historical note: avoid CREATE TRIGGER or DO $$ blocks in migrations';
INSERT INTO orders (id, status) VALUES ('seed-1', 'pending') ON CONFLICT (id) DO NOTHING;
`,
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

func CreateOrder(id string) *Order { return &Order{ID: id, Status: StatusPending} }
func MarkPaid(o *Order)            { o.Status = StatusPaid }
`,
			})
			wf := AnalyzeBusinessWorkflows(sb, g, nil)
			if wf.ScanCoverage == nil {
				t.Fatal("expected ScanCoverage populated")
			}
			if wf.ScanCoverage.SchemaOrInfraMayAffectWorkflow {
				t.Fatalf("commented-out SQL triggers/functions must NOT set SchemaOrInfraMayAffectWorkflow=true, got %+v", wf.ScanCoverage)
			}
			if wf.CoverageIncomplete {
				t.Fatalf("declarative DDL with commented triggers/functions must NOT force CoverageIncomplete=true, got warnings=%v", wf.Warnings)
			}
			if _, hasD1 := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition); !hasD1 {
				t.Fatalf("expected Go D1 missing_state_transition to still fire when SQL only has commented routines, abstained=%v", wf.AbstainedDetectors)
			}
		})
	})
}

func TestPhase9ExplicitEmptyFocusConsistency(t *testing.T) {
	sb, g, _ := wfSetupWorkspace(t, map[string]string{
		"go.mod": "module example.com/p9focus\n\ngo 1.22\n",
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

func CreateOrder(id string) *Order { return &Order{ID: id, Status: StatusPending} }
func MarkPaid(o *Order)            { o.Status = StatusPaid }
`,
	})

	// nil focus => omitted (scans workspace).
	wfNil := AnalyzeBusinessWorkflows(sb, g, nil)
	if wfNil.ScannedFileCount == 0 || (wfNil.ScanCoverage != nil && wfNil.ScanCoverage.FocusInvalidOrEmpty) {
		t.Fatalf("nil focus should scan workspace cleanly, got scanned=%d cov=%+v", wfNil.ScannedFileCount, wfNil.ScanCoverage)
	}

	// Explicit empty / blank / dot / outside focus => fail closed consistently in BOTH AnalyzeBusinessWorkflows & BuildUnderstanding.
	for _, tc := range []struct {
		name  string
		focus []string
	}{
		{name: "explicit_empty_slice", focus: []string{}},
		{name: "blank_entries", focus: []string{"   ", "\t"}},
		{name: "dot_entry", focus: []string{"."}},
		{name: "outside_workspace", focus: []string{"../escape.go"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wf := AnalyzeBusinessWorkflows(sb, g, tc.focus)
			if !wf.CoverageIncomplete || wf.ScannedFileCount != 0 || len(wf.Gaps) != 0 {
				t.Fatalf("expected fail-closed empty result for %s, got incomplete=%t scanned=%d gaps=%+v", tc.name, wf.CoverageIncomplete, wf.ScannedFileCount, wf.Gaps)
			}
			if wf.ScanCoverage == nil || !wf.ScanCoverage.FocusInvalidOrEmpty {
				t.Fatalf("expected FocusInvalidOrEmpty=true for %s, got %+v", tc.name, wf.ScanCoverage)
			}

			u, err := BuildUnderstanding(sb, g, tc.focus, nil, 0)
			if err != nil {
				t.Fatalf("BuildUnderstanding(%s): %v", tc.name, err)
			}
			if u.ClosureVerified || len(u.Modules) != 0 {
				t.Fatalf("expected BuildUnderstanding(%s) ClosureVerified=false and 0 modules, got closure=%t mods=%d", tc.name, u.ClosureVerified, len(u.Modules))
			}
			if u.BusinessWorkflows == nil || !u.BusinessWorkflows.CoverageIncomplete || u.BusinessWorkflows.ScanCoverage == nil || !u.BusinessWorkflows.ScanCoverage.FocusInvalidOrEmpty || len(u.BusinessWorkflows.Gaps) != 0 {
				t.Fatalf("expected BuildUnderstanding(%s) BusinessWorkflows to report FocusInvalidOrEmpty=true and 0 gaps, got %+v", tc.name, u.BusinessWorkflows)
			}
		})
	}
}

func TestPhase9DeferredBatch1IODiscardAddrEscapeAndPyNestedGuard(t *testing.T) {
	t.Run("go_io_discard_addr_escape_invalidation", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p9addr\n\ngo 1.22\n",
			"sink/addr.go": `package sink

import (
	"bytes"
	"fmt"
	"io"
	"os"
)

func swapWriter(w *io.Writer, f *os.File) { *w = f }
func swapAndReturn(w *io.Writer, f *os.File, s string) string {
	*w = f
	return s
}

func CleanAliasNoEscape(id string) {
	w := io.Discard
	_, _ = io.WriteString(w, id)
	var b bytes.Buffer
	_, _ = fmt.Fprintf(&b, "%s", id)
}

func EscapeViaCallBeforeWrite(f *os.File, id string) {
	w := io.Discard
	swapWriter(&w, f)
	_, _ = io.WriteString(w, id)
}

func EscapeInSameStmtCallArg(f *os.File, id string) {
	w := io.Discard
	_, _ = io.WriteString(w, swapAndReturn(&w, f, id))
}

func EscapeInsideLoop(f *os.File, id string) {
	w := io.Discard
	for i := 0; i < 2; i++ {
		_, _ = io.WriteString(w, id)
		swapWriter(&w, f)
	}
}

func EscapeViaPointerAlias(f *os.File, id string) {
	w := io.Discard
	p := &w
	*p = f
	_, _ = io.WriteString(w, id)
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		allErr := wfFindAllGaps(wf.Gaps, types.WorkflowGapIncompleteFailureHandling)
		caughtFuncs := map[string]bool{}
		for _, gap := range allErr {
			for _, fn := range []string{"CleanAliasNoEscape", "EscapeViaCallBeforeWrite", "EscapeInSameStmtCallArg", "EscapeInsideLoop", "EscapeViaPointerAlias"} {
				if strings.Contains(gap.Title, fn) {
					caughtFuncs[fn] = true
				}
			}
		}
		if caughtFuncs["CleanAliasNoEscape"] {
			t.Fatalf("CleanAliasNoEscape must NOT fire false positive: %+v", allErr)
		}
		for _, want := range []string{"EscapeViaCallBeforeWrite", "EscapeInSameStmtCallArg", "EscapeInsideLoop", "EscapeViaPointerAlias"} {
			if !caughtFuncs[want] {
				t.Fatalf("expected &w escape in %s to invalidate io.Discard alias and catch discarded error, got gaps=%+v", want, allErr)
			}
		}
	})

	t.Run("python_nested_function_does_not_pollute_unqualified_index", func(t *testing.T) {
		pySrc := `def apply_record(db, order):
    db.save_order(order)

def outer_helper():
    def apply_record():
        return None
    return apply_record

def run_checkout(db, ledger, order):
    apply_record(db, order)
    ledger.save_entry(order)
`
		stPy := &wfWorkspaceState{
			funcsByKey:          map[string]*wfFuncFact{},
			funcsByName:         map[string][]*wfFuncFact{},
			funcsByModuleName:   map[string][]*wfFuncFact{},
			scannedByLanguage:   map[string]int{},
			parseFailuresByLang: map[string]int{},
		}
		stPy.extractPythonWorkflowFacts("py/svc.py", []byte(pySrc), false)
		stPy.resolveLocalCallees()

		if got := len(stPy.funcsByName["apply_record"]); got != 1 {
			t.Fatalf("expected exactly 1 top-level apply_record in funcsByName (nested helper excluded), got %d", got)
		}
		if got := len(stPy.funcsByModuleName["py::apply_record"]); got != 1 {
			t.Fatalf("expected exactly 1 top-level apply_record in funcsByModuleName (nested helper excluded), got %d", got)
		}
		runFn := stPy.funcsByKey["func:py/svc.py:run_checkout"]
		if runFn == nil {
			t.Fatal("expected run_checkout extracted")
		}
		if !slices.Contains(runFn.LocalCallees, "func:py/svc.py:apply_record") {
			t.Fatalf("expected run_checkout to resolve top-level apply_record cleanly, got LocalCallees=%v", runFn.LocalCallees)
		}
	})
}

func TestPhase9AllEightRealWorldPatterns(t *testing.T) {
	t.Run("1_orm_hooks_and_dynamic_mutations", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p9p1\n\ngo 1.22\n",
			"orders/gorm.go": `package orders

import "gorm.io/gorm"

type OrderStatus string
const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)
type Order struct { Status OrderStatus }
func (o *Order) AfterUpdate(tx *gorm.DB) error { return nil }
func CreateOrder() *Order { return &Order{Status: StatusPending} }
func PayOrder(db *gorm.DB, o *Order) error {
	return db.Transaction(func(tx *gorm.DB) error {
		return tx.Model(o).Update("status", StatusPaid).Error
	})
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if _, hasD1 := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition); hasD1 {
			t.Fatalf("expected GORM AfterUpdate hook to abstain D1, got gaps=%+v", wf.Gaps)
		}
		if !strings.Contains(wf.ScanCoverage.AbstainedByDetector[string(types.WorkflowGapMissingStateTransition)], "orm_hook") {
			t.Fatalf("expected orm_hook abstention reason, got %+v", wf.ScanCoverage.AbstainedByDetector)
		}
	})

	t.Run("2_dependency_injection_go_ts_py", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p9p2\n\ngo 1.22\n",
			"ports/repo.go": `package ports
type Store interface {
	SaveOrder(id string) error
	SaveLedger(id string) error
}
`,
			"svc/order.go": `package svc
import "example.com/p9p2/ports"
func PlaceOrder(store ports.Store, id string) error {
	if err := store.SaveOrder(id); err != nil { return err }
	return store.SaveLedger(id)
}
`,
			"nest/ctrl.ts": `@Controller("orders")
export class OrderController {
  constructor(
    @Inject("VERY_LONG_PRIMARY_ORDER_STORE_TOKEN_ONE") private readonly orderStore: OrderStoreInterface,
    @Inject("VERY_LONG_PRIMARY_LEDGER_STORE_TOKEN_TWO") private readonly ledgerStore: LedgerStoreInterface,
    @Inject("VERY_LONG_PRIMARY_AUDIT_STORE_TOKEN_THREE") private readonly auditStore: AuditStoreInterface,
  ) {}

  @Post("place")
  @UseInterceptors(IdempotencyInterceptor)
  async placeOrder(
    @Body() requestPayloadBody: PlaceOrderRequestPayloadDto,
    @Headers("x-trace-id-header") traceIdentifierHeader: string,
  ): Promise<void> {
    await this.orderStore.saveOrder(requestPayloadBody);
    await this.ledgerStore.saveLedger(requestPayloadBody);
  }
}
`,
			"fast/api.py": `@app.post("/place")
async def place_order(
    payload: dict,
    store=Depends(get_store),
    ledger=Depends(get_ledger),
):
    store.save_order(payload)
    ledger.save_entry(payload)
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if len(wf.Gaps) != 0 {
			t.Fatalf("expected zero FPs across Go cross-pkg interface, NestJS multiline DI, and FastAPI Depends, got %+v", wf.Gaps)
		}
		if !strings.Contains(wf.ScanCoverage.AbstainedByDetector[string(types.WorkflowGapPartialTransactionFailure)], "dependency_injection") {
			t.Fatalf("expected dependency_injection abstention reason, got %+v", wf.ScanCoverage.AbstainedByDetector)
		}
	})

	t.Run("3_async_consumers_and_5_event_driven_and_6_react_callbacks_and_7_dynamic_routing", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p9p3567\n\ngo 1.22\n",
			"events/order.go": `package events
type OrderStatus string
const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)
type Order struct{ Status OrderStatus }
type Bus struct{}
func (b *Bus) Publish(topic string, v any) error { return nil }
func NewOrder() *Order { return &Order{Status: StatusPending} }
func Pay(bus *Bus, o *Order) error {
	o.Status = StatusPaid
	return bus.Publish("order.paid", o)
}
`,
			"ui/Panel.tsx": `export function Panel(props: { id: string; idempotencyKey: string }) {
  useEffect(() => { metricsRepo.saveView(props.id); }, [props.id]);
  return <button onClick={() => { draftRepo.saveDraft(props.id); }}>Save</button>;
}
`,
			"dyn/routes.ts": `export function mount(app: any, verb: string, repo: any, ledger: any) {
  app[verb]("/orders", async (req: any) => {
    await repo.saveOrder(req);
    await ledger.saveEntry(req);
  });
}
`,
			"dyn/go_routes.go": `package dyn
import "net/http"
type RouteSpec struct { Path string; Handler http.HandlerFunc }
type Repo struct{}
func (r *Repo) SaveOrder(id string) error { return nil }
func (r *Repo) SaveLedger(id string) error { return nil }
func RegisterDynamic(mux *http.ServeMux, specs []RouteSpec) {
	for _, rt := range specs {
		mux.HandleFunc(rt.Path, rt.Handler)
	}
}
func CheckoutHandler(repo *Repo, w http.ResponseWriter, r *http.Request) {
	_ = repo.SaveOrder("1")
	if err := repo.SaveLedger("1"); err != nil { w.WriteHeader(500); return }
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		if _, hasD1 := wfFindGap(wf.Gaps, types.WorkflowGapMissingStateTransition); hasD1 {
			t.Fatalf("eventBus.Publish must abstain D1, got %+v", wf.Gaps)
		}
		if _, hasD5 := wfFindGap(wf.Gaps, types.WorkflowGapPartialTransactionFailure); hasD5 {
			t.Fatalf("React disjoint callbacks & dynamic routing must NOT emit D5 FP, got %+v", wf.Gaps)
		}
		// Syntactic D2a `_ = repo.SaveOrder("1")` must STILL be caught even in dynamic_routing module!
		if _, hasD2a := wfFindGap(wf.Gaps, types.WorkflowGapIncompleteFailureHandling); !hasD2a {
			t.Fatalf("syntactic D2a error discard must remain reportable, got %+v", wf.Gaps)
		}
		if !strings.Contains(wf.ScanCoverage.AbstainedByDetector[string(types.WorkflowGapMissingStateTransition)], "event_driven") {
			t.Fatalf("expected event_driven abstention on D1, got %+v", wf.ScanCoverage.AbstainedByDetector)
		}
		if !strings.Contains(wf.ScanCoverage.AbstainedByDetector[string(types.WorkflowGapPartialTransactionFailure)], "dynamic_routing") {
			t.Fatalf("expected dynamic_routing abstention on D5, got %+v", wf.ScanCoverage.AbstainedByDetector)
		}
	})

	t.Run("8_cross_language_bff_to_go_service_transaction", func(t *testing.T) {
		sb, g, _ := wfSetupWorkspace(t, map[string]string{
			"go.mod": "module example.com/p9xlangunit\n\ngo 1.22\n",
			"bff/client.ts": `export async function submitCheckout(cache: any, payload: any): Promise<void> {
  await cache.saveDraft(payload);
  await fetch("/api/orders", { method: "POST", signal: AbortSignal.timeout(3000) });
}
`,
			"orders/api.go": `package orders
import "net/http"
type OrderStatus string
const (
	StatusPending  OrderStatus = "pending"
	StatusPaid     OrderStatus = "paid"
	StatusRefunded OrderStatus = "refunded"
)
type Order struct{ Status OrderStatus }
type Repo struct{}
func (r *Repo) SaveOrder(id string) error  { return nil }
func (r *Repo) SaveLedger(id string) error { return nil }
func Mount(mux *http.ServeMux) { mux.HandleFunc("/api/orders", HandleOrder) }
func HandleOrder(w http.ResponseWriter, r *http.Request) {
	o := &Order{Status: StatusPending}
	o.Status = StatusPaid
	repo := &Repo{}
	if err := repo.SaveOrder("1"); err != nil { w.WriteHeader(500); return }
	if err := repo.SaveLedger("1"); err != nil { w.WriteHeader(500); return }
}
`,
		})
		wf := AnalyzeBusinessWorkflows(sb, g, nil)
		for _, kind := range []types.BusinessWorkflowGapKind{
			types.WorkflowGapMissingStateTransition,
			types.WorkflowGapMissingIdempotency,
			types.WorkflowGapPartialTransactionFailure,
		} {
			if gFound, has := wfFindGap(wf.Gaps, kind); has {
				t.Fatalf("expected cross-language BFF -> Go service flow to abstain %s, got %+v", kind, gFound)
			}
			if !strings.Contains(wf.ScanCoverage.AbstainedByDetector[string(kind)], "cross_language_transaction") {
				t.Fatalf("expected cross_language_transaction abstention reason on %s, got %+v", kind, wf.ScanCoverage.AbstainedByDetector)
			}
		}
	})
}
