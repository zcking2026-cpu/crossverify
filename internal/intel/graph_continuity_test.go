package intel

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestKnowledgeGraphTenEntityContinuityAndLiveCodePrecedence(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/shop\n\ngo 1.24\n\nrequire github.com/acme/metrics v1.2.0\n",
		"docs/requirements.md": `# Checkout Requirements
- Users must be able to place orders with validated line items.
- Checkout API must return order confirmation IDs.
`,
		"pkg/checkout/service.go": `package checkout

import "net/http"

type Order struct {
	ID string
}

func PlaceOrder(id string) Order {
	return Order{ID: id}
}

func HandleCheckout(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}

func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/checkout", HandleCheckout)
}
`,
		"pkg/checkout/service_test.go": `package checkout

import "testing"

func TestPlaceOrder(t *testing.T) {
	if got := PlaceOrder("ord_1"); got.ID != "ord_1" {
		t.Fatalf("unexpected order %+v", got)
	}
}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws-ten-entities",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph initial: %v", err)
	}

	now := time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	dec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:          "dec_checkout_1",
		AuditID:     "aud_shop_1",
		Outcome:     types.DecisionAccept,
		Rationale:   "Require positive order quantities",
		FindingIDs:  []string{"F-001"},
		CreatedAt:   now,
	})
	if !UpsertDecisionInGraph(g1, sb, dec, []string{"pkg/checkout/service.go"}, now) {
		t.Fatalf("expected UpsertDecisionInGraph to succeed")
	}

	enr := types.FindingEnrichment{
		FindingID:       "F-001",
		Severity:        types.SeverityHigh,
		Status:          types.StatusOpen,
		ValidationState: types.ValidationConfirmed,
		AffectedFiles:   []string{"pkg/checkout/service.go"},
	}
	if !UpsertFindingInGraph(g1, sb, "aud_shop_1", enr, []string{"pkg/checkout/service.go"}, now) {
		t.Fatalf("expected UpsertFindingInGraph to succeed")
	}

	task := types.ImprovementTask{
		ID:            "tsk_checkout_1",
		Title:         "Validate checkout order payload",
		Status:        types.TaskOpen,
		Revision:      1,
		DecisionID:    dec.ID,
		FindingIDs:    []string{"F-001"},
		AffectedFiles: []string{"pkg/checkout/service.go"},
	}
	if !UpsertTaskInGraph(g1, sb, "aud_shop_1", task, []string{"pkg/checkout/service.go"}, now) {
		t.Fatalf("expected UpsertTaskInGraph to succeed")
	}

	if !UpsertCodeChangeInGraph(g1, sb, "git:abc1234", "git_commit", "Initial checkout service", []string{"pkg/checkout/service.go"}, "abc1234deadbeef", now) {
		t.Fatalf("expected UpsertCodeChangeInGraph to succeed")
	}

	// Verify all 10 required Knowledge Graph entity kinds are present.
	expectedKinds := []types.GraphNodeKind{
		types.NodeModule,
		types.NodeFeature,
		types.NodeRequirement,
		types.NodeAPI,
		types.NodeDependency,
		types.NodeDecision,
		types.NodeFinding,
		types.NodeTask,
		types.NodeTest,
		types.NodeCommit,
	}
	seenKinds := map[types.GraphNodeKind]int{}
	for _, n := range g1.Nodes {
		seenKinds[n.Kind]++
	}
	for _, k := range expectedKinds {
		if seenKinds[k] == 0 {
			t.Fatalf("expected at least one %s node in Knowledge Graph, counts=%v", k, seenKinds)
		}
	}

	// Verify feature queries work directly on synthesized NodeFeature nodes.
	featModRes, err := RunQuery(sb, g1, types.QueryModulesForFeature, "checkout", nil, 0, nil)
	if err != nil {
		t.Fatalf("QueryGraph(modules_for_feature): %v", err)
	}
	foundCheckoutMod := false
	for _, n := range featModRes.Nodes {
		if n.Kind == types.NodeModule && n.Module == "pkg/checkout" {
			foundCheckoutMod = true
		}
	}
	if !foundCheckoutMod {
		t.Fatalf("expected modules_for_feature('checkout') to return module pkg/checkout, got %+v", featModRes.Nodes)
	}

	// Verify NodeTask has EdgeDerivedFrom links to NodeDecision and NodeFinding.
	taskNodeID := "task:aud_shop_1:tsk_checkout_1"
	hasDecLink, hasFindLink := false, false
	for _, e := range g1.Edges {
		if e.FromID == taskNodeID && e.Kind == types.EdgeDerivedFrom {
			if e.ToID == "decision:aud_shop_1:dec_checkout_1" {
				hasDecLink = true
			}
			if e.ToID == "finding:aud_shop_1:F-001" {
				hasFindLink = true
			}
		}
	}
	if !hasDecLink || !hasFindLink {
		t.Fatalf("expected task EdgeDerivedFrom decision (%v) and finding (%v)", hasDecLink, hasFindLink)
	}

	// Now mutate live source code: add a new exported function and modify PlaceOrder.
	// Historical nodes referencing pkg/checkout/service.go MUST be carried over AND marked
	// Stale=true with superseded_by_live_code=true so historical knowledge NEVER silently
	// overrides live source-code evidence.
	writeTestFiles(t, ws, map[string]string{
		"pkg/checkout/service.go": `package checkout

import "net/http"

type Order struct {
	ID       string
	Quantity int
}

func PlaceOrder(id string, qty int) Order {
	return Order{ID: id, Quantity: qty}
}

func CancelOrder(id string) bool {
	return id != ""
}

func HandleCheckout(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusAccepted)
}

func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/checkout", HandleCheckout)
}
`,
	})

	g2, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws-ten-entities",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph incremental after live code mutation: %v", err)
	}

	// Live source-code evidence reflects the new CancelOrder symbol immediately.
	hasCancelOrder := false
	for _, n := range g2.Nodes {
		if n.Kind == types.NodeFunction && n.Name == "CancelOrder" && !n.Stale {
			hasCancelOrder = true
		}
	}
	if !hasCancelOrder {
		t.Fatalf("expected live synced graph to contain fresh CancelOrder function node")
	}

	// Every historical node tied to pkg/checkout/service.go is explicitly marked stale & superseded.
	for _, histID := range []string{
		"decision:aud_shop_1:dec_checkout_1",
		"finding:aud_shop_1:F-001",
		"task:aud_shop_1:tsk_checkout_1",
		"commit:git:abc1234",
	} {
		hn, ok := g2.Nodes[histID]
		if !ok {
			t.Fatalf("expected historical node %s to be preserved for continuity", histID)
		}
		if !hn.Stale {
			t.Fatalf("expected historical node %s to be marked Stale=true after live file change", histID)
		}
		if hn.Metadata["superseded_by_live_code"] != "true" {
			t.Fatalf("expected historical node %s metadata superseded_by_live_code=true, got %+v", histID, hn.Metadata)
		}
	}

	// Re-syncing again with no further edits must keep stale historical nodes sticky (never silently un-staling).
	g3, err := SyncGraph(context.Background(), sb, g2, SyncOptions{
		WorkspaceHash: "ws-ten-entities",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph second pass: %v", err)
	}
	if dn := g3.Nodes["decision:aud_shop_1:dec_checkout_1"]; !dn.Stale || dn.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected historical decision staleness to remain sticky until newly recorded, got %+v", dn)
	}

	// Tightening deny policy over pkg/checkout/** must purge all historical & feature nodes referencing it.
	strictSB := newTestSandbox(t, ws, []string{"pkg/checkout/**"})
	g4, err := SyncGraph(context.Background(), strictSB, g3, SyncOptions{
		WorkspaceHash: "ws-ten-entities",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph under tightened deny policy: %v", err)
	}
	for id, n := range g4.Nodes {
		if n.Kind == types.NodeDecision || n.Kind == types.NodeFinding || n.Kind == types.NodeTask || n.Kind == types.NodeCommit || n.Kind == types.NodeFeature {
			t.Fatalf("expected denied pkg/checkout node %s (%s) to be purged, got %+v", id, n.Kind, n)
		}
	}

	// Deleting a tracked file in a fresh sandbox also marks historical nodes superseded and drops dead edges.
	if err := os.Remove(filepath.Join(ws, "pkg", "checkout", "service.go")); err != nil {
		t.Fatalf("remove service.go: %v", err)
	}
	g5, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws-ten-entities",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph after file deletion: %v", err)
	}
	if fn := g5.Nodes["finding:aud_shop_1:F-001"]; !fn.Stale || fn.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected finding referencing deleted file to be marked stale & superseded, got %+v", fn)
	}
	for _, e := range g5.Edges {
		if e.FromID == "finding:aud_shop_1:F-001" && e.ToID == "file:pkg/checkout/service.go" && !e.Tombstoned {
			t.Fatalf("expected dead edge to deleted file to be dropped, got %+v", e)
		}
	}
}
