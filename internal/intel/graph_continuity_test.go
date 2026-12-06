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

func TestUpsertGitCommitInGraphPreservesStalenessAndDirtyBaselineF005(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":             "module example.com/gitf005\n\ngo 1.24\n",
		"pkg/core/engine.go": "package core\n\nfunc Run() int { return 1 }\n",
		"pkg/core/other.go":  "package core\n\nfunc Helper() int { return 2 }\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_git_f005",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph initial: %v", err)
	}

	fullSHA1 := "111122223333444455556666777788889999aaaa"
	shortSHA1 := "1111222"
	t1 := time.Date(2026, 12, 6, 11, 0, 0, 0, time.UTC)

	// 1. Clean brand-new commit records clean committed baseline digest and Stale=false.
	if !UpsertGitCommitInGraph(g1, sb, fullSHA1, shortSHA1, "Git HEAD 1111222", []string{"pkg/core/engine.go"}, []string{"pkg/core/other.go"}, t1) {
		t.Fatalf("expected clean UpsertGitCommitInGraph to succeed")
	}
	fullID1 := "commit:git:" + fullSHA1
	n1, ok := g1.Nodes[fullID1]
	if !ok {
		t.Fatalf("expected commit node %s in graph", fullID1)
	}
	if n1.Stale || n1.Metadata["superseded_by_live_code"] == "true" {
		t.Fatalf("expected clean commit node to be non-stale, got %+v", n1)
	}
	origCleanDigest := n1.Metadata["source_files_digest"]
	if origCleanDigest == "" {
		t.Fatalf("expected clean commit node to record source_files_digest")
	}

	// Mutate pkg/core/engine.go in the working tree and re-sync.
	writeTestFiles(t, ws, map[string]string{
		"pkg/core/engine.go": "package core\n\nfunc Run() int { return 999 }\n",
	})
	g2, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_git_f005",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph after mutation: %v", err)
	}
	mutatedDigest := computeSourceFilesDigest(g2, []string{"pkg/core/engine.go"})
	if mutatedDigest == "" || mutatedDigest == origCleanDigest {
		t.Fatalf("expected mutated file digest to differ from original clean digest")
	}

	// Re-upserting the existing full-SHA commit node MUST preserve Stale=true,
	// superseded_by_live_code=true, and original source_files_digest (never overwrite with dirty digest).
	if !UpsertGitCommitInGraph(g2, sb, fullSHA1, shortSHA1, "Git HEAD 1111222", []string{"pkg/core/engine.go"}, []string{"pkg/core/engine.go"}, t1.Add(time.Minute)) {
		t.Fatalf("expected re-upsert of existing full-SHA commit to succeed")
	}
	n1After := g2.Nodes[fullID1]
	if !n1After.Stale || n1After.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected existing full-SHA commit to preserve Stale=true and superseded_by_live_code=true, got %+v", n1After)
	}
	if n1After.Metadata["source_files_digest"] != origCleanDigest {
		t.Fatalf("expected original clean source_files_digest %q to be preserved, got %q", origCleanDigest, n1After.Metadata["source_files_digest"])
	}

	// 2. Legacy short-SHA commit node upgrade: migrates node & EdgeAffects to full-SHA ID
	//    while preserving Stale=true, superseded_by_live_code=true, and original digest.
	fullSHA2 := "abcdef0123456789abcdef0123456789abcdef01"
	shortSHA2 := "abcdef0"
	legacyID := "commit:git:" + shortSHA2
	fullID2 := "commit:git:" + fullSHA2
	if !UpsertCodeChangeInGraph(g2, sb, "git:"+shortSHA2, "git_commit", "Legacy HEAD abcdef0", []string{"pkg/core/engine.go"}, fullSHA2, t1) {
		t.Fatalf("expected legacy UpsertCodeChangeInGraph setup to succeed")
	}
	legNode := g2.Nodes[legacyID]
	legNode.Stale = true
	legNode.Metadata["superseded_by_live_code"] = "true"
	legNode.Metadata["source_files_digest"] = origCleanDigest
	g2.Nodes[legacyID] = legNode

	if !UpsertGitCommitInGraph(g2, sb, fullSHA2, shortSHA2, "Git HEAD abcdef0", []string{"pkg/core/engine.go"}, nil, t1.Add(2*time.Minute)) {
		t.Fatalf("expected legacy short-SHA migration upsert to succeed")
	}
	if _, stillLegacy := g2.Nodes[legacyID]; stillLegacy {
		t.Fatalf("expected legacy short-SHA node %s to be deleted after migration", legacyID)
	}
	upgraded, ok := g2.Nodes[fullID2]
	if !ok {
		t.Fatalf("expected migrated full-SHA node %s in graph", fullID2)
	}
	if !upgraded.Stale || upgraded.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected migrated commit node to preserve Stale=true and superseded_by_live_code=true, got %+v", upgraded)
	}
	if upgraded.Metadata["source_files_digest"] != origCleanDigest {
		t.Fatalf("expected migrated commit node to preserve original source_files_digest %q, got %q", origCleanDigest, upgraded.Metadata["source_files_digest"])
	}
	foundMigratedEdge := false
	for _, e := range g2.Edges {
		if e.FromID == legacyID || e.ToID == legacyID {
			t.Fatalf("found unmigrated edge referencing legacy ID %s: %+v", legacyID, e)
		}
		if e.FromID == fullID2 && e.ToID == "file:pkg/core/engine.go" && e.Kind == types.EdgeAffects {
			foundMigratedEdge = true
		}
	}
	if !foundMigratedEdge {
		t.Fatalf("expected migrated EdgeAffects from %s to file:pkg/core/engine.go", fullID2)
	}

	// 3. Brand-new commit indexed while one of its committed paths is dirty is immediately
	//    marked Stale=true / superseded_by_live_code=true WITHOUT recording the dirty digest.
	fullSHA3 := "fedcba9876543210fedcba9876543210fedcba98"
	shortSHA3 := "fedcba9"
	fullID3 := "commit:git:" + fullSHA3
	if !UpsertGitCommitInGraph(g2, sb, fullSHA3, shortSHA3, "Git HEAD fedcba9", []string{"pkg/core/engine.go", "pkg/core/other.go"}, []string{"pkg/core/engine.go"}, t1.Add(3*time.Minute)) {
		t.Fatalf("expected brand-new dirty commit upsert to succeed")
	}
	n3, ok := g2.Nodes[fullID3]
	if !ok {
		t.Fatalf("expected brand-new dirty commit node %s in graph", fullID3)
	}
	if !n3.Stale || n3.Metadata["superseded_by_live_code"] != "true" {
		t.Fatalf("expected brand-new dirty commit to be marked Stale=true and superseded_by_live_code=true, got %+v", n3)
	}
	if n3.Metadata["stale_reason"] == "" {
		t.Fatalf("expected stale_reason metadata on dirty brand-new commit, got %+v", n3.Metadata)
	}
	if gotDigest := n3.Metadata["source_files_digest"]; gotDigest != "" {
		t.Fatalf("expected dirty brand-new commit not to record dirty working-tree baseline digest, got %q", gotDigest)
	}
}
