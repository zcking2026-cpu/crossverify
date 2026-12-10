package intel

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func writePhase7Workspace(t *testing.T, files map[string]string) string {
	t.Helper()
	ws := t.TempDir()
	for rel, content := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	return ws
}

func hasGraphEdge(g *types.ProjectKnowledgeGraph, kind types.GraphEdgeKind, fromContains, toContains string, metaKey, metaVal string) bool {
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind != kind {
			continue
		}
		if fromContains != "" && !strings.Contains(e.FromID, fromContains) {
			continue
		}
		if toContains != "" && !strings.Contains(e.ToID, toContains) {
			continue
		}
		if metaKey != "" && (e.Metadata == nil || e.Metadata[metaKey] != metaVal) {
			continue
		}
		return true
	}
	return false
}

func TestPhase7GoDeepSemanticsAndGoWork(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.work":       "go 1.24\n\nuse (\n\t./svc\n\t./shared\n)\n",
		"go.mod":        "module example.com/root\n\ngo 1.24\n",
		"shared/go.mod": "module example.com/shared\n\ngo 1.24\n",
		"shared/store.go": `package shared

type EmptyAny interface{}

type OrderStore interface {
	Save(id string) error
	Get(id string) string
}

type MemoryStore struct {
	Items map[string]string
}

func (m *MemoryStore) Save(id string) error {
	m.Items[id] = "saved"
	return nil
}

func (m *MemoryStore) Get(id string) string {
	return m.Items[id]
}
`,
		"svc/go.mod": "module example.com/svc\n\ngo 1.24\n",
		"svc/handler.go": `package svc

import (
	"net/http"
	"example.com/shared"
)

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/orders", CreateOrder)
}

func CreateOrder(w http.ResponseWriter, r *http.Request) {
	st := &shared.MemoryStore{Items: map[string]string{}}
	_ = st.Save("o1")
	w.WriteHeader(http.StatusCreated)
}
`,
		"svc/handler_test.go": `package svc

import (
	"net/http/httptest"
	"testing"
)

func TestCreateOrder(t *testing.T) {
	rec := httptest.NewRecorder()
	CreateOrder(rec, httptest.NewRequest("POST", "/api/orders", nil))
}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_go_deep",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	if g.ExtractorVersion != CurrentGraphExtractorVersion {
		t.Fatalf("expected ExtractorVersion=%d, got %d", CurrentGraphExtractorVersion, g.ExtractorVersion)
	}

	// 1. go.work cross-module import resolved internally.
	if !hasGraphEdge(g, types.EdgeImports, "module:svc", "module:shared", "internal", "true") {
		t.Fatalf("expected go.work internal EdgeImports module:svc -> module:shared")
	}
	// 2. Struct-to-interface satisfaction (MemoryStore implements OrderStore, NOT vacuous EmptyAny).
	if !hasGraphEdge(g, types.EdgeImplements, "model:shared/store.go:MemoryStore", "model:shared/store.go:OrderStore", "match_basis", "go_ast_method_set") {
		t.Fatalf("expected Go EdgeImplements MemoryStore -> OrderStore")
	}
	if hasGraphEdge(g, types.EdgeImplements, "model:shared/store.go:MemoryStore", "model:shared/store.go:EmptyAny", "", "") {
		t.Fatalf("empty interface EmptyAny must not receive vacuous EdgeImplements")
	}
	// 3. NodeAPI -> handler EdgeCalls + function call EdgeCalls.
	if !hasGraphEdge(g, types.EdgeCalls, "api:svc/handler.go:http:/api/orders", "func:svc/handler.go:CreateOrder", "relation", "api_handler") {
		t.Fatalf("expected NodeAPI -> CreateOrder api_handler EdgeCalls")
	}
	if !hasGraphEdge(g, types.EdgeCalls, "func:svc/handler.go:CreateOrder", "func:shared/store.go:(*MemoryStore).Save", "", "") {
		t.Fatalf("expected CreateOrder -> MemoryStore.Save EdgeCalls")
	}
	// 4. State mutation EdgeAffects.
	if !hasGraphEdge(g, types.EdgeAffects, "func:shared/store.go:(*MemoryStore).Save", "model:shared/store.go:MemoryStore", "", "") {
		t.Fatalf("expected MemoryStore.Save -> MemoryStore EdgeAffects")
	}
	// 5. Symbol-level EdgeTests.
	if !hasGraphEdge(g, types.EdgeTests, "test:svc/handler_test.go:TestCreateOrder", "func:svc/handler.go:CreateOrder", "target_kind", "symbol") {
		t.Fatalf("expected TestCreateOrder -> CreateOrder symbol EdgeTests")
	}
}

func TestPhase7TSJSLexicalParserWorkspacesAndManifestInvalidation(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"package.json": `{"name":"monorepo","workspaces":["packages/*"]}`,
		"tsconfig.json": `{
  // comment allowed in tsconfig
  "compilerOptions": {
    "baseUrl": ".",
    "paths": {
      "@shared/*": ["packages/shared/*"],
    }
  }
}`,
		"packages/shared/package.json": `{"name":"@acme/shared"}`,
		"packages/shared/base.ts": `export interface IOrderService {
  createOrder(id: string): void;
}
export class BaseService {
  protected items: string[] = [];
}
export function helperLog(msg: string) { return msg; }
`,
		"packages/web/service.ts": `import { BaseService, IOrderService, helperLog } from "@shared/base";

// Fake comment must NOT produce symbols or routes:
// export class CommentedOutClass {}
/* app.get("/fake/comment-route", ghostHandler) */
const template = ` + "`class FakeInTemplate {}`" + `;

export class OrderService extends BaseService implements IOrderService {
  createOrder(id: string) {
    this.items = [id];
    helperLog(id);
  }
}

app.post("/api/v1/orders", createOrder);
`,
		"packages/web/service.test.ts": `import { helperLog } from "@acme/shared/base";
test("logs order", () => {
  helperLog("o1");
});
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_ts_sem",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	if g.Files["packages/web/service.ts"].ExtractorKind != ExtractorTSJSParser {
		t.Fatalf("expected ExtractorTSJSParser, got %q", g.Files["packages/web/service.ts"].ExtractorKind)
	}
	// Comments and template strings must NOT create false nodes.
	for _, n := range g.Nodes {
		if n.Name == "CommentedOutClass" || n.Name == "FakeInTemplate" || strings.Contains(n.Name, "comment-route") {
			t.Fatalf("comment/string leaked false node: %+v", n)
		}
	}
	// tsconfig paths + package.json workspaces resolved internally.
	if !hasGraphEdge(g, types.EdgeImports, "module:packages/web", "module:packages/shared", "resolved_by", "tsconfig_or_workspace") {
		t.Fatalf("expected tsconfig/workspace internal EdgeImports packages/web -> packages/shared")
	}
	// extends & implements -> EdgeImplements.
	if !hasGraphEdge(g, types.EdgeImplements, "model:packages/web/service.ts:OrderService", "model:packages/shared/base.ts:BaseService", "", "") {
		t.Fatalf("expected OrderService extends BaseService EdgeImplements")
	}
	if !hasGraphEdge(g, types.EdgeImplements, "model:packages/web/service.ts:OrderService", "model:packages/shared/base.ts:IOrderService", "", "") {
		t.Fatalf("expected OrderService implements IOrderService EdgeImplements")
	}
	// Method call, API->handler, state mutation, and symbol test.
	if !hasGraphEdge(g, types.EdgeCalls, "func:packages/web/service.ts:OrderService.createOrder", "func:packages/shared/base.ts:helperLog", "", "") {
		t.Fatalf("expected OrderService.createOrder -> helperLog EdgeCalls")
	}
	if !hasGraphEdge(g, types.EdgeCalls, "api:packages/web/service.ts:http:POST:/api/v1/orders", "func:packages/web/service.ts:OrderService.createOrder", "relation", "api_handler") {
		t.Fatalf("expected POST /api/v1/orders -> createOrder api_handler EdgeCalls")
	}
	if !hasGraphEdge(g, types.EdgeAffects, "func:packages/web/service.ts:OrderService.createOrder", "model:packages/web/service.ts:OrderService", "", "") {
		t.Fatalf("expected OrderService.createOrder -> OrderService EdgeAffects")
	}
	if !hasGraphEdge(g, types.EdgeTests, "test:packages/web/service.test.ts:L2", "func:packages/shared/base.ts:helperLog", "target_kind", "symbol") {
		t.Fatalf("expected TS test -> helperLog symbol EdgeTests")
	}

	// Manifest-only change to tsconfig.json MUST relink unchanged service.ts even on VerifyContent=false!
	if err := os.MkdirAll(filepath.Join(ws, "packages", "alt"), 0o755); err != nil {
		t.Fatalf("mkdir alt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "packages", "alt", "base.ts"), []byte("export function helperLog(x: string) { return x; }\n"), 0o600); err != nil {
		t.Fatalf("write alt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "tsconfig.json"), []byte(`{"compilerOptions":{"baseUrl":".","paths":{"@shared/*":["packages/alt/*"]}}}`), 0o600); err != nil {
		t.Fatalf("rewrite tsconfig: %v", err)
	}
	g2, err := SyncGraph(context.Background(), sb, g, SyncOptions{
		WorkspaceHash: "ws_ts_sem",
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("incremental SyncGraph after tsconfig edit: %v", err)
	}
	if !hasGraphEdge(g2, types.EdgeImports, "module:packages/web", "module:packages/alt", "resolved_by", "tsconfig_or_workspace") {
		t.Fatalf("expected tsconfig manifest change to relink packages/web -> packages/alt even with VerifyContent=false")
	}
}

func TestPhase7PythonIndentParserUnittestDecoratorsAndRequirements(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"requirements.txt": "fastapi>=0.110.0\nhttpx==0.27.0 # client\n",
		"app/models.py": `class BaseOrder:
    """
    def fake_inside_docstring():
        pass
    """
    pass

class Order(BaseOrder):
    order_id: str
    total: float

    def mark_paid(self):
        self.status = "paid"
        return self.order_id
`,
		"app/routes.py": `from .models import Order

@app.post("/api/py-orders")
async def create_py_order(order_id: str):
    order = Order()
    return order.mark_paid()
`,
		"app/test_routes.py": `import unittest
from .routes import create_py_order

class TestOrderRoutes(unittest.TestCase):
    def test_create_order_calls_handler(self):
        create_py_order("o1")
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_py_sem",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	if g.Files["app/routes.py"].ExtractorKind != ExtractorPythonParser {
		t.Fatalf("expected ExtractorPythonParser, got %q", g.Files["app/routes.py"].ExtractorKind)
	}
	if g.Files["requirements.txt"].ExtractorKind != ExtractorManifest {
		t.Fatalf("expected requirements.txt manifest extractor, got %q", g.Files["requirements.txt"].ExtractorKind)
	}
	for _, n := range g.Nodes {
		if n.Name == "fake_inside_docstring" {
			t.Fatalf("docstring leaked false Python function node")
		}
	}
	if _, ok := g.Nodes["dep:python:fastapi"]; !ok {
		t.Fatalf("expected fastapi dependency from requirements.txt")
	}
	if !hasGraphEdge(g, types.EdgeImplements, "model:app/models.py:Order", "model:app/models.py:BaseOrder", "", "") {
		t.Fatalf("expected Python class inheritance EdgeImplements Order -> BaseOrder")
	}
	if !hasGraphEdge(g, types.EdgeCalls, "api:app/routes.py:http:POST:/api/py-orders", "func:app/routes.py:create_py_order", "relation", "api_handler") {
		t.Fatalf("expected Python @app.post decorator bound to create_py_order via EdgeCalls")
	}
	if !hasGraphEdge(g, types.EdgeAffects, "func:app/models.py:Order.mark_paid", "model:app/models.py:Order", "", "") {
		t.Fatalf("expected self.status mutation -> Order EdgeAffects")
	}
	if !hasGraphEdge(g, types.EdgeTests, "test:app/test_routes.py:TestOrderRoutes.test_create_order_calls_handler", "func:app/routes.py:create_py_order", "target_kind", "symbol") {
		t.Fatalf("expected unittest.TestCase indented test_* method -> create_py_order symbol EdgeTests")
	}
}

func TestPhase7CrossLanguageServiceDependencyAndEpistemicCeilingINV13(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/polyglot\n\ngo 1.24\n",
		"backend/orders.go": `package backend

import "net/http"

func RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/api/orders/{id}", GetOrder)
}

func GetOrder(w http.ResponseWriter, r *http.Request) {
	w.WriteHeader(http.StatusOK)
}
`,
		"frontend/client.ts": `export async function loadOrder(id: string) {
  return fetch("/api/orders/${id}");
}
`,
		"worker/sync.py": `import requests

def fetch_order(order_id: str):
    return requests.get("http://backend:8080/api/orders/{id}")
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_polyglot",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Cross-language HTTP service dependencies from both TS frontend and Python worker -> Go backend.
	if !hasGraphEdge(g, types.EdgeDependsOn, "module:frontend", "module:backend", "cross_language_service", "true") {
		t.Fatalf("expected cross-language EdgeDependsOn module:frontend -> module:backend")
	}
	if !hasGraphEdge(g, types.EdgeDependsOn, "module:worker", "module:backend", "cross_language_service", "true") {
		t.Fatalf("expected cross-language EdgeDependsOn module:worker -> module:backend")
	}

	// Understanding exposes honest per-language capability profiles with confidence ceilings.
	u, err := BuildUnderstanding(sb, g, nil, nil, 2000)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}
	caps := map[string]types.LanguageCapabilityProfile{}
	for _, c := range u.LanguageCapabilities {
		caps[c.Language+":"+c.ExtractorKind] = c
	}
	if caps["go:"+ExtractorGoAST].ConfidenceCeiling != 1.0 {
		t.Fatalf("expected Go AST ceiling 1.0, got %+v", u.LanguageCapabilities)
	}
	if caps["typescript:"+ExtractorTSJSParser].ConfidenceCeiling != 0.85 {
		t.Fatalf("expected TS lexical parser ceiling 0.85, got %+v", u.LanguageCapabilities)
	}
	if caps["python:"+ExtractorPythonParser].ConfidenceCeiling != 0.85 {
		t.Fatalf("expected Python indent parser ceiling 0.85, got %+v", u.LanguageCapabilities)
	}

	// F-004 / INV-13: Fresh source hashes verify disk state, yet cross-language impact on Go backend
	// MUST include frontend & worker modules AND keep RelatedModules strictly INFERRED (never CONFIRMED).
	imp, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"backend/orders.go"},
		ProposedChange: "Change GET /api/orders/{id} response payload",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact: %v", err)
	}
	if !imp.ClosureVerified || imp.InventoryDrifted {
		t.Fatalf("expected fresh verified workspace hashes (closure=%v drifted=%v)", imp.ClosureVerified, imp.InventoryDrifted)
	}
	joinedMods := strings.Join(imp.RelatedModules.AffectedItems, ",")
	if !strings.Contains(joinedMods, "frontend") || !strings.Contains(joinedMods, "worker") {
		t.Fatalf("expected cross-language consumers frontend & worker in RelatedModules, got %v", imp.RelatedModules.AffectedItems)
	}
	if imp.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("INV-13 violation: mixed-language cross-service RelatedModules must NOT promote to CONFIRMED, got %s", imp.RelatedModules.EpistemicTier)
	}
}

func TestPhase7LegacyV1SavedGraphUpgradesOnVerifyContentFalse(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"web/app.ts": `export function greet() { return "hi"; }
export function run() { return greet(); }
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_v1_upgrade",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("initial SyncGraph: %v", err)
	}

	// Simulate a persisted pre-Phase-7 v1 graph with ExtractorVersion=0, regex_heuristic, and zero EdgeCalls.
	legacy := types.CloneProjectKnowledgeGraph(*g)
	legacy.ExtractorVersion = 0
	fs := legacy.Files["web/app.ts"]
	fs.ExtractorVersion = 0
	fs.ExtractorKind = ExtractorRegexHeuristic
	legacy.Files["web/app.ts"] = fs
	var stripped []types.KnowledgeEdge
	for _, e := range legacy.Edges {
		if e.Kind != types.EdgeCalls {
			stripped = append(stripped, e)
		}
	}
	legacy.Edges = stripped

	// SyncGraph with VerifyContent=false MUST detect outdated ExtractorVersion and upgrade cleanly!
	upgraded, err := SyncGraph(context.Background(), sb, &legacy, SyncOptions{
		WorkspaceHash: "ws_v1_upgrade",
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("SyncGraph v1->v2 with VerifyContent=false: %v", err)
	}
	if upgraded.ExtractorVersion != CurrentGraphExtractorVersion {
		t.Fatalf("expected upgraded ExtractorVersion=%d, got %d", CurrentGraphExtractorVersion, upgraded.ExtractorVersion)
	}
	if upgraded.Files["web/app.ts"].ExtractorKind != ExtractorTSJSParser || upgraded.Files["web/app.ts"].ExtractorVersion != CurrentGraphExtractorVersion {
		t.Fatalf("expected web/app.ts upgraded to ts_js_lexical_parser v2, got %+v", upgraded.Files["web/app.ts"])
	}
	if !hasGraphEdge(upgraded, types.EdgeCalls, "func:web/app.ts:run", "func:web/app.ts:greet", "", "") {
		t.Fatalf("expected upgraded graph to materialize run -> greet EdgeCalls")
	}
}

func TestPhase7LiveResolutionManifestDigestsAndEqualityF001(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.work":          "go 1.24\n\nuse (\n\t./svc\n)\n",
		"go.mod":           "module example.com/root\n\ngo 1.24\n",
		"svc/go.mod":       "module example.com/svc\n\ngo 1.24\n",
		"svc/main.go":      "package svc\nfunc Hello() {}\n",
		"tsconfig.json":    `{"compilerOptions":{"baseUrl":"."}}`,
		"package.json":     `{"name":"root-js","version":"1.0.0"}`,
		"pyproject.toml":   "[project]\nname = \"pyapp\"\n",
		"requirements.txt": "fastapi>=0.110.0\n",
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_manifests",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	live, err := ComputeLiveResolutionManifestDigests(sb, 0)
	if err != nil {
		t.Fatalf("ComputeLiveResolutionManifestDigests: %v", err)
	}
	if !ResolutionManifestDigestsEqual(g.ResolutionManifestDigests, live) {
		t.Fatalf("manifest digests mismatch: stored=%v live=%v", g.ResolutionManifestDigests, live)
	}
	for _, wantKey := range []string{"go.work", "go.mod", "svc/go.mod", "tsconfig.json", "package.json", "pyproject.toml", "requirements.txt"} {
		if live[wantKey] == "" {
			t.Fatalf("missing manifest digest for %q in %v", wantKey, live)
		}
	}

	if !ResolutionManifestDigestsEqual(nil, map[string]string{}) {
		t.Fatalf("expected nil and empty manifest digest maps to compare equal")
	}
	withAdd := map[string]string{}
	for k, v := range live {
		withAdd[k] = v
	}
	withAdd["jsconfig.json"] = "deadbeef"
	if ResolutionManifestDigestsEqual(live, withAdd) {
		t.Fatalf("expected addition to fail equality")
	}
	withRem := map[string]string{}
	for k, v := range live {
		if k != "package.json" {
			withRem[k] = v
		}
	}
	if ResolutionManifestDigestsEqual(live, withRem) {
		t.Fatalf("expected removal to fail equality")
	}
	withMod := map[string]string{}
	for k, v := range live {
		withMod[k] = v
	}
	withMod["tsconfig.json"] = "changed"
	if ResolutionManifestDigestsEqual(live, withMod) {
		t.Fatalf("expected modification to fail equality")
	}
}

func TestPhase7IncrementalSyncRebuildsSemanticEdgesAndDropsPreMarkerStaleF002(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/inc\n\ngo 1.24\n",
		"caller/caller.go": `package caller

import "example.com/inc/target"

func CallTarget() {
	target.DoWork()
}
`,
		"target/target.go": `package target

import "net/http"

type Contract interface {
	Execute(id string) error
}

func DoWork() {}

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/work", DoWorkHTTP)
}

func DoWorkHTTP(w http.ResponseWriter, r *http.Request) {}
`,
		"impl/impl.go": `package impl

type Worker struct{}

func (w *Worker) Execute(id string) error { return nil }
`,
		"web/client.ts": `export function callWork() {
  return fetch("/api/work");
}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_inc_sem",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("g1 SyncGraph: %v", err)
	}

	// Verify initial semantic edges exist and carry semantic_linker="true".
	if !hasGraphEdge(g1, types.EdgeCalls, "func:caller/caller.go:CallTarget", "func:target/target.go:DoWork", "semantic_linker", "true") {
		t.Fatalf("expected initial CallTarget -> DoWork EdgeCalls with semantic_linker=true")
	}
	if !hasGraphEdge(g1, types.EdgeImplements, "model:impl/impl.go:Worker", "model:target/target.go:Contract", "semantic_linker", "true") {
		t.Fatalf("expected initial Worker -> Contract EdgeImplements with semantic_linker=true")
	}
	if !hasGraphEdge(g1, types.EdgeDependsOn, "module:web", "module:target", "semantic_linker", "true") {
		t.Fatalf("expected initial module:web -> module:target HTTP EdgeDependsOn with semantic_linker=true")
	}

	// 1. Modify ONLY target/target.go (caller.go, impl.go, web/client.ts remain UNCHANGED!):
	//    - Rename DoWork -> DoWorkV2
	//    - Change Contract.Execute signature so Worker no longer matches
	//    - Change HTTP route from /api/work -> /api/v2/work
	if err := os.WriteFile(filepath.Join(ws, "target", "target.go"), []byte(`package target

import "net/http"

type Contract interface {
	Execute(id int) error
}

func DoWorkV2() {}

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v2/work", DoWorkHTTP)
}

func DoWorkHTTP(w http.ResponseWriter, r *http.Request) {}
`), 0o600); err != nil {
		t.Fatalf("rewrite target.go: %v", err)
	}

	g2, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_inc_sem",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("g2 SyncGraph: %v", err)
	}
	if hasGraphEdge(g2, types.EdgeCalls, "func:caller/caller.go:CallTarget", "func:target/target.go:DoWork", "", "") {
		t.Fatalf("stale EdgeCalls CallTarget -> DoWork survived incremental SyncGraph")
	}
	if hasGraphEdge(g2, types.EdgeImplements, "model:impl/impl.go:Worker", "model:target/target.go:Contract", "", "") {
		t.Fatalf("stale EdgeImplements Worker -> Contract survived incremental SyncGraph")
	}
	if hasGraphEdge(g2, types.EdgeDependsOn, "module:web", "module:target", "cross_language_service", "true") {
		t.Fatalf("stale HTTP EdgeDependsOn module:web -> module:target survived incremental SyncGraph")
	}

	// 2. Delete target/target.go and verify stale edges from unchanged files never reappear.
	if err := os.Remove(filepath.Join(ws, "target", "target.go")); err != nil {
		t.Fatalf("remove target.go: %v", err)
	}
	g3, err := SyncGraph(context.Background(), sb, g2, SyncOptions{
		WorkspaceHash: "ws_inc_sem",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("g3 SyncGraph: %v", err)
	}
	for _, e := range g3.Edges {
		if !e.Tombstoned && strings.Contains(e.ToID, "target/target.go") {
			t.Fatalf("stale live edge to deleted target.go survived: %+v", e)
		}
	}

	// 3. Synthetic pre-marker cached v2 graph carrying stale linker edges (WITHOUT semantic_linker="true")
	//    MUST drop those stale linker edges on incremental SyncGraph while preserving file-local edges.
	preMarker := types.CloneProjectKnowledgeGraph(*g3)
	preMarker.Edges = append(preMarker.Edges,
		types.KnowledgeEdge{
			ID:          "edge:calls:func:caller/caller.go:CallTarget->func:caller/caller.go:GhostCall",
			Kind:        types.EdgeCalls,
			FromID:      "func:caller/caller.go:CallTarget",
			ToID:        "func:caller/caller.go:GhostCall",
			SourcePaths: []string{"caller/caller.go"},
			Confidence:  0.92,
			Metadata:    map[string]string{"call_kind": "direct", "extractor": ExtractorGoAST},
		},
		types.KnowledgeEdge{
			ID:          "edge:implements:model:impl/impl.go:Worker->model:impl/impl.go:GhostIface",
			Kind:        types.EdgeImplements,
			FromID:      "model:impl/impl.go:Worker",
			ToID:        "model:impl/impl.go:GhostIface",
			SourcePaths: []string{"impl/impl.go"},
			Confidence:  0.90,
			Metadata:    map[string]string{"match_basis": "go_ast_method_set", "extractor": ExtractorGoAST},
		},
		types.KnowledgeEdge{
			ID:          "edge:depends_on:module:web->module:caller",
			Kind:        types.EdgeDependsOn,
			FromID:      "module:web",
			ToID:        "module:caller",
			SourcePaths: []string{"web/client.ts"},
			Confidence:  0.75,
			Metadata:    map[string]string{"cross_language_service": "true", "protocol": "http", "extractor": ExtractorTSJSParser},
		},
	)
	g4, err := SyncGraph(context.Background(), sb, &preMarker, SyncOptions{
		WorkspaceHash: "ws_inc_sem",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("g4 SyncGraph on pre-marker graph: %v", err)
	}
	for _, e := range g4.Edges {
		if strings.Contains(e.ToID, "GhostCall") || strings.Contains(e.ToID, "GhostIface") ||
			(e.Kind == types.EdgeDependsOn && e.FromID == "module:web" && e.ToID == "module:caller") {
			t.Fatalf("stale pre-marker linker edge survived incremental SyncGraph: %+v", e)
		}
	}
}

func TestPhase7EpistemicCeilingInRunQueryAndPublicInterfacesF003(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f003\n\ngo 1.24\n",
		"orders/server.go": `package orders

import "net/http"

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/v1/orders", HandleOrders)
}

func HandleOrders(w http.ResponseWriter, r *http.Request) {}
`,
		"gateway/client.go": `package gateway

import "net/http"

func FetchOrders() (*http.Response, error) {
	return http.Get("http://orders:8080/api/v1/orders")
}
`,
		"directconsumer/consumer.go": `package directconsumer

import "example.com/f003/orders"

func ForwardOrder() {
	orders.HandleOrders(nil, nil)
}
`,
		"authonly/core.go": `package authonly

type CoreToken string

func CorePing() string { return "ok" }
`,
		"authonly/caller.go": `package authonly
`,
		"authcaller/use.go": `package authcaller

import "example.com/f003/authonly"

var _ authonly.CoreToken = "ok"

func ExportedCheck() string { return "ok" }
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f003",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Pure Go workspace where gateway -> orders is ONLY linked by an inferred HTTP EdgeDependsOn!
	qBlast, err := RunQuery(sb, g, types.QueryBlastRadius, "", []string{"orders/server.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery(QueryBlastRadius): %v", err)
	}
	if !qBlast.ClosureVerified || qBlast.InventoryDrifted {
		t.Fatalf("expected fresh verified workspace hashes, got closure=%v drifted=%v", qBlast.ClosureVerified, qBlast.InventoryDrifted)
	}
	if qBlast.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("INV-13 violation: RunQuery(QueryBlastRadius) across inferred HTTP EdgeDependsOn must NOT return CONFIRMED, got %s", qBlast.EpistemicTier)
	}

	// RunQuery over pure authoritative Go AST imports (authonly -> authcaller) MUST still confirm!
	qAuth, err := RunQuery(sb, g, types.QueryBlastRadius, "", []string{"authonly/core.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery(QueryBlastRadius authonly): %v", err)
	}
	if qAuth.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected pure Go AST QueryBlastRadius to remain CONFIRMED, got %s (warnings=%v)", qAuth.EpistemicTier, qAuth.Warnings)
	}

	// AnalyzeImpact on authonly (only authoritative Go AST edges) -> PublicInterfaces CONFIRMED.
	impAuth, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths: []string{"authonly/core.go"},
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact(authonly): %v", err)
	}
	if impAuth.PublicInterfaces.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected authoritative Go AST PublicInterfaces to be CONFIRMED, got %s", impAuth.PublicInterfaces.EpistemicTier)
	}

	// AnalyzeImpact on orders when gateway (exporting FetchOrders) is reached ONLY via non-authoritative HTTP EdgeDependsOn:
	// PublicInterfaces MUST stay capped below CONFIRMED!
	impOrders, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths: []string{"orders/server.go"},
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact(orders): %v", err)
	}
	foundGatewayFetch := false
	for _, item := range impOrders.PublicInterfaces.AffectedItems {
		if strings.Contains(item, "FetchOrders") {
			foundGatewayFetch = true
			break
		}
	}
	if !foundGatewayFetch {
		t.Fatalf("expected gateway.FetchOrders in PublicInterfaces, got %v", impOrders.PublicInterfaces.AffectedItems)
	}
	if impOrders.PublicInterfaces.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("INV-13 violation: PublicInterfaces with module reached only via non-authoritative HTTP edge must NOT be CONFIRMED, got %s", impOrders.PublicInterfaces.EpistemicTier)
	}
}

func TestPhase7GoInterfaceSignatureAndReceiverMethodSetVerificationF004(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/ifacecheck\n\ngo 1.24\n",
		"pkg_a/types.go": `package pkg_a

import (
	"context"
	"io"
)

type Order struct {
	ID string
}

type Saver interface {
	Save(id string) error
}

type Reader interface {
	Read(id string) (string, error)
}

type ReadSaver interface {
	Reader
	Saver
}

type CloserSaver interface {
	io.Closer
	Save(id string) error
}

type Logger interface {
	Log(tags ...string)
}

type CtxHandler interface {
	Handle(ctx context.Context) error
}

type OrderProcessor interface {
	Process(o Order) error
}

// 1. Value receiver matching Saver & ReadSaver -> authoritative value_or_pointer
type ValStore struct{}

func (v ValStore) Save(id string) error          { return nil }
func (v ValStore) Read(id string) (string, error) { return id, nil }

// 2. Pointer receiver matching Saver -> authoritative pointer_only
type PtrStore struct{}

func (p *PtrStore) Save(id string) error { return nil }

// 3. Wrong param/return types -> NO EdgeImplements
type BadSigStore struct{}

func (b *BadSigStore) Save(id int) {}

// 4. Slice []string instead of variadic ...string -> NO EdgeImplements
type SliceLogger struct{}

func (s SliceLogger) Log(tags []string) {}

type VariadicLogger struct{}

func (v VariadicLogger) Log(tags ...string) {}
`,
		"pkg_b/other.go": `package pkg_b

import (
	ctxalias "context"
)

type Order struct {
	Code int
}

// Qualified context.Context via alias -> authoritative match against pkg_a.CtxHandler
type AliasCtxWorker struct{}

func (w *AliasCtxWorker) Handle(c ctxalias.Context) error { return nil }

// Unqualified Order in different package -> NOT authoritative go_ast!
type CollidingProcessor struct{}

func (c *CollidingProcessor) Process(o Order) error { return nil }
`,
		"pkg_v1/item.go": `package item
type Item struct{}
`,
		"pkg_v2/item.go": `package item
type Item struct{}
`,
		"pkg_c/a.go": `package pkg_c
import "example.com/ifacecheck/pkg_v1"
type ItemConsumer interface {
	Use(it item.Item) error
}
`,
		"pkg_d/b.go": `package pkg_d
import "example.com/ifacecheck/pkg_v2"
type WrongItemImpl struct{}
func (w *WrongItemImpl) Use(it item.Item) error { return nil }
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_iface_f004",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	findImplements := func(fromContains, toContains string) (types.KnowledgeEdge, bool) {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind != types.EdgeImplements {
				continue
			}
			if strings.Contains(e.FromID, fromContains) && strings.Contains(e.ToID, toContains) {
				return e, true
			}
		}
		return types.KnowledgeEdge{}, false
	}

	// 1. Matching value receiver -> authoritative go_ast + receiver_mode=value_or_pointer.
	eVal, ok := findImplements("ValStore", "model:pkg_a/types.go:Saver")
	if !ok || !IsAuthoritativeSemanticEdge(eVal) || eVal.Metadata["extractor"] != ExtractorGoAST || eVal.Metadata["receiver_mode"] != "value_or_pointer" {
		t.Fatalf("expected authoritative value_or_pointer edge for ValStore -> Saver, got ok=%v edge=%+v", ok, eVal)
	}
	// Also satisfies same-package embedded ReadSaver!
	eEmbed, ok := findImplements("ValStore", "model:pkg_a/types.go:ReadSaver")
	if !ok || !IsAuthoritativeSemanticEdge(eEmbed) || eEmbed.Metadata["receiver_mode"] != "value_or_pointer" {
		t.Fatalf("expected authoritative embedded ReadSaver edge for ValStore, got ok=%v edge=%+v", ok, eEmbed)
	}

	// 2. Matching pointer receiver -> authoritative go_ast + receiver_mode=pointer_only.
	ePtr, ok := findImplements("PtrStore", "model:pkg_a/types.go:Saver")
	if !ok || !IsAuthoritativeSemanticEdge(ePtr) || ePtr.Metadata["extractor"] != ExtractorGoAST || ePtr.Metadata["receiver_mode"] != "pointer_only" {
		t.Fatalf("expected authoritative pointer_only edge for PtrStore -> Saver, got ok=%v edge=%+v", ok, ePtr)
	}
	if _, hasReadSaver := findImplements("PtrStore", "model:pkg_a/types.go:ReadSaver"); hasReadSaver {
		t.Fatalf("PtrStore is missing Read() from embedded Reader and must NOT match ReadSaver")
	}

	// 3. Same method name, wrong parameter/return type -> NO edge emitted.
	if eBad, hasBad := findImplements("BadSigStore", "model:pkg_a/types.go:Saver"); hasBad {
		t.Fatalf("BadSigStore with wrong param/return signature must emit NO EdgeImplements, got %+v", eBad)
	}

	// 4. Variadic ...string vs []string -> NO edge emitted for SliceLogger; VariadicLogger matches!
	if eSlice, hasSlice := findImplements("SliceLogger", "model:pkg_a/types.go:Logger"); hasSlice {
		t.Fatalf("SliceLogger ([]string) must NOT satisfy variadic Logger (...string), got %+v", eSlice)
	}
	if eVar, ok := findImplements("VariadicLogger", "model:pkg_a/types.go:Logger"); !ok || !IsAuthoritativeSemanticEdge(eVar) {
		t.Fatalf("VariadicLogger (...string) should authoritatively satisfy Logger, got ok=%v edge=%+v", ok, eVar)
	}

	// 5. Interface with unresolved external embedded interface (io.Closer) -> NOT authoritative go_ast.
	if eCloser, ok := findImplements("ValStore", "model:pkg_a/types.go:CloserSaver"); ok && IsAuthoritativeSemanticEdge(eCloser) {
		t.Fatalf("CloserSaver embedding unresolved io.Closer must NOT be authoritative go_ast: %+v", eCloser)
	}

	// 6. Cross-package unqualified custom type collision -> NOT authoritative go_ast.
	if eCol, ok := findImplements("CollidingProcessor", "model:pkg_a/types.go:OrderProcessor"); ok && IsAuthoritativeSemanticEdge(eCol) {
		t.Fatalf("cross-package unqualified custom type Order collision must NOT be authoritative go_ast: %+v", eCol)
	}
	// Cross-package identical qualified type (context.Context via alias) -> authoritative go_ast.
	if eCtx, ok := findImplements("AliasCtxWorker", "model:pkg_a/types.go:CtxHandler"); !ok || !IsAuthoritativeSemanticEdge(eCtx) {
		t.Fatalf("cross-package identical qualified context.Context should be authoritative go_ast, got ok=%v edge=%+v", ok, eCtx)
	}
	// Cross-package mismatched import path with identical qualifier name (pkg_v1/item vs pkg_v2/item) -> NO edge emitted!
	if eMis, hasMis := findImplements("WrongItemImpl", "model:pkg_c/a.go:ItemConsumer"); hasMis {
		t.Fatalf("mismatched import paths with same qualifier must emit NO EdgeImplements, got %+v", eMis)
	}
}

func TestPhase7GoShadowedCallInferredEpistemicCeilingF003(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f003shadow\n\ngo 1.24\n",
		"svc/shadow.go": `package svc

import "net/http"

func helper() string { return "top_level" }

func RunShadowedLocal() string {
	helper := func() string { return "local_shadow" }
	return helper()
}

func RunShadowedParam(helper func() string) string {
	return helper()
}

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/shadow", HandleShadow)
}

func HandleShadow(w http.ResponseWriter, r *http.Request) {}
`,
		"svc/shadow_test.go": `package svc

import "testing"

func TestRunShadowed(t *testing.T) {
	_ = helper()
}
`,
		"caller/caller.go": `package caller

import "example.com/f003shadow/svc"

func Invoke() string {
	return svc.RunShadowedLocal()
}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f003_shadow",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// 1. ALL Go EdgeCalls (including shadowed same-file helper(), cross-package calls, and api_handler)
	//    and symbol-level EdgeTests must be marked non-authoritative (go_ast_inferred, authoritative=false, conf < 0.80).
	sawShadowCall := false
	sawAPICall := false
	sawSymbolTest := false
	for _, e := range g.Edges {
		if e.Tombstoned {
			continue
		}
		if e.Kind == types.EdgeCalls {
			if IsAuthoritativeSemanticEdge(e) {
				t.Fatalf("F-003 violation: heuristic Go EdgeCalls must NOT be authoritative: %+v", e)
			}
			if e.Metadata["extractor"] != "go_ast_inferred" || e.Metadata["authoritative"] != "false" || e.Metadata["match_basis"] != "ast_call_name_heuristic" || e.Confidence >= 0.80 {
				t.Fatalf("expected inferred metadata and conf < 0.80 on Go EdgeCalls, got %+v", e)
			}
			if strings.Contains(e.FromID, "RunShadowedLocal") && strings.Contains(e.ToID, ":helper") {
				sawShadowCall = true
			}
			if e.Metadata["relation"] == "api_handler" {
				sawAPICall = true
			}
		}
		if e.Kind == types.EdgeTests && e.Metadata != nil && e.Metadata["target_kind"] == "symbol" {
			sawSymbolTest = true
			if IsAuthoritativeSemanticEdge(e) || e.Metadata["extractor"] != "go_ast_inferred" || e.Metadata["authoritative"] != "false" {
				t.Fatalf("symbol-level Go EdgeTests must NOT be authoritative: %+v", e)
			}
		}
		if e.Kind == types.EdgeImports && e.Metadata != nil && e.Metadata["internal"] == "true" {
			if !IsAuthoritativeSemanticEdge(e) {
				t.Fatalf("internal Go EdgeImports must remain authoritative: %+v", e)
			}
		}
	}
	if !sawShadowCall || !sawAPICall || !sawSymbolTest {
		t.Fatalf("expected shadow EdgeCalls (%v), api_handler EdgeCalls (%v), and symbol EdgeTests (%v)", sawShadowCall, sawAPICall, sawSymbolTest)
	}

	// 2. RunQuery(QueryBlastRadius) on fresh workspace with shadowed call MUST cap EpistemicTier below CONFIRMED!
	qBlast, err := RunQuery(sb, g, types.QueryBlastRadius, "", []string{"svc/shadow.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery(QueryBlastRadius): %v", err)
	}
	if !qBlast.ClosureVerified || qBlast.InventoryDrifted {
		t.Fatalf("expected fresh verified workspace hashes, got closure=%v drifted=%v", qBlast.ClosureVerified, qBlast.InventoryDrifted)
	}
	if qBlast.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-003 violation: RunQuery(QueryBlastRadius) over heuristic/shadowed EdgeCalls must NOT return CONFIRMED, got %s", qBlast.EpistemicTier)
	}

	// 3. AnalyzeImpact on fresh workspace traversing heuristic EdgeCalls MUST cap RelatedModules below CONFIRMED,
	//    while PublicInterfaces stays CONFIRMED for modules also directly linked by authoritative EdgeImports.
	imp, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"svc/shadow.go"},
		ProposedChange: "Change helper and RunShadowedLocal",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact: %v", err)
	}
	if !imp.ClosureVerified || imp.InventoryDrifted {
		t.Fatalf("expected fresh verified impact closure, got closure=%v drifted=%v", imp.ClosureVerified, imp.InventoryDrifted)
	}
	if imp.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-003 violation: AnalyzeImpact RelatedModules traversing inferred EdgeCalls must NOT be CONFIRMED, got %s", imp.RelatedModules.EpistemicTier)
	}
	if imp.PublicInterfaces.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected PublicInterfaces directly imported via authoritative EdgeImports to remain CONFIRMED, got %s", imp.PublicInterfaces.EpistemicTier)
	}
}

func TestPhase7GoUnexportedInterfaceMethodsRequireSameDeclaringPackageF004(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f004unexported\n\ngo 1.24\n",
		"pkg/a/contract.go": `package a

type Contract interface {
	doWork(id string) error
}

type EmbeddedInner interface {
	innerStep(id string) error
}

type OuterContract interface {
	EmbeddedInner
}

type MixedContract interface {
	Public(id string) error
	secretStep() error
}

// Same-package implementer -> MUST emit authoritative go_ast EdgeImplements.
type LocalWorker struct{}

func (l *LocalWorker) doWork(id string) error    { return nil }
func (l *LocalWorker) innerStep(id string) error { return nil }
func (l *LocalWorker) Public(id string) error    { return nil }
func (l *LocalWorker) secretStep() error         { return nil }
`,
		"pkg/a/ext_test.go": `package a_test

// External test package in same directory (package a_test != package a) -> ZERO EdgeImplements!
type ExtTestWorker struct{}

func (e *ExtTestWorker) doWork(id string) error { return nil }
`,
		"pkg/b/foreign.go": `package b

// Different package defining identical unexported signature -> ZERO EdgeImplements!
type ForeignWorker struct{}

func (f *ForeignWorker) doWork(id string) error    { return nil }
func (f *ForeignWorker) innerStep(id string) error { return nil }
func (f *ForeignWorker) Public(id string) error    { return nil }
func (f *ForeignWorker) secretStep() error         { return nil }
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f004_unexported",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	findImplements := func(fromContains, toContains string) (types.KnowledgeEdge, bool) {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind != types.EdgeImplements {
				continue
			}
			if strings.Contains(e.FromID, fromContains) && strings.Contains(e.ToID, toContains) {
				return e, true
			}
		}
		return types.KnowledgeEdge{}, false
	}

	// 1. Cross-package unexported method -> ZERO EdgeImplements edge (neither authoritative nor inferred).
	for _, targetIface := range []string{"model:pkg/a/contract.go:Contract", "model:pkg/a/contract.go:EmbeddedInner", "model:pkg/a/contract.go:OuterContract", "model:pkg/a/contract.go:MixedContract"} {
		if bad, ok := findImplements("ForeignWorker", targetIface); ok {
			t.Fatalf("F-004 violation: cross-package ForeignWorker must emit ZERO EdgeImplements for %s, got %+v", targetIface, bad)
		}
	}
	// External test package (package a_test in pkg/a) must also emit ZERO EdgeImplements for unexported method!
	if badExt, ok := findImplements("ExtTestWorker", "model:pkg/a/contract.go:Contract"); ok {
		t.Fatalf("F-004 violation: external test package ExtTestWorker must emit ZERO EdgeImplements for Contract, got %+v", badExt)
	}

	// 2. Same-package unexported method -> authoritative go_ast EdgeImplements emitted.
	for _, targetIface := range []string{"model:pkg/a/contract.go:Contract", "model:pkg/a/contract.go:EmbeddedInner", "model:pkg/a/contract.go:OuterContract", "model:pkg/a/contract.go:MixedContract"} {
		good, ok := findImplements("LocalWorker", targetIface)
		if !ok || !IsAuthoritativeSemanticEdge(good) || good.Metadata["extractor"] != ExtractorGoAST {
			t.Fatalf("expected authoritative go_ast EdgeImplements for same-package LocalWorker -> %s, got ok=%v edge=%+v", targetIface, ok, good)
		}
	}
}

func TestPhase7PreFixSavedV2GraphHeuristicEdgesNeverConfirmF003(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f003legacy\n\ngo 1.24\n",
		"svc/shadow.go": `package svc

import "net/http"

type Counter struct {
	count int
}

func (c *Counter) Inc() {
	c.count += 1
}

func helper() string { return "top_level" }

func RunShadowedLocal() string {
	helper := func() string { return "local_shadow" }
	return helper()
}

func Register(mux *http.ServeMux) {
	mux.HandleFunc("/api/shadow", HandleShadow)
}

func HandleShadow(w http.ResponseWriter, r *http.Request) {}
`,
		"svc/shadow_test.go": `package svc

import "testing"

func TestRunShadowed(t *testing.T) {
	_ = helper()
}
`,
		"caller/caller.go": `package caller

import "example.com/f003legacy/svc"

func Invoke() string {
	return svc.RunShadowedLocal()
}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	fresh, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f003_legacy_v2",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Simulate a pre-fix saved v2 graph loaded from disk (ExtractorVersion=2, unchanged source
	// bytes on disk) where heuristic edges still carried extractor="go_ast" without authoritative="false"
	// and legacy EdgeImplements had match_basis="go_ast_method_set" without receiver_mode.
	legacy := types.CloneProjectKnowledgeGraph(*fresh)
	legacy.ExtractorVersion = 2
	sawLegacyCall := false
	sawLegacyAPICall := false
	sawLegacySymbolTest := false
	sawLegacyAffects := false
	sawModuleTest := false
	sawImport := false
	for i := range legacy.Edges {
		e := &legacy.Edges[i]
		if e.Tombstoned {
			continue
		}
		switch e.Kind {
		case types.EdgeCalls:
			if e.Metadata != nil && e.Metadata["relation"] == "api_handler" {
				e.Confidence = 0.90
				e.Metadata = map[string]string{
					"extractor": ExtractorGoAST,
					"relation":  "api_handler",
				}
				sawLegacyAPICall = true
			} else {
				e.Confidence = 0.90
				e.Metadata = map[string]string{
					"extractor": ExtractorGoAST,
					"call_kind": "direct",
				}
				sawLegacyCall = true
			}
		case types.EdgeTests:
			if e.Metadata != nil && e.Metadata["target_kind"] == "symbol" {
				e.Confidence = 0.90
				e.Metadata = map[string]string{
					"extractor":   ExtractorGoAST,
					"target_kind": "symbol",
				}
				sawLegacySymbolTest = true
			} else {
				sawModuleTest = true
			}
		case types.EdgeAffects:
			e.Confidence = 0.90
			e.Metadata = map[string]string{
				"extractor":   ExtractorGoAST,
				"state_field": "count",
			}
			sawLegacyAffects = true
		case types.EdgeImports:
			sawImport = true
		}
	}
	legacyMethodSetEdge := types.KnowledgeEdge{
		ID:          "edge:implements:legacy_method_set",
		Kind:        types.EdgeImplements,
		FromID:      "model:svc/shadow.go:Counter",
		ToID:        "model:svc/shadow.go:FakeContract",
		SourcePaths: []string{"svc/shadow.go"},
		Confidence:  0.90,
		Metadata: map[string]string{
			"extractor":   ExtractorGoAST,
			"match_basis": "go_ast_method_set",
		},
	}

	raw, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("json.Marshal legacy graph: %v", err)
	}
	var savedV2 types.ProjectKnowledgeGraph
	if err := json.Unmarshal(raw, &savedV2); err != nil {
		t.Fatalf("json.Unmarshal legacy graph: %v", err)
	}
	if savedV2.ExtractorVersion != 2 {
		t.Fatalf("expected ExtractorVersion=2, got %d", savedV2.ExtractorVersion)
	}
	if !sawLegacyCall || !sawLegacyAPICall || !sawLegacySymbolTest || !sawLegacyAffects || !sawModuleTest || !sawImport {
		t.Fatalf("missing expected legacy edge fixtures: call=%v api=%v symTest=%v affects=%v modTest=%v import=%v",
			sawLegacyCall, sawLegacyAPICall, sawLegacySymbolTest, sawLegacyAffects, sawModuleTest, sawImport)
	}

	// Verify IsAuthoritativeSemanticEdge directly on legacy and authoritative edges.
	if IsAuthoritativeSemanticEdge(legacyMethodSetEdge) {
		t.Fatalf("F-003 violation: pre-fix EdgeImplements without receiver_mode must NOT be authoritative: %+v", legacyMethodSetEdge)
	}
	for _, e := range savedV2.Edges {
		if e.Tombstoned {
			continue
		}
		switch e.Kind {
		case types.EdgeCalls, types.EdgeAffects:
			if IsAuthoritativeSemanticEdge(e) {
				t.Fatalf("F-003 violation: legacy %s edge with go_ast and absent authoritative key must NOT be authoritative: %+v", e.Kind, e)
			}
		case types.EdgeTests:
			isSym := e.Metadata != nil && e.Metadata["target_kind"] == "symbol"
			if isSym && IsAuthoritativeSemanticEdge(e) {
				t.Fatalf("F-003 violation: legacy symbol EdgeTests must NOT be authoritative: %+v", e)
			}
			if !isSym && !IsAuthoritativeSemanticEdge(e) {
				t.Fatalf("file/module-level go_ast EdgeTests must remain authoritative: %+v", e)
			}
		case types.EdgeImports:
			if !IsAuthoritativeSemanticEdge(e) {
				t.Fatalf("go_ast EdgeImports must remain authoritative: %+v", e)
			}
		}
	}

	// RunQuery(QueryBlastRadius) against unchanged source bytes on disk MUST NEVER return CONFIRMED.
	qBlast, err := RunQuery(sb, &savedV2, types.QueryBlastRadius, "", []string{"svc/shadow.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery(QueryBlastRadius): %v", err)
	}
	if !qBlast.ClosureVerified || qBlast.InventoryDrifted {
		t.Fatalf("expected unchanged source bytes on disk to verify closure cleanly, got closure=%v drifted=%v",
			qBlast.ClosureVerified, qBlast.InventoryDrifted)
	}
	if qBlast.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-003 violation: pre-fix saved v2 graph caused RunQuery(QueryBlastRadius) to return CONFIRMED")
	}

	// AnalyzeImpact against unchanged source bytes on disk MUST NEVER return CONFIRMED on call/test dims.
	imp, err := AnalyzeImpact(sb, &savedV2, ImpactOptions{
		TargetPaths:    []string{"svc/shadow.go"},
		ProposedChange: "Change helper and RunShadowedLocal",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact: %v", err)
	}
	if !imp.ClosureVerified || imp.InventoryDrifted {
		t.Fatalf("expected unchanged source bytes on disk to verify impact closure, got closure=%v drifted=%v",
			imp.ClosureVerified, imp.InventoryDrifted)
	}
	if imp.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-003 violation: pre-fix saved v2 graph caused AnalyzeImpact RelatedModules to return CONFIRMED")
	}
	if imp.AffectedTests.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-003 violation: pre-fix saved v2 graph caused AnalyzeImpact AffectedTests to return CONFIRMED")
	}
}

func TestPhase7GoGenericInterfaceEmbeddingNeverEmitsAuthoritativeEdgeImplementsF012(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f012generic\n\ngo 1.24\n",
		"pkg/contracts.go": `package pkg

type Inner[T any] interface {
	Do(T) error
}

type Mapper[K comparable, V any] interface {
	Get(K) (V, bool)
}

type Outer interface {
	Inner[int]
	Extra()
}

type MultiOuter interface {
	Mapper[string, int]
	Extra()
}

type UnionOuter interface {
	~int | ~string
	Extra()
}

type PingGeneric[T any] interface {
	Extra()
}

type PlainInner interface {
	Ping() error
}

type PlainOuter interface {
	PlainInner
	Extra()
}

type Worker struct{}

func (Worker) Do(int) error           { return nil }
func (Worker) Extra()                 {}
func (Worker) Get(string) (int, bool) { return 0, true }
func (Worker) Ping() error            { return nil }

type MismatchedWorker struct{}

func (MismatchedWorker) Do(string) error { return nil }
func (MismatchedWorker) Extra()          {}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f012_generic_iface",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	outerNode, ok := g.Nodes["model:pkg/contracts.go:Outer"]
	if !ok {
		t.Fatalf("missing Outer node")
	}
	if outerNode.Metadata["has_unresolved_embed"] != "true" {
		t.Fatalf("expected Outer.Metadata[has_unresolved_embed]=true, got %+v", outerNode.Metadata)
	}
	if outerNode.Metadata["embedded_interfaces"] != "Inner[int]" {
		t.Fatalf("expected Outer.Metadata[embedded_interfaces] to preserve Inner[int], got %+v", outerNode.Metadata)
	}

	multiOuterNode, ok := g.Nodes["model:pkg/contracts.go:MultiOuter"]
	if !ok {
		t.Fatalf("missing MultiOuter node")
	}
	if multiOuterNode.Metadata["has_unresolved_embed"] != "true" {
		t.Fatalf("expected MultiOuter.Metadata[has_unresolved_embed]=true, got %+v", multiOuterNode.Metadata)
	}
	if multiOuterNode.Metadata["embedded_interfaces"] != "Mapper[string,int]" {
		t.Fatalf("expected MultiOuter.Metadata[embedded_interfaces] to preserve Mapper[string,int], got %+v", multiOuterNode.Metadata)
	}

	innerNode := g.Nodes["model:pkg/contracts.go:Inner"]
	if innerNode.Metadata["has_type_params"] != "true" || innerNode.Metadata["has_unresolved_embed"] != "true" {
		t.Fatalf("expected generic Inner interface to carry has_type_params=true and has_unresolved_embed=true, got %+v", innerNode.Metadata)
	}

	// Neither Worker nor MismatchedWorker may EVER emit an authoritative go_ast EdgeImplements edge
	// to Outer, MultiOuter, UnionOuter, Inner, Mapper, or PingGeneric, nor may Outer -> Inner be authoritative.
	forbiddenAuthoritativeTargets := map[string]bool{
		"model:pkg/contracts.go:Outer":       true,
		"model:pkg/contracts.go:MultiOuter":  true,
		"model:pkg/contracts.go:UnionOuter":  true,
		"model:pkg/contracts.go:Inner":       true,
		"model:pkg/contracts.go:Mapper":      true,
		"model:pkg/contracts.go:PingGeneric": true,
	}
	sawPlainOuterAuth := false
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind != types.EdgeImplements {
			continue
		}
		if forbiddenAuthoritativeTargets[e.ToID] && (IsAuthoritativeSemanticEdge(e) || (e.Metadata != nil && e.Metadata["extractor"] == ExtractorGoAST)) {
			t.Fatalf("F-012 violation: generic/unresolved interface target %s received authoritative go_ast EdgeImplements: %+v", e.ToID, e)
		}
		if e.FromID == "model:pkg/contracts.go:Worker" && e.ToID == "model:pkg/contracts.go:PlainOuter" {
			if !IsAuthoritativeSemanticEdge(e) || e.Metadata["extractor"] != ExtractorGoAST {
				t.Fatalf("expected non-generic Worker -> PlainOuter to remain authoritative go_ast, got %+v", e)
			}
			sawPlainOuterAuth = true
		}
	}
	if !sawPlainOuterAuth {
		t.Fatalf("expected authoritative go_ast EdgeImplements for non-generic Worker -> PlainOuter")
	}
}

func TestPhase7GoEmbeddingProvenanceAndLegacyV2CeilingF001(t *testing.T) {
	// 1. Fresh SyncGraph provenance checks for same-package, cross-package, generic, and dot-import embeddings.
	wsFresh := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f001fresh\n\ngo 1.24\n",
		"core/models.go": `package core

type Base struct {
	ID string
}

type Derived struct {
	Base
}

type Reader interface {
	Read() string
}

type ExtendedReader interface {
	Reader
	Close() error
}

type GenericBase[T any] struct {
	Val T
}

type GenericChild[T any] struct {
	Base
}

type InstantiatedChild struct {
	GenericBase[int]
}
`,
		"dotpkg/dot.go": `package dotpkg

import . "example.com/f001fresh/core"

type LocalBase struct{}

type DotDerived struct {
	LocalBase
}

var _ = Base{}
`,
		"consumer/consumer.go": `package consumer

import "example.com/f001fresh/core"

type CrossDerived struct {
	core.Base
}
`,
	})
	sbFresh := newTestSandbox(t, wsFresh, nil)
	gFresh, err := SyncGraph(context.Background(), sbFresh, nil, SyncOptions{
		WorkspaceHash: "ws_f001_fresh",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph fresh: %v", err)
	}

	findImplements := func(g *types.ProjectKnowledgeGraph, fromID, toID string) (types.KnowledgeEdge, bool) {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind != types.EdgeImplements {
				continue
			}
			if e.FromID == fromID && e.ToID == toID {
				return e, true
			}
		}
		return types.KnowledgeEdge{}, false
	}

	// Same-package non-generic Go embeddings MUST carry go_ast_embedded_verified + authoritative=true.
	for _, tc := range []struct {
		from string
		to   string
	}{
		{"model:core/models.go:Derived", "model:core/models.go:Base"},
		{"model:core/models.go:ExtendedReader", "model:core/models.go:Reader"},
	} {
		edge, ok := findImplements(gFresh, tc.from, tc.to)
		if !ok {
			t.Fatalf("expected EdgeImplements %s -> %s", tc.from, tc.to)
		}
		if edge.Metadata["extractor"] != ExtractorGoAST ||
			edge.Metadata["match_basis"] != "go_ast_embedded_verified" ||
			edge.Metadata["authoritative"] != "true" ||
			!IsAuthoritativeSemanticEdge(edge) {
			t.Fatalf("expected authoritative go_ast_embedded_verified for %s -> %s, got %+v", tc.from, tc.to, edge)
		}
	}

	// Cross-package, dot-import, and generic Go embeddings MUST remain go_ast_inferred + authoritative=false.
	for _, tc := range []struct {
		from string
		to   string
	}{
		{"model:consumer/consumer.go:CrossDerived", "model:core/models.go:Base"},
		{"model:dotpkg/dot.go:DotDerived", "model:dotpkg/dot.go:LocalBase"},
		{"model:core/models.go:GenericChild", "model:core/models.go:Base"},
		{"model:core/models.go:InstantiatedChild", "model:core/models.go:GenericBase"},
	} {
		edge, ok := findImplements(gFresh, tc.from, tc.to)
		if !ok {
			t.Fatalf("expected inferred EdgeImplements %s -> %s", tc.from, tc.to)
		}
		if edge.Metadata["extractor"] != "go_ast_inferred" ||
			edge.Metadata["authoritative"] != "false" ||
			IsAuthoritativeSemanticEdge(edge) {
			t.Fatalf("expected non-authoritative go_ast_inferred for %s -> %s, got %+v", tc.from, tc.to, edge)
		}
	}

	// Unit checks on IsAuthoritativeSemanticEdge edge cases for EdgeImplements.
	for _, bad := range []types.KnowledgeEdge{
		{
			ID:         "legacy-embed-unmarked",
			Kind:       types.EdgeImplements,
			FromID:     "model:core/models.go:Derived",
			ToID:       "model:core/models.go:Base",
			Confidence: 0.90,
			Metadata:   map[string]string{"extractor": ExtractorGoAST},
		},
		{
			ID:         "verified-basis-without-auth-marker",
			Kind:       types.EdgeImplements,
			FromID:     "model:core/models.go:Derived",
			ToID:       "model:core/models.go:Base",
			Confidence: 0.90,
			Metadata:   map[string]string{"extractor": ExtractorGoAST, "match_basis": "go_ast_embedded_verified"},
		},
		{
			ID:         "ts-extends",
			Kind:       types.EdgeImplements,
			FromID:     "model:web/a.ts:Child",
			ToID:       "model:web/a.ts:Base",
			Confidence: 0.95,
			Metadata:   map[string]string{"extractor": ExtractorTSJSParser},
		},
		{
			ID:         "forged-feature-origin-on-models",
			Kind:       types.EdgeImplements,
			FromID:     "model:core/models.go:Derived",
			ToID:       "model:core/models.go:Base",
			Confidence: 0.95,
			Metadata:   map[string]string{"origin": "feature_synthesis"},
		},
		{
			ID:         "nil-metadata",
			Kind:       types.EdgeImplements,
			FromID:     "model:core/models.go:Derived",
			ToID:       "model:core/models.go:Base",
			Confidence: 0.99,
		},
	} {
		if IsAuthoritativeSemanticEdge(bad) {
			t.Fatalf("F-001 violation: EdgeImplements must NOT be authoritative: %+v", bad)
		}
	}

	// 2. Pre-fix saved v2 graph against unchanged files on disk (same-package embedding).
	wsLegacy := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f001legacy\n\ngo 1.24\n",
		"core/base.go": `package core

type Base struct {
	ID string
}
`,
		"core/derived.go": `package core

type Derived struct {
	Base
}
`,
	})
	sbLegacy := newTestSandbox(t, wsLegacy, nil)
	freshSamePkg, err := SyncGraph(context.Background(), sbLegacy, nil, SyncOptions{
		WorkspaceHash: "ws_f001_legacy_samepkg",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph legacy same-pkg baseline: %v", err)
	}

	// Clean verified graph MUST confirm before mutating to pre-fix v2 unmarked embedding.
	qClean, err := RunQuery(sbLegacy, freshSamePkg, types.QueryBlastRadius, "", []string{"core/base.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery clean: %v", err)
	}
	if qClean.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected clean verified same-pkg Go embedding QueryBlastRadius to be CONFIRMED, got %s", qClean.EpistemicTier)
	}

	legacySamePkg := types.CloneProjectKnowledgeGraph(*freshSamePkg)
	legacySamePkg.ExtractorVersion = 2
	mutated := false
	for i := range legacySamePkg.Edges {
		e := &legacySamePkg.Edges[i]
		if !e.Tombstoned && e.Kind == types.EdgeImplements &&
			e.FromID == "model:core/derived.go:Derived" && e.ToID == "model:core/base.go:Base" {
			e.Confidence = 0.90
			e.Metadata = map[string]string{"extractor": ExtractorGoAST}
			mutated = true
		}
	}
	if !mutated {
		t.Fatalf("expected Derived -> Base EdgeImplements edge to mutate")
	}

	rawSamePkg, err := json.Marshal(legacySamePkg)
	if err != nil {
		t.Fatalf("marshal legacySamePkg: %v", err)
	}
	var savedV2SamePkg types.ProjectKnowledgeGraph
	if err := json.Unmarshal(rawSamePkg, &savedV2SamePkg); err != nil {
		t.Fatalf("unmarshal legacySamePkg: %v", err)
	}

	qLegacySamePkg, err := RunQuery(sbLegacy, &savedV2SamePkg, types.QueryBlastRadius, "", []string{"core/base.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery(savedV2SamePkg): %v", err)
	}
	if !qLegacySamePkg.ClosureVerified || qLegacySamePkg.InventoryDrifted {
		t.Fatalf("expected unchanged files on disk to verify closure cleanly, got closure=%v drifted=%v",
			qLegacySamePkg.ClosureVerified, qLegacySamePkg.InventoryDrifted)
	}
	if qLegacySamePkg.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-001 violation: pre-fix saved v2 Go embedding EdgeImplements caused RunQuery to return CONFIRMED")
	}

	impLegacySamePkg, err := AnalyzeImpact(sbLegacy, &savedV2SamePkg, ImpactOptions{
		TargetPaths:    []string{"core/base.go"},
		ProposedChange: "Change Base field",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact(savedV2SamePkg): %v", err)
	}
	if !impLegacySamePkg.ClosureVerified || impLegacySamePkg.InventoryDrifted {
		t.Fatalf("expected unchanged files on disk to verify impact closure, got closure=%v drifted=%v",
			impLegacySamePkg.ClosureVerified, impLegacySamePkg.InventoryDrifted)
	}
	if impLegacySamePkg.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-001 violation: pre-fix saved v2 Go embedding caused RelatedModules to return CONFIRMED")
	}
	if impLegacySamePkg.PublicInterfaces.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-001 violation: pre-fix saved v2 Go embedding caused PublicInterfaces to return CONFIRMED")
	}

	// 3. Pre-fix saved v2 graph where a cross-module legacy Go embedding edge reaches a module with exported APIs
	//    (len(matched) > 0 in PublicInterfaces) MUST also keep RelatedModules and PublicInterfaces below CONFIRMED.
	wsCross := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f001cross\n\ngo 1.24\n",
		"core/base.go": `package core

type Base struct {
	ID string
}
`,
		"ext/ext.go": `package ext

type ExtModel struct{}

func ExportedEndpoint() string { return "ok" }
`,
	})
	sbCross := newTestSandbox(t, wsCross, nil)
	freshCross, err := SyncGraph(context.Background(), sbCross, nil, SyncOptions{
		WorkspaceHash: "ws_f001_legacy_cross",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph cross baseline: %v", err)
	}
	legacyCross := types.CloneProjectKnowledgeGraph(*freshCross)
	legacyCross.ExtractorVersion = 2
	legacyCross.Edges = append(legacyCross.Edges, types.KnowledgeEdge{
		ID:          "edge:implements:model:ext/ext.go:ExtModel->model:core/base.go:Base",
		Kind:        types.EdgeImplements,
		FromID:      "model:ext/ext.go:ExtModel",
		ToID:        "model:core/base.go:Base",
		SourcePaths: []string{"ext/ext.go"},
		Confidence:  0.90,
		Metadata:    map[string]string{"extractor": ExtractorGoAST},
	})
	rawCross, err := json.Marshal(legacyCross)
	if err != nil {
		t.Fatalf("marshal legacyCross: %v", err)
	}
	var savedV2Cross types.ProjectKnowledgeGraph
	if err := json.Unmarshal(rawCross, &savedV2Cross); err != nil {
		t.Fatalf("unmarshal legacyCross: %v", err)
	}

	qCross, err := RunQuery(sbCross, &savedV2Cross, types.QueryBlastRadius, "", []string{"core/base.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery(savedV2Cross): %v", err)
	}
	if !qCross.ClosureVerified || qCross.InventoryDrifted {
		t.Fatalf("expected unchanged cross files to verify closure, got closure=%v drifted=%v", qCross.ClosureVerified, qCross.InventoryDrifted)
	}
	if qCross.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-001 violation: legacy Go embedding EdgeImplements caused cross-module RunQuery to return CONFIRMED")
	}

	impCross, err := AnalyzeImpact(sbCross, &savedV2Cross, ImpactOptions{
		TargetPaths:    []string{"core/base.go"},
		ProposedChange: "Modify Base",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact(savedV2Cross): %v", err)
	}
	if !impCross.ClosureVerified || impCross.InventoryDrifted {
		t.Fatalf("expected unchanged cross files to verify impact closure, got closure=%v drifted=%v", impCross.ClosureVerified, impCross.InventoryDrifted)
	}
	if !strings.Contains(strings.Join(impCross.PublicInterfaces.AffectedItems, ","), "ExportedEndpoint") {
		t.Fatalf("expected ExportedEndpoint in PublicInterfaces, got %v", impCross.PublicInterfaces.AffectedItems)
	}
	if impCross.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-001 violation: legacy Go embedding caused cross-module RelatedModules to return CONFIRMED")
	}
	if impCross.PublicInterfaces.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("F-001 violation: legacy Go embedding caused cross-module PublicInterfaces to return CONFIRMED")
	}
}

func TestPhase7GoAnonymousStructTagAndInterfaceElementIdentityF002(t *testing.T) {
	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f002tags\n\ngo 1.24\n",
		"pkg/tags.go": `package pkg

type Embedded struct{}

type TagContract interface {
	Handle(v struct{ X int ` + "`json:\"a\"`" + ` })
}

type EmptyTagContract interface {
	Handle(v struct{ X int })
}

type MultiSpaceContract interface {
	Handle(v struct{ X int ` + "`json:\"a\"  xml:\"b\"`" + ` })
}

type EmbeddedTagContract interface {
	Handle(v struct{ Embedded ` + "`json:\"a\"`" + ` })
}

type TagRuleContract interface {
	Handle(v struct{ X int ` + "`validate:\"pkg.Rule,byte\"`" + ` })
}

type MismatchedTagImpl struct{}
func (MismatchedTagImpl) Handle(v struct{ X int ` + "`json:\"b\"`" + ` }) {}

type NoTagImpl struct{}
func (NoTagImpl) Handle(v struct{ X int }) {}

type IdenticalInterpretedTagImpl struct{}
func (IdenticalInterpretedTagImpl) Handle(v struct{ X int "json:\"a\"" }) {}

type ExplicitEmptyTagImpl struct{}
func (ExplicitEmptyTagImpl) Handle(v struct{ X int ` + "``" + ` }) {}

type SingleSpaceImpl struct{}
func (SingleSpaceImpl) Handle(v struct{ X int ` + "`json:\"a\" xml:\"b\"`" + ` }) {}

type EmbeddedTagMismatch struct{}
func (EmbeddedTagMismatch) Handle(v struct{ Embedded ` + "`json:\"b\"`" + ` }) {}

type TagRuleImpl struct{}
func (TagRuleImpl) Handle(v struct{ X int "validate:\"pkg.Rule,byte\"" }) {}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f002_tags",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	findImplements := func(fromContains, toContains string) (types.KnowledgeEdge, bool) {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind != types.EdgeImplements {
				continue
			}
			if strings.Contains(e.FromID, fromContains) && strings.Contains(e.ToID, toContains) {
				return e, true
			}
		}
		return types.KnowledgeEdge{}, false
	}

	// 1. Different struct tags -> ZERO EdgeImplements (omitted as contradicted).
	if bad, ok := findImplements("MismatchedTagImpl", "model:pkg/tags.go:TagContract"); ok {
		t.Fatalf("F-002 violation: distinct struct tag json:\"a\" vs json:\"b\" must emit ZERO EdgeImplements, got %+v", bad)
	}
	// 2. Tagged vs untagged struct -> ZERO EdgeImplements.
	if bad, ok := findImplements("NoTagImpl", "model:pkg/tags.go:TagContract"); ok {
		t.Fatalf("F-002 violation: tagged vs untagged struct must emit ZERO EdgeImplements, got %+v", bad)
	}
	// 3. Raw backtick vs interpreted string literal with identical tag content -> authoritative match.
	if good, ok := findImplements("IdenticalInterpretedTagImpl", "model:pkg/tags.go:TagContract"); !ok || !IsAuthoritativeSemanticEdge(good) {
		t.Fatalf("expected identical tag content (`json:\"a\"` vs \"json:\\\"a\\\"\") to emit authoritative EdgeImplements, got ok=%v edge=%+v", ok, good)
	}
	// 4. Absent tag vs explicit empty tag (``) -> authoritative match per Go spec.
	if good, ok := findImplements("ExplicitEmptyTagImpl", "model:pkg/tags.go:EmptyTagContract"); !ok || !IsAuthoritativeSemanticEdge(good) {
		t.Fatalf("expected absent tag vs empty tag (``) to emit authoritative EdgeImplements, got ok=%v edge=%+v", ok, good)
	}
	// 5. Distinct whitespace inside struct tags -> ZERO EdgeImplements.
	if bad, ok := findImplements("SingleSpaceImpl", "model:pkg/tags.go:MultiSpaceContract"); ok {
		t.Fatalf("F-002 violation: distinct whitespace inside struct tags must emit ZERO EdgeImplements, got %+v", bad)
	}
	// 6. Embedded struct field tag mismatch -> ZERO EdgeImplements.
	if bad, ok := findImplements("EmbeddedTagMismatch", "model:pkg/tags.go:EmbeddedTagContract"); ok {
		t.Fatalf("F-002 violation: embedded field tag mismatch must emit ZERO EdgeImplements, got %+v", bad)
	}
	// 7. Tag text containing "pkg.Rule,byte" must NOT confuse qualifier extraction or byte->uint8 normalization.
	if good, ok := findImplements("TagRuleImpl", "model:pkg/tags.go:TagRuleContract"); !ok || !IsAuthoritativeSemanticEdge(good) {
		t.Fatalf("expected tag containing pkg.Rule,byte to match cleanly, got ok=%v edge=%+v", ok, good)
	}
	tagRuleMethod := g.Nodes["func:pkg/tags.go:(TagRuleImpl).Handle"]
	if quals := extractGoSigQualifiers(tagRuleMethod.Metadata["signature"]); len(quals) != 0 {
		t.Fatalf("expected extractGoSigQualifiers to ignore pkg.Rule inside tag string, got %v", quals)
	}

	// 8. Anonymous *ast.InterfaceType with embedded union/type elements must never silently collapse.
	parseExpr := func(src string) ast.Expr {
		t.Helper()
		expr, err := parser.ParseExpr(src)
		if err != nil {
			t.Fatalf("ParseExpr(%q): %v", src, err)
		}
		return expr
	}
	unionA := formatGoCanonicalType(parseExpr(`interface{ ~int | ~string }`))
	unionB := formatGoCanonicalType(parseExpr(`interface{ ~string | ~int }`))
	unionSingle := formatGoCanonicalType(parseExpr(`interface{ ~int }`))
	unionExact := formatGoCanonicalType(parseExpr(`interface{ int | string }`))
	emptyIface := formatGoCanonicalType(parseExpr(`interface{}`))
	if unionA == "" || unionA == emptyIface || unionA == unionSingle || unionA == unionExact {
		t.Fatalf("anonymous interface union identity collapsed or collided: unionA=%q empty=%q single=%q exact=%q",
			unionA, emptyIface, unionSingle, unionExact)
	}
	if unionA != unionB {
		t.Fatalf("expected unordered union terms to match canonically: %q vs %q", unionA, unionB)
	}
	ifaceStructUnionA := formatGoCanonicalType(parseExpr("interface{ struct{ X int `json:\"a\"` } | struct{ X int `json:\"b\"` } }"))
	ifaceStructUnionB := formatGoCanonicalType(parseExpr("interface{ struct{ X int `json:\"a\"` } | struct{ X int `json:\"c\"` } }"))
	if ifaceStructUnionA == "" || ifaceStructUnionB == "" || ifaceStructUnionA == ifaceStructUnionB {
		t.Fatalf("expected distinct struct tags inside interface union to remain distinct: %q vs %q", ifaceStructUnionA, ifaceStructUnionB)
	}

	// Fail closed on unformattable elements inside InterfaceType / StructType (never collapse to interface{} / struct{}).
	badIface := &ast.InterfaceType{
		Methods: &ast.FieldList{
			List: []*ast.Field{{Type: &ast.BadExpr{}}},
		},
	}
	if got := formatGoCanonicalType(badIface); got != "" {
		t.Fatalf("expected BadExpr inside InterfaceType to fail closed (empty string), got %q", got)
	}
	badStruct := &ast.StructType{
		Fields: &ast.FieldList{
			List: []*ast.Field{{
				Names: []*ast.Ident{ast.NewIdent("X")},
				Type:  ast.NewIdent("int"),
				Tag:   &ast.BasicLit{Value: "`unterminated"},
			}},
		},
	}
	if got := formatGoCanonicalType(badStruct); got != "" {
		t.Fatalf("expected invalid struct tag literal to fail closed (empty string), got %q", got)
	}
}

func TestPhase7GoLongSignatureTruncationAndArrayLenPrecedenceF002F007(t *testing.T) {
	// Build an anonymous struct whose shared prefix exceeds maxExtractedSummaryBytes (512 bytes)
	// with a differing struct tag strictly AFTER the truncation boundary (F-002).
	var sharedFields strings.Builder
	for i := 0; i < 20; i++ {
		sharedFields.WriteString(fmt.Sprintf("\tFieldNumber%02d string `json:\"field_number_%02d\"`\n", i, i))
	}
	longStructA := "struct {\n" + sharedFields.String() + "\tTailTag int `json:\"tail_alpha\"`\n}"
	longStructB := "struct {\n" + sharedFields.String() + "\tTailTag int `json:\"tail_beta\"`\n}"

	ws := writePhase7Workspace(t, map[string]string{
		"go.mod": "module example.com/f002f007\n\ngo 1.24\n",
		"pkg/sigcheck.go": fmt.Sprintf(`package pkg

const DynamicLen = 4

// F-002: Long signature (>512 bytes) with struct tag difference after metadata limit.
type LongTagContract interface {
	Apply(v %s) error
}

type LongTagMismatch struct{}

func (LongTagMismatch) Apply(v %s) error { return nil }

// F-007: Array length grouping / precedence & unresolved identifier lengths.
type PrecedenceContract interface {
	Handle(buf [(1+2)*3]byte) error
}

type WrongPrecedenceImpl struct{}

func (WrongPrecedenceImpl) Handle(buf [1+(2*3)]byte) error { return nil }

type EquivalentHexImpl struct{}

func (EquivalentHexImpl) Handle(buf [0x9]byte) error { return nil }

type EquivalentDivImpl struct{}

func (EquivalentDivImpl) Handle(buf [19/2]byte) error { return nil }

type IdentLenContract interface {
	Load(buf [DynamicLen]byte) error
}

type IdentLenImpl struct{}

func (IdentLenImpl) Load(buf [DynamicLen]byte) error { return nil }
`, longStructA, longStructB),
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f002_f007",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	findImplements := func(fromContains, toContains string) (types.KnowledgeEdge, bool) {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind != types.EdgeImplements {
				continue
			}
			if strings.Contains(e.FromID, fromContains) && strings.Contains(e.ToID, toContains) {
				return e, true
			}
		}
		return types.KnowledgeEdge{}, false
	}

	// 1. F-002: Long signature differing only after the 512-byte metadata limit must NEVER produce
	//    an authoritative EdgeImplements edge (truncation clears signature -> fail-closed).
	if edge, ok := findImplements("LongTagMismatch", "model:pkg/sigcheck.go:LongTagContract"); ok && IsAuthoritativeSemanticEdge(edge) {
		t.Fatalf("F-002 violation: truncated long signature with differing tail struct tag must NEVER be authoritative: %+v", edge)
	}
	longMethod := g.Nodes["func:pkg/sigcheck.go:(LongTagMismatch).Apply"]
	if longMethod.Metadata["signature"] != "" {
		t.Fatalf("F-002 violation: expected truncated >512B signature metadata to fail closed to empty string, got %q", longMethod.Metadata["signature"])
	}

	// 2. F-007: [(1+2)*3]byte ([9]byte) vs [1+(2*3)]byte ([7]byte) -> contradicted -> ZERO EdgeImplements!
	if bad, ok := findImplements("WrongPrecedenceImpl", "model:pkg/sigcheck.go:PrecedenceContract"); ok {
		t.Fatalf("F-007 violation: [(1+2)*3]byte vs [1+(2*3)]byte must emit ZERO EdgeImplements, got %+v", bad)
	}
	// Equivalent verified integer constant lengths ([0x9]byte and [19/2]byte == [9]byte) -> authoritative match!
	if good, ok := findImplements("EquivalentHexImpl", "model:pkg/sigcheck.go:PrecedenceContract"); !ok || !IsAuthoritativeSemanticEdge(good) {
		t.Fatalf("expected [0x9]byte to match [(1+2)*3]byte authoritatively, got ok=%v edge=%+v", ok, good)
	}
	if good, ok := findImplements("EquivalentDivImpl", "model:pkg/sigcheck.go:PrecedenceContract"); !ok || !IsAuthoritativeSemanticEdge(good) {
		t.Fatalf("expected [19/2]byte to match [(1+2)*3]byte authoritatively, got ok=%v edge=%+v", ok, good)
	}
	// Unresolved identifier array length ([DynamicLen]byte) -> NEVER authoritative!
	if edge, ok := findImplements("IdentLenImpl", "model:pkg/sigcheck.go:IdentLenContract"); ok && IsAuthoritativeSemanticEdge(edge) {
		t.Fatalf("F-007 violation: unresolved identifier array length [DynamicLen]byte must NEVER be authoritative: %+v", edge)
	}
}
