package intel

import (
	"context"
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
		"go.work": "go 1.24\n\nuse (\n\t./svc\n\t./shared\n)\n",
		"go.mod":  "module example.com/root\n\ngo 1.24\n",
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
