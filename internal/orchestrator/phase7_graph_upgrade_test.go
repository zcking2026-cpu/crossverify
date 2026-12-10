package orchestrator

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase7LegacyV1SavedGraphUpgradesOnBothOrchestratorEntryPoints(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "web"), 0o755); err != nil {
		t.Fatalf("mkdir web: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "web", "app.ts"), []byte("export function helper() { return 1; }\nexport function mainFn() { return helper(); }\n"), 0o600); err != nil {
		t.Fatalf("write app.ts: %v", err)
	}

	cfg := config.DefaultConfig()
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	// Seed a legacy v1 saved graph (ExtractorVersion=0) plus durable cost ledger entry.
	initial, err := intel.SyncGraph(context.Background(), sb, nil, intel.SyncOptions{
		WorkspaceHash: pol.WorkspaceHash,
		WorkspacePath: pol.CanonicalWorkspace,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	legacy := types.CloneProjectKnowledgeGraph(*initial)
	legacy.ExtractorVersion = 0
	fs := legacy.Files["web/app.ts"]
	fs.ExtractorVersion = 0
	fs.ExtractorKind = intel.ExtractorRegexHeuristic
	legacy.Files["web/app.ts"] = fs
	if _, err := svc.intel.knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, 0, &legacy); err != nil {
		t.Fatalf("seed legacy graph: %v", err)
	}

	// 1. Audit load entry point (`loadOrSyncStaticGraphForAudit`) MUST auto-upgrade v1 -> v2 via CAS.
	gAudit, _, err := svc.intel.loadOrSyncStaticGraphForAudit(context.Background(), pol, sb)
	if err != nil {
		t.Fatalf("loadOrSyncStaticGraphForAudit: %v", err)
	}
	if gAudit.ExtractorVersion != intel.CurrentGraphExtractorVersion {
		t.Fatalf("expected audit load to upgrade ExtractorVersion=%d, got %d", intel.CurrentGraphExtractorVersion, gAudit.ExtractorVersion)
	}
	if gAudit.Files["web/app.ts"].ExtractorKind != intel.ExtractorTSJSParser {
		t.Fatalf("expected audit load to upgrade web/app.ts to %s, got %s", intel.ExtractorTSJSParser, gAudit.Files["web/app.ts"].ExtractorKind)
	}

	// 2. Re-seed legacy v1 graph at current generation, then invoke verify_project(action="understand")
	//    via `ensureGraphForAnalysis` -> MUST also auto-upgrade v1 -> v2 via CAS!
	recBefore, err := svc.intel.knowledge.Load(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if _, err := svc.intel.knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, recBefore.Generation, &legacy); err != nil {
		t.Fatalf("re-seed legacy graph: %v", err)
	}
	resp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
	}, "google-host", nil)
	if err != nil {
		t.Fatalf("ProjectWithHost understand: %v", err)
	}
	if resp.Understanding == nil || len(resp.Understanding.LanguageCapabilities) == 0 {
		t.Fatalf("expected LanguageCapabilities after understand auto-upgrade, got %+v", resp.Understanding)
	}
	recAfter, err := svc.intel.knowledge.Load(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("Load after understand: %v", err)
	}
	if recAfter.Graph.ExtractorVersion != intel.CurrentGraphExtractorVersion {
		t.Fatalf("expected understand auto-upgrade to commit ExtractorVersion=%d, got %d", intel.CurrentGraphExtractorVersion, recAfter.Graph.ExtractorVersion)
	}
}

func TestPhase7ResolutionManifestDriftDetectedInBothAutoLoadPaths(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	mustWrite := func(rel, content string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("go.mod", "module example.com/manifestdrift\n\ngo 1.24\n")
	mustWrite("pkg/a/a.go", "package a\n\nfunc Hello() string { return \"hi\" }\n")
	mustWrite("web/src/util.ts", "export function greet() { return 'hi'; }\n")
	mustWrite("web/src/app.ts", "import { greet } from '@alias/util';\nexport const out = greet();\n")

	cfg := config.DefaultConfig()
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil {
		t.Fatalf("ResolveWorkspacePolicyStrict: %v", err)
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	// Initial sync before tsconfig.json or go.work exists.
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("initial sync: %v", err)
	}

	// 1. Manifest ADDITION (tsconfig.json):
	//    - ensureGraphForAnalysis(auto_sync=false) must NOT write disk and MUST warn about manifest drift!
	mustWrite("tsconfig.json", `{"compilerOptions":{"baseUrl":".","paths":{"@alias/*":["web/src/*"]}}}`)
	autoFalse := false
	respNoSync, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
		AutoSync:      &autoFalse,
	}, nil)
	if err != nil {
		t.Fatalf("understand auto_sync=false after manifest add: %v", err)
	}
	foundManifestWarn := false
	for _, w := range respNoSync.Warnings {
		if w == "knowledge graph resolution manifests drifted from workspace; run action=sync to refresh" {
			foundManifestWarn = true
			break
		}
	}
	if !foundManifestWarn {
		t.Fatalf("expected manifest drift warning with auto_sync=false, got warnings=%v", respNoSync.Warnings)
	}
	recAfterNoSync, err := svc.intel.knowledge.Load(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("Load after auto_sync=false: %v", err)
	}
	if recAfterNoSync.Generation != 1 {
		t.Fatalf("auto_sync=false must not commit graph, got generation=%d", recAfterNoSync.Generation)
	}

	//    - ensureGraphForAnalysis(auto_sync=true) must detect drift and refresh Generation + ResolutionManifestDigests!
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("understand auto_sync=true after manifest add: %v", err)
	}
	recAfterAdd, err := svc.intel.knowledge.Load(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("Load after auto_sync=true add: %v", err)
	}
	if recAfterAdd.Generation != 2 || recAfterAdd.Graph.ResolutionManifestDigests["tsconfig.json"] == "" {
		t.Fatalf("expected generation=2 and tsconfig.json digest recorded, got gen=%d digests=%v",
			recAfterAdd.Generation, recAfterAdd.Graph.ResolutionManifestDigests)
	}
	prevTSDigest := recAfterAdd.Graph.ResolutionManifestDigests["tsconfig.json"]

	// 2. Manifest EDIT (tsconfig.json): loadOrSyncStaticGraphForAudit must detect drift and refresh!
	mustWrite("tsconfig.json", `{"compilerOptions":{"baseUrl":".","paths":{"@alias/*":["web/src/*"],"@other/*":["web/src/*"]}}}`)
	gAfterEdit, _, err := svc.intel.loadOrSyncStaticGraphForAudit(context.Background(), pol, sb)
	if err != nil {
		t.Fatalf("loadOrSyncStaticGraphForAudit after manifest edit: %v", err)
	}
	if gAfterEdit.Generation != 3 || gAfterEdit.ResolutionManifestDigests["tsconfig.json"] == prevTSDigest {
		t.Fatalf("expected audit load to refresh on tsconfig.json edit, got gen=%d digests=%v (prev=%s)",
			gAfterEdit.Generation, gAfterEdit.ResolutionManifestDigests, prevTSDigest)
	}

	// 3. Manifest ADDITION + REMOVAL (go.work):
	//    - ensureGraphForAnalysis detects go.work addition
	mustWrite("go.work", "go 1.24\n\nuse .\n")
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("discover after go.work add: %v", err)
	}
	recAfterGoWorkAdd, err := svc.intel.knowledge.Load(pol.WorkspaceHash)
	if err != nil {
		t.Fatalf("Load after go.work add: %v", err)
	}
	if recAfterGoWorkAdd.Generation != 4 || recAfterGoWorkAdd.Graph.ResolutionManifestDigests["go.work"] == "" {
		t.Fatalf("expected generation=4 and go.work digest recorded, got gen=%d digests=%v",
			recAfterGoWorkAdd.Generation, recAfterGoWorkAdd.Graph.ResolutionManifestDigests)
	}

	//    - loadOrSyncStaticGraphForAudit detects go.work removal
	if err := os.Remove(filepath.Join(ws, "go.work")); err != nil {
		t.Fatalf("remove go.work: %v", err)
	}
	gAfterGoWorkDel, _, err := svc.intel.loadOrSyncStaticGraphForAudit(context.Background(), pol, sb)
	if err != nil {
		t.Fatalf("loadOrSyncStaticGraphForAudit after go.work removal: %v", err)
	}
	if gAfterGoWorkDel.Generation != 5 {
		t.Fatalf("expected generation=5 after go.work removal, got %d", gAfterGoWorkDel.Generation)
	}
	if _, stillPresent := gAfterGoWorkDel.ResolutionManifestDigests["go.work"]; stillPresent {
		t.Fatalf("expected removed go.work absent from ResolutionManifestDigests, got %v", gAfterGoWorkDel.ResolutionManifestDigests)
	}
}
