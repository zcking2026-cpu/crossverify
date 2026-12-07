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
