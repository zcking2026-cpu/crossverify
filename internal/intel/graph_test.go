package intel

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func writeTestFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
}

func newTestSandbox(t *testing.T, root string, extraDeny []string) *sandbox.Sandbox {
	t.Helper()
	sb, err := sandbox.New(root, nil, extraDeny)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	return sb
}

func buildCanonicalDecision(t *testing.T, rec types.DecisionRecord) types.DecisionRecord {
	t.Helper()
	cp := rec
	cp.RecordDigest = ""
	if !cp.CreatedAt.IsZero() {
		cp.CreatedAt = cp.CreatedAt.UTC().Round(0)
	}
	cp.FindingIDs = sortedStringsCopy(cp.FindingIDs)
	cp.ProposalIDs = sortedStringsCopy(cp.ProposalIDs)
	cp.AcceptedRisks = sortedStringsCopy(cp.AcceptedRisks)
	cp.RejectedAlternatives = sortedStringsCopy(cp.RejectedAlternatives)
	raw, err := json.Marshal(cp)
	if err != nil {
		t.Fatalf("marshal decision: %v", err)
	}
	rec.RecordDigest = types.SHA256Hex(raw)
	return rec
}

func TestExtractionGoMultiLangManifestMarkdownAndSecretRedaction(t *testing.T) {
	ws := t.TempDir()
	secretOpenAI := "sk-proj1234567890abcdef1234567890"
	secretGitHub := "ghp_1234567890abcdef1234567890"
	secretPass := "SuperSecretPass999!"
	secretPEMBody := "MIIEowIBAAKCAQEA1234567890ABCDEFGHIJKLMN"

	writeTestFiles(t, ws, map[string]string{
		"go.mod": `module example.com/demo

go 1.24

require (
	gopkg.in/yaml.v3 v3.0.1
)
`,
		"pkg/core/core.go": `package core

import (
	"net/http"
	"gopkg.in/yaml.v3"
)

// Account stores user info. Do not expose ` + secretOpenAI + ` in docs.
type Account struct {
	ID string
}

// Store defines persistence operations.
type Store interface {
	Load(id string) (*Account, error)
}

type localHelper struct{}

// NewService constructs the service with token ` + secretGitHub + `.
func (a *Account) Save() error {
	_ = yaml.Node{}
	http.HandleFunc("/v1/accounts", nil)
	return nil
}

func RegisterTools(s any) {
	AddTool("verify_accounts")
	NewFlagSet("sync")
}

func AddTool(name string)   {}
func NewFlagSet(name string) {}
`,
		"pkg/core/core_test.go": `package core_test

import "testing"

func TestAccountSave(t *testing.T) {}
func BenchmarkAccountSave(b *testing.B) {}
func FuzzAccountSave(f *testing.F) {}
`,
		"pkg/broken/bad.go": `package broken
func Broken( {
`,
		"web/app.ts": `import express from 'express';
import { helper } from './util';

export interface UserDTO { id: string; }
export async function fetchUser(id: string) { return helper(id); }
app.get('/api/users', () => {});
`,
		"web/app.test.ts": `import { fetchUser } from './app';
test('fetches user cleanly', () => { fetchUser('1'); });
`,
		"py/worker.py": `import requests
from .local import run

class JobRunner:
    pass

def process_job(job_id):
    return job_id
`,
		"py/test_worker.py": `def test_process_job():
    assert True
`,
		"rust/lib.rs": `use serde::Deserialize;

pub struct Config { pub port: u16 }
pub fn start_server() {}

#[test]
fn test_start() {}
`,
		"java/OrderController.java": `import com.example.Service;

public class OrderController {
    @GetMapping("/orders")
    public String listOrders() { return ""; }
}
`,
		"db/schema.sql": `CREATE TABLE IF NOT EXISTS users (id INT PRIMARY KEY);
CREATE OR REPLACE FUNCTION calc_total() RETURNS INT AS $$ SELECT 1; $$ LANGUAGE SQL;
`,
		"package.json": `{
  "name": "demo-web",
  "version": "1.0.0",
  "dependencies": { "express": "^4.18.0" },
  "devDependencies": { "vitest": "^1.0.0" }
}`,
		"Cargo.toml": `[package]
name = "demo-rs"
version = "0.1.0"

[dependencies]
serde = "1.0"
`,
		"pyproject.toml": `[project]
name = "demo-py"
dependencies = [
  "requests>=2.31",
]
`,
		"README.md": `# Demo Project

## Authentication Requirement
- Users MUST authenticate before accessing accounts (password="` + secretPass + `")
- Never commit private keys:
-----BEGIN RSA PRIVATE KEY-----
- ` + secretPEMBody + `
-----END RSA PRIVATE KEY-----

` + "```go\n# NotAHeadingInsideFence\n- not a requirement\n```" + `
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_extract",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	if !g.Complete || g.HintOnly || !g.AuthoritativeEnumeration {
		t.Fatalf("expected complete verified sync, got Complete=%v HintOnly=%v AuthEnum=%v Warnings=%v",
			g.Complete, g.HintOnly, g.AuthoritativeEnumeration, g.Warnings)
	}

	// Verify extractor kinds.
	wantExtractors := map[string]string{
		"pkg/core/core.go":          ExtractorGoAST,
		"pkg/core/core_test.go":     ExtractorGoAST,
		"pkg/broken/bad.go":         ExtractorMetadataOnly,
		"web/app.ts":                ExtractorTSJSParser,
		"web/app.test.ts":           ExtractorTSJSParser,
		"py/worker.py":              ExtractorPythonParser,
		"py/test_worker.py":         ExtractorPythonParser,
		"rust/lib.rs":               ExtractorRegexHeuristic,
		"java/OrderController.java": ExtractorRegexHeuristic,
		"db/schema.sql":             ExtractorRegexHeuristic,
		"go.mod":                    ExtractorManifest,
		"package.json":              ExtractorManifest,
		"Cargo.toml":                ExtractorManifest,
		"pyproject.toml":            ExtractorManifest,
		"README.md":                 ExtractorMarkdown,
	}
	for p, want := range wantExtractors {
		fs, ok := g.Files[p]
		if !ok {
			t.Fatalf("missing indexed file %q", p)
		}
		if fs.ExtractorKind != want {
			t.Errorf("file %s ExtractorKind = %q, want %q", p, fs.ExtractorKind, want)
		}
		if !fs.ContentDigestVerified || len(fs.ContentSHA256) != 64 {
			t.Errorf("file %s missing verified SHA-256: %+v", p, fs)
		}
	}

	// Broken Go file warning present.
	foundBrokenWarn := false
	for _, w := range g.Warnings {
		if strings.Contains(w, "pkg/broken/bad.go") && strings.Contains(w, "metadata_only") {
			foundBrokenWarn = true
		}
	}
	if !foundBrokenWarn {
		t.Errorf("expected parse warning for pkg/broken/bad.go, got %v", g.Warnings)
	}

	// Check Go AST nodes: exported struct & interface, receiver method, APIs, tests.
	if _, ok := g.Nodes["model:pkg/core/core.go:Account"]; !ok {
		t.Errorf("missing exported struct Account")
	}
	if _, ok := g.Nodes["model:pkg/core/core.go:Store"]; !ok {
		t.Errorf("missing exported interface Store")
	}
	if _, ok := g.Nodes["model:pkg/core/core.go:localHelper"]; ok {
		t.Errorf("unexported struct localHelper should not be emitted as data_model")
	}
	saveFn, ok := g.Nodes["func:pkg/core/core.go:(*Account).Save"]
	if !ok || !saveFn.Exported || saveFn.Metadata["receiver"] != "*Account" {
		t.Errorf("unexpected (*Account).Save node: ok=%v node=%+v", ok, saveFn)
	}

	// Check Go API nodes (HTTP, MCP tool, CLI subcommand).
	apiKinds := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == types.NodeAPI && n.Path == "pkg/core/core.go" {
			apiKinds[n.Metadata["api_kind"]+":"+n.Name] = true
		}
	}
	for _, wantAPI := range []string{"http:/v1/accounts", "mcp_tool:verify_accounts", "cli_subcommand:sync"} {
		if !apiKinds[wantAPI] {
			t.Errorf("missing Go API node %q; got %v", wantAPI, apiKinds)
		}
	}

	// Check Go test nodes & tests edges to module:pkg/core.
	for _, testName := range []string{"TestAccountSave", "BenchmarkAccountSave", "FuzzAccountSave"} {
		tid := "test:pkg/core/core_test.go:" + testName
		if _, ok := g.Nodes[tid]; !ok {
			t.Errorf("missing Go test node %q", tid)
		}
		foundEdge := false
		for _, e := range g.Edges {
			if e.Kind == types.EdgeTests && e.FromID == tid && e.ToID == "module:pkg/core" {
				foundEdge = true
				break
			}
		}
		if !foundEdge {
			t.Errorf("missing tests edge %s -> module:pkg/core", tid)
		}
	}

	// Check multi-language extracted symbols and manifest dependencies.
	for _, wantID := range []string{
		"model:web/app.ts:UserDTO",
		"func:web/app.ts:fetchUser",
		"model:py/worker.py:JobRunner",
		"func:py/worker.py:process_job",
		"test:py/test_worker.py:test_process_job",
		"model:rust/lib.rs:Config",
		"func:rust/lib.rs:start_server",
		"test:rust/lib.rs:test_start",
		"model:java/OrderController.java:OrderController",
		"model:db/schema.sql:users",
		"func:db/schema.sql:calc_total",
		"project:example.com/demo",
		"dep:go:gopkg.in/yaml.v3",
		"project:demo-web",
		"dep:npm:express",
		"project:demo-rs",
		"dep:cargo:serde",
		"project:demo-py",
		"dep:python:requests",
	} {
		if _, ok := g.Nodes[wantID]; !ok {
			t.Errorf("missing expected extracted node %q", wantID)
		}
	}

	// Check Markdown requirement nodes (code fence ignored) + documented_by edges.
	mdReqs := 0
	for _, n := range g.Nodes {
		if n.Kind == types.NodeRequirement && n.Path == "README.md" {
			mdReqs++
			if strings.Contains(n.Name, "NotAHeadingInsideFence") || strings.Contains(n.Summary, "not a requirement") {
				t.Errorf("markdown fenced code block leaked into requirement node: %+v", n)
			}
		}
	}
	if mdReqs < 2 {
		t.Errorf("expected >= 2 markdown requirement nodes, got %d", mdReqs)
	}

	// Check EVERY node and edge has sorted deduplicated non-empty SourcePaths.
	for id, n := range g.Nodes {
		if len(n.SourcePaths) == 0 || !sort.StringsAreSorted(n.SourcePaths) {
			t.Errorf("node %s has invalid SourcePaths: %v", id, n.SourcePaths)
		}
	}
	for _, e := range g.Edges {
		if len(e.SourcePaths) == 0 || !sort.StringsAreSorted(e.SourcePaths) {
			t.Errorf("edge %s has invalid SourcePaths: %v", e.ID, e.SourcePaths)
		}
	}

	// Check secret redaction across entire serialized graph JSON!
	rawJSON, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	serialized := string(rawJSON)
	for _, secret := range []string{secretOpenAI, secretGitHub, secretPass, secretPEMBody} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("unredacted secret %q leaked into knowledge graph!", secret)
		}
	}
	if !strings.Contains(serialized, sandbox.RedactionMarker) {
		t.Fatalf("expected redaction marker %q in graph output", sandbox.RedactionMarker)
	}
}

func TestSyncGraphMidScanMutationRetryAndIncomplete(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/m\n\ngo 1.24\n",
		"a.go":   "package m\nfunc A() int { return 1 }\n",
	})
	sb := newTestSandbox(t, ws, nil)

	// 1. Mutate on EVERY attempt -> exhausts retries and marks Complete=false with exact warning.
	var attempts atomic.Int32
	gIncomplete, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_mut",
		VerifyContent: true,
		MaxRetries:    2,
		BeforeFinalManifestCheck: func() {
			n := attempts.Add(1)
			_ = os.WriteFile(filepath.Join(ws, "a.go"), []byte("package m\nfunc A() int { return "+string(rune('2'+n))+" }\n"), 0o600)
		},
	})
	if err != nil {
		t.Fatalf("SyncGraph persistent mutation: %v", err)
	}
	if attempts.Load() != 3 {
		t.Fatalf("expected 3 attempts (1 + 2 retries), got %d", attempts.Load())
	}
	if gIncomplete.Complete {
		t.Fatalf("expected Complete=false when workspace mutates during scan")
	}
	foundWarn := false
	for _, w := range gIncomplete.Warnings {
		if w == "workspace mutated during scan; graph marked incomplete" {
			foundWarn = true
		}
	}
	if !foundWarn {
		t.Fatalf("expected mid-scan mutation warning, got %v", gIncomplete.Warnings)
	}

	// 2. Mutate ONLY on first attempt -> second attempt succeeds and marks Complete=true.
	var onceCalls atomic.Int32
	gRecovered, err := SyncGraph(context.Background(), sb, gIncomplete, SyncOptions{
		WorkspaceHash: "ws_mut",
		VerifyContent: true,
		MaxRetries:    2,
		BeforeFinalManifestCheck: func() {
			if onceCalls.Add(1) == 1 {
				_ = os.WriteFile(filepath.Join(ws, "a.go"), []byte("package m\nfunc A() int { return 99 }\n"), 0o600)
			}
		},
	})
	if err != nil {
		t.Fatalf("SyncGraph transient mutation: %v", err)
	}
	if onceCalls.Load() != 2 {
		t.Fatalf("expected 2 attempts on single transient mutation, got %d", onceCalls.Load())
	}
	if !gRecovered.Complete || gRecovered.SourceSnapshotDigest == "" {
		t.Fatalf("expected recovered sync Complete=true with SourceSnapshotDigest, got %+v", SummarizeGraph(gRecovered))
	}
}

func TestSyncGraphHintOnlyMode(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/h\n\ngo 1.24\n",
		"a.go":   "package h\nfunc A() {}\n",
		"b.go":   "package h\nfunc B() {}\n",
	})
	sb := newTestSandbox(t, ws, nil)

	// Initial verified full sync.
	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_hint",
		VerifyContent: true,
	})
	if err != nil || !g1.Complete {
		t.Fatalf("initial SyncGraph failed: err=%v complete=%v", err, g1.Complete)
	}

	// Modify b.go only (different size).
	writeTestFiles(t, ws, map[string]string{
		"b.go": "package h\nfunc B() int { return 42 }\n",
	})

	gHint, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_hint",
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("hint-only SyncGraph: %v", err)
	}
	if gHint.Complete {
		t.Fatalf("hint-only graph MUST have Complete=false")
	}
	if !gHint.HintOnly {
		t.Fatalf("hint-only graph MUST have HintOnly=true")
	}
	if !gHint.Files["a.go"].HintReused {
		t.Fatalf("expected unchanged a.go to have HintReused=true, got %+v", gHint.Files["a.go"])
	}
	if gHint.Files["b.go"].HintReused {
		t.Fatalf("expected modified b.go to have HintReused=false, got %+v", gHint.Files["b.go"])
	}
	if gHint.Files["b.go"].ContentSHA256 == g1.Files["b.go"].ContentSHA256 {
		t.Fatalf("expected b.go SHA-256 to update on hint-only re-read")
	}
}

func TestSyncGraphTruncatedWalkNeverDeletesUnvisited(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"a.go": "package p\nfunc A() {}\n",
		"b.go": "package p\nfunc B() {}\n",
		"c.go": "package p\nfunc C() {}\n",
		"d.go": "package p\nfunc D() {}\n",
	})
	sb := newTestSandbox(t, ws, nil)

	gFull, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_trunc",
		VerifyContent: true,
		MaxFiles:      10,
	})
	if err != nil || !gFull.Complete || !gFull.AuthoritativeEnumeration {
		t.Fatalf("full sync failed: err=%v sum=%+v", err, SummarizeGraph(gFull))
	}

	// Resync with MaxFiles=2 -> truncated! Must NOT delete c.go or d.go.
	gTrunc, err := SyncGraph(context.Background(), sb, gFull, SyncOptions{
		WorkspaceHash: "ws_trunc",
		VerifyContent: true,
		MaxFiles:      2,
	})
	if err != nil {
		t.Fatalf("truncated sync: %v", err)
	}
	if gTrunc.AuthoritativeEnumeration || gTrunc.Complete {
		t.Fatalf("expected AuthoritativeEnumeration=false and Complete=false, got %+v", SummarizeGraph(gTrunc))
	}
	for _, keep := range []string{"a.go", "b.go", "c.go", "d.go"} {
		if _, ok := gTrunc.Files[keep]; !ok {
			t.Fatalf("truncated walk falsely deleted unvisited file %q", keep)
		}
		if _, ok := gTrunc.Nodes["file:"+keep]; !ok {
			t.Fatalf("truncated walk falsely deleted node for unvisited file %q", keep)
		}
	}
}

func TestSyncGraphDeletionTombstoningAndRenameTransitiveStaleness(t *testing.T) {
	ws := t.TempDir()
	coreSrc := "package core\n\nfunc CoreOp() string { return \"unique-rename-body-123\" }\n"
	writeTestFiles(t, ws, map[string]string{
		"go.mod":           "module example.com/app\n\ngo 1.24\n",
		"pkg/core/core.go": coreSrc,
		"pkg/service/svc.go": `package service
import "example.com/app/pkg/core"
func Run() string { return core.CoreOp() }
`,
		"cmd/main/main.go": `package main
import "example.com/app/pkg/service"
func main() { _ = service.Run() }
`,
		"pkg/obsolete/old.go": `package obsolete
func Dead() {}
`,
	})
	sb := newTestSandbox(t, ws, nil)

	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_del_ren",
		VerifyContent: true,
	})
	if err != nil || !g1.Complete {
		t.Fatalf("g1 failed: %v", err)
	}

	// 1. Delete pkg/obsolete/old.go and rename pkg/core/core.go -> pkg/corev2/core.go (same SHA-256).
	if err := os.Remove(filepath.Join(ws, "pkg", "obsolete", "old.go")); err != nil {
		t.Fatalf("remove obsolete: %v", err)
	}
	if err := os.Remove(filepath.Join(ws, "pkg", "core", "core.go")); err != nil {
		t.Fatalf("remove core.go: %v", err)
	}
	writeTestFiles(t, ws, map[string]string{
		"pkg/corev2/core.go": coreSrc,
	})

	g2, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_del_ren",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("g2 failed: %v", err)
	}

	// Deleted file nodes removed, incident edges tombstoned.
	if _, ok := g2.Files["pkg/obsolete/old.go"]; ok {
		t.Fatalf("deleted file pkg/obsolete/old.go still in Files")
	}
	if _, ok := g2.Nodes["file:pkg/obsolete/old.go"]; ok {
		t.Fatalf("deleted node file:pkg/obsolete/old.go still in Nodes")
	}
	tombstonedObsolete := false
	for _, e := range g2.Edges {
		if e.Tombstoned && e.Kind == types.EdgeTombstoned &&
			(e.FromID == "file:pkg/obsolete/old.go" || e.ToID == "file:pkg/obsolete/old.go") {
			tombstonedObsolete = true
			break
		}
	}
	if !tombstonedObsolete {
		t.Fatalf("expected incident edge to deleted pkg/obsolete/old.go to be tombstoned")
	}

	// Rename detected, re-keyed, and transitive dependents (pkg/service -> cmd/main) marked Stale=true!
	renamedFileNode, ok := g2.Nodes["file:pkg/corev2/core.go"]
	if !ok {
		t.Fatalf("expected re-keyed file node file:pkg/corev2/core.go")
	}
	if renamedFileNode.Metadata["renamed_from"] != "pkg/core/core.go" {
		t.Fatalf("expected renamed_from=pkg/core/core.go, got %+v", renamedFileNode.Metadata)
	}
	if !g2.Nodes["module:pkg/service"].Stale {
		t.Fatalf("expected direct dependent module:pkg/service marked Stale=true after rename")
	}
	if !g2.Nodes["module:cmd/main"].Stale {
		t.Fatalf("expected transitive dependent module:cmd/main marked Stale=true after rename")
	}
	if sum := SummarizeGraph(g2); sum.StaleNodeCount < 2 {
		t.Fatalf("expected StaleNodeCount >= 2, got %+v", sum)
	}
}

func TestInvalidatePathsInGraph(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":     "module example.com/inv\n\ngo 1.24\n",
		"pkg/a/a.go": "package a\nfunc A() {}\n",
		"pkg/b/b.go": "package b\nimport \"example.com/inv/pkg/a\"\nfunc B() { a.A() }\n",
		"pkg/c/c.go": "package c\nimport \"example.com/inv/pkg/b\"\nfunc C() { b.B() }\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{WorkspaceHash: "ws_inv", VerifyContent: true})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Targeted invalidation removes pkg/a/a.go and transitively marks pkg/b and pkg/c Stale.
	InvalidatePathsInGraph(g, []string{"pkg/a/a.go"})
	if g.Complete {
		t.Fatalf("expected Complete=false after invalidation")
	}
	if _, ok := g.Files["pkg/a/a.go"]; ok {
		t.Fatalf("expected pkg/a/a.go removed from Files")
	}
	if _, ok := g.Nodes["file:pkg/a/a.go"]; ok {
		t.Fatalf("expected file:pkg/a/a.go removed from Nodes")
	}
	if !g.Nodes["module:pkg/b"].Stale || !g.Nodes["module:pkg/c"].Stale {
		t.Fatalf("expected transitive dependents pkg/b and pkg/c marked Stale=true")
	}

	// Full clear when paths is empty.
	InvalidatePathsInGraph(g, nil)
	if len(g.Files) != 0 || len(g.Nodes) != 0 || len(g.Edges) != 0 {
		t.Fatalf("expected full clear on empty paths, got files=%d nodes=%d edges=%d", len(g.Files), len(g.Nodes), len(g.Edges))
	}
}

func TestPurgeDeniedPathsTransitiveAndDenyDigestChange(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":                "module example.com/sec\n\ngo 1.24\n",
		"pkg/public/pub.go":     "package public\nfunc Pub() {}\n",
		"pkg/mix/public.go":     "package mix\nfunc PublicOK() {}\n",
		"pkg/mix/private_x.go":  "package mix\nfunc PrivateX() {}\n",
		"vault/private_keys.go": "package vault\nfunc LoadKey() {}\n",
	})

	// Initial sync with default deny policy (vault/ and private_x.go are NOT yet denied).
	sb1 := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb1, nil, SyncOptions{WorkspaceHash: "ws_deny", VerifyContent: true})
	if err != nil || !g1.Complete {
		t.Fatalf("g1 failed: %v", err)
	}
	if _, ok := g1.Files["vault/private_keys.go"]; !ok {
		t.Fatalf("expected vault/private_keys.go indexed before deny policy update")
	}

	// Tighten deny policy to deny vault/** and *private_x*.
	sb2 := newTestSandbox(t, ws, []string{"vault/**", "*private_x*"})

	// Direct PurgeDeniedPaths test on a copy.
	gCopy := types.CloneProjectKnowledgeGraph(*g1)
	purged := PurgeDeniedPaths(&gCopy, sb2)
	if purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to purge vault entries")
	}
	for p := range gCopy.Files {
		if sb2.IsSensitivePath(p) {
			t.Fatalf("sensitive file %q survived PurgeDeniedPaths", p)
		}
	}
	for id, n := range gCopy.Nodes {
		if sb2.IsSensitivePath(n.Path) || pathListHasSensitive(sb2, n.SourcePaths) {
			t.Fatalf("sensitive node %q survived PurgeDeniedPaths: %+v", id, n)
		}
	}
	for _, e := range gCopy.Edges {
		if pathListHasSensitive(sb2, e.SourcePaths) {
			t.Fatalf("sensitive edge %q survived PurgeDeniedPaths: %+v", e.ID, e)
		}
	}

	// SyncGraph with tightened sandbox automatically purges denied paths on DenyPolicyDigest change!
	g2, err := SyncGraph(context.Background(), sb2, g1, SyncOptions{WorkspaceHash: "ws_deny", VerifyContent: true})
	if err != nil {
		t.Fatalf("g2 sync after deny update: %v", err)
	}
	if g2.PurgedDeniedCount == 0 {
		t.Fatalf("expected PurgedDeniedCount > 0 when deny policy tightened")
	}
	if g2.DenyPolicyDigest != sb2.DenyPolicyDigest() {
		t.Fatalf("expected updated DenyPolicyDigest")
	}
	if _, ok := g2.Files["vault/private_keys.go"]; ok {
		t.Fatalf("denied file survived SyncGraph")
	}
	if _, ok := g2.Files["pkg/mix/private_x.go"]; ok {
		t.Fatalf("denied sibling file pkg/mix/private_x.go survived SyncGraph")
	}
	if _, ok := g2.Nodes["module:vault"]; ok {
		t.Fatalf("denied module node survived SyncGraph")
	}
	mixMod, ok := g2.Nodes["module:pkg/mix"]
	if !ok {
		t.Fatalf("surviving sibling module:pkg/mix should be cleanly rebuilt after deny purge")
	}
	if len(mixMod.SourcePaths) != 1 || mixMod.SourcePaths[0] != "pkg/mix/public.go" {
		t.Fatalf("module:pkg/mix SourcePaths = %v, want [pkg/mix/public.go]", mixMod.SourcePaths)
	}
	if !g2.Complete {
		t.Fatalf("expected clean post-purge resync to be Complete=true")
	}
}

func TestExhaustiveDriftDetectionAndHeuristicDowngrade(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/drift\n\ngo 1.24\n",
		"pkg/core/core.go": `package core
func Value() int { return 1 }
`,
		"pkg/core/core_test.go": `package core
import "testing"
func TestValue(t *testing.T) {}
`,
		"pkg/unrelated/u.go": `package unrelated
func Other() int { return 2 }
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{WorkspaceHash: "ws_drift", VerifyContent: true})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph: %v", err)
	}

	// 1. Fresh pure-Go workspace -> exhaustive blast_radius is CONFIRMED!
	resFresh, err := RunQuery(sb, g, types.QueryBlastRadius, "pkg/core", []string{"pkg/core/core.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery fresh: %v", err)
	}
	if !resFresh.ClosureVerified || resFresh.InventoryDrifted || resFresh.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected fresh pure-Go blast_radius CONFIRMED, got Closure=%v Drift=%v Tier=%s Warnings=%v",
			resFresh.ClosureVerified, resFresh.InventoryDrifted, resFresh.EpistemicTier, resFresh.Warnings)
	}

	// 2. Adversarial F-004 full-scope drift: modify UNRELATED file pkg/unrelated/u.go to import pkg/core!
	// pkg/core/core.go itself is NOT modified, so positive closure is still valid,
	// yet exhaustive inventory MUST detect InventoryDrifted=true and downgrade CONFIRMED -> INFERRED!
	writeTestFiles(t, ws, map[string]string{
		"pkg/unrelated/u.go": `package unrelated
import "example.com/drift/pkg/core"
func Other() int { return core.Value() }
`,
	})
	resDrifted, err := RunQuery(sb, g, types.QueryBlastRadius, "pkg/core", []string{"pkg/core/core.go"}, 3, nil)
	if err != nil {
		t.Fatalf("RunQuery drifted: %v", err)
	}
	if !resDrifted.ClosureVerified {
		t.Errorf("expected positive closure for untouched pkg/core to stay verified")
	}
	if !resDrifted.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=true when unrelated indexed file changed on disk")
	}
	if resDrifted.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected exhaustive blast_radius downgraded to INFERRED on drift, got %s", resDrifted.EpistemicTier)
	}

	// 3. Add a non-Go JS/TS file and re-sync -> full sync succeeds, but exhaustive coverage
	// MUST downgrade to INFERRED with heuristic warning!
	writeTestFiles(t, ws, map[string]string{
		"web/client.ts": `export function ping() { return true; }`,
	})
	gMixed, err := SyncGraph(context.Background(), sb, g, SyncOptions{WorkspaceHash: "ws_drift", VerifyContent: true})
	if err != nil || !gMixed.Complete {
		t.Fatalf("gMixed sync failed: %v", err)
	}
	exhaustive, closureValid, drifted, _, warnings := RevalidateExhaustiveScope(sb, gMixed, []string{"pkg/core/core.go"}, 0)
	if !closureValid || drifted {
		t.Fatalf("expected clean synced mixed repo closureValid=true drifted=false, got closure=%v drifted=%v", closureValid, drifted)
	}
	if exhaustive {
		t.Fatalf("expected exhaustiveConfirmed=false when non-Go regex heuristic files exist in workspace")
	}
	foundHeuristicWarn := false
	for _, w := range warnings {
		if w == "extractor coverage is heuristic for non-Go files" {
			foundHeuristicWarn = true
		}
	}
	if !foundHeuristicWarn {
		t.Fatalf("expected heuristic non-Go coverage warning, got %v", warnings)
	}
}

func TestParseCitationPathAndCrossSessionProvenanceF007(t *testing.T) {
	// ParseCitationPath edge cases including Windows drive paths.
	citeCases := []struct {
		in   string
		want string
	}{
		{"pkg/a.go:42", "pkg/a.go"},
		{"  pkg/a.go:10-25  ", "pkg/a.go"},
		{"`pkg/a.go#L10-L20`", "pkg/a.go"},
		{`C:\repo\pkg\a.go:10-20`, `C:\repo\pkg\a.go`},
		{`C:/repo/pkg/a.go:42`, `C:/repo/pkg/a.go`},
		{`C:\repo\pkg\a.go`, `C:\repo\pkg\a.go`},
		{"pkg/a.go", "pkg/a.go"},
		{"inline:section1", ""},
		{"inline", ""},
		{"   ", ""},
	}
	for _, tc := range citeCases {
		if got := ParseCitationPath(tc.in); got != tc.want {
			t.Errorf("ParseCitationPath(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"pkg/auth/auth.go": "package auth\nfunc Login() {}\n",
		".env":             "SECRET_KEY=supersecretvalue123\n",
		"custom_priv/k.go": "package custom_priv\n",
	})
	sb := newTestSandbox(t, ws, []string{"custom_priv/**"})
	now := time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC)

	validDec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_valid_1",
		AuditID:   "aud_01",
		Outcome:   types.DecisionAccept,
		Rationale: "PRIVATE RATIONALE THAT MUST NEVER APPEAR IN CROSS SESSION REF",
		CreatedAt: now,
	})
	tamperedDec := validDec
	tamperedDec.ID = "dec_tampered"
	tamperedDec.Rationale = "tampered without recomputing digest"

	absSafePath := filepath.Join(ws, "pkg", "auth", "auth.go") + ":1-5"
	absDeniedPath := filepath.Join(ws, ".env") + ":1"

	raw := []RawCrossSessionRecord{
		// 1. Valid decision with canonical digest and absolute citation path inside workspace.
		{
			Kind:       "decision",
			Decision:   &validDec,
			RawPaths:   []string{absSafePath},
			RecordedAt: now,
		},
		// 2. Tampered DecisionRecord digest -> MUST be omitted.
		{
			Kind:     "decision",
			Decision: &tamperedDec,
			RawPaths: []string{"pkg/auth/auth.go:1"},
		},
		// 3. Decision missing digest -> MUST be omitted.
		{
			Kind:          "decision",
			SourceAuditID: "aud_01",
			CanonicalID:   "dec_missing_digest",
			RawPaths:      []string{"pkg/auth/auth.go"},
		},
		// 4. Finding with valid path -> MUST emit v1 projection_reference_digest.
		{
			Kind:               "finding",
			SourceAuditID:      "aud_02",
			CanonicalID:        "fnd:r1:gpt:F-1#1",
			StatusOrOutcome:    "OPEN",
			Severity:           "HIGH",
			RevisionOrSnapshot: "snap_abc",
			RawPaths:           []string{"pkg/auth/auth.go:10-12"},
			RecordedAt:         now,
		},
		// 5. Task with valid path -> MUST emit v1 projection_reference_digest.
		{
			Kind:               "task",
			SourceAuditID:      "aud_02",
			CanonicalID:        "tsk_01",
			StatusOrOutcome:    string(types.TaskOpen),
			RevisionOrSnapshot: "rev3",
			RawPaths:           []string{"pkg/auth/auth.go"},
			RecordedAt:         now,
		},
		// 6. Mixed safe + sensitive path (.env) -> ENTIRE record omitted!
		{
			Kind:          "finding",
			SourceAuditID: "aud_03",
			CanonicalID:   "fnd:sensitive_mixed",
			RawPaths:      []string{"pkg/auth/auth.go:1", "pkg/auth/../../.env:1"},
		},
		// 7. Absolute path to denied .env -> omitted!
		{
			Kind:          "finding",
			SourceAuditID: "aud_03",
			CanonicalID:   "fnd:abs_denied",
			RawPaths:      []string{absDeniedPath},
		},
		// 8. Custom deny glob -> omitted!
		{
			Kind:          "task",
			SourceAuditID: "aud_03",
			CanonicalID:   "tsk_custom_deny",
			RawPaths:      []string{"custom_priv/k.go"},
		},
		// 9. Escaping workspace path -> omitted!
		{
			Kind:          "finding",
			SourceAuditID: "aud_04",
			CanonicalID:   "fnd:escape",
			RawPaths:      []string{"../outside.go:1"},
		},
		// 10. Zero resolvable / inline-only path -> omitted!
		{
			Kind:          "finding",
			SourceAuditID: "aud_04",
			CanonicalID:   "fnd:inline_only",
			RawPaths:      []string{"inline:summary"},
		},
		// 11. Empty RawPaths -> omitted!
		{
			Kind:          "task",
			SourceAuditID: "aud_04",
			CanonicalID:   "tsk_empty",
			RawPaths:      nil,
		},
	}

	refs := BuildCrossSessionRefs(sb, raw)
	if len(refs) != 3 {
		t.Fatalf("expected exactly 3 safe cross-session refs, got %d: %+v", len(refs), refs)
	}

	byID := map[string]types.CrossSessionRef{}
	for _, r := range refs {
		byID[r.CanonicalID] = r
	}

	decRef, ok := byID["dec_valid_1"]
	if !ok {
		t.Fatalf("missing valid decision ref")
	}
	if decRef.DigestKind != DigestKindStoredRecord || decRef.RecordDigest != validDec.RecordDigest {
		t.Fatalf("unexpected decision digest fields: %+v", decRef)
	}
	if len(decRef.SafePaths) != 1 || decRef.SafePaths[0] != "pkg/auth/auth.go" {
		t.Fatalf("expected canonical SafePaths [pkg/auth/auth.go], got %v", decRef.SafePaths)
	}

	fndRef, ok := byID["fnd:r1:gpt:F-1#1"]
	if !ok {
		t.Fatalf("missing valid finding ref")
	}
	wantFndDigest := ComputeProjectionReferenceDigest("finding", "aud_02", "fnd:r1:gpt:F-1#1", "snap_abc", []string{"pkg/auth/auth.go"})
	if fndRef.DigestKind != DigestKindProjectionReference || fndRef.ProjectionBasis != "snap_abc" || fndRef.RecordDigest != wantFndDigest {
		t.Fatalf("unexpected finding digest/basis: got (%s,%s,%s) want (%s,%s,%s)", fndRef.DigestKind, fndRef.ProjectionBasis, fndRef.RecordDigest, DigestKindProjectionReference, "snap_abc", wantFndDigest)
	}

	tskRef, ok := byID["tsk_01"]
	if !ok {
		t.Fatalf("missing valid task ref")
	}
	if tskRef.DigestKind != DigestKindProjectionReference || tskRef.ProjectionBasis != "rev3" || len(tskRef.RecordDigest) != 64 {
		t.Fatalf("unexpected task digest/basis: %+v", tskRef)
	}

	// Ensure NO free text rationale leaked anywhere in marshaled refs!
	rawRefsJSON, _ := json.Marshal(refs)
	if strings.Contains(string(rawRefsJSON), "PRIVATE RATIONALE") {
		t.Fatalf("unverified free text rationale leaked into CrossSessionRef JSON")
	}
}

func TestRunQueryAll7QueriesAndLiveSensitiveFiltering(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/shop\n\ngo 1.24\n",
		"pkg/crypto/hash.go": `package crypto
func Hash(s string) string { return s }
`,
		"pkg/auth/login.go": `package auth
import (
	"net/http"
	"example.com/shop/pkg/crypto"
)
func Login(pw string) string {
	http.HandleFunc("/v1/login", nil)
	return crypto.Hash(pw)
}
`,
		"pkg/auth/login_test.go": `package auth
import "testing"
func TestLogin(t *testing.T) {}
`,
		"pkg/orders/orders.go": `package orders
import "example.com/shop/pkg/auth"
func CreateOrder() string { return auth.Login("x") }
`,
		"pkg/orders/orders_test.go": `package orders
import "testing"
func TestCreateOrder(t *testing.T) {}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_queries",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph: %v", err)
	}

	now := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	dec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_auth_1",
		AuditID:   "aud_10",
		Outcome:   types.DecisionAccept,
		Rationale: "Use salted hash",
		CreatedAt: now,
	})
	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:       "decision",
			Decision:   &dec,
			RawPaths:   []string{"pkg/auth/login.go:6"},
			RecordedAt: now,
		},
		{
			Kind:               "finding",
			SourceAuditID:      "aud_10",
			CanonicalID:        "fnd:r1:claude:F-9#1",
			StatusOrOutcome:    "OPEN",
			Severity:           "HIGH",
			RevisionOrSnapshot: "snap1",
			RawPaths:           []string{"pkg/auth/login.go:6-9"},
			RecordedAt:         now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_10",
			CanonicalID:        "tsk_open_1",
			StatusOrOutcome:    string(types.TaskInProgress),
			RevisionOrSnapshot: "rev1",
			RawPaths:           []string{"pkg/auth/login.go"},
			RecordedAt:         now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_10",
			CanonicalID:        "tsk_done_2",
			StatusOrOutcome:    string(types.TaskVerified),
			RevisionOrSnapshot: "rev2",
			RawPaths:           []string{"pkg/auth/login.go"},
			RecordedAt:         now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_10",
			CanonicalID:        "tsk_deferred_3",
			StatusOrOutcome:    string(types.TaskDeferred),
			RevisionOrSnapshot: "rev1",
			RawPaths:           []string{"pkg/auth/login.go"},
			RecordedAt:         now,
		},
	})

	// Also inject a synthetic tainted cross-ref directly to verify live filtering inside RunQuery.
	crossRefsWithTaint := append(crossRefs, types.CrossSessionRef{
		Kind:            "finding",
		SourceAuditID:   "aud_evil",
		CanonicalID:     "fnd:tainted",
		StatusOrOutcome: "OPEN",
		SafePaths:       []string{".env"},
	})

	hasNode := func(res types.GraphQueryResult, id string) bool {
		for _, n := range res.Nodes {
			if n.ID == id {
				return true
			}
		}
		return false
	}

	// 1. modules_for_feature
	q1, err := RunQuery(sb, g, types.QueryModulesForFeature, "/v1/login", nil, 3, nil)
	if err != nil {
		t.Fatalf("modules_for_feature: %v", err)
	}
	if !hasNode(q1, "module:pkg/auth") || !hasNode(q1, "module:pkg/crypto") {
		t.Fatalf("modules_for_feature missing auth/crypto modules: %+v", q1.Nodes)
	}
	if q1.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("modules_for_feature expected CONFIRMED, got %s (warnings=%v)", q1.EpistemicTier, q1.Warnings)
	}

	// 2. features_depending_on_module
	q2, err := RunQuery(sb, g, types.QueryFeaturesDependingOnModule, "pkg/crypto", nil, 3, nil)
	if err != nil {
		t.Fatalf("features_depending_on_module: %v", err)
	}
	if !hasNode(q2, "module:pkg/auth") || !hasNode(q2, "module:pkg/orders") {
		t.Fatalf("features_depending_on_module missing dependent modules: %+v", q2.Nodes)
	}
	foundLoginAPI := false
	for _, n := range q2.Nodes {
		if n.Kind == types.NodeAPI && n.Name == "/v1/login" {
			foundLoginAPI = true
		}
	}
	if !foundLoginAPI {
		t.Fatalf("features_depending_on_module missing exposed /v1/login API node: %+v", q2.Nodes)
	}
	if q2.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("features_depending_on_module expected CONFIRMED, got %s", q2.EpistemicTier)
	}

	// 3. blast_radius (traverses name-resolved EdgeCalls Login->Hash and CreateOrder->Login,
	//    so under INV-13 / F-003 ClosureVerified is true while EpistemicTier stays capped at INFERRED).
	q3, err := RunQuery(sb, g, types.QueryBlastRadius, "", []string{"pkg/crypto/hash.go"}, 4, nil)
	if err != nil {
		t.Fatalf("blast_radius: %v", err)
	}
	if !hasNode(q3, "module:pkg/auth") || !hasNode(q3, "module:pkg/orders") || !hasNode(q3, "test:pkg/auth/login_test.go:TestLogin") {
		t.Fatalf("blast_radius missing expected impacted nodes: %+v", q3.Nodes)
	}
	if !q3.ClosureVerified || q3.InventoryDrifted || q3.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("blast_radius traversing heuristic EdgeCalls expected ClosureVerified=true, InventoryDrifted=false, EpistemicTier=INFERRED, got closure=%v drift=%v tier=%s",
			q3.ClosureVerified, q3.InventoryDrifted, q3.EpistemicTier)
	}

	// 4. tests_covering_scope
	q4, err := RunQuery(sb, g, types.QueryTestsCoveringScope, "pkg/crypto", nil, 3, nil)
	if err != nil {
		t.Fatalf("tests_covering_scope: %v", err)
	}
	if !hasNode(q4, "test:pkg/auth/login_test.go:TestLogin") || !hasNode(q4, "test:pkg/orders/orders_test.go:TestCreateOrder") {
		t.Fatalf("tests_covering_scope missing covering tests: %+v", q4.Nodes)
	}
	if q4.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("tests_covering_scope expected CONFIRMED, got %s", q4.EpistemicTier)
	}

	// 5. decisions_for_scope
	q5, err := RunQuery(sb, g, types.QueryDecisionsForScope, "pkg/auth", nil, 2, crossRefsWithTaint)
	if err != nil {
		t.Fatalf("decisions_for_scope: %v", err)
	}
	if len(q5.CrossSessionRefs) != 1 || q5.CrossSessionRefs[0].CanonicalID != "dec_auth_1" {
		t.Fatalf("decisions_for_scope unexpected refs: %+v", q5.CrossSessionRefs)
	}
	if !q5.ClosureVerified || q5.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("decisions_for_scope expected CONFIRMED, got %+v", q5)
	}

	// 6. prior_findings_for_scope (verifying tainted .env ref is filtered live!)
	q6, err := RunQuery(sb, g, types.QueryPriorFindingsForScope, "", nil, 2, crossRefsWithTaint)
	if err != nil {
		t.Fatalf("prior_findings_for_scope: %v", err)
	}
	if len(q6.CrossSessionRefs) != 1 || q6.CrossSessionRefs[0].CanonicalID != "fnd:r1:claude:F-9#1" {
		t.Fatalf("prior_findings_for_scope unexpected refs (tainted must be filtered): %+v", q6.CrossSessionRefs)
	}

	// 7. open_tasks_for_scope (only OPEN/IN_PROGRESS/REGRESSED, NOT VERIFIED or DEFERRED!)
	q7, err := RunQuery(sb, g, types.QueryOpenTasksForScope, "pkg/auth", nil, 2, crossRefsWithTaint)
	if err != nil {
		t.Fatalf("open_tasks_for_scope: %v", err)
	}
	if len(q7.CrossSessionRefs) != 1 || q7.CrossSessionRefs[0].CanonicalID != "tsk_open_1" {
		t.Fatalf("open_tasks_for_scope unexpected refs: %+v", q7.CrossSessionRefs)
	}

	// Mutating pkg/auth/login.go downgrades decisions_for_scope via target="pkg/auth" to INFERRED.
	writeTestFiles(t, ws, map[string]string{
		"pkg/auth/login.go": "package auth\nfunc Login(pw string) string { return pw }\n",
	})
	q5Stale, err := RunQuery(sb, g, types.QueryDecisionsForScope, "pkg/auth", nil, 2, crossRefsWithTaint)
	if err != nil {
		t.Fatalf("decisions_for_scope stale: %v", err)
	}
	if q5Stale.ClosureVerified || !q5Stale.InventoryDrifted || q5Stale.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected stale decisions_for_scope downgraded to INFERRED, got %+v", q5Stale)
	}

	// Invalid query kind returns error.
	if _, err := RunQuery(sb, g, "bogus_query", "", nil, 1, nil); err == nil {
		t.Fatalf("expected error on invalid GraphQueryKind")
	}
}

func TestSyncGraphFinalOnlyTruncationAndWalkFailurePreservePriorGraphF001(t *testing.T) {
	// 1. Final-only truncation: initial walk fits within MaxFiles=2 (with prior c.go absent from disk),
	//    a new file d.go is added mid-scan so final walk truncates -> c.go must be preserved without
	//    deletions, tombstones, or bogus renames, and AuthoritativeEnumeration==false, Complete==false.
	ws := t.TempDir()
	coreSrc := "package p\nfunc Core() string { return \"same-content-for-rename-check\" }\n"
	writeTestFiles(t, ws, map[string]string{
		"a.go": coreSrc,
		"b.go": "package p\nfunc B() string { return Core() }\n",
		"c.go": "package p\nfunc C() string { return \"keep-me\" }\n",
	})
	sb := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_final_trunc",
		VerifyContent: true,
		MaxFiles:      10,
	})
	if err != nil || !g1.Complete || !g1.AuthoritativeEnumeration {
		t.Fatalf("initial sync failed: err=%v sum=%+v", err, SummarizeGraph(g1))
	}

	// Remove c.go and rename a.go -> z.go (leaving 2 files b.go, z.go which fit within MaxFiles=2).
	if err := os.Remove(filepath.Join(ws, "c.go")); err != nil {
		t.Fatalf("remove c.go: %v", err)
	}
	if err := os.Remove(filepath.Join(ws, "a.go")); err != nil {
		t.Fatalf("remove a.go: %v", err)
	}
	writeTestFiles(t, ws, map[string]string{
		"z.go": coreSrc,
	})

	g2, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_final_trunc",
		VerifyContent: true,
		MaxFiles:      2,
		BeforeFinalManifestCheck: func() {
			writeTestFiles(t, ws, map[string]string{
				"d.go": "package p\nfunc D() {}\n",
			})
		},
	})
	if err != nil {
		t.Fatalf("final-only truncated SyncGraph failed: %v", err)
	}
	if g2.AuthoritativeEnumeration || g2.Complete {
		t.Fatalf("expected AuthoritativeEnumeration=false and Complete=false on final-only truncation, got %+v", SummarizeGraph(g2))
	}
	for _, keep := range []string{"a.go", "b.go", "c.go", "z.go"} {
		if _, ok := g2.Files[keep]; !ok {
			t.Fatalf("final-only truncation dropped prior/current file %q", keep)
		}
		if _, ok := g2.Nodes["file:"+keep]; !ok {
			t.Fatalf("final-only truncation dropped file node %q", keep)
		}
	}
	if zNode := g2.Nodes["file:z.go"]; zNode.Metadata["renamed_from"] != "" {
		t.Fatalf("final-only truncation must NOT synthesize renamed_from, got %+v", zNode.Metadata)
	}
	for _, e := range g2.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			t.Fatalf("final-only truncation must NOT emit tombstoned edges, got %+v", e)
		}
	}

	// 2. Walk/enumeration failure preserves caller's prior graph cleanly (returns error without mutating).
	wsFailDir := filepath.Join(t.TempDir(), "ws_walk_err")
	writeTestFiles(t, wsFailDir, map[string]string{
		"go.mod": "module example.com/walkerr\n\ngo 1.24\n",
		"x.go":   "package walkerr\nfunc X() {}\n",
	})
	sbFail := newTestSandbox(t, wsFailDir, nil)
	gPrior, err := SyncGraph(context.Background(), sbFail, nil, SyncOptions{
		WorkspaceHash: "ws_walk_err",
		VerifyContent: true,
	})
	if err != nil || !gPrior.Complete {
		t.Fatalf("baseline sync failed: err=%v", err)
	}
	snapshot := types.CloneProjectKnowledgeGraph(*gPrior)

	// Case A: initial walk fails because root directory vanished.
	if err := os.RemoveAll(wsFailDir); err != nil {
		t.Fatalf("remove wsFailDir: %v", err)
	}
	if gotGraph, err := SyncGraph(context.Background(), sbFail, gPrior, SyncOptions{
		WorkspaceHash: "ws_walk_err",
		VerifyContent: true,
	}); err == nil || gotGraph != nil {
		t.Fatalf("expected error and nil graph on initial walk failure, got graph=%v err=%v", gotGraph, err)
	}
	if !reflect.DeepEqual(*gPrior, snapshot) {
		t.Fatalf("walk failure mutated caller's prior graph")
	}

	// Case B: final walk fails mid-scan.
	wsMidFailDir := filepath.Join(t.TempDir(), "ws_mid_walk_err")
	writeTestFiles(t, wsMidFailDir, map[string]string{
		"go.mod": "module example.com/miderr\n\ngo 1.24\n",
		"x.go":   "package miderr\nfunc X() {}\n",
	})
	sbMidFail := newTestSandbox(t, wsMidFailDir, nil)
	gPrior2, err := SyncGraph(context.Background(), sbMidFail, nil, SyncOptions{
		WorkspaceHash: "ws_mid_walk_err",
		VerifyContent: true,
	})
	if err != nil || !gPrior2.Complete {
		t.Fatalf("baseline mid-fail sync failed: %v", err)
	}
	snapshot2 := types.CloneProjectKnowledgeGraph(*gPrior2)
	if gotGraph, err := SyncGraph(context.Background(), sbMidFail, gPrior2, SyncOptions{
		WorkspaceHash: "ws_mid_walk_err",
		VerifyContent: true,
		BeforeFinalManifestCheck: func() {
			_ = os.RemoveAll(wsMidFailDir)
		},
	}); err == nil || gotGraph != nil {
		t.Fatalf("expected error and nil graph on final walk failure, got graph=%v err=%v", gotGraph, err)
	}
	if !reflect.DeepEqual(*gPrior2, snapshot2) {
		t.Fatalf("final walk failure mutated caller's prior graph")
	}
}

func TestSyncGraphGoModuleContextReclassificationF002(t *testing.T) {
	ws := t.TempDir()
	userSrc := `package user

import "example.com/origmod/pkg/sub"

func Use() int { return sub.Val() }
`
	writeTestFiles(t, ws, map[string]string{
		"go.mod":         "module example.com/origmod\n\ngo 1.24\n",
		"pkg/sub/sub.go": "package sub\nfunc Val() int { return 7 }\n",
		"pkg/user/u.go":  userSrc,
	})
	sb := newTestSandbox(t, ws, nil)

	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_gomod",
		VerifyContent: true,
	})
	if err != nil || !g1.Complete {
		t.Fatalf("initial SyncGraph failed: err=%v", err)
	}
	if got := g1.Nodes["file:pkg/user/u.go"].Metadata["go_module_context"]; got != "mod:example.com/origmod" {
		t.Fatalf("expected go_module_context=mod:example.com/origmod, got %q", got)
	}
	hasInternalEdge := func(g *types.ProjectKnowledgeGraph) bool {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if e.Kind == types.EdgeImports && e.FromID == "module:pkg/user" && e.ToID == "module:pkg/sub" && e.Metadata["internal"] == "true" {
				return true
			}
		}
		return false
	}
	hasExternalDepEdge := func(g *types.ProjectKnowledgeGraph) bool {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if e.Kind == types.EdgeImports && e.FromID == "module:pkg/user" && e.ToID == "dep:go:example.com/origmod/pkg/sub" && e.Metadata["internal"] == "false" {
				return true
			}
		}
		return false
	}
	if !hasInternalEdge(g1) {
		t.Fatalf("expected internal import edge module:pkg/user -> module:pkg/sub in g1")
	}

	// 1. Change go.mod module declaration while leaving pkg/user/u.go untouched.
	//    Run hint sync (VerifyContent: false) -> then verified sync (VerifyContent: true).
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/newmodule\n\ngo 1.24\n",
	})
	gHint, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_gomod",
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("hint sync after go.mod change: %v", err)
	}
	if hasInternalEdge(gHint) || !hasExternalDepEdge(gHint) {
		t.Fatalf("hint sync failed to reclassify stale internal import edge as external: edges=%+v", gHint.Edges)
	}
	if got := gHint.Nodes["file:pkg/user/u.go"].Metadata["go_module_context"]; got != "mod:example.com/newmodule" {
		t.Fatalf("expected updated go_module_context in hint sync, got %q", got)
	}

	// Simulate an un-reclassified cached Go file from an earlier hint pass with stale go_module_context
	// to prove verified sync NEVER trusts obsolete go_module_context even when go.mod already matches.
	poisonedHint := types.CloneProjectKnowledgeGraph(*gHint)
	if fn, ok := poisonedHint.Nodes["file:pkg/user/u.go"]; ok {
		fn.Metadata["go_module_context"] = "mod:example.com/origmod"
		poisonedHint.Nodes["file:pkg/user/u.go"] = fn
	}
	gVerified, err := SyncGraph(context.Background(), sb, &poisonedHint, SyncOptions{
		WorkspaceHash: "ws_gomod",
		VerifyContent: true,
	})
	if err != nil || !gVerified.Complete {
		t.Fatalf("verified sync after go.mod change failed: err=%v complete=%v", err, gVerified.Complete)
	}
	if hasInternalEdge(gVerified) || !hasExternalDepEdge(gVerified) {
		t.Fatalf("verified sync failed to reclassify obsolete internal import edge as external: edges=%+v", gVerified.Edges)
	}
	if got := gVerified.Nodes["file:pkg/user/u.go"].Metadata["go_module_context"]; got != "mod:example.com/newmodule" {
		t.Fatalf("expected go_module_context=mod:example.com/newmodule, got %q", got)
	}

	// 2. Remove go.mod while leaving pkg/user/u.go untouched -> internal edge must update to external.
	//    First set go.mod back to origmod and sync so u.go starts with an internal edge.
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/origmod\n\ngo 1.24\n",
	})
	gWithMod, err := SyncGraph(context.Background(), sb, gVerified, SyncOptions{
		WorkspaceHash: "ws_gomod",
		VerifyContent: true,
	})
	if err != nil || !gWithMod.Complete || !hasInternalEdge(gWithMod) {
		t.Fatalf("expected internal edge after restoring origmod: err=%v complete=%v", err, gWithMod.Complete)
	}
	if err := os.Remove(filepath.Join(ws, "go.mod")); err != nil {
		t.Fatalf("remove go.mod: %v", err)
	}
	gNoMod, err := SyncGraph(context.Background(), sb, gWithMod, SyncOptions{
		WorkspaceHash: "ws_gomod",
		VerifyContent: true,
	})
	if err != nil || !gNoMod.Complete {
		t.Fatalf("sync after removing go.mod failed: err=%v complete=%v", err, gNoMod.Complete)
	}
	if got := gNoMod.Nodes["file:pkg/user/u.go"].Metadata["go_module_context"]; got != "none" {
		t.Fatalf("expected go_module_context=none after removing go.mod, got %q", got)
	}
	if hasInternalEdge(gNoMod) || !hasExternalDepEdge(gNoMod) {
		t.Fatalf("removing go.mod failed to reclassify internal edge as external: edges=%+v", gNoMod.Edges)
	}
}

func TestExtractionRedactsIdentifiersInGoImportsAndPackageJSONF003AndCobraPanicF004(t *testing.T) {
	ws := t.TempDir()
	secGH := "ghp_1234567890abcdef1234567890"
	secSK := "sk-proj1234567890abcdef1234567890"
	secAWS := "AKIA0123456789ABCDEF"

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/redactid\n\ngo 1.24\n",
		"pkg/cmd/cmd.go": `package cmd

import (
	"gopkg.in/yaml.v3"
	"github.com/org/` + secGH + `"
	"github.com/org/` + secSK + `"
	"github.com/org/` + secAWS + `"
)

type Command struct {
	Use string
}

var (
	_ = yaml.Node{}
	blankCmd = &Command{Use: "   "}
	tabCmd   = &Command{Use: "\t\n"}
	realCmd  = &Command{Use: "sync [flags]"}
)
`,
		"package.json": `{
  "name": "web-` + secSK + `",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.0",
    "` + secGH + `": "^1.0.0",
    "aws-\u0041KIA0123456789ABCDEF": "^2.0.0"
  }
}`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f003_f004",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v complete=%v", err, g.Complete)
	}

	raw, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	serialized := string(raw)
	for _, secret := range []string{secGH, secSK, secAWS} {
		if strings.Contains(serialized, secret) {
			t.Fatalf("unredacted credential %q leaked into serialized graph JSON: %s", secret, serialized)
		}
	}
	if !strings.Contains(serialized, sandbox.RedactionMarker) {
		t.Fatalf("expected redaction marker in serialized graph JSON")
	}
	if _, ok := g.Nodes["dep:go:gopkg.in/yaml.v3"]; !ok {
		t.Fatalf("ordinary Go dependency dep:go:gopkg.in/yaml.v3 missing")
	}
	if _, ok := g.Nodes["dep:npm:express"]; !ok {
		t.Fatalf("ordinary npm dependency dep:npm:express missing")
	}
	if _, ok := g.Nodes["api:pkg/cmd/cmd.go:cli_subcommand:sync@L18"]; !ok {
		t.Fatalf("expected real cobra Command 'sync' extracted cleanly")
	}
	for id, n := range g.Nodes {
		if n.Kind == types.NodeAPI && strings.TrimSpace(n.Name) == "" {
			t.Fatalf("whitespace-only Command should not produce API node: %s %+v", id, n)
		}
	}
}

func TestCrossSessionProvenanceStrictValidationF005(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod":            "module example.com/f005\n\ngo 1.24\n",
		"pkg/auth/auth.go":  "package auth\nfunc Auth() {}\n",
		"pkg/auth/other.go": "package auth\nfunc Other() {}\n",
	})
	sb := newTestSandbox(t, ws, nil)
	now := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	dec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_1",
		AuditID:   "aud_1",
		Outcome:   types.DecisionAccept,
		Rationale: "Keep strict auth",
		CreatedAt: now,
	})
	validDigest := dec.RecordDigest

	rejectedCases := []RawCrossSessionRecord{
		// 1. Digest-only decision (Decision == nil, valid 64-hex digest) -> MUST be rejected.
		{
			Kind:            "decision",
			SourceAuditID:   "aud_1",
			CanonicalID:     "dec_digest_only",
			StatusOrOutcome: string(types.DecisionAccept),
			RecordDigest:    validDigest,
			RawPaths:        []string{"pkg/auth/auth.go:1"},
			RecordedAt:      now,
		},
		// 2. Conflicting explicit CanonicalID vs raw.Decision -> MUST be rejected.
		{
			Kind:            "decision",
			SourceAuditID:   "aud_1",
			CanonicalID:     "dec_wrong_id",
			StatusOrOutcome: string(types.DecisionAccept),
			Decision:        &dec,
			RawPaths:        []string{"pkg/auth/auth.go:1"},
		},
		// 3. Conflicting explicit StatusOrOutcome vs raw.Decision -> MUST be rejected.
		{
			Kind:            "decision",
			SourceAuditID:   "aud_1",
			CanonicalID:     "dec_1",
			StatusOrOutcome: string(types.DecisionReject),
			Decision:        &dec,
			RawPaths:        []string{"pkg/auth/auth.go:1"},
		},
		// 4. Conflicting explicit SourceAuditID vs raw.Decision -> MUST be rejected.
		{
			Kind:            "decision",
			SourceAuditID:   "aud_other",
			CanonicalID:     "dec_1",
			StatusOrOutcome: string(types.DecisionAccept),
			Decision:        &dec,
			RawPaths:        []string{"pkg/auth/auth.go:1"},
		},
		// 5. Plain-prose nonexistent location -> MUST be rejected.
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:prose",
			StatusOrOutcome: "OPEN",
			RawPaths:        []string{"authentication logic in header parser"},
		},
		// 6. Directory path (not a regular file) -> MUST be rejected.
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:dir",
			StatusOrOutcome: "OPEN",
			RawPaths:        []string{"pkg/auth"},
		},
		// 7. Missing/deleted path on disk -> MUST be rejected strictly (no boolean historical-path bypass).
		{
			Kind:               "finding",
			SourceAuditID:      "aud_hist",
			CanonicalID:        "fnd:hist_deleted",
			StatusOrOutcome:    "OPEN",
			RevisionOrSnapshot: "r1:snap_hist",
			RawPaths:           []string{"pkg/auth/deleted_old.go:5"},
		},
	}
	if refs := BuildCrossSessionRefs(sb, rejectedCases); len(refs) != 0 {
		t.Fatalf("expected all invalid cross-session records rejected, got %+v", refs)
	}

	// BuildCrossSessionRefs stores trimmed ProjectionBasis and exact v1 projection digest for finding & task.
	builtRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:               "finding",
			SourceAuditID:      "aud_1",
			CanonicalID:        "fnd:built",
			StatusOrOutcome:    "OPEN",
			RevisionOrSnapshot: "  r1:snap_built  ",
			RawPaths:           []string{"pkg/auth/auth.go:1"},
			RecordedAt:         now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_1",
			CanonicalID:        "tsk:built",
			StatusOrOutcome:    string(types.TaskOpen),
			RevisionOrSnapshot: "  rev:2:snap_task  ",
			RawPaths:           []string{"pkg/auth/auth.go"},
			RecordedAt:         now,
		},
	})
	if len(builtRefs) != 2 {
		t.Fatalf("expected 2 built refs, got %+v", builtRefs)
	}
	if builtRefs[0].ProjectionBasis != "r1:snap_built" || builtRefs[1].ProjectionBasis != "rev:2:snap_task" {
		t.Fatalf("expected trimmed ProjectionBasis preserved on built refs, got %+v", builtRefs)
	}
	if liveBuilt := filterSafeCrossSessionRefsLive(sb, builtRefs); len(liveBuilt) != 2 {
		t.Fatalf("expected built refs to pass filterSafeCrossSessionRefsLive, got %+v", liveBuilt)
	}

	// Query projection digest kind, SHA-256 hex, and exact v1 recomputation checks in filterSafeCrossSessionRefsLive.
	fnd1Digest := ComputeProjectionReferenceDigest("finding", "aud_1", "fnd:1", "snap", []string{"pkg/auth/auth.go"})
	validProjDigest := ComputeProjectionReferenceDigest("finding", "aud_1", "fnd:valid", "snap_valid", []string{"pkg/auth/auth.go"})
	validTaskDigest := ComputeProjectionReferenceDigest("task", "aud_1", "tsk:valid", "rev_valid", []string{"pkg/auth/auth.go"})

	tamperCases := []types.CrossSessionRef{
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:missing_kind",
			ProjectionBasis: "snap_valid",
			RecordDigest:    validProjDigest,
			SafePaths:       []string{"pkg/auth/auth.go"},
		},
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:wrong_kind",
			DigestKind:      DigestKindStoredRecord,
			ProjectionBasis: "snap_valid",
			RecordDigest:    validProjDigest,
			SafePaths:       []string{"pkg/auth/auth.go"},
		},
		{
			Kind:            "task",
			SourceAuditID:   "aud_1",
			CanonicalID:     "tsk:bad_hex",
			DigestKind:      DigestKindProjectionReference,
			ProjectionBasis: "rev_valid",
			RecordDigest:    "not-a-valid-sha256",
			SafePaths:       []string{"pkg/auth/auth.go"},
		},
		{
			Kind:          "decision",
			SourceAuditID: "aud_1",
			CanonicalID:   "dec_wrong_kind",
			DigestKind:    DigestKindProjectionReference,
			RecordDigest:  validDigest,
			SafePaths:     []string{"pkg/auth/auth.go"},
		},
		// Valid-hex v1 digest computed for fnd:1 MUST be rejected when attached to fnd:valid!
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:valid",
			DigestKind:      DigestKindProjectionReference,
			ProjectionBasis: "snap",
			RecordDigest:    fnd1Digest,
			SafePaths:       []string{"pkg/auth/auth.go"},
		},
		// Tampering with ProjectionBasis MUST be rejected!
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:valid",
			DigestKind:      DigestKindProjectionReference,
			ProjectionBasis: "snap_tampered",
			RecordDigest:    validProjDigest,
			SafePaths:       []string{"pkg/auth/auth.go"},
		},
		// Tampering with SafePaths to another live regular file MUST be rejected!
		{
			Kind:            "finding",
			SourceAuditID:   "aud_1",
			CanonicalID:     "fnd:valid",
			DigestKind:      DigestKindProjectionReference,
			ProjectionBasis: "snap_valid",
			RecordDigest:    validProjDigest,
			SafePaths:       []string{"pkg/auth/other.go"},
		},
		// Tampering with task SafePaths MUST also be rejected!
		{
			Kind:            "task",
			SourceAuditID:   "aud_1",
			CanonicalID:     "tsk:valid",
			DigestKind:      DigestKindProjectionReference,
			ProjectionBasis: "rev_valid",
			StatusOrOutcome: string(types.TaskOpen),
			RecordDigest:    validTaskDigest,
			SafePaths:       []string{"pkg/auth/other.go"},
		},
	}

	validFindingRef := types.CrossSessionRef{
		Kind:            "finding",
		SourceAuditID:   "aud_1",
		CanonicalID:     "fnd:valid",
		DigestKind:      DigestKindProjectionReference,
		ProjectionBasis: "snap_valid",
		StatusOrOutcome: "OPEN",
		RecordDigest:    validProjDigest,
		SafePaths:       []string{"pkg/auth/auth.go"},
	}
	validTaskRef := types.CrossSessionRef{
		Kind:            "task",
		SourceAuditID:   "aud_1",
		CanonicalID:     "tsk:valid",
		DigestKind:      DigestKindProjectionReference,
		ProjectionBasis: "rev_valid",
		StatusOrOutcome: string(types.TaskOpen),
		RecordDigest:    validTaskDigest,
		SafePaths:       []string{"pkg/auth/auth.go"},
	}

	allLiveCandidates := append(append([]types.CrossSessionRef{}, tamperCases...), validFindingRef, validTaskRef)
	liveCheck := filterSafeCrossSessionRefsLive(sb, allLiveCandidates)
	if len(liveCheck) != 2 || liveCheck[0].CanonicalID != "fnd:valid" || liveCheck[1].CanonicalID != "tsk:valid" {
		t.Fatalf("expected only genuine fnd:valid and tsk:valid to survive filterSafeCrossSessionRefsLive, got %+v", liveCheck)
	}

	// Verify RunQuery rejects swapped-digest and tampered SafePaths/ProjectionBasis references end-to-end.
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f005_query",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v complete=%v", err, g.Complete)
	}
	qFindings, err := RunQuery(sb, g, types.QueryPriorFindingsForScope, "", nil, 2, allLiveCandidates)
	if err != nil {
		t.Fatalf("RunQuery(prior_findings_for_scope): %v", err)
	}
	if len(qFindings.CrossSessionRefs) != 1 || qFindings.CrossSessionRefs[0].CanonicalID != "fnd:valid" || qFindings.CrossSessionRefs[0].RecordDigest != validProjDigest {
		t.Fatalf("RunQuery(prior_findings_for_scope) failed to reject tampered/swapped finding refs: %+v", qFindings.CrossSessionRefs)
	}
	qTasks, err := RunQuery(sb, g, types.QueryOpenTasksForScope, "", nil, 2, allLiveCandidates)
	if err != nil {
		t.Fatalf("RunQuery(open_tasks_for_scope): %v", err)
	}
	if len(qTasks.CrossSessionRefs) != 1 || qTasks.CrossSessionRefs[0].CanonicalID != "tsk:valid" || qTasks.CrossSessionRefs[0].RecordDigest != validTaskDigest {
		t.Fatalf("RunQuery(open_tasks_for_scope) failed to reject tampered task refs: %+v", qTasks.CrossSessionRefs)
	}
}

func TestPurgeDeniedPathsAndQueryStripRenamedFromF007AndBufferReleasedF008(t *testing.T) {
	// F-008: verify cachedRead does not hold raw []byte buffer across workspace scan.
	crType := reflect.TypeOf(cachedRead{})
	for i := 0; i < crType.NumField(); i++ {
		f := crType.Field(i)
		if f.Type.Kind() == reflect.Slice && f.Type.Elem().Kind() == reflect.Uint8 {
			t.Fatalf("cachedRead must not retain raw []byte field %q", f.Name)
		}
	}

	// F-007: index old.go -> rename to new.go -> tighten deny glob to deny old.go ->
	// verify RunQuery, PurgeDeniedPaths, and subsequent SyncGraph all strip renamed_from!
	ws := t.TempDir()
	src := "package app\nfunc Hello() string { return \"unique-rename-f007\" }\n"
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/renf007\n\ngo 1.24\n",
		"old.go": src,
	})
	sbOpen := newTestSandbox(t, ws, nil)
	g0, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f007",
		VerifyContent: true,
	})
	if err != nil || !g0.Complete {
		t.Fatalf("g0 sync failed: %v", err)
	}

	if err := os.Remove(filepath.Join(ws, "old.go")); err != nil {
		t.Fatalf("remove old.go: %v", err)
	}
	writeTestFiles(t, ws, map[string]string{
		"new.go": src,
	})
	gRenamed, err := SyncGraph(context.Background(), sbOpen, g0, SyncOptions{
		WorkspaceHash: "ws_f007",
		VerifyContent: true,
	})
	if err != nil || !gRenamed.Complete {
		t.Fatalf("gRenamed sync failed: %v", err)
	}
	if got := gRenamed.Nodes["file:new.go"].Metadata["renamed_from"]; got != "old.go" {
		t.Fatalf("expected renamed_from=old.go before tightening deny policy, got %q", got)
	}

	sbTight := newTestSandbox(t, ws, []string{"old.go"})

	// 1. RunQuery on unpurged graph under tightened sandbox must strip renamed_from.
	qRes, err := RunQuery(sbTight, gRenamed, types.QueryModulesForFeature, "new.go", []string{"new.go"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery under tightened deny policy: %v", err)
	}
	qBytes, _ := json.Marshal(qRes)
	if strings.Contains(string(qBytes), "old.go") {
		t.Fatalf("RunQuery leaked denied renamed_from path old.go: %s", string(qBytes))
	}

	// 2. Direct PurgeDeniedPaths on clone strips renamed_from.
	gCopy := types.CloneProjectKnowledgeGraph(*gRenamed)
	purged := PurgeDeniedPaths(&gCopy, sbTight)
	if purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to report purged items for denied renamed_from")
	}
	if _, hasKey := gCopy.Nodes["file:new.go"].Metadata["renamed_from"]; hasKey {
		t.Fatalf("PurgeDeniedPaths left renamed_from on file:new.go")
	}
	copyBytes, _ := json.Marshal(gCopy)
	if strings.Contains(string(copyBytes), "old.go") {
		t.Fatalf("PurgeDeniedPaths left old.go in graph JSON: %s", string(copyBytes))
	}

	// 3. Subsequent SyncGraph under tightened sandbox strips renamed_from and preserves Complete=true.
	gAfterSync, err := SyncGraph(context.Background(), sbTight, gRenamed, SyncOptions{
		WorkspaceHash: "ws_f007",
		VerifyContent: true,
	})
	if err != nil || !gAfterSync.Complete {
		t.Fatalf("SyncGraph under tightened deny policy failed: err=%v complete=%v", err, gAfterSync.Complete)
	}
	if gAfterSync.PurgedDeniedCount == 0 {
		t.Fatalf("expected PurgedDeniedCount > 0 after stripping denied renamed_from")
	}
	syncBytes, _ := json.Marshal(gAfterSync)
	if strings.Contains(string(syncBytes), "old.go") {
		t.Fatalf("SyncGraph leaked denied old.go into graph JSON: %s", string(syncBytes))
	}
}

func TestSyncGraphHintToVerifiedNoDeletionOrRenameUntilVerifiedF001(t *testing.T) {
	ws := t.TempDir()
	moveSrc := "package p\n\nfunc MovedOp() string { return \"unique-hint-to-verified-move-body\" }\n"
	writeTestFiles(t, ws, map[string]string{
		"go.mod":       "module example.com/f001hint\n\ngo 1.24\n",
		"keep.go":      "package p\n\nfunc Keep() {}\n",
		"remove_me.go": "package p\n\nfunc RemoveMe() {}\n",
		"move_old.go":  moveSrc,
	})
	sb := newTestSandbox(t, ws, nil)

	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f001_hint",
		VerifyContent: true,
	})
	if err != nil || !g1.Complete || !g1.AuthoritativeEnumeration || g1.HintOnly {
		t.Fatalf("initial verified SyncGraph failed: err=%v sum=%+v", err, SummarizeGraph(g1))
	}

	// Remove remove_me.go and rename move_old.go -> move_new.go (identical content SHA-256).
	if err := os.Remove(filepath.Join(ws, "remove_me.go")); err != nil {
		t.Fatalf("remove remove_me.go: %v", err)
	}
	if err := os.Remove(filepath.Join(ws, "move_old.go")); err != nil {
		t.Fatalf("remove move_old.go: %v", err)
	}
	writeTestFiles(t, ws, map[string]string{
		"move_new.go": moveSrc,
	})

	// Step 1: Hint-only sync MUST NOT publish deletions, absence tombstones, or renames.
	gHint, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_f001_hint",
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("hint-only SyncGraph failed: %v", err)
	}
	if gHint.AuthoritativeEnumeration || gHint.Complete || !gHint.HintOnly {
		t.Fatalf("expected AuthoritativeEnumeration=false, Complete=false, HintOnly=true; got %+v", SummarizeGraph(gHint))
	}
	for _, preserved := range []string{"keep.go", "remove_me.go", "move_old.go", "move_new.go"} {
		if _, ok := gHint.Files[preserved]; !ok {
			t.Fatalf("hint-only sync dropped expected file %q from Files", preserved)
		}
		if _, ok := gHint.Nodes["file:"+preserved]; !ok {
			t.Fatalf("hint-only sync dropped expected file node %q from Nodes", "file:"+preserved)
		}
	}
	for _, e := range gHint.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			t.Fatalf("hint-only sync MUST NOT emit tombstoned edges, got %+v", e)
		}
	}
	if moveNewNode := gHint.Nodes["file:move_new.go"]; moveNewNode.Metadata["renamed_from"] != "" {
		t.Fatalf("hint-only sync MUST NOT publish renamed_from on move_new.go yet, got %+v", moveNewNode.Metadata)
	}

	// Step 2: Verified sync confirms matching initial & final manifests -> publishes deletion, tombstone, and rename.
	gVerified, err := SyncGraph(context.Background(), sb, gHint, SyncOptions{
		WorkspaceHash: "ws_f001_hint",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("verified SyncGraph failed: %v", err)
	}
	if !gVerified.AuthoritativeEnumeration || !gVerified.Complete || gVerified.HintOnly {
		t.Fatalf("expected AuthoritativeEnumeration=true, Complete=true, HintOnly=false; got %+v", SummarizeGraph(gVerified))
	}
	for _, gone := range []string{"remove_me.go", "move_old.go"} {
		if _, ok := gVerified.Files[gone]; ok {
			t.Fatalf("verified sync failed to remove deleted/moved file %q from Files", gone)
		}
		if _, ok := gVerified.Nodes["file:"+gone]; ok {
			t.Fatalf("verified sync failed to remove deleted/moved node %q from Nodes", "file:"+gone)
		}
	}
	tombstonedRemove := false
	for _, e := range gVerified.Edges {
		if e.Tombstoned && e.Kind == types.EdgeTombstoned &&
			(e.FromID == "file:remove_me.go" || e.ToID == "file:remove_me.go") {
			tombstonedRemove = true
			break
		}
	}
	if !tombstonedRemove {
		t.Fatalf("expected verified sync to tombstone edge incident to remove_me.go")
	}
	if got := gVerified.Nodes["file:move_new.go"].Metadata["renamed_from"]; got != "move_old.go" {
		t.Fatalf("expected verified sync to record renamed_from=move_old.go on move_new.go, got %+v", gVerified.Nodes["file:move_new.go"].Metadata)
	}
}

func TestAllowedToDeniedImportPurgedCompletelyF010(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.24\n",
		"app/main.go": `package main

import (
	"example.com/demo/private/vault"
	"example.com/demo/pub"
)

func main() {
	vault.Secret()
	pub.Ok()
}
`,
		"app/web.ts": `import { s } from "../private/vault"
import { x } from "./private_x.ts"
import { y } from "../pub/helper"
export function render() { return [s, x, y] }
`,
		"app/worker.py": `from ..private.vault import secret
from .private_x import k
import requests
def run():
    return (secret, k, requests)
`,
		"app/private_x.ts":          "export const x = 1\n",
		"app/private_x.py":          "k = 1\n",
		"pub/pub.go":                "package pub\nfunc Ok() {}\n",
		"pub/helper.ts":             "export function y() { return 1 }\n",
		"private/vault/vault.go":    "package vault\nfunc Secret() {}\n",
		"private/vault/index.ts":    "export const s = 1\n",
		"private/vault/__init__.py": "secret = 1\n",
	})

	sbDenied := newTestSandbox(t, ws, []string{"private/**", "*private_x*"})

	// 1. SyncGraph under active deny policy must omit all active/tombstoned edges and metadata referencing private/vault or private_x.
	g, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f010",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbDenied) failed: %v", err)
	}
	if !g.Complete || !g.AuthoritativeEnumeration || g.HintOnly {
		t.Fatalf("expected Complete=true, AuthoritativeEnumeration=true, HintOnly=false; got %+v", SummarizeGraph(g))
	}

	rawJSON, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	serialized := string(rawJSON)
	for _, forbidden := range []string{"private/vault", "module:private/vault", "module:private", "private_x"} {
		if strings.Contains(serialized, forbidden) {
			t.Fatalf("denied endpoint/path %q leaked into serialized SyncGraph JSON: %s", forbidden, serialized)
		}
	}

	hasAllowedGoImport := false
	hasAllowedTSImport := false
	hasAllowedPyDep := false
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if e.Kind == types.EdgeImports && e.FromID == "module:app" && e.ToID == "module:pub" && e.Metadata["import_path"] == "example.com/demo/pub" {
			hasAllowedGoImport = true
		}
		if e.Kind == types.EdgeImports && e.FromID == "module:app" && e.ToID == "module:pub/helper" && e.Metadata["import_path"] == "../pub/helper" {
			hasAllowedTSImport = true
		}
		if e.Kind == types.EdgeImports && e.FromID == "module:app" && e.ToID == "dep:python:requests" {
			hasAllowedPyDep = true
		}
	}
	if !hasAllowedGoImport || !hasAllowedTSImport || !hasAllowedPyDep {
		t.Fatalf("expected allowed imports preserved (go=%v ts=%v py=%v), edges=%+v", hasAllowedGoImport, hasAllowedTSImport, hasAllowedPyDep, g.Edges)
	}

	// 2. Unpurged graph created before policy tightening: PurgeDeniedPaths, RunQuery, BuildUnderstanding,
	//    and BuildCompactGraphContext must ALL drop active AND tombstoned edges referencing sensitive endpoints/paths!
	sbOpen := newTestSandbox(t, ws, nil)
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f010",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbOpen) failed: %v", err)
	}
	// Inject a synthetic active edge to a sensitive symbol endpoint plus a tombstoned edge to module:private/vault.
	gCopy := types.CloneProjectKnowledgeGraph(*gOpen)
	gCopy.Edges = append(gCopy.Edges,
		types.KnowledgeEdge{
			ID:          "edge:calls:file:app/main.go->symbol:private/vault/vault.go:Secret",
			Kind:        types.EdgeCalls,
			FromID:      "file:app/main.go",
			ToID:        "symbol:private/vault/vault.go:Secret",
			SourcePaths: []string{"app/main.go"},
		},
		types.KnowledgeEdge{
			ID:          "edge:tomb:module:app->module:private/vault",
			Kind:        types.EdgeTombstoned,
			FromID:      "module:app",
			ToID:        "module:private/vault",
			Tombstoned:  true,
			SourcePaths: []string{"app/main.go"},
		},
	)
	if purged := PurgeDeniedPaths(&gCopy, sbDenied); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to purge sensitive active/tombstoned edges and nodes")
	}
	purgedBytes, _ := json.Marshal(gCopy)
	purgedJSON := string(purgedBytes)
	for _, forbidden := range []string{"private/vault", "module:private/vault", "module:private", "private_x"} {
		if strings.Contains(purgedJSON, forbidden) {
			t.Fatalf("denied endpoint/path %q survived PurgeDeniedPaths in JSON: %s", forbidden, purgedJSON)
		}
	}

	// RunQuery on unpurged gOpen under sbDenied must never leak private/vault or private_x.
	for _, qk := range []types.GraphQueryKind{
		types.QueryModulesForFeature,
		types.QueryFeaturesDependingOnModule,
		types.QueryBlastRadius,
		types.QueryTestsCoveringScope,
	} {
		qRes, qErr := RunQuery(sbDenied, gOpen, qk, "app", []string{"app/main.go"}, 3, nil)
		if qErr != nil {
			t.Fatalf("RunQuery(%s) failed: %v", qk, qErr)
		}
		qRaw, _ := json.Marshal(qRes)
		for _, forbidden := range []string{"private/vault", "module:private/vault", "module:private", "private_x"} {
			if strings.Contains(string(qRaw), forbidden) {
				t.Fatalf("RunQuery(%s) leaked %q: %s", qk, forbidden, string(qRaw))
			}
		}
	}

	// BuildUnderstanding and BuildCompactGraphContext on unpurged gOpen under sbDenied must never leak private/vault or private_x.
	u, err := BuildUnderstanding(sbDenied, gOpen, []string{"app"}, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding failed: %v", err)
	}
	uRaw, _ := json.Marshal(u)
	compact := BuildCompactGraphContext(sbDenied, gOpen, []string{"app/main.go"}, 4000)
	for _, forbidden := range []string{"private/vault", "module:private/vault", "module:private", "private_x"} {
		if strings.Contains(string(uRaw), forbidden) {
			t.Fatalf("BuildUnderstanding leaked %q: %s", forbidden, string(uRaw))
		}
		if strings.Contains(compact, forbidden) {
			t.Fatalf("BuildCompactGraphContext leaked %q:\n%s", forbidden, compact)
		}
	}
}

func TestExtensionlessRelativeImportExactFileDenyF010(t *testing.T) {
	// Use non-default-denied stems ("vault_cfg", "vault_dir") so exact file deny rules
	// (NOT sandbox defaultDenyPatterns like "*secret*") are strictly exercised.
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"src/app.ts": `import { s } from "./vault_cfg";
import { p } from "./public";

export function runApp() {
	return [s, p];
}
`,
		"src/vault_cfg.ts": "export const s = 1;\n",
		"src/public.ts":    "export const p = 2;\n",
		"pyapp/main.py": `from .vault_cfg import s
from .public import p

def run_py():
    return (s, p)
`,
		"pyapp/vault_cfg.py": "s = 1\n",
		"pyapp/public.py":    "p = 2\n",
	})

	sbDenied := newTestSandbox(t, ws, []string{"src/vault_cfg.ts", "pyapp/vault_cfg.py"})
	// Preconditions: exact file rules deny the concrete files, NOT the extensionless stems directly.
	if sbDenied.IsSensitivePath("src/vault_cfg") || !sbDenied.IsSensitivePath("src/vault_cfg.ts") {
		t.Fatalf("unexpected sandbox exact-file matching for src/vault_cfg")
	}
	if sbDenied.IsSensitivePath("pyapp/vault_cfg") || !sbDenied.IsSensitivePath("pyapp/vault_cfg.py") {
		t.Fatalf("unexpected sandbox exact-file matching for pyapp/vault_cfg")
	}

	g, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f010_exact",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbDenied) failed: %v", err)
	}
	if !g.Complete || !g.AuthoritativeEnumeration || g.HintOnly {
		t.Fatalf("expected Complete=true, AuthoritativeEnumeration=true, HintOnly=false; got %+v", SummarizeGraph(g))
	}

	rawJSON, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	if strings.Contains(strings.ToLower(string(rawJSON)), "vault_cfg") {
		t.Fatalf("exact-file denied target \"vault_cfg\" leaked into SyncGraph JSON: %s", string(rawJSON))
	}
	for id, n := range g.Nodes {
		if strings.Contains(strings.ToLower(id), "vault_cfg") ||
			strings.Contains(strings.ToLower(n.Name), "vault_cfg") ||
			strings.Contains(strings.ToLower(n.Path), "vault_cfg") ||
			strings.Contains(strings.ToLower(n.Module), "vault_cfg") {
			t.Fatalf("denied \"vault_cfg\" leaked into node %q: %+v", id, n)
		}
	}

	hasTSPublic := false
	hasPyPublic := false
	for _, e := range g.Edges {
		if strings.Contains(strings.ToLower(e.ID), "vault_cfg") ||
			strings.Contains(strings.ToLower(e.FromID), "vault_cfg") ||
			strings.Contains(strings.ToLower(e.ToID), "vault_cfg") ||
			strings.Contains(strings.ToLower(e.Metadata["import_path"]), "vault_cfg") {
			t.Fatalf("denied \"vault_cfg\" leaked into edge: %+v", e)
		}
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if e.Kind == types.EdgeImports && e.FromID == "module:src" && e.ToID == "module:src/public" && e.Metadata["import_path"] == "./public" {
			hasTSPublic = true
		}
		if e.Kind == types.EdgeImports && e.FromID == "module:pyapp" && e.ToID == "module:pyapp" &&
			e.Metadata["import_path"] == ".public.p" && e.Metadata["base_import_path"] == ".public" {
			hasPyPublic = true
		}
	}
	if !hasTSPublic || !hasPyPublic {
		t.Fatalf("expected allowed sibling imports to survive (tsPublic=%v pyPublic=%v), edges=%+v", hasTSPublic, hasPyPublic, g.Edges)
	}

	// Verify PurgeDeniedPaths on an open graph created before exact-file denial strips extensionless relative edges too.
	sbOpen := newTestSandbox(t, ws, nil)
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f010_exact",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbOpen) failed: %v", err)
	}
	openJSON, _ := json.Marshal(gOpen)
	if !strings.Contains(string(openJSON), "vault_cfg") {
		t.Fatalf("precondition failed: open graph should contain vault_cfg before exact-file denial")
	}
	gPurged := types.CloneProjectKnowledgeGraph(*gOpen)
	if purged := PurgeDeniedPaths(&gPurged, sbDenied); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to remove exact-file denied nodes/edges")
	}
	purgedJSON, err := json.Marshal(gPurged)
	if err != nil {
		t.Fatalf("marshal purged graph: %v", err)
	}
	if strings.Contains(strings.ToLower(string(purgedJSON)), "vault_cfg") {
		t.Fatalf("denied \"vault_cfg\" survived PurgeDeniedPaths: %s", string(purgedJSON))
	}

	// Verify TypeScript ESM (.js/.mjs/.cjs -> .ts/.mts/.cts), directory index, and Python .pyi/__init__.py candidates.
	sbExtra := newTestSandbox(t, ws, []string{
		"src/vault_cfg.ts",
		"src/esm_mod.mts",
		"src/cjs_mod.cts",
		"src/vault_dir/index.ts",
		"src/types_only.d.ts",
		"pyapp/vault_cfg.py",
		"pyapp/stubbed.pyi",
		"pyapp/vault_dir/__init__.py",
	})
	for _, stem := range []string{"src/vault_cfg", "src/esm_mod", "src/cjs_mod", "src/vault_dir", "src/types_only", "pyapp/vault_cfg", "pyapp/stubbed", "pyapp/vault_dir"} {
		if sbExtra.IsSensitivePath(stem) {
			t.Fatalf("precondition failed: stem %q should not directly match exact file deny rules", stem)
		}
	}
	sensitiveCases := []struct {
		fromDir string
		spec    string
		want    bool
	}{
		{"src", "./vault_cfg", true},
		{"src", "./vault_cfg.js", true},
		{"src", "./esm_mod.mjs", true},
		{"src", "./cjs_mod.cjs", true},
		{"src", "./vault_dir", true},
		{"src", "./types_only", true},
		{"src", "./public", false},
		{"src", "./public.js", false},
		{"pyapp", ".vault_cfg", true},
		{"pyapp", ".stubbed", true},
		{"pyapp", ".vault_dir", true},
		{"pyapp", ".public", false},
	}
	for _, tc := range sensitiveCases {
		if got := isSensitiveRelativeSpec(sbExtra, tc.fromDir, tc.spec); got != tc.want {
			t.Errorf("isSensitiveRelativeSpec(fromDir=%q, spec=%q) = %v, want %v", tc.fromDir, tc.spec, got, tc.want)
		}
	}

	// End-to-end SyncGraph check for TypeScript ESM ./vault_cfg.js -> src/vault_cfg.ts and ./vault_dir -> src/vault_dir/index.ts.
	writeTestFiles(t, ws, map[string]string{
		"src/esm.ts": `import { s } from "./vault_cfg.js";
import { v } from "./vault_dir";
import { p } from "./public.js";
export function runESM() { return [s, v, p]; }
`,
		"src/vault_dir/index.ts": "export const v = 3;\n",
	})
	gExtra, err := SyncGraph(context.Background(), sbExtra, nil, SyncOptions{
		WorkspaceHash: "ws_f010_extra",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbExtra) failed: %v", err)
	}
	extraJSON, err := json.Marshal(gExtra)
	if err != nil {
		t.Fatalf("marshal gExtra: %v", err)
	}
	for _, forbidden := range []string{"vault_cfg", "vault_dir"} {
		if strings.Contains(strings.ToLower(string(extraJSON)), forbidden) {
			t.Fatalf("exact-file denied target %q leaked into gExtra JSON: %s", forbidden, string(extraJSON))
		}
	}
	hasPublicESM := false
	for _, e := range gExtra.Edges {
		if !e.Tombstoned && e.Kind == types.EdgeImports && e.FromID == "module:src" && e.ToID == "module:src" && e.Metadata["import_path"] == "./public.js" {
			hasPublicESM = true
		}
	}
	if !hasPublicESM {
		t.Fatalf("expected allowed ./public.js edge to survive in gExtra, edges=%+v", gExtra.Edges)
	}
}

func TestRelaxingDenyPolicyRestoresEdgesMatchingFreshSyncF011(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.24\n",
		"app/main.go": `package main

import "example.com/demo/private/vault"

func main() {
	vault.Secret()
}
`,
		"private/vault/vault.go": `package vault

func Secret() {}
`,
	})

	// 1. Sync under strict deny glob private/** -> private/vault must be completely absent.
	sbDenied := newTestSandbox(t, ws, []string{"private/**"})
	gDenied, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f011",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbDenied) failed: %v", err)
	}
	if !gDenied.Complete || !gDenied.AuthoritativeEnumeration || gDenied.HintOnly {
		t.Fatalf("expected complete denied sync, got %+v", SummarizeGraph(gDenied))
	}
	deniedJSON, err := json.Marshal(gDenied)
	if err != nil {
		t.Fatalf("marshal gDenied: %v", err)
	}
	if strings.Contains(string(deniedJSON), "private/vault") {
		t.Fatalf("private/vault leaked into gDenied JSON: %s", string(deniedJSON))
	}
	if fs, ok := gDenied.Files["app/main.go"]; !ok || !fs.ContentDigestVerified || fs.Stale {
		t.Fatalf("precondition failed: expected app/main.go verified & non-stale in gDenied, got ok=%v fs=%+v", ok, fs)
	}

	// 2. Relax sandbox deny globs (remove private/**) and run incremental SyncGraph WITHOUT ForceFull.
	sbRelaxed := newTestSandbox(t, ws, nil)
	gRelaxed, err := SyncGraph(context.Background(), sbRelaxed, gDenied, SyncOptions{
		WorkspaceHash: "ws_f011",
		VerifyContent: true,
		ForceFull:     false,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbRelaxed, incremental) failed: %v", err)
	}
	if !gRelaxed.Complete || !gRelaxed.AuthoritativeEnumeration || gRelaxed.HintOnly {
		t.Fatalf("expected Complete=true, AuthoritativeEnumeration=true, HintOnly=false on relaxed incremental sync; got %+v", SummarizeGraph(gRelaxed))
	}
	if gRelaxed.DenyPolicyDigest != sbRelaxed.DenyPolicyDigest() {
		t.Fatalf("gRelaxed.DenyPolicyDigest = %q, want %q", gRelaxed.DenyPolicyDigest, sbRelaxed.DenyPolicyDigest())
	}

	// 3. Run a fresh SyncGraph from scratch under the same relaxed sandbox.
	gFresh, err := SyncGraph(context.Background(), sbRelaxed, nil, SyncOptions{
		WorkspaceHash: "ws_f011",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbRelaxed, fresh) failed: %v", err)
	}
	if !gFresh.Complete {
		t.Fatalf("expected fresh sync Complete=true, got %+v", SummarizeGraph(gFresh))
	}

	// 4. Incremental relaxed graph must restore the EdgeImports edge from app/main.go (module:app -> module:private/vault)
	//    and match the fresh sync's nodes, edges, and snapshot digest.
	restoredImportEdge := false
	for _, e := range gRelaxed.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if e.Kind == types.EdgeImports &&
			e.FromID == "module:app" &&
			e.ToID == "module:private/vault" &&
			e.Metadata["import_path"] == "example.com/demo/private/vault" {
			for _, sp := range e.SourcePaths {
				if sp == "app/main.go" {
					restoredImportEdge = true
					break
				}
			}
		}
	}
	if !restoredImportEdge {
		t.Fatalf("incremental relaxed sync failed to restore EdgeImports edge module:app -> module:private/vault from app/main.go; edges=%+v", gRelaxed.Edges)
	}
	if gRelaxed.SourceSnapshotDigest != gFresh.SourceSnapshotDigest {
		t.Fatalf("gRelaxed.SourceSnapshotDigest = %q, want fresh %q", gRelaxed.SourceSnapshotDigest, gFresh.SourceSnapshotDigest)
	}
	if !reflect.DeepEqual(gRelaxed.Nodes, gFresh.Nodes) {
		t.Fatalf("incremental relaxed Nodes do not match fresh sync:\nrelaxed=%+v\nfresh=%+v", gRelaxed.Nodes, gFresh.Nodes)
	}
	if !reflect.DeepEqual(gRelaxed.Edges, gFresh.Edges) {
		t.Fatalf("incremental relaxed Edges do not match fresh sync:\nrelaxed=%+v\nfresh=%+v", gRelaxed.Edges, gFresh.Edges)
	}
}

func TestCappedSyncAfterDenyPolicyRelaxationPreservesInvalidationF001(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.24\n",
		"a_first.go": `package main

func First() {}
`,
		"z_importer.go": `package main

import "example.com/demo/private/vault"

func UseVault() {
	vault.Secret()
}
`,
		"private/vault/vault.go": `package vault

func Secret() {}
`,
	})

	// Step 1: Verified sync under deny private/** -> z_importer.go indexed without edge to private/vault.
	sbDenied := newTestSandbox(t, ws, []string{"private/**"})
	g1, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f001_capped",
		VerifyContent: true,
	})
	if err != nil || !g1.Complete {
		t.Fatalf("Step 1 SyncGraph(sbDenied) failed: err=%v sum=%+v", err, SummarizeGraph(g1))
	}
	if fs, ok := g1.Files["z_importer.go"]; !ok || fs.Stale {
		t.Fatalf("Step 1 expected z_importer.go non-stale in g1, got ok=%v fs=%+v", ok, fs)
	}
	if g1Bytes, _ := json.Marshal(g1); strings.Contains(string(g1Bytes), "private/vault") {
		t.Fatalf("Step 1 leaked denied private/vault into g1: %s", string(g1Bytes))
	}

	// Step 2: Relax deny policy and run a capped sync (MaxFiles: 2) so z_importer.go is unvisited and preserved.
	sbRelaxed := newTestSandbox(t, ws, nil)
	g2Capped, err := SyncGraph(context.Background(), sbRelaxed, g1, SyncOptions{
		WorkspaceHash: "ws_f001_capped",
		VerifyContent: true,
		MaxFiles:      2,
		ForceFull:     false,
	})
	if err != nil {
		t.Fatalf("Step 2 capped SyncGraph failed: %v", err)
	}
	if g2Capped.Complete || g2Capped.AuthoritativeEnumeration {
		t.Fatalf("Step 2 expected incomplete/non-authoritative capped graph, got %+v", SummarizeGraph(g2Capped))
	}
	if g2Capped.DenyPolicyDigest != sbRelaxed.DenyPolicyDigest() {
		t.Fatalf("Step 2 expected updated DenyPolicyDigest")
	}
	zFS, ok := g2Capped.Files["z_importer.go"]
	if !ok {
		t.Fatalf("Step 2 expected unvisited z_importer.go preserved in Files")
	}
	if !zFS.Stale {
		t.Fatalf("Step 2 expected preserved unvisited z_importer.go marked Stale=true after deny policy change, got %+v", zFS)
	}
	if fn, ok := g2Capped.Nodes["file:z_importer.go"]; !ok || !fn.Stale {
		t.Fatalf("Step 2 expected preserved node file:z_importer.go marked Stale=true, got ok=%v node=%+v", ok, fn)
	}

	// Step 2b: A subsequent capped hint-only pass must preserve z_importer.go with Stale=true as well.
	g2bCappedHint, err := SyncGraph(context.Background(), sbRelaxed, g2Capped, SyncOptions{
		WorkspaceHash: "ws_f001_capped",
		VerifyContent: false,
		MaxFiles:      2,
		ForceFull:     false,
	})
	if err != nil {
		t.Fatalf("Step 2b capped hint SyncGraph failed: %v", err)
	}
	if zHintFS, ok := g2bCappedHint.Files["z_importer.go"]; !ok || !zHintFS.Stale {
		t.Fatalf("Step 2b expected z_importer.go to remain Stale=true while unvisited, got ok=%v fs=%+v", ok, zHintFS)
	}

	// Step 3: Uncapped verified sync (ForceFull: false) under relaxed policy must re-extract stale z_importer.go
	// and match a fresh sync cleanly.
	g3Uncapped, err := SyncGraph(context.Background(), sbRelaxed, g2bCappedHint, SyncOptions{
		WorkspaceHash: "ws_f001_capped",
		VerifyContent: true,
		MaxFiles:      100,
		ForceFull:     false,
	})
	if err != nil {
		t.Fatalf("Step 3 uncapped SyncGraph failed: %v", err)
	}
	if !g3Uncapped.Complete || !g3Uncapped.AuthoritativeEnumeration || g3Uncapped.HintOnly {
		t.Fatalf("Step 3 expected Complete=true, AuthoritativeEnumeration=true, HintOnly=false; got %+v", SummarizeGraph(g3Uncapped))
	}
	if zFinalFS, ok := g3Uncapped.Files["z_importer.go"]; !ok || zFinalFS.Stale || zFinalFS.HintReused {
		t.Fatalf("Step 3 expected re-extracted non-stale z_importer.go, got ok=%v fs=%+v", ok, zFinalFS)
	}

	gFresh, err := SyncGraph(context.Background(), sbRelaxed, nil, SyncOptions{
		WorkspaceHash: "ws_f001_capped",
		VerifyContent: true,
		MaxFiles:      100,
	})
	if err != nil || !gFresh.Complete {
		t.Fatalf("Fresh SyncGraph failed: err=%v sum=%+v", err, SummarizeGraph(gFresh))
	}

	hasVaultEdge := false
	for _, e := range g3Uncapped.Edges {
		if e.Tombstoned || e.Kind == types.EdgeTombstoned {
			continue
		}
		if e.Kind == types.EdgeImports &&
			e.FromID == "module:." &&
			e.ToID == "module:private/vault" &&
			e.Metadata["import_path"] == "example.com/demo/private/vault" {
			for _, sp := range e.SourcePaths {
				if sp == "z_importer.go" {
					hasVaultEdge = true
					break
				}
			}
		}
	}
	if !hasVaultEdge {
		t.Fatalf("Step 3 failed to restore EdgeImports from z_importer.go -> module:private/vault; edges=%+v", g3Uncapped.Edges)
	}
	if !reflect.DeepEqual(g3Uncapped.Nodes, gFresh.Nodes) {
		t.Fatalf("Step 3 Nodes do not match fresh sync:\nuncapped=%+v\nfresh=%+v", g3Uncapped.Nodes, gFresh.Nodes)
	}
	if !reflect.DeepEqual(g3Uncapped.Edges, gFresh.Edges) {
		t.Fatalf("Step 3 Edges do not match fresh sync:\nuncapped=%+v\nfresh=%+v", g3Uncapped.Edges, gFresh.Edges)
	}
}

func TestGoEscapedCredentialOmittedFromSignaturesAndPromptF002(t *testing.T) {
	ws := t.TempDir()
	// Split escaped vs decoded spellings so source does not literally trigger plain secret scanners while testing decoding.
	decodedGH := "ghp_" + "1234567890abcdefghijklmnop1234567890"
	decodedSKProj := "sk-" + "proj-1234567890abcdefghijklmnop"
	decodedSKArg2 := "sk-" + "arg2-1234567890abcdefghijklmnop"
	decodedSKCmd := "sk-" + "cmd-1234567890abcdefghijklmnop"
	decodedJSRoute := "ghp_" + "fedcba0987654321fedcba0987654321"
	decodedJSBody := "sk-" + "jsbody-1234567890abcdefghijklmnop"

	escapedGH := `\x67\x68\x70_1234567890abcdefghijklmnop1234567890`
	escapedSKProj := `\x73\x6b-proj-1234567890abcdefghijklmnop`
	escapedSKArg2 := `\x73\x6b-arg2-1234567890abcdefghijklmnop`
	escapedSKCmd := `\x73\x6b-cmd-1234567890abcdefghijklmnop`
	escapedJSRoute := `\x67\x68\x70_fedcba0987654321fedcba0987654321`
	escapedJSBody := `\x73\x6b-jsbody-1234567890abcdefghijklmnop`

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/f002esc\n\ngo 1.24\n",
		"pkg/srv/routes.go": `package srv

import "net/http"

type Tool struct {
	Name string
}

type Command struct {
	Use string
}

func AddTool(t any) {}
func wrapHandler(tok string) http.HandlerFunc { return nil }

func Register() {
	http.HandleFunc("/v1/` + escapedGH + `", nil)
	http.HandleFunc("/v1/safe", wrapHandler("` + escapedSKArg2 + `"))
	AddTool("` + escapedSKProj + `")
	AddTool(Tool{Name: "` + escapedGH + `"})
}

var cliCmd = &Command{Use: "` + escapedSKCmd + ` [flags]"}
`,
		"web/routes.ts": `export function setup(app: any) { return "` + escapedJSBody + `"; }
app.get('/api/` + escapedJSRoute + `', () => "` + escapedJSBody + `");
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f002_esc",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v complete=%v warnings=%v", err, g.Complete, g.Warnings)
	}

	// Verify /v1/safe keeps clean sanitized signature without arg2 expression.
	safeAPI, ok := g.Nodes["api:pkg/srv/routes.go:http:/v1/safe@L18"]
	if !ok {
		t.Fatalf("expected /v1/safe API node, got nodes=%+v", g.Nodes)
	}
	if safeAPI.Signature != "HandleFunc(/v1/safe)" {
		t.Fatalf("expected sanitized HandleFunc(/v1/safe) signature, got %q", safeAPI.Signature)
	}

	impactRes, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"pkg/srv/routes.go"},
		ProposedChange: "Update route registration",
		MaxDepth:       3,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact failed: %v", err)
	}
	sysPrompt, userPrompt := BuildImpactModelPrompt(impactRes, g)

	graphJSON, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	allArtifacts := string(graphJSON) + "\n" + sysPrompt + "\n" + userPrompt

	forbidden := []string{
		decodedGH,
		decodedSKProj,
		decodedSKArg2,
		decodedSKCmd,
		decodedJSRoute,
		decodedJSBody,
		escapedGH,
		escapedSKProj,
		escapedSKArg2,
		escapedSKCmd,
		escapedJSRoute,
		escapedJSBody,
		`\x67\x68\x70_`,
		`\x73\x6b-`,
	}
	for _, needle := range forbidden {
		if strings.Contains(allArtifacts, needle) {
			t.Fatalf("escaped or decoded credential %q leaked into synced graph or BuildImpactModelPrompt:\n%s", needle, allArtifacts)
		}
	}
	if !strings.Contains(string(graphJSON), sandbox.RedactionMarker) {
		t.Fatalf("expected redaction marker in graph JSON for redacted escaped credentials")
	}
}

func TestCommonJSJSONAndPythonRelativeImportListsDenyFilteringF003(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"src/app.js": `const rs = require('./runtime-settings');
const cd = require('./cfg_dir');
const ps = require('./public-settings');

export function loadConfig() {
	return [rs, cd, ps];
}
`,
		"src/runtime-settings.json": `{"api_token": "hidden"}` + "\n",
		"src/cfg_dir/index.json":    `{"nested": "hidden"}` + "\n",
		"src/public-settings.json":  `{"public": true}` + "\n",
		"pyapp/main.py": `from . import vault_sub, public_sub as pub_alias
from .pkg import (
    hidden_mod,
    open_mod,
)
from .vault_pkg import helper

def run_all():
    return (vault_sub, pub_alias, hidden_mod, open_mod, helper)
`,
		"pyapp/vault_sub.py":          "v = 1\n",
		"pyapp/public_sub.py":         "p = 2\n",
		"pyapp/pkg/__init__.py":       "",
		"pyapp/pkg/hidden_mod.py":     "h = 1\n",
		"pyapp/pkg/open_mod.py":       "o = 2\n",
		"pyapp/vault_pkg/__init__.py": "def helper():\n    return 1\n",
	})

	denyGlobs := []string{
		"src/runtime-settings.json",
		"src/cfg_dir/index.json",
		"pyapp/vault_sub.py",
		"pyapp/pkg/hidden_mod.py",
		"pyapp/vault_pkg/__init__.py",
	}
	sbDenied := newTestSandbox(t, ws, denyGlobs)
	sbOpen := newTestSandbox(t, ws, nil)

	assertFilteredClean := func(label string, g *types.ProjectKnowledgeGraph) {
		t.Helper()
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatalf("%s marshal: %v", label, err)
		}
		lowJSON := strings.ToLower(string(raw))
		for _, forbidden := range []string{"runtime-settings", "cfg_dir", "vault_sub", "hidden_mod", "vault_pkg"} {
			if strings.Contains(lowJSON, forbidden) {
				t.Fatalf("%s leaked denied target %q in graph JSON: %s", label, forbidden, string(raw))
			}
		}
		var hasJSPublic, hasPyPublicSub, hasPyOpenMod bool
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if e.Kind == types.EdgeImports && e.FromID == "module:src" && e.Metadata["import_path"] == "./public-settings" {
				hasJSPublic = true
			}
			if e.Kind == types.EdgeImports && e.FromID == "module:pyapp" && e.Metadata["import_path"] == ".public_sub" {
				hasPyPublicSub = true
			}
			if e.Kind == types.EdgeImports && e.FromID == "module:pyapp" && e.Metadata["import_path"] == ".pkg.open_mod" {
				hasPyOpenMod = true
			}
		}
		if !hasJSPublic || !hasPyPublicSub || !hasPyOpenMod {
			t.Fatalf("%s missing allowed sibling edges (jsPublic=%v pyPublicSub=%v pyOpenMod=%v), edges=%+v",
				label, hasJSPublic, hasPyPublicSub, hasPyOpenMod, g.Edges)
		}
	}

	// 1. Initial sync under active exact deny rules.
	gDenied, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f003_lists",
		VerifyContent: true,
	})
	if err != nil || !gDenied.Complete {
		t.Fatalf("initial SyncGraph(sbDenied) failed: err=%v sum=%+v", err, SummarizeGraph(gDenied))
	}
	assertFilteredClean("initial_denied_sync", gDenied)

	// 2. Open sync followed by policy tightening via both PurgeDeniedPaths and incremental re-sync.
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f003_lists",
		VerifyContent: true,
	})
	if err != nil || !gOpen.Complete {
		t.Fatalf("SyncGraph(sbOpen) failed: err=%v sum=%+v", err, SummarizeGraph(gOpen))
	}
	openRaw, _ := json.Marshal(gOpen)
	for _, pre := range []string{"runtime-settings", "cfg_dir", "vault_sub", "hidden_mod", "vault_pkg"} {
		if !strings.Contains(string(openRaw), pre) {
			t.Fatalf("precondition failed: open graph missing %q before policy tightening", pre)
		}
	}

	gPurged := types.CloneProjectKnowledgeGraph(*gOpen)
	if purged := PurgeDeniedPaths(&gPurged, sbDenied); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to purge denied CommonJS JSON and Python relative edges")
	}
	assertFilteredClean("purged_after_tightening", &gPurged)

	gResynced, err := SyncGraph(context.Background(), sbDenied, gOpen, SyncOptions{
		WorkspaceHash: "ws_f003_lists",
		VerifyContent: true,
	})
	if err != nil || !gResynced.Complete {
		t.Fatalf("resync after tightening failed: err=%v sum=%+v", err, SummarizeGraph(gResynced))
	}
	assertFilteredClean("resynced_after_tightening", gResynced)
}

func TestRunQueryScopedToDeniedPathReturnsEmptyF005(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/f005scope\n\ngo 1.24\n",
		"pkg/public/pub.go": `package public

func Hello() string { return "ok" }
`,
		"pkg/public/pub_test.go": `package public

import "testing"

func TestHello(t *testing.T) {}
`,
		"private/vault/vault.go": `package vault

func Secret() string { return "hidden" }
`,
		".env": "SECRET_KEY=supersecretvalue123\n",
	})

	sb := newTestSandbox(t, ws, []string{"private/**"})
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f005_scope",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v sum=%+v", err, SummarizeGraph(g))
	}

	now := time.Date(2026, 12, 5, 15, 0, 0, 0, time.UTC)
	dec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_pub_1",
		AuditID:   "aud_pub",
		Outcome:   types.DecisionAccept,
		Rationale: "Approved public API",
		CreatedAt: now,
	})
	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:       "decision",
			Decision:   &dec,
			RawPaths:   []string{"pkg/public/pub.go:3"},
			RecordedAt: now,
		},
		{
			Kind:               "finding",
			SourceAuditID:      "aud_pub",
			CanonicalID:        "fnd:pub:1",
			StatusOrOutcome:    "OPEN",
			Severity:           "MEDIUM",
			RevisionOrSnapshot: "snap_pub",
			RawPaths:           []string{"pkg/public/pub.go:3"},
			RecordedAt:         now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_pub",
			CanonicalID:        "tsk:pub:1",
			StatusOrOutcome:    string(types.TaskOpen),
			RevisionOrSnapshot: "rev_pub",
			RawPaths:           []string{"pkg/public/pub.go"},
			RecordedAt:         now,
		},
	})

	// Sanity precondition: unscoped workspace-wide query sees the public cross-session refs.
	unscoped, err := RunQuery(sb, g, types.QueryPriorFindingsForScope, "", nil, 2, crossRefs)
	if err != nil || len(unscoped.CrossSessionRefs) != 1 {
		t.Fatalf("expected unscoped query to return 1 finding ref, got err=%v refs=%+v", err, unscoped.CrossSessionRefs)
	}

	deniedScopes := []struct {
		name        string
		target      string
		targetPaths []string
	}{
		{name: "denied_vault_path", targetPaths: []string{"private/vault/vault.go"}},
		{name: "denied_env_path", targetPaths: []string{".env"}},
		{name: "escaping_path", targetPaths: []string{"../outside.go"}},
		{name: "denied_vault_target", target: "private/vault/vault.go"},
		{name: "denied_vault_module_target", target: "module:private/vault"},
		{name: "denied_env_target", target: ".env"},
		{name: "escaping_target", target: "../outside.go"},
	}

	for _, sc := range deniedScopes {
		for _, qk := range types.AllGraphQueryKinds() {
			res, err := RunQuery(sb, g, qk, sc.target, sc.targetPaths, 3, crossRefs)
			if err != nil {
				t.Fatalf("RunQuery(%s, %s) failed: %v", sc.name, qk, err)
			}
			if len(res.Nodes) != 0 || len(res.Edges) != 0 || len(res.CrossSessionRefs) != 0 {
				t.Fatalf("RunQuery(%s, %s) leaked unrelated workspace results: nodes=%+v edges=%+v refs=%+v",
					sc.name, qk, res.Nodes, res.Edges, res.CrossSessionRefs)
			}
			if res.Target != "" || len(res.TargetPaths) != 0 {
				t.Fatalf("RunQuery(%s, %s) echoed filtered target/targetPaths: target=%q paths=%v",
					sc.name, qk, res.Target, res.TargetPaths)
			}
			if res.ClosureVerified || res.EpistemicTier != types.EpistemicInferred {
				t.Fatalf("RunQuery(%s, %s) expected ClosureVerified=false and EpistemicTier=INFERRED, got %+v",
					sc.name, qk, res)
			}
			if len(res.Warnings) == 0 {
				t.Fatalf("RunQuery(%s, %s) expected warning noting filtered/unavailable targets", sc.name, qk)
			}
			rawRes, _ := json.Marshal(res)
			for _, bad := range []string{"private/vault", ".env", "outside.go", "pkg/public", "dec_pub_1", "fnd:pub:1", "tsk:pub:1"} {
				if strings.Contains(string(rawRes), bad) {
					t.Fatalf("RunQuery(%s, %s) leaked %q in JSON: %s", sc.name, qk, bad, string(rawRes))
				}
			}
		}
	}

	// Mixed scope (1 denied + 1 allowed path) still scopes strictly to the allowed path with warning.
	mixed, err := RunQuery(sb, g, types.QueryPriorFindingsForScope, "", []string{"private/vault/vault.go", "pkg/public/pub.go"}, 2, crossRefs)
	if err != nil {
		t.Fatalf("RunQuery mixed scope failed: %v", err)
	}
	if len(mixed.CrossSessionRefs) != 1 || mixed.CrossSessionRefs[0].CanonicalID != "fnd:pub:1" {
		t.Fatalf("mixed scope expected only fnd:pub:1, got %+v", mixed.CrossSessionRefs)
	}
	if !reflect.DeepEqual(mixed.TargetPaths, []string{"pkg/public/pub.go"}) {
		t.Fatalf("mixed scope TargetPaths = %v, want [pkg/public/pub.go]", mixed.TargetPaths)
	}
}

func TestJSTSEscapedImportSpecifierRedactedAndDenyFilteredF006(t *testing.T) {
	// 1. Direct unit checks for JS/TS string-literal escape decoding semantics.
	decodeCases := []struct {
		raw  string
		want string
	}{
		{raw: `./\x76ault_cfg`, want: `./vault_cfg`},
		{raw: `./runtime-\u0073ettings`, want: `./runtime-settings`},
		{raw: `\x2e\x2f\u{000076}ault_\cfg`, want: `./vault_cfg`},
		{raw: `pkg/\x67\x68\x70_abc`, want: `pkg/ghp_abc`},
		{raw: `pkg/\g\h\p_abc`, want: `pkg/ghp_abc`},
		{raw: `\.\/a\\b\'c\"d\` + "`" + `e`, want: `./a\b'c"d` + "`" + `e`},
		{raw: `a\nb\rc\td\ve\bf\fg`, want: "a\nb\rc\td\ve\bf\fg"},
		{raw: "./vault_\\\ncfg", want: `./vault_cfg`},
		{raw: `./\166ault_cfg`, want: `./vault_cfg`},
		{raw: `a\\x67`, want: `a\x67`},
		{raw: `\uD83D\uDE00`, want: "😀"},
	}
	for _, tc := range decodeCases {
		if got := decodeJSTSStringLiteral(tc.raw); got != tc.want {
			t.Errorf("decodeJSTSStringLiteral(%q) = %q, want %q", tc.raw, got, tc.want)
		}
	}

	// 2. End-to-end SyncGraph + policy tightening checks for escaped credentials and escaped denied relative imports.
	ws := t.TempDir()

	decodedGHImport := "ghp_" + "1234567890abcdefghijklmnop1234567890"
	decodedSKRequire := "sk-" + "proj-1234567890abcdefghijklmnop"
	decodedGHExport := "ghp_" + "abcdef1234567890abcdef1234567890"
	decodedGHDyn := "ghp_" + "fedcba9876543210fedcba9876543210"
	decodedGHPartial := "ghp_" + "1234567890tailsecret"

	escapedGHImport := `\x67\x68\x70_1234567890abcdefghijklmnop1234567890`
	escapedSKRequire := `\u0073\u006b-proj-1234567890abcdefghijklmnop`
	escapedGHExport := `\u{67}\u{68}\u{70}_abcdef1234567890abcdef1234567890`
	escapedGHDyn := `\g\h\p_fedcba9876543210fedcba9876543210`
	escapedGHPartial := `ghp_1234567890\x74\x61\x69\x6c\x73\x65\x63\x72\x65\x74`

	writeTestFiles(t, ws, map[string]string{
		"src/app.ts": `import "pkg/` + escapedGHImport + `";
const reqPkg = require('pkg/` + escapedSKRequire + `');
export { tok } from "pkg/` + escapedGHExport + `";
const dynPkg = import("pkg/` + escapedGHDyn + `");
import "pkg/` + escapedGHPartial + `";
import { x } from "./\x76ault_cfg";
const c = require("./runtime-\u0073ettings");
export { x2 } from "\x2e\x2f\u{000076}ault_\cfg";
const dynCfg = import("./runtime-\u{73}ettings");
import { p } from "./public";

export function run() {
	return [reqPkg, dynPkg, x, c, dynCfg, p];
}
`,
		"src/vault_cfg.ts":          "export const x = 1;\nexport const x2 = 2;\n",
		"src/runtime-settings.json": `{"secret": "hidden"}` + "\n",
		"src/public.ts":             "export const p = 3;\n",
	})

	denyGlobs := []string{
		"src/vault_cfg.ts",
		"src/runtime-settings.json",
	}
	sbDenied := newTestSandbox(t, ws, denyGlobs)
	sbOpen := newTestSandbox(t, ws, nil)

	forbiddenCreds := []string{
		decodedGHImport,
		decodedSKRequire,
		decodedGHExport,
		decodedGHDyn,
		decodedGHPartial,
		"tailsecret",
		escapedGHImport,
		escapedSKRequire,
		escapedGHExport,
		escapedGHDyn,
		escapedGHPartial,
		`\x67\x68\x70_`,
		`\u0073\u006b-`,
		`\u{67}\u{68}\u{70}_`,
		`\g\h\p_`,
	}
	forbiddenEscapedRel := []string{
		`\x76ault_cfg`,
		`runtime-\u0073ettings`,
		`\x2e\x2f`,
		`\u{000076}`,
		`\u{73}ettings`,
		`ault_\cfg`,
	}
	forbiddenDeniedRel := append(append([]string{}, forbiddenEscapedRel...), "vault_cfg", "runtime-settings")

	collectGraphStrings := func(g *types.ProjectKnowledgeGraph) string {
		var b strings.Builder
		for k, fs := range g.Files {
			b.WriteString(k)
			b.WriteByte('\n')
			b.WriteString(fs.Path)
			b.WriteByte('\n')
		}
		for id, n := range g.Nodes {
			b.WriteString(id)
			b.WriteByte('\n')
			b.WriteString(n.ID)
			b.WriteByte('\n')
			b.WriteString(n.Name)
			b.WriteByte('\n')
			b.WriteString(n.Path)
			b.WriteByte('\n')
			b.WriteString(n.Module)
			b.WriteByte('\n')
			b.WriteString(n.Signature)
			b.WriteByte('\n')
			b.WriteString(n.Summary)
			b.WriteByte('\n')
			for _, sp := range n.SourcePaths {
				b.WriteString(sp)
				b.WriteByte('\n')
			}
			for mk, mv := range n.Metadata {
				b.WriteString(mk)
				b.WriteByte('=')
				b.WriteString(mv)
				b.WriteByte('\n')
			}
		}
		for _, e := range g.Edges {
			b.WriteString(e.ID)
			b.WriteByte('\n')
			b.WriteString(e.FromID)
			b.WriteByte('\n')
			b.WriteString(e.ToID)
			b.WriteByte('\n')
			for _, sp := range e.SourcePaths {
				b.WriteString(sp)
				b.WriteByte('\n')
			}
			for mk, mv := range e.Metadata {
				b.WriteString(mk)
				b.WriteByte('=')
				b.WriteString(mv)
				b.WriteByte('\n')
			}
		}
		for _, w := range g.Warnings {
			b.WriteString(w)
			b.WriteByte('\n')
		}
		return b.String()
	}

	assertNoCredLeaks := func(label string, g *types.ProjectKnowledgeGraph) (string, string) {
		t.Helper()
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatalf("%s marshal: %v", label, err)
		}
		jsonStr := string(raw)
		rawFields := collectGraphStrings(g)
		for _, needle := range forbiddenCreds {
			if strings.Contains(jsonStr, needle) || strings.Contains(rawFields, needle) {
				t.Fatalf("%s leaked escaped/decoded credential %q in graph:\njson=%s\nfields=%s", label, needle, jsonStr, rawFields)
			}
		}
		if !strings.Contains(jsonStr, sandbox.RedactionMarker) {
			t.Fatalf("%s expected %q in graph JSON for redacted escaped import credentials: %s", label, sandbox.RedactionMarker, jsonStr)
		}
		return jsonStr, rawFields
	}

	assertDeniedClean := func(label string, g *types.ProjectKnowledgeGraph) {
		t.Helper()
		jsonStr, rawFields := assertNoCredLeaks(label, g)
		lowJSON := strings.ToLower(jsonStr)
		lowFields := strings.ToLower(rawFields)
		for _, needle := range forbiddenDeniedRel {
			lowNeedle := strings.ToLower(needle)
			if strings.Contains(lowJSON, lowNeedle) || strings.Contains(lowFields, lowNeedle) {
				t.Fatalf("%s leaked denied relative target %q in graph:\njson=%s\nfields=%s", label, needle, jsonStr, rawFields)
			}
		}
		hasPublic := false
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if e.Kind == types.EdgeImports &&
				e.FromID == "module:src" &&
				e.ToID == "module:src/public" &&
				e.Metadata["import_path"] == "./public" {
				hasPublic = true
			}
		}
		if !hasPublic {
			t.Fatalf("%s expected allowed ./public relative import edge to survive, edges=%+v", label, g.Edges)
		}
	}

	// (a) Initial sync under active exact-file deny policy.
	gDenied, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f006_escaped",
		VerifyContent: true,
	})
	if err != nil || !gDenied.Complete {
		t.Fatalf("initial SyncGraph(sbDenied) failed: err=%v sum=%+v", err, SummarizeGraph(gDenied))
	}
	assertDeniedClean("initial_denied_sync", gDenied)

	// (b) Open sync: escaped credentials MUST still be redacted, raw escaped relative spellings MUST NOT be persisted,
	//     and decoded relative edges to vault_cfg and runtime-settings MUST exist before policy tightening.
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f006_escaped",
		VerifyContent: true,
	})
	if err != nil || !gOpen.Complete {
		t.Fatalf("SyncGraph(sbOpen) failed: err=%v sum=%+v", err, SummarizeGraph(gOpen))
	}
	openJSON, openFields := assertNoCredLeaks("open_sync", gOpen)
	for _, escapedRel := range forbiddenEscapedRel {
		if strings.Contains(openJSON, escapedRel) || strings.Contains(openFields, escapedRel) {
			t.Fatalf("open_sync persisted raw escaped relative specifier %q:\njson=%s\nfields=%s", escapedRel, openJSON, openFields)
		}
	}
	for _, decodedRel := range []string{"./vault_cfg", "./runtime-settings"} {
		if !strings.Contains(openFields, decodedRel) {
			t.Fatalf("precondition failed: open_sync missing decoded relative specifier %q: %s", decodedRel, openFields)
		}
	}

	// (c) Policy tightening via PurgeDeniedPaths and incremental re-sync under sbDenied.
	gPurged := types.CloneProjectKnowledgeGraph(*gOpen)
	if purged := PurgeDeniedPaths(&gPurged, sbDenied); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to remove denied decoded relative edges/nodes")
	}
	assertDeniedClean("purged_after_tightening", &gPurged)

	gResynced, err := SyncGraph(context.Background(), sbDenied, gOpen, SyncOptions{
		WorkspaceHash: "ws_f006_escaped",
		VerifyContent: true,
	})
	if err != nil || !gResynced.Complete {
		t.Fatalf("resync after tightening failed: err=%v sum=%+v", err, SummarizeGraph(gResynced))
	}
	assertDeniedClean("resynced_after_tightening", gResynced)
}

func TestRelativeJSModuleURLQueryAndFragmentDenyF007(t *testing.T) {
	// 1. Direct unit checks for stripModuleURLQueryFragment & resolveRelativeImportDir.
	stripCases := []struct {
		in   string
		want string
	}{
		{in: "./vault_cfg.ts?raw", want: "./vault_cfg.ts"},
		{in: "./vault_cfg.js?url#x", want: "./vault_cfg.js"},
		{in: "./vault_cfg.js#x?url", want: "./vault_cfg.js"},
		{in: "./vault_dir#frag", want: "./vault_dir"},
		{in: "./public.ts?raw", want: "./public.ts"},
		{in: "./?raw", want: "./"},
		{in: "../#hash", want: "../"},
		{in: ".?raw", want: "."},
		{in: "..#hash", want: ".."},
		{in: "?raw", want: ""},
		{in: "#frag", want: ""},
		{in: "./plain", want: "./plain"},
	}
	for _, tc := range stripCases {
		if got := stripModuleURLQueryFragment(tc.in); got != tc.want {
			t.Errorf("stripModuleURLQueryFragment(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	dirCases := []struct {
		modDir string
		spec   string
		want   string
	}{
		{modDir: "src", spec: "./vault_cfg.ts?raw", want: "src"},
		{modDir: "src", spec: "./vault_cfg?url", want: "src/vault_cfg"},
		{modDir: "src", spec: "./vault_cfg.js#inline", want: "src"},
		{modDir: "src", spec: "./runtime-settings?raw#1", want: "src/runtime-settings"},
		{modDir: "src", spec: "./vault_dir#frag", want: "src/vault_dir"},
		{modDir: "src", spec: "./public.ts?raw", want: "src"},
		{modDir: "src", spec: "./public#v1", want: "src/public"},
		{modDir: "src", spec: "./?raw", want: "src"},
		{modDir: "src/sub", spec: "../#hash", want: "src"},
		{modDir: "src", spec: "../#hash", want: "."},
		{modDir: ".", spec: "./?raw", want: "."},
		{modDir: ".", spec: "../#hash", want: ""},
	}
	for _, tc := range dirCases {
		if got := resolveRelativeImportDir(tc.modDir, tc.spec); got != tc.want {
			t.Errorf("resolveRelativeImportDir(%q, %q) = %q, want %q", tc.modDir, tc.spec, got, tc.want)
		}
	}

	// 2. End-to-end exact-file deny tests across fresh SyncGraph, PurgeDeniedPaths, and resync tightening.
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"src/app.ts": `import rawVault from "./vault_cfg.ts?raw";
import vaultUrl from "./vault_cfg?url";
export { inlineVault } from "./vault_cfg.js#inline";
const rt = require("./runtime-settings?raw#1");
const vdir = import("./vault_dir#frag");
import pubRaw from "./public.ts?raw";
import { p } from "./public#v1";

export function runAll() {
	return [rawVault, vaultUrl, rt, vdir, pubRaw, p];
}
`,
		"src/vault_dir/allowed_peer.ts": `import dirSelf from "./?raw";
export function useSelf() { return dirSelf; }
`,
		"src/vault_dir/sub/nested.ts": `import parentIdx from "../#hash";
export function useParent() { return parentIdx; }
`,
		"src/vault_cfg.ts":          "export const inlineVault = 1;\nexport default 'hidden';\n",
		"src/runtime-settings.json": `{"secret": "hidden"}` + "\n",
		"src/vault_dir/index.ts":    "export default 'vault-dir-index';\n",
		"src/public.ts":             "export const p = 42;\nexport default 'public';\n",
		"index.ts":                  "export const rootIdx = 1;\n",
	})

	denyGlobs := []string{
		"src/vault_cfg.ts",
		"src/runtime-settings.json",
		"src/vault_dir/index.ts",
	}
	sbDenied := newTestSandbox(t, ws, denyGlobs)
	sbOpen := newTestSandbox(t, ws, nil)

	// Direct isSensitiveRelativeSpec checks including bare ./?raw and ../#hash.
	specChecks := []struct {
		fromDir string
		spec    string
		want    bool
	}{
		{"src", "./vault_cfg.ts?raw", true},
		{"src", "./vault_cfg?url", true},
		{"src", "./vault_cfg.js#inline", true},
		{"src", "./vault_cfg.js?url#x", true},
		{"src", "./runtime-settings?raw#1", true},
		{"src", "./vault_dir#frag", true},
		{"src/vault_dir", "./?raw", true},
		{"src/vault_dir", ".?raw", true},
		{"src/vault_dir/sub", "../#hash", true},
		{"src/vault_dir/sub", "..#hash", true},
		{"src", "./public.ts?raw", false},
		{"src", "./public#v1", false},
		{"src", "./?raw", false},
		{"src", "?raw", false},
		{"src", "#frag", false},
	}
	for _, tc := range specChecks {
		if got := isSensitiveRelativeSpec(sbDenied, tc.fromDir, tc.spec); got != tc.want {
			t.Errorf("isSensitiveRelativeSpec(%q, %q) = %v, want %v", tc.fromDir, tc.spec, got, tc.want)
		}
	}

	// Also verify root index.ts exact-file denial catches bare ./?raw at "." and ../#hash from "src".
	sbRootIdx := newTestSandbox(t, ws, []string{"index.ts"})
	if !isSensitiveRelativeSpec(sbRootIdx, ".", "./?raw") {
		t.Errorf("expected isSensitiveRelativeSpec(\".\", \"./?raw\") to detect denied root index.ts")
	}
	if !isSensitiveRelativeSpec(sbRootIdx, "src", "../#hash") {
		t.Errorf("expected isSensitiveRelativeSpec(\"src\", \"../#hash\") to detect denied root index.ts")
	}

	assertDeniedClean := func(label string, g *types.ProjectKnowledgeGraph) {
		t.Helper()
		raw, err := json.Marshal(g)
		if err != nil {
			t.Fatalf("%s marshal: %v", label, err)
		}
		lowJSON := strings.ToLower(string(raw))
		for _, forbidden := range []string{
			"vault_cfg",
			"runtime-settings",
			"vault_dir/index.ts",
			"./vault_dir#frag",
			"\"./?raw\"",
			"\"../#hash\"",
		} {
			if strings.Contains(lowJSON, forbidden) {
				t.Fatalf("%s leaked denied target %q in graph JSON: %s", label, forbidden, string(raw))
			}
		}

		var hasPubRaw, hasPubFrag bool
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if strings.HasPrefix(e.ToID, "module:") && strings.ContainsAny(e.ToID, "?#") {
				t.Fatalf("%s embedded query/fragment in module ToID: %+v", label, e)
			}
			if e.Kind == types.EdgeImports && e.FromID == "module:src" {
				if e.Metadata["import_path"] == "./public.ts?raw" && e.ToID == "module:src" {
					hasPubRaw = true
				}
				if e.Metadata["import_path"] == "./public#v1" && e.ToID == "module:src/public" {
					hasPubFrag = true
				}
			}
		}
		if !hasPubRaw || !hasPubFrag {
			t.Fatalf("%s missing allowed URL-suffixed edges (hasPubRaw=%v hasPubFrag=%v), edges=%+v",
				label, hasPubRaw, hasPubFrag, g.Edges)
		}
	}

	// (a) Fresh SyncGraph under exact-file deny rules.
	gDenied, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f007_url",
		VerifyContent: true,
	})
	if err != nil || !gDenied.Complete {
		t.Fatalf("SyncGraph(sbDenied) failed: err=%v sum=%+v", err, SummarizeGraph(gDenied))
	}
	assertDeniedClean("fresh_denied_sync", gDenied)

	// (b) Open SyncGraph: denied URL-suffixed specs exist before tightening, and module ToIDs never embed ?/#.
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f007_url",
		VerifyContent: true,
	})
	if err != nil || !gOpen.Complete {
		t.Fatalf("SyncGraph(sbOpen) failed: err=%v sum=%+v", err, SummarizeGraph(gOpen))
	}
	for _, e := range gOpen.Edges {
		if strings.HasPrefix(e.ToID, "module:") && strings.ContainsAny(e.ToID, "?#") {
			t.Fatalf("open_sync embedded query/fragment in module ToID: %+v", e)
		}
	}
	openJSON, _ := json.Marshal(gOpen)
	for _, expected := range []string{"./vault_cfg.ts?raw", "./vault_cfg?url", "./vault_cfg.js#inline", "./runtime-settings?raw#1", "./vault_dir#frag", "./?raw", "../#hash"} {
		if !strings.Contains(string(openJSON), expected) {
			t.Fatalf("precondition failed: open_sync missing %q before policy tightening", expected)
		}
	}

	// (c) Policy tightening via PurgeDeniedPaths.
	gPurged := types.CloneProjectKnowledgeGraph(*gOpen)
	if purged := PurgeDeniedPaths(&gPurged, sbDenied); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to purge denied URL-suffixed relative edges")
	}
	assertDeniedClean("purged_after_tightening", &gPurged)

	// (d) Policy tightening via incremental SyncGraph.
	gResynced, err := SyncGraph(context.Background(), sbDenied, gOpen, SyncOptions{
		WorkspaceHash: "ws_f007_url",
		VerifyContent: true,
	})
	if err != nil || !gResynced.Complete {
		t.Fatalf("resync after tightening failed: err=%v sum=%+v", err, SummarizeGraph(gResynced))
	}
	assertDeniedClean("resynced_after_tightening", gResynced)
}

func TestUpsertDecisionInGraphProvenanceAndDenyPurge(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/decgraph\n\ngo 1.24\n",
		"pkg/auth/login.go": `package auth

func Login(user string) bool { return user != "" }
`,
		"pkg/auth/tokens.go": `package auth

func IssueToken(user string) string { return user }
`,
		"pkg/billing/charge.go": `package billing

func Charge(cents int) error { return nil }
`,
		"private/secret.go": `package private

func Key() string { return "secret" }
`,
	})

	sb := newTestSandbox(t, ws, []string{"private/**"})
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_dec_upsert",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v sum=%+v", err, SummarizeGraph(g))
	}

	createdAt := time.Date(2026, 12, 5, 16, 30, 0, 0, time.UTC)
	upsertNow := time.Date(2026, 12, 5, 17, 0, 0, 0, time.UTC)
	secretInRationale := "sk-proj-1234567890abcdefghijklmnop"
	rationaleProse := "UNVERIFIED_RATIONALE_MUST_NOT_LEAK " + secretInRationale

	dec1 := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_auth_1",
		AuditID:   "aud_001",
		ThreadID:  "thr_auth_1",
		Outcome:   types.DecisionAccept,
		Rationale: rationaleProse,
		CreatedAt: createdAt,
	})

	// 0. Nil guards fail closed.
	if UpsertDecisionInGraph(nil, sb, dec1, []string{"pkg/auth/login.go"}, upsertNow) {
		t.Fatalf("expected false for nil graph")
	}
	if UpsertDecisionInGraph(g, nil, dec1, []string{"pkg/auth/login.go"}, upsertNow) {
		t.Fatalf("expected false for nil sandbox")
	}

	// 1. Valid digest-verified DecisionRecord -> indexed as NodeDecision + EdgeDecidedFor.
	if !UpsertDecisionInGraph(g, sb, dec1, []string{"pkg/auth/tokens.go", "pkg/auth/login.go:3"}, upsertNow) {
		t.Fatalf("expected UpsertDecisionInGraph(dec1) to succeed")
	}
	if !g.SyncedAt.Equal(upsertNow) {
		t.Fatalf("expected graph.SyncedAt=%v, got %v", upsertNow, g.SyncedAt)
	}

	nodeID1 := "decision:aud_001:dec_auth_1"
	n1, ok := g.Nodes[nodeID1]
	if !ok {
		t.Fatalf("expected NodeDecision %q in graph.Nodes", nodeID1)
	}
	if n1.Kind != types.NodeDecision {
		t.Fatalf("expected Kind=%s, got %s", types.NodeDecision, n1.Kind)
	}
	if n1.Name != "Decision dec_auth_1 (ACCEPT)" {
		t.Fatalf("unexpected node Name=%q", n1.Name)
	}
	if n1.Summary != "" {
		t.Fatalf("expected empty Summary (zero free-text rationale leakage), got %q", n1.Summary)
	}
	if n1.Path != "pkg/auth/login.go" || n1.Module != "pkg/auth" {
		t.Fatalf("unexpected Path=%q Module=%q", n1.Path, n1.Module)
	}
	wantPaths := []string{"pkg/auth/login.go", "pkg/auth/tokens.go"}
	if !reflect.DeepEqual(n1.SourcePaths, wantPaths) {
		t.Fatalf("SourcePaths = %v, want %v", n1.SourcePaths, wantPaths)
	}
	wantMeta := map[string]string{
		"source_audit_id":         "aud_001",
		"decision_id":             "dec_auth_1",
		"record_digest":           dec1.RecordDigest,
		"digest_kind":             DigestKindStoredRecord,
		"outcome":                 "ACCEPT",
		"recorded_at":             createdAt.UTC().Format(time.RFC3339),
		"thread_id":               "thr_auth_1",
		"source_files_provenance": "unknown",
	}
	if !reflect.DeepEqual(n1.Metadata, wantMeta) {
		t.Fatalf("Metadata = %+v, want %+v", n1.Metadata, wantMeta)
	}

	// Verify EdgeDecidedFor edges for both validated files and exact provenance metadata.
	dec1Edges := map[string]types.KnowledgeEdge{}
	for _, e := range g.Edges {
		if e.FromID == nodeID1 && e.Kind == types.EdgeDecidedFor {
			dec1Edges[e.ToID] = e
		}
	}
	if len(dec1Edges) != 2 {
		t.Fatalf("expected 2 EdgeDecidedFor edges for %s, got %+v", nodeID1, dec1Edges)
	}
	for _, p := range wantPaths {
		e, exists := dec1Edges["file:"+p]
		if !exists {
			t.Fatalf("missing EdgeDecidedFor to file:%s", p)
		}
		if !reflect.DeepEqual(e.SourcePaths, []string{p}) {
			t.Fatalf("edge %s SourcePaths=%v, want [%s]", e.ID, e.SourcePaths, p)
		}
		if e.Metadata["source_audit_id"] != "aud_001" || e.Metadata["decision_id"] != "dec_auth_1" || e.Metadata["record_digest"] != dec1.RecordDigest {
			t.Fatalf("edge %s unexpected provenance metadata: %+v", e.ID, e.Metadata)
		}
	}

	// Idempotent re-upsert produces no duplicate edges and keeps Edges deterministically sorted.
	edgeCountBefore := len(g.Edges)
	if !UpsertDecisionInGraph(g, sb, dec1, []string{"pkg/auth/login.go", "pkg/auth/tokens.go"}, upsertNow) {
		t.Fatalf("expected idempotent re-upsert to succeed")
	}
	if len(g.Edges) != edgeCountBefore {
		t.Fatalf("re-upsert duplicated edges: before=%d after=%d", edgeCountBefore, len(g.Edges))
	}
	for i := 1; i < len(g.Edges); i++ {
		if g.Edges[i-1].ID > g.Edges[i].ID {
			t.Fatalf("graph.Edges not sorted deterministically at index %d: %q > %q", i, g.Edges[i-1].ID, g.Edges[i].ID)
		}
	}

	// 2. Superseding decision emits EdgeRelatesTo to existing prior decision node.
	dec2 := buildCanonicalDecision(t, types.DecisionRecord{
		ID:                   "dec_auth_2",
		AuditID:              "aud_001",
		Outcome:              types.DecisionPartialAccept,
		Rationale:            "SUPERSEDES_PROSE_MUST_NOT_LEAK",
		SupersedesDecisionID: "dec_auth_1",
		CreatedAt:            createdAt.Add(5 * time.Minute),
	})
	if !UpsertDecisionInGraph(g, sb, dec2, []string{"pkg/auth/login.go"}, upsertNow.Add(time.Minute)) {
		t.Fatalf("expected UpsertDecisionInGraph(dec2) to succeed")
	}
	nodeID2 := "decision:aud_001:dec_auth_2"
	if n2, exists := g.Nodes[nodeID2]; !exists || n2.Metadata["supersedes_decision_id"] != "dec_auth_1" {
		t.Fatalf("expected dec2 with supersedes_decision_id=dec_auth_1, got %+v", n2)
	}
	hasSupersedesEdge := false
	for _, e := range g.Edges {
		if e.Kind == types.EdgeRelatesTo && e.FromID == nodeID2 && e.ToID == nodeID1 {
			hasSupersedesEdge = true
		}
	}
	if !hasSupersedesEdge {
		t.Fatalf("expected EdgeRelatesTo from %s -> %s", nodeID2, nodeID1)
	}

	// Verify ZERO unverified rationale text leaked anywhere in graph JSON.
	gJSON, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	for _, forbidden := range []string{"UNVERIFIED_RATIONALE_MUST_NOT_LEAK", "SUPERSEDES_PROSE_MUST_NOT_LEAK", secretInRationale} {
		if strings.Contains(string(gJSON), forbidden) {
			t.Fatalf("rationale/secret %q leaked into graph JSON: %s", forbidden, string(gJSON))
		}
	}

	// 3. Queryable via RunQuery(QueryDecisionsForScope) with exact verified provenance (and dedup against CrossSessionRefs).
	qRes, err := RunQuery(sb, g, types.QueryDecisionsForScope, "pkg/auth", nil, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery(QueryDecisionsForScope) failed: %v", err)
	}
	if !qRes.ClosureVerified || qRes.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected CONFIRMED verified query result, got %+v", qRes)
	}
	if len(qRes.Nodes) != 2 {
		t.Fatalf("expected 2 graph-indexed NodeDecision nodes, got %+v", qRes.Nodes)
	}
	if len(qRes.Edges) != 4 { // 2 EdgeDecidedFor (dec1) + 1 EdgeDecidedFor (dec2) + 1 EdgeRelatesTo (dec2->dec1)
		t.Fatalf("expected 4 decision edges in query result, got %+v", qRes.Edges)
	}
	if len(qRes.CrossSessionRefs) != 2 {
		t.Fatalf("expected 2 CrossSessionRefs projected from graph-indexed decisions, got %+v", qRes.CrossSessionRefs)
	}
	foundDec1Ref := false
	for _, ref := range qRes.CrossSessionRefs {
		if ref.SourceAuditID == "aud_001" && ref.CanonicalID == "dec_auth_1" {
			foundDec1Ref = true
			if ref.RecordDigest != dec1.RecordDigest || ref.DigestKind != DigestKindStoredRecord || ref.StatusOrOutcome != "ACCEPT" {
				t.Fatalf("dec1 CrossSessionRef provenance mismatch: %+v", ref)
			}
		}
	}
	if !foundDec1Ref {
		t.Fatalf("expected dec_auth_1 in QueryDecisionsForScope CrossSessionRefs: %+v", qRes.CrossSessionRefs)
	}

	// Passing an explicit CrossSessionRef for dec1 alongside graph-indexed dec1 must NOT duplicate dec1.
	explicitRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{Kind: "decision", Decision: &dec1, RawPaths: []string{"pkg/auth/login.go", "pkg/auth/tokens.go"}},
	})
	qDedup, err := RunQuery(sb, g, types.QueryDecisionsForScope, "pkg/auth", nil, 2, explicitRefs)
	if err != nil {
		t.Fatalf("RunQuery dedup failed: %v", err)
	}
	if len(qDedup.CrossSessionRefs) != 2 {
		t.Fatalf("expected deduplicated 2 CrossSessionRefs, got %+v", qDedup.CrossSessionRefs)
	}

	// Query scoped to unrelated package returns zero decisions.
	qOther, err := RunQuery(sb, g, types.QueryDecisionsForScope, "pkg/billing", nil, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery billing failed: %v", err)
	}
	if len(qOther.Nodes) != 0 || len(qOther.Edges) != 0 || len(qOther.CrossSessionRefs) != 0 {
		t.Fatalf("expected zero decisions for pkg/billing scope, got nodes=%+v edges=%+v refs=%+v", qOther.Nodes, qOther.Edges, qOther.CrossSessionRefs)
	}

	// 4. Tampered or missing RecordDigest -> rejected (false), graph completely untouched.
	snapshotBeforeReject := types.CloneProjectKnowledgeGraph(*g)

	tampered := dec1
	tampered.ID = "dec_tampered"
	tampered.RecordDigest = strings.Repeat("a", 64)
	if UpsertDecisionInGraph(g, sb, tampered, []string{"pkg/auth/login.go"}, upsertNow.Add(2*time.Minute)) {
		t.Fatalf("expected tampered RecordDigest to be rejected")
	}
	missingDigest := dec1
	missingDigest.ID = "dec_missing_digest"
	missingDigest.RecordDigest = ""
	if UpsertDecisionInGraph(g, sb, missingDigest, []string{"pkg/auth/login.go"}, upsertNow.Add(2*time.Minute)) {
		t.Fatalf("expected missing RecordDigest to be rejected")
	}
	if !reflect.DeepEqual(*g, snapshotBeforeReject) {
		t.Fatalf("graph was mutated on tampered/missing digest rejection")
	}

	// 5. Denied / escaping / missing / directory paths in rawPaths -> rejected (false), graph untouched.
	decBadPaths := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_bad_paths",
		AuditID:   "aud_001",
		Outcome:   types.DecisionReject,
		Rationale: "bad path test",
		CreatedAt: createdAt,
	})
	badPathSets := [][]string{
		nil,
		{},
		{"private/secret.go"},
		{"pkg/auth/login.go", "private/secret.go"},
		{"../outside.go"},
		{"pkg/auth/nonexistent.go"},
		{"pkg/auth"},
	}
	for _, paths := range badPathSets {
		if UpsertDecisionInGraph(g, sb, decBadPaths, paths, upsertNow.Add(3*time.Minute)) {
			t.Fatalf("expected UpsertDecisionInGraph to reject rawPaths=%v", paths)
		}
	}
	if !reflect.DeepEqual(*g, snapshotBeforeReject) {
		t.Fatalf("graph was mutated on invalid/denied rawPaths rejection")
	}

	// 6. Tightening deny policy later:
	//    (a) Live RunQuery under tightened sandbox immediately filters dec_auth_1 even before PurgeDeniedPaths
	//        because one of its backing paths (pkg/auth/tokens.go) is now denied.
	sbTightTokens := newTestSandbox(t, ws, []string{"private/**", "pkg/auth/tokens.go"})
	qLiveTight, err := RunQuery(sbTightTokens, g, types.QueryDecisionsForScope, "pkg/auth/login.go", nil, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery under tightened sandbox failed: %v", err)
	}
	if len(qLiveTight.Nodes) != 1 || qLiveTight.Nodes[0].ID != nodeID2 {
		t.Fatalf("expected live RunQuery to hide dec_auth_1 (tainted by tokens.go) and keep dec_auth_2, got nodes=%+v", qLiveTight.Nodes)
	}
	for _, e := range qLiveTight.Edges {
		if e.FromID == nodeID1 || e.ToID == nodeID1 {
			t.Fatalf("live RunQuery leaked edge referencing tainted dec_auth_1: %+v", e)
		}
	}

	//    (b) PurgeDeniedPaths removes NodeDecision dec_auth_1, ALL of its EdgeDecidedFor edges, AND EdgeRelatesTo -> dec_auth_1.
	gPurgedTokens := types.CloneProjectKnowledgeGraph(*g)
	if purged := PurgeDeniedPaths(&gPurgedTokens, sbTightTokens); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to remove dec_auth_1 and its edges")
	}
	if _, exists := gPurgedTokens.Nodes[nodeID1]; exists {
		t.Fatalf("expected %s to be purged from g.Nodes", nodeID1)
	}
	if _, exists := gPurgedTokens.Nodes[nodeID2]; !exists {
		t.Fatalf("expected unrelated %s (only touching login.go) to survive tokens.go deny", nodeID2)
	}
	for _, e := range gPurgedTokens.Edges {
		if e.FromID == nodeID1 || e.ToID == nodeID1 {
			t.Fatalf("expected all edges incident to %s to be purged, found %+v", nodeID1, e)
		}
	}

	//    (c) Denying pkg/auth/** purges ALL decision nodes and EdgeDecidedFor edges, and unscoped QueryDecisionsForScope is empty.
	sbTightAuth := newTestSandbox(t, ws, []string{"private/**", "pkg/auth/**"})
	if purged := PurgeDeniedPaths(g, sbTightAuth); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths(pkg/auth/**) to purge all auth decisions and edges")
	}
	for id, n := range g.Nodes {
		if n.Kind == types.NodeDecision {
			t.Fatalf("unexpected surviving NodeDecision %s after pkg/auth/** purge: %+v", id, n)
		}
	}
	for _, e := range g.Edges {
		if e.Kind == types.EdgeDecidedFor || strings.HasPrefix(e.FromID, "decision:") || strings.HasPrefix(e.ToID, "decision:") {
			t.Fatalf("unexpected surviving decision edge after pkg/auth/** purge: %+v", e)
		}
	}
	qAfterPurge, err := RunQuery(sbTightAuth, g, types.QueryDecisionsForScope, "", nil, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery after purge failed: %v", err)
	}
	if len(qAfterPurge.Nodes) != 0 || len(qAfterPurge.Edges) != 0 || len(qAfterPurge.CrossSessionRefs) != 0 {
		t.Fatalf("expected empty QueryDecisionsForScope after purge, got %+v", qAfterPurge)
	}
	purgedJSON, _ := json.Marshal(g)
	for _, leaked := range []string{"dec_auth_1", "dec_auth_2", "pkg/auth/login.go", "pkg/auth/tokens.go"} {
		if strings.Contains(string(purgedJSON), leaked) {
			t.Fatalf("leaked %q in graph JSON after PurgeDeniedPaths: %s", leaked, string(purgedJSON))
		}
	}
}

func TestPythonDottedImportProvenanceDenyAndLegacyRebuildF006(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"pkg/__init__.py":          "VERSION = '1.0'\n",
		"pkg/public.py":            "def pub():\n    return 1\n",
		"pkg/other.py":             "def other_fn():\n    return 2\n",
		"pkg/secret_mod.py":        "SECRET_KEY = 'hidden'\n",
		"pkg/vault_mod.py":         "VAULT_TOKEN = 'hidden'\n",
		"pkg/sub/__init__.py":      "",
		"pkg/sub/client.py":        "class Client:\n    pass\n",
		"pkg/sub/secret_client.py": "class SecretClient:\n    pass\n",
		"pipeline/__init__.py":     "",
		"pipeline/formatter.py":    "def format_record(r):\n    return str(r)\n",
		"app/main.py": `from pkg.sub.client import Client
from pkg.other import other_fn
from pipeline.formatter import format_record
import pkg.sub.client
import pkg.secret_mod
from pkg import secret_mod
from pkg import vault_mod
from pkg.sub.secret_client import SecretClient

def run():
    return (Client, other_fn, format_record, secret_mod, vault_mod, SecretClient)
`,
		"isolated/only_secret.py": `import pkg.secret_mod

def leak():
    return pkg.secret_mod
`,
	})

	sbDenied := newTestSandbox(t, ws, []string{"*secret*", "pkg/vault_mod.py"})
	sbOpen := newTestSandbox(t, ws, nil)

	// 1. Sync under deny policy: distinct dotted imports survive without collapsing,
	//    while denied dotted imports are excluded without falling back to allowed sibling modules.
	g, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f006_py_dotted",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbDenied): %v", err)
	}
	if !g.Complete {
		t.Fatalf("expected Complete=true on clean SyncGraph under deny policy, sum=%+v", SummarizeGraph(g))
	}

	rawJSON, err := json.Marshal(g)
	if err != nil {
		t.Fatalf("marshal graph: %v", err)
	}
	for _, forbidden := range []string{"secret_mod", "secret_client", "vault_mod"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("denied dotted Python target %q leaked into SyncGraph JSON: %s", forbidden, string(rawJSON))
		}
	}

	// Verify distinct v2 provenance edges exist for pkg.sub.client and pkg.other (no collapse).
	var hasSubClientFrom, hasSubClientImport, hasOther, hasFormatter bool
	for _, e := range g.Edges {
		if e.Tombstoned || e.Kind != types.EdgeImports || e.FromID != "module:app" {
			continue
		}
		if e.ToID == "dep:python:pkg" {
			if e.Metadata["python_spec_provenance"] != pythonSpecProvenanceVersion {
				t.Fatalf("expected python_spec_provenance=%s on edge %+v", pythonSpecProvenanceVersion, e)
			}
			switch e.Metadata["import_path"] {
			case "pkg.sub.client.Client":
				hasSubClientFrom = true
			case "pkg.sub.client":
				hasSubClientImport = true
			case "pkg.other.other_fn":
				hasOther = true
			}
		}
		if e.ToID == "dep:python:pipeline" && e.Metadata["import_path"] == "pipeline.formatter.format_record" {
			hasFormatter = true
		}
	}
	if !hasSubClientFrom || !hasSubClientImport || !hasOther || !hasFormatter {
		t.Fatalf("expected distinct dotted Python edges (subFrom=%v subImp=%v other=%v fmt=%v), edges=%+v",
			hasSubClientFrom, hasSubClientImport, hasOther, hasFormatter, g.Edges)
	}

	// Verify RunQuery, AnalyzeImpact, and RunDiscovery resolve pkg.sub.client -> module:pkg/sub,
	// pkg.other -> module:pkg, and pipeline.formatter -> module:pipeline!
	blastSub, err := RunQuery(sbDenied, g, types.QueryBlastRadius, "", []string{"pkg/sub/client.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery blast radius for pkg/sub/client.py: %v", err)
	}
	foundAppInBlast := false
	for _, n := range blastSub.Nodes {
		if n.ID == "module:app" {
			foundAppInBlast = true
		}
	}
	if !foundAppInBlast {
		t.Fatalf("expected module:app in blast radius of pkg/sub/client.py, got nodes=%+v", blastSub.Nodes)
	}

	impactSub, err := AnalyzeImpact(sbDenied, g, ImpactOptions{
		TargetPaths: []string{"pkg/sub/client.py"},
		MaxDepth:    2,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact for pkg/sub/client.py: %v", err)
	}
	foundAppInImpact := false
	for _, item := range impactSub.RelatedModules.AffectedItems {
		if item == "app" || item == "module:app" || strings.Contains(item, "app") {
			foundAppInImpact = true
		}
	}
	if !foundAppInImpact {
		t.Fatalf("expected module app in AnalyzeImpact RelatedModules.AffectedItems for pkg/sub/client.py, got %+v", impactSub.RelatedModules)
	}

	discIdx := discBuildWorkspaceIndex(sbDenied, g, nil, false)
	appMod := discIdx.modules["app"]
	if appMod == nil {
		t.Fatalf("expected module app in discovery index")
	}
	for _, wantImp := range []string{"pkg/sub", "pkg", "pipeline"} {
		if !discSliceContains(appMod.InternalImports, wantImp) {
			t.Fatalf("expected discovery index app.InternalImports to include %q, got %v", wantImp, appMod.InternalImports)
		}
	}
	// isolated/only_secret.py ONLY imported denied pkg.secret_mod — must NOT fall back to allowed sibling module:pkg!
	if isoMod := discIdx.modules["isolated"]; isoMod != nil && discSliceContains(isoMod.InternalImports, "pkg") {
		t.Fatalf("denied dotted import pkg.secret_mod erroneously fell back to allowed module:pkg in discovery index: %+v", isoMod.InternalImports)
	}

	// 2. Open graph followed by PurgeDeniedPaths + unpurged read-time projection checks.
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f006_py_dotted",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbOpen): %v", err)
	}
	// Note: sbOpen still has sandbox default deny `*secret*`, so also verify exact-file non-default deny `pkg/vault_mod.py`!
	if openRaw, _ := json.Marshal(gOpen); !strings.Contains(string(openRaw), "vault_mod") {
		t.Fatalf("precondition failed: expected vault_mod in open graph before tightening")
	}
	// Inject a synthetic unpurged edge for `import pkg.secret_mod` to test both PurgeDeniedPaths AND read-time rejection.
	unpurgedSecretEdge := makePythonImportEdge("module:isolated", "dep:python:pkg", "isolated/only_secret.py", 0.7, "pkg.secret_mod", "")
	gOpenWithSecret := types.CloneProjectKnowledgeGraph(*gOpen)
	gOpenWithSecret.Edges = append(gOpenWithSecret.Edges, unpurgedSecretEdge)

	// Direct read-time helper MUST reject denied dotted import under sbDenied AND MUST NOT fall back to module:pkg even when pkg/secret_mod.py is absent!
	if resolved, ok := resolvePythonDottedModuleTargetID(sbDenied, unpurgedSecretEdge, g.Nodes, g.Files); ok || resolved != "" {
		t.Fatalf("expected resolvePythonDottedModuleTargetID(sbDenied) to reject pkg.secret_mod, got (%q, %v)", resolved, ok)
	}
	if resolved, ok := resolveExtensionlessModuleTargetID(unpurgedSecretEdge, g.Nodes, g.Files); ok || resolved != "" {
		t.Fatalf("expected resolveExtensionlessModuleTargetID not to fall back to allowed module:pkg for missing/denied pkg.secret_mod, got (%q, %v)", resolved, ok)
	}
	// Unpurged RunQuery under sbDenied must never project module:isolated -> module:pkg.
	blastPkg, err := RunQuery(sbDenied, &gOpenWithSecret, types.QueryBlastRadius, "", []string{"pkg/public.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery blast radius on unpurged graph: %v", err)
	}
	for _, n := range blastPkg.Nodes {
		if n.ID == "module:isolated" {
			t.Fatalf("unpurged denied edge pkg.secret_mod leaked into blast radius of pkg/public.py: %+v", blastPkg.Nodes)
		}
	}

	// PurgeDeniedPaths must strip BOTH pkg.secret_mod and pkg.vault_mod edges while keeping module:pkg and allowed edges!
	gPurged := types.CloneProjectKnowledgeGraph(gOpenWithSecret)
	if purged := PurgeDeniedPaths(&gPurged, sbDenied); purged == 0 {
		t.Fatalf("expected PurgeDeniedPaths to purge denied dotted Python edges")
	}
	if _, hasPkg := gPurged.Nodes["module:pkg"]; !hasPkg {
		t.Fatalf("expected allowed sibling module:pkg to remain after PurgeDeniedPaths")
	}
	purgedRaw, _ := json.Marshal(gPurged)
	for _, forbidden := range []string{"secret_mod", "secret_client", "vault_mod"} {
		if strings.Contains(string(purgedRaw), forbidden) {
			t.Fatalf("denied dotted Python target %q survived PurgeDeniedPaths: %s", forbidden, string(purgedRaw))
		}
	}

	// 3. Legacy persisted graph with collapsed Python edge (no python_spec_provenance) must trigger
	//    re-extraction of app/main.py on the next incremental SyncGraph (without modifying app/main.py on disk).
	legacy := types.CloneProjectKnowledgeGraph(*g)
	if fn, ok := legacy.Nodes["file:app/main.py"]; ok {
		delete(fn.Metadata, "python_spec_provenance")
		legacy.Nodes["file:app/main.py"] = fn
	}
	keptEdges := make([]types.KnowledgeEdge, 0, len(legacy.Edges))
	for _, e := range legacy.Edges {
		if e.FromID == "module:app" && e.ToID == "dep:python:pkg" {
			continue
		}
		keptEdges = append(keptEdges, e)
	}
	keptEdges = append(keptEdges, types.KnowledgeEdge{
		ID:          makeEdgeID(types.EdgeImports, "module:app", "dep:python:pkg"),
		Kind:        types.EdgeImports,
		FromID:      "module:app",
		ToID:        "dep:python:pkg",
		SourcePaths: []string{"app/main.py"},
		Confidence:  0.7,
		Metadata:    map[string]string{"import_path": "pkg.other"},
	})
	legacy.Edges = keptEdges

	gRebuilt, err := SyncGraph(context.Background(), sbDenied, &legacy, SyncOptions{
		WorkspaceHash: "ws_f006_py_dotted",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("incremental SyncGraph from legacy collapsed Python graph: %v", err)
	}
	if !gRebuilt.Complete {
		t.Fatalf("expected Complete=true after rebuilding legacy Python edges")
	}
	var rebuiltSubClient, rebuiltOther bool
	for _, e := range gRebuilt.Edges {
		if e.Tombstoned || e.Kind != types.EdgeImports || e.FromID != "module:app" || e.ToID != "dep:python:pkg" {
			continue
		}
		if e.Metadata["python_spec_provenance"] != pythonSpecProvenanceVersion {
			t.Fatalf("legacy collapsed edge survived rebuild: %+v", e)
		}
		if e.Metadata["import_path"] == "pkg.sub.client.Client" {
			rebuiltSubClient = true
		}
		if e.Metadata["import_path"] == "pkg.other.other_fn" {
			rebuiltOther = true
		}
	}
	if !rebuiltSubClient || !rebuiltOther {
		t.Fatalf("expected legacy Python rebuild to restore both pkg.sub.client and pkg.other edges (sub=%v other=%v), edges=%+v",
			rebuiltSubClient, rebuiltOther, gRebuilt.Edges)
	}

	// Subsequent incremental hint-only sync after rebuild must reuse unchanged app/main.py!
	gHintReuse, err := SyncGraph(context.Background(), sbDenied, gRebuilt, SyncOptions{
		WorkspaceHash: "ws_f006_py_dotted",
		WorkspacePath: ws,
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("hint-only incremental SyncGraph after v2 rebuild: %v", err)
	}
	if !gHintReuse.Files["app/main.py"].HintReused {
		t.Fatalf("expected upgraded v2 app/main.py to be reused on subsequent hint-only sync, got %+v", gHintReuse.Files["app/main.py"])
	}
}

func TestPythonRelativeCrossPackageImportProjectionAndDenyF009(t *testing.T) {
	hasNodeID := func(nodes []types.KnowledgeNode, id string) bool {
		for _, n := range nodes {
			if n.ID == id {
				return true
			}
		}
		return false
	}
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"pkg/__init__.py":              "",
		"pkg/api/__init__.py":          "",
		"pkg/api/handler.py":           "from ..shared import helper\nfrom ..secret_pkg import secret_val\nfrom ..vault_pkg import vault\n\ndef handle():\n    return helper.run()\n",
		"pkg/shared/__init__.py":       "",
		"pkg/shared/helper.py":         "def run():\n    return 42\n",
		"pkg/secret_pkg/__init__.py":   "",
		"pkg/secret_pkg/secret_val.py": "def token():\n    return 'hidden'\n",
		"pkg/vault_pkg/__init__.py":    "",
		"pkg/vault_pkg/vault.py":       "def key():\n    return 'restricted'\n",
		"pkg/cycle_a/__init__.py":      "",
		"pkg/cycle_a/a.py":             "from ..cycle_b import b\n",
		"pkg/cycle_b/__init__.py":      "",
		"pkg/cycle_b/b.py":             "from ..cycle_a import a\n",
	})

	sbDenied := newTestSandbox(t, ws, []string{"*secret*", "pkg/vault_pkg/**"})
	g, err := SyncGraph(context.Background(), sbDenied, nil, SyncOptions{
		WorkspaceHash: "ws_f009_py_rel",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbDenied): %v", err)
	}

	// 1. Stored edge stays intact as a relative self-edge on module:pkg/api with import_path "..shared.helper".
	var foundStoredRel bool
	for _, e := range g.Edges {
		if e.Kind == types.EdgeImports && e.FromID == "module:pkg/api" && e.ToID == "module:pkg/api" && e.Metadata["import_path"] == "..shared.helper" {
			foundStoredRel = true
		}
		if strings.Contains(e.Metadata["import_path"], "secret") {
			t.Fatalf("denied relative Python import leaked into synced graph: %+v", e)
		}
	}
	if !foundStoredRel {
		t.Fatalf("expected stored relative self-edge for ..shared.helper on module:pkg/api, got edges=%+v", g.Edges)
	}

	// 2. Query blast radius on pkg/shared/helper.py reaches module:pkg/api via read-time projection.
	qRes, err := RunQuery(sbDenied, g, types.QueryBlastRadius, "", []string{"pkg/shared/helper.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery blast radius on pkg/shared/helper.py: %v", err)
	}
	if !hasNodeID(qRes.Nodes, "module:pkg/api") {
		t.Fatalf("expected RunQuery blast radius on pkg/shared/helper.py to reach module:pkg/api, got nodes=%+v", qRes.Nodes)
	}

	// 3. AnalyzeImpact on pkg/shared/helper.py surfaces pkg/api in related modules.
	imp, err := AnalyzeImpact(sbDenied, g, ImpactOptions{
		TargetPaths:    []string{"pkg/shared/helper.py"},
		ProposedChange: "Change helper.run signature",
		MaxDepth:       3,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact on pkg/shared/helper.py: %v", err)
	}
	joinedAffected := strings.Join(imp.RelatedModules.AffectedItems, ",")
	if !strings.Contains(joinedAffected, "pkg/api") {
		t.Fatalf("expected AnalyzeImpact related modules to contain pkg/api, got %v", imp.RelatedModules.AffectedItems)
	}

	// 4. Discovery index projects both pkg/api -> pkg/shared and the relative cycle pkg/cycle_a <-> pkg/cycle_b.
	disc, err := RunDiscovery(sbDenied, g, DiscoverOptions{
		MaxOpportunities:      25,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}
	var sawCycle bool
	for _, opp := range append(disc.Opportunities, disc.EvolutionRisks...) {
		if strings.Contains(opp.Title, "cycle") && (strings.Contains(opp.Title, "pkg/cycle_a") || strings.Contains(opp.WhatIsMissing, "pkg/cycle_a")) {
			sawCycle = true
			break
		}
	}
	if !sawCycle {
		t.Fatalf("expected RunDiscovery to detect relative Python cross-package cycle pkg/cycle_a <-> pkg/cycle_b, got opps=%+v", disc.Opportunities)
	}

	// 5. Unpurged denied relative edge (synced under open sandbox, queried under sbDenied) must never project.
	sbOpen := newTestSandbox(t, ws, nil)
	gOpen, err := SyncGraph(context.Background(), sbOpen, nil, SyncOptions{
		WorkspaceHash: "ws_f009_py_rel_open",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(sbOpen): %v", err)
	}
	var vaultRelEdge types.KnowledgeEdge
	var foundVaultRel bool
	for _, e := range gOpen.Edges {
		if e.Kind == types.EdgeImports && e.FromID == "module:pkg/api" && e.Metadata["import_path"] == "..vault_pkg.vault" {
			vaultRelEdge = e
			foundVaultRel = true
			break
		}
	}
	if !foundVaultRel {
		t.Fatalf("expected open graph to contain ..vault_pkg.vault relative edge")
	}
	if resolved, ok := resolveProjectedModuleTargetID(sbDenied, vaultRelEdge, gOpen.Nodes, gOpen.Files); ok || resolved != "" {
		t.Fatalf("expected resolveProjectedModuleTargetID(sbDenied) to reject ..vault_pkg.vault, got (%q, %v)", resolved, ok)
	}
	// Positive control on open graph: reverse blast radius from pkg/vault_pkg/vault.py reaches module:pkg/api,
	// and forward adjacency from module:pkg/api contains module:pkg/vault_pkg under sbOpen.
	qOpenVault, err := RunQuery(sbOpen, gOpen, types.QueryBlastRadius, "", []string{"pkg/vault_pkg/vault.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery(sbOpen) blast radius on pkg/vault_pkg/vault.py: %v", err)
	}
	if !hasNodeID(qOpenVault.Nodes, "module:pkg/api") {
		t.Fatalf("positive control: expected open graph blast radius on pkg/vault_pkg/vault.py to reach module:pkg/api, got %+v", qOpenVault.Nodes)
	}
	_, fwdOpen, _ := buildGraphAdjacency(sbOpen, gOpen)
	sawVaultInOpen := false
	for _, e := range fwdOpen["module:pkg/api"] {
		if e.ToID == "module:pkg/vault_pkg" {
			sawVaultInOpen = true
			break
		}
	}
	if !sawVaultInOpen {
		t.Fatalf("positive control: expected open graph forward adjacency for module:pkg/api to include module:pkg/vault_pkg")
	}
	// Under tighter sbDenied on the unpurged open graph, forward adjacency must omit module:pkg/vault_pkg
	// and reverse blast radius on pkg/vault_pkg/vault.py must fail closed / exclude it.
	_, fwdDenied, _ := buildGraphAdjacency(sbDenied, gOpen)
	for _, e := range fwdDenied["module:pkg/api"] {
		if e.ToID == "module:pkg/vault_pkg" {
			t.Fatalf("denied module:pkg/vault_pkg leaked through unpurged forward adjacency: %+v", e)
		}
	}

	// 6. Python package-over-module precedence (F-001): when BOTH pkg/dual.py and pkg/dual/__init__.py
	// exist and pkg/consumer/use.py runs `from ..dual import VALUE`, Python loads the regular package
	// `pkg/dual/__init__.py`, so projection must terminate at `module:pkg/dual` (NOT `module:pkg`)
	// and reverse blast radius on `pkg/dual/__init__.py` must reach `module:pkg/consumer`.
	wsPrec := t.TempDir()
	writeTestFiles(t, wsPrec, map[string]string{
		"pkg/__init__.py":          "",
		"pkg/dual.py":              "VALUE = 'shadowed_module'\n",
		"pkg/dual/__init__.py":     "VALUE = 'regular_package'\n",
		"pkg/consumer/__init__.py": "",
		"pkg/consumer/use.py":      "from ..dual import VALUE\n",
		"index.js":                 "module.exports = { ok: true };\n",
		"consumer.js":              "const root = require('.');\nmodule.exports = root;\n",
	})
	sbPrec := newTestSandbox(t, wsPrec, nil)
	gPrec, err := SyncGraph(context.Background(), sbPrec, nil, SyncOptions{
		WorkspaceHash: "ws_f009_precedence",
		WorkspacePath: wsPrec,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(wsPrec): %v", err)
	}
	var dualEdge types.KnowledgeEdge
	var foundDualEdge bool
	for _, e := range gPrec.Edges {
		if e.Kind == types.EdgeImports && e.FromID == "module:pkg/consumer" && e.Metadata["import_path"] == "..dual.VALUE" {
			dualEdge = e
			foundDualEdge = true
			break
		}
	}
	if !foundDualEdge {
		t.Fatalf("expected stored relative edge for ..dual.VALUE on module:pkg/consumer, edges=%+v", gPrec.Edges)
	}
	if gotTo, ok := resolveProjectedModuleTargetID(sbPrec, dualEdge, gPrec.Nodes, gPrec.Files); !ok || gotTo != "module:pkg/dual" {
		t.Fatalf("expected ..dual.VALUE with pkg/dual/__init__.py + pkg/dual.py to project to module:pkg/dual, got (%q, %v)", gotTo, ok)
	}
	qDual, err := RunQuery(sbPrec, gPrec, types.QueryBlastRadius, "", []string{"pkg/dual/__init__.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery blast radius on pkg/dual/__init__.py: %v", err)
	}
	if !hasNodeID(qDual.Nodes, "module:pkg/consumer") {
		t.Fatalf("expected blast radius on pkg/dual/__init__.py to reach module:pkg/consumer, got %+v", qDual.Nodes)
	}
	// 7. Root CommonJS `require(".")` self-edge must NOT be misclassified as a Python relative import (F-002).
	_, fwdPrec, _ := buildGraphAdjacency(sbPrec, gPrec)
	sawRootCJS := false
	for _, e := range fwdPrec["module:."] {
		if e.Kind == types.EdgeImports && e.ToID == "module:." && e.Metadata["import_path"] == "." {
			sawRootCJS = true
			break
		}
	}
	if !sawRootCJS {
		t.Fatalf("expected root CommonJS require('.') edge to remain preserved in buildGraphAdjacency, fwd=%+v", fwdPrec["module:."])
	}

	// 8. Module-file shadows namespace directory at base: when pkg/shadowed.py exists alongside
	// a namespace dir pkg/shadowed/helper.py (no pkg/shadowed/__init__.py), `from ..shadowed import helper`
	// loads pkg/shadowed.py (module:pkg), NOT pkg/shadowed/helper.py (module:pkg/shadowed).
	wsShadow := t.TempDir()
	writeTestFiles(t, wsShadow, map[string]string{
		"pkg/__init__.py":          "",
		"pkg/shadowed.py":          "helper = 'from_module_file'\n",
		"pkg/shadowed/helper.py":   "def shadowed_descendant():\n    return 0\n",
		"pkg/consumer/__init__.py": "",
		"pkg/consumer/use.py":      "from ..shadowed import helper\n",
	})
	sbShadow := newTestSandbox(t, wsShadow, nil)
	gShadow, err := SyncGraph(context.Background(), sbShadow, nil, SyncOptions{
		WorkspaceHash: "ws_f009_shadowed_ns",
		WorkspacePath: wsShadow,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph(wsShadow): %v", err)
	}
	var shadowEdge types.KnowledgeEdge
	var foundShadowEdge bool
	for _, e := range gShadow.Edges {
		if e.Kind == types.EdgeImports && e.FromID == "module:pkg/consumer" && e.Metadata["import_path"] == "..shadowed.helper" {
			shadowEdge = e
			foundShadowEdge = true
			break
		}
	}
	if !foundShadowEdge {
		t.Fatalf("expected stored relative edge for ..shadowed.helper on module:pkg/consumer, edges=%+v", gShadow.Edges)
	}
	if gotTo, ok := resolveProjectedModuleTargetID(sbShadow, shadowEdge, gShadow.Nodes, gShadow.Files); !ok || gotTo != "module:pkg" {
		t.Fatalf("expected ..shadowed.helper shadowed by pkg/shadowed.py to project to module:pkg, got (%q, %v)", gotTo, ok)
	}
	qShadowMod, err := RunQuery(sbShadow, gShadow, types.QueryBlastRadius, "", []string{"pkg/shadowed.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery blast radius on pkg/shadowed.py: %v", err)
	}
	if !hasNodeID(qShadowMod.Nodes, "module:pkg/consumer") {
		t.Fatalf("expected reverse blast radius on pkg/shadowed.py to reach module:pkg/consumer, got %+v", qShadowMod.Nodes)
	}
	qShadowDir, err := RunQuery(sbShadow, gShadow, types.QueryBlastRadius, "", []string{"pkg/shadowed/helper.py"}, 2, nil)
	if err != nil {
		t.Fatalf("RunQuery blast radius on shadowed pkg/shadowed/helper.py: %v", err)
	}
	if hasNodeID(qShadowDir.Nodes, "module:pkg/consumer") {
		t.Fatalf("shadowed namespace descendant pkg/shadowed/helper.py must NOT attract module:pkg/consumer, got %+v", qShadowDir.Nodes)
	}
}

func TestSyncGraphGoModLocalReplaceCrossModuleEdge(t *testing.T) {
	// 1. Parser unit checks: accepts single-line & block local replaces; rejects non-local, absolute, and path-escaping targets.
	parsed := ParseGoModLocalReplaces([]byte(`module example.com/root

go 1.24

replace example.com/domain => ./pkg/domain // inline comment
replace (
	example.com/shared v0.0.0 => "./libs/shared"
	example.com/remote => example.com/fork v1.2.3
	example.com/escape => ../outside
	example.com/escape2 => ./pkg/../../outside
	example.com/abs => /etc/passwd
	example.com/win => C:\Windows\System32
)
`))
	wantParsed := map[string]string{
		"example.com/domain": "pkg/domain",
		"example.com/shared": "libs/shared",
	}
	if !reflect.DeepEqual(parsed, wantParsed) {
		t.Fatalf("ParseGoModLocalReplaces() = %+v, want %+v", parsed, wantParsed)
	}

	// 2. End-to-end SyncGraph across a real Go module boundary (root go.mod + pkg/domain/go.mod).
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": `module example.com/root

go 1.24

require example.com/domain v0.0.0

replace example.com/domain => ./pkg/domain
`,
		"pkg/domain/go.mod": `module example.com/domain

go 1.24
`,
		"pkg/domain/order.go": `package domain

type Order struct{ ID string }
`,
		"pkg/domain/subpkg/helper.go": `package subpkg

func Tag() string { return "ok" }
`,
		"cmd/app/main.go": `package main

import (
	domain "example.com/domain"
	"example.com/domain/subpkg"
)

func main() {
	_ = domain.Order{ID: subpkg.Tag()}
}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g1, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_gomod_replace",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil || !g1.Complete {
		t.Fatalf("SyncGraph initial failed: err=%v complete=%v", err, g1.Complete)
	}

	hasEdge := func(g *types.ProjectKnowledgeGraph, fromID, toID, impPath, internal string) bool {
		for _, e := range g.Edges {
			if e.Tombstoned || e.Kind == types.EdgeTombstoned {
				continue
			}
			if e.Kind == types.EdgeImports && e.FromID == fromID && e.ToID == toID &&
				e.Metadata["import_path"] == impPath && e.Metadata["internal"] == internal {
				return true
			}
		}
		return false
	}

	if !hasEdge(g1, "module:cmd/app", "module:pkg/domain", "example.com/domain", "true") {
		t.Fatalf("expected cross-module local replace edge module:cmd/app -> module:pkg/domain, edges=%+v", g1.Edges)
	}
	if !hasEdge(g1, "module:cmd/app", "module:pkg/domain/subpkg", "example.com/domain/subpkg", "true") {
		t.Fatalf("expected cross-module local replace subpackage edge module:cmd/app -> module:pkg/domain/subpkg, edges=%+v", g1.Edges)
	}

	// 3. Removing the replace directive in go.mod invalidates cached .go files and reclassifies as external dep.
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/root\n\ngo 1.24\n",
	})
	g2, err := SyncGraph(context.Background(), sb, g1, SyncOptions{
		WorkspaceHash: "ws_gomod_replace",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil || !g2.Complete {
		t.Fatalf("SyncGraph after removing replace failed: err=%v complete=%v", err, g2.Complete)
	}
	if hasEdge(g2, "module:cmd/app", "module:pkg/domain", "example.com/domain", "true") {
		t.Fatalf("expected internal cross-module edge removed after deleting go.mod replace, edges=%+v", g2.Edges)
	}
	if !hasEdge(g2, "module:cmd/app", "dep:go:example.com/domain", "example.com/domain", "false") {
		t.Fatalf("expected external dep edge after deleting go.mod replace, edges=%+v", g2.Edges)
	}

	// 4. Deny policy on the replaced local directory suppresses the cross-module import edge.
	writeTestFiles(t, ws, map[string]string{
		"go.mod": `module example.com/root

go 1.24

replace example.com/domain => ./pkg/domain
`,
	})
	sbDeny := newTestSandbox(t, ws, []string{"pkg/domain/**"})
	gDeny, err := SyncGraph(context.Background(), sbDeny, nil, SyncOptions{
		WorkspaceHash: "ws_gomod_replace_deny",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph with deny failed: %v", err)
	}
	if hasEdge(gDeny, "module:cmd/app", "module:pkg/domain", "example.com/domain", "true") {
		t.Fatalf("denied replaced directory pkg/domain/** must not appear as import edge")
	}
}
