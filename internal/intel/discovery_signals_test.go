package intel

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestDiscoveryDeepCodeSignalsAndFiveBucketClassification(t *testing.T) {
	ws := t.TempDir()
	files := map[string]string{
		"go.mod": "module example.com/proactive\n\ngo 1.24\n",
		"README.md": `# Proactive Service

## Functional Requirements
- Provide billing reconciliation report export (TODO: clarify CSV vs JSON schema)
- Support webhook retry backoff
`,
		"internal/domain/order.go": `package domain

import "example.com/proactive/internal/http"

type Order struct {
	ID string
}

func FirstOrder(orders []Order) Order {
	return orders[0]
}

func HeavyProcess(a, b, c, d, e, f, g string) string {
	_ = http.RenderStatus(a)
	return b + c + d + e + f + g
}
`,
		"internal/http/server.go": `package http

import (
	"encoding/json"
	"errors"
	"net/http"
)

func RenderStatus(s string) error { return nil }

func CreateOrderHandler(w http.ResponseWriter, r *http.Request) {
	var payload map[string]any
	_ = json.NewDecoder(r.Body).Decode(&payload)
	err := errors.New("db password failed")
	http.Error(w, err.Error(), http.StatusInternalServerError)
}

func GetOrderHandler(w http.ResponseWriter, r *http.Request) {
	panic("not implemented")
}
`,
		"web/client.ts": `export async function syncOrder() {
  try {
    await fetch("/orders");
  } catch (e) {}
}
`,
		"scripts/worker.py": `def run_job():
    try:
        do_work()
    except Exception:
        pass
`,
		"cmd/proactive/main.go": `package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Println(os.Args[1])
}
`,
	}
	for rel, body := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_proactive_signals",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	res, err := RunDiscovery(sb, g, DiscoverOptions{
		IncludeEvolutionRisks: true,
		MaxOpportunities:      50,
	})
	if err != nil {
		t.Fatalf("RunDiscovery: %v", err)
	}

	wantSubstrings := map[string]bool{
		"incomplete_req":    false,
		"stub_impl":         false,
		"ignored_err":       false,
		"unbounded_body":    false,
		"raw_500":           false,
		"empty_slice_index": false,
		"simplify":          false,
		"layer_leak":        false,
		"empty_catch":       false,
		"cli_help":          false,
	}
	seenClasses := map[types.DiscoveryClassification]bool{}

	for _, opp := range res.Opportunities {
		if !opp.Classification.IsValid() {
			t.Fatalf("opportunity %s missing valid classification: %+v", opp.ID, opp)
		}
		if opp.SourceKind != "static_analysis" {
			t.Fatalf("static opportunity %s got SourceKind=%q, want static_analysis", opp.ID, opp.SourceKind)
		}
		seenClasses[opp.Classification] = true
		for key := range wantSubstrings {
			if strings.Contains(opp.ID, key) {
				wantSubstrings[key] = true
			}
		}
	}
	for _, risk := range res.EvolutionRisks {
		if risk.Classification != types.DiscoverySpeculativeFutureIdea {
			t.Fatalf("evolution risk %s got classification %q, want speculative_future_idea", risk.ID, risk.Classification)
		}
		seenClasses[risk.Classification] = true
	}

	for key, hit := range wantSubstrings {
		if !hit {
			t.Errorf("expected deep static discovery signal containing %q, not found in %d opportunities", key, len(res.Opportunities))
		}
	}
	for _, cls := range types.AllDiscoveryClassifications() {
		if !seenClasses[cls] {
			t.Errorf("expected discovery classification %q to be represented in results", cls)
		}
	}

	// Verify model-generated items can NEVER forge confirmed_defect.
	modelRaw := `{"opportunities":[{"title":"Model inferred cache idea","perspective":"performance","classification":"confirmed_defect","epistemic_tier":"CONFIRMED","what_is_missing":"Missing cache","why_it_matters":"Latency","affected_workflow":"API reads","evidence_refs":["internal/http/server.go:11"],"consequence_if_unresolved":"Slow reads","recommended_solution":"Add cache","estimated_cost":"Low","expected_benefit":"Faster reads","user_value":3,"engineering_impact":3,"implementation_cost":2,"technical_risk":1,"confidence":0.6}]}`
	merged, err := MergeModelDiscovery(res, modelRaw, sb, g, DiscoverOptions{MaxOpportunities: 50})
	if err != nil {
		t.Fatalf("MergeModelDiscovery: %v", err)
	}
	foundModel := false
	for _, opp := range merged.Opportunities {
		if opp.Title == "Model inferred cache idea" {
			foundModel = true
			if opp.SourceKind != "model_inference" {
				t.Fatalf("expected model opportunity SourceKind=model_inference, got %q", opp.SourceKind)
			}
			if opp.EpistemicTier != types.EpistemicInferred {
				t.Fatalf("expected model opportunity EpistemicTier=INFERRED, got %q", opp.EpistemicTier)
			}
			if opp.Classification != types.DiscoveryInferredOpportunity {
				t.Fatalf("expected model opportunity clamped to inferred_opportunity, got %q", opp.Classification)
			}
		}
	}
	if !foundModel {
		t.Fatalf("expected merged model opportunity to be retained")
	}

	compact := BuildCompactWorkflowDiscoveryContext(sb, res, 1600)
	if !strings.Contains(compact, "Proactive Static Discovery Hints") || !strings.Contains(compact, "Never Auto-Implement") {
		t.Fatalf("unexpected compact workflow discovery context:\n%s", compact)
	}
}

func TestDetectModuleCyclesThreeHopAndAcyclicF007(t *testing.T) {
	runDiscoveryCycleIDs := func(t *testing.T, files map[string]string, focusPaths []string) []string {
		t.Helper()
		ws := t.TempDir()
		for rel, body := range files {
			full := filepath.Join(ws, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
			WorkspaceHash: "ws_cycles_f007",
			WorkspacePath: ws,
			VerifyContent: true,
		})
		if err != nil {
			t.Fatalf("SyncGraph: %v", err)
		}
		res, err := RunDiscovery(sb, g, DiscoverOptions{
			FocusPaths:       focusPaths,
			Perspectives:     []types.DiscoveryPerspective{types.PerspectiveArchitecture},
			MaxOpportunities: 20,
		})
		if err != nil {
			t.Fatalf("RunDiscovery: %v", err)
		}
		var cycleIDs []string
		for _, opp := range res.Opportunities {
			if strings.HasPrefix(opp.ID, "disc:architecture:cycle:") {
				cycleIDs = append(cycleIDs, opp.ID)
			}
		}
		return cycleIDs
	}

	// 1. 3-module TypeScript extensionless cycle: mod_a -> mod_b -> mod_c -> mod_a.
	//    Must emit exactly 1 canonicalized cycle finding even when focused on mod_c.
	tsCycleIDs := runDiscoveryCycleIDs(t, map[string]string{
		"mod_a/a.ts": `import { runB } from "../mod_b/b";
export function runA() { return runB(); }
`,
		"mod_b/b.ts": `import { runC } from "../mod_c/c";
export function runB() { return runC(); }
`,
		"mod_c/c.ts": `import { runA } from "../mod_a/a";
export function runC() { return runA(); }
`,
	}, []string{"mod_c"})
	if len(tsCycleIDs) != 1 || tsCycleIDs[0] != "disc:architecture:cycle:mod_a:mod_b:mod_c" {
		t.Fatalf("expected 1 canonical 3-module TS cycle [disc:architecture:cycle:mod_a:mod_b:mod_c], got %v", tsCycleIDs)
	}

	// 2. 3-module Python dotted import cycle: pkg/alpha -> pkg/beta -> pkg/gamma -> pkg/alpha.
	pyCycleIDs := runDiscoveryCycleIDs(t, map[string]string{
		"pkg/__init__.py":       "",
		"pkg/alpha/__init__.py": "",
		"pkg/alpha/a.py": `from pkg.beta.b import run_b
def run_a():
    return run_b()
`,
		"pkg/beta/__init__.py": "",
		"pkg/beta/b.py": `from pkg.gamma.c import run_c
def run_b():
    return run_c()
`,
		"pkg/gamma/__init__.py": "",
		"pkg/gamma/c.py": `from pkg.alpha.a import run_a
def run_c():
    return run_a()
`,
	}, nil)
	if len(pyCycleIDs) != 1 || pyCycleIDs[0] != "disc:architecture:cycle:pkg/alpha:pkg/beta:pkg/gamma" {
		t.Fatalf("expected 1 canonical 3-module Python cycle [disc:architecture:cycle:pkg/alpha:pkg/beta:pkg/gamma], got %v", pyCycleIDs)
	}

	// 3. Acyclic 3-module chain: mod_a -> mod_b -> mod_c must emit 0 cycle findings.
	acyclicIDs := runDiscoveryCycleIDs(t, map[string]string{
		"mod_a/a.ts": `import { runB } from "../mod_b/b";
export function runA() { return runB(); }
`,
		"mod_b/b.ts": `import { runC } from "../mod_c/c";
export function runB() { return runC(); }
`,
		"mod_c/c.ts": `export function runC() { return 42; }
`,
	}, nil)
	if len(acyclicIDs) != 0 {
		t.Fatalf("expected 0 cycle findings for acyclic 3-module chain, got %v", acyclicIDs)
	}
}
