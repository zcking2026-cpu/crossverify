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
