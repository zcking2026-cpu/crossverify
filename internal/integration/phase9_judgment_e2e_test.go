package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/eval"
	"crossverify/internal/hook"
	"crossverify/internal/intel"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// TestPhase9E2EProbeCommandHelper acts as an isolated subprocess verify command that records
// a side-effect marker file ONLY when staged command execution is actually reached.
func TestPhase9E2EProbeCommandHelper(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE9_E2E_PROBE_HELPER") != "1" {
		return
	}
	if marker := strings.TrimSpace(os.Getenv("PHASE9_E2E_PROBE_MARKER_FILE")); marker != "" {
		_ = os.WriteFile(marker, []byte("executed"), 0o600)
	}
	os.Exit(0)
}

// TestPhase9E2ELiveCanaryHelper acts as an executable canary subprocess for live coding
// admission/confinement fail-closed checks (must NEVER run when admission is denied).
func TestPhase9E2ELiveCanaryHelper(t *testing.T) {
	dashIdx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			dashIdx = i
			break
		}
	}
	if dashIdx < 0 || dashIdx+2 >= len(os.Args) {
		return
	}
	if os.Args[dashIdx+1] == "canary-marker" {
		_ = os.WriteFile(os.Args[dashIdx+2], []byte("UNCONFINED_EXECUTED"), 0o600)
		os.Exit(0)
	}
}

func p9BoolPtr(v bool) *bool { return &v }

func p9WriteFile(t *testing.T, root, rel, content string) string {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
	return full
}

func p9IsolateEnv(t *testing.T) {
	t.Helper()
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "p9_isolated_config.yaml"))
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(t.TempDir(), "p9_isolated_sessions"))
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	t.Setenv("CROSSVERIFY_STRICT_COMMIT_GATE", "")
	t.Setenv("CROSSVERIFY_PROTECTED_BRANCHES", "")
	t.Setenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES", "")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	t.Setenv("CROSSVERIFY_PRETOOL_FORMAT", "")
}

func p9NewService(t *testing.T, cfg *config.Config, sessionsDir string) (*orchestrator.Service, *session.Store) {
	t.Helper()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("session.NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	multi := engine.NewMultiProviderEngineWithRegistry(cfg, reg.Providers(), pb)
	reg.Register(multi)
	multi.RegisterAliases(reg)
	return orchestrator.New(cfg, store, reg, pb), store
}

func p9WriteChatJSON(w http.ResponseWriter, payload any) {
	b, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "stop",
			"message":       map[string]any{"role": "assistant", "content": string(b)},
		}},
		"usage": map[string]any{"prompt_tokens": 110, "completion_tokens": 80, "total_tokens": 190},
	})
}

func p9OpenAIChatContent(content string, promptTok, compTok int) map[string]any {
	return map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "stop",
			"message":       map[string]any{"role": "assistant", "content": content},
		}},
		"usage": map[string]any{
			"prompt_tokens":     promptTok,
			"completion_tokens": compTok,
			"total_tokens":      promptTok + compTok,
		},
	}
}

func p9OpenAIToolCalls(calls []map[string]any, promptTok, compTok int) map[string]any {
	return map[string]any{
		"choices": []map[string]any{{
			"finish_reason": "tool_calls",
			"message": map[string]any{
				"role":       "assistant",
				"content":    "",
				"tool_calls": calls,
			},
		}},
		"usage": map[string]any{
			"prompt_tokens":     promptTok,
			"completion_tokens": compTok,
			"total_tokens":      promptTok + compTok,
		},
	}
}

func p9AssertOpportunityTenDimensions(t *testing.T, opp types.DiscoveryOpportunity) {
	t.Helper()
	if opp.UserValue < 1 || opp.UserValue > 5 {
		t.Errorf("%s: UserValue out of range [1,5]: %d", opp.ID, opp.UserValue)
	}
	if opp.FunctionalImpact < 1 || opp.FunctionalImpact > 5 {
		t.Errorf("%s: FunctionalImpact out of range [1,5]: %d", opp.ID, opp.FunctionalImpact)
	}
	switch opp.ExistingCapabilityOverlap {
	case "none", "partial", "duplicate":
	default:
		t.Errorf("%s: invalid ExistingCapabilityOverlap %q", opp.ID, opp.ExistingCapabilityOverlap)
	}
	if opp.ImplementationCost < 1 || opp.ImplementationCost > 5 {
		t.Errorf("%s: ImplementationCost out of range [1,5]: %d", opp.ID, opp.ImplementationCost)
	}
	if opp.MaintenanceCost < 1 || opp.MaintenanceCost > 5 {
		t.Errorf("%s: MaintenanceCost out of range [1,5]: %d", opp.ID, opp.MaintenanceCost)
	}
	if opp.TechnicalRisk < 1 || opp.TechnicalRisk > 5 {
		t.Errorf("%s: TechnicalRisk out of range [1,5]: %d", opp.ID, opp.TechnicalRisk)
	}
	if opp.DependencyImpact < 1 || opp.DependencyImpact > 5 {
		t.Errorf("%s: DependencyImpact out of range [1,5]: %d", opp.ID, opp.DependencyImpact)
	}
	if opp.Confidence < 0 || opp.Confidence > 1 {
		t.Errorf("%s: Confidence out of range [0,1]: %v", opp.ID, opp.Confidence)
	}
	switch opp.TimingUrgency {
	case "now", "next_milestone", "defer_until_needed":
	default:
		t.Errorf("%s: invalid TimingUrgency %q", opp.ID, opp.TimingUrgency)
	}
	if strings.TrimSpace(opp.UrgencyRationale) == "" {
		t.Errorf("%s: empty UrgencyRationale", opp.ID)
	}
	if strings.TrimSpace(opp.VerificationMethod) == "" {
		t.Errorf("%s: empty VerificationMethod", opp.ID)
	}
}

func p9AssertImprovementItemTenDimensions(t *testing.T, it types.ImprovementItem) {
	t.Helper()
	if it.UserValue < 1 || it.UserValue > 5 {
		t.Errorf("%s: UserValue out of range [1,5]: %d", it.ID, it.UserValue)
	}
	if it.FunctionalImpact < 1 || it.FunctionalImpact > 5 {
		t.Errorf("%s: FunctionalImpact out of range [1,5]: %d", it.ID, it.FunctionalImpact)
	}
	switch it.ExistingCapabilityOverlap {
	case "none", "partial", "duplicate":
	default:
		t.Errorf("%s: invalid ExistingCapabilityOverlap %q", it.ID, it.ExistingCapabilityOverlap)
	}
	if it.ImplementationCost < 1 || it.ImplementationCost > 5 {
		t.Errorf("%s: ImplementationCost out of range [1,5]: %d", it.ID, it.ImplementationCost)
	}
	if it.MaintenanceCost < 1 || it.MaintenanceCost > 5 {
		t.Errorf("%s: MaintenanceCost out of range [1,5]: %d", it.ID, it.MaintenanceCost)
	}
	if it.TechnicalRisk < 1 || it.TechnicalRisk > 5 {
		t.Errorf("%s: TechnicalRisk out of range [1,5]: %d", it.ID, it.TechnicalRisk)
	}
	if it.DependencyImpact < 1 || it.DependencyImpact > 5 {
		t.Errorf("%s: DependencyImpact out of range [1,5]: %d", it.ID, it.DependencyImpact)
	}
	if it.Confidence < 0 || it.Confidence > 1 {
		t.Errorf("%s: Confidence out of range [0,1]: %v", it.ID, it.Confidence)
	}
	switch it.TimingUrgency {
	case "now", "next_milestone", "defer_until_needed":
	default:
		t.Errorf("%s: invalid TimingUrgency %q", it.ID, it.TimingUrgency)
	}
	if strings.TrimSpace(it.UrgencyRationale) == "" {
		t.Errorf("%s: empty UrgencyRationale", it.ID)
	}
	if strings.TrimSpace(it.VerificationMethod) == "" {
		t.Errorf("%s: empty VerificationMethod", it.ID)
	}
}

func p9SeedAuditSession(t *testing.T, store *session.Store, svc *orchestrator.Service, ws, auditID, findingLoc string) {
	t.Helper()
	now := time.Now().UTC()
	sess := &persistence.Session{
		AuditID:       auditID,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: ws,
		Status:        types.JobCompleted,
		LatestVerdict: types.VerdictFail,
		TotalRounds:   1,
		ReviewerOrder: []string{"rev-openai"},
		CreatedAt:     now,
		UpdatedAt:     now,
		Reviewers: map[string]*persistence.ReviewerState{
			"rev-openai": {
				Model: types.ModelConfig{Alias: "rev-openai", Family: "openai"},
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "Found blocking issue",
					Findings: []types.Finding{{
						ID:         "F-001",
						Severity:   types.SeverityHigh,
						Location:   findingLoc,
						Summary:    "Missing guard in handler",
						Evidence:   "Direct assignment without check",
						MinimalFix: "Add explicit validation check",
						Status:     types.StatusOpen,
					}},
				},
			},
		},
	}
	if err := store.Save(sess); err != nil {
		t.Fatalf("store.Save(%s): %v", auditID, err)
	}
	if _, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:  "list",
		AuditID: auditID,
	}); err != nil {
		t.Fatalf("svc.Findings(list %s): %v", auditID, err)
	}
}

func p9SaveTaskApproval(
	t *testing.T,
	svc *orchestrator.Service,
	ws string,
	auditID string,
	task *types.ImprovementTask,
	originClass string,
	optInOptional bool,
	scopeFiles []string,
) types.TaskApprovalRecord {
	t.Helper()
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	rec, err := svc.ExecutionLeaseStore().SaveTaskApproval(types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  canonWS,
		AuditID:             auditID,
		TaskID:              task.ID,
		TaskRevision:        int(task.Revision),
		AffectedFilesDigest: session.ComputeAffectedFilesDigest(task.AffectedFiles),
		OptInOptional:       optInOptional,
		TaskOriginClass:     originClass,
		ScopeFiles:          scopeFiles,
		ApprovedBy:          "phase9-e2e-operator",
		Reason:              "explicit operator tty approval",
		ApprovedAt:          time.Now().UTC(),
		ExpiresAt:           time.Now().UTC().Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SaveTaskApproval: %v", err)
	}
	return rec
}

func p9DualModelConfig(baseURL string, fixedPerCallUSD float64) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Defaults.AllowSameFamily = false
	cfg.Defaults.AdaptiveProjectReasoning = p9BoolPtr(false)
	cfg.Defaults.ProjectReasoningBudgetUSD = 1.00
	cfg.Providers["mock-google"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               baseURL + "/v1",
		APIKey:                "sk-p9-google-mock",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	cfg.Providers["mock-openai"] = config.ProviderConfig{
		Type:                  config.ProviderTypeOpenAICompat,
		BaseURL:               baseURL + "/v1",
		APIKey:                "sk-p9-openai-mock",
		APIFormat:             config.APIFormatOpenAIChat,
		RequestTimeoutSeconds: 15,
	}
	pricing := &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
	if fixedPerCallUSD > 0 {
		pricing = &types.ModelPricing{FixedPerCallUSD: fixedPerCallUSD}
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "gemini-primary",
			Family:    "google",
			Engine:    "multi-provider",
			Provider:  "mock-google",
			Model:     "gemini-2.5-pro",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   pricing,
		},
		{
			Alias:     "gpt-peer",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mock-openai",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   pricing,
		},
	}
	return cfg
}

// =============================================================================
// Scenario 1: Engineering Opportunity Judgment (10 Dimensions, Duplicate /
//             Overengineering / Deferral Filtering) & Optional / Unclassified
//             Task Pre-Execution Guard (Autonomous Mode, Execute & Resume)
// =============================================================================

func TestPhase9E2EScenario1OpportunityJudgmentAndTaskGuard(t *testing.T) {
	p9IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "p9_s1_ws")
	p9WriteFile(t, ws, "go.mod", "module example.com/p9s1\n\ngo 1.24\n")
	p9WriteFile(t, ws, "app.go", "package app\n\nfunc Run() string {\n\treturn \"v1\"\n}\n")
	p9WriteFile(t, ws, "pkg/reporting/export.go", `package reporting

import "net/http"

type ExportRequest struct {
	Format string
	Limit  int
}

func RegisterExportRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/v1/orders/export", HandleExportOrdersCSV)
}

func HandleExportOrdersCSV(w http.ResponseWriter, r *http.Request) {
	_, _ = w.Write([]byte("id,total\n"))
}

func ExportOrdersCSV(req ExportRequest) ([]byte, error) {
	return []byte("id,total\n"), nil
}
`)
	p9WriteFile(t, ws, "pkg/orders/orders.go", `package orders

type Order struct {
	ID     string
	Amount int
}

func CreateOrder(o Order) Order { return o }
func SummarizeOrder(o Order) int { return o.Amount }
`)
	// Rich internal domain module without HTTP/CLI entrypoint -> static discovery emits
	// disc:product_opportunities:surface:pkg/billing (BucketProductOpportunity).
	p9WriteFile(t, ws, "pkg/billing/invoice.go", `package billing

type Invoice struct {
	ID     string
	Amount int
}

type Receipt struct {
	InvoiceID string
	Paid      bool
}

func CreateInvoice(id string, amount int) Invoice { return Invoice{ID: id, Amount: amount} }
func SettleInvoice(inv Invoice) Receipt { return Receipt{InvoiceID: inv.ID, Paid: true} }
func FormatInvoice(inv Invoice) string { return inv.ID }
`)
	p9WriteFile(t, ws, "pkg/billing/extra.go", "package billing\n\nfunc Extra() string { return \"extra_v1\" }\n")
	p9WriteFile(t, ws, "pkg/billing/extra2.go", "package billing\n\nfunc ExtraTwo() string { return \"extra2_v1\" }\n")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		body := string(raw)

		switch {
		case strings.Contains(body, "# Primary Adjudication"):
			p9WriteChatJSON(w, map[string]any{
				"adjudications": []map[string]any{
					{
						"proposal_id":           "p9_mandatory_fix",
						"disposition":           "accepted",
						"rationale":             "CreateOrder accepts negative amounts in pkg/orders/orders.go:8.",
						"evidence_refs":         []string{"pkg/orders/orders.go:8"},
						"recommendation_bucket": "mandatory_correction",
					},
					{
						"proposal_id":           "p9_speculative_idea",
						"disposition":           "accepted",
						"rationale":             "Speculative currency abstraction retained only in speculative bucket.",
						"evidence_refs":         []string{"pkg/orders/orders.go:3-6"},
						"recommendation_bucket": "speculative_idea",
					},
					{
						"proposal_id":           "p9_dup_export",
						"disposition":           "accepted",
						"rationale":             "ExportOrdersCSV proposal evaluated against KG.",
						"evidence_refs":         []string{"pkg/orders/orders.go:8"},
						"recommendation_bucket": "product_opportunity",
					},
				},
			})
		case strings.Contains(body, "# Cross-Model Discussion"):
			p9WriteChatJSON(w, map[string]any{
				"no_novelty":        true,
				"disagreements":     []any{},
				"refined_proposals": []any{},
			})
		case strings.Contains(body, "Role: primary"):
			p9WriteChatJSON(w, map[string]any{
				"proposals": []map[string]any{
					{
						"id":                        "p9_mandatory_fix",
						"title":                     "Validate non-negative order amount in CreateOrder",
						"perspective":               "reliability",
						"recommendation_bucket":     "mandatory_correction",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "CreateOrder accepts negative amounts.",
						"why_it_matters":            "Negative amounts corrupt order totals.",
						"problem":                   "pkg/orders/orders.go:8 does not validate Order.Amount.",
						"impact_scope":              "pkg/orders/orders.go",
						"why_worth_handling":        "Prevents negative billing totals.",
						"affected_workflow":         "Order creation in pkg/orders/orders.go",
						"consequence_if_unresolved": "Corrupted billing records.",
						"evidence_refs":             []string{"pkg/orders/orders.go:8"},
						"recommended_solution":      "Validate o.Amount > 0 before creating orders.",
						"alternatives":              []string{"Validate at API layer and in CreateOrder"},
						"estimated_cost":            "Low (<0.5 day)",
						"expected_benefit":          "Prevents negative order totals.",
						"potential_side_effects":    []string{"Callers passing zero must update fixtures"},
						"verification_method":       "go test -race ./pkg/orders/...",
						"user_value":                5,
						"functional_impact":         5,
						"engineering_impact":        5,
						"implementation_cost":       1,
						"maintenance_cost":          1,
						"technical_risk":            1,
						"dependency_impact":         1,
						"confidence":                0.92,
					},
					{
						"id":                        "p9_dup_export",
						"title":                     "Add /v1/orders/export endpoint with ExportOrdersCSV handler",
						"perspective":               "product_opportunities",
						"recommendation_bucket":     "product_opportunity",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "Orders package lacks ExportOrdersCSV for /v1/orders/export.",
						"why_it_matters":            "Operators export CSV orders.",
						"problem":                   "No CSV export route inside pkg/orders/orders.go.",
						"impact_scope":              "pkg/orders/orders.go",
						"why_worth_handling":        "Provides order CSV export.",
						"affected_workflow":         "Order reporting export",
						"consequence_if_unresolved": "Missing CSV route in pkg/orders.",
						"evidence_refs":             []string{"pkg/orders/orders.go:8"},
						"recommended_solution":      "Implement ExportOrdersCSV at /v1/orders/export in pkg/orders.",
						"alternatives":              []string{"Reuse pkg/reporting/export.go"},
						"estimated_cost":            "Medium (1 day)",
						"expected_benefit":          "CSV order export.",
						"potential_side_effects":    []string{"Duplicates export route"},
						"verification_method":       "Run HTTP export handler tests.",
						"user_value":                4,
						"functional_impact":         4,
						"engineering_impact":        4,
						"implementation_cost":       3,
						"maintenance_cost":          3,
						"technical_risk":            2,
						"confidence":                0.80,
					},
				},
			})
		case strings.Contains(body, "Role: peer"):
			p9WriteChatJSON(w, map[string]any{
				"proposals": []map[string]any{
					{
						"id":                        "p9_speculative_idea",
						"title":                     "Explore multi-currency settlement abstraction",
						"perspective":               "extensibility",
						"recommendation_bucket":     "speculative_idea",
						"epistemic_tier":            "SPECULATIVE",
						"what_is_missing":           "Order stores integer Amount without currency ISO code.",
						"why_it_matters":            "Future international expansion may need multi-currency.",
						"problem":                   "pkg/orders/orders.go assumes a single currency.",
						"impact_scope":              "pkg/orders/orders.go",
						"why_worth_handling":        "Prepares for potential international rollout.",
						"affected_workflow":         "Future order pricing in pkg/orders/orders.go",
						"consequence_if_unresolved": "Future multi-currency schema update.",
						"evidence_refs":             []string{"pkg/orders/orders.go:3-6"},
						"recommended_solution":      "Consider adding CurrencyCode when multi-currency demand arrives.",
						"alternatives":              []string{"Keep single currency until needed"},
						"estimated_cost":            "Medium (2 days)",
						"expected_benefit":          "Smoother future international expansion.",
						"potential_side_effects":    []string{"Premature complexity before demand"},
						"verification_method":       "Add currency normalization tests when approved.",
						"user_value":                3,
						"functional_impact":         3,
						"engineering_impact":        3,
						"implementation_cost":       2,
						"maintenance_cost":          2,
						"technical_risk":            1,
						"confidence":                0.60,
					},
				},
			})
		default:
			// Discovery model response with duplicate_capability, overengineering, and should_defer candidates.
			p9WriteChatJSON(w, map[string]any{
				"opportunities": []map[string]any{
					{
						"id":                        "model:dup_export",
						"title":                     "Add /v1/orders/export endpoint with ExportOrdersCSV handler",
						"perspective":               "product_opportunities",
						"recommendation_bucket":     "product_opportunity",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "Orders package lacks an ExportOrdersCSV route for /v1/orders/export.",
						"why_it_matters":            "Operators want CSV exports via /v1/orders/export.",
						"affected_workflow":         "Order CSV export reporting workflow.",
						"consequence_if_unresolved": "Operators would lack a CSV route in pkg/orders.",
						"expected_benefit":          "CSV export from orders module.",
						"estimated_cost":            "Medium (1 day).",
						"alternatives":              []string{"Reuse pkg/reporting/export.go", "Add duplicate route in pkg/orders"},
						"potential_side_effects":    []string{"Duplicates existing reporting export logic"},
						"evidence_refs":             []string{"pkg/orders/orders.go:8"},
						"recommended_solution":      "Implement ExportOrdersCSV handler for /v1/orders/export in pkg/orders.",
						"verification_method":       "Run HTTP handler tests for /v1/orders/export.",
						"user_value":                4,
						"functional_impact":         4,
						"engineering_impact":        4,
						"implementation_cost":       3,
						"technical_risk":            2,
						"confidence":                0.80,
					},
					{
						"id":                        "model:overengineered_mesh",
						"title":                     "Replace SummarizeOrder with distributed Kafka CQRS event mesh",
						"perspective":               "architecture",
						"recommendation_bucket":     "valuable_improvement",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "SummarizeOrder computes totals synchronously in memory.",
						"why_it_matters":            "Hypothetical hyper-scale workloads might stream summaries.",
						"affected_workflow":         "Order summary computation in pkg/orders/orders.go.",
						"consequence_if_unresolved": "Totals stay synchronous.",
						"expected_benefit":          "Event-sourced projection pipeline.",
						"estimated_cost":            "High (2+ weeks for Kafka brokers and CQRS projections).",
						"alternatives":              []string{"Keep synchronous SummarizeOrder helper", "Deploy Kafka + CQRS projections"},
						"potential_side_effects":    []string{"Severe operational overhead and eventual consistency bugs"},
						"evidence_refs":             []string{"pkg/orders/orders.go:9"},
						"recommended_solution":      "Deploy Kafka brokers, saga coordinators, and CQRS projections for order totals.",
						"simpler_alternative":       "Keep synchronous SummarizeOrder helper until profiling proves a bottleneck.",
						"verification_method":       "Run distributed event replay benchmark tests.",
						"user_value":                2,
						"functional_impact":         2,
						"engineering_impact":        2,
						"implementation_cost":       5,
						"maintenance_cost":          5,
						"technical_risk":            4,
						"dependency_impact":         4,
						"confidence":                0.60,
					},
					{
						"id":                        "model:defer_pool",
						"title":                     "Pre-optimize Order struct allocation with sync.Pool",
						"perspective":               "performance",
						"recommendation_bucket":     "valuable_improvement",
						"epistemic_tier":            "INFERRED",
						"what_is_missing":           "CreateOrder allocates Order structs on stack/heap instead of sync.Pool.",
						"why_it_matters":            "Future high-throughput spikes might add minor GC overhead.",
						"affected_workflow":         "Order creation allocation path in pkg/orders/orders.go.",
						"consequence_if_unresolved": "Standard Go allocation behavior continues.",
						"expected_benefit":          "Marginal GC reduction under extreme load.",
						"estimated_cost":            "Low-Medium (0.5 day plus benchmark suite).",
						"alternatives":              []string{"Defer pooling until CPU/heap profiling shows GC pressure", "Introduce sync.Pool now"},
						"potential_side_effects":    []string{"Risk of stale struct reuse across requests"},
						"evidence_refs":             []string{"pkg/orders/orders.go:8"},
						"recommended_solution":      "Introduce sync.Pool object pooling once profiling proves GC bottleneck.",
						"simpler_alternative":       "Keep direct value returns and profile under real load before adding sync.Pool.",
						"verification_method":       "Run go test -bench=. -benchmem ./pkg/orders.",
						"timing_urgency":            "defer_until_needed",
						"user_value":                3,
						"functional_impact":         3,
						"engineering_impact":        3,
						"implementation_cost":       2,
						"maintenance_cost":          2,
						"technical_risk":            2,
						"confidence":                0.70,
					},
				},
			})
		}
	}))
	defer srv.Close()

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	markerFile := filepath.Join(t.TempDir(), "s1_probe_marker.txt")
	t.Setenv("GO_WANT_PHASE9_E2E_PROBE_HELPER", "1")
	t.Setenv("PHASE9_E2E_PROBE_MARKER_FILE", markerFile)

	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}

	cfg := p9DualModelConfig(srv.URL, 0)
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cfg.Projects = map[string]config.ProjectConfig{
		normWS: {
			VerifyCommands: map[string]types.VerifyCommand{
				"probe_cmd": {
					Cmd:            []string{exePath, "-test.run=^TestPhase9E2EProbeCommandHelper$"},
					TimeoutSeconds: 15,
					ExecutionSafe:  true,
				},
			},
		},
	}

	sessDir := t.TempDir()
	svc, store := p9NewService(t, cfg, sessDir)

	// Step 1A: `verify_project(action="discover", use_model=true)` populates all 10 candidate dimensions
	// and records explicit FilteredOpportunities for duplicate_capability, overengineering, and should_defer.
	discResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		UseModel:      true,
		Models:        []string{"gemini-primary"},
		CallerFamily:  "anthropic",
		Detail:        "full",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("verify_project(discover): %v", err)
	}
	if len(discResp.Opportunities) == 0 || discResp.DiscoverySummary == nil {
		t.Fatalf("expected non-empty opportunities and DiscoverySummary, got opps=%d sum=%+v", len(discResp.Opportunities), discResp.DiscoverySummary)
	}
	sawProductOppInDisc := false
	for _, opp := range discResp.Opportunities {
		p9AssertOpportunityTenDimensions(t, opp)
		if opp.Bucket == types.BucketProductOpportunity {
			sawProductOppInDisc = true
		}
		if opp.ID == "model:dup_export" || opp.ID == "model:overengineered_mesh" {
			t.Fatalf("rejected/overengineered candidate %s leaked into active Opportunities: %+v", opp.ID, opp)
		}
		if opp.ID == "model:defer_pool" && opp.Disposition != "deferred" {
			t.Fatalf("expected deferred candidate model:defer_pool to be annotated Disposition=deferred, got %+v", opp)
		}
	}
	if !sawProductOppInDisc {
		t.Fatalf("expected BucketProductOpportunity (pkg/billing) in discover Opportunities, got %+v", discResp.Opportunities)
	}
	filteredByID := map[string]types.FilteredOpportunityDecision{}
	for _, fd := range discResp.DiscoverySummary.FilteredOpportunities {
		filteredByID[fd.ID] = fd
	}
	for _, want := range []struct {
		id         string
		reasonCode string
		wantDisp   []string
	}{
		{"model:dup_export", "duplicate_capability", []string{"rejected"}},
		{"model:overengineered_mesh", "overengineering", []string{"rejected", "deferred"}},
		{"model:defer_pool", "should_defer", []string{"deferred"}},
	} {
		fd, ok := filteredByID[want.id]
		if !ok {
			t.Fatalf("expected %s in DiscoverySummary.FilteredOpportunities, got %+v", want.id, discResp.DiscoverySummary.FilteredOpportunities)
		}
		if !slices.Contains(want.wantDisp, fd.Disposition) {
			t.Fatalf("%s disposition=%q, want one of %v", want.id, fd.Disposition, want.wantDisp)
		}
		if !slices.Contains(fd.ReasonCodes, want.reasonCode) {
			t.Fatalf("%s missing reason code %q in %v", want.id, want.reasonCode, fd.ReasonCodes)
		}
		if strings.TrimSpace(fd.Rationale) == "" || strings.TrimSpace(fd.SimplerAlternative) == "" {
			t.Fatalf("%s must have non-empty Rationale and SimplerAlternative, got %+v", want.id, fd)
		}
	}

	// Step 1B: `verify_project(action="improve", deep_mode=true)` populates all 10 dimensions,
	// carries FilteredOpportunities, and excludes BOTH BucketProductOpportunity and BucketSpeculativeIdea from SuggestedTasks!
	impResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		CallerFamily:  "anthropic",
		Detail:        "full",
	}, "claude-code", nil)
	if err != nil {
		t.Fatalf("verify_project(improve --deep): %v", err)
	}
	if impResp.Improvement == nil || !impResp.Improvement.DeepModeExecuted {
		t.Fatalf("expected DeepModeExecuted=true, got %+v", impResp.Improvement)
	}
	sawProductInItems, sawSpeculativeInItems := false, false
	for _, it := range impResp.Improvement.Items {
		p9AssertImprovementItemTenDimensions(t, it)
		if it.Bucket == types.BucketProductOpportunity {
			sawProductInItems = true
		}
		if it.Bucket == types.BucketSpeculativeIdea {
			sawSpeculativeInItems = true
		}
	}
	if !sawProductInItems || !sawSpeculativeInItems {
		t.Fatalf("expected both BucketProductOpportunity (%t) and BucketSpeculativeIdea (%t) in Improvement.Items, got %+v",
			sawProductInItems, sawSpeculativeInItems, impResp.Improvement.Items)
	}
	for _, st := range impResp.Improvement.SuggestedTasks {
		if st.Bucket == types.BucketProductOpportunity || st.Bucket == types.BucketSpeculativeIdea {
			t.Fatalf("SuggestedTasks MUST exclude %s, got %+v", st.Bucket, st)
		}
	}
	if len(impResp.Improvement.SuggestedTasks) == 0 {
		t.Fatalf("expected at least one non-optional SuggestedTask (mandatory_correction), got 0")
	}

	// Step 1C: Seed audit + decision and verify `verify_tasks(action="create")` idempotency conflict
	// on changed Phase 9 classification inputs while preserving exact replay for omitted fields.
	const auditID = "aud_p9_e2e_s1"
	p9SeedAuditSession(t, store, svc, ws, auditID, "app.go:3")
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept fix for F-001",
	})
	if err != nil || decResp.Decision == nil {
		t.Fatalf("Decide(ACCEPT): resp=%+v err=%v", decResp, err)
	}

	baseCreateReq := transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Scoped finding task",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
		IdempotencyKey:   "p9-e2e-create-key-1",
	}
	firstTask, err := svc.Tasks(ctx, baseCreateReq)
	if err != nil || firstTask.Task == nil {
		t.Fatalf("first create task: resp=%+v err=%v", firstTask, err)
	}
	replayTask, err := svc.Tasks(ctx, baseCreateReq)
	if err != nil || !replayTask.Replayed || replayTask.Task.ID != firstTask.Task.ID {
		t.Fatalf("expected exact idempotent replay with omitted Phase 9 fields, got resp=%+v err=%v", replayTask, err)
	}
	mutatedOptReq := baseCreateReq
	mutatedOptReq.OptionalProductOpportunity = true
	if _, err := svc.Tasks(ctx, mutatedOptReq); err == nil || !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict when replaying with changed OptionalProductOpportunity, got %v", err)
	}
	mutatedBucketReq := baseCreateReq
	mutatedBucketReq.RecommendationBucket = types.BucketProductOpportunity
	if _, err := svc.Tasks(ctx, mutatedBucketReq); err == nil || !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict when replaying with changed RecommendationBucket, got %v", err)
	}
	mutatedSourceReq := baseCreateReq
	mutatedSourceReq.SourceOpportunityID = "disc:product_opportunities:surface:pkg/billing"
	if _, err := svc.Tasks(ctx, mutatedSourceReq); err == nil || !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict when replaying with changed SourceOpportunityID, got %v", err)
	}

	assertMarkerAbsent := func(label string) {
		t.Helper()
		if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s: staged command ran BEFORE pre-execution approval gate! marker stat err=%v", label, serr)
		}
	}
	clearMarker := func() { _ = os.Remove(markerFile) }

	// Step 1D (a): Task linked to BucketProductOpportunity source where caller attempts OptionalProductOpportunity=false
	// -> server forces TaskOriginOptionalProductOpportunity -> blocked BEFORE staged commands on BOTH execute AND resume
	// EVEN in autonomous mode until revision- & scope-bound OptInOptional=true approval!
	clearMarker()
	optExecTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditID,
		Title:                      "Expose billing HTTP API",
		SourceOpportunityID:        "disc:product_opportunities:surface:pkg/billing",
		RecommendationBucket:       types.BucketMandatoryCorrection, // caller attempt to downgrade
		OptionalProductOpportunity: false,                           // caller attempt to bypass
		AffectedFiles:              []string{"pkg/billing/invoice.go"},
		VerificationMode:           types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs:           []string{"probe_cmd"},
	})
	if err != nil || optExecTask.Task == nil {
		t.Fatalf("create optional task: resp=%+v err=%v", optExecTask, err)
	}
	if optExecTask.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity ||
		!optExecTask.Task.OptionalProductOpportunity ||
		optExecTask.Task.RecommendationBucket != types.BucketProductOpportunity {
		t.Fatalf("expected server-forced optional_product_opportunity, got %+v", optExecTask.Task)
	}
	// Blocked on execute without approval.
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           optExecTask.Task.ID,
		ExpectedRevision: optExecTask.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/invoice.go",
			Action:  "modify",
			Content: "package billing\n\nfunc FormatInvoice() string { return \"opt_v2\" }\n",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--opt-in-optional") {
		t.Fatalf("expected AWAITING_APPROVAL requiring --opt-in-optional on execute, got %v", err)
	}
	assertMarkerAbsent("optional_execute_no_approval")

	// Still blocked if approval lacks OptInOptional=true.
	p9SaveTaskApproval(t, svc, ws, auditID, optExecTask.Task, types.TaskOriginOptionalProductOpportunity, false, []string{"pkg/billing/invoice.go"})
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           optExecTask.Task.ID,
		ExpectedRevision: optExecTask.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/invoice.go",
			Action:  "modify",
			Content: "package billing\n\nfunc FormatInvoice() string { return \"opt_v2\" }\n",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL when OptInOptional=false, got %v", err)
	}
	assertMarkerAbsent("optional_execute_without_opt_in")

	// Grant revision- & scope-bound OptInOptional=true approval -> execute runs probe_cmd and promotes to IMPLEMENTED.
	time.Sleep(5 * time.Millisecond)
	optApproval := p9SaveTaskApproval(t, svc, ws, auditID, optExecTask.Task, types.TaskOriginOptionalProductOpportunity, true, []string{"pkg/billing/invoice.go"})
	execOptResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           optExecTask.Task.ID,
		ExpectedRevision: optExecTask.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/invoice.go",
			Action:  "modify",
			Content: "package billing\n\nfunc FormatInvoice() string { return \"opt_v2\" }\n",
		}},
	})
	if err != nil || execOptResp.Task == nil || execOptResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected opt-in approved execute to reach IMPLEMENTED, got resp=%+v err=%v", execOptResp, err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected probe_cmd marker after opt-in approval, stat err=%v", serr)
	}
	if !execOptResp.Task.OptionalOpportunityOptInVerified || execOptResp.Task.OptionalOpportunityOptInDigest != optApproval.RecordDigest {
		t.Fatalf("expected persisted opt-in proof, got %+v", execOptResp.Task)
	}

	// Verify optional task resume path in autonomous mode.
	clearMarker()
	optResumeTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditID,
		Title:                      "Resumable billing surface",
		SourceOpportunityID:        "disc:product_opportunities:surface:pkg/billing",
		OptionalProductOpportunity: false,
		AffectedFiles:              []string{"pkg/billing/extra.go"},
		VerificationMode:           types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs:           []string{"probe_cmd"},
	})
	if err != nil || optResumeTask.Task == nil {
		t.Fatalf("create optional resume task: resp=%+v err=%v", optResumeTask, err)
	}
	optPlanned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           optResumeTask.Task.ID,
		ExpectedRevision: optResumeTask.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/extra.go",
			Action:  "modify",
			Content: "package billing\n\nfunc Extra() string { return \"extra_resumed\" }\n",
		}},
		Reason: "stage plan",
	})
	if err != nil || optPlanned.ActiveExecution == nil {
		t.Fatalf("plan optional task: resp=%+v err=%v", optPlanned, err)
	}
	optPaused, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           optPlanned.Task.ID,
		ExpectedRevision: optPlanned.Task.Revision,
		AttemptID:        optPlanned.ActiveExecution.AttemptID,
		Reason:           "pause before resume gate check",
	})
	if err != nil {
		t.Fatalf("pause optional task: %v", err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           optPaused.Task.ID,
		ExpectedRevision: optPaused.Task.Revision,
		AttemptID:        optPlanned.ActiveExecution.AttemptID,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected resume blocked with AWAITING_APPROVAL before staged command, got %v", err)
	}
	assertMarkerAbsent("optional_resume_no_approval")

	p9SaveTaskApproval(t, svc, ws, auditID, optPaused.Task, types.TaskOriginOptionalProductOpportunity, true, []string{"pkg/billing/extra.go"})
	optResumed, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           optPaused.Task.ID,
		ExpectedRevision: optPaused.Task.Revision,
		AttemptID:        optPlanned.ActiveExecution.AttemptID,
	})
	if err != nil || optResumed.Task == nil || optResumed.Task.Status != types.TaskImplemented {
		t.Fatalf("expected approved optional resume to reach IMPLEMENTED, got resp=%+v err=%v", optResumed, err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected probe_cmd marker after approved optional resume, stat err=%v", serr)
	}

	// Step 1D (b): Unlinked free-form task (omitted FindingIDs/DecisionID/SourceOpportunityID -> TaskOriginUnclassifiedAgent)
	// blocked BEFORE staged commands on BOTH execute AND resume EVEN in autonomous mode until TaskApprovalRecord!
	clearMarker()
	unclassExec, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Free-form unlinked refactor",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"probe_cmd"},
	})
	if err != nil || unclassExec.Task == nil || unclassExec.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected unclassified_agent origin on unlinked task, got resp=%+v err=%v", unclassExec, err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           unclassExec.Task.ID,
		ExpectedRevision: unclassExec.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\n\nfunc Run() string { return \"unclass_v2\" }\n",
		}},
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for unclassified execute in autonomous mode, got %v", err)
	}
	assertMarkerAbsent("unclassified_execute_no_approval")

	p9SaveTaskApproval(t, svc, ws, auditID, unclassExec.Task, types.TaskOriginUnclassifiedAgent, false, []string{"app.go"})
	unclassDone, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           unclassExec.Task.ID,
		ExpectedRevision: unclassExec.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\n\nfunc Run() string { return \"unclass_v2\" }\n",
		}},
	})
	if err != nil || unclassDone.Task == nil || unclassDone.Task.Status != types.TaskImplemented {
		t.Fatalf("expected approved unclassified execute to reach IMPLEMENTED, got resp=%+v err=%v", unclassDone, err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected probe_cmd marker after unclassified approval, stat err=%v", serr)
	}

	// Verify unclassified task resume path in autonomous mode.
	clearMarker()
	unclassResTask, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Free-form resumable refactor",
		AffectedFiles:    []string{"pkg/billing/extra2.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"probe_cmd"},
	})
	if err != nil || unclassResTask.Task == nil || unclassResTask.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected unclassified_agent on resumable task, got resp=%+v err=%v", unclassResTask, err)
	}
	unclassPlanned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           unclassResTask.Task.ID,
		ExpectedRevision: unclassResTask.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "pkg/billing/extra2.go",
			Action:  "modify",
			Content: "package billing\n\nfunc ExtraTwo() string { return \"extra2_v2\" }\n",
		}},
		Reason: "stage unclassified plan",
	})
	if err != nil || unclassPlanned.ActiveExecution == nil {
		t.Fatalf("plan unclassified task: resp=%+v err=%v", unclassPlanned, err)
	}
	unclassPaused, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           unclassPlanned.Task.ID,
		ExpectedRevision: unclassPlanned.Task.Revision,
		AttemptID:        unclassPlanned.ActiveExecution.AttemptID,
		Reason:           "pause unclassified task",
	})
	if err != nil {
		t.Fatalf("pause unclassified task: %v", err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           unclassPaused.Task.ID,
		ExpectedRevision: unclassPaused.Task.Revision,
		AttemptID:        unclassPlanned.ActiveExecution.AttemptID,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL on unclassified resume in autonomous mode, got %v", err)
	}
	assertMarkerAbsent("unclassified_resume_no_approval")

	p9SaveTaskApproval(t, svc, ws, auditID, unclassPaused.Task, types.TaskOriginUnclassifiedAgent, false, []string{"pkg/billing/extra2.go"})
	unclassResumed, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           unclassPaused.Task.ID,
		ExpectedRevision: unclassPaused.Task.Revision,
		AttemptID:        unclassPlanned.ActiveExecution.AttemptID,
	})
	if err != nil || unclassResumed.Task == nil || unclassResumed.Task.Status != types.TaskImplemented {
		t.Fatalf("expected approved unclassified resume to reach IMPLEMENTED, got resp=%+v err=%v", unclassResumed, err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected probe_cmd marker after unclassified resume approval, stat err=%v", serr)
	}
}

// =============================================================================
// Scenario 2: Real-World Business Workflow Benchmark (8 Patterns, 4 Languages,
//             7 Detectors, Scoped Abstentions) & Extension-Partition Rigor
// =============================================================================

func TestPhase9E2EScenario2RealWorldBusinessWorkflowBenchmark(t *testing.T) {
	p9IsolateEnv(t)
	ctx := context.Background()

	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")

	rep, err := eval.RunWorkflowAccuracySuite(indDir)
	if err != nil {
		t.Fatalf("RunWorkflowAccuracySuite: %v", err)
	}
	if rep == nil {
		t.Fatal("expected non-nil BusinessWorkflowAccuracyReport")
	}

	builtInCount := 0
	patternKinds := map[string]map[string]int{}
	for _, c := range rep.Cases {
		if c.SourceCohort == "benchmark_suite" {
			builtInCount++
		}
		if c.PatternTag != "" {
			if patternKinds[c.PatternTag] == nil {
				patternKinds[c.PatternTag] = map[string]int{}
			}
			patternKinds[c.PatternTag][c.Kind]++
		}
		if len(c.AbstentionFailures) > 0 {
			t.Fatalf("case %s failed scoped abstention assertions: %v", c.CaseID, c.AbstentionFailures)
		}
	}
	if builtInCount < 24 {
		t.Fatalf("expected >= 24 built-in benchmark cases, got %d", builtInCount)
	}
	if rep.Aggregate.ExternalOSSSlicesEvaluated != 5 {
		t.Fatalf("expected 5 external OSS slices preserved, got %d", rep.Aggregate.ExternalOSSSlicesEvaluated)
	}

	wantPatterns := []string{
		"orm_hook",
		"dependency_injection",
		"async_consumer",
		"cross_service",
		"event_driven",
		"framework_lifecycle",
		"dynamic_routing",
		"cross_language_transaction",
	}
	for _, pat := range wantPatterns {
		counts := patternKinds[pat]
		if counts["positive"] == 0 {
			t.Fatalf("pattern %q missing paired positive control (counts=%+v)", pat, counts)
		}
		if counts["abstention_boundary"]+counts["negative_control"] == 0 {
			t.Fatalf("pattern %q missing clean/abstention control (counts=%+v)", pat, counts)
		}
	}

	// Verify all 4 canonical languages populated in ByLanguage with zero violations.
	for _, lang := range []string{"go", "typescript", "python", "polyglot"} {
		lm, ok := rep.ByLanguage[lang]
		if !ok {
			t.Fatalf("missing ByLanguage entry for %q", lang)
		}
		if lm.TotalCases == 0 {
			t.Fatalf("language %q has 0 cases", lang)
		}
		if lm.AbsenceConfirmedViolations != 0 {
			t.Fatalf("language %q had %d AbsenceConfirmedViolations", lang, lm.AbsenceConfirmedViolations)
		}
		if lm.ScopedSuppressedGapViolations != 0 {
			t.Fatalf("language %q had %d ScopedSuppressedGapViolations", lang, lm.ScopedSuppressedGapViolations)
		}
		if lm.AbstentionAssertionsTotal > 0 && lm.AbstentionAssertionsPassed != lm.AbstentionAssertionsTotal {
			t.Fatalf("language %q failed abstention assertions: %d/%d", lang, lm.AbstentionAssertionsPassed, lm.AbstentionAssertionsTotal)
		}
	}

	// Verify all 7 detectors populated in ByDetector with Precision > 0, FPR == 0, AbsenceConfirmedViolations == 0.
	for _, kind := range types.AllBusinessWorkflowGapKinds() {
		dm, ok := rep.ByDetector[string(kind)]
		if !ok {
			t.Fatalf("missing ByDetector entry for %s", kind)
		}
		if dm.Precision <= 0 {
			t.Fatalf("detector %s Precision=%.3f, want > 0", kind, dm.Precision)
		}
		if dm.FalsePositiveRate != 0 {
			t.Fatalf("detector %s FalsePositiveRate=%.3f, want 0 (FP=%d)", kind, dm.FalsePositiveRate, dm.FP)
		}
		if dm.AbsenceConfirmedViolations != 0 {
			t.Fatalf("detector %s AbsenceConfirmedViolations=%d, want 0", kind, dm.AbsenceConfirmedViolations)
		}
	}

	if rep.AbstentionAssertionsTotal <= 0 || rep.AbstentionAssertionsPassed != rep.AbstentionAssertionsTotal {
		t.Fatalf("expected all abstention assertions passing (>0), got %d/%d", rep.AbstentionAssertionsPassed, rep.AbstentionAssertionsTotal)
	}
	if rep.ScopedSuppressedGapViolations != 0 || rep.Aggregate.AbsenceConfirmedViolations != 0 {
		t.Fatalf("expected 0 scoped/absence violations, got scoped=%d absence=%d",
			rep.ScopedSuppressedGapViolations, rep.Aggregate.AbsenceConfirmedViolations)
	}

	// Extension-partition verification on real temp workspaces:
	// (1) Declarative .proto + DDL .sql -> no blind abstention cliff, workflows capped below CONFIRMED.
	// (2) Executable .sh and SQL trigger .sql -> conservative abstention on D1.
	// (3) Unsupported runtime .rs and .zig -> UnsupportedLanguageFileCount == 2 & conservative abstention.
	const orderGoSrc = `package orders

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
`
	analyzeTempWS := func(t *testing.T, files map[string]string) *types.BusinessWorkflowMap {
		t.Helper()
		dir := t.TempDir()
		p9WriteFile(t, dir, "go.mod", "module example.com/p9ext\n\ngo 1.24\n")
		p9WriteFile(t, dir, "orders/order.go", orderGoSrc)
		for rel, body := range files {
			p9WriteFile(t, dir, rel, body)
		}
		sb, serr := sandbox.New(dir, nil, nil)
		if serr != nil {
			t.Fatalf("sandbox.New: %v", serr)
		}
		g, gerr := intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
			WorkspaceHash: "p9ext_" + filepath.Base(dir),
			WorkspacePath: dir,
			VerifyContent: true,
		})
		if gerr != nil {
			t.Fatalf("SyncGraph: %v", gerr)
		}
		return intel.AnalyzeBusinessWorkflows(sb, g, nil)
	}

	t.Run("declarative_proto_and_ddl_sql", func(t *testing.T) {
		wf := analyzeTempWS(t, map[string]string{
			"proto/order.proto":       "syntax = \"proto3\";\nmessage Order { string id = 1; string status = 2; }\n",
			"migrations/001_init.sql": "CREATE TABLE orders (id TEXT PRIMARY KEY, status TEXT NOT NULL);\n",
		})
		if wf.ScanCoverage == nil {
			t.Fatal("expected ScanCoverage")
		}
		if wf.ScanCoverage.SchemaOrInfraFileCount != 2 || !wf.ScanCoverage.HasUninspectedSchemaOrInfra ||
			wf.ScanCoverage.SchemaOrInfraMayAffectWorkflow || wf.ScanCoverage.UnsupportedLanguageFileCount != 0 || wf.CoverageIncomplete {
			t.Fatalf("unexpected declarative ScanCoverage: %+v incomplete=%t", wf.ScanCoverage, wf.CoverageIncomplete)
		}
		sawD1 := false
		for _, gap := range wf.Gaps {
			if gap.Kind == types.WorkflowGapMissingStateTransition {
				sawD1 = true
				if gap.EpistemicTier == types.EpistemicConfirmed {
					t.Fatalf("D1 absence gap must never be CONFIRMED: %+v", gap)
				}
			}
		}
		if !sawD1 {
			t.Fatalf("expected Go D1 missing_state_transition to still fire alongside declarative .proto/.sql, abstained=%v", wf.AbstainedDetectors)
		}
		for _, flow := range wf.Workflows {
			if flow.EpistemicTier == types.EpistemicConfirmed {
				t.Fatalf("workflow %s must stay below CONFIRMED when SchemaOrInfraFileCount > 0", flow.Entrypoint)
			}
		}
	})

	t.Run("executable_shell_and_sql_trigger_abstain", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			path string
			body string
		}{
			{"shell_script", "scripts/reconcile.sh", "#!/usr/bin/env bash\npsql -c \"UPDATE orders SET status='refunded'\"\n"},
			{"sql_trigger", "db/trigger.sql", "CREATE OR REPLACE TRIGGER trg_refund AFTER UPDATE ON orders BEGIN UPDATE orders SET status='refunded'; END;\n"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				wf := analyzeTempWS(t, map[string]string{tc.path: tc.body})
				if wf.ScanCoverage == nil || !wf.ScanCoverage.SchemaOrInfraMayAffectWorkflow || !wf.CoverageIncomplete {
					t.Fatalf("%s expected SchemaOrInfraMayAffectWorkflow=true and CoverageIncomplete=true, got %+v", tc.name, wf.ScanCoverage)
				}
				for _, g := range wf.Gaps {
					if g.Kind == types.WorkflowGapMissingStateTransition {
						t.Fatalf("%s expected D1 to abstain, got gap=%+v", tc.name, g)
					}
				}
				if !slices.Contains(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
					t.Fatalf("%s expected missing_state_transition in AbstainedDetectors, got %v", tc.name, wf.AbstainedDetectors)
				}
			})
		}
	})

	t.Run("unsupported_runtime_rs_and_zig", func(t *testing.T) {
		wf := analyzeTempWS(t, map[string]string{
			"native/engine.rs": "pub fn settle(id: &str) -> bool { !id.is_empty() }\n",
			"native/calc.zig":  "pub fn add(a: i32, b: i32) i32 { return a + b; }\n",
		})
		if wf.ScanCoverage == nil || wf.ScanCoverage.UnsupportedLanguageFileCount != 2 || !wf.CoverageIncomplete {
			t.Fatalf("expected UnsupportedLanguageFileCount=2 and CoverageIncomplete=true, got %+v", wf.ScanCoverage)
		}
		if !slices.Contains(wf.AbstainedDetectors, string(types.WorkflowGapMissingStateTransition)) {
			t.Fatalf("expected missing_state_transition abstention with unsupported .rs/.zig files, got %v", wf.AbstainedDetectors)
		}
	})
}

// =============================================================================
// Scenario 3: Live Coding Agent 10-Stage E2E, Fail-Closed Admission &
//             Confinement, Shared Async Suite Budget Denial (F-011), and
//             Failure -> Diagnosis -> Iterative Repair -> Confined Pass ->
//             Independent Cross-Family PASS -> KG Update
// =============================================================================

func TestPhase9E2EScenario3LiveCodingAgent10StagesBudgetAndConfinement(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy E2E/benchmark in -short mode; covered by linux-full & ci-full")
	}
	p9IsolateEnv(t)
	ctx := context.Background()

	const buggyInvoiceGo = `package invoice

func CalculateTotal(subtotalCents int, discountPercent int, taxBps int) (int, error) {
	if discountPercent > 100 {
		discountPercent = 100
	}
	discounted := subtotalCents - (subtotalCents*discountPercent)/100
	tax := (discounted * taxBps) / 10000
	return discounted + tax, nil
}
`
	const fixedInvoiceGo = `package invoice

import "errors"

func CalculateTotal(subtotalCents int, discountPercent int, taxBps int) (int, error) {
	if subtotalCents < 0 || discountPercent < 0 || taxBps < 0 {
		return 0, errors.New("invoice inputs must be non-negative")
	}
	if discountPercent > 100 {
		discountPercent = 100
	}
	discounted := subtotalCents - (subtotalCents*discountPercent)/100
	tax := (discounted*taxBps + 5000) / 10000
	return discounted + tax, nil
}
`

	buildLiveCfg := func(hostURL, revURL string, hostPricing, revPricing *types.ModelPricing) *config.Config {
		cfg := config.DefaultConfig()
		cfg.Defaults.AllowSameFamily = false
		cfg.Defaults.MaxTurnsPerRound = 8
		cfg.Defaults.WaitSeconds = 20
		cfg.Providers = map[string]config.ProviderConfig{
			"hostprov": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               hostURL,
				APIKey:                "sk-live-host-mock",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 15,
			},
			"revprov": {
				Type:                  config.ProviderTypeOpenAICompat,
				BaseURL:               revURL,
				APIKey:                "sk-live-rev-mock",
				APIFormat:             config.APIFormatOpenAIChat,
				RequestTimeoutSeconds: 15,
			},
		}
		cfg.Models = []types.ModelConfig{
			{
				Alias:     "host-openai",
				Family:    "openai",
				Engine:    "multi-provider",
				Provider:  "hostprov",
				Model:     "gpt-host-mock",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   hostPricing,
			},
			{
				Alias:     "rev-anthropic",
				Family:    "anthropic",
				Engine:    "multi-provider",
				Provider:  "revprov",
				Model:     "claude-rev-mock",
				APIFormat: config.APIFormatOpenAIChat,
				Pricing:   revPricing,
			},
		}
		return cfg
	}

	// Part A: Fail-closed admission & confinement checks -> Status=="denied", Executed==false, 0 HTTP, 0 subprocesses.
	t.Run("fail_closed_admission_and_confinement", func(t *testing.T) {
		var hostHits, revHits atomic.Int32
		hostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hostHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer hostSrv.Close()
		revSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			revHits.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer revSrv.Close()

		pricing := &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 1.0}
		baseCfg := buildLiveCfg(hostSrv.URL, revSrv.URL, pricing, pricing)
		selfExe, err := os.Executable()
		if err != nil {
			t.Fatalf("os.Executable: %v", err)
		}
		canaryMarker := filepath.Join(t.TempDir(), "canary_never_runs.txt")

		deniedCases := []struct {
			name string
			opts eval.LiveCodingEvalOptions
		}{
			{
				name: "missing_authorize_live_coding",
				opts: eval.LiveCodingEvalOptions{
					AuthorizeLiveCoding:         false,
					EnableLiveRunner:            true,
					BudgetUSD:                   1.0,
					Config:                      baseCfg,
					AllowUnconfinedSubprocesses: true,
				},
			},
			{
				name: "missing_enable_live_runner",
				opts: eval.LiveCodingEvalOptions{
					AuthorizeLiveCoding:         true,
					EnableLiveRunner:            false,
					BudgetUSD:                   1.0,
					Config:                      baseCfg,
					AllowUnconfinedSubprocesses: true,
				},
			},
			{
				name: "non_positive_budget",
				opts: eval.LiveCodingEvalOptions{
					AuthorizeLiveCoding:         true,
					EnableLiveRunner:            true,
					BudgetUSD:                   0,
					Config:                      baseCfg,
					AllowUnconfinedSubprocesses: true,
				},
			},
			{
				name: "external_command_in_budgeted_mode",
				opts: eval.LiveCodingEvalOptions{
					AuthorizeLiveCoding:         true,
					EnableLiveRunner:            true,
					BudgetUSD:                   1.0,
					Config:                      baseCfg,
					ExternalHostCommandMode:     false,
					ExternalHostCommand:         []string{selfExe, "-test.run=^TestPhase9E2ELiveCanaryHelper$", "--", "canary-marker", canaryMarker},
					AllowUnconfinedSubprocesses: true,
				},
			},
			{
				name: "no_sandbox_wrapper_and_no_allow_unconfined",
				opts: eval.LiveCodingEvalOptions{
					AuthorizeLiveCoding:         true,
					EnableLiveRunner:            true,
					BudgetUSD:                   1.0,
					Config:                      baseCfg,
					SandboxWrapper:              nil,
					AllowUnconfinedSubprocesses: false,
				},
			},
		}

		for _, tc := range deniedCases {
			t.Run(tc.name, func(t *testing.T) {
				rep, err := eval.RunLiveCodingEval(ctx, tc.opts)
				if err != nil {
					t.Fatalf("RunLiveCodingEval unexpected err: %v", err)
				}
				if rep == nil || rep.Status != eval.LiveCodingStatusDenied || rep.Executed || rep.Passed || !rep.DependsOnHostCodingAgent || strings.TrimSpace(rep.DenialReason) == "" {
					t.Fatalf("expected denied report with Executed=false, got %+v", rep)
				}
			})
		}
		if hostHits.Load() != 0 || revHits.Load() != 0 {
			t.Fatalf("denied admission must make 0 HTTP calls, got host=%d rev=%d", hostHits.Load(), revHits.Load())
		}
		if _, err := os.Stat(canaryMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("denied admission must spawn 0 subprocesses, canary exists (err=%v)", err)
		}
	})

	// Shared reviewer server factory for Parts B & C.
	newReviewerServer := func(t *testing.T, forceFail bool) (*httptest.Server, *atomic.Int32, *atomic.Bool) {
		t.Helper()
		var (
			hits                atomic.Int32
			sawRunVerifyCmdTool atomic.Bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			var req struct {
				Messages []map[string]any `json:"messages"`
				Tools    []map[string]any `json:"tools"`
			}
			_ = json.Unmarshal(raw, &req)
			for _, td := range req.Tools {
				if fn, ok := td["function"].(map[string]any); ok {
					if name, _ := fn["name"].(string); name == "run_verify_command" {
						sawRunVerifyCmdTool.Store(true)
					}
				}
			}
			hasToolResult := false
			for _, m := range req.Messages {
				if role, _ := m["role"].(string); role == "tool" {
					hasToolResult = true
					break
				}
			}
			w.Header().Set("Content-Type", "application/json")
			lowerBody := strings.ToLower(string(raw))
			if strings.Contains(lowerBody, "analysisbaseline") || strings.Contains(lowerBody, "requirements baseline") {
				baseJSON, _ := json.Marshal(map[string]any{
					"summary": "Invoice calculation requirements",
					"items": []map[string]any{
						{"id": "REQ-001", "title": "Reject negative inputs", "description": "Return error if negative", "class": "EXPLICIT"},
						{"id": "REQ-002", "title": "Clamp discounts > 100%", "description": "Cap discountPercent at 100", "class": "EXPLICIT"},
						{"id": "REQ-003", "title": "Half-up tax rounding", "description": "Use (discounted*taxBps + 5000)/10000", "class": "EXPLICIT"},
					},
				})
				_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(baseJSON), 100, 80))
				return
			}
			if !hasToolResult {
				_ = json.NewEncoder(w).Encode(p9OpenAIToolCalls([]map[string]any{{
					"id":   "call_read_invoice",
					"type": "function",
					"function": map[string]any{
						"name":      "read_file",
						"arguments": `{"path":"invoice.go","start_line":1,"end_line":100}`,
					},
				}}, 100, 30))
				return
			}
			if forceFail {
				failJSON, _ := json.Marshal(map[string]any{
					"verdict": "FAIL",
					"summary": "Found blocking defect",
					"derived_invariants": []map[string]any{{
						"id": "INV-1", "description": "Validate negative inputs", "source_ref": "invoice.go:1-10",
					}},
					"stage1_plan_checks": []map[string]any{{
						"requirement": "Validate negative inputs", "status": "PARTIAL", "evidence": "invoice.go:1-10",
					}},
					"stage2_code_and_tests":      map[string]any{"test_integrity_status": "SOLID", "commands_run": []any{}, "requested_host_commands": []any{}, "findings": []any{}},
					"stage3_security_invariants": map[string]any{"findings": []any{}},
					"findings": []map[string]any{{
						"id": "F-001", "severity": "HIGH", "status": "OPEN", "category": "correctness",
						"location": "invoice.go:5", "evidence": "Missing negative input validation",
						"impact": "Invalid negative totals", "minimal_fix": "Reject negative inputs", "requirement_class": "EXPLICIT",
					}},
				})
				_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(failJSON), 150, 110))
				return
			}
			passJSON, _ := json.Marshal(map[string]any{
				"verdict": "PASS",
				"summary": "All invoice requirements verified and confined tests passed.",
				"derived_invariants": []map[string]any{{
					"id": "INV-1", "description": "CalculateTotal validates inputs, clamps discounts, and rounds half-up", "source_ref": "invoice.go:1-20",
				}},
				"stage1_plan_checks": []map[string]any{{
					"requirement": "Validate negative inputs, clamp discounts, and round tax half-up", "status": "IMPLEMENTED", "evidence": "invoice.go:1-20",
				}},
				"stage2_code_and_tests":      map[string]any{"test_integrity_status": "SOLID", "commands_run": []any{}, "requested_host_commands": []any{}, "findings": []any{}},
				"stage3_security_invariants": map[string]any{"findings": []any{}},
				"findings":                   []any{},
			})
			_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(passJSON), 150, 110))
		}))
		return srv, &hits, &sawRunVerifyCmdTool
	}

	// Part B: Shared Async Suite Budget Admission-Denial (F-011) across StartAudit, Reverify, and Baseline.
	t.Run("shared_async_suite_budget_admission_denial_F011", func(t *testing.T) {
		var hostHits atomic.Int32
		hostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hostHits.Add(1)
			out, _ := json.Marshal(eval.HostCodeOutput{
				Summary: "Fixed invoice.go",
				Edits:   []eval.HostFileEdit{{Path: "invoice.go", Action: "modify", Content: fixedInvoiceGo}},
			})
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(out), 100, 80))
		}))
		defer hostSrv.Close()

		revSrv, revHits, _ := newReviewerServer(t, true)
		defer revSrv.Close()

		fixedPricing := &types.ModelPricing{InputPer1M: 0.001, OutputPer1M: 0.001, FixedPerCallUSD: 0.06}
		cfg := buildLiveCfg(hostSrv.URL, revSrv.URL, fixedPricing, fixedPricing)

		wsDir := t.TempDir()
		for rel, body := range eval.DefaultLiveCodingScenarios()[0].Files {
			p9WriteFile(t, wsDir, rel, body)
		}
		sessDir := t.TempDir()
		mustGit(t, wsDir, sessDir, nil, "init", "-b", "main")
		mustGit(t, wsDir, sessDir, nil, "config", "user.name", "P9 E2E")
		mustGit(t, wsDir, sessDir, nil, "config", "user.email", "p9@example.com")
		mustGit(t, wsDir, sessDir, nil, "add", ".")
		mustGit(t, wsDir, sessDir, nil, "commit", "-m", "base")
		baseSHA := mustGit(t, wsDir, sessDir, nil, "rev-parse", "HEAD")
		p9WriteFile(t, wsDir, "invoice.go", fixedInvoiceGo)

		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		pb := prompts.NewBuilder("")
		multiEng := engine.NewMultiProviderEngine(cfg, pb)
		reg := engine.NewRegistry()
		multiEng.RegisterAliases(reg)
		svc := orchestrator.New(cfg, store, reg, pb)

		// Suite cap $0.10: host generation spends ~$0.06, leaving ~$0.04 < reviewer reservation ~$0.06.
		suiteLedger := engine.NewCostLedger(0.10, nil).SetScope(engine.BudgetScopeSuite)
		hostAdapter, err := multiEng.Providers().ResolveForModel(cfg, cfg.Models[0])
		if err != nil {
			t.Fatalf("ResolveForModel: %v", err)
		}
		hostAgent, err := eval.NewProviderHostCodingAgent(cfg, cfg.Models[0], hostAdapter, suiteLedger)
		if err != nil {
			t.Fatalf("NewProviderHostCodingAgent: %v", err)
		}
		if _, err := hostAgent.GenerateCode(ctx, eval.HostCodeRequest{
			ScenarioID:   "p9_f011",
			Objective:    "fix invoice",
			Requirements: "fix invoice",
			PlanSummary:  "fix invoice.go",
			WorkspaceDir: wsDir,
		}); err != nil {
			t.Fatalf("host GenerateCode expected success within $0.10 cap, got %v", err)
		}
		if hostHits.Load() != 1 {
			t.Fatalf("expected 1 host HTTP call, got %d", hostHits.Load())
		}

		depletedCtx := orchestrator.WithSuiteCostLedger(ctx, suiteLedger)
		depletedCtx = orchestrator.WithSuiteDisableReviewerCommands(depletedCtx, true)

		// 1. Baseline denied with 0 reviewer HTTP calls despite generous CostBudgetUSD=50.0.
		if _, bErr := svc.Baseline(depletedCtx, transport.BaselineRequest{
			Action:           "create",
			WorkspacePath:    wsDir,
			RequirementsText: "Reject negative inputs.",
			CallerFamily:     "openai",
			Models:           []string{"rev-anthropic"},
			CostBudgetUSD:    50.0,
		}, "test-host", nil); !errors.Is(bErr, engine.ErrCostBudgetExceeded) {
			t.Fatalf("Baseline expected ErrCostBudgetExceeded, got %v", bErr)
		}
		if revHits.Load() != 0 {
			t.Fatalf("Baseline made %d reviewer HTTP calls under depleted suite ledger, want 0", revHits.Load())
		}

		// 2. StartAudit denied with 0 reviewer HTTP calls despite generous CostBudgetUSD=50.0.
		waitSecs := 15
		startResp, err := svc.StartAudit(depletedCtx, transport.StartAuditRequest{
			WorkspacePath: wsDir,
			Objective:     "Verify invoice under depleted suite cap",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			DiffBase:      baseSHA,
			CallerFamily:  "openai",
			Models:        []string{"rev-anthropic"},
			CostBudgetUSD: 50.0,
			HostCommandOutputs: []types.HostCommandOutput{{
				Command: "go test ./...", ExitCode: 0, Output: "ok",
			}},
			WaitSeconds: &waitSecs,
		}, "test-host", nil)
		if err != nil {
			t.Fatalf("StartAudit transport err: %v", err)
		}
		for startResp.Status == types.JobRunning {
			startResp, err = svc.GetStatus(ctx, startResp.AuditID, 15, nil)
			if err != nil {
				t.Fatalf("GetStatus: %v", err)
			}
		}
		if startResp.Status != types.JobFailed || !strings.Contains(strings.ToLower(startResp.Error), "budget exceeded") {
			t.Fatalf("StartAudit expected JobFailed budget exceeded, got status=%s err=%q", startResp.Status, startResp.Error)
		}
		if revHits.Load() != 0 {
			t.Fatalf("StartAudit made %d reviewer HTTP calls under depleted suite ledger, want 0", revHits.Load())
		}

		// 3. Reverify denied with 0 NEW reviewer HTTP calls despite generous CostBudgetUSD=50.0.
		setupResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: wsDir,
			Objective:     "Setup FAIL audit for Reverify suite-budget test",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			DiffBase:      baseSHA,
			CallerFamily:  "openai",
			Models:        []string{"rev-anthropic"},
			CostBudgetUSD: 50.0,
			HostCommandOutputs: []types.HostCommandOutput{{
				Command: "go test ./...", ExitCode: 0, Output: "ok",
			}},
			WaitSeconds: &waitSecs,
		}, "test-host", nil)
		if err != nil {
			t.Fatalf("setup StartAudit: %v", err)
		}
		for setupResp.Status == types.JobRunning {
			setupResp, err = svc.GetStatus(ctx, setupResp.AuditID, 15, nil)
			if err != nil {
				t.Fatalf("setup GetStatus: %v", err)
			}
		}
		if setupResp.Status != types.JobCompleted || setupResp.Verdict != types.VerdictFail {
			t.Fatalf("setup audit expected completed FAIL, got status=%s verdict=%s err=%q", setupResp.Status, setupResp.Verdict, setupResp.Error)
		}

		hitsBeforeReverify := revHits.Load()
		revResp, err := svc.Reverify(depletedCtx, transport.ReverifyRequest{
			AuditID:        setupResp.AuditID,
			AuthorResponse: "Fixed negative validation",
			CostBudgetUSD:  50.0,
			HostCommandOutputs: []types.HostCommandOutput{{
				Command: "go test ./...", ExitCode: 0, Output: "ok",
			}},
			WaitSeconds: &waitSecs,
		}, nil)
		if err != nil {
			t.Fatalf("Reverify transport err: %v", err)
		}
		for revResp.Status == types.JobRunning {
			revResp, err = svc.GetStatus(ctx, revResp.AuditID, 15, nil)
			if err != nil {
				t.Fatalf("Reverify GetStatus: %v", err)
			}
		}
		if revResp.Status != types.JobFailed || !strings.Contains(strings.ToLower(revResp.Error), "budget exceeded") {
			t.Fatalf("Reverify expected JobFailed budget exceeded, got status=%s err=%q", revResp.Status, revResp.Error)
		}
		if revHits.Load() != hitsBeforeReverify {
			t.Fatalf("Reverify made %d HTTP calls under depleted suite ledger, want 0", revHits.Load()-hitsBeforeReverify)
		}
	})

	// Part C: Full 10-Stage Controlled-HTTP E2E with ambient secret scrubbing, failure -> diagnosis ->
	// iterative repair -> confined pass -> independent cross-family PASS -> KG sync.
	t.Run("full_10_stage_controlled_http_e2e_with_env_scrubbing", func(t *testing.T) {
		t.Setenv("OPENAI_API_KEY", "sk-p9-live-secret-must-be-scrubbed")
		t.Setenv("GITHUB_TOKEN", "ghp_p9LiveSecretMustBeScrubbed123456")
		t.Setenv("CROSSVERIFY_SECRET_TOKEN", "cv_p9_secret_must_be_scrubbed")

		var (
			hostHits    atomic.Int32
			mu          sync.Mutex
			seenRepairs []string
		)
		hostSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hostHits.Add(1)
			raw, _ := io.ReadAll(r.Body)
			var req struct {
				Messages []map[string]any `json:"messages"`
			}
			_ = json.Unmarshal(raw, &req)
			userText := ""
			for _, m := range req.Messages {
				if role, _ := m["role"].(string); role == "user" {
					userText, _ = m["content"].(string)
				}
			}
			var payload map[string]any
			_ = json.Unmarshal([]byte(userText), &payload)
			phase, _ := payload["phase"].(string)

			w.Header().Set("Content-Type", "application/json")
			switch phase {
			case "plan":
				out, _ := json.Marshal(eval.HostPlanOutput{
					PlanSummary: "Update invoice.CalculateTotal in invoice.go to validate negative inputs, clamp discounts > 100, and round tax half-up.",
					TargetFiles: []string{"invoice.go"},
					Steps:       []string{"Validate negative inputs", "Clamp discountPercent > 100", "Apply half-up tax rounding"},
				})
				_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(out), 120, 45))
			case "generate_code":
				out, _ := json.Marshal(eval.HostCodeOutput{
					Summary: "Initial implementation of invoice.CalculateTotal",
					Edits:   []eval.HostFileEdit{{Path: "invoice.go", Action: "modify", Content: buggyInvoiceGo}},
				})
				_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(out), 200, 120))
			case "diagnose_and_repair":
				obsOut, _ := payload["observed_test_output"].(string)
				mu.Lock()
				seenRepairs = append(seenRepairs, obsOut)
				mu.Unlock()
				out, _ := json.Marshal(eval.HostRepairOutput{
					Diagnosis: "Observed go test FAIL on negative inputs and half-up rounding.",
					RootCause: "Missing negative check and missing +5000 half-up term.",
					Edits:     []eval.HostFileEdit{{Path: "invoice.go", Action: "modify", Content: fixedInvoiceGo}},
				})
				_ = json.NewEncoder(w).Encode(p9OpenAIChatContent(string(out), 240, 150))
			default:
				w.WriteHeader(http.StatusBadRequest)
			}
		}))
		defer hostSrv.Close()

		revSrv, revHits, sawVerifyCmd := newReviewerServer(t, false)
		defer revSrv.Close()

		// Extend the default scenario's test file to ALSO assert ambient secret env scrubbing inside confined `go test`!
		scSpec := eval.DefaultLiveCodingScenarios()[0]
		scFiles := make(map[string]string, len(scSpec.Files)+1)
		for k, v := range scSpec.Files {
			scFiles[k] = v
		}
		scFiles["env_scrub_test.go"] = `package invoice

import (
	"os"
	"testing"
)

func TestConfinedAmbientSecretsScrubbed(t *testing.T) {
	for _, k := range []string{"OPENAI_API_KEY", "GITHUB_TOKEN", "CROSSVERIFY_SECRET_TOKEN"} {
		if v := os.Getenv(k); v != "" {
			t.Fatalf("ambient secret %s leaked into confined go test child process", k)
		}
	}
}
`
		scSpec.Files = scFiles

		pricing := &types.ModelPricing{InputPer1M: 1.0, OutputPer1M: 2.0}
		cfg := buildLiveCfg(hostSrv.URL, revSrv.URL, pricing, pricing)

		rep, err := eval.RunLiveCodingEval(ctx, eval.LiveCodingEvalOptions{
			AuthorizeLiveCoding:         true,
			EnableLiveRunner:            true,
			BudgetUSD:                   2.0,
			HostModelAlias:              "host-openai",
			ReviewerModelAlias:          "rev-anthropic",
			Config:                      cfg,
			AllowUnconfinedSubprocesses: true,
			ExecutionMode:               eval.LiveCodingExecutionModeControlledHTTP,
			MaxRepairIterations:         2,
			Scenarios:                   []eval.LiveCodingScenarioSpec{scSpec},
		})
		if err != nil {
			t.Fatalf("RunLiveCodingEval: %v", err)
		}
		if rep == nil || rep.Status != eval.LiveCodingStatusCompleted || !rep.Executed || !rep.Passed {
			t.Fatalf("expected completed+passed 10-stage report, got %+v", rep)
		}
		if !rep.DependsOnHostCodingAgent || rep.SuiteBudgetContract != eval.SuiteBudgetContractSharedLedger || !rep.BudgetFullyEnforced {
			t.Fatalf("unexpected top-level contract fields: depends=%t contract=%s enforced=%t",
				rep.DependsOnHostCodingAgent, rep.SuiteBudgetContract, rep.BudgetFullyEnforced)
		}
		if sawVerifyCmd.Load() {
			t.Fatalf("reviewer must never be advertised run_verify_command under WithSuiteDisableReviewerCommands(true)")
		}
		if hostHits.Load() != 3 || revHits.Load() < 3 {
			t.Fatalf("expected 3 host calls and >=3 reviewer calls, got host=%d rev=%d", hostHits.Load(), revHits.Load())
		}
		mu.Lock()
		repairCount := len(seenRepairs)
		firstRepairOut := ""
		if repairCount > 0 {
			firstRepairOut = seenRepairs[0]
		}
		mu.Unlock()
		if repairCount != 1 || !strings.Contains(firstRepairOut, "FAIL") {
			t.Fatalf("expected observed go test FAIL fed to DiagnoseAndRepair, got count=%d out=%q", repairCount, firstRepairOut)
		}

		if len(rep.Scenarios) != 1 || len(rep.Scenarios[0].Stages) != 10 {
			t.Fatalf("expected 1 scenario with 10 stages, got %+v", rep.Scenarios)
		}
		sc := rep.Scenarios[0]
		wantStages := []struct {
			name   string
			status string
		}{
			{eval.LiveCodingStageProjectUnderstanding, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageRequirementDiscovery, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageImplementationPlanning, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageCodeGeneration, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageWorkspaceModification, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageTestExecution, eval.LiveCodingStageFailed},
			{eval.LiveCodingStageFailureDiagnosis, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageIterativeRepair, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageIndependentVerification, eval.LiveCodingStagePassed},
			{eval.LiveCodingStageKnowledgeUpdate, eval.LiveCodingStagePassed},
		}
		for i, want := range wantStages {
			got := sc.Stages[i]
			if got.Index != i+1 || got.Name != want.name || got.Status != want.status {
				t.Fatalf("stage %d mismatch: got (%d, %s, %s), want (%d, %s, %s)",
					i+1, got.Index, got.Name, got.Status, i+1, want.name, want.status)
			}
		}
		if sc.FinalSnapshotDigest == "" || sc.ReviewVerifiedSnapshotDigest != sc.FinalSnapshotDigest {
			t.Fatalf("expected exact final snapshot match: final=%q verified=%q", sc.FinalSnapshotDigest, sc.ReviewVerifiedSnapshotDigest)
		}
		if sc.InitialKGDigest == "" || sc.UpdatedKGDigest == "" || sc.InitialKGDigest == sc.UpdatedKGDigest {
			t.Fatalf("expected updated KG digest after repair+decision: init=%q updated=%q", sc.InitialKGDigest, sc.UpdatedKGDigest)
		}
		if sc.DecisionDigest == "" || sc.AuditVerdict != string(types.VerdictPass) {
			t.Fatalf("expected DecisionDigest and PASS verdict, got dec=%q verdict=%q", sc.DecisionDigest, sc.AuditVerdict)
		}

		hm := rep.HostAgentMetrics
		if !hm.MeteredBySuiteLedger || hm.PlanCalls != 1 || hm.GenerationCalls != 1 || hm.DiagnosisCalls != 1 || hm.RepairIterationsTotal != 1 || hm.RepairSuccessRate != 1.0 {
			t.Fatalf("unexpected HostAgentMetrics: %+v", hm)
		}
		om := rep.OrchestrationMetrics
		if om.UnderstandingSucceeded != 1 || om.RequirementsDiscovered < 3 || om.ObservedTestRuns != 2 ||
			om.ObservedFailuresCaught != 1 || om.IndependentReviewPassed != 1 || !om.CrossFamilyEnforced ||
			!om.ReviewerCommandsConfined || om.KnowledgeGraphUpdated != 1 || !om.SuiteBudgetEnforced || om.SuiteBudgetSpentUSD <= 0 {
			t.Fatalf("unexpected OrchestrationMetrics: %+v", om)
		}
	})
}

// =============================================================================
// Scenario 4: Deep Improvement UX — All 7 Explicit ReasoningStatus States,
//             Operator defaults.deep_improve_default + Conflict-First Overrides,
//             and Single-Point Empty/Invalid focus_paths Short-Circuit
// =============================================================================

func TestPhase9E2EScenario4DeepImprovementUXSevenStatesAndFocusOverrides(t *testing.T) {
	p9IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "p9_s4_ws")
	p9WriteFile(t, ws, "go.mod", "module example.com/p9s4\n\ngo 1.24\n")
	p9WriteFile(t, ws, "pkg/leases/lease.go", `package leases

type Manager struct{}

func (m *Manager) Release(id string) error {
	return nil
}
`)
	p9WriteFile(t, ws, "pkg/orders/cancel.go", `package orders

import "example.com/p9s4/pkg/leases"

type Order struct {
	ID     string
	Status string
}

func CancelOrder(o *Order, lm *leases.Manager) error {
	if o == nil {
		return nil
	}
	o.Status = "cancelled"
	_ = lm
	return nil
}
`)

	var (
		mode      atomic.Int32 // 0=ok, 1=secondary_500, 2=all_500
		httpCalls atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		raw, _ := io.ReadAll(r.Body)
		joined := string(raw)
		m := mode.Load()
		if m == 2 {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"upstream provider unavailable"}}`))
			return
		}
		if m == 1 && strings.Contains(joined, "gpt-5.4") {
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":{"message":"secondary provider failed"}}`))
			return
		}
		switch {
		case strings.Contains(joined, "Primary Adjudication"):
			p9WriteChatJSON(w, map[string]any{
				"adjudications": []map[string]any{{
					"proposal_id":           "p_s4_1",
					"disposition":           "accepted",
					"rationale":             "Verified missing lease release in pkg/orders/cancel.go:10-16.",
					"evidence_refs":         []string{"pkg/orders/cancel.go:10-16"},
					"recommendation_bucket": "valuable_improvement",
				}},
			})
		case strings.Contains(joined, "Cross-Model Discussion"):
			p9WriteChatJSON(w, map[string]any{"no_novelty": true, "disagreements": []any{}, "refined_proposals": []any{}})
		case strings.Contains(joined, "Bounded Evidence Rebuttal"):
			p9WriteChatJSON(w, map[string]any{"rebuttals": []any{}})
		case strings.Contains(joined, `"proposals"`) || strings.Contains(joined, "Deep Improvement"):
			id := "p_s4_1"
			title := "Release lease during CancelOrder"
			if strings.Contains(joined, "gpt-5.4") {
				id = "p_s4_2"
				title = "Add unit tests for leases.Manager.Release"
			}
			p9WriteChatJSON(w, map[string]any{
				"proposals": []map[string]any{{
					"id":                     id,
					"title":                  title,
					"perspective":            "reliability",
					"recommendation_bucket":  "valuable_improvement",
					"problem":                "CancelOrder ignores lm",
					"why_worth_handling":     "Avoids leaked leases",
					"impact_scope":           "pkg/orders/cancel.go",
					"recommended_solution":   "Call lm.Release(o.ID) when lm != nil.",
					"alternatives":           []string{"Lease TTL expiration"},
					"estimated_cost":         "low",
					"potential_side_effects": []string{"Handle release error"},
					"verification_method":    "go test ./pkg/orders",
					"evidence_refs":          []string{"pkg/orders/cancel.go:10-16"},
					"epistemic_tier":         "INFERRED",
					"confidence":             0.85,
				}},
			})
		default:
			oppID := "disc_s4_1"
			oppTitle := "Release active lease in CancelOrder"
			if strings.Contains(joined, "gpt-5.4") {
				oppID = "disc_s4_2"
				oppTitle = "Cover leases.Manager.Release edge cases"
			}
			p9WriteChatJSON(w, map[string]any{
				"opportunities": []map[string]any{{
					"id":                   oppID,
					"title":                oppTitle,
					"perspective":          "reliability",
					"what_is_missing":      "CancelOrder discards lm",
					"why_it_matters":       "Active lease remains locked",
					"recommended_solution": "Call lm.Release(o.ID) inside CancelOrder.",
					"evidence_refs":        []string{"pkg/orders/cancel.go:10"},
					"epistemic_tier":       "INFERRED",
					"user_value":           4,
					"engineering_impact":   4,
					"implementation_cost":  2,
					"technical_risk":       1,
					"confidence":           0.85,
				}},
			})
		}
	}))
	defer srv.Close()

	assertStatus := func(t *testing.T, label string, resp *transport.ProjectResponse, want types.ReasoningExecutionStatus) {
		t.Helper()
		if resp == nil {
			t.Fatalf("%s: nil response", label)
		}
		if resp.ReasoningStatus != want || resp.ReasoningStatusLabel != want.Label() || strings.TrimSpace(resp.ReasoningStatusExplanation) == "" {
			t.Fatalf("%s: got (%q, %q, %q), want (%q, %q, non-empty)",
				label, resp.ReasoningStatus, resp.ReasoningStatusLabel, resp.ReasoningStatusExplanation, want, want.Label())
		}
		if resp.DeveloperSummary != nil {
			if resp.DeveloperSummary.ReasoningStatus != want || resp.DeveloperSummary.ReasoningStatusLabel != want.Label() || strings.TrimSpace(resp.DeveloperSummary.ReasoningStatusExplanation) == "" {
				t.Fatalf("%s: DeveloperSummary status mismatch: %+v", label, resp.DeveloperSummary)
			}
		}
		if resp.ModelReasoning != nil && resp.ModelReasoning.ReasoningStatus != want {
			t.Fatalf("%s: ModelReasoning status=%q, want %q", label, resp.ModelReasoning.ReasoningStatus, want)
		}
		if resp.Improvement != nil && resp.Improvement.ReasoningStatus != want {
			t.Fatalf("%s: Improvement status=%q, want %q", label, resp.Improvement.ReasoningStatus, want)
		}
	}

	// Part A: Exercise ALL 7 explicit ReasoningStatus states + static actions (sync, query, invalidate).
	t.Run("all_seven_reasoning_states_and_static_actions", func(t *testing.T) {
		svc2, _ := p9NewService(t, p9DualModelConfig(srv.URL, 0), t.TempDir())

		// 1. Static Only: sync, query, invalidate, and default improve.
		syncResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{Action: transport.ProjectActionSync, WorkspacePath: ws}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("sync: %v", err)
		}
		assertStatus(t, "sync", syncResp, types.ReasoningStatusStaticOnly)

		queryResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionQuery,
			WorkspacePath: ws,
			QueryKind:     types.QueryBlastRadius,
			TargetPaths:   []string{"pkg/orders/cancel.go"},
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("query: %v", err)
		}
		assertStatus(t, "query", queryResp, types.ReasoningStatusStaticOnly)

		invResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{Action: transport.ProjectActionInvalidate, WorkspacePath: ws}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("invalidate: %v", err)
		}
		assertStatus(t, "invalidate", invResp, types.ReasoningStatusStaticOnly)

		impStatic, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("static improve: %v", err)
		}
		assertStatus(t, "static_improve", impStatic, types.ReasoningStatusStaticOnly)

		// 2. Single Model.
		cfg1 := p9DualModelConfig(srv.URL, 0)
		cfg1.Models = cfg1.Models[:1]
		svc1, _ := p9NewService(t, cfg1, t.TempDir())
		singleResp, err := svc1.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
			UseModel:      true,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("single model discover: %v", err)
		}
		assertStatus(t, "single_model", singleResp, types.ReasoningStatusSingleModel)

		// 3. Multi-Model.
		multiResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:         transport.ProjectActionDiscover,
			WorkspacePath:  ws,
			UseModel:       true,
			ReasoningDepth: types.WorkflowDepthDeep,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("multi model discover: %v", err)
		}
		assertStatus(t, "multi_model", multiResp, types.ReasoningStatusMultiModel)

		// 4. Deep Improvement.
		deepResp, err := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("deep improve: %v", err)
		}
		assertStatus(t, "deep_improvement", deepResp, types.ReasoningStatusDeepImprovement)

		// 5a. Degraded (partial provider failure).
		mode.Store(1)
		svcDeg, _ := p9NewService(t, p9DualModelConfig(srv.URL, 0), t.TempDir())
		degResp, err := svcDeg.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:         transport.ProjectActionDiscover,
			WorkspacePath:  ws,
			UseModel:       true,
			ReasoningDepth: types.WorkflowDepthDeep,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("degraded discover: %v", err)
		}
		assertStatus(t, "degraded_provider", degResp, types.ReasoningStatusDegraded)

		// 5b. Degraded with overlapping partial + budget exhaustion precedence (primary succeeds at $0.50,
		//     peer/adjudication hit $0.60 cap -> MUST be Degraded naming budget, NOT Budget Exhausted!).
		mode.Store(0)
		svcPartialBudget, _ := p9NewService(t, p9DualModelConfig(srv.URL, 0.50), t.TempDir())
		partialBudgetResp, err := svcPartialBudget.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			CostBudgetUSD: 0.60,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("partial budget improve: %v", err)
		}
		assertStatus(t, "degraded_partial_budget", partialBudgetResp, types.ReasoningStatusDegraded)
		if !strings.Contains(strings.ToLower(partialBudgetResp.ReasoningStatusExplanation), "budget") {
			t.Fatalf("expected partial+budget Degraded explanation to cite budget cause, got %q", partialBudgetResp.ReasoningStatusExplanation)
		}

		// 6. Provider Unavailable (all providers fail -> 0 stages succeeded).
		mode.Store(2)
		svcUnavail, _ := p9NewService(t, p9DualModelConfig(srv.URL, 0), t.TempDir())
		unavailResp, err := svcUnavail.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("provider unavailable improve: %v", err)
		}
		assertStatus(t, "provider_unavailable", unavailResp, types.ReasoningStatusProviderUnavailable)

		// 7. Budget Exhausted (0 stages succeeded because $0.10 cap fails $0.50 preflight).
		mode.Store(0)
		svcBudget, _ := p9NewService(t, p9DualModelConfig(srv.URL, 0.50), t.TempDir())
		budgetResp, err := svcBudget.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			CostBudgetUSD: 0.10,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("budget exhausted improve: %v", err)
		}
		assertStatus(t, "budget_exhausted", budgetResp, types.ReasoningStatusBudgetExhausted)
	})

	// Part B: defaults.deep_improve_default=true opt-in, overrides, preserved affirmative aliases, and conflict validation.
	t.Run("operator_deep_improve_default_overrides_and_conflicts", func(t *testing.T) {
		mode.Store(0)
		cfgOn := p9DualModelConfig(srv.URL, 0)
		cfgOn.Defaults.DeepImproveDefault = true
		svcOn, _ := p9NewService(t, cfgOn, t.TempDir())

		// Conflict: deep_mode=true + disable_model=true -> validation error.
		if _, err := svcOn.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			DisableModel:  true,
		}, "anthropic-host", nil); err == nil {
			t.Fatalf("expected validation error for deep_mode=true + disable_model=true")
		}

		// Explicit overrides beat defaults.deep_improve_default=true with 0 HTTP calls.
		deepFalseReq := transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws}
		deepFalseReq.SetDeepMode(false)
		useModelFalseReq := transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws}
		useModelFalseReq.SetUseModelExplicitFalse()
		for _, tc := range []struct {
			name string
			req  transport.ProjectRequest
		}{
			{"deep_mode_false", deepFalseReq},
			{"disable_model_true", transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws, DisableModel: true}},
			{"use_model_false", useModelFalseReq},
			{"adaptive_reasoning_false", transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws, AdaptiveReasoning: p9BoolPtr(false)}},
		} {
			before := httpCalls.Load()
			resp, err := svcOn.ProjectWithHost(ctx, tc.req, "anthropic-host", nil)
			if err != nil {
				t.Fatalf("%s unexpected err: %v", tc.name, err)
			}
			if httpCalls.Load() != before {
				t.Fatalf("%s must make 0 HTTP calls, made %d", tc.name, httpCalls.Load()-before)
			}
			assertStatus(t, tc.name, resp, types.ReasoningStatusStaticOnly)
		}

		// Omitted flags with defaults.deep_improve_default=true enable Deep Improvement automatically!
		beforeDef := httpCalls.Load()
		defResp, err := svcOn.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("operator default improve failed: %v", err)
		}
		if httpCalls.Load() <= beforeDef || defResp.Improvement == nil || !defResp.Improvement.DeepModeExecuted {
			t.Fatalf("expected defaults.deep_improve_default=true to execute Deep Improvement")
		}
		assertStatus(t, "operator_default_deep", defResp, types.ReasoningStatusDeepImprovement)

		// Preserved affirmative use_model=true and adaptive_reasoning=true still enable Deep Improvement when deep_mode is omitted & default is false.
		cfgOff := p9DualModelConfig(srv.URL, 0)
		cfgOff.Defaults.DeepImproveDefault = false
		svcOff, _ := p9NewService(t, cfgOff, t.TempDir())
		for _, tc := range []struct {
			name string
			req  transport.ProjectRequest
		}{
			{"use_model_true", transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws, UseModel: true}},
			{"adaptive_reasoning_true", transport.ProjectRequest{Action: transport.ProjectActionImprove, WorkspacePath: ws, AdaptiveReasoning: p9BoolPtr(true)}},
		} {
			resp, err := svcOff.ProjectWithHost(ctx, tc.req, "anthropic-host", nil)
			if err != nil {
				t.Fatalf("%s failed: %v", tc.name, err)
			}
			if resp.Improvement == nil || !resp.Improvement.DeepModeExecuted {
				t.Fatalf("%s expected DeepModeExecuted=true, got %+v", tc.name, resp.Improvement)
			}
			assertStatus(t, tc.name, resp, types.ReasoningStatusDeepImprovement)
		}
	})

	// Part C: Omitted focus_paths positive control vs explicit empty [], blank [""], and all-filtered focus_paths short-circuit.
	t.Run("focus_paths_positive_control_and_short_circuit_guard", func(t *testing.T) {
		mode.Store(0)
		cfg := p9DualModelConfig(srv.URL, 0)
		cfg.Defaults.DeepImproveDefault = true
		cfg.Defaults.AdaptiveProjectReasoning = p9BoolPtr(true)
		svc, _ := p9NewService(t, cfg, t.TempDir())

		// Positive control: omitted focus_paths scans workspace normally.
		posResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionUnderstand,
			WorkspacePath: ws,
			DisableModel:  true,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("positive control understand: %v", err)
		}
		if posResp.Understanding == nil || len(posResp.Understanding.Modules) == 0 {
			t.Fatalf("omitted focus_paths should scan workspace modules, got %+v", posResp.Understanding)
		}
		if posResp.Understanding.BusinessWorkflows != nil && posResp.Understanding.BusinessWorkflows.ScanCoverage != nil &&
			posResp.Understanding.BusinessWorkflows.ScanCoverage.FocusInvalidOrEmpty {
			t.Fatalf("omitted focus_paths must NOT set FocusInvalidOrEmpty=true")
		}

		// Negative controls: explicit empty [], blank [""], and all-filtered ([".env"], ["../outside.go"]).
		invalidFocusCases := []struct {
			name  string
			paths []string
		}{
			{"explicit_empty", []string{}},
			{"blank_entry", []string{""}},
			{"all_filtered_sensitive", []string{".env"}},
			{"all_filtered_traversal", []string{"../outside.go"}},
		}
		for _, fc := range invalidFocusCases {
			for _, action := range []string{
				transport.ProjectActionUnderstand,
				transport.ProjectActionDiscover,
				transport.ProjectActionImpact,
				transport.ProjectActionImprove,
			} {
				before := httpCalls.Load()
				req := transport.ProjectRequest{
					Action:         action,
					WorkspacePath:  ws,
					FocusPaths:     fc.paths,
					FocusSpecified: true,
					TaskType:       types.TaskArchitectureReview,
					Objective:      "Scoped audit",
				}
				if action == transport.ProjectActionImprove {
					req.DeepMode = true
				} else {
					req.UseModel = true
				}
				if action == transport.ProjectActionImpact {
					req.TargetPaths = []string{"pkg/orders/cancel.go"}
				}
				resp, err := svc.ProjectWithHost(ctx, req, "anthropic-host", nil)
				if err != nil {
					t.Fatalf("%s/%s unexpected err: %v", action, fc.name, err)
				}
				if httpCalls.Load() != before {
					t.Fatalf("%s/%s must short-circuit with 0 HTTP calls, made %d", action, fc.name, httpCalls.Load()-before)
				}
				if resp.WorkflowPlan != nil {
					t.Fatalf("%s/%s must short-circuit BEFORE planning, got WorkflowPlan=%+v", action, fc.name, resp.WorkflowPlan)
				}
				assertStatus(t, action+"_"+fc.name, resp, types.ReasoningStatusStaticOnly)
				if action == transport.ProjectActionUnderstand {
					if resp.Understanding == nil || len(resp.Understanding.Modules) != 0 ||
						resp.Understanding.BusinessWorkflows == nil || !resp.Understanding.BusinessWorkflows.CoverageIncomplete ||
						resp.Understanding.BusinessWorkflows.ScanCoverage == nil || !resp.Understanding.BusinessWorkflows.ScanCoverage.FocusInvalidOrEmpty {
						t.Fatalf("understand/%s expected CoverageIncomplete=true, FocusInvalidOrEmpty=true, 0 modules, got %+v", fc.name, resp.Understanding)
					}
				}
				if action == transport.ProjectActionImprove {
					if resp.Improvement == nil || resp.Improvement.DeepModeExecuted || len(resp.Improvement.Items) != 0 {
						t.Fatalf("improve/%s expected 0 items and DeepModeExecuted=false, got %+v", fc.name, resp.Improvement)
					}
				}
			}
		}
	})
}

// =============================================================================
// Scenario 5: Decision Quality Compatibility (Legacy 9-Row TradeoffComparison +
//             9-Dimension JudgmentComparison), Frozen Pre-Phase-9 Digest &
//             Tamper Detection, AcceptedRecommendationReasons, and Cross-Session
//             Rejection Suppression Until Live Code Changes
// =============================================================================

func TestPhase9E2EScenario5DecisionQualityCompatibilityAndRejectionSuppression(t *testing.T) {
	p9IsolateEnv(t)
	ctx := context.Background()

	ws := filepath.Join(t.TempDir(), "p9_s5_ws")
	p9WriteFile(t, ws, "go.mod", "module example.com/p9s5\n\ngo 1.24\n")
	p9WriteFile(t, ws, "pkg/orders/cancel.go", `package orders

type Order struct {
	ID     string
	Status string
}

func CancelOrder(o *Order) error {
	if o == nil {
		return nil
	}
	o.Status = "cancelled"
	return nil
}
`)

	cfg := config.DefaultConfig()
	svc, store := p9NewService(t, cfg, t.TempDir())
	const auditID = "aud_p9_e2e_s5"
	p9SeedAuditSession(t, store, svc, ws, auditID, "pkg/orders/cancel.go:8")

	// Part A: TradeoffComparison (legacy 9 rows) + JudgmentComparison (Phase 9 9 rows) + AcceptedRecommendationReasons.
	startResp, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Order cancellation guard architecture",
		FindingIDs: []string{"F-001"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option A: Inline guard helper",
			Summary:       "Add in-process guard with zero migration",
			Approach:      "Guard CancelOrder directly",
			AffectedFiles: []string{"pkg/orders/cancel.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  5,
					UserExperience:          3,
					UserImpact:              5, // explicit Phase 9 override over UserExperience=3
					Simplicity:              5,
					LongTermComplexity:      5,
					Maintainability:         5,
					Performance:             5,
					Reliability:             5,
					Compatibility:           5,
					Extensibility:           4,
					ImplementationCost:      1,
					LongTermOperationalCost: 1,
					OperationalCost:         5,
					MigrationRequirements:   5,
					Reversibility:           5,
					EvidenceQuality:         4,
				},
				ExistingAlternativesConsidered: []string{"Reuse existing order validator"},
				MigrationPlan:                  "Zero schema migration required.",
				ReversibilityNotes:             "Single commit revert.",
				EvidenceUncertaintySummary:     "Verified call sites; load latency inferred.",
				SupportingEvidence:             []string{"pkg/orders/cancel.go:8"},
				Confidence:                     0.90,
			},
		},
	}, nil)
	if err != nil || len(startResp.Proposals) == 0 {
		t.Fatalf("Discuss start: resp=%+v err=%v", startResp, err)
	}
	propA := startResp.Proposals[len(startResp.Proposals)-1].ID
	threadID := startResp.Thread.ID

	counterResp, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: threadID,
		Stance:   "COUNTER",
		Message:  "Compare external validation microservice",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option B: External validation service",
			Summary:       "Extract validator into standalone service",
			Approach:      "Deploy gRPC validation microservice",
			AffectedFiles: []string{"pkg/orders/cancel.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  5,
					UserExperience:          4, // UserImpact omitted -> falls back to UserExperience=4!
					Simplicity:              2,
					LongTermComplexity:      2,
					Maintainability:         3,
					Performance:             3,
					Reliability:             3,
					Compatibility:           3,
					Extensibility:           5,
					ImplementationCost:      5,
					LongTermOperationalCost: 4,
					OperationalCost:         2,
					MigrationRequirements:   2,
					Reversibility:           2,
					EvidenceQuality:         2,
				},
				ExistingAlternativesConsidered: []string{"Existing validator", "Shared Go package", "HTTP middleware"},
				MigrationPlan:                  "Requires dual-write cutover.",
				ReversibilityNotes:             "Requires service drain and flag rollback.",
				EvidenceUncertaintySummary:     "High tail-latency uncertainty.",
				SupportingEvidence:             []string{"pkg/orders/cancel.go:8"},
				Confidence:                     0.55,
			},
		},
	}, nil)
	if err != nil || len(counterResp.Proposals) < 2 {
		t.Fatalf("Discuss counter: resp=%+v err=%v", counterResp, err)
	}
	propB := counterResp.Proposals[len(counterResp.Proposals)-1].ID

	decReq := transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		ThreadID:                threadID,
		FindingIDs:              []string{"F-001"},
		ProposalIDs:             []string{propA},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Option A keeps long-term complexity low and is immediately reversible.",
		AcceptedRecommendations: []string{"inline-guard-helper"},
		AcceptedRecommendationReasons: map[string]string{
			"inline-guard-helper": "Simple, reversible, and zero infrastructure migration.",
		},
		RejectedAlternatives: []string{"External validation service"},
		RejectedAlternativeReasons: map[string]string{
			"External validation service": "High operational overhead and migration cost.",
		},
		IdempotencyKey: "p9-e2e-decide-key-1",
	}
	decResp, err := svc.Decide(ctx, decReq)
	if err != nil || decResp.Decision == nil || decResp.DecisionBrief == nil {
		t.Fatalf("Decide record: resp=%+v err=%v", decResp, err)
	}

	// Verify idempotency conflict when mutating new Phase 9 persisted fields on replay!
	evalDecReq := transport.DecideRequest{
		Action:    "record",
		AuditID:   auditID,
		Outcome:   types.DecisionAccept,
		Rationale: "Phase 9 evaluation fingerprint check.",
		Evaluation: &types.AlternativeEvaluation{
			Dimensions:    types.AlternativeDimensionScores{Simplicity: 5, Reversibility: 5},
			MigrationPlan: "Zero schema migration required.",
			Confidence:    0.90,
		},
		IdempotencyKey: "p9-e2e-decide-eval-key-2",
	}
	if _, err := svc.Decide(ctx, evalDecReq); err != nil {
		t.Fatalf("Decide(eval baseline): %v", err)
	}
	mutDecReq := evalDecReq
	mutDecReq.Evaluation = types.CloneAlternativeEvaluation(evalDecReq.Evaluation)
	mutDecReq.Evaluation.MigrationPlan = "Requires dual-write cutover"
	if _, err := svc.Decide(ctx, mutDecReq); err == nil || !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on mutated MigrationPlan, got %v", err)
	}

	// Verify AcceptedRecommendationReasons persisted & reloaded + surfaced on DecisionBrief.
	if got := decResp.DecisionBrief.AcceptedRecommendationReasons["inline-guard-helper"]; !strings.Contains(got, "reversible") {
		t.Fatalf("missing AcceptedRecommendationReasons on DecisionBrief: %+v", decResp.DecisionBrief.AcceptedRecommendationReasons)
	}
	reloaded, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: decResp.Decision.ID,
	})
	if err != nil || !reflect.DeepEqual(reloaded.Decision.AcceptedRecommendationReasons, decResp.Decision.AcceptedRecommendationReasons) {
		t.Fatalf("reloaded AcceptedRecommendationReasons mismatch: got=%+v err=%v", reloaded, err)
	}

	// Verify legacy 9-row TradeoffComparison exact order.
	wantLegacy := []string{
		"correctness",
		"functional_completeness",
		"simplicity",
		"maintainability",
		"extensibility",
		"performance",
		"compatibility",
		"operational_cost",
		"implementation_effort",
	}
	if len(decResp.DecisionBrief.TradeoffComparison) != len(wantLegacy) {
		t.Fatalf("TradeoffComparison len=%d, want %d", len(decResp.DecisionBrief.TradeoffComparison), len(wantLegacy))
	}
	for i, want := range wantLegacy {
		if decResp.DecisionBrief.TradeoffComparison[i].Dimension != want {
			t.Fatalf("TradeoffComparison[%d]=%q, want %q", i, decResp.DecisionBrief.TradeoffComparison[i].Dimension, want)
		}
	}

	// Verify 9-row Phase 9 JudgmentComparison exact order & semantics.
	wantJudgment := []string{
		"existing_alternatives",
		"simplicity",
		"long_term_complexity",
		"operational_cost",
		"user_impact",
		"compatibility",
		"migration_requirements",
		"reversibility",
		"evidence_and_uncertainty",
	}
	jRows := decResp.DecisionBrief.JudgmentComparison
	if len(jRows) != len(wantJudgment) {
		t.Fatalf("JudgmentComparison len=%d, want %d", len(jRows), len(wantJudgment))
	}
	jByDim := map[string]types.DimensionComparisonRow{}
	for i, want := range wantJudgment {
		if jRows[i].Dimension != want {
			t.Fatalf("JudgmentComparison[%d]=%q, want %q", i, jRows[i].Dimension, want)
		}
		jByDim[want] = jRows[i]
	}
	if ea := jByDim["existing_alternatives"]; ea.LeadingProposalID != "" || len(ea.ScoresByProposal) != 0 ||
		!strings.Contains(ea.TradeoffNote, "Reuse existing order validator") || !strings.Contains(ea.TradeoffNote, "Shared Go package") {
		t.Fatalf("existing_alternatives must be strictly unscored with alternatives listed, got %+v", ea)
	}
	if ui := jByDim["user_impact"]; ui.ScoresByProposal[propA] != 5 || ui.ScoresByProposal[propB] != 4 || ui.LeadingProposalID != propA {
		t.Fatalf("user_impact expected propA=5, propB=4 (UserExperience fallback), leader=propA; got %+v", ui)
	}
	for _, dim := range []string{"long_term_complexity", "migration_requirements", "reversibility", "evidence_and_uncertainty"} {
		if jByDim[dim].LeadingProposalID != propA {
			t.Fatalf("dimension %s expected 5=most-favorable winner %s, got %+v", dim, propA, jByDim[dim])
		}
	}

	// Part B: Frozen pre-Phase-9 DecisionRecord digest compatibility & mutation sensitivity.
	frozenNow := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	prePhase9 := types.DecisionRecord{
		ID:                          "dec_frozen_pre9",
		AuditID:                     "aud_frozen_pre9",
		ThreadID:                    "thr_9",
		FindingIDs:                  []string{"F-2", "F-1"},
		ProposalIDs:                 []string{"prop_b", "prop_a"},
		ProposalDispositions:        map[string]string{"prop_a": "ACCEPTED", "prop_b": "REJECTED"},
		Outcome:                     types.DecisionPartialAccept,
		Rationale:                   "Keep additive contract.",
		AcceptedRisks:               []string{"risk_1"},
		AcceptedRecommendations:     []string{"rec_1"},
		RejectedAlternatives:        []string{"alt_1"},
		SnapshotSHA:                 "snap_pre9",
		SnapshotFormat:              "workspace_fingerprint_v2",
		RequirementBaselineCaptured: true,
		CodeInventorySHA256:         "inv_pre9",
		Evaluation: &types.AlternativeEvaluation{
			Dimensions: types.AlternativeDimensionScores{
				Maintainability:      5,
				Correctness:          5,
				Simplicity:           4,
				OperationalCost:      4,
				ImplementationEffort: 4,
			},
			SupportingEvidence: []string{"ev_b", "ev_a"},
			Advantages:         []string{"zero downtime"},
			Confidence:         0.9,
		},
		Author:    "primary",
		CreatedAt: frozenNow,
	}
	wantFrozenJSON := `{"id":"dec_frozen_pre9","audit_id":"aud_frozen_pre9","thread_id":"thr_9","finding_ids":["F-1","F-2"],"proposal_ids":["prop_a","prop_b"],"proposal_dispositions":{"prop_a":"ACCEPTED","prop_b":"REJECTED"},"outcome":"PARTIAL_ACCEPT","rationale":"Keep additive contract.","accepted_risks":["risk_1"],"accepted_recommendations":["rec_1"],"rejected_alternatives":["alt_1"],"snapshot_sha":"snap_pre9","snapshot_format":"workspace_fingerprint_v2","requirement_baseline_captured":true,"code_inventory_sha256":"inv_pre9","evaluation":{"dimensions":{"maintainability":5,"correctness":5,"simplicity":4,"operational_cost":4,"implementation_effort":4},"supporting_evidence":["ev_a","ev_b"],"advantages":["zero downtime"],"confidence":0.9},"author":"primary","record_digest":"","created_at":"2026-12-08T12:00:00Z"}`
	wantFrozenDigest := types.SHA256Hex([]byte(wantFrozenJSON))
	gotFrozenDigest, err := types.ComputeDecisionRecordDigest(prePhase9)
	if err != nil || gotFrozenDigest != wantFrozenDigest {
		t.Fatalf("frozen pre-Phase-9 digest mismatch: got=%s want=%s err=%v", gotFrozenDigest, wantFrozenDigest, err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*types.DecisionRecord)
	}{
		{"LongTermComplexity", func(r *types.DecisionRecord) { r.Evaluation.Dimensions.LongTermComplexity = 5 }},
		{"UserImpact", func(r *types.DecisionRecord) { r.Evaluation.Dimensions.UserImpact = 5 }},
		{"MigrationRequirements", func(r *types.DecisionRecord) { r.Evaluation.Dimensions.MigrationRequirements = 5 }},
		{"Reversibility", func(r *types.DecisionRecord) { r.Evaluation.Dimensions.Reversibility = 5 }},
		{"EvidenceQuality", func(r *types.DecisionRecord) { r.Evaluation.Dimensions.EvidenceQuality = 5 }},
		{"ExistingAlternativesConsidered", func(r *types.DecisionRecord) {
			r.Evaluation.ExistingAlternativesConsidered = []string{"existing helper"}
		}},
		{"MigrationPlan", func(r *types.DecisionRecord) { r.Evaluation.MigrationPlan = "Additive rollout" }},
		{"ReversibilityNotes", func(r *types.DecisionRecord) { r.Evaluation.ReversibilityNotes = "Single revert" }},
		{"EvidenceUncertaintySummary", func(r *types.DecisionRecord) { r.Evaluation.EvidenceUncertaintySummary = "Unit tests verified" }},
		{"AcceptedRecommendationReasons", func(r *types.DecisionRecord) {
			r.AcceptedRecommendationReasons = map[string]string{"rec_1": "lowest cost"}
		}},
	} {
		mut := types.CloneDecisionRecord(prePhase9)
		tc.mutate(&mut)
		mutDig, merr := types.ComputeDecisionRecordDigest(mut)
		if merr != nil || mutDig == wantFrozenDigest {
			t.Fatalf("mutating Phase 9 field %s must change canonical digest (got=%s frozen=%s err=%v)", tc.name, mutDig, wantFrozenDigest, merr)
		}
		mut.RecordDigest = wantFrozenDigest
		if err := types.VerifyDecisionRecordDigest(mut); err == nil {
			t.Fatalf("VerifyDecisionRecordDigest must reject tampered field %s", tc.name)
		}
	}

	// Part C: Cross-session rejection suppression until live code changes!
	for _, aid := range []string{"aud_s5_rep_1", "aud_s5_rep_2"} {
		p9SeedAuditSession(t, store, svc, ws, aid, "pkg/orders/cancel.go:8")
	}
	beforeRej, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil || beforeRej.Improvement == nil {
		t.Fatalf("improve before rejection: resp=%+v err=%v", beforeRej, err)
	}
	var repItem *types.ImprovementItem
	for i := range beforeRej.Improvement.Items {
		if beforeRej.Improvement.Items[i].Category == "repeated_defect" {
			cp := beforeRej.Improvement.Items[i]
			repItem = &cp
			break
		}
	}
	if repItem == nil {
		t.Fatalf("expected repeated_defect item before rejection, got %+v", beforeRej.Improvement.Items)
	}

	sol := repItem.RecommendedAction
	if strings.TrimSpace(sol) == "" {
		sol = repItem.Summary
	}
	rejKey := intel.RecommendationRejectionKey(types.DiscoveryOpportunity{
		ID:                  repItem.ID,
		Title:               repItem.Title,
		RecommendedSolution: sol,
	})
	if _, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              "aud_s5_rep_1",
		FindingIDs:           []string{"F-001"},
		Outcome:              types.DecisionReject,
		Rationale:            "Deferring while contract is frozen.",
		RejectedAlternatives: []string{rejKey},
		RejectedAlternativeReasons: map[string]string{
			rejKey: "Upstream caller owns validation for now.",
		},
	}); err != nil {
		t.Fatalf("record REJECT decision: %v", err)
	}

	// Unchanged code -> suppressed across sessions.
	afterRej, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("improve after rejection: %v", err)
	}
	for _, it := range afterRej.Improvement.Items {
		if it.ID == repItem.ID {
			t.Fatalf("unchanged rejected item %s must stay suppressed across sessions", repItem.ID)
		}
	}
	sawSuppressed := false
	for _, s := range afterRej.SuppressedRecommendations {
		if s.OpportunityID == repItem.ID && s.Reason == "suppressed_by_verified_unchanged_rejection" {
			sawSuppressed = true
			break
		}
	}
	if !sawSuppressed {
		t.Fatalf("expected %s in SuppressedRecommendations, got %+v", repItem.ID, afterRej.SuppressedRecommendations)
	}

	// Mutate live code -> item reopens with ReconsiderationJustified=true!
	cancelPath := filepath.Join(ws, "pkg", "orders", "cancel.go")
	orig, err := os.ReadFile(cancelPath)
	if err != nil {
		t.Fatalf("read cancel.go: %v", err)
	}
	if err := os.WriteFile(cancelPath, append(orig, []byte("\n// live contract change\n")...), 0o600); err != nil {
		t.Fatalf("mutate cancel.go: %v", err)
	}
	afterChange, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("improve after code change: %v", err)
	}
	reopened := false
	for _, it := range afterChange.Improvement.Items {
		if it.ID == repItem.ID && it.ReconsiderationJustified {
			reopened = true
			break
		}
	}
	if !reopened {
		t.Fatalf("expected %s to reopen with ReconsiderationJustified=true after live code change, got %+v", repItem.ID, afterChange.Improvement.Items)
	}
}

// =============================================================================
// Scenario 6: Independent Human Evaluation Provenance Separation, All
//             Fail-Closed Attack Vectors, Unconditional PreToolUse Block Across
//             All 4 Hook Modes, Interactive Real-TTY Attestation, External
//             Receipt & Mixed Legacy + New 7-Metric Scoring
// =============================================================================

func TestPhase9E2EScenario6IndependentHumanEvalProvenanceAndTrustedReceipt(t *testing.T) {
	p9IsolateEnv(t)
	ctx := context.Background()

	binPath := buildCrossverifyBinary(t)

	loadPacket := func(t *testing.T, evalDir, name string) eval.HumanEvalPacket {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(evalDir, "packets", name))
		if err != nil {
			t.Fatalf("read packet %s: %v", name, err)
		}
		var pkt eval.HumanEvalPacket
		if err := json.Unmarshal(raw, &pkt); err != nil {
			t.Fatalf("unmarshal packet %s: %v", name, err)
		}
		return pkt
	}
	loadKeyMap := func(t *testing.T, evalDir string) eval.HumanEvalKeyMap {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(evalDir, "sealed", "arm_key_map.json"))
		if err != nil {
			t.Fatalf("read arm_key_map.json: %v", err)
		}
		var km eval.HumanEvalKeyMap
		if err := json.Unmarshal(raw, &km); err != nil {
			t.Fatalf("unmarshal arm_key_map.json: %v", err)
		}
		return km
	}
	findBlindArm := func(t *testing.T, km eval.HumanEvalKeyMap, packetID, trueArm string) string {
		t.Helper()
		for blindID, arm := range km.Packets[packetID] {
			if arm == trueArm {
				return blindID
			}
		}
		t.Fatalf("true arm %q not found for %s", trueArm, packetID)
		return ""
	}
	findArmPayload := func(t *testing.T, pkt eval.HumanEvalPacket, blindArmID string) eval.HumanEvalArmPayload {
		t.Helper()
		for _, a := range pkt.Arms {
			if a.BlindArmID == blindArmID {
				return a
			}
		}
		t.Fatalf("blind arm %q not found in %s", blindArmID, pkt.PacketID)
		return eval.HumanEvalArmPayload{}
	}
	makeTrustOpts := func(trustedRoot string) eval.HumanEvalTrustOptions {
		cfg := config.DefaultConfig()
		cfg.Defaults.HumanEvalOperatorStateDir = trustedRoot
		return eval.HumanEvalTrustOptions{Config: cfg}
	}

	// Build a tiny real 2-project independent benchmark corpus once for Parts A & B.
	benchRoot := t.TempDir()
	indDir := filepath.Join(benchRoot, "ind")
	orcDir := filepath.Join(benchRoot, "ind_oracles")
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	for _, id := range []string{"p1_alpha", "p2_beta"} {
		p9WriteFile(t, filepath.Join(indDir, id), "go.mod", "module example.com/"+id+"\n\ngo 1.24\n")
		p9WriteFile(t, filepath.Join(indDir, id), "pkg/svc.go", "package pkg\n\n// TODO: validate inputs\nfunc Run() error { return nil }\n")
		p9WriteFile(t, orcDir, id+".json", `{"project_id":"`+id+`","language":"go","description":"phase9 e2e human eval fixture"}`)
	}
	baseBenchRep, err := eval.RunIndependentIntelligenceBenchmark(ctx, indDir, "")
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
	}

	// Part A: Empty submission intake & 3-way strictly unpooled ProvenanceBreakdown.
	t.Run("empty_not_conducted_and_three_way_unpooled_provenance", func(t *testing.T) {
		pb := baseBenchRep.ProvenanceBreakdown
		if pb == nil || pb.Pooled {
			t.Fatalf("expected non-nil ProvenanceBreakdown with Pooled=false, got %+v", pb)
		}
		if !pb.SelfGeneratedFixtures.Executed || pb.SelfGeneratedFixtures.CaseCount != 2 || pb.SelfGeneratedFixtures.Status != "completed" {
			t.Fatalf("unexpected SelfGeneratedFixtures: %+v", pb.SelfGeneratedFixtures)
		}
		if pb.LiveModelResults.Executed || pb.LiveModelResults.Status != "not_conducted" || pb.LiveModelResults.CaseCount != 0 {
			t.Fatalf("unexpected LiveModelResults: %+v", pb.LiveModelResults)
		}
		if pb.IndependentHumanEvaluations.Executed || pb.IndependentHumanEvaluations.Status != "not_conducted" || pb.IndependentHumanEvaluations.TrustedAttestation {
			t.Fatalf("unexpected IndependentHumanEvaluations: %+v", pb.IndependentHumanEvaluations)
		}

		tmp := t.TempDir()
		trustedRoot := filepath.Join(tmp, "op_state")
		evalDir := filepath.Join(tmp, "bundle_empty")
		opts := makeTrustOpts(trustedRoot)

		expSum, err := eval.ExportHumanEvalPackets(baseBenchRep, evalDir, opts)
		if err != nil || expSum.PacketsExported != 2 {
			t.Fatalf("ExportHumanEvalPackets: sum=%+v err=%v", expSum, err)
		}
		manifestPath := filepath.Join(trustedRoot, "human_eval_manifests", expSum.BundleID+".export.json")
		if _, err := os.Stat(manifestPath); err != nil {
			t.Fatalf("expected export-time manifest in trustedRoot: %v", err)
		}

		emptyRep, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 2, opts)
		if err != nil {
			t.Fatalf("ImportAndScoreHumanEvalWithOptions(empty): %v", err)
		}
		if emptyRep.Status != "not_conducted" || emptyRep.Executed {
			t.Fatalf("expected Status=not_conducted Executed=false, got %+v", emptyRep)
		}
		if emptyRep.UsefulRecommendationPrecisionApplicable ||
			emptyRep.MissedRequirementRateApplicable ||
			emptyRep.ArchitectureInsightQualityApplicable ||
			emptyRep.FunctionalImprovementValueApplicable ||
			emptyRep.FalsePositiveRateApplicable ||
			emptyRep.DeveloperAcceptanceRateApplicable ||
			emptyRep.InterRaterAgreementApplicable {
			t.Fatalf("expected all 7 metric applicability booleans false on empty intake, got %+v", emptyRep)
		}
	})

	// Part B: Fail-closed rejection on every integrity, provenance, TTY, and PreToolUse vector.
	t.Run("fail_closed_vectors_and_hook_block_across_all_4_modes", func(t *testing.T) {
		setupExport := func(t *testing.T) (evalDir, trustedRoot, bundleID string, pkt1, pkt2 eval.HumanEvalPacket, opts eval.HumanEvalTrustOptions) {
			t.Helper()
			tmp := t.TempDir()
			trustedRoot = filepath.Join(tmp, "trusted_state")
			evalDir = filepath.Join(tmp, "bundle")
			opts = makeTrustOpts(trustedRoot)
			expSum, eerr := eval.ExportHumanEvalPackets(baseBenchRep, evalDir, opts)
			if eerr != nil {
				t.Fatalf("ExportHumanEvalPackets: %v", eerr)
			}
			return evalDir, trustedRoot, expSum.BundleID, loadPacket(t, evalDir, "pkt_p1_alpha.json"), loadPacket(t, evalDir, "pkt_p2_beta.json"), opts
		}
		writeValidSub := func(t *testing.T, evalDir string, pkt eval.HumanEvalPacket) {
			t.Helper()
			sub := eval.HumanEvalSubmission{
				SchemaVersion:            eval.HumanEvalPacketSchemaVersion,
				PacketID:                 pkt.PacketID,
				PacketSHA256:             pkt.PacketSHA256,
				BlindArmID:               pkt.Arms[0].BlindArmID,
				EvaluatorType:            "human",
				EvaluatorID:              "eng_sec",
				EvaluatedAt:              "2026-12-08T12:00:00Z",
				CheckedRequirementsTotal: 3,
				MissedRequirementsCount:  1,
				Scores:                   map[string]any{"architecture_tradeoff_quality": 4},
				ItemRatings: []eval.HumanEvalItemRating{{
					ItemRef: pkt.Arms[0].Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: p9BoolPtr(true),
				}},
			}
			b, _ := json.MarshalIndent(sub, "", "  ")
			if err := os.WriteFile(filepath.Join(evalDir, "submissions", "eng_sec.json"), b, 0o600); err != nil {
				t.Fatalf("write sub: %v", err)
			}
		}

		// 1. Duplicate PacketID.
		{
			evalDir, _, _, pkt1, _, opts := setupExport(t)
			writeValidSub(t, evalDir, pkt1)
			if _, _, _, _, err := eval.AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
				t.Fatalf("attest dup: %v", err)
			}
			orig, _ := os.ReadFile(filepath.Join(evalDir, "packets", "pkt_p1_alpha.json"))
			_ = os.WriteFile(filepath.Join(evalDir, "packets", "pkt_p1_alpha_dup.json"), orig, 0o600)
			if _, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "duplicate packet_id") {
				t.Fatalf("expected duplicate packet_id error, got %v", err)
			}
		}

		// 2. Tampered unrated packet.
		{
			evalDir, _, _, pkt1, pkt2, opts := setupExport(t)
			writeValidSub(t, evalDir, pkt1)
			if _, _, _, _, err := eval.AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
				t.Fatalf("attest tamper: %v", err)
			}
			pkt2.Language = "rust"
			raw, _ := json.MarshalIndent(pkt2, "", "  ")
			_ = os.WriteFile(filepath.Join(evalDir, "packets", "pkt_p2_beta.json"), raw, 0o600)
			if _, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "tampered packet") {
				t.Fatalf("expected tampered packet error, got %v", err)
			}
		}

		// 3. Pre-attestation removal of unrated packet + its map entry.
		{
			evalDir, _, _, pkt1, pkt2, opts := setupExport(t)
			writeValidSub(t, evalDir, pkt1)
			_ = os.Remove(filepath.Join(evalDir, "packets", "pkt_p2_beta.json"))
			km := loadKeyMap(t, evalDir)
			delete(km.Packets, pkt2.PacketID)
			delete(km.CommitmentNonces, pkt2.PacketID)
			rawKM, _ := json.MarshalIndent(km, "", "  ")
			_ = os.WriteFile(filepath.Join(evalDir, "sealed", "arm_key_map.json"), rawKM, 0o600)
			if _, _, _, _, err := eval.AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "export manifest") {
				t.Fatalf("expected pre-attestation removal caught by export manifest, got %v", err)
			}
			if _, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "export manifest") {
				t.Fatalf("expected import rejection on removed packet + map entry, got %v", err)
			}
		}

		// 4. Untrusted sibling operator state directory.
		{
			evalDir, trustedRoot, _, pkt1, _, opts := setupExport(t)
			writeValidSub(t, evalDir, pkt1)
			if _, _, _, _, err := eval.AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
				t.Fatalf("attest sibling: %v", err)
			}
			sibOpts := opts
			sibOpts.CandidateOperatorStateDir = filepath.Join(filepath.Dir(trustedRoot), "evil_sibling_state")
			if _, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 1, sibOpts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "does not match trusted operator state root") {
				t.Fatalf("expected untrusted sibling dir error, got %v", err)
			}
		}

		// 5. Missing external receipt / forged in-bundle receipt.
		{
			evalDir, _, bundleID, pkt1, _, opts := setupExport(t)
			writeValidSub(t, evalDir, pkt1)
			_, _, _, receiptPath, err := eval.AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts)
			if err != nil {
				t.Fatalf("attest receipt: %v", err)
			}
			receiptBytes, _ := os.ReadFile(receiptPath)
			_ = os.MkdirAll(filepath.Join(evalDir, "human_eval_receipts"), 0o755)
			_ = os.WriteFile(filepath.Join(evalDir, "human_eval_receipts", bundleID+".receipt.json"), receiptBytes, 0o600)
			_ = os.Remove(receiptPath)
			if _, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "missing trusted external operator attestation receipt") {
				t.Fatalf("expected missing external receipt error, got %v", err)
			}
		}

		// 6. Invalid missed > checked counts.
		{
			evalDir, _, _, pkt1, _, opts := setupExport(t)
			badSub := eval.HumanEvalSubmission{
				SchemaVersion:            eval.HumanEvalPacketSchemaVersion,
				PacketID:                 pkt1.PacketID,
				PacketSHA256:             pkt1.PacketSHA256,
				BlindArmID:               pkt1.Arms[0].BlindArmID,
				EvaluatorType:            "human",
				EvaluatorID:              "eng_bad",
				EvaluatedAt:              "2026-12-08T12:00:00Z",
				CheckedRequirementsTotal: 2,
				MissedRequirementsCount:  3,
				Scores:                   map[string]any{"architecture_tradeoff_quality": 4},
			}
			b, _ := json.MarshalIndent(badSub, "", "  ")
			_ = os.WriteFile(filepath.Join(evalDir, "submissions", "eng_bad.json"), b, 0o600)
			if _, _, _, _, err := eval.AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
				t.Fatalf("attest bad counts: %v", err)
			}
			if _, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "cannot exceed checked_requirements_total") {
				t.Fatalf("expected missed > checked rejection, got %v", err)
			}
		}

		// 7. Non-TTY attestation rejected by compiled binary!
		{
			evalDir, trustedRoot, _, pkt1, _, _ := setupExport(t)
			writeValidSub(t, evalDir, pkt1)
			cfgPath := filepath.Join(t.TempDir(), "non_tty_cfg.yaml")
			_ = os.WriteFile(cfgPath, []byte(fmt.Sprintf("defaults:\n  human_eval_operator_state_dir: %q\n", trustedRoot)), 0o600)
			cmd := exec.Command(binPath, "eval", "human", "attest", "--dir", evalDir, "--by", "ops_lead", "--config", cfgPath)
			cmd.Stdin = strings.NewReader("ATTEST\n")
			var outBuf, errBuf bytes.Buffer
			cmd.Stdout = &outBuf
			cmd.Stderr = &errBuf
			if err := cmd.Run(); err == nil || !strings.Contains(errBuf.String(), "TTY") {
				t.Fatalf("expected non-TTY eval human attest rejection, err=%v stdout=%q stderr=%q", err, outBuf.String(), errBuf.String())
			}
		}

		// 8. internal/hook unconditional DenialSelfApprovalForbidden block on `crossverify eval human attest`
		//    across ALL 4 hook modes (strict, legacy, protected, advisory)!
		{
			cmdStr := "crossverify eval human attest --dir /tmp/he --by ops_lead"
			parseRes := hook.ParseCommandWithContext(cmdStr, hook.ParseContext{})
			if parseRes.ForbiddenCmd != "crossverify eval human attest" || parseRes.UnsupportedCode != hook.DenialSelfApprovalForbidden {
				t.Fatalf("expected ForbiddenCmd='crossverify eval human attest' & DenialSelfApprovalForbidden, got %+v", parseRes)
			}
			for _, mode := range []string{
				config.GitPolicyModeStrict,
				config.GitPolicyModeLegacy,
				config.GitPolicyModeProtected,
				config.GitPolicyModeAdvisory,
			} {
				polCfg := filepath.Join(t.TempDir(), "hook_"+mode+".yaml")
				_ = os.WriteFile(polCfg, []byte("git_policy:\n  mode: "+mode+"\n"), 0o600)
				payload, _ := json.Marshal(map[string]any{
					"tool_name":  "Bash",
					"tool_input": map[string]any{"command": cmdStr},
				})
				var stdoutBuf, stderrBuf bytes.Buffer
				code := hook.RunPreToolWithOptions(bytes.NewReader(payload), &stdoutBuf, &stderrBuf, hook.HookOptions{
					SessionsDir:      t.TempDir(),
					PolicyConfigPath: polCfg,
					Format:           hook.PreToolFormatClaude,
				})
				if code != 2 || !strings.Contains(stderrBuf.String(), "crossverify eval human attest") {
					t.Fatalf("mode=%s expected PreToolUse exit=2 blocking human attest, got code=%d stderr=%q", mode, code, stderrBuf.String())
				}
			}
		}
	})

	// Part C: Valid Export -> Interactive Real-TTY Attestation -> External Receipt in Trusted Root ->
	// Shared Scorer Import for BOTH Legacy-Only AND Mixed Legacy + New Submissions (All 7 Metrics)!
	multiArmReport := &eval.IndependentIntelligenceReport{
		EvaluationMode: eval.EvaluationModeIndependentLiveModelAssisted,
		GeneratedAt:    time.Now().UTC(),
		Projects: []eval.IndependentProjectResult{
			{
				ProjectID:          "case_alpha_go",
				Language:           "go",
				IsExternalOSSSlice: true,
				EmittedFindings: []eval.EvaluatedFindingItem{
					{ID: "st-a1", Title: "Missing nil guard on handler", Perspective: "reliability", Summary: "Dereferences optional header", Recommendation: "Validate header", EvidenceRefs: []string{"handler.go:12"}},
					{ID: "st-a2", Title: "Minor naming style preference", Perspective: "maintainability", Summary: "Style nit", Recommendation: "Rename helper", EvidenceRefs: []string{"handler.go:25"}},
				},
			},
			{
				ProjectID: "case_beta_py",
				Language:  "python",
				EmittedFindings: []eval.EvaluatedFindingItem{
					{ID: "st-b1", Title: "Missing HTTP timeout", Perspective: "functional_completeness", Summary: "Client omits timeout", Recommendation: "Set bounded timeout", EvidenceRefs: []string{"worker.py:18"}},
				},
			},
		},
		ModelAssisted: &eval.ModelAssistedBenchmarkReport{
			Executed:                  true,
			QualifiedSingleProjectIDs: []string{"case_alpha_go", "case_beta_py"},
			SingleModel: &eval.ArmBenchmarkSummary{
				Arm:      "single_model",
				Executed: true,
				Projects: []eval.IndependentProjectResult{
					{
						ProjectID: "case_alpha_go",
						Language:  "go",
						EmittedFindings: []eval.EvaluatedFindingItem{
							{ID: "sm-a1", Title: "Missing context deadline propagation", Perspective: "functional_completeness", Summary: "DB query drops ctx", Recommendation: "Use QueryContext", EvidenceRefs: []string{"handler.go:19"}},
							{ID: "sm-a2", Title: "Missing idempotency check on retry", Perspective: "reliability", Summary: "Retries double-charge", Recommendation: "Add idempotency key", EvidenceRefs: []string{"handler.go:33"}},
						},
					},
					{
						ProjectID: "case_beta_py",
						Language:  "python",
						EmittedFindings: []eval.EvaluatedFindingItem{
							{ID: "sm-b1", Title: "Retry backoff lacks jitter", Perspective: "reliability", Summary: "Fixed retry loop", Recommendation: "Add jittered backoff", EvidenceRefs: []string{"worker.py:24"}},
						},
					},
				},
			},
		},
	}

	t.Run("interactive_tty_attest_mixed_legacy_and_new_seven_metrics", func(t *testing.T) {
		tmp := t.TempDir()
		trustedRoot := filepath.Join(tmp, "trusted_operator_root")
		evalDir := filepath.Join(tmp, "human_eval_mixed")
		cfgPath := filepath.Join(tmp, "operator_config.yaml")
		if err := os.WriteFile(cfgPath, []byte(fmt.Sprintf("defaults:\n  human_eval_operator_state_dir: %q\n", trustedRoot)), 0o600); err != nil {
			t.Fatalf("write config.yaml: %v", err)
		}
		opts := makeTrustOpts(trustedRoot)

		expSum, err := eval.ExportHumanEvalPackets(multiArmReport, evalDir, opts)
		if err != nil {
			t.Fatalf("ExportHumanEvalPackets: %v", err)
		}
		pktA := loadPacket(t, evalDir, "pkt_case_alpha_go.json")
		pktB := loadPacket(t, evalDir, "pkt_case_beta_py.json")
		km := loadKeyMap(t, evalDir)

		staticA := findBlindArm(t, km, pktA.PacketID, "static_only")
		singleA := findBlindArm(t, km, pktA.PacketID, "single_model")
		singleB := findBlindArm(t, km, pktB.PacketID, "single_model")
		staticAPayload := findArmPayload(t, pktA, staticA)
		singleAPayload := findArmPayload(t, pktA, singleA)
		singleBPayload := findArmPayload(t, pktB, singleB)

		writeSub := func(name string, sub eval.HumanEvalSubmission) {
			t.Helper()
			b, _ := json.MarshalIndent(sub, "", "  ")
			if err := os.WriteFile(filepath.Join(evalDir, "submissions", name), b, 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		// 1. Legacy submission on static_only (pktA, alice): 2 items (1 useful, 1 FP), arch=3, func=3, NO checked/missed, NO Accepted.
		writeSub("01_alice_static_legacy.json", eval.HumanEvalSubmission{
			SchemaVersion: eval.HumanEvalPacketSchemaVersion,
			PacketID:      pktA.PacketID,
			PacketSHA256:  pktA.PacketSHA256,
			BlindArmID:    staticA,
			EvaluatorType: "human",
			EvaluatorID:   "eng_alice",
			EvaluatedAt:   "2026-12-08T12:00:00Z",
			Scores:        map[string]any{"requirement_omission_relevance": 3, "architecture_tradeoff_quality": 3},
			ItemRatings: []eval.HumanEvalItemRating{
				{ItemRef: staticAPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true},
				{ItemRef: staticAPayload.Items[1].ItemRef, Verdict: "false_positive", FalsePositive: true, EvidenceValid: true},
			},
			PreferredBlindArmID: singleA,
		})
		// 2. New submission on static_only (pktA, bob): 2 items (1 useful accepted=true, 1 FP accepted=false), arch=5, func=3, checked=4 missed=2.
		writeSub("02_bob_static_new.json", eval.HumanEvalSubmission{
			SchemaVersion:            eval.HumanEvalPacketSchemaVersion,
			PacketID:                 pktA.PacketID,
			PacketSHA256:             pktA.PacketSHA256,
			BlindArmID:               staticA,
			EvaluatorType:            "human",
			EvaluatorID:              "eng_bob",
			EvaluatedAt:              "2026-12-08T12:05:00Z",
			CheckedRequirementsTotal: 4,
			MissedRequirementsCount:  2,
			Scores:                   map[string]any{"requirement_omission_relevance": 3, "architecture_tradeoff_quality": 5},
			ItemRatings: []eval.HumanEvalItemRating{
				{ItemRef: staticAPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: p9BoolPtr(true)},
				{ItemRef: staticAPayload.Items[1].ItemRef, Verdict: "false_positive", FalsePositive: true, EvidenceValid: true, Accepted: p9BoolPtr(false)},
			},
		})
		// 3. New submission on single_model (pktA, alice): 2 items (2 useful, 0 FP; 1 accepted=true, 1 nil), arch=5, func=4, checked=6 missed=1.
		writeSub("03_alice_single_pktA_new.json", eval.HumanEvalSubmission{
			SchemaVersion:            eval.HumanEvalPacketSchemaVersion,
			PacketID:                 pktA.PacketID,
			PacketSHA256:             pktA.PacketSHA256,
			BlindArmID:               singleA,
			EvaluatorType:            "human",
			EvaluatorID:              "eng_alice",
			EvaluatedAt:              "2026-12-08T12:10:00Z",
			ArchitectureInsightScore: 5,
			FunctionalValueScore:     4,
			CheckedRequirementsTotal: 6,
			MissedRequirementsCount:  1,
			ItemRatings: []eval.HumanEvalItemRating{
				{ItemRef: singleAPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: p9BoolPtr(true)},
				{ItemRef: singleAPayload.Items[1].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: nil},
			},
		})
		// 4. Legacy submission on single_model (pktB, bob): 1 item (1 useful, 0 FP, Accepted=nil), arch=4, func=5, checked=0.
		writeSub("04_bob_single_pktB_legacy.json", eval.HumanEvalSubmission{
			SchemaVersion: eval.HumanEvalPacketSchemaVersion,
			PacketID:      pktB.PacketID,
			PacketSHA256:  pktB.PacketSHA256,
			BlindArmID:    singleB,
			EvaluatorType: "human",
			EvaluatorID:   "eng_bob",
			EvaluatedAt:   "2026-12-08T12:15:00Z",
			Scores:        map[string]any{"business_workflow_accuracy": 5, "architecture_tradeoff_quality": 4},
			ItemRatings: []eval.HumanEvalItemRating{
				{ItemRef: singleBPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true},
			},
		})

		// Run real interactive TTY `crossverify eval human attest` via ConPTY/PTY!
		attCode, attOut, attErr := runInRealTerminal(
			t,
			binPath,
			[]string{
				"eval", "human", "attest",
				"--dir", evalDir,
				"--by", "ops_lead",
				"--evaluators", "eng_alice,eng_bob",
				"--config", cfgPath,
			},
			tmp,
			sanitizedGitEnv(t.TempDir()),
			[]terminalStep{{WaitFor: `type "ATTEST" or "yes"`, Input: "ATTEST"}},
		)
		if attErr != nil || attCode != 0 || !strings.Contains(attOut, "Human Eval Operator Attestation Written") {
			t.Fatalf("interactive TTY attest failed: code=%d err=%v out=%q", attCode, attErr, attOut)
		}

		// Verify external receipt exists in trusted operator root.
		receiptPath := filepath.Join(trustedRoot, "human_eval_receipts", expSum.BundleID+".receipt.json")
		if _, err := os.Stat(receiptPath); err != nil {
			t.Fatalf("expected external receipt at %s: %v", receiptPath, err)
		}

		// Import via shared scorer and verify ALL 7 metrics with exact numerators/denominators!
		rep, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 2, opts)
		if err != nil {
			t.Fatalf("ImportAndScoreHumanEvalWithOptions: %v", err)
		}
		if !rep.Executed || rep.Status != "completed" || rep.UniqueEvaluators != 2 || rep.SubmissionsCount != 4 {
			t.Fatalf("unexpected status/counts: %+v", rep)
		}
		assertMetric := func(name string, got float64, app bool, want float64, wantApp bool) {
			t.Helper()
			if app != wantApp || math.Abs(got-want) > 1e-9 {
				t.Fatalf("%s = (%.6f, %t), want (%.6f, %t)", name, got, app, want, wantApp)
			}
		}
		assertMetric("UsefulRecommendationPrecision", rep.UsefulRecommendationPrecision, rep.UsefulRecommendationPrecisionApplicable, 5.0/7.0, true)
		assertMetric("MissedRequirementRate", rep.MissedRequirementRate, rep.MissedRequirementRateApplicable, 3.0/10.0, true)
		assertMetric("ArchitectureInsightQuality", rep.ArchitectureInsightQuality, rep.ArchitectureInsightQualityApplicable, 17.0/4.0, true)
		assertMetric("FunctionalImprovementValue", rep.FunctionalImprovementValue, rep.FunctionalImprovementValueApplicable, 15.0/4.0, true)
		assertMetric("FalsePositiveRate", rep.FalsePositiveRate, rep.FalsePositiveRateApplicable, 2.0/7.0, true)
		assertMetric("DeveloperAcceptanceRate", rep.DeveloperAcceptanceRate, rep.DeveloperAcceptanceRateApplicable, 2.0/3.0, true)
		assertMetric("InterRaterAgreement", rep.InterRaterAgreement, rep.InterRaterAgreementApplicable, 0.75, true)

		// Per-arm single_model has non-overlapping raters -> InterRaterAgreementApplicable == false!
		smArm := rep.ByArm["single_model"]
		if smArm.InterRaterAgreementApplicable || smArm.InterRaterAgreement != 0 {
			t.Fatalf("non-overlapping single_model arm must have InterRaterAgreementApplicable=false, got %+v", smArm)
		}

		// Attach via shared AttachVerifiedHumanEvaluation and verify unpooled 3-cohort provenance.
		clonedRep := *multiArmReport
		if err := eval.AttachVerifiedHumanEvaluation(&clonedRep, evalDir, 2, opts); err != nil {
			t.Fatalf("AttachVerifiedHumanEvaluation: %v", err)
		}
		if clonedRep.ProvenanceBreakdown == nil || clonedRep.ProvenanceBreakdown.Pooled ||
			!clonedRep.ProvenanceBreakdown.IndependentHumanEvaluations.Executed ||
			!clonedRep.ProvenanceBreakdown.IndependentHumanEvaluations.TrustedAttestation {
			t.Fatalf("unexpected ProvenanceBreakdown after attachment: %+v", clonedRep.ProvenanceBreakdown)
		}
	})

	// Legacy-only dataset retains applicable legacy metrics while marking ONLY missing-evidence metrics Applicable=false.
	t.Run("legacy_only_retains_applicable_and_marks_missing_inapplicable", func(t *testing.T) {
		tmp := t.TempDir()
		trustedRoot := filepath.Join(tmp, "legacy_op_root")
		evalDir := filepath.Join(tmp, "legacy_bundle")
		opts := makeTrustOpts(trustedRoot)

		if _, err := eval.ExportHumanEvalPackets(multiArmReport, evalDir, opts); err != nil {
			t.Fatalf("ExportHumanEvalPackets: %v", err)
		}
		pktA := loadPacket(t, evalDir, "pkt_case_alpha_go.json")
		km := loadKeyMap(t, evalDir)
		staticA := findBlindArm(t, km, pktA.PacketID, "static_only")
		staticPayload := findArmPayload(t, pktA, staticA)

		for _, s := range []struct {
			file, id string
			arch     int
			secondOK bool
		}{
			{"alice.json", "eng_alice", 4, false},
			{"bob.json", "eng_bob", 2, true},
		} {
			verdict2, fp2 := "false_positive", true
			if s.secondOK {
				verdict2, fp2 = "valid_useful", false
			}
			sub := eval.HumanEvalSubmission{
				SchemaVersion: eval.HumanEvalPacketSchemaVersion,
				PacketID:      pktA.PacketID,
				PacketSHA256:  pktA.PacketSHA256,
				BlindArmID:    staticA,
				EvaluatorType: "human",
				EvaluatorID:   s.id,
				EvaluatedAt:   "2026-12-08T12:00:00Z",
				Scores:        map[string]any{"requirement_omission_relevance": 4, "architecture_tradeoff_quality": s.arch},
				ItemRatings: []eval.HumanEvalItemRating{
					{ItemRef: staticPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true},
					{ItemRef: staticPayload.Items[1].ItemRef, Verdict: verdict2, Useful: s.secondOK, FalsePositive: fp2, EvidenceValid: true},
				},
				PreferredBlindArmID: staticA,
			}
			b, _ := json.MarshalIndent(sub, "", "  ")
			_ = os.WriteFile(filepath.Join(evalDir, "submissions", s.file), b, 0o600)
		}

		if _, _, _, _, err := eval.AttestHumanEvalSubmissions(evalDir, "ops_lead", []string{"eng_alice", "eng_bob"}, "legacy", opts); err != nil {
			t.Fatalf("AttestHumanEvalSubmissions: %v", err)
		}
		rep, err := eval.ImportAndScoreHumanEvalWithOptions(evalDir, 2, opts)
		if err != nil {
			t.Fatalf("ImportAndScoreHumanEvalWithOptions: %v", err)
		}
		if !rep.UsefulRecommendationPrecisionApplicable || !rep.ArchitectureInsightQualityApplicable ||
			!rep.FunctionalImprovementValueApplicable || !rep.FalsePositiveRateApplicable || !rep.InterRaterAgreementApplicable {
			t.Fatalf("expected 5 legacy-backed metrics Applicable=true, got %+v", rep)
		}
		if rep.MissedRequirementRateApplicable || rep.DeveloperAcceptanceRateApplicable {
			t.Fatalf("expected missing-evidence metrics MissedRequirementRate & DeveloperAcceptanceRate Applicable=false, got %+v", rep)
		}
	})
}
