package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func setupPhase8ImproveWorkspace(t *testing.T) string {
	t.Helper()
	ws := t.TempDir()
	mustWrite := func(rel, content string) {
		p := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}
	mustWrite("go.mod", "module example.com/phase8deep\n\ngo 1.24\n")
	mustWrite("pkg/leases/lease.go", strings.Join([]string{
		"package leases",
		"",
		"type Manager struct {",
		"\tActive bool",
		"}",
		"",
		"func (m *Manager) Release(id string) error {",
		"\tif m == nil || id == \"\" {",
		"\t\treturn nil",
		"\t}",
		"\tm.Active = false",
		"\treturn nil",
		"}",
	}, "\n")+"\n")
	mustWrite("pkg/orders/cancel.go", strings.Join([]string{
		"package orders",
		"",
		"import \"example.com/phase8deep/pkg/leases\"",
		"",
		"type Order struct {",
		"\tID     string",
		"\tStatus string",
		"}",
		"",
		"func CancelOrder(o *Order, lm *leases.Manager) error {",
		"\tif o == nil {",
		"\t\treturn nil",
		"\t}",
		"\to.Status = \"CANCELLED\"",
		"\t_ = lm",
		"\treturn nil",
		"}",
	}, "\n")+"\n")
	mustWrite("internal/cli/render.go", strings.Join([]string{
		"package cli",
		"",
		"func RenderBanner() string {",
		"\treturn \"ok\"",
		"}",
	}, "\n")+"\n")
	mustWrite(".env", "API_SECRET=sk-phase8-supersecret-123456\n")
	return ws
}

func buildPhase8MockDeepService(
	t *testing.T,
	baseURL string,
	sameFamilyPeer bool,
	adaptiveDefault bool,
) (*Service, *config.Config, string) {
	t.Helper()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Defaults.AdaptiveProjectReasoning = boolPtr(adaptiveDefault)
	peerFamily := "openai"
	if sameFamilyPeer {
		peerFamily = "google"
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "gemini-primary",
			Family:    "google",
			Provider:  "mock_primary",
			Engine:    "multi-provider",
			Model:     "gemini-2.5-pro",
			APIFormat: config.APIFormatOpenAIChat,
		},
		{
			Alias:     "gpt-peer",
			Family:    peerFamily,
			Provider:  "mock_peer",
			Engine:    "multi-provider",
			Model:     "gpt-5.4",
			APIFormat: config.APIFormatOpenAIChat,
		},
	}
	cfg.Providers = map[string]config.ProviderConfig{
		"mock_primary": {Type: config.ProviderTypeOpenAICompat, BaseURL: baseURL, APIKey: "test-mock-key-phase8", APIFormat: config.APIFormatOpenAIChat, RequestTimeoutSeconds: 5},
		"mock_peer":    {Type: config.ProviderTypeOpenAICompat, BaseURL: baseURL, APIKey: "test-mock-key-phase8", APIFormat: config.APIFormatOpenAIChat, RequestTimeoutSeconds: 5},
	}
	t.Setenv("CROSSVERIFY_PHASE8_MOCK_KEY", "test-mock-key-phase8")
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	return New(cfg, store, reg, pb), cfg, sessionsDir
}

func validDeepProposalJSON(id, title, pathAnchor, bucket string) map[string]any {
	return map[string]any{
		"id":                        id,
		"title":                     title,
		"perspective":               "reliability",
		"recommendation_bucket":     bucket,
		"epistemic_tier":            "INFERRED",
		"what_is_missing":           "CancelOrder skips calling leases.Manager.Release on cancellation",
		"why_it_matters":            "Held execution leases stay leaked after order cancellation",
		"problem":                   "CancelOrder updates Status without releasing held execution leases",
		"impact_scope":              "pkg/orders/cancel.go and pkg/leases/lease.go",
		"why_worth_handling":        "Prevents stale lease lockouts across retries and concurrent workers",
		"affected_workflow":         "order_cancellation",
		"evidence_refs":             []string{pathAnchor},
		"consequence_if_unresolved": "Abandoned leases block future order operations",
		"recommended_solution":      "Call lm.Release(o.ID) inside CancelOrder before returning nil",
		"alternatives":              []string{"Invoke lm.Release synchronously inside CancelOrder", "Add explicit lease cleanup hook with timeout"},
		"estimated_cost":            "Low (<0.5 day to wire release + unit tests)",
		"expected_benefit":          "Immediate lease reclamation upon order cancellation",
		"potential_side_effects":    []string{"Cancellation now propagates lease release failures explicitly"},
		"verification_method":       "Add unit test verifying CancelOrder calls lm.Release and passes go test -race ./...",
		"user_value":                5,
		"engineering_impact":        5,
		"implementation_cost":       2,
		"technical_risk":            2,
		"confidence":                0.90,
	}
}

func writeChatJSONResponse(w http.ResponseWriter, payload any) {
	raw, _ := json.Marshal(payload)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": string(raw)}}},
		"usage":   map[string]any{"prompt_tokens": 80, "completion_tokens": 40, "total_tokens": 120},
	})
}

func TestPhase8DeepImproveOptInVsStaticDefaultAndDisable(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	var httpCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		writeChatJSONResponse(w, map[string]any{
			"proposals": []any{
				validDeepProposalJSON("deep_p1", "Release lease in CancelOrder", "pkg/orders/cancel.go:10-16", "mandatory_correction"),
			},
		})
	}))
	defer srv.Close()

	// Enable adaptive default globally: default Project(action="improve") MUST STILL remain $0 static & artifact-free!
	svc, _, sessionsDir := buildPhase8MockDeepService(t, srv.URL, true, true)
	knowledgeDir := filepath.Join(sessionsDir, "knowledge")

	beforeSB, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	beforeFP, err := beforeSB.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint: %v", err)
	}

	// 1. Default improve (no deep_mode, use_model, or explicit adaptive_reasoning) -> 0 HTTP calls, 0 knowledge dir!
	staticResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		TaskType:      types.TaskArchitectureReview,
		Objective:     "Audit order lifecycle",
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("default static improve failed: %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("default improve MUST execute 0 HTTP calls even with adaptive default true, got %d", httpCalls.Load())
	}
	if staticResp.Improvement == nil || staticResp.Improvement.DeepModeExecuted || !staticResp.Improvement.ReadOnly || !staticResp.Improvement.AdvisoryOnly {
		t.Fatalf("unexpected static improve response: %+v", staticResp.Improvement)
	}
	if _, statErr := os.Stat(knowledgeDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("default static improve must NEVER create knowledge dir, got statErr=%v", statErr)
	}

	// 2. Explicit disable_model=true with deep_mode=true fails fast validation, while disable_model=true or
	// adaptive_reasoning=false / use_model=false forces $0 static-only ("disabled_by_caller").
	if _, verr := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		DisableModel:  true,
	}, "anthropic-host", nil); verr == nil {
		t.Fatalf("expected validation error when deep_mode=true and disable_model=true are both set")
	}
	for _, disReq := range []transport.ProjectRequest{
		{Action: transport.ProjectActionImprove, WorkspacePath: ws, DisableModel: true},
		{Action: transport.ProjectActionImprove, WorkspacePath: ws, DeepMode: true, AdaptiveReasoning: boolPtr(false)},
	} {
		disResp, derr := svc.ProjectWithHost(ctx, disReq, "anthropic-host", nil)
		if derr != nil {
			t.Fatalf("disabled improve %+v failed: %v", disReq, derr)
		}
		if httpCalls.Load() != 0 || disResp.Improvement == nil || disResp.Improvement.DeepModeExecuted {
			t.Fatalf("disable flag must force static-only (calls=%d, deep=%+v)", httpCalls.Load(), disResp.Improvement)
		}
		if len(disResp.ReasoningTrace) < 2 || disResp.ReasoningTrace[1].Reason != "disabled_by_caller" {
			t.Fatalf("expected disabled_by_caller in ReasoningTrace, got %+v", disResp.ReasoningTrace)
		}
	}

	// 3. Explicit deep_mode=true executes guarded Deep Improvement Mode without mutating workspace or persisting KG Graph.
	deepResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		MaxModelCalls: 1,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("deep_mode improve failed: %v", err)
	}
	if httpCalls.Load() != 1 || deepResp.Improvement == nil || !deepResp.Improvement.DeepModeExecuted {
		t.Fatalf("expected 1 HTTP call and DeepModeExecuted=true, got calls=%d imp=%+v", httpCalls.Load(), deepResp.Improvement)
	}
	if !deepResp.Improvement.ReadOnly || !deepResp.Improvement.AdvisoryOnly {
		t.Fatalf("deep improvement report must remain ReadOnly & AdvisoryOnly")
	}

	afterFP, err := beforeSB.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint after: %v", err)
	}
	if afterFP != beforeFP {
		t.Fatalf("deep_mode mutated workspace files! before=%s after=%s", beforeFP, afterFP)
	}
	// If knowledge record was created only for CostLedger, Graph MUST remain nil and Generation == 0.
	_, wsHash, _ := config.WorkspaceIdentity(ws)
	if krec, lerr := svc.intel.knowledge.Load(wsHash); lerr == nil && krec != nil {
		if krec.Graph != nil || krec.Generation != 0 {
			t.Fatalf("deep_mode must NEVER persist KG Graph or bump Generation, got gen=%d graph=%v", krec.Generation, krec.Graph != nil)
		}
	}
}

func TestPhase8DeepImproveFullFourStagesAndNoveltyStopping(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	runCase := func(t *testing.T, twoDiscussionRounds bool) {
		t.Helper()
		var (
			mu    sync.Mutex
			calls []string
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Model    string `json:"model"`
				Messages []struct {
					Role    string `json:"role"`
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			joined := ""
			for _, m := range body.Messages {
				joined += m.Content + "\n"
			}
			mu.Lock()
			idx := len(calls) + 1
			calls = append(calls, body.Model)
			mu.Unlock()

			switch {
			case strings.Contains(joined, "Primary Adjudication"):
				writeChatJSONResponse(w, map[string]any{
					"adjudications": []map[string]any{
						{
							"proposal_id":              "p_primary_1",
							"title":                    "Release lease on CancelOrder",
							"proposed_by":              "gemini-primary",
							"disposition":              "accepted",
							"rationale":                "CancelOrder in pkg/orders/cancel.go sets CANCELLED without invoking leases.Manager.Release.",
							"evidence_refs":            []string{"pkg/orders/cancel.go:10-16", "pkg/leases/lease.go:7-13"},
							"resolved_disagreement_id": "dis_1",
							"recommendation_bucket":    "mandatory_correction",
						},
					},
				})
			case strings.Contains(joined, "Cross-Model Discussion Round 2"):
				writeChatJSONResponse(w, map[string]any{
					"disagreements": []map[string]any{
						{
							"id":               "dis_2",
							"topic":            "Error return contract when Release fails",
							"target_id":        "p_primary_1",
							"stance":           "REFINE",
							"primary_position": "Return lease release error before committing status change",
							"peer_position":    "Wrap lease error with order context",
							"evidence_refs":    []string{"pkg/orders/cancel.go:10-16"},
							"resolution":       "Agreed to propagate error cleanly",
						},
					},
					"no_novelty": false,
				})
			case strings.Contains(joined, "Cross-Model Discussion Round 1"):
				if !twoDiscussionRounds {
					// Early novelty stopping test: return 0 novel disagreements + no_novelty=true.
					writeChatJSONResponse(w, map[string]any{
						"disagreements": []any{},
						"no_novelty":    true,
					})
					return
				}
				writeChatJSONResponse(w, map[string]any{
					"disagreements": []map[string]any{
						{
							"id":               "dis_1",
							"topic":            "Should Release failure abort order cancellation?",
							"target_id":        "p_primary_1",
							"stance":           "CHALLENGE",
							"primary_position": "Mutate order status first then release lease",
							"peer_position":    "Release lease idempotently and surface error to caller",
							"evidence_refs":    []string{"pkg/orders/cancel.go:10-16", "pkg/leases/lease.go:7-13"},
							"resolution":       "Pending primary adjudication",
						},
					},
					"no_novelty": false,
				})
			case strings.Contains(joined, "Role: peer"):
				writeChatJSONResponse(w, map[string]any{
					"proposals": []any{
						validDeepProposalJSON("p_peer_1", "Guard empty lease ID in Release", "pkg/leases/lease.go:7-13", "valuable_improvement"),
					},
				})
			default:
				_ = idx
				writeChatJSONResponse(w, map[string]any{
					"proposals": []any{
						validDeepProposalJSON("p_primary_1", "Release lease in CancelOrder", "pkg/orders/cancel.go:10-16", "mandatory_correction"),
					},
				})
			}
		}))
		defer srv.Close()

		svc, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
		resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			MaxModelCalls: 5,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("deep_mode 4-stage failed: %v", err)
		}
		imp := resp.Improvement
		if imp == nil || !imp.DeepModeExecuted {
			t.Fatalf("expected DeepModeExecuted=true, got %+v", imp)
		}
		if len(imp.DeepModeStages) != 4 {
			t.Fatalf("expected 4 DeepModeStages, got %+v", imp.DeepModeStages)
		}
		for _, st := range imp.DeepModeStages {
			if st.Status != "executed" {
				t.Fatalf("expected stage %s executed, got %+v", st.Stage, st)
			}
		}
		if len(imp.PrimaryAdjudications) != 1 || !imp.PrimaryAdjudications[0].EvidenceVerified {
			t.Fatalf("expected verified primary adjudication, got %+v", imp.PrimaryAdjudications)
		}
		if resp.ModelReasoning == nil || resp.ModelReasoning.Mode != "independent_multi_model" {
			t.Fatalf("expected independent_multi_model mode, got %+v", resp.ModelReasoning)
		}
		if len(resp.ModelReasoning.Adjudications) != 1 {
			t.Fatalf("expected ModelReasoning.Adjudications populated, got %+v", resp.ModelReasoning.Adjudications)
		}
		if twoDiscussionRounds {
			if len(calls) != 5 {
				t.Fatalf("expected 5 total calls (primary + peer + 2 discussion + adjudication), got %d (%v)", len(calls), calls)
			}
			if len(imp.ModelDisagreements) != 2 || len(resp.DeveloperSummary.DisagreementHighlights) == 0 || len(resp.DeveloperSummary.AdjudicationHighlights) == 0 {
				t.Fatalf("expected 2 disagreements & summary highlights, got dis=%+v ds=%+v", imp.ModelDisagreements, resp.DeveloperSummary)
			}
		} else {
			// Early novelty stopping after round 1 saves 1 discussion call!
			if len(calls) != 4 {
				t.Fatalf("expected 4 total calls due to novelty stopping after round 1, got %d (%v)", len(calls), calls)
			}
			if len(imp.ModelDisagreements) != 0 {
				t.Fatalf("expected 0 disagreements under no_novelty, got %+v", imp.ModelDisagreements)
			}
		}
	}

	t.Run("full_two_round_discussion", func(t *testing.T) { runCase(t, true) })
	t.Run("early_novelty_stop", func(t *testing.T) { runCase(t, false) })

	// Same-family peer skips peer_analysis & cross_model_discussion with skipped_no_peer.
	t.Run("same_family_skips_peer_and_discussion", func(t *testing.T) {
		var singleCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := singleCalls.Add(1)
			if n == 1 {
				writeChatJSONResponse(w, map[string]any{
					"proposals": []any{
						validDeepProposalJSON("p_single_1", "Release lease in CancelOrder", "pkg/orders/cancel.go:10-16", "mandatory_correction"),
					},
				})
				return
			}
			writeChatJSONResponse(w, map[string]any{
				"adjudications": []map[string]any{
					{
						"proposal_id":           "p_single_1",
						"disposition":           "accepted",
						"rationale":             "Verified directly in pkg/orders/cancel.go",
						"evidence_refs":         []string{"pkg/orders/cancel.go:10-16"},
						"recommendation_bucket": "mandatory_correction",
					},
				},
			})
		}))
		defer srv.Close()
		svc, _, _ := buildPhase8MockDeepService(t, srv.URL, true, false)
		resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			MaxModelCalls: 4,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("single-family deep_mode failed: %v", err)
		}
		if singleCalls.Load() != 2 {
			t.Fatalf("expected 2 calls (primary + adjudication), got %d", singleCalls.Load())
		}
		byStage := map[string]types.DeepImproveStageStatus{}
		for _, s := range resp.Improvement.DeepModeStages {
			byStage[s.Stage] = s
		}
		if byStage["peer_analysis"].Status != "skipped_no_peer" || byStage["cross_model_discussion"].Status != "skipped_no_peer" || byStage["primary_adjudication"].Status != "executed" {
			t.Fatalf("unexpected stage statuses for same-family peer: %+v", byStage)
		}
	})
}

func TestPhase8DeepImproveSlotCapsAndRetryIsolation(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	// 1. Small MaxModelCalls=1, 2, 3 slot priority checks (primary -> peer -> discussion -> adjudication).
	for _, tc := range []struct {
		cap        int
		wantStages map[string]string
		wantCalls  int32
	}{
		{
			cap: 1,
			wantStages: map[string]string{
				"primary_analysis":       "executed",
				"peer_analysis":          "skipped_cap",
				"cross_model_discussion": "skipped_cap",
				"primary_adjudication":   "skipped_cap",
			},
			wantCalls: 1,
		},
		{
			cap: 2,
			wantStages: map[string]string{
				"primary_analysis":       "executed",
				"peer_analysis":          "executed",
				"cross_model_discussion": "skipped_cap",
				"primary_adjudication":   "skipped_cap",
			},
			wantCalls: 2,
		},
		{
			cap: 3,
			wantStages: map[string]string{
				"primary_analysis":       "executed",
				"peer_analysis":          "executed",
				"cross_model_discussion": "executed",
				"primary_adjudication":   "skipped_cap",
			},
			wantCalls: 3,
		},
	} {
		t.Run(fmt.Sprintf("cap_%d", tc.cap), func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var body struct {
					Messages []struct {
						Content string `json:"content"`
					} `json:"messages"`
				}
				_ = json.NewDecoder(r.Body).Decode(&body)
				joined := ""
				for _, m := range body.Messages {
					joined += m.Content + "\n"
				}
				if strings.Contains(joined, "Cross-Model Discussion") {
					writeChatJSONResponse(w, map[string]any{
						"disagreements": []map[string]any{
							{
								"id":               "dis_cap",
								"topic":            "Lease cleanup ordering",
								"target_id":        "p_p1",
								"stance":           "CHALLENGE",
								"primary_position": "Set status first",
								"peer_position":    "Release lease safely",
								"evidence_refs":    []string{"pkg/orders/cancel.go:10-16"},
							},
						},
					})
					return
				}
				id := "p_p1"
				ref := "pkg/orders/cancel.go:10-16"
				if strings.Contains(joined, "Role: peer") {
					id = "p_peer_cap"
					ref = "pkg/leases/lease.go:7-13"
				}
				writeChatJSONResponse(w, map[string]any{
					"proposals": []any{
						validDeepProposalJSON(id, "Grounded proposal "+id, ref, "valuable_improvement"),
					},
				})
			}))
			defer srv.Close()

			svc, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
			resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
				Action:        transport.ProjectActionImprove,
				WorkspacePath: ws,
				DeepMode:      true,
				MaxModelCalls: tc.cap,
			}, "anthropic-host", nil)
			if err != nil {
				t.Fatalf("cap=%d failed: %v", tc.cap, err)
			}
			if calls.Load() != tc.wantCalls {
				t.Fatalf("cap=%d expected %d HTTP calls, got %d", tc.cap, tc.wantCalls, calls.Load())
			}
			got := map[string]string{}
			for _, st := range resp.Improvement.DeepModeStages {
				got[st.Stage] = st.Status
			}
			for k, want := range tc.wantStages {
				if got[k] != want {
					t.Fatalf("cap=%d stage %s status=%q, want %q (all=%+v)", tc.cap, k, got[k], want, got)
				}
			}
		})
	}

	// 2. RetryMargin isolation: under MaxModelCalls=2 (RetryMargin=0), Primary returning malformed JSON
	// fails Turn 1 and MUST be blocked from retrying into Turn 2 so Peer STILL executes using its reserved slot!
	t.Run("retry_margin_isolation_preserves_peer_slot", func(t *testing.T) {
		var primaryHTTP, peerHTTP atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body struct {
				Messages []struct {
					Content string `json:"content"`
				} `json:"messages"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			joined := ""
			for _, m := range body.Messages {
				joined += m.Content + "\n"
			}
			if strings.Contains(joined, "Role: peer") {
				peerHTTP.Add(1)
				writeChatJSONResponse(w, map[string]any{
					"proposals": []any{
						validDeepProposalJSON("p_peer_saved", "Peer survived retry starvation", "pkg/leases/lease.go:7-13", "valuable_improvement"),
					},
				})
				return
			}
			primaryHTTP.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{"finish_reason": "stop", "message": map[string]any{"role": "assistant", "content": "NOT-VALID-JSON"}}},
				"usage":   map[string]any{"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
			})
		}))
		defer srv.Close()

		svc, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
		resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			MaxModelCalls: 2,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("retry isolation improve failed: %v", err)
		}
		if primaryHTTP.Load() != 1 || peerHTTP.Load() != 1 {
			t.Fatalf("RetryMargin=0 MUST preserve peer slot instead of letting primary retry! primary=%d peer=%d", primaryHTTP.Load(), peerHTTP.Load())
		}
		if !resp.Improvement.DeepModeExecuted {
			t.Fatalf("expected DeepModeExecuted=true because peer succeeded")
		}
	})

	// 3. Budget exhaustion skips stages cleanly as skipped_budget.
	t.Run("budget_exhausted_reports_skipped_budget", func(t *testing.T) {
		var budgetCalls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			budgetCalls.Add(1)
			writeChatJSONResponse(w, map[string]any{
				"proposals": []any{
					validDeepProposalJSON("p_b1", "Budget item", "pkg/orders/cancel.go:10-16", "valuable_improvement"),
				},
			})
		}))
		defer srv.Close()

		svc, cfg, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
		for i := range cfg.Models {
			cfg.Models[i].Pricing = &types.ModelPricing{FixedPerCallUSD: 0.50}
		}
		// Budget allows only 1 call ($0.60 < 2 * $0.50).
		resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
			CostBudgetUSD: 0.60,
		}, "anthropic-host", nil)
		if err != nil {
			t.Fatalf("budget-capped deep_mode should report stages instead of failing: %v", err)
		}
		if budgetCalls.Load() != 1 || !resp.Improvement.DeepModeExecuted {
			t.Fatalf("expected 1 call executed, calls=%d deep=%+v", budgetCalls.Load(), resp.Improvement)
		}
		got := map[string]string{}
		for _, st := range resp.Improvement.DeepModeStages {
			got[st.Stage] = st.Status
		}
		if got["primary_analysis"] != "executed" || got["peer_analysis"] != "skipped_budget" {
			t.Fatalf("expected primary executed and peer skipped_budget, got %+v", got)
		}
	})
}

func TestPhase8DeepImprovePreMergeValidationAndAdjudicationBinding(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	// Pre-populate malformed / ungrounded proposals, disagreements, and adjudications from mock engine.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Messages []struct {
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		joined := ""
		for _, m := range body.Messages {
			joined += m.Content + "\n"
		}

		switch {
		case strings.Contains(joined, "Primary Adjudication"):
			writeChatJSONResponse(w, map[string]any{
				"adjudications": []map[string]any{
					// Rejected: unknown proposal_id!
					{
						"proposal_id":   "unknown_prop_999",
						"disposition":   "accepted",
						"rationale":     "Should be rejected for unknown proposal_id",
						"evidence_refs": []string{"pkg/orders/cancel.go:10-16"},
					},
					// Rejected: out-of-range line anchor!
					{
						"proposal_id":   "p_valid_1",
						"disposition":   "accepted",
						"rationale":     "Out-of-range line number",
						"evidence_refs": []string{"pkg/orders/cancel.go:999"},
					},
					// Rejected: target proposal is about pkg/orders/cancel.go, adjudication cites UNRELATED internal/cli/render.go!
					{
						"proposal_id":   "p_valid_1",
						"disposition":   "accepted",
						"rationale":     "Citing unrelated CLI banner file",
						"evidence_refs": []string{"internal/cli/render.go:1-5"},
					},
					// Accepted: valid proposal_id + valid line range + 1-hop EdgeImports module neighbor pkg/leases/lease.go!
					{
						"proposal_id":           "p_valid_1",
						"disposition":           "accepted",
						"rationale":             "1-hop imported lease manager lacks cleanup call from CancelOrder",
						"evidence_refs":         []string{"pkg/leases/lease.go:7-13"},
						"recommendation_bucket": "mandatory_correction",
					},
				},
			})
		case strings.Contains(joined, "Cross-Model Discussion"):
			writeChatJSONResponse(w, map[string]any{
				"disagreements": []map[string]any{
					// Dropped: unrelated file citation vs target proposal!
					{
						"id":               "dis_bad_unrelated",
						"topic":            "Unrelated disagreement",
						"target_id":        "p_valid_1",
						"stance":           "CHALLENGE",
						"primary_position": "Pos A",
						"peer_position":    "Pos B",
						"evidence_refs":    []string{"internal/cli/render.go:1-3"},
					},
					// Dropped: out-of-range line!
					{
						"id":               "dis_bad_line",
						"topic":            "Bad line anchor",
						"target_id":        "p_valid_1",
						"stance":           "CHALLENGE",
						"primary_position": "Pos A",
						"peer_position":    "Pos B",
						"evidence_refs":    []string{"pkg/orders/cancel.go:500"},
					},
					// Valid claim-local disagreement:
					{
						"id":               "dis_good_1",
						"topic":            "Release failure propagation",
						"target_id":        "p_valid_1",
						"stance":           "REFINE",
						"primary_position": "Mutate then release",
						"peer_position":    "Release first or roll back",
						"evidence_refs":    []string{"pkg/orders/cancel.go:10-16"},
					},
				},
			})
		case strings.Contains(joined, "Role: peer"):
			badMissing9 := validDeepProposalJSON("p_bad_filler", "Filler proposal", "pkg/leases/lease.go:7-13", "mandatory_correction")
			badMissing9["verification_method"] = "TBD"
			writeChatJSONResponse(w, map[string]any{
				"proposals": []any{badMissing9},
			})
		default:
			badLine := validDeepProposalJSON("p_bad_line", "Out-of-range anchor", "pkg/orders/cancel.go:999", "valuable_improvement")
			badSensitive := validDeepProposalJSON("p_bad_env", "Sensitive env file", ".env:1", "valuable_improvement")
			badLocal := validDeepProposalJSON("p_bad_scope", "Disconnected scope", "internal/cli/render.go:1-5", "valuable_improvement")
			badLocal["impact_scope"] = "pkg/orders/cancel.go"
			validConfirmedClaim := validDeepProposalJSON("p_valid_1", "Release lease in CancelOrder", "pkg/orders/cancel.go:10-16", "mandatory_correction")
			validConfirmedClaim["epistemic_tier"] = "CONFIRMED" // MUST be clamped to INFERRED!
			writeChatJSONResponse(w, map[string]any{
				"proposals": []any{badLine, badSensitive, badLocal, validConfirmedClaim},
			})
		}
	}))
	defer srv.Close()

	svc, _, _ := buildPhase8MockDeepService(t, srv.URL, false, false)
	resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		MaxModelCalls: 5,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("F-015 deep_mode run failed: %v", err)
	}

	imp := resp.Improvement
	// Verify NONE of the invalid proposals merged, AND p_valid_1 was clamped to INFERRED!
	foundValid := false
	for _, it := range imp.Items {
		switch it.ID {
		case "p_bad_line", "p_bad_env", "p_bad_scope", "p_bad_filler":
			t.Fatalf("F-015 violation: ungrounded/filler proposal leaked into Items: %+v", it)
		case "p_valid_1":
			foundValid = true
			if it.EpistemicTier == types.EpistemicConfirmed || it.EpistemicTier == types.EpistemicStronglySupported {
				t.Fatalf("F-015 violation: model proposal must NEVER stay CONFIRMED/STRONGLY_SUPPORTED, got %s", it.EpistemicTier)
			}
			if it.SourceKind != "model_inference" {
				t.Fatalf("expected model_inference source_kind, got %q", it.SourceKind)
			}
		}
	}
	if !foundValid {
		t.Fatalf("expected p_valid_1 in final Items, got %+v", imp.Items)
	}

	// Only dis_good_1 should survive pre-merge validation.
	if len(imp.ModelDisagreements) != 1 || imp.ModelDisagreements[0].ID != "dis_good_1" {
		t.Fatalf("expected ONLY dis_good_1 to survive validation, got %+v", imp.ModelDisagreements)
	}
	// Only the 1-hop imported pkg/leases/lease.go adjudication for p_valid_1 should survive;
	// unknown_prop_999, :999, and internal/cli/render.go MUST all be dropped!
	if len(imp.PrimaryAdjudications) != 1 || imp.PrimaryAdjudications[0].ProposalID != "p_valid_1" ||
		!imp.PrimaryAdjudications[0].EvidenceVerified || imp.PrimaryAdjudications[0].EvidenceRefs[0] != "pkg/leases/lease.go:7-13" {
		t.Fatalf("expected ONLY 1-hop claim-local adjudication for p_valid_1, got %+v", imp.PrimaryAdjudications)
	}
}

func TestPhase8DeepImproveDiscussionRequiresGroundedTargetID(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	graph := &types.ProjectKnowledgeGraph{
		Files: map[string]types.KnowledgeFileState{
			"pkg/orders/cancel.go":   {Path: "pkg/orders/cancel.go"},
			"pkg/leases/lease.go":    {Path: "pkg/leases/lease.go"},
			"internal/cli/render.go": {Path: "internal/cli/render.go"},
		},
	}
	importAdj := map[string]map[string]bool{
		"pkg/orders": {"pkg/leases": true},
		"pkg/leases": {"pkg/orders": true},
	}
	knownProposals := map[string]types.DiscoveryOpportunity{
		"p_valid": {
			ID:           "p_valid",
			Title:        "Release lease on cancel",
			EvidenceRefs: []string{"pkg/orders/cancel.go:10-16"},
		},
		"p_no_anchors": {
			ID:           "p_no_anchors",
			Title:        "Proposal lacking file anchors",
			EvidenceRefs: nil,
		},
		"p_unresolvable_anchor": {
			ID:           "p_unresolvable_anchor",
			Title:        "Proposal with nonexistent file anchor",
			EvidenceRefs: []string{"pkg/missing/nonexistent.go:1-5"},
		},
	}

	parsed := rawDeepDiscussionResponse{
		Disagreements: []rawDeepDisagreement{
			// (a) Missing/empty target_id -> MUST be rejected even with valid file anchor!
			{
				ID:              "dis_missing_target",
				Topic:           "Omitted target_id evasion attempt",
				TargetID:        "",
				Stance:          "CHALLENGE",
				PrimaryPosition: "Position A",
				PeerPosition:    "Position B",
				EvidenceRefs:    []string{"internal/cli/render.go:1-5"},
			},
			// (a2) Whitespace-only target_id -> MUST be rejected!
			{
				ID:              "dis_blank_target",
				Topic:           "Blank target_id evasion attempt",
				TargetID:        "   ",
				Stance:          "REFINE",
				PrimaryPosition: "Position A",
				PeerPosition:    "Position B",
				EvidenceRefs:    []string{"pkg/orders/cancel.go:10-16"},
			},
			// (b1) Target proposal with zero file anchors -> MUST be rejected!
			{
				ID:              "dis_target_no_anchors",
				Topic:           "Target without anchors",
				TargetID:        "p_no_anchors",
				Stance:          "CHALLENGE",
				PrimaryPosition: "Position A",
				PeerPosition:    "Position B",
				EvidenceRefs:    []string{"pkg/orders/cancel.go:10-16"},
			},
			// (b2) Target proposal with unresolvable file anchor -> MUST be rejected!
			{
				ID:              "dis_target_bad_anchor",
				Topic:           "Target with nonexistent anchor",
				TargetID:        "p_unresolvable_anchor",
				Stance:          "CHALLENGE",
				PrimaryPosition: "Position A",
				PeerPosition:    "Position B",
				EvidenceRefs:    []string{"pkg/orders/cancel.go:10-16"},
			},
			// (c1) Valid target but single unrelated citation -> MUST be rejected!
			{
				ID:              "dis_unrelated_single",
				Topic:           "Unrelated file on valid target",
				TargetID:        "p_valid",
				Stance:          "CHALLENGE",
				PrimaryPosition: "Position A",
				PeerPosition:    "Position B",
				EvidenceRefs:    []string{"internal/cli/render.go:1-5"},
			},
			// (c2) Valid target with 1 local citation + 1 unrelated citation -> EVERY citation checked -> MUST be rejected!
			{
				ID:              "dis_unrelated_mixed",
				Topic:           "Mixed local and unrelated citations",
				TargetID:        "p_valid",
				Stance:          "REFINE",
				PrimaryPosition: "Position A",
				PeerPosition:    "Position B",
				EvidenceRefs:    []string{"pkg/orders/cancel.go:10-16", "internal/cli/render.go:1-5"},
			},
			// Positive control: valid target with valid anchor + claim-local 1-hop neighbor citation -> ACCEPTED!
			{
				ID:              "dis_valid_neighbor",
				Topic:           "Valid 1-hop claim-local refinement",
				TargetID:        "p_valid",
				Stance:          "REFINE",
				PrimaryPosition: "Mutate status first",
				PeerPosition:    "Release lease via imported manager",
				EvidenceRefs:    []string{"pkg/orders/cancel.go:10-16", "pkg/leases/lease.go:7-13"},
			},
		},
	}

	lineCache := map[string]int{}
	validDis, _, dropped := validateDiscussionOutputs(parsed, sb, graph, lineCache, importAdj, "gemini-primary", "gpt-peer", knownProposals)
	if dropped != 6 {
		t.Fatalf("F-002 expected 6 invalid discussion notes dropped, got dropped=%d valid=%+v", dropped, validDis)
	}
	if len(validDis) != 1 || validDis[0].ID != "dis_valid_neighbor" {
		t.Fatalf("F-002 expected ONLY dis_valid_neighbor to survive, got %+v", validDis)
	}
}

func TestPhase8DeepImproveEgressDenyPolicyAndCostLedger(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	var outboundCalls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		outboundCalls.Add(1)
		writeChatJSONResponse(w, map[string]any{"proposals": []any{}})
	}))
	defer srv.Close()

	// 1. EgressPolicy LocalOnly must fail closed before sending when remote URL is non-local.
	svcRemote, cfgRemote, _ := buildPhase8MockDeepService(t, "https://api.example.invalid/v1", false, false)
	canonWS, _, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	cfgRemote.Projects = map[string]config.ProjectConfig{
		canonWS: {EgressPolicy: &config.EgressPolicy{LocalOnly: true}},
	}
	if _, err := svcRemote.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
	}, "anthropic-host", nil); !errors.Is(err, engine.ErrEgressPolicyDenied) {
		t.Fatalf("expected ErrEgressPolicyDenied under LocalOnly remote egress, got %v", err)
	}

	// 2. Priced Deep Mode run attaches CostLedger + never leaks .env secret into response.
	svc, cfg, _ := buildPhase8MockDeepService(t, srv.URL, true, false)
	for i := range cfg.Models {
		cfg.Models[i].Pricing = &types.ModelPricing{FixedPerCallUSD: 0.05}
	}
	resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		MaxModelCalls: 1,
		CostBudgetUSD: 0.50,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("priced deep_mode failed: %v", err)
	}
	if outboundCalls.Load() != 1 || resp.CostLedger == nil || resp.CostLedger.SpentUSD < 0.04 {
		t.Fatalf("expected 1 call and CostLedger tracking, calls=%d ledger=%+v", outboundCalls.Load(), resp.CostLedger)
	}
	rawJSON, _ := json.Marshal(resp)
	if bytes.Contains(rawJSON, []byte("sk-phase8-supersecret-123456")) {
		t.Fatalf("sensitive secret leaked into ProjectResponse: %s", string(rawJSON))
	}
}

func TestPhase8UnifiedCompactionParityAndHints(t *testing.T) {
	ws := setupPhase8ImproveWorkspace(t)
	ctx := context.Background()

	// Run compact understand -> preserves BusinessWorkflows + CostLedger/Digest + adds detail="full" hint if truncated.
	var calls atomic.Int32
	longSol := strings.Repeat("Extract lease lifecycle manager and validate state invariants cleanly. ", 6)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		if n <= 2 {
			var props []any
			for i := 1; i <= 11; i++ {
				p := validDeepProposalJSON(fmt.Sprintf("p_comp_%d", i), fmt.Sprintf("Improvement %d", i), "pkg/orders/cancel.go:10-16", "valuable_improvement")
				p["evidence_refs"] = []string{"pkg/orders/cancel.go:1-4", "pkg/orders/cancel.go:5-8", "pkg/orders/cancel.go:10-16", "pkg/leases/lease.go:1-5"}
				p["recommended_solution"] = longSol
				props = append(props, p)
			}
			writeChatJSONResponse(w, map[string]any{"proposals": props})
			return
		}
		writeChatJSONResponse(w, map[string]any{"adjudications": []any{}})
	}))
	defer srv.Close()

	svc, cfg, _ := buildPhase8MockDeepService(t, srv.URL, true, false)
	for i := range cfg.Models {
		cfg.Models[i].Pricing = &types.ModelPricing{FixedPerCallUSD: 0.02}
	}
	compResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		MaxModelCalls: 1,
		Detail:        "compact",
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("compact deep_mode failed: %v", err)
	}
	// F-003: compact mode trims GraphSummary.DenyPolicyDigest & CostLedger.Entries while preserving
	// aggregate ledger totals, top-level EstimatedCostUSD, KnowledgeQuality, ReasoningTrace, Warnings,
	// and DeepMode execution metadata.
	if compResp.GraphSummary == nil || compResp.GraphSummary.DenyPolicyDigest != "" {
		t.Fatalf("F-003 compact mode must omit GraphSummary.DenyPolicyDigest, got %+v", compResp.GraphSummary)
	}
	if compResp.CostLedger == nil || len(compResp.CostLedger.Entries) != 0 || compResp.CostLedger.SpentUSD <= 0 {
		t.Fatalf("F-003 compact mode must trim CostLedger.Entries while keeping totals, got %+v", compResp.CostLedger)
	}
	if compResp.EstimatedCostUSD == nil || *compResp.EstimatedCostUSD <= 0 {
		t.Fatalf("F-003 compact mode must preserve top-level EstimatedCostUSD, got %v", compResp.EstimatedCostUSD)
	}
	if compResp.KnowledgeQuality == nil || len(compResp.ReasoningTrace) == 0 {
		t.Fatalf("F-003 compact mode must preserve KnowledgeQuality & ReasoningTrace: kq=%+v trace=%+v", compResp.KnowledgeQuality, compResp.ReasoningTrace)
	}
	if compResp.Improvement == nil || !compResp.Improvement.DeepModeExecuted || len(compResp.Improvement.DeepModeStages) == 0 {
		t.Fatalf("compact mode must preserve DeepModeExecuted & DeepModeStages")
	}
	if len(compResp.Improvement.Items) > compactMaxDiscoveryItems || len(compResp.Improvement.Items) == 0 {
		t.Fatalf("unexpected compact item count: %d", len(compResp.Improvement.Items))
	}
	firstItem := compResp.Improvement.Items[0]
	if len(firstItem.EvidenceRefs) == 0 || len(firstItem.EvidenceRefs) > 3 {
		t.Fatalf("expected top 1-3 EvidenceRefs retained in compact mode, got %v", firstItem.EvidenceRefs)
	}
	if strings.TrimSpace(firstItem.RecommendedAction) == "" || len(firstItem.RecommendedAction) > compactMaxSolutionChars {
		t.Fatalf("expected truncated non-empty RecommendedAction (<= %d chars), got len=%d val=%q", compactMaxSolutionChars, len(firstItem.RecommendedAction), firstItem.RecommendedAction)
	}
	if firstItem.Bucket == "" || firstItem.ActionTier == "" {
		t.Fatalf("expected Bucket and ActionTier preserved in compact mode: %+v", firstItem)
	}
	if !strings.Contains(compResp.NextAction, `detail="full"`) {
		t.Fatalf("expected detail=\"full\" hint in NextAction when compact truncated, got %q", compResp.NextAction)
	}

	// Verify full mode retains GraphSummary.DenyPolicyDigest & CostLedger.Entries!
	fullResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
		MaxModelCalls: 1,
		Detail:        "full",
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("full deep_mode failed: %v", err)
	}
	if fullResp.GraphSummary == nil || fullResp.GraphSummary.DenyPolicyDigest == "" {
		t.Fatalf("F-003 full mode must retain GraphSummary.DenyPolicyDigest, got %+v", fullResp.GraphSummary)
	}
	if fullResp.CostLedger == nil || len(fullResp.CostLedger.Entries) == 0 {
		t.Fatalf("F-003 full mode must retain CostLedger.Entries, got %+v", fullResp.CostLedger)
	}

	// Verify CompactProjectResponse trims all 3 F-003 fields without mutating original full payload,
	// while keeping top 3 EvidenceRefs, truncated RecommendedSolution, and named top-level fields.
	estCost := 0.04
	origDisc := &transport.ProjectResponse{
		Action:        transport.ProjectActionDiscover,
		WorkspaceHash: "ws_comp",
		GraphSummary: &types.KnowledgeGraphSummary{
			WorkspaceHash:    "ws_comp",
			DenyPolicyDigest: "sha256:full_digest_keep",
			FileCount:        4,
		},
		Opportunities: []types.DiscoveryOpportunity{{
			ID:                  "opp_c1",
			Title:               "Compact discovery item",
			Bucket:              types.BucketValuableImprovement,
			ActionTier:          types.ActionTierOptionalImprovement,
			EvidenceRefs:        []string{"a.go:1", "b.go:2", "c.go:3", "d.go:4"},
			RecommendedSolution: longSol,
			VerificationMethod:  longSol,
		}},
		ModelReasoning: &types.ModelReasoningSummary{Mode: "single_model", NoveltyKey: "nv_key_keep"},
		CostLedger: &types.CostLedgerSnapshot{
			BudgetUSD: 0.50,
			SpentUSD:  0.04,
			Entries:   []types.CostEntry{{AttemptID: "att_1", Provider: "openai", Model: "gpt-5.4", ActualUSD: 0.04}},
		},
		EstimatedCostUSD:          &estCost,
		KnowledgeQuality:          &types.KnowledgeQualityReport{SemanticEdgeCount: 12},
		SuppressedRecommendations: []types.SuppressedRecommendation{{OpportunityID: "sup_1", Reason: "suppressed_by_accepted_decision"}},
		ReasoningTrace:            []types.ReasoningLayerRecord{{Layer: "static_graph", Status: "executed"}},
		Warnings:                  []string{"advisory_note"},
	}
	compDisc := CompactProjectResponse(origDisc)
	if len(compDisc.Opportunities[0].EvidenceRefs) != 3 {
		t.Fatalf("compact discovery expected top 3 EvidenceRefs retained, got %v", compDisc.Opportunities[0].EvidenceRefs)
	}
	if strings.TrimSpace(compDisc.Opportunities[0].RecommendedSolution) == "" || len(compDisc.Opportunities[0].RecommendedSolution) > compactMaxSolutionChars {
		t.Fatalf("compact discovery expected truncated RecommendedSolution (not wiped!), got %q", compDisc.Opportunities[0].RecommendedSolution)
	}
	if compDisc.GraphSummary == nil || compDisc.GraphSummary.DenyPolicyDigest != "" {
		t.Fatalf("F-003 compact must omit GraphSummary.DenyPolicyDigest, got %+v", compDisc.GraphSummary)
	}
	if compDisc.ModelReasoning == nil || compDisc.ModelReasoning.NoveltyKey != "" {
		t.Fatalf("F-003 compact must omit ModelReasoning.NoveltyKey, got %+v", compDisc.ModelReasoning)
	}
	if compDisc.CostLedger == nil || len(compDisc.CostLedger.Entries) != 0 || compDisc.CostLedger.SpentUSD != 0.04 {
		t.Fatalf("F-003 compact must trim CostLedger.Entries while preserving SpentUSD, got %+v", compDisc.CostLedger)
	}
	if compDisc.KnowledgeQuality == nil || len(compDisc.SuppressedRecommendations) != 1 || len(compDisc.ReasoningTrace) != 1 ||
		compDisc.EstimatedCostUSD == nil || *compDisc.EstimatedCostUSD != 0.04 || len(compDisc.Warnings) != 1 {
		t.Fatalf("F-003 compact dropped required top-level fields: %+v", compDisc)
	}
	// Original full payload must remain unmutated with all 3 fields intact!
	if origDisc.GraphSummary.DenyPolicyDigest != "sha256:full_digest_keep" ||
		origDisc.ModelReasoning.NoveltyKey != "nv_key_keep" ||
		len(origDisc.CostLedger.Entries) != 1 {
		t.Fatalf("CompactProjectResponse mutated original full response: gs=%+v mr=%+v cl=%+v", origDisc.GraphSummary, origDisc.ModelReasoning, origDisc.CostLedger)
	}
	// Wire JSON check: compact omits all 3 keys; full includes all 3 keys.
	compWire, _ := json.Marshal(compDisc)
	fullWire, _ := json.Marshal(origDisc)
	for _, omitted := range []string{`"deny_policy_digest"`, `"novelty_key"`, `"entries"`} {
		if bytes.Contains(compWire, []byte(omitted)) {
			t.Fatalf("F-003 compact wire JSON still contains %s:\n%s", omitted, string(compWire))
		}
		if !bytes.Contains(fullWire, []byte(omitted)) {
			t.Fatalf("F-003 full wire JSON missing %s:\n%s", omitted, string(fullWire))
		}
	}
	if !strings.Contains(compDisc.NextAction, `detail="full"`) {
		t.Fatalf("expected detail=\"full\" hint on truncated discovery, got %q", compDisc.NextAction)
	}

	// Verify compact Understanding BusinessWorkflows compaction + truncation hint.
	workflows := make([]types.BusinessWorkflow, 6)
	for i := range workflows {
		workflows[i] = types.BusinessWorkflow{
			ID:                        fmt.Sprintf("wf_%d", i),
			Name:                      fmt.Sprintf("Workflow %d", i),
			CrossModulePath:           []string{"modA -> modB"},
			ErrorAndCompensationPaths: []string{"Rollback"},
			RelevantTests:             []string{"pkg/orders/cancel_test.go"},
		}
	}
	compUnd := compactProjectResponse(&transport.ProjectResponse{
		Action: transport.ProjectActionUnderstand,
		Understanding: &types.ProjectUnderstanding{
			BusinessWorkflows: &types.BusinessWorkflowMap{Workflows: workflows},
		},
	})
	if compUnd.Understanding == nil || compUnd.Understanding.BusinessWorkflows == nil {
		t.Fatalf("expected BusinessWorkflows preserved in compact mode")
	}
	if len(compUnd.Understanding.BusinessWorkflows.Workflows) != 4 {
		t.Fatalf("expected BusinessWorkflows.Workflows capped at 4 in compact mode, got %d", len(compUnd.Understanding.BusinessWorkflows.Workflows))
	}
	if len(compUnd.Understanding.BusinessWorkflows.Workflows[0].CrossModulePath) != 0 {
		t.Fatalf("expected verbose workflow paths compacted in compact mode")
	}
	if !strings.Contains(compUnd.NextAction, `detail="full"`) {
		t.Fatalf("expected detail=\"full\" hint on truncated BusinessWorkflows, got %q", compUnd.NextAction)
	}
}
