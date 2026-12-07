package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// TestPhase6Audit1F001PreventStrandedCollabOnGCRace verifies that neither Decide(record) nor
// Tasks(create) can create or recreate an orphaned collab/<auditID>.json sidecar if Session GC
// archives/deletes the live session between store.Load and collab.UpdateTx.
func TestPhase6Audit1F001PreventStrandedCollabOnGCRace(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"go.mod": "module example.com/gc_race\n\ngo 1.24\n",
		"app.go": "package app\nfunc Run() {}\n",
	})
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "issue in app.go",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:2", Summary: "Empty body"},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()
	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit before GC race",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"claude-opus"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	preSess, err := store.Load(stResp.AuditID)
	if err != nil {
		t.Fatalf("store.Load before GC: %v", err)
	}

	// Simulate Session GC archiving/removing the live audit & collab sidecar AFTER store.Load
	// succeeded in Decide/Tasks, BEFORE UpdateTx acquires collab.lock.
	if _, err := session.ArchiveAuditSession(sessionsDir, stResp.AuditID, preSess.UpdatedAt); err != nil {
		t.Fatalf("ArchiveAuditSession: %v", err)
	}
	if _, err := svc.collabStore.LoadArtifactFree(stResp.AuditID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no live collab sidecar after GC archive, got err=%v", err)
	}

	_, decErr := svc.decide.recordDecision(ctx, stResp.AuditID, preSess, transport.DecideRequest{
		Action:    "record",
		AuditID:   stResp.AuditID,
		Outcome:   types.DecisionAccept,
		Rationale: "Attempt late record after GC",
	}, "full")
	if decErr == nil || !strings.Contains(decErr.Error(), "no longer active in live store") {
		t.Fatalf("expected live-store error from recordDecision after GC removal, got %v", decErr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(stResp.AuditID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("recordDecision stranded orphaned collab sidecar after GC: err=%v", err)
	}

	_, taskErr := svc.tasks.createTask(ctx, stResp.AuditID, preSess, transport.TasksRequest{
		Action:        "create",
		AuditID:       stResp.AuditID,
		Title:         "Late task after GC",
		AffectedFiles: []string{"app.go"},
	}, "full")
	if taskErr == nil || !strings.Contains(taskErr.Error(), "no longer active in live store") {
		t.Fatalf("expected live-store error from createTask after GC removal, got %v", taskErr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(stResp.AuditID); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("createTask stranded orphaned collab sidecar after GC: err=%v", err)
	}
}

// TestPhase6Audit1F003AuditWorkflowImpactUsesPlannedDepth verifies that StartAudit's workflow
// impact analysis honors wfPlan.ImpactMaxDepth (e.g. ARCHITECTURE_REVIEW depth 5 reaches a
// 3-hop transitive importer while BUG_FIX depth 2 stops at depth 2).
func TestPhase6Audit1F003AuditWorkflowImpactUsesPlannedDepth(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"go.mod": "module example.com/depth3\n\ngo 1.24\n",
		"pkg/core/core.go": `package core
func Core() int { return 42 }
`,
		"pkg/m1/m1.go": `package m1
import "example.com/depth3/pkg/core"
func M1() int { return core.Core() }
`,
		"pkg/m2/m2.go": `package m2
import "example.com/depth3/pkg/m1"
func M2() int { return m1.M1() }
`,
		"pkg/m3/m3.go": `package m3
import "example.com/depth3/pkg/m2"
func M3() int { return m2.M2() }
`,
		"pkg/m3/m3_test.go": `package m3
import "testing"
func TestM3(t *testing.T) {
	if M3() != 42 { t.Fatal("bad") }
}
`,
	})
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mu sync.Mutex
	promptsByObj := map[string]string{}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			mu.Lock()
			promptsByObj[req.UserPrompt] = req.SystemPrompt
			mu.Unlock()
			ev := []types.FileEvidence{testFileEvidence(t, ws, "pkg/core/core.go", 1, 2)}
			return fakeValidatedOutcome(req, testPassResult("ok"), ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	archResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:     ws,
		Objective:         "Architecture depth-5 impact check",
		AuditType:         types.AuditCodeDelivery,
		DeliveryMode:      types.DeliveryPreCommit,
		TaskType:          types.TaskArchitectureReview,
		UseKnowledgeGraph: boolPtr(true),
		FocusPaths:        []string{"pkg/core/core.go"},
		Models:            []string{"claude-opus"},
		CallerFamily:      "google",
		WaitSeconds:       intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(ARCHITECTURE_REVIEW): %v", err)
	}
	if archResp.WorkflowPlan == nil || archResp.WorkflowPlan.ImpactMaxDepth != 5 {
		t.Fatalf("expected ARCHITECTURE_REVIEW ImpactMaxDepth=5, got %+v", archResp.WorkflowPlan)
	}

	bugResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:     ws,
		Objective:         "Bugfix depth-2 impact check",
		AuditType:         types.AuditCodeDelivery,
		DeliveryMode:      types.DeliveryPreCommit,
		TaskType:          types.TaskBugFix,
		UseKnowledgeGraph: boolPtr(true),
		FocusPaths:        []string{"pkg/core/core.go"},
		Models:            []string{"claude-opus"},
		CallerFamily:      "google",
		WaitSeconds:       intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(BUG_FIX): %v", err)
	}
	if bugResp.WorkflowPlan == nil || bugResp.WorkflowPlan.ImpactMaxDepth != 2 {
		t.Fatalf("expected BUG_FIX ImpactMaxDepth=2, got %+v", bugResp.WorkflowPlan)
	}

	var archPrompt, bugPrompt string
	mu.Lock()
	for p := range promptsByObj {
		if strings.Contains(p, "Architecture depth-5 impact check") {
			archPrompt = p
		}
		if strings.Contains(p, "Bugfix depth-2 impact check") {
			bugPrompt = p
		}
	}
	mu.Unlock()

	if !strings.Contains(archPrompt, "### System Impact Blast-Radius Hints (Advisory)") {
		t.Fatalf("expected workflow impact context in ARCHITECTURE_REVIEW prompt, got:\n%s", archPrompt)
	}
	// Depth 5 reaches pkg/m1 (direct) + pkg/m2 (hop 2) + pkg/m3 (hop 3) => 4 modules total, 2 transitive importers.
	if !strings.Contains(archPrompt, "Blast radius covers 4 module(s): 1 target, 1 direct importer(s), and 2 transitive importer(s).") {
		t.Fatalf("expected 3-hop dependency (4 modules, 2 transitive importers) in ARCHITECTURE_REVIEW impact prompt, got:\n%s", archPrompt)
	}
	// BUG_FIX depth 2 stops at pkg/m2 => 3 modules total, 1 transitive importer.
	if !strings.Contains(bugPrompt, "Blast radius covers 3 module(s): 1 target, 1 direct importer(s), and 1 transitive importer(s).") {
		t.Fatalf("expected BUG_FIX depth 2 to stop at 3 modules (1 transitive importer), got:\n%s", bugPrompt)
	}
}

// TestPhase6Audit1F004BugFixFastReasoningPreservesStaticDiscovery verifies that passing
// reasoning_depth=fast on BUG_FIX verify_project(discover) preserves BUG_FIX's narrow 3
// perspectives and 5-item cap while applying fast depth independently to model reasoning.
func TestPhase6Audit1F004BugFixFastReasoningPreservesStaticDiscovery(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "pkg", "api"), 0o700); err != nil {
		t.Fatalf("mkdir api: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "cmd", "cli"), 0o700); err != nil {
		t.Fatalf("mkdir cli: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/bugfast\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "api", "handler.go"), []byte(`package api
import (
	"encoding/json"
	"net/http"
)
func Handle(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	panic("not implemented")
}
`), 0o600); err != nil {
		t.Fatalf("write handler.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "cmd", "cli", "main.go"), []byte(`package main
import (
	"fmt"
	"os"
)
func main() {
	fmt.Println(os.Args[1])
}
`), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		content := `{"opportunities":[{"id":"mod-bug-1","title":"Validate nil body","perspective":"reliability","epistemic_tier":"INFERRED","what_is_missing":"Body nil check","why_it_matters":"Prevents panic","affected_workflow":"Handle","evidence_refs":["pkg/api/handler.go:6"],"consequence_if_unresolved":"Panic","recommended_solution":"Guard body","estimated_cost":"Low","expected_benefit":"Safer handler","user_value":4,"engineering_impact":4,"implementation_cost":1,"technical_risk":1,"confidence":0.8}],"evolution_risks":[]}`
		resp := map[string]any{
			"id":      "chatcmpl-bugfast",
			"object":  "chat.completion",
			"choices": []map[string]any{{"index": 0, "message": map[string]any{"role": "assistant", "content": content}, "finish_reason": "stop"}},
			"usage":   map[string]any{"prompt_tokens": 100, "completion_tokens": 50, "total_tokens": 150},
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}))
	defer srv.Close()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"mockprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 5,
		},
	}
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "gpt-a",
			Family:    "openai",
			Engine:    "multi-provider",
			Provider:  "mockprov",
			Model:     "gpt-a",
			APIFormat: config.APIFormatOpenAIChat,
			Pricing:   &types.ModelPricing{InputPer1M: 1, OutputPer1M: 2, FixedPerCallUSD: 0.001},
		},
	}
	eng := engine.NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	resp, err := svc.ProjectWithHost(context.Background(), transport.ProjectRequest{
		Action:         transport.ProjectActionDiscover,
		WorkspacePath:  ws,
		TaskType:       types.TaskBugFix,
		ReasoningDepth: types.WorkflowDepthFast,
		Objective:      "Fix request panic in handler",
		CallerFamily:   "anthropic",
		UseModel:       true,
		CostBudgetUSD:  5.0,
	}, "", nil)
	if err != nil {
		t.Fatalf("Project(discover BUG_FIX + fast): %v", err)
	}
	wantPersp := []string{"reliability", "code_quality", "functional_completeness"}
	if resp.WorkflowPlan == nil || resp.WorkflowPlan.DiscoveryMaxItems != 5 || !slices.Equal(resp.WorkflowPlan.DiscoveryPerspectives, wantPersp) {
		t.Fatalf("BUG_FIX + fast broadened WorkflowPlan: got %+v, want max=5 perspectives=%v", resp.WorkflowPlan, wantPersp)
	}
	if resp.ModelReasoning == nil || resp.ModelReasoning.ReasoningDepth != "fast" {
		t.Fatalf("expected ModelReasoning.ReasoningDepth=fast, got %+v", resp.ModelReasoning)
	}
	if len(resp.Opportunities) == 0 || len(resp.Opportunities) > 5 {
		t.Fatalf("expected 1..5 opportunities under BUG_FIX 5-item cap, got %d", len(resp.Opportunities))
	}
	allowed := map[types.DiscoveryPerspective]bool{
		types.PerspectiveReliability:            true,
		types.PerspectiveCodeQuality:            true,
		types.PerspectiveFunctionalCompleteness: true,
	}
	for _, opp := range resp.Opportunities {
		if !allowed[opp.Perspective] {
			t.Fatalf("unexpected non-BUG_FIX perspective %q leaked into opportunities: %+v", opp.Perspective, opp)
		}
	}
}

// TestPhase6Audit2F002AdvisoryModeStripsReviewerCommands verifies that in Read-only (advisory)
// mode (via config autonomy.mode=advisory OR request autonomy_mode=advisory), StartAudit and
// Reverify strip live-workspace trusted commands so reviewers rely on host_command_outputs.
func TestPhase6Audit2F002AdvisoryModeStripsReviewerCommands(t *testing.T) {
	cases := []struct {
		name           string
		cfgAutonomy    string
		reqAutonomy    string
		wantStripCmds  bool
	}{
		{
			name:          "operator_advisory_mode",
			cfgAutonomy:   config.AutonomyModeAdvisory,
			reqAutonomy:   "",
			wantStripCmds: true,
		},
		{
			name:          "request_tightened_advisory_mode",
			cfgAutonomy:   config.AutonomyModeCollaborative,
			reqAutonomy:   config.AutonomyModeAdvisory,
			wantStripCmds: true,
		},
		{
			name:          "default_collaborative_mode_keeps_commands",
			cfgAutonomy:   config.AutonomyModeCollaborative,
			reqAutonomy:   "",
			wantStripCmds: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			initTestGitWorkspace(t, ws, map[string]string{
				"go.mod": "module example.com/advcmds\n\ngo 1.24\n",
				"app.go": "package app\nfunc Run() bool { return true }\n",
			})

			cfg := testConfig()
			cfg.Autonomy.Mode = tc.cfgAutonomy
			addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
				"test": {Cmd: []string{"go", "version"}, TimeoutSeconds: 10},
			})

			sessionsDir := t.TempDir()
			store, err := session.NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			var mu sync.Mutex
			seenCmdIDsByRound := map[int][]string{}
			seenCmdStatusByRound := map[int]string{}
			reg := engine.NewRegistry()
			reg.Register(&fakeEngine{
				handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
					execRes, rerr := req.Sandbox.RunVerifyCommand(ctx, "test")
					if rerr != nil {
						return engine.RoundOutcome{}, rerr
					}
					mu.Lock()
					seenCmdIDsByRound[req.Round] = req.Sandbox.TrustedCommandIDs()
					seenCmdStatusByRound[req.Round] = execRes.Status
					mu.Unlock()

					ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
					if req.Round == 1 {
						res := &types.RoundResult{
							Verdict:            types.VerdictFail,
							Summary:            "needs follow-up",
							DerivedInvariants:  testPassInvariants(),
							Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "app.go:1-2"}},
							Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
							Findings: []types.Finding{
								{ID: "F-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "app.go:2", Summary: "Check return"},
							},
						}
						return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
					}
					passRes := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "verified via host output",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusFixed, Location: "app.go:2", Summary: "Check return"},
						},
					}
					return fakeValidatedOutcome(req, passRes, ev, nil, nil, nil)
				},
			})

			svc := New(cfg, store, reg, prompts.NewBuilder(""))
			ctx := context.Background()
			hostOut := []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0, Output: "ok"}}

			stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath:      ws,
				Objective:          "Check advisory command stripping",
				AuditType:          types.AuditCodeDelivery,
				DeliveryMode:       types.DeliveryPreCommit,
				AutonomyMode:       tc.reqAutonomy,
				HostCommandOutputs: hostOut,
				Models:             []string{"claude-opus"},
				CallerFamily:       "google",
				WaitSeconds:        intPtr(10),
			}, "", nil)
			if err != nil {
				t.Fatalf("StartAudit: %v", err)
			}

			revResp, err := svc.Reverify(ctx, transport.ReverifyRequest{
				AuditID:            stResp.AuditID,
				AuthorResponse:     "Addressed finding",
				HostCommandOutputs: hostOut,
				WaitSeconds:        intPtr(10),
			}, nil)
			if err != nil {
				t.Fatalf("Reverify: %v", err)
			}
			if revResp.Verdict != types.VerdictPass {
				t.Fatalf("expected Reverify PASS with host_command_outputs, got %+v", revResp)
			}

			mu.Lock()
			defer mu.Unlock()
			for _, round := range []int{1, 2} {
				ids := seenCmdIDsByRound[round]
				status := seenCmdStatusByRound[round]
				if tc.wantStripCmds {
					if len(ids) != 0 {
						t.Fatalf("round %d in advisory mode exposed trusted commands %v, want empty", round, ids)
					}
					if status != "unavailable" {
						t.Fatalf("round %d RunVerifyCommand status = %q, want unavailable", round, status)
					}
				} else {
					if len(ids) != 1 || ids[0] != "test" {
						t.Fatalf("round %d in collaborative mode expected [test], got %v", round, ids)
					}
					if status != "executed" {
						t.Fatalf("round %d RunVerifyCommand status = %q, want executed", round, status)
					}
				}
			}
		})
	}
}

// TestPhase6Audit2F003AndF004TaskDecisionScopeValidationAndProjection verifies:
// (a) A decision-bound task with an existing file + a planned nonexistent file still links the
//     decision to the existing file in KG (while preserving strict denylist fail-closed checks).
// (b) Project(query: decisions_for_scope) returns the exact decision ID BEFORE Project(sync)
//     via artifact-free projection, and Project(impact) includes the task-scoped decision.
func TestPhase6Audit2F003AndF004TaskDecisionScopeValidationAndProjection(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		".crossverify.yaml": "deny_globs:\n  - \"secret/**\"\n",
		"go.mod":            "module example.com/taskdec\n\ngo 1.24\n",
		"pkg/existing.go":   "package pkg\nfunc Existing() int { return 1 }\n",
		"secret/vault.go":   "package secret\nconst Token = \"x\"\n",
	})
	cfg := testConfig()

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "pkg/existing.go", 1, 2)}
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "option A selected",
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption: "opt_a",
					Rationale:         "Use existing package boundary",
					Options: []types.OptionAssessment{
						{
							OptionID:         "opt_a",
							Feasibility:      "VIABLE",
							Pros:             []string{"Fits existing pkg"},
							Cons:             []string{"Coupled to pkg"},
							CodebaseEvidence: []string{"pkg/existing.go:2"},
						},
						{
							OptionID:         "opt_b",
							Feasibility:      "RISKY",
							Pros:             []string{"Isolated"},
							Cons:             []string{"Extra package overhead"},
							CodebaseEvidence: []string{"pkg/existing.go:1"},
						},
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Select package architecture",
		AuditType:     types.AuditOptionSelection,
		Options: []types.CandidateOption{
			{ID: "opt_a", Title: "Extend pkg", Summary: "Keep helpers in pkg"},
			{ID: "opt_b", Title: "New root pkg", Summary: "Separate top-level package"},
		},
		Models:       []string{"claude-opus"},
		CallerFamily: "google",
		WaitSeconds:  intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:    "record",
		AuditID:   stResp.AuditID,
		Outcome:   types.DecisionAccept,
		Rationale: "Adopt opt_a in pkg",
	})
	if err != nil || decResp.Decision == nil {
		t.Fatalf("Decide: resp=%+v err=%v", decResp, err)
	}
	decID := decResp.Decision.ID

	// Task bound to decID references existing pkg/existing.go AND planned pkg/new_test.go (does not exist on disk).
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          stResp.AuditID,
		Title:            "Add tests alongside existing implementation",
		DecisionID:       decID,
		AffectedFiles:    []string{"pkg/existing.go", "pkg/new_test.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}

	// (b) BEFORE Project(sync): decisions_for_scope returns decID via artifact-free projection!
	qBefore, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/existing.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query decisions_for_scope before sync): %v", err)
	}
	if qBefore.QueryResult == nil || len(qBefore.QueryResult.CrossSessionRefs) != 1 || qBefore.QueryResult.CrossSessionRefs[0].CanonicalID != decID {
		t.Fatalf("expected decision %q before sync via artifact-free projection, got %+v", decID, qBefore.QueryResult)
	}

	// (a) Project(sync) links NodeDecision to existing pkg/existing.go despite nonexistent pkg/new_test.go!
	syncResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(sync): %v", err)
	}
	kgRec, err := svc.KnowledgeStore().Load(syncResp.WorkspaceHash)
	if err != nil || kgRec == nil || kgRec.Graph == nil {
		t.Fatalf("KnowledgeStore.Load: err=%v rec=%+v", err, kgRec)
	}
	wantNodeID := "decision:" + stResp.AuditID + ":" + decID
	decNode, ok := kgRec.Graph.Nodes[wantNodeID]
	if !ok || decNode.Kind != types.NodeDecision {
		t.Fatalf("expected NodeDecision %q in KG despite planned nonexistent file, got ok=%v node=%+v", wantNodeID, ok, decNode)
	}
	if !slices.Equal(decNode.SourcePaths, []string{"pkg/existing.go"}) {
		t.Fatalf("expected SourcePaths=[pkg/existing.go], got %v", decNode.SourcePaths)
	}

	// Also verify Project(impact) surfaces the task-scoped decision in CrossSessionRefs.
	impResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:         transport.ProjectActionImpact,
		WorkspacePath:  ws,
		TargetPaths:    []string{"pkg/existing.go"},
		ProposedChange: "Refactor Existing signature",
	}, nil)
	if err != nil {
		t.Fatalf("Project(impact): %v", err)
	}
	foundInImpact := false
	if impResp.Impact != nil {
		for _, ref := range impResp.Impact.CrossSessionRefs {
			if ref.Kind == "decision" && ref.CanonicalID == decID {
				foundInImpact = true
				break
			}
		}
	}
	if !foundInImpact {
		t.Fatalf("expected decision %q in Project(impact) CrossSessionRefs, got %+v", decID, impResp.Impact)
	}

	// Security check: task bound to a decision containing a denied path (secret/vault.go) MUST still fail closed!
	decDeniedResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:    "record",
		AuditID:   stResp.AuditID,
		Outcome:   types.DecisionPartialAccept,
		Rationale: "Secondary decision",
	})
	if err != nil || decDeniedResp.Decision == nil {
		t.Fatalf("Decide(denied candidate): resp=%+v err=%v", decDeniedResp, err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          stResp.AuditID,
		Title:            "Touch denied vault path",
		DecisionID:       decDeniedResp.Decision.ID,
		AffectedFiles:    []string{"pkg/existing.go", "secret/vault.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create denied): %v", err)
	}
	qAfterDenied, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/existing.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query after denied task): %v", err)
	}
	for _, ref := range qAfterDenied.QueryResult.CrossSessionRefs {
		if ref.CanonicalID == decDeniedResp.Decision.ID {
			t.Fatalf("denied-path task decision %q leaked into CrossSessionRefs", decDeniedResp.Decision.ID)
		}
	}
	if _, err := svc.Project(ctx, transport.ProjectRequest{Action: transport.ProjectActionSync, WorkspacePath: ws}, nil); err != nil {
		t.Fatalf("Project(sync after denied): %v", err)
	}
	kgAfterDenied, err := svc.KnowledgeStore().Load(syncResp.WorkspaceHash)
	if err != nil {
		t.Fatalf("KnowledgeStore.Load after denied: %v", err)
	}
	deniedNodeID := "decision:" + stResp.AuditID + ":" + decDeniedResp.Decision.ID
	if _, leaked := kgAfterDenied.Graph.Nodes[deniedNodeID]; leaked {
		t.Fatalf("denied-path task decision %q leaked into KG nodes", deniedNodeID)
	}
}

// TestPhase6Audit1F007DiscussWriterAbortsAfterGCArchivesAudit verifies that Discuss
// writers fail closed without stranding an orphaned collab/<auditID>.json sidecar when
// Session GC has archived the audit (both before Discuss begins and in the race after
// session snapshot load before UpdateTx/ClaimCollabAttempt fires).
func TestPhase6Audit1F007DiscussWriterAbortsAfterGCArchivesAudit(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"go.mod": "module example.com/gc_discuss\n\ngo 1.24\n",
		"app.go": "package app\nfunc Run() {}\n",
	})
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "issue in app.go",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:2", Summary: "Empty body"},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	startAndAge := func(obj string) string {
		stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     obj,
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			Models:        []string{"claude-opus"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit(%s): %v", obj, err)
		}
		if _, err := store.Update(stResp.AuditID, func(s *persistence.Session) error {
			s.UpdatedAt = time.Now().UTC().Add(-48 * time.Hour)
			return nil
		}); err != nil {
			t.Fatalf("age audit %s: %v", stResp.AuditID, err)
		}
		return stResp.AuditID
	}

	// 1. Expired session archived by Session GC before svc.Discuss is called.
	auditID1 := startAndAge("Discuss after GC archive")
	gcRep1, err := session.RunSessionGC(sessionsDir, session.GCOptions{
		MaxAge:  time.Hour,
		Archive: true,
		Now:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("RunSessionGC(1): %v", err)
	}
	if !slices.Contains(gcRep1.Archived, auditID1) {
		t.Fatalf("expected RunSessionGC to archive %s, got Archived=%v Pinned=%+v", auditID1, gcRep1.Archived, gcRep1.Pinned)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no live collab sidecar after GC archive, got err=%v", err)
	}

	if _, derr := svc.Discuss(ctx, transport.DiscussRequest{
		Action:  "start",
		AuditID: auditID1,
		Topic:   "Late discuss after GC",
		Message: "Attempt late start",
	}, nil); derr == nil || !strings.Contains(derr.Error(), "no longer active in live store") {
		t.Fatalf("expected Discuss after GC to fail with 'no longer active in live store', got %v", derr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID1); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Discuss(start) after GC stranded orphaned collab sidecar: err=%v", err)
	}

	// 2. Race: Discuss handler already loaded session snapshot BEFORE GC archived it, then UpdateTx/ClaimCollabAttempt fires.
	auditID2 := startAndAge("Discuss race with GC archive")
	preSess2, err := store.Load(auditID2)
	if err != nil {
		t.Fatalf("store.Load before GC: %v", err)
	}
	gcRep2, err := session.RunSessionGC(sessionsDir, session.GCOptions{
		MaxAge:  time.Hour,
		Archive: true,
		Now:     time.Now().UTC(),
	})
	if err != nil {
		t.Fatalf("RunSessionGC(2): %v", err)
	}
	if !slices.Contains(gcRep2.Archived, auditID2) {
		t.Fatalf("expected RunSessionGC to archive %s, got Archived=%v Pinned=%+v", auditID2, gcRep2.Archived, gcRep2.Pinned)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no live collab sidecar after GC archive (2), got err=%v", err)
	}

	if _, herr := svc.discuss.handleStart(ctx, preSess2, transport.DiscussRequest{
		Action:  "start",
		AuditID: auditID2,
		Topic:   "Race discuss start",
		Message: "Should abort inside UpdateTx",
	}, nil, "", "", "", "full", nil); herr == nil || !strings.Contains(herr.Error(), "no longer active in live store") {
		t.Fatalf("expected handleStart race after GC to fail with 'no longer active in live store', got %v", herr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("handleStart race stranded orphaned collab sidecar: err=%v", err)
	}

	if _, rerr := svc.discuss.handleRespondOrRebut(ctx, preSess2, "respond", transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID2,
		ThreadID: "thr_missing",
		Message:  "Race respond",
	}, nil, "", "", "", "full", nil); rerr == nil || !strings.Contains(rerr.Error(), "no longer active in live store") {
		t.Fatalf("expected handleRespondOrRebut race after GC to fail with 'no longer active in live store', got %v", rerr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("handleRespondOrRebut race stranded orphaned collab sidecar: err=%v", err)
	}

	if _, serr := svc.discuss.handleSummarize(preSess2, "thr_missing", "", "", "", "full"); serr == nil || !strings.Contains(serr.Error(), "no longer active in live store") {
		t.Fatalf("expected handleSummarize race after GC to fail with 'no longer active in live store', got %v", serr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("handleSummarize race stranded orphaned collab sidecar: err=%v", err)
	}

	if _, perr := svc.discuss.handlePark(preSess2, transport.DiscussRequest{
		Action:   "park",
		AuditID:  auditID2,
		ThreadID: "thr_missing",
		Reason:   "Race park",
	}, "", "", "", "full"); perr == nil || !strings.Contains(perr.Error(), "no longer active in live store") {
		t.Fatalf("expected handlePark race after GC to fail with 'no longer active in live store', got %v", perr)
	}
	if _, err := svc.collabStore.LoadArtifactFree(auditID2); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("handlePark race stranded orphaned collab sidecar: err=%v", err)
	}
}

// TestPhase6Audit2F002ReadOnlyBlocksFixtureWritingCommandsAcrossAllEntryPoints verifies
// that Read-only (advisory) mode — both via operator config autonomy.mode=advisory and
// via request-tightened autonomy_mode=advisory on a collaborative operator config —
// strips or refuses live-workspace verify commands across StartAudit, Reverify, Baseline,
// Discuss, and Findings(validate), while leaving collaborative mode unaffected.
func TestPhase6Audit2F002ReadOnlyBlocksFixtureWritingCommandsAcrossAllEntryPoints(t *testing.T) {
	cases := []struct {
		name              string
		cfgAutonomy       string
		reqAutonomy       string
		expectReadOnly    bool
		runStandaloneBase bool
	}{
		{
			name:              "operator_advisory_mode",
			cfgAutonomy:       config.AutonomyModeAdvisory,
			reqAutonomy:       "",
			expectReadOnly:    true,
			runStandaloneBase: true,
		},
		{
			name:              "request_tightened_advisory_mode",
			cfgAutonomy:       config.AutonomyModeCollaborative,
			reqAutonomy:       config.AutonomyModeAdvisory,
			expectReadOnly:    true,
			runStandaloneBase: false,
		},
		{
			name:              "default_collaborative_mode_keeps_commands",
			cfgAutonomy:       config.AutonomyModeCollaborative,
			reqAutonomy:       "",
			expectReadOnly:    false,
			runStandaloneBase: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ws := t.TempDir()
			initTestGitWorkspace(t, ws, map[string]string{
				"go.mod": "module example.com/ro_cmd_guard\n\ngo 1.24\n",
				"app.go": "package app\nfunc Run() bool { return true }\n",
				"app_test.go": `package app
import (
	"os"
	"testing"
)
func TestWriteFixture(t *testing.T) {
	if err := os.WriteFile("live_mutated.txt", []byte("mutated\n"), 0o600); err != nil {
		t.Fatalf("write live_mutated.txt: %v", err)
	}
}
`,
				"requirements.md": "1. Ensure Run returns true.\n",
			})
			sentinelPath := filepath.Join(ws, "live_mutated.txt")
			assertNoLiveMutation := func(step string) {
				t.Helper()
				if _, err := os.Stat(sentinelPath); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("%s mutated live workspace (%s exists or stat err=%v)", step, sentinelPath, err)
				}
			}

			cfg := testConfig()
			cfg.Autonomy.Mode = tc.cfgAutonomy
			addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
				"write_fixture": {Cmd: []string{"go", "test", "-count=1", "./..."}, TimeoutSeconds: 30},
			})

			sessionsDir := t.TempDir()
			store, err := session.NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			var mu sync.Mutex
			seenCmdIDsByPhase := map[string][]string{}
			seenStatusByPhase := map[string]string{}
			recordCmdCheck := func(phase string, req engine.RoundRequest) error {
				mu.Lock()
				seenCmdIDsByPhase[phase] = req.Sandbox.TrustedCommandIDs()
				mu.Unlock()
				if tc.expectReadOnly {
					execRes, rerr := req.Sandbox.RunVerifyCommand(context.Background(), "write_fixture")
					if rerr != nil {
						return rerr
					}
					mu.Lock()
					seenStatusByPhase[phase] = execRes.Status
					mu.Unlock()
				}
				return nil
			}

			reg := engine.NewRegistry()
			reg.Register(&fakeEngine{
				handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
					if req.ReviewerAlias == "baseline" {
						if rerr := recordCmdCheck("baseline", req); rerr != nil {
							return engine.RoundOutcome{}, rerr
						}
						payload := `{"summary":"bsl","items":[{"id":"REQ-001","title":"Check Run","description":"Ensure Run returns true","class":"EXPLICIT"}]}`
						if req.Validator != nil {
							vr := req.Validator(engine.TurnValidationInput{Round: 1, Turn: 1, MaxTurns: req.MaxTurns, RawAssistantText: payload})
							if !vr.Accepted || vr.FatalErr != nil {
								return engine.RoundOutcome{}, fmt.Errorf("baseline validator: %v", vr.FatalErr)
							}
						}
						return engine.RoundOutcome{FinalTurn: 1, RawAssistantText: payload, UsedModel: req.Target, TurnsUsed: 1}, nil
					}
					if strings.Contains(req.UserPrompt, "Discussion Thread") || strings.Contains(req.SystemPrompt, "DEBATE") {
						if rerr := recordCmdCheck("discuss", req); rerr != nil {
							return engine.RoundOutcome{}, rerr
						}
						turn := &collab.DebateTurnOutput{
							Stance:            types.StanceDefend,
							Content:           "Finding remains open pending verification.",
							ConclusionChanged: false,
						}
						return fakeValidatedDebateOutcome(req, turn, nil, nil)
					}

					phase := "start"
					if req.Round > 1 {
						phase = "reverify"
					}
					if rerr := recordCmdCheck(phase, req); rerr != nil {
						return engine.RoundOutcome{}, rerr
					}

					ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
					if req.Round == 1 {
						res := &types.RoundResult{
							Verdict:            types.VerdictFail,
							Summary:            "needs follow-up",
							DerivedInvariants:  testPassInvariants(),
							Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "app.go:1-2"}},
							Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
							Findings: []types.Finding{
								{
									ID:       "F-1",
									Stage:    2,
									Severity: types.SeverityMedium,
									Status:   types.StatusOpen,
									Location: "app.go:2",
									Summary:  "Check return",
								},
							},
							FindingChecks: map[string]types.FindingValidationCheck{
								"F-1": {
									FindingID:        "F-1",
									CommandID:        "write_fixture",
									ExpectedExitCode: intPtr(0),
								},
							},
						}
						return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
					}
					passRes := &types.RoundResult{
						Verdict:            types.VerdictPass,
						Summary:            "verified via host output",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusFixed, Location: "app.go:2", Summary: "Check return"},
						},
					}
					return fakeValidatedOutcome(req, passRes, ev, nil, nil, nil)
				},
			})

			svc := New(cfg, store, reg, prompts.NewBuilder(""))
			ctx := context.Background()
			hostOut := []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0, Output: "ok"}}

			// Optional standalone Baseline(create) before StartAudit.
			if tc.runStandaloneBase {
				if _, err := svc.Baseline(ctx, transport.BaselineRequest{
					Action:           "create",
					WorkspacePath:    ws,
					RequirementsPath: "requirements.md",
					CallerFamily:     "google",
				}, "", nil); err != nil {
					t.Fatalf("Baseline(create standalone): %v", err)
				}
				assertNoLiveMutation("Baseline(create standalone)")
			}

			// (a) StartAudit
			stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath:      ws,
				Objective:          "Read-only guard verification",
				AuditType:          types.AuditCodeDelivery,
				DeliveryMode:       types.DeliveryPreCommit,
				AutonomyMode:       tc.reqAutonomy,
				HostCommandOutputs: hostOut,
				Models:             []string{"claude-opus"},
				CallerFamily:       "google",
				WaitSeconds:        intPtr(10),
			}, "", nil)
			if err != nil {
				t.Fatalf("StartAudit: %v", err)
			}
			assertNoLiveMutation("StartAudit")

			// (c) Session-backed Baseline(create)
			if _, err := svc.Baseline(ctx, transport.BaselineRequest{
				Action:           "create",
				WorkspacePath:    ws,
				AuditID:          stResp.AuditID,
				RequirementsPath: "requirements.md",
				CallerFamily:     "google",
			}, "", nil); err != nil {
				t.Fatalf("Baseline(create session-backed): %v", err)
			}
			assertNoLiveMutation("Baseline(create session-backed)")

			// (d) Discuss(start)
			discResp, err := svc.Discuss(ctx, transport.DiscussRequest{
				Action:     "start",
				AuditID:    stResp.AuditID,
				FindingIDs: []string{"F-1"},
				Message:    "Discuss F-1",
			}, nil)
			if err != nil {
				t.Fatalf("Discuss(start): %v", err)
			}
			assertNoLiveMutation("Discuss(start)")

			if tc.expectReadOnly {
				if _, err := svc.Discuss(ctx, transport.DiscussRequest{
					Action:         "respond",
					AuditID:        stResp.AuditID,
					ThreadID:       discResp.Thread.ID,
					Message:        "Attempt command in discuss",
					VerifyCommands: []string{"write_fixture"},
				}, nil); err == nil || !strings.Contains(strings.ToLower(err.Error()), "read-only") {
					t.Fatalf("Discuss(respond verify_commands) in read-only mode expected refusal, got %v", err)
				}
				assertNoLiveMutation("Discuss(respond verify_commands)")
			}

			// (e) Findings(validate, verify_commands=["write_fixture"])
			if tc.expectReadOnly {
				if _, ferr := svc.Findings(ctx, transport.FindingsRequest{
					Action:         "validate",
					AuditID:        stResp.AuditID,
					VerifyCommands: []string{"write_fixture"},
				}); ferr == nil || !strings.Contains(strings.ToLower(ferr.Error()), "read-only") {
					t.Fatalf("Findings(validate verify_commands) in read-only mode expected refusal, got %v", ferr)
				}
				assertNoLiveMutation("Findings(validate verify_commands)")

				if _, ferr := svc.Findings(ctx, transport.FindingsRequest{
					Action:  "validate",
					AuditID: stResp.AuditID,
					FindingChecks: []types.FindingValidationCheck{
						{FindingID: "F-1", CommandID: "write_fixture", ExpectedExitCode: intPtr(0)},
					},
				}); ferr == nil || !strings.Contains(strings.ToLower(ferr.Error()), "read-only") {
					t.Fatalf("Findings(validate finding_checks command_id) in read-only mode expected refusal, got %v", ferr)
				}
				assertNoLiveMutation("Findings(validate finding_checks)")
			}

			// Read-only file-span Findings(validate) without verify_commands must still work
			// without executing F-1's embedded VerificationCheck.CommandID in read-only mode.
			if tc.expectReadOnly {
				valResp, verr := svc.Findings(ctx, transport.FindingsRequest{
					Action:  "validate",
					AuditID: stResp.AuditID,
				})
				if verr != nil {
					t.Fatalf("Findings(validate read-only file-span): %v", verr)
				}
				if len(valResp.Findings) != 1 || valResp.Findings[0].ValidationState == types.ValidationConfirmed {
					t.Fatalf("expected F-1 not confirmed via disabled command in read-only mode, got %+v", valResp.Findings)
				}
				assertNoLiveMutation("Findings(validate file-span)")
			}

			// (b) Reverify
			revResp, err := svc.Reverify(ctx, transport.ReverifyRequest{
				AuditID:            stResp.AuditID,
				AuthorResponse:     "Addressed finding",
				HostCommandOutputs: hostOut,
				WaitSeconds:        intPtr(10),
			}, nil)
			if err != nil {
				t.Fatalf("Reverify: %v", err)
			}
			if revResp.Verdict != types.VerdictPass {
				t.Fatalf("expected Reverify PASS, got %+v", revResp)
			}
			assertNoLiveMutation("Reverify")

			// Positive control: in default collaborative mode, Findings(validate, verify_commands=["write_fixture"])
			// still has access to trusted commands and executes write_fixture.
			if !tc.expectReadOnly {
				if _, ferr := svc.Findings(ctx, transport.FindingsRequest{
					Action:         "validate",
					AuditID:        stResp.AuditID,
					VerifyCommands: []string{"write_fixture"},
				}); ferr != nil {
					t.Fatalf("Findings(validate) in collaborative mode failed: %v", ferr)
				}
				if _, serr := os.Stat(sentinelPath); serr != nil {
					t.Fatalf("expected collaborative positive control to execute write_fixture and create %s, err=%v", sentinelPath, serr)
				}
			}

			mu.Lock()
			defer mu.Unlock()
			for _, phase := range []string{"baseline", "start", "discuss", "reverify"} {
				ids := seenCmdIDsByPhase[phase]
				if tc.expectReadOnly {
					if len(ids) != 0 {
						t.Fatalf("phase %s in read-only mode exposed trusted commands %v, want empty", phase, ids)
					}
					if seenStatusByPhase[phase] != "unavailable" {
						t.Fatalf("phase %s RunVerifyCommand status = %q, want unavailable", phase, seenStatusByPhase[phase])
					}
				} else {
					if len(ids) != 1 || ids[0] != "write_fixture" {
						t.Fatalf("phase %s in collaborative mode expected [write_fixture], got %v", phase, ids)
					}
				}
			}
		})
	}
}

// TestPhase6Audit2F006MixedInlineAndFileBackedDecisionRejectedFailClosed verifies that a
// digest-valid DecisionRecord citing BOTH an inline finding ("inline:plan") and a file-backed
// finding ("pkg/app.go:1") preserves "inline:plan" in collectDecisionCandidatePathsWithSandbox
// so strict path resolution fails closed in artifact-free decisions_for_scope queries and KG
// backfill, while a sibling decision citing only "pkg/app.go:1" (even with an optional
// nonexistent task AffectedFiles entry) still appears in decisions_for_scope and KG.
func TestPhase6Audit2F006MixedInlineAndFileBackedDecisionRejectedFailClosed(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"go.mod":     "module example.com/f006_inline_mix\n\ngo 1.24\n",
		"pkg/app.go": "package pkg\nfunc Run() int { return 1 }\n",
	})

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "pkg/app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "mixed inline and file-backed findings",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:       "F-1",
						Stage:    1,
						Severity: types.SeverityMedium,
						Status:   types.StatusOpen,
						Location: "inline:plan",
						Summary:  "Inline plan ambiguity",
					},
					{
						ID:       "F-2",
						Stage:    2,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "pkg/app.go:1",
						Summary:  "Check Run implementation",
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit mixed inline and file-backed findings",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		PlanText:      "Ensure pkg/app.go Run returns 1.",
		Models:        []string{"claude-opus"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	mixedResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    stResp.AuditID,
		FindingIDs: []string{"F-1", "F-2"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept both inline:plan and pkg/app.go findings",
	})
	if err != nil || mixedResp.Decision == nil {
		t.Fatalf("Decide(mixed): resp=%+v err=%v", mixedResp, err)
	}
	mixedDec := *mixedResp.Decision
	if err := collab.VerifyDecisionDigest(mixedDec); err != nil {
		t.Fatalf("VerifyDecisionDigest(mixed): %v", err)
	}

	fileOnlyResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    stResp.AuditID,
		FindingIDs: []string{"F-2"},
		Outcome:    types.DecisionPartialAccept,
		Rationale:  "Accept file-backed pkg/app.go finding only",
	})
	if err != nil || fileOnlyResp.Decision == nil {
		t.Fatalf("Decide(file-only): resp=%+v err=%v", fileOnlyResp, err)
	}
	fileOnlyDec := *fileOnlyResp.Decision
	if err := collab.VerifyDecisionDigest(fileOnlyDec); err != nil {
		t.Fatalf("VerifyDecisionDigest(file-only): %v", err)
	}

	// Bind a task with an optional planned nonexistent file to fileOnlyDec to confirm the
	// optional missing-file skip remains confined to collectDecisionTaskAffectedPaths.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          stResp.AuditID,
		Title:            "Follow up on pkg/app.go with planned test file",
		DecisionID:       fileOnlyDec.ID,
		AffectedFiles:    []string{"pkg/app.go", "pkg/app_planned_test.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	}); err != nil {
		t.Fatalf("Tasks(create): %v", err)
	}

	cs, err := svc.collabStore.LoadArtifactFree(stResp.AuditID)
	if err != nil || cs == nil {
		t.Fatalf("LoadArtifactFree collab: cs=%+v err=%v", cs, err)
	}
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	// 1. collectDecisionCandidatePathsWithSandbox preserves "inline:plan" alongside "pkg/app.go"
	//    both without a custom resolver and with a finding/evidence resolver.
	gotNoResolver := collectDecisionCandidatePathsWithSandbox(sb, cs, mixedDec, nil)
	if !slices.Contains(gotNoResolver, "inline:plan") || !slices.Contains(gotNoResolver, "pkg/app.go") {
		t.Fatalf("collectDecisionCandidatePathsWithSandbox(nil resolver) = %v, want both inline:plan and pkg/app.go", gotNoResolver)
	}
	gotWithResolver := collectDecisionCandidatePathsWithSandbox(sb, cs, mixedDec, &decisionCandidatePathResolver{
		resolveFindingIDs: func(ids []string) []string {
			return []string{"inline:plan", "pkg/app.go:1"}
		},
		markMissingProposalUnresolved: true,
	})
	if !slices.Contains(gotWithResolver, "inline:plan") || !slices.Contains(gotWithResolver, "pkg/app.go") {
		t.Fatalf("collectDecisionCandidatePathsWithSandbox(with resolver) = %v, want both inline:plan and pkg/app.go", gotWithResolver)
	}
	gotFileOnly := collectDecisionCandidatePathsWithSandbox(sb, cs, fileOnlyDec, nil)
	if !slices.Equal(gotFileOnly, []string{"pkg/app.go"}) {
		t.Fatalf("collectDecisionCandidatePathsWithSandbox(fileOnlyDec) = %v, want [pkg/app.go]", gotFileOnly)
	}

	// 2. Artifact-free Project(query: decisions_for_scope) BEFORE sync strictly omits mixedDec
	//    while still returning fileOnlyDec.
	qBefore, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query decisions_for_scope before sync): %v", err)
	}
	if qBefore.QueryResult == nil {
		t.Fatalf("expected non-nil QueryResult before sync")
	}
	var gotBeforeIDs []string
	for _, ref := range qBefore.QueryResult.CrossSessionRefs {
		gotBeforeIDs = append(gotBeforeIDs, ref.CanonicalID)
	}
	if slices.Contains(gotBeforeIDs, mixedDec.ID) {
		t.Fatalf("mixed inline:plan + pkg/app.go decision %q leaked into decisions_for_scope: %v", mixedDec.ID, gotBeforeIDs)
	}
	if !slices.Contains(gotBeforeIDs, fileOnlyDec.ID) {
		t.Fatalf("sibling file-backed decision %q missing from decisions_for_scope: %v", fileOnlyDec.ID, gotBeforeIDs)
	}

	// 3. Project(sync) backfill and post-sync query likewise fail closed on mixedDec and index fileOnlyDec.
	syncResp, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(sync): %v", err)
	}
	kgRec, err := svc.KnowledgeStore().Load(syncResp.WorkspaceHash)
	if err != nil || kgRec == nil || kgRec.Graph == nil {
		t.Fatalf("KnowledgeStore.Load: rec=%+v err=%v", kgRec, err)
	}
	mixedNodeID := "decision:" + stResp.AuditID + ":" + mixedDec.ID
	if _, leaked := kgRec.Graph.Nodes[mixedNodeID]; leaked {
		t.Fatalf("mixed inline:plan + pkg/app.go decision %q leaked into KG nodes", mixedNodeID)
	}
	fileOnlyNodeID := "decision:" + stResp.AuditID + ":" + fileOnlyDec.ID
	fileOnlyNode, ok := kgRec.Graph.Nodes[fileOnlyNodeID]
	if !ok || !slices.Equal(fileOnlyNode.SourcePaths, []string{"pkg/app.go"}) {
		t.Fatalf("expected file-only decision node %q with SourcePaths=[pkg/app.go], got ok=%v node=%+v", fileOnlyNodeID, ok, fileOnlyNode)
	}
	qAfter, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query decisions_for_scope after sync): %v", err)
	}
	var gotAfterIDs []string
	for _, ref := range qAfter.QueryResult.CrossSessionRefs {
		gotAfterIDs = append(gotAfterIDs, ref.CanonicalID)
	}
	if slices.Contains(gotAfterIDs, mixedDec.ID) {
		t.Fatalf("mixed inline:plan + pkg/app.go decision %q leaked into post-sync decisions_for_scope: %v", mixedDec.ID, gotAfterIDs)
	}
	if !slices.Contains(gotAfterIDs, fileOnlyDec.ID) {
		t.Fatalf("sibling file-backed decision %q missing from post-sync decisions_for_scope: %v", fileOnlyDec.ID, gotAfterIDs)
	}
}
