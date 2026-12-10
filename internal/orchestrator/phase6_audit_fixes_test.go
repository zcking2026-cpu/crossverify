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
	"crossverify/internal/intel"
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
	cases := []struct {
		name          string
		cfgAutonomy   string
		reqAutonomy   string
		wantStripCmds bool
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
//
//	decision to the existing file in KG (while preserving strict denylist fail-closed checks).
//
// (b) Project(query: decisions_for_scope) returns the exact decision ID BEFORE Project(sync)
//
//	via artifact-free projection, and Project(impact) includes the task-scoped decision.
func TestPhase6Audit2F003AndF004TaskDecisionScopeValidationAndProjection(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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
		Now:     time.Now().UTC().Add(2 * time.Hour),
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
		Now:     time.Now().UTC().Add(2 * time.Hour),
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
	t.Parallel()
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
	t.Parallel()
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

// TestPhase6Audit2F002ImmediateDecisionIndexingRejectsUnresolvedProposalAndEvidenceCitations
// verifies that immediate KG indexing during Decide(record) uses the same shared strict citation
// resolver as sync backfill and artifact-free queries, rejecting fail-closed decisions citing:
// (a) a proposal with a direct unresolved EvidenceRefs ("inline:spec") alongside valid AffectedFiles,
// (b) a proposal with an EvidenceReference ID pointing to Path="inline:plan" alongside valid AffectedFiles,
// (c) a missing proposal ID alongside a valid finding,
// while immediately indexing a positive-control decision citing a valid proposal + valid file & command evidence.
func TestPhase6Audit2F002ImmediateDecisionIndexingRejectsUnresolvedProposalAndEvidenceCitations(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"go.mod":       "module example.com/f002_prop_ev\n\ngo 1.24\n",
		"pkg/app.go":   "package pkg\nfunc Run() int { return 1 }\n",
		"pkg/extra.go": "package pkg\nfunc Extra() int { return 2 }\n",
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
				Summary:            "issue in pkg/app.go",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:       "F-1",
						Stage:    2,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "pkg/app.go:1",
						Summary:  "Check Run",
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	// Sync KG first so Decide(record) exercises immediate KG indexing (indexCommittedDecisionInKnowledgeGraph).
	initialSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial Project(sync): %v", err)
	}
	wsHash := initialSync.WorkspaceHash

	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit proposal evidence resolution",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"claude-opus"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	auditID := stResp.AuditID

	// Seed collab state with proposals covering direct unresolved inline ref, EvidenceReference with inline Path,
	// and a valid positive-control proposal with valid file_span + verify_command evidence.
	now := time.Now().UTC()
	exitZero := 0
	if _, err := svc.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		sess, lerr := store.Load(auditID)
		if lerr != nil {
			return lerr
		}
		ensureCollabInitializedWithSession(st, sess, now)
		st.Evidence = append(st.Evidence,
			types.EvidenceReference{
				ID:        "ev_inline_plan",
				Kind:      types.EvidenceFileSpan,
				Path:      "inline:plan",
				Summary:   "Inline plan citation",
				CreatedAt: now,
			},
			types.EvidenceReference{
				ID:        "ev_valid_app",
				Kind:      types.EvidenceFileSpan,
				Path:      "pkg/app.go",
				StartLine: 1,
				EndLine:   2,
				Summary:   "Valid file span",
				CreatedAt: now,
			},
			types.EvidenceReference{
				ID:        "ev_valid_cmd",
				Kind:      types.EvidenceVerifyCommand,
				CommandID: "go_test",
				ExitCode:  &exitZero,
				Summary:   "Command passed",
				CreatedAt: now,
			},
		)
		st.Proposals = append(st.Proposals,
			types.TechnicalProposal{
				ID:            "prop_direct_inline",
				Author:        "primary",
				AuthorType:    "primary",
				Title:         "Direct inline spec ref",
				Summary:       "Touches pkg/extra.go with inline:spec ref",
				AffectedFiles: []string{"pkg/extra.go"},
				EvidenceRefs:  []string{"inline:spec"},
				Status:        "PROPOSED",
				Revision:      1,
				CreatedAt:     now,
			},
			types.TechnicalProposal{
				ID:            "prop_ev_inline",
				Author:        "primary",
				AuthorType:    "primary",
				Title:         "EvidenceReference with inline:plan",
				Summary:       "Touches pkg/extra.go with ev_inline_plan",
				AffectedFiles: []string{"pkg/extra.go"},
				EvidenceRefs:  []string{"ev_inline_plan"},
				Status:        "PROPOSED",
				Revision:      1,
				CreatedAt:     now,
			},
			types.TechnicalProposal{
				ID:            "prop_valid",
				Author:        "primary",
				AuthorType:    "primary",
				Title:         "Valid file + command evidence",
				Summary:       "Touches pkg/extra.go backed by pkg/app.go and command evidence",
				AffectedFiles: []string{"pkg/extra.go"},
				EvidenceRefs:  []string{"ev_valid_app", "ev_valid_cmd"},
				Status:        "PROPOSED",
				Revision:      1,
				CreatedAt:     now,
			},
		)
		return nil
	}); err != nil {
		t.Fatalf("seed proposals/evidence: %v", err)
	}

	kgBefore, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgBefore == nil {
		t.Fatalf("KnowledgeStore.Load before Decide: rec=%+v err=%v", kgBefore, err)
	}

	// (a) Decision citing proposal with direct unresolved EvidenceRefs="inline:spec" + valid AffectedFiles="pkg/extra.go".
	decDirect, err := svc.Decide(ctx, transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ProposalIDs: []string{"prop_direct_inline"},
		Outcome:     types.DecisionAccept,
		Rationale:   "Adopt prop_direct_inline",
	})
	if err != nil || decDirect.Decision == nil {
		t.Fatalf("Decide(prop_direct_inline): resp=%+v err=%v", decDirect, err)
	}

	// (b) Decision citing proposal with EvidenceRefs=["ev_inline_plan"] (Path="inline:plan") + valid AffectedFiles="pkg/extra.go".
	decEvInline, err := svc.Decide(ctx, transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ProposalIDs: []string{"prop_ev_inline"},
		Outcome:     types.DecisionAccept,
		Rationale:   "Adopt prop_ev_inline",
	})
	if err != nil || decEvInline.Decision == nil {
		t.Fatalf("Decide(prop_ev_inline): resp=%+v err=%v", decEvInline, err)
	}

	// (c) Decision citing missing proposal ID alongside valid finding F-1.
	decMissingProp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{"prop_does_not_exist"},
		Outcome:     types.DecisionPartialAccept,
		Rationale:   "Adopt F-1 with dangling proposal",
	})
	if err != nil || decMissingProp.Decision == nil {
		t.Fatalf("Decide(prop_does_not_exist): resp=%+v err=%v", decMissingProp, err)
	}

	// Verify immediate KG indexing rejected ALL THREE fail-closed (generation unchanged, none indexed).
	kgAfterRejected, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterRejected == nil || kgAfterRejected.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after rejected decisions: rec=%+v err=%v", kgAfterRejected, err)
	}
	if kgAfterRejected.Generation != kgBefore.Generation {
		t.Fatalf("rejected decisions unexpectedly mutated KG generation (%d -> %d)", kgBefore.Generation, kgAfterRejected.Generation)
	}
	rejectedIDs := []string{decDirect.Decision.ID, decEvInline.Decision.ID, decMissingProp.Decision.ID}
	for _, did := range rejectedIDs {
		nodeID := fmt.Sprintf("decision:%s:%s", auditID, did)
		if _, leaked := kgAfterRejected.Graph.Nodes[nodeID]; leaked {
			t.Fatalf("immediate KG indexing leaked unresolved proposal decision %q", nodeID)
		}
	}

	// (d) Positive control: valid proposal with valid file span + verify_command evidence IS immediately indexed.
	decValid, err := svc.Decide(ctx, transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ProposalIDs: []string{"prop_valid"},
		Outcome:     types.DecisionAccept,
		Rationale:   "Adopt prop_valid",
	})
	if err != nil || decValid.Decision == nil {
		t.Fatalf("Decide(prop_valid): resp=%+v err=%v", decValid, err)
	}
	kgAfterValid, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterValid == nil || kgAfterValid.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after valid decision: rec=%+v err=%v", kgAfterValid, err)
	}
	validNodeID := fmt.Sprintf("decision:%s:%s", auditID, decValid.Decision.ID)
	validNode, ok := kgAfterValid.Graph.Nodes[validNodeID]
	if !ok || !slices.Equal(validNode.SourcePaths, []string{"pkg/app.go", "pkg/extra.go"}) {
		t.Fatalf("expected immediately indexed valid decision %q with [pkg/app.go pkg/extra.go], got ok=%v node=%+v", validNodeID, ok, validNode)
	}

	// Verify artifact-free query and sync backfill agree identically with immediate indexing.
	assertOnlyValidDecision := func(label string, qRes *types.GraphQueryResult) {
		t.Helper()
		if qRes == nil {
			t.Fatalf("%s: nil QueryResult", label)
		}
		var gotRefIDs []string
		for _, ref := range qRes.CrossSessionRefs {
			gotRefIDs = append(gotRefIDs, ref.CanonicalID)
		}
		for _, badID := range rejectedIDs {
			if slices.Contains(gotRefIDs, badID) {
				t.Fatalf("%s: unresolved decision %q leaked into CrossSessionRefs: %v", label, badID, gotRefIDs)
			}
		}
		if !slices.Contains(gotRefIDs, decValid.Decision.ID) {
			t.Fatalf("%s: valid decision %q missing from CrossSessionRefs: %v", label, decValid.Decision.ID, gotRefIDs)
		}
	}

	qBeforeSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/extra.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query before sync): %v", err)
	}
	assertOnlyValidDecision("query_before_sync", qBeforeSync.QueryResult)

	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("Project(sync): %v", err)
	}
	kgAfterSync, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterSync == nil || kgAfterSync.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after sync: rec=%+v err=%v", kgAfterSync, err)
	}
	for _, did := range rejectedIDs {
		nodeID := fmt.Sprintf("decision:%s:%s", auditID, did)
		if _, leaked := kgAfterSync.Graph.Nodes[nodeID]; leaked {
			t.Fatalf("sync backfill leaked unresolved proposal decision %q", nodeID)
		}
	}
	if _, ok := kgAfterSync.Graph.Nodes[validNodeID]; !ok {
		t.Fatalf("sync backfill dropped valid proposal decision %q", validNodeID)
	}

	qAfterSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/extra.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query after sync): %v", err)
	}
	assertOnlyValidDecision("query_after_sync", qAfterSync.QueryResult)
}

// TestPhase6Audit2F003SyncAndQueryEvictStaleCachedDecisionNodes verifies that when a
// preexisting Knowledge Graph on disk contains cached NodeDecision entries (and incident edges)
// whose authoritative decision records now fail strict citation validation (unresolved inline
// citation, denied path, or deleted file):
//  1. decisions_for_scope BEFORE Project(sync) suppresses the stale cached NodeDecision fallback;
//  2. Project(sync) evicts the invalid NodeDecision nodes AND all incident edges (both outgoing
//     EdgeDecidedFor and incoming/outgoing EdgeRelatesTo) from the persisted Knowledge Graph;
//  3. decisions_for_scope AFTER Project(sync) continues omitting them while preserving valid sibling decisions.
func TestPhase6Audit2F003SyncAndQueryEvictStaleCachedDecisionNodes(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		".crossverify.yaml": "deny_globs:\n  - \"secret/**\"\n",
		"go.mod":            "module example.com/f003_evict\n\ngo 1.24\n",
		"pkg/app.go":        "package pkg\nfunc Run() int { return 1 }\n",
		"pkg/extra.go":      "package pkg\nfunc Extra() int { return 2 }\n",
		"secret/vault.go":   "package secret\nconst Key = \"redacted\"\n",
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
				Summary:            "multi-finding audit",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-INLINE", Stage: 1, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "inline:plan", Summary: "Inline plan note"},
					{ID: "F-APP", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:1", Summary: "Check app"},
					{ID: "F-EXTRA", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "pkg/extra.go:1", Summary: "Check extra"},
					{ID: "F-SECRET", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "secret/vault.go:1", Summary: "Check secret"},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit preexisting KG decision eviction",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		PlanText:      "Verify app and extra.",
		Models:        []string{"claude-opus"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	auditID := stResp.AuditID

	decInlineResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-INLINE", "F-APP"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Mixed inline and app",
	})
	if err != nil || decInlineResp.Decision == nil {
		t.Fatalf("Decide(inline): resp=%+v err=%v", decInlineResp, err)
	}
	decInline := *decInlineResp.Decision

	decDeniedResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-SECRET", "F-APP"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Mixed secret and app",
	})
	if err != nil || decDeniedResp.Decision == nil {
		t.Fatalf("Decide(denied): resp=%+v err=%v", decDeniedResp, err)
	}
	decDenied := *decDeniedResp.Decision

	decDeletedResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-EXTRA", "F-APP"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Extra and app (extra will be deleted)",
	})
	if err != nil || decDeletedResp.Decision == nil {
		t.Fatalf("Decide(deleted): resp=%+v err=%v", decDeletedResp, err)
	}
	decDeleted := *decDeletedResp.Decision

	decCleanResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-APP"},
		Outcome:    types.DecisionPartialAccept,
		Rationale:  "Clean app-only decision",
	})
	if err != nil || decCleanResp.Decision == nil {
		t.Fatalf("Decide(clean): resp=%+v err=%v", decCleanResp, err)
	}
	decClean := *decCleanResp.Decision

	// Initial sync creates the KG on disk with decDeleted and decClean.
	sync1, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial Project(sync): %v", err)
	}
	wsHash := sync1.WorkspaceHash

	// Simulate a preexisting legacy KG on disk where decInline and decDenied had been cached
	// with SourcePaths=["pkg/app.go"] + outgoing EdgeDecidedFor + incoming/outgoing EdgeRelatesTo,
	// and delete pkg/extra.go so decDeleted's authoritative citation is now broken.
	inlineNodeID := fmt.Sprintf("decision:%s:%s", auditID, decInline.ID)
	deniedNodeID := fmt.Sprintf("decision:%s:%s", auditID, decDenied.ID)
	deletedNodeID := fmt.Sprintf("decision:%s:%s", auditID, decDeleted.ID)
	cleanNodeID := fmt.Sprintf("decision:%s:%s", auditID, decClean.ID)

	kgRec, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgRec == nil || kgRec.Graph == nil {
		t.Fatalf("KnowledgeStore.Load: rec=%+v err=%v", kgRec, err)
	}
	seededGraph := types.CloneProjectKnowledgeGraph(*kgRec.Graph)
	seedStaleDecision := func(nodeID string, dec types.DecisionRecord) {
		seededGraph.Nodes[nodeID] = types.KnowledgeNode{
			ID:          nodeID,
			Kind:        types.NodeDecision,
			Name:        fmt.Sprintf("Decision %s (%s)", dec.ID, dec.Outcome),
			Path:        "pkg/app.go",
			Module:      "pkg",
			SourcePaths: []string{"pkg/app.go"},
			Metadata: map[string]string{
				"source_audit_id": auditID,
				"decision_id":     dec.ID,
				"record_digest":   dec.RecordDigest,
				"digest_kind":     intel.DigestKindStoredRecord,
				"outcome":         string(dec.Outcome),
			},
		}
		seededGraph.Edges = append(seededGraph.Edges,
			types.KnowledgeEdge{
				ID:          fmt.Sprintf("edge:decided_for:%s->file:pkg/app.go", nodeID),
				Kind:        types.EdgeDecidedFor,
				FromID:      nodeID,
				ToID:        "file:pkg/app.go",
				SourcePaths: []string{"pkg/app.go"},
				Confidence:  1.0,
				Metadata: map[string]string{
					"source_audit_id": auditID,
					"decision_id":     dec.ID,
					"record_digest":   dec.RecordDigest,
				},
			},
			types.KnowledgeEdge{
				ID:          fmt.Sprintf("edge:relates_to:%s->%s", cleanNodeID, nodeID),
				Kind:        types.EdgeRelatesTo,
				FromID:      cleanNodeID,
				ToID:        nodeID,
				SourcePaths: []string{"pkg/app.go"},
				Confidence:  1.0,
			},
		)
	}
	seedStaleDecision(inlineNodeID, decInline)
	seedStaleDecision(deniedNodeID, decDenied)
	// Also simulate cached decDeleted node that only recorded pkg/app.go so even before deleting
	// pkg/extra.go its cached SourcePaths omit pkg/extra.go — AND delete pkg/extra.go on disk.
	seedStaleDecision(deletedNodeID, decDeleted)

	canonWS, _, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	if _, err := svc.KnowledgeStore().CommitGraphCAS(wsHash, canonWS, kgRec.Generation, &seededGraph); err != nil {
		t.Fatalf("CommitGraphCAS seeded preexisting KG: %v", err)
	}
	if err := os.Remove(filepath.Join(ws, "pkg", "extra.go")); err != nil {
		t.Fatalf("remove pkg/extra.go: %v", err)
	}

	evictedDecIDs := []string{decInline.ID, decDenied.ID, decDeleted.ID}
	evictedNodeIDs := []string{inlineNodeID, deniedNodeID, deletedNodeID}

	assertQueryClean := func(label string, qRes *types.GraphQueryResult) {
		t.Helper()
		if qRes == nil {
			t.Fatalf("%s: nil QueryResult", label)
		}
		var refIDs []string
		for _, ref := range qRes.CrossSessionRefs {
			refIDs = append(refIDs, ref.CanonicalID)
		}
		for _, badID := range evictedDecIDs {
			if slices.Contains(refIDs, badID) {
				t.Fatalf("%s: invalid decision %q leaked into CrossSessionRefs: %v", label, badID, refIDs)
			}
		}
		if !slices.Contains(refIDs, decClean.ID) {
			t.Fatalf("%s: valid sibling decision %q missing from CrossSessionRefs: %v", label, decClean.ID, refIDs)
		}
		var nodeIDs []string
		for _, n := range qRes.Nodes {
			nodeIDs = append(nodeIDs, n.ID)
		}
		for _, badNID := range evictedNodeIDs {
			if slices.Contains(nodeIDs, badNID) {
				t.Fatalf("%s: stale cached NodeDecision %q leaked into query Nodes: %v", label, badNID, nodeIDs)
			}
		}
		if !slices.Contains(nodeIDs, cleanNodeID) {
			t.Fatalf("%s: valid sibling NodeDecision %q missing from query Nodes: %v", label, cleanNodeID, nodeIDs)
		}
		for _, e := range qRes.Edges {
			for _, badNID := range evictedNodeIDs {
				if e.FromID == badNID || e.ToID == badNID {
					t.Fatalf("%s: stale edge referencing %q leaked into query Edges: %+v", label, badNID, e)
				}
			}
		}
	}

	assertBlastRadiusClean := func(label string, qRes *types.GraphQueryResult) {
		t.Helper()
		if qRes == nil {
			t.Fatalf("%s: nil QueryResult", label)
		}
		var nodeIDs []string
		for _, n := range qRes.Nodes {
			nodeIDs = append(nodeIDs, n.ID)
		}
		for _, badNID := range evictedNodeIDs {
			if slices.Contains(nodeIDs, badNID) {
				t.Fatalf("%s: stale cached NodeDecision %q leaked into blast_radius Nodes: %v", label, badNID, nodeIDs)
			}
		}
		if !slices.Contains(nodeIDs, cleanNodeID) {
			t.Fatalf("%s: valid sibling NodeDecision %q missing from blast_radius Nodes: %v", label, cleanNodeID, nodeIDs)
		}
		for _, e := range qRes.Edges {
			for _, badNID := range evictedNodeIDs {
				if e.FromID == badNID || e.ToID == badNID {
					t.Fatalf("%s: stale edge referencing %q leaked into blast_radius Edges: %+v", label, badNID, e)
				}
			}
		}
	}

	// 1. BEFORE Project(sync): BOTH decisions_for_scope AND blast_radius MUST suppress cached
	//    NodeDecision fallback for all 3 invalid decisions!
	qBeforeSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query decisions_for_scope before sync): %v", err)
	}
	assertQueryClean("before_sync", qBeforeSync.QueryResult)

	blastBeforeSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryBlastRadius,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query blast_radius before sync): %v", err)
	}
	assertBlastRadiusClean("blast_radius_before_sync", blastBeforeSync.QueryResult)

	// 2. Project(sync): MUST evict all 3 invalid NodeDecision nodes AND all incident edges from the persisted KG!
	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("Project(sync after stale cache): %v", err)
	}
	kgAfterSync, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterSync == nil || kgAfterSync.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after sync: rec=%+v err=%v", kgAfterSync, err)
	}
	for _, badNID := range evictedNodeIDs {
		if n, exists := kgAfterSync.Graph.Nodes[badNID]; exists {
			t.Fatalf("Project(sync) retained invalid cached NodeDecision %q: %+v", badNID, n)
		}
		for _, e := range kgAfterSync.Graph.Edges {
			if e.FromID == badNID || e.ToID == badNID {
				t.Fatalf("Project(sync) retained incident edge for evicted NodeDecision %q: %+v", badNID, e)
			}
		}
	}
	cleanNode, ok := kgAfterSync.Graph.Nodes[cleanNodeID]
	if !ok || !slices.Equal(cleanNode.SourcePaths, []string{"pkg/app.go"}) {
		t.Fatalf("Project(sync) unexpectedly dropped valid sibling NodeDecision %q: ok=%v node=%+v", cleanNodeID, ok, cleanNode)
	}
	sawCleanEdge := false
	for _, e := range kgAfterSync.Graph.Edges {
		if e.Kind == types.EdgeDecidedFor && e.FromID == cleanNodeID && e.ToID == "file:pkg/app.go" {
			sawCleanEdge = true
			break
		}
	}
	if !sawCleanEdge {
		t.Fatalf("expected valid EdgeDecidedFor for %q to survive sync", cleanNodeID)
	}

	// 3. AFTER Project(sync): decisions_for_scope and blast_radius continue returning ONLY decClean.
	qAfterSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query decisions_for_scope after sync): %v", err)
	}
	assertQueryClean("after_sync", qAfterSync.QueryResult)

	blastAfterSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryBlastRadius,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query blast_radius after sync): %v", err)
	}
	assertBlastRadiusClean("blast_radius_after_sync", blastAfterSync.QueryResult)
}

// TestPhase6Audit2F002CitedFindingUnresolvedEvidenceRejectedFailClosed verifies that when a
// DecisionRecord cites a finding with a valid file location (pkg/app.go:1) AND unresolved
// evidence on enr.EvidenceRefs — either a dangling structured evidence ID ("ev_missing_999"),
// an EvidenceFileSpan pointing to "inline:plan", or an EvidenceFileSpan with an empty Path —
// ALL THREE projection paths (immediate KG indexing, Project(sync) backfill, and artifact-free
// decisions_for_scope query) reject the decision fail-closed, while a sibling decision citing
// a finding with valid file_span + verify_command evidence is indexed and returned cleanly.
func TestPhase6Audit2F002CitedFindingUnresolvedEvidenceRejectedFailClosed(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"go.mod":     "module example.com/f002_finding_ev\n\ngo 1.24\n",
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
				Summary:            "four file-located findings",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-DANGLING", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:1", Summary: "Finding with dangling evidence ID"},
					{ID: "F-EVINLINE", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:1", Summary: "Finding with inline file_span evidence"},
					{ID: "F-EVEMPTY", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "pkg/app.go:1", Summary: "Finding with empty file_span evidence"},
					{ID: "F-VALID", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "pkg/app.go:1", Summary: "Finding with valid file_span + command evidence"},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	// Sync KG first so Decide(record) exercises immediate KG indexing.
	initSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial Project(sync): %v", err)
	}
	wsHash := initSync.WorkspaceHash

	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit cited finding evidence validation",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"claude-opus"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	auditID := stResp.AuditID

	now := time.Now().UTC()
	exitZero := 0
	if _, err := svc.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		sess, lerr := store.Load(auditID)
		if lerr != nil {
			return lerr
		}
		ensureCollabInitializedWithSession(st, sess, now)
		st.Evidence = append(st.Evidence,
			types.EvidenceReference{
				ID:        "ev_finding_inline_plan",
				Kind:      types.EvidenceFileSpan,
				Path:      "inline:plan",
				Summary:   "Inline plan file_span",
				CreatedAt: now,
			},
			types.EvidenceReference{
				ID:        "ev_finding_empty_span",
				Kind:      types.EvidenceFileSpan,
				Path:      "",
				Summary:   "Empty path file_span",
				CreatedAt: now,
			},
			types.EvidenceReference{
				ID:        "ev_finding_valid_app",
				Kind:      types.EvidenceFileSpan,
				Path:      "pkg/app.go",
				StartLine: 1,
				EndLine:   2,
				Summary:   "Valid file span",
				CreatedAt: now,
			},
			types.EvidenceReference{
				ID:        "ev_finding_valid_cmd",
				Kind:      types.EvidenceVerifyCommand,
				CommandID: "go_test",
				ExitCode:  &exitZero,
				Summary:   "Valid verify_command",
				CreatedAt: now,
			},
		)
		for k, enr := range st.Enrichments {
			switch enr.Lineage.RawID {
			case "F-DANGLING":
				enr.EvidenceRefs = []string{"ev_missing_999"}
			case "F-EVINLINE":
				enr.EvidenceRefs = []string{"ev_finding_inline_plan"}
			case "F-EVEMPTY":
				enr.EvidenceRefs = []string{"ev_finding_empty_span"}
			case "F-VALID":
				enr.EvidenceRefs = []string{"ev_finding_valid_app", "ev_finding_valid_cmd"}
			}
			st.Enrichments[k] = enr
		}
		return nil
	}); err != nil {
		t.Fatalf("seed finding evidence refs: %v", err)
	}

	kgBefore, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgBefore == nil {
		t.Fatalf("KnowledgeStore.Load before Decide: rec=%+v err=%v", kgBefore, err)
	}

	decDangling, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-DANGLING"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept finding with dangling structured evidence ID",
	})
	if err != nil || decDangling.Decision == nil {
		t.Fatalf("Decide(F-DANGLING): resp=%+v err=%v", decDangling, err)
	}

	decEvInline, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-EVINLINE"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept finding with inline:plan evidence",
	})
	if err != nil || decEvInline.Decision == nil {
		t.Fatalf("Decide(F-EVINLINE): resp=%+v err=%v", decEvInline, err)
	}

	decEvEmpty, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-EVEMPTY"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept finding with empty file_span evidence",
	})
	if err != nil || decEvEmpty.Decision == nil {
		t.Fatalf("Decide(F-EVEMPTY): resp=%+v err=%v", decEvEmpty, err)
	}

	// 1. Immediate KG indexing MUST reject all three fail-closed without mutating KG generation.
	kgAfterRejected, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterRejected == nil || kgAfterRejected.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after rejected decisions: rec=%+v err=%v", kgAfterRejected, err)
	}
	if kgAfterRejected.Generation != kgBefore.Generation {
		t.Fatalf("rejected finding-evidence decisions mutated KG generation (%d -> %d)", kgBefore.Generation, kgAfterRejected.Generation)
	}
	rejectedIDs := []string{decDangling.Decision.ID, decEvInline.Decision.ID, decEvEmpty.Decision.ID}
	for _, did := range rejectedIDs {
		nodeID := fmt.Sprintf("decision:%s:%s", auditID, did)
		if _, leaked := kgAfterRejected.Graph.Nodes[nodeID]; leaked {
			t.Fatalf("immediate KG indexing leaked finding-evidence decision %q", nodeID)
		}
	}

	// Positive control: valid file_span + verify_command evidence IS immediately indexed.
	decValid, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-VALID"},
		Outcome:    types.DecisionPartialAccept,
		Rationale:  "Accept finding with valid file_span and verify_command evidence",
	})
	if err != nil || decValid.Decision == nil {
		t.Fatalf("Decide(F-VALID): resp=%+v err=%v", decValid, err)
	}
	validNodeID := fmt.Sprintf("decision:%s:%s", auditID, decValid.Decision.ID)
	kgAfterValid, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterValid == nil || kgAfterValid.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after valid decision: rec=%+v err=%v", kgAfterValid, err)
	}
	validNode, ok := kgAfterValid.Graph.Nodes[validNodeID]
	if !ok || !slices.Equal(validNode.SourcePaths, []string{"pkg/app.go"}) {
		t.Fatalf("expected immediately indexed valid decision %q with [pkg/app.go], got ok=%v node=%+v", validNodeID, ok, validNode)
	}

	assertOnlyValid := func(label string, qRes *types.GraphQueryResult) {
		t.Helper()
		if qRes == nil {
			t.Fatalf("%s: nil QueryResult", label)
		}
		var refIDs []string
		for _, ref := range qRes.CrossSessionRefs {
			refIDs = append(refIDs, ref.CanonicalID)
		}
		for _, badID := range rejectedIDs {
			if slices.Contains(refIDs, badID) {
				t.Fatalf("%s: unresolved finding-evidence decision %q leaked into CrossSessionRefs: %v", label, badID, refIDs)
			}
		}
		if !slices.Contains(refIDs, decValid.Decision.ID) {
			t.Fatalf("%s: valid finding-evidence decision %q missing from CrossSessionRefs: %v", label, decValid.Decision.ID, refIDs)
		}
		var nodeIDs []string
		for _, n := range qRes.Nodes {
			nodeIDs = append(nodeIDs, n.ID)
		}
		for _, badID := range rejectedIDs {
			badNID := fmt.Sprintf("decision:%s:%s", auditID, badID)
			if slices.Contains(nodeIDs, badNID) {
				t.Fatalf("%s: unresolved finding-evidence NodeDecision %q leaked into query Nodes: %v", label, badNID, nodeIDs)
			}
		}
		if !slices.Contains(nodeIDs, validNodeID) {
			t.Fatalf("%s: valid NodeDecision %q missing from query Nodes: %v", label, validNodeID, nodeIDs)
		}
	}

	// 2. Artifact-free decisions_for_scope BEFORE sync omits all 3 rejected decisions and returns decValid.
	qBeforeSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query before sync): %v", err)
	}
	assertOnlyValid("query_before_sync", qBeforeSync.QueryResult)

	// 3. Project(sync) backfill and post-sync query omit all 3 rejected decisions and preserve decValid.
	if _, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("Project(sync): %v", err)
	}
	kgAfterSync, err := svc.KnowledgeStore().Load(wsHash)
	if err != nil || kgAfterSync == nil || kgAfterSync.Graph == nil {
		t.Fatalf("KnowledgeStore.Load after sync: rec=%+v err=%v", kgAfterSync, err)
	}
	for _, badID := range rejectedIDs {
		nodeID := fmt.Sprintf("decision:%s:%s", auditID, badID)
		if _, leaked := kgAfterSync.Graph.Nodes[nodeID]; leaked {
			t.Fatalf("sync backfill leaked finding-evidence decision %q", nodeID)
		}
	}
	if _, ok := kgAfterSync.Graph.Nodes[validNodeID]; !ok {
		t.Fatalf("sync backfill dropped valid finding-evidence decision %q", validNodeID)
	}

	qAfterSync, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionQuery,
		WorkspacePath: ws,
		QueryKind:     types.QueryDecisionsForScope,
		TargetPaths:   []string{"pkg/app.go"},
	}, nil)
	if err != nil {
		t.Fatalf("Project(query after sync): %v", err)
	}
	assertOnlyValid("query_after_sync", qAfterSync.QueryResult)
}

// TestPhase6Audit2F005ExistingGraphRefreshPreservesConcurrentDecision verifies that when a
// Knowledge Graph ALREADY exists on disk (Generation >= 1) and a concurrent Decide(record)
// commits and immediately indexes a new valid DecisionRecord (bumping Generation N -> N+1)
// AFTER collectBackfillCollabArtifactFree has scanned the audit, BOTH Project(sync) AND
// audit-context static graph refresh (StartAudit with UseKnowledgeGraph=true after policy drift)
// detect ErrKnowledgeGenerationMismatch, retry with a fresh backfill snapshot, and preserve
// the concurrently indexed NodeDecision instead of erasing it.
func TestPhase6Audit2F005ExistingGraphRefreshPreservesConcurrentDecision(t *testing.T) {
	t.Parallel()
	setupSyncedAudit := func(t *testing.T) (*Service, string, string, string, string) {
		t.Helper()
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"go.mod":       "module example.com/f005_conc_existing\n\ngo 1.24\n",
			"pkg/app.go":   "package pkg\nfunc Run() int { return 1 }\n",
			"pkg/extra.go": "package pkg\nfunc Extra() int { return 2 }\n",
		})
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{
					testFileEvidence(t, ws, "pkg/app.go", 1, 2),
					testFileEvidence(t, ws, "pkg/extra.go", 1, 2),
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "issues in app.go and extra.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-APP", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:1", Summary: "Issue in app"},
						{ID: "F-EXTRA", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/extra.go:1", Summary: "Issue in extra"},
					},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		ctx := context.Background()

		stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Prior audit with two findings",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			Models:        []string{"claude-opus"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}

		// Record an initial decision so the audit is already authoritative in backfill.
		dec1Resp, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    stResp.AuditID,
			FindingIDs: []string{"F-APP"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Initial decision on pkg/app.go",
		})
		if err != nil || dec1Resp.Decision == nil {
			t.Fatalf("Decide(initial): resp=%+v err=%v", dec1Resp, err)
		}

		// Initial Project(sync) persists Generation == 1 on disk.
		syncResp, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, nil)
		if err != nil {
			t.Fatalf("initial Project(sync): %v", err)
		}
		rec1, err := svc.KnowledgeStore().Load(syncResp.WorkspaceHash)
		if err != nil || rec1 == nil || rec1.Graph == nil || rec1.Generation != 1 {
			t.Fatalf("expected existing persisted KG at Generation=1, got rec=%+v err=%v", rec1, err)
		}
		return svc, ws, syncResp.WorkspaceHash, stResp.AuditID, dec1Resp.Decision.ID
	}

	assertBothDecisionsPreserved := func(t *testing.T, svc *Service, wsHash, auditID, dec1ID, dec2ID string) {
		t.Helper()
		finalRec, err := svc.KnowledgeStore().Load(wsHash)
		if err != nil || finalRec == nil || finalRec.Graph == nil {
			t.Fatalf("KnowledgeStore.Load final: rec=%+v err=%v", finalRec, err)
		}
		if finalRec.Generation < 3 {
			t.Fatalf("expected final KG Generation >= 3 after concurrent Decide + CAS retry, got %d", finalRec.Generation)
		}
		node1ID := fmt.Sprintf("decision:%s:%s", auditID, dec1ID)
		node2ID := fmt.Sprintf("decision:%s:%s", auditID, dec2ID)
		if _, ok := finalRec.Graph.Nodes[node1ID]; !ok {
			t.Fatalf("initial NodeDecision %q missing after refresh", node1ID)
		}
		node2, ok := finalRec.Graph.Nodes[node2ID]
		if !ok || node2.Kind != types.NodeDecision || !slices.Equal(node2.SourcePaths, []string{"pkg/extra.go"}) {
			t.Fatalf("concurrently indexed NodeDecision %q erased or corrupted after refresh: ok=%v node=%+v", node2ID, ok, node2)
		}
		sawEdge2 := false
		for _, e := range finalRec.Graph.Edges {
			if e.Kind == types.EdgeDecidedFor && e.FromID == node2ID && e.ToID == "file:pkg/extra.go" {
				sawEdge2 = true
				break
			}
		}
		if !sawEdge2 {
			t.Fatalf("expected EdgeDecidedFor %s -> file:pkg/extra.go to survive refresh", node2ID)
		}
	}

	t.Run("project_sync_on_existing_graph_preserves_concurrent_decision", func(t *testing.T) {
		svc, ws, wsHash, auditID, dec1ID := setupSyncedAudit(t)
		ctx := context.Background()

		var (
			once          sync.Once
			concurrentDec *types.DecisionRecord
			hookErr       error
		)
		svc.intel.setOnAfterInitialBackfillCollect(func() {
			once.Do(func() {
				resp, derr := svc.Decide(ctx, transport.DecideRequest{
					Action:     "record",
					AuditID:    auditID,
					FindingIDs: []string{"F-EXTRA"},
					Outcome:    types.DecisionAccept,
					Rationale:  "Concurrent decision during existing-graph Project(sync)",
				})
				if derr != nil || resp == nil || resp.Decision == nil {
					hookErr = fmt.Errorf("concurrent Decide failed: resp=%+v err=%v", resp, derr)
					return
				}
				concurrentDec = resp.Decision
				rec2, lerr := svc.KnowledgeStore().Load(wsHash)
				if lerr != nil || rec2 == nil || rec2.Generation != 2 {
					hookErr = fmt.Errorf("expected concurrent Decide to bump existing KG to Generation=2, got rec=%+v err=%v", rec2, lerr)
					return
				}
			})
		})
		defer svc.intel.setOnAfterInitialBackfillCollect(nil)

		if _, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, nil); err != nil {
			t.Fatalf("Project(sync) on existing graph failed: %v", err)
		}
		if hookErr != nil {
			t.Fatalf("after-backfill hook failed: %v", hookErr)
		}
		if concurrentDec == nil {
			t.Fatal("after-backfill hook did not fire")
		}
		assertBothDecisionsPreserved(t, svc, wsHash, auditID, dec1ID, concurrentDec.ID)
	})

	t.Run("audit_context_refresh_on_existing_graph_preserves_concurrent_decision", func(t *testing.T) {
		svc, ws, wsHash, auditID, dec1ID := setupSyncedAudit(t)
		ctx := context.Background()

		// Update .crossverify.yaml deny policy so StartAudit(UseKnowledgeGraph=true) refreshes
		// the existing Generation=1 graph in loadOrSyncStaticGraphForAudit.
		if err := os.WriteFile(filepath.Join(ws, ".crossverify.yaml"), []byte("deny_globs:\n  - \"ignored_tmp/**\"\n"), 0o600); err != nil {
			t.Fatalf("write .crossverify.yaml: %v", err)
		}

		var (
			once          sync.Once
			concurrentDec *types.DecisionRecord
			hookErr       error
		)
		svc.intel.setOnAfterInitialBackfillCollect(func() {
			once.Do(func() {
				resp, derr := svc.Decide(ctx, transport.DecideRequest{
					Action:     "record",
					AuditID:    auditID,
					FindingIDs: []string{"F-EXTRA"},
					Outcome:    types.DecisionAccept,
					Rationale:  "Concurrent decision during existing-graph audit refresh",
				})
				if derr != nil || resp == nil || resp.Decision == nil {
					hookErr = fmt.Errorf("concurrent Decide failed: resp=%+v err=%v", resp, derr)
					return
				}
				concurrentDec = resp.Decision
				rec2, lerr := svc.KnowledgeStore().Load(wsHash)
				if lerr != nil || rec2 == nil || rec2.Generation != 2 {
					hookErr = fmt.Errorf("expected concurrent Decide to bump existing KG to Generation=2, got rec=%+v err=%v", rec2, lerr)
					return
				}
			})
		})
		defer svc.intel.setOnAfterInitialBackfillCollect(nil)

		if _, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath:     ws,
			Objective:         "Audit refresh on existing graph with concurrent decision",
			AuditType:         types.AuditCodeDelivery,
			DeliveryMode:      types.DeliveryPreCommit,
			Models:            []string{"claude-opus"},
			UseKnowledgeGraph: boolPtr(true),
			CallerFamily:      "google",
			WaitSeconds:       intPtr(10),
		}, "", nil); err != nil {
			t.Fatalf("StartAudit(UseKnowledgeGraph=true) on existing graph failed: %v", err)
		}
		if hookErr != nil {
			t.Fatalf("after-backfill hook failed: %v", hookErr)
		}
		if concurrentDec == nil {
			t.Fatal("after-backfill hook did not fire")
		}
		assertBothDecisionsPreserved(t, svc, wsHash, auditID, dec1ID, concurrentDec.ID)
	})
}
