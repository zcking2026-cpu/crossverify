package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func seedPhase7AuditSession(t *testing.T, svc *Service, ws, auditID string, findingLoc string) {
	t.Helper()
	now := time.Now().UTC()
	sess := &persistence.Session{
		AuditID:        auditID,
		AuditType:      types.AuditCodeDelivery,
		WorkspacePath:  ws,
		Status:         types.JobCompleted,
		LatestVerdict:  types.VerdictFail,
		TotalRounds:    1,
		ReviewerOrder:  []string{"revA"},
		CreatedAt:      now,
		UpdatedAt:      now,
		Reviewers: map[string]*persistence.ReviewerState{
			"revA": {
				Model: types.ModelConfig{Alias: "revA"},
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Findings: []types.Finding{
						{
							ID:       "F-1",
							Severity: types.SeverityHigh,
							Location: findingLoc,
							Summary:  "Missing unit test coverage and error guard in handler",
							Status:   types.StatusOpen,
						},
					},
				},
			},
		},
	}
	if err := svc.store.Save(sess); err != nil {
		t.Fatalf("save session %s: %v", auditID, err)
	}
}

func TestPhase7DecisionBriefProposalDispositionsFeedbackAndImproveScan(t *testing.T) {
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
	mustWrite("go.mod", "module example.com/orders\n\ngo 1.22\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")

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

	auditID := "aud_phase7_dec_1"
	seedPhase7AuditSession(t, svc, ws, auditID, "orders/handler.go:3")

	// 1. Start a discussion thread with Option A proposal, then counter with Option B proposal (both carrying 10-dimension evaluations).
	startResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Order handler design alternatives",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option A: Validate inline and add table tests",
			Summary:       "Keep handler concise with explicit validation and unit tests",
			Approach:      "inline input guard and table-driven tests in orders/handler.go",
			AffectedFiles: []string{"orders/handler.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  5,
					UserExperience:          4,
					Complexity:              2,
					Maintainability:         5,
					Performance:             5,
					Reliability:             5,
					Compatibility:           5,
					Extensibility:           4,
					ImplementationCost:      1,
					LongTermOperationalCost: 1,
				},
				SupportingEvidence:      []string{"orders/handler.go:3"},
				Advantages:              []string{"zero extra abstraction", "fast local tests"},
				Disadvantages:           []string{"validation logic stays in package"},
				HiddenDependencies:      []string{"none"},
				LongTermConsequences:    []string{"low maintenance cost"},
				Confidence:              0.9,
				UnresolvedUncertainties: []string{"future multi-currency rules"},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	threadID := startResp.Thread.ID
	p1ID := startResp.Proposals[0].ID

	p2Resp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: threadID,
		Stance:   "COUNTER",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Option B: Full microservice split",
			Summary:       "Extract orders into a separate gRPC daemon",
			Approach:      "dedicated gRPC service boundary with external schema registry",
			AffectedFiles: []string{"orders/handler.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  4,
					Complexity:              5,
					ImplementationCost:      5,
					LongTermOperationalCost: 5,
				},
				Advantages:           []string{"independent deployment"},
				Disadvantages:        []string{"high operational overhead"},
				LongTermConsequences: []string{"distributed transaction complexity"},
				Confidence:           0.7,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss respond p2: %v", err)
	}
	var p2ID string
	for _, p := range p2Resp.Proposals {
		if p.ID != p1ID {
			p2ID = p.ID
		}
	}
	if p2ID == "" {
		t.Fatalf("expected second proposal ID")
	}

	sumResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:   "summarize",
		AuditID:  auditID,
		ThreadID: threadID,
	}, nil)
	if err != nil {
		t.Fatalf("Discuss summarize: %v", err)
	}
	if sumResp.DecisionBrief == nil || sumResp.DecisionBrief.DecisionAuthority != "host_or_human_only" {
		t.Fatalf("expected DecisionBrief with DecisionAuthority=host_or_human_only, got %+v", sumResp.DecisionBrief)
	}
	if len(sumResp.DecisionBrief.AlternativesEvaluated) != 2 {
		t.Fatalf("expected 2 evaluated alternatives in DecisionBrief, got %d", len(sumResp.DecisionBrief.AlternativesEvaluated))
	}

	// 2. PARTIAL_ACCEPT WITHOUT proposal_dispositions must NOT guess proposal statuses and MUST warn (F-006).
	partialNoMap, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		Outcome:     types.DecisionPartialAccept,
		Rationale:   "Partial decision before assigning explicit per-proposal dispositions.",
	})
	if err != nil {
		t.Fatalf("Decide partial without map: %v", err)
	}
	foundPartialWarn := false
	for _, w := range partialNoMap.Warnings {
		if strings.Contains(w, "PARTIAL_ACCEPT") {
			foundPartialWarn = true
		}
	}
	if !foundPartialWarn {
		t.Fatalf("expected PARTIAL_ACCEPT no-guess warning, got %v", partialNoMap.Warnings)
	}
	csAfterNoMap, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load: %v", err)
	}
	for _, p := range csAfterNoMap.Proposals {
		if p.Status != "PROPOSED" {
			t.Fatalf("expected proposal %s to stay PROPOSED without explicit map, got %s", p.ID, p.Status)
		}
	}

	// 3. PARTIAL_ACCEPT WITH explicit proposal_dispositions synchronizes statuses + captures v2 snapshot & contract baseline.
	decResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ThreadID:    threadID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
			p2ID: "REJECTED",
		},
		Outcome:              types.DecisionPartialAccept,
		Rationale:            "Accept Option A inline validation and reject Option B split.",
		RejectedAlternatives: []string{"Option B microservice split"},
		SupersedesDecisionID: partialNoMap.Decision.ID,
		IdempotencyKey:       "dec_phase7_key_1",
	})
	if err != nil {
		t.Fatalf("Decide partial with explicit dispositions: %v", err)
	}
	if decResp.Decision == nil || decResp.Decision.SnapshotFormat != "workspace_fingerprint_v2" {
		t.Fatalf("expected workspace_fingerprint_v2 on recorded decision, got %+v", decResp.Decision)
	}
	if len(decResp.Decision.ContractBaseline) == 0 || decResp.Decision.ContractBaseline[0].Path != "orders/handler.go" {
		t.Fatalf("expected ContractBaseline for orders/handler.go, got %+v", decResp.Decision.ContractBaseline)
	}
	if decResp.DecisionBrief == nil || decResp.DecisionBrief.DecisionAuthority != "host_or_human_only" {
		t.Fatalf("expected host_or_human_only DecisionBrief on DecideResponse, got %+v", decResp.DecisionBrief)
	}
	if decResp.Freshness == nil || !decResp.Freshness.LiveCodeAuthoritative {
		t.Fatalf("expected LiveCodeAuthoritative freshness report, got %+v", decResp.Freshness)
	}
	csAfterMap, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load after explicit dispositions: %v", err)
	}
	for _, p := range csAfterMap.Proposals {
		if p.ID == p1ID && p.Status != "ACCEPTED" {
			t.Fatalf("expected p1 ACCEPTED, got %s", p.Status)
		}
		if p.ID == p2ID && p.Status != "REJECTED" {
			t.Fatalf("expected p2 REJECTED, got %s", p.Status)
		}
	}

	// Idempotent replay with same key must succeed with Replayed=true.
	replayResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ThreadID:    threadID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
			p2ID: "REJECTED",
		},
		Outcome:              types.DecisionPartialAccept,
		Rationale:            "Accept Option A inline validation and reject Option B split.",
		RejectedAlternatives: []string{"Option B microservice split"},
		SupersedesDecisionID: partialNoMap.Decision.ID,
		IdempotencyKey:       "dec_phase7_key_1",
	})
	if err != nil || !replayResp.Replayed {
		t.Fatalf("expected idempotent replay, err=%v replayed=%v", err, replayResp != nil && replayResp.Replayed)
	}

	// 4. First run discover to observe a concrete static opportunity on orders/handler.go,
	// then record a verified REJECT decision for it and verify suppression + live-edit reconsideration!
	discInitial, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	if len(discInitial.Opportunities) == 0 {
		t.Fatalf("expected at least 1 static discovery opportunity on untested orders module")
	}
	targetOpp := discInitial.Opportunities[0]

	rejAlt := targetOpp.Title
	if strings.TrimSpace(targetOpp.RecommendedSolution) != "" {
		rejAlt = targetOpp.Title + ": " + targetOpp.RecommendedSolution
	}

	auditRejID := "aud_phase7_rej_1"
	seedPhase7AuditSession(t, svc, ws, auditRejID, "orders/handler.go:3")
	_, err = svc.Decide(context.Background(), transport.DecideRequest{
		Action:               "record",
		AuditID:              auditRejID,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Defer/reject this static recommendation intentionally for current milestone.",
		RejectedAlternatives: []string{rejAlt},
	})
	if err != nil {
		t.Fatalf("Decide reject for discovery feedback: %v", err)
	}

	// Unchanged workspace -> matching opportunity MUST be suppressed!
	discSuppressed, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after verified rejection: %v", err)
	}
	if len(discSuppressed.SuppressedRecommendations) == 0 {
		t.Fatalf("expected unchanged rejected recommendation %q to be suppressed", targetOpp.Title)
	}
	if discSuppressed.KnowledgeQuality == nil || discSuppressed.KnowledgeQuality.TotalDecisions < 2 {
		t.Fatalf("expected KnowledgeQuality with >=2 decisions, got %+v", discSuppressed.KnowledgeQuality)
	}

	// 5. Seed a rolled-back task in collab state to verify typed execution outcome projection (F-009),
	// then edit orders/handler.go -> rejection becomes stale -> reconsideration justified + improve scan surfaces all signals!
	_, err = svc.decide.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		now := time.Now().UTC()
		st.Tasks = append(st.Tasks, types.ImprovementTask{
			ID:               "tsk_rolled_back_1",
			AuditID:          auditID,
			Revision:         2,
			Title:            "Attempted refactor of orders handler",
			AffectedFiles:    []string{"orders/handler.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
			Status:           types.TaskInProgress,
			ExecutionHistory: []types.TaskExecutionAttempt{
				{
					AttemptID:    "exec_rb_1",
					TaskID:       "tsk_rolled_back_1",
					TaskRevision: 2,
					AutonomyMode: "collaborative",
					Status:       types.TaskExecRolledBack,
					StartedAt:    now.Add(-time.Minute),
					UpdatedAt:    now,
				},
			},
			CreatedAt: now.Add(-2 * time.Minute),
			UpdatedAt: now,
		})
		return nil
	})
	if err != nil {
		t.Fatalf("seed rolled-back task: %v", err)
	}

	// Edit orders/handler.go so ContractBaseline drifts!
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string, totalCents int) error {\n\treturn nil\n}\n")

	// verify_decide(action="list") must mark the decision stale against live code (LiveCodeAuthoritative=true).
	listRej, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:  "list",
		AuditID: auditRejID,
	})
	if err != nil {
		t.Fatalf("Decide list after edit: %v", err)
	}
	if listRej.Freshness == nil || len(listRej.Freshness.Entries) != 1 || !listRej.Freshness.Entries[0].ContractChanged {
		t.Fatalf("expected ContractChanged=true after live file edit, got %+v", listRej.Freshness)
	}

	// Discover after contract drift MUST NOT suppress the recommendation and MUST flag ReconsiderationJustified=true!
	discAfterEdit, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after edit: %v", err)
	}
	reconsidered := false
	for _, opp := range discAfterEdit.Opportunities {
		if opp.ReconsiderationJustified {
			reconsidered = true
			break
		}
	}
	if !reconsidered {
		t.Fatalf("expected ReconsiderationJustified=true on opportunity after governed contract edit, suppressed=%+v opps=%+v", discAfterEdit.SuppressedRecommendations, discAfterEdit.Opportunities)
	}

	// 6. verify_project(action="improve") must run read-only continuous improvement scan surfacing
	// rolled-back task (F-009), stale decisions, repeated defects, and DeveloperSummary!
	impResp, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project improve: %v", err)
	}
	if impResp.Improvement == nil || !impResp.Improvement.ReadOnly || !impResp.Improvement.AdvisoryOnly {
		t.Fatalf("expected read-only advisory ImprovementReport, got %+v", impResp.Improvement)
	}
	if impResp.KnowledgeQuality == nil || impResp.KnowledgeQuality.RolledBackTaskCount < 1 || impResp.KnowledgeQuality.StaleDecisionCount < 1 {
		t.Fatalf("expected KnowledgeQuality to report rolled-back task and stale decision, got %+v", impResp.KnowledgeQuality)
	}
	if impResp.DeveloperSummary == nil || impResp.DeveloperSummary.Understood == "" {
		t.Fatalf("expected DeveloperSummary on improve response, got %+v", impResp.DeveloperSummary)
	}
	foundRolledBack := false
	foundStaleDec := false
	for _, it := range impResp.Improvement.Items {
		if it.Category == "regressed_or_rolled_back_task" {
			foundRolledBack = true
		}
		if it.Category == "stale_decision" {
			foundStaleDec = true
		}
	}
	if !foundRolledBack || !foundStaleDec {
		t.Fatalf("expected rolled-back task and stale decision in ImprovementReport items, got %+v", impResp.Improvement.Items)
	}
}

func TestPhase7ProjectImproveStrictlyReadOnlyArtifactFree(t *testing.T) {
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
	mustWrite("go.mod", "module example.com/improvero\n\ngo 1.24\n")
	mustWrite("pkg/svc/service.go", "package svc\n\nfunc Serve(id string) error {\n\treturn nil\n}\n")

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	knowledgeDir := filepath.Join(sessionsDir, "knowledge")

	// 1. Missing persisted graph + auto_sync=false -> standard not-found error, zero disk artifacts.
	autoFalse := false
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		AutoSync:      &autoFalse,
	}, nil); err == nil || !strings.Contains(err.Error(), "knowledge graph not found") {
		t.Fatalf("expected standard not-found error with auto_sync=false, got %v", err)
	}
	if _, statErr := os.Stat(knowledgeDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("improve(auto_sync=false, missing) must not create knowledge dir, statErr=%v", statErr)
	}

	// 2. Missing persisted graph + default auto_sync -> succeeds in-memory with ZERO files/dirs created in knowledge store!
	impFresh, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(improve) on unsynced workspace failed: %v", err)
	}
	if impFresh.Improvement == nil || impFresh.GraphSummary == nil || impFresh.GraphSummary.FileCount == 0 {
		t.Fatalf("expected populated in-memory GraphSummary and ImprovementReport, got %+v", impFresh)
	}
	if _, statErr := os.Stat(knowledgeDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("Project(improve) must NEVER create knowledge dir/files on disk, statErr=%v", statErr)
	}

	// 3. Seed a persisted graph via explicit sync, then introduce manifest drift (go.work) and verify improve leaves disk untouched.
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("Project(sync): %v", err)
	}
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	graphPath, err := svc.intel.knowledge.Path(wsHash)
	if err != nil {
		t.Fatalf("knowledge.Path: %v", err)
	}
	beforeBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read persisted graph before improve: %v", err)
	}
	beforeEntries, err := os.ReadDir(knowledgeDir)
	if err != nil {
		t.Fatalf("ReadDir knowledgeDir: %v", err)
	}

	mustWrite("go.work", "go 1.24\n\nuse .\n")

	// auto_sync=false on drifted graph returns drift warning without touching disk.
	impDriftedNoSync, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		AutoSync:      &autoFalse,
	}, nil)
	if err != nil {
		t.Fatalf("Project(improve, auto_sync=false) on drifted graph failed: %v", err)
	}
	foundDriftWarn := false
	for _, w := range impDriftedNoSync.Warnings {
		if strings.Contains(w, "resolution manifests drifted") {
			foundDriftWarn = true
			break
		}
	}
	if !foundDriftWarn {
		t.Fatalf("expected manifest drift warning on improve(auto_sync=false), got %v", impDriftedNoSync.Warnings)
	}

	// Default auto_sync=true on drifted graph rebuilds in-memory and STILL leaves disk untouched.
	impDriftedSync, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(improve) on drifted workspace failed: %v", err)
	}
	if impDriftedSync.Improvement == nil {
		t.Fatalf("expected non-nil Improvement on drifted workspace")
	}

	afterBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read persisted graph after improve: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("Project(improve) modified persisted knowledge graph on disk!")
	}
	afterEntries, err := os.ReadDir(knowledgeDir)
	if err != nil {
		t.Fatalf("ReadDir knowledgeDir after improve: %v", err)
	}
	if len(beforeEntries) != len(afterEntries) {
		t.Fatalf("Project(improve) created/removed files in knowledge dir: before=%d after=%d", len(beforeEntries), len(afterEntries))
	}
}

func TestPhase7DecideRejectsConflictingProposalDispositionKeysDeterministically(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f005disp\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	auditID := "aud_f005_conflict"
	seedPhase7AuditSession(t, svc, ws, auditID, "app.go:2")
	startResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Conflict test",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Proposal 1",
			Summary:       "Summary",
			Approach:      "Approach",
			AffectedFiles: []string{"app.go"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	p1ID := startResp.Proposals[0].ID

	// Conflicting raw keys that normalize to the same proposal ID MUST fail deterministically every time,
	// before idempotency receipt or collab mutation.
	for i := 0; i < 10; i++ {
		_, err := svc.Decide(context.Background(), transport.DecideRequest{
			Action:         "record",
			AuditID:        auditID,
			IdempotencyKey: "f005_conflict_key",
			Outcome:        types.DecisionPartialAccept,
			Rationale:      "Conflicting whitespace raw keys must fail",
			ProposalDispositions: map[string]string{
				" " + p1ID: "ACCEPTED",
				p1ID:       "REJECTED",
			},
		})
		if err == nil {
			t.Fatalf("iteration %d: expected deterministic rejection for conflicting raw disposition keys", i)
		}
	}
	cs, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load: %v", err)
	}
	if len(cs.Decisions) != 0 || len(cs.AppliedOpIDs) != 0 {
		t.Fatalf("conflicting disposition request must not persist decisions or idempotency receipts, got dec=%d ops=%d", len(cs.Decisions), len(cs.AppliedOpIDs))
	}
}

func TestPhase7DecisionProposalDispositionsOnlyBaselineKGProjectionAndSupersession(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "orders"), 0o755); err != nil {
		t.Fatalf("mkdir orders: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f009displink\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "orders", "handler.go"), []byte("package orders\n\nfunc Handle(id string) error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write handler.go: %v", err)
	}

	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	// Sync KG first so immediate decision KG projection runs on Decision 1.
	if _, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil); err != nil {
		t.Fatalf("Project(sync): %v", err)
	}

	auditID := "aud_f009_disp_only"
	seedPhase7AuditSession(t, svc, ws, auditID, "orders/handler.go:3")
	startResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Order handler disposition-only link",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Validate order ID",
			Summary:       "Add explicit guard in handler.go",
			Approach:      "check id != \"\"",
			AffectedFiles: []string{"orders/handler.go"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	p1ID := startResp.Proposals[0].ID

	// Record Decision 1 referencing p1 ONLY via ProposalDispositions (empty ProposalIDs and empty FindingIDs).
	dec1, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:    "record",
		AuditID:   auditID,
		Outcome:   types.DecisionPartialAccept,
		Rationale: "Accept p1 via proposal_dispositions only",
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
		},
	})
	if err != nil {
		t.Fatalf("Decide 1 (dispositions only): %v", err)
	}
	if len(dec1.Decision.ProposalIDs) != 0 {
		t.Fatalf("expected backward-compatible empty ProposalIDs, got %v", dec1.Decision.ProposalIDs)
	}
	if len(dec1.Decision.ContractBaseline) == 0 || dec1.Decision.ContractBaseline[0].Path != "orders/handler.go" {
		t.Fatalf("expected ContractBaseline for orders/handler.go via proposal_dispositions, got %+v", dec1.Decision.ContractBaseline)
	}

	// Verify KG projection immediately indexed dec1 linked to orders/handler.go!
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	kgRec, err := svc.intel.knowledge.Load(wsHash)
	if err != nil {
		t.Fatalf("knowledge.Load: %v", err)
	}
	decNodeID := "decision:" + auditID + ":" + dec1.Decision.ID
	decNode, ok := kgRec.Graph.Nodes[decNodeID]
	if !ok {
		t.Fatalf("expected KG decision node %s projected via proposal_dispositions, nodes=%v", decNodeID, kgRec.Graph.Nodes)
	}
	if len(decNode.SourcePaths) == 0 || decNode.SourcePaths[0] != "orders/handler.go" {
		t.Fatalf("expected KG decision node SourcePaths=[orders/handler.go], got %v", decNode.SourcePaths)
	}

	// Verify Decision 2 superseding Decision 1 marks p1 SUPERSEDED even though dec1.ProposalIDs was empty!
	if _, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		Outcome:              types.DecisionReject,
		Rationale:            "Supersede prior disposition-accepted proposal",
		SupersedesDecisionID: dec1.Decision.ID,
	}); err != nil {
		t.Fatalf("Decide 2 (supersede): %v", err)
	}
	csAfter, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load: %v", err)
	}
	if csAfter.Proposals[0].Status != "SUPERSEDED" {
		t.Fatalf("expected p1 status SUPERSEDED after superseding disposition-only decision, got %s", csAfter.Proposals[0].Status)
	}
}

func TestPhase7DecideGetReportsSupersededByAndStale(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f011get\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	auditID := "aud_f011_get"
	seedPhase7AuditSession(t, svc, ws, auditID, "app.go:2")

	dec1, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Initial decision",
	})
	if err != nil {
		t.Fatalf("Decide 1: %v", err)
	}
	dec2, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Superseding decision",
		SupersedesDecisionID: dec1.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide 2: %v", err)
	}

	getResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: dec1.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide(get): %v", err)
	}
	if getResp.Freshness == nil || len(getResp.Freshness.Entries) != 1 {
		t.Fatalf("expected 1 Freshness entry from Decide(get), got %+v", getResp.Freshness)
	}
	st := getResp.Freshness.Entries[0]
	if st.DecisionID != dec1.Decision.ID || !st.Stale || st.SupersededBy != dec2.Decision.ID || st.StaleReason != "superseded_by_decision" {
		t.Fatalf("expected Decide(get) to report Stale=true, SupersededBy=%s, StaleReason=superseded_by_decision, got %+v", dec2.Decision.ID, st)
	}
}

func setupPhase7SupersessionTestEnv(t *testing.T, auditID string) (*Service, string, string, string) {
	t.Helper()
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/f009supersession\n\ngo 1.24\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n\nfunc Run() error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	seedPhase7AuditSession(t, svc, ws, auditID, "app.go:3")

	startResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Supersession ownership test",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Proposal 1",
			Summary:       "First proposal",
			Approach:      "Approach 1",
			AffectedFiles: []string{"app.go"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	p1ID := startResp.Proposals[0].ID

	p2Resp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: startResp.Thread.ID,
		Stance:   "COUNTER",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Proposal 2",
			Summary:       "Second proposal",
			Approach:      "Approach 2",
			AffectedFiles: []string{"app.go"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss respond p2: %v", err)
	}
	var p2ID string
	for _, p := range p2Resp.Proposals {
		if p.ID != p1ID {
			p2ID = p.ID
		}
	}
	if p2ID == "" {
		t.Fatalf("expected second proposal ID")
	}
	return svc, startResp.Thread.ID, p1ID, p2ID
}

func assertProposalStatuses(t *testing.T, svc *Service, auditID string, want map[string]string) {
	t.Helper()
	cs, err := svc.decide.collab.Load(auditID)
	if err != nil {
		t.Fatalf("collab.Load(%s): %v", auditID, err)
	}
	got := make(map[string]string, len(cs.Proposals))
	for _, p := range cs.Proposals {
		got[p.ID] = p.Status
	}
	for pid, wantStatus := range want {
		if got[pid] != wantStatus {
			t.Fatalf("audit %s proposal %s status = %q, want %q (all=%v)", auditID, pid, got[pid], wantStatus, got)
		}
	}
}

func TestPhase7DecisionSupersessionOwnershipCases(t *testing.T) {
	ctx := context.Background()

	t.Run("CaseA_SupersededDecisionDidNotGrantAcceptance", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			d1   func(p1ID string) transport.DecideRequest
		}{
			{
				name: "D1_explicit_REJECTED_disposition",
				d1: func(p1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionPartialAccept,
						Rationale:            "Initially reject p1 via explicit disposition",
						ProposalIDs:          []string{p1ID},
						ProposalDispositions: map[string]string{p1ID: "REJECTED"},
					}
				},
			},
			{
				name: "D1_DEFER_leaving_p1_unaccepted",
				d1: func(p1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:      "record",
						Outcome:     types.DecisionDefer,
						Rationale:   "Defer p1 pending further review",
						ProposalIDs: []string{p1ID},
					}
				},
			},
			{
				name: "D1_PARTIAL_ACCEPT_unmapped",
				d1: func(p1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:      "record",
						Outcome:     types.DecisionPartialAccept,
						Rationale:   "Partial decision without mapping p1",
						ProposalIDs: []string{p1ID},
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auditID := "aud_f009_caseA_" + tc.name
				svc, _, p1ID, _ := setupPhase7SupersessionTestEnv(t, auditID)

				req1 := tc.d1(p1ID)
				req1.AuditID = auditID
				d1Resp, err := svc.Decide(ctx, req1)
				if err != nil {
					t.Fatalf("D1 Decide: %v", err)
				}

				if _, err := svc.Decide(ctx, transport.DecideRequest{
					Action:      "record",
					AuditID:     auditID,
					Outcome:     types.DecisionAccept,
					ProposalIDs: []string{p1ID},
					Rationale:   "D2 independently accepts p1",
				}); err != nil {
					t.Fatalf("D2 Decide: %v", err)
				}
				assertProposalStatuses(t, svc, auditID, map[string]string{p1ID: "ACCEPTED"})

				// D3 supersedes D1 while leaving p1 unmapped -> p1 MUST remain ACCEPTED!
				d3Resp, err := svc.Decide(ctx, transport.DecideRequest{
					Action:               "record",
					AuditID:              auditID,
					Outcome:              types.DecisionReject,
					Rationale:            "D3 supersedes D1 without touching p1",
					SupersedesDecisionID: d1Resp.Decision.ID,
				})
				if err != nil {
					t.Fatalf("D3 Decide: %v", err)
				}
				assertProposalStatuses(t, svc, auditID, map[string]string{p1ID: "ACCEPTED"})
				if d3Resp.DecisionBrief != nil && d3Resp.DecisionBrief.ProposalDispositionsUsed[p1ID] == "SUPERSEDED" {
					t.Fatalf("D3 DecisionBrief must not mark p1 SUPERSEDED when D1 did not grant acceptance: %+v", d3Resp.DecisionBrief.ProposalDispositionsUsed)
				}
			})
		}
	})

	t.Run("CaseB_LaterDecisionReAcceptedProposal", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			d2   func(p1ID, p2ID string) transport.DecideRequest
		}{
			{
				name: "D2_accepts_via_DecisionAccept_and_ProposalIDs",
				d2: func(p1ID, _ string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:      "record",
						Outcome:     types.DecisionAccept,
						ProposalIDs: []string{p1ID},
						Rationale:   "D2 independently re-accepts p1 via Outcome=ACCEPT",
					}
				},
			},
			{
				name: "D2_accepts_via_ProposalDispositions_map",
				d2: func(p1ID, _ string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionPartialAccept,
						ProposalDispositions: map[string]string{p1ID: "ACCEPTED"},
						Rationale:            "D2 independently re-accepts p1 via ProposalDispositions",
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auditID := "aud_f009_caseB_" + tc.name
				svc, _, p1ID, p2ID := setupPhase7SupersessionTestEnv(t, auditID)

				d1Resp, err := svc.Decide(ctx, transport.DecideRequest{
					Action:      "record",
					AuditID:     auditID,
					Outcome:     types.DecisionAccept,
					ProposalIDs: []string{p1ID, p2ID},
					Rationale:   "D1 accepts both p1 and p2",
				})
				if err != nil {
					t.Fatalf("D1 Decide: %v", err)
				}

				req2 := tc.d2(p1ID, p2ID)
				req2.AuditID = auditID
				d2Resp, err := svc.Decide(ctx, req2)
				if err != nil {
					t.Fatalf("D2 Decide: %v", err)
				}

				// D3 supersedes D1 leaving p1 and p2 unmapped:
				// - p1 was re-accepted by D2, so p1 MUST stay ACCEPTED.
				// - p2 was ONLY accepted by D1, so p2 MUST become SUPERSEDED.
				if _, err := svc.Decide(ctx, transport.DecideRequest{
					Action:               "record",
					AuditID:              auditID,
					Outcome:              types.DecisionReject,
					Rationale:            "D3 supersedes D1 without mapping proposals",
					SupersedesDecisionID: d1Resp.Decision.ID,
				}); err != nil {
					t.Fatalf("D3 Decide: %v", err)
				}
				assertProposalStatuses(t, svc, auditID, map[string]string{
					p1ID: "ACCEPTED",
					p2ID: "SUPERSEDED",
				})

				// D4 now supersedes D2 (which actually supplied p1's active acceptance) -> p1 transitions to SUPERSEDED.
				if _, err := svc.Decide(ctx, transport.DecideRequest{
					Action:               "record",
					AuditID:              auditID,
					Outcome:              types.DecisionReject,
					Rationale:            "D4 supersedes D2 which supplied p1's active acceptance",
					SupersedesDecisionID: d2Resp.Decision.ID,
				}); err != nil {
					t.Fatalf("D4 Decide: %v", err)
				}
				assertProposalStatuses(t, svc, auditID, map[string]string{
					p1ID: "SUPERSEDED",
					p2ID: "SUPERSEDED",
				})
			})
		}
	})

	t.Run("CaseC_SupersededDecisionSuppliedActiveAcceptance", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			d1   func(p1ID string) transport.DecideRequest
		}{
			{
				name: "D1_accepted_via_Outcome_ACCEPT_ProposalIDs",
				d1: func(p1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:      "record",
						Outcome:     types.DecisionAccept,
						ProposalIDs: []string{p1ID},
						Rationale:   "D1 accepts p1 via Outcome=ACCEPT",
					}
				},
			},
			{
				name: "D1_accepted_via_ProposalDispositions_only",
				d1: func(p1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionPartialAccept,
						ProposalDispositions: map[string]string{p1ID: "ACCEPTED"},
						Rationale:            "D1 accepts p1 via ProposalDispositions",
					}
				},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auditID := "aud_f009_caseC_" + tc.name
				svc, _, p1ID, p2ID := setupPhase7SupersessionTestEnv(t, auditID)

				req1 := tc.d1(p1ID)
				req1.AuditID = auditID
				d1Resp, err := svc.Decide(ctx, req1)
				if err != nil {
					t.Fatalf("D1 Decide: %v", err)
				}

				// Intervening decision on an unrelated proposal p2 must NOT block supersession of D1's acceptance of p1.
				if _, err := svc.Decide(ctx, transport.DecideRequest{
					Action:      "record",
					AuditID:     auditID,
					Outcome:     types.DecisionReject,
					ProposalIDs: []string{p2ID},
					Rationale:   "Unrelated decision rejecting p2",
				}); err != nil {
					t.Fatalf("D_unrelated Decide: %v", err)
				}

				d2Resp, err := svc.Decide(ctx, transport.DecideRequest{
					Action:               "record",
					AuditID:              auditID,
					Outcome:              types.DecisionReject,
					Rationale:            "Supersede D1 leaving p1 unmapped",
					SupersedesDecisionID: d1Resp.Decision.ID,
				})
				if err != nil {
					t.Fatalf("D2 Decide: %v", err)
				}
				assertProposalStatuses(t, svc, auditID, map[string]string{
					p1ID: "SUPERSEDED",
					p2ID: "REJECTED",
				})
				if d2Resp.DecisionBrief == nil || d2Resp.DecisionBrief.ProposalDispositionsUsed[p1ID] != "SUPERSEDED" {
					t.Fatalf("expected D2 DecisionBrief to report p1=SUPERSEDED, got %+v", d2Resp.DecisionBrief)
				}
			})
		}
	})

	t.Run("CaseD_SupersedingDecisionExplicitMappingWins", func(t *testing.T) {
		for _, tc := range []struct {
			name   string
			d2     func(p1ID, d1ID string) transport.DecideRequest
			wantTo string
		}{
			{
				name: "explicit_REJECTED_disposition_wins",
				d2: func(p1ID, d1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionPartialAccept,
						ProposalDispositions: map[string]string{p1ID: "REJECTED"},
						Rationale:            "D2 supersedes D1 with explicit REJECTED disposition",
						SupersedesDecisionID: d1ID,
					}
				},
				wantTo: "REJECTED",
			},
			{
				name: "explicit_ACCEPTED_disposition_wins",
				d2: func(p1ID, d1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionPartialAccept,
						ProposalDispositions: map[string]string{p1ID: "ACCEPTED"},
						Rationale:            "D2 supersedes D1 with explicit ACCEPTED disposition",
						SupersedesDecisionID: d1ID,
					}
				},
				wantTo: "ACCEPTED",
			},
			{
				name: "explicit_PROPOSED_disposition_wins",
				d2: func(p1ID, d1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionPartialAccept,
						ProposalDispositions: map[string]string{p1ID: "PROPOSED"},
						Rationale:            "D2 supersedes D1 with explicit PROPOSED disposition",
						SupersedesDecisionID: d1ID,
					}
				},
				wantTo: "PROPOSED",
			},
			{
				name: "outcome_ACCEPT_with_ProposalIDs_wins",
				d2: func(p1ID, d1ID string) transport.DecideRequest {
					return transport.DecideRequest{
						Action:               "record",
						Outcome:              types.DecisionAccept,
						ProposalIDs:          []string{p1ID},
						Rationale:            "D2 supersedes D1 while re-accepting p1 via Outcome=ACCEPT",
						SupersedesDecisionID: d1ID,
					}
				},
				wantTo: "ACCEPTED",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				auditID := "aud_f009_caseD_" + tc.name
				svc, _, p1ID, _ := setupPhase7SupersessionTestEnv(t, auditID)

				d1Resp, err := svc.Decide(ctx, transport.DecideRequest{
					Action:      "record",
					AuditID:     auditID,
					Outcome:     types.DecisionAccept,
					ProposalIDs: []string{p1ID},
					Rationale:   "D1 accepts p1",
				})
				if err != nil {
					t.Fatalf("D1 Decide: %v", err)
				}

				req2 := tc.d2(p1ID, d1Resp.Decision.ID)
				req2.AuditID = auditID
				d2Resp, err := svc.Decide(ctx, req2)
				if err != nil {
					t.Fatalf("D2 Decide: %v", err)
				}
				assertProposalStatuses(t, svc, auditID, map[string]string{p1ID: tc.wantTo})
				if d2Resp.DecisionBrief == nil || d2Resp.DecisionBrief.ProposalDispositionsUsed[p1ID] != tc.wantTo {
					t.Fatalf("expected D2 DecisionBrief ProposalDispositionsUsed[%s]=%s, got %+v", p1ID, tc.wantTo, d2Resp.DecisionBrief)
				}

				// When D2 kept p1 ACCEPTED while superseding D1, D2 now owns the active acceptance:
				// a subsequent D3 superseding D1 (unmapped) must NOT revoke D2's acceptance.
				if tc.wantTo == "ACCEPTED" {
					if _, err := svc.Decide(ctx, transport.DecideRequest{
						Action:               "record",
						AuditID:              auditID,
						Outcome:              types.DecisionReject,
						Rationale:            "D3 supersedes D1 after D2 already re-accepted p1",
						SupersedesDecisionID: d1Resp.Decision.ID,
					}); err != nil {
						t.Fatalf("D3 Decide: %v", err)
					}
					assertProposalStatuses(t, svc, auditID, map[string]string{p1ID: "ACCEPTED"})
				}
			})
		}
	})
}

func TestPhase7ProjectImproveRefreshesInMemoryOnSourceOnlyChanges(t *testing.T) {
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
	mustWrite("go.mod", "module example.com/improvesrc\n\ngo 1.24\n")
	mustWrite("pkg/svc/service.go", "package svc\n\nfunc Serve(id string) error {\n\treturn nil\n}\n")
	mustWrite("pkg/svc/service_test.go", "package svc\n\nimport \"testing\"\n\nfunc TestServe(t *testing.T) {\n\tif err := Serve(\"1\"); err != nil {\n\t\tt.Fatal(err)\n\t}\n}\n")

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := config.DefaultConfig()
	pb := prompts.NewBuilder("")
	eng := engine.NewMultiProviderEngine(cfg, pb)
	reg := engine.NewRegistry()
	eng.RegisterAliases(reg)
	svc := New(cfg, store, reg, pb)

	// 1. Persist a clean v2 graph via action="sync".
	syncResp, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(sync): %v", err)
	}
	if syncResp.GraphSummary == nil || syncResp.GraphSummary.FileCount != 3 {
		t.Fatalf("expected FileCount=3 after initial sync, got %+v", syncResp.GraphSummary)
	}

	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	knowledgeDir := filepath.Join(sessionsDir, "knowledge")
	graphPath, err := svc.intel.knowledge.Path(wsHash)
	if err != nil {
		t.Fatalf("knowledge.Path: %v", err)
	}
	beforeBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read persisted graph before source changes: %v", err)
	}
	beforeEntries, err := os.ReadDir(knowledgeDir)
	if err != nil {
		t.Fatalf("ReadDir knowledgeDir: %v", err)
	}
	beforeNames := make([]string, 0, len(beforeEntries))
	for _, e := range beforeEntries {
		beforeNames = append(beforeNames, e.Name())
	}

	// 2. Add a new source file AND edit an existing source file WITHOUT touching go.mod or any manifest.
	mustWrite("pkg/svc/service.go", "package svc\n\nfunc Serve(id string) error {\n\tif id == \"\" {\n\t\treturn nil\n\t}\n\treturn nil\n}\n")
	mustWrite("pkg/billing/new_service.go", "package billing\n\nfunc ProcessInvoice(id string, amountCents int) error {\n\treturn nil\n}\n")

	// With auto_sync=false, improve returns the purged saved graph plus a clear source-drift warning.
	autoFalse := false
	impNoSync, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		AutoSync:      &autoFalse,
	}, nil)
	if err != nil {
		t.Fatalf("Project(improve, auto_sync=false) after source drift: %v", err)
	}
	foundSrcDriftWarn := false
	for _, w := range impNoSync.Warnings {
		if w == "knowledge graph source files drifted from workspace; run action=sync or enable auto_sync to refresh" {
			foundSrcDriftWarn = true
			break
		}
	}
	if !foundSrcDriftWarn {
		t.Fatalf("expected source drift warning when auto_sync=false, got %v", impNoSync.Warnings)
	}
	if impNoSync.GraphSummary == nil || impNoSync.GraphSummary.FileCount != 3 {
		t.Fatalf("expected auto_sync=false to keep saved FileCount=3, got %+v", impNoSync.GraphSummary)
	}

	// 3. Call improve with default auto_sync=true -> must refresh in-memory WITHOUT touching disk!
	impRefreshed, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(improve) after source-only changes: %v", err)
	}
	if impRefreshed.GraphSummary == nil || impRefreshed.GraphSummary.FileCount != 4 {
		t.Fatalf("expected in-memory refresh to reflect new source file (FileCount=4), got %+v", impRefreshed.GraphSummary)
	}
	if impRefreshed.Improvement == nil {
		t.Fatalf("expected non-nil Improvement report")
	}
	foundNewFileEvidence := false
	for _, item := range impRefreshed.Improvement.Items {
		for _, ref := range item.EvidenceRefs {
			if strings.Contains(ref, "pkg/billing/new_service.go") {
				foundNewFileEvidence = true
				break
			}
		}
		if foundNewFileEvidence {
			break
		}
	}
	if !foundNewFileEvidence {
		t.Fatalf("expected Improvement items to surface newly added source file pkg/billing/new_service.go, got %+v", impRefreshed.Improvement.Items)
	}

	// Also verify deleting the added source file is detected by improve in memory.
	if err := os.Remove(filepath.Join(ws, "pkg", "billing", "new_service.go")); err != nil {
		t.Fatalf("remove new_service.go: %v", err)
	}
	impAfterDelete, err := svc.Project(context.Background(), transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("Project(improve) after deleting source file: %v", err)
	}
	if impAfterDelete.GraphSummary == nil || impAfterDelete.GraphSummary.FileCount != 3 {
		t.Fatalf("expected in-memory refresh after deletion to report FileCount=3, got %+v", impAfterDelete.GraphSummary)
	}

	// 4. Persisted graph bytes and knowledge store directory contents on disk MUST remain 100% identical!
	afterBytes, err := os.ReadFile(graphPath)
	if err != nil {
		t.Fatalf("read persisted graph after improve: %v", err)
	}
	if !bytes.Equal(beforeBytes, afterBytes) {
		t.Fatalf("Project(improve) modified persisted knowledge graph bytes on disk")
	}
	afterEntries, err := os.ReadDir(knowledgeDir)
	if err != nil {
		t.Fatalf("ReadDir knowledgeDir after improve: %v", err)
	}
	afterNames := make([]string, 0, len(afterEntries))
	for _, e := range afterEntries {
		afterNames = append(afterNames, e.Name())
	}
	if !reflect.DeepEqual(beforeNames, afterNames) {
		t.Fatalf("Project(improve) changed knowledge store directory entries: before=%v after=%v", beforeNames, afterNames)
	}
}

func TestPhase7DecisionBriefIdenticalAcrossRecordReplayAndGet(t *testing.T) {
	ctx := context.Background()
	auditID := "aud_f004_brief_parity"
	svc, threadID, p1ID, _ := setupPhase7SupersessionTestEnv(t, auditID)

	// 1. Implicit ACCEPT (Outcome: ACCEPT, ProposalIDs: [p1ID], empty ProposalDispositions).
	d1Req := transport.DecideRequest{
		Action:         "record",
		AuditID:        auditID,
		ThreadID:       threadID,
		FindingIDs:     []string{"F-1"},
		ProposalIDs:    []string{p1ID},
		Outcome:        types.DecisionAccept,
		Rationale:      "Implicitly accept p1 via Outcome=ACCEPT and ProposalIDs.",
		IdempotencyKey: "f004_key_d1",
	}
	d1Record, err := svc.Decide(ctx, d1Req)
	if err != nil {
		t.Fatalf("D1 Decide record: %v", err)
	}
	wantD1Dispositions := map[string]string{p1ID: "ACCEPTED"}
	if d1Record.DecisionBrief == nil || !reflect.DeepEqual(d1Record.DecisionBrief.ProposalDispositionsUsed, wantD1Dispositions) {
		t.Fatalf("D1 record DecisionBrief.ProposalDispositionsUsed = %+v, want %v", d1Record.DecisionBrief, wantD1Dispositions)
	}

	d1Replay, err := svc.Decide(ctx, d1Req)
	if err != nil || !d1Replay.Replayed {
		t.Fatalf("D1 Decide replay failed: err=%v replayed=%v", err, d1Replay != nil && d1Replay.Replayed)
	}
	if d1Replay.DecisionBrief == nil || !reflect.DeepEqual(d1Replay.DecisionBrief.ProposalDispositionsUsed, d1Record.DecisionBrief.ProposalDispositionsUsed) {
		t.Fatalf("D1 replay ProposalDispositionsUsed mismatch: got %+v want %+v", d1Replay.DecisionBrief, d1Record.DecisionBrief.ProposalDispositionsUsed)
	}

	d1Get, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: d1Record.Decision.ID,
	})
	if err != nil {
		t.Fatalf("D1 Decide get: %v", err)
	}
	if d1Get.DecisionBrief == nil || !reflect.DeepEqual(d1Get.DecisionBrief.ProposalDispositionsUsed, d1Record.DecisionBrief.ProposalDispositionsUsed) {
		t.Fatalf("D1 get ProposalDispositionsUsed mismatch: got %+v want %+v", d1Get.DecisionBrief, d1Record.DecisionBrief.ProposalDispositionsUsed)
	}

	// 2. Automatic supersession (D2 supersedes D1 leaving p1 unmapped -> p1: SUPERSEDED).
	d2Req := transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Supersede D1 while leaving p1 unmapped.",
		SupersedesDecisionID: d1Record.Decision.ID,
		IdempotencyKey:       "f004_key_d2",
	}
	d2Record, err := svc.Decide(ctx, d2Req)
	if err != nil {
		t.Fatalf("D2 Decide record: %v", err)
	}
	wantD2Dispositions := map[string]string{p1ID: "SUPERSEDED"}
	if d2Record.DecisionBrief == nil || !reflect.DeepEqual(d2Record.DecisionBrief.ProposalDispositionsUsed, wantD2Dispositions) {
		t.Fatalf("D2 record DecisionBrief.ProposalDispositionsUsed = %+v, want %v", d2Record.DecisionBrief, wantD2Dispositions)
	}

	d2Replay, err := svc.Decide(ctx, d2Req)
	if err != nil || !d2Replay.Replayed {
		t.Fatalf("D2 Decide replay failed: err=%v replayed=%v", err, d2Replay != nil && d2Replay.Replayed)
	}
	if d2Replay.DecisionBrief == nil || !reflect.DeepEqual(d2Replay.DecisionBrief.ProposalDispositionsUsed, d2Record.DecisionBrief.ProposalDispositionsUsed) {
		t.Fatalf("D2 replay ProposalDispositionsUsed mismatch: got %+v want %+v", d2Replay.DecisionBrief, d2Record.DecisionBrief.ProposalDispositionsUsed)
	}

	d2Get, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: d2Record.Decision.ID,
	})
	if err != nil {
		t.Fatalf("D2 Decide get: %v", err)
	}
	if d2Get.DecisionBrief == nil || !reflect.DeepEqual(d2Get.DecisionBrief.ProposalDispositionsUsed, d2Record.DecisionBrief.ProposalDispositionsUsed) {
		t.Fatalf("D2 get ProposalDispositionsUsed mismatch: got %+v want %+v", d2Get.DecisionBrief, d2Record.DecisionBrief.ProposalDispositionsUsed)
	}

	// Historical parity after later mutations:
	// D1 get & replay MUST still report p1=ACCEPTED even after D2 superseded D1,
	// and D2 get & replay MUST still report p1=SUPERSEDED even after D3 re-accepts p1.
	d1GetAfterD2, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: d1Record.Decision.ID,
	})
	if err != nil {
		t.Fatalf("D1 get after D2: %v", err)
	}
	if d1GetAfterD2.DecisionBrief == nil || !reflect.DeepEqual(d1GetAfterD2.DecisionBrief.ProposalDispositionsUsed, wantD1Dispositions) {
		t.Fatalf("D1 get after D2 ProposalDispositionsUsed = %+v, want %v", d1GetAfterD2.DecisionBrief, wantD1Dispositions)
	}

	if _, err := svc.Decide(ctx, transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID},
		Outcome:     types.DecisionAccept,
		Rationale:   "D3 re-accepts p1 later.",
	}); err != nil {
		t.Fatalf("D3 Decide record: %v", err)
	}

	d2ReplayAfterD3, err := svc.Decide(ctx, d2Req)
	if err != nil || !d2ReplayAfterD3.Replayed {
		t.Fatalf("D2 replay after D3 failed: err=%v replayed=%v", err, d2ReplayAfterD3 != nil && d2ReplayAfterD3.Replayed)
	}
	if d2ReplayAfterD3.DecisionBrief == nil || !reflect.DeepEqual(d2ReplayAfterD3.DecisionBrief.ProposalDispositionsUsed, wantD2Dispositions) {
		t.Fatalf("D2 replay after D3 ProposalDispositionsUsed = %+v, want %v", d2ReplayAfterD3.DecisionBrief, wantD2Dispositions)
	}
	d2GetAfterD3, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: d2Record.Decision.ID,
	})
	if err != nil {
		t.Fatalf("D2 get after D3: %v", err)
	}
	if d2GetAfterD3.DecisionBrief == nil || !reflect.DeepEqual(d2GetAfterD3.DecisionBrief.ProposalDispositionsUsed, wantD2Dispositions) {
		t.Fatalf("D2 get after D3 ProposalDispositionsUsed = %+v, want %v", d2GetAfterD3.DecisionBrief, wantD2Dispositions)
	}
}
