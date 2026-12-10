package orchestrator

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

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

func seedPhase7AuditSession(t *testing.T, svc *Service, ws, auditID string, findingLoc string) {
	t.Helper()
	now := time.Now().UTC()
	sess := &persistence.Session{
		AuditID:       auditID,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: ws,
		Status:        types.JobCompleted,
		LatestVerdict: types.VerdictFail,
		TotalRounds:   1,
		ReviewerOrder: []string{"revA"},
		CreatedAt:     now,
		UpdatedAt:     now,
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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

func TestPhase7TradeoffComparisonNineDimensionsAndValidation(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/tradeoff\n\ngo 1.24\n"), 0o600); err != nil {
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

	auditID := "aud_p7_tradeoff_9dim"
	seedPhase7AuditSession(t, svc, ws, auditID, "app.go:3")

	// Bounds check for the 4 additive dimensions in both verify_discuss and verify_decide.
	badDims := []types.AlternativeDimensionScores{
		{Correctness: 6},
		{Simplicity: -1},
		{OperationalCost: 7},
		{ImplementationEffort: 9},
	}
	for _, dims := range badDims {
		if _, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:     "start",
			AuditID:    auditID,
			Topic:      "Validation check",
			FindingIDs: []string{"F-1"},
			Proposal: &transport.DiscussProposalInput{
				Title:      "Invalid dim",
				Summary:    "Out of range score",
				Evaluation: &types.AlternativeEvaluation{Dimensions: dims},
			},
		}, nil); err == nil {
			t.Fatalf("expected Discuss to reject out-of-range dimension %+v", dims)
		}
		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    auditID,
			Outcome:    types.DecisionReject,
			Rationale:  "Invalid evaluation bounds",
			Evaluation: &types.AlternativeEvaluation{Dimensions: dims},
		}); err == nil {
			t.Fatalf("expected Decide to reject out-of-range dimension %+v", dims)
		}
	}

	// Proposal 1 uses legacy dimension fields (Reliability -> correctness, 6-Complexity -> simplicity, etc.).
	startResp, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Compare 9-dimension alternatives",
		FindingIDs: []string{"F-1"},
		Proposal: &transport.DiscussProposalInput{
			Title:         "Legacy-scored Option A",
			Summary:       "Uses legacy Reliability/Complexity/Operational/Implementation fields",
			AffectedFiles: []string{"app.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					FunctionalCompleteness:  5,
					Complexity:              2, // Simplicity fallback: 6 - 2 = 4
					Maintainability:         4,
					Performance:             5,
					Reliability:             5, // Correctness fallback: 5
					Compatibility:           4,
					Extensibility:           4,
					ImplementationCost:      1, // ImplementationEffort fallback: 1
					LongTermOperationalCost: 2, // OperationalCost fallback: 2
				},
				Confidence: 0.9,
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss start: %v", err)
	}
	thID := startResp.Thread.ID
	p1ID := startResp.Proposals[0].ID

	// Proposal 2 uses explicit additive dimensions + leaves Performance & Compatibility unset (0).
	p2Resp, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:   "respond",
		AuditID:  auditID,
		ThreadID: thID,
		Stance:   "COUNTER",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Explicit-scored Option B",
			Summary:       "Uses additive Correctness/Simplicity/OperationalCost/ImplementationEffort",
			AffectedFiles: []string{"app.go"},
			Evaluation: &types.AlternativeEvaluation{
				Dimensions: types.AlternativeDimensionScores{
					Correctness:            5, // ties with p1 Reliability=5
					FunctionalCompleteness: 3,
					Simplicity:             5, // beats p1 6-2=4
					Maintainability:        4, // ties with p1=4
					Extensibility:          5, // beats p1=4
					OperationalCost:        4, // beats p1=2
					ImplementationEffort:   3, // beats p1=1
				},
				Confidence: 0.8,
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
		t.Fatalf("expected p2ID")
	}

	sumResp, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:   "summarize",
		AuditID:  auditID,
		ThreadID: thID,
	}, nil)
	if err != nil {
		t.Fatalf("Discuss summarize: %v", err)
	}
	if sumResp.DecisionBrief == nil || sumResp.DecisionBrief.DecisionAuthority != "host_or_human_only" {
		t.Fatalf("expected host_or_human_only DecisionBrief, got %+v", sumResp.DecisionBrief)
	}

	wantOrder := []string{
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
	rows := sumResp.DecisionBrief.TradeoffComparison
	if len(rows) != len(wantOrder) {
		t.Fatalf("expected %d TradeoffComparison rows, got %d: %+v", len(wantOrder), len(rows), rows)
	}
	for i, wantDim := range wantOrder {
		if rows[i].Dimension != wantDim {
			t.Fatalf("row[%d].Dimension = %q, want %q", i, rows[i].Dimension, wantDim)
		}
	}

	// Row 0: correctness (tie at 5/5)
	if rows[0].LeadingProposalID != "tie" || rows[0].ScoresByProposal[p1ID] != 5 || rows[0].ScoresByProposal[p2ID] != 5 || !strings.Contains(rows[0].TradeoffNote, "tie at 5/5") {
		t.Fatalf("unexpected correctness row: %+v", rows[0])
	}
	// Row 1: functional_completeness (p1 leads 5 vs 3)
	if rows[1].LeadingProposalID != p1ID || rows[1].ScoresByProposal[p1ID] != 5 || rows[1].ScoresByProposal[p2ID] != 3 || !strings.Contains(rows[1].TradeoffNote, p1ID) {
		t.Fatalf("unexpected functional_completeness row: %+v", rows[1])
	}
	// Row 2: simplicity (p2=5 beats p1=6-2=4)
	if rows[2].LeadingProposalID != p2ID || rows[2].ScoresByProposal[p1ID] != 4 || rows[2].ScoresByProposal[p2ID] != 5 {
		t.Fatalf("unexpected simplicity row: %+v", rows[2])
	}
	// Row 3: maintainability (tie at 4/5)
	if rows[3].LeadingProposalID != "tie" || rows[3].ScoresByProposal[p1ID] != 4 || rows[3].ScoresByProposal[p2ID] != 4 {
		t.Fatalf("unexpected maintainability row: %+v", rows[3])
	}
	// Row 5: performance (p2 unset -> omitted!)
	if rows[5].LeadingProposalID != p1ID || len(rows[5].ScoresByProposal) != 1 || rows[5].ScoresByProposal[p1ID] != 5 {
		t.Fatalf("expected unset performance score omitted for p2, got %+v", rows[5])
	}
	// Row 7 & 8: operational_cost and implementation_effort
	if rows[7].LeadingProposalID != p2ID || rows[7].ScoresByProposal[p1ID] != 2 || rows[7].ScoresByProposal[p2ID] != 4 {
		t.Fatalf("unexpected operational_cost row: %+v", rows[7])
	}
	if rows[8].LeadingProposalID != p2ID || rows[8].ScoresByProposal[p1ID] != 1 || rows[8].ScoresByProposal[p2ID] != 3 {
		t.Fatalf("unexpected implementation_effort row: %+v", rows[8])
	}

	// Verify Decide also includes TradeoffComparison + decision's own Evaluation when present,
	// without breaking DecisionRecord digest verification.
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:      "record",
		AuditID:     auditID,
		ThreadID:    thID,
		FindingIDs:  []string{"F-1"},
		ProposalIDs: []string{p1ID, p2ID},
		ProposalDispositions: map[string]string{
			p1ID: "ACCEPTED",
			p2ID: "REJECTED",
		},
		Outcome:   types.DecisionPartialAccept,
		Rationale: "Select Option A after comparing all 9 dimensions.",
		Evaluation: &types.AlternativeEvaluation{
			Dimensions: types.AlternativeDimensionScores{
				Correctness: 5,
			},
			Confidence: 0.95,
		},
	})
	if err != nil {
		t.Fatalf("Decide record: %v", err)
	}
	if err := types.VerifyDecisionRecordDigest(*decResp.Decision); err != nil {
		t.Fatalf("VerifyDecisionRecordDigest failed: %v", err)
	}
	if decResp.DecisionBrief == nil || len(decResp.DecisionBrief.TradeoffComparison) != 9 {
		t.Fatalf("expected 9-row TradeoffComparison on DecideResponse, got %+v", decResp.DecisionBrief)
	}
	if len(decResp.DecisionBrief.AlternativesEvaluated) != 3 {
		t.Fatalf("expected 2 proposals + decision evaluation in AlternativesEvaluated, got %d", len(decResp.DecisionBrief.AlternativesEvaluated))
	}
	if decResp.DecisionBrief.TradeoffComparison[0].ScoresByProposal[decResp.Decision.ID] != 5 {
		t.Fatalf("expected decision's own evaluation scored in TradeoffComparison, got %+v", decResp.DecisionBrief.TradeoffComparison[0])
	}
}

func TestPhase7RejectedAlternativeReasonsAndAcceptedRecsIdempotencyAndBrief(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/reasons\n\ngo 1.24\n"), 0o600); err != nil {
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

	auditID := "aud_p7_reasons_idemp"
	seedPhase7AuditSession(t, svc, ws, auditID, "app.go:2")

	// 1. Colliding and empty keys/values in RejectedAlternativeReasons must fail deterministically before persisting.
	for i := 0; i < 10; i++ {
		if _, err := svc.Decide(ctx, transport.DecideRequest{
			Action:               "record",
			AuditID:              auditID,
			Outcome:              types.DecisionReject,
			Rationale:            "Collision check",
			RejectedAlternatives: []string{"altA"},
			RejectedAlternativeReasons: map[string]string{
				" altA": "too slow",
				"altA ": "too complex",
			},
			IdempotencyKey: "bad_reasons_key",
		}); err == nil {
			t.Fatalf("iteration %d: expected collision rejection for RejectedAlternativeReasons", i)
		}
	}
	if _, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                     "record",
		AuditID:                    auditID,
		Outcome:                    types.DecisionReject,
		Rationale:                  "Empty reason check",
		RejectedAlternativeReasons: map[string]string{"altA": "   "},
		IdempotencyKey:             "bad_reasons_empty",
	}); err == nil {
		t.Fatalf("expected error for whitespace-only RejectedAlternativeReasons value")
	}

	// 2. Record normalized AcceptedRecommendations + RejectedAlternativeReasons with idempotency key.
	recReq := transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		FindingIDs:              []string{"F-1"},
		Outcome:                 types.DecisionPartialAccept,
		Rationale:               "Accept validated recommendations while recording rejection reasons.",
		AcceptedRecommendations: []string{" sol_b ", "sol_a", "sol_b", "  "},
		RejectedAlternatives:    []string{"alt_x"},
		RejectedAlternativeReasons: map[string]string{
			" alt_x ": " increases tail latency ",
		},
		IdempotencyKey: "w2a_decide_key_1",
	}
	recResp, err := svc.Decide(ctx, recReq)
	if err != nil {
		t.Fatalf("Decide record: %v", err)
	}
	wantAcc := []string{"sol_a", "sol_b"}
	wantRejReasons := map[string]string{"alt_x": "increases tail latency"}
	if !reflect.DeepEqual(recResp.Decision.AcceptedRecommendations, wantAcc) {
		t.Fatalf("Decision.AcceptedRecommendations = %v, want %v", recResp.Decision.AcceptedRecommendations, wantAcc)
	}
	if !reflect.DeepEqual(recResp.Decision.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("Decision.RejectedAlternativeReasons = %v, want %v", recResp.Decision.RejectedAlternativeReasons, wantRejReasons)
	}
	if recResp.DecisionBrief == nil ||
		!reflect.DeepEqual(recResp.DecisionBrief.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(recResp.DecisionBrief.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("DecisionBrief missing normalized fields: %+v", recResp.DecisionBrief)
	}

	// Equivalent whitespace/order replay MUST succeed with Replayed=true.
	equivReplayReq := recReq
	equivReplayReq.AcceptedRecommendations = []string{"sol_a", "sol_b"}
	equivReplayReq.RejectedAlternativeReasons = map[string]string{"alt_x": "increases tail latency"}
	replayResp, err := svc.Decide(ctx, equivReplayReq)
	if err != nil || !replayResp.Replayed {
		t.Fatalf("expected idempotent replay, err=%v replayed=%v", err, replayResp != nil && replayResp.Replayed)
	}
	if replayResp.DecisionBrief == nil ||
		!reflect.DeepEqual(replayResp.DecisionBrief.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(replayResp.DecisionBrief.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("replayed DecisionBrief mismatch: %+v", replayResp.DecisionBrief)
	}

	// Replay with changed RejectedAlternativeReasons MUST fail with IDEMPOTENCY_CONFLICT.
	badReasonsReplay := equivReplayReq
	badReasonsReplay.RejectedAlternativeReasons = map[string]string{"alt_x": "different reason"}
	if _, err := svc.Decide(ctx, badReasonsReplay); !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on changed RejectedAlternativeReasons, got %v", err)
	}

	// Replay with changed AcceptedRecommendations MUST fail with IDEMPOTENCY_CONFLICT.
	badAccReplay := equivReplayReq
	badAccReplay.AcceptedRecommendations = []string{"sol_a", "sol_c"}
	if _, err := svc.Decide(ctx, badAccReplay); !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on changed AcceptedRecommendations, got %v", err)
	}

	// get & list must preserve both fields on Decision and DecisionBrief.
	getResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    auditID,
		DecisionID: recResp.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide get: %v", err)
	}
	if getResp.DecisionBrief == nil ||
		!reflect.DeepEqual(getResp.DecisionBrief.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(getResp.DecisionBrief.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("Decide get DecisionBrief mismatch: %+v", getResp.DecisionBrief)
	}
	listResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:  "list",
		AuditID: auditID,
	})
	if err != nil {
		t.Fatalf("Decide list: %v", err)
	}
	if listResp.DecisionBrief == nil ||
		!reflect.DeepEqual(listResp.DecisionBrief.AcceptedRecommendations, wantAcc) ||
		!reflect.DeepEqual(listResp.DecisionBrief.RejectedAlternativeReasons, wantRejReasons) {
		t.Fatalf("Decide list DecisionBrief mismatch: %+v", listResp.DecisionBrief)
	}
}

func TestPhase7PolicyBoundSandboxStrictCaptureF008(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	writeWS := func(t *testing.T, ws, rel, body string) {
		t.Helper()
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// 1. Custom deny_globs in .crossverify.yaml prevents secret/SPEC.md and secret/code.go from entering
	// RequirementBaseline or ContractBaseline.
	wsDeny := t.TempDir()
	writeWS(t, wsDeny, "go.mod", "module example.com/f008deny\n\ngo 1.24\n")
	writeWS(t, wsDeny, ".crossverify.yaml", "deny_globs:\n  - \"secret/**\"\n")
	writeWS(t, wsDeny, "SPEC.md", "# Allowed Spec\n")
	writeWS(t, wsDeny, "secret/SPEC.md", "# Denied Spec\n")
	writeWS(t, wsDeny, "pkg/app.go", "package pkg\nfunc Allowed() {}\n")
	writeWS(t, wsDeny, "secret/code.go", "package secret\nfunc Leak() {}\n")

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

	auditDeny := "aud_f008_custom_deny"
	now := time.Now().UTC()
	if err := store.Save(&persistence.Session{
		AuditID:       auditDeny,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: wsDeny,
		Status:        types.JobCompleted,
		LatestVerdict: types.VerdictFail,
		TotalRounds:   1,
		ReviewerOrder: []string{"revA"},
		CreatedAt:     now,
		UpdatedAt:     now,
		Reviewers: map[string]*persistence.ReviewerState{
			"revA": {
				Model: types.ModelConfig{Alias: "revA"},
				LatestResult: &types.RoundResult{
					Verdict: types.VerdictFail,
					Findings: []types.Finding{
						{ID: "F-ALLOW", Severity: types.SeverityMedium, Location: "pkg/app.go:2", Summary: "Allowed finding", Status: types.StatusOpen},
						{ID: "F-DENY", Severity: types.SeverityHigh, Location: "secret/code.go:2", Summary: "Denied path finding", Status: types.StatusOpen},
					},
				},
			},
		},
	}); err != nil {
		t.Fatalf("save session: %v", err)
	}

	decDeny, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditDeny,
		FindingIDs: []string{"F-ALLOW", "F-DENY"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Check deny glob isolation in baseline capture.",
	})
	if err != nil {
		t.Fatalf("Decide(custom deny): %v", err)
	}
	if !decDeny.Decision.RequirementBaselineCaptured {
		t.Fatalf("expected RequirementBaselineCaptured=true")
	}
	for _, rb := range decDeny.Decision.RequirementBaseline {
		if strings.Contains(rb.Path, "secret") {
			t.Fatalf("F-008 violation: denied path %q leaked into RequirementBaseline", rb.Path)
		}
	}
	if len(decDeny.Decision.RequirementBaseline) != 1 || decDeny.Decision.RequirementBaseline[0].Path != "SPEC.md" {
		t.Fatalf("expected only SPEC.md in RequirementBaseline, got %+v", decDeny.Decision.RequirementBaseline)
	}
	for _, cb := range decDeny.Decision.ContractBaseline {
		if strings.Contains(cb.Path, "secret") {
			t.Fatalf("F-008 violation: denied path %q leaked into ContractBaseline", cb.Path)
		}
	}
	if len(decDeny.Decision.ContractBaseline) != 1 || decDeny.Decision.ContractBaseline[0].Path != "pkg/app.go" {
		t.Fatalf("expected only pkg/app.go in ContractBaseline, got %+v", decDeny.Decision.ContractBaseline)
	}

	// 2. Malformed .crossverify.yaml causes ResolveWorkspacePolicyStrict to fail:
	// MUST NEVER fall back to nil deny globs; must warn and capture ZERO baselines!
	wsBadPolicy := t.TempDir()
	writeWS(t, wsBadPolicy, "go.mod", "module example.com/f008badpol\n\ngo 1.24\n")
	writeWS(t, wsBadPolicy, ".crossverify.yaml", "deny_globs: [unclosed_yaml\n")
	writeWS(t, wsBadPolicy, "SPEC.md", "# Spec\n")
	writeWS(t, wsBadPolicy, "secret/key.go", "package secret\nconst Key = \"top-secret\"\n")

	auditBad := "aud_f008_bad_policy"
	seedPhase7AuditSession(t, svc, wsBadPolicy, auditBad, "secret/key.go:2")

	decBad, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditBad,
		FindingIDs: []string{"F-1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Broken policy must skip baseline capture instead of falling back to nil deny globs.",
	})
	if err != nil {
		t.Fatalf("Decide(bad policy): %v", err)
	}
	if len(decBad.Decision.ContractBaseline) != 0 ||
		len(decBad.Decision.RequirementBaseline) != 0 ||
		decBad.Decision.RequirementBaselineCaptured ||
		decBad.Decision.CodeInventorySHA256 != "" {
		t.Fatalf("F-008 violation: failed policy resolution leaked baselines: %+v", decBad.Decision)
	}
	foundSkipWarn := false
	for _, w := range decBad.Warnings {
		if strings.Contains(w, "skipped baseline capture: workspace policy resolution failed") {
			foundSkipWarn = true
			break
		}
	}
	if !foundSkipWarn {
		t.Fatalf("expected explicit baseline skip warning on failed policy resolution, got %v", decBad.Warnings)
	}
}

func TestPhase7FourLevelFreshnessDocSafeSpecAndUncitedCodeF007(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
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
	mustWrite("go.mod", "module example.com/fresh4\n\ngo 1.24\n")
	mustWrite("SPEC.md", "# Billing Spec\nAll orders must validate IDs.\n")
	mustWrite("CHANGELOG.md", "# Changelog\n## v0.1.0\nInitial release.\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")
	mustWrite("orders/helper.go", "package orders\n\nfunc Helper() string {\n\treturn \"v1\"\n}\n")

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

	discInit, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	if len(discInit.Opportunities) == 0 {
		t.Fatalf("expected discovery opportunities")
	}
	var targetOpp types.DiscoveryOpportunity
	for _, o := range discInit.Opportunities {
		for _, r := range o.EvidenceRefs {
			if strings.HasPrefix(intel.ParseCitationPath(r), "orders/") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID != "" {
			break
		}
	}
	if targetOpp.ID == "" {
		targetOpp = discInit.Opportunities[0]
	}
	solKey := intel.RecommendationRejectionKey(targetOpp)

	audit1 := "aud_f007_fresh_1"
	seedPhase7AuditSession(t, svc, ws, audit1, "orders/handler.go:3")
	dec1, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              audit1,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Reject recommendation under current SPEC and code inventory.",
		RejectedAlternatives: []string{solKey},
		RejectedAlternativeReasons: map[string]string{
			solKey: "deferred for v1 milestone",
		},
	})
	if err != nil {
		t.Fatalf("Decide 1: %v", err)
	}
	if !dec1.Decision.RequirementBaselineCaptured || dec1.Decision.CodeInventorySHA256 == "" {
		t.Fatalf("expected RequirementBaselineCaptured=true and non-empty CodeInventorySHA256, got %+v", dec1.Decision)
	}

	// 1. Editing CHANGELOG.md ONLY leaves RequirementBaseline and CodeInventorySHA256 unchanged ->
	// decision stays fresh & recommendation stays suppressed with RejectionReason!
	mustWrite("CHANGELOG.md", "# Changelog\n## v0.1.1\nDoc typo fix.\n")
	listAfterDoc, err := svc.Decide(ctx, transport.DecideRequest{
		Action:  "list",
		AuditID: audit1,
	})
	if err != nil {
		t.Fatalf("Decide list after CHANGELOG edit: %v", err)
	}
	stDoc := listAfterDoc.Freshness.Entries[0]
	if stDoc.Stale || !stDoc.FreshnessVerified || stDoc.CodeInventoryComparison != "unchanged" || stDoc.RequirementComparison != "unchanged" {
		t.Fatalf("expected CHANGELOG.md edit to stay fresh & verified, got %+v", stDoc)
	}
	discAfterDoc, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after CHANGELOG edit: %v", err)
	}
	foundSupWithReason := false
	for _, s := range discAfterDoc.SuppressedRecommendations {
		if s.OpportunityID == targetOpp.ID && s.SuppressedByDecisionID == dec1.Decision.ID && s.RejectionReason == "deferred for v1 milestone" {
			foundSupWithReason = true
			break
		}
	}
	if !foundSupWithReason {
		t.Fatalf("expected suppressed recommendation with RejectionReason after CHANGELOG.md edit, got %+v", discAfterDoc.SuppressedRecommendations)
	}

	// 2. Editing SPEC.md ONLY flips RequirementsChanged=true & triggers ReconsiderationJustified in both discover & improve!
	mustWrite("SPEC.md", "# Billing Spec\nAll orders must validate IDs and enforce strict idempotency.\n")
	listAfterSpec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:  "list",
		AuditID: audit1,
	})
	if err != nil {
		t.Fatalf("Decide list after SPEC edit: %v", err)
	}
	stSpec := listAfterSpec.Freshness.Entries[0]
	if !stSpec.Stale || !stSpec.RequirementsChanged || stSpec.RequirementComparison != "changed" || stSpec.FreshnessVerified {
		t.Fatalf("expected SPEC.md edit to mark RequirementsChanged=true and Stale=true, got %+v", stSpec)
	}
	discAfterSpec, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after SPEC edit: %v", err)
	}
	reconsideredDisc := false
	for _, o := range discAfterSpec.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified && strings.Contains(o.ReconsiderationReason, "requirements") {
			reconsideredDisc = true
			break
		}
	}
	if !reconsideredDisc {
		t.Fatalf("expected ReconsiderationJustified in discover after SPEC.md edit, opps=%+v sup=%+v", discAfterSpec.Opportunities, discAfterSpec.SuppressedRecommendations)
	}

	impAfterSpec, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("improve after SPEC edit: %v", err)
	}
	reconsideredImp := false
	for _, it := range impAfterSpec.Improvement.Items {
		if it.ReconsiderationJustified && strings.Contains(it.ReconsiderationReason, "requirements") {
			reconsideredImp = true
			break
		}
	}
	if !reconsideredImp {
		t.Fatalf("expected ReconsiderationJustified in improve after SPEC.md edit, items=%+v", impAfterSpec.Improvement.Items)
	}
	if impAfterSpec.KnowledgeQuality == nil || impAfterSpec.KnowledgeQuality.RequirementsDriftedDecisionCount < 1 || len(impAfterSpec.KnowledgeQuality.HistoricalTradeoffs) == 0 {
		t.Fatalf("expected KnowledgeQuality requirement drift count and HistoricalTradeoffs, got %+v", impAfterSpec.KnowledgeQuality)
	}

	// 3. Supersede dec1 cleanly after SPEC edit, then edit uncited code file orders/helper.go ONLY ->
	// CodeInventoryComparison="changed" triggers reconsideration!
	dec2, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              audit1,
		FindingIDs:           []string{"F-1"},
		Outcome:              types.DecisionReject,
		Rationale:            "Re-affirm rejection under updated SPEC.",
		RejectedAlternatives: []string{solKey},
		SupersedesDecisionID: dec1.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide 2: %v", err)
	}
	mustWrite("orders/helper.go", "package orders\n\nfunc Helper() string {\n\treturn \"v2_uncited_change\"\n}\n")
	getAfterHelper, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "get",
		AuditID:    audit1,
		DecisionID: dec2.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide get after helper edit: %v", err)
	}
	stHelper := getAfterHelper.Freshness.Entries[0]
	if !stHelper.Stale || stHelper.CodeInventoryComparison != "changed" || stHelper.FreshnessVerified {
		t.Fatalf("expected uncited helper.go edit to set CodeInventoryComparison=changed and Stale=true, got %+v", stHelper)
	}
	discAfterHelper, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after helper edit: %v", err)
	}
	reconsideredHelper := false
	for _, o := range discAfterHelper.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified {
			reconsideredHelper = true
			break
		}
	}
	if !reconsideredHelper {
		t.Fatalf("expected ReconsiderationJustified after uncited helper.go edit, opps=%+v sup=%+v", discAfterHelper.Opportunities, discAfterHelper.SuppressedRecommendations)
	}
}

func TestPhase7TaskSolutionJoinSuppressionRollbackQuarantineAndRecoveryF009(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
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
	mustWrite("go.mod", "module example.com/f009join\n\ngo 1.24\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")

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

	discInit, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	if len(discInit.Opportunities) == 0 {
		t.Fatalf("expected discovery opportunities")
	}
	targetOpp := discInit.Opportunities[0]
	solKey := intel.RecommendationRejectionKey(targetOpp)
	otherSolKey := "sol_secondary_guard"

	auditID := "aud_f009_task_join"
	seedPhase7AuditSession(t, svc, ws, auditID, "orders/handler.go:3")

	// 1. Validate AcceptedSolutionKeys rules on verify_tasks(create):
	// 1a. AcceptedSolutionKeys without DecisionID fails.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		Title:                "Task without decision",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	}); err == nil {
		t.Fatalf("expected error when AcceptedSolutionKeys provided without DecisionID")
	}

	// 1b. Decision with 2 AcceptedRecommendations -> explicit key validates (case-insensitively),
	// unknown key fails, and empty AcceptedSolutionKeys stays empty (no guessing).
	decMulti, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		FindingIDs:              []string{"F-1"},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Accept primary and secondary solutions.",
		AcceptedRecommendations: []string{solKey, otherSolKey},
	})
	if err != nil {
		t.Fatalf("Decide multi: %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		DecisionID:           decMulti.Decision.ID,
		Title:                "Unknown key task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{"nonexistent_sol"},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	}); err == nil {
		t.Fatalf("expected error for unknown AcceptedSolutionKeys entry")
	}

	tskExplicit, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		DecisionID:           decMulti.Decision.ID,
		Title:                "Explicit bound task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{" " + strings.ToUpper(solKey) + " "},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
		IdempotencyKey:       "tsk_sol_idemp_1",
	})
	if err != nil {
		t.Fatalf("Tasks create explicit: %v", err)
	}
	if !reflect.DeepEqual(tskExplicit.Task.AcceptedSolutionKeys, []string{solKey}) {
		t.Fatalf("expected canonical bound AcceptedSolutionKeys=%v, got %v", []string{solKey}, tskExplicit.Task.AcceptedSolutionKeys)
	}
	// Changing AcceptedSolutionKeys with same IdempotencyKey triggers ErrIdempotencyConflict.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		DecisionID:           decMulti.Decision.ID,
		Title:                "Explicit bound task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{otherSolKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
		IdempotencyKey:       "tsk_sol_idemp_1",
	}); !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict when AcceptedSolutionKeys changes, got %v", err)
	}

	tskNoGuess, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		DecisionID:       decMulti.Decision.ID,
		Title:            "Multi-rec without explicit key",
		AffectedFiles:    []string{"orders/handler.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create multi no-guess: %v", err)
	}
	if len(tskNoGuess.Task.AcceptedSolutionKeys) != 0 {
		t.Fatalf("expected empty AcceptedSolutionKeys when decision has 2 accepted recommendations, got %v", tskNoGuess.Task.AcceptedSolutionKeys)
	}

	// 1c. Supersede decMulti with a single-recommendation decision and verify auto-inference + suppression!
	decSingle, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		FindingIDs:              []string{"F-1"},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Focus on single accepted recommendation.",
		AcceptedRecommendations: []string{solKey},
		SupersedesDecisionID:    decMulti.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide single: %v", err)
	}
	tskAuto, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		DecisionID:       decSingle.Decision.ID,
		Title:            "Auto-inferred solution task",
		AffectedFiles:    []string{"orders/handler.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create auto-infer: %v", err)
	}
	if !reflect.DeepEqual(tskAuto.Task.AcceptedSolutionKeys, []string{solKey}) {
		t.Fatalf("expected auto-inferred AcceptedSolutionKeys=%v, got %v", []string{solKey}, tskAuto.Task.AcceptedSolutionKeys)
	}

	// 2. While fresh & not reverted -> accepted recommendation is SUPPRESSED in discover and improve.
	discSup, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover accepted fresh: %v", err)
	}
	if len(discSup.SuppressedRecommendations) == 0 || discSup.SuppressedRecommendations[0].SuppressedByDecisionID != decSingle.Decision.ID {
		t.Fatalf("expected fresh accepted decision to suppress %q, got %+v", targetOpp.Title, discSup.SuppressedRecommendations)
	}

	// 3. Active workspace PromotionIntent quarantine -> ReconsiderationJustified=true!
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	canonWS, _, _ := config.WorkspaceIdentity(ws)
	lease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, tskAuto.Task.ID, "exec_quar_1", 300)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	if _, err := svc.ExecutionLeaseStore().QuarantineLease(wsHash, "exec_quar_1", lease.OwnerToken, "interrupted promotion during test", types.PromotionIntentInterrupted); err != nil {
		t.Fatalf("QuarantineLease: %v", err)
	}

	discQuar, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover while quarantined: %v", err)
	}
	if len(discQuar.SuppressedRecommendations) != 0 || len(discQuar.Opportunities) == 0 || !discQuar.Opportunities[0].ReconsiderationJustified {
		t.Fatalf("expected quarantine to reopen accepted recommendation with ReconsiderationJustified=true, opps=%+v sup=%+v", discQuar.Opportunities, discQuar.SuppressedRecommendations)
	}

	// Clear quarantine lease by claiming and completing recovery.
	recTok, _, err := svc.ExecutionLeaseStore().ClaimRecoveryLease(wsHash, auditID, tskAuto.Task.ID, "exec_quar_1", os.Getpid())
	if err != nil {
		t.Fatalf("ClaimRecoveryLease: %v", err)
	}
	if err := svc.ExecutionLeaseStore().CompleteRecoveryLease(wsHash, auditID, tskAuto.Task.ID, "exec_quar_1", recTok, true, ""); err != nil {
		t.Fatalf("CompleteRecoveryLease: %v", err)
	}

	// 4. Rolled-back attempt on tskAuto -> ReconsiderationJustified=true in BOTH discover & improve!
	t1 := time.Now().UTC().Add(-2 * time.Minute)
	if _, err := svc.decide.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tskAuto.Task.ID)
		st.Tasks[idx].Status = types.TaskInProgress
		st.Tasks[idx].UpdatedAt = t1
		st.Tasks[idx].ExecutionHistory = append(st.Tasks[idx].ExecutionHistory, types.TaskExecutionAttempt{
			AttemptID:    "exec_rb_hist_1",
			TaskID:       tskAuto.Task.ID,
			TaskRevision: int(st.Tasks[idx].Revision),
			AutonomyMode: "collaborative",
			Status:       types.TaskExecRolledBack,
			StartedAt:    t1.Add(-time.Minute),
			UpdatedAt:    t1,
		})
		return nil
	}); err != nil {
		t.Fatalf("seed rollback on tskAuto: %v", err)
	}

	discRB, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after rollback: %v", err)
	}
	if len(discRB.SuppressedRecommendations) != 0 || len(discRB.Opportunities) == 0 || !discRB.Opportunities[0].ReconsiderationJustified {
		t.Fatalf("expected rollback to reopen recommendation with ReconsiderationJustified=true, opps=%+v sup=%+v", discRB.Opportunities, discRB.SuppressedRecommendations)
	}
	impRB, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("improve after rollback: %v", err)
	}
	if len(impRB.SuppressedRecommendations) != 0 {
		t.Fatalf("expected improve not to suppress rolled-back recommendation, got %+v", impRB.SuppressedRecommendations)
	}

	// 5. Chronologically LATER task for the SAME solKey reaches TaskVerified -> suppression RESTORED!
	t2 := time.Now().UTC()
	if _, err := svc.decide.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.Tasks = append(st.Tasks, types.ImprovementTask{
			ID:                   "tsk_recovery_verified_2",
			AuditID:              auditID,
			Revision:             2,
			Title:                "Verified follow-up task for same solution key",
			DecisionID:           decSingle.Decision.ID,
			AffectedFiles:        []string{"orders/handler.go"},
			AcceptedSolutionKeys: []string{solKey},
			VerificationMode:     types.TaskVerifyIndependentReviewOnly,
			Status:               types.TaskVerified,
			History: []types.TaskTransition{
				{
					FromStatus:   types.TaskReReviewPending,
					ToStatus:     types.TaskVerified,
					TaskRevision: 2,
					Actor:        "server",
					Reason:       "server verified recovery task",
					RecordedAt:   t2,
				},
			},
			CreatedAt: t2.Add(-30 * time.Second),
			UpdatedAt: t2,
		})
		return nil
	}); err != nil {
		t.Fatalf("seed later verified task: %v", err)
	}

	discRestored, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after later verified task: %v", err)
	}
	if len(discRestored.SuppressedRecommendations) == 0 || discRestored.SuppressedRecommendations[0].SuppressedByDecisionID != decSingle.Decision.ID {
		t.Fatalf("expected later VERIFIED task for same solKey to restore suppression, opps=%+v sup=%+v", discRestored.Opportunities, discRestored.SuppressedRecommendations)
	}
	impRestored, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("improve after later verified task: %v", err)
	}
	if len(impRestored.SuppressedRecommendations) == 0 {
		t.Fatalf("expected improve to restore suppression after later VERIFIED task, got %+v", impRestored.SuppressedRecommendations)
	}

	// 6. Subsequent regression on the later verified task -> ReconsiderationJustified=true again!
	t3 := time.Now().UTC().Add(time.Minute)
	if _, err := svc.decide.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, "tsk_recovery_verified_2")
		st.Tasks[idx].Status = types.TaskRegressed
		st.Tasks[idx].DriftDetected = true
		st.Tasks[idx].DriftReason = "post-verification regression detected"
		st.Tasks[idx].UpdatedAt = t3
		st.Tasks[idx].History = append(st.Tasks[idx].History, types.TaskTransition{
			FromStatus:   types.TaskVerified,
			ToStatus:     types.TaskRegressed,
			TaskRevision: 3,
			Actor:        "server",
			Reason:       "post-verification regression detected",
			RecordedAt:   t3,
		})
		return nil
	}); err != nil {
		t.Fatalf("seed regression on tsk_recovery_verified_2: %v", err)
	}
	discRegressed, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after regression: %v", err)
	}
	if len(discRegressed.SuppressedRecommendations) != 0 || len(discRegressed.Opportunities) == 0 || !discRegressed.Opportunities[0].ReconsiderationJustified {
		t.Fatalf("expected regression after verification to reopen recommendation, opps=%+v sup=%+v", discRegressed.Opportunities, discRegressed.SuppressedRecommendations)
	}

	// 7. Single-task retry recovery: same task has earlier TaskExecRolledBack attempt in ExecutionHistory
	// and a chronologically later TaskVerified transition -> suppression RESTORED!
	t4 := time.Now().UTC().Add(2 * time.Minute)
	if _, err := svc.decide.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.Tasks = []types.ImprovementTask{
			{
				ID:                   "tsk_single_retry_1",
				AuditID:              auditID,
				Revision:             3,
				Title:                "Single task retry after rollback",
				DecisionID:           decSingle.Decision.ID,
				AffectedFiles:        []string{"orders/handler.go"},
				AcceptedSolutionKeys: []string{solKey},
				VerificationMode:     types.TaskVerifyIndependentReviewOnly,
				Status:               types.TaskVerified,
				ExecutionHistory: []types.TaskExecutionAttempt{
					{
						AttemptID:    "exec_single_rb",
						TaskID:       "tsk_single_retry_1",
						TaskRevision: 1,
						AutonomyMode: "collaborative",
						Status:       types.TaskExecRolledBack,
						StartedAt:    t4.Add(-2 * time.Minute),
						UpdatedAt:    t4.Add(-time.Minute),
					},
				},
				ActiveExecution: &types.TaskExecutionAttempt{
					AttemptID:    "exec_single_ok",
					TaskID:       "tsk_single_retry_1",
					TaskRevision: 2,
					AutonomyMode: "collaborative",
					Status:       types.TaskExecPromoted,
					StartedAt:    t4.Add(-30 * time.Second),
					UpdatedAt:    t4.Add(-10 * time.Second),
				},
				History: []types.TaskTransition{
					{
						FromStatus:   types.TaskReReviewPending,
						ToStatus:     types.TaskVerified,
						TaskRevision: 3,
						Actor:        "server",
						Reason:       "verified after second attempt",
						RecordedAt:   t4,
					},
				},
				CreatedAt: t4.Add(-3 * time.Minute),
				UpdatedAt: t4,
			},
		}
		return nil
	}); err != nil {
		t.Fatalf("seed single-task retry recovery: %v", err)
	}
	discSingleRetry, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after single-task retry verification: %v", err)
	}
	if len(discSingleRetry.SuppressedRecommendations) == 0 || discSingleRetry.SuppressedRecommendations[0].SuppressedByDecisionID != decSingle.Decision.ID {
		t.Fatalf("expected single-task retry reaching VERIFIED to restore suppression, opps=%+v sup=%+v", discSingleRetry.Opportunities, discSingleRetry.SuppressedRecommendations)
	}
}

func TestPhase7AmbiguousCaseInsensitiveAcceptedSolutionKeysRejectedF007(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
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
	mustWrite("go.mod", "module example.com/f007ambig\n\ngo 1.24\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")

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

	auditID := "aud_f007_ambig_keys"
	seedPhase7AuditSession(t, svc, ws, auditID, "orders/handler.go:3")

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 auditID,
		FindingIDs:              []string{"F-1"},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Record two case-distinct accepted recommendation keys.",
		AcceptedRecommendations: []string{"UseCache", "usecache"},
	})
	if err != nil {
		t.Fatalf("Decide record: %v", err)
	}

	// Ambiguous case-insensitive candidate "USECACHE" matches both "UseCache" and "usecache" -> MUST reject!
	_, ambigErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		DecisionID:           decResp.Decision.ID,
		Title:                "Ambiguous key task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{"USECACHE"},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if ambigErr == nil || !strings.Contains(ambigErr.Error(), "ambiguous case-insensitive accepted_solution_keys match") {
		t.Fatalf("expected ambiguous case-insensitive accepted_solution_keys match error, got %v", ambigErr)
	}

	// Exact canonical matches succeed unambiguously and bind their exact key.
	tskUpper, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		DecisionID:           decResp.Decision.ID,
		Title:                "Upper key task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{"UseCache"},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create exact UseCache: %v", err)
	}
	if !reflect.DeepEqual(tskUpper.Task.AcceptedSolutionKeys, []string{"UseCache"}) {
		t.Fatalf("expected canonical [UseCache], got %v", tskUpper.Task.AcceptedSolutionKeys)
	}

	tskLower, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		DecisionID:           decResp.Decision.ID,
		Title:                "Lower key task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{"usecache"},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create exact usecache: %v", err)
	}
	if !reflect.DeepEqual(tskLower.Task.AcceptedSolutionKeys, []string{"usecache"}) {
		t.Fatalf("expected canonical [usecache], got %v", tskLower.Task.AcceptedSolutionKeys)
	}

	// Verify taskMatchesDecisionSolution enforces exact canonical matching without EqualFold cross-bleed.
	now := time.Now().UTC()
	upperVerified := taskWithAudit{
		auditID: auditID,
		task: types.ImprovementTask{
			ID:                   "tsk_upper_v",
			AuditID:              auditID,
			DecisionID:           decResp.Decision.ID,
			AcceptedSolutionKeys: []string{"UseCache"},
			Status:               types.TaskVerified,
			UpdatedAt:            now,
		},
	}
	lowerRolledBack := taskWithAudit{
		auditID: auditID,
		task: types.ImprovementTask{
			ID:                   "tsk_lower_rb",
			AuditID:              auditID,
			DecisionID:           decResp.Decision.ID,
			AcceptedSolutionKeys: []string{"usecache"},
			Status:               types.TaskInProgress,
			ExecutionHistory: []types.TaskExecutionAttempt{{
				AttemptID: "exec_rb",
				Status:    types.TaskExecRolledBack,
				StartedAt: now.Add(-time.Minute),
				UpdatedAt: now,
			}},
			UpdatedAt: now,
		},
	}
	if !taskMatchesDecisionSolution(upperVerified, auditID, decResp.Decision.ID, "UseCache", 2) {
		t.Fatalf("expected UseCache task to match UseCache")
	}
	if taskMatchesDecisionSolution(upperVerified, auditID, decResp.Decision.ID, "usecache", 2) {
		t.Fatalf("expected UseCache task NOT to match case-different usecache")
	}
	if !taskMatchesDecisionSolution(lowerRolledBack, auditID, decResp.Decision.ID, "usecache", 2) {
		t.Fatalf("expected usecache task to match usecache")
	}
	if taskMatchesDecisionSolution(lowerRolledBack, auditID, decResp.Decision.ID, "UseCache", 2) {
		t.Fatalf("expected usecache rolled-back task NOT to match UseCache")
	}
}

func TestPhase7RecoveryTaskVerifiedRestoresSuppressionAfterSourceChangeF006(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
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
	mustWrite("go.mod", "module example.com/f006recovery\n\ngo 1.24\n")
	mustWrite("SPEC.md", "# Orders Spec\nCreateOrder must return an error on empty ID.\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")
	mustWrite("orders/helper.go", "package orders\n\nfunc Helper() string {\n\treturn \"v1\"\n}\n")

	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := testConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{
				testFileEvidence(t, ws, "orders/handler.go", 1, 5),
				testFileEvidence(t, ws, "orders/helper.go", 1, 5),
			}
			raw, _ := os.ReadFile(filepath.Join(ws, filepath.FromSlash("orders/handler.go")))
			if strings.Contains(string(raw), "recovered_impl") {
				reqText := "F-001: Recovery remediation task error validation and CreateOrder coverage"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Recovery remediation task error validation and CreateOrder coverage", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent cross-family re-review verified recovery edit cleanly",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "orders/handler.go:1-10"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Order handler needs error guard and coverage",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "validate order id", Status: "MISSING", Evidence: "orders/handler.go:3"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "orders/handler.go:3",
					Summary:  "Missing error validation and unit test coverage in CreateOrder",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Discover initial static opportunity on orders/handler.go.
	discInit, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	var targetOpp types.DiscoveryOpportunity
	for _, o := range discInit.Opportunities {
		for _, r := range o.EvidenceRefs {
			if strings.HasPrefix(intel.ParseCitationPath(r), "orders/") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID != "" {
			break
		}
	}
	if targetOpp.ID == "" {
		t.Fatalf("expected discovery opportunity referencing orders/, got %+v", discInit.Opportunities)
	}
	solKey := intel.RecommendationRejectionKey(targetOpp)

	// 2. Start failing audit and record ACCEPT decision bound to solKey.
	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit orders handler",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", origAudit, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 origAudit.AuditID,
		FindingIDs:              []string{"F-001"},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Accept remediation recommendation on orders handler.",
		AcceptedRecommendations: []string{solKey},
	})
	if err != nil {
		t.Fatalf("Decide accept: %v", err)
	}

	// Initially fresh -> suppressed.
	discFresh, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover fresh: %v", err)
	}
	if len(discFresh.SuppressedRecommendations) == 0 || discFresh.SuppressedRecommendations[0].SuppressedByDecisionID != decResp.Decision.ID {
		t.Fatalf("expected initial accepted decision to suppress targetOpp, got %+v", discFresh.SuppressedRecommendations)
	}

	// 3. First task rolls back -> recommendation reopens.
	tsk1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              origAudit.AuditID,
		DecisionID:           decResp.Decision.ID,
		FindingIDs:           []string{"F-001"},
		Title:                "Initial remediation attempt",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create tsk1: %v", err)
	}
	tRB := time.Now().UTC().Add(-time.Minute)
	if _, err := svc.decide.collab.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tsk1.Task.ID)
		st.Tasks[idx].Status = types.TaskInProgress
		st.Tasks[idx].UpdatedAt = tRB
		st.Tasks[idx].ExecutionHistory = append(st.Tasks[idx].ExecutionHistory, types.TaskExecutionAttempt{
			AttemptID:    "exec_rb_f006_1",
			TaskID:       tsk1.Task.ID,
			TaskRevision: int(st.Tasks[idx].Revision),
			AutonomyMode: "collaborative",
			Status:       types.TaskExecRolledBack,
			StartedAt:    tRB.Add(-30 * time.Second),
			UpdatedAt:    tRB,
		})
		return nil
	}); err != nil {
		t.Fatalf("seed rollback on tsk1: %v", err)
	}

	discRB, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after rollback: %v", err)
	}
	if len(discRB.SuppressedRecommendations) != 0 {
		t.Fatalf("expected rollback to reopen recommendation, got suppressed=%+v", discRB.SuppressedRecommendations)
	}

	// 4. Recovery task edits orders/handler.go (changing source code & exported signature relative to original decision!),
	//    then completes real server-side Verify -> TaskVerified with server-observed v2: proof.
	tsk2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              origAudit.AuditID,
		DecisionID:           decResp.Decision.ID,
		FindingIDs:           []string{"F-001"},
		Title:                "Recovery remediation task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create tsk2: %v", err)
	}

	// Recovery edit mutates orders/handler.go signature so original decResp.Decision drifts (ContractChanged=true, Stale=true).
	mustWrite("orders/handler.go", "package orders\n\nimport \"errors\"\n\nfunc CreateOrder(id string, amountCents int) error {\n\tif id == \"\" {\n\t\treturn errors.New(\"recovered_impl: empty id\")\n\t}\n\treturn nil\n}\n")

	listDriftedDec, err := svc.Decide(ctx, transport.DecideRequest{
		Action:  "list",
		AuditID: origAudit.AuditID,
	})
	if err != nil {
		t.Fatalf("Decide list after recovery edit: %v", err)
	}
	if !listDriftedDec.Freshness.Entries[0].Stale || !listDriftedDec.Freshness.Entries[0].ContractChanged {
		t.Fatalf("expected original decision to show Stale=true & ContractChanged=true after recovery edit, got %+v", listDriftedDec.Freshness.Entries[0])
	}

	impl2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: tsk2.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks update IMPLEMENTED tsk2: %v", err)
	}

	rrAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent cross-family re-review for " + tsk2.Task.ID,
		PlanText:      fmt.Sprintf("%s (F-001): %s", tsk2.Task.ID, tsk2.Task.Title),
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrAudit.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrAudit): resp=%+v err=%v", rrAudit, err)
	}

	ver2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rrAudit.AuditID,
	})
	if err != nil || ver2.Task == nil || ver2.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks verify tsk2 failed: resp=%+v err=%v", ver2, err)
	}
	hasWorkspaceProof := false
	hasCodeInventoryProof := false
	hasCitedEvidenceProof := false
	for _, p := range ver2.Task.VerificationProofs {
		if !p.ServerObserved || p.TaskRevision != ver2.Task.Revision {
			continue
		}
		if (p.Kind == "workspace_live_recheck" || p.Kind == "commit_live_recheck") && sandbox.IsV2WorkspaceFingerprint(p.SnapshotSHA) {
			hasWorkspaceProof = true
		}
		if p.Kind == "code_inventory_recheck" && strings.TrimSpace(p.SnapshotSHA) != "" {
			hasCodeInventoryProof = true
		}
		if p.Kind == "cited_evidence_recheck" && strings.TrimSpace(p.SnapshotSHA) != "" {
			hasCitedEvidenceProof = true
		}
	}
	if !hasWorkspaceProof || !hasCodeInventoryProof || !hasCitedEvidenceProof {
		t.Fatalf("expected server-observed workspace, code_inventory_recheck, and cited_evidence_recheck proofs on verified recovery task, got %+v", ver2.Task.VerificationProofs)
	}

	// 5. Suppression MUST now be RESTORED in BOTH discover and improve despite original decision's ContractChanged=true!
	discRestored, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after recovery verify: %v", err)
	}
	foundDiscSup := false
	for _, s := range discRestored.SuppressedRecommendations {
		if s.OpportunityID == targetOpp.ID && s.SuppressedByDecisionID == decResp.Decision.ID && s.Reason == "suppressed_by_accepted_decision" {
			foundDiscSup = true
			break
		}
	}
	if !foundDiscSup {
		t.Fatalf("expected discover to restore suppression after server-VERIFIED source-changing recovery task, opps=%+v sup=%+v", discRestored.Opportunities, discRestored.SuppressedRecommendations)
	}

	impRestored, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("improve after recovery verify: %v", err)
	}
	foundImpSup := false
	for _, s := range impRestored.SuppressedRecommendations {
		if s.OpportunityID == targetOpp.ID && s.SuppressedByDecisionID == decResp.Decision.ID && s.Reason == "suppressed_by_accepted_decision" {
			foundImpSup = true
			break
		}
	}
	if !foundImpSup {
		t.Fatalf("expected improve to restore suppression after server-VERIFIED source-changing recovery task, sup=%+v", impRestored.SuppressedRecommendations)
	}

	// 6. Negative guard: if DriftDetected is true on the verified recovery task, suppression must NOT be restored.
	if _, err := svc.decide.collab.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tsk2.Task.ID)
		st.Tasks[idx].DriftDetected = true
		st.Tasks[idx].DriftReason = "simulated drift flag"
		return nil
	}); err != nil {
		t.Fatalf("set DriftDetected=true: %v", err)
	}
	discDriftFlag, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover with DriftDetected=true: %v", err)
	}
	if len(discDriftFlag.SuppressedRecommendations) != 0 {
		t.Fatalf("expected DriftDetected=true to prevent restoration of suppression, got %+v", discDriftFlag.SuppressedRecommendations)
	}
	if _, err := svc.decide.collab.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tsk2.Task.ID)
		st.Tasks[idx].DriftDetected = false
		st.Tasks[idx].DriftReason = ""
		return nil
	}); err != nil {
		t.Fatalf("clear DriftDetected: %v", err)
	}

	// 7. Uncited non-code documentation edit (docs/tutorial.md, not in ContractBaseline, not a requirement spec, not a code file)
	//    MUST KEEP suppression restored in BOTH discover and improve (even after Tasks(get) live drift check)!
	mustWrite("docs/tutorial.md", "# Orders Tutorial\nRun go test ./... locally.\n")
	getAfterTutorial, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: origAudit.AuditID,
		TaskID:  tsk2.Task.ID,
	})
	if err != nil || getAfterTutorial.Task == nil || getAfterTutorial.Task.Status != types.TaskVerified || getAfterTutorial.Task.DriftDetected {
		t.Fatalf("expected uncited tutorial edit NOT to mark scoped recovery task drifted, got resp=%+v err=%v", getAfterTutorial, err)
	}
	assertSuppressedBoth := func(label string) {
		t.Helper()
		dResp, derr := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
		}, nil)
		if derr != nil {
			t.Fatalf("%s discover: %v", label, derr)
		}
		foundD := false
		for _, s := range dResp.SuppressedRecommendations {
			if s.OpportunityID == targetOpp.ID && s.SuppressedByDecisionID == decResp.Decision.ID && s.Reason == "suppressed_by_accepted_decision" {
				foundD = true
				break
			}
		}
		if !foundD {
			t.Fatalf("%s expected discover to keep suppression, opps=%+v sup=%+v", label, dResp.Opportunities, dResp.SuppressedRecommendations)
		}
		iResp, ierr := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, nil)
		if ierr != nil {
			t.Fatalf("%s improve: %v", label, ierr)
		}
		foundI := false
		for _, s := range iResp.SuppressedRecommendations {
			if s.OpportunityID == targetOpp.ID && s.SuppressedByDecisionID == decResp.Decision.ID && s.Reason == "suppressed_by_accepted_decision" {
				foundI = true
				break
			}
		}
		if !foundI {
			t.Fatalf("%s expected improve to keep suppression, sup=%+v", label, iResp.SuppressedRecommendations)
		}
	}
	assertSuppressedBoth("after creating uncited docs/tutorial.md")
	mustWrite("docs/tutorial.md", "# Orders Tutorial\nUpdated onboarding tutorial notes.\n")
	assertSuppressedBoth("after updating uncited docs/tutorial.md")

	// 8. Subsequent live code edit AFTER recovery verification (without running Tasks(get) first) ->
	//    code inventory and workspace fingerprint diverge from recovery proof -> recommendation REOPENS immediately in discover and improve!
	mustWrite("orders/helper.go", "package orders\n\nfunc Helper() string {\n\treturn \"v2_post_recovery_edit\"\n}\n")

	discPostDrift, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after post-recovery live code edit: %v", err)
	}
	reopenedDisc := false
	for _, o := range discPostDrift.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified {
			reopenedDisc = true
			break
		}
	}
	if len(discPostDrift.SuppressedRecommendations) != 0 || !reopenedDisc {
		t.Fatalf("expected post-recovery live code edit to reopen recommendation in discover, opps=%+v sup=%+v", discPostDrift.Opportunities, discPostDrift.SuppressedRecommendations)
	}

	impPostDrift, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("improve after post-recovery live code edit: %v", err)
	}
	if len(impPostDrift.SuppressedRecommendations) != 0 {
		t.Fatalf("expected post-recovery live code edit to reopen recommendation in improve, sup=%+v", impPostDrift.SuppressedRecommendations)
	}

	// 9. Also verify requirement drift alone blocks restoration even if live proof matched:
	//    update proof snapshot to match current SPEC-edited workspace while SPEC.md drifts -> MUST stay reopened in discover and improve!
	mustWrite("SPEC.md", "# Orders Spec\nCreateOrder must return an error on empty ID and reject negative amountCents.\n")
	sbCheck, _, _, sbErr := buildWorkspaceSandbox(ws, "", cfg)
	if sbErr != nil {
		t.Fatalf("buildWorkspaceSandbox: %v", sbErr)
	}
	newFP, fpErr := sbCheck.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if fpErr != nil {
		t.Fatalf("ComputeWorkspaceFingerprint: %v", fpErr)
	}
	if _, err := svc.decide.collab.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tsk2.Task.ID)
		for pi := range st.Tasks[idx].VerificationProofs {
			if st.Tasks[idx].VerificationProofs[pi].Kind == "workspace_live_recheck" {
				st.Tasks[idx].VerificationProofs[pi].SnapshotSHA = newFP
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("update proof to post-SPEC fingerprint: %v", err)
	}
	discSpecDrift, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("discover after SPEC drift: %v", err)
	}
	reopenedSpec := false
	for _, o := range discSpecDrift.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified && strings.Contains(o.ReconsiderationReason, "requirements") {
			reopenedSpec = true
			break
		}
	}
	if len(discSpecDrift.SuppressedRecommendations) != 0 || !reopenedSpec {
		t.Fatalf("expected requirement drift to prevent suppression even with matching snapshot proof, opps=%+v sup=%+v", discSpecDrift.Opportunities, discSpecDrift.SuppressedRecommendations)
	}
	impSpecDrift, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("improve after SPEC drift: %v", err)
	}
	if len(impSpecDrift.SuppressedRecommendations) != 0 {
		t.Fatalf("expected requirement drift to keep recommendation reopened in improve, sup=%+v", impSpecDrift.SuppressedRecommendations)
	}
}

func TestPhase7RecoveryProofDocDriftCitedVsUncitedAndSpecReopenF006(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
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
	const origSpec = "# Orders Spec\nCreateOrder must return an error on empty ID.\n"
	mustWrite("go.mod", "module example.com/f006docdrift\n\ngo 1.24\n")
	mustWrite("SPEC.md", origSpec)
	mustWrite("docs/guide.md", "# Orders Guide\nCreateOrder validates IDs before persisting.\n")
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")
	mustWrite("scripts/deploy.sh", "#!/bin/sh\necho deploy\n")

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		out, gerr := cmd.CombinedOutput()
		if gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("add", "-A")
	runGit("commit", "-m", "initial")

	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := testConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{
				testFileEvidence(t, ws, "orders/handler.go", 1, 5),
				testFileEvidence(t, ws, "docs/guide.md", 1, 2),
			}
			raw, _ := os.ReadFile(filepath.Join(ws, filepath.FromSlash("orders/handler.go")))
			if strings.Contains(string(raw), "recovered_impl") {
				reqText := "F-001: Recovery remediation task error validation and CreateOrder coverage"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Recovery remediation task error validation and CreateOrder coverage", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent re-review verified recovery edit",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "orders/handler.go:1-10"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Order handler and cited guide need alignment",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "validate order id", Status: "MISSING", Evidence: "orders/handler.go:3"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "orders/handler.go:3",
						Summary:  "Missing error validation and test coverage in CreateOrder",
						Status:   types.StatusOpen,
					},
					{
						ID:       "F-002",
						Stage:    2,
						Severity: types.SeverityMedium,
						Location: "docs/guide.md:1",
						Summary:  "Cited operational guide documents CreateOrder contract",
						Status:   types.StatusOpen,
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	discInit, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	var targetOpp types.DiscoveryOpportunity
	for _, o := range discInit.Opportunities {
		for _, r := range o.EvidenceRefs {
			if strings.HasPrefix(intel.ParseCitationPath(r), "orders/") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID != "" {
			break
		}
	}
	if targetOpp.ID == "" {
		t.Fatalf("expected discovery opportunity referencing orders/, got %+v", discInit.Opportunities)
	}
	solKey := intel.RecommendationRejectionKey(targetOpp)

	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit orders handler and cited guide",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", origAudit, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 origAudit.AuditID,
		FindingIDs:              []string{"F-001", "F-002"},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Accept remediation referencing orders/handler.go and docs/guide.md.",
		AcceptedRecommendations: []string{solKey},
	})
	if err != nil {
		t.Fatalf("Decide accept: %v", err)
	}
	hasGuideBaseline := false
	for _, cb := range decResp.Decision.ContractBaseline {
		if cb.Path == "docs/guide.md" {
			hasGuideBaseline = true
		}
	}
	if !hasGuideBaseline {
		t.Fatalf("expected docs/guide.md in ContractBaseline, got %+v", decResp.Decision.ContractBaseline)
	}

	// Simulate rollback then source-changing verified recovery.
	tsk1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              origAudit.AuditID,
		DecisionID:           decResp.Decision.ID,
		FindingIDs:           []string{"F-001"},
		Title:                "Initial attempt",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create tsk1: %v", err)
	}
	tRB := time.Now().UTC().Add(-time.Minute)
	if _, err := svc.decide.collab.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tsk1.Task.ID)
		st.Tasks[idx].Status = types.TaskInProgress
		st.Tasks[idx].UpdatedAt = tRB
		st.Tasks[idx].ExecutionHistory = append(st.Tasks[idx].ExecutionHistory, types.TaskExecutionAttempt{
			AttemptID:    "exec_rb_f006_cited_1",
			TaskID:       tsk1.Task.ID,
			TaskRevision: int(st.Tasks[idx].Revision),
			AutonomyMode: "collaborative",
			Status:       types.TaskExecRolledBack,
			StartedAt:    tRB.Add(-30 * time.Second),
			UpdatedAt:    tRB,
		})
		return nil
	}); err != nil {
		t.Fatalf("seed rollback: %v", err)
	}

	tsk2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              origAudit.AuditID,
		DecisionID:           decResp.Decision.ID,
		FindingIDs:           []string{"F-001"},
		Title:                "Recovery task",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create tsk2: %v", err)
	}
	mustWrite("orders/handler.go", "package orders\n\nimport \"errors\"\n\nfunc CreateOrder(id string, amountCents int) error {\n\tif id == \"\" {\n\t\treturn errors.New(\"recovered_impl: empty id\")\n\t}\n\treturn nil\n}\n")
	impl2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: tsk2.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks update IMPLEMENTED tsk2: %v", err)
	}
	rrAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent cross-family re-review for " + tsk2.Task.ID,
		PlanText:      fmt.Sprintf("%s (F-001): %s", tsk2.Task.ID, tsk2.Task.Title),
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrAudit.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrAudit): resp=%+v err=%v", rrAudit, err)
	}
	ver2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rrAudit.AuditID,
	})
	if err != nil || ver2.Task == nil || ver2.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks verify tsk2: resp=%+v err=%v", ver2, err)
	}

	assertSuppressed := func(step string, want bool) {
		t.Helper()
		dResp, derr := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
		}, nil)
		if derr != nil {
			t.Fatalf("%s discover: %v", step, derr)
		}
		iResp, ierr := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, nil)
		if ierr != nil {
			t.Fatalf("%s improve: %v", step, ierr)
		}
		hasDisc := len(dResp.SuppressedRecommendations) > 0 && dResp.SuppressedRecommendations[0].OpportunityID == targetOpp.ID
		hasImp := len(iResp.SuppressedRecommendations) > 0 && iResp.SuppressedRecommendations[0].OpportunityID == targetOpp.ID
		if want && (!hasDisc || !hasImp) {
			t.Fatalf("%s expected suppression kept in discover and improve, disc=%+v imp=%+v", step, dResp.SuppressedRecommendations, iResp.SuppressedRecommendations)
		}
		if !want && (len(dResp.SuppressedRecommendations) != 0 || len(iResp.SuppressedRecommendations) != 0) {
			t.Fatalf("%s expected recommendation reopened in discover and improve, disc=%+v imp=%+v", step, dResp.SuppressedRecommendations, iResp.SuppressedRecommendations)
		}
	}

	// 1. Uncited tutorial edit keeps suppression.
	mustWrite("docs/tutorial.md", "# Tutorial\nUncited non-code onboarding tutorial.\n")
	assertSuppressed("uncited tutorial edit", true)

	// 2. Real SPEC.md edit (no manual proof manipulation) immediately reopens!
	mustWrite("SPEC.md", origSpec+"CreateOrder must reject zero amountCents.\n")
	assertSuppressed("SPEC.md requirement edit", false)

	// 3. Restoring SPEC.md keeps suppression again even while uncited docs/tutorial.md remains present.
	mustWrite("SPEC.md", origSpec)
	assertSuppressed("SPEC.md restored with uncited tutorial present", true)

	// 4. Editing the CITED non-code doc (docs/guide.md in ContractBaseline) reopens via cited_evidence_recheck mismatch!
	mustWrite("docs/guide.md", "# Orders Guide\nUpdated cited contract guide invalidating prior evidence.\n")
	assertSuppressed("cited docs/guide.md edit", false)

	// 5. Restore docs/guide.md (keeping uncited docs/tutorial.md present) -> suppression restored;
	//    then apply a MODE-ONLY executable-bit change on scripts/deploy.sh (identical bytes!) -> MUST reopen!
	mustWrite("docs/guide.md", "# Orders Guide\nCreateOrder validates IDs before persisting.\n")
	assertSuppressed("docs/guide.md restored before mode-only drift", true)
	runGit("update-index", "--chmod=+x", "scripts/deploy.sh")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(ws, "scripts", "deploy.sh"), 0o755); err != nil {
			t.Fatalf("chmod +x scripts/deploy.sh: %v", err)
		}
	}
	assertSuppressed("mode-only executable-bit change on scripts/deploy.sh", false)
}

func TestPhase7WorkspaceWideTaskReadPreservesDocTolerantRecoveryF003(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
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
	const origSpec = "# Orders Spec\nCreateOrder must return an error on empty ID.\n"
	const origGuide = "# Orders Guide\nCreateOrder validates IDs before persisting.\n"
	mustWrite("go.mod", "module example.com/f003wwdocdrift\n\ngo 1.24\n")
	mustWrite("SPEC.md", origSpec)
	mustWrite("docs/guide.md", origGuide)
	mustWrite("orders/handler.go", "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n")
	mustWrite("scripts/deploy.sh", "#!/bin/sh\necho deploy\n")

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = ws
		out, gerr := cmd.CombinedOutput()
		if gerr != nil {
			t.Fatalf("git %v failed: %v\n%s", args, gerr, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	runGit("add", "-A")
	runGit("commit", "-m", "initial")

	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := testConfig()
	var verifyTaskID string
	var verifyTaskTitle string
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{
				testFileEvidence(t, ws, "orders/handler.go", 1, 5),
				testFileEvidence(t, ws, "docs/guide.md", 1, 2),
			}
			raw, _ := os.ReadFile(filepath.Join(ws, filepath.FromSlash("orders/handler.go")))
			if strings.Contains(string(raw), "recovered_impl") {
				reqText := "F-001: Workspace-wide recovery task error validation and CreateOrder coverage"
				if verifyTaskID != "" {
					reqText = fmt.Sprintf("%s (F-001): %s error validation and CreateOrder coverage", verifyTaskID, verifyTaskTitle)
				} else if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): Workspace-wide recovery task error validation and CreateOrder coverage", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent re-review verified workspace-wide recovery edit",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "orders/handler.go:1-10"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Order handler and cited guide need alignment",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "validate order id", Status: "MISSING", Evidence: "orders/handler.go:3"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "orders/handler.go:3",
						Summary:  "Missing error validation and test coverage in CreateOrder",
						Status:   types.StatusOpen,
					},
					{
						ID:       "F-002",
						Stage:    2,
						Severity: types.SeverityMedium,
						Location: "docs/guide.md:1",
						Summary:  "Cited operational guide documents CreateOrder contract",
						Status:   types.StatusOpen,
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	discInit, err := svc.Project(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
	}, nil)
	if err != nil {
		t.Fatalf("initial discover: %v", err)
	}
	var targetOpp types.DiscoveryOpportunity
	for _, o := range discInit.Opportunities {
		for _, r := range o.EvidenceRefs {
			if strings.HasPrefix(intel.ParseCitationPath(r), "orders/") {
				targetOpp = o
				break
			}
		}
		if targetOpp.ID != "" {
			break
		}
	}
	if targetOpp.ID == "" {
		t.Fatalf("expected discovery opportunity referencing orders/, got %+v", discInit.Opportunities)
	}
	solKey := intel.RecommendationRejectionKey(targetOpp)

	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit orders handler and cited guide",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(orig): resp=%+v err=%v", origAudit, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:                  "record",
		AuditID:                 origAudit.AuditID,
		FindingIDs:              []string{"F-001", "F-002"},
		Outcome:                 types.DecisionAccept,
		Rationale:               "Accept remediation referencing orders/handler.go and docs/guide.md.",
		AcceptedRecommendations: []string{solKey},
	})
	if err != nil {
		t.Fatalf("Decide accept: %v", err)
	}
	hasGuideBaseline := false
	for _, cb := range decResp.Decision.ContractBaseline {
		if cb.Path == "docs/guide.md" {
			hasGuideBaseline = true
			break
		}
	}
	if !hasGuideBaseline {
		t.Fatalf("expected docs/guide.md in ContractBaseline, got %+v", decResp.Decision.ContractBaseline)
	}

	// Simulate prior task rollback.
	tsk1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              origAudit.AuditID,
		DecisionID:           decResp.Decision.ID,
		FindingIDs:           []string{"F-001"},
		Title:                "Initial attempt",
		AffectedFiles:        []string{"orders/handler.go"},
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create tsk1: %v", err)
	}
	tRB := time.Now().UTC().Add(-time.Minute)
	if _, err := svc.decide.collab.UpdateTx(origAudit.AuditID, func(st *persistence.CollabState) error {
		idx := findTaskIdxByID(st.Tasks, tsk1.Task.ID)
		st.Tasks[idx].Status = types.TaskInProgress
		st.Tasks[idx].UpdatedAt = tRB
		st.Tasks[idx].ExecutionHistory = append(st.Tasks[idx].ExecutionHistory, types.TaskExecutionAttempt{
			AttemptID:    "exec_rb_f003_ww_1",
			TaskID:       tsk1.Task.ID,
			TaskRevision: int(st.Tasks[idx].Revision),
			AutonomyMode: "collaborative",
			Status:       types.TaskExecRolledBack,
			StartedAt:    tRB.Add(-30 * time.Second),
			UpdatedAt:    tRB,
		})
		return nil
	}); err != nil {
		t.Fatalf("seed rollback: %v", err)
	}

	// Create a WORKSPACE-WIDE recovery task (AffectedFiles: nil!).
	tsk2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              origAudit.AuditID,
		DecisionID:           decResp.Decision.ID,
		FindingIDs:           []string{"F-001"},
		Title:                "Workspace-wide recovery task",
		AffectedFiles:        nil,
		AcceptedSolutionKeys: []string{solKey},
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks create tsk2: %v", err)
	}
	verifyTaskID = tsk2.Task.ID
	verifyTaskTitle = tsk2.Task.Title
	if len(tsk2.Task.AffectedFiles) != 0 {
		t.Fatalf("expected workspace-wide task with empty AffectedFiles, got %v", tsk2.Task.AffectedFiles)
	}
	mustWrite("orders/handler.go", "package orders\n\nimport \"errors\"\n\nfunc CreateOrder(id string, amountCents int) error {\n\tif id == \"\" {\n\t\treturn errors.New(\"recovered_impl: empty id\")\n\t}\n\treturn nil\n}\n")
	impl2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: tsk2.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("Tasks update IMPLEMENTED tsk2: %v", err)
	}
	rrAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent cross-family re-review for " + tsk2.Task.ID,
		PlanText:      fmt.Sprintf("%s (F-001): %s", tsk2.Task.ID, tsk2.Task.Title),
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0},
		},
		WaitSeconds: intPtr(10),
	}, "", nil)
	if err != nil || rrAudit.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit(rrAudit): resp=%+v err=%v", rrAudit, err)
	}
	ver2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: impl2.Task.Revision,
		ReReviewAuditID:  rrAudit.AuditID,
	})
	if err != nil || ver2.Task == nil || ver2.Task.Status != types.TaskVerified {
		t.Fatalf("Tasks verify tsk2: resp=%+v err=%v", ver2, err)
	}
	verifiedRev := ver2.Task.Revision

	// Edit uncited docs/tutorial.md, then read via BOTH Tasks(list) AND Tasks(get)!
	mustWrite("docs/tutorial.md", "# Tutorial\nUncited non-code onboarding tutorial.\n")
	listAfterDoc, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "list",
		AuditID: origAudit.AuditID,
	})
	if err != nil {
		t.Fatalf("Tasks list after tutorial edit: %v", err)
	}
	var listedTsk2 *types.ImprovementTask
	for i := range listAfterDoc.Tasks {
		if listAfterDoc.Tasks[i].ID == tsk2.Task.ID {
			listedTsk2 = &listAfterDoc.Tasks[i]
			break
		}
	}
	if listedTsk2 == nil || listedTsk2.Status != types.TaskReReviewPending || !listedTsk2.DriftDetected {
		t.Fatalf("expected verify_tasks(list) to keep strict full-snapshot verification scope and move workspace-wide task to RE_REVIEW_PENDING with DriftDetected=true, got %+v", listedTsk2)
	}
	getAfterDoc, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: origAudit.AuditID,
		TaskID:  tsk2.Task.ID,
	})
	if err != nil || getAfterDoc.Task == nil || getAfterDoc.Task.Status != types.TaskReReviewPending || !getAfterDoc.Task.DriftDetected {
		t.Fatalf("expected verify_tasks(get) to return RE_REVIEW_PENDING with DriftDetected=true, got resp=%+v err=%v", getAfterDoc, err)
	}
	if getAfterDoc.Task.Revision != verifiedRev+1 {
		t.Fatalf("expected single drift transition revision %d, got %d", verifiedRev+1, getAfterDoc.Task.Revision)
	}

	assertSuppressed := func(step string, want bool) (*transport.ProjectResponse, *transport.ProjectResponse) {
		t.Helper()
		dResp, derr := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
		}, nil)
		if derr != nil {
			t.Fatalf("%s discover: %v", step, derr)
		}
		iResp, ierr := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
		}, nil)
		if ierr != nil {
			t.Fatalf("%s improve: %v", step, ierr)
		}
		hasDisc := len(dResp.SuppressedRecommendations) > 0 && dResp.SuppressedRecommendations[0].OpportunityID == targetOpp.ID
		hasImp := len(iResp.SuppressedRecommendations) > 0 && iResp.SuppressedRecommendations[0].OpportunityID == targetOpp.ID
		if want && (!hasDisc || !hasImp) {
			t.Fatalf("%s expected suppression kept in discover and improve, disc=%+v imp=%+v", step, dResp.SuppressedRecommendations, iResp.SuppressedRecommendations)
		}
		if !want && (len(dResp.SuppressedRecommendations) != 0 || len(iResp.SuppressedRecommendations) != 0) {
			t.Fatalf("%s expected recommendation reopened in discover and improve, disc=%+v imp=%+v", step, dResp.SuppressedRecommendations, iResp.SuppressedRecommendations)
		}
		return dResp, iResp
	}

	// Suppression MUST remain intact in both discover and improve after Tasks(list) & Tasks(get)!
	assertSuppressed("after uncited docs/tutorial.md edit and Tasks(list)+Tasks(get)", true)
	mustWrite("docs/tutorial.md", "# Tutorial\nSecond uncited tutorial update.\n")
	assertSuppressed("after second uncited docs/tutorial.md update while RE_REVIEW_PENDING", true)

	// Reopen Trigger 1: Mode-only executable bit change on scripts/deploy.sh -> REOPENS; restore -> keeps suppression.
	runGit("update-index", "--chmod=+x", "scripts/deploy.sh")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(ws, "scripts", "deploy.sh"), 0o755); err != nil {
			t.Fatalf("chmod +x scripts/deploy.sh: %v", err)
		}
	}
	assertSuppressed("mode-only chmod +x scripts/deploy.sh", false)
	runGit("update-index", "--chmod=-x", "scripts/deploy.sh")
	if runtime.GOOS != "windows" {
		if err := os.Chmod(filepath.Join(ws, "scripts", "deploy.sh"), 0o644); err != nil {
			t.Fatalf("chmod -x scripts/deploy.sh: %v", err)
		}
	}
	assertSuppressed("restored scripts/deploy.sh mode", true)

	// Reopen Trigger 2: Real code edit (orders/helper.go) -> REOPENS; remove -> keeps suppression.
	mustWrite("orders/helper.go", "package orders\n\nfunc Helper() string {\n\treturn \"added\"\n}\n")
	assertSuppressed("real code edit orders/helper.go", false)
	if err := os.Remove(filepath.Join(ws, "orders", "helper.go")); err != nil {
		t.Fatalf("remove orders/helper.go: %v", err)
	}
	assertSuppressed("removed orders/helper.go", true)

	// Reopen Trigger 3: Cited doc edit (docs/guide.md) -> REOPENS; restore -> keeps suppression.
	mustWrite("docs/guide.md", "# Orders Guide\nModified cited contract guide.\n")
	assertSuppressed("cited docs/guide.md edit", false)
	mustWrite("docs/guide.md", origGuide)
	assertSuppressed("restored cited docs/guide.md", true)

	// Reopen Trigger 4: Requirement edit (SPEC.md) -> REOPENS (with requirements reason); restore -> keeps suppression.
	mustWrite("SPEC.md", origSpec+"CreateOrder must reject zero amountCents.\n")
	dSpec, _ := assertSuppressed("requirement SPEC.md edit", false)
	reopenedSpec := false
	for _, o := range dSpec.Opportunities {
		if o.ID == targetOpp.ID && o.ReconsiderationJustified && strings.Contains(o.ReconsiderationReason, "requirements") {
			reopenedSpec = true
			break
		}
	}
	if !reopenedSpec {
		t.Fatalf("expected SPEC.md edit to reopen targetOpp with requirements reason, opps=%+v", dSpec.Opportunities)
	}
	mustWrite("SPEC.md", origSpec)
	assertSuppressed("restored SPEC.md", true)

	// Policy tightening (F-002): adding deny_globs covering docs/guide.md MUST reopen and leak ZERO denied paths!
	if cfg.Projects == nil {
		cfg.Projects = map[string]config.ProjectConfig{}
	}
	cfg.Projects[ws] = config.ProjectConfig{DenyGlobs: []string{"docs/guide.md"}}
	dTight, iTight := assertSuppressed("policy-tightened deny_globs covering docs/guide.md", false)
	for label, payload := range map[string]any{"discover": dTight, "improve": iTight} {
		rawJSON, jerr := json.Marshal(payload)
		if jerr != nil {
			t.Fatalf("marshal %s response: %v", label, jerr)
		}
		if strings.Contains(string(rawJSON), "docs/guide.md") || strings.Contains(string(rawJSON), "guide.md") {
			t.Fatalf("F-002 violation: denied path leaked in %s response: %s", label, string(rawJSON))
		}
	}

	// Direct F-002 fast-path check: even if commit_live_recheck matches liveFPv2 verbatim on a non-drifted TaskVerified task,
	// if ANY path in dec.ContractBaseline is now denied by sb.IsSensitivePath, recovery proof MUST return false and never verify freshness!
	sbTight, _, _, sbErr := buildWorkspaceSandbox(ws, "", cfg)
	if sbErr != nil {
		t.Fatalf("buildWorkspaceSandbox(sbTight): %v", sbErr)
	}
	liveFPv2Tight, fpErr := sbTight.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if fpErr != nil {
		t.Fatalf("ComputeWorkspaceFingerprint(sbTight): %v", fpErr)
	}
	liveCodeInvTight, completeTight, ciErr := intel.ComputeCodeInventorySHA256(sbTight, transport.DefaultProjectMaxFiles)
	if ciErr != nil || !completeTight {
		t.Fatalf("ComputeCodeInventorySHA256(sbTight): complete=%v err=%v", completeTight, ciErr)
	}
	fastVerifiedTask := types.ImprovementTask{
		ID:                        "tsk_f002_fastpath",
		AuditID:                   origAudit.AuditID,
		Revision:                  3,
		DecisionID:                decResp.Decision.ID,
		AcceptedSolutionKeys:      []string{solKey},
		ImplementedSnapshotFormat: taskSnapshotFormatV2Native,
		ImplementedSnapshotSHA:    liveFPv2Tight,
		Status:                    types.TaskVerified,
		VerificationProofs: []types.TaskVerificationProof{
			{
				Kind:           "commit_live_recheck",
				SnapshotSHA:    liveFPv2Tight,
				TaskRevision:   3,
				ServerObserved: true,
			},
			{
				Kind:           "code_inventory_recheck",
				SnapshotSHA:    liveCodeInvTight,
				TaskRevision:   3,
				ServerObserved: true,
			},
		},
		History: []types.TaskTransition{
			{
				FromStatus:   types.TaskImplemented,
				ToStatus:     types.TaskVerified,
				TaskRevision: 3,
				Actor:        "server",
				RecordedAt:   time.Now().UTC(),
			},
		},
	}
	if hasMatchingVerifiedWorkspaceProof(sbTight, fastVerifiedTask, *decResp.Decision, liveFPv2Tight, liveCodeInvTight) {
		t.Fatalf("F-002 violation: fast-path proof MUST fail closed when dec.ContractBaseline path is denied by sb.IsSensitivePath")
	}
	memTight := buildAcceptedMemoryEntryForSolution(
		sbTight,
		types.CrossSessionRef{SourceAuditID: origAudit.AuditID, CanonicalID: decResp.Decision.ID, SafePaths: []string{"orders/handler.go"}},
		*decResp.Decision,
		types.DecisionFreshnessStatus{
			DecisionID:            decResp.Decision.ID,
			FreshnessVerified:     true,
			RequirementComparison: "unchanged",
		},
		solKey,
		1,
		[]taskWithAudit{{auditID: origAudit.AuditID, task: fastVerifiedTask}},
		nil,
		liveFPv2Tight,
		liveCodeInvTight,
	)
	if memTight.FreshnessVerified || !memTight.Stale {
		t.Fatalf("F-002 violation: expected FreshnessVerified=false and Stale=true on policy-tightened citation, got %+v", memTight)
	}

	// Restore policy and verify negative guard: once a subsequent attempt (e.g. planTask) touches tsk2 after RE_REVIEW_PENDING,
	// isWorkspaceWideDocDriftOnlyAfterVerified MUST return false and suppression MUST reopen!
	delete(cfg.Projects, ws)
	assertSuppressed("restored policy before subsequent plan attempt guard", true)
	if _, perr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          origAudit.AuditID,
		TaskID:           tsk2.Task.ID,
		ExpectedRevision: getAfterDoc.Task.Revision,
		Edits: []types.FileEditOp{{
			Action:  "modify",
			Path:    "orders/handler.go",
			Content: "package orders\n\nfunc CreateOrder(id string) error {\n\treturn nil\n}\n",
		}},
		Reason: "Subsequent execution plan invalidating prior verified doc-drift recovery",
	}); perr != nil {
		t.Fatalf("Tasks plan after RE_REVIEW_PENDING: %v", perr)
	}
	assertSuppressed("after subsequent plan attempt on RE_REVIEW_PENDING task", false)

	// Unit edge-case checks for isWorkspaceWideDocDriftOnlyAfterVerified & safeTaskDriftReasonForMemory.
	baseWWTask := types.CloneImprovementTask(*getAfterDoc.Task)
	if rev, _, ok := isWorkspaceWideDocDriftOnlyAfterVerified(baseWWTask); !ok || rev != verifiedRev {
		t.Fatalf("expected baseline RE_REVIEW_PENDING workspace-wide task to qualify at rev %d, got ok=%v rev=%d", verifiedRev, ok, rev)
	}
	// Staged-promoted attempt strictly before verifiedRev remains allowed.
	promotedPreVerify := types.CloneImprovementTask(baseWWTask)
	promotedPreVerify.ActiveExecution = &types.TaskExecutionAttempt{
		AttemptID:       "att_pre_verify_promoted",
		TaskID:          promotedPreVerify.ID,
		TaskRevision:    int(verifiedRev) - 1,
		Status:          types.TaskExecPromoted,
		PromotionIntent: &types.PromotionIntent{Status: types.PromotionIntentCommitted},
		UpdatedAt:       baseWWTask.History[len(baseWWTask.History)-2].RecordedAt.Add(-time.Second),
	}
	if rev, _, ok := isWorkspaceWideDocDriftOnlyAfterVerified(promotedPreVerify); !ok || rev != verifiedRev {
		t.Fatalf("expected pre-verification committed promotion to qualify at rev %d, got ok=%v rev=%d", verifiedRev, ok, rev)
	}
	// Rollback after verified transition, scoped task, and rollback transition must all be rejected.
	rbAfter := types.CloneImprovementTask(baseWWTask)
	rbAfter.ExecutionHistory = append(rbAfter.ExecutionHistory, types.TaskExecutionAttempt{
		AttemptID:    "att_rb_after",
		TaskID:       rbAfter.ID,
		TaskRevision: int(verifiedRev),
		Status:       types.TaskExecRolledBack,
		UpdatedAt:    baseWWTask.History[len(baseWWTask.History)-2].RecordedAt.Add(time.Second),
	})
	if _, _, ok := isWorkspaceWideDocDriftOnlyAfterVerified(rbAfter); ok {
		t.Fatalf("expected rollback attempt after verified transition to fail isWorkspaceWideDocDriftOnlyAfterVerified")
	}
	scopedTask := types.CloneImprovementTask(baseWWTask)
	scopedTask.AffectedFiles = []string{"orders/handler.go"}
	if _, _, ok := isWorkspaceWideDocDriftOnlyAfterVerified(scopedTask); ok {
		t.Fatalf("expected scoped task to fail isWorkspaceWideDocDriftOnlyAfterVerified")
	}
	rbTransition := types.CloneImprovementTask(baseWWTask)
	rbTransition.ImplementedSnapshotSHA = ""
	rbTransition.History[len(rbTransition.History)-1].SnapshotSHA = ""
	rbTransition.History[len(rbTransition.History)-1].Reason = "rolled back attempt att_1"
	if _, _, ok := isWorkspaceWideDocDriftOnlyAfterVerified(rbTransition); ok {
		t.Fatalf("expected rollback transition to fail isWorkspaceWideDocDriftOnlyAfterVerified")
	}
	// safeTaskDriftReasonForMemory must scrub denied paths from DriftReason.
	deniedReasonTask := types.CloneImprovementTask(baseWWTask)
	deniedReasonTask.DriftReason = "recorded workspace file docs/guide.md drifted since verified snapshot"
	if scrubbed := safeTaskDriftReasonForMemory(sbTight, deniedReasonTask); strings.Contains(scrubbed, "guide.md") {
		t.Fatalf("expected safeTaskDriftReasonForMemory to scrub denied path, got %q", scrubbed)
	}
}
