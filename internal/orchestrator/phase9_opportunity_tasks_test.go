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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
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

// TestPhase9HelperProbeCommandProcess acts as an isolated subprocess verify command that records
// a side-effect marker file ONLY if staged command execution is actually reached.
func TestPhase9HelperProbeCommandProcess(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE9_PROBE_HELPER") != "1" {
		return
	}
	if marker := strings.TrimSpace(os.Getenv("PHASE9_PROBE_MARKER_FILE")); marker != "" {
		_ = os.WriteFile(marker, []byte("executed"), 0o600)
	}
	os.Exit(0)
}

func setupPhase9TaskWorkspaceAndAudit(t *testing.T, cfg *config.Config, trustedCmds map[string]types.VerifyCommand) (
	*Service,
	*session.CollabStore,
	string,
	string,
	string,
	string,
	string,
) {
	t.Helper()
	ctx := context.Background()
	svc, _, sessionsDir, ws, auditID, baseTask, _ := setupPhase4AuditAndTask(
		t, cfg, []string{"app.go"}, trustedCmds, nil, types.TaskVerifyIndependentReviewOnly,
	)

	mustWrite := func(rel, body string) {
		p := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	mustWrite("go.mod", "module example.com/phase9tasks\n\ngo 1.24\n")
	mustWrite("obsolete.go", "package app\n\nfunc Old() string { return \"old\" }\n")
	// Rich internal domain module without HTTP/CLI entrypoint -> static discovery emits
	// disc:product_opportunities:surface:pkg/billing (BucketProductOpportunity).
	mustWrite("pkg/billing/invoice.go", strings.Join([]string{
		"package billing",
		"",
		"type Invoice struct {",
		"\tID     string",
		"\tAmount int",
		"}",
		"",
		"type Receipt struct {",
		"\tInvoiceID string",
		"\tPaid      bool",
		"}",
		"",
		"func CreateInvoice(id string, amount int) Invoice { return Invoice{ID: id, Amount: amount} }",
		"func SettleInvoice(inv Invoice) Receipt { return Receipt{InvoiceID: inv.ID, Paid: true} }",
		"func FormatInvoice(inv Invoice) string { return inv.ID }",
	}, "\n")+"\n")
	mustWrite("pkg/billing/extra.go", "package billing\n\nfunc Extra() string { return \"extra_v1\" }\n")

	decRejectResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionReject,
		Rationale:  "Rejected alternate direction",
	})
	if err != nil || decRejectResp.Decision == nil {
		t.Fatalf("Decide(REJECT): resp=%+v err=%v", decRejectResp, err)
	}

	return svc, session.NewCollabStore(sessionsDir), sessionsDir, ws, auditID, baseTask.DecisionID, decRejectResp.Decision.ID
}

func savePhase9TaskApproval(
	t *testing.T,
	svc *Service,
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
		ApprovedBy:          "phase9-operator",
		Reason:              "explicit operator tty approval",
		ApprovedAt:          time.Now().UTC(),
		ExpiresAt:           time.Now().UTC().Add(30 * time.Minute),
	})
	if err != nil {
		t.Fatalf("SaveTaskApproval: %v", err)
	}
	return rec
}

func TestPhase9AdjudicationFailClosedProposalAnchors(t *testing.T) {
	t.Parallel()
	ws := setupPhase8ImproveWorkspace(t)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	graph, err := intel.SyncGraph(context.Background(), sb, nil, intel.SyncOptions{
		WorkspaceHash: "phase9adjws",
		WorkspacePath: ws,
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	known := map[string]types.DiscoveryOpportunity{
		"prop_bad_anchor": {
			ID:           "prop_bad_anchor",
			Title:        "Proposal with nonexistent file anchor",
			EvidenceRefs: []string{"pkg/nonexistent/ghost.go:1"},
			ImpactScope:  "pkg/orders/cancel.go",
			Bucket:       types.BucketValuableImprovement,
		},
		"prop_oob_anchor": {
			ID:           "prop_oob_anchor",
			Title:        "Proposal with out-of-bounds line anchor",
			EvidenceRefs: []string{"pkg/orders/cancel.go:9999"},
			Bucket:       types.BucketValuableImprovement,
		},
		"prop_good": {
			ID:           "prop_good",
			Title:        "Release lease on cancellation",
			EvidenceRefs: []string{"pkg/orders/cancel.go:10-16"},
			Bucket:       types.BucketMandatoryCorrection,
		},
	}
	authors := map[string]string{
		"prop_bad_anchor": "peer",
		"prop_oob_anchor": "peer",
		"prop_good":       "primary",
	}
	importAdj := map[string]map[string]bool{
		"pkg/orders": {"pkg/leases": true},
	}

	raw := `{"adjudications":[
		{"proposal_id":"prop_bad_anchor","disposition":"accepted","rationale":"Should fail closed because proposal has no live anchor.","evidence_refs":["pkg/orders/cancel.go:10"]},
		{"proposal_id":"prop_oob_anchor","disposition":"accepted","rationale":"Should fail closed because proposal line anchor is out of bounds.","evidence_refs":["pkg/orders/cancel.go:10"]},
		{"proposal_id":"prop_good","disposition":"accepted","rationale":"Out-of-scope unrelated file citation must be dropped.","evidence_refs":["internal/cli/render.go:3"]},
		{"proposal_id":"prop_good","disposition":"accepted","rationale":"Valid claim-local evidence anchor on pkg/orders/cancel.go.","evidence_refs":["pkg/orders/cancel.go:10-16"]}
	]}`

	valid, dropped, err := parseAndValidateAdjudications(raw, sb, graph, map[string]int{}, importAdj, known, authors, nil)
	if err != nil {
		t.Fatalf("parseAndValidateAdjudications: %v", err)
	}
	if dropped != 3 {
		t.Fatalf("expected 3 dropped adjudications (bad anchor, oob anchor, unrelated scope), got dropped=%d valid=%+v", dropped, valid)
	}
	if len(valid) != 1 || valid[0].ProposalID != "prop_good" {
		t.Fatalf("expected only prop_good valid adjudication, got %+v", valid)
	}
}

func TestPhase9ImproveMergeTenDimensionsFilteredAndSuggestedTasks(t *testing.T) {
	t.Parallel()
	ws := setupPhase8ImproveWorkspace(t)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	baseRep := types.ImprovementReport{
		WorkspaceHash: "phase9mergews",
		ReadOnly:      true,
		AdvisoryOnly:  true,
		Items:         []types.ImprovementItem{},
		RankingSummary: &types.DiscoveryRankingSummary{
			FilteredOpportunities: []types.FilteredOpportunityDecision{
				{
					ID:          "static:deferred_1",
					Title:       "Deferred static risk",
					Bucket:      types.BucketSpeculativeIdea,
					Disposition: "deferred",
					ReasonCodes: []string{"should_defer"},
					Rationale:   "Wait until traffic warrants optimization.",
				},
			},
		},
	}

	extra := []types.ImprovementItem{
		{
			ID:                 "extra:mandatory_fix",
			Category:           "recent_change_gap",
			Title:              "Release lease in CancelOrder",
			Bucket:             types.BucketMandatoryCorrection,
			ActionTier:         types.ActionTierMandatoryCorrection,
			EpistemicTier:      types.EpistemicInferred,
			Summary:            "CancelOrder leaks active lease.",
			Problem:            "CancelOrder updates Status without releasing lease.",
			ImpactScope:        "pkg/orders/cancel.go",
			WhyWorthHandling:   "Prevents stuck execution leases across retries.",
			EvidenceRefs:       []string{"pkg/orders/cancel.go:10-16"},
			RecommendedAction:  "Call lm.Release(o.ID) inside CancelOrder.",
			VerificationMethod: "Run `go test -race ./pkg/orders`.",
			UserValue:          5,
			FunctionalImpact:   5,
			ImplementationCost: 1,
			TechnicalRisk:      1,
			Confidence:         0.90,
			PriorityScore:      92,
		},
		{
			ID:                 "extra:product_opp",
			Category:           "simplification",
			Title:              "Expose order analytics CLI subcommand",
			Bucket:             types.BucketProductOpportunity,
			ActionTier:         types.ActionTierOptionalImprovement,
			EpistemicTier:      types.EpistemicInferred,
			Summary:            "Surface internal order summary as a CLI command.",
			Problem:            "No CLI analytics command exists for orders.",
			ImpactScope:        "pkg/orders/cancel.go",
			WhyWorthHandling:   "Gives operators quick ad-hoc reporting.",
			EvidenceRefs:       []string{"pkg/orders/cancel.go:1"},
			RecommendedAction:  "Add a read-only CLI command for order stats.",
			VerificationMethod: "Add CLI command test verifying output.",
			UserValue:          4,
			FunctionalImpact:   3,
			ImplementationCost: 2,
			TechnicalRisk:      1,
			Confidence:         0.75,
			PriorityScore:      65,
		},
		{
			ID:                        "extra:dup_rejected",
			Category:                  "simplification",
			Title:                     "Duplicate RenderBanner command",
			Bucket:                    types.BucketProductOpportunity,
			ActionTier:                types.ActionTierOptionalImprovement,
			EpistemicTier:             types.EpistemicInferred,
			Summary:                   "Duplicate banner helper.",
			EvidenceRefs:              []string{"internal/cli/render.go:3"},
			RecommendedAction:         "Reimplement RenderBanner.",
			VerificationMethod:        "Run unit test.",
			ExistingCapabilityOverlap: "duplicate",
			OverlappingCapabilityRefs: []string{"internal/cli/render.go:3"},
			JudgmentFlags:             []string{"duplicate_capability", "simpler_alternative_preferred"},
			SimplerAlternative:        "Reuse existing capability at internal/cli/render.go:3.",
			Disposition:               "rejected",
			DispositionReason:         "Duplicate of existing RenderBanner capability.",
			UserValue:                 3,
			FunctionalImpact:          3,
			ImplementationCost:        2,
			TechnicalRisk:             1,
			Confidence:                0.70,
			PriorityScore:             40,
		},
	}

	merged := mergeAndFinalizeImprovementItems(sb, baseRep, extra, intel.ImproveOptions{MaxItems: 20})
	for _, it := range merged.Items {
		if it.ID == "extra:dup_rejected" {
			t.Fatalf("expected rejected duplicate item to be excluded from active merged items")
		}
		if it.UserValue < 1 || it.FunctionalImpact < 1 || it.MaintenanceCost < 1 || it.TimingUrgency == "" || it.Disposition == "" {
			t.Fatalf("expected 10 dimensions + judgment on merged item %s, got %+v", it.ID, it)
		}
	}
	for _, st := range merged.SuggestedTasks {
		if st.Bucket == types.BucketProductOpportunity || st.Bucket == types.BucketSpeculativeIdea {
			t.Fatalf("F-001 violation: SuggestedTasks must exclude %s, got %+v", st.Bucket, st)
		}
	}
	if len(merged.SuggestedTasks) != 1 || merged.SuggestedTasks[0].Bucket != types.BucketMandatoryCorrection {
		t.Fatalf("expected only mandatory_correction in SuggestedTasks, got %+v", merged.SuggestedTasks)
	}
	// FilteredOpportunities merged & deduplicated on both report and RankingSummary.
	if len(merged.FilteredOpportunities) < 2 || merged.RankingSummary == nil || len(merged.RankingSummary.FilteredOpportunities) != len(merged.FilteredOpportunities) {
		t.Fatalf("expected merged FilteredOpportunities on report & RankingSummary, got report=%+v sum=%+v", merged.FilteredOpportunities, merged.RankingSummary)
	}

	// Explicit empty FocusPaths ([]string{}) returns empty scoped items with explicit warning.
	emptyMerged := mergeAndFinalizeImprovementItems(sb, baseRep, extra, intel.ImproveOptions{
		MaxItems:   20,
		FocusPaths: []string{},
	})
	if len(emptyMerged.Items) != 0 || len(emptyMerged.SuggestedTasks) != 0 {
		t.Fatalf("expected empty items/tasks for explicit empty FocusPaths, got items=%d tasks=%d", len(emptyMerged.Items), len(emptyMerged.SuggestedTasks))
	}
	if !strings.Contains(strings.Join(emptyMerged.Warnings, " "), "empty focus_paths") {
		t.Fatalf("expected empty focus_paths warning, got %v", emptyMerged.Warnings)
	}
}

func TestPhase9TaskCreateFingerprintLegacyParityAndConflict(t *testing.T) {
	t.Parallel()
	baseReq := transport.TasksRequest{
		Action:           "create",
		AuditID:          "aud_fp_1",
		Title:            "Fix bug_v1",
		Description:      "Patch app.go",
		DecisionID:       "dec_123",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	}

	// Legacy struct without Phase 9 fields must serialize to BYTE-IDENTICAL hash when all 3 are empty/false.
	type legacyTasksReq struct {
		Action                 string                      `json:"action"`
		AuditID                string                      `json:"audit_id"`
		TaskID                 string                      `json:"task_id,omitempty"`
		ExpectedRevision       uint64                      `json:"expected_revision,omitempty"`
		Title                  string                      `json:"title,omitempty"`
		Description            string                      `json:"description,omitempty"`
		DecisionID             string                      `json:"decision_id,omitempty"`
		FindingIDs             []string                    `json:"finding_ids,omitempty"`
		DependsOnTaskIDs       []string                    `json:"depends_on_task_ids,omitempty"`
		AffectedFiles          []string                    `json:"affected_files,omitempty"`
		AcceptedSolutionKeys   []string                    `json:"accepted_solution_keys,omitempty"`
		VerificationMode       types.TaskVerificationMode  `json:"verification_mode,omitempty"`
		VerifyCommandIDs       []string                    `json:"verify_command_ids,omitempty"`
		Status                 types.ImprovementTaskStatus `json:"status,omitempty"`
		Reason                 string                      `json:"reason,omitempty"`
		ReReviewAuditID        string                      `json:"re_review_audit_id,omitempty"`
		ReReviewRound          int                         `json:"re_review_round,omitempty"`
		Edits                  []types.FileEditOp          `json:"edits,omitempty"`
		AttemptID              string                      `json:"attempt_id,omitempty"`
		Reconcile              bool                        `json:"reconcile,omitempty"`
		MaxDiagnosisIterations int                         `json:"max_diagnosis_iterations,omitempty"`
		AutonomyMode           string                      `json:"autonomy_mode,omitempty"`
	}
	legacyRaw, _ := json.Marshal(legacyTasksReq{
		Action:           "create",
		AuditID:          "aud_fp_1",
		Title:            "Fix bug_v1",
		Description:      "Patch app.go",
		DecisionID:       "dec_123",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	wantLegacyFP := types.SHA256Hex(legacyRaw)
	gotFP := computeTasksRequestFingerprint(baseReq)
	if gotFP != wantLegacyFP {
		t.Fatalf("legacy fingerprint parity broken: got %s, want %s", gotFP, wantLegacyFP)
	}

	// Changing any Phase 9 classification field MUST change the fingerprint.
	withOpp := baseReq
	withOpp.SourceOpportunityID = "disc:product_opportunities:surface:pkg/billing"
	if computeTasksRequestFingerprint(withOpp) == gotFP {
		t.Fatalf("expected SourceOpportunityID to alter fingerprint")
	}
	withBucket := baseReq
	withBucket.RecommendationBucket = types.BucketProductOpportunity
	if computeTasksRequestFingerprint(withBucket) == gotFP {
		t.Fatalf("expected RecommendationBucket to alter fingerprint")
	}
	withOpt := baseReq
	withOpt.OptionalProductOpportunity = true
	if computeTasksRequestFingerprint(withOpt) == gotFP {
		t.Fatalf("expected OptionalProductOpportunity=true to alter fingerprint")
	}

	// End-to-end idempotency conflict check on createTask.
	cfg := testConfig()
	svc, _, _, _, auditID, decAcceptID, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
	ctx := context.Background()

	first, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Idempotent task",
		DecisionID:       decAcceptID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
		IdempotencyKey:   "p9-idemp-create-1",
	})
	if err != nil || first.Task == nil {
		t.Fatalf("first create: resp=%+v err=%v", first, err)
	}
	// Exact replay succeeds.
	replay, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Idempotent task",
		DecisionID:       decAcceptID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
		IdempotencyKey:   "p9-idemp-create-1",
	})
	if err != nil || !replay.Replayed || replay.Task.ID != first.Task.ID {
		t.Fatalf("expected idempotent replay, got resp=%+v err=%v", replay, err)
	}
	// Replay with changed OptionalProductOpportunity MUST fail with IDEMPOTENCY_CONFLICT!
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditID,
		Title:                      "Idempotent task",
		DecisionID:                 decAcceptID,
		FindingIDs:                 []string{"F-001"},
		AffectedFiles:              []string{"app.go"},
		OptionalProductOpportunity: true,
		VerificationMode:           types.TaskVerifyIndependentReviewOnly,
		IdempotencyKey:             "p9-idemp-create-1",
	}); err == nil || !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on changed OptionalProductOpportunity, got %v", err)
	}
	// Unrecognized RecommendationBucket fails closed.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:               "create",
		AuditID:              auditID,
		Title:                "Bad bucket task",
		RecommendationBucket: types.RecommendationBucket("invalid_bucket"),
		VerificationMode:     types.TaskVerifyIndependentReviewOnly,
	}); err == nil || !strings.Contains(err.Error(), "invalid recommendation_bucket") {
		t.Fatalf("expected invalid recommendation_bucket error, got %v", err)
	}
}

func TestPhase9AuthoritativeTaskLineageAndStrictestRestrictionWins(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cfg := testConfig()
	svc, _, _, _, auditID, decAcceptID, decRejectID := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)

	// 1. Linked server-owned product opportunity (both raw ID and improve:-prefixed canonical ID)
	// MUST override caller OptionalProductOpportunity=false and caller RecommendationBucket=mandatory_correction!
	for _, oppID := range []string{
		"disc:product_opportunities:surface:pkg/billing",
		"improve:disc:product_opportunities:surface:pkg/billing",
	} {
		resp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:                     "create",
			AuditID:                    auditID,
			Title:                      "Expose billing API (" + oppID + ")",
			SourceOpportunityID:        oppID,
			RecommendationBucket:       types.BucketMandatoryCorrection, // caller attempt to downgrade!
			OptionalProductOpportunity: false,                           // caller attempt to bypass!
			AffectedFiles:              []string{"pkg/billing/invoice.go"},
			VerificationMode:           types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || resp.Task == nil {
			t.Fatalf("create %s: resp=%+v err=%v", oppID, resp, err)
		}
		if resp.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity ||
			!resp.Task.OptionalProductOpportunity ||
			resp.Task.RecommendationBucket != types.BucketProductOpportunity {
			t.Fatalf("expected server-resolved optional_product_opportunity for %s, got origin=%q opt=%t bucket=%q",
				oppID, resp.Task.TaskOriginClass, resp.Task.OptionalProductOpportunity, resp.Task.RecommendationBucket)
		}
		if !slices.Contains(resp.Task.OriginScopeFiles, "pkg/billing/invoice.go") {
			t.Fatalf("expected OriginScopeFiles to contain pkg/billing/invoice.go, got %v", resp.Task.OriginScopeFiles)
		}
	}

	// 2. Mixed links (valid verified FindingID + ACCEPTED DecisionID + optional product SourceOpportunityID):
	// Strictest-restriction-wins -> MUST still classify as optional_product_opportunity!
	mixedResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:                     "create",
		AuditID:                    auditID,
		Title:                      "Mixed lineage task",
		FindingIDs:                 []string{"F-001"},
		DecisionID:                 decAcceptID,
		SourceOpportunityID:        "disc:product_opportunities:surface:pkg/billing",
		OptionalProductOpportunity: false,
		AffectedFiles:              []string{"app.go"},
		VerificationMode:           types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || mixedResp.Task == nil {
		t.Fatalf("create mixed: resp=%+v err=%v", mixedResp, err)
	}
	if mixedResp.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity || !mixedResp.Task.OptionalProductOpportunity {
		t.Fatalf("F-001 strictest-restriction-wins failed on mixed links: got %+v", mixedResp.Task)
	}

	// 3. Unresolved / stale SourceOpportunityID fails safe to unclassified_agent (even with FindingIDs).
	staleResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:              "create",
		AuditID:             auditID,
		Title:               "Unresolved opportunity ID task",
		FindingIDs:          []string{"F-001"},
		SourceOpportunityID: "disc:product_opportunities:missing_module",
		AffectedFiles:       []string{"app.go"},
		VerificationMode:    types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || staleResp.Task == nil {
		t.Fatalf("create stale opp: resp=%+v err=%v", staleResp, err)
	}
	if staleResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected unresolved SourceOpportunityID -> unclassified_agent, got %q", staleResp.Task.TaskOriginClass)
	}

	// 4. Rejected DecisionID fails safe to unclassified_agent.
	rejDecResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Task linked to REJECT decision",
		DecisionID:       decRejectID,
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || rejDecResp.Task == nil {
		t.Fatalf("create rejected decision task: resp=%+v err=%v", rejDecResp, err)
	}
	if rejDecResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected REJECT decision -> unclassified_agent, got %q", rejDecResp.Task.TaskOriginClass)
	}

	// 5. Scope mismatch (finding anchored at app.go, task targets cross-module pkg/billing/invoice.go) -> unclassified_agent!
	scopeMismatchResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Scope expansion beyond finding package",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"pkg/billing/invoice.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || scopeMismatchResp.Task == nil {
		t.Fatalf("create scope mismatch task: resp=%+v err=%v", scopeMismatchResp, err)
	}
	if scopeMismatchResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected cross-module scope mismatch -> unclassified_agent, got %q", scopeMismatchResp.Task.TaskOriginClass)
	}

	// 6. Verified finding within scope -> verified_finding.
	findingResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Scoped finding fix",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || findingResp.Task == nil {
		t.Fatalf("create verified finding task: resp=%+v err=%v", findingResp, err)
	}
	if findingResp.Task.TaskOriginClass != types.TaskOriginVerifiedFinding || findingResp.Task.OptionalProductOpportunity {
		t.Fatalf("expected verified_finding, got %+v", findingResp.Task)
	}

	// 7. Verified ACCEPTED decision within scope -> accepted_decision.
	decOnlyResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Scoped accepted decision task",
		DecisionID:       decAcceptID,
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || decOnlyResp.Task == nil {
		t.Fatalf("create accepted decision task: resp=%+v err=%v", decOnlyResp, err)
	}
	if decOnlyResp.Task.TaskOriginClass != types.TaskOriginAcceptedDecision || decOnlyResp.Task.OptionalProductOpportunity {
		t.Fatalf("expected accepted_decision, got %+v", decOnlyResp.Task)
	}

	// 8. Omitted lineage -> unclassified_agent.
	unlinkedResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Unlinked agent task",
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || unlinkedResp.Task == nil {
		t.Fatalf("create unlinked task: resp=%+v err=%v", unlinkedResp, err)
	}
	if unlinkedResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("expected omitted lineage -> unclassified_agent, got %q", unlinkedResp.Task.TaskOriginClass)
	}
}

func TestPhase9PreExecutionGateBeforeStagedCommandsOnExecuteAndResume(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "probe_ran.txt")
	t.Setenv("GO_WANT_PHASE9_PROBE_HELPER", "1")
	t.Setenv("PHASE9_PROBE_MARKER_FILE", markerFile)

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous // Gate MUST hold even in autonomous mode!
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	trustedCmds := map[string]types.VerifyCommand{
		"probe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase9HelperProbeCommandProcess$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}
	svc, collabStore, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, trustedCmds)

	assertMarkerAbsent := func(label string) {
		t.Helper()
		if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s: staged command ran BEFORE pre-execution approval gate! markerFile exists (err=%v)", label, serr)
		}
	}
	clearMarker := func() {
		_ = os.Remove(markerFile)
	}

	// A. Optional product opportunity in autonomous mode: blocked BEFORE staged command until --opt-in-optional approval.
	t.Run("optional_product_opportunity_execute_and_scope_guard_in_autonomous_mode", func(t *testing.T) {
		clearMarker()
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:                     "create",
			AuditID:                    auditID,
			Title:                      "Expose billing surface",
			SourceOpportunityID:        "disc:product_opportunities:surface:pkg/billing",
			OptionalProductOpportunity: false, // server upgrades authoritatively
			AffectedFiles:              []string{"pkg/billing/invoice.go"},
			VerificationMode:           types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs:           []string{"probe_cmd"},
		})
		if err != nil || created.Task == nil {
			t.Fatalf("create optional task: resp=%+v err=%v", created, err)
		}
		optTask := created.Task

		// 1. No approval -> blocked BEFORE staged command.
		_, err = svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           optTask.ID,
			ExpectedRevision: optTask.Revision,
			Edits: []types.FileEditOp{{
				Path:    "pkg/billing/invoice.go",
				Action:  "modify",
				Content: "package billing\n\nfunc FormatInvoice() string { return \"opt_v2\" }\n",
			}},
		})
		if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--opt-in-optional") {
			t.Fatalf("expected AWAITING_APPROVAL requiring --opt-in-optional, got %v", err)
		}
		assertMarkerAbsent("optional_no_approval")

		// 2. Approval WITHOUT OptInOptional -> STILL blocked BEFORE staged command!
		savePhase9TaskApproval(t, svc, ws, auditID, optTask, types.TaskOriginOptionalProductOpportunity, false, []string{"pkg/billing/invoice.go"})
		_, err = svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           optTask.ID,
			ExpectedRevision: optTask.Revision,
			Edits: []types.FileEditOp{{
				Path:    "pkg/billing/invoice.go",
				Action:  "modify",
				Content: "package billing\n\nfunc FormatInvoice() string { return \"opt_v2\" }\n",
			}},
		})
		if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
			t.Fatalf("expected AWAITING_APPROVAL when OptInOptional=false, got %v", err)
		}
		assertMarkerAbsent("optional_without_opt_in_flag")

		// 3. Approval WITH OptInOptional=true, but staged edit exceeds approved scope -> blocked BEFORE staged command!
		time.Sleep(5 * time.Millisecond)
		optApproval := savePhase9TaskApproval(t, svc, ws, auditID, optTask, types.TaskOriginOptionalProductOpportunity, true, []string{"pkg/billing/invoice.go"})
		_, err = svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           optTask.ID,
			ExpectedRevision: optTask.Revision,
			Edits: []types.FileEditOp{{
				Path:    "pkg/billing/extra.go",
				Action:  "modify",
				Content: "package billing\n\nfunc Extra() string { return \"exceeded_scope\" }\n",
			}},
		})
		if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "exceeds operator-approved scope") {
			t.Fatalf("expected AWAITING_APPROVAL scope rejection before staging, got %v", err)
		}
		assertMarkerAbsent("optional_scope_exceeded")

		// 4. Valid OptInOptional=true approval + scoped edit -> runs staged command & promotes to IMPLEMENTED with opt-in proof!
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           optTask.ID,
			ExpectedRevision: optTask.Revision,
			Edits: []types.FileEditOp{{
				Path:    "pkg/billing/invoice.go",
				Action:  "modify",
				Content: "package billing\n\nfunc FormatInvoice() string { return \"opt_v2\" }\n",
			}},
		})
		if err != nil || execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
			t.Fatalf("expected opt-in approved task to promote to IMPLEMENTED, got resp=%+v err=%v", execResp, err)
		}
		if _, serr := os.Stat(markerFile); serr != nil {
			t.Fatalf("expected probe_cmd to run after opt-in approval, stat err=%v", serr)
		}
		if !execResp.Task.OptionalOpportunityOptInVerified ||
			execResp.Task.OptionalOpportunityOptInDigest != optApproval.RecordDigest ||
			strings.TrimSpace(execResp.Task.OptionalOpportunityOptInAt) == "" {
			t.Fatalf("expected persisted opt-in verification proof on task, got %+v", execResp.Task)
		}
	})

	// B. Optional product opportunity resume path in autonomous mode: blocked BEFORE staged command until --opt-in-optional.
	t.Run("optional_product_opportunity_resume_gate_in_autonomous_mode", func(t *testing.T) {
		clearMarker()
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:                     "create",
			AuditID:                    auditID,
			Title:                      "Resumable optional task",
			OptionalProductOpportunity: true,
			AffectedFiles:              []string{"pkg/billing/extra.go"},
			VerificationMode:           types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs:           []string{"probe_cmd"},
		})
		if err != nil || created.Task == nil {
			t.Fatalf("create resumable optional task: resp=%+v err=%v", created, err)
		}
		planned, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "plan",
			AuditID:          auditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "pkg/billing/extra.go",
				Action:  "modify",
				Content: "package billing\n\nfunc Extra() string { return \"extra_resumed\" }\n",
			}},
			Reason: "stage plan before pause",
		})
		if err != nil || planned.Task == nil || planned.ActiveExecution == nil {
			t.Fatalf("plan resumable optional task: resp=%+v err=%v", planned, err)
		}
		paused, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "pause",
			AuditID:          auditID,
			TaskID:           planned.Task.ID,
			ExpectedRevision: planned.Task.Revision,
			AttemptID:        planned.ActiveExecution.AttemptID,
			Reason:           "pause to test resume gate",
		})
		if err != nil || paused.Task == nil {
			t.Fatalf("pause resumable optional task: resp=%+v err=%v", paused, err)
		}

		// Resume WITHOUT opt-in approval -> MUST block BEFORE staged commands!
		_, err = svc.Tasks(ctx, transport.TasksRequest{
			Action:           "resume",
			AuditID:          auditID,
			TaskID:           paused.Task.ID,
			ExpectedRevision: paused.Task.Revision,
			AttemptID:        planned.ActiveExecution.AttemptID,
		})
		if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
			t.Fatalf("expected resume blocked with AWAITING_APPROVAL before staged command, got %v", err)
		}
		assertMarkerAbsent("optional_resume_no_approval")

		// Grant --opt-in-optional approval for paused revision -> resume succeeds!
		optApproval := savePhase9TaskApproval(t, svc, ws, auditID, paused.Task, types.TaskOriginOptionalProductOpportunity, true, []string{"pkg/billing/extra.go"})
		resumed, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "resume",
			AuditID:          auditID,
			TaskID:           paused.Task.ID,
			ExpectedRevision: paused.Task.Revision,
			AttemptID:        planned.ActiveExecution.AttemptID,
		})
		if err != nil || resumed.Task == nil || resumed.Task.Status != types.TaskImplemented {
			t.Fatalf("expected resume with opt-in approval to promote, got resp=%+v err=%v", resumed, err)
		}
		if _, serr := os.Stat(markerFile); serr != nil {
			t.Fatalf("expected probe_cmd to run after opt-in resume, stat err=%v", serr)
		}
		if !resumed.Task.OptionalOpportunityOptInVerified || resumed.Task.OptionalOpportunityOptInDigest != optApproval.RecordDigest {
			t.Fatalf("expected opt-in proof persisted on resumed task, got %+v", resumed.Task)
		}
	})

	// C. Unclassified omitted-source task in autonomous mode: blocked BEFORE staged command until tasks approve.
	t.Run("unclassified_omitted_source_task_blocked_until_approved", func(t *testing.T) {
		clearMarker()
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditID,
			Title:            "Unlinked refactor in app.go",
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"probe_cmd"},
		})
		if err != nil || created.Task == nil {
			t.Fatalf("create unclassified task: resp=%+v err=%v", created, err)
		}
		if created.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
			t.Fatalf("expected unclassified_agent origin, got %q", created.Task.TaskOriginClass)
		}

		// Execute WITHOUT approval -> MUST fail closed BEFORE staged command!
		_, err = svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Run() string { return \"unclassified_v2\" }\n",
			}},
		})
		if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
			t.Fatalf("expected AWAITING_APPROVAL for unclassified task in autonomous mode, got %v", err)
		}
		assertMarkerAbsent("unclassified_no_approval")

		// Approve -> execute succeeds!
		savePhase9TaskApproval(t, svc, ws, auditID, created.Task, types.TaskOriginUnclassifiedAgent, false, []string{"app.go"})
		execResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Run() string { return \"unclassified_v2\" }\n",
			}},
		})
		if err != nil || execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
			t.Fatalf("expected approved unclassified task to promote, got resp=%+v err=%v", execResp, err)
		}
		if _, serr := os.Stat(markerFile); serr != nil {
			t.Fatalf("expected probe_cmd to run after approval, stat err=%v", serr)
		}
	})

	// D. Legacy TaskOriginClass == "" resolution on execute (verified_finding proceeds; unlinked blocks).
	t.Run("legacy_empty_origin_class_resolution", func(t *testing.T) {
		clearMarker()
		verifiedResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditID,
			Title:            "Legacy verified finding task",
			FindingIDs:       []string{"F-001"},
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || verifiedResp.Task == nil {
			t.Fatalf("create legacy verified task: %v", err)
		}
		unlinkedResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "create",
			AuditID:          auditID,
			Title:            "Legacy unlinked task",
			AffectedFiles:    []string{"app.go"},
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs: []string{"probe_cmd"},
		})
		if err != nil || unlinkedResp.Task == nil {
			t.Fatalf("create legacy unlinked task: %v", err)
		}

		// Simulate pre-Phase-9 persisted tasks by clearing TaskOriginClass directly in CollabStore.
		if _, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			for i := range st.Tasks {
				if st.Tasks[i].ID == verifiedResp.Task.ID || st.Tasks[i].ID == unlinkedResp.Task.ID {
					st.Tasks[i].TaskOriginClass = ""
					st.Tasks[i].OriginScopeFiles = nil
				}
			}
			return nil
		}); err != nil {
			t.Fatalf("clear legacy TaskOriginClass: %v", err)
		}

		// 1. Legacy unlinked task -> resolves to unclassified_agent -> blocked BEFORE staged command!
		_, err = svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           unlinkedResp.Task.ID,
			ExpectedRevision: unlinkedResp.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Run() string { return \"legacy_blocked\" }\n",
			}},
		})
		if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
			t.Fatalf("expected legacy unlinked task blocked with AWAITING_APPROVAL, got %v", err)
		}
		assertMarkerAbsent("legacy_unlinked_blocked")

		// 2. Legacy verified_finding task -> resolves to verified_finding -> executes seamlessly in autonomous mode!
		execVerified, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           verifiedResp.Task.ID,
			ExpectedRevision: verifiedResp.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Run() string { return \"legacy_verified_ok\" }\n",
			}},
		})
		if err != nil || execVerified.Task == nil || execVerified.Task.Status != types.TaskImplemented {
			t.Fatalf("expected legacy verified finding task to execute seamlessly, got resp=%+v err=%v", execVerified, err)
		}
		if execVerified.Task.TaskOriginClass != types.TaskOriginVerifiedFinding {
			t.Fatalf("expected persisted resolved origin verified_finding, got %q", execVerified.Task.TaskOriginClass)
		}
	})

	// E. Independent consequential confirmation (Step 8) remains completely independent of opt-in approval (Step 4).
	t.Run("consequential_confirmation_independent_of_optional_opt_in", func(t *testing.T) {
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:                     "create",
			AuditID:                    auditID,
			Title:                      "Optional cleanup deleting obsolete file",
			OptionalProductOpportunity: true,
			AffectedFiles:              []string{"obsolete.go"},
			VerificationMode:           types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || created.Task == nil {
			t.Fatalf("create optional destructive task: %v", err)
		}
		savePhase9TaskApproval(t, svc, ws, auditID, created.Task, types.TaskOriginOptionalProductOpportunity, true, []string{"obsolete.go"})

		resp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:   "obsolete.go",
				Action: "delete",
			}},
		})
		if err != nil {
			t.Fatalf("expected AWAITING_CONFIRMATION (not error) when opt-in approved but destructive delete unconfirmed, got %v", err)
		}
		if !resp.ConfirmationRequired || resp.ActiveExecution == nil || resp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
			t.Fatalf("expected AWAITING_CONFIRMATION for destructive delete even after opt-in approval, got %+v", resp)
		}
		if _, serr := os.Stat(filepath.Join(ws, "obsolete.go")); serr != nil {
			t.Fatalf("obsolete.go was deleted before consequential confirmation!")
		}
	})
}

func TestPhase9F001FindingValidationLineageGate(t *testing.T) {
	// 1. Unit assertions on exported server-owned finding verification predicate.
	if IsFindingVerifiedForTaskLineage(nil) {
		t.Fatal("nil enrichment must not qualify as verified finding")
	}
	for _, tc := range []struct {
		name string
		enr  types.FindingEnrichment
		want bool
	}{
		{"pending", types.FindingEnrichment{ValidationState: types.ValidationPending, Status: types.StatusOpen}, false},
		{"rejected", types.FindingEnrichment{ValidationState: types.ValidationRejected, Status: types.StatusOpen}, false},
		{"unknown", types.FindingEnrichment{ValidationState: types.ValidationUnknown, Status: types.StatusOpen}, false},
		{"withdrawn_confirmed", types.FindingEnrichment{ValidationState: types.ValidationConfirmed, Status: types.StatusWithdrawn}, false},
		{"partially_confirmed", types.FindingEnrichment{ValidationState: types.ValidationPartiallyConfirmed, Status: types.StatusOpen}, true},
		{"confirmed", types.FindingEnrichment{ValidationState: types.ValidationConfirmed, Status: types.StatusOpen}, true},
	} {
		if got := IsFindingVerifiedForTaskLineage(&tc.enr); got != tc.want {
			t.Fatalf("IsFindingVerifiedForTaskLineage(%s) = %v, want %v", tc.name, got, tc.want)
		}
	}

	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "f001_probe.txt")
	t.Setenv("GO_WANT_PHASE9_PROBE_HELPER", "1")
	t.Setenv("PHASE9_PROBE_MARKER_FILE", markerFile)

	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"bug_v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"probe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase9HelperProbeCommandProcess$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Unvalidated findings test audit",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:       "F-PENDING",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Unvalidated pending bug finding",
						Evidence: "return \"bug_v1\"",
						Status:   types.StatusOpen,
					},
					{
						ID:       "F-REJECTED",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "nonexistent.go:99",
						Summary:  "Hallucinated file finding",
						Evidence: "missing",
						Status:   types.StatusOpen,
					},
					{
						ID:       "F-OPT-PENDING",
						Stage:    2,
						Severity: types.SeverityLow,
						Location: "app.go:1",
						Summary:  "Optional unvalidated product idea",
						Evidence: "package app",
						Status:   types.StatusOpen,
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	collabStore := session.NewCollabStore(sessionsDir)
	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit for F-001 finding validation lineage test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit: resp=%+v err=%v", origAudit, err)
	}
	auditID := origAudit.AuditID

	// Validate ONLY F-REJECTED (turns REJECTED because nonexistent.go does not exist),
	// leaving F-PENDING and F-OPT-PENDING in ValidationPending!
	valRej, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    auditID,
		FindingIDs: []string{"F-REJECTED"},
	})
	if err != nil || len(valRej.Findings) != 1 || valRej.Findings[0].ValidationState != types.ValidationRejected {
		t.Fatalf("expected F-REJECTED -> ValidationRejected, got resp=%+v err=%v", valRej, err)
	}

	// Mark F-OPT-PENDING as CategoryProductOpportunity while keeping ValidationPending.
	var pendingCID, rejectedCID, optPendingCID string
	if _, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		for cid, enr := range st.Enrichments {
			switch enr.Lineage.RawID {
			case "F-PENDING":
				pendingCID = cid
			case "F-REJECTED":
				rejectedCID = cid
			case "F-OPT-PENDING":
				optPendingCID = cid
				enr.Category = types.CategoryProductOpportunity
				enr.RequirementClass = types.ReqOptional
				st.Enrichments[cid] = enr
			}
		}
		return nil
	}); err != nil {
		t.Fatalf("mark F-OPT-PENDING category: %v", err)
	}
	if pendingCID == "" || rejectedCID == "" || optPendingCID == "" {
		t.Fatalf("expected all 3 canonical IDs resolved, got pending=%q rejected=%q opt=%q", pendingCID, rejectedCID, optPendingCID)
	}

	// 2. Task linking ONLY PENDING finding -> unclassified_agent + blocked BEFORE staged commands in autonomous mode!
	pendTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Task from unvalidated PENDING finding",
		FindingIDs:       []string{"F-PENDING"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"probe_cmd"},
	})
	if err != nil || pendTaskResp.Task == nil {
		t.Fatalf("create pending finding task: resp=%+v err=%v", pendTaskResp, err)
	}
	if pendTaskResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("F-001 violation: PENDING finding must yield unclassified_agent, got %q", pendTaskResp.Task.TaskOriginClass)
	}
	_, execErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           pendTaskResp.Task.ID,
		ExpectedRevision: pendTaskResp.Task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
		}},
	})
	if execErr == nil || !strings.Contains(execErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for PENDING finding task in autonomous mode, got %v", execErr)
	}
	if _, statErr := os.Stat(markerFile); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("staged probe_cmd ran for unvalidated PENDING finding task! statErr=%v", statErr)
	}

	// 3. Task linking ONLY REJECTED finding -> unclassified_agent!
	rejTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Task from REJECTED finding",
		FindingIDs:       []string{"F-REJECTED"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || rejTaskResp.Task == nil {
		t.Fatalf("create rejected finding task: resp=%+v err=%v", rejTaskResp, err)
	}
	if rejTaskResp.Task.TaskOriginClass != types.TaskOriginUnclassifiedAgent {
		t.Fatalf("F-001 violation: REJECTED finding must yield unclassified_agent, got %q", rejTaskResp.Task.TaskOriginClass)
	}

	// 4. Optional finding remains optional_product_opportunity even when ValidationPending!
	optTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Task from unvalidated optional product finding",
		FindingIDs:       []string{"F-OPT-PENDING"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || optTaskResp.Task == nil {
		t.Fatalf("create optional pending finding task: resp=%+v err=%v", optTaskResp, err)
	}
	if optTaskResp.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity || !optTaskResp.Task.OptionalProductOpportunity {
		t.Fatalf("optional finding must stay optional_product_opportunity regardless of ValidationPending, got %+v", optTaskResp.Task)
	}

	// 5. Shared ResolveEffectiveTaskOriginClass rejects legacy empty AND stale persisted verified_finding on PENDING/REJECTED findings!
	cs, err := collabStore.LoadArtifactFree(auditID)
	if err != nil {
		t.Fatalf("LoadArtifactFree: %v", err)
	}
	for _, persisted := range []string{"", types.TaskOriginVerifiedFinding} {
		for _, fid := range []string{pendingCID, rejectedCID} {
			got := ResolveEffectiveTaskOriginClass(types.ImprovementTask{
				FindingIDs:      []string{fid},
				AffectedFiles:   []string{"app.go"},
				TaskOriginClass: persisted,
			}, cs)
			if got != types.TaskOriginUnclassifiedAgent {
				t.Fatalf("ResolveEffectiveTaskOriginClass(persisted=%q, fid=%s) = %q, want unclassified_agent", persisted, fid, got)
			}
		}
		if gotOpt := ResolveEffectiveTaskOriginClass(types.ImprovementTask{
			FindingIDs:      []string{optPendingCID},
			AffectedFiles:   []string{"app.go"},
			TaskOriginClass: persisted,
		}, cs); gotOpt != types.TaskOriginOptionalProductOpportunity {
			t.Fatalf("ResolveEffectiveTaskOriginClass(persisted=%q, optPending) = %q, want optional_product_opportunity", persisted, gotOpt)
		}
	}

	// 6. Once F-PENDING is genuinely validated via server-observed verify_findings(validate), lineage resolves to verified_finding!
	valPend, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    auditID,
		FindingIDs: []string{"F-PENDING"},
	})
	if err != nil || len(valPend.Findings) != 1 || !IsFindingVerifiedForTaskLineage(&valPend.Findings[0]) {
		t.Fatalf("expected F-PENDING validated cleanly, got resp=%+v err=%v", valPend, err)
	}
	verifiedTaskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Task from server-validated finding",
		FindingIDs:       []string{"F-PENDING"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || verifiedTaskResp.Task == nil || verifiedTaskResp.Task.TaskOriginClass != types.TaskOriginVerifiedFinding {
		t.Fatalf("expected validated finding -> verified_finding, got resp=%+v err=%v", verifiedTaskResp, err)
	}
}

func TestPhase9F002StagedEditScopeGateExecuteAndResume(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "f002_probe.txt")
	t.Setenv("GO_WANT_PHASE9_PROBE_HELPER", "1")
	t.Setenv("PHASE9_PROBE_MARKER_FILE", markerFile)

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous // Gate MUST hold even in autonomous mode!
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	trustedCmds := map[string]types.VerifyCommand{
		"probe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase9HelperProbeCommandProcess$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}
	svc, _, _, ws, auditID, decAcceptID, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, trustedCmds)

	otherFile := filepath.Join(ws, "other", "x.go")
	if err := os.MkdirAll(filepath.Dir(otherFile), 0o755); err != nil {
		t.Fatalf("mkdir other/: %v", err)
	}
	const origOtherContent = "package other\n\nfunc X() string { return \"x_v1\" }\n"
	if err := os.WriteFile(otherFile, []byte(origOtherContent), 0o600); err != nil {
		t.Fatalf("write other/x.go: %v", err)
	}

	assertMarkerAbsent := func(label string) {
		t.Helper()
		if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s: staged probe_cmd ran BEFORE lineage scope gate! statErr=%v", label, serr)
		}
	}
	clearMarker := func() { _ = os.Remove(markerFile) }

	cases := []struct {
		name       string
		wantOrigin string
		findingIDs []string
		decisionID string
	}{
		{
			name:       "verified_finding_out_of_scope_module",
			wantOrigin: types.TaskOriginVerifiedFinding,
			findingIDs: []string{"F-001"},
		},
		{
			name:       "accepted_decision_out_of_scope_module",
			wantOrigin: types.TaskOriginAcceptedDecision,
			decisionID: decAcceptID,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearMarker()
			created, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "create",
				AuditID:          auditID,
				Title:            "Scoped app.go fix (" + tc.name + ")",
				FindingIDs:       tc.findingIDs,
				DecisionID:       tc.decisionID,
				AffectedFiles:    []string{"app.go"},
				VerificationMode: types.TaskVerifyServerCommandAndReview,
				VerifyCommandIDs: []string{"probe_cmd"},
			})
			if err != nil || created.Task == nil {
				t.Fatalf("create task: resp=%+v err=%v", created, err)
			}
			if created.Task.TaskOriginClass != tc.wantOrigin {
				t.Fatalf("expected origin=%q, got %q", tc.wantOrigin, created.Task.TaskOriginClass)
			}

			outOfScopeEdits := []types.FileEditOp{{
				Path:    "other/x.go",
				Action:  "modify",
				Content: "package other\n\nfunc X() string { return \"hijacked\" }\n",
			}}

			// 1. Direct execute targeting out-of-scope module other/x.go -> AWAITING_APPROVAL BEFORE staged commands!
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits:            outOfScopeEdits,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
				t.Fatalf("execute out-of-scope module expected AWAITING_APPROVAL, got %v", err)
			}
			assertMarkerAbsent(tc.name + "_execute_no_approval")

			// 2. Ordinary approval scoped only to ["app.go"] STILL blocks out-of-scope other/x.go!
			savePhase9TaskApproval(t, svc, ws, auditID, created.Task, tc.wantOrigin, false, []string{"app.go"})
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits:            outOfScopeEdits,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "exceeds operator-approved scope") {
				t.Fatalf("execute with narrow app.go approval expected AWAITING_APPROVAL, got %v", err)
			}
			assertMarkerAbsent(tc.name + "_execute_narrow_approval")

			// 3. Resume path (plan -> pause -> resume reusing persisted att.Edits targeting other/x.go) -> AWAITING_APPROVAL BEFORE staged commands!
			planned, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "plan",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits:            outOfScopeEdits,
				Reason:           "stage out-of-scope edit before pause",
			})
			if err != nil || planned.ActiveExecution == nil {
				t.Fatalf("plan out-of-scope edit: resp=%+v err=%v", planned, err)
			}
			paused, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "pause",
				AuditID:          auditID,
				TaskID:           planned.Task.ID,
				ExpectedRevision: planned.Task.Revision,
				AttemptID:        planned.ActiveExecution.AttemptID,
				Reason:           "pause to verify resume scope gate",
			})
			if err != nil || paused.Task == nil {
				t.Fatalf("pause out-of-scope task: resp=%+v err=%v", paused, err)
			}
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           paused.Task.ID,
				ExpectedRevision: paused.Task.Revision,
				AttemptID:        planned.ActiveExecution.AttemptID,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
				t.Fatalf("resume out-of-scope module expected AWAITING_APPROVAL before staged command, got %v", err)
			}
			assertMarkerAbsent(tc.name + "_resume_no_approval")

			// 4. Operator approval explicitly covering ["app.go", "other/x.go"] allows staging & tests,
			//    while Step 8 patch-bound consequential confirmation STILL pauses promotion independently!
			time.Sleep(5 * time.Millisecond)
			savePhase9TaskApproval(t, svc, ws, auditID, paused.Task, tc.wantOrigin, false, []string{"app.go", "other/x.go"})
			resumed, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           paused.Task.ID,
				ExpectedRevision: paused.Task.Revision,
				AttemptID:        planned.ActiveExecution.AttemptID,
			})
			if err != nil {
				t.Fatalf("resume with expanded-scope approval unexpected error: %v", err)
			}
			if _, serr := os.Stat(markerFile); serr != nil {
				t.Fatalf("expected probe_cmd to run after explicit expanded-scope approval, stat err=%v", serr)
			}
			if !resumed.ConfirmationRequired || resumed.ActiveExecution == nil ||
				resumed.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
				!slices.Contains(resumed.ActiveExecution.ConsequentialReasons, consequentialReasonScopeExpansion) {
				t.Fatalf("expected independent Step 8 AWAITING_CONFIRMATION (%s), got %+v", consequentialReasonScopeExpansion, resumed)
			}
			if liveBytes, _ := os.ReadFile(otherFile); string(liveBytes) != origOtherContent {
				t.Fatalf("live other/x.go mutated before Step 8 consequential confirmation: %q", string(liveBytes))
			}
		})
	}
}

func TestPhase9F003DeepAndModelDiscoveryOpportunityLineagePersistence(t *testing.T) {
	ctx := context.Background()
	ws := setupPhase8ImproveWorkspace(t)

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "f003_probe.txt")
	t.Setenv("GO_WANT_PHASE9_PROBE_HELPER", "1")
	t.Setenv("PHASE9_PROBE_MARKER_FILE", markerFile)

	const (
		deepProdID     = "p_deep_prod_opp_99"
		deepDeferredID = "p_deep_deferred_prod_88"
		discModelID    = "disc_model_prod_opp_77"
		secretProse    = "UNVERIFIED_PROSE_SHOULD_NOT_PERSIST_IN_OPP_INDEX_XYZ123"
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		joined := string(raw)

		switch {
		case strings.Contains(joined, "Primary Adjudication"):
			writeChatJSONResponse(w, map[string]any{
				"adjudications": []map[string]any{
					{
						"proposal_id":           deepProdID,
						"title":                 "Expose order history API " + secretProse,
						"disposition":           "accepted",
						"rationale":             "Grounded optional product opportunity at pkg/orders/cancel.go:10-16.",
						"evidence_refs":         []string{"pkg/orders/cancel.go:10-16"},
						"recommendation_bucket": "product_opportunity",
					},
					{
						"proposal_id":           deepDeferredID,
						"title":                 "Export order webhook stream " + secretProse,
						"disposition":           "deferred",
						"rationale":             "Deferred optional product opportunity at pkg/leases/lease.go:7-13.",
						"evidence_refs":         []string{"pkg/leases/lease.go:7-13"},
						"recommendation_bucket": "product_opportunity",
					},
				},
			})
		case strings.Contains(joined, "Cross-Model Discussion"):
			writeChatJSONResponse(w, map[string]any{"no_novelty": true, "disagreements": []any{}, "refined_proposals": []any{}})
		case strings.Contains(joined, "Bounded Evidence Rebuttal"):
			writeChatJSONResponse(w, map[string]any{"rebuttals": []any{}})
		case strings.Contains(joined, "Deep Improvement") || strings.Contains(joined, `"proposals"`):
			prop1 := validDeepProposalJSON(deepProdID, "Expose order history API "+secretProse, "pkg/orders/cancel.go:10-16", "product_opportunity")
			prop1["perspective"] = "product_opportunities"
			prop1["problem"] = secretProse
			prop2 := validDeepProposalJSON(deepDeferredID, "Export order webhook stream "+secretProse, "pkg/leases/lease.go:7-13", "product_opportunity")
			prop2["perspective"] = "product_opportunities"
			prop2["impact_scope"] = "pkg/leases/lease.go"
			prop2["problem"] = secretProse
			writeChatJSONResponse(w, map[string]any{"proposals": []any{prop1, prop2}})
		default:
			writeChatJSONResponse(w, map[string]any{
				"opportunities": []map[string]any{{
					"id":                        discModelID,
					"title":                     "Add interactive order analytics " + secretProse,
					"perspective":               "product_opportunities",
					"recommendation_bucket":     "product_opportunity",
					"problem":                   secretProse,
					"what_is_missing":           secretProse,
					"why_it_matters":            "Optional product UX expansion",
					"why_worth_handling":        "Gives operators visibility into cancelled orders",
					"affected_workflow":         "Order cancellation reporting",
					"consequence_if_unresolved": "Operators inspect raw cancellation logs manually",
					"impact_scope":              "pkg/orders/cancel.go",
					"recommended_solution":      "Expose read-only order metrics endpoint.",
					"alternatives":              []string{"Log-based ad-hoc reporting"},
					"estimated_cost":            "low",
					"expected_benefit":          "Self-service cancellation visibility",
					"potential_side_effects":    []string{"Additional read endpoint surface"},
					"verification_method":       "go test ./pkg/orders",
					"evidence_refs":             []string{"pkg/orders/cancel.go:10"},
					"epistemic_tier":            "INFERRED",
					"user_value":                4,
					"engineering_impact":        3,
					"functional_impact":         4,
					"implementation_cost":       2,
					"maintenance_cost":          1,
					"technical_risk":            1,
					"confidence":                0.80,
				}},
			})
		}
	}))
	defer srv.Close()

	svc, cfg, sessionsDir := buildPhase8MockDeepService(t, srv.URL, false, false)
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"probe_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase9HelperProbeCommandProcess$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	})

	// 1. Run Deep Improvement Mode returning model-generated BucketProductOpportunity IDs (accepted + deferred).
	deepResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionImprove,
		WorkspacePath: ws,
		DeepMode:      true,
	}, "anthropic-host", nil)
	if err != nil || deepResp.Improvement == nil || !deepResp.Improvement.DeepModeExecuted {
		t.Fatalf("deep improve failed: resp=%+v err=%v", deepResp, err)
	}
	foundDeepItem := false
	for _, it := range deepResp.Improvement.Items {
		if it.ID == deepProdID {
			foundDeepItem = true
		}
	}
	if !foundDeepItem {
		t.Fatalf("expected %s in deep improve items, got %+v", deepProdID, deepResp.Improvement.Items)
	}
	// Verify INV-10: persisted opportunity index stores ZERO unverified free-text prose!
	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	idxPath := filepath.Join(sessionsDir, opportunityIndexDirName, wsHash+".json")
	idxRaw, err := os.ReadFile(idxPath)
	if err != nil {
		t.Fatalf("expected persisted opportunity index at %s: %v", idxPath, err)
	}
	if bytes.Contains(idxRaw, []byte(secretProse)) {
		t.Fatalf("INV-10 violation: unverified free-text prose leaked into persisted opportunity index:\n%s", string(idxRaw))
	}

	// 2. Also run model-assisted discovery returning model-generated BucketProductOpportunity ID.
	discResp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
		Action:        transport.ProjectActionDiscover,
		WorkspacePath: ws,
		UseModel:      true,
	}, "anthropic-host", nil)
	if err != nil {
		t.Fatalf("model-assisted discover failed: %v", err)
	}
	foundDiscOpp := false
	for _, o := range discResp.Opportunities {
		if o.ID == discModelID {
			foundDiscOpp = true
		}
	}
	if !foundDiscOpp {
		t.Fatalf("expected %s in discover opportunities, got %+v", discModelID, discResp.Opportunities)
	}

	// 3. Seed an audit on the workspace so we can create & execute tasks referencing ONLY SourceOpportunityID.
	auditID := "aud_phase9_f003_opp"
	now := time.Now().UTC()
	if err := svc.store.Save(&persistence.Session{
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
					Findings: []types.Finding{{
						ID:       "F-1",
						Severity: types.SeverityHigh,
						Location: "pkg/orders/cancel.go:10",
						Summary:  "CancelOrder missing lease cleanup",
						Status:   types.StatusOpen,
					}},
				},
			},
		},
	}); err != nil {
		t.Fatalf("save audit session: %v", err)
	}

	// 4. Passing ONLY SourceOpportunityID (omitting RecommendationBucket and OptionalProductOpportunity: false)
	//    MUST authoritatively resolve to TaskOriginOptionalProductOpportunity + OptionalProductOpportunity=true
	//    across deep accepted, improve:-prefixed alias, deep filtered/deferred, and model-assisted discover IDs!
	var deepTask *types.ImprovementTask
	for _, tc := range []struct {
		oppID     string
		wantScope string
		affected  []string
	}{
		{deepProdID, "pkg/orders/cancel.go", []string{"pkg/orders/cancel.go"}},
		{"improve:" + deepProdID, "pkg/orders/cancel.go", []string{"pkg/orders/cancel.go"}},
		{deepDeferredID, "pkg/leases/lease.go", []string{"pkg/leases/lease.go"}},
		{discModelID, "pkg/orders/cancel.go", []string{"pkg/orders/cancel.go"}},
	} {
		created, cerr := svc.Tasks(ctx, transport.TasksRequest{
			Action:                     "create",
			AuditID:                    auditID,
			Title:                      "Task for " + tc.oppID,
			SourceOpportunityID:        tc.oppID,
			OptionalProductOpportunity: false, // intentionally false; server MUST override
			AffectedFiles:              tc.affected,
			VerificationMode:           types.TaskVerifyServerCommandAndReview,
			VerifyCommandIDs:           []string{"probe_cmd"},
		})
		if cerr != nil || created.Task == nil {
			t.Fatalf("Tasks(create %s): resp=%+v err=%v", tc.oppID, created, cerr)
		}
		if created.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity ||
			!created.Task.OptionalProductOpportunity ||
			created.Task.RecommendationBucket != types.BucketProductOpportunity {
			t.Fatalf("F-003 violation for %s: expected optional_product_opportunity/true/product_opportunity, got origin=%q opt=%t bucket=%q",
				tc.oppID, created.Task.TaskOriginClass, created.Task.OptionalProductOpportunity, created.Task.RecommendationBucket)
		}
		if !slices.Contains(created.Task.OriginScopeFiles, tc.wantScope) {
			t.Fatalf("expected OriginScopeFiles for %s to include %q, got %v", tc.oppID, tc.wantScope, created.Task.OriginScopeFiles)
		}
		if tc.oppID == deepProdID {
			deepTask = created.Task
		}
	}

	// 5. Ordinary TaskApprovalRecord{OptInOptional: false} MUST be rejected BEFORE staged commands,
	//    while TaskApprovalRecord{OptInOptional: true} succeeds and persists opt-in proof!
	_ = os.Remove(markerFile)
	editOp := []types.FileEditOp{{
		Path:    "pkg/orders/cancel.go",
		Action:  "modify",
		Content: "package orders\n\n// updated via opt-in approved deep product opportunity\n",
	}}
	savePhase9TaskApproval(t, svc, ws, auditID, deepTask, types.TaskOriginOptionalProductOpportunity, false, []string{"pkg/orders/cancel.go"})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           deepTask.ID,
		ExpectedRevision: deepTask.Revision,
		Edits:            editOp,
	}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--opt-in-optional") {
		t.Fatalf("expected ordinary OptInOptional=false approval rejected with AWAITING_APPROVAL (--opt-in-optional), got %v", err)
	}
	if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
		t.Fatalf("probe_cmd ran despite OptInOptional=false rejection! statErr=%v", serr)
	}

	time.Sleep(5 * time.Millisecond)
	optApproval := savePhase9TaskApproval(t, svc, ws, auditID, deepTask, types.TaskOriginOptionalProductOpportunity, true, []string{"pkg/orders/cancel.go"})
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           deepTask.ID,
		ExpectedRevision: deepTask.Revision,
		Edits:            editOp,
	})
	if err != nil || execResp.Task == nil || execResp.Task.Status != types.TaskImplemented {
		t.Fatalf("expected OptInOptional=true approval to execute and promote to IMPLEMENTED, got resp=%+v err=%v", execResp, err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected probe_cmd marker after OptInOptional=true approval, stat err=%v", serr)
	}
	if !execResp.Task.OptionalOpportunityOptInVerified || execResp.Task.OptionalOpportunityOptInDigest != optApproval.RecordDigest {
		t.Fatalf("expected persisted opt-in proof on deep product opportunity task, got %+v", execResp.Task)
	}
}

func TestPhase9F002UndeclaredSiblingFileWithStagedCommandExecuteAndResume(t *testing.T) {
	// 1. Unit tests for targetPathsWithinDeclaredAffectedFiles individual-path semantics.
	for _, tc := range []struct {
		name     string
		targets  []string
		declared []string
		want     bool
	}{
		{"exact_file_match", []string{"app.go"}, []string{"app.go"}, true},
		{"rejects_undeclared_sibling_same_dir", []string{"sibling.go"}, []string{"app.go"}, false},
		{"rejects_undeclared_sibling_nested_dir", []string{"pkg/billing/extra.go"}, []string{"pkg/billing/invoice.go"}, false},
		{"rejects_fake_subpath_under_file", []string{"app.go/sub.go"}, []string{"app.go"}, false},
		{"allows_explicit_trailing_slash_dir", []string{"pkg/billing/extra.go"}, []string{"pkg/billing/"}, true},
		{"allows_extensionless_dir_prefix", []string{"pkg/billing/extra.go"}, []string{"pkg/billing"}, true},
		{"rejects_sibling_prefix_collision", []string{"pkg/billing2/extra.go"}, []string{"pkg/billing"}, false},
		{"extensionless_file_exact_only", []string{"Makefile"}, []string{"Makefile"}, true},
		{"extensionless_file_rejects_sibling", []string{"sibling.go"}, []string{"Makefile"}, false},
		{"rejects_dot_wildcard_declared", []string{"app.go"}, []string{"."}, false},
		{"rejects_outside_workspace_target", []string{"../app.go"}, []string{"app.go"}, false},
	} {
		if got := targetPathsWithinDeclaredAffectedFiles(tc.targets, tc.declared); got != tc.want {
			t.Fatalf("targetPathsWithinDeclaredAffectedFiles(%s: targets=%v declared=%v) = %v, want %v",
				tc.name, tc.targets, tc.declared, got, tc.want)
		}
	}

	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "f002_sibling_probe.txt")
	t.Setenv("GO_WANT_PHASE9_PROBE_HELPER", "1")
	t.Setenv("PHASE9_PROBE_MARKER_FILE", markerFile)

	cfg := testConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous // Gate MUST hold even in autonomous mode!
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	trustedCmds := map[string]types.VerifyCommand{
		"safe_pass": {
			Cmd:            []string{exePath, "-test.run=^TestPhase9HelperProbeCommandProcess$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}
	svc, _, _, ws, auditID, _, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, trustedCmds)

	siblingPath := filepath.Join(ws, "sibling.go")
	const origSibling = "package app\n\nfunc Sibling() string { return \"sib_v1\" }\n"
	if err := os.WriteFile(siblingPath, []byte(origSibling), 0o600); err != nil {
		t.Fatalf("write sibling.go: %v", err)
	}

	assertMarkerAbsent := func(label string) {
		t.Helper()
		if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s: staged safe_pass ran BEFORE declared-scope gate! statErr=%v", label, serr)
		}
	}

	created, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Fix F-001 in app.go only",
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"safe_pass"},
	})
	if err != nil || created.Task == nil {
		t.Fatalf("create verified_finding task: resp=%+v err=%v", created, err)
	}
	if created.Task.TaskOriginClass != types.TaskOriginVerifiedFinding {
		t.Fatalf("expected verified_finding origin, got %q", created.Task.TaskOriginClass)
	}

	siblingEdits := []types.FileEditOp{{
		Path:    "sibling.go",
		Action:  "modify",
		Content: "package app\n\nfunc Sibling() string { return \"sib_hijacked\" }\n",
	}}

	// 2. Direct execute editing undeclared sibling.go in the SAME directory as app.go -> AWAITING_APPROVAL BEFORE staged commands!
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: created.Task.Revision,
		Edits:            siblingEdits,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--scope-files") {
		t.Fatalf("execute undeclared sibling.go expected AWAITING_APPROVAL with --scope-files hint, got %v", err)
	}
	assertMarkerAbsent("sibling_execute_no_approval")

	// 3. Narrow approval covering ONLY ["app.go"] MUST NOT approve undeclared sibling.go!
	savePhase9TaskApproval(t, svc, ws, auditID, created.Task, types.TaskOriginVerifiedFinding, false, []string{"app.go"})
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: created.Task.Revision,
		Edits:            siblingEdits,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "exceeds operator-approved scope") {
		t.Fatalf("execute undeclared sibling.go with narrow [app.go] approval expected AWAITING_APPROVAL, got %v", err)
	}
	assertMarkerAbsent("sibling_execute_narrow_approval")

	// 4. Plan -> pause -> resume reusing persisted edits targeting sibling.go -> AWAITING_APPROVAL BEFORE staged commands!
	planned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           created.Task.ID,
		ExpectedRevision: created.Task.Revision,
		Edits:            siblingEdits,
		Reason:           "stage sibling edit before pause",
	})
	if err != nil || planned.ActiveExecution == nil {
		t.Fatalf("plan sibling edit: resp=%+v err=%v", planned, err)
	}
	paused, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           planned.Task.ID,
		ExpectedRevision: planned.Task.Revision,
		AttemptID:        planned.ActiveExecution.AttemptID,
		Reason:           "pause to verify resume sibling scope gate",
	})
	if err != nil || paused.Task == nil {
		t.Fatalf("pause sibling task: resp=%+v err=%v", paused, err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           paused.Task.ID,
		ExpectedRevision: paused.Task.Revision,
		AttemptID:        planned.ActiveExecution.AttemptID,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--scope-files") {
		t.Fatalf("resume undeclared sibling.go expected AWAITING_APPROVAL before staged command, got %v", err)
	}
	assertMarkerAbsent("sibling_resume_no_expanded_approval")

	// 5. Explicit expanded-scope approval covering ["app.go", "sibling.go"] allows staged safe_pass,
	//    while Step 8 patch-bound AWAITING_CONFIRMATION (scope_expansion_beyond_affected_files) STILL pauses promotion!
	time.Sleep(5 * time.Millisecond)
	savePhase9TaskApproval(t, svc, ws, auditID, paused.Task, types.TaskOriginVerifiedFinding, false, []string{"app.go", "sibling.go"})
	resumed, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           paused.Task.ID,
		ExpectedRevision: paused.Task.Revision,
		AttemptID:        planned.ActiveExecution.AttemptID,
	})
	if err != nil {
		t.Fatalf("resume with expanded sibling approval unexpected error: %v", err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected safe_pass probe marker after explicit expanded approval, stat err=%v", serr)
	}
	if !resumed.ConfirmationRequired || resumed.ActiveExecution == nil ||
		resumed.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(resumed.ActiveExecution.ConsequentialReasons, consequentialReasonScopeExpansion) {
		t.Fatalf("expected independent Step 8 AWAITING_CONFIRMATION (%s), got %+v", consequentialReasonScopeExpansion, resumed)
	}
	if liveBytes, _ := os.ReadFile(siblingPath); string(liveBytes) != origSibling {
		t.Fatalf("live sibling.go mutated before Step 8 confirmation: %q", string(liveBytes))
	}
}

func TestPhase9F003CrossProcessLockSerializationAndErrorSurfacing(t *testing.T) {
	ctx := context.Background()

	buildIndependentService := func(t *testing.T, sessionsDir, baseURL string) *Service {
		t.Helper()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore(%s): %v", sessionsDir, err)
		}
		cfg := config.DefaultConfig()
		cfg.Defaults.AdaptiveProjectReasoning = boolPtr(false)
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
				Family:    "openai",
				Provider:  "mock_peer",
				Engine:    "multi-provider",
				Model:     "gpt-5.4",
				APIFormat: config.APIFormatOpenAIChat,
			},
		}
		cfg.Providers = map[string]config.ProviderConfig{
			"mock_primary": {Type: config.ProviderTypeOpenAICompat, BaseURL: baseURL, APIKey: "test-mock-key-f003", APIFormat: config.APIFormatOpenAIChat, RequestTimeoutSeconds: 5},
			"mock_peer":    {Type: config.ProviderTypeOpenAICompat, BaseURL: baseURL, APIKey: "test-mock-key-f003", APIFormat: config.APIFormatOpenAIChat, RequestTimeoutSeconds: 5},
		}
		pb := prompts.NewBuilder("")
		eng := engine.NewMultiProviderEngine(cfg, pb)
		reg := engine.NewRegistry()
		eng.RegisterAliases(reg)
		return New(cfg, store, reg, pb)
	}

	makeDiscoverOppServer := func(t *testing.T, oppID, title, evidenceRef string) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			writeChatJSONResponse(w, map[string]any{
				"opportunities": []map[string]any{{
					"id":                        oppID,
					"title":                     title,
					"perspective":               "product_opportunities",
					"recommendation_bucket":     "product_opportunity",
					"problem":                   "Optional product feature gap",
					"what_is_missing":           "Optional user-facing workflow",
					"why_it_matters":            "Optional UX expansion",
					"why_worth_handling":        "Gives operators self-service reporting",
					"affected_workflow":         "Order cancellation reporting",
					"consequence_if_unresolved": "Manual log inspection",
					"impact_scope":              strings.Split(evidenceRef, ":")[0],
					"recommended_solution":      "Expose read-only order analytics endpoint.",
					"alternatives":              []string{"Ad-hoc log scraping"},
					"estimated_cost":            "low",
					"expected_benefit":          "Self-service reporting",
					"potential_side_effects":    []string{"Additional API surface"},
					"verification_method":       "go test ./pkg/orders",
					"evidence_refs":             []string{evidenceRef},
					"epistemic_tier":            "INFERRED",
					"user_value":                4,
					"engineering_impact":        3,
					"functional_impact":         4,
					"implementation_cost":       2,
					"maintenance_cost":          1,
					"technical_risk":            1,
					"confidence":                0.80,
				}},
			})
		}))
	}

	t.Run("concurrent_independent_services_preserve_both_optional_opportunities", func(t *testing.T) {
		ws := setupPhase8ImproveWorkspace(t)
		sessionsDir := t.TempDir()
		_, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		const (
			oppID1 = "disc_concurrent_proc1_prod_opp"
			oppID2 = "disc_concurrent_proc2_prod_opp"
		)
		srv1 := makeDiscoverOppServer(t, oppID1, "Proc 1 optional analytics", "pkg/orders/cancel.go:10")
		defer srv1.Close()
		srv2 := makeDiscoverOppServer(t, oppID2, "Proc 2 optional webhook export", "pkg/leases/lease.go:7")
		defer srv2.Close()

		// Two completely independent Service instances (distinct in-process mutexes & stores)
		// sharing ONLY sessionsDir on disk — simulating two concurrent OS processes!
		svc1 := buildIndependentService(t, sessionsDir, srv1.URL)
		svc2 := buildIndependentService(t, sessionsDir, srv2.URL)

		// Force deterministic overlap: hold svc1 inside the critical section after reading
		// opportunity_index/<wsHash>.json while svc2 starts its concurrent read-merge-write!
		// Without OS cross-process file locking on <wsHash>.lock, svc1's write clobbers svc2's entry.
		enteredCh := make(chan struct{}, 1)
		svc1.intel.setOnAfterOpportunityIndexRead(func() {
			select {
			case enteredCh <- struct{}{}:
			default:
			}
			time.Sleep(80 * time.Millisecond)
		})
		defer svc1.intel.setOnAfterOpportunityIndexRead(nil)

		var wg sync.WaitGroup
		errCh := make(chan error, 2)

		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, derr := svc1.ProjectWithHost(ctx, transport.ProjectRequest{
				Action:        transport.ProjectActionDiscover,
				WorkspacePath: ws,
				UseModel:      true,
			}, "anthropic-host", nil)
			if derr != nil {
				errCh <- fmt.Errorf("svc1 discover: %w", derr)
				return
			}
			found := false
			for _, o := range resp.Opportunities {
				if o.ID == oppID1 {
					found = true
					break
				}
			}
			if !found {
				errCh <- fmt.Errorf("svc1 discover missing %s", oppID1)
			}
		}()

		select {
		case <-enteredCh:
		case <-time.After(10 * time.Second):
			t.Fatal("timed out waiting for svc1 to enter opportunity index critical section")
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			resp, derr := svc2.ProjectWithHost(ctx, transport.ProjectRequest{
				Action:        transport.ProjectActionDiscover,
				WorkspacePath: ws,
				UseModel:      true,
			}, "anthropic-host", nil)
			if derr != nil {
				errCh <- fmt.Errorf("svc2 discover: %w", derr)
				return
			}
			found := false
			for _, o := range resp.Opportunities {
				if o.ID == oppID2 {
					found = true
					break
				}
			}
			if !found {
				errCh <- fmt.Errorf("svc2 discover missing %s", oppID2)
			}
		}()

		wg.Wait()
		close(errCh)
		for e := range errCh {
			t.Fatalf("concurrent discover error: %v", e)
		}

		// Also stress 4 independent Service instances concurrently writing distinct entries via persistWorkspaceOpportunityIndex.
		const burstN = 4
		burstIDs := make([]string, burstN)
		var burstWG sync.WaitGroup
		burstErrs := make(chan error, burstN)
		startBurst := make(chan struct{})
		for i := 0; i < burstN; i++ {
			id := fmt.Sprintf("disc_burst_proc_%d_prod_opp", i)
			burstIDs[i] = id
			burstSvc := buildIndependentService(t, sessionsDir, srv1.URL)
			burstWG.Add(1)
			go func(s *Service, oppID string) {
				defer burstWG.Done()
				<-startBurst
				if perr := s.intel.persistWorkspaceOpportunityIndex(wsHash, []opportunityClassificationEntry{{
					ID:            oppID,
					CanonicalID:   canonicalOpportunityID(oppID),
					Bucket:        types.BucketProductOpportunity,
					EvidenceFiles: []string{"pkg/orders/cancel.go"},
					UpdatedAt:     time.Now().UTC(),
				}}); perr != nil {
					burstErrs <- fmt.Errorf("persist %s: %w", oppID, perr)
				}
			}(burstSvc, id)
		}
		close(startBurst)
		burstWG.Wait()
		close(burstErrs)
		for e := range burstErrs {
			t.Fatalf("concurrent burst persist error: %v", e)
		}

		// Verify cross-process lock file <sessionsDir>/opportunity_index/<wsHash>.lock exists.
		lockPath := filepath.Join(sessionsDir, opportunityIndexDirName, wsHash+".lock")
		if _, lerr := os.Stat(lockPath); lerr != nil {
			t.Fatalf("expected cross-process lock file %s to exist, stat err=%v", lockPath, lerr)
		}

		// Verify ALL concurrent IDs survived in the persisted index!
		idxPath := filepath.Join(sessionsDir, opportunityIndexDirName, wsHash+".json")
		rawIdx, err := os.ReadFile(idxPath)
		if err != nil {
			t.Fatalf("read persisted opportunity index %s: %v", idxPath, err)
		}
		var persistedIdx opportunityClassificationIndex
		if err := json.Unmarshal(rawIdx, &persistedIdx); err != nil {
			t.Fatalf("unmarshal persisted opportunity index: %v", err)
		}
		allIDs := append([]string{oppID1, oppID2}, burstIDs...)
		for _, id := range allIDs {
			ent, ok := persistedIdx.Entries[canonicalOpportunityID(id)]
			if !ok || ent.Bucket != types.BucketProductOpportunity {
				t.Fatalf("lost or misclassified concurrent opportunity %s in persisted index: ok=%v entry=%+v", id, ok, ent)
			}
		}

		// Seed an audit on ws and verify EVERY concurrently recorded ID resolves to TaskOriginOptionalProductOpportunity!
		auditID := "aud_phase9_f003_concurrent"
		now := time.Now().UTC()
		if err := svc1.store.Save(&persistence.Session{
			AuditID:       auditID,
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: ws,
			Status:        types.JobCompleted,
			LatestVerdict: types.VerdictFail,
			TotalRounds:   1,
			ReviewerOrder: []string{"revA"},
			CreatedAt:     now,
			UpdatedAt:     now,
		}); err != nil {
			t.Fatalf("save audit session: %v", err)
		}

		for _, id := range allIDs {
			created, cerr := svc1.Tasks(ctx, transport.TasksRequest{
				Action:                     "create",
				AuditID:                    auditID,
				Title:                      "Task for " + id,
				SourceOpportunityID:        id,
				OptionalProductOpportunity: false, // caller omits opt-in; server MUST resolve from persisted index!
				AffectedFiles:              []string{"pkg/orders/cancel.go"},
				VerificationMode:           types.TaskVerifyIndependentReviewOnly,
			})
			if cerr != nil || created.Task == nil {
				t.Fatalf("Tasks(create %s): resp=%+v err=%v", id, created, cerr)
			}
			if created.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity ||
				!created.Task.OptionalProductOpportunity ||
				created.Task.RecommendationBucket != types.BucketProductOpportunity {
				t.Fatalf("concurrent ID %s did not resolve to optional_product_opportunity: got origin=%q opt=%t bucket=%q",
					id, created.Task.TaskOriginClass, created.Task.OptionalProductOpportunity, created.Task.RecommendationBucket)
			}
		}
	})

	t.Run("persist_failure_fails_closed_for_model_discover_and_deep_improve", func(t *testing.T) {
		ws := setupPhase8ImproveWorkspace(t)
		const (
			discFailID = "disc_untracked_fail_closed_opp"
			deepFailID = "deep_untracked_fail_closed_opp"
		)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			raw, _ := json.Marshal(body)
			joined := string(raw)

			switch {
			case strings.Contains(joined, "Primary Adjudication"):
				writeChatJSONResponse(w, map[string]any{
					"adjudications": []map[string]any{{
						"proposal_id":           deepFailID,
						"title":                 "Expose optional deep analytics",
						"disposition":           "accepted",
						"rationale":             "Grounded optional product opportunity at pkg/orders/cancel.go:10-16.",
						"evidence_refs":         []string{"pkg/orders/cancel.go:10-16"},
						"recommendation_bucket": "product_opportunity",
					}},
				})
			case strings.Contains(joined, "Cross-Model Discussion"):
				writeChatJSONResponse(w, map[string]any{"no_novelty": true, "disagreements": []any{}, "refined_proposals": []any{}})
			case strings.Contains(joined, "Bounded Evidence Rebuttal"):
				writeChatJSONResponse(w, map[string]any{"rebuttals": []any{}})
			case strings.Contains(joined, "Deep Improvement") || strings.Contains(joined, `"proposals"`):
				prop := validDeepProposalJSON(deepFailID, "Expose optional deep analytics", "pkg/orders/cancel.go:10-16", "product_opportunity")
				prop["perspective"] = "product_opportunities"
				writeChatJSONResponse(w, map[string]any{"proposals": []any{prop}})
			default:
				writeChatJSONResponse(w, map[string]any{
					"opportunities": []map[string]any{{
						"id":                        discFailID,
						"title":                     "Expose optional discover analytics",
						"perspective":               "product_opportunities",
						"recommendation_bucket":     "product_opportunity",
						"problem":                   "Optional reporting gap",
						"what_is_missing":           "Reporting endpoint",
						"why_it_matters":            "Optional UX expansion",
						"why_worth_handling":        "Self-service visibility",
						"affected_workflow":         "Order reporting",
						"consequence_if_unresolved": "Manual log lookup",
						"impact_scope":              "pkg/orders/cancel.go",
						"recommended_solution":      "Add read-only report endpoint",
						"alternatives":              []string{"Manual logs"},
						"estimated_cost":            "low",
						"expected_benefit":          "Self-service visibility",
						"potential_side_effects":    []string{"Extra endpoint"},
						"verification_method":       "go test ./pkg/orders",
						"evidence_refs":             []string{"pkg/orders/cancel.go:10"},
						"epistemic_tier":            "INFERRED",
						"user_value":                4,
						"engineering_impact":        3,
						"functional_impact":         4,
						"implementation_cost":       2,
						"maintenance_cost":          1,
						"technical_risk":            1,
						"confidence":                0.80,
					}},
				})
			}
		}))
		defer srv.Close()

		svc, _, sessionsDir := buildPhase8MockDeepService(t, srv.URL, false, false)

		// Block <sessionsDir>/opportunity_index with a regular file so persisting fails deterministically on all OSes.
		blockerPath := filepath.Join(sessionsDir, opportunityIndexDirName)
		if err := os.WriteFile(blockerPath, []byte("not-a-directory"), 0o600); err != nil {
			t.Fatalf("write opportunity_index blocker file: %v", err)
		}

		// 1. Model-assisted discover MUST fail closed instead of returning untracked optional opportunity ID!
		if resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionDiscover,
			WorkspacePath: ws,
			UseModel:      true,
		}, "anthropic-host", nil); err == nil {
			t.Fatalf("expected model-assisted discover to fail closed when opportunity_index persistence fails, got resp=%+v", resp)
		}

		// 2. Deep improve MUST fail closed instead of returning untracked optional opportunity ID!
		if resp, err := svc.ProjectWithHost(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionImprove,
			WorkspacePath: ws,
			DeepMode:      true,
		}, "anthropic-host", nil); err == nil {
			t.Fatalf("expected deep improve to fail closed when opportunity_index persistence fails, got resp=%+v", resp)
		}
	})

	t.Run("optional_opportunity_classification_survives_bounded_eviction", func(t *testing.T) {
		cfg := testConfig()
		cfg.Autonomy.Mode = config.AutonomyModeAutonomous
		cfg.Autonomy.AllowWrites = true
		svc, _, sessionsDir, ws, auditID, _, _ := setupPhase4AuditAndTask(
			t, cfg, []string{"app.go"}, nil, nil, types.TaskVerifyIndependentReviewOnly,
		)
		_, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}

		// 1. Persist an older model-generated optional product opportunity first.
		oldOptionalID := "model:older_optional_product_feature"
		if err := svc.intel.persistWorkspaceOpportunityIndex(wsHash, []opportunityClassificationEntry{{
			ID:            oldOptionalID,
			CanonicalID:   canonicalOpportunityID(oldOptionalID),
			Bucket:        types.BucketProductOpportunity,
			EvidenceFiles: []string{"app.go"},
			UpdatedAt:     time.Now().UTC().Add(-24 * time.Hour),
		}}); err != nil {
			t.Fatalf("persist older optional entry: %v", err)
		}

		// 2. Insert > opportunityIndexMaxEntries newer non-optional entries to trigger eviction.
		bulk := make([]opportunityClassificationEntry, 0, opportunityIndexMaxEntries+30)
		baseTS := time.Now().UTC()
		for i := 0; i < opportunityIndexMaxEntries+30; i++ {
			id := fmt.Sprintf("model:non_optional_fix_%04d", i)
			bulk = append(bulk, opportunityClassificationEntry{
				ID:            id,
				CanonicalID:   canonicalOpportunityID(id),
				Bucket:        types.BucketValuableImprovement,
				EvidenceFiles: []string{"app.go"},
				UpdatedAt:     baseTS.Add(time.Duration(i) * time.Second),
			})
		}
		if err := svc.intel.persistWorkspaceOpportunityIndex(wsHash, bulk); err != nil {
			t.Fatalf("persist bulk non-optional entries: %v", err)
		}

		// 3. Link ONLY the older optional ID (omitting bucket and optional_product_opportunity=false):
		//    server MUST still resolve TaskOriginOptionalProductOpportunity and reject ordinary approval.
		created, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:                     "create",
			AuditID:                    auditID,
			Title:                      "Implement older optional product feature",
			SourceOpportunityID:        oldOptionalID,
			OptionalProductOpportunity: false,
			AffectedFiles:              []string{"app.go"},
			VerificationMode:           types.TaskVerifyIndependentReviewOnly,
		})
		if err != nil || created.Task == nil {
			t.Fatalf("Tasks(create): resp=%+v err=%v", created, err)
		}
		if created.Task.TaskOriginClass != types.TaskOriginOptionalProductOpportunity || !created.Task.OptionalProductOpportunity {
			t.Fatalf("expected evicted-era optional ID to retain optional_product_opportunity classification, got origin=%q optional=%v bucket=%q",
				created.Task.TaskOriginClass, created.Task.OptionalProductOpportunity, created.Task.RecommendationBucket)
		}

		// Ordinary approval without OptInOptional MUST still be rejected.
		saveTestTaskApproval(t, svc, ws, auditID, *created.Task)
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          auditID,
			TaskID:           created.Task.ID,
			ExpectedRevision: created.Task.Revision,
			Edits:            []types.FileEditOp{{Path: "app.go", Action: "modify", Content: "package app\nfunc Run() string { return \"opt_v2\" }\n"}},
		}); err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") {
			t.Fatalf("expected ordinary approval to be rejected for retained optional ID, got err=%v", err)
		}
		_ = sessionsDir
	})
}

func TestPhase9F001CommandFreeDeclaredScopeGateExecuteAndResume(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	cases := []struct {
		name       string
		wantOrigin string
		findingIDs []string
		useDecID   bool
	}{
		{
			name:       "verified_finding_command_free",
			wantOrigin: types.TaskOriginVerifiedFinding,
			findingIDs: []string{"F-001"},
		},
		{
			name:       "accepted_decision_command_free",
			wantOrigin: types.TaskOriginAcceptedDecision,
			useDecID:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Autonomy.Mode = config.AutonomyModeAutonomous // Gate MUST hold even in autonomous mode!
			cfg.Autonomy.AllowWrites = true
			cfg.Autonomy.RequireConfirmationFor = []string{} // scope expansion Step 8 must still hold independently!

			svc, _, sessionsDir, ws, auditID, decAcceptID, _ := setupPhase9TaskWorkspaceAndAudit(t, cfg, nil)
			_, wsHash, err := config.WorkspaceIdentity(ws)
			if err != nil {
				t.Fatalf("WorkspaceIdentity: %v", err)
			}

			appPath := filepath.Join(ws, "app.go")
			origAppBytes, err := os.ReadFile(appPath)
			if err != nil {
				t.Fatalf("read app.go: %v", err)
			}
			origApp := string(origAppBytes)

			siblingPath := filepath.Join(ws, "sibling.go")
			const origSibling = "package app\n\nfunc Sibling() string { return \"sib_v1\" }\n"
			if err := os.WriteFile(siblingPath, []byte(origSibling), 0o600); err != nil {
				t.Fatalf("write sibling.go: %v", err)
			}

			var leaseAcquireCalls atomic.Int32
			var stagedCheckpointCalls atomic.Int32
			svc.tasks.setOnAfterExecLeaseAcquireFn(func(aID, tID, attID string) error {
				leaseAcquireCalls.Add(1)
				return nil
			})
			defer svc.tasks.setOnAfterExecLeaseAcquireFn(nil)
			svc.tasks.setOnAfterTaskExecCheckpointFn(func(aID, tID, attID string, status types.TaskExecutionStatus) error {
				if status == types.TaskExecStaged {
					stagedCheckpointCalls.Add(1)
				}
				return nil
			})
			defer svc.tasks.setOnAfterTaskExecCheckpointFn(nil)

			assertNoWritesOrStaging := func(label string, prevLeaseCalls, prevStagedCalls int32) {
				t.Helper()
				if got := leaseAcquireCalls.Load(); got != prevLeaseCalls {
					t.Fatalf("%s: lease was acquired BEFORE Step 5 declared-scope gate (calls=%d, want %d)", label, got, prevLeaseCalls)
				}
				if got := stagedCheckpointCalls.Load(); got != prevStagedCalls {
					t.Fatalf("%s: staging checkpoint ran BEFORE Step 5 declared-scope gate (calls=%d, want %d)", label, got, prevStagedCalls)
				}
				if prevStagedCalls == 0 {
					if _, serr := os.Stat(filepath.Join(sessionsDir, "staging")); !errors.Is(serr, os.ErrNotExist) {
						t.Fatalf("%s: staging directory created despite Step 5 AWAITING_APPROVAL (statErr=%v)", label, serr)
					}
				}
				if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
					t.Fatalf("%s: unexpected active execution lease after Step 5 rejection (err=%v)", label, lerr)
				}
				if gotApp, _ := os.ReadFile(appPath); string(gotApp) != origApp {
					t.Fatalf("%s: app.go mutated despite Step 5 rejection: %q", label, string(gotApp))
				}
				if gotSib, _ := os.ReadFile(siblingPath); string(gotSib) != origSibling {
					t.Fatalf("%s: sibling.go mutated despite Step 5 rejection: %q", label, string(gotSib))
				}
			}

			decID := ""
			if tc.useDecID {
				decID = decAcceptID
			}
			created, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "create",
				AuditID:          auditID,
				Title:            "Command-free app.go fix (" + tc.name + ")",
				FindingIDs:       tc.findingIDs,
				DecisionID:       decID,
				AffectedFiles:    []string{"app.go"},
				VerificationMode: types.TaskVerifyIndependentReviewOnly,
				VerifyCommandIDs: nil, // explicitly command-free!
			})
			if err != nil || created.Task == nil {
				t.Fatalf("create task: resp=%+v err=%v", created, err)
			}
			if created.Task.TaskOriginClass != tc.wantOrigin {
				t.Fatalf("expected origin=%q, got %q", tc.wantOrigin, created.Task.TaskOriginClass)
			}
			if len(created.Task.VerifyCommandIDs) != 0 {
				t.Fatalf("expected empty VerifyCommandIDs, got %v", created.Task.VerifyCommandIDs)
			}

			siblingOnlyEdits := []types.FileEditOp{{
				Path:    "sibling.go",
				Action:  "modify",
				Content: "package app\n\nfunc Sibling() string { return \"sib_v2_expanded\" }\n",
			}}
			appAndSiblingEdits := []types.FileEditOp{
				{
					Path:    "app.go",
					Action:  "modify",
					Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
				},
				{
					Path:    "sibling.go",
					Action:  "modify",
					Content: "package app\n\nfunc Sibling() string { return \"sib_v2_expanded\" }\n",
				},
			}

			// 1. Direct command-free execute editing undeclared sibling.go (inside root origin scope) -> AWAITING_APPROVAL, zero writes, zero staging!
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits:            siblingOnlyEdits,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--scope-files") {
				t.Fatalf("command-free execute undeclared sibling.go expected AWAITING_APPROVAL with --scope-files hint, got %v", err)
			}
			assertNoWritesOrStaging("execute_no_approval", 0, 0)

			// 2. Narrow approval covering ONLY ["app.go"] STILL rejects command-free execute editing undeclared sibling.go!
			savePhase9TaskApproval(t, svc, ws, auditID, created.Task, tc.wantOrigin, false, []string{"app.go"})
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits:            siblingOnlyEdits,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "exceeds operator-approved scope") {
				t.Fatalf("command-free execute with narrow [app.go] approval expected AWAITING_APPROVAL, got %v", err)
			}
			assertNoWritesOrStaging("execute_narrow_approval", 0, 0)

			// 3. Active staged attempt planned in-scope on app.go -> paused -> resume adding OR switching to undeclared sibling.go
			//    (without verification commands) -> MUST reject with AWAITING_APPROVAL, zero writes, zero staging!
			plannedInScope, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "plan",
				AuditID:          auditID,
				TaskID:           created.Task.ID,
				ExpectedRevision: created.Task.Revision,
				Edits: []types.FileEditOp{{
					Path:    "app.go",
					Action:  "modify",
					Content: "package app\nfunc Run() string { return \"fixed_v2\" }\n",
				}},
				Reason: "plan declared app.go edit",
			})
			if err != nil || plannedInScope.Task == nil || plannedInScope.ActiveExecution == nil {
				t.Fatalf("plan in-scope app.go: resp=%+v err=%v", plannedInScope, err)
			}
			pausedInScope, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "pause",
				AuditID:          auditID,
				TaskID:           plannedInScope.Task.ID,
				ExpectedRevision: plannedInScope.Task.Revision,
				AttemptID:        plannedInScope.ActiveExecution.AttemptID,
				Reason:           "pause before command-free resume scope expansion check",
			})
			if err != nil || pausedInScope.Task == nil {
				t.Fatalf("pause in-scope attempt: resp=%+v err=%v", pausedInScope, err)
			}

			// 3a. Resume ADDING undeclared sibling.go alongside declared app.go -> AWAITING_APPROVAL!
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           pausedInScope.Task.ID,
				ExpectedRevision: pausedInScope.Task.Revision,
				AttemptID:        plannedInScope.ActiveExecution.AttemptID,
				Edits:            appAndSiblingEdits,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--scope-files") {
				t.Fatalf("command-free resume adding undeclared sibling.go expected AWAITING_APPROVAL, got %v", err)
			}
			assertNoWritesOrStaging("resume_add_undeclared_file", 0, 0)

			// 3b. Resume SWITCHING purely to undeclared sibling.go -> AWAITING_APPROVAL!
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           pausedInScope.Task.ID,
				ExpectedRevision: pausedInScope.Task.Revision,
				AttemptID:        plannedInScope.ActiveExecution.AttemptID,
				Edits:            siblingOnlyEdits,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--scope-files") {
				t.Fatalf("command-free resume switching to undeclared sibling.go expected AWAITING_APPROVAL, got %v", err)
			}
			assertNoWritesOrStaging("resume_switch_undeclared_file", 0, 0)

			// 3c. Re-plan with undeclared sibling.go -> pause -> resume reusing persisted edits (empty req.Edits) -> AWAITING_APPROVAL!
			plannedExpanded, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "plan",
				AuditID:          auditID,
				TaskID:           pausedInScope.Task.ID,
				ExpectedRevision: pausedInScope.Task.Revision,
				Edits:            siblingOnlyEdits,
				Reason:           "plan undeclared sibling edit",
			})
			if err != nil || plannedExpanded.Task == nil || plannedExpanded.ActiveExecution == nil {
				t.Fatalf("plan expanded sibling.go: resp=%+v err=%v", plannedExpanded, err)
			}
			pausedExpanded, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "pause",
				AuditID:          auditID,
				TaskID:           plannedExpanded.Task.ID,
				ExpectedRevision: plannedExpanded.Task.Revision,
				AttemptID:        plannedExpanded.ActiveExecution.AttemptID,
				Reason:           "pause expanded sibling attempt",
			})
			if err != nil || pausedExpanded.Task == nil {
				t.Fatalf("pause expanded attempt: resp=%+v err=%v", pausedExpanded, err)
			}
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           pausedExpanded.Task.ID,
				ExpectedRevision: pausedExpanded.Task.Revision,
				AttemptID:        plannedExpanded.ActiveExecution.AttemptID,
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "--scope-files") {
				t.Fatalf("command-free resume reusing persisted undeclared sibling.go expected AWAITING_APPROVAL, got %v", err)
			}
			assertNoWritesOrStaging("resume_reused_undeclared_file", 0, 0)

			// 4. Record operator expanded-scope TaskApprovalRecord covering ["app.go", "sibling.go"]:
			//    BOTH execute AND resume now pass Step 5 staging, AND STILL stop at independent Step 8
			//    AWAITING_CONFIRMATION (scope_expansion_beyond_affected_files) with zero live writes!
			time.Sleep(5 * time.Millisecond)
			expApproval := savePhase9TaskApproval(t, svc, ws, auditID, pausedExpanded.Task, tc.wantOrigin, false, []string{"app.go", "sibling.go"})

			execAwaiting, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "execute",
				AuditID:          auditID,
				TaskID:           pausedExpanded.Task.ID,
				ExpectedRevision: pausedExpanded.Task.Revision,
				Edits:            siblingOnlyEdits,
			})
			if err != nil {
				t.Fatalf("command-free execute after expanded-scope approval unexpected error: %v", err)
			}
			if leaseAcquireCalls.Load() < 1 || stagedCheckpointCalls.Load() < 1 {
				t.Fatalf("expected execute to pass Step 5 into staging after expanded-scope approval, lease=%d staged=%d",
					leaseAcquireCalls.Load(), stagedCheckpointCalls.Load())
			}
			if !execAwaiting.ConfirmationRequired || execAwaiting.ActiveExecution == nil ||
				execAwaiting.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
				!slices.Contains(execAwaiting.ActiveExecution.ConsequentialReasons, consequentialReasonScopeExpansion) {
				t.Fatalf("expected execute to stop at Step 8 AWAITING_CONFIRMATION (%s), got %+v", consequentialReasonScopeExpansion, execAwaiting)
			}
			if gotSib, _ := os.ReadFile(siblingPath); string(gotSib) != origSibling {
				t.Fatalf("live sibling.go mutated on execute before Step 8 confirmation: %q", string(gotSib))
			}

			// 4b. Active AWAITING_CONFIRMATION attempt: resume switching to ANOTHER undeclared file (obsolete.go)
			//     NOT covered by expanded-scope approval ["app.go", "sibling.go"] -> MUST reject with AWAITING_APPROVAL!
			prevLease := leaseAcquireCalls.Load()
			prevStaged := stagedCheckpointCalls.Load()
			_, err = svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           execAwaiting.Task.ID,
				ExpectedRevision: execAwaiting.Task.Revision,
				AttemptID:        execAwaiting.ActiveExecution.AttemptID,
				Edits: []types.FileEditOp{{
					Path:    "obsolete.go",
					Action:  "modify",
					Content: "package app\n\nfunc Old() string { return \"unapproved_expansion\" }\n",
				}},
			})
			if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), "exceeds operator-approved scope") {
				t.Fatalf("resume from AWAITING_CONFIRMATION switching to unapproved obsolete.go expected AWAITING_APPROVAL, got %v", err)
			}
			assertNoWritesOrStaging("resume_from_awaiting_confirmation_unapproved_file", prevLease, prevStaged)

			// 4c. Resume with approved siblingOnlyEdits STILL stops at Step 8 AWAITING_CONFIRMATION until patch-bound confirm!
			resumedAwaiting, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           execAwaiting.Task.ID,
				ExpectedRevision: execAwaiting.Task.Revision,
				AttemptID:        execAwaiting.ActiveExecution.AttemptID,
				Edits:            siblingOnlyEdits,
			})
			if err != nil {
				t.Fatalf("command-free resume after expanded-scope approval unexpected error: %v", err)
			}
			if !resumedAwaiting.ConfirmationRequired || resumedAwaiting.ActiveExecution == nil ||
				resumedAwaiting.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
				!slices.Contains(resumedAwaiting.ActiveExecution.ConsequentialReasons, consequentialReasonScopeExpansion) {
				t.Fatalf("expected resume to stop at Step 8 AWAITING_CONFIRMATION (%s), got %+v", consequentialReasonScopeExpansion, resumedAwaiting)
			}
			if gotSib, _ := os.ReadFile(siblingPath); string(gotSib) != origSibling {
				t.Fatalf("live sibling.go mutated on resume before Step 8 confirmation: %q", string(gotSib))
			}

			// 5. After recording patch-bound ConsequentialConfirmationRecord, resume promotes cleanly!
			conf := saveTestConsequentialConfirm(t, svc, ws, auditID, resumedAwaiting.Task.ID, int(resumedAwaiting.Task.Revision), resumedAwaiting.ActiveExecution, "promote")
			promoted, err := svc.Tasks(ctx, transport.TasksRequest{
				Action:           "resume",
				AuditID:          auditID,
				TaskID:           resumedAwaiting.Task.ID,
				ExpectedRevision: resumedAwaiting.Task.Revision,
				AttemptID:        resumedAwaiting.ActiveExecution.AttemptID,
				Edits:            siblingOnlyEdits,
			})
			if err != nil || promoted.Task == nil || promoted.Task.Status != types.TaskImplemented {
				t.Fatalf("expected resume with expanded-scope approval + patch-bound confirmation to promote, got resp=%+v err=%v", promoted, err)
			}
			if promoted.ActiveExecution == nil ||
				promoted.ActiveExecution.Status != types.TaskExecPromoted ||
				promoted.ActiveExecution.ApprovalID != expApproval.ApprovalID ||
				promoted.ActiveExecution.ConfirmationID != conf.ConfirmationID {
				t.Fatalf("expected promoted execution bound to ApprovalID=%s ConfirmationID=%s, got %+v",
					expApproval.ApprovalID, conf.ConfirmationID, promoted.ActiveExecution)
			}
			if gotSib, _ := os.ReadFile(siblingPath); !strings.Contains(string(gotSib), "sib_v2_expanded") {
				t.Fatalf("expected sibling.go promoted to sib_v2_expanded, got %q", string(gotSib))
			}
		})
	}
}
