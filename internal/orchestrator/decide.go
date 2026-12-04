package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type decisionCoordinator struct {
	store  *session.Store
	collab *session.CollabStore
}

func newDecisionCoordinator(store *session.Store, collabStore *session.CollabStore) *decisionCoordinator {
	if collabStore == nil && store != nil {
		collabStore = session.NewCollabStore(filepath.Dir(store.SessionPath("probe")))
	}
	return &decisionCoordinator{
		store:  store,
		collab: collabStore,
	}
}

func (dc *decisionCoordinator) Decide(ctx context.Context, req transport.DecideRequest) (*transport.DecideResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if dc == nil || dc.store == nil || dc.collab == nil {
		return nil, errors.New("decision coordinator is not initialized")
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		return nil, errors.New("action is required (record|list|get)")
	}
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}
	auditID := strings.TrimSpace(req.AuditID)
	if auditID == "" {
		return nil, errors.New("audit_id is required")
	}

	sess, err := dc.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}

	// Recover any interrupted collaboration operation before serving Phase 3 actions.
	if _, _, rerr := dc.collab.FinalizeInterruptedCollab(auditID, false); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return nil, fmt.Errorf("finalize interrupted collaboration %s: %w", auditID, rerr)
	}

	switch action {
	case "list":
		cs, err := dc.loadOrDeriveCollab(auditID, sess, true)
		if err != nil {
			return nil, err
		}
		return buildDecideResponse(auditID, cs, nil, cs.Decisions, detailMode, false, nil), nil

	case "get":
		decID := strings.TrimSpace(req.DecisionID)
		if decID == "" {
			return nil, errors.New("decision_id is required for action=get")
		}
		cs, err := dc.loadOrDeriveCollab(auditID, sess, false)
		if err != nil {
			return nil, err
		}
		for _, rec := range cs.Decisions {
			if rec.ID == decID {
				cp := cloneDecisionRecord(rec)
				return buildDecideResponse(auditID, cs, &cp, nil, detailMode, false, nil), nil
			}
		}
		return nil, fmt.Errorf("decision %q not found in audit %s", decID, auditID)

	case "record":
		return dc.recordDecision(ctx, auditID, sess, req, detailMode)

	default:
		return nil, fmt.Errorf("unsupported verify_decide action %q (expected record|list|get)", req.Action)
	}
}

func (dc *decisionCoordinator) loadOrDeriveCollab(auditID string, sess *persistence.Session, allowUncreated bool) (*persistence.CollabState, error) {
	cs, err := dc.collab.Load(auditID)
	if err == nil && cs != nil {
		_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
		if hasFindings && !hasReviewerEnrichments(cs.Enrichments) {
			updated, uerr := dc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
				if !ensureCollabInitializedWithSession(st, sess, time.Now().UTC()) {
					return errTxNoChange
				}
				return nil
			})
			if uerr == nil && updated != nil {
				return updated, nil
			}
			if !errors.Is(uerr, errTxNoChange) && uerr != nil {
				return nil, uerr
			}
		}
		if cs.CollaborationState == "" && sess != nil {
			cp := *cs
			cp.CollaborationState = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
			return &cp, nil
		}
		return cs, nil
	}
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load collaboration state %s: %w", auditID, err)
	}
	if !allowUncreated {
		return &persistence.CollabState{
			AuditID:            auditID,
			CollaborationState: collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess)),
		}, nil
	}

	_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
	if hasFindings {
		updated, uerr := dc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if !ensureCollabInitializedWithSession(st, sess, time.Now().UTC()) {
				return errTxNoChange
			}
			return nil
		})
		if uerr == nil && updated != nil {
			return updated, nil
		}
		if uerr != nil && !errors.Is(uerr, errTxNoChange) {
			return nil, uerr
		}
	}

	return &persistence.CollabState{
		AuditID:            auditID,
		CollaborationState: collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess)),
	}, nil
}

func (dc *decisionCoordinator) recordDecision(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.DecideRequest,
	detailMode string,
) (*transport.DecideResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	opKey := ""
	idempFP := ""
	if idempKey != "" {
		opKey = "decide:" + idempKey
		idempFP = computeDecideRequestFingerprint(req)
	}

	// Capture live workspace snapshot SHA cleanly before acquiring collab.lock.
	snapshotSHA := captureSessionLiveSnapshotSHA(sess)

	var (
		recorded *types.DecisionRecord
		replayed bool
	)

	updatedCS, err := dc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if opKey != "" {
			if prev, exists := st.AppliedOpIDs[opKey]; exists {
				if prev.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, idempKey)
				}
				for _, existing := range st.Decisions {
					if existing.ID == prev.ResourceID {
						cp := cloneDecisionRecord(existing)
						recorded = &cp
						replayed = true
						return nil
					}
				}
				return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: recorded decision %q missing for key %q", session.ErrIdempotencyConflict, prev.ResourceID, idempKey)
			}
		}

		now := time.Now().UTC()
		ensureCollabInitializedWithSession(st, sess, now)

		if st.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
		}

		threadID := strings.TrimSpace(req.ThreadID)
		threadIdx := -1
		if threadID != "" {
			threadIdx = findThreadIdxByID(st.Threads, threadID)
			if threadIdx < 0 {
				return fmt.Errorf("discussion thread %q not found in audit %s", threadID, auditID)
			}
		}

		resolvedFindingIDs, ferr := resolveAndValidateFindingIDs(req.FindingIDs, st.Enrichments)
		if ferr != nil {
			return ferr
		}

		rec, berr := collab.BuildDecisionRecord(collab.DecisionInput{
			AuditID:              auditID,
			ThreadID:             threadID,
			FindingIDs:           resolvedFindingIDs,
			ProposalIDs:          req.ProposalIDs,
			Outcome:              req.Outcome,
			Rationale:            req.Rationale,
			AcceptedRisks:        req.AcceptedRisks,
			RejectedAlternatives: req.RejectedAlternatives,
			SnapshotSHA:          snapshotSHA,
			SupersedesDecisionID: req.SupersedesDecisionID,
			Author:               req.Author,
			Now:                  now,
		}, st.Decisions)
		if berr != nil {
			return berr
		}

		// Transition settled thread out of PendingDecisionThreadIDs cleanly.
		if threadIdx >= 0 {
			st.Threads[threadIdx].Status = types.ThreadDecided
			st.Threads[threadIdx].UpdatedAt = now
			st.PendingDecisionThreadIDs = removeString(st.PendingDecisionThreadIDs, threadID)
		}

		// Determine post-decision collaboration state cleanly without touching Persistence Session.
		var targetState types.CollaborationState
		switch rec.Outcome {
		case types.DecisionAccept, types.DecisionPartialAccept:
			targetState = types.CollabImprovementPending
			st.UnresolvedReason = ""
		case types.DecisionDefer, types.DecisionNeedsMoreEvidence:
			targetState = types.CollabUnresolved
			st.UnresolvedReason = fmt.Sprintf("decision %s (%s): %s", rec.ID, rec.Outcome, rec.Rationale)
		case types.DecisionReject:
			if countOpenThreadsAndTasks(st) == 0 {
				targetState = types.CollabVerified
				st.UnresolvedReason = ""
			} else {
				targetState = types.CollabFindingsAvailable
				st.UnresolvedReason = ""
			}
		default:
			return fmt.Errorf("unsupported decision outcome %q", rec.Outcome)
		}

		if err := validateCollabTransitionPath(st.CollaborationState, targetState); err != nil {
			return err
		}

		st.Decisions = append(st.Decisions, rec)
		st.CollaborationState = targetState

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         rec.ID,
				Status:             "applied",
				RecordedAt:         now,
			}
		}

		cp := cloneDecisionRecord(rec)
		recorded = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}

	var listOut []types.DecisionRecord
	if detailMode == "full" && updatedCS != nil {
		listOut = cloneDecisionRecords(updatedCS.Decisions)
	}
	return buildDecideResponse(auditID, updatedCS, recorded, listOut, detailMode, replayed, nil), nil
}

func buildDecideResponse(
	auditID string,
	cs *persistence.CollabState,
	dec *types.DecisionRecord,
	decisions []types.DecisionRecord,
	detailMode string,
	replayed bool,
	warnings []string,
) *transport.DecideResponse {
	var state types.CollaborationState
	if cs != nil {
		state = cs.CollaborationState
	}
	var outList []types.DecisionRecord
	if decisions != nil {
		outList = cloneDecisionRecords(decisions)
	}
	nextAction := ""
	switch state {
	case types.CollabImprovementPending:
		nextAction = "Create and execute improvement tasks via verify_tasks, then verify with an independent re-review."
	case types.CollabUnresolved:
		nextAction = "Gather requested evidence or clarify open decisions via verify_discuss / verify_findings / verify_decide."
	case types.CollabFindingsAvailable:
		nextAction = "Resolve remaining open threads or findings before completion."
	case types.CollabVerified:
		nextAction = "All open collaboration decisions are settled; ensure formal verification gate passes before delivery."
	}
	resp := &transport.DecideResponse{
		AuditID:            auditID,
		CollaborationState: state,
		Decision:           dec,
		Decisions:          outList,
		Replayed:           replayed,
		NextAction:         nextAction,
		Warnings:           slices.Clone(warnings),
	}
	if detailMode == "compact" && dec != nil && len(outList) > 0 {
		resp.Decisions = nil
	}
	return resp
}

// hasReviewerEnrichments reports whether enrichments already contain ingested reviewer findings
// (distinct from baseline-only enrichments added during StartAudit baseline adoption).
func hasReviewerEnrichments(enrichments map[string]types.FindingEnrichment) bool {
	for _, enr := range enrichments {
		if strings.ToLower(strings.TrimSpace(enr.Lineage.OriginType)) != "baseline" {
			return true
		}
	}
	return false
}

// ensureCollabInitializedWithSession initializes CollaborationState and lazily ingests reviewer
// findings even if baseline enrichments were already pre-populated on CollabState.
func ensureCollabInitializedWithSession(st *persistence.CollabState, sess *persistence.Session, now time.Time) bool {
	if st == nil || sess == nil {
		return false
	}
	changed := false
	round, perModel, synth, hasFindings, openCount := extractSessionRoundOutputs(sess)
	if st.CollaborationState == "" {
		st.CollaborationState = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, openCount)
		changed = true
	}
	if !hasReviewerEnrichments(st.Enrichments) && hasFindings && len(perModel) > 0 {
		enr, _ := collab.IngestRoundFindings(round, sess.ReviewerOrder, perModel, synth, st.Enrichments, now)
		if len(enr) > len(st.Enrichments) || (len(enr) > 0 && hasReviewerEnrichments(enr)) {
			st.Enrichments = enr
			changed = true
		}
	}
	return changed
}

func countOpenThreadsAndTasks(st *persistence.CollabState) int {
	if st == nil {
		return 0
	}
	open := len(st.PendingDecisionThreadIDs)
	for _, th := range st.Threads {
		if th.Status == types.ThreadOpen || th.Status == types.ThreadStalled {
			open++
		}
	}
	for _, t := range st.Tasks {
		if t.Status != types.TaskVerified && t.Status != types.TaskDeferred {
			open++
		}
	}
	return open
}

func countOpenTasks(tasks []types.ImprovementTask) int {
	open := 0
	for _, t := range tasks {
		if t.Status != types.TaskVerified && t.Status != types.TaskDeferred {
			open++
		}
	}
	return open
}

// validateCollabTransitionPath verifies via collab.ValidateTransition that from can legally
// reach target along non-active-review domain transitions, rejecting active review or
// illegal paths with collab.ErrInvalidTransition.
func validateCollabTransitionPath(from, target types.CollaborationState) error {
	if err := collab.ValidateTransition(from, target); err == nil {
		return nil
	}
	if !from.IsValid() || !target.IsValid() {
		return fmt.Errorf("%w: %s -> %s", collab.ErrInvalidTransition, from, target)
	}
	if from == types.CollabReviewPending || from == types.CollabReviewRunning || from == types.CollabVerificationRunning {
		return collab.ValidateTransition(from, target)
	}

	candidates := []types.CollaborationState{
		types.CollabFindingsAvailable,
		types.CollabDiscussionPending,
		types.CollabDiscussionActive,
		types.CollabVerificationRunning,
		types.CollabDecisionPending,
		types.CollabImprovementPending,
		types.CollabImplementationRunning,
		types.CollabReReviewPending,
		types.CollabUnresolved,
		types.CollabVerified,
	}

	visited := map[types.CollaborationState]bool{from: true}
	queue := []types.CollaborationState{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, next := range candidates {
			if collab.ValidateTransition(cur, next) != nil {
				continue
			}
			if next == target {
				return nil
			}
			if visited[next] {
				continue
			}
			// Never route through terminal Verified or active VerificationRunning unless explicitly leaving Verified.
			if next == types.CollabVerified {
				continue
			}
			visited[next] = true
			queue = append(queue, next)
		}
	}

	return fmt.Errorf("%w: no legal collaboration path from %s to %s", collab.ErrInvalidTransition, from, target)
}

func captureSessionLiveSnapshotSHA(sess *persistence.Session) string {
	if sess == nil {
		return ""
	}
	ws := session.ResolveSessionWorkspace(sess)
	if ws != "" {
		if sb, err := sandbox.New(ws, nil, nil); err == nil {
			if treeSHA, herr := sb.HashWorkspaceTree(); herr == nil && strings.TrimSpace(treeSHA) != "" {
				return treeSHA
			}
		}
	}
	return strings.TrimSpace(sess.VerifiedHeadSHA)
}

func cloneDecisionRecord(rec types.DecisionRecord) types.DecisionRecord {
	cp := rec
	cp.FindingIDs = slices.Clone(rec.FindingIDs)
	cp.ProposalIDs = slices.Clone(rec.ProposalIDs)
	cp.AcceptedRisks = slices.Clone(rec.AcceptedRisks)
	cp.RejectedAlternatives = slices.Clone(rec.RejectedAlternatives)
	return cp
}

func cloneDecisionRecords(in []types.DecisionRecord) []types.DecisionRecord {
	if in == nil {
		return []types.DecisionRecord{}
	}
	out := make([]types.DecisionRecord, len(in))
	for i, rec := range in {
		out[i] = cloneDecisionRecord(rec)
	}
	return out
}

func computeDecideRequestFingerprint(req transport.DecideRequest) string {
	canonical := transport.DecideRequest{
		Action:               strings.ToLower(strings.TrimSpace(req.Action)),
		AuditID:              strings.TrimSpace(req.AuditID),
		DecisionID:           strings.TrimSpace(req.DecisionID),
		ThreadID:             strings.TrimSpace(req.ThreadID),
		FindingIDs:           emptyToNil(req.FindingIDs),
		ProposalIDs:          emptyToNil(req.ProposalIDs),
		Outcome:              types.DecisionOutcome(strings.ToUpper(strings.TrimSpace(string(req.Outcome)))),
		Rationale:            strings.TrimSpace(req.Rationale),
		AcceptedRisks:        emptyToNil(req.AcceptedRisks),
		RejectedAlternatives: emptyToNil(req.RejectedAlternatives),
		SupersedesDecisionID: strings.TrimSpace(req.SupersedesDecisionID),
		Author:               strings.TrimSpace(req.Author),
		// Detail and IdempotencyKey excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}
