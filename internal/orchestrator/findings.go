package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type findingsInFlight struct {
	done chan struct{}
	resp *transport.FindingsResponse
	err  error
}

type findingsCoordinator struct {
	cfg    *config.Config
	store  *session.Store
	collab *session.CollabStore

	mu       sync.Mutex
	inFlight map[string]*findingsInFlight
}

func newFindingsCoordinator(cfg *config.Config, store *session.Store, collabStore *session.CollabStore) *findingsCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if collabStore == nil && store != nil {
		collabStore = session.NewCollabStore(filepath.Dir(store.SessionPath("probe")))
	}
	return &findingsCoordinator{
		cfg:      cfg,
		store:    store,
		collab:   collabStore,
		inFlight: map[string]*findingsInFlight{},
	}
}

func (fc *findingsCoordinator) Findings(ctx context.Context, req transport.FindingsRequest) (*transport.FindingsResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if fc == nil || fc.store == nil || fc.collab == nil {
		return nil, errors.New("findings coordinator is not initialized")
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		return nil, errors.New("action is required (list|get|validate|replay)")
	}
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}
	auditID := strings.TrimSpace(req.AuditID)
	if auditID == "" {
		return nil, errors.New("audit_id is required")
	}

	sess, err := fc.store.Load(auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}

	if _, _, rerr := fc.collab.FinalizeInterruptedCollab(auditID, false); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
		return nil, fmt.Errorf("finalize interrupted collaboration %s: %w", auditID, rerr)
	}

	switch action {
	case "list":
		cs, lerr := fc.loadAndLazyIngest(auditID, sess)
		if lerr != nil {
			return nil, lerr
		}
		filtered := collab.FilterFindings(cs.Enrichments, req.Severity, req.Category, req.RequirementClass, req.ValidationState)
		var evList []types.EvidenceReference
		if detailMode == "full" && len(cs.Evidence) > 0 {
			evList = cloneEvidenceSlice(cs.Evidence)
		}
		return &transport.FindingsResponse{
			AuditID:            auditID,
			CollaborationState: cs.CollaborationState,
			Findings:           filtered,
			Evidence:           evList,
		}, nil

	case "get":
		findingID := strings.TrimSpace(req.FindingID)
		if findingID == "" {
			return nil, errors.New("finding_id is required for action=get")
		}
		cs, lerr := fc.loadAndLazyIngest(auditID, sess)
		if lerr != nil {
			return nil, lerr
		}
		cid, rerr := collab.ResolveFindingID(findingID, cs.Enrichments)
		if rerr != nil {
			return nil, rerr
		}
		enr := cloneFindingEnrichment(cs.Enrichments[cid])
		linked := collectFindingEvidence(cid, enr, cs.Evidence)
		return &transport.FindingsResponse{
			AuditID:            auditID,
			CollaborationState: cs.CollaborationState,
			Finding:            &enr,
			Evidence:           linked,
		}, nil

	case "validate":
		return fc.validateFindings(ctx, auditID, sess, req, detailMode)

	case "replay":
		cs, lerr := fc.loadAndLazyIngest(auditID, sess)
		if lerr != nil {
			return nil, lerr
		}
		report := collab.ReplayAuditState(collab.ReplayInput{
			AuditID:     auditID,
			Baselines:   cs.Baselines,
			Enrichments: cs.Enrichments,
			Evidence:    cs.Evidence,
			Threads:     cs.Threads,
			Decisions:   cs.Decisions,
		})
		return &transport.FindingsResponse{
			AuditID:            auditID,
			CollaborationState: cs.CollaborationState,
			ReplayReport:       &report,
		}, nil

	default:
		return nil, fmt.Errorf("unsupported verify_findings action %q (expected list|get|validate|replay)", req.Action)
	}
}

func (fc *findingsCoordinator) loadAndLazyIngest(auditID string, sess *persistence.Session) (*persistence.CollabState, error) {
	cs, err := fc.collab.Load(auditID)
	if err == nil && cs != nil {
		_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
		if hasFindings && !hasReviewerEnrichments(cs.Enrichments) {
			updated, uerr := fc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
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

	_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
	if hasFindings {
		updated, uerr := fc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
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

func (fc *findingsCoordinator) acquireInFlight(scopeKey string) (*findingsInFlight, bool) {
	if scopeKey == "" {
		return nil, true
	}
	fc.mu.Lock()
	if cur, exists := fc.inFlight[scopeKey]; exists {
		fc.mu.Unlock()
		return cur, false
	}
	entry := &findingsInFlight{done: make(chan struct{})}
	if fc.inFlight == nil {
		fc.inFlight = map[string]*findingsInFlight{}
	}
	fc.inFlight[scopeKey] = entry
	fc.mu.Unlock()
	return entry, true
}

func (fc *findingsCoordinator) releaseInFlight(scopeKey string, entry *findingsInFlight, resp *transport.FindingsResponse, err error) {
	if scopeKey == "" || entry == nil {
		return
	}
	entry.resp = resp
	entry.err = err
	fc.mu.Lock()
	if fc.inFlight[scopeKey] == entry {
		delete(fc.inFlight, scopeKey)
	}
	fc.mu.Unlock()
	close(entry.done)
}

func (fc *findingsCoordinator) validateFindings(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.FindingsRequest,
	detailMode string,
) (*transport.FindingsResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	opKey := ""
	idempFP := ""
	inFlightKey := ""
	if idempKey != "" {
		opKey = "findings:" + idempKey
		idempFP = computeFindingsRequestFingerprint(req)
		inFlightKey = auditID + "\x00" + opKey

		entry, owner := fc.acquireInFlight(inFlightKey)
		if !owner {
			select {
			case <-entry.done:
				if entry.err != nil {
					return nil, entry.err
				}
				if entry.resp != nil {
					cp := *entry.resp
					cp.Replayed = true
					return &cp, nil
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		var outResp *transport.FindingsResponse
		var outErr error
		defer func() {
			fc.releaseInFlight(inFlightKey, entry, outResp, outErr)
		}()

		resp, rerr := fc.validateFindingsInner(ctx, auditID, sess, req, detailMode, opKey, idempFP)
		outResp = resp
		outErr = rerr
		return resp, rerr
	}

	return fc.validateFindingsInner(ctx, auditID, sess, req, detailMode, "", "")
}

func (fc *findingsCoordinator) validateFindingsInner(
	ctx context.Context,
	auditID string,
	sess *persistence.Session,
	req transport.FindingsRequest,
	detailMode string,
	opKey string,
	idempFP string,
) (*transport.FindingsResponse, error) {
	preCS, err := fc.loadAndLazyIngest(auditID, sess)
	if err != nil {
		return nil, err
	}

	if opKey != "" {
		if prev, exists := preCS.AppliedOpIDs[opKey]; exists {
			if prev.RequestFingerprint != idempFP {
				return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(req.IdempotencyKey))
			}
			findingsOut := collab.FilterFindings(preCS.Enrichments, "", "", "", "")
			var evList []types.EvidenceReference
			if detailMode == "full" {
				evList = cloneEvidenceSlice(preCS.Evidence)
			}
			return &transport.FindingsResponse{
				AuditID:            auditID,
				CollaborationState: preCS.CollaborationState,
				Findings:           findingsOut,
				Evidence:           evList,
				Replayed:           true,
			}, nil
		}
	}

	if preCS.ActiveAttempt != nil {
		return nil, fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, preCS.ActiveAttempt.AttemptID, preCS.ActiveAttempt.Kind)
	}
	preState := preCS.CollaborationState
	if err := validateCollabTransitionPath(preState, types.CollabVerificationRunning); err != nil {
		return nil, err
	}

	var targetIDs []string
	if len(req.FindingIDs) > 0 {
		targetIDs, err = resolveAndValidateFindingIDs(req.FindingIDs, preCS.Enrichments)
		if err != nil {
			return nil, err
		}
	} else {
		for cid := range preCS.Enrichments {
			targetIDs = append(targetIDs, cid)
		}
		sort.Strings(targetIDs)
	}
	if len(targetIDs) == 0 {
		return nil, errors.New("no findings found to validate")
	}

	ws := session.ResolveSessionWorkspace(sess)
	if ws == "" {
		return nil, fmt.Errorf("audit %s has no workspace_path for server-side verification", auditID)
	}
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		return nil, err
	}
	sb, trustedCmds, warnings, err := buildWorkspaceSandbox(normWS, sess.AuditType, fc.cfg)
	if err != nil {
		return nil, err
	}

	// Ensure collab/<auditID>.json exists before claiming attempt.
	if _, uerr := fc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		ensureCollabInitializedWithSession(st, sess, time.Now().UTC())
		return nil
	}); uerr != nil {
		return nil, uerr
	}

	claimedCS, attemptID, cerr := fc.collab.ClaimCollabAttempt(auditID, types.CollabAttemptValidate, "", "", types.CollabVerificationRunning)
	if cerr != nil {
		return nil, cerr
	}

	released := false
	failMsg := "evidence validation aborted"
	defer func() {
		if released {
			return
		}
		restoreState := preState
		if restoreState == "" || !restoreState.IsValid() {
			restoreState = types.CollabFindingsAvailable
		}
		_, _ = fc.collab.ReleaseCollabAttempt(auditID, attemptID, "failed", failMsg, func(st *persistence.CollabState) error {
			if st.CollaborationState == types.CollabVerificationRunning {
				st.CollaborationState = restoreState
			}
			return nil
		})
	}()

	snapshotSHA, _ := sb.HashWorkspaceTree()
	if snapshotSHA == "" {
		snapshotSHA = strings.TrimSpace(sess.VerifiedHeadSHA)
	}

	verifyRes := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
		Sandbox:         sb,
		SnapshotSHA:     snapshotSHA,
		FindingIDs:      targetIDs,
		Enrichments:     claimedCS.Enrichments,
		TrustedCommands: trustedCmds,
		CommandIDs:      req.VerifyCommands,
		CreatedBy:       "internal-verifier",
		Now:             time.Now().UTC(),
	})
	warnings = appendUniqueWarnings(warnings, verifyRes.Warnings...)

	if err := ctx.Err(); err != nil {
		failMsg = err.Error()
		return nil, err
	}

	finalCS, relErr := fc.collab.ReleaseCollabAttempt(auditID, attemptID, "completed", "", func(st *persistence.CollabState) error {
		commitNow := time.Now().UTC()
		if len(verifyRes.NewEvidence) > 0 {
			seenEv := make(map[string]bool, len(st.Evidence))
			for _, ev := range st.Evidence {
				seenEv[ev.ID] = true
			}
			for _, ev := range verifyRes.NewEvidence {
				if !seenEv[ev.ID] {
					st.Evidence = append(st.Evidence, ev)
					seenEv[ev.ID] = true
				}
			}
		}
		if len(verifyRes.UpdatedEnrichments) > 0 {
			if st.Enrichments == nil {
				st.Enrichments = map[string]types.FindingEnrichment{}
			}
			for _, cid := range targetIDs {
				if updatedEnr, ok := verifyRes.UpdatedEnrichments[cid]; ok {
					st.Enrichments[cid] = updatedEnr
				}
			}
		}

		stalledSettled := false
		for i := range st.Threads {
			if st.Threads[i].Status == types.ThreadStalled {
				next, _ := collab.EvaluateStalledOutcome(st.Threads[i].FindingIDs, st.Enrichments, st.Evidence)
				if next == types.CollabDecisionPending {
					st.PendingDecisionThreadIDs = appendUniqueOrderedString(st.PendingDecisionThreadIDs, st.Threads[i].ID)
					stalledSettled = true
				}
			}
		}

		nextState := types.CollabFindingsAvailable
		if stalledSettled || preState == types.CollabDecisionPending || len(st.PendingDecisionThreadIDs) > 0 {
			nextState = types.CollabDecisionPending
		}
		if err := collab.ValidateTransition(st.CollaborationState, nextState); err != nil {
			return err
		}
		st.CollaborationState = nextState
		st.UnresolvedReason = ""

		if opKey != "" {
			if st.AppliedOpIDs == nil {
				st.AppliedOpIDs = map[string]types.OpReceipt{}
			}
			st.AppliedOpIDs[opKey] = types.OpReceipt{
				Key:                opKey,
				RequestFingerprint: idempFP,
				ResourceID:         attemptID,
				Status:             "applied",
				RecordedAt:         commitNow,
			}
		}
		return nil
	})
	released = true
	if relErr != nil {
		return nil, relErr
	}

	validatedFindings := make([]types.FindingEnrichment, 0, len(targetIDs))
	for _, cid := range targetIDs {
		if enr, ok := finalCS.Enrichments[cid]; ok {
			validatedFindings = append(validatedFindings, cloneFindingEnrichment(enr))
		}
	}
	var outEvidence []types.EvidenceReference
	if detailMode == "full" {
		outEvidence = cloneEvidenceSlice(finalCS.Evidence)
	} else {
		outEvidence = cloneEvidenceSlice(verifyRes.NewEvidence)
	}

	nextAction := "Inspect validation_state per finding and proceed to verify_discuss or verify_decide."
	if finalCS.CollaborationState == types.CollabDecisionPending {
		nextAction = "Stalled/pending thread evidence is settled; record engineering decision via verify_decide."
	}

	return &transport.FindingsResponse{
		AuditID:            auditID,
		CollaborationState: finalCS.CollaborationState,
		Findings:           validatedFindings,
		Evidence:           outEvidence,
		NextAction:         nextAction,
		Warnings:           warnings,
	}, nil
}

func collectFindingEvidence(canonicalID string, enr types.FindingEnrichment, allEvidence []types.EvidenceReference) []types.EvidenceReference {
	refSet := make(map[string]bool, len(enr.EvidenceRefs))
	for _, id := range enr.EvidenceRefs {
		if strings.TrimSpace(id) != "" {
			refSet[id] = true
		}
	}
	var out []types.EvidenceReference
	for _, ev := range allEvidence {
		if refSet[ev.ID] || slices.Contains(ev.FindingIDs, canonicalID) {
			cp := ev
			cp.FindingIDs = slices.Clone(ev.FindingIDs)
			cp.Command = slices.Clone(ev.Command)
			out = append(out, cp)
		}
	}
	return out
}

func cloneFindingEnrichment(in types.FindingEnrichment) types.FindingEnrichment {
	cp := in
	cp.EvidenceRefs = slices.Clone(in.EvidenceRefs)
	cp.AffectedFiles = slices.Clone(in.AffectedFiles)
	cp.ReproductionSteps = slices.Clone(in.ReproductionSteps)
	return cp
}

func cloneEvidenceSlice(in []types.EvidenceReference) []types.EvidenceReference {
	if in == nil {
		return nil
	}
	out := make([]types.EvidenceReference, len(in))
	for i, ev := range in {
		cp := ev
		cp.FindingIDs = slices.Clone(ev.FindingIDs)
		cp.Command = slices.Clone(ev.Command)
		out[i] = cp
	}
	return out
}

func computeFindingsRequestFingerprint(req transport.FindingsRequest) string {
	canonical := transport.FindingsRequest{
		Action:           strings.ToLower(strings.TrimSpace(req.Action)),
		AuditID:          strings.TrimSpace(req.AuditID),
		FindingID:        strings.TrimSpace(req.FindingID),
		FindingIDs:       emptyToNil(req.FindingIDs),
		Severity:         strings.ToUpper(strings.TrimSpace(req.Severity)),
		Category:         strings.TrimSpace(req.Category),
		RequirementClass: strings.ToUpper(strings.TrimSpace(req.RequirementClass)),
		ValidationState:  strings.ToUpper(strings.TrimSpace(req.ValidationState)),
		VerifyCommands:   emptyToNil(req.VerifyCommands),
		// Detail and IdempotencyKey excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}
