package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type decisionCoordinator struct {
	cfg         *config.Config
	store       *session.Store
	collab      *session.CollabStore
	knowledge   *session.KnowledgeStore
	sessionsDir string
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

func (dc *decisionCoordinator) setKnowledgeIntegration(cfg *config.Config, knowledgeStore *session.KnowledgeStore, sessionsDir string) {
	if dc == nil {
		return
	}
	dc.cfg = cfg
	dc.knowledge = knowledgeStore
	dc.sessionsDir = strings.TrimSpace(sessionsDir)
}

func (dc *decisionCoordinator) effectiveSessionsDir() string {
	if dc != nil && strings.TrimSpace(dc.sessionsDir) != "" {
		return dc.sessionsDir
	}
	if dc != nil && dc.store != nil {
		return filepath.Dir(dc.store.SessionPath("probe"))
	}
	return session.DefaultSessionsDir()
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
		resp := buildDecideResponse(auditID, cs, nil, cs.Decisions, detailMode, false, nil)
		resp.Freshness = dc.evaluateAuditDecisionsFreshness(sess, cs.Decisions)
		if len(cs.Decisions) > 0 {
			latest := cs.Decisions[len(cs.Decisions)-1]
			resp.DecisionBrief = buildDecisionBrief(cs, &latest, latest.ThreadID, deriveAppliedProposalDispositions(latest, cs.Decisions, cs.Proposals))
		} else if len(cs.Proposals) > 0 {
			resp.DecisionBrief = buildDecisionBrief(cs, nil, "", nil)
		}
		return resp, nil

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
				cp := types.CloneDecisionRecord(rec)
				resp := buildDecideResponse(auditID, cs, &cp, nil, detailMode, false, nil)
				resp.Freshness = dc.evaluateAuditDecisionsFreshnessForTargets(sess, []types.DecisionRecord{cp}, cs.Decisions)
				resp.DecisionBrief = buildDecisionBrief(cs, &cp, cp.ThreadID, deriveAppliedProposalDispositions(cp, cs.Decisions, cs.Proposals))
				return resp, nil
			}
		}
		return nil, fmt.Errorf("decision %q not found in audit %s", decID, auditID)

	case "record":
		return dc.recordDecision(ctx, auditID, sess, req, detailMode)

	default:
		return nil, fmt.Errorf("unsupported verify_decide action %q (expected record|list|get)", req.Action)
	}
}

func ensureLiveSessionInStore(store *session.Store, auditID string) error {
	if store == nil {
		return errors.New("session store is not initialized")
	}
	if _, err := store.LoadArtifactFree(auditID); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("audit %s is no longer active in live store (archived or deleted): %w", auditID, err)
		}
		return fmt.Errorf("verify live audit %s: %w", auditID, err)
	}
	return nil
}

func claimCollabAttemptIfLive(
	store *session.Store,
	collabStore *session.CollabStore,
	auditID string,
	kind types.CollabAttemptKind,
	threadID, taskID string,
	activeState types.CollaborationState,
) (*persistence.CollabState, string, error) {
	if store == nil {
		return nil, "", errors.New("session store is not initialized")
	}
	if collabStore == nil {
		return nil, "", errors.New("collaboration store is not initialized")
	}
	var (
		claimed   *persistence.CollabState
		attemptID string
	)
	err := store.WithAuditLock(auditID, func() error {
		if err := ensureLiveSessionInStore(store, auditID); err != nil {
			return err
		}
		var cerr error
		claimed, attemptID, cerr = collabStore.ClaimCollabAttempt(auditID, kind, threadID, taskID, activeState)
		return cerr
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", fmt.Errorf("audit %s is no longer active in live store (archived or deleted): %w", auditID, err)
		}
		return nil, "", err
	}
	return claimed, attemptID, nil
}

func (dc *decisionCoordinator) loadOrDeriveCollab(auditID string, sess *persistence.Session, allowUncreated bool) (*persistence.CollabState, error) {
	cs, err := dc.collab.Load(auditID)
	if err == nil && cs != nil {
		_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
		if hasFindings && !hasReviewerEnrichments(cs.Enrichments) {
			updated, uerr := dc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
				if err := ensureLiveSessionInStore(dc.store, auditID); err != nil {
					return err
				}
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
			if err := ensureLiveSessionInStore(dc.store, auditID); err != nil {
				return err
			}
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

	// Normalize ProposalDispositions ONCE before idempotency fingerprinting, contract capture,
	// and validation/persistence so conflicting raw keys fail closed deterministically (F-005).
	normDispositions, nerr := types.NormalizeProposalDispositions(req.ProposalDispositions)
	if nerr != nil {
		return nil, nerr
	}
	if len(req.ProposalDispositions) > 0 {
		rawKeys := make([]string, 0, len(req.ProposalDispositions))
		for k := range req.ProposalDispositions {
			rawKeys = append(rawKeys, k)
		}
		sort.Strings(rawKeys)
		for _, k := range rawKeys {
			cleanID := strings.TrimSpace(k)
			if cleanID == "" {
				return nil, errors.New("proposal_dispositions cannot contain an empty proposal_id")
			}
			if strings.TrimSpace(req.ProposalDispositions[k]) == "" {
				return nil, fmt.Errorf("invalid proposal disposition %q for proposal %q (expected ACCEPTED|REJECTED|SUPERSEDED|PROPOSED|COUNTERED)", req.ProposalDispositions[k], cleanID)
			}
		}
	}
	req.ProposalDispositions = normDispositions

	if err := validateAlternativeEvaluation(req.Evaluation); err != nil {
		return nil, err
	}
	normRejectedReasons, rerr := types.NormalizeStringMapTrimmed(req.RejectedAlternativeReasons, "rejected_alternative_reasons")
	if rerr != nil {
		return nil, rerr
	}
	req.RejectedAlternativeReasons = normRejectedReasons
	normAcceptedReasons, aerr := types.NormalizeStringMapTrimmed(req.AcceptedRecommendationReasons, "accepted_recommendation_reasons")
	if aerr != nil {
		return nil, aerr
	}
	req.AcceptedRecommendationReasons = normAcceptedReasons
	req.AcceptedRecommendations = types.NormalizeStringSliceTrimmedUnique(req.AcceptedRecommendations)

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	opKey := ""
	idempFP := ""
	if idempKey != "" {
		opKey = "decide:" + idempKey
		idempFP = computeDecideRequestFingerprint(req)
	}

	// Capture live workspace snapshot SHA, typed snapshot format, and live-bytes contract/requirement/code
	// baselines cleanly BEFORE acquiring collab.lock strictly via policy-bound sandbox (F-005, F-008).
	capture := dc.captureSessionLiveSnapshotAndContracts(auditID, sess, req)

	var (
		recorded            *types.DecisionRecord
		replayed            bool
		appliedDispositions map[string]string
		warnings            []string
	)

	updatedCS, err := dc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if err := ensureLiveSessionInStore(dc.store, auditID); err != nil {
			return err
		}
		if opKey != "" {
			if prev, exists := st.AppliedOpIDs[opKey]; exists {
				if prev.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, idempKey)
				}
				for _, existing := range st.Decisions {
					if existing.ID == prev.ResourceID {
						cp := types.CloneDecisionRecord(existing)
						recorded = &cp
						appliedDispositions = deriveAppliedProposalDispositions(existing, st.Decisions, st.Proposals)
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

		validatedDispositions, derr := validateProposalDispositions(req.ProposalDispositions, st.Proposals)
		if derr != nil {
			return derr
		}

		rec, berr := collab.BuildDecisionRecord(collab.DecisionInput{
			AuditID:                       auditID,
			ThreadID:                      threadID,
			FindingIDs:                    resolvedFindingIDs,
			ProposalIDs:                   req.ProposalIDs,
			ProposalDispositions:          validatedDispositions,
			Outcome:                       req.Outcome,
			Rationale:                     req.Rationale,
			AcceptedRisks:                 req.AcceptedRisks,
			AcceptedRecommendations:       req.AcceptedRecommendations,
			AcceptedRecommendationReasons: req.AcceptedRecommendationReasons,
			RejectedAlternatives:          req.RejectedAlternatives,
			RejectedAlternativeReasons:    req.RejectedAlternativeReasons,
			SnapshotSHA:                   capture.snapshotSHA,
			SnapshotFormat:                capture.snapshotFormat,
			ContractBaseline:              capture.contractBaseline,
			RequirementBaseline:           capture.requirementBaseline,
			RequirementBaselineCaptured:   capture.requirementBaselineCaptured,
			CodeInventorySHA256:           capture.codeInventorySHA256,
			Evaluation:                    req.Evaluation,
			SupersedesDecisionID:          req.SupersedesDecisionID,
			Author:                        req.Author,
			Now:                           now,
		}, st.Decisions)
		if berr != nil {
			return berr
		}

		// Synchronize linked proposal statuses via explicit disposition table (F-006).
		// Never guess partial acceptance from ProposalIDs list order.
		var syncWarns []string
		appliedDispositions, syncWarns = applyDecisionProposalDispositions(st, rec, validatedDispositions)
		warnings = append(warnings, capture.warnings...)
		warnings = append(warnings, syncWarns...)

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

		cp := types.CloneDecisionRecord(rec)
		recorded = &cp
		return nil
	})
	if err != nil {
		return nil, err
	}

	// Best-effort knowledge graph indexing STRICTLY AFTER collab.lock release (INV-1 + lock ordering).
	if !replayed && recorded != nil && updatedCS != nil {
		ws := session.ResolveSessionWorkspace(sess)
		dc.indexCommittedDecisionInKnowledgeGraph(ws, sess, updatedCS, *recorded)
	}

	var listOut []types.DecisionRecord
	if detailMode == "full" && updatedCS != nil {
		listOut = cloneDecisionRecords(updatedCS.Decisions)
	}
	resp := buildDecideResponse(auditID, updatedCS, recorded, listOut, detailMode, replayed, warnings)
	if recorded != nil {
		resp.DecisionBrief = buildDecisionBrief(updatedCS, recorded, recorded.ThreadID, appliedDispositions)
		if updatedCS != nil {
			resp.Freshness = dc.evaluateAuditDecisionsFreshness(sess, updatedCS.Decisions)
		} else {
			resp.Freshness = dc.evaluateAuditDecisionsFreshness(sess, []types.DecisionRecord{*recorded})
		}
	}
	return resp, nil
}

type decisionCandidatePathResolver struct {
	resolveFindingIDs             func([]string) []string
	resolveEvidencePaths          func([]string) []string
	markMissingProposalUnresolved bool
}

func isInlineCitationRef(raw string) bool {
	trimmed := strings.Trim(strings.TrimSpace(raw), "`\"'")
	trimmed = strings.TrimSpace(trimmed)
	low := strings.ToLower(trimmed)
	return low == "inline" || strings.HasPrefix(low, "inline:")
}

func isStructuredEvidenceIDRef(raw string) bool {
	trimmed := strings.Trim(strings.TrimSpace(raw), "`\"'")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" || strings.ContainsAny(trimmed, "/\\ \t\r\n") {
		return false
	}
	low := strings.ToLower(trimmed)
	return (strings.HasPrefix(low, "ev_") && len(low) > len("ev_")) ||
		(strings.HasPrefix(low, "evd_") && len(low) > len("evd_"))
}

// resolveCollabEvidenceRefPaths resolves evidence references against evByID.
// When preserveUnresolved is true (used for decision finding/proposal evidence citations),
// non-file or unknown evidence refs are preserved (with dangling structured evidence IDs
// mapped to "inline:unresolved") so strict decision validators fail closed. When
// preserveUnresolved is false (used for standalone FindingEnrichment cross-session refs),
// plain prose / unknown refs are ignored unless explicitly marked inline:....
func resolveCollabEvidenceRefPaths(
	refs []string,
	evByID map[string]types.EvidenceReference,
	preserveUnresolved bool,
) []string {
	var out []string
	for _, ref := range refs {
		trimmed := strings.TrimSpace(ref)
		if trimmed == "" {
			continue
		}
		if ev, ok := evByID[trimmed]; ok {
			if p := strings.TrimSpace(ev.Path); p != "" {
				out = append(out, p)
			} else if ev.Kind == types.EvidenceFileSpan {
				out = append(out, "inline:unresolved")
			} else if preserveUnresolved && ev.Kind != types.EvidenceVerifyCommand && ev.Kind != types.EvidenceReviewRound {
				out = append(out, "inline:unresolved")
			}
			continue
		}
		if preserveUnresolved {
			if isStructuredEvidenceIDRef(trimmed) {
				out = append(out, "inline:unresolved")
			} else {
				out = append(out, trimmed)
			}
			continue
		}
		if isInlineCitationRef(trimmed) {
			out = append(out, trimmed)
		}
	}
	return out
}

// buildDecisionCandidatePathResolver builds the single shared strict citation resolver
// used across immediate KG decision indexing, sync backfill, and artifact-free queries.
func buildDecisionCandidatePathResolver(
	sess *persistence.Session,
	cs *persistence.CollabState,
) *decisionCandidatePathResolver {
	evByID := map[string]types.EvidenceReference{}
	evStrictPathsByFinding := map[string][]string{}
	if cs != nil {
		for _, ev := range cs.Evidence {
			id := strings.TrimSpace(ev.ID)
			if id != "" {
				evByID[id] = ev
			}
			var evPath string
			if p := strings.TrimSpace(ev.Path); p != "" {
				evPath = p
			} else if ev.Kind != types.EvidenceVerifyCommand && ev.Kind != types.EvidenceReviewRound {
				evPath = "inline:unresolved"
			}
			if evPath == "" {
				continue
			}
			for _, fid := range ev.FindingIDs {
				fid = strings.TrimSpace(fid)
				if fid != "" {
					evStrictPathsByFinding[fid] = append(evStrictPathsByFinding[fid], evPath)
				}
			}
		}
	}
	sessLocByFindingID := collectSessionFindingLocations(sess)

	enrPathsByAnyID := map[string][]string{}
	if cs != nil && len(cs.Enrichments) > 0 {
		enrKeys := make([]string, 0, len(cs.Enrichments))
		for k := range cs.Enrichments {
			enrKeys = append(enrKeys, k)
		}
		slices.Sort(enrKeys)
		enrPathsByAnyID = make(map[string][]string, len(cs.Enrichments)*2)
		for _, key := range enrKeys {
			enr := cs.Enrichments[key]
			fid := strings.TrimSpace(enr.FindingID)
			if fid == "" {
				continue
			}
			rawID := strings.TrimSpace(enr.Lineage.RawID)
			dispID := strings.TrimSpace(enr.Lineage.DisplayID)
			var paths []string
			paths = append(paths, enr.AffectedFiles...)
			if loc := strings.TrimSpace(enr.Lineage.ClaimLocation); loc != "" {
				paths = append(paths, loc)
			}
			paths = append(paths, resolveCollabEvidenceRefPaths(enr.EvidenceRefs, evByID, true)...)
			paths = append(paths, evStrictPathsByFinding[fid]...)
			if rawID != "" && rawID != fid {
				paths = append(paths, evStrictPathsByFinding[rawID]...)
			}
			if dispID != "" && dispID != fid && dispID != rawID {
				paths = append(paths, evStrictPathsByFinding[dispID]...)
			}
			if len(paths) == 0 {
				if loc := sessLocByFindingID[fid]; loc != "" {
					paths = append(paths, loc)
				} else if loc := sessLocByFindingID[rawID]; loc != "" {
					paths = append(paths, loc)
				}
			}
			enrPathsByAnyID[fid] = paths
			if rawID != "" && rawID != fid {
				enrPathsByAnyID[rawID] = append(enrPathsByAnyID[rawID], paths...)
			}
			if dispID != "" && dispID != fid && dispID != rawID {
				enrPathsByAnyID[dispID] = append(enrPathsByAnyID[dispID], paths...)
			}
		}
	}

	resolveFindingIDs := func(findingIDs []string) []string {
		var out []string
		for _, fid := range findingIDs {
			fid = strings.TrimSpace(fid)
			if fid == "" {
				continue
			}
			if ps, ok := enrPathsByAnyID[fid]; ok {
				if len(ps) == 0 {
					out = append(out, "inline:unresolved")
				} else {
					out = append(out, ps...)
				}
				continue
			}
			var fallback []string
			if loc := sessLocByFindingID[fid]; loc != "" {
				fallback = append(fallback, loc)
			}
			if ps := evStrictPathsByFinding[fid]; len(ps) > 0 {
				fallback = append(fallback, ps...)
			}
			if len(fallback) > 0 {
				out = append(out, fallback...)
				continue
			}
			out = append(out, "inline:unresolved")
		}
		return out
	}

	resolveProposalEvidencePaths := func(refs []string) []string {
		return resolveCollabEvidenceRefPaths(refs, evByID, true)
	}

	return &decisionCandidatePathResolver{
		resolveFindingIDs:             resolveFindingIDs,
		resolveEvidencePaths:          resolveProposalEvidencePaths,
		markMissingProposalUnresolved: true,
	}
}

// collectDecisionTaskAffectedPaths validates each task.AffectedFiles entry for tasks bound
// to decID individually against sb so planned-but-uncreated in-workspace files do not cause
// strict validation to reject existing linked paths, while preserving strict containment,
// denylist, and non-regular file fail-closed checks.
func collectDecisionTaskAffectedPaths(sb *sandbox.Sandbox, cs *persistence.CollabState, decID string) []string {
	if cs == nil || decID == "" {
		return nil
	}
	seen := make(map[string]struct{})
	var out []string
	for _, task := range cs.Tasks {
		if strings.TrimSpace(task.DecisionID) != decID {
			continue
		}
		for _, af := range task.AffectedFiles {
			trimmed := strings.TrimSpace(af)
			if trimmed == "" {
				continue
			}
			cand := intel.ParseCitationPath(trimmed)
			if cand == "" {
				out = append(out, trimmed)
				continue
			}
			if sb != nil {
				absPath, relSlash, missingOnDisk, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
				if err != nil {
					out = append(out, cand)
					continue
				}
				relNorm := filepath.ToSlash(relSlash)
				if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) || sb.IsSensitivePath(cand) {
					out = append(out, cand)
					continue
				}
				if missingOnDisk {
					continue
				}
				info, lerr := os.Lstat(absPath)
				if lerr != nil {
					if errors.Is(lerr, os.ErrNotExist) {
						continue
					}
					out = append(out, cand)
					continue
				}
				if !info.Mode().IsRegular() {
					out = append(out, cand)
					continue
				}
				cand = relNorm
			}
			if _, dup := seen[cand]; dup {
				continue
			}
			seen[cand] = struct{}{}
			out = append(out, cand)
		}
	}
	return out
}

// linkedProposalIDs returns the sorted, deduplicated union of ProposalIDs and
// ProposalDispositions keys so baseline capture, KG projection, and supersession
// treat disposition-linked proposals identically to ProposalIDs.
func linkedProposalIDs(proposalIDs []string, dispositions map[string]string) []string {
	if len(proposalIDs) == 0 && len(dispositions) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(proposalIDs)+len(dispositions))
	out := make([]string, 0, len(proposalIDs)+len(dispositions))
	for _, raw := range proposalIDs {
		pid := strings.TrimSpace(raw)
		if pid == "" {
			continue
		}
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}
		out = append(out, pid)
	}
	for raw := range dispositions {
		pid := strings.TrimSpace(raw)
		if pid == "" {
			continue
		}
		if _, dup := seen[pid]; dup {
			continue
		}
		seen[pid] = struct{}{}
		out = append(out, pid)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

// collectDecisionCandidatePaths extracts strictly structured candidate paths from a committed
// DecisionRecord's findings, proposals, threads, and decision-bound tasks; unverified free-text
// Rationale is never inspected.
func collectDecisionCandidatePaths(cs *persistence.CollabState, dec types.DecisionRecord) []string {
	return collectDecisionCandidatePathsWithSandbox(nil, cs, dec, nil)
}

func collectDecisionCandidatePathsWithSandbox(
	sb *sandbox.Sandbox,
	cs *persistence.CollabState,
	dec types.DecisionRecord,
	resolver *decisionCandidatePathResolver,
) []string {
	if cs == nil {
		return nil
	}
	if resolver == nil {
		resolver = buildDecisionCandidatePathResolver(nil, cs)
	}
	seen := make(map[string]struct{})
	var out []string
	addRawPath := func(raw string) {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return
		}
		cand := intel.ParseCitationPath(trimmed)
		if cand == "" {
			// Preserve non-empty unresolved finding/evidence/proposal locations (e.g., "inline:plan",
			// "inline:unresolved") so strict resolvers (resolveAndFilterPathsStrict) fail closed
			// instead of silently dropping them when sibling file-backed citations exist.
			cand = trimmed
		}
		if _, dup := seen[cand]; dup {
			return
		}
		seen[cand] = struct{}{}
		out = append(out, cand)
	}
	addResolvedSlice := func(paths []string) {
		for _, p := range paths {
			addRawPath(p)
		}
	}
	addFindingIDs := func(findingIDs []string) {
		if resolver != nil && resolver.resolveFindingIDs != nil {
			addResolvedSlice(resolver.resolveFindingIDs(findingIDs))
			return
		}
		for _, fid := range findingIDs {
			fid = strings.TrimSpace(fid)
			if fid == "" {
				continue
			}
			enr, ok := cs.Enrichments[fid]
			if !ok {
				continue
			}
			for _, af := range enr.AffectedFiles {
				addRawPath(af)
			}
			if loc := strings.TrimSpace(enr.Lineage.ClaimLocation); loc != "" {
				addRawPath(loc)
			}
		}
	}

	addFindingIDs(dec.FindingIDs)

	linkedProps := linkedProposalIDs(dec.ProposalIDs, dec.ProposalDispositions)
	if len(linkedProps) > 0 && (len(cs.Proposals) > 0 || (resolver != nil && resolver.markMissingProposalUnresolved)) {
		propByID := make(map[string]types.TechnicalProposal, len(cs.Proposals))
		for _, p := range cs.Proposals {
			propByID[p.ID] = p
		}
		for _, pid := range linkedProps {
			p, ok := propByID[pid]
			if !ok {
				if resolver != nil && resolver.markMissingProposalUnresolved {
					addResolvedSlice([]string{"inline:unresolved"})
				}
				continue
			}
			for _, af := range p.AffectedFiles {
				addRawPath(af)
			}
			if resolver != nil && resolver.resolveEvidencePaths != nil {
				addResolvedSlice(resolver.resolveEvidencePaths(p.EvidenceRefs))
			}
		}
	}

	if len(dec.FindingIDs) == 0 && len(linkedProps) == 0 && strings.TrimSpace(dec.ThreadID) != "" {
		if idx := findThreadIdxByID(cs.Threads, strings.TrimSpace(dec.ThreadID)); idx >= 0 {
			addFindingIDs(cs.Threads[idx].FindingIDs)
		}
	}

	// Also link validated task.AffectedFiles for tasks explicitly bound to this decision
	// (e.g. option_selection architectural decisions or deferred follow-up improvement tasks
	// that have no blocking findings, preserving INV-10 without parsing free-text rationale).
	decID := strings.TrimSpace(dec.ID)
	if decID != "" {
		for _, p := range collectDecisionTaskAffectedPaths(sb, cs, decID) {
			if _, dup := seen[p]; dup {
				continue
			}
			seen[p] = struct{}{}
			out = append(out, p)
		}
	}

	return out
}

// indexCommittedDecisionInKnowledgeGraph performs best-effort CAS indexing of a committed
// DecisionRecord into an already-synced KnowledgeStore without holding collab.lock or
// creating store directories/locks when no knowledge graph record exists.
func (dc *decisionCoordinator) indexCommittedDecisionInKnowledgeGraph(
	ws string,
	sess *persistence.Session,
	cs *persistence.CollabState,
	committedDec types.DecisionRecord,
) {
	if dc == nil || dc.knowledge == nil || strings.TrimSpace(ws) == "" || cs == nil {
		return
	}
	resolver := buildDecisionCandidatePathResolver(sess, cs)
	if len(collectDecisionCandidatePathsWithSandbox(nil, cs, committedDec, resolver)) == 0 {
		return
	}
	sessionsDir := dc.effectiveSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessionsDir); err != nil {
		return
	}
	pol, err := config.ResolveWorkspacePolicyStrict(dc.cfg, ws)
	if err != nil || pol == nil {
		return
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil || sb == nil {
		return
	}
	candidatePaths := collectDecisionCandidatePathsWithSandbox(sb, cs, committedDec, resolver)
	if len(candidatePaths) == 0 {
		return
	}

	const maxAttempts = 3
	for attempt := 0; attempt < maxAttempts; attempt++ {
		rec, lerr := dc.knowledge.Load(pol.WorkspaceHash)
		if lerr != nil || rec == nil || rec.Graph == nil {
			return
		}
		graphCopy := types.CloneProjectKnowledgeGraph(*rec.Graph)
		if !intel.UpsertDecisionInGraph(&graphCopy, sb, committedDec, candidatePaths, time.Now().UTC()) {
			return
		}
		_, cerr := dc.knowledge.CommitGraphCAS(pol.WorkspaceHash, pol.CanonicalWorkspace, rec.Generation, &graphCopy)
		if cerr == nil {
			return
		}
		if errors.Is(cerr, session.ErrKnowledgeGenerationMismatch) {
			continue
		}
		return
	}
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
	sha, _ := captureSessionLiveSnapshotWithFormat(nil, sess)
	return sha
}

func captureSessionLiveSnapshotWithFormat(cfg *config.Config, sess *persistence.Session) (string, string) {
	if sess == nil {
		return "", ""
	}
	ws := session.ResolveSessionWorkspace(sess)
	if ws != "" {
		if sb, err := openSessionSandboxReadOnly(cfg, ws); err == nil && sb != nil {
			if treeSHA, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); herr == nil && strings.TrimSpace(treeSHA) != "" {
				return strings.TrimSpace(treeSHA), "workspace_fingerprint_v2"
			}
		}
	}
	if head := strings.TrimSpace(sess.VerifiedHeadSHA); head != "" {
		return head, "git_head_sha"
	}
	return "", ""
}

func openSessionSandboxReadOnly(cfg *config.Config, ws string) (*sandbox.Sandbox, error) {
	if strings.TrimSpace(ws) == "" {
		return nil, errors.New("workspace path is empty")
	}
	pol, err := config.ResolveWorkspacePolicyStrict(cfg, ws)
	if err != nil || pol == nil {
		if err == nil {
			err = errors.New("workspace policy unavailable")
		}
		return nil, err
	}
	sb, sberr := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if sberr != nil || sb == nil {
		if sberr == nil {
			sberr = errors.New("sandbox creation failed")
		}
		return nil, sberr
	}
	return sb, nil
}

type decisionBaselineCapture struct {
	snapshotSHA                 string
	snapshotFormat              string
	contractBaseline            []types.DecisionContractSignature
	requirementBaseline         []types.DecisionContractSignature
	requirementBaselineCaptured bool
	codeInventorySHA256         string
	warnings                    []string
}

func (dc *decisionCoordinator) captureSessionLiveSnapshotAndContracts(
	auditID string,
	sess *persistence.Session,
	req transport.DecideRequest,
) decisionBaselineCapture {
	var out decisionBaselineCapture
	if sess == nil {
		return out
	}
	ws := session.ResolveSessionWorkspace(sess)
	sb, sberr := openSessionSandboxReadOnly(dc.cfg, ws)
	if sberr != nil || sb == nil {
		if head := strings.TrimSpace(sess.VerifiedHeadSHA); head != "" {
			out.snapshotSHA = head
			out.snapshotFormat = "git_head_sha"
		}
		out.warnings = append(out.warnings, fmt.Sprintf("skipped baseline capture: workspace policy resolution failed (%v)", sberr))
		return out
	}

	if treeSHA, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); herr == nil && strings.TrimSpace(treeSHA) != "" {
		out.snapshotSHA = strings.TrimSpace(treeSHA)
		out.snapshotFormat = "workspace_fingerprint_v2"
	} else if head := strings.TrimSpace(sess.VerifiedHeadSHA); head != "" {
		out.snapshotSHA = head
		out.snapshotFormat = "git_head_sha"
	}

	if reqBaseline, rerr := intel.CollectRequirementBaseline(sb, transport.DefaultProjectMaxFiles); rerr == nil {
		out.requirementBaseline = reqBaseline
		out.requirementBaselineCaptured = true
	} else {
		out.warnings = append(out.warnings, fmt.Sprintf("skipped requirement baseline capture: %v", rerr))
	}
	if codeInvSHA, complete, cerr := intel.ComputeCodeInventorySHA256(sb, transport.DefaultProjectMaxFiles); cerr == nil && complete {
		out.codeInventorySHA256 = strings.TrimSpace(codeInvSHA)
	}

	var cs *persistence.CollabState
	if dc.collab != nil {
		cs, _ = dc.collab.LoadArtifactFree(auditID)
	}
	if cs == nil {
		cs = &persistence.CollabState{AuditID: auditID}
	}
	ensureCollabInitializedWithSession(cs, sess, time.Now().UTC())
	resolvedFindingIDs, _ := resolveAndValidateFindingIDs(req.FindingIDs, cs.Enrichments)
	probeDec := types.DecisionRecord{
		AuditID:              auditID,
		ThreadID:             strings.TrimSpace(req.ThreadID),
		FindingIDs:           resolvedFindingIDs,
		ProposalIDs:          req.ProposalIDs,
		ProposalDispositions: req.ProposalDispositions,
	}
	resolver := buildDecisionCandidatePathResolver(sess, cs)
	rawPaths := collectDecisionCandidatePathsWithSandbox(sb, cs, probeDec, resolver)
	if len(rawPaths) == 0 {
		return out
	}

	seen := map[string]struct{}{}
	var baseline []types.DecisionContractSignature
	for _, raw := range rawPaths {
		cand := intel.ParseCitationPath(raw)
		if cand == "" {
			continue
		}
		_, relSlash, missing, err := pathutil.ResolveWorkspacePath(cand, sb.Root(), true)
		if err != nil || missing {
			continue
		}
		relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(strings.TrimSpace(relSlash))), "./")
		if relNorm == "" || relNorm == "." || sb.IsSensitivePath(relNorm) {
			continue
		}
		if _, dup := seen[relNorm]; dup {
			continue
		}
		data, _, _, _, rerr := sb.ReadWorkspaceBytes(relNorm)
		if rerr != nil {
			continue
		}
		seen[relNorm] = struct{}{}
		baseline = append(baseline, intel.ComputeFileContractSignatureFromBytes(relNorm, data))
	}
	sort.Slice(baseline, func(i, j int) bool { return baseline[i].Path < baseline[j].Path })
	out.contractBaseline = baseline
	return out
}

func (dc *decisionCoordinator) evaluateAuditDecisionsFreshness(
	sess *persistence.Session,
	decisions []types.DecisionRecord,
) *types.DecisionFreshnessReport {
	return dc.evaluateAuditDecisionsFreshnessForTargets(sess, decisions, decisions)
}

func (dc *decisionCoordinator) evaluateAuditDecisionsFreshnessForTargets(
	sess *persistence.Session,
	targetDecisions []types.DecisionRecord,
	allDecisions []types.DecisionRecord,
) *types.DecisionFreshnessReport {
	if sess == nil {
		return nil
	}
	if len(allDecisions) == 0 {
		allDecisions = targetDecisions
	}
	ws := session.ResolveSessionWorkspace(sess)
	sb, _ := openSessionSandboxReadOnly(dc.cfg, ws)

	var (
		liveSHA         string
		liveFmt         string
		liveFPv2        string
		liveReqBaseline []types.DecisionContractSignature
		liveReqCaptured bool
		liveCodeInvSHA  string
	)
	if sb != nil {
		if treeSHA, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); herr == nil && strings.TrimSpace(treeSHA) != "" {
			liveSHA = strings.TrimSpace(treeSHA)
			liveFmt = "workspace_fingerprint_v2"
			liveFPv2 = liveSHA
		}
		if rb, rerr := intel.CollectRequirementBaseline(sb, transport.DefaultProjectMaxFiles); rerr == nil {
			liveReqBaseline = rb
			liveReqCaptured = true
		}
		if sha, complete, cerr := intel.ComputeCodeInventorySHA256(sb, transport.DefaultProjectMaxFiles); cerr == nil && complete {
			liveCodeInvSHA = strings.TrimSpace(sha)
		}
	}
	if liveSHA == "" {
		if head := strings.TrimSpace(sess.VerifiedHeadSHA); head != "" {
			liveSHA = head
			liveFmt = "git_head_sha"
		}
	}

	entries := make([]types.DecisionFreshnessStatus, 0, len(targetDecisions))
	for _, rec := range targetDecisions {
		entries = append(entries, intel.EvaluateDecisionFreshnessWithOptions(
			sb,
			rec,
			allDecisions,
			liveFPv2,
			liveReqBaseline,
			liveReqCaptured,
			liveCodeInvSHA,
		))
	}
	return &types.DecisionFreshnessReport{
		LiveCodeAuthoritative: true,
		LiveSnapshotFormat:    liveFmt,
		LiveSnapshotSHA:       liveSHA,
		Entries:               entries,
	}
}

func validateProposalDispositions(
	normalized map[string]string,
	proposals []types.TechnicalProposal,
) (map[string]string, error) {
	if len(normalized) == 0 {
		return nil, nil
	}
	propSet := make(map[string]bool, len(proposals))
	for _, p := range proposals {
		propSet[p.ID] = true
	}
	pids := make([]string, 0, len(normalized))
	for pid := range normalized {
		pids = append(pids, pid)
	}
	sort.Strings(pids)
	out := make(map[string]string, len(normalized))
	for _, cleanID := range pids {
		cleanSt := normalized[cleanID]
		if cleanID == "" {
			return nil, errors.New("proposal_dispositions cannot contain an empty proposal_id")
		}
		if !propSet[cleanID] {
			return nil, fmt.Errorf("proposal_dispositions references unknown proposal %q", cleanID)
		}
		switch cleanSt {
		case "ACCEPTED", "REJECTED", "SUPERSEDED", "PROPOSED", "COUNTERED":
		default:
			return nil, fmt.Errorf("invalid proposal disposition %q for proposal %q (expected ACCEPTED|REJECTED|SUPERSEDED|PROPOSED|COUNTERED)", cleanSt, cleanID)
		}
		out[cleanID] = cleanSt
	}
	return out, nil
}

// decisionAssignedProposalStatus mirrors steps 1 and 2 of applyDecisionProposalDispositions
// to return the normalized proposal status explicitly assigned to pid by dec (or "" if dec
// left pid unchanged).
func decisionAssignedProposalStatus(dec types.DecisionRecord, pid string) string {
	pid = strings.TrimSpace(pid)
	if pid == "" {
		return ""
	}
	if len(dec.ProposalDispositions) > 0 {
		if st, ok := dec.ProposalDispositions[pid]; ok && strings.TrimSpace(st) != "" {
			return strings.ToUpper(strings.TrimSpace(st))
		}
		if norm, err := types.NormalizeProposalDispositions(dec.ProposalDispositions); err == nil {
			if st, ok := norm[pid]; ok && strings.TrimSpace(st) != "" {
				return strings.ToUpper(strings.TrimSpace(st))
			}
		}
	}
	for _, rawPID := range dec.ProposalIDs {
		if strings.TrimSpace(rawPID) != pid {
			continue
		}
		switch dec.Outcome {
		case types.DecisionAccept:
			return "ACCEPTED"
		case types.DecisionReject:
			return "REJECTED"
		default:
			return ""
		}
	}
	return ""
}

// proposalCurrentAcceptorDecisionID traces decisions in recorded chronological order (up to
// excludeDecisionID) to identify which DecisionRecord ID supplied pid's current active
// "ACCEPTED" status, accounting for later explicit dispositions and prior supersessions.
func proposalCurrentAcceptorDecisionID(decisions []types.DecisionRecord, pid, excludeDecisionID string) string {
	pid = strings.TrimSpace(pid)
	if pid == "" {
		return ""
	}
	excludeDecisionID = strings.TrimSpace(excludeDecisionID)
	simStatus := ""
	acceptorID := ""
	for _, dec := range decisions {
		if excludeDecisionID != "" && dec.ID == excludeDecisionID {
			break
		}
		if assigned := decisionAssignedProposalStatus(dec, pid); assigned != "" {
			simStatus = assigned
			if assigned == "ACCEPTED" {
				acceptorID = dec.ID
			} else {
				acceptorID = ""
			}
			continue
		}
		if supID := strings.TrimSpace(dec.SupersedesDecisionID); supID != "" {
			if simStatus == "ACCEPTED" && acceptorID != "" && supID == acceptorID {
				simStatus = "SUPERSEDED"
				acceptorID = ""
			}
		}
	}
	if simStatus != "ACCEPTED" {
		return ""
	}
	return acceptorID
}

func computeDecisionProposalDispositions(
	rec types.DecisionRecord,
	allDecisions []types.DecisionRecord,
	proposals []types.TechnicalProposal,
	explicitDispositions map[string]string,
	liveStatusByID map[string]string,
) (map[string]string, bool) {
	propSet := make(map[string]bool, len(proposals))
	for _, p := range proposals {
		propSet[p.ID] = true
	}
	applied := map[string]string{}

	// 1. Apply validated explicit proposal_dispositions first.
	if norm, err := types.NormalizeProposalDispositions(explicitDispositions); err == nil {
		for pid, status := range norm {
			if propSet[pid] {
				applied[pid] = status
			}
		}
	}

	// 2. Apply explicit outcome-to-disposition table for remaining ProposalIDs.
	partialUnmapped := false
	for _, rawPID := range rec.ProposalIDs {
		pid := strings.TrimSpace(rawPID)
		if pid == "" {
			continue
		}
		if _, alreadySet := applied[pid]; alreadySet {
			continue
		}
		if !propSet[pid] {
			continue
		}
		switch rec.Outcome {
		case types.DecisionAccept:
			applied[pid] = "ACCEPTED"
		case types.DecisionReject:
			applied[pid] = "REJECTED"
		case types.DecisionDefer, types.DecisionNeedsMoreEvidence:
			// Explicitly leave proposal status unchanged.
		case types.DecisionPartialAccept:
			// Never guess which proposal was accepted vs rejected from ProposalIDs order (F-006).
			partialUnmapped = true
		}
	}

	// 3. When superseding a prior decision, mark previously ACCEPTED proposals from that decision
	// as SUPERSEDED only when this decision leaves them unmapped, they are currently ACCEPTED,
	// and the superseded decision is the one that supplied their active ACCEPTED status.
	if supID := strings.TrimSpace(rec.SupersedesDecisionID); supID != "" {
		var superseded *types.DecisionRecord
		for i := range allDecisions {
			if rec.ID != "" && allDecisions[i].ID == rec.ID {
				break
			}
			if allDecisions[i].ID == supID {
				superseded = &allDecisions[i]
				break
			}
		}
		if superseded != nil {
			for _, pid := range linkedProposalIDs(superseded.ProposalIDs, superseded.ProposalDispositions) {
				if _, mapped := applied[pid]; mapped {
					continue
				}
				if !propSet[pid] {
					continue
				}
				if liveStatusByID != nil && liveStatusByID[pid] != "ACCEPTED" {
					continue
				}
				if decisionAssignedProposalStatus(*superseded, pid) != "ACCEPTED" {
					continue
				}
				if proposalCurrentAcceptorDecisionID(allDecisions, pid, rec.ID) != superseded.ID {
					continue
				}
				applied[pid] = "SUPERSEDED"
			}
		}
	}

	if len(applied) == 0 {
		return nil, partialUnmapped
	}
	return applied, partialUnmapped
}

// deriveAppliedProposalDispositions deterministically reconstructs the exact proposal
// dispositions applied when rec was recorded given its preceding history in allDecisions.
func deriveAppliedProposalDispositions(
	rec types.DecisionRecord,
	allDecisions []types.DecisionRecord,
	proposals []types.TechnicalProposal,
) map[string]string {
	applied, _ := computeDecisionProposalDispositions(rec, allDecisions, proposals, rec.ProposalDispositions, nil)
	return applied
}

func applyDecisionProposalDispositions(
	st *persistence.CollabState,
	rec types.DecisionRecord,
	explicitDispositions map[string]string,
) (map[string]string, []string) {
	if st == nil {
		return nil, nil
	}
	propIdxByID := make(map[string]int, len(st.Proposals))
	liveStatusByID := make(map[string]string, len(st.Proposals))
	for i, p := range st.Proposals {
		propIdxByID[p.ID] = i
		liveStatusByID[p.ID] = p.Status
	}
	applied, partialUnmapped := computeDecisionProposalDispositions(rec, st.Decisions, st.Proposals, explicitDispositions, liveStatusByID)
	for pid, status := range applied {
		if idx, ok := propIdxByID[pid]; ok {
			st.Proposals[idx].Status = status
		}
	}
	var warnings []string
	if partialUnmapped {
		warnings = append(warnings, "PARTIAL_ACCEPT without explicit proposal_dispositions leaves unmapped proposal statuses unchanged")
	}
	return applied, warnings
}

func validateAlternativeEvaluation(eval *types.AlternativeEvaluation) error {
	if eval == nil {
		return nil
	}
	dims := eval.Dimensions
	checks := []struct {
		name string
		val  int
	}{
		{"functional_completeness", dims.FunctionalCompleteness},
		{"user_experience", dims.UserExperience},
		{"complexity", dims.Complexity},
		{"maintainability", dims.Maintainability},
		{"performance", dims.Performance},
		{"reliability", dims.Reliability},
		{"compatibility", dims.Compatibility},
		{"extensibility", dims.Extensibility},
		{"implementation_cost", dims.ImplementationCost},
		{"long_term_operational_cost", dims.LongTermOperationalCost},
		{"correctness", dims.Correctness},
		{"simplicity", dims.Simplicity},
		{"operational_cost", dims.OperationalCost},
		{"implementation_effort", dims.ImplementationEffort},
		{"long_term_complexity", dims.LongTermComplexity},
		{"user_impact", dims.UserImpact},
		{"migration_requirements", dims.MigrationRequirements},
		{"reversibility", dims.Reversibility},
		{"evidence_quality", dims.EvidenceQuality},
	}
	for _, c := range checks {
		if c.val != 0 && (c.val < 1 || c.val > 5) {
			return fmt.Errorf("evaluation dimension %s must be between 1 and 5 (or 0 when unset), got %d", c.name, c.val)
		}
	}
	if math.IsNaN(eval.Confidence) || math.IsInf(eval.Confidence, 0) || eval.Confidence < 0 || eval.Confidence > 1 {
		return fmt.Errorf("evaluation confidence must be between 0 and 1, got %v", eval.Confidence)
	}
	return nil
}

type tradeoffDimensionSpec struct {
	name    string
	resolve func(d types.AlternativeDimensionScores) int
}

var canonicalTradeoffDimensions = []tradeoffDimensionSpec{
	{
		name: "correctness",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.Correctness > 0 {
				return d.Correctness
			}
			return d.Reliability
		},
	},
	{
		name: "functional_completeness",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.FunctionalCompleteness
		},
	},
	{
		name: "simplicity",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.Simplicity > 0 {
				return d.Simplicity
			}
			if d.Complexity >= 1 && d.Complexity <= 5 {
				return 6 - d.Complexity
			}
			return 0
		},
	},
	{
		name: "maintainability",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.Maintainability
		},
	},
	{
		name: "extensibility",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.Extensibility
		},
	},
	{
		name: "performance",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.Performance
		},
	},
	{
		name: "compatibility",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.Compatibility
		},
	},
	{
		name: "operational_cost",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.OperationalCost > 0 {
				return d.OperationalCost
			}
			return d.LongTermOperationalCost
		},
	},
	{
		name: "implementation_effort",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.ImplementationEffort > 0 {
				return d.ImplementationEffort
			}
			return d.ImplementationCost
		},
	},
}

func computeDecisionTradeoffComparison(alternatives []types.AlternativeComparisonRow) []types.DimensionComparisonRow {
	rows := make([]types.DimensionComparisonRow, 0, len(canonicalTradeoffDimensions))
	for _, spec := range canonicalTradeoffDimensions {
		var scores map[string]int
		for i, alt := range alternatives {
			if alt.Evaluation == nil {
				continue
			}
			score := spec.resolve(alt.Evaluation.Dimensions)
			if score <= 0 {
				continue
			}
			key := strings.TrimSpace(alt.ProposalID)
			if key == "" {
				key = strings.TrimSpace(alt.Title)
			}
			if key == "" {
				key = fmt.Sprintf("alternative_%d", i+1)
			}
			if scores == nil {
				scores = make(map[string]int, len(alternatives))
			}
			scores[key] = score
		}

		row := types.DimensionComparisonRow{
			Dimension:        spec.name,
			ScoresByProposal: scores,
		}
		if len(scores) == 0 {
			row.TradeoffNote = "not scored"
			rows = append(rows, row)
			continue
		}

		keys := make([]string, 0, len(scores))
		maxScore := 0
		for k, s := range scores {
			keys = append(keys, k)
			if s > maxScore {
				maxScore = s
			}
		}
		sort.Strings(keys)

		var leaders []string
		for _, k := range keys {
			if scores[k] == maxScore {
				leaders = append(leaders, k)
			}
		}

		if len(leaders) >= 2 {
			row.LeadingProposalID = "tie"
			row.TradeoffNote = fmt.Sprintf("tie at %d/5 (%s)", maxScore, strings.Join(leaders, ", "))
		} else {
			leader := leaders[0]
			row.LeadingProposalID = leader
			if len(keys) == 1 {
				row.TradeoffNote = fmt.Sprintf("leader: %s (%d/5)", leader, maxScore)
			} else if len(keys) == 2 {
				otherScore := 0
				for _, k := range keys {
					if k != leader {
						otherScore = scores[k]
						break
					}
				}
				row.TradeoffNote = fmt.Sprintf("leader: %s (%d/5 vs %d/5)", leader, maxScore, otherScore)
			} else {
				others := make([]string, 0, len(keys)-1)
				for _, k := range keys {
					if k != leader {
						others = append(others, fmt.Sprintf("%s %d/5", k, scores[k]))
					}
				}
				row.TradeoffNote = fmt.Sprintf("leader: %s (%d/5 vs %s)", leader, maxScore, strings.Join(others, ", "))
			}
		}
		rows = append(rows, row)
	}
	return rows
}

type judgmentDimensionSpec struct {
	name         string
	unscored     bool
	resolve      func(d types.AlternativeDimensionScores) int
	contextLabel string
	contextFunc  func(e *types.AlternativeEvaluation) string
}

var canonicalJudgmentDimensions = []judgmentDimensionSpec{
	{
		name:     "existing_alternatives",
		unscored: true,
	},
	{
		name: "simplicity",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.Simplicity > 0 {
				return d.Simplicity
			}
			if d.Complexity >= 1 && d.Complexity <= 5 {
				return 6 - d.Complexity
			}
			return 0
		},
	},
	{
		name: "long_term_complexity",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.LongTermComplexity
		},
	},
	{
		name: "operational_cost",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.OperationalCost > 0 {
				return d.OperationalCost
			}
			return d.LongTermOperationalCost
		},
	},
	{
		name: "user_impact",
		resolve: func(d types.AlternativeDimensionScores) int {
			if d.UserImpact > 0 {
				return d.UserImpact
			}
			return d.UserExperience
		},
	},
	{
		name: "compatibility",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.Compatibility
		},
	},
	{
		name: "migration_requirements",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.MigrationRequirements
		},
		contextLabel: "migration_plan",
		contextFunc: func(e *types.AlternativeEvaluation) string {
			if e == nil {
				return ""
			}
			return strings.TrimSpace(e.MigrationPlan)
		},
	},
	{
		name: "reversibility",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.Reversibility
		},
		contextLabel: "reversibility_notes",
		contextFunc: func(e *types.AlternativeEvaluation) string {
			if e == nil {
				return ""
			}
			return strings.TrimSpace(e.ReversibilityNotes)
		},
	},
	{
		name: "evidence_and_uncertainty",
		resolve: func(d types.AlternativeDimensionScores) int {
			return d.EvidenceQuality
		},
		contextLabel: "evidence_uncertainty",
		contextFunc: func(e *types.AlternativeEvaluation) string {
			if e == nil {
				return ""
			}
			return strings.TrimSpace(e.EvidenceUncertaintySummary)
		},
	},
}

func comparisonOptionKey(alt types.AlternativeComparisonRow, idx int) string {
	key := strings.TrimSpace(alt.ProposalID)
	if key == "" {
		key = strings.TrimSpace(alt.Title)
	}
	if key == "" {
		key = fmt.Sprintf("alternative_%d", idx+1)
	}
	return key
}

func computeDecisionJudgmentComparison(alternatives []types.AlternativeComparisonRow) []types.DimensionComparisonRow {
	rows := make([]types.DimensionComparisonRow, 0, len(canonicalJudgmentDimensions))
	for _, spec := range canonicalJudgmentDimensions {
		if spec.unscored {
			// existing_alternatives is strictly an unscored summary row so alternative count
			// is never falsely ranked by max-score winner logic.
			entries := make([]string, 0, len(alternatives))
			for i, alt := range alternatives {
				if alt.Evaluation == nil {
					continue
				}
				alts := types.NormalizeStringSliceTrimmedUnique(alt.Evaluation.ExistingAlternativesConsidered)
				if len(alts) == 0 {
					continue
				}
				entries = append(entries, fmt.Sprintf("%s: %s", comparisonOptionKey(alt, i), strings.Join(alts, ", ")))
			}
			note := "unscored (no existing alternatives recorded)"
			if len(entries) > 0 {
				note = "unscored summary — " + strings.Join(entries, "; ")
			}
			rows = append(rows, types.DimensionComparisonRow{
				Dimension:         spec.name,
				ScoresByProposal:  nil,
				LeadingProposalID: "",
				TradeoffNote:      note,
			})
			continue
		}

		var scores map[string]int
		var ctxEntries []string
		for i, alt := range alternatives {
			if alt.Evaluation == nil {
				continue
			}
			key := comparisonOptionKey(alt, i)
			if score := spec.resolve(alt.Evaluation.Dimensions); score > 0 {
				if scores == nil {
					scores = make(map[string]int, len(alternatives))
				}
				scores[key] = score
			}
			if spec.contextFunc != nil {
				if c := spec.contextFunc(alt.Evaluation); c != "" {
					ctxEntries = append(ctxEntries, fmt.Sprintf("%s: %s", key, c))
				}
			}
		}

		row := types.DimensionComparisonRow{
			Dimension:        spec.name,
			ScoresByProposal: scores,
		}
		if len(scores) == 0 {
			row.TradeoffNote = "not scored"
		} else {
			keys := make([]string, 0, len(scores))
			maxScore := 0
			for k, s := range scores {
				keys = append(keys, k)
				if s > maxScore {
					maxScore = s
				}
			}
			sort.Strings(keys)

			var leaders []string
			for _, k := range keys {
				if scores[k] == maxScore {
					leaders = append(leaders, k)
				}
			}

			if len(leaders) >= 2 {
				row.LeadingProposalID = "tie"
				row.TradeoffNote = fmt.Sprintf("tie at %d/5 (%s)", maxScore, strings.Join(leaders, ", "))
			} else {
				leader := leaders[0]
				row.LeadingProposalID = leader
				if len(keys) == 1 {
					row.TradeoffNote = fmt.Sprintf("leader: %s (%d/5)", leader, maxScore)
				} else if len(keys) == 2 {
					otherScore := 0
					for _, k := range keys {
						if k != leader {
							otherScore = scores[k]
							break
						}
					}
					row.TradeoffNote = fmt.Sprintf("leader: %s (%d/5 vs %d/5)", leader, maxScore, otherScore)
				} else {
					others := make([]string, 0, len(keys)-1)
					for _, k := range keys {
						if k != leader {
							others = append(others, fmt.Sprintf("%s %d/5", k, scores[k]))
						}
					}
					row.TradeoffNote = fmt.Sprintf("leader: %s (%d/5 vs %s)", leader, maxScore, strings.Join(others, ", "))
				}
			}
		}
		if len(ctxEntries) > 0 && spec.contextLabel != "" {
			row.TradeoffNote = fmt.Sprintf("%s; %s: %s", row.TradeoffNote, spec.contextLabel, strings.Join(ctxEntries, "; "))
		}
		rows = append(rows, row)
	}
	return rows
}

func buildDecisionBrief(
	cs *persistence.CollabState,
	dec *types.DecisionRecord,
	threadID string,
	appliedDispositions map[string]string,
) *types.DecisionBrief {
	brief := &types.DecisionBrief{
		DecisionAuthority: "host_or_human_only",
	}
	if dec != nil {
		brief.DecisionID = dec.ID
		brief.Outcome = dec.Outcome
		brief.AcceptedRecommendations = appendUniqueOrderedString(brief.AcceptedRecommendations, dec.AcceptedRecommendations...)
		if len(dec.AcceptedRecommendationReasons) > 0 {
			if normReasons, aerr := types.NormalizeStringMapTrimmed(dec.AcceptedRecommendationReasons, "accepted_recommendation_reasons"); aerr == nil && len(normReasons) > 0 {
				brief.AcceptedRecommendationReasons = normReasons
			} else {
				brief.AcceptedRecommendationReasons = types.CloneStringMap(dec.AcceptedRecommendationReasons)
			}
		}
		brief.RejectedAlternatives = appendUniqueOrderedString(brief.RejectedAlternatives, dec.RejectedAlternatives...)
		if len(dec.RejectedAlternativeReasons) > 0 {
			if normReasons, rerr := types.NormalizeStringMapTrimmed(dec.RejectedAlternativeReasons, "rejected_alternative_reasons"); rerr == nil && len(normReasons) > 0 {
				brief.RejectedAlternativeReasons = normReasons
			} else {
				brief.RejectedAlternativeReasons = types.CloneStringMap(dec.RejectedAlternativeReasons)
			}
		}
		brief.UnresolvedUncertainties = appendUniqueOrderedString(brief.UnresolvedUncertainties, dec.AcceptedRisks...)
		if dec.Evaluation != nil {
			brief.SupportingEvidence = appendUniqueOrderedString(brief.SupportingEvidence, dec.Evaluation.SupportingEvidence...)
			brief.Advantages = appendUniqueOrderedString(brief.Advantages, dec.Evaluation.Advantages...)
			brief.Disadvantages = appendUniqueOrderedString(brief.Disadvantages, dec.Evaluation.Disadvantages...)
			brief.HiddenDependencies = appendUniqueOrderedString(brief.HiddenDependencies, dec.Evaluation.HiddenDependencies...)
			brief.LongTermConsequences = appendUniqueOrderedString(brief.LongTermConsequences, dec.Evaluation.LongTermConsequences...)
			brief.UnresolvedUncertainties = appendUniqueOrderedString(brief.UnresolvedUncertainties, dec.Evaluation.UnresolvedUncertainties...)
			if dec.Evaluation.Confidence > 0 {
				brief.Confidence = dec.Evaluation.Confidence
			}
		}
	}
	if len(appliedDispositions) > 0 {
		brief.ProposalDispositionsUsed = types.CloneStringMap(appliedDispositions)
	} else if dec != nil && len(dec.ProposalDispositions) > 0 {
		brief.ProposalDispositionsUsed = types.CloneStringMap(dec.ProposalDispositions)
	}

	seenRowIDs := map[string]bool{}
	if cs != nil {
		wantProp := map[string]bool{}
		if dec != nil {
			for _, pid := range linkedProposalIDs(dec.ProposalIDs, dec.ProposalDispositions) {
				wantProp[pid] = true
			}
		}
		var confSum float64
		var confCount int
		for _, p := range cs.Proposals {
			include := false
			if len(wantProp) > 0 && wantProp[p.ID] {
				include = true
			} else if threadID != "" && p.ThreadID == threadID {
				include = true
			} else if dec == nil && threadID == "" {
				include = true
			}
			if !include {
				continue
			}
			seenRowIDs[p.ID] = true
			brief.AlternativesEvaluated = append(brief.AlternativesEvaluated, types.AlternativeComparisonRow{
				ProposalID: p.ID,
				Title:      p.Title,
				Status:     p.Status,
				Author:     p.Author,
				Evaluation: types.CloneAlternativeEvaluation(p.Evaluation),
			})
			brief.SupportingEvidence = appendUniqueOrderedString(brief.SupportingEvidence, p.EvidenceRefs...)
			if p.Evaluation != nil {
				brief.SupportingEvidence = appendUniqueOrderedString(brief.SupportingEvidence, p.Evaluation.SupportingEvidence...)
				brief.Advantages = appendUniqueOrderedString(brief.Advantages, p.Evaluation.Advantages...)
				brief.Disadvantages = appendUniqueOrderedString(brief.Disadvantages, p.Evaluation.Disadvantages...)
				brief.HiddenDependencies = appendUniqueOrderedString(brief.HiddenDependencies, p.Evaluation.HiddenDependencies...)
				brief.LongTermConsequences = appendUniqueOrderedString(brief.LongTermConsequences, p.Evaluation.LongTermConsequences...)
				brief.UnresolvedUncertainties = appendUniqueOrderedString(brief.UnresolvedUncertainties, p.Evaluation.UnresolvedUncertainties...)
				if p.Evaluation.Confidence > 0 {
					confSum += p.Evaluation.Confidence
					confCount++
				}
			} else {
				if strings.TrimSpace(p.Tradeoffs) != "" {
					brief.Disadvantages = appendUniqueOrderedString(brief.Disadvantages, p.Tradeoffs)
				}
				if strings.TrimSpace(p.Risks) != "" {
					brief.LongTermConsequences = appendUniqueOrderedString(brief.LongTermConsequences, p.Risks)
				}
			}
		}
		if brief.Confidence == 0 && confCount > 0 {
			brief.Confidence = confSum / float64(confCount)
		}
		if threadID != "" {
			if idx := findThreadIdxByID(cs.Threads, threadID); idx >= 0 && cs.Threads[idx].Summary != nil {
				brief.SupportingEvidence = appendUniqueOrderedString(brief.SupportingEvidence, cs.Threads[idx].Summary.VerifiedEvidenceRefs...)
				brief.UnresolvedUncertainties = appendUniqueOrderedString(brief.UnresolvedUncertainties, cs.Threads[idx].Summary.UnresolvedQuestions...)
			}
		}
	}
	if dec != nil && dec.Evaluation != nil {
		decRowID := strings.TrimSpace(dec.ID)
		if decRowID == "" {
			decRowID = "decision"
		}
		if !seenRowIDs[decRowID] {
			brief.AlternativesEvaluated = append(brief.AlternativesEvaluated, types.AlternativeComparisonRow{
				ProposalID: decRowID,
				Title:      "Decision evaluation",
				Status:     string(dec.Outcome),
				Author:     dec.Author,
				Evaluation: types.CloneAlternativeEvaluation(dec.Evaluation),
			})
		}
	}
	brief.TradeoffComparison = computeDecisionTradeoffComparison(brief.AlternativesEvaluated)
	brief.JudgmentComparison = computeDecisionJudgmentComparison(brief.AlternativesEvaluated)
	return brief
}

func cloneDecisionRecords(in []types.DecisionRecord) []types.DecisionRecord {
	if in == nil {
		return []types.DecisionRecord{}
	}
	out := make([]types.DecisionRecord, len(in))
	for i, rec := range in {
		out[i] = types.CloneDecisionRecord(rec)
	}
	return out
}

func computeDecideRequestFingerprint(req transport.DecideRequest) string {
	var normDispositions map[string]string
	if len(req.ProposalDispositions) > 0 {
		if norm, err := types.NormalizeProposalDispositions(req.ProposalDispositions); err == nil {
			normDispositions = norm
		} else {
			normDispositions = types.CloneStringMap(req.ProposalDispositions)
		}
	}
	var normRejectedReasons map[string]string
	if len(req.RejectedAlternativeReasons) > 0 {
		if norm, err := types.NormalizeStringMapTrimmed(req.RejectedAlternativeReasons, "rejected_alternative_reasons"); err == nil {
			normRejectedReasons = norm
		} else {
			normRejectedReasons = types.CloneStringMap(req.RejectedAlternativeReasons)
		}
	}
	var normAcceptedReasons map[string]string
	if len(req.AcceptedRecommendationReasons) > 0 {
		if norm, err := types.NormalizeStringMapTrimmed(req.AcceptedRecommendationReasons, "accepted_recommendation_reasons"); err == nil {
			normAcceptedReasons = norm
		} else {
			normAcceptedReasons = types.CloneStringMap(req.AcceptedRecommendationReasons)
		}
	}
	var normEval *types.AlternativeEvaluation
	if req.Evaluation != nil {
		normEval = types.CloneAlternativeEvaluation(req.Evaluation)
		normEval.ExistingAlternativesConsidered = types.NormalizeStringSliceTrimmedUnique(normEval.ExistingAlternativesConsidered)
		normEval.MigrationPlan = strings.TrimSpace(normEval.MigrationPlan)
		normEval.ReversibilityNotes = strings.TrimSpace(normEval.ReversibilityNotes)
		normEval.EvidenceUncertaintySummary = strings.TrimSpace(normEval.EvidenceUncertaintySummary)
	}
	canonical := transport.DecideRequest{
		Action:                        strings.ToLower(strings.TrimSpace(req.Action)),
		AuditID:                       strings.TrimSpace(req.AuditID),
		DecisionID:                    strings.TrimSpace(req.DecisionID),
		ThreadID:                      strings.TrimSpace(req.ThreadID),
		FindingIDs:                    emptyToNil(req.FindingIDs),
		ProposalIDs:                   emptyToNil(req.ProposalIDs),
		ProposalDispositions:          normDispositions,
		Outcome:                       types.DecisionOutcome(strings.ToUpper(strings.TrimSpace(string(req.Outcome)))),
		Rationale:                     strings.TrimSpace(req.Rationale),
		AcceptedRisks:                 emptyToNil(req.AcceptedRisks),
		AcceptedRecommendations:       types.NormalizeStringSliceTrimmedUnique(req.AcceptedRecommendations),
		AcceptedRecommendationReasons: normAcceptedReasons,
		RejectedAlternatives:          emptyToNil(req.RejectedAlternatives),
		RejectedAlternativeReasons:    normRejectedReasons,
		Evaluation:                    normEval,
		SupersedesDecisionID:          strings.TrimSpace(req.SupersedesDecisionID),
		Author:                        strings.TrimSpace(req.Author),
		// Detail and IdempotencyKey excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}
