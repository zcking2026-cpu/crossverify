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
				cp := types.CloneDecisionRecord(rec)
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
	return buildDecideResponse(auditID, updatedCS, recorded, listOut, detailMode, replayed, nil), nil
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

	if len(dec.ProposalIDs) > 0 && (len(cs.Proposals) > 0 || (resolver != nil && resolver.markMissingProposalUnresolved)) {
		propByID := make(map[string]types.TechnicalProposal, len(cs.Proposals))
		for _, p := range cs.Proposals {
			propByID[p.ID] = p
		}
		for _, pid := range dec.ProposalIDs {
			pid = strings.TrimSpace(pid)
			if pid == "" {
				continue
			}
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

	if len(dec.FindingIDs) == 0 && len(dec.ProposalIDs) == 0 && strings.TrimSpace(dec.ThreadID) != "" {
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
	if sess == nil {
		return ""
	}
	ws := session.ResolveSessionWorkspace(sess)
	if ws != "" {
		if sb, err := sandbox.New(ws, nil, nil); err == nil {
			if treeSHA, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true}); herr == nil && strings.TrimSpace(treeSHA) != "" {
				return treeSHA
			}
		}
	}
	return strings.TrimSpace(sess.VerifiedHeadSHA)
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
