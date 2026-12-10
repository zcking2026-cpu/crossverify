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
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type findingsCoordinator struct {
	cfg          *config.Config
	store        *session.Store
	collab       *session.CollabStore
	profileStore *session.ProfileStore

	inFlight inFlightTracker[*transport.FindingsResponse]
}

func (fc *findingsCoordinator) setProfileStore(ps *session.ProfileStore) {
	if fc != nil {
		fc.profileStore = ps
	}
}

func newFindingsCoordinator(cfg *config.Config, store *session.Store, collabStore *session.CollabStore) *findingsCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if collabStore == nil && store != nil {
		collabStore = session.NewCollabStore(filepath.Dir(store.SessionPath("probe")))
	}
	return &findingsCoordinator{
		cfg:    cfg,
		store:  store,
		collab: collabStore,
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

	isReadOnly := action == "list" || action == "get" || action == "replay"
	if action == "validate" {
		return fc.validateFindings(ctx, auditID, req, detailMode)
	}
	if !isReadOnly {
		return nil, fmt.Errorf("unsupported verify_findings action %q (expected list|get|validate|replay)", req.Action)
	}

	cs, lerr := fc.loadReadOnlyCollabState(auditID)
	if lerr != nil {
		return nil, lerr
	}

	switch action {
	case "list":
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
		cid, rerr := collab.ResolveFindingID(findingID, cs.Enrichments)
		if rerr != nil {
			return nil, rerr
		}
		enr := types.CloneFindingEnrichment(cs.Enrichments[cid])
		linked := collectFindingEvidence(cid, enr, cs.Evidence)
		return &transport.FindingsResponse{
			AuditID:            auditID,
			CollaborationState: cs.CollaborationState,
			Finding:            &enr,
			Evidence:           linked,
		}, nil

	case "replay":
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

func normalizeArchivedCollabForReadOnly(auditID string, sess *persistence.Session, cs *persistence.CollabState) *persistence.CollabState {
	if cs != nil {
		if cs.CollaborationState == "" && sess != nil {
			cp := *cs
			cp.CollaborationState = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
			return &cp
		}
		return cs
	}
	memCS := &persistence.CollabState{
		AuditID: auditID,
	}
	if sess != nil {
		memCS.CollaborationState = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
		ensureCollabInitializedWithSession(memCS, sess, sess.UpdatedAt)
	}
	return memCS
}

func (fc *findingsCoordinator) loadReadOnlyCollabState(auditID string) (*persistence.CollabState, error) {
	sess, cs, fromArchive, err := fc.store.LoadSessionAndCollabWithArchiveFallback(fc.collab, auditID)
	if err != nil {
		return nil, fmt.Errorf("load audit %s: %w", auditID, err)
	}
	if fromArchive {
		return normalizeArchivedCollabForReadOnly(auditID, sess, cs), nil
	}

	needsFinalize := cs != nil && cs.ActiveAttempt != nil
	_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
	needsLazyIngest := hasFindings && (cs == nil || !hasReviewerEnrichments(cs.Enrichments))
	if needsFinalize || needsLazyIngest {
		lerr := fc.store.WithAuditLock(auditID, func() error {
			liveSess, serr := fc.store.LoadArtifactFree(auditID)
			if serr != nil {
				return fmt.Errorf("load audit %s: %w", auditID, serr)
			}
			if _, _, rerr := fc.collab.FinalizeInterruptedCollab(auditID, false); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return fmt.Errorf("finalize interrupted collaboration %s: %w", auditID, rerr)
			}
			loadedCS, lcerr := fc.loadAndLazyIngest(auditID, liveSess)
			if lcerr != nil {
				return lcerr
			}
			sess = liveSess
			cs = loadedCS
			return nil
		})
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				archSess, archCS, archFrom, archErr := fc.store.LoadSessionAndCollabWithArchiveFallback(fc.collab, auditID)
				if archErr != nil {
					return nil, fmt.Errorf("load audit %s: %w", auditID, archErr)
				}
				if archFrom {
					return normalizeArchivedCollabForReadOnly(auditID, archSess, archCS), nil
				}
				sess = archSess
				cs = archCS
			} else {
				return nil, lerr
			}
		}
	}

	if cs == nil {
		return &persistence.CollabState{
			AuditID:            auditID,
			CollaborationState: collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess)),
		}, nil
	}
	if cs.CollaborationState == "" && sess != nil {
		cp := *cs
		cp.CollaborationState = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
		return &cp, nil
	}
	return cs, nil
}

func (fc *findingsCoordinator) loadAndLazyIngest(auditID string, sess *persistence.Session) (*persistence.CollabState, error) {
	cs, err := fc.collab.Load(auditID)
	if err == nil && cs != nil {
		_, _, _, hasFindings, _ := extractSessionRoundOutputs(sess)
		if hasFindings && !hasReviewerEnrichments(cs.Enrichments) {
			updated, uerr := fc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
				if err := ensureLiveSessionInStore(fc.store, auditID); err != nil {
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
			if err := ensureLiveSessionInStore(fc.store, auditID); err != nil {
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

func (fc *findingsCoordinator) validateFindings(
	ctx context.Context,
	auditID string,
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

		entry, owner, cerr := fc.inFlight.acquire(inFlightKey, idempFP)
		if cerr != nil {
			return nil, cerr
		}
		if !owner {
			select {
			case <-entry.done:
				if entry.err != nil {
					return nil, entry.err
				}
				if entry.resp != nil {
					cp := cloneFindingsResponse(entry.resp)
					cp.Replayed = true
					return cp, nil
				}
				return nil, errors.New("in-flight findings request completed without response")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		var outResp *transport.FindingsResponse
		var outErr error
		defer func() {
			fc.inFlight.release(inFlightKey, entry, cloneFindingsResponse(outResp), outErr)
		}()

		resp, rerr := fc.validateFindingsInner(ctx, auditID, req, detailMode, opKey, idempFP)
		outResp = resp
		outErr = rerr
		return resp, rerr
	}

	return fc.validateFindingsInner(ctx, auditID, req, detailMode, "", "")
}

func (fc *findingsCoordinator) validateFindingsInner(
	ctx context.Context,
	auditID string,
	req transport.FindingsRequest,
	detailMode string,
	opKey string,
	idempFP string,
) (*transport.FindingsResponse, error) {
	var (
		sess        *persistence.Session
		preState    types.CollaborationState
		targetIDs   []string
		sb          *sandbox.Sandbox
		trustedCmds map[string]types.VerifyCommand
		warnings    []string
		claimedCS   *persistence.CollabState
		attemptID   string
		replayResp  *transport.FindingsResponse
	)
	// F-004: Hold canonical audit.lock -> collab.lock across live session check, sidecar init,
	// and validation attempt claim so archival cannot delete the live session mid-claim and
	// create an orphaned collab sidecar; release audit.lock once ActiveAttempt pins GC Root 1.
	if err := fc.store.WithAuditLock(auditID, func() error {
		loadedSess, lerr := fc.store.LoadArtifactFree(auditID)
		if lerr != nil {
			return fmt.Errorf("load audit %s: %w", auditID, lerr)
		}
		disableCommands := isEffectiveReadOnlyAutonomy(fc.cfg, loadedSess)
		if disableCommands && findingsRequestRequestsCommands(req) {
			return fmt.Errorf("verify_findings action=validate refused: live workspace verify_commands are disabled in read-only (%s) autonomy mode", config.AutonomyModeAdvisory)
		}
		if _, _, rerr := fc.collab.FinalizeInterruptedCollab(auditID, false); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			return fmt.Errorf("finalize interrupted collaboration %s: %w", auditID, rerr)
		}
		preCS, ierr := fc.loadAndLazyIngest(auditID, loadedSess)
		if ierr != nil {
			return ierr
		}

		if opKey != "" {
			if prev, exists := preCS.AppliedOpIDs[opKey]; exists {
				if prev.RequestFingerprint != idempFP {
					return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimSpace(req.IdempotencyKey))
				}
				findingsOut := collab.FilterFindings(preCS.Enrichments, "", "", "", "")
				var evList []types.EvidenceReference
				if detailMode == "full" {
					evList = cloneEvidenceSlice(preCS.Evidence)
				}
				replayResp = &transport.FindingsResponse{
					AuditID:            auditID,
					CollaborationState: preCS.CollaborationState,
					Findings:           findingsOut,
					Evidence:           evList,
					Replayed:           true,
				}
				return nil
			}
		}

		if preCS.ActiveAttempt != nil {
			return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, preCS.ActiveAttempt.AttemptID, preCS.ActiveAttempt.Kind)
		}
		preState = preCS.CollaborationState
		if verr := validateCollabTransitionPath(preState, types.CollabVerificationRunning); verr != nil {
			return verr
		}

		if len(req.FindingIDs) > 0 {
			resolved, rerr := resolveAndValidateFindingIDs(req.FindingIDs, preCS.Enrichments)
			if rerr != nil {
				return rerr
			}
			targetIDs = resolved
		} else {
			for cid := range preCS.Enrichments {
				targetIDs = append(targetIDs, cid)
			}
			sort.Strings(targetIDs)
		}
		if len(targetIDs) == 0 {
			return errors.New("no findings found to validate")
		}

		ws := session.ResolveSessionWorkspace(loadedSess)
		if ws == "" {
			return fmt.Errorf("audit %s has no workspace_path for server-side verification", auditID)
		}
		normWS, nerr := config.NormalizeWorkspacePath(ws)
		if nerr != nil {
			return nerr
		}
		builtSB, builtCmds, builtWarnings, serr := buildWorkspaceSandboxWithOptions(normWS, loadedSess.AuditType, fc.cfg, disableCommands)
		if serr != nil {
			return serr
		}
		sb = builtSB
		trustedCmds = builtCmds
		warnings = builtWarnings

		// Ensure collab/<auditID>.json exists before claiming attempt.
		if _, uerr := fc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(fc.store, auditID); err != nil {
				return err
			}
			ensureCollabInitializedWithSession(st, loadedSess, time.Now().UTC())
			return nil
		}); uerr != nil {
			return uerr
		}

		claimed, aid, cerr := fc.collab.ClaimCollabAttempt(auditID, types.CollabAttemptValidate, "", "", types.CollabVerificationRunning)
		if cerr != nil {
			return cerr
		}
		claimedCS = claimed
		attemptID = aid
		sess = loadedSess
		return nil
	}); err != nil {
		return nil, err
	}
	if replayResp != nil {
		return replayResp, nil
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
		_ = fc.store.WithAuditLock(auditID, func() error {
			_, rerr := fc.collab.ReleaseCollabAttempt(auditID, attemptID, "failed", failMsg, func(st *persistence.CollabState) error {
				if st.CollaborationState == types.CollabVerificationRunning {
					st.CollaborationState = restoreState
				}
				return nil
			})
			return rerr
		})
	}()

	snapshotSHA, hashErr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{
		ExcludeSensitive: true,
		MaxNonGitBytes:   50 * 1024 * 1024,
	})
	if hashErr != nil || strings.TrimSpace(snapshotSHA) == "" {
		snapshotSHA = ""
		if hashErr != nil {
			warnings = appendUniqueWarnings(warnings, fmt.Sprintf("live workspace snapshot hash failed (%v); claim-specific confirmation disabled fail-closed", hashErr))
		} else {
			warnings = appendUniqueWarnings(warnings, "live workspace snapshot hash is empty; claim-specific confirmation disabled fail-closed")
		}
	} else {
		snapshotSHA = strings.TrimSpace(snapshotSHA)
	}

	verifyRes := collab.VerifyEvidenceRefs(ctx, collab.VerifyRequest{
		Sandbox:                 sb,
		SnapshotSHA:             snapshotSHA,
		DisableSnapshotFallback: snapshotSHA == "",
		FindingIDs:              targetIDs,
		Enrichments:             claimedCS.Enrichments,
		TrustedCommands:         trustedCmds,
		CommandIDs:              req.VerifyCommands,
		FindingChecks:           slices.Clone(req.FindingChecks),
		CreatedBy:               "internal-verifier",
		Now:                     time.Now().UTC(),
	})
	warnings = appendUniqueWarnings(warnings, verifyRes.Warnings...)

	if err := ctx.Err(); err != nil {
		failMsg = err.Error()
		return nil, err
	}

	type validationProfileChange struct {
		confirmedDelta      int
		falsePositivesDelta int
	}
	var profileChanges map[string]*validationProfileChange

	var finalCS *persistence.CollabState
	relErr := fc.store.WithAuditLock(auditID, func() error {
		var rerr error
		finalCS, rerr = fc.collab.ReleaseCollabAttempt(auditID, attemptID, "completed", "", func(st *persistence.CollabState) error {
			profileChanges = nil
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
						prevValState := st.Enrichments[cid].ValidationState
						newValState := updatedEnr.ValidationState
						if reviewerAlias := strings.TrimSpace(updatedEnr.Lineage.ReviewerAlias); reviewerAlias != "" && prevValState != newValState {
							prevConf := boolToInt(prevValState == types.ValidationConfirmed)
							newConf := boolToInt(newValState == types.ValidationConfirmed)
							prevFP := boolToInt(prevValState == types.ValidationRejected)
							newFP := boolToInt(newValState == types.ValidationRejected)
							confDelta := newConf - prevConf
							fpDelta := newFP - prevFP
							if confDelta != 0 || fpDelta != 0 {
								if profileChanges == nil {
									profileChanges = map[string]*validationProfileChange{}
								}
								ch := profileChanges[reviewerAlias]
								if ch == nil {
									ch = &validationProfileChange{}
									profileChanges[reviewerAlias] = ch
								}
								ch.confirmedDelta += confDelta
								ch.falsePositivesDelta += fpDelta
							}
						}
						st.Enrichments[cid] = updatedEnr
					}
				}
			}

			var latestSynth *types.SynthesizedReport
			if sess != nil {
				latestSynth = sess.LatestReport
			}
			collab.RefreshFindingEpistemicTiers(st.Enrichments, st.Evidence, latestSynth)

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
		return rerr
	})
	released = true
	if relErr != nil {
		return nil, relErr
	}

	// F-004: Record newly validated finding outcomes STRICTLY AFTER ReleaseCollabAttempt
	// releases collab.lock so profiles/reviewers.lock is never acquired under collab.lock.
	if fc.profileStore != nil && len(profileChanges) > 0 {
		aliases := make([]string, 0, len(profileChanges))
		for alias := range profileChanges {
			aliases = append(aliases, alias)
		}
		sort.Strings(aliases)
		for _, reviewerAlias := range aliases {
			ch := profileChanges[reviewerAlias]
			if ch == nil || (ch.confirmedDelta == 0 && ch.falsePositivesDelta == 0) {
				continue
			}
			modelAlias, provider, canonicalModelID, family := fc.resolveProfileIdentityForReviewer(sess, finalCS, reviewerAlias)
			if modelAlias == "" {
				continue
			}
			if _, perr := fc.profileStore.RecordOutcome(session.ProfileDelta{
				ModelAlias:          modelAlias,
				Provider:            provider,
				CanonicalModelID:    canonicalModelID,
				Family:              family,
				ConfirmedDelta:      ch.confirmedDelta,
				FalsePositivesDelta: ch.falsePositivesDelta,
			}); perr != nil {
				warnings = appendUniqueWarnings(warnings, fmt.Sprintf("failed to update reviewer profile for %s: %v", modelAlias, perr))
			}
		}
	}

	validatedFindings := make([]types.FindingEnrichment, 0, len(targetIDs))
	for _, cid := range targetIDs {
		if enr, ok := finalCS.Enrichments[cid]; ok {
			validatedFindings = append(validatedFindings, types.CloneFindingEnrichment(enr))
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
		Warnings:           types.CloneStringSlice(warnings),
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
			out = append(out, types.CloneEvidenceReference(ev))
		}
	}
	return out
}

func cloneEvidenceSlice(in []types.EvidenceReference) []types.EvidenceReference {
	if in == nil {
		return nil
	}
	out := make([]types.EvidenceReference, len(in))
	for i, ev := range in {
		out[i] = types.CloneEvidenceReference(ev)
	}
	return out
}

func cloneFindingsResponse(src *transport.FindingsResponse) *transport.FindingsResponse {
	if src == nil {
		return nil
	}
	dst := *src
	if src.Finding != nil {
		cp := types.CloneFindingEnrichment(*src.Finding)
		dst.Finding = &cp
	}
	if src.Findings != nil {
		dst.Findings = make([]types.FindingEnrichment, len(src.Findings))
		for i, f := range src.Findings {
			dst.Findings[i] = types.CloneFindingEnrichment(f)
		}
	}
	dst.Evidence = cloneEvidenceSlice(src.Evidence)
	if src.ReplayReport != nil {
		rr := *src.ReplayReport
		rr.Mismatches = types.CloneStringSlice(src.ReplayReport.Mismatches)
		dst.ReplayReport = &rr
	}
	dst.Warnings = types.CloneStringSlice(src.Warnings)
	return &dst
}

func (fc *findingsCoordinator) resolveProfileIdentityForReviewer(
	sess *persistence.Session,
	cs *persistence.CollabState,
	reviewerAlias string,
) (modelAlias, provider, canonicalModelID, family string) {
	modelAlias = strings.TrimSpace(reviewerAlias)
	if sess != nil && sess.Reviewers != nil {
		if st := sess.Reviewers[reviewerAlias]; st != nil {
			if a := strings.TrimSpace(st.Model.Alias); a != "" {
				modelAlias = a
			}
			provider = strings.TrimSpace(st.Model.Provider)
			if provider == "" {
				provider = strings.TrimSpace(st.Model.Engine)
			}
			canonicalModelID = strings.TrimSpace(st.Model.Model)
			family = strings.TrimSpace(st.Model.Family)
		}
	}
	if cs != nil && cs.RecipientBindings != nil {
		if b, ok := cs.RecipientBindings[reviewerAlias]; ok && b.Identity.IsComplete() {
			if p := strings.TrimSpace(b.Identity.ProviderName); p != "" {
				provider = p
			}
			if c := strings.TrimSpace(b.Identity.CanonicalModelID); c != "" {
				canonicalModelID = c
			}
		}
	}
	if (provider == "" || canonicalModelID == "" || family == "") && fc != nil && fc.cfg != nil && modelAlias != "" {
		for _, m := range fc.cfg.Models {
			if strings.EqualFold(strings.TrimSpace(m.Alias), modelAlias) {
				if provider == "" {
					if p := strings.TrimSpace(m.Provider); p != "" {
						provider = p
					} else {
						provider = strings.TrimSpace(m.Engine)
					}
				}
				if canonicalModelID == "" {
					canonicalModelID = strings.TrimSpace(m.Model)
				}
				if family == "" {
					family = strings.TrimSpace(m.Family)
				}
				break
			}
		}
	}
	return modelAlias, provider, canonicalModelID, family
}

func normalizeFindingValidationChecks(in []types.FindingValidationCheck) []types.FindingValidationCheck {
	if len(in) == 0 {
		return nil
	}
	out := make([]types.FindingValidationCheck, len(in))
	for i, chk := range in {
		cp := chk
		cp.FindingID = strings.TrimSpace(chk.FindingID)
		cp.CommandID = strings.TrimSpace(chk.CommandID)
		if chk.ExpectedExitCode != nil {
			v := *chk.ExpectedExitCode
			cp.ExpectedExitCode = &v
		}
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
		FindingChecks:    normalizeFindingValidationChecks(req.FindingChecks),
		// Detail and IdempotencyKey excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}

func findingsRequestRequestsCommands(req transport.FindingsRequest) bool {
	for _, cmdID := range req.VerifyCommands {
		if strings.TrimSpace(cmdID) != "" {
			return true
		}
	}
	for _, chk := range req.FindingChecks {
		if strings.TrimSpace(chk.CommandID) != "" {
			return true
		}
	}
	return false
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
