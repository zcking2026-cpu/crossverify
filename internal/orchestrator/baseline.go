package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type baselineCoordinator struct {
	cfg           *config.Config
	store         *session.Store
	collab        *session.CollabStore
	baselineStore *session.BaselineStore
	engines       *engine.Registry

	inFlight inFlightTracker[*transport.BaselineResponse]
}

func newBaselineCoordinator(
	cfg *config.Config,
	store *session.Store,
	collabStore *session.CollabStore,
	baselineStore *session.BaselineStore,
	engines *engine.Registry,
) *baselineCoordinator {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if store != nil {
		sessionsDir := filepath.Dir(store.SessionPath("probe"))
		if collabStore == nil {
			collabStore = session.NewCollabStore(sessionsDir)
		}
		if baselineStore == nil {
			baselineStore = session.NewBaselineStore(sessionsDir)
		}
	}
	return &baselineCoordinator{
		cfg:           cfg,
		store:         store,
		collab:        collabStore,
		baselineStore: baselineStore,
		engines:       engines,
	}
}

func (bc *baselineCoordinator) Baseline(
	ctx context.Context,
	req transport.BaselineRequest,
	hostClientName string,
	onProgress engine.ProgressCallback,
) (*transport.BaselineResponse, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if bc == nil || bc.baselineStore == nil {
		return nil, errors.New("baseline coordinator is not initialized")
	}

	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action == "" {
		return nil, errors.New("action is required (create|get|compare)")
	}
	detailMode, err := normalizeDetailMode(req.Detail, "full")
	if err != nil {
		return nil, err
	}

	switch action {
	case "create":
		return bc.createBaseline(ctx, req, hostClientName, detailMode, onProgress)
	case "get":
		return bc.getBaseline(req, detailMode)
	case "compare":
		return bc.compareBaseline(ctx, req, detailMode)
	default:
		return nil, fmt.Errorf("unsupported verify_baseline action %q (expected create|get|compare)", req.Action)
	}
}

func (bc *baselineCoordinator) resolveWorkspaceAndSession(reqWorkspace, reqAuditID string) (normWS string, auditID string, sess *persistence.Session, cs *persistence.CollabState, err error) {
	auditID = strings.TrimSpace(reqAuditID)
	rawWS := strings.TrimSpace(reqWorkspace)
	if auditID != "" {
		if bc.store == nil {
			return "", "", nil, nil, errors.New("audit session store is not initialized")
		}
		sess, err = bc.store.Load(auditID)
		if err != nil {
			return "", "", nil, nil, fmt.Errorf("load audit %s: %w", auditID, err)
		}
		if bc.collab != nil {
			if _, _, rerr := bc.collab.FinalizeInterruptedCollab(auditID, false); rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
				return "", "", nil, nil, fmt.Errorf("finalize interrupted collaboration %s: %w", auditID, rerr)
			}
			loadedCS, cerr := bc.collab.Load(auditID)
			if cerr != nil && !errors.Is(cerr, os.ErrNotExist) {
				return "", "", nil, nil, fmt.Errorf("load collaboration state %s: %w", auditID, cerr)
			}
			cs = loadedCS
		}
		sessWS := session.ResolveSessionWorkspace(sess)
		if sessWS != "" {
			sessNormWS, nerr := config.NormalizeWorkspacePath(sessWS)
			if nerr != nil {
				return "", "", nil, nil, nerr
			}
			if rawWS != "" {
				candNorm, cerr := config.NormalizeWorkspacePath(rawWS)
				if cerr != nil {
					return "", "", nil, nil, cerr
				}
				if candNorm != sessNormWS {
					return "", "", nil, nil, fmt.Errorf("workspace_path %q does not match audit %s workspace %q", candNorm, auditID, sessNormWS)
				}
			}
			return sessNormWS, auditID, sess, cs, nil
		}
	}

	if rawWS == "" {
		return "", auditID, sess, cs, errors.New("workspace_path is required when no audit_id with workspace is provided")
	}
	normWS, err = config.NormalizeWorkspacePath(rawWS)
	if err != nil {
		return "", "", nil, nil, err
	}
	return normWS, auditID, sess, cs, nil
}

func (bc *baselineCoordinator) createBaseline(
	ctx context.Context,
	req transport.BaselineRequest,
	hostClientName string,
	detailMode string,
	onProgress engine.ProgressCallback,
) (*transport.BaselineResponse, error) {
	normWS, auditID, sess, cs, err := bc.resolveWorkspaceAndSession(req.WorkspacePath, req.AuditID)
	if err != nil {
		return nil, err
	}
	if req.CostBudgetUSD < 0 || math.IsNaN(req.CostBudgetUSD) || math.IsInf(req.CostBudgetUSD, 0) {
		return nil, errors.New("cost_budget_usd must be a non-negative finite number")
	}

	rawReqText := strings.TrimSpace(req.RequirementsText)
	reqPath := strings.TrimSpace(req.RequirementsPath)
	if rawReqText == "" && reqPath == "" {
		return nil, errors.New("requirements_text or requirements_path is required for action=create")
	}

	idempKey := strings.TrimSpace(req.IdempotencyKey)
	scopeKey := ""
	fp := ""
	if idempKey != "" {
		scopeKey = normWS + "\x00verify_baseline\x00" + idempKey
		fp = computeBaselineRequestFingerprint(normWS, req)

		entry, owner, cerr := bc.inFlight.acquire(scopeKey, fp)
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
					cp := cloneBaselineResponse(entry.resp)
					cp.Replayed = true
					return cp, nil
				}
				return nil, errors.New("in-flight baseline request completed without response")
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		var resultResp *transport.BaselineResponse
		var resultErr error
		defer func() {
			bc.inFlight.release(scopeKey, entry, cloneBaselineResponse(resultResp), resultErr)
		}()

		resp, rerr := bc.createBaselineInner(ctx, normWS, auditID, sess, cs, req, hostClientName, detailMode, scopeKey, fp, onProgress)
		resultResp = resp
		resultErr = rerr
		return resp, rerr
	}

	return bc.createBaselineInner(ctx, normWS, auditID, sess, cs, req, hostClientName, detailMode, "", "", onProgress)
}

func (bc *baselineCoordinator) createBaselineInner(
	ctx context.Context,
	normWS string,
	auditID string,
	sess *persistence.Session,
	cs *persistence.CollabState,
	req transport.BaselineRequest,
	hostClientName string,
	detailMode string,
	scopeKey string,
	fp string,
	onProgress engine.ProgressCallback,
) (*transport.BaselineResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var (
		reservedBaselineID string
		committedIntent    bool
		opKey              string
	)
	idempKey := strings.TrimSpace(req.IdempotencyKey)
	if idempKey != "" && auditID != "" {
		opKey = "baseline:" + idempKey
	}
	if auditID != "" && (bc.collab == nil || bc.store == nil) {
		return nil, errors.New("audit stores are not initialized")
	}

	if scopeKey != "" {
		proposedID := collab.NewBaselineID()
		claim, cerr := bc.baselineStore.ClaimIdempotencyIntent(scopeKey, fp, proposedID, session.DefaultBaselineIntentLease)
		if cerr != nil {
			if errors.Is(cerr, session.ErrIdempotencyConflict) {
				return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w", cerr)
			}
			return nil, cerr
		}
		if claim.Action == session.BaselineClaimReplay {
			return bc.replayAndReconcileBaseline(claim.BaselineID, auditID, sess, opKey, fp, detailMode)
		}
		reservedBaselineID = claim.BaselineID
		defer func() {
			if !committedIntent {
				_ = bc.baselineStore.ReleaseIdempotencyIntent(scopeKey, fp, reservedBaselineID)
			}
		}()
	}

	if auditID != "" && opKey != "" && cs != nil {
		if prev, exists := cs.AppliedOpIDs[opKey]; exists {
			if prev.RequestFingerprint != fp {
				return nil, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, idempKey)
			}
			if prev.Status == "applied" && strings.TrimSpace(prev.ResourceID) != "" {
				if scopeKey != "" && reservedBaselineID != "" {
					if prev.ResourceID != reservedBaselineID {
						_ = bc.baselineStore.ReleaseIdempotencyIntent(scopeKey, fp, reservedBaselineID)
					}
					_ = bc.baselineStore.CommitIdempotencyIntent(scopeKey, fp, prev.ResourceID)
					committedIntent = true
				}
				return bc.replayAndReconcileBaseline(prev.ResourceID, auditID, sess, opKey, fp, detailMode)
			}
		}
	}

	disableCommands := isEffectiveReadOnlyAutonomy(bc.cfg, sess) || suiteDisableReviewerCommandsFromContext(ctx)
	sb, _, warnings, err := buildWorkspaceSandboxWithOptions(normWS, "", bc.cfg, disableCommands)
	if err != nil {
		return nil, err
	}

	reqText, reqSource, err := resolveBaselineRequirementsText(sb, req.RequirementsText, req.RequirementsPath)
	if err != nil {
		return nil, err
	}

	hostFamily := req.CallerFamily
	if strings.TrimSpace(hostFamily) == "" && sess != nil {
		hostFamily = sess.HostFamily
	}
	hostFamily = config.DetectHostFamily(hostFamily, os.Getenv("CROSSVERIFY_HOST_FAMILY"), hostClientName)

	selectedModels, err := config.SelectReviewers(bc.cfg, config.SelectionRequest{
		HostFamily:      hostFamily,
		Models:          req.Models,
		ReviewerCount:   1,
		AllowSameFamily: req.AllowSameFamily,
	})
	if err != nil {
		return nil, err
	}
	if len(selectedModels) == 0 {
		return nil, errors.New("no independent reviewer model available for baseline analysis")
	}
	targetModel := selectedModels[0]
	eng, err := resolveReviewerEngine(bc.cfg, bc.engines, targetModel)
	if err != nil {
		return nil, err
	}

	var fallbacks []types.ModelConfig
	if len(req.Models) == 0 {
		fallbacks = config.FallbackCandidates(bc.cfg, targetModel, hostFamily, nil, req.AllowSameFamily, nil)
	}

	var (
		attemptID  string
		costLedger *engine.CostLedger
		released   bool
		failMsg    = "baseline analysis aborted"
	)
	if auditID != "" {
		_, claimedAttemptID, cerr := claimCollabAttemptIfLive(bc.store, bc.collab, auditID, types.CollabAttemptBaseline, "", "", "")
		if cerr != nil {
			return nil, cerr
		}
		attemptID = claimedAttemptID
		defer func() {
			if released {
				return
			}
			if _, rerr := bc.collab.ReleaseCollabAttempt(auditID, attemptID, "failed", failMsg, nil); rerr == nil {
				released = true
			}
		}()

		var sessBudget float64
		if sess != nil {
			sessBudget = sess.Request.CostBudgetUSD
		}
		costLedger = newAuditCostLedger(bc.collab, auditID, req.CostBudgetUSD, sessBudget, true)
	} else {
		var aerr error
		attemptID, aerr = session.NewAttemptID()
		if aerr != nil {
			attemptID = fmt.Sprintf("bsl_att_%d", time.Now().UTC().UnixNano())
		}
		costLedger = engine.NewCostLedger(req.CostBudgetUSD, nil)
	}

	egressPolicy := config.ResolveProjectEgressPolicy(bc.cfg, sb.Root())
	maxTurns := resolveEffectiveMaxTurns(bc.cfg, "", false, 0)
	if maxTurns < 3 {
		maxTurns = 3
	}

	snapshotSHA, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if herr != nil {
		failMsg = fmt.Sprintf("workspace fingerprint failed: %v", herr)
		return nil, fmt.Errorf("compute workspace fingerprint for baseline: %w", herr)
	}

	sysPrompt := collab.BuildBaselineSystemPrompt()
	userPrompt := collab.BuildBaselineUserPrompt(reqText, reqSource)

	type baselineTurnKey struct {
		candidate int
		turn      int
	}
	var valMu sync.Mutex
	parseRetries := map[int]int{}
	acceptedTurns := map[baselineTurnKey]*types.AnalysisBaseline{}

	roundAuditID := auditID
	if roundAuditID == "" {
		roundAuditID = "bsl-preaudit"
	}

	suiteLedger := suiteCostLedgerFromContext(ctx)
	if suiteLedger != nil && suiteLedger.Scope() == "" {
		suiteLedger.SetScope(engine.BudgetScopeSuite)
	}

	out, rerr := eng.RunRound(ctx, engine.RoundRequest{
		AuditID:             roundAuditID,
		AttemptID:           attemptID,
		Round:               1,
		ReviewerAlias:       "baseline",
		Target:              targetModel,
		FallbackTargets:     fallbacks,
		AllowFailover:       len(req.Models) == 0,
		Sandbox:             sb,
		SystemPrompt:        sysPrompt,
		UserPrompt:          userPrompt,
		ColdStart:           true,
		MaxTurns:            maxTurns,
		SoftContextBytes:    bc.cfg.Defaults.SoftContextBytes,
		HardContextBytes:    bc.cfg.Defaults.HardContextBytes,
		EgressPolicy:        egressPolicy,
		CostLedger:          costLedger,
		SecondaryCostLedger: suiteLedger,
		Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
			parsed, perr := collab.ParseBaselineOutput(in.RawAssistantText)
			if perr != nil {
				valMu.Lock()
				retries := parseRetries[in.CandidateIndex]
				if retries < 1 && in.Turn < in.MaxTurns {
					parseRetries[in.CandidateIndex] = retries + 1
					valMu.Unlock()
					return engine.TurnValidationResult{
						Accepted:    false,
						RetryPrompt: fmt.Sprintf("Your response could not be parsed as a valid AnalysisBaseline JSON (%v). Emit ONLY a single valid JSON object matching the AnalysisBaseline schema now.", perr),
					}
				}
				valMu.Unlock()
				return engine.TurnValidationResult{
					FatalErr: fmt.Errorf("failed to parse AnalysisBaseline after turn %d: %w", in.Turn, perr),
				}
			}
			valMu.Lock()
			acceptedTurns[baselineTurnKey{candidate: in.CandidateIndex, turn: in.Turn}] = parsed
			valMu.Unlock()
			return engine.TurnValidationResult{Accepted: true}
		},
	}, onProgress)
	if rerr != nil {
		failMsg = rerr.Error()
		return nil, fmt.Errorf("run baseline analysis: %w", rerr)
	}

	valMu.Lock()
	parsed := acceptedTurns[baselineTurnKey{candidate: out.WinningCandidateIndex, turn: out.FinalTurn}]
	valMu.Unlock()
	if parsed == nil {
		var perr error
		parsed, perr = collab.ParseBaselineOutput(out.RawAssistantText)
		if perr != nil {
			failMsg = perr.Error()
			return nil, fmt.Errorf("parse final baseline output: %w", perr)
		}
	}

	usedModelID := strings.TrimSpace(out.UsedModel.Model)
	if usedModelID == "" {
		usedModelID = targetModel.Model
	}
	usedProvider := strings.TrimSpace(out.UsedModel.Provider)
	if usedProvider == "" {
		usedProvider = targetModel.Provider
	}

	now := time.Now().UTC()
	baseline, err := collab.BuildAnalysisBaseline(
		parsed,
		normWS,
		auditID,
		reqText,
		reqSource,
		snapshotSHA,
		usedModelID,
		usedProvider,
		now,
	)
	if err != nil {
		failMsg = err.Error()
		return nil, err
	}
	if reservedBaselineID != "" {
		baseline.ID = reservedBaselineID
		digest, derr := collab.ComputeBaselineDigest(baseline)
		if derr != nil {
			return nil, derr
		}
		baseline.BaselineDigest = digest
	}

	rec := &persistence.StandaloneBaselineRecord{
		BaselineSchemaVersion: persistence.CurrentBaselineSchemaVersion,
		Baseline:              baseline,
		CreatedAt:             now,
		UpdatedAt:             now,
	}
	if serr := bc.baselineStore.SaveNew(rec); serr != nil {
		if scopeKey != "" && reservedBaselineID != "" && errors.Is(serr, os.ErrExist) {
			if auditID != "" && bc.collab != nil {
				recDisk, lerr := bc.baselineStore.Load(reservedBaselineID)
				if lerr != nil {
					failMsg = lerr.Error()
					return nil, fmt.Errorf("load existing baseline %s: %w", reservedBaselineID, lerr)
				}
				if recDisk == nil {
					failMsg = "existing baseline record is nil"
					return nil, fmt.Errorf("load existing baseline %q: empty record", reservedBaselineID)
				}
				var replayOtherID string
				releasedCS, uerr := bc.collab.ReleaseCollabAttempt(auditID, attemptID, "completed", "", func(st *persistence.CollabState) error {
					var rerr error
					replayOtherID, rerr = reconcileBaselineAdoptionInState(st, sess, recDisk.Baseline, opKey, fp, idempKey, now)
					return rerr
				})
				if uerr != nil {
					failMsg = uerr.Error()
					return nil, fmt.Errorf("adopt existing baseline %s into audit %s: %w", reservedBaselineID, auditID, uerr)
				}
				released = true
				if replayOtherID != "" && replayOtherID != reservedBaselineID {
					_ = bc.baselineStore.ReleaseIdempotencyIntent(scopeKey, fp, reservedBaselineID)
					if cerr := bc.baselineStore.CommitIdempotencyIntent(scopeKey, fp, replayOtherID); cerr != nil {
						committedIntent = true
						return nil, fmt.Errorf("commit baseline idempotency intent %s: %w", replayOtherID, cerr)
					}
					committedIntent = true
					return bc.replayAndReconcileBaseline(replayOtherID, auditID, sess, opKey, fp, detailMode)
				}
				if cerr := bc.baselineStore.CommitIdempotencyIntent(scopeKey, fp, reservedBaselineID); cerr != nil {
					committedIntent = true
					return nil, fmt.Errorf("commit baseline idempotency intent %s: %w", reservedBaselineID, cerr)
				}
				committedIntent = true
				cp := types.CloneAnalysisBaseline(recDisk.Baseline)
				return buildBaselineCreateResponse(auditID, releasedCS, sess, &cp, detailMode, true, nil), nil
			}
			if cerr := bc.baselineStore.CommitIdempotencyIntent(scopeKey, fp, reservedBaselineID); cerr != nil {
				committedIntent = true
				return nil, fmt.Errorf("commit baseline idempotency intent %s: %w", reservedBaselineID, cerr)
			}
			committedIntent = true
			return bc.replayAndReconcileBaseline(reservedBaselineID, auditID, sess, opKey, fp, detailMode)
		}
		failMsg = serr.Error()
		return nil, fmt.Errorf("save standalone baseline %s: %w", baseline.ID, serr)
	}

	updatedCS := cs
	if auditID != "" && bc.collab != nil {
		adoptedCopy := types.CloneAnalysisBaseline(baseline)
		var replayOtherID string
		releasedCS, uerr := bc.collab.ReleaseCollabAttempt(auditID, attemptID, "completed", "", func(st *persistence.CollabState) error {
			var rerr error
			replayOtherID, rerr = reconcileBaselineAdoptionInState(st, sess, adoptedCopy, opKey, fp, idempKey, now)
			return rerr
		})
		if uerr != nil {
			failMsg = uerr.Error()
			return nil, fmt.Errorf("adopt baseline %s into audit %s: %w", baseline.ID, auditID, uerr)
		}
		released = true
		if replayOtherID != "" && replayOtherID != baseline.ID {
			if scopeKey != "" && reservedBaselineID != "" {
				_ = bc.baselineStore.ReleaseIdempotencyIntent(scopeKey, fp, reservedBaselineID)
				if cerr := bc.baselineStore.CommitIdempotencyIntent(scopeKey, fp, replayOtherID); cerr != nil {
					committedIntent = true
					return nil, fmt.Errorf("commit baseline idempotency intent %s: %w", replayOtherID, cerr)
				}
				committedIntent = true
			}
			return bc.replayAndReconcileBaseline(replayOtherID, auditID, sess, opKey, fp, detailMode)
		}
		updatedCS = releasedCS
	}

	if scopeKey != "" && reservedBaselineID != "" {
		if cerr := bc.baselineStore.CommitIdempotencyIntent(scopeKey, fp, reservedBaselineID); cerr != nil {
			committedIntent = true
			return nil, fmt.Errorf("commit baseline idempotency intent %s: %w", reservedBaselineID, cerr)
		}
		committedIntent = true
	}

	cp := types.CloneAnalysisBaseline(baseline)
	warnings = appendUniqueWarnings(warnings, out.Warnings...)
	return buildBaselineCreateResponse(auditID, updatedCS, sess, &cp, detailMode, false, warnings), nil
}

func ensureBaselineInSlice(st *persistence.CollabState, bsl types.AnalysisBaseline) {
	if st == nil {
		return
	}
	for _, existing := range st.Baselines {
		if existing.ID == bsl.ID {
			return
		}
	}
	st.Baselines = append(st.Baselines, types.CloneAnalysisBaseline(bsl))
}

func reconcileBaselineAdoptionInState(
	st *persistence.CollabState,
	sess *persistence.Session,
	bsl types.AnalysisBaseline,
	opKey, fp, idempKey string,
	now time.Time,
) (string, error) {
	if now.IsZero() {
		now = time.Now().UTC()
	}
	ensureCollabInitializedWithSession(st, sess, now)
	adoptedCopy := types.CloneAnalysisBaseline(bsl)
	if opKey != "" {
		if prev, receiptExists := st.AppliedOpIDs[opKey]; receiptExists {
			if prev.RequestFingerprint != fp {
				if idempKey == "" {
					idempKey = strings.TrimPrefix(opKey, "baseline:")
				}
				return "", fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, idempKey)
			}
			if prev.Status == "applied" && strings.TrimSpace(prev.ResourceID) != "" && prev.ResourceID != adoptedCopy.ID {
				return prev.ResourceID, nil
			}
			// Receipt already exists: ensure baseline is in st.Baselines if somehow absent,
			// WITHOUT modifying st.ActiveBaselineID (preserving any newer active baseline).
			ensureBaselineInSlice(st, adoptedCopy)
			return "", nil
		}
		// !receiptExists (first adoption or interrupted after SaveNew before audit adoption):
		ensureBaselineInSlice(st, adoptedCopy)
		st.ActiveBaselineID = adoptedCopy.ID
		if st.AppliedOpIDs == nil {
			st.AppliedOpIDs = map[string]types.OpReceipt{}
		}
		st.AppliedOpIDs[opKey] = types.OpReceipt{
			Key:                opKey,
			RequestFingerprint: fp,
			ResourceID:         adoptedCopy.ID,
			Status:             "applied",
			RecordedAt:         now,
		}
		return "", nil
	}
	ensureBaselineInSlice(st, adoptedCopy)
	st.ActiveBaselineID = adoptedCopy.ID
	return "", nil
}

func (bc *baselineCoordinator) replayAndReconcileBaseline(
	baselineID string,
	auditID string,
	sess *persistence.Session,
	opKey string,
	fp string,
	detailMode string,
) (*transport.BaselineResponse, error) {
	rec, lerr := bc.baselineStore.Load(baselineID)
	if lerr != nil {
		return nil, fmt.Errorf("load replayed baseline %q: %w", baselineID, lerr)
	}
	if rec == nil {
		return nil, fmt.Errorf("load replayed baseline %q: empty record", baselineID)
	}
	var reconciledCS *persistence.CollabState
	if auditID != "" {
		if bc.collab == nil || bc.store == nil {
			return nil, errors.New("collaboration store is not initialized")
		}
		now := time.Now().UTC()
		updated, uerr := bc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(bc.store, auditID); err != nil {
				return err
			}
			ensureCollabInitializedWithSession(st, sess, now)
			adoptedCopy := types.CloneAnalysisBaseline(rec.Baseline)
			if opKey != "" {
				if prev, receiptExists := st.AppliedOpIDs[opKey]; receiptExists {
					if prev.RequestFingerprint != fp {
						return fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q reused with different parameters", session.ErrIdempotencyConflict, strings.TrimPrefix(opKey, "baseline:"))
					}
					// Receipt already exists: ensure baseline is present without modifying st.ActiveBaselineID.
					ensureBaselineInSlice(st, adoptedCopy)
					return nil
				}
				// Interrupted after SaveNew before audit adoption: reconcile atomically.
				ensureBaselineInSlice(st, adoptedCopy)
				st.ActiveBaselineID = adoptedCopy.ID
				if st.AppliedOpIDs == nil {
					st.AppliedOpIDs = map[string]types.OpReceipt{}
				}
				st.AppliedOpIDs[opKey] = types.OpReceipt{
					Key:                opKey,
					RequestFingerprint: fp,
					ResourceID:         adoptedCopy.ID,
					Status:             "applied",
					RecordedAt:         now,
				}
				return nil
			}
			ensureBaselineInSlice(st, adoptedCopy)
			if strings.TrimSpace(st.ActiveBaselineID) == "" {
				st.ActiveBaselineID = adoptedCopy.ID
			}
			return nil
		})
		if uerr != nil {
			return nil, fmt.Errorf("reconcile baseline %s into audit %s: %w", baselineID, auditID, uerr)
		}
		reconciledCS = updated
	}
	cp := types.CloneAnalysisBaseline(rec.Baseline)
	return buildBaselineCreateResponse(auditID, reconciledCS, sess, &cp, detailMode, true, nil), nil
}

func (bc *baselineCoordinator) replayBaselineByID(
	baselineID string,
	auditID string,
	_ *persistence.CollabState,
	sess *persistence.Session,
	detailMode string,
) (*transport.BaselineResponse, error) {
	return bc.replayAndReconcileBaseline(baselineID, auditID, sess, "", "", detailMode)
}

func (bc *baselineCoordinator) getBaseline(req transport.BaselineRequest, detailMode string) (*transport.BaselineResponse, error) {
	baselineID := strings.TrimSpace(req.BaselineID)
	auditID := strings.TrimSpace(req.AuditID)
	rawWS := strings.TrimSpace(req.WorkspacePath)

	if baselineID != "" {
		rec, err := bc.baselineStore.Load(baselineID)
		if err == nil && rec != nil {
			cp := types.CloneAnalysisBaseline(rec.Baseline)
			var cs *persistence.CollabState
			if auditID != "" && bc.collab != nil {
				cs, _ = bc.collab.Load(auditID)
			} else if cp.AuditID != "" && bc.collab != nil {
				auditID = cp.AuditID
				cs, _ = bc.collab.Load(auditID)
			}
			var state types.CollaborationState
			if cs != nil {
				state = cs.CollaborationState
			}
			return &transport.BaselineResponse{
				BaselineID:         cp.ID,
				AuditID:            auditID,
				CollaborationState: state,
				Baseline:           &cp,
				NextAction:         "Run verify_baseline(action=compare) or pass baseline_id to verify_start.",
			}, nil
		}
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("load baseline %q: %w", baselineID, err)
		}
		if auditID != "" && bc.collab != nil {
			cs, cerr := bc.collab.Load(auditID)
			if cerr == nil && cs != nil {
				for _, b := range cs.Baselines {
					if b.ID == baselineID {
						cp := types.CloneAnalysisBaseline(b)
						return &transport.BaselineResponse{
							BaselineID:         cp.ID,
							AuditID:            auditID,
							CollaborationState: cs.CollaborationState,
							Baseline:           &cp,
							NextAction:         "Run verify_baseline(action=compare) against the implementation workspace.",
						}, nil
					}
				}
			}
		}
		return nil, fmt.Errorf("baseline %q not found", baselineID)
	}

	if auditID != "" {
		if bc.store == nil {
			return nil, errors.New("audit session store is not initialized")
		}
		sess, err := bc.store.Load(auditID)
		if err != nil {
			return nil, fmt.Errorf("load audit %s: %w", auditID, err)
		}
		if bc.collab != nil {
			_, _, _ = bc.collab.FinalizeInterruptedCollab(auditID, false)
		}
		var cs *persistence.CollabState
		if bc.collab != nil {
			cs, err = bc.collab.Load(auditID)
			if err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, fmt.Errorf("load collaboration state %s: %w", auditID, err)
			}
		}
		var active *types.AnalysisBaseline
		var list []types.AnalysisBaseline
		var activeID string
		state := collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
		if cs != nil {
			if cs.CollaborationState != "" {
				state = cs.CollaborationState
			}
			activeID = cs.ActiveBaselineID
			list = cloneBaselinesList(cs.Baselines)
			for i := range list {
				if list[i].ID == activeID {
					cp := types.CloneAnalysisBaseline(list[i])
					active = &cp
					break
				}
			}
		}
		resp := &transport.BaselineResponse{
			BaselineID:         activeID,
			AuditID:            auditID,
			CollaborationState: state,
			Baseline:           active,
			Baselines:          list,
		}
		if detailMode == "compact" && active != nil {
			resp.Baselines = nil
		}
		return resp, nil
	}

	if rawWS != "" {
		normWS, err := config.NormalizeWorkspacePath(rawWS)
		if err != nil {
			return nil, err
		}
		baselines, err := bc.baselineStore.ListForWorkspace(normWS)
		if err != nil {
			return nil, err
		}
		var latest *types.AnalysisBaseline
		latestID := ""
		if len(baselines) > 0 {
			cp := types.CloneAnalysisBaseline(baselines[0])
			latest = &cp
			latestID = cp.ID
		}
		return &transport.BaselineResponse{
			BaselineID: latestID,
			Baseline:   latest,
			Baselines:  baselines,
		}, nil
	}

	return nil, errors.New("baseline_id, audit_id, or workspace_path is required for action=get")
}

func (bc *baselineCoordinator) compareBaseline(ctx context.Context, req transport.BaselineRequest, detailMode string) (*transport.BaselineResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	baselineID := strings.TrimSpace(req.BaselineID)
	auditID := strings.TrimSpace(req.AuditID)

	var (
		sess   *persistence.Session
		cs     *persistence.CollabState
		target *types.AnalysisBaseline
		normWS string
		err    error
	)

	if auditID != "" {
		if bc.store == nil || bc.collab == nil {
			return nil, errors.New("audit stores are not initialized")
		}
		normWS, auditID, sess, cs, err = bc.resolveWorkspaceAndSession(req.WorkspacePath, auditID)
		if err != nil {
			return nil, err
		}
	}

	if baselineID != "" {
		if cs != nil {
			for _, b := range cs.Baselines {
				if b.ID == baselineID {
					cp := types.CloneAnalysisBaseline(b)
					target = &cp
					break
				}
			}
		}
		if target == nil {
			rec, lerr := bc.baselineStore.Load(baselineID)
			if lerr != nil {
				return nil, fmt.Errorf("load baseline %q: %w", baselineID, lerr)
			}
			if rec == nil {
				return nil, fmt.Errorf("baseline %q not found", baselineID)
			}
			cp := types.CloneAnalysisBaseline(rec.Baseline)
			target = &cp
		}
	} else if cs != nil && cs.ActiveBaselineID != "" {
		for _, b := range cs.Baselines {
			if b.ID == cs.ActiveBaselineID {
				cp := types.CloneAnalysisBaseline(b)
				target = &cp
				break
			}
		}
	}

	if target == nil {
		return nil, errors.New("active baseline not found; provide baseline_id or an audit_id with an adopted baseline")
	}
	if verr := collab.VerifyBaselineDigest(*target); verr != nil {
		return nil, fmt.Errorf("verify baseline %q integrity: %w", target.ID, verr)
	}

	if normWS == "" {
		if strings.TrimSpace(req.WorkspacePath) != "" {
			normWS, err = config.NormalizeWorkspacePath(req.WorkspacePath)
			if err != nil {
				return nil, err
			}
		} else {
			normWS = strings.TrimSpace(target.NormalizedWorkspacePath)
		}
	}
	if strings.TrimSpace(target.NormalizedWorkspacePath) != "" && normWS != "" && strings.TrimSpace(target.NormalizedWorkspacePath) != normWS {
		return nil, fmt.Errorf("baseline %q workspace %q does not match workspace %q", target.ID, target.NormalizedWorkspacePath, normWS)
	}

	disableCommands := isEffectiveReadOnlyAutonomy(bc.cfg, sess) || suiteDisableReviewerCommandsFromContext(ctx)
	sb, _, warnings, err := buildWorkspaceSandboxWithOptions(normWS, "", bc.cfg, disableCommands)
	if err != nil {
		return nil, err
	}

	snapshotSHA, herr := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if herr != nil {
		return nil, fmt.Errorf("compute workspace fingerprint for baseline comparison: %w", herr)
	}
	var extraNonLive []string
	if sess != nil && strings.TrimSpace(sess.Request.PlanText) != "" {
		extraNonLive = append(extraNonLive, sess.Request.PlanText)
	}
	scan := CollectBaselineCoverageScan(sb, target.RequirementsSource, 0, extraNonLive...)
	if scan.Incomplete && scan.IncompleteReason != "" {
		warnings = appendUniqueWarnings(warnings, scan.IncompleteReason)
	}

	var existingEnrichments map[string]types.FindingEnrichment
	if cs != nil {
		existingEnrichments = cs.Enrichments
	}

	missingIDs, gapRationales, _ := evaluateBaselineCoverage(target.Items, scan, existingEnrichments)
	now := time.Now().UTC()

	if auditID != "" && bc.collab != nil {
		var newGaps []types.FindingEnrichment
		var cmpWarnings []string
		updatedCS, uerr := bc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			if err := ensureLiveSessionInStore(bc.store, auditID); err != nil {
				return err
			}
			ensureCollabInitializedWithSession(st, sess, now)
			if st.ActiveAttempt != nil {
				return fmt.Errorf("%w: audit %s has active collaboration attempt %s (%s)", session.ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind)
			}
			// Adopt target baseline if not yet stored on this audit's collab sidecar.
			foundBaseline := false
			for _, b := range st.Baselines {
				if b.ID == target.ID {
					foundBaseline = true
					break
				}
			}
			if !foundBaseline {
				st.Baselines = append(st.Baselines, types.CloneAnalysisBaseline(*target))
			}
			if strings.TrimSpace(st.ActiveBaselineID) == "" {
				st.ActiveBaselineID = target.ID
			}

			if len(missingIDs) > 0 {
				gaps, gwarn := collab.CompareBaselineToImplementation(collab.BaselineGapInput{
					Baseline:         *target,
					ImplementedFiles: scan.LiveCodeFiles,
					ExistingFindings: st.Enrichments,
					MissingItemIDs:   missingIDs,
					GapRationales:    gapRationales,
					SnapshotSHA:      snapshotSHA,
					Now:              now,
				})
				cmpWarnings = append(cmpWarnings, gwarn...)
				if len(gaps) > 0 {
					if st.Enrichments == nil {
						st.Enrichments = map[string]types.FindingEnrichment{}
					}
					for _, g := range gaps {
						st.Enrichments[g.FindingID] = types.CloneFindingEnrichment(g)
					}
					newGaps = gaps
				}
			}
			return nil
		})
		if uerr != nil {
			return nil, uerr
		}
		warnings = appendUniqueWarnings(warnings, cmpWarnings...)
		if len(missingIDs) > 0 && len(newGaps) == 0 && updatedCS != nil {
			newGaps = collectExistingBaselineGaps(updatedCS.Enrichments, target.ID)
		}
		var cp *types.AnalysisBaseline
		if detailMode == "full" {
			bcp := types.CloneAnalysisBaseline(*target)
			cp = &bcp
		}
		return &transport.BaselineResponse{
			BaselineID:         target.ID,
			AuditID:            auditID,
			CollaborationState: updatedCS.CollaborationState,
			Baseline:           cp,
			GapFindings:        newGaps,
			NextAction:         "Review baseline gap findings (note OPTIONAL items remain advisory Severity=LOW) via verify_findings / verify_discuss.",
			Warnings:           warnings,
		}, nil
	}

	var (
		gaps        []types.FindingEnrichment
		cmpWarnings []string
	)
	if len(missingIDs) > 0 {
		gaps, cmpWarnings = collab.CompareBaselineToImplementation(collab.BaselineGapInput{
			Baseline:         *target,
			ImplementedFiles: scan.LiveCodeFiles,
			ExistingFindings: existingEnrichments,
			MissingItemIDs:   missingIDs,
			GapRationales:    gapRationales,
			SnapshotSHA:      snapshotSHA,
			Now:              now,
		})
	}
	warnings = appendUniqueWarnings(warnings, cmpWarnings...)
	var cp *types.AnalysisBaseline
	if detailMode == "full" {
		bcp := types.CloneAnalysisBaseline(*target)
		cp = &bcp
	}
	return &transport.BaselineResponse{
		BaselineID:  target.ID,
		Baseline:    cp,
		GapFindings: gaps,
		NextAction:  "Pass baseline_id into verify_start or resolve uncovered requirements before verification.",
		Warnings:    warnings,
	}, nil
}

func resolveBaselineRequirementsText(sb *sandbox.Sandbox, inlineText, relPath string) (string, string, error) {
	trimmedInline := strings.TrimSpace(inlineText)
	trimmedPath := strings.TrimSpace(relPath)
	if trimmedPath != "" {
		fileText, err := readWorkspaceTextFull(sb, trimmedPath, 2*1024*1024)
		if err != nil {
			return "", "", fmt.Errorf("read requirements_path %q: %w", trimmedPath, err)
		}
		if trimmedInline == "" {
			return fileText, filepath.ToSlash(trimmedPath), nil
		}
		return trimmedInline + "\n\n" + fileText, "inline+" + filepath.ToSlash(trimmedPath), nil
	}
	if trimmedInline == "" {
		return "", "", errors.New("requirements_text or requirements_path cannot be empty")
	}
	return inlineText, "inline", nil
}

// readWorkspaceTextFull reads a regular non-sensitive text file cleanly through sandbox.Sandbox,
// preserving Plane 2 egress redaction, symlink jail protection, and deny-glob enforcement.
func readWorkspaceTextFull(sb *sandbox.Sandbox, relPath string, maxBytes int) (string, error) {
	if sb == nil {
		return "", errors.New("sandbox is not initialized")
	}
	if maxBytes <= 0 {
		maxBytes = 512 * 1024
	}
	var out strings.Builder
	start := 1
	for page := 0; page < 200; page++ {
		raw, truncated, err := sb.ReadFile(relPath, start, start+sandbox.MaxReadLines-1)
		if err != nil {
			return "", err
		}
		if page == 0 && strings.HasPrefix(raw, "[file ") && strings.Contains(raw, " is empty]") {
			return "", fmt.Errorf("file %q is empty", relPath)
		}
		lastLine := start - 1
		lines := strings.Split(raw, "\n")
		for _, line := range lines {
			if strings.HasPrefix(line, "[truncated at line ") || strings.HasPrefix(line, "[file ") {
				continue
			}
			colonIdx := strings.Index(line, ": ")
			if colonIdx > 0 {
				if n, nerr := strconv.Atoi(line[:colonIdx]); nerr == nil && n >= start {
					if out.Len() > 0 {
						out.WriteByte('\n')
					}
					out.WriteString(line[colonIdx+2:])
					lastLine = n
					if out.Len() >= maxBytes {
						return "", fmt.Errorf("requirements file %q exceeds maximum size %d bytes", relPath, maxBytes)
					}
					continue
				}
			}
		}
		if !truncated || lastLine < start {
			break
		}
		start = lastLine + 1
	}
	if strings.TrimSpace(out.String()) == "" {
		return "", fmt.Errorf("file %q has no readable content", relPath)
	}
	return out.String(), nil
}

// BaselineCoverageOutcome classifies baseline requirement live-code coverage strictly
// across four mutually exclusive outcomes (F-006).
type BaselineCoverageOutcome string

const (
	BaselineCoverageImplemented          BaselineCoverageOutcome = "implemented_in_live_code"
	BaselineCoverageCandidateMatchOnly   BaselineCoverageOutcome = "candidate_match_only"
	BaselineCoverageNoQualifyingMatch    BaselineCoverageOutcome = "no_qualifying_match_advisory"
	BaselineCoverageInsufficientCoverage BaselineCoverageOutcome = "insufficient_coverage"
)

// BaselineItemCoverageResult summarizes the 4-outcome live-code evaluation of a single
// BaselineRequirementItem.
type BaselineItemCoverageResult struct {
	ItemID           string
	RequirementClass types.RequirementClass
	Outcome          BaselineCoverageOutcome
	MatchedCriteria  []string
	MissingCriteria  []string
	MatchedLiveFiles []string
	MatchedNonLive   []string
	Rationale        string
}

type liveCodeFunc struct {
	name          string
	bodyTokens    map[string]bool
	lowerBodyText string
}

type liveCodeUnit struct {
	relPath       string
	lowerPath     string
	execTokens    map[string]bool
	lowerExecCode string
	funcs         []liveCodeFunc
}

// BaselineCoverageScan holds read-only, comment/stub/doc/test-stripped workspace evidence
// plus deterministic completeness flags for the 4-outcome baseline coverage evaluator.
type BaselineCoverageScan struct {
	LiveCodeFiles    []string
	liveUnits        []liveCodeUnit
	liveTokenGlobal  map[string]bool
	liveBodyGlobal   string
	nonLiveCorpus    string
	nonLiveTokens    map[string]bool
	Truncated        bool
	SizeCapHit       bool
	DeniedExcluded   bool
	ReadErrors       int
	Incomplete       bool
	IncompleteReason string
}

const (
	defaultBaselineScanMaxFiles    = 500
	maxBaselineScanFileBytes       = 512 * 1024
	maxBaselineScanTotalBytes      = 4 * 1024 * 1024
)

var todoStubLineRe = regexp.MustCompile(`(?i)\b(todo|fixme|xxx|not[ _]?implemented|unimplemented!|todo!|notimplementederror)\b`)

// CollectBaselineCoverageScan walks sb read-only without mutating disk or cache and separates
// stripped live executable source code from comments, docstrings, TODO/stub bodies, tests, docs,
// and extra non-live text (such as PlanText).
func CollectBaselineCoverageScan(
	sb *sandbox.Sandbox,
	requirementsSource string,
	maxFiles int,
	extraNonLiveCorpus ...string,
) BaselineCoverageScan {
	var scan BaselineCoverageScan
	scan.liveTokenGlobal = map[string]bool{}
	scan.nonLiveTokens = map[string]bool{}

	var nonLiveBuf strings.Builder
	for _, extra := range extraNonLiveCorpus {
		if t := strings.TrimSpace(extra); t != "" {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(strings.ToLower(t))
		}
	}

	if sb == nil {
		scan.Incomplete = true
		scan.IncompleteReason = "workspace sandbox is nil; coverage cannot be established"
		scan.nonLiveCorpus = nonLiveBuf.String()
		scan.nonLiveTokens = tokenizeCoverageCorpus(scan.nonLiveCorpus)
		return scan
	}

	if maxFiles <= 0 {
		maxFiles = defaultBaselineScanMaxFiles
	}
	entries, stats, walkErr := sb.WalkWorkspaceFilesWithStats(maxFiles)
	if walkErr != nil {
		scan.ReadErrors++
		scan.Incomplete = true
		scan.IncompleteReason = fmt.Sprintf("workspace walk failed (%v); coverage incomplete", walkErr)
	}
	if stats.TruncatedByBudget {
		scan.Truncated = true
		scan.Incomplete = true
		if scan.IncompleteReason == "" {
			scan.IncompleteReason = fmt.Sprintf("workspace scan hit %d-file cap; coverage incomplete", maxFiles)
		}
	}
	if stats.ObservedDeniedCount > 0 || stats.DeniedSubtreePruned {
		scan.DeniedExcluded = true
		scan.Incomplete = true
		if scan.IncompleteReason == "" {
			scan.IncompleteReason = "workspace scan excluded files/directories matching active deny policy; coverage incomplete"
		}
	}

	reqSrcNorm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(requirementsSource)), "./")
	var liveGlobalBuf strings.Builder
	var totalBytesRead int64

	for _, ent := range entries {
		slashed := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(ent.RelPath)), "./")
		if slashed == "" || sb.IsSensitivePath(slashed) {
			if slashed != "" && sb.IsSensitivePath(slashed) {
				scan.DeniedExcluded = true
				scan.Incomplete = true
			}
			continue
		}
		if reqSrcNorm != "" && (slashed == reqSrcNorm || strings.EqualFold(slashed, reqSrcNorm)) {
			continue
		}

		isDoc := isBaselineNonLiveDocPath(slashed)
		isTest := isBaselineTestOrFixturePath(slashed)
		isCode := isBaselineSourceCodePath(slashed)
		if !isDoc && !isTest && !isCode {
			continue
		}

		if ent.Size > maxBaselineScanFileBytes || totalBytesRead >= maxBaselineScanTotalBytes {
			scan.SizeCapHit = true
			scan.Incomplete = true
			if scan.IncompleteReason == "" {
				scan.IncompleteReason = fmt.Sprintf("workspace scan hit byte cap scanning %q; coverage incomplete", slashed)
			}
			continue
		}

		raw, _, normRel, tooLarge, rerr := sb.ReadWorkspaceBytesLimited(slashed, maxBaselineScanFileBytes)
		if rerr != nil {
			scan.ReadErrors++
			scan.Incomplete = true
			if scan.IncompleteReason == "" {
				scan.IncompleteReason = fmt.Sprintf("workspace scan failed reading %q; coverage incomplete", slashed)
			}
			continue
		}
		if tooLarge {
			scan.SizeCapHit = true
			scan.Incomplete = true
			if scan.IncompleteReason == "" {
				scan.IncompleteReason = fmt.Sprintf("workspace file %q exceeded scan byte cap; coverage incomplete", slashed)
			}
			continue
		}
		totalBytesRead += int64(len(raw))
		if normRel != "" {
			slashed = normRel
		}

		redacted, _ := sandbox.RedactSecrets(string(raw))
		if isDoc || isTest || isGeneratedSourceHeader(redacted) {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(strings.ToLower(slashed))
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(strings.ToLower(redacted))
			continue
		}

		execText, nonLivePart, funcs := extractLiveExecutableCode(slashed, []byte(redacted))
		if strings.TrimSpace(nonLivePart) != "" {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(strings.ToLower(slashed))
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(strings.ToLower(nonLivePart))
		}
		if strings.TrimSpace(execText) == "" && len(funcs) == 0 {
			// File contained only package/imports/comments/stubs.
			scan.LiveCodeFiles = append(scan.LiveCodeFiles, slashed)
			continue
		}

		scan.LiveCodeFiles = append(scan.LiveCodeFiles, slashed)
		lowerExec := strings.ToLower(execText)
		unitTokens := tokenizeCoverageCorpus(lowerExec)
		for tok := range unitTokens {
			scan.liveTokenGlobal[tok] = true
		}
		liveGlobalBuf.WriteByte('\n')
		liveGlobalBuf.WriteString(lowerExec)

		scan.liveUnits = append(scan.liveUnits, liveCodeUnit{
			relPath:       slashed,
			lowerPath:     strings.ToLower(slashed),
			execTokens:    unitTokens,
			lowerExecCode: lowerExec,
			funcs:         funcs,
		})
	}

	sort.Strings(scan.LiveCodeFiles)
	scan.liveBodyGlobal = liveGlobalBuf.String()
	scan.nonLiveCorpus = nonLiveBuf.String()
	scan.nonLiveTokens = tokenizeCoverageCorpus(scan.nonLiveCorpus)
	return scan
}

func isBaselineNonLiveDocPath(relSlash string) bool {
	lower := strings.ToLower(strings.TrimSpace(relSlash))
	base := path.Base(lower)
	ext := path.Ext(lower)
	switch ext {
	case ".md", ".markdown", ".mdx", ".txt", ".rst", ".adoc", ".org",
		".yaml", ".yml", ".json", ".toml", ".ini", ".cfg", ".conf",
		".xml", ".csv", ".lock", ".sum", ".mod":
		return true
	}
	for _, prefix := range []string{"readme", "changelog", "license", "todo", "spec", "prd", "design", "notes", "plan"} {
		if strings.HasPrefix(base, prefix) {
			return true
		}
	}
	for _, dir := range strings.Split(lower, "/") {
		if dir == "docs" || dir == "doc" {
			return true
		}
	}
	return false
}

func isBaselineTestOrFixturePath(relSlash string) bool {
	lower := strings.ToLower(strings.TrimSpace(relSlash))
	base := path.Base(lower)
	if strings.HasSuffix(base, "_test.go") ||
		strings.Contains(base, ".test.") ||
		strings.Contains(base, ".spec.") ||
		strings.HasPrefix(base, "test_") ||
		strings.Contains(base, "_test.") ||
		strings.Contains(base, "_mock.") ||
		strings.HasPrefix(base, "mock_") ||
		strings.Contains(base, ".mock.") {
		return true
	}
	for _, seg := range strings.Split(lower, "/") {
		switch seg {
		case "test", "tests", "__tests__", "__mocks__", "testdata", "fixtures", "mocks":
			return true
		}
	}
	return false
}

func isBaselineSourceCodePath(relSlash string) bool {
	ext := strings.ToLower(path.Ext(strings.TrimSpace(relSlash)))
	switch ext {
	case ".go", ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
		".rs", ".java", ".kt", ".cs", ".rb", ".php", ".c", ".cc", ".cpp",
		".h", ".hpp", ".swift", ".scala", ".sql":
		return true
	default:
		return false
	}
}

func isGeneratedSourceHeader(src string) bool {
	limit := len(src)
	if limit > 512 {
		limit = 512
	}
	head := strings.ToLower(src[:limit])
	return strings.Contains(head, "do not edit") && strings.Contains(head, "code generated")
}

func extractLiveExecutableCode(relSlash string, raw []byte) (execCode string, nonLive string, funcs []liveCodeFunc) {
	lower := strings.ToLower(relSlash)
	if strings.HasSuffix(lower, ".go") {
		if e, nl, f, ok := extractGoLiveExecutableCode(relSlash, raw); ok {
			return e, nl, f
		}
	}
	if strings.HasSuffix(lower, ".py") {
		return extractPythonLiveExecutableCode(string(raw))
	}
	return extractGenericLiveExecutableCode(string(raw))
}

func extractGoLiveExecutableCode(relSlash string, raw []byte) (string, string, []liveCodeFunc, bool) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relSlash, raw, parser.ParseComments)
	if err != nil || file == nil {
		return "", "", nil, false
	}

	var nonLiveBuf strings.Builder
	for _, cg := range file.Comments {
		if cg != nil {
			nonLiveBuf.WriteString(cg.Text())
			nonLiveBuf.WriteByte('\n')
		}
	}

	srcStr := string(raw)
	offsetOf := func(p token.Pos) int {
		if !p.IsValid() {
			return -1
		}
		off := fset.Position(p).Offset
		if off < 0 || off > len(srcStr) {
			return -1
		}
		return off
	}

	var liveBuf strings.Builder
	var liveFuncs []liveCodeFunc

	appendLiveFuncBody := func(sigName string, body *ast.BlockStmt, fullDeclText string) {
		if body == nil || isGoBlockStub(body, srcStr, fset) {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(fullDeclText)
			return
		}
		bodyStart := offsetOf(body.Pos())
		bodyEnd := offsetOf(body.End())
		if bodyStart < 0 || bodyEnd <= bodyStart {
			return
		}
		strippedBody, removedTodo := stripGoBlockCommentsAndTodoLines(srcStr[bodyStart:bodyEnd])
		if strings.TrimSpace(removedTodo) != "" {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(removedTodo)
		}
		if strings.TrimSpace(strippedBody) == "" || isBraceBlockTrivial(strippedBody) {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(fullDeclText)
			return
		}
		lowerBody := strings.ToLower(strippedBody)
		liveBuf.WriteByte('\n')
		if sigName != "" {
			liveBuf.WriteString("func ")
			liveBuf.WriteString(sigName)
			liveBuf.WriteByte(' ')
		}
		liveBuf.WriteString(strippedBody)
		liveFuncs = append(liveFuncs, liveCodeFunc{
			name:          sigName,
			bodyTokens:    tokenizeCoverageCorpus(lowerBody),
			lowerBodyText: lowerBody,
		})
	}

	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			start := offsetOf(d.Pos())
			end := offsetOf(d.End())
			if start < 0 || end <= start {
				continue
			}
			fullDeclText := srcStr[start:end]
			sigName := ""
			if d.Name != nil {
				sigName = d.Name.Name
			}
			if isGoFuncStub(d, srcStr, fset) {
				nonLiveBuf.WriteByte('\n')
				nonLiveBuf.WriteString(fullDeclText)
				continue
			}
			appendLiveFuncBody(sigName, d.Body, fullDeclText)

		case *ast.GenDecl:
			if d.Tok == token.IMPORT {
				continue
			}
			start := offsetOf(d.Pos())
			end := offsetOf(d.End())
			if start < 0 || end <= start {
				continue
			}
			fullDeclText := srcStr[start:end]
			// Standalone type/interface/struct declarations and non-executable const/var
			// declarations are candidate matches only, never live executable implementations.
			if d.Tok == token.TYPE || d.Tok == token.CONST {
				nonLiveBuf.WriteByte('\n')
				nonLiveBuf.WriteString(fullDeclText)
				continue
			}
			// For var declarations, only qualifying non-stub FuncLit initializers count as
			// live executable units; everything else stays in candidateTokens (nonLiveBuf).
			extractedFuncLit := false
			for _, spec := range d.Specs {
				vs, ok := spec.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, val := range vs.Values {
					fl, ok := val.(*ast.FuncLit)
					if !ok {
						continue
					}
					specStart := offsetOf(vs.Pos())
					specEnd := offsetOf(vs.End())
					specText := fullDeclText
					if specStart >= 0 && specEnd > specStart {
						specText = srcStr[specStart:specEnd]
					}
					sigName := ""
					if i < len(vs.Names) && vs.Names[i] != nil && vs.Names[i].Name != "_" {
						sigName = vs.Names[i].Name
					}
					if sigName == "" || isGoBlockStub(fl.Body, srcStr, fset) {
						nonLiveBuf.WriteByte('\n')
						nonLiveBuf.WriteString(specText)
						continue
					}
					appendLiveFuncBody(sigName, fl.Body, specText)
					extractedFuncLit = true
				}
			}
			if !extractedFuncLit {
				nonLiveBuf.WriteByte('\n')
				nonLiveBuf.WriteString(fullDeclText)
			}
		}
	}

	return liveBuf.String(), nonLiveBuf.String(), liveFuncs, true
}

func isGoFuncStub(fn *ast.FuncDecl, srcStr string, fset *token.FileSet) bool {
	if fn == nil || fn.Body == nil {
		return true
	}
	return isGoBlockStub(fn.Body, srcStr, fset)
}

func isGoBlockStub(body *ast.BlockStmt, srcStr string, fset *token.FileSet) bool {
	if body == nil || len(body.List) == 0 {
		return true
	}
	if len(body.List) == 1 {
		switch stmt := body.List[0].(type) {
		case *ast.ReturnStmt:
			if isTrivialGoReturnStmt(stmt) {
				return true
			}
		case *ast.ExprStmt:
			if isStubPanicCall(stmt.X) {
				return true
			}
		case *ast.AssignStmt:
			if isBlankOnlyGoAssign(stmt) {
				return true
			}
		case *ast.EmptyStmt:
			return true
		}
	}
	// If every statement in the body is trivial blank assign, empty stmt, or trivial return/panic stub, treat as stub.
	allTrivial := true
	for _, st := range body.List {
		switch stmt := st.(type) {
		case *ast.ReturnStmt:
			if !isTrivialGoReturnStmt(stmt) {
				allTrivial = false
			}
		case *ast.AssignStmt:
			if !isBlankOnlyGoAssign(stmt) {
				allTrivial = false
			}
		case *ast.ExprStmt:
			if !isStubPanicCall(stmt.X) {
				allTrivial = false
			}
		case *ast.EmptyStmt:
			// trivial
		default:
			allTrivial = false
		}
		if !allTrivial {
			break
		}
	}
	if allTrivial {
		return true
	}
	// Check if stripped body contains no real statements after removing TODO lines.
	bodyStart := fset.Position(body.Pos()).Offset
	bodyEnd := fset.Position(body.End()).Offset
	if bodyStart >= 0 && bodyEnd > bodyStart && bodyEnd <= len(srcStr) {
		stripped, _ := stripGoBlockCommentsAndTodoLines(srcStr[bodyStart:bodyEnd])
		if isBraceBlockTrivial(stripped) {
			return true
		}
	}
	return false
}

func isStubMarkerString(s string) bool {
	msg := strings.ToLower(s)
	return strings.Contains(msg, "not implemented") ||
		strings.Contains(msg, "not_implemented") ||
		strings.Contains(msg, "todo") ||
		strings.Contains(msg, "stub") ||
		strings.Contains(msg, "unimplemented")
}

func isStubErrorExpr(expr ast.Expr) bool {
	if expr == nil {
		return false
	}
	for {
		switch x := expr.(type) {
		case *ast.ParenExpr:
			expr = x.X
		case *ast.UnaryExpr:
			if x.Op == token.AND {
				expr = x.X
				continue
			}
			return false
		default:
			goto doneUnwrap
		}
	}
doneUnwrap:
	switch v := expr.(type) {
	case *ast.Ident:
		low := strings.ToLower(v.Name)
		return strings.Contains(low, "notimplemented") ||
			strings.Contains(low, "not_implemented") ||
			strings.Contains(low, "unimplemented") ||
			strings.Contains(low, "todo")
	case *ast.SelectorExpr:
		if v.Sel == nil {
			return false
		}
		low := strings.ToLower(v.Sel.Name)
		return strings.Contains(low, "notimplemented") ||
			strings.Contains(low, "not_implemented") ||
			strings.Contains(low, "unimplemented") ||
			strings.Contains(low, "todo")
	case *ast.CallExpr:
		isErrCtor := false
		switch fn := v.Fun.(type) {
		case *ast.SelectorExpr:
			if fn.Sel != nil {
				selLow := strings.ToLower(fn.Sel.Name)
				if selLow == "new" || strings.Contains(selLow, "error") {
					isErrCtor = true
				}
			}
		case *ast.Ident:
			idLow := strings.ToLower(fn.Name)
			if strings.Contains(idLow, "error") {
				isErrCtor = true
			}
		}
		if !isErrCtor {
			return false
		}
		for _, arg := range v.Args {
			if lit, ok := arg.(*ast.BasicLit); ok && lit.Kind == token.STRING && isStubMarkerString(lit.Value) {
				return true
			}
		}
	}
	return false
}

func isTrivialGoReturnStmt(ret *ast.ReturnStmt) bool {
	if ret == nil {
		return true
	}
	if len(ret.Results) == 0 {
		return true
	}
	for _, r := range ret.Results {
		if isStubErrorExpr(r) {
			return true
		}
	}
	for _, r := range ret.Results {
		switch v := r.(type) {
		case *ast.Ident:
			if v.Name != "nil" && v.Name != "true" && v.Name != "false" && v.Name != "err" {
				return false
			}
		case *ast.BasicLit:
			if v.Value != `""` && v.Value != "``" && v.Value != "0" && v.Value != "0.0" {
				return false
			}
		default:
			return false
		}
	}
	return true
}

func isBlankOnlyGoAssign(as *ast.AssignStmt) bool {
	if as == nil || len(as.Lhs) == 0 {
		return false
	}
	for _, l := range as.Lhs {
		id, ok := l.(*ast.Ident)
		if !ok || id.Name != "_" {
			return false
		}
	}
	return true
}

func isStubPanicCall(expr ast.Expr) bool {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "panic" || len(call.Args) == 0 {
		return false
	}
	if lit, ok := call.Args[0].(*ast.BasicLit); ok {
		return isStubMarkerString(lit.Value)
	}
	return isStubErrorExpr(call.Args[0])
}

func stripGoBlockCommentsAndTodoLines(text string) (kept string, stripped string) {
	cleaned, comments := stripCLikeCommentsAndDocstrings(text)
	var keepBuf, dropBuf strings.Builder
	dropBuf.WriteString(comments)
	for _, line := range strings.Split(cleaned, "\n") {
		if todoStubLineRe.MatchString(line) {
			dropBuf.WriteByte('\n')
			dropBuf.WriteString(line)
			continue
		}
		if keepBuf.Len() > 0 {
			keepBuf.WriteByte('\n')
		}
		keepBuf.WriteString(line)
	}
	return keepBuf.String(), dropBuf.String()
}

func isBraceBlockTrivial(body string) bool {
	trimmed := strings.TrimSpace(body)
	trimmed = strings.TrimPrefix(trimmed, "{")
	trimmed = strings.TrimSuffix(trimmed, "}")
	trimmed = strings.TrimSpace(trimmed)
	if trimmed == "" || trimmed == ";" {
		return true
	}
	switch strings.ToLower(trimmed) {
	case "return", "return;", "return nil", "return nil;", "return err", "return err;", "return null", "return null;", "return none", "return none;", "return undefined", "return undefined;", "pass", "...":
		return true
	}
	return false
}

var (
	pyDefLineRe          = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	pyClassLineRe        = regexp.MustCompile(`^class\s+([A-Za-z_][A-Za-z0-9_]*)\b`)
	pyImportLineRe       = regexp.MustCompile(`^(?:import\s+|from\s+\S+\s+import\s+)`)
	genericImportLineRe  = regexp.MustCompile(`^import\s+(?:type\s+)?(?:[*{"']|[A-Za-z_$])`)
	genericAmbientDeclRe = regexp.MustCompile(`(?i)^(?:export\s+)?(?:default\s+)?declare\s+(?:global\b|(?:abstract\s+)?class\b|(?:const\s+)?enum\b|(?:async\s+)?function\b|const\b|let\b|var\b|namespace\b|module\b|interface\b|type\b)`)
	genericAmbientBlkRe  = regexp.MustCompile(`(?i)^(?:export\s+)?(?:default\s+)?declare\s+(?:global\b|(?:abstract\s+)?class\b|(?:const\s+)?enum\b|namespace\b|module\b|interface\b)`)
	genericInterfaceRe   = regexp.MustCompile(`(?i)^(?:export\s+)?(?:default\s+)?(?:public\s+|private\s+|protected\s+|internal\s+)?interface\s+[A-Za-z_$][A-Za-z0-9_$]*\b`)
	genericTypeAliasRe   = regexp.MustCompile(`(?i)^(?:export\s+)?type\s+[A-Za-z_$][A-Za-z0-9_$]*(?:\s*<[^=]*>)?\s*=`)
	genericClassDeclRe   = regexp.MustCompile(`(?i)^(?:export\s+)?(?:default\s+)?(?:public\s+|private\s+|protected\s+|internal\s+)?(?:abstract\s+)?class\s+[A-Za-z_$][A-Za-z0-9_$]*\b`)
	genericFuncKwDeclRe  = regexp.MustCompile(`(?i)^(?:export\s+)?(?:default\s+)?(?:public\s+|private\s+|protected\s+|internal\s+|override\s+|pub(?:\([^)]*\))?\s+)?(?:static\s+)?(?:readonly\s+)?(?:async\s+)?(?:(?:abstract\s+(?:async\s+)?(?:function\s+|get\s+|set\s+)?[A-Za-z_$][A-Za-z0-9_$]*)|(?:function\s*\*?\s*[A-Za-z_$][A-Za-z0-9_$]*)|(?:fn\s+[A-Za-z_][A-Za-z0-9_]*))\b`)
	genericMethodDeclRe  = regexp.MustCompile(`^(?:(?:public|private|protected|internal|override|static|readonly|async)\s+)*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?:<[^()]*>\s*)?\(`)
	genericModifierKwRe  = regexp.MustCompile(`^(?:public|private|protected|internal|override|abstract)\b`)
)

func countLeadingIndent(line string) int {
	n := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			n++
		case '\t':
			n += 4
		default:
			return n
		}
	}
	return n
}

func isPythonStubStatement(stmt string) bool {
	trimmed := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(stmt), ";"))
	if trimmed == "" {
		return true
	}
	if todoStubLineRe.MatchString(trimmed) {
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "pass", "...", "return", "return none":
		return true
	}
	return strings.HasPrefix(lower, "raise notimplementederror")
}

func isPythonBlockAllStub(stmts []string) bool {
	for _, rawLine := range stmts {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		for _, part := range strings.Split(trimmed, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if !isPythonStubStatement(p) {
				return false
			}
		}
	}
	return true
}

// findPythonHeaderColon returns the index of the header-terminating ':' in header
// (outside parentheses/brackets/braces and quotes, and after ')' when requireCloseParen is true).
func findPythonHeaderColon(header string, requireCloseParen bool) int {
	depth := 0
	seenCloseParen := !requireCloseParen
	inQuote := byte(0)
	for i := 0; i < len(header); i++ {
		c := header[i]
		if inQuote != 0 {
			if c == '\\' && i+1 < len(header) {
				i++
				continue
			}
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			inQuote = c
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth > 0 {
				depth--
				if c == ')' && depth == 0 {
					seenCloseParen = true
				}
			}
		case ':':
			if depth == 0 && seenCloseParen {
				return i
			}
		}
	}
	return -1
}

func extractPythonLines(lines []string, liveBuf, nonLiveBuf *strings.Builder, liveFuncs *[]liveCodeFunc) {
	var pendingDecorators []string
	flushDecoratorsTo := func(dst *strings.Builder) {
		for _, dec := range pendingDecorators {
			dst.WriteByte('\n')
			dst.WriteString(dec)
		}
		pendingDecorators = nil
	}

	i := 0
	for i < len(lines) {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			i++
			continue
		}
		if strings.HasPrefix(trimmed, "@") {
			pendingDecorators = append(pendingDecorators, line)
			i++
			continue
		}
		if pyImportLineRe.MatchString(trimmed) {
			flushDecoratorsTo(nonLiveBuf)
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(line)
			i++
			continue
		}

		if m := pyDefLineRe.FindStringSubmatch(trimmed); m != nil {
			funcName := m[1]
			defIndent := countLeadingIndent(line)
			headerLines := []string{line}
			headerJoined := line
			colonIdx := findPythonHeaderColon(headerJoined, true)
			j := i + 1
			for colonIdx < 0 && j < len(lines) {
				headerLines = append(headerLines, lines[j])
				headerJoined += "\n" + lines[j]
				colonIdx = findPythonHeaderColon(headerJoined, true)
				j++
			}
			inlineBody := ""
			if colonIdx >= 0 && colonIdx+1 < len(headerJoined) {
				inlineBody = strings.TrimSpace(headerJoined[colonIdx+1:])
			}
			var bodyLines []string
			if inlineBody != "" {
				bodyLines = []string{inlineBody}
			} else {
				for j < len(lines) {
					bt := strings.TrimSpace(lines[j])
					if bt == "" {
						j++
						continue
					}
					if countLeadingIndent(lines[j]) <= defIndent {
						break
					}
					bodyLines = append(bodyLines, lines[j])
					j++
				}
			}

			if isPythonBlockAllStub(bodyLines) {
				flushDecoratorsTo(nonLiveBuf)
				for _, hl := range headerLines {
					nonLiveBuf.WriteByte('\n')
					nonLiveBuf.WriteString(hl)
				}
				if inlineBody == "" {
					for _, bl := range bodyLines {
						nonLiveBuf.WriteByte('\n')
						nonLiveBuf.WriteString(bl)
					}
				}
				i = j
				continue
			}

			// Qualifying non-stub Python function: emit header + non-stub body lines to liveBuf.
			var keptBody strings.Builder
			flushDecoratorsTo(liveBuf)
			for _, hl := range headerLines {
				liveBuf.WriteByte('\n')
				liveBuf.WriteString(hl)
			}
			if inlineBody != "" {
				keptBody.WriteString(inlineBody)
			} else {
				for _, bl := range bodyLines {
					if isPythonStubStatement(bl) {
						nonLiveBuf.WriteByte('\n')
						nonLiveBuf.WriteString(bl)
						continue
					}
					liveBuf.WriteByte('\n')
					liveBuf.WriteString(bl)
					if keptBody.Len() > 0 {
						keptBody.WriteByte('\n')
					}
					keptBody.WriteString(bl)
				}
			}
			lowerBody := strings.ToLower(keptBody.String())
			*liveFuncs = append(*liveFuncs, liveCodeFunc{
				name:          funcName,
				bodyTokens:    tokenizeCoverageCorpus(lowerBody),
				lowerBodyText: lowerBody,
			})
			i = j
			continue
		}

		if pyClassLineRe.MatchString(trimmed) {
			classIndent := countLeadingIndent(line)
			headerLines := []string{line}
			headerJoined := line
			colonIdx := findPythonHeaderColon(headerJoined, false)
			j := i + 1
			for colonIdx < 0 && j < len(lines) {
				headerLines = append(headerLines, lines[j])
				headerJoined += "\n" + lines[j]
				colonIdx = findPythonHeaderColon(headerJoined, false)
				j++
			}
			inlineBody := ""
			if colonIdx >= 0 && colonIdx+1 < len(headerJoined) {
				inlineBody = strings.TrimSpace(headerJoined[colonIdx+1:])
			}
			var bodyLines []string
			if inlineBody != "" {
				bodyLines = []string{inlineBody}
			} else {
				for j < len(lines) {
					bt := strings.TrimSpace(lines[j])
					if bt == "" {
						j++
						continue
					}
					if countLeadingIndent(lines[j]) <= classIndent {
						break
					}
					bodyLines = append(bodyLines, lines[j])
					j++
				}
			}

			var subLive, subNonLive strings.Builder
			var subFuncs []liveCodeFunc
			extractPythonLines(bodyLines, &subLive, &subNonLive, &subFuncs)
			if strings.TrimSpace(subLive.String()) == "" && len(subFuncs) == 0 {
				flushDecoratorsTo(nonLiveBuf)
				for _, hl := range headerLines {
					nonLiveBuf.WriteByte('\n')
					nonLiveBuf.WriteString(hl)
				}
				if subNonLive.Len() > 0 {
					nonLiveBuf.WriteString(subNonLive.String())
				} else if inlineBody == "" {
					for _, bl := range bodyLines {
						nonLiveBuf.WriteByte('\n')
						nonLiveBuf.WriteString(bl)
					}
				}
			} else {
				flushDecoratorsTo(liveBuf)
				for _, hl := range headerLines {
					liveBuf.WriteByte('\n')
					liveBuf.WriteString(hl)
				}
				liveBuf.WriteString(subLive.String())
				if subNonLive.Len() > 0 {
					nonLiveBuf.WriteString(subNonLive.String())
				}
				*liveFuncs = append(*liveFuncs, subFuncs...)
			}
			i = j
			continue
		}

		flushDecoratorsTo(liveBuf)
		if isPythonStubStatement(trimmed) {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(line)
			i++
			continue
		}
		liveBuf.WriteByte('\n')
		liveBuf.WriteString(line)
		i++
	}
	flushDecoratorsTo(nonLiveBuf)
}

func extractPythonLiveExecutableCode(src string) (string, string, []liveCodeFunc) {
	cleaned, comments := stripCLikeCommentsAndDocstrings(src)
	var liveBuf strings.Builder
	var nonLiveBuf strings.Builder
	var liveFuncs []liveCodeFunc
	nonLiveBuf.WriteString(comments)
	extractPythonLines(strings.Split(cleaned, "\n"), &liveBuf, &nonLiveBuf, &liveFuncs)
	live := liveBuf.String()
	if strings.TrimSpace(live) == "" || isBraceBlockTrivial(live) {
		if strings.TrimSpace(live) != "" {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(live)
		}
		return "", nonLiveBuf.String(), nil
	}
	return live, nonLiveBuf.String(), liveFuncs
}

func extractGenericLiveExecutableCode(src string) (string, string, []liveCodeFunc) {
	cleaned, comments := stripCLikeCommentsAndDocstrings(src)
	var liveBuf strings.Builder
	var nonLiveBuf strings.Builder
	var liveFuncs []liveCodeFunc
	nonLiveBuf.WriteString(comments)

	lines := strings.Split(cleaned, "\n")
	for i := 0; i < len(lines); {
		line := lines[i]
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			i++
			continue
		}
		// Handle Python-style def blocks even if passed through generic extraction.
		if pyDefLineRe.MatchString(trimmed) {
			defIndent := countLeadingIndent(line)
			endIdx := i + 1
			colonIdx := findPythonHeaderColon(line, true)
			headerJoined := line
			for colonIdx < 0 && endIdx < len(lines) {
				headerJoined += "\n" + lines[endIdx]
				colonIdx = findPythonHeaderColon(headerJoined, true)
				endIdx++
			}
			inlineBody := ""
			if colonIdx >= 0 && colonIdx+1 < len(headerJoined) {
				inlineBody = strings.TrimSpace(headerJoined[colonIdx+1:])
			}
			if inlineBody == "" {
				for endIdx < len(lines) {
					bt := strings.TrimSpace(lines[endIdx])
					if bt != "" && countLeadingIndent(lines[endIdx]) <= defIndent {
						break
					}
					endIdx++
				}
			}
			extractPythonLines(lines[i:endIdx], &liveBuf, &nonLiveBuf, &liveFuncs)
			i = endIdx
			continue
		}

		// Route static import declarations to candidateTokens (nonLiveBuf) only.
		if genericImportLineRe.MatchString(trimmed) {
			endIdx, endCol := scanGenericDeclStatement(lines, i, false)
			appendGenericSpan(&nonLiveBuf, lines, i, endIdx, endCol)
			i = advanceGenericLineCursor(lines, endIdx, endCol)
			continue
		}

		// Route ambient TypeScript declarations (declare function/const/let/var/class/namespace/module/enum/type/interface/global)
		// strictly to candidateTokens (nonLiveBuf), never liveBuf.
		if genericAmbientDeclRe.MatchString(trimmed) {
			stopOnBrace := genericAmbientBlkRe.MatchString(trimmed)
			endIdx, endCol := scanGenericDeclStatement(lines, i, stopOnBrace)
			appendGenericSpan(&nonLiveBuf, lines, i, endIdx, endCol)
			i = advanceGenericLineCursor(lines, endIdx, endCol)
			continue
		}

		// Route standalone interface declarations and TypeScript type aliases strictly to nonLiveBuf.
		if genericInterfaceRe.MatchString(trimmed) {
			endIdx, endCol := scanGenericDeclStatement(lines, i, true)
			appendGenericSpan(&nonLiveBuf, lines, i, endIdx, endCol)
			i = advanceGenericLineCursor(lines, endIdx, endCol)
			continue
		}
		if genericTypeAliasRe.MatchString(trimmed) {
			endIdx, endCol := scanGenericDeclStatement(lines, i, false)
			appendGenericSpan(&nonLiveBuf, lines, i, endIdx, endCol)
			i = advanceGenericLineCursor(lines, endIdx, endCol)
			continue
		}

		// Route class / abstract class declarations containing zero live executable members strictly to nonLiveBuf.
		if genericClassDeclRe.MatchString(trimmed) {
			if openIdx, openCol, blockEnd, closeCol, innerBody, ok := scanBalancedBraceBlock(lines, i); ok {
				subLive, subNonLive, subFuncs := extractGenericLiveExecutableCode(innerBody)
				if strings.TrimSpace(subLive) == "" && len(subFuncs) == 0 {
					appendGenericSpan(&nonLiveBuf, lines, i, blockEnd, closeCol)
				} else {
					appendGenericSpan(&liveBuf, lines, i, openIdx, openCol)
					liveBuf.WriteByte('\n')
					liveBuf.WriteString(subLive)
					liveBuf.WriteString("\n}")
					if strings.TrimSpace(subNonLive) != "" {
						nonLiveBuf.WriteByte('\n')
						nonLiveBuf.WriteString(subNonLive)
					}
					liveFuncs = append(liveFuncs, subFuncs...)
				}
				i = advanceGenericLineCursor(lines, blockEnd, closeCol)
				continue
			}
		}

		// Handle function/fn/abstract declarations and TypeScript method overload signatures:
		// signature-only declarations ending in ';' (without a '{ ... }' body) and stub bodies
		// go strictly to nonLiveBuf; real executable bodies remain in liveBuf.
		if isGenericCallableCandidate(trimmed) {
			hasDeclKeyword := genericFuncKwDeclRe.MatchString(trimmed) || genericModifierKwRe.MatchString(trimmed)
			kind, endIdx, endCol, innerBody, hasReturnType := inspectGenericCallableDecl(lines, i, hasDeclKeyword)
			if kind == "signature_only" && (hasDeclKeyword || hasReturnType) {
				appendGenericSpan(&nonLiveBuf, lines, i, endIdx, endCol)
				i = advanceGenericLineCursor(lines, endIdx, endCol)
				continue
			}
			if kind == "body" {
				if isGenericBraceBodyStub(innerBody) {
					appendGenericSpan(&nonLiveBuf, lines, i, endIdx, endCol)
					i = advanceGenericLineCursor(lines, endIdx, endCol)
					continue
				}
				appendGenericSpan(&liveBuf, lines, i, endIdx, endCol)
				lowerBody := strings.ToLower(innerBody)
				liveFuncs = append(liveFuncs, liveCodeFunc{
					bodyTokens:    tokenizeCoverageCorpus(lowerBody),
					lowerBodyText: lowerBody,
				})
				i = advanceGenericLineCursor(lines, endIdx, endCol)
				continue
			}
		}

		if todoStubLineRe.MatchString(trimmed) || isGenericStubLine(trimmed) {
			nonLiveBuf.WriteByte('\n')
			nonLiveBuf.WriteString(line)
			i++
			continue
		}
		liveBuf.WriteByte('\n')
		liveBuf.WriteString(line)
		i++
	}
	live := liveBuf.String()
	if isBraceBlockTrivial(live) {
		nonLiveBuf.WriteByte('\n')
		nonLiveBuf.WriteString(live)
		return "", nonLiveBuf.String(), nil
	}
	return live, nonLiveBuf.String(), liveFuncs
}

func isGenericCallableCandidate(trimmed string) bool {
	if genericFuncKwDeclRe.MatchString(trimmed) {
		return true
	}
	m := genericMethodDeclRe.FindStringSubmatch(trimmed)
	if len(m) < 2 {
		return false
	}
	switch strings.ToLower(m[1]) {
	case "if", "for", "while", "switch", "catch", "return", "throw", "await",
		"yield", "new", "typeof", "delete", "void", "case", "default", "else",
		"do", "try", "finally", "import", "export", "const", "let", "var",
		"class", "interface", "type", "enum", "namespace", "module", "declare",
		"function", "fn", "def":
		return false
	}
	return true
}

func nextNonEmptyTrimmedLine(lines []string, afterIdx int) string {
	for k := afterIdx + 1; k < len(lines); k++ {
		if t := strings.TrimSpace(lines[k]); t != "" {
			return t
		}
	}
	return ""
}

func appendGenericSpan(dst *strings.Builder, lines []string, startIdx, endIdx, endCol int) {
	for k := startIdx; k <= endIdx && k < len(lines); k++ {
		dst.WriteByte('\n')
		if k == endIdx && endCol >= 0 && endCol < len(lines[k]) {
			dst.WriteString(lines[k][:endCol+1])
		} else {
			dst.WriteString(lines[k])
		}
	}
}

func advanceGenericLineCursor(lines []string, endIdx, endCol int) int {
	if endIdx >= 0 && endIdx < len(lines) && endCol >= 0 && endCol+1 < len(lines[endIdx]) {
		rest := strings.TrimSpace(lines[endIdx][endCol+1:])
		if rest != "" {
			lines[endIdx] = rest
			return endIdx
		}
	}
	return endIdx + 1
}

func scanGenericDeclStatement(lines []string, startIdx int, stopOnTopBraceClose bool) (int, int) {
	braceDepth := 0
	parenDepth := 0
	bracketDepth := 0
	seenTopBrace := false
	inQuote := byte(0)

	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		for j := 0; j < len(line); j++ {
			c := line[j]
			if inQuote != 0 {
				if c == '\\' && inQuote != '`' && j+1 < len(line) {
					j++
					continue
				}
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			switch c {
			case '"', '\'', '`':
				inQuote = c
			case '{':
				braceDepth++
			case '}':
				if braceDepth > 0 {
					braceDepth--
					if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
						seenTopBrace = true
						if stopOnTopBraceClose {
							return i, j
						}
					}
				}
			case '(':
				parenDepth++
			case ')':
				if parenDepth > 0 {
					parenDepth--
				}
			case '[':
				bracketDepth++
			case ']':
				if bracketDepth > 0 {
					bracketDepth--
				}
			case ';':
				if braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
					return i, j
				}
			}
		}

		if inQuote == 0 && braceDepth == 0 && parenDepth == 0 && bracketDepth == 0 {
			if stopOnTopBraceClose && seenTopBrace {
				return i, len(line) - 1
			}
			t := strings.TrimSpace(line)
			if strings.HasSuffix(t, ";") {
				return i, len(line) - 1
			}
			continues := strings.HasSuffix(t, "=") || strings.HasSuffix(t, "|") ||
				strings.HasSuffix(t, "&") || strings.HasSuffix(t, ",") ||
				strings.HasSuffix(t, ":") || strings.HasSuffix(t, "=>") ||
				strings.HasSuffix(t, "extends") || strings.HasSuffix(t, "implements")
			if !continues {
				nextT := nextNonEmptyTrimmedLine(lines, i)
				if strings.HasPrefix(nextT, "|") || strings.HasPrefix(nextT, "&") || (!seenTopBrace && strings.HasPrefix(nextT, "{")) {
					continues = true
				}
			}
			if !continues {
				return i, len(line) - 1
			}
		}
	}
	last := len(lines) - 1
	return last, len(lines[last]) - 1
}

// inspectGenericCallableDecl distinguishes signature-only declarations (ending in ';'
// without a '{ ... }' body) from implemented callables with a '{ ... }' body, correctly
// handling inline object parameter/return types such as `fn(x: { id: string }): { ok: boolean };`.
func inspectGenericCallableDecl(lines []string, startIdx int, hasDeclKeyword bool) (kind string, endIdx int, endCol int, innerBody string, hasReturnType bool) {
	inQuote := byte(0)
	seenParams := false
	paramParenDepth := 0
	preAngleDepth := 0
	preBraceDepth := 0
	preBracketDepth := 0

	inReturnType := false
	expectTypeAtom := false
	typeBraceDepth := 0
	typeParenDepth := 0
	typeBracketDepth := 0
	typeAngleDepth := 0

	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		for j := 0; j < len(line); j++ {
			c := line[j]
			if inQuote != 0 {
				if c == '\\' && inQuote != '`' && j+1 < len(line) {
					j++
					continue
				}
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			if c == '"' || c == '\'' || c == '`' {
				inQuote = c
				continue
			}

			if !seenParams {
				if paramParenDepth == 0 {
					switch c {
					case '<':
						preAngleDepth++
					case '>':
						if preAngleDepth > 0 && !(j > 0 && line[j-1] == '=') {
							preAngleDepth--
						}
					case '{':
						if preAngleDepth > 0 || preBracketDepth > 0 {
							preBraceDepth++
						} else {
							return "", startIdx, -1, "", false
						}
					case '}':
						if preBraceDepth > 0 {
							preBraceDepth--
						}
					case '[':
						preBracketDepth++
					case ']':
						if preBracketDepth > 0 {
							preBracketDepth--
						}
					case '(':
						if preAngleDepth == 0 && preBraceDepth == 0 && preBracketDepth == 0 {
							paramParenDepth = 1
						}
					case ';':
						if preAngleDepth == 0 && preBraceDepth == 0 && preBracketDepth == 0 && hasDeclKeyword {
							return "signature_only", i, j, "", false
						}
					}
					continue
				}
				switch c {
				case '(':
					paramParenDepth++
				case ')':
					paramParenDepth--
					if paramParenDepth == 0 {
						seenParams = true
					}
				}
				continue
			}

			// After parameter list ')': inspect return type vs body '{' vs ';'.
			if typeBraceDepth > 0 {
				switch c {
				case '{':
					typeBraceDepth++
				case '}':
					typeBraceDepth--
					if typeBraceDepth == 0 {
						expectTypeAtom = false
					}
				}
				continue
			}
			if typeParenDepth > 0 || typeBracketDepth > 0 || typeAngleDepth > 0 {
				switch c {
				case '(':
					typeParenDepth++
				case ')':
					if typeParenDepth > 0 {
						typeParenDepth--
					}
				case '[':
					typeBracketDepth++
				case ']':
					if typeBracketDepth > 0 {
						typeBracketDepth--
					}
				case '<':
					typeAngleDepth++
				case '>':
					if typeAngleDepth > 0 && !(j > 0 && line[j-1] == '=') {
						typeAngleDepth--
					}
				case '{':
					typeBraceDepth++
				}
				if typeParenDepth == 0 && typeBracketDepth == 0 && typeAngleDepth == 0 && typeBraceDepth == 0 {
					expectTypeAtom = false
				}
				continue
			}

			switch c {
			case ' ', '\t', '\r':
				continue
			case ';':
				return "signature_only", i, j, "", inReturnType
			case ':':
				if !inReturnType {
					inReturnType = true
					expectTypeAtom = true
				}
			case '-':
				if !inReturnType && j+1 < len(line) && line[j+1] == '>' {
					inReturnType = true
					expectTypeAtom = true
					j++
				}
			case '=':
				if inReturnType && j+1 < len(line) && line[j+1] == '>' {
					expectTypeAtom = true
					j++
				} else if !inReturnType {
					return "", startIdx, -1, "", false
				}
			case '|', '&':
				if inReturnType {
					expectTypeAtom = true
				}
			case '(':
				if inReturnType {
					typeParenDepth = 1
				} else {
					return "", startIdx, -1, "", false
				}
			case '[':
				if inReturnType {
					typeBracketDepth = 1
				}
			case '<':
				if inReturnType {
					typeAngleDepth = 1
				}
			case '{':
				if inReturnType && expectTypeAtom {
					typeBraceDepth = 1
					continue
				}
				_, _, bodyEnd, closeCol, bodyInner, ok := scanBalancedBraceBlockFrom(lines, i, j)
				if !ok {
					return "", startIdx, -1, "", inReturnType
				}
				return "body", bodyEnd, closeCol, bodyInner, inReturnType
			default:
				if inReturnType && (unicode.IsLetter(rune(c)) || c == '_' || c == '$') {
					k := j + 1
					for k < len(line) && (unicode.IsLetter(rune(line[k])) || unicode.IsDigit(rune(line[k])) || line[k] == '_' || line[k] == '$') {
						k++
					}
					word := strings.ToLower(line[j:k])
					j = k - 1
					switch word {
					case "is", "asserts", "readonly", "keyof", "typeof", "infer", "unique":
						expectTypeAtom = true
					default:
						expectTypeAtom = false
					}
				}
			}
		}

		// End of line check when we already parsed params and aren't inside a nested construct.
		if seenParams && inQuote == 0 && typeBraceDepth == 0 && typeParenDepth == 0 && typeBracketDepth == 0 && typeAngleDepth == 0 {
			nextT := nextNonEmptyTrimmedLine(lines, i)
			if strings.HasPrefix(nextT, "{") || strings.HasPrefix(nextT, "|") || strings.HasPrefix(nextT, "&") || strings.HasPrefix(nextT, "=>") || strings.HasPrefix(nextT, ":") || strings.HasPrefix(nextT, "->") {
				continue
			}
			t := strings.TrimSpace(line)
			if strings.HasSuffix(t, ":") || strings.HasSuffix(t, "->") || strings.HasSuffix(t, "=>") || strings.HasSuffix(t, "|") || strings.HasSuffix(t, "&") || strings.HasSuffix(t, ",") {
				continue
			}
			if hasDeclKeyword && inReturnType {
				return "signature_only", i, len(line) - 1, "", true
			}
			return "", startIdx, -1, "", inReturnType
		}
	}
	if seenParams && hasDeclKeyword && inReturnType {
		last := len(lines) - 1
		return "signature_only", last, len(lines[last]) - 1, "", true
	}
	return "", startIdx, -1, "", inReturnType
}

func scanBalancedBraceBlock(lines []string, startIdx int) (openIdx, openCol, endIdx, closeCol int, inner string, ok bool) {
	return scanBalancedBraceBlockFrom(lines, startIdx, 0)
}

func scanBalancedBraceBlockFrom(lines []string, startIdx, startCol int) (openIdx, openCol, endIdx, closeCol int, inner string, ok bool) {
	depth := 0
	opened := false
	openIdx = -1
	openCol = -1
	inQuote := byte(0)
	var innerBuf strings.Builder
	for i := startIdx; i < len(lines); i++ {
		line := lines[i]
		j := 0
		if i == startIdx && startCol > 0 {
			j = startCol
		}
		for ; j < len(line); j++ {
			c := line[j]
			if inQuote != 0 {
				if opened {
					innerBuf.WriteByte(c)
				}
				if c == '\\' && inQuote != '`' && j+1 < len(line) {
					j++
					if opened {
						innerBuf.WriteByte(line[j])
					}
					continue
				}
				if c == inQuote {
					inQuote = 0
				}
				continue
			}
			switch c {
			case '"', '\'', '`':
				inQuote = c
				if opened {
					innerBuf.WriteByte(c)
				}
			case '{':
				if opened {
					innerBuf.WriteByte(c)
				} else {
					openIdx = i
					openCol = j
				}
				depth++
				opened = true
			case '}':
				depth--
				if depth == 0 && opened {
					return openIdx, openCol, i, j, innerBuf.String(), true
				}
				if opened {
					innerBuf.WriteByte(c)
				}
			default:
				if opened {
					innerBuf.WriteByte(c)
				}
			}
		}
		if opened {
			innerBuf.WriteByte('\n')
		}
	}
	return -1, -1, startIdx, -1, "", false
}

func isGenericBraceBodyStub(inner string) bool {
	if isBraceBlockTrivial(inner) {
		return true
	}
	for _, rawLine := range strings.Split(inner, "\n") {
		trimmed := strings.TrimSpace(rawLine)
		if trimmed == "" {
			continue
		}
		for _, part := range strings.Split(trimmed, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if todoStubLineRe.MatchString(p) || isGenericStubLine(p) || isPythonStubStatement(p) {
				continue
			}
			low := strings.ToLower(p)
			switch low {
			case "return", "return nil", "return null", "return undefined", "return none":
				continue
			}
			return false
		}
	}
	return true
}

func isGenericStubLine(trimmed string) bool {
	lower := strings.ToLower(strings.TrimSpace(trimmed))
	switch lower {
	case "pass", "...", "todo!()", "todo!();", "unimplemented!()", "unimplemented!();":
		return true
	}
	return strings.Contains(lower, "raise notimplementederror") ||
		strings.Contains(lower, `throw new error("not implemented`) ||
		strings.Contains(lower, `throw new error('not implemented`)
}

func stripCLikeCommentsAndDocstrings(src string) (cleaned string, stripped string) {
	var cleanBuf, dropBuf strings.Builder
	n := len(src)
	i := 0
	for i < n {
		// Python/multiline triple-quoted strings (""" or ''') -> move docstrings to stripped.
		if i+2 < n && ((src[i] == '"' && src[i+1] == '"' && src[i+2] == '"') || (src[i] == '\'' && src[i+1] == '\'' && src[i+2] == '\'')) {
			q := src[i]
			end := i + 3
			for end+2 < n {
				if src[end] == q && src[end+1] == q && src[end+2] == q {
					end += 3
					break
				}
				end++
			}
			if end+2 >= n && end < n {
				end = n
			}
			dropBuf.WriteString(src[i:end])
			dropBuf.WriteByte('\n')
			i = end
			continue
		}
		// Block comment /* ... */
		if i+1 < n && src[i] == '/' && src[i+1] == '*' {
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				dropBuf.WriteString(src[i:])
				break
			}
			dropBuf.WriteString(src[i : i+2+end+2])
			dropBuf.WriteByte('\n')
			i = i + 2 + end + 2
			continue
		}
		// Line comment // ... or SQL -- ... or # ...
		if (i+1 < n && src[i] == '/' && src[i+1] == '/') ||
			(i+1 < n && src[i] == '-' && src[i+1] == '-') ||
			src[i] == '#' {
			nl := strings.IndexByte(src[i:], '\n')
			if nl < 0 {
				dropBuf.WriteString(src[i:])
				break
			}
			dropBuf.WriteString(src[i : i+nl])
			dropBuf.WriteByte('\n')
			cleanBuf.WriteByte('\n')
			i += nl + 1
			continue
		}
		// Preserve string literals so // or # inside strings aren't stripped.
		if src[i] == '"' || src[i] == '\'' || src[i] == '`' {
			q := src[i]
			cleanBuf.WriteByte(q)
			i++
			for i < n {
				c := src[i]
				cleanBuf.WriteByte(c)
				if c == '\\' && q != '`' && i+1 < n {
					i++
					cleanBuf.WriteByte(src[i])
					i++
					continue
				}
				if c == q {
					i++
					break
				}
				i++
			}
			continue
		}
		cleanBuf.WriteByte(src[i])
		i++
	}
	return cleanBuf.String(), dropBuf.String()
}

// EvaluateBaselineItemCoverage evaluates one BaselineRequirementItem against scan
// and returns one of the 4 strict coverage outcomes (F-006).
func EvaluateBaselineItemCoverage(item types.BaselineRequirementItem, scan BaselineCoverageScan) BaselineItemCoverageResult {
	res := BaselineItemCoverageResult{
		ItemID:           strings.TrimSpace(item.ID),
		RequirementClass: item.Class,
	}

	materialCriteria := extractMaterialBaselineCriteria(item)
	titleTokens := normalizeCoverageTermList(item.Title)

	matchedCriteria := make([]string, 0, len(materialCriteria))
	missingCriteria := make([]string, 0, len(materialCriteria))
	matchedLiveFileSet := map[string]bool{}
	matchedNonLiveFlag := false

	// Check live executable non-stub evidence per material criterion.
	for _, crit := range materialCriteria {
		critTokens := normalizeCoverageTermList(crit)
		matched, unitPath := matchCriterionInLiveUnits(critTokens, titleTokens, scan)
		if matched {
			matchedCriteria = append(matchedCriteria, crit)
			if unitPath != "" {
				matchedLiveFileSet[unitPath] = true
			}
		} else {
			missingCriteria = append(missingCriteria, crit)
			if matchCriterionInNonLive(critTokens, scan) {
				matchedNonLiveFlag = true
			}
		}
	}

	// Check symbol/title/ID presence across live symbols or non-live docs/stubs/tests/plans
	// to distinguish pure zero-match from partial candidate hits.
	if len(matchedCriteria) == 0 && !matchedNonLiveFlag {
		for _, tok := range titleTokens {
			if scan.liveTokenGlobal[tok] || scan.nonLiveTokens[tok] {
				matchedNonLiveFlag = true
				break
			}
		}
		if !matchedNonLiveFlag {
			idLower := strings.ToLower(strings.TrimSpace(item.ID))
			if idLower != "" && (strings.Contains(scan.liveBodyGlobal, idLower) || strings.Contains(scan.nonLiveCorpus, idLower)) {
				matchedNonLiveFlag = true
			}
		}
	}

	for fp := range matchedLiveFileSet {
		res.MatchedLiveFiles = append(res.MatchedLiveFiles, fp)
	}
	sort.Strings(res.MatchedLiveFiles)
	res.MatchedCriteria = matchedCriteria
	res.MissingCriteria = missingCriteria

	allCriteriaMatched := len(materialCriteria) > 0 && len(missingCriteria) == 0
	switch {
	case allCriteriaMatched:
		res.Outcome = BaselineCoverageImplemented
		res.Rationale = fmt.Sprintf("Positive live-code evidence matched all %d material acceptance criterion/criteria for %s (%s)", len(materialCriteria), item.ID, item.Title)
	case scan.Incomplete:
		res.Outcome = BaselineCoverageInsufficientCoverage
		reason := scan.IncompleteReason
		if reason == "" {
			reason = "workspace scan hit file/size cap, deny exclusions, or read errors"
		}
		if len(matchedCriteria) > 0 {
			res.Rationale = fmt.Sprintf("Missing verified live-code implementation for %s (%s) — coverage incomplete (%s); only %d/%d acceptance criteria matched", item.ID, item.Title, reason, len(matchedCriteria), len(materialCriteria))
		} else {
			res.Rationale = fmt.Sprintf("Missing verified live-code implementation for %s (%s) — coverage incomplete (%s)", item.ID, item.Title, reason)
		}
	case len(matchedCriteria) > 0 || matchedNonLiveFlag:
		res.Outcome = BaselineCoverageCandidateMatchOnly
		if len(matchedCriteria) > 0 {
			res.Rationale = fmt.Sprintf("Missing verified live-code implementation for %s (%s) — candidate match only (%d/%d criteria matched); missing %s",
				item.ID, item.Title, len(matchedCriteria), len(materialCriteria), strings.Join(missingCriteria, "; "))
		} else {
			res.Rationale = fmt.Sprintf("Missing verified live-code implementation for %s (%s) — candidate references appear only in comments, stubs, docs, tests, or plans",
				item.ID, item.Title)
		}
	default:
		res.Outcome = BaselineCoverageNoQualifyingMatch
		res.Rationale = fmt.Sprintf("Missing verified live-code implementation for %s (%s) — no qualifying match across %d scanned live code file(s) [advisory]",
			item.ID, item.Title, len(scan.LiveCodeFiles))
	}
	return res
}

func extractMaterialBaselineCriteria(item types.BaselineRequirementItem) []string {
	var criteria []string
	seen := map[string]bool{}
	for _, raw := range item.AcceptanceCriteria {
		t := strings.TrimSpace(raw)
		if t == "" || seen[strings.ToLower(t)] {
			continue
		}
		seen[strings.ToLower(t)] = true
		criteria = append(criteria, t)
	}
	if len(criteria) > 0 {
		return criteria
	}
	synth := strings.TrimSpace(strings.TrimSpace(item.Title) + " " + strings.TrimSpace(item.Description))
	if synth != "" {
		return []string{synth}
	}
	if id := strings.TrimSpace(item.ID); id != "" {
		return []string{id}
	}
	return nil
}

func matchCriterionInLiveUnits(critTokens, titleTokens []string, scan BaselineCoverageScan) (bool, string) {
	if len(critTokens) == 0 || len(scan.liveUnits) == 0 {
		return false, ""
	}
	specificTokens := subtractCoverageTerms(critTokens, titleTokens)

	// First check whether any single non-stub function/unit satisfies ALL required terms of this criterion
	// in its executable body statements (preferred structural locality).
	for _, u := range scan.liveUnits {
		for _, fn := range u.funcs {
			if criterionSatisfiedByTokens(critTokens, specificTokens, fn.bodyTokens, fn.lowerBodyText) {
				return true, u.relPath
			}
		}
		if criterionSatisfiedByTokens(critTokens, specificTokens, u.execTokens, u.lowerExecCode) {
			return true, u.relPath
		}
	}
	// Cross-unit satisfaction inside live non-stub code is allowed ONLY when all specific domain concepts
	// exist across live non-stub executable code (e.g., handler calls helper in another file).
	if criterionSatisfiedByTokens(critTokens, specificTokens, scan.liveTokenGlobal, scan.liveBodyGlobal) {
		bestPath := ""
		bestScore := 0
		for _, u := range scan.liveUnits {
			sc := countTokenMatches(critTokens, u.execTokens, u.lowerExecCode)
			if sc > bestScore {
				bestScore = sc
				bestPath = u.relPath
			}
		}
		return true, bestPath
	}
	return false, ""
}

func criterionSatisfiedByTokens(critTokens, specificTokens []string, tokenSet map[string]bool, lowerBody string) bool {
	if len(critTokens) == 0 || len(tokenSet) == 0 {
		return false
	}
	matched := countTokenMatches(critTokens, tokenSet, lowerBody)
	needed := requiredCoverageMatches(len(critTokens))
	if matched < needed {
		return false
	}
	if len(specificTokens) > 0 {
		specMatched := countTokenMatches(specificTokens, tokenSet, lowerBody)
		if specMatched < requiredCoverageMatches(len(specificTokens)) {
			return false
		}
	}
	return true
}

func requiredCoverageMatches(total int) int {
	switch {
	case total <= 0:
		return 0
	case total <= 2:
		return total
	case total == 3:
		return 2
	default:
		// >= 75% rounded up (4->3, 5->4, 6->5)
		return (total*3 + 3) / 4
	}
}

func countTokenMatches(terms []string, tokenSet map[string]bool, lowerBody string) int {
	matched := 0
	for _, t := range terms {
		if tokenSet[t] || (len(t) >= 5 && strings.Contains(lowerBody, t)) {
			matched++
		}
	}
	return matched
}

func matchCriterionInNonLive(critTokens []string, scan BaselineCoverageScan) bool {
	if len(critTokens) == 0 || strings.TrimSpace(scan.nonLiveCorpus) == "" {
		return false
	}
	matched := countTokenMatches(critTokens, scan.nonLiveTokens, scan.nonLiveCorpus)
	return matched > 0
}

func subtractCoverageTerms(terms, shared []string) []string {
	if len(shared) == 0 {
		return nil
	}
	sharedSet := make(map[string]bool, len(shared))
	for _, s := range shared {
		sharedSet[s] = true
	}
	var out []string
	for _, t := range terms {
		if !sharedSet[t] {
			out = append(out, t)
		}
	}
	return out
}

func tokenizeCoverageCorpus(lowerText string) map[string]bool {
	out := map[string]bool{}
	if strings.TrimSpace(lowerText) == "" {
		return out
	}
	rawFields := strings.FieldsFunc(lowerText, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, rf := range rawFields {
		if len(rf) >= 3 {
			out[stemCoverageToken(rf)] = true
			out[rf] = true
		}
		for _, sub := range splitIdentifierTokens(rf) {
			if len(sub) >= 3 {
				out[stemCoverageToken(sub)] = true
				out[sub] = true
			}
		}
	}
	return out
}

func normalizeCoverageTermList(text string) []string {
	stopwords := map[string]bool{
		"the": true, "and": true, "for": true, "with": true, "from": true,
		"that": true, "this": true, "must": true, "when": true, "then": true,
		"have": true, "has": true, "had": true, "into": true, "onto": true,
		"your": true, "their": true, "our": true, "its": true, "will": true,
		"only": true, "they": true, "should": true, "would": true, "could": true,
		"where": true, "which": true, "what": true, "upon": true, "after": true,
		"before": true, "during": true, "while": true, "are": true, "was": true,
		"were": true, "not": true, "can": true, "may": true, "via": true, "per": true,
		"all": true, "any": true, "each": true, "also": true, "both": true,
		"support": true, "feature": true, "system": true, "ensure": true,
		"provide": true, "allow": true, "using": true, "use": true, "make": true,
		"requirement": true, "held": true,
		// Action verbs frequently expressed implicitly via assignment/calls in code:
		"update": true, "updated": true, "set": true, "mark": true,
	}
	seen := map[string]bool{}
	var out []string
	// Extract both whitespace/punctuation tokens and camelCase parts preserving mixed case for camel split.
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
	for _, field := range fields {
		parts := splitIdentifierTokens(field)
		if len(parts) == 0 {
			parts = []string{strings.ToLower(field)}
		}
		for _, p := range parts {
			low := strings.ToLower(strings.TrimSpace(p))
			if len(low) < 3 || stopwords[low] {
				continue
			}
			stem := stemCoverageToken(low)
			if len(stem) < 3 || stopwords[stem] || seen[stem] {
				continue
			}
			seen[stem] = true
			out = append(out, stem)
		}
	}
	return out
}

func splitIdentifierTokens(ident string) []string {
	if ident == "" {
		return nil
	}
	var out []string
	var cur strings.Builder
	runes := []rune(ident)
	for i, r := range runes {
		if i > 0 && cur.Len() > 0 {
			prev := runes[i-1]
			isBoundary := (unicode.IsLower(prev) && unicode.IsUpper(r)) ||
				(unicode.IsLetter(prev) && unicode.IsDigit(r)) ||
				(unicode.IsDigit(prev) && unicode.IsLetter(r))
			if isBoundary {
				out = append(out, strings.ToLower(cur.String()))
				cur.Reset()
			}
		}
		cur.WriteRune(r)
	}
	if cur.Len() > 0 {
		out = append(out, strings.ToLower(cur.String()))
	}
	return out
}

func stemCoverageToken(w string) string {
	w = strings.ToLower(strings.TrimSpace(w))
	if len(w) <= 3 {
		return w
	}
	// Handle explicit irregular/common domain inflections accurately.
	switch {
	case strings.HasPrefix(w, "cancel"):
		return "cancel"
	case strings.HasPrefix(w, "releas"):
		return "release"
	case strings.HasPrefix(w, "rotat"):
		return "rotate"
	case strings.HasPrefix(w, "validat"):
		return "validate"
	case strings.HasPrefix(w, "authenticat"):
		return "auth"
	case strings.HasPrefix(w, "authoriz"):
		return "authz"
	case strings.HasPrefix(w, "expir"):
		return "expire"
	case strings.HasPrefix(w, "clarif"):
		return "clarify"
	}
	for _, suf := range []string{"ations", "ation", "ments", "ment", "nesses", "ness", "ings", "ing", "ities", "ity", "ied", "ies", "ed", "es", "s"} {
		if len(w)-len(suf) >= 3 && strings.HasSuffix(w, suf) {
			trimmed := strings.TrimSuffix(w, suf)
			if suf == "ied" || suf == "ies" {
				trimmed += "y"
			}
			return trimmed
		}
	}
	return w
}

func evaluateBaselineCoverage(
	items []types.BaselineRequirementItem,
	scan BaselineCoverageScan,
	existing map[string]types.FindingEnrichment,
) ([]string, map[string]string, []BaselineItemCoverageResult) {
	if len(items) == 0 {
		return nil, nil, nil
	}

	var (
		missingIDs []string
		results    = make([]BaselineItemCoverageResult, 0, len(items))
		rationales = make(map[string]string, len(items))
	)

	for _, item := range items {
		evalRes := EvaluateBaselineItemCoverage(item, scan)
		results = append(results, evalRes)
		if evalRes.Outcome != BaselineCoverageImplemented {
			missingIDs = append(missingIDs, item.ID)
			rationales[item.ID] = evalRes.Rationale
		}
	}

	_ = existing
	return missingIDs, rationales, results
}

func extractCoverageKeywords(title string, criteria []string) []string {
	stopwords := map[string]bool{
		"with": true, "from": true, "that": true, "this": true, "must": true,
		"when": true, "then": true, "have": true, "into": true, "your": true,
		"will": true, "only": true, "they": true, "their": true, "should": true,
		"where": true, "support": true, "feature": true, "system": true, "user": true,
		"users": true, "endpoint": true, "handler": true, "allow": true, "using": true,
	}
	seen := map[string]bool{}
	var out []string
	addWords := func(s string) {
		fields := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		})
		for _, w := range fields {
			if len(w) < 4 || stopwords[w] || seen[w] {
				continue
			}
			seen[w] = true
			out = append(out, w)
		}
	}
	addWords(title)
	for _, c := range criteria {
		addWords(c)
	}
	return out
}

func collectExistingBaselineGaps(enrichments map[string]types.FindingEnrichment, baselineID string) []types.FindingEnrichment {
	if len(enrichments) == 0 {
		return nil
	}
	prefix := "fnd:baseline:" + strings.TrimSpace(baselineID) + ":"
	var keys []string
	for k := range enrichments {
		if strings.HasPrefix(k, prefix) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	out := make([]types.FindingEnrichment, 0, len(keys))
	for _, k := range keys {
		out = append(out, types.CloneFindingEnrichment(enrichments[k]))
	}
	return out
}

func cloneBaselinesList(in []types.AnalysisBaseline) []types.AnalysisBaseline {
	if in == nil {
		return nil
	}
	out := make([]types.AnalysisBaseline, len(in))
	for i, b := range in {
		out[i] = types.CloneAnalysisBaseline(b)
	}
	return out
}

func cloneBaselineResponse(src *transport.BaselineResponse) *transport.BaselineResponse {
	if src == nil {
		return nil
	}
	dst := *src
	if src.Baseline != nil {
		cp := types.CloneAnalysisBaseline(*src.Baseline)
		dst.Baseline = &cp
	}
	dst.Baselines = cloneBaselinesList(src.Baselines)
	if src.GapFindings != nil {
		dst.GapFindings = make([]types.FindingEnrichment, len(src.GapFindings))
		for i, f := range src.GapFindings {
			dst.GapFindings[i] = types.CloneFindingEnrichment(f)
		}
	}
	dst.Warnings = types.CloneStringSlice(src.Warnings)
	return &dst
}

func buildBaselineCreateResponse(
	auditID string,
	cs *persistence.CollabState,
	sess *persistence.Session,
	baseline *types.AnalysisBaseline,
	detailMode string,
	replayed bool,
	warnings []string,
) *transport.BaselineResponse {
	var state types.CollaborationState
	if cs != nil && cs.CollaborationState != "" {
		state = cs.CollaborationState
	} else if sess != nil {
		state = collab.DeriveInitialState(sess.Status, sess.LatestVerdict, countOpenFindingsOnSession(sess))
	}
	baselineID := ""
	if baseline != nil {
		baselineID = baseline.ID
	}
	var outBaseline *types.AnalysisBaseline
	if baseline != nil {
		cp := types.CloneAnalysisBaseline(*baseline)
		outBaseline = &cp
	}
	nextAction := "Pass baseline_id to verify_start to bind this independent analysis baseline to an audit, or run verify_baseline(action=compare)."
	if auditID != "" {
		nextAction = "Run verify_baseline(action=compare) to detect uncovered explicit/implied requirements or optional opportunities."
	}
	return &transport.BaselineResponse{
		BaselineID:         baselineID,
		AuditID:            auditID,
		CollaborationState: state,
		Baseline:           outBaseline,
		Replayed:           replayed,
		NextAction:         nextAction,
		Warnings:           types.CloneStringSlice(warnings),
	}
}

func computeBaselineRequestFingerprint(normWorkspace string, req transport.BaselineRequest) string {
	canonical := transport.BaselineRequest{
		Action:           strings.ToLower(strings.TrimSpace(req.Action)),
		WorkspacePath:    normWorkspace,
		AuditID:          strings.TrimSpace(req.AuditID),
		BaselineID:       strings.TrimSpace(req.BaselineID),
		RequirementsText: req.RequirementsText,
		RequirementsPath: strings.TrimSpace(req.RequirementsPath),
		Models:           emptyToNil(req.Models),
		CallerFamily:     strings.TrimSpace(req.CallerFamily),
		AllowSameFamily:  req.AllowSameFamily,
		CostBudgetUSD:    req.CostBudgetUSD,
		// Detail and IdempotencyKey excluded.
	}
	raw, _ := json.Marshal(canonical)
	return types.SHA256Hex(raw)
}
