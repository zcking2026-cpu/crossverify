package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"slices"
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

type baselineInFlight struct {
	fingerprint string
	done        chan struct{}
	resp        *transport.BaselineResponse
	err         error
}

type baselineCoordinator struct {
	cfg           *config.Config
	store         *session.Store
	collab        *session.CollabStore
	baselineStore *session.BaselineStore
	engines       *engine.Registry

	mu       sync.Mutex
	inFlight map[string]*baselineInFlight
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
		inFlight:      map[string]*baselineInFlight{},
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

func (bc *baselineCoordinator) acquireInFlight(scopeKey, fingerprint string) (*baselineInFlight, bool, error) {
	if scopeKey == "" {
		return nil, true, nil
	}
	bc.mu.Lock()
	if cur, exists := bc.inFlight[scopeKey]; exists {
		if cur.fingerprint != fingerprint {
			bc.mu.Unlock()
			displayKey := scopeKey
			if idx := strings.LastIndexByte(displayKey, '\x00'); idx >= 0 {
				displayKey = displayKey[idx+1:]
			}
			return nil, false, fmt.Errorf("IDEMPOTENCY_CONFLICT: %w: key %q already in flight with different parameters", session.ErrIdempotencyConflict, displayKey)
		}
		bc.mu.Unlock()
		return cur, false, nil
	}
	entry := &baselineInFlight{
		fingerprint: fingerprint,
		done:        make(chan struct{}),
	}
	if bc.inFlight == nil {
		bc.inFlight = map[string]*baselineInFlight{}
	}
	bc.inFlight[scopeKey] = entry
	bc.mu.Unlock()
	return entry, true, nil
}

func (bc *baselineCoordinator) releaseInFlight(scopeKey string, entry *baselineInFlight, resp *transport.BaselineResponse, err error) {
	if scopeKey == "" || entry == nil {
		return
	}
	entry.resp = resp
	entry.err = err
	bc.mu.Lock()
	if bc.inFlight[scopeKey] == entry {
		delete(bc.inFlight, scopeKey)
	}
	bc.mu.Unlock()
	close(entry.done)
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

		entry, owner, cerr := bc.acquireInFlight(scopeKey, fp)
		if cerr != nil {
			return nil, cerr
		}
		if !owner {
			select {
			case <-entry.done:
				if entry.err != nil {
					return nil, entry.err
				}
				if entry.resp != nil && entry.resp.Baseline != nil {
					cp := cloneAnalysisBaseline(*entry.resp.Baseline)
					resp := buildBaselineCreateResponse(auditID, cs, sess, &cp, detailMode, true, entry.resp.Warnings)
					if resp.CollaborationState == "" && entry.resp.CollaborationState != "" {
						resp.CollaborationState = entry.resp.CollaborationState
					}
					return resp, nil
				}
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		var resultResp *transport.BaselineResponse
		var resultErr error
		defer func() {
			bc.releaseInFlight(scopeKey, entry, resultResp, resultErr)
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

	sb, _, warnings, err := buildWorkspaceSandbox(normWS, "", bc.cfg)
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
		_, claimedAttemptID, cerr := bc.collab.ClaimCollabAttempt(auditID, types.CollabAttemptBaseline, "", "", "")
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

	snapshotSHA, _ := sb.HashWorkspaceTree()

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

	out, rerr := eng.RunRound(ctx, engine.RoundRequest{
		AuditID:          roundAuditID,
		AttemptID:        attemptID,
		Round:            1,
		ReviewerAlias:    "baseline",
		Target:           targetModel,
		FallbackTargets:  fallbacks,
		AllowFailover:    len(req.Models) == 0,
		Sandbox:          sb,
		SystemPrompt:     sysPrompt,
		UserPrompt:       userPrompt,
		ColdStart:        true,
		MaxTurns:         maxTurns,
		SoftContextBytes: bc.cfg.Defaults.SoftContextBytes,
		HardContextBytes: bc.cfg.Defaults.HardContextBytes,
		EgressPolicy:     egressPolicy,
		CostLedger:       costLedger,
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
				cp := cloneAnalysisBaseline(recDisk.Baseline)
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
		adoptedCopy := cloneAnalysisBaseline(baseline)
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

	cp := cloneAnalysisBaseline(baseline)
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
	st.Baselines = append(st.Baselines, cloneAnalysisBaseline(bsl))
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
	adoptedCopy := cloneAnalysisBaseline(bsl)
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
		if bc.collab == nil {
			return nil, errors.New("collaboration store is not initialized")
		}
		now := time.Now().UTC()
		updated, uerr := bc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
			ensureCollabInitializedWithSession(st, sess, now)
			adoptedCopy := cloneAnalysisBaseline(rec.Baseline)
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
	cp := cloneAnalysisBaseline(rec.Baseline)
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
			cp := cloneAnalysisBaseline(rec.Baseline)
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
						cp := cloneAnalysisBaseline(b)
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
					cp := cloneAnalysisBaseline(list[i])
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
			cp := cloneAnalysisBaseline(baselines[0])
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
					cp := cloneAnalysisBaseline(b)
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
			cp := cloneAnalysisBaseline(rec.Baseline)
			target = &cp
		}
	} else if cs != nil && cs.ActiveBaselineID != "" {
		for _, b := range cs.Baselines {
			if b.ID == cs.ActiveBaselineID {
				cp := cloneAnalysisBaseline(b)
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

	sb, _, warnings, err := buildWorkspaceSandbox(normWS, "", bc.cfg)
	if err != nil {
		return nil, err
	}

	snapshotSHA, _ := sb.HashWorkspaceTree()
	implementedFiles, corpus := collectWorkspaceImplementationCorpus(sb, target.RequirementsSource)

	var existingEnrichments map[string]types.FindingEnrichment
	if cs != nil {
		existingEnrichments = cs.Enrichments
	}

	missingIDs, gapRationales := evaluateBaselineCoverage(target.Items, implementedFiles, corpus, sess, existingEnrichments)
	now := time.Now().UTC()

	if auditID != "" && bc.collab != nil {
		var newGaps []types.FindingEnrichment
		var cmpWarnings []string
		updatedCS, uerr := bc.collab.UpdateTx(auditID, func(st *persistence.CollabState) error {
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
				st.Baselines = append(st.Baselines, cloneAnalysisBaseline(*target))
			}
			if strings.TrimSpace(st.ActiveBaselineID) == "" {
				st.ActiveBaselineID = target.ID
			}

			gaps, gwarn := collab.CompareBaselineToImplementation(collab.BaselineGapInput{
				Baseline:         *target,
				ImplementedFiles: implementedFiles,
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
					st.Enrichments[g.FindingID] = g
				}
				newGaps = gaps
			}
			return nil
		})
		if uerr != nil {
			return nil, uerr
		}
		warnings = appendUniqueWarnings(warnings, cmpWarnings...)
		if len(newGaps) == 0 && updatedCS != nil {
			newGaps = collectExistingBaselineGaps(updatedCS.Enrichments, target.ID)
		}
		var cp *types.AnalysisBaseline
		if detailMode == "full" {
			bcp := cloneAnalysisBaseline(*target)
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

	gaps, cmpWarnings := collab.CompareBaselineToImplementation(collab.BaselineGapInput{
		Baseline:         *target,
		ImplementedFiles: implementedFiles,
		ExistingFindings: existingEnrichments,
		MissingItemIDs:   missingIDs,
		GapRationales:    gapRationales,
		SnapshotSHA:      snapshotSHA,
		Now:              now,
	})
	warnings = appendUniqueWarnings(warnings, cmpWarnings...)
	var cp *types.AnalysisBaseline
	if detailMode == "full" {
		bcp := cloneAnalysisBaseline(*target)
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

func collectWorkspaceImplementationCorpus(sb *sandbox.Sandbox, requirementsSource string) ([]string, string) {
	if sb == nil {
		return nil, ""
	}
	files, err := sb.GlobFiles("**/*")
	if err != nil || len(files) == 0 {
		return nil, ""
	}
	sort.Strings(files)
	reqSrcNorm := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(requirementsSource)), "./")

	var implFiles []string
	var corpus strings.Builder
	const maxCorpusBytes = 512 * 1024
	const maxFilesRead = 48

	filesRead := 0
	for _, f := range files {
		slashed := filepath.ToSlash(strings.TrimSpace(f))
		if slashed == "" || sb.IsSensitivePath(slashed) {
			continue
		}
		if reqSrcNorm != "" && (slashed == reqSrcNorm || strings.EqualFold(slashed, reqSrcNorm)) {
			continue
		}
		implFiles = append(implFiles, slashed)
		corpus.WriteByte('\n')
		corpus.WriteString(strings.ToLower(slashed))
		if filesRead < maxFilesRead && corpus.Len() < maxCorpusBytes {
			if txt, rerr := readWorkspaceTextFull(sb, slashed, 64*1024); rerr == nil {
				corpus.WriteByte('\n')
				corpus.WriteString(strings.ToLower(txt))
				filesRead++
			}
		}
	}
	return implFiles, corpus.String()
}

func evaluateBaselineCoverage(
	items []types.BaselineRequirementItem,
	implementedFiles []string,
	lowerCorpus string,
	sess *persistence.Session,
	existing map[string]types.FindingEnrichment,
) ([]string, map[string]string) {
	if len(items) == 0 {
		return nil, nil
	}

	var corpusBuf strings.Builder
	corpusBuf.WriteString(lowerCorpus)
	if sess != nil {
		if txt := strings.TrimSpace(sess.Request.PlanText); txt != "" {
			corpusBuf.WriteByte('\n')
			corpusBuf.WriteString(strings.ToLower(txt))
		}
	}
	fullLower := corpusBuf.String()

	var missingIDs []string
	rationales := map[string]string{}

	for _, item := range items {
		covered := false
		if len(implementedFiles) > 0 && strings.TrimSpace(fullLower) != "" {
			idLower := strings.ToLower(strings.TrimSpace(item.ID))
			if idLower != "" && strings.Contains(fullLower, idLower) {
				covered = true
			} else {
				keywords := extractCoverageKeywords(item.Title, item.AcceptanceCriteria)
				if len(keywords) > 0 {
					matched := 0
					for _, kw := range keywords {
						if strings.Contains(fullLower, kw) {
							matched++
						}
					}
					if matched*10 >= len(keywords)*6 {
						covered = true
					}
				}
			}
		}
		if !covered {
			missingIDs = append(missingIDs, item.ID)
			if len(implementedFiles) == 0 {
				rationales[item.ID] = fmt.Sprintf("No implemented workspace files found covering requirement %s (%s)", item.ID, item.Title)
			} else {
				rationales[item.ID] = fmt.Sprintf("Missing confirmed implementation evidence for requirement %s (%s) across %d scanned file(s)", item.ID, item.Title, len(implementedFiles))
			}
		}
	}

	_ = existing
	return missingIDs, rationales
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
		out = append(out, enrichments[k])
	}
	return out
}

func cloneBaselinesList(in []types.AnalysisBaseline) []types.AnalysisBaseline {
	if in == nil {
		return nil
	}
	out := make([]types.AnalysisBaseline, len(in))
	for i, b := range in {
		out[i] = cloneAnalysisBaseline(b)
	}
	return out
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
		if detailMode == "compact" {
			cp := *baseline
			cp.Items = slices.Clone(baseline.Items)
			outBaseline = &cp
		} else {
			cp := cloneAnalysisBaseline(*baseline)
			outBaseline = &cp
		}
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
		Warnings:           slices.Clone(warnings),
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
