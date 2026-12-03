package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type roundDispatcher struct {
	cfg                   *config.Config
	store                 *session.Store
	engines               *engine.Registry
	locks                 *session.KeyedMutex
	jobs                  *jobManager
	onPostRoundValidation func(auditID string)
}

func newRoundDispatcher(
	cfg *config.Config,
	store *session.Store,
	engines *engine.Registry,
	locks *session.KeyedMutex,
	jobs *jobManager,
	onPostRoundValidation func(auditID string),
) *roundDispatcher {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if locks == nil {
		locks = session.NewKeyedMutex()
	}
	if jobs == nil {
		jobs = newJobManagerWithStore(store)
	}
	return &roundDispatcher{
		cfg:                   cfg,
		store:                 store,
		engines:               engines,
		locks:                 locks,
		jobs:                  jobs,
		onPostRoundValidation: onPostRoundValidation,
	}
}

type roundMetaSnapshot struct {
	auditID             string
	auditType           types.AuditType
	deliveryMode        types.DeliveryMode
	diffBase            string
	hostFamily          string
	targetFamilies      []string
	allowSameFamily     bool
	explicitTargets     bool
	reviewerOrder       []string
	maxRounds           int
	substantiveRound    int
	reviewersSnap       map[string]*persistence.ReviewerState
	cachedLatestResults map[string]*types.RoundResult
}

func snapshotRoundMeta(sess *persistence.Session, aliasesToRun []string) roundMetaSnapshot {
	reviewersSnap := make(map[string]*persistence.ReviewerState, len(aliasesToRun))
	for _, alias := range aliasesToRun {
		reviewersSnap[alias] = sess.Reviewers[alias]
	}
	cachedLatestResults := make(map[string]*types.RoundResult, len(sess.ReviewerOrder))
	for _, alias := range sess.ReviewerOrder {
		if st := sess.Reviewers[alias]; st != nil && st.LatestResult != nil {
			cachedLatestResults[alias] = st.LatestResult
		}
	}
	return roundMetaSnapshot{
		auditID:             sess.AuditID,
		auditType:           sess.AuditType,
		deliveryMode:        sess.DeliveryMode,
		diffBase:            sess.Request.DiffBase,
		hostFamily:          sess.HostFamily,
		targetFamilies:      append([]string{}, sess.Request.TargetFamilies...),
		allowSameFamily:     sess.Request.AllowSameFamily,
		explicitTargets:     sess.ExplicitTargets,
		reviewerOrder:       append([]string{}, sess.ReviewerOrder...),
		maxRounds:           sess.MaxRounds,
		substantiveRound:    sess.SubstantiveRound,
		reviewersSnap:       reviewersSnap,
		cachedLatestResults: cachedLatestResults,
	}
}

func (d *roundDispatcher) LaunchRound(
	sess *persistence.Session,
	sb *sandbox.Sandbox,
	aliasesToRun []string,
	sysPrompt string,
	userPromptFor func(alias string, st *persistence.ReviewerState, priorF []types.Finding, priorFailed []types.ExecutedCommandResult) string,
	hostOutputs []types.HostCommandOutput,
	inlineRev *types.InlineArtifactRev,
	commitInlineRev bool,
	coldStart bool,
	authorResp string,
	existingJob *activeJob,
	opts roundLaunchOptions,
) *activeJob {
	jobCtx, cancel := context.WithCancel(context.Background())
	job := existingJob
	if job == nil {
		job = &activeJob{
			attemptID: opts.attemptID,
			done:      make(chan struct{}),
			progress:  sess.Progress,
		}
		job.attachLaunch(opts.attemptID, sess.Progress, cancel)
		d.jobs.Register(sess.AuditID, job)
	} else if job.attachLaunch(opts.attemptID, sess.Progress, cancel) {
		cancel()
	}

	meta := snapshotRoundMeta(sess, aliasesToRun)

	// Snapshot per-reviewer prompts and prior obligations BEFORE entering the background goroutine
	// so the goroutine never touches caller-owned sess pointers after LaunchRound returns.
	type reviewerLaunchInput struct {
		alias          string
		st             *persistence.ReviewerState
		priorFindings  []types.Finding
		priorReqCmds   []string
		priorFailed    []types.ExecutedCommandResult
		priorVerdict   types.Verdict
		priorStage1    []types.Stage1Check
		reqPaths       []string
		unchanged      []string
		unchangedKnown bool
		verifiedS1     []types.VerifiedStage1Citation
		verifiedS1Know bool
		codeRevChanged bool
		prompt         string
		transcript     []byte
		dialect        string
		origEffort     string
		targetModel    types.ModelConfig
	}
	launchInputs := make([]reviewerLaunchInput, len(aliasesToRun))
	nextSubstantive := meta.substantiveRound + 1
	if opts.triageOnly {
		nextSubstantive = meta.substantiveRound
	}
	for i, alias := range aliasesToRun {
		st := meta.reviewersSnap[alias]
		if st == nil {
			launchInputs[i] = reviewerLaunchInput{alias: alias}
			continue
		}
		var priorFindings []types.Finding
		if opts.priorFindingsBy != nil {
			priorFindings = append([]types.Finding{}, opts.priorFindingsBy[alias]...)
		} else if st.LatestResult != nil {
			priorFindings = append([]types.Finding{}, st.LatestResult.Findings...)
		}
		priorFailed := recoverFailedVerifyCmds(sess, alias, st)
		var priorStage1 []types.Stage1Check
		if st.LatestResult != nil {
			priorStage1 = append([]types.Stage1Check{}, st.LatestResult.Stage1PlanChecks...)
		}
		origEffort := st.Model.ReasoningEffort
		effForTarget := resolveEffectiveEffort(d.cfg, meta.auditType, opts.isSubstRev, opts.reqEffort, origEffort)
		launchInputs[i] = reviewerLaunchInput{
			alias:          alias,
			st:             st,
			priorFindings:  priorFindings,
			priorReqCmds:   append([]string{}, st.RequestedHostCmds...),
			priorFailed:    priorFailed,
			priorVerdict:   st.LatestVerdict,
			priorStage1:    priorStage1,
			reqPaths:       append([]string{}, opts.requiredPathsBy[alias]...),
			unchanged:      append([]string{}, opts.unchangedPriorBy[alias]...),
			unchangedKnown: opts.unchangedKnownBy != nil && opts.unchangedKnownBy[alias],
			verifiedS1:     append([]types.VerifiedStage1Citation{}, opts.verifiedStage1By[alias]...),
			verifiedS1Know: opts.verifiedStage1KnownBy != nil && opts.verifiedStage1KnownBy[alias],
			codeRevChanged: opts.codeRevChangedBy != nil && opts.codeRevChangedBy[alias],
			prompt:         userPromptFor(alias, st, priorFindings, priorFailed),
			transcript:     append([]byte{}, st.Transcript...),
			dialect:        st.Dialect,
			origEffort:     origEffort,
			targetModel:    applyEffortCopy(st.Model, effForTarget),
		}
	}

	var wsChanged, wsDirty, wsNonDocModes, wsFilteredStaged []string
	wsChangedKnown, wsDocsOnlyEligible := false, false
	if opts.gitCtx != nil && opts.gitCtx.Available {
		wsChanged = append([]string{}, opts.gitCtx.ChangedFiles...)
		wsDirty = append([]string{}, opts.gitCtx.DisplayDirtyFiles...)
		wsNonDocModes = append([]string{}, opts.gitCtx.NonDocModePaths...)
		wsFilteredStaged = append([]string{}, opts.gitCtx.FilteredStagedFiles...)
		wsChangedKnown = opts.gitCtx.InventoryComplete
		wsDocsOnlyEligible = opts.gitCtx.DocsOnlyEligible
	}

	go func() {
		roundStart := time.Now()
		defer func() {
			cancel()
			d.jobs.Complete(meta.auditID, job)
			close(job.done)
		}()

		results := make([]modelExecResult, len(launchInputs))
		var wg sync.WaitGroup
		for i, in := range launchInputs {
			if in.st == nil {
				results[i] = modelExecResult{alias: in.alias, err: fmt.Errorf("missing reviewer state for %s", in.alias)}
				continue
			}
			wg.Add(1)
			go func(idx int, item reviewerLaunchInput) {
				defer wg.Done()
				eng, err := d.engines.Get(item.targetModel.Engine)
				if err != nil {
					results[idx] = modelExecResult{alias: item.alias, origBaseline: item.origEffort, priorFindings: item.priorFindings, priorFailed: item.priorFailed, err: err}
					return
				}
				var fallbacks []types.ModelConfig
				allowFailover := !meta.explicitTargets
				if allowFailover {
					rawFallbacks := config.FallbackCandidates(d.cfg, item.targetModel, meta.hostFamily, meta.targetFamilies, meta.allowSameFamily, meta.reviewerOrder)
					for _, fb := range rawFallbacks {
						fbEff := resolveEffectiveEffort(d.cfg, meta.auditType, opts.isSubstRev, opts.reqEffort, fb.ReasoningEffort)
						fallbacks = append(fallbacks, applyEffortCopy(fb, fbEff))
					}
				}
				out, err := eng.RunRound(jobCtx, engine.RoundRequest{
					AuditID:                   meta.auditID,
					AuditType:                 meta.auditType,
					DeliveryMode:              meta.deliveryMode,
					Target:                    item.targetModel,
					FallbackTargets:           fallbacks,
					AllowFailover:             allowFailover,
					Sandbox:                   sb,
					SystemPrompt:              sysPrompt,
					UserPrompt:                item.prompt,
					PriorTranscript:           item.transcript,
					PriorDialect:              item.dialect,
					ColdStart:                 coldStart,
					TriageOnly:                opts.triageOnly,
					MaxTurns:                  opts.maxTurns,
					SoftContextBytes:          d.cfg.Defaults.SoftContextBytes,
					HardContextBytes:          d.cfg.Defaults.HardContextBytes,
					SubstantiveRound:          nextSubstantive,
					MaxRounds:                 meta.maxRounds,
					PriorVerdict:              item.priorVerdict,
					PriorStage1Checks:         item.priorStage1,
					PriorFindings:             item.priorFindings,
					PriorRequestedCommands:    item.priorReqCmds,
					PriorFailedCommands:       item.priorFailed,
					PriorUnchangedPaths:       item.unchanged,
					PriorUnchangedKnown:       item.unchangedKnown,
					PriorVerifiedStage1:       item.verifiedS1,
					PriorVerifiedStage1Known:  item.verifiedS1Know,
					TrustedCommands:           opts.trustedCmds,
					RequiredInspectPaths:      item.reqPaths,
					WorkspaceChangedFiles:     wsChanged,
					WorkspaceChangedKnown:     wsChangedKnown,
					WorkspaceDocsOnlyEligible: wsDocsOnlyEligible,
					WorkspaceNonDocModePaths:  wsNonDocModes,
					WorkspaceDirtyFiles:       wsDirty,
					FilteredStagedFiles:       wsFilteredStaged,
					CodeRevisionChanged:       item.codeRevChanged,
					SubmittedOptionIDs:        opts.submittedOpts,
					HostCommandOutputs:        hostOutputs,
					InlineRev:                 inlineRev,
					IsCancelled: func() bool {
						return d.store.IsCancelRequestedForAttempt(meta.auditID, opts.attemptID)
					},
				}, func(snap types.ProgressSnapshot) {
					job.publish(snap)
				})
				results[idx] = modelExecResult{alias: item.alias, origBaseline: item.origEffort, priorFindings: item.priorFindings, priorFailed: item.priorFailed, outcome: out, err: err}
			}(i, in)
		}
		wg.Wait()

		roundTel := buildRoundTelemetry(roundStart, results)

		// Prepare evaluated reviewer outputs, post-round Git validation, and multi-model path facts
		// STRICTLY OUTSIDE per-audit locks and Store.UpdateTx.
		preValCancelled, prep, anyConsumesRound := d.prepareAndValidateRound(jobCtx, meta, sb, results, nextSubstantive, opts)
		synthFacts := captureMultiModelSynthFacts(meta, sb, prep, preValCancelled)

		now := time.Now().UTC()

		unlock := d.locks.Lock(meta.auditID)
		defer unlock()

		_, txErr := d.store.UpdateTx(meta.auditID, func(persisted *persistence.Session, tx *session.StoreTx) error {
			if hasAttemptRecord(persisted, opts.attemptID) || persisted.ActiveAttempt == nil || persisted.ActiveAttempt.AttemptID != opts.attemptID {
				if !backfillLateWorker(persisted, results, roundTel, opts.attemptID, now) {
					return errTxNoChange
				}
				return nil
			}
			if preValCancelled || jobCtx.Err() == context.Canceled || tx.IsCancelRequested(opts.attemptID) {
				commitCancelledRound(persisted, results, roundTel, opts, now)
				return nil
			}
			commitCompletedRound(persisted, results, prep, synthFacts, roundTel, hostOutputs, inlineRev, commitInlineRev, authorResp, nextSubstantive, anyConsumesRound, opts, now)
			return nil
		})
		if txErr != nil && !errors.Is(txErr, errTxNoChange) {
			d.jobs.RecordSaveErr(job, meta.auditID, opts.attemptID, txErr)
		} else {
			d.jobs.RecordSaveErr(job, meta.auditID, opts.attemptID, nil)
		}
	}()

	return job
}

// buildRoundTelemetry constructs wall-clock RoundTelemetry strictly from reviewers executed THIS round
// (including failed/cancelled/failover attempts; never re-summing cached failing_only models).
func buildRoundTelemetry(roundStart time.Time, results []modelExecResult) types.RoundTelemetry {
	roundTel := types.RoundTelemetry{
		DurationMs: time.Since(roundStart).Milliseconds(),
		ByModel:    map[string]types.TokenUsage{},
	}
	for _, r := range results {
		var revUsage types.TokenUsage
		for _, at := range r.outcome.Attempts {
			roundTel.Attempts = append(roundTel.Attempts, at)
			revUsage.Add(at.Usage)
			roundTel.TotalUsage.Add(at.Usage)
		}
		if revUsage.Calls > 0 {
			roundTel.ByModel[r.alias] = revUsage
		}
	}
	return roundTel
}

func (d *roundDispatcher) prepareAndValidateRound(
	jobCtx context.Context,
	meta roundMetaSnapshot,
	sb *sandbox.Sandbox,
	results []modelExecResult,
	nextSubstantive int,
	opts roundLaunchOptions,
) (preValCancelled bool, prep map[string]*preparedReviewerResult, anyConsumesRound bool) {
	preValCancelled = jobCtx.Err() == context.Canceled || d.store.IsCancelRequestedForAttempt(meta.auditID, opts.attemptID)
	prep = make(map[string]*preparedReviewerResult, len(results))
	if preValCancelled {
		return true, prep, false
	}
	for _, r := range results {
		if r.err != nil {
			continue
		}
		pr, flip := d.prepareReviewerOutcome(r, meta.reviewersSnap[r.alias], meta.auditType, meta.maxRounds, nextSubstantive, sb.Root(), opts)
		prep[r.alias] = pr
		if r.outcome.Eval.ConsumesSubstantiveRound || flip {
			anyConsumesRound = true
		}
	}

	var valFlip bool
	if meta.auditType == types.AuditCodeDelivery && meta.deliveryMode == types.DeliveryCommitted {
		preValCancelled, valFlip = d.validatePostRoundCommitted(jobCtx, meta.auditID, meta.diffBase, meta.maxRounds, nextSubstantive, sb, results, prep, opts)
	} else if meta.auditType == types.AuditCodeDelivery && opts.gitCtx != nil && opts.gitCtx.Available {
		preValCancelled, valFlip = d.validatePostRoundPreCommit(jobCtx, meta.auditID, meta.maxRounds, nextSubstantive, sb, results, prep, opts)
	}
	if valFlip {
		anyConsumesRound = true
	}
	return preValCancelled, prep, anyConsumesRound
}

func captureMultiModelSynthFacts(meta roundMetaSnapshot, sb *sandbox.Sandbox, prep map[string]*preparedReviewerResult, preValCancelled bool) gate.PathFactsView {
	if len(meta.reviewerOrder) <= 1 || preValCancelled {
		return nil
	}
	synthResults := make(map[string]*types.RoundResult, len(meta.reviewerOrder))
	for _, alias := range meta.reviewerOrder {
		if pr := prep[alias]; pr != nil && pr.latestResult != nil {
			synthResults[alias] = pr.latestResult
		} else if cached := meta.cachedLatestResults[alias]; cached != nil {
			synthResults[alias] = cached
		}
	}
	return gate.CaptureSynthPathFacts(sb.Root(), synthResults)
}

func commitCancelledRound(persisted *persistence.Session, results []modelExecResult, roundTel types.RoundTelemetry, opts roundLaunchOptions, now time.Time) {
	for _, r := range results {
		if len(r.outcome.Warnings) > 0 {
			persisted.Warnings = appendUniqueWarnings(persisted.Warnings, r.outcome.Warnings...)
		}
		if st := persisted.Reviewers[r.alias]; st != nil && len(r.outcome.ExecutedCmds) > 0 {
			merged, changed := mergeLateFailedVerifyCmds(recoverFailedVerifyCmds(persisted, r.alias, st), r.outcome.ExecutedCmds)
			if changed {
				st.FailedVerifyCmds = merged
				st.FailedVerifyCmdsTracked = true
			}
		}
	}
	finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobCancelled), 0, "cancelled by user", roundTel)
	setCancelledSessionFields(persisted, "", "cancelled by user", now)
}

func commitCompletedRound(
	persisted *persistence.Session,
	results []modelExecResult,
	prep map[string]*preparedReviewerResult,
	synthFacts gate.PathFactsView,
	roundTel types.RoundTelemetry,
	hostOutputs []types.HostCommandOutput,
	inlineRev *types.InlineArtifactRev,
	commitInlineRev bool,
	authorResp string,
	nextSubstantive int,
	anyConsumesRound bool,
	opts roundLaunchOptions,
	now time.Time,
) {
	failedModels := map[string]string{}
	for _, r := range results {
		if len(r.outcome.Warnings) > 0 {
			persisted.Warnings = appendUniqueWarnings(persisted.Warnings, r.outcome.Warnings...)
		}
		st := persisted.Reviewers[r.alias]
		if r.err != nil {
			failedModels[r.alias] = r.err.Error()
			if st != nil {
				st.LastError = r.err.Error()
				if len(r.outcome.ToolCalls) > 0 {
					st.ToolCalls = r.outcome.ToolCalls
				}
				if r.outcome.TurnsUsed > 0 {
					st.TurnsUsed = r.outcome.TurnsUsed
				}
				if len(r.outcome.Transcript) > 0 && json.Valid(r.outcome.Transcript) {
					st.LastFailedTranscript = append(json.RawMessage(nil), r.outcome.Transcript...)
				}
				if len(r.outcome.ExecutedCmds) > 0 {
					merged, changed := mergeLateFailedVerifyCmds(recoverFailedVerifyCmds(persisted, r.alias, st), r.outcome.ExecutedCmds)
					if changed {
						st.FailedVerifyCmds = merged
						st.FailedVerifyCmdsTracked = true
					}
				}
			}
			continue
		}

		pr := prep[r.alias]
		if st == nil || pr == nil {
			continue
		}
		// Capture pre-update disk failure ledger BEFORE overwriting st.LatestResult so legacy
		// untracked fallback never mistakes the current round's CommandsRun for a late backfill.
		diskFailed := recoverFailedVerifyCmds(persisted, r.alias, st)

		st.Model = pr.model
		st.LatestResult = pr.latestResult
		st.LatestVerdict = pr.latestVerdict
		st.Transcript = pr.transcript
		st.LastFailedTranscript = nil
		st.Dialect = pr.dialect
		st.TurnsUsed = pr.turnsUsed
		st.ToolCalls = pr.toolCalls
		st.RequestedHostCmds = pr.requestedHostCmds
		st.EvaluatedCodeRevHash = pr.evaluatedCodeRevHash
		st.EvaluatedArtifactHashes = pr.evaluatedArtifactHashes
		st.EvaluatedCandidateHash = pr.evaluatedCandidateHash
		st.PendingInspectPaths = nil
		st.EvaluatedCitedHashes = pr.evaluatedCitedHashes
		st.VerifiedStage1Citations = pr.verifiedStage1Citations
		st.EvaluatedWorktreeHashes = pr.evaluatedWorktreeHashes
		telCopy := pr.lastTelemetry
		st.LastTelemetry = &telCopy
		st.LastError = ""

		if pend := opts.pendingArchivedBy[r.alias]; len(pend) > 0 {
			seenArch := map[string]bool{}
			for _, ex := range st.ArchivedFindings {
				seenArch[ex.ID+"|"+ex.OptionID] = true
			}
			for _, pf := range pend {
				key := pf.ID + "|" + pf.OptionID
				if !seenArch[key] {
					seenArch[key] = true
					st.ArchivedFindings = append(st.ArchivedFindings, pf)
				}
			}
		}

		// F-003: Reconcile persisted FailedVerifyCmds against r.priorFailed so any mid-round
		// backfilled failure from a concurrent/late attempt cannot be erased or passed over.
		updatedFailed, unclearedMid := reconcileFailedVerifyCmds(diskFailed, r.priorFailed, r.outcome.ExecutedCmds, hostOutputs, opts.trustedCmds)
		st.FailedVerifyCmds = updatedFailed
		st.FailedVerifyCmdsTracked = true
		if len(unclearedMid) > 0 {
			effSub := effectiveSubstantiveRound(nextSubstantive, opts.triageOnly)
			for _, bf := range unclearedMid {
				note := fmt.Sprintf("Rule 2: verifier command %q failed in a concurrent/late attempt and was not cleared this round", bf.CommandID)
				if applyReviewerPostRoundDowngrade(st, effSub, persisted.MaxRounds, note) {
					anyConsumesRound = true
				}
			}
		}

		st.EvaluatedPolicyVersion = gate.CurrentPolicyVersion
		cmdsForDigest := r.outcome.ExecutedCmds
		if len(cmdsForDigest) == 0 && st.LatestResult != nil {
			cmdsForDigest = st.LatestResult.Stage2CodeAndTests.CommandsRun
		}
		st.EvaluatedEvidenceDigest = gate.ComputeEvidenceDigest(gate.EvidenceDigestInput{
			InspectedEvidence:       r.outcome.InspectedEvidence,
			ExecutedCmds:            cmdsForDigest,
			HostCommandOutputs:      hostOutputs,
			InspectedStagedDigests:  r.outcome.InspectedStagedDigests,
			InspectedStagedPaths:    r.outcome.InspectedStagedPaths,
			VerifiedStage1Citations: st.VerifiedStage1Citations,
		})
	}

	if reconcileSkippedReviewers(persisted, results, hostOutputs, opts, nextSubstantive) {
		anyConsumesRound = true
	}

	prevSubstantive := persisted.SubstantiveRound
	if singleFailedErr, singleFailed := synthesizeRoundResults(persisted, failedModels, synthFacts, opts.triageOnly, anyConsumesRound); singleFailed {
		persisted.Status = types.JobFailed
		persisted.LastError = singleFailedErr
		persisted.UpdatedAt = now
		finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobFailed), 0, singleFailedErr, roundTel)
		persisted.Progress = types.ProgressSnapshot{
			AuditID:   persisted.AuditID,
			Status:    types.JobFailed,
			Round:     persisted.TotalRounds,
			Activity:  "failed: " + singleFailedErr,
			UpdatedAt: now,
		}
		return
	}

	persisted.TotalRounds++
	persisted.LastRoundTriageOnly = opts.triageOnly
	if commitInlineRev && inlineRev != nil {
		committed := *inlineRev
		committed.Round = persisted.TotalRounds
		persisted.InlineRevs = append(persisted.InlineRevs, committed)
	}
	persisted.Status = types.JobCompleted
	persisted.UpdatedAt = now

	// Supersede prior HumanApproval ONLY on non-triage completion that advances SubstantiveRound
	// (NEEDS_HOST_EVIDENCE deferrals and all-provider failures preserve HumanApproval).
	if !opts.triageOnly && persisted.SubstantiveRound > prevSubstantive {
		persisted.HumanApproval = nil
	}
	// Revoke automated PASS authorization whenever latest verdict is no longer PASS
	// (including triage_only rounds on a previously-PASS session) and sync legacy Verified* fields.
	if persisted.LatestVerdict != types.VerdictPass {
		persisted.PassBinding = nil
		syncLegacyVerifiedFieldsOnPassRevocation(persisted)
	}

	if persisted.AuditType == types.AuditCodeDelivery && persisted.LatestVerdict == types.VerdictPass {
		evidenceDigest := computeAggregatePassDigest(persisted)
		session.BindPassSnapshot(persisted, opts.gitCtx, gate.CurrentPolicyVersion, evidenceDigest, now)
	}

	finalizeAttempt(persisted, opts.attemptID, opts.attemptStart, now, string(types.JobCompleted), persisted.TotalRounds, "", roundTel)
	telCopy := roundTel
	persisted.History = append(persisted.History, persistence.RoundHistoryEntry{
		RoundNumber:      persisted.TotalRounds,
		SubstantiveRound: persisted.SubstantiveRound,
		TriageOnly:       opts.triageOnly,
		AuthorResponse:   authorResp,
		Verdict:          persisted.LatestVerdict,
		Report:           persisted.LatestReport,
		SingleResult:     persisted.LatestSingle,
		Telemetry:        &telCopy,
		CompletedAt:      now,
	})
	persisted.Progress = types.ProgressSnapshot{
		AuditID:   persisted.AuditID,
		Status:    types.JobCompleted,
		Round:     persisted.TotalRounds,
		Activity:  fmt.Sprintf("completed with verdict %s", persisted.LatestVerdict),
		UpdatedAt: now,
	}
}

// reconcileSkippedReviewers reconciles cached/reused reviewers not executed this round so a
// mid-round backfilled failure on a skipped reviewer still blocks aggregate PASS and PassBinding.
func reconcileSkippedReviewers(persisted *persistence.Session, results []modelExecResult, hostOutputs []types.HostCommandOutput, opts roundLaunchOptions, nextSubstantive int) bool {
	ranSet := make(map[string]bool, len(results))
	for _, r := range results {
		ranSet[r.alias] = true
	}
	anyFlipped := false
	for _, alias := range persisted.ReviewerOrder {
		if ranSet[alias] {
			continue
		}
		st := persisted.Reviewers[alias]
		if st == nil {
			continue
		}
		reusedDiskFailed := recoverFailedVerifyCmds(persisted, alias, st)
		if len(reusedDiskFailed) == 0 {
			continue
		}
		remaining := updateFailedVerifyCmds(reusedDiskFailed, nil, hostOutputs, opts.trustedCmds)
		st.FailedVerifyCmds = remaining
		st.FailedVerifyCmdsTracked = true
		if len(remaining) > 0 {
			effSub := effectiveSubstantiveRound(nextSubstantive, opts.triageOnly)
			for _, rem := range remaining {
				note := fmt.Sprintf("Rule 2: verifier command %q failed in a concurrent/late attempt and was not cleared this round", rem.CommandID)
				if applyReviewerPostRoundDowngrade(st, effSub, persisted.MaxRounds, note) {
					anyFlipped = true
				}
			}
		}
	}
	return anyFlipped
}
