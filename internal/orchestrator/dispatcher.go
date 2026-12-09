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
	"sync"
	"sync/atomic"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type suiteDisableReviewerCommandsCtxKey struct{}

// WithSuiteDisableReviewerCommands attaches a suite-level flag to ctx that prevents
// reviewer and baseline rounds from executing shell commands (run_verify_command),
// while preserving read-only inspection and Gate v2.0 host_command_outputs verification.
func WithSuiteDisableReviewerCommands(ctx context.Context, disable bool) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, suiteDisableReviewerCommandsCtxKey{}, disable)
}

func suiteDisableReviewerCommandsFromContext(ctx context.Context) bool {
	if ctx == nil {
		return false
	}
	v, ok := ctx.Value(suiteDisableReviewerCommandsCtxKey{}).(bool)
	return ok && v
}

type authoritativeEvalKey struct {
	auditID        string
	attemptID      string
	round          int
	reviewerAlias  string
	candidateIndex int
	turn           int
}

type authoritativeEvalEntry struct {
	eval           gate.EvalOutput
	parsedFindings []types.Finding
}

type roundDispatcher struct {
	cfg                         *config.Config
	store                       *session.Store
	collabStore                 *session.CollabStore
	profileStore                *session.ProfileStore
	engines                     *engine.Registry
	prompts                     *prompts.Builder
	locks                       *session.KeyedMutex
	jobs                        *jobManager
	onPostRoundValidation       func(auditID string)
	onBeforePostRoundCollabSync func(auditID string)
}

func (d *roundDispatcher) setProfileStore(ps *session.ProfileStore) {
	if d != nil {
		d.profileStore = ps
	}
}

func (d *roundDispatcher) setOnBeforePostRoundCollabSync(fn func(auditID string)) {
	if d != nil {
		d.onBeforePostRoundCollabSync = fn
	}
}

func (d *roundDispatcher) upsertRecipientBindingIfLive(auditID, reviewerAlias string, binding types.TranscriptRecipientBinding) error {
	if d == nil || d.collabStore == nil {
		return nil
	}
	alias := strings.TrimSpace(reviewerAlias)
	if alias == "" {
		return errors.New("reviewer_alias is required")
	}
	_, err := d.collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if d.store != nil {
			if err := ensureLiveSessionInStore(d.store, auditID); err != nil {
				return err
			}
		}
		if st.RecipientBindings == nil {
			st.RecipientBindings = make(map[string]types.TranscriptRecipientBinding, 1)
		}
		st.RecipientBindings[alias] = binding
		return nil
	})
	return err
}

func newRoundDispatcher(
	cfg *config.Config,
	store *session.Store,
	collabStore *session.CollabStore,
	engines *engine.Registry,
	promptBuilder *prompts.Builder,
	locks *session.KeyedMutex,
	jobs *jobManager,
	onPostRoundValidation func(auditID string),
) *roundDispatcher {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	if collabStore == nil && store != nil {
		collabStore = session.NewCollabStore(filepath.Dir(store.SessionPath("probe")))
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
		collabStore:           collabStore,
		engines:               engines,
		prompts:               promptBuilder,
		locks:                 locks,
		jobs:                  jobs,
		onPostRoundValidation: onPostRoundValidation,
	}
}

func resolveReviewerEngine(cfg *config.Config, engines *engine.Registry, target types.ModelConfig) (engine.ReviewerEngine, error) {
	if engines == nil {
		return nil, errors.New("reviewer engine registry is nil")
	}
	engName := strings.TrimSpace(target.Engine)
	if engName != "" {
		if eng, err := engines.Get(engName); err == nil {
			return eng, nil
		}
	}
	if provName := strings.TrimSpace(target.Provider); provName != "" {
		if eng, err := engines.Get(provName); err == nil {
			return eng, nil
		}
	}
	if engName != "native-cli" {
		if eng, err := engines.Get("multi-provider"); err == nil {
			return eng, nil
		}
		if cfg != nil {
			if provName, provCfg, err := cfg.ResolveModelProvider(target); err == nil {
				if eng, err := engines.Get(provName); err == nil {
					return eng, nil
				}
				if eng, err := engines.Get(provCfg.Type); err == nil {
					return eng, nil
				}
				if provCfg.Type == config.ProviderTypeMagpie {
					if eng, err := engines.Get("magpie-api"); err == nil {
						return eng, nil
					}
				}
			}
		}
	}
	return engines.Get(engName)
}

func (d *roundDispatcher) resolveReviewerEngine(target types.ModelConfig) (engine.ReviewerEngine, error) {
	return resolveReviewerEngine(d.cfg, d.engines, target)
}

type roundMetaSnapshot struct {
	auditID             string
	workspacePath       string
	auditType           types.AuditType
	deliveryMode        types.DeliveryMode
	diffBase            string
	hostFamily          string
	targetFamilies      []string
	allowSameFamily     bool
	explicitTargets     bool
	reviewerOrder       []string
	totalRounds         int
	maxRounds           int
	substantiveRound    int
	costBudgetUSD       float64
	baselineID          string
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
		workspacePath:       sess.WorkspacePath,
		auditType:           sess.AuditType,
		deliveryMode:        sess.DeliveryMode,
		diffBase:            sess.Request.DiffBase,
		hostFamily:          sess.HostFamily,
		targetFamilies:      append([]string{}, sess.Request.TargetFamilies...),
		allowSameFamily:     sess.Request.AllowSameFamily,
		explicitTargets:     sess.ExplicitTargets,
		reviewerOrder:       append([]string{}, sess.ReviewerOrder...),
		totalRounds:         sess.TotalRounds,
		maxRounds:           sess.MaxRounds,
		substantiveRound:    sess.SubstantiveRound,
		costBudgetUSD:       sess.Request.CostBudgetUSD,
		baselineID:          sess.Request.BaselineID,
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

	var collabState *persistence.CollabState
	var collabLoadErr error
	if d.collabStore != nil && (meta.totalRounds > 0 || meta.costBudgetUSD > 0 || opts.operationBudgetUSD > 0 || strings.TrimSpace(meta.baselineID) != "") {
		cs, err := d.collabStore.Load(meta.auditID)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				collabLoadErr = fmt.Errorf("load collaboration state for audit %s: %w", meta.auditID, err)
			}
		} else {
			collabState = cs
		}
	}

	var collabExists atomic.Bool
	collabExists.Store(collabState != nil || sanitizePositiveBudget(opts.operationBudgetUSD) > 0 || sanitizePositiveBudget(meta.costBudgetUSD) > 0)
	var costTouched atomic.Bool
	costLedger := newAuditCostLedgerWithTouched(d.collabStore, meta.auditID, opts.operationBudgetUSD, meta.costBudgetUSD, collabState != nil, &costTouched)
	suiteLedger := opts.suiteCostLedger
	if suiteLedger != nil && suiteLedger.Scope() == "" {
		suiteLedger.SetScope(engine.BudgetScopeSuite)
	}
	roundSB := sb
	roundTrustedCmds := opts.trustedCmds
	var roundSBErr error
	if opts.disableReviewerCommands {
		roundTrustedCmds = nil
		if sb != nil && len(sb.TrustedCommandIDs()) > 0 {
			confinedSB, sbErr := sandbox.New(sb.Root(), nil, sb.EffectiveDenyGlobs())
			if sbErr != nil {
				roundSBErr = fmt.Errorf("confine reviewer sandbox commands: %w", sbErr)
			} else {
				roundSB = confinedSB
			}
		}
	}
	egressPolicy := opts.egressPolicyOverride
	if egressPolicy == nil {
		egressPolicy = config.ResolveProjectEgressPolicy(d.cfg, sb.Root())
	}
	nextRound := meta.totalRounds + 1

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
		sysPrompt      string
		prompt         string
		transcript     []byte
		dialect        string
		priorBinding   *types.TranscriptRecipientBinding
		origEffort     string
		targetModel    types.ModelConfig
		coldStart      bool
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
		var priorBinding *types.TranscriptRecipientBinding
		if collabState != nil && collabState.RecipientBindings != nil {
			if b, ok := collabState.RecipientBindings[alias]; ok {
				bc := b
				priorBinding = &bc
			}
		}
		itemSysPrompt := sysPrompt
		if opts.sysPromptsBy != nil {
			if sp := opts.sysPromptsBy[alias]; sp != "" {
				itemSysPrompt = sp
			}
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
			sysPrompt:      itemSysPrompt,
			prompt:         userPromptFor(alias, st, priorFindings, priorFailed),
			transcript:     append([]byte{}, st.Transcript...),
			dialect:        st.Dialect,
			priorBinding:   priorBinding,
			origEffort:     origEffort,
			targetModel:    applyEffortCopy(st.Model, effForTarget),
			coldStart:      coldStart || (opts.coldStartBy != nil && opts.coldStartBy[alias]),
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

		var evalMu sync.Mutex
		evalStore := map[authoritativeEvalKey]*authoritativeEvalEntry{}

		results := make([]modelExecResult, len(launchInputs))
		var wg sync.WaitGroup
		for i, in := range launchInputs {
			if in.st == nil {
				results[i] = modelExecResult{alias: in.alias, err: fmt.Errorf("missing reviewer state for %s", in.alias)}
				continue
			}
			if collabLoadErr != nil {
				results[i] = modelExecResult{alias: in.alias, origBaseline: in.origEffort, priorFindings: in.priorFindings, priorFailed: in.priorFailed, err: collabLoadErr}
				continue
			}
			if roundSBErr != nil {
				results[i] = modelExecResult{alias: in.alias, origBaseline: in.origEffort, priorFindings: in.priorFindings, priorFailed: in.priorFailed, err: roundSBErr}
				continue
			}
			wg.Add(1)
			go func(idx int, item reviewerLaunchInput) {
				defer wg.Done()
				eng, err := d.resolveReviewerEngine(item.targetModel)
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

				var stateMu sync.Mutex
				parseRetries := map[int]int{}
				rule1Retried := map[int]bool{}

				var beforeSend func(context.Context) error
				if opts.expectedDenyPolicyDigest != "" {
					expectedDigest := opts.expectedDenyPolicyDigest
					pinnedDigest := sb.DenyPolicyDigest()
					expectedEgress := egressPolicy
					if err := verifyLiveWorkspacePolicyBeforeSend(d.cfg, meta.workspacePath, expectedDigest, expectedEgress, pinnedDigest); err != nil {
						results[idx] = modelExecResult{alias: item.alias, origBaseline: item.origEffort, priorFindings: item.priorFindings, priorFailed: item.priorFailed, err: err}
						return
					}
					beforeSend = func(_ context.Context) error {
						return verifyLiveWorkspacePolicyBeforeSend(d.cfg, meta.workspacePath, expectedDigest, expectedEgress, pinnedDigest)
					}
				}

				out, err := eng.RunRound(jobCtx, engine.RoundRequest{
					AuditID:               meta.auditID,
					AttemptID:             opts.attemptID,
					Round:                 nextRound,
					ReviewerAlias:         item.alias,
					AuditType:             meta.auditType,
					DeliveryMode:          meta.deliveryMode,
					Target:                item.targetModel,
					FallbackTargets:       fallbacks,
					AllowFailover:         allowFailover,
					Sandbox:               roundSB,
					SystemPrompt:          item.sysPrompt,
					UserPrompt:            item.prompt,
					PriorTranscript:       item.transcript,
					PriorDialect:          item.dialect,
					PriorRecipientBinding: item.priorBinding,
					PriorFailedCommands:   item.priorFailed,
					ColdStart:             item.coldStart,
					TriageOnly:            opts.triageOnly,
					BeforeSend:            beforeSend,
					MaxTurns:              opts.maxTurns,
					SoftContextBytes:      d.cfg.Defaults.SoftContextBytes,
					HardContextBytes:      d.cfg.Defaults.HardContextBytes,
					EgressPolicy:          egressPolicy,
					CostLedger:            costLedger,
					SecondaryCostLedger:   suiteLedger,
					Validator: func(in engine.TurnValidationInput) engine.TurnValidationResult {
						parsed, parseErr := prompts.ParseRoundResultForAuditType(in.RawAssistantText, meta.auditType)
						if parseErr != nil {
							stateMu.Lock()
							retries := parseRetries[in.CandidateIndex]
							if retries < 1 && in.Turn < in.MaxTurns {
								parseRetries[in.CandidateIndex] = retries + 1
								stateMu.Unlock()
								return engine.TurnValidationResult{
									Accepted:    false,
									RetryPrompt: fmt.Sprintf("Your response could not be parsed as a valid RoundResult JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", parseErr),
								}
							}
							stateMu.Unlock()
							return engine.TurnValidationResult{
								FatalErr: fmt.Errorf("failed to parse reviewer RoundResult after turn %d: %w", in.Turn, parseErr),
							}
						}

						// Unconditionally overwrite model-claimed commands_run with fresh server-observed ExecutedCmds
						// so reviewers can neither fabricate passing commands nor hide failed runs.
						parsed.Stage2CodeAndTests.CommandsRun = cloneExecutedCommands(in.ExecutedCmds)

						mergedPriorFailed := mergeFailedVerifyCmds(item.priorFailed, in.CarriedFailedCmds)
						evalIn := gate.EvalInput{
							AuditType:                 meta.auditType,
							DeliveryMode:              meta.deliveryMode,
							TriageOnly:                opts.triageOnly,
							ColdStart:                 item.coldStart,
							WorkspaceRoot:             sb.Root(),
							SubstantiveRound:          nextSubstantive,
							MaxRounds:                 meta.maxRounds,
							PriorVerdict:              item.priorVerdict,
							PriorStage1Checks:         item.priorStage1,
							PriorFindings:             item.priorFindings,
							PriorRequestedCommands:    item.priorReqCmds,
							PriorFailedCommands:       mergedPriorFailed,
							PriorUnchangedPaths:       item.unchanged,
							PriorUnchangedKnown:       item.unchangedKnown,
							PriorVerifiedStage1:       item.verifiedS1,
							PriorVerifiedStage1Known:  item.verifiedS1Know,
							TrustedCommands:           roundTrustedCmds,
							HostCommandOutputs:        hostOutputs,
							InspectedEvidence:         in.Evidence,
							RequiredInspectPaths:      item.reqPaths,
							WorkspaceChangedFiles:     wsChanged,
							WorkspaceChangedKnown:     wsChangedKnown,
							WorkspaceDocsOnlyEligible: wsDocsOnlyEligible,
							WorkspaceNonDocModePaths:  wsNonDocModes,
							WorkspaceDirtyFiles:       wsDirty,
							FilteredStagedFiles:       wsFilteredStaged,
							InspectedStagedPaths:      in.StagedPaths,
							InspectedStagedDigests:    in.StagedDigests,
							CodeRevisionChanged:       item.codeRevChanged,
							SubmittedOptionIDs:        opts.submittedOpts,
							BudgetExhausted:           in.BudgetExhausted,
							InlineRev:                 inlineRev,
							Result:                    parsed,
						}
						pathFacts := gate.CapturePathFacts(evalIn)
						evalOut := gate.NewDecisionEngine().Evaluate(evalIn, pathFacts)

						stateMu.Lock()
						alreadyRule1 := rule1Retried[in.CandidateIndex]
						if evalOut.NeedsRule1Retry && !alreadyRule1 && in.Turn < in.MaxTurns {
							rule1Retried[in.CandidateIndex] = true
							stateMu.Unlock()
							return engine.TurnValidationResult{
								Accepted:            false,
								AllowRule1ReadTools: true,
								RetryPrompt:         d.prompts.Rule1RejectionPrompt(evalOut.UnverifiedFindingIDs),
							}
						}
						stateMu.Unlock()

						evalCopy := evalOut
						evalMu.Lock()
						evalStore[authoritativeEvalKey{
							auditID:        meta.auditID,
							attemptID:      opts.attemptID,
							round:          nextRound,
							reviewerAlias:  item.alias,
							candidateIndex: in.CandidateIndex,
							turn:           in.Turn,
						}] = &authoritativeEvalEntry{
							eval:           evalCopy,
							parsedFindings: slices.Clone(parsed.Findings),
						}
						evalMu.Unlock()

						var cited []string
						if evalOut.Result != nil {
							cited = gate.ExtractCitedWorkspacePathsWithFacts(evalOut.Result.Stage1PlanChecks, pathFacts)
						}
						return engine.TurnValidationResult{
							Accepted:            true,
							CitedWorkspacePaths: cited,
						}
					},
					IsCancelled: func() bool {
						return d.store.IsCancelRequestedForAttempt(meta.auditID, opts.attemptID)
					},
				}, func(snap types.ProgressSnapshot) {
					job.publish(snap)
				})

				var evalOut gate.EvalOutput
				var parsedFindings []types.Finding
				if err == nil {
					evalKey := authoritativeEvalKey{
						auditID:        meta.auditID,
						attemptID:      opts.attemptID,
						round:          nextRound,
						reviewerAlias:  item.alias,
						candidateIndex: out.WinningCandidateIndex,
						turn:           out.FinalTurn,
					}
					evalMu.Lock()
					foundEval := evalStore[evalKey]
					evalMu.Unlock()
					if foundEval == nil || foundEval.eval.Result == nil || foundEval.eval.PolicyVersion != gate.CurrentPolicyVersion || (meta.auditType == types.AuditCodeDelivery && foundEval.eval.EvidenceDigest == "") {
						err = fmt.Errorf("missing or invalid authoritative gate evaluation for reviewer %s (candidate=%d turn=%d)", item.alias, out.WinningCandidateIndex, out.FinalTurn)
					} else {
						evalOut = foundEval.eval
						parsedFindings = foundEval.parsedFindings
					}
				}
				if err == nil && d.collabStore != nil && len(out.Transcript) > 0 && out.RecipientIdentity.IsComplete() {
					sha := out.TranscriptSHA256
					if sha == "" {
						sha = types.SHA256Hex(out.Transcript)
					}
					if bindErr := d.upsertRecipientBindingIfLive(meta.auditID, item.alias, types.TranscriptRecipientBinding{
						Identity:             out.RecipientIdentity,
						TranscriptSHA256:     sha,
						TranscriptGeneration: uint64(nextRound),
						BoundAt:              time.Now().UTC(),
					}); bindErr != nil {
						if !errors.Is(bindErr, os.ErrNotExist) {
							out.Warnings = appendUniqueWarnings(out.Warnings, fmt.Sprintf("failed to persist recipient binding for %s: %v", item.alias, bindErr))
						}
					} else {
						collabExists.Store(true)
					}
				}
				results[idx] = modelExecResult{
					alias:          item.alias,
					origBaseline:   item.origEffort,
					priorFindings:  item.priorFindings,
					parsedFindings: parsedFindings,
					priorFailed:    item.priorFailed,
					outcome:        out,
					eval:           evalOut,
					err:            err,
				}
			}(i, in)
		}
		wg.Wait()

		roundTel := buildRoundTelemetry(roundStart, results)

		// Prepare evaluated reviewer outputs, post-round Git validation, and multi-model path facts
		// STRICTLY OUTSIDE per-audit locks and Store.UpdateTx.
		preValCancelled, prep, anyConsumesRound := d.prepareAndValidateRound(jobCtx, meta, sb, results, nextSubstantive, opts)
		synthFacts := captureMultiModelSynthFacts(meta, sb, prep, preValCancelled)

		now := time.Now().UTC()

		var commitKind string
		var updatedSess *persistence.Session
		var txErr error
		func() {
			unlock := d.locks.Lock(meta.auditID)
			defer unlock()

			updatedSess, txErr = d.store.UpdateTx(meta.auditID, func(persisted *persistence.Session, tx *session.StoreTx) error {
				if hasAttemptRecord(persisted, opts.attemptID) || persisted.ActiveAttempt == nil || persisted.ActiveAttempt.AttemptID != opts.attemptID {
					if !backfillLateWorker(persisted, results, roundTel, opts.attemptID, now) {
						return errTxNoChange
					}
					return nil
				}
				if preValCancelled || jobCtx.Err() == context.Canceled || tx.IsCancelRequested(opts.attemptID) {
					commitCancelledRound(persisted, results, roundTel, opts, now)
					commitKind = "cancelled"
					return nil
				}
				commitCompletedRound(persisted, results, prep, synthFacts, roundTel, hostOutputs, inlineRev, commitInlineRev, authorResp, nextSubstantive, anyConsumesRound, opts, now)
				if persisted.Status == types.JobFailed {
					commitKind = "failed"
				} else {
					commitKind = "completed"
				}
				return nil
			})
			if txErr == nil && commitKind != "" && updatedSess != nil && d.collabStore != nil && collabLoadErr == nil {
				d.syncCollabAfterRound(meta, results, updatedSess, collabExists.Load() || costTouched.Load(), now)
			}
			if txErr != nil && !errors.Is(txErr, errTxNoChange) {
				d.jobs.RecordSaveErr(job, meta.auditID, opts.attemptID, txErr)
			} else {
				d.jobs.RecordSaveErr(job, meta.auditID, opts.attemptID, nil)
			}
		}()

		// F-004: Update cross-session reviewer performance profiles STRICTLY AFTER releasing
		// d.locks, audit.lock, and collab.lock so profiles/reviewers.lock is never nested inside them.
		if txErr == nil && commitKind == "completed" && updatedSess != nil && d.profileStore != nil {
			d.recordProfilesAfterRound(results, updatedSess, costLedger, costTouched.Load() || collabState != nil || sanitizePositiveBudget(meta.costBudgetUSD) > 0 || sanitizePositiveBudget(opts.operationBudgetUSD) > 0, opts.attemptID)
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
		if r.eval.ConsumesSubstantiveRound || flip {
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

		var (
			prevDigestByID    map[string]string
			prevFindingByID   map[string]types.Finding
			prevEmptyFindings []types.Finding
			preExistingArchD  = map[string]string{}
		)
		if opts.expectedDenyPolicyDigest != "" {
			if (persisted.GraphContextDenyPolicyDigest != "" && persisted.GraphContextDenyPolicyDigest != opts.expectedDenyPolicyDigest) ||
				(st.EvaluatedDenyPolicyDigest != "" && st.EvaluatedDenyPolicyDigest != opts.expectedDenyPolicyDigest) {
				persisted.DenyPolicyChanged = true
			}
			for _, ex := range st.ArchivedFindings {
				ak := archivedFindingDenyKey(r.alias, ex)
				if persisted.FindingDenyDigests == nil || strings.TrimSpace(persisted.FindingDenyDigests[ak]) == "" {
					if d := lookupFindingDenyDigest(persisted, r.alias, ex, true); d != "" {
						preExistingArchD[ak] = d
					}
				}
			}
			prevFindingByID = make(map[string]types.Finding, len(r.priorFindings))
			prevDigestByID = make(map[string]string, len(r.priorFindings))
			for _, pf := range r.priorFindings {
				d := lookupFindingDenyDigest(persisted, r.alias, pf, false)
				pid := strings.TrimSpace(pf.ID)
				if pid == "" {
					prevEmptyFindings = append(prevEmptyFindings, pf)
					if d != "" && prevDigestByID[""] == "" {
						prevDigestByID[""] = d
					}
					continue
				}
				prevFindingByID[pid] = pf
				if d != "" {
					prevDigestByID[pid] = d
				}
			}
		}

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

		var newlyArchived []types.Finding
		if pend := opts.pendingArchivedBy[r.alias]; len(pend) > 0 {
			seenArch := map[string]bool{}
			for _, ex := range st.ArchivedFindings {
				seenArch[strings.TrimSpace(ex.ID)+"|"+strings.TrimSpace(ex.OptionID)] = true
			}
			for _, pf := range pend {
				key := strings.TrimSpace(pf.ID) + "|" + strings.TrimSpace(pf.OptionID)
				if !seenArch[key] {
					seenArch[key] = true
					st.ArchivedFindings = append(st.ArchivedFindings, pf)
					newlyArchived = append(newlyArchived, pf)
				}
			}
		}

		if opts.expectedDenyPolicyDigest != "" {
			if persisted.FindingDenyDigests == nil {
				persisted.FindingDenyDigests = map[string]string{}
			}
			for ak, d := range preExistingArchD {
				persisted.FindingDenyDigests[ak] = d
			}
			for _, pf := range newlyArchived {
				ak := archivedFindingDenyKey(r.alias, pf)
				if strings.TrimSpace(persisted.FindingDenyDigests[ak]) == "" {
					origD := strings.TrimSpace(persisted.FindingDenyDigests[activeFindingDenyKey(r.alias, pf)])
					if origD == "" {
						if pid := strings.TrimSpace(pf.ID); pid != "" {
							origD = strings.TrimSpace(persisted.FindingDenyDigests[pid])
						}
					}
					if origD != "" {
						persisted.FindingDenyDigests[ak] = origD
					}
				}
			}

			activePrefix := "active:" + strings.TrimSpace(r.alias) + ":"
			for k := range persisted.FindingDenyDigests {
				if strings.HasPrefix(k, activePrefix) {
					delete(persisted.FindingDenyDigests, k)
				}
			}

			if pr.latestResult != nil {
				parsedByID := map[string][]types.Finding{}
				for _, pf := range pr.parsedFindings {
					pid := strings.TrimSpace(pf.ID)
					parsedByID[pid] = append(parsedByID[pid], pf)
				}
				for _, f := range pr.latestResult.Findings {
					fid := strings.TrimSpace(f.ID)
					prev, hasPrev := prevFindingByID[fid]
					if !hasPrev && fid == "" && len(prevEmptyFindings) > 0 {
						prev = prevEmptyFindings[0]
						hasPrev = true
					}
					if !hasPrev {
						if idx := strings.LastIndex(fid, "#conflict-"); idx > 0 {
							baseID := fid[:idx]
							if bp, ok := prevFindingByID[baseID]; ok && bp.Location == f.Location {
								prev = bp
								hasPrev = true
								fid = baseID
							}
						}
					}
					digestToStore := opts.expectedDenyPolicyDigest
					if hasPrev {
						prevD := prevDigestByID[fid]
						if prevD != "" && prevD != opts.expectedDenyPolicyDigest {
							parsedList := parsedByID[strings.TrimSpace(f.ID)]
							if shouldKeepPriorFindingDenyDigest(f, prev, parsedList, pr.rolledBackByPostRound) {
								digestToStore = prevD
							}
						}
					}
					persisted.FindingDenyDigests[activeFindingDenyKey(r.alias, f)] = digestToStore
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

		st.EvaluatedPolicyVersion = r.eval.PolicyVersion
		if st.EvaluatedPolicyVersion == "" {
			st.EvaluatedPolicyVersion = gate.CurrentPolicyVersion
		}
		if r.eval.EvidenceDigest != "" {
			st.EvaluatedEvidenceDigest = r.eval.EvidenceDigest
		} else {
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
		if opts.expectedDenyPolicyDigest != "" {
			st.EvaluatedDenyPolicyDigest = opts.expectedDenyPolicyDigest
		}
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
	if opts.expectedDenyPolicyDigest != "" {
		persisted.GraphContextDenyPolicyDigest = opts.expectedDenyPolicyDigest
	}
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

func countOpenFindingsOnSession(sess *persistence.Session) int {
	if sess == nil {
		return 0
	}
	openCount := 0
	if sess.LatestSingle != nil {
		for _, f := range sess.LatestSingle.Findings {
			if gate.IsUnresolvedFindingStatus(f.Status) {
				openCount++
			}
		}
		return openCount
	}
	if sess.LatestReport != nil {
		for _, mr := range sess.LatestReport.PerModelResults {
			if mr == nil {
				continue
			}
			for _, f := range mr.Findings {
				if gate.IsUnresolvedFindingStatus(f.Status) {
					openCount++
				}
			}
		}
		return openCount
	}
	for _, alias := range sess.ReviewerOrder {
		if st := sess.Reviewers[alias]; st != nil && st.LatestResult != nil {
			for _, f := range st.LatestResult.Findings {
				if gate.IsUnresolvedFindingStatus(f.Status) {
					openCount++
				}
			}
		}
	}
	return openCount
}

func (d *roundDispatcher) syncCollabAfterRound(
	meta roundMetaSnapshot,
	results []modelExecResult,
	updatedSess *persistence.Session,
	knownCollabExists bool,
	now time.Time,
) {
	if d.collabStore == nil || updatedSess == nil {
		return
	}

	var perModelResults map[string]*types.RoundResult
	hasAnyFindings := false
	if updatedSess.Status == types.JobCompleted {
		perModelResults = make(map[string]*types.RoundResult, len(results))
		for _, r := range results {
			if r.err != nil {
				continue
			}
			if st := updatedSess.Reviewers[r.alias]; st != nil && st.LatestResult != nil {
				perModelResults[r.alias] = st.LatestResult
				if len(st.LatestResult.Findings) > 0 {
					hasAnyFindings = true
				}
			}
		}
	}

	if !hasAnyFindings && !knownCollabExists {
		if meta.totalRounds > 0 || meta.costBudgetUSD > 0 {
			return
		}
		if _, err := d.collabStore.Load(meta.auditID); err != nil {
			return
		}
	}

	openFindingCount := countOpenFindingsOnSession(updatedSess)
	round := updatedSess.TotalRounds
	if round <= 0 {
		round = 1
	}

	if d.onBeforePostRoundCollabSync != nil {
		d.onBeforePostRoundCollabSync(meta.auditID)
	}

	_, _ = d.collabStore.UpdateTx(meta.auditID, func(st *persistence.CollabState) error {
		if d.store != nil {
			if err := ensureLiveSessionInStore(d.store, meta.auditID); err != nil {
				return err
			}
		}
		if len(perModelResults) > 0 && hasAnyFindings {
			enr, _ := collab.IngestRoundFindings(
				round,
				meta.reviewerOrder,
				perModelResults,
				updatedSess.LatestReport,
				st.Enrichments,
				now,
			)
			st.Enrichments = enr
		}
		st.CollaborationState = collab.DeriveInitialState(updatedSess.Status, updatedSess.LatestVerdict, openFindingCount)
		return nil
	})
}

func (d *roundDispatcher) recordProfilesAfterRound(
	results []modelExecResult,
	updatedSess *persistence.Session,
	costLedger *engine.CostLedger,
	shouldLoadLedgerSnapshot bool,
	attemptID string,
) {
	if d == nil || d.profileStore == nil || updatedSess == nil || updatedSess.Status != types.JobCompleted {
		return
	}

	hasAnyFindings := false
	anyRecipientComplete := false
	for _, r := range results {
		if r.err != nil {
			continue
		}
		if r.outcome.RecipientIdentity.IsComplete() {
			anyRecipientComplete = true
		}
		if st := updatedSess.Reviewers[r.alias]; st != nil && st.LatestResult != nil && len(st.LatestResult.Findings) > 0 {
			hasAnyFindings = true
		}
	}
	if !hasAnyFindings && !anyRecipientComplete {
		return
	}

	var costSnap types.CostLedgerSnapshot
	if costLedger != nil && shouldLoadLedgerSnapshot {
		costSnap = costLedger.Snapshot()
	}

	for _, r := range results {
		if r.err != nil {
			continue
		}
		if !hasAnyFindings && !r.outcome.RecipientIdentity.IsComplete() {
			continue
		}

		st := updatedSess.Reviewers[r.alias]
		usedModel := r.outcome.UsedModel
		if st != nil && strings.TrimSpace(usedModel.Alias) == "" {
			usedModel = st.Model
		}
		modelAlias := strings.TrimSpace(usedModel.Alias)
		if modelAlias == "" {
			modelAlias = strings.TrimSpace(r.alias)
		}
		if modelAlias == "" {
			continue
		}

		provider := strings.TrimSpace(r.outcome.RecipientIdentity.ProviderName)
		if provider == "" {
			provider = strings.TrimSpace(usedModel.Provider)
		}
		if provider == "" {
			provider = strings.TrimSpace(usedModel.Engine)
		}
		canonicalModelID := strings.TrimSpace(r.outcome.RecipientIdentity.CanonicalModelID)
		if canonicalModelID == "" {
			canonicalModelID = strings.TrimSpace(usedModel.Model)
		}
		family := strings.TrimSpace(usedModel.Family)

		pricing := usedModel.Pricing
		if d.cfg != nil && (family == "" || pricing == nil) {
			for _, cfgM := range d.cfg.Models {
				if strings.EqualFold(strings.TrimSpace(cfgM.Alias), modelAlias) {
					if family == "" {
						family = strings.TrimSpace(cfgM.Family)
					}
					if pricing == nil && cfgM.Pricing != nil {
						pricing = cfgM.Pricing
					}
					break
				}
			}
		}

		findingsCount := 0
		if st != nil && st.LatestResult != nil {
			findingsCount = len(st.LatestResult.Findings)
		}

		durationMs := r.outcome.DurationMs
		if durationMs <= 0 {
			for _, at := range r.outcome.Attempts {
				if at.DurationMs > 0 {
					durationMs += at.DurationMs
				}
			}
		}
		if durationMs < 0 {
			durationMs = 0
		}

		costUSD := computeReviewerAttemptCostUSD(costSnap, attemptID, r.alias, r.outcome.Attempts, pricing)

		_, _ = d.profileStore.RecordOutcome(session.ProfileDelta{
			ModelAlias:       modelAlias,
			Provider:         provider,
			CanonicalModelID: canonicalModelID,
			Family:           family,
			ReviewsDelta:     1,
			FindingsDelta:    findingsCount,
			CostUSDDelta:     costUSD,
			DurationMsDelta:  durationMs,
		})
	}
}

func computeReviewerAttemptCostUSD(
	costSnap types.CostLedgerSnapshot,
	attemptID, reviewerAlias string,
	attempts []types.AttemptTelemetry,
	pricing *types.ModelPricing,
) float64 {
	var total float64
	matchedLedger := false
	for _, entry := range costSnap.Entries {
		if entry.AttemptID != attemptID || entry.ReviewerAlias != reviewerAlias {
			continue
		}
		switch entry.Status {
		case "settled", "bound_violated":
			matchedLedger = true
			if entry.ActualUSD > 0 {
				total += entry.ActualUSD
			}
		case "uncertain":
			matchedLedger = true
			if entry.UncertainUSD > 0 {
				total += entry.UncertainUSD
			}
		}
	}
	if matchedLedger {
		return total
	}
	if pricing != nil && pricing.IsConfigured() {
		for _, at := range attempts {
			if at.Usage.Calls > 0 || at.Usage.TotalTokens > 0 || at.Usage.PromptTokens > 0 || at.Usage.CompletionTokens > 0 {
				total += engine.ComputeActualCostUSD(at.Usage, *pricing)
			}
		}
	}
	return total
}

func shouldKeepPriorFindingDenyDigest(f, prev types.Finding, parsedList []types.Finding, rolledBackByPostRound bool) bool {
	if len(parsedList) == 0 {
		return true
	}
	if rolledBackByPostRound && (f == prev || f.Location == prev.Location) {
		return true
	}
	if f == prev {
		return true
	}
	if f.Location == prev.Location {
		parsedMatchedPrevLoc := false
		for _, p := range parsedList {
			if p.Location == prev.Location {
				parsedMatchedPrevLoc = true
				break
			}
		}
		if !parsedMatchedPrevLoc {
			return true
		}
	}
	if f.Summary == prev.Summary &&
		f.Evidence == prev.Evidence &&
		f.CounterexampleOrImpact == prev.CounterexampleOrImpact &&
		f.WhyTestsMissedIt == prev.WhyTestsMissedIt &&
		f.MinimalFix == prev.MinimalFix {
		return true
	}
	return false
}
