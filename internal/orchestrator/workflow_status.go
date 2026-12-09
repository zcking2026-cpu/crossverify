package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// GetObservationalLocalReview performs a strictly observational read of the latest persisted
// AutoReviewReport and computes live canonical snapshot freshness without writing to the
// workspace or sessionsDir, without calling model providers, and without mutating Git (F-010).
func (s *Service) GetObservationalLocalReview(ctx context.Context, wsPath string) (*types.WorkflowLocalReviewView, error) {
	if s == nil {
		return nil, errors.New("orchestrator service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wsRaw := strings.TrimSpace(wsPath)
	if wsRaw == "" {
		return nil, errors.New("workspace_path is required")
	}
	sessionsDir := s.effectiveServiceSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, sessionsDir); err != nil {
		return nil, err
	}
	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsRaw)
	if err != nil {
		return nil, err
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}
	view, _, err := buildObservationalLocalReview(ctx, s.cfg, sb, pol, sessionsDir, s.autoReviewStore)
	if err != nil {
		return nil, err
	}
	return view, nil
}

// GetWorkspaceWorkflowStatus returns the consolidated 11-field developer-facing workflow status
// view strictly observationally (zero workspace writes, zero sessionsDir/graph/audit writes,
// zero provider calls, zero Git mutations) (F-010, F-011).
func (s *Service) GetWorkspaceWorkflowStatus(ctx context.Context, wsPath string) (*types.WorkspaceWorkflowStatus, error) {
	return s.GetWorkspaceWorkflowStatusWithHost(ctx, wsPath, "")
}

// GetWorkspaceWorkflowStatusWithHost returns the consolidated 11-field workflow status view.
// For F-004 CLI/MCP parity, hostClientName is ignored so workflow_status resolves host_family
// strictly from explicit CROSSVERIFY_HOST_FAMILY (zero network calls).
func (s *Service) GetWorkspaceWorkflowStatusWithHost(ctx context.Context, wsPath, hostClientName string) (*types.WorkspaceWorkflowStatus, error) {
	if s == nil {
		return nil, errors.New("orchestrator service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wsRaw := strings.TrimSpace(wsPath)
	if wsRaw == "" {
		return nil, errors.New("workspace_path is required")
	}
	sessionsDir := s.effectiveServiceSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, sessionsDir); err != nil {
		return nil, err
	}
	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsRaw)
	if err != nil {
		return nil, err
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}
	return buildWorkspaceWorkflowStatus(
		ctx,
		s.cfg,
		s.store,
		s.collabStore,
		s.execLeaseStore,
		s.autoReviewStore,
		s.publicationStore,
		sb,
		pol,
		sessionsDir,
		hostClientName,
		s.CallerSessionID(),
	)
}

func (ic *intelCoordinator) projectReview(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
) (*transport.ProjectResponse, error) {
	if req.UseModel || req.DeepMode {
		return nil, errors.New("verify_project(action='review') is strictly observational; run 'crossverify review' or native PostToolUse/Stop hooks for budgeted local review")
	}
	view, _, err := buildObservationalLocalReview(ctx, ic.cfg, sb, pol, ic.effectiveSessionsDir(), nil)
	if err != nil {
		return nil, err
	}
	nextAction := "Local advisory review is fresh for the current snapshot."
	switch view.Freshness {
	case "NOT_RUN":
		nextAction = "No local review recorded yet; run 'crossverify review' or rely on native PostToolUse/Stop hooks."
	case "STALE":
		nextAction = "Local review is stale relative to live changes; run 'crossverify review' to refresh."
	}
	if view.Report != nil && !view.DigestVerified {
		nextAction = "Persisted local review failed SHA-256 digest verification; re-run 'crossverify review'."
	}
	return &transport.ProjectResponse{
		Action:        transport.ProjectActionReview,
		WorkspaceHash: pol.WorkspaceHash,
		LocalReview:   view,
		NextAction:    nextAction,
	}, nil
}

func (ic *intelCoordinator) projectWorkflowStatus(
	ctx context.Context,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	req transport.ProjectRequest,
	hostClientName string,
) (*transport.ProjectResponse, error) {
	if req.UseModel || req.DeepMode {
		return nil, errors.New("verify_project(action='workflow_status') is strictly observational and does not support use_model or deep_mode")
	}
	status, err := buildWorkspaceWorkflowStatus(
		ctx,
		ic.cfg,
		ic.store,
		ic.collab,
		nil,
		nil,
		nil,
		sb,
		pol,
		ic.effectiveSessionsDir(),
		hostClientName,
		"",
	)
	if err != nil {
		return nil, err
	}
	return &transport.ProjectResponse{
		Action:         transport.ProjectActionWorkflowStatus,
		WorkspaceHash:  pol.WorkspaceHash,
		WorkflowStatus: status,
		NextAction:     status.GitPublication.NextAction,
	}, nil
}

func buildObservationalLocalReview(
	ctx context.Context,
	cfg *config.Config,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	sessionsDir string,
	autoStore *session.AutoReviewStore,
) (*types.WorkflowLocalReviewView, LocalReviewSnapshot, error) {
	var excludeGlobs []string
	maxDiffBytes := config.DefaultAutoReviewMaxDiffBytes
	if cfg != nil {
		resolvedAR := cfg.AutoReview.ResolveAutoReviewConfig()
		excludeGlobs = resolvedAR.ExcludeGlobs
		maxDiffBytes = resolvedAR.MaxDiffBytes
	}

	snap, err := CollectLocalReviewSnapshot(ctx, sb, excludeGlobs, maxDiffBytes)
	if err != nil {
		return nil, LocalReviewSnapshot{}, fmt.Errorf("collect local review snapshot: %w", err)
	}

	if autoStore == nil {
		autoStore = session.NewAutoReviewStore(sessionsDir)
	}
	state, loadErr := autoStore.LoadStateArtifactFree(pol.WorkspaceHash)
	if loadErr != nil && !errors.Is(loadErr, os.ErrNotExist) {
		// Fail closed on corrupt/tampered state without mutating disk.
		return &types.WorkflowLocalReviewView{
			Freshness:      "NOT_RUN",
			DigestVerified: false,
			Status:         "degraded",
			ReasoningWhy:   fmt.Sprintf("auto-review state unreadable: %v", loadErr),
		}, snap, nil
	}

	view := buildLocalReviewViewFromState(state, snap)
	return view, snap, nil
}

func buildLocalReviewViewFromState(state *session.AutoReviewWorkspaceState, snap LocalReviewSnapshot) *types.WorkflowLocalReviewView {
	if state == nil || state.LatestReview == nil {
		view := &types.WorkflowLocalReviewView{
			Freshness:      "NOT_RUN",
			DigestVerified: false,
		}
		if state != nil {
			view.PendingGeneration = state.PendingGeneration
			view.CompletedGeneration = state.CompletedGeneration
			switch {
			case state.QueuedBusy:
				view.Status = "queued_busy"
			case state.ActiveClaim != nil:
				view.Status = "running"
			case state.PendingGeneration > state.CompletedGeneration:
				view.Status = "debounced"
			default:
				view.Status = "idle"
			}
		}
		return view
	}

	rep := types.CloneAutoReviewReport(state.LatestReview)
	digestOK := session.VerifyAutoReviewReportDigest(rep)
	rep.DigestVerified = digestOK

	freshness := "STALE"
	if rep.SnapshotID != "" && rep.SnapshotID == snap.CanonicalSnapshotID {
		freshness = "FRESH"
	}

	return &types.WorkflowLocalReviewView{
		Freshness:           freshness,
		DigestVerified:      digestOK,
		Status:              rep.Status,
		ReasoningStatus:     rep.ReasoningStatus,
		ReasoningWhy:        rep.ReasoningWhy,
		ModelsUsed:          types.CloneStringSlice(rep.ModelsUsed),
		ProviderFamilies:    types.CloneStringSlice(rep.ProviderFamilies),
		CostUSD:             rep.CostUSD,
		DurationMs:          rep.DurationMs,
		IncompleteReason:    rep.IncompleteReason,
		PendingGeneration:   state.PendingGeneration,
		CompletedGeneration: state.CompletedGeneration,
		Report:              rep,
	}
}

type workspaceAuditSnapshot struct {
	auditID string
	sess    *persistence.Session
	collab  *persistence.CollabState
}

func loadWorkspaceAuditsArtifactFree(
	store *session.Store,
	collabStore *session.CollabStore,
	sessionsDir string,
	canonicalWorkspace string,
) []workspaceAuditSnapshot {
	if store == nil {
		store = session.NewStoreLazy(sessionsDir)
	}
	if collabStore == nil {
		collabStore = session.NewCollabStore(sessionsDir)
	}
	auditIDs, err := store.ListAuditIDsArtifactFree()
	if err != nil || len(auditIDs) == 0 {
		return nil
	}

	var matched []workspaceAuditSnapshot
	for _, aid := range auditIDs {
		sess, serr := store.LoadArtifactFree(aid)
		if serr != nil || sess == nil {
			continue
		}
		sessWS := canonicalizeSessionWorkspacePath(session.ResolveSessionWorkspace(sess))
		if !sameCanonicalWorkspace(sessWS, canonicalWorkspace) {
			continue
		}
		cs, cerr := collabStore.LoadArtifactFree(aid)
		if cerr != nil {
			cs = nil
		}
		matched = append(matched, workspaceAuditSnapshot{
			auditID: aid,
			sess:    sess,
			collab:  cs,
		})
	}
	sort.Slice(matched, func(i, j int) bool {
		if !matched[i].sess.UpdatedAt.Equal(matched[j].sess.UpdatedAt) {
			return matched[i].sess.UpdatedAt.After(matched[j].sess.UpdatedAt)
		}
		return matched[i].auditID > matched[j].auditID
	})
	return matched
}

func buildWorkspaceWorkflowStatus(
	ctx context.Context,
	cfg *config.Config,
	store *session.Store,
	collabStore *session.CollabStore,
	execLeaseStore *session.ExecutionLeaseStore,
	autoReviewStore *session.AutoReviewStore,
	pubStore *session.PublicationStore,
	sb *sandbox.Sandbox,
	pol *config.ResolvedWorkspacePolicy,
	sessionsDir string,
	hostClientName string,
	callerSessionID string,
) (*types.WorkspaceWorkflowStatus, error) {
	now := time.Now().UTC().Round(0)
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if execLeaseStore == nil {
		execLeaseStore = session.NewExecutionLeaseStore(sessionsDir)
	}
	if autoReviewStore == nil {
		autoReviewStore = session.NewAutoReviewStore(sessionsDir)
	}
	if pubStore == nil {
		pubStore = session.NewPublicationStore(sessionsDir)
	}

	// 1. Live local review view + canonical local snapshot (read-only).
	localReviewView, snap, err := buildObservationalLocalReview(ctx, cfg, sb, pol, sessionsDir, autoReviewStore)
	if err != nil {
		return nil, err
	}

	// 2. Current objective (active grant or non-authorizing advisory hint, artifact-free).
	objectiveView := buildWorkflowObjectiveViewArtifactFree(execLeaseStore, pol.WorkspaceHash, callerSessionID, now)

	// 3. Local changes view.
	branch := strings.TrimSpace(snap.Branch)
	if branch == "HEAD" {
		branch = ""
	}
	localChangesView := types.WorkflowLocalChangesView{
		CanonicalSnapshotID: snap.CanonicalSnapshotID,
		Branch:              branch,
		HeadSHA:             snap.HeadSHA,
		Clean:               snap.Clean,
		StagedFiles:         types.CloneStringSlice(snap.StagedFiles),
		UnstagedFiles:       types.CloneStringSlice(snap.UnstagedFiles),
		UntrackedFiles:      types.CloneStringSlice(snap.UntrackedFiles),
		DeletedFiles:        types.CloneStringSlice(snap.DeletedFiles),
		RenamedFiles:        types.CloneStringSlice(snap.RenamedFiles),
	}

	// 4. Participating models + verified host capability matrix (purely static, zero network calls).
	modelsView := buildWorkflowModelsViewStatic(cfg)

	// Load same-workspace sessions and collab sidecars strictly artifact-free.
	wsAudits := loadWorkspaceAuditsArtifactFree(store, collabStore, sessionsDir, pol.CanonicalWorkspace)

	// 5, 6, 7. Confirmed issues, suggested improvements, disagreements.
	confirmedIssues := collectWorkflowConfirmedIssues(localReviewView, wsAudits)
	suggestedImprovements := collectWorkflowSuggestedImprovements(localReviewView, wsAudits)
	disagreements := collectWorkflowDisagreements(localReviewView, wsAudits)

	// Load latest publication receipt and record strictly artifact-free.
	valReceipt, valErr := pubStore.LoadValidationReceiptArtifactFree(pol.WorkspaceHash)
	if valErr != nil {
		valReceipt = nil
	}
	pubRec, pubErr := pubStore.LoadPublicationRecordArtifactFree(pol.WorkspaceHash)
	if pubErr != nil {
		pubRec = nil
	}

	headTreeSHA := ""
	if snap.HeadSHA != "" {
		if out, _, code, herr := sandbox.RunHardenedGit(ctx, sb.Root(), "rev-parse", "--verify", "--quiet", "HEAD^{tree}"); herr == nil && code == 0 {
			headTreeSHA = strings.TrimSpace(out)
		}
	}
	worktreeDiffersFromHead := !snap.Clean
	if !worktreeDiffersFromHead && valReceipt != nil && snap.HeadSHA != "" && headTreeSHA != valReceipt.ProspectiveTreeSHA {
		if stOut, _, stCode, stErr := sandbox.RunHardenedGit(ctx, sb.Root(), "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty"); stErr != nil || stCode != 0 {
			worktreeDiffersFromHead = true
		} else if strings.TrimSpace(stOut) != "" {
			worktreeDiffersFromHead = true
		}
	}

	// 8. Tests executed (with conservative FRESH / UNVERIFIED_PROSPECTIVE_TREE / STALE / NOT_RUN freshness).
	testsExecuted := collectWorkflowTestsExecuted(valReceipt, pol.WorkspaceHash, headTreeSHA, worktreeDiffersFromHead, wsAudits, snap, now)

	// 9. Repairs completed & pending confirmations.
	repairsView, pendingConfirmTaskIDs := collectWorkflowRepairs(wsAudits)

	// Resolve effective Git policy read-only for badge 5 and field 11.
	effPolicy, polErr := resolveServiceEffectiveGitPolicy(cfg)
	if polErr != nil {
		effPolicy = config.EffectiveGitPolicy{
			GitPolicyConfig: config.DefaultFreshGitPolicy(),
			PassTTL:         time.Duration(config.DefaultProtectedPassTTLMinutes) * time.Minute,
			HumanTTL:        time.Duration(config.DefaultHumanApprovalTTLMinutes) * time.Minute,
		}
	}

	isProtectedBranch := branch != "" && config.MatchesProtectedRef("refs/heads/"+branch, effPolicy.ProtectedBranches, effPolicy.ProtectedRefPatterns)

	// 10. Five distinct non-conflated verification/authority badges.
	badges := buildWorkflowVerificationBadges(
		ctx,
		cfg,
		effPolicy,
		sb,
		pol.CanonicalWorkspace,
		snap,
		branch,
		isProtectedBranch,
		localReviewView,
		repairsView,
		pendingConfirmTaskIDs,
		wsAudits,
		now,
	)

	// 11. Git publication view.
	gitPubView := buildWorkflowGitPublicationView(effPolicy, branch, isProtectedBranch, snap.Clean, pubRec)

	return &types.WorkspaceWorkflowStatus{
		WorkspacePath:         pol.CanonicalWorkspace,
		WorkspaceHash:         pol.WorkspaceHash,
		GeneratedAt:           now,
		CurrentObjective:      objectiveView,
		LocalChanges:          localChangesView,
		ParticipatingModels:   modelsView,
		LocalReview:           *localReviewView,
		ConfirmedIssues:       confirmedIssues,
		SuggestedImprovements: suggestedImprovements,
		Disagreements:         disagreements,
		TestsExecuted:         testsExecuted,
		RepairsCompleted:      repairsView,
		VerificationStatus:    badges,
		GitPublication:        gitPubView,
	}, nil
}

func buildWorkflowObjectiveViewArtifactFree(
	execLeaseStore *session.ExecutionLeaseStore,
	wsHash string,
	callerSessionID string,
	now time.Time,
) types.WorkflowObjectiveView {
	if execLeaseStore != nil {
		if grants, err := execLeaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, now); err == nil && len(grants) > 0 {
			chosen := grants[0]
			if trimmedCaller := strings.TrimSpace(callerSessionID); trimmedCaller != "" {
				for _, g := range grants {
					if g != nil && strings.TrimSpace(g.HostSessionID) == trimmedCaller {
						chosen = g
						break
					}
				}
			}
			exp := chosen.ExpiresAt
			return types.WorkflowObjectiveView{
				Status:                 "active",
				GrantID:                chosen.GrantID,
				DefaultAuditID:         chosen.DefaultAuditID,
				Summary:                chosen.ObjectiveSummary,
				ScopePaths:             types.CloneStringSlice(chosen.AllowedScopePaths),
				SelectedOpportunityIDs: types.CloneStringSlice(chosen.SelectedOpportunityIDs),
				IssuedBy:               chosen.IssuedBy,
				ExpiresAt:              &exp,
			}
		}
		if hint, err := execLeaseStore.LoadAdvisoryObjectiveHintArtifactFree(wsHash); err == nil && hint != nil && strings.TrimSpace(hint.Summary) != "" {
			return types.WorkflowObjectiveView{
				Status:  "advisory_hint",
				Summary: hint.Summary,
			}
		}
	}
	return types.WorkflowObjectiveView{
		Status: "none",
	}
}

func buildWorkflowModelsViewStatic(cfg *config.Config) types.WorkflowModelsView {
	// F-004: workflow_status resolves host_family strictly from explicit CROSSVERIFY_HOST_FAMILY
	// (ignoring implicit MCP initialize clientInfo.name) so CLI and MCP produce identical views.
	hostFamily := config.DetectHostFamily("", os.Getenv("CROSSVERIFY_HOST_FAMILY"), "")
	extModels := make([]string, 0)
	famSet := make(map[string]struct{})
	if cfg != nil {
		for _, m := range cfg.Models {
			same := hostFamily != "" && strings.EqualFold(strings.TrimSpace(m.Family), hostFamily)
			if same && !cfg.Defaults.AllowSameFamily {
				continue
			}
			label := firstNonEmptyText(m.Alias, m.Model)
			if label != "" {
				extModels = append(extModels, label)
			}
			if fam := strings.ToLower(strings.TrimSpace(m.Family)); fam != "" {
				famSet[fam] = struct{}{}
			}
		}
	}
	extFamilies := make([]string, 0, len(famSet))
	for fam := range famSet {
		extFamilies = append(extFamilies, fam)
	}
	sort.Strings(extFamilies)

	caps := types.DefaultHostCapabilities()

	return types.WorkflowModelsView{
		HostFamily:               hostFamily,
		ConfiguredExternalModels: extModels,
		ExternalFamilies:         extFamilies,
		HostCapabilities:         caps,
	}
}

func parseLocationFileAndLine(loc string) (string, int) {
	trimmed := strings.TrimSpace(loc)
	if trimmed == "" {
		return "", 0
	}
	// Strip line range suffix like "a/b.go:42-50" or "a/b.go:42".
	colon := strings.LastIndexByte(trimmed, ':')
	if colon > 0 && colon+1 < len(trimmed) {
		linePart := trimmed[colon+1:]
		if dash := strings.IndexByte(linePart, '-'); dash > 0 {
			linePart = linePart[:dash]
		}
		if n, err := strconv.Atoi(strings.TrimSpace(linePart)); err == nil && n > 0 {
			return strings.TrimSpace(trimmed[:colon]), n
		}
	}
	return trimmed, 0
}

func collectWorkflowConfirmedIssues(
	localReview *types.WorkflowLocalReviewView,
	wsAudits []workspaceAuditSnapshot,
) []types.WorkflowIssueItem {
	items := make([]types.WorkflowIssueItem, 0)
	seen := make(map[string]struct{})

	// 1. Fresh, digest-verified local review confirmed issues.
	if localReview != nil && localReview.Freshness == "FRESH" && localReview.DigestVerified && localReview.Report != nil {
		for _, f := range localReview.Report.ConfirmedIssues {
			key := "local_review:" + f.ID
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			items = append(items, types.WorkflowIssueItem{
				Source:   "local_review",
				ID:       f.ID,
				Severity: f.Severity,
				Title:    firstNonEmptyText(f.Title, f.Description),
				FilePath: f.FilePath,
				Line:     f.Line,
				Grounded: f.Grounded,
			})
		}
	}

	// 2. Latest same-workspace audit server-CONFIRMED enrichments.
	for _, wa := range wsAudits {
		if wa.collab == nil || len(wa.collab.Enrichments) == 0 {
			continue
		}
		keys := make([]string, 0, len(wa.collab.Enrichments))
		for k := range wa.collab.Enrichments {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		foundAny := false
		for _, k := range keys {
			enr := wa.collab.Enrichments[k]
			if enr.Status == types.StatusFixed || enr.Status == types.StatusWithdrawn {
				continue
			}
			isConfirmed := enr.EpistemicTier == types.EpistemicConfirmed || enr.ValidationState == types.ValidationConfirmed
			if !isConfirmed {
				continue
			}
			foundAny = true
			id := firstNonEmptyText(enr.FindingID, enr.Lineage.DisplayID, enr.Lineage.RawID)
			key := "audit:" + id
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			fp, line := parseLocationFileAndLine(enr.Lineage.ClaimLocation)
			if fp == "" && len(enr.AffectedFiles) > 0 {
				fp = enr.AffectedFiles[0]
			}
			items = append(items, types.WorkflowIssueItem{
				Source:   "audit",
				ID:       id,
				Severity: string(enr.Severity),
				Title:    firstNonEmptyText(enr.Summary, enr.RootCause, enr.ClaimEvidence, id),
				FilePath: fp,
				Line:     line,
				Grounded: true,
			})
		}
		if foundAny {
			break
		}
	}

	return items
}

func collectWorkflowSuggestedImprovements(
	localReview *types.WorkflowLocalReviewView,
	wsAudits []workspaceAuditSnapshot,
) []types.WorkflowImprovementItem {
	items := make([]types.WorkflowImprovementItem, 0)
	seen := make(map[string]struct{})

	// 1. Fresh, digest-verified local review suggested improvements.
	if localReview != nil && localReview.Freshness == "FRESH" && localReview.DigestVerified && localReview.Report != nil {
		for _, f := range localReview.Report.SuggestedImprovements {
			key := "local_review:" + f.ID
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			bucket := strings.TrimSpace(f.Category)
			if bucket == "" {
				bucket = string(types.BucketValuableImprovement)
			}
			isOpt := strings.EqualFold(bucket, string(types.BucketProductOpportunity)) ||
				strings.EqualFold(bucket, string(types.CategoryProductOpportunity))
			items = append(items, types.WorkflowImprovementItem{
				Source:   "local_review",
				Bucket:   bucket,
				ID:       f.ID,
				Title:    firstNonEmptyText(f.Title, f.Description),
				Summary:  firstNonEmptyText(f.SuggestedFix, f.Description),
				Optional: isOpt,
			})
		}
	}

	// 2. Open improvement tasks from same-workspace audits with opportunity/bucket metadata.
	for _, wa := range wsAudits {
		if wa.collab == nil || len(wa.collab.Tasks) == 0 {
			continue
		}
		for _, t := range wa.collab.Tasks {
			if t.Status == types.TaskVerified || t.Status == types.TaskDeferred {
				continue
			}
			if !t.OptionalProductOpportunity && t.RecommendationBucket == "" && t.SourceOpportunityID == "" {
				continue
			}
			key := "audit:" + wa.auditID + ":" + t.ID
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}
			items = append(items, types.WorkflowImprovementItem{
				Source:   "audit",
				Bucket:   string(t.RecommendationBucket),
				ID:       firstNonEmptyText(t.SourceOpportunityID, t.ID),
				Title:    t.Title,
				Summary:  t.Description,
				Optional: t.OptionalProductOpportunity,
			})
		}
	}

	return items
}

func collectWorkflowDisagreements(
	localReview *types.WorkflowLocalReviewView,
	wsAudits []workspaceAuditSnapshot,
) []types.WorkflowDisagreementItem {
	items := make([]types.WorkflowDisagreementItem, 0)

	// 1. Fresh, digest-verified local review cross-model disagreements.
	if localReview != nil && localReview.Freshness == "FRESH" && localReview.DigestVerified && localReview.Report != nil {
		for _, d := range localReview.Report.Disagreements {
			items = append(items, types.WorkflowDisagreementItem{
				Source:     "local_review",
				Topic:      d.Topic,
				Positions:  cloneStringMapCopy(d.Positions),
				Resolution: d.PrimaryResolution,
			})
		}
	}

	// 2. Latest same-workspace audit direct disagreements and stalled/unresolved discussion threads.
	for _, wa := range wsAudits {
		added := false
		if wa.sess != nil && wa.sess.LatestReport != nil {
			for _, d := range wa.sess.LatestReport.DirectDisagreements {
				pos := make(map[string]string, len(d.ModelVerdicts))
				for model, verdict := range d.ModelVerdicts {
					pos[model] = string(verdict)
				}
				items = append(items, types.WorkflowDisagreementItem{
					Source:     "audit",
					Topic:      d.Area,
					Positions:  pos,
					Resolution: d.Note,
				})
				added = true
			}
		}
		if wa.collab != nil {
			for _, th := range wa.collab.Threads {
				if th.Status == types.ThreadStalled || th.Status == types.ThreadUnresolved || len(th.OpenConflictIDs) > 0 {
					items = append(items, types.WorkflowDisagreementItem{
						Source:     "audit",
						Topic:      firstNonEmptyText(th.Topic, th.ID),
						Resolution: firstNonEmptyText(th.UnresolvedReason, th.StopReason, string(th.Status)),
					})
					added = true
				}
			}
		}
		if added {
			break
		}
	}

	return items
}

func computePublicationReceiptFreshness(
	valReceipt *types.PublicationValidationReceipt,
	wsHash string,
	snap LocalReviewSnapshot,
	headTreeSHA string,
	worktreeDiffersFromHead bool,
	now time.Time,
) string {
	if valReceipt == nil {
		return ""
	}
	if session.VerifyPublicationValidationReceipt(valReceipt, wsHash, now) != nil {
		return "STALE"
	}
	if headTreeSHA != "" && headTreeSHA == valReceipt.ProspectiveTreeSHA {
		return "FRESH"
	}
	if snap.HeadSHA != "" && snap.HeadSHA == valReceipt.BaseHeadSHA {
		if worktreeDiffersFromHead || headTreeSHA == "" {
			return "UNVERIFIED_PROSPECTIVE_TREE"
		}
		return "STALE"
	}
	return "STALE"
}

func collectWorkflowTestsExecuted(
	valReceipt *types.PublicationValidationReceipt,
	wsHash string,
	headTreeSHA string,
	worktreeDiffersFromHead bool,
	wsAudits []workspaceAuditSnapshot,
	snap LocalReviewSnapshot,
	now time.Time,
) []types.WorkflowTestRecord {
	records := make([]types.WorkflowTestRecord, 0)

	// 1. Materialized-tree publication validation receipt checks (F-006 conservative freshness).
	if valReceipt != nil && len(valReceipt.ValidationCommands) > 0 {
		freshness := computePublicationReceiptFreshness(valReceipt, wsHash, snap, headTreeSHA, worktreeDiffersFromHead, now)
		ts := valReceipt.ValidatedAt
		for _, cmdID := range valReceipt.ValidationCommands {
			code := valReceipt.ExitCodes[cmdID]
			records = append(records, types.WorkflowTestRecord{
				Source:     "publication_validation",
				Command:    cmdID,
				ExitCode:   code,
				Passed:     code == 0,
				Freshness:  freshness,
				RecordedAt: &ts,
			})
		}
	}

	// 2. Improvement task confined/materialized verification commands.
	for _, wa := range wsAudits {
		if wa.collab == nil {
			continue
		}
		for _, t := range wa.collab.Tasks {
			taskFresh := "STALE"
			if t.Status == types.TaskVerified && !t.DriftDetected && snap.Clean {
				taskFresh = "FRESH"
			} else if t.Status == types.TaskImplemented && !t.DriftDetected {
				taskFresh = "FRESH"
			}
			if t.ActiveExecution != nil && len(t.ActiveExecution.CommandResults) > 0 {
				ts := t.ActiveExecution.UpdatedAt
				for _, cr := range t.ActiveExecution.CommandResults {
					cmdLabel := cr.CommandID
					if cmdLabel == "" && len(cr.Command) > 0 {
						cmdLabel = strings.Join(cr.Command, " ")
					}
					records = append(records, types.WorkflowTestRecord{
						Source:     "task:" + t.ID,
						Command:    cmdLabel,
						ExitCode:   cr.ExitCode,
						Passed:     cr.Status == "executed" && cr.ExitCode == 0,
						Freshness:  taskFresh,
						RecordedAt: &ts,
					})
				}
			}
			for _, proof := range t.VerificationProofs {
				if proof.Kind != "materialized_command" {
					continue
				}
				code := 0
				if proof.ExitCode != nil {
					code = *proof.ExitCode
				}
				ts := proof.RecordedAt
				cmdLabel := proof.CommandID
				if cmdLabel == "" && len(proof.Command) > 0 {
					cmdLabel = strings.Join(proof.Command, " ")
				}
				records = append(records, types.WorkflowTestRecord{
					Source:     "task_verify:" + t.ID,
					Command:    cmdLabel,
					ExitCode:   code,
					Passed:     proof.ExitCode != nil && *proof.ExitCode == 0,
					Freshness:  taskFresh,
					RecordedAt: &ts,
				})
			}
		}
	}

	// 3. Latest audit host command outputs (only from most recent audit with host commands).
	for _, wa := range wsAudits {
		if wa.sess == nil || len(wa.sess.Request.HostCommandOutputs) == 0 {
			continue
		}
		auditFresh := "STALE"
		if wa.sess.VerifiedHeadSHA != "" && wa.sess.VerifiedHeadSHA == snap.HeadSHA && snap.Clean {
			auditFresh = "FRESH"
		}
		ts := wa.sess.UpdatedAt
		for _, hc := range wa.sess.Request.HostCommandOutputs {
			records = append(records, types.WorkflowTestRecord{
				Source:     "audit:" + wa.auditID,
				Command:    hc.Command,
				ExitCode:   hc.ExitCode,
				Passed:     hc.ExitCode == 0,
				Freshness:  auditFresh,
				RecordedAt: &ts,
			})
		}
		break
	}

	return records
}

func collectWorkflowRepairs(wsAudits []workspaceAuditSnapshot) (types.WorkflowRepairsView, []string) {
	var view types.WorkflowRepairsView
	var pendingConfirmIDs []string
	var blockers []string
	seen := make(map[string]struct{})

	for _, wa := range wsAudits {
		if wa.collab == nil {
			continue
		}
		for _, t := range wa.collab.Tasks {
			key := wa.auditID + ":" + t.ID
			if _, dup := seen[key]; dup {
				continue
			}
			seen[key] = struct{}{}

			view.Total++
			switch t.Status {
			case types.TaskOpen:
				view.Open++
			case types.TaskInProgress:
				view.InProgress++
			case types.TaskImplemented, types.TaskReReviewPending:
				view.Implemented++
			case types.TaskVerified:
				view.Verified++
			case types.TaskRegressed:
				view.Regressed++
				blockers = append(blockers, fmt.Sprintf("task %s regressed after verification", t.ID))
			}

			if t.ActiveExecution != nil {
				switch t.ActiveExecution.Status {
				case types.TaskExecAwaitingConfirmation:
					view.AwaitingConfirmation++
					pendingConfirmIDs = append(pendingConfirmIDs, t.ID)
					blockers = append(blockers, fmt.Sprintf("task %s awaiting patch-bound confirmation", t.ID))
				case types.TaskExecPromotionInterrupted, types.TaskExecRollbackConflict:
					blockers = append(blockers, fmt.Sprintf("task %s requires interrupted-promotion recovery (%s)", t.ID, t.ActiveExecution.Status))
				}
			}
		}
	}

	sort.Strings(pendingConfirmIDs)
	sort.Strings(blockers)
	if len(blockers) > 0 {
		view.Blockers = blockers
	}
	return view, pendingConfirmIDs
}

func buildWorkflowVerificationBadges(
	ctx context.Context,
	cfg *config.Config,
	effPolicy config.EffectiveGitPolicy,
	sb *sandbox.Sandbox,
	canonicalWorkspace string,
	snap LocalReviewSnapshot,
	branch string,
	isProtectedBranch bool,
	localReview *types.WorkflowLocalReviewView,
	repairs types.WorkflowRepairsView,
	pendingConfirmTaskIDs []string,
	wsAudits []workspaceAuditSnapshot,
	now time.Time,
) types.WorkflowVerificationBadges {
	// Badge 1: LocalAdvisoryReview
	localBadge := "NOT_RUN"
	if localReview != nil && localReview.Report != nil && localReview.Freshness != "NOT_RUN" {
		switch {
		case !localReview.DigestVerified:
			localBadge = "DEGRADED"
		case localReview.Freshness == "STALE":
			localBadge = "STALE"
		case localReview.Report.Status == "budget_exhausted" || localReview.Report.ReasoningStatus == types.ReasoningStatusBudgetExhausted:
			localBadge = "BUDGET_EXHAUSTED"
		case localReview.Report.Status == "provider_unavailable" || localReview.Report.ReasoningStatus == types.ReasoningStatusProviderUnavailable:
			localBadge = "PROVIDER_UNAVAILABLE"
		case localReview.Report.Status == "degraded" || localReview.Report.ReasoningStatus == types.ReasoningStatusDegraded:
			localBadge = "DEGRADED"
		case len(localReview.Report.ConfirmedIssues) > 0:
			localBadge = "FRESH_ISSUES_FOUND"
		default:
			localBadge = "FRESH_CLEAN"
		}
	}

	// Badge 2: WriteAuthorization
	writeAuth := config.ResolveWorkspaceWriteAuthorization(cfg, canonicalWorkspace)
	writeBadge := "DENIED"
	var writeScope []string
	switch writeAuth.Source {
	case "global_allow_writes":
		writeBadge = "GLOBAL_ALLOW_WRITES"
	case "workspace_grant":
		writeBadge = "WORKSPACE_SCOPED_GRANT"
		writeScope = types.CloneStringSlice(writeAuth.ScopePaths)
	}

	// Badge 3: PendingConfirmations
	var pendingIDs []string
	if len(pendingConfirmTaskIDs) > 0 {
		pendingIDs = slices.Clone(pendingConfirmTaskIDs)
	}

	// Badge 4: IndependentTaskVerification (REGRESSED > IMPLEMENTED_PENDING_VERIFY > VERIFIED > NONE)
	taskVerifyBadge := "NONE"
	switch {
	case repairs.Regressed > 0:
		taskVerifyBadge = "REGRESSED"
	case repairs.Implemented > 0:
		taskVerifyBadge = "IMPLEMENTED_PENDING_VERIFY"
	case repairs.Verified > 0:
		taskVerifyBadge = "VERIFIED"
	}

	// Badge 5: ProtectedGitDeliveryAuth (purely read-only, NEVER conflating advisory review!)
	gitAuthBadge := computeProtectedGitDeliveryBadgeReadOnly(
		ctx,
		effPolicy,
		sb,
		snap,
		branch,
		isProtectedBranch,
		wsAudits,
		now,
	)

	return types.WorkflowVerificationBadges{
		LocalAdvisoryReview:         localBadge,
		WriteAuthorization:          writeBadge,
		WriteScopePaths:             writeScope,
		PendingConfirmations:        len(pendingConfirmTaskIDs),
		PendingConfirmationTaskIDs:  pendingIDs,
		IndependentTaskVerification: taskVerifyBadge,
		ProtectedGitDeliveryAuth:    gitAuthBadge,
	}
}

func computeProtectedGitDeliveryBadgeReadOnly(
	ctx context.Context,
	effPolicy config.EffectiveGitPolicy,
	sb *sandbox.Sandbox,
	snap LocalReviewSnapshot,
	branch string,
	isProtectedBranch bool,
	wsAudits []workspaceAuditSnapshot,
	now time.Time,
) string {
	// In protected or advisory mode on an ordinary non-protected feature branch,
	// protected delivery authorization is not required.
	if (effPolicy.Mode == config.GitPolicyModeProtected || effPolicy.Mode == config.GitPolicyModeAdvisory) &&
		branch != "" && !isProtectedBranch {
		return "NOT_REQUIRED_FEATURE_BRANCH"
	}

	type authCand struct {
		auditID      string
		binding      *types.PassBinding
		authorizedBy string
		boundAt      time.Time
	}

	isEligibleBinding := func(migrated bool, b *types.PassBinding, maxAge time.Duration) bool {
		if b == nil || b.GitUnavailable || b.BoundAt.IsZero() || now.Sub(b.BoundAt) > maxAge {
			return false
		}
		if !((b.FileHashesTracked && b.DeletedFilesTracked) || b.TreeSHA != "") {
			return false
		}
		if !migrated {
			return gate.IsSupportedPolicyVersion(b.PolicyVersion) && strings.TrimSpace(b.EvidenceDigest) != ""
		}
		return b.PolicyVersion == session.LegacyPolicyVersion
	}

	var candidates []authCand
	for _, wa := range wsAudits {
		sess := wa.sess
		if sess == nil || sess.AuditType != types.AuditCodeDelivery {
			continue
		}
		if sess.Status == types.JobCompleted && sess.LatestVerdict == types.VerdictPass &&
			!sess.VerifiedGitUnavailable && isEligibleBinding(sess.MigratedFromLegacy, sess.PassBinding, effPolicy.PassTTL) {
			candidates = append(candidates, authCand{
				auditID:      sess.AuditID,
				binding:      sess.PassBinding,
				authorizedBy: "AUTHORIZED_PASS",
				boundAt:      sess.PassBinding.BoundAt,
			})
		}
		if sess.Status != types.JobRunning && sess.HumanApproval != nil &&
			sess.HumanApproval.ApprovedByTTY && strings.TrimSpace(sess.HumanApproval.Reason) != "" &&
			isEligibleBinding(sess.MigratedFromLegacy, sess.HumanApproval.Binding, effPolicy.HumanTTL) {
			candidates = append(candidates, authCand{
				auditID:      sess.AuditID,
				binding:      sess.HumanApproval.Binding,
				authorizedBy: "AUTHORIZED_HUMAN",
				boundAt:      sess.HumanApproval.Binding.BoundAt,
			})
		}
	}
	if len(candidates) == 0 {
		return "APPROVAL_REQUIRED"
	}

	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].boundAt.Equal(candidates[j].boundAt) {
			return candidates[i].boundAt.After(candidates[j].boundAt)
		}
		if candidates[i].auditID != candidates[j].auditID {
			return candidates[i].auditID > candidates[j].auditID
		}
		return candidates[i].authorizedBy > candidates[j].authorizedBy
	})

	headTreeSHA := ""
	if snap.HeadSHA != "" {
		if out, _, code, err := sandbox.RunHardenedGit(ctx, sb.Root(), "rev-parse", "--verify", "--quiet", "HEAD^{tree}"); err == nil && code == 0 {
			headTreeSHA = strings.TrimSpace(out)
		}
	}

	for _, cand := range candidates {
		if bindingMatchesLiveSnapshotReadOnly(ctx, sb, cand.binding, snap, headTreeSHA) {
			return cand.authorizedBy
		}
	}
	return "APPROVAL_REQUIRED"
}

func bindingMatchesLiveSnapshotReadOnly(
	ctx context.Context,
	sb *sandbox.Sandbox,
	b *types.PassBinding,
	snap LocalReviewSnapshot,
	headTreeSHA string,
) bool {
	if b == nil || b.GitUnavailable {
		return false
	}
	if len(b.FileHashes) == 0 && len(b.DeletedFiles) == 0 {
		if !snap.Clean {
			return false
		}
		if b.TreeSHA != "" && headTreeSHA != "" {
			return b.TreeSHA == headTreeSHA
		}
		if b.HeadSHA != "" && snap.HeadSHA != "" {
			return b.HeadSHA == snap.HeadSHA
		}
		return false
	}

	if !b.FileHashesTracked || !b.DeletedFilesTracked {
		return false
	}
	if b.HeadSHA != "" && snap.HeadSHA != b.HeadSHA {
		return false
	}

	// Read-only verification against live staged/working-tree status via hardened git.
	statusOut, _, code, err := sandbox.RunHardenedGit(ctx, sb.Root(), "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
	if err != nil || code != 0 {
		return false
	}
	verifiedDeleted := make(map[string]bool, len(b.DeletedFiles))
	for _, p := range b.DeletedFiles {
		if p != "" {
			verifiedDeleted[filepath.ToSlash(p)] = true
		}
	}
	useFilemode := runtime.GOOS != "windows"
	if fmOut, _, fmCode, fmErr := sandbox.RunHardenedGit(ctx, sb.Root(), "config", "--bool", "core.filemode"); fmErr == nil && fmCode == 0 {
		switch strings.ToLower(strings.TrimSpace(fmOut)) {
		case "true":
			useFilemode = true
		case "false":
			useFilemode = false
		}
	}

	stageEntries := map[string]gitTreeIndexEntry{}
	if lsOut, _, lsCode, lsErr := sandbox.RunHardenedGit(ctx, sb.Root(), "ls-files", "--stage", "-z"); lsErr == nil && lsCode == 0 {
		if parsed, perr := parseGitStageEntriesZ(lsOut); perr == nil {
			stageEntries = parsed
		}
	}

	seenStagedHashes := map[string]bool{}
	seenStagedDeleted := map[string]bool{}

	for _, line := range strings.Split(strings.ReplaceAll(statusOut, "\r\n", "\n"), "\n") {
		statusCode, oldPath, rel, ok := sandbox.ParseGitPorcelainLine(line)
		if !ok || rel == "" {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		isStaged := statusCode[0] != ' ' && statusCode[0] != '?'
		if isStaged && statusCode[1] != ' ' {
			return false
		}
		if statusCode[0] == 'R' && oldPath != "" {
			oldSlash := filepath.ToSlash(oldPath)
			if !verifiedDeleted[oldSlash] {
				return false
			}
			seenStagedDeleted[oldSlash] = true
		}
		if statusCode[0] == 'D' || statusCode[1] == 'D' {
			if !verifiedDeleted[relSlash] {
				return false
			}
			if statusCode[0] == 'D' {
				seenStagedDeleted[relSlash] = true
			}
			continue
		}
		expSig, exists := b.FileHashes[relSlash]
		if !exists || expSig == "" {
			return false
		}
		if isStaged {
			se, hasSe := stageEntries[relSlash]
			if !hasSe || se.Mode+":"+se.OID != expSig {
				if expStaged := b.StagedFileHashes[relSlash]; expStaged == "" || !hasSe || se.Mode+":"+se.OID != expStaged {
					return false
				}
			}
			seenStagedHashes[relSlash] = true
		} else {
			stagedMode := ""
			if se, hasSe := stageEntries[relSlash]; hasSe {
				stagedMode = se.Mode
			}
			wtSig, _, _, okHash := sandbox.HashWorkingTreeFileForHook(ctx, sb.Root(), sandbox.GitRunOptions{}, relSlash, useFilemode, stagedMode)
			if !okHash || wtSig != expSig {
				return false
			}
		}
	}

	for p := range b.FileHashes {
		if !seenStagedHashes[p] {
			return false
		}
	}
	for p := range verifiedDeleted {
		if !seenStagedDeleted[p] {
			return false
		}
	}
	return true
}

func buildWorkflowGitPublicationView(
	effPolicy config.EffectiveGitPolicy,
	branch string,
	isProtectedBranch bool,
	clean bool,
	pubRec *types.PublicationRecord,
) types.WorkflowGitPublicationView {
	status := "not_published"
	var latestPub *types.PublicationRecord
	if pubRec != nil {
		latestPub = types.ClonePublicationRecord(pubRec)
		if pubRec.Pushed {
			status = "pushed"
		} else if pubRec.Committed {
			status = "committed"
		}
	}

	var nextAction string
	switch {
	case isProtectedBranch:
		nextAction = "Current branch is protected; switch to an allowed feature branch or complete a full code_delivery PASS / crossverify approve before delivering."
	case branch == "":
		nextAction = "HEAD is detached; checkout an allowed feature branch or pass --create-branch to crossverify publish."
	case !effPolicy.AutoCommitFeatureBranches && !effPolicy.AutoPushFeatureBranches:
		nextAction = "Feature-branch publication is disabled by default; configure git_policy.auto_commit_feature_branches and allowed_branch_patterns to enable crossverify publish."
	case !clean && effPolicy.AutoCommitFeatureBranches:
		nextAction = "Run 'crossverify publish --run-checks --commit' to validate the materialized tree and commit to this feature branch."
	case status == "committed" && effPolicy.AutoPushFeatureBranches:
		nextAction = "Run 'crossverify publish --push' to push the committed feature branch."
	case status == "pushed" && clean:
		nextAction = "Feature branch is published and clean."
	default:
		nextAction = "Workspace is clean; no uncommitted changes pending publication."
	}

	return types.WorkflowGitPublicationView{
		CurrentBranch:             branch,
		IsProtectedBranch:         isProtectedBranch,
		AutoCommitFeatureBranches: effPolicy.AutoCommitFeatureBranches,
		AutoPushFeatureBranches:   effPolicy.AutoPushFeatureBranches,
		AllowedRemoteNames:        types.CloneStringSlice(effPolicy.AllowedRemoteNames),
		AllowedBranchPatterns:     types.CloneStringSlice(effPolicy.AllowedBranchPatterns),
		Status:                    status,
		LatestPublication:         latestPub,
		NextAction:                nextAction,
	}
}

func cloneStringMapCopy(src map[string]string) map[string]string {
	if len(src) == 0 {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}
