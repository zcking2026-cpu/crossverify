package hook

import (
	"fmt"
	"os"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const defaultMaxAgeMinutes = 60

type DeliveryRequest struct {
	Action              DeliveryAction
	WorkDir             string
	GitCSteps           []string
	GitDir              string
	WorkTree            string
	IndexFile           string
	TargetRefs          []string
	TargetRefSpecs      []TargetRefSpec
	PushPreHookLines    []string
	TargetBranchState   TargetBranchState
	TargetBranch        string
	MutatedBeforePush   bool
	MutatedBeforeMerge  bool
	DeleteOnly          bool
	PartialCommit       bool
	AutoStageAll        bool
	OverrideToken       string
	ConfigOverrides     []string
	ConfigEnvOverrides  map[string]string
	ConfigEnvUnset      map[string]bool
	ConfigEnvIgnoreProc bool
	ConfigEnvErr        string
	PassTTL             time.Duration
	HumanApprovalTTL    time.Duration
	Now                 time.Time
}

type AuthDecision struct {
	Allowed      bool
	Code         DenialCode
	Reason       string
	AuditID      string
	AuthorizedBy string
}

type Authorizer struct {
	sessionsDir      string
	overrideAuthPath string
}

func NewAuthorizer(sessionsDir string) *Authorizer {
	return &Authorizer{sessionsDir: sessionsDir}
}

// NewAuthorizerWithOverrideAuth constructs an Authorizer pointing at an explicit override_auth.json
// path (used by tests to avoid touching the user's real OS-homed override_auth.json).
func NewAuthorizerWithOverrideAuth(sessionsDir, overrideAuthPath string) *Authorizer {
	return &Authorizer{
		sessionsDir:      sessionsDir,
		overrideAuthPath: overrideAuthPath,
	}
}

type authCandidate struct {
	auditID      string
	binding      *types.PassBinding
	authorizedBy string
	boundAt      time.Time
}

func maxAgeDuration() time.Duration {
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return defaultMaxAgeMinutes * time.Minute
}

// equalNormalizedPaths compares two already-normalized workspace or Git directory paths,
// failing closed if either path is empty.
func equalNormalizedPaths(na, nb string) bool {
	if na == "" || nb == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(na, nb)
	}
	return na == nb
}

func isBindingEligible(migratedFromLegacy bool, b *types.PassBinding, now time.Time, maxAge time.Duration) bool {
	if b == nil || b.GitUnavailable {
		return false
	}
	if b.BoundAt.IsZero() || now.Sub(b.BoundAt) > maxAge {
		return false
	}
	if !hasCompleteSnapshot(b) {
		return false
	}
	if !migratedFromLegacy {
		return gate.IsSupportedPolicyVersion(b.PolicyVersion) && strings.TrimSpace(b.EvidenceDigest) != ""
	}
	return b.PolicyVersion == session.LegacyPolicyVersion
}

func chainedMutationDenial(action DeliveryAction) AuthDecision {
	switch action {
	case DeliveryPush:
		return AuthDecision{
			Allowed: false,
			Code:    DenialChainedMutation,
			Reason:  fmt.Sprintf("CrossVerify push gate [%s]: chained ref-changing Git commands cannot be verified before execution because they modify target commits mid-chain. Run git push in a separate command after the ref changes complete and are audited.", DenialChainedMutation),
		}
	case DeliveryMerge:
		return AuthDecision{
			Allowed: false,
			Code:    DenialChainedMutation,
			Reason:  fmt.Sprintf("CrossVerify merge gate [%s]: chained ref-changing Git commands cannot be verified before execution because they may alter merge source refs mid-chain. Run git merge in a separate command after ref changes complete and are audited.", DenialChainedMutation),
		}
	default:
		return AuthDecision{
			Allowed: false,
			Code:    DenialChainedMutation,
			Reason:  fmt.Sprintf("CrossVerify gate [%s]: chained ref-changing Git commands cannot be verified before execution.", DenialChainedMutation),
		}
	}
}

// AuthorizeDelivery evaluates a commit, push, or merge request fail-closed against v2
// PassBinding, HumanApproval.Binding, and HumanOverride records loaded via session.Store.
func (a *Authorizer) AuthorizeDelivery(req DeliveryRequest) AuthDecision {
	return a.authorizeDeliveryWithResolved(req, nil)
}

func (a *Authorizer) authorizeDeliveryWithResolved(req DeliveryRequest, resolved *ResolvedGitTarget) AuthDecision {
	dec := a.authorizeDeliveryCore(req, resolved)
	if dec.Reason != "" {
		dec.Reason = RedactSensitiveTokens(dec.Reason)
	}
	return dec
}

func (a *Authorizer) authorizeDeliveryCore(req DeliveryRequest, preResolved *ResolvedGitTarget) AuthDecision {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	switch req.Action {
	case DeliveryCommit, DeliveryPush, DeliveryMerge:
	default:
		return AuthDecision{
			Allowed: false,
			Code:    DenialUnsupportedAction,
			Reason:  fmt.Sprintf("CrossVerify gate: unsupported delivery action %q; failing closed.", req.Action),
		}
	}

	var resolved ResolvedGitTarget
	if preResolved != nil {
		resolved = cloneResolvedGitTarget(*preResolved)
	} else {
		resolved = resolveRepoContext(GitTargetOptions{
			WorkDir:             req.WorkDir,
			GitCSteps:           req.GitCSteps,
			GitDir:              req.GitDir,
			WorkTree:            req.WorkTree,
			IndexFile:           req.IndexFile,
			ConfigOverrides:     req.ConfigOverrides,
			ConfigEnvOverrides:  req.ConfigEnvOverrides,
			ConfigEnvUnset:      req.ConfigEnvUnset,
			ConfigEnvIgnoreProc: req.ConfigEnvIgnoreProc,
			ConfigEnvErr:        req.ConfigEnvErr,
		}, string(req.Action))
	}
	if resolved.ResolutionErr != "" {
		return AuthDecision{Allowed: false, Code: DenialGitTargetError, Reason: resolved.ResolutionErr}
	}
	if req.Action == DeliveryPush && req.MutatedBeforePush {
		return chainedMutationDenial(DeliveryPush)
	}
	if req.Action == DeliveryMerge && req.MutatedBeforeMerge {
		return chainedMutationDenial(DeliveryMerge)
	}

	pushTargetsMissingRemoteSpec := req.Action == DeliveryPush && len(req.TargetRefSpecs) == 0 && len(req.PushPreHookLines) == 0 && !req.DeleteOnly && len(req.TargetRefs) > 0
	targetSpecs := append([]TargetRefSpec(nil), req.TargetRefSpecs...)
	targetRefs := req.TargetRefs
	deleteOnly := req.DeleteOnly
	if req.Action == DeliveryPush && len(req.PushPreHookLines) > 0 && len(targetSpecs) == 0 && len(targetRefs) == 0 && !deleteOnly {
		parsedSpecs, parsedDelOnly, parseErr := parseGitPrePushLines(req.PushPreHookLines)
		if parseErr != "" {
			return AuthDecision{Allowed: false, Code: DenialGitTargetError, Reason: parseErr}
		}
		deleteOnly = parsedDelOnly
		targetSpecs = parsedSpecs
	}
	if req.Action == DeliveryPush && deleteOnly && len(targetSpecs) == 0 && len(targetRefs) == 0 {
		return AuthDecision{
			Allowed:      true,
			Code:         DenialNone,
			AuthorizedBy: "delete_only",
		}
	}

	normRepo, err := config.NormalizeWorkspacePath(resolved.RepoRoot)
	if err != nil {
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  fmt.Sprintf("CrossVerify %s gate: could not normalize workspace path %q: %v", req.Action, resolved.RepoRoot, err),
		}
	}
	normSelectedGitDir := ""
	if resolved.SelectedGitDir != "" {
		ng, gerr := config.NormalizeWorkspacePath(resolved.SelectedGitDir)
		if gerr != nil {
			return AuthDecision{
				Allowed: false,
				Code:    DenialGitTargetError,
				Reason:  fmt.Sprintf("CrossVerify %s gate: could not normalize selected Git directory %q: %v", req.Action, resolved.SelectedGitDir, gerr),
			}
		}
		normSelectedGitDir = ng
	}

	if req.Action == DeliveryMerge {
		hasFetchHead := false
		for _, r := range targetRefs {
			if r == "FETCH_HEAD" {
				hasFetchHead = true
				break
			}
		}
		for _, sp := range targetSpecs {
			if sp.Ref == "FETCH_HEAD" || sp.CommitSHA == "FETCH_HEAD" {
				hasFetchHead = true
				break
			}
		}
		if (len(targetRefs) == 0 && len(targetSpecs) == 0) || hasFetchHead {
			if req.TargetBranchState == BranchStateShellKnown && strings.HasPrefix(req.TargetBranch, "refs/heads/") {
				resolved.Branch = strings.TrimPrefix(req.TargetBranch, "refs/heads/")
				resolved.BranchKnown = true
				resolved.BranchState = BranchStateNamed
			}
			resolveMergeTargetsWithConfig(&resolved, targetRefs, configQueryOptions{
				Overrides:     req.ConfigOverrides,
				EnvOverrides:  req.ConfigEnvOverrides,
				EnvUnset:      req.ConfigEnvUnset,
				EnvIgnoreProc: req.ConfigEnvIgnoreProc,
			})
			if resolved.ResolutionErr != "" {
				return AuthDecision{Allowed: false, Code: DenialGitTargetError, Reason: resolved.ResolutionErr}
			}
			populateTargetRefSpecs(&resolved)
			targetRefs = resolved.TargetRefs
			targetSpecs = resolved.TargetRefSpecs
		}
	}
	if len(targetSpecs) == 0 && len(targetRefs) > 0 {
		for _, r := range targetRefs {
			symRef := gitResolveSymbolicFullRef(resolved.RepoRoot, resolved.GitOpts, r)
			commitSHA := gitResolveCommitSHA(resolved.RepoRoot, resolved.GitOpts, r)
			if commitSHA == "" {
				targetSpecs = append(targetSpecs, TargetRefSpec{Ref: symRef, CommitSHA: r})
			} else {
				treeSHA := gitResolveTreeSHA(resolved.RepoRoot, resolved.GitOpts, commitSHA)
				targetSpecs = append(targetSpecs, TargetRefSpec{Ref: symRef, CommitSHA: commitSHA, TreeSHA: treeSHA})
			}
		}
	}
	if req.Action == DeliveryPush && len(targetSpecs) > 0 {
		peelPushTargetRefSpecs(resolved.RepoRoot, resolved.GitOpts, targetSpecs)
	}
	if (req.Action == DeliveryPush || req.Action == DeliveryMerge) && len(targetSpecs) == 0 {
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  fmt.Sprintf("CrossVerify %s gate: no target refs provided for verification; failing closed.", req.Action),
		}
	}

	store, serr := session.NewStore(a.sessionsDir)
	if serr != nil {
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  fmt.Sprintf("CrossVerify %s gate: failed to open sessions store: %v", req.Action, serr),
		}
	}

	var overrideDenial *AuthDecision
	if strings.TrimSpace(req.OverrideToken) != "" {
		ovrDec, ovrErr := a.authorizeWithOverride(store, req, resolved, normRepo, normSelectedGitDir, targetSpecs, pushTargetsMissingRemoteSpec, now)
		if ovrDec.Allowed {
			return ovrDec
		}
		overrideDenial = ovrErr
	}

	authCands, lerr := store.ListAuthCandidates()
	if lerr != nil {
		if overrideDenial != nil {
			return *overrideDenial
		}
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  fmt.Sprintf("CrossVerify %s gate: failed to load audit sessions: %v", req.Action, lerr),
		}
	}

	passMaxAge := req.PassTTL
	if passMaxAge <= 0 {
		passMaxAge = maxAgeDuration()
	}
	humanMaxAge := req.HumanApprovalTTL
	if humanMaxAge <= 0 {
		humanMaxAge = maxAgeDuration()
	}
	var candidates []authCandidate
	sawGitUnavailable := false
	gitUnavailAuditID := ""
	var gitUnavailAt time.Time

	recordGitUnavail := func(auditID string, ts time.Time, ttl time.Duration) {
		if ts.IsZero() || now.Sub(ts) > ttl {
			return
		}
		if !sawGitUnavailable || ts.After(gitUnavailAt) {
			sawGitUnavailable = true
			gitUnavailAuditID = auditID
			gitUnavailAt = ts
		}
	}

	for _, cand := range authCands {
		if cand.AuditType != types.AuditCodeDelivery {
			continue
		}
		sessNorm, werr := config.NormalizeWorkspacePath(cand.WorkspacePath)
		if werr != nil || !equalNormalizedPaths(sessNorm, normRepo) {
			continue
		}
		if normSelectedGitDir != "" {
			sessGitDir := resolveGitDirWithOptions(cand.WorkspacePath, sandbox.GitRunOptions{})
			sessGitNorm, gerr := config.NormalizeWorkspacePath(sessGitDir)
			if gerr != nil || !equalNormalizedPaths(sessGitNorm, normSelectedGitDir) {
				continue
			}
		}

		// Authority 1: Automated PASS binding.
		if cand.Status == types.JobCompleted && cand.LatestVerdict == types.VerdictPass {
			if cand.VerifiedGitUnavailable || (cand.PassBinding != nil && cand.PassBinding.GitUnavailable) {
				ts := cand.UpdatedAt
				if cand.PassBinding != nil && !cand.PassBinding.BoundAt.IsZero() {
					ts = cand.PassBinding.BoundAt
				}
				recordGitUnavail(cand.AuditID, ts, passMaxAge)
			} else if isBindingEligible(cand.MigratedFromLegacy, cand.PassBinding, now, passMaxAge) {
				candidates = append(candidates, authCandidate{
					auditID:      cand.AuditID,
					binding:      cand.PassBinding,
					authorizedBy: "pass_binding",
					boundAt:      cand.PassBinding.BoundAt,
				})
			}
		}

		// Authority 2: Human TTY approval binding (evaluated independently of PassBinding).
		if cand.Status != types.JobRunning && cand.HumanApproval != nil &&
			cand.HumanApproval.ApprovedByTTY && strings.TrimSpace(cand.HumanApproval.Reason) != "" &&
			cand.HumanApproval.Binding != nil {
			hb := cand.HumanApproval.Binding
			if hb.GitUnavailable {
				recordGitUnavail(cand.AuditID, hb.BoundAt, humanMaxAge)
			} else if isBindingEligible(cand.MigratedFromLegacy, hb, now, humanMaxAge) {
				candidates = append(candidates, authCandidate{
					auditID:      cand.AuditID,
					binding:      hb,
					authorizedBy: "human_approval",
					boundAt:      hb.BoundAt,
				})
			}
		}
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

	if len(candidates) == 0 {
		if overrideDenial != nil {
			return *overrideDenial
		}
		if sawGitUnavailable {
			return AuthDecision{
				Allowed: false,
				Code:    DenialGitUnavailablePass,
				Reason:  fmt.Sprintf("CrossVerify %s gate: PASS audit (%s) completed with unavailable Git context and cannot authorize git %s. Re-run crossverify (verify_start) in a valid Git workspace, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", req.Action, gitUnavailAuditID, req.Action),
			}
		}
		var reason string
		if passMaxAge == humanMaxAge {
			reason = fmt.Sprintf("CrossVerify gate: no recent valid v2 PASS audit or human terminal approval (within %dm) found for %s (git-dir=%s). Run crossverify (verify_start), or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", int(passMaxAge.Minutes()), normRepo, normSelectedGitDir)
		} else {
			reason = fmt.Sprintf("CrossVerify gate: no recent valid v2 PASS audit (within %dm) or human terminal approval (within %dm) found for %s (git-dir=%s). Run crossverify (verify_start), or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", int(passMaxAge.Minutes()), int(humanMaxAge.Minutes()), normRepo, normSelectedGitDir)
		}
		return AuthDecision{
			Allowed: false,
			Code:    DenialNoValidPass,
			Reason:  reason,
		}
	}

	if req.Action == DeliveryCommit {
		var firstAuditID string
		var firstStale []string
		var firstCode DenialCode
		for _, cand := range candidates {
			stale, staleCode := workspaceMatchesBindingDetailedWithOptions(resolved.RepoRoot, resolved.SelectedGitDir, resolved.GitOpts, cand.binding, req.AutoStageAll && !req.PartialCommit)
			if len(stale) == 0 {
				if req.PartialCommit {
					if overrideDenial != nil {
						return *overrideDenial
					}
					return AuthDecision{
						Allowed: false,
						Code:    DenialPartialCommit,
						Reason:  "CrossVerify commit gate: partial-path git commit (explicit pathspecs, --only, --include, or --pathspec-from-file) is not allowed after full-workspace PASS; stage all reviewed changes and commit the full audited set, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.",
					}
				}
				return AuthDecision{
					Allowed:      true,
					Code:         DenialNone,
					AuditID:      cand.auditID,
					AuthorizedBy: cand.authorizedBy,
				}
			}
			if firstAuditID == "" {
				firstAuditID = cand.auditID
				firstStale = stale
				firstCode = staleCode
			}
		}
		if overrideDenial != nil {
			return *overrideDenial
		}
		if firstCode == DenialNone {
			firstCode = DenialSnapshotMismatch
		}
		return AuthDecision{
			Allowed: false,
			Code:    firstCode,
			Reason: fmt.Sprintf("CrossVerify commit gate: files were modified after the last PASS audit (%s): %s. Re-run crossverify (verify_reverify or verify_start) before committing, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.",
				firstAuditID, strings.Join(firstStale, ", ")),
		}
	}

	// DeliveryPush / DeliveryMerge: every outgoing/incoming target ref's exact commit tree must match an authorized binding.
	var lastAuditID, lastAuthBy string
	for _, spec := range targetSpecs {
		lookup := spec.CommitSHA
		if lookup == "" {
			lookup = spec.Ref
		}
		commitSHA := gitResolveCommitSHA(resolved.RepoRoot, resolved.GitOpts, lookup)
		if commitSHA == "" {
			if overrideDenial != nil {
				return *overrideDenial
			}
			refLabel := spec.Ref
			if refLabel == "" {
				refLabel = lookup
			}
			if req.Action == DeliveryPush {
				return AuthDecision{
					Allowed: false,
					Code:    DenialRefUnresolvable,
					Reason:  fmt.Sprintf("CrossVerify push gate: could not resolve push ref %q to a local commit. Verify the target branch/ref with crossverify before pushing, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", refLabel),
				}
			}
			return AuthDecision{
				Allowed: false,
				Code:    DenialRefUnresolvable,
				Reason:  fmt.Sprintf("CrossVerify merge gate: could not resolve merge source ref %q to a commit. Verify the source branch with crossverify before merging into trunk, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", refLabel),
			}
		}

		matched := false
		for _, cand := range candidates {
			if commitMatchesBinding(resolved.RepoRoot, resolved.GitOpts, cand.binding, commitSHA) {
				matched = true
				lastAuditID = cand.auditID
				lastAuthBy = cand.authorizedBy
				break
			}
		}
		if !matched {
			if overrideDenial != nil {
				return *overrideDenial
			}
			shortSHA := commitSHA[:min(12, len(commitSHA))]
			refLabel := spec.Ref
			if refLabel == "" {
				refLabel = lookup
			}
			if req.Action == DeliveryPush {
				return AuthDecision{
					Allowed: false,
					Code:    DenialRefMismatch,
					Reason:  fmt.Sprintf("CrossVerify push gate: ref %q (%s) does not match any recent verified code_delivery PASS or human approval tree. Commit/audit the reviewed changes before pushing, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", refLabel, shortSHA),
				}
			}
			return AuthDecision{
				Allowed: false,
				Code:    DenialRefMismatch,
				Reason:  fmt.Sprintf("CrossVerify merge gate: merge source ref %q (%s) has no matching recent code_delivery PASS or human approval. Audit the source branch before merging into trunk, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", refLabel, shortSHA),
			}
		}
	}

	return AuthDecision{
		Allowed:      true,
		Code:         DenialNone,
		AuditID:      lastAuditID,
		AuthorizedBy: lastAuthBy,
	}
}

// CheckWorkspacePassDecision evaluates commit authorization for workspaceDir and returns the full AuthDecision.
func CheckWorkspacePassDecision(sessionsDir, workspaceDir string, now time.Time) AuthDecision {
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	return NewAuthorizer(sessionsDir).AuthorizeDelivery(DeliveryRequest{
		Action:    DeliveryCommit,
		WorkDir:   workspaceDir,
		GitDir:    activeGitDir,
		WorkTree:  activeWorkTree,
		IndexFile: activeIndex,
		Now:       now,
	})
}

// CheckWorkspacePass verifies that a valid CrossVerify PASS or human approval exists for workspaceDir
// and matches the current working tree and index.
func CheckWorkspacePass(sessionsDir, workspaceDir string, now time.Time) (bool, string) {
	dec := CheckWorkspacePassDecision(sessionsDir, workspaceDir, now)
	return dec.Allowed, dec.Reason
}

// CheckWorkspacePassWithIndex verifies commit authorization against activeIndexFile (F-015).
func CheckWorkspacePassWithIndex(sessionsDir, workspaceDir string, now time.Time, activeIndexFile string) (bool, string) {
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	return CheckWorkspacePassWithGitOptions(sessionsDir, workspaceDir, now, activeGitDir, activeWorkTree, activeIndexFile)
}

// CheckWorkspacePassWithGitOptions verifies commit authorization against the exact selected
// Git metadata directory (`gitDir`), working tree (`workTree`), and index (`activeIndexFile`).
func CheckWorkspacePassWithGitOptions(sessionsDir, workDir string, now time.Time, gitDir, workTree, activeIndexFile string) (bool, string) {
	dec := NewAuthorizer(sessionsDir).AuthorizeDelivery(DeliveryRequest{
		Action:    DeliveryCommit,
		WorkDir:   workDir,
		GitDir:    gitDir,
		WorkTree:  workTree,
		IndexFile: activeIndexFile,
		Now:       now,
	})
	return dec.Allowed, dec.Reason
}

// CheckTargetRefsPassWithGitOptions verifies `git push` and `git merge` against the exact
// commit/tree being pushed or merged.
func CheckTargetRefsPassWithGitOptions(sessionsDir, workDir string, now time.Time, gitDir, workTree, activeIndexFile, action string, targetRefs []string) (bool, string) {
	var act DeliveryAction
	switch action {
	case "push":
		act = DeliveryPush
	case "merge":
		act = DeliveryMerge
	default:
		return false, fmt.Sprintf("CrossVerify gate: unsupported target refs action %q.", action)
	}
	dec := NewAuthorizer(sessionsDir).AuthorizeDelivery(DeliveryRequest{
		Action:     act,
		WorkDir:    workDir,
		GitDir:     gitDir,
		WorkTree:   workTree,
		IndexFile:  activeIndexFile,
		TargetRefs: targetRefs,
		Now:        now,
	})
	return dec.Allowed, dec.Reason
}
