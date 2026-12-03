package hook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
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

type DeliveryAction string

const (
	DeliveryCommit DeliveryAction = "commit"
	DeliveryPush   DeliveryAction = "push"
	DeliveryMerge  DeliveryAction = "merge"
)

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
	MutatedBeforeMerge  bool
	DeleteOnly          bool
	PartialCommit       bool
	OverrideToken       string
	ConfigOverrides     []string
	ConfigEnvOverrides  map[string]string
	ConfigEnvUnset      map[string]bool
	ConfigEnvIgnoreProc bool
	ConfigEnvErr        string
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
	sess         *types.Session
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

func hasCompleteSnapshot(b *types.PassBinding) bool {
	if b == nil {
		return false
	}
	return (b.FileHashesTracked && b.DeletedFilesTracked) || b.TreeSHA != ""
}

func isBindingEligible(sess *types.Session, b *types.PassBinding, now time.Time, maxAge time.Duration) bool {
	if sess == nil || b == nil || b.GitUnavailable {
		return false
	}
	if b.BoundAt.IsZero() || now.Sub(b.BoundAt) > maxAge {
		return false
	}
	if !hasCompleteSnapshot(b) {
		return false
	}
	if !sess.MigratedFromLegacy {
		return gate.IsSupportedPolicyVersion(b.PolicyVersion) && strings.TrimSpace(b.EvidenceDigest) != ""
	}
	return b.PolicyVersion == session.LegacyPolicyVersion
}

func peelPushTargetRefSpecs(repoRoot string, gitOpts sandbox.GitRunOptions, specs []TargetRefSpec) {
	for i := range specs {
		if specs[i].Ref == "HEAD" {
			specs[i].Ref = gitResolveSymbolicHEAD(repoRoot, gitOpts)
		}
		lookup := specs[i].CommitSHA
		if lookup == "" {
			lookup = specs[i].Ref
		}
		if lookup == "" {
			continue
		}
		if peeledCommit := gitResolveCommitSHA(repoRoot, gitOpts, lookup); peeledCommit != "" {
			specs[i].CommitSHA = peeledCommit
			if peeledTree := gitResolveTreeSHA(repoRoot, gitOpts, peeledCommit); peeledTree != "" {
				specs[i].TreeSHA = peeledTree
			}
		}
	}
}

func (a *Authorizer) authorizeWithOverride(
	store *session.Store,
	req DeliveryRequest,
	resolved ResolvedGitTarget,
	normRepo, normSelectedGitDir string,
	targetSpecs []TargetRefSpec,
	pushTargetsMissingRemoteSpec bool,
	now time.Time,
) (AuthDecision, *AuthDecision) {
	fail := func(code DenialCode, reason string) (AuthDecision, *AuthDecision) {
		return AuthDecision{}, &AuthDecision{
			Allowed: false,
			Code:    code,
			Reason:  reason,
		}
	}

	authPath := strings.TrimSpace(a.overrideAuthPath)
	if authPath == "" {
		var err error
		authPath, err = session.DefaultOverrideAuthPath()
		if err != nil {
			return fail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: failed resolving human override auth path (%v).", req.Action, err))
		}
	}

	rec, err := store.VerifyHumanOverrideToken(req.OverrideToken, authPath, now)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrOverrideRevoked):
			return fail(DenialOverrideRevoked, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		case errors.Is(err, session.ErrOverrideExpired):
			return fail(DenialOverrideExpired, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		case errors.Is(err, session.ErrOverrideAuthMismatch):
			return fail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		default:
			return fail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		}
	}

	recNormWS, werr := config.NormalizeWorkspacePath(rec.WorkspacePath)
	recNormGD, gerr := config.NormalizeWorkspacePath(rec.GitDir)
	if werr != nil || gerr != nil || !equalNormalizedPaths(recNormWS, normRepo) || !equalNormalizedPaths(recNormGD, normSelectedGitDir) {
		return fail(DenialOverrideRepoMismatch, fmt.Sprintf("CrossVerify %s gate: human override %s is bound to workspace %q (git-dir=%q), not %q (git-dir=%q).",
			req.Action, rec.OverrideID, rec.WorkspacePath, rec.GitDir, normRepo, normSelectedGitDir))
	}

	if rec.Action != string(req.Action) {
		return fail(DenialOverrideActionMismatch, fmt.Sprintf("CrossVerify %s gate: human override %s is scoped to action %q and cannot authorize %q.",
			req.Action, rec.OverrideID, rec.Action, req.Action))
	}

	if req.Action == DeliveryCommit {
		stale, _ := workspaceMatchesBindingDetailed(resolved.RepoRoot, resolved.SelectedGitDir, resolved.GitOpts, rec.CommitBinding)
		if len(stale) > 0 {
			return fail(DenialOverrideSnapshotStale, fmt.Sprintf("CrossVerify commit gate: workspace changed after human override %s was issued: %s. Issue a fresh `crossverify override` or re-run crossverify.",
				rec.OverrideID, strings.Join(stale, ", ")))
		}
		if req.PartialCommit {
			return fail(DenialPartialCommit, "CrossVerify commit gate: partial-path git commit (explicit pathspecs, --only, --include, or --pathspec-from-file) is not allowed under a full-workspace commit override; stage all reviewed changes and commit the full audited set, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.")
		}
		return AuthDecision{
			Allowed:      true,
			Code:         DenialNone,
			AuditID:      rec.OverrideID,
			AuthorizedBy: "human_override",
		}, nil
	}

	if req.Action == DeliveryPush {
		if pushTargetsMissingRemoteSpec {
			return fail(DenialGitTargetError, "CrossVerify push gate: push override verification requires TargetRefSpecs with canonical RemoteRef; direct TargetRefs-only requests fail closed.")
		}
		for _, spec := range targetSpecs {
			if !session.IsValidCanonicalGitRef(spec.RemoteRef) {
				return fail(DenialGitTargetError, fmt.Sprintf("CrossVerify push gate: target ref %q is missing a valid canonical destination RemoteRef; failing closed.", spec.Ref))
			}
			specRef := spec.Ref
			if specRef == "HEAD" {
				specRef = gitResolveSymbolicHEAD(resolved.RepoRoot, resolved.GitOpts)
			}
			lookup := spec.CommitSHA
			if lookup == "" {
				lookup = specRef
			}
			commitSHA := gitResolveCommitSHA(resolved.RepoRoot, resolved.GitOpts, lookup)
			if commitSHA == "" {
				label := specRef
				if label == "" {
					label = lookup
				}
				return fail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify push gate: could not resolve target ref %q to a local commit.", label))
			}
			treeSHA := gitResolveTreeSHA(resolved.RepoRoot, resolved.GitOpts, commitSHA)
			if treeSHA == "" {
				label := specRef
				if label == "" {
					label = lookup
				}
				return fail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify push gate: could not resolve target ref %q commit %s to a tree.", label, commitSHA[:min(12, len(commitSHA))]))
			}
			shortSHA := commitSHA[:min(12, len(commitSHA))]

			matched := false
			refKnownInOverride := false
			if rec.SchemaVersion < types.CurrentOverrideRecordSchemaVersion {
				// Legacy v1 push override: allowed ONLY when provably same-ref (no empty-ref wildcard, no cross-ref).
				for _, authRef := range rec.AuthorizedRefs {
					if authRef.Ref != "" && specRef == authRef.Ref && spec.RemoteRef == authRef.Ref {
						refKnownInOverride = true
						if strings.EqualFold(authRef.CommitSHA, commitSHA) && strings.EqualFold(authRef.TreeSHA, treeSHA) {
							matched = true
							break
						}
					}
				}
			} else {
				// v2 push override: requires canonical non-empty Ref, RemoteRef, CommitSHA, TreeSHA matching on all 4 fields.
				if !session.IsValidCanonicalGitRef(specRef) {
					return fail(DenialRefMismatch, fmt.Sprintf("CrossVerify push gate: non-canonical or detached source ref (%s -> %s) cannot match v2 push override %s.", shortSHA, spec.RemoteRef, rec.OverrideID))
				}
				for _, authRef := range rec.AuthorizedRefs {
					if authRef.Ref != "" && authRef.RemoteRef != "" && specRef == authRef.Ref && spec.RemoteRef == authRef.RemoteRef {
						refKnownInOverride = true
						if strings.EqualFold(authRef.CommitSHA, commitSHA) && strings.EqualFold(authRef.TreeSHA, treeSHA) {
							matched = true
							break
						}
					}
				}
			}
			if !matched {
				label := specRef
				if label == "" {
					label = shortSHA
				}
				if refKnownInOverride {
					return fail(DenialOverrideSnapshotStale, fmt.Sprintf("CrossVerify push gate: target ref %q -> %q (%s) moved after human override %s was issued.",
						label, spec.RemoteRef, shortSHA, rec.OverrideID))
				}
				return fail(DenialRefMismatch, fmt.Sprintf("CrossVerify push gate: target ref %q -> %q (%s) is not authorized by human override %s.",
					label, spec.RemoteRef, shortSHA, rec.OverrideID))
			}
		}
		return AuthDecision{
			Allowed:      true,
			Code:         DenialNone,
			AuditID:      rec.OverrideID,
			AuthorizedBy: "human_override",
		}, nil
	}

	// DeliveryMerge override verification.
	if rec.SchemaVersion < types.CurrentOverrideRecordSchemaVersion {
		return fail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify merge gate: legacy v1 human override %s lacks target_branch binding; reissue a v2 merge override via `crossverify override --action merge`.", rec.OverrideID))
	}
	if req.MutatedBeforeMerge {
		return fail(DenialGitTargetError, "CrossVerify merge gate: chained ref-changing Git commands cannot be verified before execution because they may alter merge source refs mid-chain. Run git merge in a separate command after ref changes complete and are audited.")
	}
	var effectiveBranch string
	switch req.TargetBranchState {
	case BranchStateShellUnknown:
		return fail(DenialGitTargetError, "CrossVerify merge gate: effective destination branch cannot be proven across shell control flow or detached HEAD; failing closed.")
	case BranchStateShellKnown:
		effectiveBranch = strings.TrimSpace(req.TargetBranch)
		if !strings.HasPrefix(effectiveBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(effectiveBranch) {
			return fail(DenialGitTargetError, fmt.Sprintf("CrossVerify merge gate: invalid shell destination branch %q; failing closed.", req.TargetBranch))
		}
	case BranchStateDirectOnDisk:
		effectiveBranch = gitResolveSymbolicHEAD(resolved.RepoRoot, resolved.GitOpts)
		if !strings.HasPrefix(effectiveBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(effectiveBranch) {
			return fail(DenialGitTargetError, "CrossVerify merge gate: cannot verify merge destination branch on detached HEAD or unreadable HEAD; failing closed.")
		}
	default:
		return fail(DenialGitTargetError, "CrossVerify merge gate: unsupported target branch state; failing closed.")
	}
	if !strings.HasPrefix(rec.TargetBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(rec.TargetBranch) {
		return fail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify merge gate: override %s has invalid target_branch %q.", rec.OverrideID, rec.TargetBranch))
	}
	if effectiveBranch != rec.TargetBranch {
		return fail(DenialRefMismatch, fmt.Sprintf("CrossVerify merge gate: human override %s is bound to destination branch %q, not %q.", rec.OverrideID, rec.TargetBranch, effectiveBranch))
	}

	for _, spec := range targetSpecs {
		lookup := spec.CommitSHA
		if lookup == "" {
			lookup = spec.Ref
		}
		commitSHA := gitResolveCommitSHA(resolved.RepoRoot, resolved.GitOpts, lookup)
		if commitSHA == "" {
			label := spec.Ref
			if label == "" {
				label = lookup
			}
			return fail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify merge gate: could not resolve target ref %q to a local commit.", label))
		}
		treeSHA := gitResolveTreeSHA(resolved.RepoRoot, resolved.GitOpts, commitSHA)
		if treeSHA == "" {
			label := spec.Ref
			if label == "" {
				label = lookup
			}
			return fail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify merge gate: could not resolve target ref %q commit %s to a tree.", label, commitSHA[:min(12, len(commitSHA))]))
		}
		matched := false
		refKnownInOverride := false
		for _, authRef := range rec.AuthorizedRefs {
			if authRef.Ref == "" || authRef.Ref == spec.Ref {
				refKnownInOverride = true
			}
			if strings.EqualFold(authRef.CommitSHA, commitSHA) &&
				strings.EqualFold(authRef.TreeSHA, treeSHA) &&
				(authRef.Ref == "" || authRef.Ref == spec.Ref) {
				matched = true
				break
			}
		}
		if !matched {
			shortSHA := commitSHA[:min(12, len(commitSHA))]
			label := spec.Ref
			if label == "" {
				label = shortSHA
			}
			if refKnownInOverride {
				return fail(DenialOverrideSnapshotStale, fmt.Sprintf("CrossVerify merge gate: target ref %q (%s) moved after human override %s was issued.",
					label, shortSHA, rec.OverrideID))
			}
			return fail(DenialRefMismatch, fmt.Sprintf("CrossVerify merge gate: target ref %q (%s) is not authorized by human override %s.",
				label, shortSHA, rec.OverrideID))
		}
	}

	return AuthDecision{
		Allowed:      true,
		Code:         DenialNone,
		AuditID:      rec.OverrideID,
		AuthorizedBy: "human_override",
	}, nil
}

// AuthorizeDelivery evaluates a commit, push, or merge request fail-closed against v2
// PassBinding, HumanApproval.Binding, and HumanOverride records loaded via session.Store.
func (a *Authorizer) AuthorizeDelivery(req DeliveryRequest) AuthDecision {
	dec := a.authorizeDelivery(req)
	if dec.Reason != "" {
		dec.Reason = RedactSensitiveTokens(dec.Reason)
	}
	return dec
}

func (a *Authorizer) authorizeDelivery(req DeliveryRequest) AuthDecision {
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

	resolved := resolveRepoContext(GitTargetOptions{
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
	if resolved.ResolutionErr != "" {
		return AuthDecision{Allowed: false, Code: DenialGitTargetError, Reason: resolved.ResolutionErr}
	}
	if req.Action == DeliveryMerge && req.MutatedBeforeMerge {
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  "CrossVerify merge gate: chained ref-changing Git commands cannot be verified before execution because they may alter merge source refs mid-chain. Run git merge in a separate command after ref changes complete and are audited.",
		}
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

	sessions, lerr := store.ListSessions()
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

	maxAge := maxAgeDuration()
	var candidates []authCandidate
	sawGitUnavailable := false
	gitUnavailAuditID := ""
	var gitUnavailAt time.Time

	recordGitUnavail := func(auditID string, ts time.Time) {
		if ts.IsZero() || now.Sub(ts) > maxAge {
			return
		}
		if !sawGitUnavailable || ts.After(gitUnavailAt) {
			sawGitUnavailable = true
			gitUnavailAuditID = auditID
			gitUnavailAt = ts
		}
	}

	for _, sess := range sessions {
		if sess == nil || sess.AuditType != types.AuditCodeDelivery {
			continue
		}
		sessNorm, werr := config.NormalizeWorkspacePath(sess.WorkspacePath)
		if werr != nil || !equalNormalizedPaths(sessNorm, normRepo) {
			continue
		}
		if normSelectedGitDir != "" {
			sessGitDir := resolveGitDirWithOptions(sess.WorkspacePath, sandbox.GitRunOptions{})
			sessGitNorm, gerr := config.NormalizeWorkspacePath(sessGitDir)
			if gerr != nil || !equalNormalizedPaths(sessGitNorm, normSelectedGitDir) {
				continue
			}
		}

		// Authority 1: Automated PASS binding.
		if sess.Status == types.JobCompleted && sess.LatestVerdict == types.VerdictPass {
			if sess.VerifiedGitUnavailable || (sess.PassBinding != nil && sess.PassBinding.GitUnavailable) {
				ts := sess.UpdatedAt
				if sess.PassBinding != nil && !sess.PassBinding.BoundAt.IsZero() {
					ts = sess.PassBinding.BoundAt
				}
				recordGitUnavail(sess.AuditID, ts)
			} else if isBindingEligible(sess, sess.PassBinding, now, maxAge) {
				candidates = append(candidates, authCandidate{
					sess:         sess,
					binding:      sess.PassBinding,
					authorizedBy: "pass_binding",
					boundAt:      sess.PassBinding.BoundAt,
				})
			}
		}

		// Authority 2: Human TTY approval binding (evaluated independently of PassBinding).
		if sess.Status != types.JobRunning && sess.HumanApproval != nil &&
			sess.HumanApproval.ApprovedByTTY && strings.TrimSpace(sess.HumanApproval.Reason) != "" &&
			sess.HumanApproval.Binding != nil {
			hb := sess.HumanApproval.Binding
			if hb.GitUnavailable {
				recordGitUnavail(sess.AuditID, hb.BoundAt)
			} else if isBindingEligible(sess, hb, now, maxAge) {
				candidates = append(candidates, authCandidate{
					sess:         sess,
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
		if candidates[i].sess.AuditID != candidates[j].sess.AuditID {
			return candidates[i].sess.AuditID > candidates[j].sess.AuditID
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
		return AuthDecision{
			Allowed: false,
			Code:    DenialNoValidPass,
			Reason:  fmt.Sprintf("CrossVerify gate: no recent valid v2 PASS audit or human terminal approval (within %dm) found for %s (git-dir=%s). Run crossverify (verify_start), or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", int(maxAge.Minutes()), normRepo, normSelectedGitDir),
		}
	}

	if req.Action == DeliveryCommit {
		var firstAuditID string
		var firstStale []string
		var firstCode DenialCode
		for _, cand := range candidates {
			stale, staleCode := workspaceMatchesBindingDetailed(resolved.RepoRoot, resolved.SelectedGitDir, resolved.GitOpts, cand.binding)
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
					AuditID:      cand.sess.AuditID,
					AuthorizedBy: cand.authorizedBy,
				}
			}
			if firstAuditID == "" {
				firstAuditID = cand.sess.AuditID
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
				lastAuditID = cand.sess.AuditID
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

func gitResolveCommitSHA(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitResolveTreeSHA(repoRoot string, gitOpts sandbox.GitRunOptions, commitOrRef string) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", commitOrRef+"^{tree}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitCommitPathModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, commitSHA, relSlash string) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "ls-tree", "-z", commitSHA, "--", relSlash)
	if err != nil || code != 0 || len(out) == 0 {
		return ""
	}
	for _, rec := range bytes.Split([]byte(out), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 {
			continue
		}
		if filepath.ToSlash(string(rec[tab+1:])) != relSlash {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) >= 3 {
			return meta[0] + ":" + meta[2]
		}
	}
	return ""
}

// commitMatchesBinding verifies whether targetCommitSHA's exact Git tree matches
// a PassBinding snapshot (including the commit produced immediately after a pre_commit PASS).
func commitMatchesBinding(repoRoot string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding, targetCommitSHA string) bool {
	if binding == nil || binding.GitUnavailable || targetCommitSHA == "" || !hasCompleteSnapshot(binding) {
		return false
	}
	targetTree := gitResolveTreeSHA(repoRoot, gitOpts, targetCommitSHA)
	if targetTree == "" {
		return false
	}

	// Clean-tree reviewed snapshot (committed or clean pre_commit): match tree/commit directly.
	if len(binding.FileHashes) == 0 && len(binding.DeletedFiles) == 0 {
		if binding.TreeSHA != "" {
			return targetTree == binding.TreeSHA
		}
		if binding.HeadSHA != "" {
			if targetCommitSHA == binding.HeadSHA {
				return true
			}
			if reviewedTree := gitResolveTreeSHA(repoRoot, gitOpts, binding.HeadSHA); reviewedTree != "" && reviewedTree == targetTree {
				return true
			}
		}
		return false
	}

	// Pre-commit dirty/staged reviewed snapshot: both FileHashesTracked and DeletedFilesTracked are required.
	if !binding.FileHashesTracked || !binding.DeletedFilesTracked {
		return false
	}
	verifiedDeleted := map[string]bool{}
	for _, p := range binding.DeletedFiles {
		if p != "" {
			verifiedDeleted[filepath.ToSlash(p)] = true
		}
	}
	var filemodeChecked bool
	var useFilemode bool
	matchesExpectedFile := func(path, actualSig string) bool {
		if expStaged, ok := binding.StagedFileHashes[path]; ok && expStaged != "" {
			return actualSig == expStaged
		}
		exp, ok := binding.FileHashes[path]
		if !ok || exp == "" {
			return false
		}
		if actualSig == exp {
			return true
		}
		colon := strings.IndexByte(actualSig, ':')
		if colon <= 0 || colon+1 >= len(actualSig) {
			return false
		}
		commitMode, commitOID := actualSig[:colon], actualSig[colon+1:]
		if checkGitFilterAttrAtCommit(repoRoot, gitOpts, targetCommitSHA, path) != "lfs" {
			return false
		}
		if !filemodeChecked {
			useFilemode = gitUseFilemode(repoRoot, gitOpts)
			filemodeChecked = true
		}
		return verifyLFSPointerAgainstWorkingTree(repoRoot, gitOpts, path, commitMode, commitOID, exp, useFilemode)
	}

	matchedFiles := map[string]bool{}
	matchedDeleted := map[string]bool{}
	if binding.HeadSHA == "" {
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "ls-tree", "-r", "-z", targetCommitSHA)
		if err != nil || code != 0 {
			return false
		}
		for _, rec := range bytes.Split([]byte(out), []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			tab := bytes.IndexByte(rec, '\t')
			if tab <= 0 {
				return false
			}
			meta := strings.Fields(string(rec[:tab]))
			if len(meta) < 3 {
				return false
			}
			p := filepath.ToSlash(string(rec[tab+1:]))
			if !matchesExpectedFile(p, meta[0]+":"+meta[2]) {
				return false
			}
			matchedFiles[p] = true
		}
	} else {
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "diff-tree", "-r", "--raw", "--no-renames", "-z", binding.HeadSHA, targetCommitSHA)
		if err != nil || code != 0 {
			return false
		}
		parts := bytes.Split([]byte(out), []byte{0})
		for i := 0; i+1 < len(parts); i += 2 {
			if len(parts[i]) == 0 {
				continue
			}
			meta := strings.Fields(strings.TrimPrefix(string(parts[i]), ":"))
			if len(meta) < 5 {
				return false
			}
			dstMode, dstOID, status := meta[1], meta[3], meta[4]
			p := filepath.ToSlash(string(parts[i+1]))
			if strings.HasPrefix(status, "D") {
				if !verifiedDeleted[p] {
					return false
				}
				matchedDeleted[p] = true
			} else {
				if !matchesExpectedFile(p, dstMode+":"+dstOID) {
					return false
				}
				matchedFiles[p] = true
			}
		}
	}

	for p := range binding.FileHashes {
		if matchedFiles[p] {
			continue
		}
		actualSig := gitCommitPathModeAndOID(repoRoot, gitOpts, targetCommitSHA, p)
		if actualSig == "" || !matchesExpectedFile(p, actualSig) {
			return false
		}
	}
	for p := range verifiedDeleted {
		if matchedDeleted[p] {
			continue
		}
		if gitCommitPathModeAndOID(repoRoot, gitOpts, targetCommitSHA, p) != "" {
			return false
		}
	}
	return true
}

func gitStagedModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash string) (mode, oid string) {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "ls-files", "--stage", "-z", "--", relSlash)
	if err != nil || code != 0 {
		return "", ""
	}
	for _, rec := range bytes.Split([]byte(out), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 {
			continue
		}
		pathPart := filepath.ToSlash(string(rec[tab+1:]))
		if pathPart != relSlash {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) >= 3 && meta[2] == "0" {
			return meta[0], meta[1]
		}
	}
	return "", ""
}

func gitUseFilemode(repoRoot string, gitOpts sandbox.GitRunOptions) bool {
	use := runtime.GOOS != "windows"
	if out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "config", "--bool", "core.filemode"); err == nil && code == 0 {
		switch strings.ToLower(strings.TrimSpace(out)) {
		case "true":
			return true
		case "false":
			return false
		}
	}
	return use
}

func gitCurrentHeadFullSHA(repoRoot string, gitOpts sandbox.GitRunOptions) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitWorkingTreeModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash string, useFilemode bool) string {
	full := filepath.Join(repoRoot, filepath.FromSlash(relSlash))
	info, err := os.Lstat(full)
	if err != nil {
		return ""
	}
	if info.IsDir() {
		if sm, _ := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm == "160000" {
			if subHead := gitCurrentHeadFullSHA(full, sandbox.GitRunOptions{}); subHead != "" {
				return "160000:" + subHead
			}
		}
		return ""
	}
	var gm string
	if info.Mode()&os.ModeSymlink != 0 {
		gm = "120000"
		target, rerr := os.Readlink(full)
		if rerr != nil {
			return ""
		}
		out, _, code, cerr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, []byte(target), "hash-object", "--stdin")
		if cerr != nil || code != 0 {
			return ""
		}
		oid := strings.TrimSpace(out)
		if oid == "" {
			return ""
		}
		return gm + ":" + oid
	}
	if useFilemode {
		if info.Mode()&0o111 != 0 {
			gm = "100755"
		} else {
			gm = "100644"
		}
	} else {
		if sm, _ := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm != "" {
			gm = sm
		} else {
			gm = "100644"
		}
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "hash-object", "--", relSlash)
	if err != nil || code != 0 {
		return ""
	}
	oid := strings.TrimSpace(out)
	if oid == "" {
		return ""
	}
	return gm + ":" + oid
}

// checkGitFilterAttrAtCommit queries `.gitattributes` `filter` at commitSHA via --source
// without ever executing repository clean/smudge filters. Fails closed to "" on error.
func checkGitFilterAttrAtCommit(repoRoot string, gitOpts sandbox.GitRunOptions, commitSHA, relSlash string) string {
	if commitSHA == "" || relSlash == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "check-attr", "--source", commitSHA, "filter", "-z", "--", relSlash)
	if err != nil || code != 0 {
		return ""
	}
	parts := bytes.Split([]byte(out), []byte{0})
	if len(parts) < 3 || string(parts[1]) != "filter" {
		return ""
	}
	return string(parts[2])
}

// verifyLFSPointerAgainstWorkingTree cryptographically verifies an LFS pointer object in Git
// against the live hydrated working-tree file without ever executing filter.lfs.clean (F-004/F-006).
func verifyLFSPointerAgainstWorkingTree(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, ptrMode, ptrOID, expectedSig string, useFilemode bool) bool {
	if ptrMode == "" || ptrOID == "" {
		return false
	}
	if expectedSig != "" {
		colon := strings.IndexByte(expectedSig, ':')
		if colon <= 0 || ptrMode != expectedSig[:colon] {
			return false
		}
	}
	sizeOut, _, sCode, sErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "cat-file", "-s", ptrOID)
	if sErr != nil || sCode != 0 {
		return false
	}
	blobSize, perr := strconv.ParseInt(strings.TrimSpace(sizeOut), 10, 64)
	if perr != nil || blobSize <= 0 || blobSize > 1024 {
		return false
	}
	blobOut, _, bCode, bErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "cat-file", "blob", ptrOID)
	if bErr != nil || bCode != 0 {
		return false
	}
	ptrSHA256, ptrSize, ok := sandbox.ParseGitLFSPointer([]byte(blobOut))
	if !ok {
		return false
	}
	wtSig, wtSHA256, wtSize, ok := sandbox.HashWorkingTreeFileForHook(context.Background(), repoRoot, gitOpts, relSlash, useFilemode, ptrMode)
	if !ok {
		return false
	}
	if (expectedSig != "" && wtSig != expectedSig) || wtSHA256 != ptrSHA256 || wtSize != ptrSize {
		return false
	}
	return true
}

// isVerifiedGitLFSMatch cryptographically verifies a Git LFS pointer blob in the index against
// the live hydrated working-tree file in pure Go without ever executing filter.lfs.clean (F-004).
func isVerifiedGitLFSMatch(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, expectedSig string, useFilemode bool) (matched bool, filterAttr string) {
	filterAttr = sandbox.CheckGitFilterAttr(context.Background(), repoRoot, gitOpts, relSlash)
	if filterAttr != "lfs" {
		return false, filterAttr
	}
	idxMode, idxOID := gitStagedModeAndOID(repoRoot, gitOpts, relSlash)
	return verifyLFSPointerAgainstWorkingTree(repoRoot, gitOpts, relSlash, idxMode, idxOID, expectedSig, useFilemode), filterAttr
}

// isVerifiedFilteredStagedMatch verifies a staged non-LFS clean-filtered file against BOTH its
// audited working-tree fingerprint and its audited staged index fingerprint without executing clean filters.
func isVerifiedFilteredStagedMatch(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, expectedWTSig, expectedStagedSig string, useFilemode bool) (matched bool, filterAttr string) {
	filterAttr = sandbox.CheckGitFilterAttr(context.Background(), repoRoot, gitOpts, relSlash)
	if filterAttr == "" || filterAttr == "unspecified" || filterAttr == "unset" || filterAttr == "lfs" {
		return false, filterAttr
	}
	if expectedWTSig == "" || expectedStagedSig == "" {
		return false, filterAttr
	}
	idxMode, idxOID := gitStagedModeAndOID(repoRoot, gitOpts, relSlash)
	if idxMode == "" || idxOID == "" || idxMode+":"+idxOID != expectedStagedSig {
		return false, filterAttr
	}
	wtSig := gitWorkingTreeModeAndOID(repoRoot, gitOpts, relSlash, useFilemode)
	if wtSig == "" || wtSig != expectedWTSig {
		return false, filterAttr
	}
	return true, filterAttr
}

// verifyStagedFilteredEntry unifies LFS pointer and non-LFS clean-filter verification for staged files
// (both clean-staged and index/worktree-diverged porcelain states) without executing repository filters.
func verifyStagedFilteredEntry(repoRoot string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding, relSlash, expectedSig string, useFilemode bool) (matched bool, errMsg string) {
	lfsOK, filterAttr := isVerifiedGitLFSMatch(repoRoot, gitOpts, relSlash, expectedSig, useFilemode)
	if lfsOK {
		return true, ""
	}
	if filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" && filterAttr != "lfs" {
		expectedStaged := binding.StagedFileHashes[relSlash]
		if filteredOK, _ := isVerifiedFilteredStagedMatch(repoRoot, gitOpts, relSlash, expectedSig, expectedStaged, useFilemode); filteredOK {
			return true, ""
		}
		if expectedStaged == "" {
			return false, fmt.Sprintf("%s (content-transforming clean filter %q produced a staged blob not yet audited; keep it staged and re-run crossverify so the staged blob is verified)", relSlash, filterAttr)
		}
		return false, relSlash + " (content or mode differs from verified review)"
	}
	return false, ""
}

// workspaceMatchesBinding compares the live Git HEAD, index, and working tree strictly against
// binding's cryptographic snapshot with zero filesystem mtime fallback.
func workspaceMatchesBinding(repoRoot, selectedGitDir string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding) []string {
	stale, _ := workspaceMatchesBindingDetailed(repoRoot, selectedGitDir, gitOpts, binding)
	return stale
}

func workspaceMatchesBindingDetailed(repoRoot, selectedGitDir string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding) ([]string, DenialCode) {
	_ = selectedGitDir
	if binding == nil || binding.GitUnavailable || !hasCompleteSnapshot(binding) {
		return []string{"<incomplete binding snapshot>"}, DenialSnapshotMismatch
	}

	hasFullTracked := binding.FileHashesTracked && binding.DeletedFilesTracked
	if !hasFullTracked {
		// Legacy clean-tree snapshot with TreeSHA only: HEAD tree must match TreeSHA and status must be clean.
		curTree := gitResolveTreeSHA(repoRoot, gitOpts, "HEAD")
		if curTree == "" || curTree != binding.TreeSHA {
			return []string{"HEAD (tree changed after verified review)"}, DenialSnapshotMismatch
		}
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
		if err != nil || code != 0 {
			return []string{"<git status unavailable>"}, DenialGitTargetError
		}
		var stale []string
		firstCode := DenialNone
		addLegacy := func(msg string, dc DenialCode) {
			if firstCode == DenialNone {
				firstCode = dc
			}
			stale = append(stale, msg)
		}
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			statusCode, _, rel, ok := sandbox.ParseGitPorcelainLine(line)
			if !ok || rel == "" {
				continue
			}
			relSlash := filepath.ToSlash(rel)
			if statusCode[0] == 'D' || statusCode[1] == 'D' {
				addLegacy(relSlash+" (deleted)", DenialFileDeleted)
			} else if statusCode[0] != ' ' && statusCode[0] != '?' && statusCode[1] != ' ' {
				addLegacy(relSlash+" (index/worktree diverged)", DenialIndexWorktreeDiverged)
			} else {
				addLegacy(relSlash+" (content or mode differs from verified review)", DenialSnapshotMismatch)
			}
			if len(stale) >= 5 {
				break
			}
		}
		if len(stale) == 0 && strings.TrimSpace(out) != "" {
			return []string{"<unreviewed workspace changes>"}, DenialSnapshotMismatch
		}
		return stale, firstCode
	}

	curHead := gitCurrentHeadFullSHA(repoRoot, gitOpts)
	if curHead != binding.HeadSHA {
		return []string{"HEAD (commit/branch changed after verified review)"}, DenialSnapshotMismatch
	}

	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
	if err != nil || code != 0 {
		return []string{"<git status unavailable>"}, DenialGitTargetError
	}

	verifiedDeleted := map[string]bool{}
	for _, p := range binding.DeletedFiles {
		if p != "" {
			verifiedDeleted[filepath.ToSlash(p)] = true
		}
	}
	useFilemode := gitUseFilemode(repoRoot, gitOpts)

	var stale []string
	firstCode := DenialNone
	addStale := func(msg string, dc DenialCode) bool {
		if firstCode == DenialNone {
			firstCode = dc
		}
		stale = append(stale, msg)
		return len(stale) >= 5
	}
	seenCurrentHashes := map[string]bool{}
	seenStagedHashes := map[string]bool{}
	seenCurrentDeleted := map[string]bool{}
	seenStagedDeleted := map[string]bool{}

	verifyStagedRenameSource := func(oldPath string) (staleAdded bool, hitLimit bool) {
		oldSlash := filepath.ToSlash(oldPath)
		seenCurrentDeleted[oldSlash] = true
		seenStagedDeleted[oldSlash] = true
		if !verifiedDeleted[oldSlash] {
			return true, addStale(oldSlash+" (renamed/deleted without review)", DenialRenameUnreviewed)
		}
		return false, false
	}

	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		statusCode, oldPath, rel, ok := sandbox.ParseGitPorcelainLine(line)
		if !ok || rel == "" {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		full := filepath.Join(repoRoot, filepath.FromSlash(relSlash))

		isStaged := statusCode[0] != ' ' && statusCode[0] != '?'
		if isStaged && statusCode[1] != ' ' {
			if statusCode[0] != 'D' && statusCode[1] != 'D' && statusCode[0] != 'U' && statusCode[1] != 'U' {
				if expectedSig, exists := binding.FileHashes[relSlash]; exists && expectedSig != "" {
					matched, filtErr := verifyStagedFilteredEntry(repoRoot, gitOpts, binding, relSlash, expectedSig, useFilemode)
					if matched {
						if statusCode[0] == 'R' && oldPath != "" {
							staleAdded, hitLimit := verifyStagedRenameSource(oldPath)
							if hitLimit {
								break
							}
							if staleAdded {
								continue
							}
						}
						seenCurrentHashes[relSlash] = true
						seenStagedHashes[relSlash] = true
						continue
					}
					if filtErr != "" && strings.Contains(filtErr, "content-transforming clean filter") {
						if addStale(filtErr, DenialSnapshotMismatch) {
							break
						}
						continue
					}
				}
			}
			if addStale(relSlash+" (index/worktree diverged)", DenialIndexWorktreeDiverged) {
				break
			}
			continue
		}

		if statusCode[0] == 'R' && oldPath != "" {
			staleAdded, hitLimit := verifyStagedRenameSource(oldPath)
			if hitLimit {
				break
			}
			if staleAdded {
				continue
			}
		}

		if statusCode[0] == 'D' || statusCode[1] == 'D' {
			seenCurrentDeleted[relSlash] = true
			if statusCode[0] == 'D' {
				seenStagedDeleted[relSlash] = true
			}
			if !verifiedDeleted[relSlash] {
				if addStale(relSlash+" (deleted)", DenialFileDeleted) {
					break
				}
			}
			continue
		}

		expectedSig, exists := binding.FileHashes[relSlash]
		if isStaged {
			var actualSig string
			if sm, soid := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm != "" && soid != "" {
				actualSig = sm + ":" + soid
			}
			if exists && expectedSig != "" && actualSig != "" && actualSig == expectedSig {
				seenCurrentHashes[relSlash] = true
				seenStagedHashes[relSlash] = true
			} else if exists && expectedSig != "" {
				matched, filtErr := verifyStagedFilteredEntry(repoRoot, gitOpts, binding, relSlash, expectedSig, useFilemode)
				if matched {
					seenCurrentHashes[relSlash] = true
					seenStagedHashes[relSlash] = true
				} else if filtErr != "" {
					if addStale(filtErr, DenialSnapshotMismatch) {
						break
					}
				} else if addStale(relSlash+" (content or mode differs from verified review)", DenialSnapshotMismatch) {
					break
				}
			} else if addStale(relSlash+" (content or mode differs from verified review)", DenialSnapshotMismatch) {
				break
			}
		} else {
			if statusCode == " M" {
				if matched, _ := isVerifiedGitLFSMatch(repoRoot, gitOpts, relSlash, expectedSig, useFilemode); matched {
					if exists {
						seenCurrentHashes[relSlash] = true
						seenStagedHashes[relSlash] = true
					}
					continue
				}
			}
			actualSig := gitWorkingTreeModeAndOID(repoRoot, gitOpts, relSlash, useFilemode)
			if actualSig == "" {
				if linfo, lerr := os.Lstat(full); lerr != nil || linfo.IsDir() {
					continue
				}
			}
			if !exists || expectedSig == "" || actualSig == "" || actualSig != expectedSig {
				if addStale(relSlash+" (content or mode differs from verified review)", DenialSnapshotMismatch) {
					break
				}
			} else {
				seenCurrentHashes[relSlash] = true
			}
		}
	}

	if len(stale) < 5 {
		reviewedPaths := make([]string, 0, len(binding.FileHashes))
		for p := range binding.FileHashes {
			reviewedPaths = append(reviewedPaths, p)
		}
		sort.Strings(reviewedPaths)
		for _, p := range reviewedPaths {
			if seenStagedHashes[p] {
				continue
			}
			if verifiedDeleted[p] && seenStagedDeleted[p] && seenCurrentHashes[p] {
				continue
			}
			if seenCurrentHashes[p] {
				if addStale(p+" (reviewed change is unstaged; stage all reviewed changes before committing)", DenialReviewedChangeUnstaged) {
					break
				}
			} else {
				if addStale(p+" (reviewed change dropped after PASS)", DenialReviewedChangeDropped) {
					break
				}
			}
		}
	}

	if len(stale) < 5 {
		reviewedDels := make([]string, 0, len(verifiedDeleted))
		for p := range verifiedDeleted {
			reviewedDels = append(reviewedDels, p)
		}
		sort.Strings(reviewedDels)
		for _, p := range reviewedDels {
			if seenStagedDeleted[p] {
				continue
			}
			if seenCurrentDeleted[p] {
				if addStale(p+" (reviewed deletion is unstaged; stage all reviewed deletions before committing)", DenialReviewedChangeUnstaged) {
					break
				}
			} else {
				if addStale(p+" (reviewed deletion reverted after PASS)", DenialReviewedChangeDropped) {
					break
				}
			}
		}
	}

	return stale, firstCode
}
