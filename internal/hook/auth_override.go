package hook

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func overrideFail(code DenialCode, reason string) (AuthDecision, *AuthDecision) {
	return AuthDecision{}, &AuthDecision{
		Allowed: false,
		Code:    code,
		Reason:  reason,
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
	authPath := strings.TrimSpace(a.overrideAuthPath)
	if authPath == "" {
		var err error
		authPath, err = session.DefaultOverrideAuthPath()
		if err != nil {
			return overrideFail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: failed resolving human override auth path (%v).", req.Action, err))
		}
	}

	rec, err := store.VerifyHumanOverrideToken(req.OverrideToken, authPath, now)
	if err != nil {
		switch {
		case errors.Is(err, session.ErrOverrideRevoked):
			return overrideFail(DenialOverrideRevoked, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		case errors.Is(err, session.ErrOverrideExpired):
			return overrideFail(DenialOverrideExpired, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		case errors.Is(err, session.ErrOverrideAuthMismatch):
			return overrideFail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		default:
			return overrideFail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		}
	}

	recNormWS, werr := config.NormalizeWorkspacePath(rec.WorkspacePath)
	recNormGD, gerr := config.NormalizeWorkspacePath(rec.GitDir)
	if werr != nil || gerr != nil || !equalNormalizedPaths(recNormWS, normRepo) || !equalNormalizedPaths(recNormGD, normSelectedGitDir) {
		return overrideFail(DenialOverrideRepoMismatch, fmt.Sprintf("CrossVerify %s gate: human override %s is bound to workspace %q (git-dir=%q), not %q (git-dir=%q).",
			req.Action, rec.OverrideID, rec.WorkspacePath, rec.GitDir, normRepo, normSelectedGitDir))
	}

	if err := session.ValidateHumanOverrideRecordForAction(rec, string(req.Action)); err != nil {
		if errors.Is(err, session.ErrOverrideActionMismatch) {
			return overrideFail(DenialOverrideActionMismatch, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
		}
		return overrideFail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify %s gate: %v.", req.Action, err))
	}

	switch req.Action {
	case DeliveryCommit:
		return verifyCommitOverride(req, resolved, rec.OverrideID, rec.CommitBinding)
	case DeliveryPush:
		if req.MutatedBeforePush {
			d := chainedMutationDenial(DeliveryPush)
			return AuthDecision{}, &d
		}
		return verifyPushOverride(resolved, rec.OverrideID, targetSpecs, pushTargetsMissingRemoteSpec, func(sourceRef, remoteRef, commitSHA, treeSHA string) (bool, bool) {
			return session.MatchHumanOverridePushRef(rec, sourceRef, remoteRef, commitSHA, treeSHA)
		})
	default:
		if req.MutatedBeforeMerge {
			d := chainedMutationDenial(DeliveryMerge)
			return AuthDecision{}, &d
		}
		authRefs := make([]TargetRefSpec, 0, len(rec.AuthorizedRefs))
		for _, ar := range rec.AuthorizedRefs {
			if ar.IsDelete {
				continue
			}
			authRefs = append(authRefs, TargetRefSpec{
				Ref:       ar.Ref,
				CommitSHA: ar.CommitSHA,
				TreeSHA:   ar.TreeSHA,
			})
		}
		return verifyMergeOverride(req, resolved, rec.OverrideID, rec.TargetBranch, authRefs, targetSpecs)
	}
}

func verifyCommitOverride(req DeliveryRequest, resolved ResolvedGitTarget, overrideID string, commitBinding *types.PassBinding) (AuthDecision, *AuthDecision) {
	stale, _ := workspaceMatchesBindingDetailedWithOptions(resolved.RepoRoot, resolved.SelectedGitDir, resolved.GitOpts, commitBinding, req.AutoStageAll && !req.PartialCommit)
	if len(stale) > 0 {
		return overrideFail(DenialOverrideSnapshotStale, fmt.Sprintf("CrossVerify commit gate: workspace changed after human override %s was issued: %s. Issue a fresh `crossverify override` or re-run crossverify.",
			overrideID, strings.Join(stale, ", ")))
	}
	if req.PartialCommit {
		return overrideFail(DenialPartialCommit, "CrossVerify commit gate: partial-path git commit (explicit pathspecs, --only, --include, or --pathspec-from-file) is not allowed under a full-workspace commit override; stage all reviewed changes and commit the full audited set, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.")
	}
	return AuthDecision{
		Allowed:      true,
		Code:         DenialNone,
		AuditID:      overrideID,
		AuthorizedBy: "human_override",
	}, nil
}

func verifyPushOverride(
	resolved ResolvedGitTarget,
	overrideID string,
	targetSpecs []TargetRefSpec,
	pushTargetsMissingRemoteSpec bool,
	matchPushRef func(sourceRef, remoteRef, commitSHA, treeSHA string) (refKnown bool, matched bool),
) (AuthDecision, *AuthDecision) {
	if pushTargetsMissingRemoteSpec {
		return overrideFail(DenialGitTargetError, "CrossVerify push gate: push override verification requires TargetRefSpecs with canonical RemoteRef; direct TargetRefs-only requests fail closed.")
	}
	for _, spec := range targetSpecs {
		if !session.IsValidCanonicalGitRef(spec.RemoteRef) {
			return overrideFail(DenialGitTargetError, fmt.Sprintf("CrossVerify push gate: target ref %q is missing a valid canonical destination RemoteRef; failing closed.", spec.Ref))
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
			return overrideFail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify push gate: could not resolve target ref %q to a local commit.", label))
		}
		treeSHA := gitResolveTreeSHA(resolved.RepoRoot, resolved.GitOpts, commitSHA)
		if treeSHA == "" {
			label := specRef
			if label == "" {
				label = lookup
			}
			return overrideFail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify push gate: could not resolve target ref %q commit %s to a tree.", label, commitSHA[:min(12, len(commitSHA))]))
		}
		shortSHA := commitSHA[:min(12, len(commitSHA))]

		refKnownInOverride, matched := matchPushRef(specRef, spec.RemoteRef, commitSHA, treeSHA)
		if !matched {
			label := specRef
			if label == "" {
				label = shortSHA
			}
			if refKnownInOverride {
				return overrideFail(DenialOverrideSnapshotStale, fmt.Sprintf("CrossVerify push gate: target ref %q -> %q (%s) moved after human override %s was issued.",
					label, spec.RemoteRef, shortSHA, overrideID))
			}
			return overrideFail(DenialRefMismatch, fmt.Sprintf("CrossVerify push gate: target ref %q -> %q (%s) is not authorized by human override %s.",
				label, spec.RemoteRef, shortSHA, overrideID))
		}
	}
	return AuthDecision{
		Allowed:      true,
		Code:         DenialNone,
		AuditID:      overrideID,
		AuthorizedBy: "human_override",
	}, nil
}

func verifyMergeOverride(
	req DeliveryRequest,
	resolved ResolvedGitTarget,
	overrideID string,
	recTargetBranch string,
	authorizedRefs []TargetRefSpec,
	targetSpecs []TargetRefSpec,
) (AuthDecision, *AuthDecision) {
	var effectiveBranch string
	switch req.TargetBranchState {
	case BranchStateShellUnknown:
		return overrideFail(DenialGitTargetError, "CrossVerify merge gate: effective destination branch cannot be proven across shell control flow or detached HEAD; failing closed.")
	case BranchStateShellKnown:
		effectiveBranch = strings.TrimSpace(req.TargetBranch)
		if !strings.HasPrefix(effectiveBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(effectiveBranch) {
			return overrideFail(DenialGitTargetError, fmt.Sprintf("CrossVerify merge gate: invalid shell destination branch %q; failing closed.", req.TargetBranch))
		}
	case BranchStateDirectOnDisk:
		effectiveBranch = gitResolveSymbolicHEAD(resolved.RepoRoot, resolved.GitOpts)
		if !strings.HasPrefix(effectiveBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(effectiveBranch) {
			return overrideFail(DenialGitTargetError, "CrossVerify merge gate: cannot verify merge destination branch on detached HEAD or unreadable HEAD; failing closed.")
		}
	default:
		return overrideFail(DenialGitTargetError, "CrossVerify merge gate: unsupported target branch state; failing closed.")
	}
	if !strings.HasPrefix(recTargetBranch, "refs/heads/") || !session.IsValidCanonicalGitRef(recTargetBranch) {
		return overrideFail(DenialOverrideInvalid, fmt.Sprintf("CrossVerify merge gate: override %s has invalid target_branch %q.", overrideID, recTargetBranch))
	}
	if effectiveBranch != recTargetBranch {
		return overrideFail(DenialRefMismatch, fmt.Sprintf("CrossVerify merge gate: human override %s is bound to destination branch %q, not %q.", overrideID, recTargetBranch, effectiveBranch))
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
			return overrideFail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify merge gate: could not resolve target ref %q to a local commit.", label))
		}
		treeSHA := gitResolveTreeSHA(resolved.RepoRoot, resolved.GitOpts, commitSHA)
		if treeSHA == "" {
			label := spec.Ref
			if label == "" {
				label = lookup
			}
			return overrideFail(DenialRefUnresolvable, fmt.Sprintf("CrossVerify merge gate: could not resolve target ref %q commit %s to a tree.", label, commitSHA[:min(12, len(commitSHA))]))
		}
		matched := false
		refKnownInOverride := false
		for _, authRef := range authorizedRefs {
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
				return overrideFail(DenialOverrideSnapshotStale, fmt.Sprintf("CrossVerify merge gate: target ref %q (%s) moved after human override %s was issued.",
					label, shortSHA, overrideID))
			}
			return overrideFail(DenialRefMismatch, fmt.Sprintf("CrossVerify merge gate: target ref %q (%s) is not authorized by human override %s.",
				label, shortSHA, overrideID))
		}
	}

	return AuthDecision{
		Allowed:      true,
		Code:         DenialNone,
		AuditID:      overrideID,
		AuthorizedBy: "human_override",
	}, nil
}

func (a *Authorizer) authorizeDeletedPushRefs(
	resolved ResolvedGitTarget,
	gatedDeleted []TargetRefSpec,
	deleteProtected bool,
	overrideToken string,
	requireConditionalLease bool,
	now time.Time,
) AuthDecision {
	if len(gatedDeleted) == 0 {
		return AuthDecision{Allowed: true, Code: DenialNone}
	}
	names := make([]string, 0, len(gatedDeleted))
	for _, d := range gatedDeleted {
		names = append(names, d.RemoteRef)
	}
	if strings.TrimSpace(overrideToken) == "" {
		if deleteProtected {
			return AuthDecision{
				Allowed: false,
				Code:    DenialNoValidPass,
				Reason:  fmt.Sprintf("CrossVerify push gate: deleting protected ref(s) (%s) is blocked by git_policy. Obtain a human terminal override via `crossverify override` or delete the ref directly outside agent automation.", strings.Join(names, ", ")),
			}
		}
		return AuthDecision{
			Allowed: false,
			Code:    DenialNoValidPass,
			Reason:  fmt.Sprintf("CrossVerify push gate: deleting remote ref(s) (%s) is blocked by git_policy (gate_non_protected_deletes). Obtain a human terminal override via `crossverify override`.", strings.Join(names, ", ")),
		}
	}

	normRepo, err := config.NormalizeWorkspacePath(resolved.RepoRoot)
	if err != nil {
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  fmt.Sprintf("CrossVerify push gate: could not normalize workspace path %q: %v", resolved.RepoRoot, err),
		}
	}
	normSelectedGitDir := ""
	if resolved.SelectedGitDir != "" {
		ng, gerr := config.NormalizeWorkspacePath(resolved.SelectedGitDir)
		if gerr != nil {
			return AuthDecision{
				Allowed: false,
				Code:    DenialGitTargetError,
				Reason:  fmt.Sprintf("CrossVerify push gate: could not normalize selected Git directory %q: %v", resolved.SelectedGitDir, gerr),
			}
		}
		normSelectedGitDir = ng
	}

	store, serr := session.NewStore(a.sessionsDir)
	if serr != nil {
		return AuthDecision{
			Allowed: false,
			Code:    DenialGitTargetError,
			Reason:  fmt.Sprintf("CrossVerify push gate: failed to open sessions store: %v", serr),
		}
	}

	authPath := strings.TrimSpace(a.overrideAuthPath)
	if authPath == "" {
		var perr error
		authPath, perr = session.DefaultOverrideAuthPath()
		if perr != nil {
			return AuthDecision{
				Allowed: false,
				Code:    DenialOverrideInvalid,
				Reason:  fmt.Sprintf("CrossVerify push gate: failed resolving human override auth path (%v).", perr),
			}
		}
	}

	rec, verr := store.VerifyHumanOverrideToken(overrideToken, authPath, now)
	if verr != nil {
		code := DenialOverrideInvalid
		switch {
		case errors.Is(verr, session.ErrOverrideRevoked):
			code = DenialOverrideRevoked
		case errors.Is(verr, session.ErrOverrideExpired):
			code = DenialOverrideExpired
		}
		return AuthDecision{
			Allowed: false,
			Code:    code,
			Reason:  fmt.Sprintf("CrossVerify push gate: %v.", verr),
		}
	}

	recNormWS, werr := config.NormalizeWorkspacePath(rec.WorkspacePath)
	recNormGD, gerr := config.NormalizeWorkspacePath(rec.GitDir)
	if werr != nil || gerr != nil || !equalNormalizedPaths(recNormWS, normRepo) || !equalNormalizedPaths(recNormGD, normSelectedGitDir) {
		return AuthDecision{
			Allowed: false,
			Code:    DenialOverrideRepoMismatch,
			Reason:  fmt.Sprintf("CrossVerify push gate: human override %s is bound to workspace %q (git-dir=%q), not %q (git-dir=%q).", rec.OverrideID, rec.WorkspacePath, rec.GitDir, normRepo, normSelectedGitDir),
		}
	}

	if err := session.ValidateHumanOverrideRecordForAction(rec, string(DeliveryPush)); err != nil {
		code := DenialOverrideInvalid
		if errors.Is(err, session.ErrOverrideActionMismatch) {
			code = DenialOverrideActionMismatch
		}
		return AuthDecision{
			Allowed: false,
			Code:    code,
			Reason:  fmt.Sprintf("CrossVerify push gate: %v.", err),
		}
	}

	for _, delSpec := range gatedDeleted {
		deleteRefKnown := false
		matched := false
		leaseMissingOrUnsafe := false
		leaseMismatch := false
		localMoved := false
		hasKnownRemoteOID := isValidHexOID(delSpec.RemoteOID) && !isAllZeroOID(delSpec.RemoteOID)
		hasValidLeaseOID := !delSpec.UnsafeLease && !delSpec.ExplicitForceFlag && isValidHexOID(delSpec.LeaseOID) && !isAllZeroOID(delSpec.LeaseOID)
		for _, authRef := range rec.AuthorizedRefs {
			if !authRef.IsDelete {
				continue
			}
			if authRef.RemoteRef != delSpec.RemoteRef {
				continue
			}
			if !isValidHexOID(authRef.ExpectedRemoteOID) || isAllZeroOID(authRef.ExpectedRemoteOID) {
				continue
			}
			deleteRefKnown = true
			if requireConditionalLease {
				if !hasValidLeaseOID {
					leaseMissingOrUnsafe = true
					continue
				}
				if !strings.EqualFold(authRef.ExpectedRemoteOID, delSpec.LeaseOID) {
					leaseMismatch = true
					continue
				}
				if hasKnownRemoteOID && !strings.EqualFold(authRef.ExpectedRemoteOID, delSpec.RemoteOID) {
					localMoved = true
					continue
				}
				matched = true
				break
			}
			if hasKnownRemoteOID && strings.EqualFold(authRef.ExpectedRemoteOID, delSpec.RemoteOID) {
				matched = true
				break
			}
		}
		if !matched {
			if deleteRefKnown && requireConditionalLease && !localMoved && leaseMissingOrUnsafe {
				return AuthDecision{
					Allowed: false,
					Code:    DenialRefUnresolvable,
					Reason:  fmt.Sprintf("CrossVerify push gate: deleting %q in PreToolUse requires an exact conditional lease (--force-with-lease=%s:<expected_oid> without --force/-f/+) matching human override %s so Git verifies the live remote tip before deleting.", delSpec.RemoteRef, delSpec.RemoteRef, rec.OverrideID),
				}
			}
			if deleteRefKnown && requireConditionalLease && !localMoved && leaseMismatch {
				return AuthDecision{
					Allowed: false,
					Code:    DenialOverrideSnapshotStale,
					Reason:  fmt.Sprintf("CrossVerify push gate: conditional lease OID for deleting %q does not match expected remote OID authorized by human override %s.", delSpec.RemoteRef, rec.OverrideID),
				}
			}
			if deleteRefKnown && !requireConditionalLease && !hasKnownRemoteOID {
				return AuthDecision{
					Allowed: false,
					Code:    DenialRefUnresolvable,
					Reason:  fmt.Sprintf("CrossVerify push gate: cannot verify expected remote object ID for deleting %q because the remote ref OID is missing or unresolved.", delSpec.RemoteRef),
				}
			}
			if deleteRefKnown {
				shortRemote := delSpec.RemoteOID[:min(12, len(delSpec.RemoteOID))]
				return AuthDecision{
					Allowed: false,
					Code:    DenialOverrideSnapshotStale,
					Reason:  fmt.Sprintf("CrossVerify push gate: remote ref %q (%s) moved after delete human override %s was issued.", delSpec.RemoteRef, shortRemote, rec.OverrideID),
				}
			}
			if deleteProtected {
				return AuthDecision{
					Allowed: false,
					Code:    DenialRefMismatch,
					Reason:  fmt.Sprintf("CrossVerify push gate: deleting protected ref %q is not explicitly authorized for deletion by human override %s.", delSpec.RemoteRef, rec.OverrideID),
				}
			}
			return AuthDecision{
				Allowed: false,
				Code:    DenialRefMismatch,
				Reason:  fmt.Sprintf("CrossVerify push gate: deleting remote ref %q is not explicitly authorized for deletion by human override %s.", delSpec.RemoteRef, rec.OverrideID),
			}
		}
	}

	return AuthDecision{
		Allowed:      true,
		Code:         DenialNone,
		AuditID:      rec.OverrideID,
		AuthorizedBy: "human_override",
	}
}
