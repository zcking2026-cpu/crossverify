package hook

import (
	"fmt"
	"strings"

	"crossverify/internal/session"
)

type pushSpecDedupKey struct {
	ref       string
	remoteRef string
	commitSHA string
}

func normalizeDeletePushDest(raw string) (string, bool, error) {
	dst := strings.TrimSpace(raw)
	if dst == "" {
		return "", false, fmt.Errorf("CrossVerify push gate: empty delete push refspec; failing closed.")
	}
	if strings.EqualFold(dst, "HEAD") {
		return "", false, fmt.Errorf("CrossVerify push gate: deleting remote HEAD cannot be verified statically; failing closed.")
	}
	if strings.ContainsAny(dst, "*?[") {
		return "", false, fmt.Errorf("CrossVerify push gate: wildcard delete refspec %q cannot be verified statically; failing closed.", raw)
	}
	if strings.HasPrefix(dst, "refs/") {
		if !session.IsValidCanonicalGitRef(dst) {
			return "", false, fmt.Errorf("CrossVerify push gate: invalid delete destination ref %q; failing closed.", raw)
		}
		return dst, false, nil
	}
	if !session.IsValidCanonicalGitRef("refs/heads/" + dst) {
		return "", false, fmt.Errorf("CrossVerify push gate: invalid delete destination ref %q; failing closed.", raw)
	}
	return dst, true, nil
}

func populatePreToolPushAncestry(res *ResolvedGitTarget) {
	if res == nil || res.ResolutionErr != "" || (len(res.TargetRefSpecs) == 0 && len(res.DeletedRefSpecs) == 0) {
		return
	}
	remote := strings.TrimSpace(res.PushRemote)
	if remote == "" {
		remote = "origin"
	}
	remoteTrackingSafe := !strings.ContainsAny(remote, "/\\:\n\x00")
	for i := range res.TargetRefSpecs {
		sp := &res.TargetRefSpecs[i]
		dest := sp.RemoteRef
		if dest == "" {
			dest = sp.Ref
		}
		if sp.CommitSHA == "" || dest == "" {
			continue
		}
		switch {
		case strings.HasPrefix(dest, "refs/heads/"):
			if !remoteTrackingSafe {
				continue
			}
			branch := strings.TrimPrefix(dest, "refs/heads/")
			trackingRef := "refs/remotes/" + remote + "/" + branch
			oldOID := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, trackingRef)
			if oldOID == "" {
				continue
			}
			sp.RemoteOID = oldOID
			isAnc, known := gitIsAncestor(res.RepoRoot, res.GitOpts, oldOID, sp.CommitSHA)
			sp.RemoteAncestryKnown = known
			sp.IsNonFastForward = known && !isAnc
		case strings.HasPrefix(dest, "refs/tags/"):
			oldOID := gitResolveRefOID(res.RepoRoot, res.GitOpts, dest)
			if oldOID == "" || isAllZeroOID(oldOID) {
				continue
			}
			newOID := ""
			if sp.Ref != "" {
				newOID = gitResolveRefOID(res.RepoRoot, res.GitOpts, sp.Ref)
			}
			if newOID == "" {
				newOID = sp.CommitSHA
			}
			sp.RemoteOID = oldOID
			sp.RemoteAncestryKnown = true
			sp.IsNonFastForward = !strings.EqualFold(oldOID, newOID)
		}
	}
	for i := range res.DeletedRefSpecs {
		sp := &res.DeletedRefSpecs[i]
		if sp.RemoteOID != "" || sp.RemoteRef == "" {
			continue
		}
		switch {
		case strings.HasPrefix(sp.RemoteRef, "refs/heads/"):
			if !remoteTrackingSafe {
				continue
			}
			branch := strings.TrimPrefix(sp.RemoteRef, "refs/heads/")
			trackingRef := "refs/remotes/" + remote + "/" + branch
			if oldOID := gitResolveRefOID(res.RepoRoot, res.GitOpts, trackingRef); oldOID != "" && !isAllZeroOID(oldOID) {
				sp.RemoteOID = oldOID
			}
		case strings.HasPrefix(sp.RemoteRef, "refs/tags/"):
			if oldOID := gitResolveRefOID(res.RepoRoot, res.GitOpts, sp.RemoteRef); oldOID != "" && !isAllZeroOID(oldOID) {
				sp.RemoteOID = oldOID
			}
		}
	}
}

func populatePrePushStdinAncestry(res *ResolvedGitTarget) {
	if res == nil || res.ResolutionErr != "" || len(res.TargetRefSpecs) == 0 {
		return
	}
	for i := range res.TargetRefSpecs {
		sp := &res.TargetRefSpecs[i]
		if sp.RemoteOID == "" {
			continue
		}
		if isAllZeroOID(sp.RemoteOID) {
			sp.RemoteAncestryKnown = true
			sp.IsNonFastForward = false
			continue
		}
		if sp.CommitSHA == "" {
			continue
		}
		dest := sp.RemoteRef
		if dest == "" {
			dest = sp.Ref
		}
		switch {
		case strings.HasPrefix(dest, "refs/tags/"):
			sp.RemoteAncestryKnown = true
			sp.IsNonFastForward = !strings.EqualFold(sp.RemoteOID, sp.CommitSHA)
		case strings.HasPrefix(dest, "refs/heads/"):
			isAnc, known := gitIsAncestor(res.RepoRoot, res.GitOpts, sp.RemoteOID, sp.CommitSHA)
			sp.RemoteAncestryKnown = known
			sp.IsNonFastForward = known && !isAnc
		}
	}
}

func parsePushConditionalLeases(entries []string) (map[string]string, bool) {
	if len(entries) == 0 {
		return nil, false
	}
	leases := make(map[string]string, len(entries))
	for _, raw := range entries {
		if raw == "" || strings.Count(raw, ":") != 1 {
			return nil, true
		}
		colon := strings.IndexByte(raw, ':')
		ref := raw[:colon]
		oid := raw[colon+1:]
		if !strings.HasPrefix(ref, "refs/") || !session.IsValidCanonicalGitRef(ref) {
			return nil, true
		}
		if !isValidHexOID(oid) || isAllZeroOID(oid) {
			return nil, true
		}
		if _, dup := leases[ref]; dup {
			return nil, true
		}
		leases[ref] = oid
	}
	return leases, false
}

func resolvePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions) {
	seenSpecs := map[pushSpecDedupKey]int{}
	seenRefs := map[string]bool{}
	seenDeleted := map[string]int{}
	leases, unsafeLease := parsePushConditionalLeases(spec.forceWithLeaseEntries)
	addSpec := func(sp TargetRefSpec) {
		if spec.hasForce {
			sp.ForceFlag = true
		}
		key := pushSpecDedupKey{
			ref:       sp.Ref,
			remoteRef: sp.RemoteRef,
			commitSHA: sp.CommitSHA,
		}
		if idx, exists := seenSpecs[key]; !exists {
			seenSpecs[key] = len(res.TargetRefSpecs)
			res.TargetRefSpecs = append(res.TargetRefSpecs, sp)
		} else if sp.ForceFlag {
			res.TargetRefSpecs[idx].ForceFlag = true
		}
		label := sp.Ref
		if label == "" {
			label = sp.CommitSHA
		}
		if label != "" && !seenRefs[label] {
			seenRefs[label] = true
			res.TargetRefs = append(res.TargetRefs, label)
		}
	}
	addDeleted := func(rawDst string, forced bool) bool {
		canon, unqualified, err := normalizeDeletePushDest(rawDst)
		if err != nil {
			res.ResolutionErr = err.Error()
			return false
		}
		dedupKey := canon
		if unqualified {
			dedupKey = "unqualified:" + canon
		}
		explicitForce := spec.hasExplicitForce || spec.hasForcedDeleteSpec || forced
		if idx, exists := seenDeleted[dedupKey]; !exists {
			sp := TargetRefSpec{
				IsDelete:              true,
				ForceFlag:             spec.hasForce || forced,
				ExplicitForceFlag:     explicitForce,
				UnqualifiedDeleteDest: unqualified,
				UnsafeLease:           unsafeLease,
			}
			if unqualified {
				sp.RawDeleteDest = canon
			} else {
				sp.RemoteRef = canon
				if !unsafeLease {
					sp.LeaseOID = leases[canon]
				}
			}
			seenDeleted[dedupKey] = len(res.DeletedRefSpecs)
			res.DeletedRefSpecs = append(res.DeletedRefSpecs, sp)
		} else {
			if spec.hasForce || forced {
				res.DeletedRefSpecs[idx].ForceFlag = true
			}
			if explicitForce {
				res.DeletedRefSpecs[idx].ExplicitForceFlag = true
			}
		}
		return true
	}
	usedMirrorConfig := resolveBasePushTargets(res, spec, cfgOpts, addSpec, addDeleted)
	if spec.hasMirror || usedMirrorConfig || spec.hasPrune {
		res.HasMirrorOrPrune = true
	}
	if res.ResolutionErr != "" || res.DeleteOnly || len(res.TargetRefSpecs) == 0 || spec.hasTags || spec.hasMirror || usedMirrorConfig {
		return
	}
	appendFollowedAnnotatedTags(res, spec, cfgOpts, addSpec)
}

func appendFollowedAnnotatedTags(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions, addSpec func(TargetRefSpec)) {
	follow := false
	switch {
	case spec.followTags > 0:
		follow = true
	case spec.followTags < 0:
		follow = false
	default:
		cfgVal, ok, err := queryGitConfigBoolGet(res.configQueryContext(), cfgOpts, "push.followTags")
		if err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading push.followTags: %v; failing closed.", err)
			return
		}
		follow = ok && cfgVal
	}
	if !follow {
		return
	}

	outgoingCommits := make([]string, 0, len(res.TargetRefSpecs))
	for _, sp := range res.TargetRefSpecs {
		sha := sp.CommitSHA
		if sha == "" {
			sha = gitResolveCommitSHA(res.RepoRoot, res.GitOpts, sp.Ref)
		}
		if sha == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not resolve push target %q while checking --follow-tags; failing closed.", sp.Ref)
			return
		}
		outgoingCommits = append(outgoingCommits, sha)
	}

	out, errOut, code, err := runHardenedGit(
		"appendFollowedAnnotatedTags:for-each-ref",
		res.RepoRoot,
		res.GitOpts,
		nil,
		"for-each-ref",
		"--format=%(objecttype)%00%(refname)%00%(*objectname)",
		"refs/tags",
	)
	if err != nil || code != 0 {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate tags for --follow-tags (code=%d err=%v stderr=%s); failing closed.", code, err, strings.TrimSpace(errOut))
		return
	}

	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		fields := strings.SplitN(line, "\x00", 3)
		if len(fields) != 3 {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: malformed git for-each-ref tag entry %q while checking --follow-tags; failing closed.", line)
			return
		}
		objType, refName, peeledOID := fields[0], fields[1], fields[2]
		if objType != "tag" {
			// Lightweight tags (`commit`, etc.) are not pushed by Git --follow-tags.
			continue
		}
		tagCommit := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, refName)
		if peeledOID == "" || tagCommit == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: annotated tag %q cannot be verified as a commit for --follow-tags; failing closed.", refName)
			return
		}
		tagTree := gitResolveTreeSHA(res.RepoRoot, res.GitOpts, tagCommit)
		if tagTree == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: annotated tag %q commit %s cannot be resolved to a tree for --follow-tags; failing closed.", refName, tagCommit[:min(12, len(tagCommit))])
			return
		}
		reachable := false
		for _, outSHA := range outgoingCommits {
			_, mErrOut, mCode, mErr := runHardenedGit("appendFollowedAnnotatedTags:merge-base", res.RepoRoot, res.GitOpts, nil, "merge-base", "--is-ancestor", tagCommit, outSHA)
			if mErr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed checking reachability for annotated tag %q: %v; failing closed.", refName, mErr)
				return
			}
			if mCode == 0 {
				reachable = true
				break
			}
			if mCode != 1 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: git merge-base --is-ancestor failed for %q (exit %d: %s); failing closed.", refName, mCode, strings.TrimSpace(mErrOut))
				return
			}
		}
		if reachable {
			addSpec(TargetRefSpec{
				Ref:       refName,
				RemoteRef: refName,
				CommitSHA: tagCommit,
				TreeSHA:   tagTree,
			})
		}
	}
}

func forEachPushRef(res *ResolvedGitTarget, patterns ...string) ([]string, error) {
	args := append([]string{"for-each-ref", "--format=%(refname)"}, patterns...)
	out, errOut, code, err := runHardenedGit("forEachPushRef", res.RepoRoot, res.GitOpts, nil, args...)
	if err != nil {
		return nil, err
	}
	if code != 0 {
		return nil, fmt.Errorf("git for-each-ref exited %d: %s", code, strings.TrimSpace(errOut))
	}
	var refs []string
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if t := strings.TrimSpace(line); t != "" {
			refs = append(refs, t)
		}
	}
	return refs, nil
}

func buildVerifiedPushSpec(res *ResolvedGitTarget, rawSrc, canonicalSrc, remoteRef string) (TargetRefSpec, error) {
	if !session.IsValidCanonicalGitRef(remoteRef) {
		return TargetRefSpec{}, fmt.Errorf("CrossVerify push gate: invalid push destination ref %q; failing closed.", remoteRef)
	}
	lookup := canonicalSrc
	if lookup == "" {
		lookup = rawSrc
	}
	commitSHA := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, lookup)
	if commitSHA == "" {
		return TargetRefSpec{}, fmt.Errorf("CrossVerify push gate: could not resolve push ref %q to a local commit. Verify the target branch/ref with crossverify before pushing, or obtain a human terminal sign-off via `crossverify approve` / `crossverify override`.", rawSrc)
	}
	treeSHA := gitResolveTreeSHA(res.RepoRoot, res.GitOpts, commitSHA)
	if treeSHA == "" {
		return TargetRefSpec{}, fmt.Errorf("CrossVerify push gate: could not resolve push ref %q commit %s to a tree; failing closed.", rawSrc, commitSHA[:min(12, len(commitSHA))])
	}
	return TargetRefSpec{
		Ref:       canonicalSrc,
		RemoteRef: remoteRef,
		CommitSHA: commitSHA,
		TreeSHA:   treeSHA,
	}, nil
}

func requireCanonicalPushDest(dst string) (string, error) {
	if dst == "" {
		return "", fmt.Errorf("CrossVerify push gate: empty push destination refspec; failing closed.")
	}
	if strings.EqualFold(dst, "HEAD") {
		return "", fmt.Errorf("CrossVerify push gate: destination ref 'HEAD' depends on remote symbolic HEAD or remote refs and cannot be verified statically; specify a canonical refs/... destination.")
	}
	if !strings.HasPrefix(dst, "refs/") {
		return "", fmt.Errorf("CrossVerify push gate: non-canonical push destination %q depends on remote refs and cannot be verified statically; specify a canonical refs/... destination.", dst)
	}
	if !session.IsValidCanonicalGitRef(dst) {
		return "", fmt.Errorf("CrossVerify push gate: invalid push destination ref %q; failing closed.", dst)
	}
	return dst, nil
}

func resolveCanonicalPushSource(res *ResolvedGitTarget, src string) (string, error) {
	if src == "HEAD" {
		return gitResolveSymbolicHEAD(res.RepoRoot, res.GitOpts), nil
	}
	if strings.HasPrefix(src, "refs/") {
		if gitShowRefExists(res.RepoRoot, res.GitOpts, src) {
			return src, nil
		}
		return "", nil
	}
	if !strings.HasPrefix(src, "heads/") && !strings.HasPrefix(src, "tags/") && !strings.HasPrefix(src, "remotes/") {
		hasHead := gitShowRefExists(res.RepoRoot, res.GitOpts, "refs/heads/"+src)
		hasTag := gitShowRefExists(res.RepoRoot, res.GitOpts, "refs/tags/"+src)
		if hasHead && hasTag {
			return "", fmt.Errorf("CrossVerify push gate: ambiguous push source ref %q matches both branch and tag; failing closed.", src)
		}
	}
	return gitResolveSymbolicFullRef(res.RepoRoot, res.GitOpts, src), nil
}

func resolveExplicitPushRefspec(
	res *ResolvedGitTarget,
	ps pushRefSpec,
	remote string,
	remotePushSpecs []string,
	qctx configQueryContext,
	cfgOpts configQueryOptions,
	allowUpstreamFallback bool,
	addSpec func(TargetRefSpec),
) error {
	src := ps.source
	if src == "" {
		return nil
	}
	if strings.HasPrefix(src, "^") {
		return fmt.Errorf("CrossVerify push gate: negative push refspec %q is not supported; failing closed.", src)
	}
	if ps.hasColon && ps.dest == "" {
		return fmt.Errorf("CrossVerify push gate: push refspec %q with empty destination (matching push) depends on remote refs; failing closed.", src+":")
	}
	if strings.ContainsAny(src, "*?[") {
		if strings.ContainsAny(src, "?[") || strings.Count(src, "*") != 1 {
			return fmt.Errorf("CrossVerify push gate: unsupported wildcard refspec %q; failing closed.", src)
		}
		var patterns []string
		srcPat := src
		if strings.HasPrefix(src, "refs/") {
			patterns = []string{src}
		} else if strings.HasPrefix(src, "heads/") || strings.HasPrefix(src, "tags/") {
			srcPat = "refs/" + src
			patterns = []string{srcPat}
		} else {
			patterns = []string{"refs/heads/" + src, "refs/tags/" + src}
		}
		matches, err := forEachPushRef(res, patterns...)
		if err != nil {
			return fmt.Errorf("CrossVerify push gate: failed to expand wildcard refspec %q: %v", src, err)
		}
		if len(matches) == 0 {
			return fmt.Errorf("CrossVerify push gate: wildcard refspec %q matched zero local refs; failing closed.", src)
		}
		for _, m := range matches {
			dst := m
			if ps.hasColon {
				if strings.ContainsAny(ps.dest, "?[") || strings.Count(ps.dest, "*") > 1 {
					return fmt.Errorf("CrossVerify push gate: unsupported wildcard destination %q; failing closed.", ps.dest)
				}
				if strings.ContainsRune(ps.dest, '*') {
					pat := srcPat
					if !strings.HasPrefix(pat, "refs/") {
						if strings.HasPrefix(m, "refs/heads/") {
							pat = "refs/heads/" + src
						} else if strings.HasPrefix(m, "refs/tags/") {
							pat = "refs/tags/" + src
						}
					}
					star := strings.IndexByte(pat, '*')
					pref, suf := pat[:star], pat[star+1:]
					if !strings.HasPrefix(m, pref) || !strings.HasSuffix(m, suf) || len(m) < len(pref)+len(suf) {
						return fmt.Errorf("CrossVerify push gate: wildcard refspec %q could not map %q; failing closed.", src, m)
					}
					captured := m[len(pref) : len(m)-len(suf)]
					mappedRaw := strings.Replace(ps.dest, "*", captured, 1)
					qdst, qerr := requireCanonicalPushDest(mappedRaw)
					if qerr != nil {
						return qerr
					}
					dst = qdst
				} else {
					if len(matches) > 1 {
						return fmt.Errorf("CrossVerify push gate: wildcard source %q matched multiple refs for single destination %q; failing closed.", src, ps.dest)
					}
					qdst, qerr := requireCanonicalPushDest(ps.dest)
					if qerr != nil {
						return qerr
					}
					dst = qdst
				}
			}
			sp, berr := buildVerifiedPushSpec(res, m, m, dst)
			if berr != nil {
				return berr
			}
			sp.ForceFlag = ps.force
			addSpec(sp)
		}
		return nil
	}
	canonicalSrc, cerr := resolveCanonicalPushSource(res, src)
	if cerr != nil {
		return cerr
	}
	var remoteRef string
	mappedForced := false
	if !ps.hasColon {
		if canonicalSrc == "" {
			return fmt.Errorf("CrossVerify push gate: unqualified push refspec %q does not resolve to a symbolic local ref; specify explicit <src>:<dst>.", src)
		}
		remoteRef = canonicalSrc
		if !ps.force && src != "HEAD" {
			matched := false
			if len(remotePushSpecs) > 0 {
				mappedDst, ok, forced, merr := resolveMappedRemotePushDest(remote, remotePushSpecs, canonicalSrc)
				if merr != nil {
					return merr
				}
				if ok {
					remoteRef = mappedDst
					mappedForced = forced
					matched = true
				}
			}
			if !matched && allowUpstreamFallback {
				upDst, uerr := resolveExplicitPushUpstreamFallback(qctx, cfgOpts, canonicalSrc)
				if uerr != nil {
					return uerr
				}
				if upDst != "" {
					remoteRef = upDst
				}
			}
		}
	} else {
		qdst, qerr := requireCanonicalPushDest(ps.dest)
		if qerr != nil {
			return qerr
		}
		remoteRef = qdst
	}
	sp, berr := buildVerifiedPushSpec(res, src, canonicalSrc, remoteRef)
	if berr != nil {
		return berr
	}
	sp.ForceFlag = ps.force || mappedForced
	addSpec(sp)
	return nil
}

func resolveExplicitPushUpstreamFallback(qctx configQueryContext, cfgOpts configQueryOptions, canonicalSrc string) (string, error) {
	pushDefaultRaw, hasPD, err := queryGitConfigGet(qctx, cfgOpts, "push.default")
	if err != nil {
		return "", fmt.Errorf("CrossVerify push gate: failed reading push.default: %v; failing closed.", err)
	}
	pushDefault := "simple"
	if hasPD && pushDefaultRaw != "" {
		pushDefault = strings.ToLower(strings.TrimSpace(pushDefaultRaw))
	}
	switch pushDefault {
	case "upstream", "tracking":
		if !strings.HasPrefix(canonicalSrc, "refs/heads/") {
			return "", nil
		}
		branchName := strings.TrimPrefix(canonicalSrc, "refs/heads/")
		branchRemote, hasBranchRemote, brErr := queryGitConfigGet(qctx, cfgOpts, "branch."+branchName+".remote")
		if brErr != nil {
			return "", fmt.Errorf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", branchName, brErr)
		}
		if hasBranchRemote && strings.TrimSpace(branchRemote) == "" {
			return "", fmt.Errorf("CrossVerify push gate: empty branch.%s.remote entry; failing closed.", branchName)
		}
		mergeVals, mErr := queryGitConfigGetAll(qctx, cfgOpts, "branch."+branchName+".merge")
		if mErr != nil {
			return "", fmt.Errorf("CrossVerify push gate: failed reading branch.%s.merge: %v; failing closed.", branchName, mErr)
		}
		if !hasBranchRemote || len(mergeVals) != 1 {
			return "", nil
		}
		dst, errMsg := parseBranchMergeDestRef(branchName, mergeVals[0])
		if errMsg != "" {
			return "", fmt.Errorf("%s", errMsg)
		}
		return dst, nil
	case "simple", "current", "matching", "nothing":
		return "", nil
	default:
		return "", fmt.Errorf("CrossVerify push gate: unsupported push.default=%q; failing closed.", pushDefault)
	}
}

func resolveMappedRemotePushDest(remote string, pushSpecs []string, canonicalSrc string) (string, bool, bool, error) {
	if len(pushSpecs) == 0 || canonicalSrc == "" {
		return "", false, false, nil
	}
	var matchedDest string
	matchedCount := 0
	matchedForced := false
	for _, rawSpec := range pushSpecs {
		if rawSpec == "" || strings.HasPrefix(rawSpec, "^") || strings.Count(rawSpec, ":") > 1 {
			return "", false, false, fmt.Errorf("CrossVerify push gate: ambiguous or unsupported remote.%s.push refspec %q; failing closed.", remote, rawSpec)
		}
		colon := strings.IndexByte(rawSpec, ':')
		hasColon := colon >= 0
		srcPat := rawSpec
		dstPat := ""
		if hasColon {
			srcPat = rawSpec[:colon]
			dstPat = rawSpec[colon+1:]
		}
		forced := strings.HasPrefix(srcPat, "+")
		srcPat = strings.TrimPrefix(srcPat, "+")
		if srcPat == "" {
			if hasColon && dstPat == "" {
				return "", false, false, fmt.Errorf("CrossVerify push gate: remote.%s.push contains matching refspec %q; failing closed.", remote, rawSpec)
			}
			if hasColon && dstPat != "" {
				continue
			}
			return "", false, false, fmt.Errorf("CrossVerify push gate: remote.%s.push contains invalid empty refspec %q; failing closed.", remote, rawSpec)
		}
		if hasColon && dstPat == "" {
			return "", false, false, fmt.Errorf("CrossVerify push gate: remote.%s.push refspec %q with empty destination cannot be verified statically; failing closed.", remote, rawSpec)
		}

		var mapped string
		var matches bool
		if strings.ContainsAny(srcPat, "*?[") {
			if strings.ContainsAny(srcPat, "?[") || strings.Count(srcPat, "*") != 1 {
				return "", false, false, fmt.Errorf("CrossVerify push gate: unsupported wildcard refspec %q in remote.%s.push; failing closed.", rawSpec, remote)
			}
			if hasColon && (strings.ContainsAny(dstPat, "?[") || strings.Count(dstPat, "*") != 1) {
				return "", false, false, fmt.Errorf("CrossVerify push gate: unsupported wildcard destination %q in remote.%s.push; failing closed.", dstPat, remote)
			}
			star := strings.IndexByte(srcPat, '*')
			pref, suf := srcPat[:star], srcPat[star+1:]
			if len(canonicalSrc) >= len(pref)+len(suf) && strings.HasPrefix(canonicalSrc, pref) && strings.HasSuffix(canonicalSrc, suf) {
				if hasColon {
					matches = true
					captured := canonicalSrc[len(pref) : len(canonicalSrc)-len(suf)]
					mappedRaw := strings.Replace(dstPat, "*", captured, 1)
					qdst, qerr := requireCanonicalPushDest(mappedRaw)
					if qerr != nil {
						return "", false, false, qerr
					}
					mapped = qdst
				}
			}
		} else if srcPat == canonicalSrc {
			if hasColon {
				matches = true
				qdst, qerr := requireCanonicalPushDest(dstPat)
				if qerr != nil {
					return "", false, false, qerr
				}
				mapped = qdst
			}
		}

		if matches {
			if matchedCount == 0 {
				matchedDest = mapped
			} else if mapped != matchedDest {
				return "", false, false, fmt.Errorf("CrossVerify push gate: conflicting remote.%s.push mappings for %q (%q vs %q); failing closed.", remote, canonicalSrc, matchedDest, mapped)
			}
			if forced {
				matchedForced = true
			}
			matchedCount++
		}
	}
	if matchedCount == 0 {
		return "", false, false, nil
	}
	return matchedDest, true, matchedForced, nil
}

func resolveExplicitPushTargets(
	res *ResolvedGitTarget,
	spec pushTargetSpec,
	refSpecs []pushRefSpec,
	qctx configQueryContext,
	cfgOpts configQueryOptions,
	getConfiguredRemotes func() ([]string, error),
	addSpec func(TargetRefSpec),
) {
	if spec.hasAll {
		refs, err := forEachPushRef(res, "refs/heads")
		if err != nil || len(refs) == 0 {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate local branches for --all (err=%v); failing closed.", err)
			return
		}
		for _, r := range refs {
			sp, berr := buildVerifiedPushSpec(res, r, r, r)
			if berr != nil {
				res.ResolutionErr = berr.Error()
				return
			}
			addSpec(sp)
		}
	}
	if spec.hasTags {
		refs, err := forEachPushRef(res, "refs/tags")
		if err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate tags for --tags: %v; failing closed.", err)
			return
		}
		for _, r := range refs {
			sp, berr := buildVerifiedPushSpec(res, r, r, r)
			if berr != nil {
				res.ResolutionErr = berr.Error()
				return
			}
			addSpec(sp)
		}
	}
	if spec.hasMirror {
		refs, err := forEachPushRef(res, "refs")
		if err != nil || len(refs) == 0 {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for --mirror (err=%v); failing closed.", err)
			return
		}
		for _, r := range refs {
			sp, berr := buildVerifiedPushSpec(res, r, r, r)
			if berr != nil {
				res.ResolutionErr = berr.Error()
				return
			}
			addSpec(sp)
		}
	}
	needsRemoteMapping := false
	for _, ps := range refSpecs {
		if ps.source != "" && !ps.hasColon && !ps.force && ps.source != "HEAD" && !strings.ContainsAny(ps.source, "*?[") {
			needsRemoteMapping = true
			break
		}
	}
	var effRemote string
	var remotePushSpecs []string
	if spec.remote != "" {
		res.PushRemote = spec.remote
	}
	if needsRemoteMapping {
		effRemote = spec.remote
		if effRemote == "" {
			var ok bool
			effRemote, ok = resolveImplicitPushRemote(res, qctx, cfgOpts, getConfiguredRemotes)
			if !ok {
				return
			}
			res.PushRemote = effRemote
		}
		queryable, qerr := isQueryablePushRemote(effRemote, getConfiguredRemotes)
		if qerr != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", qerr)
			return
		}
		if queryable {
			var cerr error
			remotePushSpecs, cerr = queryGitConfigGetAll(qctx, cfgOpts, "remote."+effRemote+".push")
			if cerr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.push: %v; failing closed.", effRemote, cerr)
				return
			}
		}
	}
	for _, ps := range refSpecs {
		if err := resolveExplicitPushRefspec(res, ps, effRemote, remotePushSpecs, qctx, cfgOpts, true, addSpec); err != nil {
			res.ResolutionErr = err.Error()
			return
		}
	}
	if len(res.TargetRefSpecs) == 0 {
		res.ResolutionErr = "CrossVerify push gate: push resolved to zero verifiable refs; failing closed."
	}
}

func resolveImplicitPushRemote(
	res *ResolvedGitTarget,
	qctx configQueryContext,
	cfgOpts configQueryOptions,
	getConfiguredRemotes func() ([]string, error),
) (string, bool) {
	if !res.BranchKnown || res.Branch == "" {
		res.ResolutionErr = "CrossVerify push gate: cannot determine implicit push target on detached HEAD or unknown branch; failing closed."
		return "", false
	}
	remote := ""
	if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".pushRemote"); err != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.pushRemote: %v; failing closed.", res.Branch, err)
		return "", false
	} else if ok && v != "" {
		remote = v
	}
	if remote == "" {
		if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "remote.pushDefault"); err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.pushDefault: %v; failing closed.", err)
			return "", false
		} else if ok && v != "" {
			remote = v
		}
	}
	if remote == "" {
		if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote"); err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, err)
			return "", false
		} else if ok && v != "" {
			remote = v
		}
	}
	if remote == "" {
		remotes, rerr := getConfiguredRemotes()
		if rerr != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", rerr)
			return "", false
		}
		for _, candidate := range remotes {
			if candidate == "origin" {
				remote = "origin"
				break
			}
		}
		if remote == "" {
			switch len(remotes) {
			case 0:
				remote = "origin"
			case 1:
				remote = remotes[0]
			default:
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: multiple non-origin remotes (%s) configured with no default push remote; failing closed.", strings.Join(remotes, ", "))
				return "", false
			}
		}
	}
	return remote, true
}

func isQueryablePushRemote(remote string, getConfiguredRemotes func() ([]string, error)) (bool, error) {
	if remote == "" || strings.ContainsAny(remote, "\n\x00") {
		return false, nil
	}
	if !strings.ContainsAny(remote, "/\\:") {
		return true, nil
	}
	remotes, err := getConfiguredRemotes()
	if err != nil {
		return false, err
	}
	for _, r := range remotes {
		if r == remote {
			return true, nil
		}
	}
	return false, nil
}

func resolveConfiguredRemotePush(
	res *ResolvedGitTarget,
	qctx configQueryContext,
	cfgOpts configQueryOptions,
	remote string,
	getConfiguredRemotes func() ([]string, error),
	addSpec func(TargetRefSpec),
	addDeleted func(string, bool) bool,
) (handled bool, usedMirrorConfig bool) {
	queryRemoteConfig, rerr := isQueryablePushRemote(remote, getConfiguredRemotes)
	if rerr != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", rerr)
		return true, false
	}
	if !queryRemoteConfig {
		return false, false
	}

	mirror, hasMirror, merr := queryGitConfigBoolGet(qctx, cfgOpts, "remote."+remote+".mirror")
	if merr != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.mirror: %v; failing closed.", remote, merr)
		return true, false
	}
	if hasMirror && mirror {
		refs, err := forEachPushRef(res, "refs")
		if err != nil || len(refs) == 0 {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for remote.%s.mirror (err=%v); failing closed.", remote, err)
			return true, false
		}
		for _, r := range refs {
			sp, berr := buildVerifiedPushSpec(res, r, r, r)
			if berr != nil {
				res.ResolutionErr = berr.Error()
				return true, false
			}
			addSpec(sp)
		}
		return true, true
	}

	pushSpecs, err := queryGitConfigGetAll(qctx, cfgOpts, "remote."+remote+".push")
	if err != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.push: %v; failing closed.", remote, err)
		return true, false
	}
	if len(pushSpecs) == 0 {
		return false, false
	}

	sawDeleteSpec := false
	for _, rawSpec := range pushSpecs {
		if rawSpec == "" || strings.HasPrefix(rawSpec, "^") || strings.Count(rawSpec, ":") > 1 {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: ambiguous or unsupported remote.%s.push refspec %q; failing closed.", remote, rawSpec)
			return true, false
		}
		colon := strings.IndexByte(rawSpec, ':')
		hasColon := colon >= 0
		src := rawSpec
		dst := ""
		if hasColon {
			src = rawSpec[:colon]
			dst = rawSpec[colon+1:]
		}
		trimmedSrc := strings.TrimPrefix(src, "+")
		force := len(trimmedSrc) < len(src)
		src = trimmedSrc
		if src == "" {
			if hasColon && dst == "" {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push contains matching refspec %q; failing closed.", remote, rawSpec)
				return true, false
			}
			if hasColon && dst != "" {
				if !addDeleted(dst, force) {
					return true, false
				}
				sawDeleteSpec = true
				continue
			}
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push contains invalid empty refspec %q; failing closed.", remote, rawSpec)
			return true, false
		}
		if err := resolveExplicitPushRefspec(res, pushRefSpec{
			source:   src,
			dest:     dst,
			hasColon: hasColon,
			force:    force,
		}, "", nil, qctx, cfgOpts, false, addSpec); err != nil {
			res.ResolutionErr = err.Error()
			return true, false
		}
	}
	if len(res.TargetRefSpecs) == 0 {
		if sawDeleteSpec {
			res.DeleteOnly = true
			return true, false
		}
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push yielded no verifiable local source refs; failing closed.", remote)
		return true, false
	}
	return true, false
}

func parseBranchMergeDestRef(branch, rawMerge string) (string, string) {
	dst := strings.TrimSpace(rawMerge)
	if dst == "" {
		return "", fmt.Sprintf("CrossVerify push gate: empty branch.%s.merge entry; failing closed.", branch)
	}
	canon, err := requireCanonicalPushDest(dst)
	if err != nil {
		return "", fmt.Sprintf("CrossVerify push gate: invalid or non-canonical upstream destination ref %q in branch.%s.merge; failing closed.", dst, branch)
	}
	return canon, ""
}

func resolvePushDefault(
	res *ResolvedGitTarget,
	qctx configQueryContext,
	cfgOpts configQueryOptions,
	remote string,
	addSpec func(TargetRefSpec),
) {
	pushDefaultRaw, hasPD, err := queryGitConfigGet(qctx, cfgOpts, "push.default")
	if err != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading push.default: %v; failing closed.", err)
		return
	}
	pushDefault := "simple"
	if hasPD && pushDefaultRaw != "" {
		pushDefault = strings.ToLower(strings.TrimSpace(pushDefaultRaw))
	}

	switch pushDefault {
	case "nothing":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'nothing'; specify an explicit verified refspec before pushing."
		return
	case "matching":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'matching', which depends on remote refs and cannot be verified unambiguously before push. Specify an explicit refspec and audit before pushing."
		return
	case "current", "simple", "upstream", "tracking":
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q cannot resolve branch on detached HEAD or unknown branch; failing closed.", pushDefault)
			return
		}
		localRef := "refs/heads/" + res.Branch
		remoteRef := localRef
		if pushDefault != "current" {
			branchRemote, hasBranchRemote, brErr := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote")
			if brErr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, brErr)
				return
			}
			mergeVals, mErr := queryGitConfigGetAll(qctx, cfgOpts, "branch."+res.Branch+".merge")
			if mErr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.merge: %v; failing closed.", res.Branch, mErr)
				return
			}
			if pushDefault == "upstream" || pushDefault == "tracking" {
				if !hasBranchRemote || strings.TrimSpace(branchRemote) == "" || (remote != "" && branchRemote != remote) {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q target remote %q does not match branch.%s.remote (%q); failing closed.", pushDefault, remote, res.Branch, branchRemote)
					return
				}
				if len(mergeVals) != 1 {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q requires exactly one branch.%s.merge upstream ref (got %d); failing closed.", pushDefault, res.Branch, len(mergeVals))
					return
				}
				dst, errMsg := parseBranchMergeDestRef(res.Branch, mergeVals[0])
				if errMsg != "" {
					res.ResolutionErr = errMsg
					return
				}
				remoteRef = dst
			} else { // "simple"
				isTriangular := hasBranchRemote && strings.TrimSpace(branchRemote) != "" && remote != "" && branchRemote != remote
				if !isTriangular && len(mergeVals) > 0 {
					if len(mergeVals) > 1 {
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: ambiguous multiple branch.%s.merge values (%d); failing closed.", res.Branch, len(mergeVals))
						return
					}
					dst, errMsg := parseBranchMergeDestRef(res.Branch, mergeVals[0])
					if errMsg != "" {
						res.ResolutionErr = errMsg
						return
					}
					remoteRef = dst
				}
			}
		}
		sp, berr := buildVerifiedPushSpec(res, localRef, localRef, remoteRef)
		if berr != nil {
			res.ResolutionErr = berr.Error()
			return
		}
		addSpec(sp)
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: unsupported push.default=%q; failing closed.", pushDefault)
	}
}

func resolveBasePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions, addSpec func(TargetRefSpec), addDeleted func(string, bool) bool) (usedMirrorConfig bool) {
	if spec.invalidErr != "" {
		res.ResolutionErr = spec.invalidErr
		return false
	}
	if spec.remote != "" {
		res.PushRemote = spec.remote
	}
	for _, rawDel := range spec.deletedRefSpecs {
		if !addDeleted(rawDel, spec.hasForcedDeleteSpec) {
			return false
		}
	}
	if spec.deleteOnly {
		res.DeleteOnly = true
		return false
	}

	refSpecs := spec.refSpecs
	if len(refSpecs) == 0 && len(spec.sourceRefs) > 0 {
		refSpecs = make([]pushRefSpec, 0, len(spec.sourceRefs))
		for _, s := range spec.sourceRefs {
			refSpecs = append(refSpecs, pushRefSpec{source: s})
		}
	}

	qctx := res.configQueryContext()
	var cachedRemotes []string
	var remotesCached bool
	getConfiguredRemotes := func() ([]string, error) {
		if remotesCached {
			return cachedRemotes, nil
		}
		remotes, rerr := queryConfiguredRemotes(qctx, cfgOpts)
		if rerr != nil {
			return nil, rerr
		}
		cachedRemotes = remotes
		remotesCached = true
		return cachedRemotes, nil
	}

	if spec.hasAll || spec.hasTags || spec.hasMirror || len(refSpecs) > 0 {
		resolveExplicitPushTargets(res, spec, refSpecs, qctx, cfgOpts, getConfiguredRemotes, addSpec)
		return false
	}

	// Implicit push (`git push` or `git push <remote>` with no explicit refspecs).
	remote := spec.remote
	if remote == "" {
		var ok bool
		remote, ok = resolveImplicitPushRemote(res, qctx, cfgOpts, getConfiguredRemotes)
		if !ok {
			return false
		}
	}
	res.PushRemote = remote

	if handled, usedMirror := resolveConfiguredRemotePush(res, qctx, cfgOpts, remote, getConfiguredRemotes, addSpec, addDeleted); handled {
		return usedMirror
	}

	resolvePushDefault(res, qctx, cfgOpts, remote, addSpec)
	return false
}
