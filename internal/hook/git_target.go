package hook

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/session"
)

type GitTargetOptions struct {
	WorkDir             string
	GitCSteps           []string
	GitDir              string
	WorkTree            string
	IndexFile           string
	ConfigOverrides     []string
	ConfigEnvOverrides  map[string]string
	ConfigEnvUnset      map[string]bool
	ConfigEnvIgnoreProc bool
	ConfigEnvErr        string
}

type TargetRefSpec struct {
	Ref       string
	RemoteRef string
	CommitSHA string
	TreeSHA   string
}

type ResolvedGitTarget struct {
	RepoRoot          string
	SelectedGitDir    string
	GitOpts           sandbox.GitRunOptions
	ConfigBaseDir     string
	ConfigCSteps      []string
	ConfigRawGitDir   string
	ConfigRawWorkTree string
	Branch            string
	BranchKnown       bool
	TargetRefs        []string
	TargetRefSpecs    []TargetRefSpec
	DeleteOnly        bool
	ResolutionErr     string
}

func (r *ResolvedGitTarget) configQueryContext() configQueryContext {
	baseDir := r.ConfigBaseDir
	if strings.TrimSpace(baseDir) == "" {
		baseDir = r.RepoRoot
	}
	return configQueryContext{
		BaseDir:     baseDir,
		CSteps:      r.ConfigCSteps,
		RawGitDir:   r.ConfigRawGitDir,
		RawWorkTree: r.ConfigRawWorkTree,
	}
}

// ResolveGitTarget resolves repository paths, branch identity, and target refs for a gated
// Git action, failing closed on path normalization errors, detached/unknown branches, or
// ambiguous push/merge targets.
func ResolveGitTarget(opts GitTargetOptions, action DeliveryAction, pushSpec pushTargetSpec, mergeRefs []string, branchHint string, branchHintCreated, branchHintDetached bool) ResolvedGitTarget {
	actionLabel := string(action)
	if actionLabel == "" {
		actionLabel = "delivery"
	}
	res := resolveRepoContext(opts, actionLabel)
	if res.ResolutionErr != "" {
		return res
	}

	if branchHintDetached {
		res.Branch = ""
		res.BranchKnown = false
	} else if branchHint != "" {
		if branchHintCreated || isProtectedTrunkBranch(branchHint) || gitLocalBranchExists(res.RepoRoot, res.GitOpts, branchHint) {
			res.Branch = branchHint
			res.BranchKnown = true
		} else {
			res.Branch = ""
			res.BranchKnown = false
		}
	}

	switch action {
	case DeliveryCommit:
		return res
	case DeliveryPush:
		if opts.ConfigEnvErr != "" {
			res.ResolutionErr = opts.ConfigEnvErr
			return res
		}
		resolvePushTargets(&res, pushSpec, configQueryOptions{
			Overrides:     opts.ConfigOverrides,
			EnvOverrides:  opts.ConfigEnvOverrides,
			EnvUnset:      opts.ConfigEnvUnset,
			EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
		})
		return res
	case DeliveryMerge:
		if opts.ConfigEnvErr != "" {
			res.ResolutionErr = opts.ConfigEnvErr
			return res
		}
		resolveMergeTargetsWithConfig(&res, mergeRefs, configQueryOptions{
			Overrides:     opts.ConfigOverrides,
			EnvOverrides:  opts.ConfigEnvOverrides,
			EnvUnset:      opts.ConfigEnvUnset,
			EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
		})
		populateTargetRefSpecs(&res)
		return res
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify gate: unsupported delivery action %q; failing closed.", action)
		return res
	}
}

func parseFetchHeadFile(selectedGitDir string) ([]string, error) {
	if strings.TrimSpace(selectedGitDir) == "" {
		return nil, fmt.Errorf("missing Git directory for FETCH_HEAD")
	}
	raw, err := os.ReadFile(filepath.Join(selectedGitDir, "FETCH_HEAD"))
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	var refs []string
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimRight(rawLine, "\r")
		if strings.TrimSpace(line) == "" {
			continue
		}
		parts := strings.SplitN(line, "\t", 3)
		if len(parts) < 3 || !isValidHexOID(parts[0]) {
			return nil, fmt.Errorf("malformed FETCH_HEAD entry %q", line)
		}
		if parts[1] == "not-for-merge" {
			continue
		}
		if !seen[parts[0]] {
			seen[parts[0]] = true
			refs = append(refs, parts[0])
		}
	}
	if len(refs) == 0 {
		return nil, fmt.Errorf("FETCH_HEAD contains zero merge-marked entries")
	}
	return refs, nil
}

func mapRemoteFetchRef(remoteName, fullMergeRef string, fetchSpecs []string) (string, error) {
	matchRefspec := func(pattern, ref string) (captured string, hasWild bool, matched bool) {
		if !strings.ContainsRune(pattern, '*') {
			return "", false, pattern == ref
		}
		star := strings.IndexByte(pattern, '*')
		if strings.IndexByte(pattern[star+1:], '*') >= 0 {
			return "", true, false
		}
		prefix, suffix := pattern[:star], pattern[star+1:]
		if strings.HasPrefix(ref, prefix) && strings.HasSuffix(ref, suffix) && len(ref) >= len(prefix)+len(suffix) {
			return ref[len(prefix) : len(ref)-len(suffix)], true, true
		}
		return "", true, false
	}

	effectiveSpecs := make([]string, 0, len(fetchSpecs))
	for _, raw := range fetchSpecs {
		if raw == "" {
			effectiveSpecs = nil
			continue
		}
		effectiveSpecs = append(effectiveSpecs, raw)
	}

	for _, raw := range effectiveSpecs {
		if strings.HasPrefix(raw, "^") {
			negPat := strings.TrimPrefix(raw, "^")
			if _, _, ok := matchRefspec(negPat, fullMergeRef); ok {
				return "", fmt.Errorf("remote.%s.fetch negative refspec %q excludes %q", remoteName, raw, fullMergeRef)
			}
		}
	}

	var matches []string
	seen := map[string]bool{}
	for _, raw := range effectiveSpecs {
		if strings.HasPrefix(raw, "^") {
			continue
		}
		colon := strings.IndexByte(raw, ':')
		if colon <= 0 {
			continue
		}
		src := strings.TrimPrefix(raw[:colon], "+")
		dst := raw[colon+1:]
		if dst == "" {
			continue
		}
		captured, hasWild, ok := matchRefspec(src, fullMergeRef)
		if !ok {
			continue
		}
		mapped := dst
		if hasWild {
			if strings.Count(dst, "*") != 1 {
				return "", fmt.Errorf("ambiguous remote.%s.fetch destination %q", remoteName, dst)
			}
			mapped = strings.Replace(dst, "*", captured, 1)
		}
		if !seen[mapped] {
			seen[mapped] = true
			matches = append(matches, mapped)
		}
	}
	if len(matches) == 1 {
		return matches[0], nil
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("multiple remote.%s.fetch refspecs matched %q", remoteName, fullMergeRef)
	}
	if len(effectiveSpecs) == 0 && strings.HasPrefix(fullMergeRef, "refs/heads/") {
		return "refs/remotes/" + remoteName + "/" + strings.TrimPrefix(fullMergeRef, "refs/heads/"), nil
	}
	return "", fmt.Errorf("no remote.%s.fetch refspec maps %q to a local tracking ref", remoteName, fullMergeRef)
}

func resolveBranchUpstreamRefs(res *ResolvedGitTarget, cfgOpts configQueryOptions) (refs []string, configured bool, errMsg string) {
	if !res.BranchKnown || res.Branch == "" {
		return nil, false, "CrossVerify merge gate: cannot determine upstream merge ref on detached HEAD or unknown branch; failing closed."
	}
	qctx := res.configQueryContext()
	mergeVals, err := queryGitConfigGetAll(qctx, cfgOpts, "branch."+res.Branch+".merge")
	if err != nil {
		return nil, false, fmt.Sprintf("CrossVerify merge gate: failed reading branch.%s.merge: %v; failing closed.", res.Branch, err)
	}
	if len(mergeVals) == 0 {
		return nil, false, ""
	}
	remoteName, hasRemote, rerr := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote")
	if rerr != nil {
		return nil, true, fmt.Sprintf("CrossVerify merge gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, rerr)
	}
	if !hasRemote || strings.TrimSpace(remoteName) == "" {
		return nil, true, fmt.Sprintf("CrossVerify merge gate: branch.%s.merge is configured without branch.%s.remote; failing closed.", res.Branch, res.Branch)
	}
	var fetchSpecs []string
	if remoteName != "." {
		var ferr error
		fetchSpecs, ferr = queryGitConfigGetAll(qctx, cfgOpts, "remote."+remoteName+".fetch")
		if ferr != nil {
			return nil, true, fmt.Sprintf("CrossVerify merge gate: failed reading remote.%s.fetch: %v; failing closed.", remoteName, ferr)
		}
	}
	seen := map[string]bool{}
	for _, rawMerge := range mergeVals {
		m := strings.TrimSpace(rawMerge)
		if m == "" {
			return nil, true, fmt.Sprintf("CrossVerify merge gate: empty branch.%s.merge entry; failing closed.", res.Branch)
		}
		fullMerge := m
		if !strings.HasPrefix(fullMerge, "refs/") {
			fullMerge = "refs/heads/" + fullMerge
		}
		tracked := fullMerge
		if remoteName != "." {
			var merr error
			tracked, merr = mapRemoteFetchRef(remoteName, fullMerge, fetchSpecs)
			if merr != nil {
				return nil, true, fmt.Sprintf("CrossVerify merge gate: could not map upstream %q (%v); failing closed.", m, merr)
			}
		}
		if gitResolveCommitSHA(res.RepoRoot, res.GitOpts, tracked) == "" {
			return nil, true, fmt.Sprintf("CrossVerify merge gate: configured upstream tracking ref %q could not be resolved to a local commit; failing closed.", tracked)
		}
		if !seen[tracked] {
			seen[tracked] = true
			refs = append(refs, tracked)
		}
	}
	if len(refs) == 0 {
		return nil, true, fmt.Sprintf("CrossVerify merge gate: branch.%s.merge yielded zero resolvable upstream refs; failing closed.", res.Branch)
	}
	return refs, true, ""
}

func resolveMergeTargets(res *ResolvedGitTarget, mergeRefs []string) {
	resolveMergeTargetsWithConfig(res, mergeRefs, configQueryOptions{})
}

func resolveMergeTargetsWithConfig(res *ResolvedGitTarget, mergeRefs []string, cfgOpts configQueryOptions) {
	if len(mergeRefs) > 0 {
		seen := map[string]bool{}
		var expanded []string
		for _, r := range mergeRefs {
			if r == "FETCH_HEAD" {
				fhRefs, err := parseFetchHeadFile(res.SelectedGitDir)
				if err != nil {
					res.ResolutionErr = fmt.Sprintf("CrossVerify merge gate: failed resolving FETCH_HEAD (%v); failing closed.", err)
					return
				}
				for _, fh := range fhRefs {
					if !seen[fh] {
						seen[fh] = true
						expanded = append(expanded, fh)
					}
				}
				continue
			}
			if r == "@{u}" || r == "@{upstream}" {
				upRefs, configured, errMsg := resolveBranchUpstreamRefs(res, cfgOpts)
				if errMsg != "" {
					res.ResolutionErr = errMsg
					return
				}
				if !configured {
					res.ResolutionErr = fmt.Sprintf("CrossVerify merge gate: %q requested but branch %q has no upstream configured; failing closed.", r, res.Branch)
					return
				}
				for _, ur := range upRefs {
					if !seen[ur] {
						seen[ur] = true
						expanded = append(expanded, ur)
					}
				}
				continue
			}
			if !seen[r] {
				seen[r] = true
				expanded = append(expanded, r)
			}
		}
		res.TargetRefs = expanded
		return
	}
	upRefs, configured, errMsg := resolveBranchUpstreamRefs(res, cfgOpts)
	if errMsg != "" {
		res.ResolutionErr = errMsg
		return
	}
	if configured {
		res.TargetRefs = upRefs
		return
	}
	fetchHeadPath := ""
	if strings.TrimSpace(res.SelectedGitDir) != "" {
		fetchHeadPath = filepath.Join(res.SelectedGitDir, "FETCH_HEAD")
	}
	if fetchHeadPath != "" {
		if _, statErr := os.Stat(fetchHeadPath); statErr == nil {
			fhRefs, err := parseFetchHeadFile(res.SelectedGitDir)
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify merge gate: failed resolving FETCH_HEAD (%v); failing closed.", err)
				return
			}
			res.TargetRefs = fhRefs
			return
		}
	}
	res.ResolutionErr = "CrossVerify merge gate: could not resolve merge source ref; specify an explicit verified branch before merging."
}

type pushSpecDedupKey struct {
	ref       string
	remoteRef string
	commitSHA string
}

func resolvePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions) {
	seenSpecs := map[pushSpecDedupKey]bool{}
	seenRefs := map[string]bool{}
	addSpec := func(sp TargetRefSpec) {
		key := pushSpecDedupKey{
			ref:       sp.Ref,
			remoteRef: sp.RemoteRef,
			commitSHA: sp.CommitSHA,
		}
		if !seenSpecs[key] {
			seenSpecs[key] = true
			res.TargetRefSpecs = append(res.TargetRefSpecs, sp)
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
	usedMirrorConfig := resolveBasePushTargets(res, spec, cfgOpts, addSpec)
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

	out, errOut, code, err := sandbox.RunHardenedGitWithOptions(
		context.Background(),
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
			_, mErrOut, mCode, mErr := sandbox.RunHardenedGitWithOptions(context.Background(), res.RepoRoot, res.GitOpts, nil, "merge-base", "--is-ancestor", tagCommit, outSHA)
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

func resolveBasePushTargets(res *ResolvedGitTarget, spec pushTargetSpec, cfgOpts configQueryOptions, addSpec func(TargetRefSpec)) (usedMirrorConfig bool) {
	if spec.invalidErr != "" {
		res.ResolutionErr = spec.invalidErr
		return false
	}
	if spec.deleteOnly {
		res.DeleteOnly = true
		return false
	}

	forEachRef := func(patterns ...string) ([]string, error) {
		args := append([]string{"for-each-ref", "--format=%(refname)"}, patterns...)
		out, errOut, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), res.RepoRoot, res.GitOpts, nil, args...)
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

	buildVerifiedSpec := func(rawSrc, canonicalSrc, remoteRef string) (TargetRefSpec, error) {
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

	qualifyDestRef := func(canonicalSrc, dst string) (string, error) {
		if dst == "" {
			return "", fmt.Errorf("CrossVerify push gate: empty push destination refspec; failing closed.")
		}
		if strings.HasPrefix(dst, "refs/") {
			if !session.IsValidCanonicalGitRef(dst) {
				return "", fmt.Errorf("CrossVerify push gate: invalid push destination ref %q; failing closed.", dst)
			}
			return dst, nil
		}
		if strings.HasPrefix(dst, "heads/") || strings.HasPrefix(dst, "tags/") || strings.HasPrefix(dst, "remotes/") {
			full := "refs/" + dst
			if !session.IsValidCanonicalGitRef(full) {
				return "", fmt.Errorf("CrossVerify push gate: invalid push destination ref %q; failing closed.", dst)
			}
			return full, nil
		}
		if strings.EqualFold(dst, "HEAD") {
			return "", fmt.Errorf("CrossVerify push gate: destination ref 'HEAD' depends on remote symbolic HEAD and cannot be verified statically; failing closed.")
		}
		if strings.HasPrefix(canonicalSrc, "refs/heads/") {
			full := "refs/heads/" + dst
			if !session.IsValidCanonicalGitRef(full) {
				return "", fmt.Errorf("CrossVerify push gate: invalid push destination ref %q; failing closed.", dst)
			}
			return full, nil
		}
		if strings.HasPrefix(canonicalSrc, "refs/tags/") {
			full := "refs/tags/" + dst
			if !session.IsValidCanonicalGitRef(full) {
				return "", fmt.Errorf("CrossVerify push gate: invalid push destination ref %q; failing closed.", dst)
			}
			return full, nil
		}
		return "", fmt.Errorf("CrossVerify push gate: unqualified destination %q with non-symbolic source cannot be verified without remote refs; specify canonical refs/... destination.", dst)
	}

	resolveCanonicalSource := func(src string) (string, error) {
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

	resolveRefspec := func(ps pushRefSpec) error {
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
			matches, err := forEachRef(patterns...)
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
						qdst, qerr := qualifyDestRef(m, mappedRaw)
						if qerr != nil {
							return qerr
						}
						dst = qdst
					} else {
						if len(matches) > 1 {
							return fmt.Errorf("CrossVerify push gate: wildcard source %q matched multiple refs for single destination %q; failing closed.", src, ps.dest)
						}
						qdst, qerr := qualifyDestRef(m, ps.dest)
						if qerr != nil {
							return qerr
						}
						dst = qdst
					}
				}
				sp, berr := buildVerifiedSpec(m, m, dst)
				if berr != nil {
					return berr
				}
				addSpec(sp)
			}
			return nil
		}
		canonicalSrc, cerr := resolveCanonicalSource(src)
		if cerr != nil {
			return cerr
		}
		var remoteRef string
		if !ps.hasColon {
			if canonicalSrc == "" {
				return fmt.Errorf("CrossVerify push gate: unqualified push refspec %q does not resolve to a symbolic local ref; specify explicit <src>:<dst>.", src)
			}
			remoteRef = canonicalSrc
		} else {
			qdst, qerr := qualifyDestRef(canonicalSrc, ps.dest)
			if qerr != nil {
				return qerr
			}
			remoteRef = qdst
		}
		sp, berr := buildVerifiedSpec(src, canonicalSrc, remoteRef)
		if berr != nil {
			return berr
		}
		addSpec(sp)
		return nil
	}

	refSpecs := spec.refSpecs
	if len(refSpecs) == 0 && len(spec.sourceRefs) > 0 {
		refSpecs = make([]pushRefSpec, 0, len(spec.sourceRefs))
		for _, s := range spec.sourceRefs {
			refSpecs = append(refSpecs, pushRefSpec{source: s})
		}
	}

	if spec.hasAll || spec.hasTags || spec.hasMirror || len(refSpecs) > 0 {
		if spec.hasAll {
			refs, err := forEachRef("refs/heads")
			if err != nil || len(refs) == 0 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate local branches for --all (err=%v); failing closed.", err)
				return false
			}
			for _, r := range refs {
				sp, berr := buildVerifiedSpec(r, r, r)
				if berr != nil {
					res.ResolutionErr = berr.Error()
					return false
				}
				addSpec(sp)
			}
		}
		if spec.hasTags {
			refs, err := forEachRef("refs/tags")
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate tags for --tags: %v; failing closed.", err)
				return false
			}
			for _, r := range refs {
				sp, berr := buildVerifiedSpec(r, r, r)
				if berr != nil {
					res.ResolutionErr = berr.Error()
					return false
				}
				addSpec(sp)
			}
		}
		if spec.hasMirror {
			refs, err := forEachRef("refs")
			if err != nil || len(refs) == 0 {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for --mirror (err=%v); failing closed.", err)
				return false
			}
			for _, r := range refs {
				sp, berr := buildVerifiedSpec(r, r, r)
				if berr != nil {
					res.ResolutionErr = berr.Error()
					return false
				}
				addSpec(sp)
			}
		}
		for _, ps := range refSpecs {
			if err := resolveRefspec(ps); err != nil {
				res.ResolutionErr = err.Error()
				return false
			}
		}
		if len(res.TargetRefSpecs) == 0 {
			res.ResolutionErr = "CrossVerify push gate: push resolved to zero verifiable refs; failing closed."
			return false
		}
		return false
	}

	// Implicit push (`git push` or `git push <remote>` with no explicit refspecs).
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

	remote := spec.remote
	if remote == "" {
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = "CrossVerify push gate: cannot determine implicit push target on detached HEAD or unknown branch; failing closed."
			return false
		}
		if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".pushRemote"); err != nil {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.pushRemote: %v; failing closed.", res.Branch, err)
			return false
		} else if ok && v != "" {
			remote = v
		}
		if remote == "" {
			if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "remote.pushDefault"); err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.pushDefault: %v; failing closed.", err)
				return false
			} else if ok && v != "" {
				remote = v
			}
		}
		if remote == "" {
			if v, ok, err := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote"); err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, err)
				return false
			} else if ok && v != "" {
				remote = v
			}
		}
		if remote == "" {
			remotes, rerr := getConfiguredRemotes()
			if rerr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", rerr)
				return false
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
					return false
				}
			}
		}
	}

	if remote != "" && !strings.ContainsAny(remote, "\n\x00") {
		queryRemoteConfig := !strings.ContainsAny(remote, "/\\:")
		if !queryRemoteConfig {
			remotes, rerr := getConfiguredRemotes()
			if rerr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed querying configured remotes: %v; failing closed.", rerr)
				return false
			}
			for _, r := range remotes {
				if r == remote {
					queryRemoteConfig = true
					break
				}
			}
		}
		if queryRemoteConfig {
			mirror, hasMirror, merr := queryGitConfigBoolGet(qctx, cfgOpts, "remote."+remote+".mirror")
			if merr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.mirror: %v; failing closed.", remote, merr)
				return false
			}
			if hasMirror && mirror {
				refs, err := forEachRef("refs")
				if err != nil || len(refs) == 0 {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: could not enumerate all refs for remote.%s.mirror (err=%v); failing closed.", remote, err)
					return false
				}
				for _, r := range refs {
					sp, berr := buildVerifiedSpec(r, r, r)
					if berr != nil {
						res.ResolutionErr = berr.Error()
						return false
					}
					addSpec(sp)
				}
				return true
			}
			pushSpecs, err := queryGitConfigGetAll(qctx, cfgOpts, "remote."+remote+".push")
			if err != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading remote.%s.push: %v; failing closed.", remote, err)
				return false
			}
			if len(pushSpecs) > 0 {
				sawDeleteSpec := false
				for _, rawSpec := range pushSpecs {
					if rawSpec == "" || strings.HasPrefix(rawSpec, "^") || strings.Count(rawSpec, ":") > 1 {
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: ambiguous or unsupported remote.%s.push refspec %q; failing closed.", remote, rawSpec)
						return false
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
							return false
						}
						if hasColon && dst != "" {
							sawDeleteSpec = true
							continue
						}
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push contains invalid empty refspec %q; failing closed.", remote, rawSpec)
						return false
					}
					if err := resolveRefspec(pushRefSpec{
						source:   src,
						dest:     dst,
						hasColon: hasColon,
						force:    force,
					}); err != nil {
						res.ResolutionErr = err.Error()
						return false
					}
				}
				if len(res.TargetRefSpecs) == 0 {
					if sawDeleteSpec {
						res.DeleteOnly = true
						return false
					}
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: remote.%s.push yielded no verifiable local source refs; failing closed.", remote)
					return false
				}
				return false
			}
		}
	}

	pushDefaultRaw, hasPD, err := queryGitConfigGet(qctx, cfgOpts, "push.default")
	if err != nil {
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading push.default: %v; failing closed.", err)
		return false
	}
	pushDefault := "simple"
	if hasPD && pushDefaultRaw != "" {
		pushDefault = strings.ToLower(strings.TrimSpace(pushDefaultRaw))
	}

	switch pushDefault {
	case "nothing":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'nothing'; specify an explicit verified refspec before pushing."
		return false
	case "matching":
		res.ResolutionErr = "CrossVerify push gate: push.default is 'matching', which depends on remote refs and cannot be verified unambiguously before push. Specify an explicit refspec and audit before pushing."
		return false
	case "current", "simple", "upstream", "tracking":
		if !res.BranchKnown || res.Branch == "" {
			res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q cannot resolve branch on detached HEAD or unknown branch; failing closed.", pushDefault)
			return false
		}
		localRef := "refs/heads/" + res.Branch
		remoteRef := localRef
		if pushDefault != "current" {
			branchRemote, hasBranchRemote, brErr := queryGitConfigGet(qctx, cfgOpts, "branch."+res.Branch+".remote")
			if brErr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.remote: %v; failing closed.", res.Branch, brErr)
				return false
			}
			mergeVals, mErr := queryGitConfigGetAll(qctx, cfgOpts, "branch."+res.Branch+".merge")
			if mErr != nil {
				res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: failed reading branch.%s.merge: %v; failing closed.", res.Branch, mErr)
				return false
			}
			if pushDefault == "upstream" || pushDefault == "tracking" {
				if !hasBranchRemote || strings.TrimSpace(branchRemote) == "" || (remote != "" && branchRemote != remote) {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q target remote %q does not match branch.%s.remote (%q); failing closed.", pushDefault, remote, res.Branch, branchRemote)
					return false
				}
				if len(mergeVals) != 1 {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: push.default=%q requires exactly one branch.%s.merge upstream ref (got %d); failing closed.", pushDefault, res.Branch, len(mergeVals))
					return false
				}
				dst := strings.TrimSpace(mergeVals[0])
				if dst == "" {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: empty branch.%s.merge entry; failing closed.", res.Branch)
					return false
				}
				if !strings.HasPrefix(dst, "refs/") {
					dst = "refs/heads/" + dst
				}
				if !session.IsValidCanonicalGitRef(dst) {
					res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: invalid upstream destination ref %q in branch.%s.merge; failing closed.", dst, res.Branch)
					return false
				}
				remoteRef = dst
			} else { // "simple"
				isTriangular := hasBranchRemote && strings.TrimSpace(branchRemote) != "" && remote != "" && branchRemote != remote
				if !isTriangular && len(mergeVals) > 0 {
					if len(mergeVals) > 1 {
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: ambiguous multiple branch.%s.merge values (%d); failing closed.", res.Branch, len(mergeVals))
						return false
					}
					dst := strings.TrimSpace(mergeVals[0])
					if dst == "" {
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: empty branch.%s.merge entry; failing closed.", res.Branch)
						return false
					}
					if !strings.HasPrefix(dst, "refs/") {
						dst = "refs/heads/" + dst
					}
					if !session.IsValidCanonicalGitRef(dst) {
						res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: invalid upstream destination ref %q in branch.%s.merge; failing closed.", dst, res.Branch)
						return false
					}
					remoteRef = dst
				}
			}
		}
		sp, berr := buildVerifiedSpec(localRef, localRef, remoteRef)
		if berr != nil {
			res.ResolutionErr = berr.Error()
			return false
		}
		addSpec(sp)
	default:
		res.ResolutionErr = fmt.Sprintf("CrossVerify push gate: unsupported push.default=%q; failing closed.", pushDefault)
	}
	return false
}

func gitShowRefExists(repoRoot string, gitOpts sandbox.GitRunOptions, fullRef string) bool {
	if strings.TrimSpace(repoRoot) == "" || strings.TrimSpace(fullRef) == "" {
		return false
	}
	guardGitExec("gitShowRefExists")
	_, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "show-ref", "--verify", "--quiet", fullRef)
	return err == nil && code == 0
}

func gitResolveSymbolicHEAD(repoRoot string, gitOpts sandbox.GitRunOptions) string {
	if strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	guardGitExec("gitResolveSymbolicHEAD")
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "symbolic-ref", "--quiet", "HEAD")
	if err != nil || code != 0 {
		return ""
	}
	s := strings.TrimSpace(out)
	if strings.HasPrefix(s, "refs/") {
		return s
	}
	return ""
}

func gitResolveSymbolicFullRef(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	if strings.TrimSpace(ref) == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--symbolic-full-name", ref)
	if err != nil || code != 0 {
		return ""
	}
	s := strings.TrimSpace(out)
	if strings.HasPrefix(s, "refs/") {
		return s
	}
	return ""
}

func populateTargetRefSpecs(res *ResolvedGitTarget) {
	if res == nil || res.ResolutionErr != "" || len(res.TargetRefs) == 0 {
		if res != nil {
			res.TargetRefSpecs = nil
		}
		return
	}
	specs := make([]TargetRefSpec, 0, len(res.TargetRefs))
	for _, r := range res.TargetRefs {
		symRef := gitResolveSymbolicFullRef(res.RepoRoot, res.GitOpts, r)
		commitSHA := gitResolveCommitSHA(res.RepoRoot, res.GitOpts, r)
		if commitSHA == "" {
			specs = append(specs, TargetRefSpec{Ref: symRef, CommitSHA: r})
			continue
		}
		treeSHA := gitResolveTreeSHA(res.RepoRoot, res.GitOpts, commitSHA)
		specs = append(specs, TargetRefSpec{Ref: symRef, CommitSHA: commitSHA, TreeSHA: treeSHA})
	}
	res.TargetRefSpecs = specs
}
