package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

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
