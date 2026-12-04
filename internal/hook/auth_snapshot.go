package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func hasCompleteSnapshot(b *types.PassBinding) bool {
	if b == nil {
		return false
	}
	return (b.FileHashesTracked && b.DeletedFilesTracked) || b.TreeSHA != ""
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
		out, _, code, err := runHardenedGit("commitMatchesBinding:ls-tree", repoRoot, gitOpts, nil, "ls-tree", "-r", "-z", targetCommitSHA)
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
		out, _, code, err := runHardenedGit("commitMatchesBinding:diff-tree", repoRoot, gitOpts, nil, "diff-tree", "-r", "--raw", "--no-renames", "-z", binding.HeadSHA, targetCommitSHA)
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
	out, _, code, err := runHardenedGit("gitStagedModeAndOID", repoRoot, gitOpts, nil, "ls-files", "--stage", "-z", "--", relSlash)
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
	if out, _, code, err := runHardenedGit("gitUseFilemode", repoRoot, gitOpts, nil, "config", "--bool", "core.filemode"); err == nil && code == 0 {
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
	out, _, code, err := runHardenedGit("gitCurrentHeadFullSHA", repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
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
		out, _, code, cerr := runHardenedGit("gitWorkingTreeModeAndOID", repoRoot, gitOpts, []byte(target), "hash-object", "--stdin")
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
	out, _, code, err := runHardenedGit("gitWorkingTreeModeAndOID", repoRoot, gitOpts, nil, "hash-object", "--", relSlash)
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
	out, _, code, err := runHardenedGit("checkGitFilterAttrAtCommit", repoRoot, gitOpts, nil, "check-attr", "--source", commitSHA, "filter", "-z", "--", relSlash)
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
	sizeOut, _, sCode, sErr := runHardenedGit("verifyLFSPointerAgainstWorkingTree:size", repoRoot, gitOpts, nil, "cat-file", "-s", ptrOID)
	if sErr != nil || sCode != 0 {
		return false
	}
	blobSize, perr := strconv.ParseInt(strings.TrimSpace(sizeOut), 10, 64)
	if perr != nil || blobSize <= 0 || blobSize > 1024 {
		return false
	}
	blobOut, _, bCode, bErr := runHardenedGit("verifyLFSPointerAgainstWorkingTree:blob", repoRoot, gitOpts, nil, "cat-file", "blob", ptrOID)
	if bErr != nil || bCode != 0 {
		return false
	}
	ptrSHA256, ptrSize, ok := sandbox.ParseGitLFSPointer([]byte(blobOut))
	if !ok {
		return false
	}
	guardGitExec("verifyLFSPointerAgainstWorkingTree:hash")
	wtSig, wtSHA256, wtSize, ok := sandbox.HashWorkingTreeFileForHook(context.Background(), repoRoot, gitOpts, relSlash, useFilemode, ptrMode)
	if !ok {
		return false
	}
	if (expectedSig != "" && wtSig != expectedSig) || wtSHA256 != ptrSHA256 || wtSize != ptrSize {
		return false
	}
	return true
}

func gitCheckAttrFilter(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash string) string {
	guardGitExec("gitCheckAttrFilter")
	return sandbox.CheckGitFilterAttr(context.Background(), repoRoot, gitOpts, relSlash)
}

// isVerifiedGitLFSMatch cryptographically verifies a Git LFS pointer blob in the index against
// the live hydrated working-tree file in pure Go without ever executing filter.lfs.clean (F-004).
func isVerifiedGitLFSMatch(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, expectedSig string, useFilemode bool) (matched bool, filterAttr string) {
	guardGitExec("isVerifiedGitLFSMatch")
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
	guardGitExec("isVerifiedFilteredStagedMatch")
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

// workspaceMatchesBindingDetailed compares the live Git HEAD, index, and working tree strictly against
// binding's cryptographic snapshot with zero filesystem mtime fallback.
func workspaceMatchesBindingDetailed(repoRoot, selectedGitDir string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding) ([]string, DenialCode) {
	return workspaceMatchesBindingDetailedWithOptions(repoRoot, selectedGitDir, gitOpts, binding, false)
}

// workspaceMatchesBindingDetailedWithOptions compares the live Git HEAD, index, and working tree
// strictly against binding's cryptographic snapshot, optionally honoring prospective `git commit -a`/`--all`
// tracked auto-staging without ever mutating the live index or executing repository clean filters.
func workspaceMatchesBindingDetailedWithOptions(repoRoot, selectedGitDir string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding, autoStageAll bool) ([]string, DenialCode) {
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
		out, _, code, err := runHardenedGit("workspaceMatchesBindingDetailed:status", repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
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

	out, _, code, err := runHardenedGit("workspaceMatchesBindingDetailed:status", repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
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

	verifyAutoStageWorktreeEntry := func(relSlash string, isIndexDiverged bool) (hitLimit bool) {
		expectedSig, exists := binding.FileHashes[relSlash]
		filterAttr := gitCheckAttrFilter(repoRoot, gitOpts, relSlash)
		if filterAttr == "lfs" {
			idxMode, idxOID := gitStagedModeAndOID(repoRoot, gitOpts, relSlash)
			if exists && expectedSig != "" && verifyLFSPointerAgainstWorkingTree(repoRoot, gitOpts, relSlash, idxMode, idxOID, expectedSig, useFilemode) {
				seenCurrentHashes[relSlash] = true
				seenStagedHashes[relSlash] = true
				return false
			}
			if isIndexDiverged {
				return addStale(relSlash+" (index/worktree diverged)", DenialIndexWorktreeDiverged)
			}
			if exists && expectedSig != "" {
				return addStale(relSlash+" (LFS working-tree change is not staged as a verified pointer; stage it with git add and re-run crossverify)", DenialSnapshotMismatch)
			}
			return addStale(relSlash+" (content or mode differs from verified review)", DenialSnapshotMismatch)
		}
		if filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" {
			return addStale(fmt.Sprintf("%s (content-transforming clean filter %q cannot be auto-staged safely before execution; stage it with git add and re-run crossverify)", relSlash, filterAttr), DenialSnapshotMismatch)
		}
		actualSig := gitWorkingTreeModeAndOID(repoRoot, gitOpts, relSlash, useFilemode)
		if !exists || expectedSig == "" || actualSig == "" || actualSig != expectedSig {
			if isIndexDiverged {
				return addStale(relSlash+" (index/worktree diverged)", DenialIndexWorktreeDiverged)
			}
			return addStale(relSlash+" (content or mode differs from verified review)", DenialSnapshotMismatch)
		}
		seenCurrentHashes[relSlash] = true
		seenStagedHashes[relSlash] = true
		return false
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
			isUnmerged := statusCode == "DD" || statusCode == "AA" || statusCode[0] == 'U' || statusCode[1] == 'U'
			if autoStageAll && !isUnmerged && statusCode[0] != 'D' {
				if statusCode[1] == 'D' {
					if statusCode[0] == 'M' || statusCode[0] == 'R' || statusCode[0] == 'T' {
						if statusCode[0] == 'R' && oldPath != "" {
							staleAdded, hitLimit := verifyStagedRenameSource(oldPath)
							if hitLimit {
								break
							}
							if staleAdded {
								continue
							}
						}
						seenCurrentDeleted[relSlash] = true
						seenStagedDeleted[relSlash] = true
						if !verifiedDeleted[relSlash] {
							if addStale(relSlash+" (deleted)", DenialFileDeleted) {
								break
							}
						}
						continue
					}
					if addStale(relSlash+" (index/worktree diverged)", DenialIndexWorktreeDiverged) {
						break
					}
					continue
				}
				if statusCode[1] == 'M' || statusCode[1] == 'T' {
					if statusCode[0] == 'R' && oldPath != "" {
						staleAdded, hitLimit := verifyStagedRenameSource(oldPath)
						if hitLimit {
							break
						}
						if staleAdded {
							continue
						}
					}
					if verifyAutoStageWorktreeEntry(relSlash, true) {
						break
					}
					continue
				}
			}
			if !autoStageAll && !isUnmerged && statusCode[0] != 'D' && statusCode[1] != 'D' {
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
			if statusCode[0] == 'D' || autoStageAll {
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
		} else if autoStageAll && (statusCode == " M" || statusCode == " T") {
			if verifyAutoStageWorktreeEntry(relSlash, false) {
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
			if actualSig == "" && (statusCode == "??" || !autoStageAll) {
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
