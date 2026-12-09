package orchestrator

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
)

const (
	localReviewSnapshotPrefix   = "revsnap_v1:"
	maxUntrackedSnippetReadSize = 256 * 1024
	maxUntrackedSnippetPerFile  = 16 * 1024
	maxNonGitWalkFiles          = 2000
	sensitiveOmittedPlaceholder = "[sensitive-file]"
)

// LineRange represents an inclusive 1-based preimage line range [Start, End] (F-008).
type LineRange struct {
	Start int
	End   int
}

// LocalReviewSnapshot captures a strictly local, deny-filtered, secret-redacted,
// separated snapshot of workspace changes across HEAD->Index (staged), Index->Worktree
// (unstaged), and eligible untracked files, along with a deterministic canonical identity
// and bounded diff payload (F-007, F-008).
type LocalReviewSnapshot struct {
	CanonicalSnapshotID string
	WorkspaceRoot       string
	Branch              string
	HeadSHA             string
	Clean               bool
	StagedFiles         []string
	UnstagedFiles       []string
	UntrackedFiles      []string
	DeletedFiles        []string
	DeletedLineRanges   map[string][]LineRange
	RenamedFiles        []string
	ChangedFiles        []string
	ChangedLines        int
	StagedDiff          string
	UnstagedDiff        string
	UntrackedSnippets   string
	DiffPayload         string
	Truncated           bool
	OmittedFiles        []string
	IncompleteReason    string
}

type diffFileSection struct {
	pathA   string
	pathB   string
	content string
}

func (d diffFileSection) displayPath() string {
	if d.pathB != "" && d.pathB != "/dev/null" {
		return d.pathB
	}
	if d.pathA != "" && d.pathA != "/dev/null" {
		return d.pathA
	}
	return ""
}

type gitStageBlob struct {
	mode string
	oid  string
}

type gitNameStatusEntry struct {
	status  string
	oldPath string
	newPath string
}

// CollectLocalReviewSnapshot inspects sb strictly locally (zero network/GitHub calls),
// separating HEAD->Index staged changes, Index->Worktree unstaged changes, and eligible
// untracked files after applying sandbox deny-globs, excludeGlobs, and secret redaction.
// Works for top-level Git repos, nested workspace roots inside a parent Git repo, unborn
// HEAD repos, and non-Git directories.
func CollectLocalReviewSnapshot(
	ctx context.Context,
	sb *sandbox.Sandbox,
	excludeGlobs []string,
	maxDiffBytes int,
) (LocalReviewSnapshot, error) {
	if sb == nil {
		return LocalReviewSnapshot{}, fmt.Errorf("sandbox is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return LocalReviewSnapshot{}, err
	}
	if maxDiffBytes <= 0 {
		maxDiffBytes = config.DefaultAutoReviewMaxDiffBytes
	}

	snap := LocalReviewSnapshot{
		WorkspaceRoot: sb.Root(),
	}

	if !isInsideGitWorkTree(ctx, sb.Root()) {
		return collectNonGitLocalReviewSnapshot(ctx, sb, excludeGlobs, maxDiffBytes)
	}

	// Discover workspace prefix relative to Git repository root (supports nested workspace roots).
	prefix := ""
	if pOut, _, pCode, pErr := sandbox.RunHardenedGit(ctx, sb.Root(), "rev-parse", "--show-prefix"); pErr == nil && pCode == 0 {
		prefix = normalizeGitShowPrefix(pOut)
	}

	// Resolve branch and HEAD commit SHA (handles unborn HEAD cleanly).
	hasHead := false
	if hOut, _, hCode, hErr := sandbox.RunHardenedGit(ctx, sb.Root(), "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); hErr == nil && hCode == 0 {
		if sha := strings.TrimSpace(hOut); sha != "" {
			snap.HeadSHA = sha
			hasHead = true
		}
	}
	if bOut, _, bCode, bErr := sandbox.RunHardenedGit(ctx, sb.Root(), "rev-parse", "--abbrev-ref", "HEAD"); bErr == nil && bCode == 0 {
		snap.Branch = strings.TrimSpace(bOut)
	} else if sOut, _, sCode, sErr := sandbox.RunHardenedGit(ctx, sb.Root(), "symbolic-ref", "--short", "HEAD"); sErr == nil && sCode == 0 {
		snap.Branch = strings.TrimSpace(sOut)
	}

	toWSRel := func(repoRel string) (string, bool) {
		p := strings.ReplaceAll(strings.TrimSpace(repoRel), "\\", "/")
		p = strings.TrimPrefix(p, "./")
		if prefix != "" {
			if !strings.HasPrefix(p, prefix) {
				return "", false
			}
			p = strings.TrimPrefix(p, prefix)
		}
		p = path.Clean(strings.TrimPrefix(p, "./"))
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || p == ".git" || strings.HasPrefix(p, ".git/") {
			return "", false
		}
		return p, true
	}

	omittedSet := map[string]bool{}
	var excludedPolicyCount int
	var binaryOrLargeCount int

	recordOmitted := func(label string) {
		if label != "" {
			omittedSet[label] = true
		}
	}

	// checkEligibility returns (allowed, isSensitive).
	checkEligibility := func(wsRel string) (bool, bool) {
		if wsRel == "" {
			return false, false
		}
		if isSensitiveOrAncestor(sb, wsRel) {
			return false, true
		}
		if len(excludeGlobs) > 0 && config.MatchRestrictedPath(wsRel, excludeGlobs) {
			return false, false
		}
		return true, false
	}

	excludedPathsSeen := map[string]bool{}
	recordPolicyExclusion := func(wsRel string, sensitive bool) {
		if wsRel == "" {
			return
		}
		if !excludedPathsSeen[wsRel] {
			excludedPathsSeen[wsRel] = true
			excludedPolicyCount++
		}
		if sensitive {
			recordOmitted(sensitiveOmittedPlaceholder)
		} else {
			recordOmitted(wsRel)
		}
	}

	stagedSet := map[string]bool{}
	unstagedSet := map[string]bool{}
	untrackedSet := map[string]bool{}
	deletedSet := map[string]bool{}
	renamedSet := map[string]bool{}
	changedSet := map[string]bool{}

	stagedTokenMap := map[string]string{}
	unstagedTokenMap := map[string]string{}
	untrackedTokenMap := map[string]string{}

	// -------------------------------------------------------------------------
	// 1. HEAD -> Index (staged changes): read exact (mode, blobOID) from index
	// -------------------------------------------------------------------------
	indexEntries := map[string]gitStageBlob{}
	if lsOut, _, lsCode, lsErr := sandbox.RunHardenedGit(ctx, sb.Root(), "ls-files", "--stage", "--full-name", "-z", "--", "."); lsErr == nil && lsCode == 0 {
		for _, rec := range parseGitLsFilesStageZEntries(lsOut) {
			wsRel, ok := toWSRel(rec.repoPath)
			if !ok {
				continue
			}
			// Prefer stage 0; store higher stage only if stage 0 absent.
			if _, exists := indexEntries[wsRel]; !exists || rec.stage == "0" {
				indexEntries[wsRel] = gitStageBlob{mode: rec.mode, oid: rec.oid}
			}
		}
	}

	if hasHead {
		if nsOut, _, nsCode, nsErr := sandbox.RunHardenedGit(ctx, sb.Root(), "diff", "--cached", "--name-status", "-M", "-z", "HEAD", "--", "."); nsErr == nil && nsCode == 0 {
			for _, ent := range parseGitNameStatusZ(nsOut) {
				code := ent.status
				if code == "" {
					continue
				}
				switch code[0] {
				case 'R', 'C':
					oldWS, oldOK := toWSRel(ent.oldPath)
					newWS, newOK := toWSRel(ent.newPath)
					if !oldOK && !newOK {
						continue
					}
					if oldOK {
						if allowed, sens := checkEligibility(oldWS); !allowed {
							recordPolicyExclusion(oldWS, sens)
							continue
						}
					}
					if newOK {
						if allowed, sens := checkEligibility(newWS); !allowed {
							recordPolicyExclusion(newWS, sens)
							continue
						}
					}
					if code[0] == 'R' {
						fromLabel := oldWS
						if !oldOK {
							fromLabel = "[outside-workspace]"
						}
						if newOK {
							renamedSet[fromLabel+" -> "+newWS] = true
						}
					}
					if newOK {
						stagedSet[newWS] = true
						changedSet[newWS] = true
						ie := indexEntries[newWS]
						stagedTokenMap[newWS] = fmt.Sprintf("%s:%s:%s", newWS, ie.mode, ie.oid)
					}
				case 'D':
					wsRel, ok := toWSRel(ent.newPath)
					if !ok {
						continue
					}
					if allowed, sens := checkEligibility(wsRel); !allowed {
						recordPolicyExclusion(wsRel, sens)
						continue
					}
					stagedSet[wsRel] = true
					deletedSet[wsRel] = true
					changedSet[wsRel] = true
					stagedTokenMap[wsRel] = wsRel + ":deleted"
				default:
					wsRel, ok := toWSRel(ent.newPath)
					if !ok {
						continue
					}
					if allowed, sens := checkEligibility(wsRel); !allowed {
						recordPolicyExclusion(wsRel, sens)
						continue
					}
					stagedSet[wsRel] = true
					changedSet[wsRel] = true
					ie := indexEntries[wsRel]
					stagedTokenMap[wsRel] = fmt.Sprintf("%s:%s:%s", wsRel, ie.mode, ie.oid)
				}
			}
		}
	} else {
		// Unborn HEAD: every staged index entry is a new staged file.
		for wsRel, ie := range indexEntries {
			if allowed, sens := checkEligibility(wsRel); !allowed {
				recordPolicyExclusion(wsRel, sens)
				continue
			}
			stagedSet[wsRel] = true
			changedSet[wsRel] = true
			stagedTokenMap[wsRel] = fmt.Sprintf("%s:%s:%s", wsRel, ie.mode, ie.oid)
		}
	}

	var stagedSections []diffFileSection
	stagedDiffArgs := []string{"diff", "--cached", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty", "--relative", "-M"}
	if hasHead {
		stagedDiffArgs = append(stagedDiffArgs, "HEAD")
	}
	stagedDiffArgs = append(stagedDiffArgs, "--", ".")
	if sDiffOut, _, sDiffCode, sDiffErr := sandbox.RunHardenedGit(ctx, sb.Root(), stagedDiffArgs...); sDiffErr == nil && sDiffCode == 0 && sDiffOut != "" {
		stagedSections = filterAndRedactDiffSections(sDiffOut, checkEligibility, recordPolicyExclusion)
	}

	// -------------------------------------------------------------------------
	// 2. Index -> Worktree (unstaged changes): diff + live worktree SHA-256
	// -------------------------------------------------------------------------
	if nsOut, _, nsCode, nsErr := sandbox.RunHardenedGit(ctx, sb.Root(), "diff", "--name-status", "-M", "-z", "--", "."); nsErr == nil && nsCode == 0 {
		for _, ent := range parseGitNameStatusZ(nsOut) {
			code := ent.status
			if code == "" {
				continue
			}
			switch code[0] {
			case 'R', 'C':
				oldWS, oldOK := toWSRel(ent.oldPath)
				newWS, newOK := toWSRel(ent.newPath)
				if !oldOK && !newOK {
					continue
				}
				if oldOK {
					if allowed, sens := checkEligibility(oldWS); !allowed {
						recordPolicyExclusion(oldWS, sens)
						continue
					}
				}
				if newOK {
					if allowed, sens := checkEligibility(newWS); !allowed {
						recordPolicyExclusion(newWS, sens)
						continue
					}
				}
				if code[0] == 'R' && newOK {
					fromLabel := oldWS
					if !oldOK {
						fromLabel = "[outside-workspace]"
					}
					renamedSet[fromLabel+" -> "+newWS] = true
				}
				if newOK {
					unstagedSet[newWS] = true
					changedSet[newWS] = true
					unstagedTokenMap[newWS] = newWS + ":" + hashLiveWorktreeFile(sb, newWS)
				}
			case 'D':
				wsRel, ok := toWSRel(ent.newPath)
				if !ok {
					continue
				}
				if allowed, sens := checkEligibility(wsRel); !allowed {
					recordPolicyExclusion(wsRel, sens)
					continue
				}
				unstagedSet[wsRel] = true
				deletedSet[wsRel] = true
				changedSet[wsRel] = true
				unstagedTokenMap[wsRel] = wsRel + ":deleted"
			default:
				wsRel, ok := toWSRel(ent.newPath)
				if !ok {
					continue
				}
				if allowed, sens := checkEligibility(wsRel); !allowed {
					recordPolicyExclusion(wsRel, sens)
					continue
				}
				unstagedSet[wsRel] = true
				changedSet[wsRel] = true
				unstagedTokenMap[wsRel] = wsRel + ":" + hashLiveWorktreeFile(sb, wsRel)
			}
		}
	}

	var unstagedSections []diffFileSection
	if uDiffOut, _, uDiffCode, uDiffErr := sandbox.RunHardenedGit(ctx, sb.Root(), "diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty", "--relative", "-M", "--", "."); uDiffErr == nil && uDiffCode == 0 && uDiffOut != "" {
		unstagedSections = filterAndRedactDiffSections(uDiffOut, checkEligibility, recordPolicyExclusion)
	}

	// -------------------------------------------------------------------------
	// 3. Eligible Untracked Files: SHA-256 + bounded text snippets
	// -------------------------------------------------------------------------
	var untrackedSections []diffFileSection
	var untrackedLineCount int
	if otOut, _, otCode, otErr := sandbox.RunHardenedGit(ctx, sb.Root(), "ls-files", "--others", "--exclude-standard", "--full-name", "-z", "--", "."); otErr == nil && otCode == 0 && otOut != "" {
		var untrackedPaths []string
		for _, raw := range strings.Split(otOut, "\x00") {
			if raw == "" {
				continue
			}
			wsRel, ok := toWSRel(raw)
			if !ok {
				continue
			}
			if isTransientAtomicFile(path.Base(wsRel)) {
				continue
			}
			if allowed, sens := checkEligibility(wsRel); !allowed {
				recordPolicyExclusion(wsRel, sens)
				continue
			}
			untrackedPaths = append(untrackedPaths, wsRel)
		}
		sort.Strings(untrackedPaths)

		for _, wsRel := range untrackedPaths {
			untrackedSet[wsRel] = true
			changedSet[wsRel] = true

			data, shaHex, _, tooLarge, rerr := sb.ReadWorkspaceBytesLimited(wsRel, maxUntrackedSnippetReadSize)
			if rerr != nil {
				// Could be symlink or non-regular file; hash safely if possible and skip snippet.
				untrackedTokenMap[wsRel] = wsRel + ":" + hashLiveWorktreeFile(sb, wsRel)
				binaryOrLargeCount++
				recordOmitted(wsRel)
				continue
			}
			if tooLarge {
				untrackedTokenMap[wsRel] = wsRel + ":" + hashLiveWorktreeFile(sb, wsRel)
				binaryOrLargeCount++
				recordOmitted(wsRel)
				continue
			}
			untrackedTokenMap[wsRel] = wsRel + ":" + shaHex
			if isBinaryContent(data) {
				binaryOrLargeCount++
				recordOmitted(wsRel)
				continue
			}
			snippet, lines := buildUntrackedSnippet(wsRel, string(data), maxUntrackedSnippetPerFile)
			untrackedLineCount += lines
			if snippet != "" {
				untrackedSections = append(untrackedSections, diffFileSection{
					pathA:   "/dev/null",
					pathB:   wsRel,
					content: snippet,
				})
			}
		}
	}

	// Populate sorted file slices and captured deletion hunk line ranges (F-008).
	snap.StagedFiles = sortedMapKeys(stagedSet)
	snap.UnstagedFiles = sortedMapKeys(unstagedSet)
	snap.UntrackedFiles = sortedMapKeys(untrackedSet)
	snap.DeletedFiles = sortedMapKeys(deletedSet)
	snap.DeletedLineRanges = collectDeletedLineRanges(deletedSet, stagedSections, unstagedSections)
	snap.RenamedFiles = sortedMapKeys(renamedSet)
	snap.ChangedFiles = sortedMapKeys(changedSet)
	snap.Clean = len(snap.ChangedFiles) == 0 && len(snap.DeletedFiles) == 0 && len(snap.RenamedFiles) == 0

	// Compute deterministic CanonicalSnapshotID over HEAD + separated staged/unstaged/untracked/deleted/renamed.
	snap.CanonicalSnapshotID = computeCanonicalReviewSnapshotID(
		snap.HeadSHA,
		sortedMapValues(stagedTokenMap),
		sortedMapValues(unstagedTokenMap),
		sortedMapValues(untrackedTokenMap),
		snap.DeletedFiles,
		snap.RenamedFiles,
	)

	// Count exact changed lines BEFORE payload truncation.
	fullStagedDiff := joinDiffSections(stagedSections)
	fullUnstagedDiff := joinDiffSections(unstagedSections)
	fullUntrackedSnippets := joinDiffSections(untrackedSections)
	snap.ChangedLines = countUnifiedDiffChangedLines(fullStagedDiff) +
		countUnifiedDiffChangedLines(fullUnstagedDiff) +
		untrackedLineCount

	snap.StagedDiff = capTextUTF8(fullStagedDiff, maxDiffBytes)
	snap.UnstagedDiff = capTextUTF8(fullUnstagedDiff, maxDiffBytes)
	snap.UntrackedSnippets = capTextUTF8(fullUntrackedSnippets, maxDiffBytes)

	// Assemble bounded DiffPayload strictly capped at maxDiffBytes, recording omitted files.
	payload, truncated, truncOmitted := assembleBoundedDiffPayload(
		snap.RenamedFiles,
		snap.DeletedFiles,
		stagedSections,
		unstagedSections,
		untrackedSections,
		maxDiffBytes,
	)
	snap.DiffPayload = payload
	snap.Truncated = truncated
	for _, p := range truncOmitted {
		recordOmitted(p)
	}
	snap.OmittedFiles = sortedMapKeys(omittedSet)
	snap.IncompleteReason = buildIncompleteReason(excludedPolicyCount, binaryOrLargeCount, snap.Truncated, maxDiffBytes)

	return snap, nil
}

func collectNonGitLocalReviewSnapshot(
	ctx context.Context,
	sb *sandbox.Sandbox,
	excludeGlobs []string,
	maxDiffBytes int,
) (LocalReviewSnapshot, error) {
	if err := ctx.Err(); err != nil {
		return LocalReviewSnapshot{}, err
	}
	snap := LocalReviewSnapshot{
		WorkspaceRoot: sb.Root(),
	}

	entries, stats, err := sb.WalkWorkspaceFilesWithStats(maxNonGitWalkFiles)
	if err != nil {
		return LocalReviewSnapshot{}, fmt.Errorf("walk non-git workspace: %w", err)
	}

	omittedSet := map[string]bool{}
	excludedPolicyCount := stats.ObservedDeniedCount
	if stats.ObservedDeniedCount > 0 {
		omittedSet[sensitiveOmittedPlaceholder] = true
	}
	var binaryOrLargeCount int

	var untrackedFiles []string
	var untrackedTokens []string
	var untrackedSections []diffFileSection
	var totalLines int

	for _, ent := range entries {
		if err := ctx.Err(); err != nil {
			return LocalReviewSnapshot{}, err
		}
		wsRel := ent.RelPath
		if len(excludeGlobs) > 0 && config.MatchRestrictedPath(wsRel, excludeGlobs) {
			excludedPolicyCount++
			omittedSet[wsRel] = true
			continue
		}
		untrackedFiles = append(untrackedFiles, wsRel)

		data, shaHex, _, tooLarge, rerr := sb.ReadWorkspaceBytesLimited(wsRel, maxUntrackedSnippetReadSize)
		if rerr != nil || tooLarge {
			untrackedTokens = append(untrackedTokens, wsRel+":"+hashLiveWorktreeFile(sb, wsRel))
			binaryOrLargeCount++
			omittedSet[wsRel] = true
			continue
		}
		untrackedTokens = append(untrackedTokens, wsRel+":"+shaHex)
		if isBinaryContent(data) {
			binaryOrLargeCount++
			omittedSet[wsRel] = true
			continue
		}
		snippet, lines := buildUntrackedSnippet(wsRel, string(data), maxUntrackedSnippetPerFile)
		totalLines += lines
		if snippet != "" {
			untrackedSections = append(untrackedSections, diffFileSection{
				pathA:   "/dev/null",
				pathB:   wsRel,
				content: snippet,
			})
		}
	}

	sort.Strings(untrackedFiles)
	sort.Strings(untrackedTokens)

	snap.UntrackedFiles = untrackedFiles
	snap.ChangedFiles = append([]string(nil), untrackedFiles...)
	snap.Clean = len(snap.ChangedFiles) == 0
	snap.ChangedLines = totalLines
	snap.CanonicalSnapshotID = computeCanonicalReviewSnapshotID(
		"nongit",
		nil,
		nil,
		untrackedTokens,
		nil,
		nil,
	)

	fullSnippets := joinDiffSections(untrackedSections)
	snap.UntrackedSnippets = capTextUTF8(fullSnippets, maxDiffBytes)

	payload, truncated, truncOmitted := assembleBoundedDiffPayload(nil, nil, nil, nil, untrackedSections, maxDiffBytes)
	snap.DiffPayload = payload
	snap.Truncated = truncated || stats.TruncatedByBudget
	for _, p := range truncOmitted {
		if p != "" {
			omittedSet[p] = true
		}
	}
	snap.OmittedFiles = sortedMapKeys(omittedSet)
	snap.IncompleteReason = buildIncompleteReason(excludedPolicyCount, binaryOrLargeCount, snap.Truncated, maxDiffBytes)
	return snap, nil
}

// IsTrivialDiff returns true when snap is clean or contains only whitespace, comment,
// or markdown/documentation typo edits totaling at most 3 changed lines.
func IsTrivialDiff(snap LocalReviewSnapshot) bool {
	if snap.Clean || (len(snap.ChangedFiles) == 0 && len(snap.DeletedFiles) == 0 && len(snap.RenamedFiles) == 0) {
		return true
	}
	if len(snap.DeletedFiles) > 0 || len(snap.RenamedFiles) > 0 {
		return false
	}
	if snap.ChangedLines <= 0 {
		return true
	}
	if snap.ChangedLines > 3 {
		return false
	}

	// If every changed file is a markdown/doc file and ChangedLines <= 3 -> trivial doc typo edit.
	allDocs := len(snap.ChangedFiles) > 0
	for _, p := range snap.ChangedFiles {
		if !isMarkdownOrDocPath(p) {
			allDocs = false
			break
		}
	}
	if allDocs {
		return true
	}

	// Inspect every changed line across staged, unstaged, and untracked snippets.
	// If any changed line in a non-doc file contains substantive (non-whitespace, non-comment) code,
	// return false.
	var removedLines, addedLines []string
	inspectDiff := func(diffText string) bool {
		if strings.TrimSpace(diffText) == "" {
			return true
		}
		curFile := ""
		inHunk := false
		sc := bufio.NewScanner(strings.NewReader(diffText))
		sc.Buffer(make([]byte, 16*1024), 1024*1024)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "diff --git ") {
				_, pb := parseDiffHeaderPaths(line)
				curFile = pb
				inHunk = false
				continue
			}
			if strings.HasPrefix(line, "+++ ") {
				p := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
				if p != "/dev/null" {
					curFile = strings.TrimPrefix(strings.TrimPrefix(p, "b/"), "./")
				}
				continue
			}
			if strings.HasPrefix(line, "--- ") {
				continue
			}
			if strings.HasPrefix(line, "@@ ") {
				inHunk = true
				continue
			}
			if !inHunk || len(line) == 0 {
				continue
			}
			if line[0] != '+' && line[0] != '-' {
				continue
			}
			body := line[1:]
			if isMarkdownOrDocPath(curFile) || isWhitespaceOrCommentLine(body) {
				continue
			}
			if line[0] == '-' {
				removedLines = append(removedLines, strings.TrimSpace(body))
			} else {
				addedLines = append(addedLines, strings.TrimSpace(body))
			}
		}
		return true
	}

	inspectDiff(snap.StagedDiff)
	inspectDiff(snap.UnstagedDiff)
	inspectDiff(snap.UntrackedSnippets)

	if len(removedLines) == 0 && len(addedLines) == 0 {
		return true
	}
	// Pure indentation/whitespace reformatting of identical trimmed lines (still <= 3 lines).
	if len(removedLines) == len(addedLines) {
		allEqual := true
		for i := range removedLines {
			if removedLines[i] != addedLines[i] {
				allEqual = false
				break
			}
		}
		if allEqual {
			return true
		}
	}
	return false
}

func isMarkdownOrDocPath(relPath string) bool {
	switch strings.ToLower(path.Ext(strings.TrimSpace(relPath))) {
	case ".md", ".markdown", ".txt", ".rst", ".adoc":
		return true
	default:
		return false
	}
}

func isWhitespaceOrCommentLine(body string) bool {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return true
	}
	for _, prefix := range []string{"//", "#", "--", "/*", "*/", "*", ";", "<!--", "-->"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func isInsideGitWorkTree(ctx context.Context, root string) bool {
	hasMarker := false
	dir := root
	for i := 0; i < 64 && dir != ""; i++ {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			hasMarker = true
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if !hasMarker {
		return false
	}
	out, _, code, err := sandbox.RunHardenedGit(ctx, root, "rev-parse", "--is-inside-work-tree")
	return err == nil && code == 0 && strings.TrimSpace(out) == "true"
}

func normalizeGitShowPrefix(raw string) string {
	p := strings.TrimRight(raw, "\r\n")
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, "./")
	if p != "" && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p
}

func isSensitiveOrAncestor(sb *sandbox.Sandbox, relSlash string) bool {
	norm := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relSlash), "\\", "/")), "./")
	norm = strings.TrimPrefix(norm, "/")
	if norm == "" || norm == "." {
		return false
	}
	if sb.IsSensitivePath(norm) {
		return true
	}
	cur := ""
	for _, seg := range strings.Split(norm, "/") {
		if seg == "" || seg == "." {
			continue
		}
		if cur == "" {
			cur = seg
		} else {
			cur += "/" + seg
		}
		if sb.IsSensitivePath(cur) {
			return true
		}
	}
	return false
}

func isTransientAtomicFile(base string) bool {
	return strings.HasPrefix(base, ".cv-atomic-") && strings.HasSuffix(base, ".tmp")
}

type lsStageRecord struct {
	mode     string
	oid      string
	stage    string
	repoPath string
}

func parseGitLsFilesStageZEntries(raw string) []lsStageRecord {
	var out []lsStageRecord
	for _, rec := range strings.Split(raw, "\x00") {
		if rec == "" {
			continue
		}
		tab := strings.IndexByte(rec, '\t')
		if tab <= 0 {
			continue
		}
		meta := strings.Fields(rec[:tab])
		if len(meta) < 3 {
			continue
		}
		out = append(out, lsStageRecord{
			mode:     meta[0],
			oid:      meta[1],
			stage:    meta[2],
			repoPath: rec[tab+1:],
		})
	}
	return out
}

func parseGitNameStatusZ(raw string) []gitNameStatusEntry {
	if raw == "" {
		return nil
	}
	parts := strings.Split(raw, "\x00")
	var out []gitNameStatusEntry
	for i := 0; i < len(parts); {
		status := strings.TrimSpace(parts[i])
		i++
		if status == "" {
			continue
		}
		if status[0] == 'R' || status[0] == 'C' {
			if i+1 >= len(parts) {
				break
			}
			oldP := parts[i]
			newP := parts[i+1]
			i += 2
			out = append(out, gitNameStatusEntry{status: status, oldPath: oldP, newPath: newP})
			continue
		}
		if i >= len(parts) {
			break
		}
		p := parts[i]
		i++
		out = append(out, gitNameStatusEntry{status: status, newPath: p})
	}
	return out
}

func hashLiveWorktreeFile(sb *sandbox.Sandbox, wsRel string) string {
	if sha, err := sb.HashWorkspaceFile(wsRel); err == nil && sha != "" {
		return sha
	}
	full := filepath.Join(sb.Root(), filepath.FromSlash(wsRel))
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) {
			return "missing"
		}
		return "unreadable"
	}
	if info.Mode()&os.ModeSymlink != 0 {
		target, rerr := os.Readlink(full)
		if rerr != nil {
			return "symlink"
		}
		sum := sha256.Sum256([]byte(target))
		return "sym:" + hex.EncodeToString(sum[:])
	}
	return fmt.Sprintf("meta:%o:%d", info.Mode().Perm(), info.Size())
}

func isBinaryContent(data []byte) bool {
	probe := data
	if len(probe) > 8192 {
		probe = probe[:8192]
	}
	if bytes.IndexByte(probe, 0) >= 0 {
		return true
	}
	return len(probe) > 0 && !utf8.Valid(probe)
}

func buildUntrackedSnippet(wsRel, text string, maxBytes int) (string, int) {
	norm := strings.ReplaceAll(text, "\r\n", "\n")
	lines := strings.Split(norm, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	lineCount := len(lines)
	redacted, _ := sandbox.RedactSecrets(norm)
	redLines := strings.Split(redacted, "\n")
	if len(redLines) > 0 && redLines[len(redLines)-1] == "" {
		redLines = redLines[:len(redLines)-1]
	}

	var b strings.Builder
	fmt.Fprintf(&b, "diff --git a/%s b/%s\nnew file mode 100644\n--- /dev/null\n+++ b/%s\n@@ -0,0 +1,%d @@\n",
		wsRel, wsRel, wsRel, len(redLines))
	for _, l := range redLines {
		lineOut := "+" + l + "\n"
		if maxBytes > 0 && b.Len()+len(lineOut) > maxBytes {
			b.WriteString("... [untracked file snippet truncated]\n")
			break
		}
		b.WriteString(lineOut)
	}
	return b.String(), lineCount
}

func parseDiffHeaderPaths(headerLine string) (string, string) {
	rest := strings.TrimPrefix(headerLine, "diff --git ")
	var tok1, tok2 string
	if strings.HasPrefix(rest, `"`) {
		t1, after, ok := unquoteGitDiffToken(rest)
		if !ok {
			return "", ""
		}
		tok1 = t1
		rest = strings.TrimLeft(after, " ")
	} else {
		// Split on " b/" boundary when unquoted so paths with spaces still resolve cleanly.
		if idx := strings.Index(rest, " b/"); idx >= 0 {
			tok1 = rest[:idx]
			tok2 = rest[idx+1:]
		} else {
			fields := strings.Fields(rest)
			if len(fields) >= 2 {
				tok1, tok2 = fields[0], fields[1]
			}
		}
	}
	if tok2 == "" && rest != "" {
		if strings.HasPrefix(rest, `"`) {
			t2, _, ok := unquoteGitDiffToken(rest)
			if ok {
				tok2 = t2
			}
		} else {
			tok2 = strings.TrimSpace(rest)
		}
	}
	return cleanDiffSidePath(tok1, "a/"), cleanDiffSidePath(tok2, "b/")
}

func unquoteGitDiffToken(s string) (string, string, bool) {
	if len(s) < 2 || s[0] != '"' {
		return "", "", false
	}
	escaped := false
	for i := 1; i < len(s); i++ {
		if escaped {
			escaped = false
			continue
		}
		if s[i] == '\\' {
			escaped = true
			continue
		}
		if s[i] == '"' {
			quoted := s[:i+1]
			if unq, err := strconv.Unquote(quoted); err == nil {
				return unq, s[i+1:], true
			}
			return s[1:i], s[i+1:], true
		}
	}
	return "", "", false
}

func cleanDiffSidePath(raw, prefix string) string {
	p := strings.TrimSpace(raw)
	if p == "" || p == "/dev/null" {
		return ""
	}
	p = strings.ReplaceAll(p, "\\", "/")
	p = strings.TrimPrefix(p, prefix)
	p = strings.TrimPrefix(p, "./")
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") {
		return ""
	}
	return p
}

func filterAndRedactDiffSections(
	rawDiff string,
	checkEligibility func(wsRel string) (allowed bool, sensitive bool),
	recordExclusion func(wsRel string, sensitive bool),
) []diffFileSection {
	norm := strings.ReplaceAll(rawDiff, "\r\n", "\n")
	var rawSections []diffFileSection
	var cur *diffFileSection
	var buf strings.Builder

	flush := func() {
		if cur == nil {
			return
		}
		cur.content = buf.String()
		rawSections = append(rawSections, *cur)
		cur = nil
		buf.Reset()
	}

	sc := bufio.NewScanner(strings.NewReader(norm))
	sc.Buffer(make([]byte, 32*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			pa, pb := parseDiffHeaderPaths(line)
			cur = &diffFileSection{pathA: pa, pathB: pb}
		}
		if cur == nil {
			continue
		}
		if strings.HasPrefix(line, "rename from ") {
			if p := cleanDiffSidePath(strings.TrimPrefix(line, "rename from "), ""); p != "" {
				cur.pathA = p
			}
		} else if strings.HasPrefix(line, "rename to ") {
			if p := cleanDiffSidePath(strings.TrimPrefix(line, "rename to "), ""); p != "" {
				cur.pathB = p
			}
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()

	var kept []diffFileSection
	for _, sec := range rawSections {
		excluded := false
		for _, p := range []string{sec.pathA, sec.pathB} {
			if p == "" || p == "/dev/null" {
				continue
			}
			if allowed, sens := checkEligibility(p); !allowed {
				recordExclusion(p, sens)
				excluded = true
			}
		}
		if excluded {
			continue
		}
		redacted, _ := sandbox.RedactSecrets(sec.content)
		sec.content = redacted
		kept = append(kept, sec)
	}
	return kept
}

func joinDiffSections(sections []diffFileSection) string {
	if len(sections) == 0 {
		return ""
	}
	var b strings.Builder
	for _, sec := range sections {
		b.WriteString(sec.content)
		if !strings.HasSuffix(sec.content, "\n") {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func countUnifiedDiffChangedLines(diffText string) int {
	if strings.TrimSpace(diffText) == "" {
		return 0
	}
	count := 0
	inHunk := false
	sc := bufio.NewScanner(strings.NewReader(diffText))
	sc.Buffer(make([]byte, 16*1024), 2*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "diff --git ") {
			inHunk = false
			continue
		}
		if strings.HasPrefix(line, "@@ ") {
			inHunk = true
			continue
		}
		if !inHunk || len(line) == 0 {
			continue
		}
		if strings.HasPrefix(line, "+++ ") || strings.HasPrefix(line, "--- ") {
			continue
		}
		if line[0] == '+' || line[0] == '-' {
			count++
		}
	}
	return count
}

func computeCanonicalReviewSnapshotID(
	headSHA string,
	stagedTokens []string,
	unstagedTokens []string,
	untrackedTokens []string,
	deletedFiles []string,
	renamedFiles []string,
) string {
	h := sha256.New()
	fmt.Fprintf(h, "head:%s\n", strings.TrimSpace(headSHA))
	for _, tok := range stagedTokens {
		fmt.Fprintf(h, "staged:%s\n", tok)
	}
	for _, tok := range unstagedTokens {
		fmt.Fprintf(h, "unstaged:%s\n", tok)
	}
	for _, tok := range untrackedTokens {
		fmt.Fprintf(h, "untracked:%s\n", tok)
	}
	for _, del := range deletedFiles {
		fmt.Fprintf(h, "deleted:%s\n", del)
	}
	for _, ren := range renamedFiles {
		fmt.Fprintf(h, "renamed:%s\n", ren)
	}
	return localReviewSnapshotPrefix + hex.EncodeToString(h.Sum(nil))
}

func assembleBoundedDiffPayload(
	renamedFiles []string,
	deletedFiles []string,
	stagedSections []diffFileSection,
	unstagedSections []diffFileSection,
	untrackedSections []diffFileSection,
	maxBytes int,
) (payload string, truncated bool, omitted []string) {
	if maxBytes <= 0 {
		maxBytes = config.DefaultAutoReviewMaxDiffBytes
	}

	var b strings.Builder
	truncMarker := "\n... [truncated]\n"

	writeRaw := func(s string) bool {
		if len(s) == 0 {
			return true
		}
		if b.Len()+len(s) <= maxBytes {
			b.WriteString(s)
			return true
		}
		return false
	}

	// Section 0: Renamed / Deleted metadata (compact).
	if len(renamedFiles) > 0 || len(deletedFiles) > 0 {
		var meta strings.Builder
		meta.WriteString("### Renamed / Deleted\n")
		for _, r := range renamedFiles {
			meta.WriteString("- renamed: ")
			meta.WriteString(r)
			meta.WriteByte('\n')
		}
		for _, d := range deletedFiles {
			meta.WriteString("- deleted: ")
			meta.WriteString(d)
			meta.WriteByte('\n')
		}
		if !writeRaw(meta.String()) {
			truncated = true
			avail := maxBytes - b.Len() - len(truncMarker)
			if avail > 0 {
				b.WriteString(trimUTF8Bytes(meta.String(), avail))
				b.WriteString(truncMarker)
			}
		}
	}

	appendCategory := func(heading string, sections []diffFileSection) {
		if len(sections) == 0 {
			return
		}
		if truncated {
			for _, sec := range sections {
				if p := sec.displayPath(); p != "" {
					omitted = append(omitted, p)
				}
			}
			return
		}
		prefix := "### " + heading + "\n"
		if b.Len() > 0 {
			prefix = "\n" + prefix
		}
		if !writeRaw(prefix) {
			truncated = true
			for _, sec := range sections {
				if p := sec.displayPath(); p != "" {
					omitted = append(omitted, p)
				}
			}
			return
		}
		for idx, sec := range sections {
			if writeRaw(sec.content) {
				continue
			}
			truncated = true
			if p := sec.displayPath(); p != "" {
				omitted = append(omitted, p)
			}
			// Emit as much UTF-8-safe prefix of the overflowing section as fits.
			avail := maxBytes - b.Len() - len(truncMarker)
			if avail > 32 {
				b.WriteString(trimUTF8Bytes(sec.content, avail))
				b.WriteString(truncMarker)
			}
			for j := idx + 1; j < len(sections); j++ {
				if p := sections[j].displayPath(); p != "" {
					omitted = append(omitted, p)
				}
			}
			return
		}
	}

	appendCategory("Staged (HEAD -> Index)", stagedSections)
	appendCategory("Unstaged (Index -> Worktree)", unstagedSections)
	appendCategory("Untracked Files", untrackedSections)

	out := b.String()
	if len(out) > maxBytes {
		out = trimUTF8Bytes(out, maxBytes)
		truncated = true
	}
	return out, truncated, omitted
}

func buildIncompleteReason(excludedPolicyCount, binaryOrLargeCount int, truncated bool, maxDiffBytes int) string {
	var parts []string
	if excludedPolicyCount > 0 {
		parts = append(parts, fmt.Sprintf("%d file(s) excluded by deny/exclude policy", excludedPolicyCount))
	}
	if binaryOrLargeCount > 0 {
		parts = append(parts, fmt.Sprintf("%d binary or oversized untracked file(s) omitted", binaryOrLargeCount))
	}
	if truncated {
		parts = append(parts, fmt.Sprintf("diff payload truncated at %d bytes", maxDiffBytes))
	}
	return strings.Join(parts, "; ")
}

func capTextUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	marker := "\n... [truncated]\n"
	if maxBytes <= len(marker) {
		return trimUTF8Bytes(s, maxBytes)
	}
	return trimUTF8Bytes(s, maxBytes-len(marker)) + marker
}

func trimUTF8Bytes(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func sortedMapKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedMapValues(m map[string]string) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for _, v := range m {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func collectDeletedLineRanges(
	deletedSet map[string]bool,
	stagedSections []diffFileSection,
	unstagedSections []diffFileSection,
) map[string][]LineRange {
	if len(deletedSet) == 0 {
		return nil
	}
	out := make(map[string][]LineRange, len(deletedSet))
	collectFromSections := func(sections []diffFileSection) {
		for _, sec := range sections {
			p := sec.pathA
			if p == "" {
				p = sec.displayPath()
			}
			if !deletedSet[p] || !isDeletionDiffSection(sec.content) {
				continue
			}
			if ranges := parseUnifiedDiffOldRanges(sec.content); len(ranges) > 0 {
				out[p] = append(out[p], ranges...)
			}
		}
	}
	collectFromSections(stagedSections)
	collectFromSections(unstagedSections)
	return out
}

func isDeletionDiffSection(content string) bool {
	return strings.Contains(content, "\n+++ /dev/null\n") ||
		strings.HasSuffix(content, "\n+++ /dev/null") ||
		strings.Contains(content, "\ndeleted file mode ") ||
		strings.HasPrefix(content, "deleted file mode ")
}

func parseUnifiedDiffOldRanges(content string) []LineRange {
	if strings.TrimSpace(content) == "" {
		return nil
	}
	var ranges []LineRange
	sc := bufio.NewScanner(strings.NewReader(strings.ReplaceAll(content, "\r\n", "\n")))
	sc.Buffer(make([]byte, 16*1024), 2*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "@@ -") {
			continue
		}
		if r, ok := parseHunkOldRange(line); ok {
			ranges = append(ranges, r)
		}
	}
	return ranges
}

func parseHunkOldRange(hunkHeader string) (LineRange, bool) {
	rest := strings.TrimPrefix(hunkHeader, "@@ -")
	sp := strings.IndexByte(rest, ' ')
	if sp <= 0 {
		return LineRange{}, false
	}
	oldSpec := rest[:sp]
	startStr := oldSpec
	count := 1
	if comma := strings.IndexByte(oldSpec, ','); comma >= 0 {
		startStr = oldSpec[:comma]
		parsedCount, err := strconv.Atoi(oldSpec[comma+1:])
		if err != nil || parsedCount <= 0 {
			return LineRange{}, false
		}
		count = parsedCount
	}
	start, err := strconv.Atoi(startStr)
	if err != nil || start <= 0 {
		return LineRange{}, false
	}
	return LineRange{Start: start, End: start + count - 1}, true
}

func parseDeletedLineRangesFromDiffText(targetPath, diffText string) []LineRange {
	if targetPath == "" || strings.TrimSpace(diffText) == "" {
		return nil
	}
	norm := strings.ReplaceAll(diffText, "\r\n", "\n")
	var ranges []LineRange
	var curPathA string
	var buf strings.Builder

	flush := func() {
		if curPathA == targetPath && isDeletionDiffSection(buf.String()) {
			ranges = append(ranges, parseUnifiedDiffOldRanges(buf.String())...)
		}
		curPathA = ""
		buf.Reset()
	}

	sc := bufio.NewScanner(strings.NewReader(norm))
	sc.Buffer(make([]byte, 16*1024), 2*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "diff --git ") {
			flush()
			pa, pb := parseDiffHeaderPaths(line)
			if pa != "" {
				curPathA = pa
			} else {
				curPathA = pb
			}
			buf.WriteString(line)
			buf.WriteByte('\n')
			continue
		}
		if curPathA == "" && strings.HasPrefix(line, "--- ") {
			if p := cleanDiffSidePath(strings.TrimPrefix(line, "--- "), "a/"); p != "" {
				curPathA = p
			}
		}
		buf.WriteString(line)
		buf.WriteByte('\n')
	}
	flush()
	return ranges
}
