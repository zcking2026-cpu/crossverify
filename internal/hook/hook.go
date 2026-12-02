package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const defaultMaxAgeMinutes = 60

var (
	skipEnvAssignRe = regexp.MustCompile(`^(?:\$env:)?CROSSVERIFY_SKIP_HOOK\s*=\s*['"]?1['"]?$`)
)

// splitShellSegments splits a shell command line on ;, &&, ||, |, and newlines
// ONLY outside single/double quotes.
func splitShellSegments(cmdLine string) []string {
	var segs []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if quote != 0 {
			cur.WriteByte(ch)
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == '\n' || ch == '\r' || ch == ';' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				segs = append(segs, s)
			}
			cur.Reset()
			continue
		}
		if ch == '&' && i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				segs = append(segs, s)
			}
			cur.Reset()
			i++
			continue
		}
		if ch == '|' {
			if s := strings.TrimSpace(cur.String()); s != "" {
				segs = append(segs, s)
			}
			cur.Reset()
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				i++
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if s := strings.TrimSpace(cur.String()); s != "" {
		segs = append(segs, s)
	}
	return segs
}

// IsGitCommitCommand reports whether any command segment executes `git commit`.
func IsGitCommitCommand(cmdLine string) bool {
	for _, t := range parseGitGateTargets(cmdLine, "") {
		if t.action == "commit" {
			return true
		}
	}
	return false
}

// isCrossVerifyApproveCommand reports whether any shell segment invokes `crossverify approve`.
// Agents are unconditionally forbidden from self-approving audits via PreToolUse.
func isCrossVerifyApproveCommand(cmdLine string) bool {
	for _, seg := range splitShellSegments(cmdLine) {
		workSeg := strings.TrimSpace(seg)
		if workSeg == "" {
			continue
		}
		for strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") {
			workSeg = strings.TrimSpace(workSeg[1:])
		}
		tokens := tokenizeSegment(workSeg)
		i := 0
		for i < len(tokens) {
			tok := tokens[i]
			if tok == "&" || strings.EqualFold(tok, "call") || strings.EqualFold(tok, "env") {
				i++
				continue
			}
			if eq := strings.IndexByte(tok, '='); eq > 0 && !strings.HasPrefix(tok, "-") && isEnvAssignKey(tok[:eq]) {
				i++
				continue
			}
			break
		}
		if i >= len(tokens) {
			continue
		}
		exe := strings.ToLower(filepath.Base(strings.Trim(tokens[i], `"'`)))
		if exe != "crossverify" && exe != "crossverify.exe" {
			continue
		}
		for j := i + 1; j < len(tokens); j++ {
			tok := strings.Trim(tokens[j], `"'`)
			if strings.HasPrefix(tok, "-") {
				continue
			}
			if strings.EqualFold(tok, "approve") {
				return true
			}
			break
		}
	}
	return false
}

// isStrictCommitGateMode reports whether every-commit gating (on all branches, including feature/WIP
// branches) is explicitly enabled via CROSSVERIFY_HOOK_MODE=strict or CROSSVERIFY_STRICT_COMMIT_GATE=1.
func isStrictCommitGateMode() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE")), "strict") {
		return true
	}
	return strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"
}

func isProtectedTrunkBranch(branch string) bool {
	b := strings.TrimSpace(branch)
	return strings.EqualFold(b, "main") || strings.EqualFold(b, "master")
}

func currentGitBranchWithOptions(dir string, opts sandbox.GitRunOptions) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err == nil && code == 0 {
		if b := strings.TrimSpace(out); b != "" {
			return b
		}
	}
	out2, _, code2, err2 := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--abbrev-ref", "HEAD")
	if err2 == nil && code2 == 0 {
		return strings.TrimSpace(out2)
	}
	return ""
}

type commitTarget struct {
	action           string   // "commit" | "push" | "merge"
	workDir          string
	gitDir           string
	workTree         string
	indexFile        string
	branchHint       string   // set if an earlier segment in the same repo checked out a branch
	partialPathspecs bool
	skipHook         bool     // F-006: CROSSVERIFY_SKIP_HOOK=1 scoped to this specific command segment
	targetRefs       []string // F-001/F-002: explicit push source refs or merge source refs
	pushDeleteOnly   bool     // F-001: true when push only deletes remote refs (no commit pushed)
}

func branchHintRepoKey(segDir, explicitGitDir string) string {
	k := segDir
	if explicitGitDir != "" {
		k = resolveDirStep(segDir, explicitGitDir)
	}
	if k == "" {
		return ""
	}
	k = filepath.Clean(k)
	if runtime.GOOS == "windows" {
		k = strings.ToLower(k)
	}
	return k
}

func copyStringMap(src map[string]string) map[string]string {
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// parsePushSourceRefs extracts explicit source refspecs from `git push` arguments (F-001).
// Returns deleteOnly=true when the push only deletes remote refs (e.g. `--delete` or `:branch`).
func parsePushSourceRefs(args []string) (refs []string, deleteOnly bool) {
	takesNext := func(f string) bool {
		switch f {
		case "-o", "--push-option", "--repo", "--receive-pack", "--exec", "--upload-pack":
			return true
		}
		return false
	}
	isDelete := false
	var pos []string
	afterDash := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if afterDash {
			pos = append(pos, tok)
			continue
		}
		if tok == "--" {
			afterDash = true
			continue
		}
		if tok == "-d" || tok == "--delete" {
			isDelete = true
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		pos = append(pos, tok)
	}
	if isDelete {
		return nil, true
	}
	if len(pos) < 2 {
		return nil, false
	}
	// pos[0] is the remote name/URL; pos[1:] are refspecs.
	for _, spec := range pos[1:] {
		src := spec
		if colon := strings.IndexByte(spec, ':'); colon >= 0 {
			src = spec[:colon]
		}
		src = strings.TrimPrefix(src, "+")
		if src == "" {
			continue
		}
		refs = append(refs, src)
	}
	if len(refs) == 0 {
		return nil, true
	}
	return refs, false
}

// parseMergeSourceRefs extracts source branch/commit refs from `git merge` arguments (F-002).
func parseMergeSourceRefs(args []string) []string {
	takesNext := func(f string) bool {
		switch f {
		case "-s", "--strategy", "-X", "--strategy-option", "-m", "-F", "--file", "--cleanup", "--into-name":
			return true
		}
		return false
	}
	var refs []string
	afterDash := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if afterDash {
			refs = append(refs, tok)
			continue
		}
		if tok == "--" {
			afterDash = true
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		refs = append(refs, tok)
	}
	return refs
}

func isSkipHookEnvKey(key string) bool {
	k := key
	if strings.HasPrefix(strings.ToLower(k), "$env:") {
		k = k[len("$env:"):]
	} else if strings.HasPrefix(strings.ToLower(k), "env:") {
		k = k[len("env:"):]
	}
	return strings.EqualFold(k, "CROSSVERIFY_SKIP_HOOK")
}

// parseStandaloneSkipEnvUpdate detects standalone shell assignments/unsets for CROSSVERIFY_SKIP_HOOK
// (e.g. `$env:CROSSVERIFY_SKIP_HOOK=1`, `export CROSSVERIFY_SKIP_HOOK=1`, `unset CROSSVERIFY_SKIP_HOOK`,
// `set CROSSVERIFY_SKIP_HOOK=1`, `Set-Item Env:CROSSVERIFY_SKIP_HOOK 1`) affecting subsequent segments (F-006).
func parseStandaloneSkipEnvUpdate(seg string) (val bool, matched bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return false, false
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "$env:") {
		if eq := strings.IndexByte(trimmed, '='); eq > len("$env:") {
			if isSkipHookEnvKey(strings.TrimSpace(trimmed[:eq])) {
				return unwrapEnvAssignmentValue(trimmed[eq+1:]) == "1", true
			}
		}
	}
	tokens := tokenizeSegment(trimmed)
	if len(tokens) == 0 {
		return false, false
	}
	cmd := strings.ToLower(tokens[0])
	switch cmd {
	case "export":
		for _, tok := range tokens[1:] {
			if eq := strings.IndexByte(tok, '='); eq > 0 && isSkipHookEnvKey(tok[:eq]) {
				return unwrapEnvAssignmentValue(tok[eq+1:]) == "1", true
			}
		}
	case "unset":
		for _, tok := range tokens[1:] {
			if isSkipHookEnvKey(tok) {
				return false, true
			}
		}
	case "set":
		if len(tokens) >= 2 {
			if eq := strings.IndexByte(tokens[1], '='); eq > 0 && isSkipHookEnvKey(tokens[1][:eq]) {
				return unwrapEnvAssignmentValue(tokens[1][eq+1:]) == "1", true
			}
		}
	case "set-item":
		if len(tokens) >= 3 && isSkipHookEnvKey(tokens[1]) {
			return unwrapEnvAssignmentValue(tokens[2]) == "1", true
		}
	case "remove-item", "del", "rm":
		if len(tokens) >= 2 && isSkipHookEnvKey(tokens[1]) {
			return false, true
		}
	}
	// Standalone `KEY=VAL` assignment with no command following.
	allAssign := true
	foundSkip := false
	skipVal := false
	for _, tok := range tokens {
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 || !isEnvAssignKey(tok[:eq]) {
			allAssign = false
			break
		}
		if isSkipHookEnvKey(tok[:eq]) {
			foundSkip = true
			skipVal = unwrapEnvAssignmentValue(tok[eq+1:]) == "1"
		}
	}
	if allAssign && foundSkip {
		return skipVal, true
	}
	return false, false
}

// hasPartialCommitArgs reports whether arguments following `git commit` narrow the commit
// to a subset of paths (explicit pathspecs, --only/-o, --include/-i, or --pathspec-from-file) (F-001).
func hasPartialCommitArgs(args []string) bool {
	takesNextValue := func(flag string) bool {
		switch flag {
		case "-m", "--message", "-F", "--file", "-C", "--reuse-message",
			"-c", "--reedit-message", "-t", "--template", "--author",
			"--date", "--cleanup", "--fixup", "--squash", "--trailer":
			return true
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			return i+1 < len(args)
		}
		if tok == "-o" || tok == "--only" || tok == "-i" || tok == "--include" ||
			tok == "--pathspec-from-file" || strings.HasPrefix(tok, "--pathspec-from-file=") {
			return true
		}
		if takesNextValue(tok) {
			i++
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		// Any non-flag positional token after `git commit` is a pathspec narrowing the commit.
		return true
	}
	return false
}

type gitEnvUpdate struct {
	name string // canonical uppercase: GIT_INDEX_FILE, GIT_DIR, or GIT_WORK_TREE
	val  string
}

func canonicalGitEnvKey(key string) string {
	k := key
	if strings.HasPrefix(strings.ToLower(k), "$env:") {
		k = k[len("$env:"):]
	} else if strings.HasPrefix(strings.ToLower(k), "env:") {
		k = k[len("env:"):]
	}
	switch strings.ToUpper(k) {
	case "GIT_INDEX_FILE":
		return "GIT_INDEX_FILE"
	case "GIT_DIR":
		return "GIT_DIR"
	case "GIT_WORK_TREE":
		return "GIT_WORK_TREE"
	default:
		return ""
	}
}

func resolveDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) {
		return step
	}
	if base != "" {
		return filepath.Join(base, step)
	}
	return step
}

func isEnvAssignKey(key string) bool {
	if strings.HasPrefix(strings.ToLower(key), "$env:") {
		key = key[len("$env:"):]
	}
	if key == "" {
		return false
	}
	for i := 0; i < len(key); i++ {
		ch := key[i]
		isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
		isDigit := ch >= '0' && ch <= '9'
		if i == 0 && !isAlpha {
			return false
		}
		if !isAlpha && !isDigit {
			return false
		}
	}
	return true
}

func unwrapEnvAssignmentValue(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	if strings.EqualFold(s, "$null") {
		return ""
	}
	return s
}

// parseStandaloneGitEnvAssigns detects shell-level GIT_INDEX_FILE, GIT_DIR, and GIT_WORK_TREE
// assignments or removals (PowerShell `$env:KEY = ...`, `Set-Item Env:KEY ...`, `Remove-Item Env:KEY`,
// POSIX `export KEY=...`, `unset KEY`, cmd `set KEY=...`, or standalone `KEY=...` with no command) (F-001).
func parseStandaloneGitEnvAssigns(seg string) ([]gitEnvUpdate, bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return nil, false
	}
	// PowerShell `$env:GIT_* = <value>` (spaces around '=' allowed).
	if strings.HasPrefix(strings.ToLower(trimmed), "$env:") {
		if eq := strings.IndexByte(trimmed, '='); eq > len("$env:") {
			lhs := strings.TrimSpace(trimmed[:eq])
			if canon := canonicalGitEnvKey(lhs); canon != "" {
				return []gitEnvUpdate{{name: canon, val: unwrapEnvAssignmentValue(trimmed[eq+1:])}}, true
			}
		}
	}
	tokens := tokenizeSegment(trimmed)
	if len(tokens) == 0 {
		return nil, false
	}
	var updates []gitEnvUpdate
	cmd := strings.ToLower(tokens[0])
	switch cmd {
	case "export":
		for _, tok := range tokens[1:] {
			if eq := strings.IndexByte(tok, '='); eq > 0 {
				if canon := canonicalGitEnvKey(tok[:eq]); canon != "" {
					updates = append(updates, gitEnvUpdate{name: canon, val: tok[eq+1:]})
				}
			}
		}
		return updates, len(updates) > 0
	case "unset":
		for _, tok := range tokens[1:] {
			if canon := canonicalGitEnvKey(tok); canon != "" {
				updates = append(updates, gitEnvUpdate{name: canon, val: ""})
			}
		}
		return updates, len(updates) > 0
	case "set":
		// cmd.exe `set GIT_*=...` or `set "GIT_*=..."`
		if len(tokens) >= 2 {
			rawRest := strings.TrimSpace(trimmed[len(tokens[0]):])
			if eq := strings.IndexByte(tokens[1], '='); eq > 0 {
				if canon := canonicalGitEnvKey(tokens[1][:eq]); canon != "" {
					if len(tokens) == 2 {
						return []gitEnvUpdate{{name: canon, val: tokens[1][eq+1:]}}, true
					}
					if rawEq := strings.IndexByte(rawRest, '='); rawEq > 0 {
						return []gitEnvUpdate{{name: canon, val: unwrapEnvAssignmentValue(rawRest[rawEq+1:])}}, true
					}
				}
			}
		}
		return nil, false
	case "set-item":
		if len(tokens) >= 3 {
			if canon := canonicalGitEnvKey(tokens[1]); canon != "" {
				return []gitEnvUpdate{{name: canon, val: tokens[2]}}, true
			}
		}
		return nil, false
	case "remove-item", "del", "rm":
		if len(tokens) >= 2 {
			if canon := canonicalGitEnvKey(tokens[1]); canon != "" {
				return []gitEnvUpdate{{name: canon, val: ""}}, true
			}
		}
		return nil, false
	}
	// Standalone `KEY=<val>` assignments with no command after them.
	allAssign := true
	for _, tok := range tokens {
		eq := strings.IndexByte(tok, '=')
		if eq <= 0 || !isEnvAssignKey(tok[:eq]) {
			allAssign = false
			break
		}
		if canon := canonicalGitEnvKey(tok[:eq]); canon != "" {
			updates = append(updates, gitEnvUpdate{name: canon, val: tok[eq+1:]})
		}
	}
	if allAssign && len(updates) > 0 {
		return updates, true
	}
	return nil, false
}

// parseGitGateTargets detects all gated Git invocations (`commit`, `push`, `merge`) across chained
// shell segments, tracking directory changes, branch switches (`checkout`/`switch`), explicit
// `--git-dir`/`--work-tree`, and active `GIT_INDEX_FILE` overrides.
func parseGitGateTargets(cmdLine, baseDir string) []commitTarget {
	type shellFrame struct {
		dir         string
		indexVal    string
		gitDir      string
		workTree    string
		branchHints map[string]string
		skipHook    bool
	}
	curDir := baseDir
	sessionIndex := os.Getenv("GIT_INDEX_FILE")
	sessionGitDir := os.Getenv("GIT_DIR")
	sessionWorkTree := os.Getenv("GIT_WORK_TREE")
	sessionBranchHints := map[string]string{}
	sessionSkip := strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1"
	var dirStack []string
	var subshellStack []shellFrame
	var targets []commitTarget

	applyEnv := func(idx, gd, wt *string, name, val string) {
		switch name {
		case "GIT_INDEX_FILE":
			*idx = val
		case "GIT_DIR":
			*gd = val
		case "GIT_WORK_TREE":
			*wt = val
		}
	}

	segments := splitShellSegments(cmdLine)
	for _, seg := range segments {
		workSeg := strings.TrimSpace(seg)
		if workSeg == "" {
			continue
		}
		// Track simple subshell grouping `(cd other && git commit) && git commit`.
		for strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") {
			subshellStack = append(subshellStack, shellFrame{
				dir:         curDir,
				indexVal:    sessionIndex,
				gitDir:      sessionGitDir,
				workTree:    sessionWorkTree,
				branchHints: copyStringMap(sessionBranchHints),
				skipHook:    sessionSkip,
			})
			workSeg = strings.TrimSpace(workSeg[1:])
		}
		trailingParens := 0
		for strings.HasSuffix(workSeg, ")") {
			// Stop if the closing paren could be inside quotes.
			if strings.Count(workSeg, `"`)%2 != 0 || strings.Count(workSeg, `'`)%2 != 0 {
				break
			}
			// Only strip if we have an open subshell frame.
			if trailingParens >= len(subshellStack) {
				break
			}
			trailingParens++
			workSeg = strings.TrimSpace(workSeg[:len(workSeg)-1])
		}
		popSubshells := func() {
			for k := 0; k < trailingParens && len(subshellStack) > 0; k++ {
				top := subshellStack[len(subshellStack)-1]
				subshellStack = subshellStack[:len(subshellStack)-1]
				curDir = top.dir
				sessionIndex = top.indexVal
				sessionGitDir = top.gitDir
				sessionWorkTree = top.workTree
				sessionBranchHints = top.branchHints
				sessionSkip = top.skipHook
			}
		}

		handledStandalone := false
		if updates, ok := parseStandaloneGitEnvAssigns(workSeg); ok {
			for _, u := range updates {
				applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, u.name, u.val)
			}
			handledStandalone = true
		}
		if skipVal, ok := parseStandaloneSkipEnvUpdate(workSeg); ok {
			sessionSkip = skipVal
			handledStandalone = true
		}
		if handledStandalone {
			popSubshells()
			continue
		}

		tokens := tokenizeSegment(workSeg)
		if len(tokens) == 0 {
			popSubshells()
			continue
		}

		// Track shell directory transitions across chained segments.
		firstLow := strings.ToLower(tokens[0])
		if firstLow == "cd" || firstLow == "set-location" || firstLow == "sl" || firstLow == "chdir" {
			for k := 1; k < len(tokens); k++ {
				if tokens[k] == "--" || strings.EqualFold(tokens[k], "-path") || strings.EqualFold(tokens[k], "-literalpath") || tokens[k] == "-L" || tokens[k] == "-P" {
					continue
				}
				if strings.HasPrefix(tokens[k], "-") {
					continue
				}
				curDir = resolveDirStep(curDir, tokens[k])
				break
			}
			popSubshells()
			continue
		}
		if firstLow == "pushd" || firstLow == "push-location" {
			for k := 1; k < len(tokens); k++ {
				if tokens[k] == "--" || strings.EqualFold(tokens[k], "-path") || strings.EqualFold(tokens[k], "-literalpath") {
					continue
				}
				if strings.HasPrefix(tokens[k], "-") {
					continue
				}
				dirStack = append(dirStack, curDir)
				curDir = resolveDirStep(curDir, tokens[k])
				break
			}
			popSubshells()
			continue
		}
		if firstLow == "popd" || firstLow == "pop-location" {
			if len(dirStack) > 0 {
				curDir = dirStack[len(dirStack)-1]
				dirStack = dirStack[:len(dirStack)-1]
			}
			popSubshells()
			continue
		}

		segIndex := sessionIndex
		segGitDir := sessionGitDir
		segWorkTree := sessionWorkTree
		segSkip := sessionSkip
		i := 0
		// Scan leading `env` and KEY=VAL env assignments (Unix) or $env:KEY=VAL (PowerShell).
		for i < len(tokens) {
			tok := tokens[i]
			if strings.EqualFold(tok, "env") {
				i++
				for i < len(tokens) {
					et := tokens[i]
					if et == "-i" || et == "--ignore-environment" {
						segIndex = ""
						segGitDir = ""
						segWorkTree = ""
						segSkip = false
						i++
						continue
					}
					if (et == "-u" || et == "--unset") && i+1 < len(tokens) {
						if canon := canonicalGitEnvKey(tokens[i+1]); canon != "" {
							applyEnv(&segIndex, &segGitDir, &segWorkTree, canon, "")
						}
						if isSkipHookEnvKey(tokens[i+1]) {
							segSkip = false
						}
						i += 2
						continue
					}
					if strings.HasPrefix(et, "--unset=") {
						key := et[len("--unset="):]
						if canon := canonicalGitEnvKey(key); canon != "" {
							applyEnv(&segIndex, &segGitDir, &segWorkTree, canon, "")
						}
						if isSkipHookEnvKey(key) {
							segSkip = false
						}
						i++
						continue
					}
					if eq := strings.IndexByte(et, '='); eq > 0 && !strings.HasPrefix(et, "-") {
						if canon := canonicalGitEnvKey(et[:eq]); canon != "" {
							applyEnv(&segIndex, &segGitDir, &segWorkTree, canon, et[eq+1:])
						}
						if isSkipHookEnvKey(et[:eq]) {
							segSkip = unwrapEnvAssignmentValue(et[eq+1:]) == "1"
						}
						i++
						continue
					}
					break
				}
				continue
			}
			if eq := strings.IndexByte(tok, '='); eq > 0 && isEnvAssignKey(tok[:eq]) {
				if canon := canonicalGitEnvKey(tok[:eq]); canon != "" {
					applyEnv(&segIndex, &segGitDir, &segWorkTree, canon, tok[eq+1:])
				}
				if isSkipHookEnvKey(tok[:eq]) {
					segSkip = unwrapEnvAssignmentValue(tok[eq+1:]) == "1"
				}
				i++
				continue
			}
			break
		}
		// Skip PowerShell call operator `&` (e.g. `& "C:\Program Files\Git\cmd\git.exe" commit`).
		if i < len(tokens) && tokens[i] == "&" {
			i++
		}
		if i >= len(tokens) {
			popSubshells()
			continue
		}
		exe := strings.ToLower(filepath.Base(strings.Trim(tokens[i], `"'`)))
		if exe != "git" && exe != "git.exe" {
			popSubshells()
			continue
		}
		i++
		segDir := curDir
		explicitWorkTree := segWorkTree
		explicitGitDir := segGitDir
		for i < len(tokens) {
			tok := tokens[i]
			if tok == "-C" && i+1 < len(tokens) {
				segDir = resolveDirStep(segDir, strings.Trim(tokens[i+1], `"'`))
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-C") && len(tok) > 2 {
				segDir = resolveDirStep(segDir, strings.Trim(tok[2:], `"'`))
				i++
				continue
			}
			if tok == "--work-tree" && i+1 < len(tokens) {
				explicitWorkTree = strings.Trim(tokens[i+1], `"'`)
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "--work-tree=") {
				explicitWorkTree = strings.Trim(tok[len("--work-tree="):], `"'`)
				i++
				continue
			}
			if tok == "--git-dir" && i+1 < len(tokens) {
				explicitGitDir = strings.Trim(tokens[i+1], `"'`)
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "--git-dir=") {
				explicitGitDir = strings.Trim(tok[len("--git-dir="):], `"'`)
				i++
				continue
			}
			if (tok == "-c" || tok == "--namespace" || tok == "--super-prefix" || tok == "--config-env") && i+1 < len(tokens) {
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-") {
				i++
				continue
			}
			if strings.EqualFold(tok, "checkout") || strings.EqualFold(tok, "switch") {
				// Track per-repo chained branch switches (F-005: isolated by repo path so `-C other-repo` never leaks).
				repoKey := branchHintRepoKey(segDir, explicitGitDir)
				for j := i + 1; j < len(tokens); j++ {
					arg := strings.Trim(tokens[j], `"'`)
					if arg == "--" {
						break
					}
					if arg == "-b" || arg == "-B" || arg == "-c" || arg == "-C" {
						if j+1 < len(tokens) {
							sessionBranchHints[repoKey] = strings.Trim(tokens[j+1], `"'`)
						}
						break
					}
					if strings.HasPrefix(arg, "-") {
						continue
					}
					sessionBranchHints[repoKey] = arg
					break
				}
				break
			}
			if strings.EqualFold(tok, "commit") || strings.EqualFold(tok, "push") || strings.EqualFold(tok, "merge") {
				action := strings.ToLower(tok)
				subArgs := tokens[i+1:]
				if action == "merge" {
					// Never gate `git merge --abort` or `--quit`.
					isAbort := false
					for _, a := range subArgs {
						if a == "--abort" || a == "--quit" {
							isAbort = true
							break
						}
					}
					if isAbort {
						break
					}
				}
				resolvedGitDir := ""
				if explicitGitDir != "" {
					resolvedGitDir = resolveDirStep(segDir, explicitGitDir)
				}
				resolvedWorkTree := ""
				if explicitWorkTree != "" {
					resolvedWorkTree = resolveDirStep(segDir, explicitWorkTree)
				}
				var targetRefs []string
				pushDelOnly := false
				if action == "push" {
					targetRefs, pushDelOnly = parsePushSourceRefs(subArgs)
				} else if action == "merge" {
					targetRefs = parseMergeSourceRefs(subArgs)
				}
				repoKey := branchHintRepoKey(segDir, explicitGitDir)
				targets = append(targets, commitTarget{
					action:           action,
					workDir:          segDir,
					gitDir:           resolvedGitDir,
					workTree:         resolvedWorkTree,
					indexFile:        segIndex,
					branchHint:       sessionBranchHints[repoKey],
					partialPathspecs: action == "commit" && hasPartialCommitArgs(subArgs),
					skipHook:         segSkip,
					targetRefs:       targetRefs,
					pushDeleteOnly:   pushDelOnly,
				})
				break
			}
			break
		}
		popSubshells()
	}
	return targets
}

func tokenizeSegment(seg string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func hasSkipHatch(cmdLine string) bool {
	if strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1" {
		return true
	}
	for _, seg := range splitShellSegments(cmdLine) {
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" {
			continue
		}
		// Match PowerShell `$env:CROSSVERIFY_SKIP_HOOK = 1` / `$env:CROSSVERIFY_SKIP_HOOK="1"` as a standalone segment.
		if skipEnvAssignRe.MatchString(trimmed) {
			return true
		}
		tokens := tokenizeSegment(trimmed)
		if len(tokens) == 0 {
			continue
		}
		i := 0
		// Allow `export CROSSVERIFY_SKIP_HOOK=1` (POSIX) or `set CROSSVERIFY_SKIP_HOOK=1` (cmd.exe).
		if strings.EqualFold(tokens[0], "export") || strings.EqualFold(tokens[0], "set") || strings.EqualFold(tokens[0], "env") {
			i = 1
		}
		for i < len(tokens) {
			tok := tokens[i]
			if skipEnvAssignRe.MatchString(tok) {
				return true
			}
			// Stop scanning once we reach the executable token so commit messages / args can NEVER trigger skip!
			if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") {
				i++
				continue
			}
			break
		}
	}
	return false
}

type preToolPayload struct {
	HookEventName  string   `json:"hookEventName"`
	Cwd            string   `json:"cwd"`
	WorkspacePaths []string `json:"workspacePaths"`

	// Antigravity format
	ToolCall *struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`

	// Claude Code / Codex format
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	Arguments any            `json:"arguments"`
}

func extractCommandFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"CommandLine", "command", "cmd"} {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) != "" {
				return x
			}
		case []any:
			parts := make([]string, 0, len(x))
			for _, item := range x {
				if s, ok := item.(string); ok {
					if strings.ContainsAny(s, " \t") {
						parts = append(parts, `"`+s+`"`)
					} else {
						parts = append(parts, s)
					}
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
	}
	return ""
}

func extractCommandLine(p *preToolPayload) (cmdLine string, isAntigravity bool) {
	isAntigravity = p.HookEventName != "" || p.ToolCall != nil
	if p.ToolCall != nil {
		cmdLine = extractCommandFromMap(p.ToolCall.Args)
	}
	if cmdLine == "" && p.ToolInput != nil {
		cmdLine = extractCommandFromMap(p.ToolInput)
	}
	if cmdLine == "" && p.Arguments != nil {
		switch a := p.Arguments.(type) {
		case map[string]any:
			cmdLine = extractCommandFromMap(a)
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(a), &m) == nil {
				cmdLine = extractCommandFromMap(m)
			}
		}
	}
	return cmdLine, isAntigravity
}

func extractWorkDirFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"workdir", "WorkingDirectory", "working_directory", "cwd", "Cwd"} {
		if v, ok := m[key]; ok {
			if s, okStr := v.(string); okStr && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func extractWorkDir(p *preToolPayload) string {
	topDir := strings.TrimSpace(p.Cwd)
	if topDir == "" && len(p.WorkspacePaths) > 0 {
		topDir = strings.TrimSpace(p.WorkspacePaths[0])
	}
	if topDir == "" {
		topDir, _ = os.Getwd()
	}

	// F-004: Prefer tool-level workdir/WorkingDirectory/cwd over top-level cwd/workspacePaths.
	toolDir := ""
	if p.ToolCall != nil {
		toolDir = extractWorkDirFromMap(p.ToolCall.Args)
	}
	if toolDir == "" && p.ToolInput != nil {
		toolDir = extractWorkDirFromMap(p.ToolInput)
	}
	if toolDir == "" && p.Arguments != nil {
		switch a := p.Arguments.(type) {
		case map[string]any:
			toolDir = extractWorkDirFromMap(a)
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(a), &m) == nil {
				toolDir = extractWorkDirFromMap(m)
			}
		}
	}
	if toolDir != "" {
		return resolveDirStep(topDir, toolDir)
	}
	return topDir
}

// RunPreTool handles PreToolUse hook payloads from Antigravity, Codex, and Claude Code.
func RunPreTool(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	raw, err := io.ReadAll(io.LimitReader(stdin, 2*1024*1024))
	if err != nil {
		return 0
	}
	var payload preToolPayload
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &payload)
	}

	cmdLine, isAntigravity := extractCommandLine(&payload)
	reply := func(allow bool, reason string) int {
		if isAntigravity {
			resp := map[string]string{"decision": "allow"}
			if !allow {
				resp["decision"] = "deny"
				resp["reason"] = reason
			}
			b, _ := json.Marshal(resp)
			_, _ = stdout.Write(append(b, '\n'))
			return 0
		}
		if !allow {
			fmt.Fprintln(stderr, reason)
			return 2
		}
		return 0
	}

	baseDir := extractWorkDir(&payload)

	// Unconditionally block agents from self-approving via `crossverify approve` (human terminal only).
	if isCrossVerifyApproveCommand(cmdLine) {
		return reply(false, "CrossVerify policy: 'crossverify approve' is restricted to interactive human sign-off in a local terminal. Agents must not self-approve audits.")
	}

	targets := parseGitGateTargets(cmdLine, baseDir)
	if len(targets) == 0 {
		return reply(true, "")
	}

	strictMode := isStrictCommitGateMode()
	now := time.Now().UTC()
	for _, tgt := range targets {
		if tgt.skipHook {
			continue
		}
		activeIndex := resolveActiveGitIndexPath(tgt.indexFile, tgt.workDir)
		branch := tgt.branchHint
		if branch == "" {
			branch = currentGitBranchWithOptions(tgt.workDir, sandbox.GitRunOptions{
				GitDir:   tgt.gitDir,
				WorkTree: tgt.workTree,
			})
		}
		// Default mode gates: (1) all `git push` (except pure remote deletes), (2) direct `git commit` / `git merge` on `main`/`master`.
		// Feature/WIP branches allow free local WIP commits unless strict mode is enabled via
		// CROSSVERIFY_HOOK_MODE=strict (or CROSSVERIFY_STRICT_COMMIT_GATE=1).
		gated := false
		switch tgt.action {
		case "push":
			gated = !tgt.pushDeleteOnly
		case "commit":
			gated = strictMode || isProtectedTrunkBranch(branch)
		case "merge":
			gated = isProtectedTrunkBranch(branch)
		}
		if !gated {
			continue
		}
		var ok bool
		var reason string
		if tgt.action == "push" || tgt.action == "merge" {
			ok, reason = CheckTargetRefsPassWithGitOptions(sessionsDir, tgt.workDir, now, tgt.gitDir, tgt.workTree, activeIndex, tgt.action, tgt.targetRefs)
		} else {
			ok, reason = CheckWorkspacePassWithGitOptions(sessionsDir, tgt.workDir, now, tgt.gitDir, tgt.workTree, activeIndex)
		}
		if !ok {
			return reply(false, reason)
		}
		if tgt.action == "commit" && tgt.partialPathspecs {
			return reply(false, "CrossVerify commit gate: partial-path git commit (explicit pathspecs, --only, --include, or --pathspec-from-file) is not allowed after full-workspace PASS; stage all reviewed changes and commit the full audited set, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.")
		}
	}
	return reply(true, "")
}

// resolveActiveGitIndexPath resolves a raw GIT_INDEX_FILE environment value WITHOUT trimming
// boundary whitespace (preserving valid POSIX paths with leading/trailing spaces) (F-015).
func resolveActiveGitIndexPath(rawEnv, workspaceDir string) string {
	if rawEnv == "" {
		return ""
	}
	if filepath.IsAbs(rawEnv) {
		return rawEnv
	}
	if workspaceDir != "" {
		cand := workspaceDir + string(os.PathSeparator) + rawEnv
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	if wd, err := os.Getwd(); err == nil && wd != "" {
		wdCand := wd + string(os.PathSeparator) + rawEnv
		if _, err := os.Stat(wdCand); err == nil {
			return wdCand
		}
	}
	if workspaceDir != "" {
		return workspaceDir + string(os.PathSeparator) + rawEnv
	}
	return rawEnv
}

// RunGitPreCommit implements a universal Git pre-commit hook check (exit 0 allow, exit 1 block).
// F-015 & F-001: Preserves verbatim active GIT_INDEX_FILE, GIT_DIR, and GIT_WORK_TREE passed by Git
// so hook validation inspects the exact repository metadata, worktree, and index being committed.
func RunGitPreCommit(workspaceDir string, stdout, stderr io.Writer, sessionsDir string) int {
	if strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1" {
		return 0
	}
	if strings.TrimSpace(workspaceDir) == "" {
		workspaceDir, _ = os.Getwd()
	}
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	if !isStrictCommitGateMode() {
		branch := currentGitBranchWithOptions(workspaceDir, sandbox.GitRunOptions{
			GitDir:   activeGitDir,
			WorkTree: activeWorkTree,
		})
		if !isProtectedTrunkBranch(branch) {
			return 0
		}
	}
	ok, reason := CheckWorkspacePassWithGitOptions(sessionsDir, workspaceDir, time.Now().UTC(), activeGitDir, activeWorkTree, activeIndex)
	if !ok {
		fmt.Fprintln(stderr, reason)
		return 1
	}
	return 0
}

func resolveGitRootWithOptions(dir string, opts sandbox.GitRunOptions) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--show-toplevel")
	if err != nil || code != 0 {
		return ""
	}
	top := strings.TrimSpace(out)
	if top == "" {
		return ""
	}
	return filepath.FromSlash(top)
}

func resolveGitDirWithOptions(dir string, opts sandbox.GitRunOptions) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, nil, "rev-parse", "--absolute-git-dir")
	if err != nil || code != 0 {
		return ""
	}
	gd := strings.TrimSpace(out)
	if gd == "" {
		return ""
	}
	return filepath.FromSlash(gd)
}

func resolveGitRoot(dir string) string {
	if top := resolveGitRootWithOptions(dir, sandbox.GitRunOptions{}); top != "" {
		return top
	}
	return dir
}

func maxAgeDuration() time.Duration {
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return defaultMaxAgeMinutes * time.Minute
}

func sameWorkspace(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// CheckWorkspacePass verifies that a recent CrossVerify PASS audit exists for workspaceDir
// and that no dirty/staged file in the repo was modified after that PASS completed.
// Honors any active GIT_INDEX_FILE, GIT_DIR, and GIT_WORK_TREE from the process environment (F-001).
func CheckWorkspacePass(sessionsDir, workspaceDir string, now time.Time) (bool, string) {
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	return CheckWorkspacePassWithGitOptions(sessionsDir, workspaceDir, now, activeGitDir, activeWorkTree, activeIndex)
}

// CheckWorkspacePassWithIndex verifies commit authorization against activeIndexFile (or the
// repository's default index when activeIndexFile is empty) (F-015).
func CheckWorkspacePassWithIndex(sessionsDir, workspaceDir string, now time.Time, activeIndexFile string) (bool, string) {
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	return CheckWorkspacePassWithGitOptions(sessionsDir, workspaceDir, now, activeGitDir, activeWorkTree, activeIndexFile)
}

// CheckWorkspacePassWithGitOptions verifies commit authorization against the exact selected
// Git metadata directory (`gitDir`), working tree (`workTree`), and index (`activeIndexFile`),
// rejecting split `--git-dir`/`--work-tree` combinations that do not match the reviewed repository pair (F-001).
func CheckWorkspacePassWithGitOptions(sessionsDir, workDir string, now time.Time, gitDir, workTree, activeIndexFile string) (bool, string) {
	// F-001: Discover Git metadata from workDir (the command's actual cwd / -C dir), NOT from
	// workTree, matching Git's exact behavior when --work-tree / GIT_WORK_TREE is set without --git-dir!
	discoveryDir := workDir
	if discoveryDir == "" {
		discoveryDir = workTree
	}
	gitOpts := sandbox.GitRunOptions{
		IndexFile: activeIndexFile,
		GitDir:    gitDir,
		WorkTree:  workTree,
	}

	selectedGitDir := resolveGitDirWithOptions(discoveryDir, gitOpts)
	if (gitDir != "" || workTree != "") && selectedGitDir == "" {
		return false, fmt.Sprintf("CrossVerify commit gate: could not verify selected Git directory for commit (git-dir=%q, work-tree=%q). Run crossverify (verify_start) in the target repository, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", gitDir, workTree)
	}
	normSelectedGitDir := ""
	if selectedGitDir != "" {
		if ng, nerr := config.NormalizeWorkspacePath(selectedGitDir); nerr == nil {
			normSelectedGitDir = ng
		} else {
			return false, fmt.Sprintf("CrossVerify commit gate: could not normalize selected Git directory %q.", selectedGitDir)
		}
	}

	repoRoot := workTree
	if repoRoot == "" {
		if top := resolveGitRootWithOptions(discoveryDir, gitOpts); top != "" {
			repoRoot = top
		} else {
			repoRoot = discoveryDir
		}
	}
	// Pin discovered GitDir explicitly so subsequent hardened Git queries run inside repoRoot
	// still inspect the exact discovered Git metadata directory (e.g. when --work-tree was passed without --git-dir).
	if gitOpts.GitDir == "" && selectedGitDir != "" && gitOpts.WorkTree != "" {
		gitOpts.GitDir = selectedGitDir
	}
	normRepo, err := config.NormalizeWorkspacePath(repoRoot)
	if err != nil {
		return true, ""
	}

	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return false, fmt.Sprintf("CrossVerify commit gate: no PASS audit found for %s. Run crossverify (verify_start) before git commit, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", normRepo)
	}

	maxAge := maxAgeDuration()
	var best *types.Session
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sessionsDir, ent.Name()))
		if err != nil {
			continue
		}
		var sess types.Session
		if json.Unmarshal(raw, &sess) != nil {
			continue
		}
		isPass := sess.Status == types.JobCompleted && sess.LatestVerdict == types.VerdictPass
		isHumanApproved := sess.Status != types.JobRunning && sess.HumanApproval != nil &&
			sess.HumanApproval.ApprovedByTTY && strings.TrimSpace(sess.HumanApproval.Reason) != ""
		if !isPass && !isHumanApproved {
			continue
		}
		// Only code_delivery audits (or legacy sessions without AuditType) can authorize git commit/push.
		// option_selection, design_or_plan, and general_artifact PASS verdicts never unlock commits.
		if sess.AuditType != "" && sess.AuditType != types.AuditCodeDelivery {
			continue
		}
		sessNorm, err := config.NormalizeWorkspacePath(sess.WorkspacePath)
		if err != nil || !sameWorkspace(sessNorm, normRepo) {
			continue
		}
		if normSelectedGitDir != "" {
			sessGitDir := resolveGitDirWithOptions(sess.WorkspacePath, sandbox.GitRunOptions{})
			sessGitNorm, gerr := config.NormalizeWorkspacePath(sessGitDir)
			if gerr != nil || sessGitNorm == "" || !sameWorkspace(sessGitNorm, normSelectedGitDir) {
				continue
			}
		}
		authAt := sess.UpdatedAt
		if isHumanApproved && sess.HumanApproval.ApprovedAt.After(authAt) {
			authAt = sess.HumanApproval.ApprovedAt
		}
		if now.Sub(authAt) > maxAge {
			continue
		}
		if best == nil || authAt.After(best.UpdatedAt) {
			cp := sess
			cp.UpdatedAt = authAt
			best = &cp
		}
	}

	if best == nil {
		return false, fmt.Sprintf("CrossVerify gate: no recent PASS audit or human terminal approval (within %dm) found for %s (git-dir=%s). Run crossverify (verify_start), have a human run `crossverify approve --id <audit_id> --reason \"...\"` in a terminal, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", int(maxAge.Minutes()), normRepo, normSelectedGitDir)
	}
	// F-006: A current-version PASS completed without Git observation must NEVER fall back to legacy mtime checks.
	if best.VerifiedGitUnavailable {
		return false, fmt.Sprintf("CrossVerify commit gate: PASS audit (%s) completed with unavailable Git context and cannot authorize git commit. Re-run crossverify (verify_start) in a valid Git workspace, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", best.AuditID)
	}

	// Ensure no dirty/staged workspace file was modified or deleted after the latest PASS audit finished.
	stale := findFilesModifiedAfter(repoRoot, selectedGitDir, gitOpts, best, best.UpdatedAt.Add(2*time.Second))
	if len(stale) > 0 {
		return false, fmt.Sprintf("CrossVerify commit gate: files were modified after the last PASS audit (%s): %s. Re-run crossverify (verify_reverify or verify_start) before committing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.",
			best.AuditID, strings.Join(stale, ", "))
	}

	return true, ""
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

// commitMatchesReviewedSnapshot verifies whether targetCommitSHA's exact Git tree matches
// a verified code_delivery PASS or TTY human-approved snapshot (including seamlessly matching
// the commit produced immediately after a pre_commit PASS without requiring re-audit) (F-003).
func commitMatchesReviewedSnapshot(repoRoot string, gitOpts sandbox.GitRunOptions, sess *types.Session, targetCommitSHA string) bool {
	if sess == nil || sess.VerifiedGitUnavailable || targetCommitSHA == "" {
		return false
	}
	targetTree := gitResolveTreeSHA(repoRoot, gitOpts, targetCommitSHA)
	if targetTree == "" {
		return false
	}

	// Clean-tree reviewed snapshot (committed or clean pre_commit): match commit or tree directly.
	if len(sess.VerifiedFileHashes) == 0 && len(sess.VerifiedDeletedFiles) == 0 {
		if sess.VerifiedTreeSHA != "" {
			return targetTree == sess.VerifiedTreeSHA
		}
		if sess.VerifiedHeadSHA != "" {
			if targetCommitSHA == sess.VerifiedHeadSHA {
				return true
			}
			if reviewedTree := gitResolveTreeSHA(repoRoot, gitOpts, sess.VerifiedHeadSHA); reviewedTree != "" && reviewedTree == targetTree {
				return true
			}
		}
		return false
	}

	// Pre-commit dirty/staged reviewed snapshot: prove targetCommitSHA's tree equals
	// applying VerifiedFileHashes (or VerifiedStagedFileHashes) + VerifiedDeletedFiles onto VerifiedHeadSHA.
	if !sess.VerifiedFileHashesTracked {
		return false
	}
	verifiedDeleted := map[string]bool{}
	for _, p := range sess.VerifiedDeletedFiles {
		if p != "" {
			verifiedDeleted[filepath.ToSlash(p)] = true
		}
	}
	matchesExpectedFile := func(path, actualSig string) bool {
		if exp, ok := sess.VerifiedFileHashes[path]; ok && exp != "" && actualSig == exp {
			return true
		}
		if expStaged, ok := sess.VerifiedStagedFileHashes[path]; ok && expStaged != "" && actualSig == expStaged {
			return true
		}
		return false
	}

	matchedFiles := map[string]bool{}
	matchedDeleted := map[string]bool{}
	if sess.VerifiedHeadSHA == "" {
		// Unborn root commit at review time: inspect full target tree via ls-tree.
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
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "diff-tree", "-r", "--raw", "--no-renames", "-z", sess.VerifiedHeadSHA, targetCommitSHA)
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

	for p := range sess.VerifiedFileHashes {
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

func collectRecentAuthorizedSessions(sessionsDir, normRepo, normSelectedGitDir string, now time.Time, maxAge time.Duration) []*types.Session {
	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return nil
	}
	var out []*types.Session
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sessionsDir, ent.Name()))
		if err != nil {
			continue
		}
		var sess types.Session
		if json.Unmarshal(raw, &sess) != nil {
			continue
		}
		isPass := sess.Status == types.JobCompleted && sess.LatestVerdict == types.VerdictPass
		isHumanApproved := sess.Status != types.JobRunning && sess.HumanApproval != nil &&
			sess.HumanApproval.ApprovedByTTY && strings.TrimSpace(sess.HumanApproval.Reason) != ""
		if !isPass && !isHumanApproved {
			continue
		}
		if sess.AuditType != "" && sess.AuditType != types.AuditCodeDelivery {
			continue
		}
		sessNorm, err := config.NormalizeWorkspacePath(sess.WorkspacePath)
		if err != nil || !sameWorkspace(sessNorm, normRepo) {
			continue
		}
		if normSelectedGitDir != "" {
			sessGitDir := resolveGitDirWithOptions(sess.WorkspacePath, sandbox.GitRunOptions{})
			sessGitNorm, gerr := config.NormalizeWorkspacePath(sessGitDir)
			if gerr != nil || sessGitNorm == "" || !sameWorkspace(sessGitNorm, normSelectedGitDir) {
				continue
			}
		}
		authAt := sess.UpdatedAt
		if isHumanApproved && sess.HumanApproval.ApprovedAt.After(authAt) {
			authAt = sess.HumanApproval.ApprovedAt
		}
		if now.Sub(authAt) > maxAge {
			continue
		}
		cp := sess
		cp.UpdatedAt = authAt
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].UpdatedAt.After(out[j].UpdatedAt)
	})
	return out
}

// CheckTargetRefsPassWithGitOptions verifies `git push` (F-001, F-003) and protected-branch
// `git merge` (F-002) against the exact commit/tree being pushed or merged.
func CheckTargetRefsPassWithGitOptions(sessionsDir, workDir string, now time.Time, gitDir, workTree, activeIndexFile, action string, targetRefs []string) (bool, string) {
	discoveryDir := workDir
	if discoveryDir == "" {
		discoveryDir = workTree
	}
	gitOpts := sandbox.GitRunOptions{
		IndexFile: activeIndexFile,
		GitDir:    gitDir,
		WorkTree:  workTree,
	}
	selectedGitDir := resolveGitDirWithOptions(discoveryDir, gitOpts)
	if (gitDir != "" || workTree != "") && selectedGitDir == "" {
		return false, fmt.Sprintf("CrossVerify %s gate: could not verify selected Git directory (git-dir=%q, work-tree=%q).", action, gitDir, workTree)
	}
	normSelectedGitDir := ""
	if selectedGitDir != "" {
		if ng, nerr := config.NormalizeWorkspacePath(selectedGitDir); nerr == nil {
			normSelectedGitDir = ng
		} else {
			return false, fmt.Sprintf("CrossVerify %s gate: could not normalize selected Git directory %q.", action, selectedGitDir)
		}
	}
	repoRoot := workTree
	if repoRoot == "" {
		if top := resolveGitRootWithOptions(discoveryDir, gitOpts); top != "" {
			repoRoot = top
		} else {
			repoRoot = discoveryDir
		}
	}
	if gitOpts.GitDir == "" && selectedGitDir != "" && gitOpts.WorkTree != "" {
		gitOpts.GitDir = selectedGitDir
	}
	normRepo, err := config.NormalizeWorkspacePath(repoRoot)
	if err != nil {
		return true, ""
	}

	maxAge := maxAgeDuration()
	authorized := collectRecentAuthorizedSessions(sessionsDir, normRepo, normSelectedGitDir, now, maxAge)
	if len(authorized) == 0 {
		return false, fmt.Sprintf("CrossVerify gate: no recent PASS audit or human terminal approval (within %dm) found for %s (git-dir=%s). Run crossverify (verify_start), have a human run `crossverify approve --id <audit_id> --reason \"...\"` in a terminal, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", int(maxAge.Minutes()), normRepo, normSelectedGitDir)
	}

	matchesAnySession := func(commitSHA string) bool {
		for _, sess := range authorized {
			if commitMatchesReviewedSnapshot(repoRoot, gitOpts, sess, commitSHA) {
				return true
			}
		}
		return false
	}

	curHead := gitCurrentHeadFullSHA(repoRoot, gitOpts)
	if action == "push" {
		refs := targetRefs
		if len(refs) == 0 {
			refs = []string{"HEAD"}
		}
		for _, ref := range refs {
			commitSHA := gitResolveCommitSHA(repoRoot, gitOpts, ref)
			if commitSHA == "" {
				return false, fmt.Sprintf("CrossVerify push gate: could not resolve push ref %q to a local commit. Verify the target branch/ref with crossverify before pushing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref)
			}
			if commitSHA == curHead {
				statusOut, _, sCode, sErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
				if sErr == nil && sCode == 0 && strings.TrimSpace(statusOut) == "" {
					if matchesAnySession(commitSHA) {
						continue
					}
					return false, fmt.Sprintf("CrossVerify push gate: HEAD commit %s does not match any recent verified code_delivery PASS or human approval tree. Run crossverify (verify_start) before pushing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", commitSHA[:min(12, len(commitSHA))])
				}
				// Working tree has staged/dirty changes: fall back to full workspace freshness check.
				if ok, reason := CheckWorkspacePassWithGitOptions(sessionsDir, workDir, now, gitDir, workTree, activeIndexFile); !ok {
					return false, reason
				}
				continue
			}
			// Explicit refspec pushing a different commit/branch: require exact PASS match for that commit!
			if !matchesAnySession(commitSHA) {
				return false, fmt.Sprintf("CrossVerify push gate: ref %q (%s) does not match any recent verified code_delivery PASS or human approval. Audit that branch/commit before pushing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref, commitSHA[:min(12, len(commitSHA))])
			}
		}
		return true, ""
	}

	// action == "merge" on protected trunk branch (`main`/`master`): verify every merged source ref!
	refs := targetRefs
	if len(refs) == 0 {
		for _, fallbackRef := range []string{"@{u}", "FETCH_HEAD"} {
			if gitResolveCommitSHA(repoRoot, gitOpts, fallbackRef) != "" {
				refs = []string{fallbackRef}
				break
			}
		}
		if len(refs) == 0 {
			return CheckWorkspacePassWithGitOptions(sessionsDir, workDir, now, gitDir, workTree, activeIndexFile)
		}
	}
	for _, ref := range refs {
		commitSHA := gitResolveCommitSHA(repoRoot, gitOpts, ref)
		if commitSHA == "" {
			return false, fmt.Sprintf("CrossVerify merge gate: could not resolve merge source ref %q to a commit. Verify the source branch with crossverify before merging into trunk, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref)
		}
		if !matchesAnySession(commitSHA) {
			return false, fmt.Sprintf("CrossVerify merge gate: merge source ref %q (%s) has no matching recent code_delivery PASS or human approval. Audit the source branch before merging into trunk, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref, commitSHA[:min(12, len(commitSHA))])
		}
	}
	return true, ""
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
		// Check whether this directory is a tracked submodule gitlink (mode 160000).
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
	// F-005: Run hash-object through sandbox.RunHardenedGitWithOptions so ALL repo-configured clean filters,
	// fsmonitor, hooks, replace-objects, and helpers are disabled identically to CollectTrustedGitContext!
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

// isVerifiedGitLFSMatch cryptographically verifies a Git LFS pointer blob in the index against
// the live hydrated working-tree file (and optionally against expectedSig "<mode>:<wtOID>" when non-empty)
// in pure Go without ever executing filter.lfs.clean or any external filter (F-004).
func isVerifiedGitLFSMatch(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, expectedSig string, useFilemode bool) (matched bool, filterAttr string) {
	expectedMode := ""
	if expectedSig != "" {
		colon := strings.IndexByte(expectedSig, ':')
		if colon <= 0 {
			return false, ""
		}
		expectedMode = expectedSig[:colon]
	}
	filterAttr = sandbox.CheckGitFilterAttr(context.Background(), repoRoot, gitOpts, relSlash)
	if filterAttr != "lfs" {
		return false, filterAttr
	}
	idxMode, idxOID := gitStagedModeAndOID(repoRoot, gitOpts, relSlash)
	if idxMode == "" || idxOID == "" || (expectedMode != "" && idxMode != expectedMode) {
		return false, filterAttr
	}
	sizeOut, _, sCode, sErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "cat-file", "-s", idxOID)
	if sErr != nil || sCode != 0 {
		return false, filterAttr
	}
	blobSize, perr := strconv.ParseInt(strings.TrimSpace(sizeOut), 10, 64)
	if perr != nil || blobSize <= 0 || blobSize > 1024 {
		return false, filterAttr
	}
	blobOut, _, bCode, bErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "cat-file", "blob", idxOID)
	if bErr != nil || bCode != 0 {
		return false, filterAttr
	}
	ptrSHA256, ptrSize, ok := sandbox.ParseGitLFSPointer([]byte(blobOut))
	if !ok {
		return false, filterAttr
	}
	wtSig, wtSHA256, wtSize, ok := sandbox.HashWorkingTreeFileForHook(context.Background(), repoRoot, gitOpts, relSlash, useFilemode, idxMode)
	if !ok {
		return false, filterAttr
	}
	if (expectedSig != "" && wtSig != expectedSig) || wtSHA256 != ptrSHA256 || wtSize != ptrSize {
		return false, filterAttr
	}
	return true, filterAttr
}

// isVerifiedFilteredStagedMatch verifies a staged non-LFS clean-filtered file against BOTH its
// audited working-tree fingerprint (expectedWTSig) AND its audited staged index fingerprint
// (expectedStagedSig, captured after explicit git_diff(base="staged") inspection) without ever
// executing the repository's clean filter (F-004).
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

func findFilesModifiedAfter(repoRoot, selectedGitDir string, gitOpts sandbox.GitRunOptions, best *types.Session, cutoff time.Time) []string {
	hasVerifiedHashes := best != nil && best.VerifiedFileHashesTracked
	// F-001: Bind commit authorization to the reviewed Git HEAD commit so switching branches/HEAD
	// cannot reuse a PASS from a different commit history even if pending file fingerprints match.
	if hasVerifiedHashes {
		curHead := gitCurrentHeadFullSHA(repoRoot, gitOpts)
		if curHead != best.VerifiedHeadSHA {
			return []string{"HEAD (commit/branch changed after verified review)"}
		}
	}

	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
	if err != nil || code != 0 {
		return []string{"<git status unavailable>"}
	}
	indexModifiedAfter := false
	idxPath := filepath.Join(repoRoot, ".git", "index")
	if gitOpts.IndexFile != "" {
		idxPath = gitOpts.IndexFile
	} else if selectedGitDir != "" {
		idxPath = filepath.Join(selectedGitDir, "index")
	}
	if idxInfo, ierr := os.Stat(idxPath); ierr == nil && idxInfo.ModTime().After(cutoff) {
		indexModifiedAfter = true
	}
	verifiedDeleted := map[string]bool{}
	hasVerifiedDeleted := best != nil && best.VerifiedDeletedFilesTracked
	if hasVerifiedDeleted {
		for _, p := range best.VerifiedDeletedFiles {
			if p != "" {
				// F-012: Preserve exact untrimmed filename (leading/trailing spaces or tabs are valid POSIX paths).
				verifiedDeleted[filepath.ToSlash(p)] = true
			}
		}
	}
	useFilemode := false
	if hasVerifiedHashes {
		useFilemode = gitUseFilemode(repoRoot, gitOpts)
	}

	var stale []string
	addStale := func(msg string) bool {
		stale = append(stale, msg)
		return len(stale) >= 5
	}
	seenCurrentHashes := map[string]bool{}
	seenStagedHashes := map[string]bool{}
	seenCurrentDeleted := map[string]bool{}
	seenStagedDeleted := map[string]bool{}

	// verifyStagedRenameSource verifies & records the source path removed by a staged rename (`R ` or `RM`)
	// so neither regular renames nor LFS/clean-filtered `RM` renames skip rename-source validation (F-001, F-004).
	verifyStagedRenameSource := func(oldPath string) (staleAdded bool, hitLimit bool) {
		oldSlash := filepath.ToSlash(oldPath)
		seenCurrentDeleted[oldSlash] = true
		seenStagedDeleted[oldSlash] = true
		isStaleRenSrc := false
		if hasVerifiedDeleted {
			if !verifiedDeleted[oldSlash] {
				isStaleRenSrc = true
			}
		} else if indexModifiedAfter {
			isStaleRenSrc = true
		}
		if isStaleRenSrc {
			return true, addStale(oldSlash + " (renamed/deleted without review)")
		}
		return false, false
	}

	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		statusCode, oldPath, rel, ok := sandbox.ParseGitPorcelainLine(line)
		if !ok || rel == "" {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		full := filepath.Join(repoRoot, filepath.FromSlash(relSlash))

		// Reject index-vs-worktree divergence (e.g., MM, AM, RM, MD, AD, RD, UU) unconditionally,
		// EXCEPT for validly staged Git LFS files (cryptographically verified in pure Go) OR audited
		// non-LFS clean-filtered staged files whose BOTH working-tree AND staged index OIDs match
		// the audited snapshot (always verifying rename sources on RM first!) (F-004).
		isStaged := statusCode[0] != ' ' && statusCode[0] != '?'
		if isStaged && statusCode[1] != ' ' {
			if hasVerifiedHashes && statusCode[0] != 'D' && statusCode[1] != 'D' && statusCode[0] != 'U' && statusCode[1] != 'U' {
				if expectedSig, exists := best.VerifiedFileHashes[relSlash]; exists && expectedSig != "" {
					lfsOK, filterAttr := isVerifiedGitLFSMatch(repoRoot, gitOpts, relSlash, expectedSig, useFilemode)
					filteredOK := false
					if !lfsOK && filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" && filterAttr != "lfs" {
						expectedStaged := best.VerifiedStagedFileHashes[relSlash]
						filteredOK, _ = isVerifiedFilteredStagedMatch(repoRoot, gitOpts, relSlash, expectedSig, expectedStaged, useFilemode)
					}
					if lfsOK || filteredOK {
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
					if filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" && filterAttr != "lfs" && best.VerifiedStagedFileHashes[relSlash] == "" {
						if addStale(fmt.Sprintf("%s (content-transforming clean filter %q produced a staged blob not yet audited; keep it staged and re-run crossverify so the staged blob is verified)", relSlash, filterAttr)) {
							break
						}
						continue
					}
				}
			}
			if addStale(relSlash + " (index/worktree diverged)") {
				break
			}
			continue
		}

		// F-001: Staged rename (R ) removes oldPath from the tree; verify oldPath removal was reviewed!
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
			isStaleDel := false
			if hasVerifiedDeleted {
				// Exact snapshot comparison catches both staged and unstaged post-PASS deletions immediately.
				if !verifiedDeleted[relSlash] {
					isStaleDel = true
				}
			} else {
				// Legacy sessions without deletion snapshot: check index mtime AND parent dir mtime
				// (unstaged tracked-file deletion updates parent dir mtime without touching .git/index).
				if indexModifiedAfter {
					isStaleDel = true
				} else if statusCode[1] == 'D' {
					parentDir := filepath.Dir(full)
					if pInfo, perr := os.Stat(parentDir); perr == nil && pInfo.ModTime().After(best.UpdatedAt) {
						isStaleDel = true
					}
				}
			}
			if isStaleDel {
				if addStale(relSlash + " (deleted)") {
					break
				}
			}
			continue
		}

		// F-001 & F-004: Check staged index entry (regular file, symlink, Git LFS pointer, audited
		// clean-filtered blob, OR 160000 submodule gitlink) BEFORE any directory skip so staged
		// submodule updates cannot bypass verification, and only mark seenStagedHashes when staged!
		if hasVerifiedHashes {
			expectedSig, exists := best.VerifiedFileHashes[relSlash]
			if isStaged {
				var actualSig string
				if sm, soid := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm != "" && soid != "" {
					actualSig = sm + ":" + soid
				}
				if exists && expectedSig != "" && actualSig != "" && actualSig == expectedSig {
					seenCurrentHashes[relSlash] = true
					seenStagedHashes[relSlash] = true
				} else if exists && expectedSig != "" {
					lfsOK, filterAttr := isVerifiedGitLFSMatch(repoRoot, gitOpts, relSlash, expectedSig, useFilemode)
					if lfsOK {
						seenCurrentHashes[relSlash] = true
						seenStagedHashes[relSlash] = true
					} else if filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" && filterAttr != "lfs" {
						expectedStaged := best.VerifiedStagedFileHashes[relSlash]
						if filteredOK, _ := isVerifiedFilteredStagedMatch(repoRoot, gitOpts, relSlash, expectedSig, expectedStaged, useFilemode); filteredOK {
							seenCurrentHashes[relSlash] = true
							seenStagedHashes[relSlash] = true
						} else if expectedStaged == "" {
							if addStale(fmt.Sprintf("%s (content-transforming clean filter %q produced a staged blob not yet audited; keep it staged and re-run crossverify so the staged blob is verified)", relSlash, filterAttr)) {
								break
							}
						} else if addStale(relSlash + " (content or mode differs from verified review)") {
							break
						}
					} else if addStale(relSlash + " (content or mode differs from verified review)") {
						break
					}
				} else if addStale(relSlash + " (content or mode differs from verified review)") {
					break
				}
			} else {
				// Unmodified Git LFS files with an invalidated stat cache can appear as " M" when
				// filter.lfs.clean is disabled; confirm pure-Go pointer match against live hydrated bytes.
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
				// Skip non-submodule untracked/empty directories cleanly.
				if actualSig == "" {
					if linfo, lerr := os.Lstat(full); lerr != nil || linfo.IsDir() {
						continue
					}
				}
				if !exists || expectedSig == "" || actualSig == "" || actualSig != expectedSig {
					if addStale(relSlash + " (content or mode differs from verified review)") {
						break
					}
				} else {
					seenCurrentHashes[relSlash] = true
				}
			}
			continue
		}

		linfo, lerr := os.Lstat(full)
		if lerr != nil || linfo.IsDir() {
			continue
		}

		// Legacy sessions without VerifiedFileHashesTracked fall back to file mtime check.
		if linfo.ModTime().After(cutoff) {
			if addStale(relSlash) {
				break
			}
		}
	}

	// F-001 & F-014: Reconcile EVERY reviewed change and deletion — rejecting both dropped/reverted
	// changes AND reviewed companion changes/deletions left unstaged so a commit can never omit them!
	if len(stale) < 5 && hasVerifiedHashes {
		reviewedPaths := make([]string, 0, len(best.VerifiedFileHashes))
		for p := range best.VerifiedFileHashes {
			reviewedPaths = append(reviewedPaths, p)
		}
		sort.Strings(reviewedPaths)
		for _, p := range reviewedPaths {
			if seenStagedHashes[p] {
				continue
			}
			// Staged `git rm --cached` leaves the reviewed path staged as `D ` while retaining its
			// reviewed untracked copy on disk (`??`); its index removal IS already staged.
			if verifiedDeleted[p] && seenStagedDeleted[p] && seenCurrentHashes[p] {
				continue
			}
			if seenCurrentHashes[p] {
				if addStale(p + " (reviewed change is unstaged; stage all reviewed changes before committing)") {
					break
				}
			} else {
				if addStale(p + " (reviewed change dropped after PASS)") {
					break
				}
			}
		}
	}
	if len(stale) < 5 && hasVerifiedDeleted {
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
				if addStale(p + " (reviewed deletion is unstaged; stage all reviewed deletions before committing)") {
					break
				}
			} else {
				if addStale(p + " (reviewed deletion reverted after PASS)") {
					break
				}
			}
		}
	}
	return stale
}
