package hook

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
)

var skipEnvAssignRe = regexp.MustCompile(`^(?:\$env:)?CROSSVERIFY_SKIP_HOOK\s*=\s*['"]?1['"]?$`)

type pushTargetSpec struct {
	remote     string
	sourceRefs []string
	hasAll     bool
	hasTags    bool
	hasMirror  bool
	hasDelete  bool
	deleteOnly bool
	implicit   bool
	invalidErr string
}

type commitTarget struct {
	action             string // "commit" | "push" | "merge"
	workDir            string
	gitDir             string
	workTree           string
	indexFile          string
	branchHint         string // set if an earlier segment in the same repo checked out a branch
	branchHintCreated  bool   // true when created via -b/-B/-c/-C
	branchHintDetached bool   // true when an earlier segment detached HEAD via --detach / switch -d
	partialPathspecs   bool
	skipHook           bool // F-006: CROSSVERIFY_SKIP_HOOK=1 scoped to this specific command segment
	targetRefs         []string
	pushSpec           pushTargetSpec
	pushDeleteOnly     bool     // F-001: true when push only deletes remote refs (no commit pushed)
	configOverrides    []string // -c push.*/remote.*/branch.* overrides passed to git
}

type branchHintState struct {
	branch   string
	created  bool
	detached bool
}

type gitEnvUpdate struct {
	name string // canonical uppercase: GIT_INDEX_FILE, GIT_DIR, or GIT_WORK_TREE
	val  string
}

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

// splitCmdSegments splits a cmd.exe command payload on unquoted, unescaped
// &, &&, |, ||, and newlines while respecting double quotes, `^` caret escapes,
// and >& / <& stream redirections (F-004).
func splitCmdSegments(cmdLine string) []string {
	var segs []string
	var cur strings.Builder
	inQuotes := false
	prevRedir := false
	flush := func() {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, s)
		}
		cur.Reset()
		prevRedir = false
	}
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if inQuotes {
			cur.WriteByte(ch)
			if ch == '"' {
				inQuotes = false
			}
			prevRedir = false
			continue
		}
		if ch == '"' {
			inQuotes = true
			prevRedir = false
			cur.WriteByte(ch)
			continue
		}
		if ch == '^' {
			if i+1 < len(cmdLine) {
				cur.WriteByte(cmdLine[i+1])
				i++
			}
			prevRedir = false
			continue
		}
		if ch == '\n' || ch == '\r' {
			flush()
			continue
		}
		if ch == '|' {
			flush()
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				i++
			}
			continue
		}
		if ch == '&' {
			if prevRedir {
				cur.WriteByte(ch)
				prevRedir = false
				continue
			}
			flush()
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				i++
			}
			continue
		}
		prevRedir = ch == '>' || ch == '<'
		cur.WriteByte(ch)
	}
	flush()
	return segs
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

func quoteJoinArgs(args []string) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" {
			parts = append(parts, `""`)
			continue
		}
		if strings.ContainsAny(a, " \t\"'") {
			if !strings.ContainsRune(a, '"') {
				parts = append(parts, `"`+a+`"`)
			} else if !strings.ContainsRune(a, '\'') {
				parts = append(parts, `'`+a+`'`)
			} else {
				parts = append(parts, a)
			}
			continue
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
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

// isCrossVerifyApproveCommand reports whether any shell segment invokes `crossverify approve`,
// including through single-level POSIX/cmd/PowerShell wrappers.
// Agents are unconditionally forbidden from self-approving audits via PreToolUse.
func isCrossVerifyApproveCommand(cmdLine string) bool {
	return scanApproveCommand(cmdLine, false, 0)
}

func scanApproveCommand(cmdLine string, isCmdSyntax bool, depth int) bool {
	segments := splitShellSegments(cmdLine)
	if isCmdSyntax {
		segments = splitCmdSegments(cmdLine)
	}
	for _, seg := range segments {
		workSeg := strings.TrimSpace(seg)
		if workSeg == "" {
			continue
		}
		for strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") {
			workSeg = strings.TrimSpace(workSeg[1:])
		}
		workSeg = strings.TrimRight(workSeg, ")")
		tokens := tokenizeSegment(workSeg)
		i, _, _, _, _ := scanLeadingEnvAndCall(tokens, "", "", "", false)
		if i >= len(tokens) {
			continue
		}
		if depth < 2 {
			if wrapped, childIsCmd, ok := unwrapShellWrapper(tokens[i:]); ok {
				if scanApproveCommand(wrapped, childIsCmd, depth+1) {
					return true
				}
				continue
			}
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

func scanLeadingEnvAndCall(tokens []string, initIndex, initGitDir, initWorkTree string, initSkip bool) (cmdIdx int, indexVal, gitDirVal, workTreeVal string, skipVal bool) {
	indexVal = initIndex
	gitDirVal = initGitDir
	workTreeVal = initWorkTree
	skipVal = initSkip

	applyEnv := func(name, val string) {
		switch name {
		case "GIT_INDEX_FILE":
			indexVal = val
		case "GIT_DIR":
			gitDirVal = val
		case "GIT_WORK_TREE":
			workTreeVal = val
		}
	}

	i := 0
	for i < len(tokens) {
		tok := tokens[i]
		if tok == "&" || strings.EqualFold(tok, "call") {
			i++
			continue
		}
		if strings.EqualFold(tok, "env") {
			i++
			for i < len(tokens) {
				et := tokens[i]
				if et == "-i" || et == "--ignore-environment" {
					indexVal = ""
					gitDirVal = ""
					workTreeVal = ""
					skipVal = false
					i++
					continue
				}
				if (et == "-u" || et == "--unset") && i+1 < len(tokens) {
					if canon := canonicalGitEnvKey(tokens[i+1]); canon != "" {
						applyEnv(canon, "")
					}
					if isSkipHookEnvKey(tokens[i+1]) {
						skipVal = false
					}
					i += 2
					continue
				}
				if strings.HasPrefix(et, "--unset=") {
					key := et[len("--unset="):]
					if canon := canonicalGitEnvKey(key); canon != "" {
						applyEnv(canon, "")
					}
					if isSkipHookEnvKey(key) {
						skipVal = false
					}
					i++
					continue
				}
				if eq := strings.IndexByte(et, '='); eq > 0 && !strings.HasPrefix(et, "-") {
					if canon := canonicalGitEnvKey(et[:eq]); canon != "" {
						applyEnv(canon, et[eq+1:])
					}
					if isSkipHookEnvKey(et[:eq]) {
						skipVal = unwrapEnvAssignmentValue(et[eq+1:]) == "1"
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
				applyEnv(canon, tok[eq+1:])
			}
			if isSkipHookEnvKey(tok[:eq]) {
				skipVal = unwrapEnvAssignmentValue(tok[eq+1:]) == "1"
			}
			i++
			continue
		}
		break
	}
	return i, indexVal, gitDirVal, workTreeVal, skipVal
}

func unwrapShellWrapper(tokens []string) (wrapped string, isCmd bool, ok bool) {
	if len(tokens) < 2 {
		return "", false, false
	}
	exe := strings.ToLower(filepath.Base(strings.Trim(tokens[0], `"'`)))
	switch exe {
	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe":
		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			if tok == "--" {
				return "", false, false
			}
			if strings.HasPrefix(tok, "--") {
				if tok == "--rcfile" || tok == "--init-file" {
					j++
				}
				continue
			}
			if strings.HasPrefix(tok, "-") && len(tok) > 1 {
				flags := tok[1:]
				if strings.ContainsRune(flags, 'c') {
					if j+1 < len(tokens) {
						return tokens[j+1], false, true
					}
					return "", false, false
				}
				if strings.HasSuffix(flags, "o") || strings.HasSuffix(flags, "O") {
					j++
				}
				continue
			}
			if strings.HasPrefix(tok, "+") && len(tok) > 1 {
				flags := tok[1:]
				if strings.HasSuffix(flags, "o") || strings.HasSuffix(flags, "O") {
					j++
				}
				continue
			}
			return "", false, false
		}
		return "", false, false

	case "cmd", "cmd.exe":
		for j := 1; j < len(tokens); j++ {
			low := strings.ToLower(tokens[j])
			if low == "/c" || low == "/k" || low == "//c" || low == "//k" {
				if j+1 >= len(tokens) {
					return "", false, false
				}
				if j+2 == len(tokens) {
					return tokens[j+1], true, true
				}
				return quoteJoinArgs(tokens[j+1:]), true, true
			}
			if strings.HasPrefix(low, "/") {
				continue
			}
			return "", false, false
		}
		return "", false, false

	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		for j := 1; j < len(tokens); j++ {
			low := strings.ToLower(tokens[j])
			if low == "-command" || low == "-c" {
				if j+1 >= len(tokens) || tokens[j+1] == "-" {
					return "", false, false
				}
				if j+2 == len(tokens) {
					return tokens[j+1], false, true
				}
				return quoteJoinArgs(tokens[j+1:]), false, true
			}
			switch low {
			case "-file", "-f":
				return "", false, false
			case "-executionpolicy", "-ep", "-inputformat", "-if", "-outputformat", "-of",
				"-settingsfile", "-workingdirectory", "-wd", "-configurationname", "-config",
				"-custompipename", "-windowstyle", "-w":
				j++
				continue
			}
			if strings.HasPrefix(low, "-") {
				continue
			}
			return "", false, false
		}
		return "", false, false
	}
	return "", false, false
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

func copyHintMap(src map[string]branchHintState) map[string]branchHintState {
	dst := make(map[string]branchHintState, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

// parsePushSourceRefs extracts remote, explicit source refspecs, and push flags
// (--all, --tags, --mirror, --delete/-d) from `git push` arguments.
func parsePushSourceRefs(args []string) pushTargetSpec {
	takesNext := func(f string) bool {
		switch f {
		case "-o", "--push-option", "--repo", "--receive-pack", "--exec", "--upload-pack":
			return true
		}
		return false
	}
	var spec pushTargetSpec
	repoFlagRemote := ""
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
		if strings.HasPrefix(tok, "--repo=") {
			repoFlagRemote = strings.TrimPrefix(tok, "--repo=")
			continue
		}
		if takesNext(tok) {
			if tok == "--repo" && i+1 < len(args) {
				repoFlagRemote = strings.Trim(args[i+1], `"'`)
			}
			i++
			continue
		}
		switch tok {
		case "--all":
			spec.hasAll = true
			continue
		case "--tags":
			spec.hasTags = true
			continue
		case "--mirror":
			spec.hasMirror = true
			continue
		case "-d", "--delete":
			spec.hasDelete = true
			continue
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 1 {
			flags := tok[1:]
			takesFollowingArg := false
			for idx, r := range flags {
				if r == 'o' {
					if idx == len(flags)-1 {
						takesFollowingArg = true
					}
					break
				}
				if r == 'd' {
					spec.hasDelete = true
				}
			}
			if takesFollowingArg && i+1 < len(args) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		pos = append(pos, tok)
	}

	if len(pos) >= 1 {
		spec.remote = pos[0]
	} else if repoFlagRemote != "" {
		spec.remote = repoFlagRemote
	}

	if spec.hasDelete && (spec.hasAll || spec.hasMirror || spec.hasTags) {
		spec.invalidErr = "CrossVerify push gate: invalid git push option combination (--delete with --all/--mirror/--tags); failing closed."
		return spec
	}
	if (spec.hasAll || spec.hasMirror) && len(pos) >= 2 {
		spec.invalidErr = "CrossVerify push gate: ambiguous git push combining --all/--mirror with explicit refspecs; failing closed."
		return spec
	}
	if spec.hasDelete {
		if len(pos) < 2 {
			spec.invalidErr = "CrossVerify push gate: ambiguous git push --delete without explicit remote and refspec; failing closed."
			return spec
		}
		spec.deleteOnly = true
		return spec
	}

	if len(pos) >= 2 {
		sawDeleteSpec := false
		for _, rawSpec := range pos[1:] {
			if strings.HasPrefix(rawSpec, "^") {
				spec.invalidErr = "CrossVerify push gate: negative push refspecs are not supported; failing closed."
				return spec
			}
			if strings.Count(rawSpec, ":") > 1 {
				spec.invalidErr = "CrossVerify push gate: malformed push refspec; failing closed."
				return spec
			}
			colon := strings.IndexByte(rawSpec, ':')
			hasColon := colon >= 0
			src := rawSpec
			dst := ""
			if hasColon {
				src = rawSpec[:colon]
				dst = rawSpec[colon+1:]
			}
			src = strings.TrimPrefix(src, "+")
			if src == "" {
				if hasColon && dst == "" {
					spec.invalidErr = "CrossVerify push gate: matching push refspec ':' pushes all matching branches; failing closed."
					return spec
				}
				if hasColon && dst != "" {
					sawDeleteSpec = true
					continue
				}
				spec.invalidErr = "CrossVerify push gate: malformed empty push refspec; failing closed."
				return spec
			}
			spec.sourceRefs = append(spec.sourceRefs, src)
		}
		if len(spec.sourceRefs) == 0 && sawDeleteSpec && !spec.hasAll && !spec.hasTags && !spec.hasMirror {
			spec.deleteOnly = true
		}
		return spec
	}

	if !spec.hasAll && !spec.hasTags && !spec.hasMirror {
		spec.implicit = true
	}
	return spec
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
		return true
	}
	return false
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

func isAllowedPushConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(kv[:eq]))
	return strings.HasPrefix(lowKey, "push.") || strings.HasPrefix(lowKey, "remote.") || strings.HasPrefix(lowKey, "branch.")
}

// parseGitGateTargets detects all gated Git invocations (`commit`, `push`, `merge`) across chained
// shell segments and single-level shell wrappers, tracking directory changes, branch switches,
// explicit `--git-dir`/`--work-tree`, and active `GIT_INDEX_FILE` overrides.
func parseGitGateTargets(cmdLine, baseDir string) []commitTarget {
	return parseGitGateTargetsWithState(
		cmdLine,
		baseDir,
		os.Getenv("GIT_INDEX_FILE"),
		os.Getenv("GIT_DIR"),
		os.Getenv("GIT_WORK_TREE"),
		map[string]branchHintState{},
		false,
		strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1",
		0,
	)
}

func parseGitGateTargetsWithState(
	cmdLine, baseDir, initIndex, initGitDir, initWorkTree string,
	initHints map[string]branchHintState,
	isCmdSyntax bool,
	initSkip bool,
	depth int,
) []commitTarget {
	type shellFrame struct {
		dir         string
		indexVal    string
		gitDir      string
		workTree    string
		branchHints map[string]branchHintState
		skipHook    bool
	}
	curDir := baseDir
	sessionIndex := initIndex
	sessionGitDir := initGitDir
	sessionWorkTree := initWorkTree
	sessionBranchHints := copyHintMap(initHints)
	sessionSkip := initSkip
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
	if isCmdSyntax {
		segments = splitCmdSegments(cmdLine)
	}
	for _, seg := range segments {
		workSeg := strings.TrimSpace(seg)
		if workSeg == "" {
			continue
		}
		for strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") {
			subshellStack = append(subshellStack, shellFrame{
				dir:         curDir,
				indexVal:    sessionIndex,
				gitDir:      sessionGitDir,
				workTree:    sessionWorkTree,
				branchHints: copyHintMap(sessionBranchHints),
				skipHook:    sessionSkip,
			})
			workSeg = strings.TrimSpace(workSeg[1:])
		}
		trailingParens := 0
		for strings.HasSuffix(workSeg, ")") {
			if strings.Count(workSeg, `"`)%2 != 0 || strings.Count(workSeg, `'`)%2 != 0 {
				break
			}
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

		i, segIndex, segGitDir, segWorkTree, segSkip := scanLeadingEnvAndCall(tokens, sessionIndex, sessionGitDir, sessionWorkTree, sessionSkip)
		if i >= len(tokens) {
			popSubshells()
			continue
		}

		if depth < 2 {
			if wrapped, childIsCmd, ok := unwrapShellWrapper(tokens[i:]); ok {
				nested := parseGitGateTargetsWithState(
					wrapped,
					curDir,
					segIndex,
					segGitDir,
					segWorkTree,
					sessionBranchHints,
					childIsCmd,
					segSkip,
					depth+1,
				)
				targets = append(targets, nested...)
				popSubshells()
				continue
			}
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
		var cfgOverrides []string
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
			if tok == "-c" && i+1 < len(tokens) {
				kv := strings.Trim(tokens[i+1], `"'`)
				if isAllowedPushConfigOverride(kv) {
					cfgOverrides = append(cfgOverrides, kv)
				}
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
				kv := strings.Trim(tok[2:], `"'`)
				if isAllowedPushConfigOverride(kv) {
					cfgOverrides = append(cfgOverrides, kv)
				}
				i++
				continue
			}
			if (tok == "--namespace" || tok == "--super-prefix" || tok == "--config-env") && i+1 < len(tokens) {
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-") {
				i++
				continue
			}
			if strings.EqualFold(tok, "checkout") || strings.EqualFold(tok, "switch") {
				repoKey := branchHintRepoKey(segDir, explicitGitDir)
				sawDetach := false
				sawCreate := false
				sawDashDash := false
				candBranch := ""
				for j := i + 1; j < len(tokens); j++ {
					arg := strings.Trim(tokens[j], `"'`)
					if arg == "--" {
						sawDashDash = true
						break
					}
					if arg == "--detach" || (strings.EqualFold(tok, "switch") && arg == "-d") {
						sawDetach = true
						continue
					}
					if arg == "-b" || arg == "-B" || arg == "-c" || arg == "-C" {
						if j+1 < len(tokens) {
							candBranch = strings.Trim(tokens[j+1], `"'`)
							sawCreate = true
						}
						break
					}
					if strings.HasPrefix(arg, "-") {
						continue
					}
					candBranch = arg
					break
				}
				if sawDetach {
					sessionBranchHints[repoKey] = branchHintState{detached: true}
				} else if candBranch != "" && (!sawDashDash || sawCreate) {
					// If `--` follows a positional arg (e.g. `git checkout ref -- file.go`),
					// it checks out paths rather than switching branches; wait — check for `--` after candBranch:
					pathCheckout := false
					if !sawCreate {
						for j := i + 1; j < len(tokens); j++ {
							if strings.Trim(tokens[j], `"'`) == "--" {
								pathCheckout = true
								break
							}
						}
					}
					if !pathCheckout {
						sessionBranchHints[repoKey] = branchHintState{
							branch:  candBranch,
							created: sawCreate,
						}
					}
				}
				break
			}
			if strings.EqualFold(tok, "commit") || strings.EqualFold(tok, "push") || strings.EqualFold(tok, "merge") {
				action := strings.ToLower(tok)
				subArgs := tokens[i+1:]
				if action == "merge" {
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
				var pSpec pushTargetSpec
				var targetRefs []string
				if action == "push" {
					pSpec = parsePushSourceRefs(subArgs)
					targetRefs = pSpec.sourceRefs
				} else if action == "merge" {
					targetRefs = parseMergeSourceRefs(subArgs)
				}
				repoKey := branchHintRepoKey(segDir, explicitGitDir)
				hintState := sessionBranchHints[repoKey]
				targets = append(targets, commitTarget{
					action:             action,
					workDir:            segDir,
					gitDir:             resolvedGitDir,
					workTree:           resolvedWorkTree,
					indexFile:          segIndex,
					branchHint:         hintState.branch,
					branchHintCreated:  hintState.created,
					branchHintDetached: hintState.detached,
					partialPathspecs:   action == "commit" && hasPartialCommitArgs(subArgs),
					skipHook:           segSkip,
					targetRefs:         targetRefs,
					pushSpec:           pSpec,
					pushDeleteOnly:     pSpec.deleteOnly,
					configOverrides:    cfgOverrides,
				})
				break
			}
			break
		}
		popSubshells()
	}
	return targets
}

// hasSkipHatch reports whether CROSSVERIFY_SKIP_HOOK=1 is active in the environment
// or in a leading/standalone shell assignment for cmdLine.
func hasSkipHatch(cmdLine string) bool {
	if strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1" {
		return true
	}
	return hasSkipHatchInCmd(cmdLine, false, false, 0)
}

func hasSkipHatchInCmd(cmdLine string, isCmdSyntax bool, initSkip bool, depth int) bool {
	sessionSkip := initSkip
	segments := splitShellSegments(cmdLine)
	if isCmdSyntax {
		segments = splitCmdSegments(cmdLine)
	}
	for _, seg := range segments {
		trimmed := strings.TrimSpace(seg)
		if trimmed == "" {
			continue
		}
		if skipEnvAssignRe.MatchString(trimmed) {
			return true
		}
		if skipVal, ok := parseStandaloneSkipEnvUpdate(trimmed); ok {
			sessionSkip = skipVal
			if sessionSkip {
				return true
			}
			continue
		}
		tokens := tokenizeSegment(trimmed)
		if len(tokens) == 0 {
			continue
		}
		i, _, _, _, segSkip := scanLeadingEnvAndCall(tokens, "", "", "", sessionSkip)
		if segSkip {
			return true
		}
		if depth < 2 && i < len(tokens) {
			if wrapped, childIsCmd, ok := unwrapShellWrapper(tokens[i:]); ok {
				if hasSkipHatchInCmd(wrapped, childIsCmd, segSkip, depth+1) {
					return true
				}
			}
		}
	}
	return false
}
