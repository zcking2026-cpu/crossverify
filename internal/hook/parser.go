package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/sandbox"
)

var skipEnvAssignRe = regexp.MustCompile(`^(?:\$env:)?CROSSVERIFY_SKIP_HOOK\s*=\s*['"]?1['"]?$`)

type pushTargetSpec struct {
	remote     string
	sourceRefs []string
	hasAll     bool
	hasTags    bool
	hasMirror  bool
	hasDelete  bool
	followTags int // 0 = unset, 1 = --follow-tags, -1 = --no-follow-tags
	deleteOnly bool
	implicit   bool
	invalidErr string
}

type commitTarget struct {
	action              string // "commit" | "push" | "merge"
	workDir             string
	gitDir              string
	workTree            string
	indexFile           string
	branchHint          string // set if an earlier segment in the same repo checked out a branch
	branchHintCreated   bool   // true when created via -b/-B/-c/-C
	branchHintDetached  bool   // true when an earlier segment detached HEAD via --detach / switch -d
	mutatedBeforePush   bool   // true when an earlier ref-mutating command touched the repo before push
	partialPathspecs    bool
	skipHook            bool // F-006: CROSSVERIFY_SKIP_HOOK=1 scoped to this specific command segment
	targetRefs          []string
	pushSpec            pushTargetSpec
	pushDeleteOnly      bool              // F-001: true when push only deletes remote refs (no commit pushed)
	configOverrides     []string          // -c / --config-env overrides passed to git
	configEnvOverrides  map[string]string // shell-local GIT_CONFIG* overrides
	configEnvUnset      map[string]bool   // shell-local GIT_CONFIG* unsets
	configEnvIgnoreProc bool              // env -i cleared inherited GIT_CONFIG* vars
	configEnvErr        string
}

type branchHintState struct {
	branch           string
	created          bool
	detached         bool
	requiresAndChain bool
}

type trackedEnvValue struct {
	val     string
	set     bool // false means explicitly unset
	dynamic bool // true means value came from shell expansion
}

type shellEnvUpdate struct {
	name    string // env var name (empty prefix stripped)
	val     string
	set     bool
	dynamic bool
}

type shellSegment struct {
	text    string
	prevSep string // separator immediately preceding this segment ("", "&&", "||", ";", "|", "&")
}

// splitShellSegments splits a shell command line on ;, &&, ||, |, and newlines
// ONLY outside single/double quotes.
func splitShellSegments(cmdLine string) []string {
	segs := splitShellSegmentsWithOp(cmdLine)
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = s.text
	}
	return out
}

func splitShellSegmentsWithOp(cmdLine string) []shellSegment {
	var segs []shellSegment
	var cur strings.Builder
	var quote byte
	prevSep := ""
	flush := func(nextSep string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, prevSep: prevSep})
		}
		cur.Reset()
		prevSep = nextSep
	}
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
			flush(";")
			continue
		}
		if ch == '&' {
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				flush("&&")
				i++
				continue
			}
			prevIsRedir := i > 0 && (cmdLine[i-1] == '>' || cmdLine[i-1] == '<')
			nextIsRedir := i+1 < len(cmdLine) && cmdLine[i+1] == '>'
			if !prevIsRedir && !nextIsRedir && strings.TrimSpace(strings.TrimLeft(cur.String(), "(")) != "" {
				flush("&")
				continue
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == '|' {
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				flush("||")
				i++
			} else {
				flush("|")
			}
			continue
		}
		cur.WriteByte(ch)
	}
	flush("")
	return segs
}

// splitCmdSegments splits a cmd.exe command payload on unquoted, unescaped
// &, &&, |, ||, and newlines while respecting double quotes, `^` caret escapes,
// and >& / <& stream redirections (F-004).
func splitCmdSegments(cmdLine string) []string {
	segs := splitCmdSegmentsWithOp(cmdLine)
	out := make([]string, len(segs))
	for i, s := range segs {
		out[i] = s.text
	}
	return out
}

func splitCmdSegmentsWithOp(cmdLine string) []shellSegment {
	var segs []shellSegment
	var cur strings.Builder
	inQuotes := false
	prevRedir := false
	prevSep := ""
	flush := func(nextSep string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, prevSep: prevSep})
		}
		cur.Reset()
		prevRedir = false
		prevSep = nextSep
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
			flush(";")
			continue
		}
		if ch == '|' {
			if i+1 < len(cmdLine) && cmdLine[i+1] == '|' {
				flush("||")
				i++
			} else {
				flush("|")
			}
			continue
		}
		if ch == '&' {
			if prevRedir {
				cur.WriteByte(ch)
				prevRedir = false
				continue
			}
			if i+1 < len(cmdLine) && cmdLine[i+1] == '&' {
				flush("&&")
				i++
			} else {
				flush("&")
			}
			continue
		}
		prevRedir = ch == '>' || ch == '<'
		cur.WriteByte(ch)
	}
	flush("")
	return segs
}

func tokenizeSegment(seg string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	substDepth := 0
	var subQuote byte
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
		if substDepth > 0 {
			cur.WriteByte(ch)
			if subQuote != 0 {
				if ch == subQuote {
					subQuote = 0
				}
				continue
			}
			if ch == '"' || ch == '\'' {
				subQuote = ch
			} else if ch == '$' && i+1 < len(seg) && seg[i+1] == '(' {
				substDepth++
				cur.WriteByte('(')
				i++
			} else if ch == '(' {
				substDepth++
			} else if ch == ')' {
				substDepth--
			}
			continue
		}
		if ch == '$' && i+1 < len(seg) && seg[i+1] == '(' {
			substDepth = 1
			cur.WriteString("$(")
			i++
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

func stripCmdEchoPrefix(seg string) string {
	return strings.TrimSpace(strings.TrimLeft(seg, "@ \t"))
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
		for {
			if isCmdSyntax {
				workSeg = stripCmdEchoPrefix(workSeg)
			}
			if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") {
				workSeg = strings.TrimSpace(workSeg[1:])
				continue
			}
			break
		}
		workSeg = strings.TrimRight(workSeg, ")")
		if isCmdSyntax {
			workSeg = stripCmdEchoPrefix(workSeg)
		}
		if workSeg == "" {
			continue
		}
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

func valueHasDynamicExpansion(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "$null") {
		return false
	}
	return strings.Contains(trimmed, "$(") || strings.ContainsRune(trimmed, '`') || strings.ContainsRune(trimmed, '$')
}

func stripEnvPrefix(key string) string {
	low := strings.ToLower(key)
	if strings.HasPrefix(low, "$env:") {
		return key[len("$env:"):]
	}
	if strings.HasPrefix(low, "env:") {
		return key[len("env:"):]
	}
	return key
}

func copyEnvMap(src map[string]trackedEnvValue) map[string]trackedEnvValue {
	dst := make(map[string]trackedEnvValue, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func lookupTrackedEnv(envMap map[string]trackedEnvValue, name string) (trackedEnvValue, bool) {
	if v, ok := envMap[name]; ok {
		return v, true
	}
	if runtime.GOOS == "windows" {
		for k, v := range envMap {
			if strings.EqualFold(k, name) {
				return v, true
			}
		}
	}
	return trackedEnvValue{}, false
}

func scanLeadingEnvAndCall(tokens []string, initIndex, initGitDir, initWorkTree string, initSkip bool) (cmdIdx int, indexVal, gitDirVal, workTreeVal string, skipVal bool) {
	cmdIdx, indexVal, gitDirVal, workTreeVal, skipVal, _, _ = scanLeadingEnvAndCallWithEnv(tokens, initIndex, initGitDir, initWorkTree, initSkip, nil, false)
	return
}

func scanLeadingEnvAndCallWithEnv(
	tokens []string,
	initIndex, initGitDir, initWorkTree string,
	initSkip bool,
	initEnv map[string]trackedEnvValue,
	initIgnoreEnv bool,
) (cmdIdx int, indexVal, gitDirVal, workTreeVal string, skipVal bool, segEnv map[string]trackedEnvValue, ignoreProcEnv bool) {
	indexVal = initIndex
	gitDirVal = initGitDir
	workTreeVal = initWorkTree
	skipVal = initSkip
	segEnv = copyEnvMap(initEnv)
	ignoreProcEnv = initIgnoreEnv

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
					segEnv = map[string]trackedEnvValue{}
					ignoreProcEnv = true
					i++
					continue
				}
				if (et == "-u" || et == "--unset") && i+1 < len(tokens) {
					key := canonicalTrackedEnvKey(tokens[i+1])
					if canon := canonicalGitEnvKey(key); canon != "" {
						applyEnv(canon, "")
					}
					if isSkipHookEnvKey(key) {
						skipVal = false
					}
					if key != "" {
						segEnv[key] = trackedEnvValue{set: false}
					}
					i += 2
					continue
				}
				if strings.HasPrefix(et, "--unset=") {
					key := canonicalTrackedEnvKey(et[len("--unset="):])
					if canon := canonicalGitEnvKey(key); canon != "" {
						applyEnv(canon, "")
					}
					if isSkipHookEnvKey(key) {
						skipVal = false
					}
					if key != "" {
						segEnv[key] = trackedEnvValue{set: false}
					}
					i++
					continue
				}
				if eq := strings.IndexByte(et, '='); eq > 0 && !strings.HasPrefix(et, "-") {
					key := canonicalTrackedEnvKey(et[:eq])
					rawVal := et[eq+1:]
					val := unwrapEnvAssignmentValue(rawVal)
					if canon := canonicalGitEnvKey(key); canon != "" {
						applyEnv(canon, rawVal)
					}
					if isSkipHookEnvKey(key) {
						skipVal = val == "1"
					}
					if key != "" {
						segEnv[key] = trackedEnvValue{val: val, set: true, dynamic: valueHasDynamicExpansion(rawVal)}
					}
					i++
					continue
				}
				break
			}
			continue
		}
		if eq := strings.IndexByte(tok, '='); eq > 0 && isEnvAssignKey(tok[:eq]) {
			key := canonicalTrackedEnvKey(tok[:eq])
			rawVal := tok[eq+1:]
			val := unwrapEnvAssignmentValue(rawVal)
			if canon := canonicalGitEnvKey(key); canon != "" {
				applyEnv(canon, rawVal)
			}
			if isSkipHookEnvKey(key) {
				skipVal = val == "1"
			}
			if key != "" {
				segEnv[key] = trackedEnvValue{val: val, set: true, dynamic: valueHasDynamicExpansion(rawVal)}
			}
			i++
			continue
		}
		break
	}
	return i, indexVal, gitDirVal, workTreeVal, skipVal, segEnv, ignoreProcEnv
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

func resolveRepoKeys(
	segDir, resolvedGitDir, resolvedWorkTree string,
	cache map[string]string,
) (repoKey string, repoOK bool, mutKey string, mutOK bool) {
	discoveryDir := segDir
	if strings.TrimSpace(discoveryDir) == "" {
		discoveryDir = resolvedWorkTree
	}
	if strings.TrimSpace(discoveryDir) == "" {
		if wd, err := os.Getwd(); err == nil {
			discoveryDir = wd
		}
	}
	if strings.TrimSpace(discoveryDir) == "" {
		return "", false, "", false
	}
	activeGitDir := resolveActiveGitIndexPath(resolvedGitDir, discoveryDir)
	activeWorkTree := resolveActiveGitIndexPath(resolvedWorkTree, discoveryDir)
	gdCacheKey := "gitdir\x00" + discoveryDir + "\x00" + activeGitDir + "\x00" + activeWorkTree
	cdCacheKey := "commondir\x00" + discoveryDir + "\x00" + activeGitDir + "\x00" + activeWorkTree
	if cache != nil {
		gdCached, gdOK := cache[gdCacheKey]
		cdCached, cdOK := cache[cdCacheKey]
		if gdOK && cdOK {
			return gdCached, true, cdCached, true
		}
	}
	rawGitDir, rawCommonDir := resolveGitDirAndCommonDirWithOptions(discoveryDir, sandbox.GitRunOptions{
		GitDir:   activeGitDir,
		WorkTree: activeWorkTree,
	})
	normalizeDir := func(p string) (string, bool) {
		if p == "" {
			return "", false
		}
		norm, err := config.NormalizeWorkspacePath(p)
		if err != nil || norm == "" {
			return "", false
		}
		if runtime.GOOS == "windows" {
			norm = strings.ToLower(norm)
		}
		return norm, true
	}
	repoKey, repoOK = normalizeDir(rawGitDir)
	mutKey, mutOK = normalizeDir(rawCommonDir)
	if cache != nil {
		if repoOK {
			cache[gdCacheKey] = repoKey
		}
		if mutOK {
			cache[cdCacheKey] = mutKey
		}
	}
	return repoKey, repoOK, mutKey, mutOK
}

var gitPushLongOptions = []string{
	"--all", "--no-all",
	"--atomic", "--no-atomic",
	"--branches", "--no-branches",
	"--delete", "--no-delete",
	"--dry-run", "--no-dry-run",
	"--exec", "--no-exec",
	"--follow-tags", "--no-follow-tags",
	"--force", "--no-force",
	"--force-if-includes", "--no-force-if-includes",
	"--force-with-lease", "--no-force-with-lease",
	"--ipv4",
	"--ipv6",
	"--mirror", "--no-mirror",
	"--porcelain", "--no-porcelain",
	"--progress", "--no-progress",
	"--prune", "--no-prune",
	"--push-option",
	"--quiet", "--no-quiet",
	"--receive-pack",
	"--recurse-submodules", "--no-recurse-submodules",
	"--repo",
	"--set-upstream", "--no-set-upstream",
	"--signed", "--no-signed",
	"--tags", "--no-tags",
	"--thin", "--no-thin",
	"--verbose", "--no-verbose",
	"--verify", "--no-verify",
}

func resolvePushLongOption(base string) (canonical string, ambiguous bool, matched bool) {
	for _, opt := range gitPushLongOptions {
		if base == opt {
			return opt, false, true
		}
	}
	if len(strings.TrimPrefix(base, "--")) < 2 {
		return "", true, false
	}
	var matches []string
	for _, opt := range gitPushLongOptions {
		if strings.HasPrefix(opt, base) {
			matches = append(matches, opt)
		}
	}
	if len(matches) > 1 {
		return "", true, false
	}
	if len(matches) == 1 {
		return matches[0], false, true
	}
	return "", false, false
}

// parsePushSourceRefs extracts remote, explicit source refspecs, and push flags
// (--all/--branches, --tags, --mirror, --delete/-d, --follow-tags and --no-* negations/abbreviations) from `git push` arguments.
func parsePushSourceRefs(args []string) pushTargetSpec {
	takesNext := func(canonical string) bool {
		switch canonical {
		case "-o", "--push-option", "--repo", "--receive-pack", "--exec":
			return true
		}
		return false
	}
	acceptsEq := func(canonical string) bool {
		if takesNext(canonical) {
			return true
		}
		switch canonical {
		case "--force-with-lease", "--signed", "--recurse-submodules":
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
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			base := tok
			eqVal := ""
			hasEq := false
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				base = tok[:eq]
				eqVal = tok[eq+1:]
				hasEq = true
			}
			canonical, ambiguous, matched := resolvePushLongOption(base)
			if ambiguous {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: ambiguous git push long option %q; failing closed.", tok)
				return spec
			}
			if !matched {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: unrecognized git push long option %q; failing closed.", tok)
				return spec
			}
			if hasEq && !acceptsEq(canonical) {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: unexpected value on git push option %q; failing closed.", tok)
				return spec
			}
			if takesNext(canonical) {
				if hasEq {
					if canonical == "--repo" {
						repoFlagRemote = eqVal
					}
					continue
				}
				if canonical == "--repo" && i+1 < len(args) {
					repoFlagRemote = strings.Trim(args[i+1], `"'`)
				}
				i++
				continue
			}
			switch canonical {
			case "--all", "--branches":
				spec.hasAll = true
			case "--no-all", "--no-branches":
				spec.hasAll = false
			case "--tags":
				spec.hasTags = true
			case "--no-tags":
				spec.hasTags = false
			case "--mirror":
				spec.hasMirror = true
			case "--no-mirror":
				spec.hasMirror = false
			case "--delete":
				spec.hasDelete = true
			case "--no-delete":
				spec.hasDelete = false
			case "--follow-tags":
				spec.followTags = 1
			case "--no-follow-tags":
				spec.followTags = -1
			}
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if tok == "-d" {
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
	updates, ok := parseStandaloneEnvUpdates(seg)
	if !ok {
		return false, false
	}
	for _, u := range updates {
		if isSkipHookEnvKey(u.name) {
			val = u.set && !u.dynamic && u.val == "1"
			matched = true
		}
	}
	return val, matched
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

// parseStandaloneEnvUpdates detects shell-level environment assignments or removals
// (PowerShell `$env:KEY = ...`, `Set-Item Env:KEY ...`, `Remove-Item Env:KEY`,
// POSIX `export KEY=...`, `unset KEY`, cmd `set KEY=...`, or standalone `KEY=...` with no command).
func parseStandaloneEnvUpdates(seg string) ([]shellEnvUpdate, bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return nil, false
	}
	if strings.HasPrefix(strings.ToLower(trimmed), "$env:") {
		if eq := strings.IndexByte(trimmed, '='); eq > len("$env:") {
			lhs := strings.TrimSpace(trimmed[:eq])
			if isEnvAssignKey(lhs) {
				rawVal := trimmed[eq+1:]
				return []shellEnvUpdate{{
					name:    canonicalTrackedEnvKey(lhs),
					val:     unwrapEnvAssignmentValue(rawVal),
					set:     true,
					dynamic: valueHasDynamicExpansion(rawVal),
				}}, true
			}
		}
	}
	tokens := tokenizeSegment(trimmed)
	if len(tokens) == 0 {
		return nil, false
	}
	var updates []shellEnvUpdate
	cmd := strings.ToLower(tokens[0])
	switch cmd {
	case "export":
		for _, tok := range tokens[1:] {
			if eq := strings.IndexByte(tok, '='); eq > 0 && isEnvAssignKey(tok[:eq]) {
				rawVal := tok[eq+1:]
				updates = append(updates, shellEnvUpdate{
					name:    canonicalTrackedEnvKey(tok[:eq]),
					val:     unwrapEnvAssignmentValue(rawVal),
					set:     true,
					dynamic: valueHasDynamicExpansion(rawVal),
				})
			}
		}
		return updates, len(updates) > 0
	case "unset":
		for _, tok := range tokens[1:] {
			if isEnvAssignKey(tok) {
				updates = append(updates, shellEnvUpdate{name: canonicalTrackedEnvKey(tok), set: false})
			}
		}
		return updates, len(updates) > 0
	case "set":
		if len(tokens) >= 2 {
			rawRest := strings.TrimSpace(trimmed[len(tokens[0]):])
			if eq := strings.IndexByte(tokens[1], '='); eq > 0 && isEnvAssignKey(tokens[1][:eq]) {
				name := canonicalTrackedEnvKey(tokens[1][:eq])
				rawVal := tokens[1][eq+1:]
				if len(tokens) > 2 {
					if rawEq := strings.IndexByte(rawRest, '='); rawEq > 0 {
						rawVal = rawRest[rawEq+1:]
					}
				}
				return []shellEnvUpdate{{
					name:    name,
					val:     unwrapEnvAssignmentValue(rawVal),
					set:     true,
					dynamic: valueHasDynamicExpansion(rawVal),
				}}, true
			}
		}
		return nil, false
	case "set-item":
		if len(tokens) >= 3 {
			lowKey := strings.ToLower(tokens[1])
			if strings.HasPrefix(lowKey, "env:") || canonicalGitEnvKey(tokens[1]) != "" || canonicalGitConfigEnvKey(tokens[1]) != "" || isSkipHookEnvKey(tokens[1]) {
				rawVal := tokens[2]
				return []shellEnvUpdate{{
					name:    canonicalTrackedEnvKey(tokens[1]),
					val:     unwrapEnvAssignmentValue(rawVal),
					set:     true,
					dynamic: valueHasDynamicExpansion(rawVal),
				}}, true
			}
		}
		return nil, false
	case "remove-item", "del", "rm":
		if len(tokens) >= 2 {
			lowKey := strings.ToLower(tokens[1])
			if strings.HasPrefix(lowKey, "env:") || strings.HasPrefix(lowKey, "$env:") ||
				canonicalGitEnvKey(tokens[1]) != "" || canonicalGitConfigEnvKey(tokens[1]) != "" || isSkipHookEnvKey(tokens[1]) {
				return []shellEnvUpdate{{name: canonicalTrackedEnvKey(tokens[1]), set: false}}, true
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
		rawVal := tok[eq+1:]
		updates = append(updates, shellEnvUpdate{
			name:    canonicalTrackedEnvKey(tok[:eq]),
			val:     unwrapEnvAssignmentValue(rawVal),
			set:     true,
			dynamic: valueHasDynamicExpansion(rawVal),
		})
	}
	if allAssign && len(updates) > 0 {
		return updates, true
	}
	return nil, false
}

func resolveConfigEnvSpec(specArg string, segEnv map[string]trackedEnvValue, ignoreProcEnv bool) (override string, ok bool, errMsg string) {
	eq := strings.IndexByte(specArg, '=')
	if eq <= 0 || eq+1 >= len(specArg) {
		return "", false, fmt.Sprintf("CrossVerify push gate: malformed --config-env specification %q; failing closed.", specArg)
	}
	key := strings.TrimSpace(specArg[:eq])
	envName := strings.TrimSpace(specArg[eq+1:])
	if key == "" || envName == "" {
		return "", false, fmt.Sprintf("CrossVerify push gate: malformed --config-env specification %q; failing closed.", specArg)
	}
	var val string
	found := false
	if b, tracked := lookupTrackedEnv(segEnv, envName); tracked {
		if !b.set {
			return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q references unset environment variable %q; failing closed.", key, envName)
		}
		if b.dynamic {
			return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q references dynamically assigned environment variable %q; failing closed.", key, envName)
		}
		val = b.val
		found = true
	} else if !ignoreProcEnv {
		val, found = os.LookupEnv(envName)
	}
	if !found {
		return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q references unset environment variable %q; failing closed.", key, envName)
	}
	if strings.ContainsRune(val, '\x00') {
		return "", false, fmt.Sprintf("CrossVerify push gate: --config-env %q value contains NUL byte; failing closed.", key)
	}
	kv := key + "=" + val
	if isAllowedPushConfigOverride(kv) {
		return kv, true, ""
	}
	return "", false, ""
}

func canonicalGitConfigEnvKey(key string) string {
	k := stripEnvPrefix(key)
	if runtime.GOOS == "windows" {
		k = strings.ToUpper(k)
	}
	switch k {
	case "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
		"HOME", "XDG_CONFIG_HOME":
		return k
	case "USERPROFILE":
		if runtime.GOOS == "windows" {
			return k
		}
	}
	if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
		return k
	}
	return ""
}

func canonicalTrackedEnvKey(key string) string {
	stripped := stripEnvPrefix(key)
	if canon := canonicalGitConfigEnvKey(stripped); canon != "" {
		return canon
	}
	return stripped
}

func isGitConfigEnvKey(key string) bool {
	return canonicalGitConfigEnvKey(key) != ""
}

func extractGitConfigEnvState(segEnv map[string]trackedEnvValue) (overrides map[string]string, unsets map[string]bool, errMsg string) {
	for rawKey, b := range segEnv {
		up := canonicalGitConfigEnvKey(rawKey)
		if up == "" {
			continue
		}
		if b.dynamic {
			return nil, nil, fmt.Sprintf("CrossVerify push gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", up)
		}
		if !b.set {
			if unsets == nil {
				unsets = map[string]bool{}
			}
			unsets[up] = true
			continue
		}
		if strings.ContainsRune(b.val, '\x00') {
			return nil, nil, fmt.Sprintf("CrossVerify push gate: environment variable %s contains invalid NUL byte; failing closed.", up)
		}
		if overrides == nil {
			overrides = map[string]string{}
		}
		overrides[up] = b.val
	}
	return overrides, unsets, ""
}

func isIncludePathConfigKey(lowKey string) bool {
	return lowKey == "include.path" || (strings.HasPrefix(lowKey, "includeif.") && strings.HasSuffix(lowKey, ".path"))
}

func resolveIncludeConfigOverride(kv, segDir string) string {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return kv
	}
	keyPart := kv[:eq]
	lowKey := strings.ToLower(strings.TrimSpace(keyPart))
	if !isIncludePathConfigKey(lowKey) {
		return kv
	}
	val := kv[eq+1:]
	if val == "" || filepath.IsAbs(val) || strings.HasPrefix(val, "~/") || strings.HasPrefix(val, "~\\") || strings.TrimSpace(segDir) == "" {
		return kv
	}
	return keyPart + "=" + resolveDirStep(segDir, val)
}

func normalizePushConfigOverride(raw string) (kv string, allowed bool, errMsg string) {
	if eq := strings.IndexByte(raw, '='); eq >= 0 {
		if eq == 0 {
			return "", false, ""
		}
		if isAllowedPushConfigOverride(raw) {
			return raw, true, ""
		}
		return "", false, ""
	}
	trimmed := strings.TrimSpace(raw)
	lowKey := strings.ToLower(trimmed)
	if lowKey == "push.followtags" || (strings.HasPrefix(lowKey, "remote.") && strings.HasSuffix(lowKey, ".mirror")) {
		return trimmed + "=true", true, ""
	}
	if lowKey == "push.default" || lowKey == "remote.pushdefault" ||
		isIncludePathConfigKey(lowKey) ||
		(strings.HasPrefix(lowKey, "remote.") && (strings.HasSuffix(lowKey, ".push") || strings.HasSuffix(lowKey, ".pushurl"))) ||
		(strings.HasPrefix(lowKey, "branch.") && (strings.HasSuffix(lowKey, ".remote") || strings.HasSuffix(lowKey, ".pushremote"))) {
		return "", false, fmt.Sprintf("CrossVerify push gate: valueless `-c %s` override cannot be resolved unambiguously; failing closed.", trimmed)
	}
	return "", false, ""
}

func isAllowedPushConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	if eq <= 0 {
		return false
	}
	lowKey := strings.ToLower(strings.TrimSpace(kv[:eq]))
	return strings.HasPrefix(lowKey, "push.") ||
		strings.HasPrefix(lowKey, "remote.") ||
		strings.HasPrefix(lowKey, "branch.") ||
		isIncludePathConfigKey(lowKey)
}

func isMutatingGitSubcommand(subcmd string, args []string) bool {
	switch strings.ToLower(subcmd) {
	case "commit", "merge", "rebase", "reset", "cherry-pick", "revert", "am", "pull", "fetch", "update-ref":
		return true
	case "tag":
		readOnly := false
		mutating := false
		pos := 0
		takesVal := func(f string) bool {
			switch f {
			case "-m", "--message", "-F", "--file", "-u", "--local-user", "--cleanup",
				"--sort", "--format", "--color", "--contains", "--no-contains",
				"--merged", "--no-merged", "--points-at", "-n":
				return true
			}
			return false
		}
		afterDash := false
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if afterDash {
				pos++
				continue
			}
			if tok == "--" {
				afterDash = true
				continue
			}
			switch tok {
			case "-a", "--annotate", "-s", "--sign", "-f", "--force", "-d", "--delete",
				"-m", "--message", "-F", "--file", "-u", "--local-user", "--create-reflog", "-e", "--edit":
				mutating = true
			case "-l", "--list", "-v", "--verify", "--contains", "--no-contains",
				"--merged", "--no-merged", "--points-at":
				readOnly = true
			}
			if takesVal(tok) {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		if mutating {
			return true
		}
		if readOnly {
			return false
		}
		return pos > 0
	case "branch":
		readOnly := false
		mutating := false
		pos := 0
		takesVal := func(f string) bool {
			switch f {
			case "--contains", "--no-contains", "--merged", "--no-merged", "--points-at",
				"--sort", "--format", "--color", "--abbrev", "-u", "--set-upstream-to":
				return true
			}
			return false
		}
		afterDash := false
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if afterDash {
				pos++
				continue
			}
			if tok == "--" {
				afterDash = true
				continue
			}
			switch tok {
			case "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy",
				"-f", "--force", "-u", "--set-upstream-to", "--unset-upstream", "--edit-description",
				"--create-reflog", "-t", "--track":
				mutating = true
			case "-l", "--list", "-a", "--all", "-r", "--remotes", "--show-current",
				"--contains", "--no-contains", "--merged", "--no-merged", "--points-at":
				readOnly = true
			}
			if takesVal(tok) {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		if mutating {
			return true
		}
		if readOnly {
			return false
		}
		return pos > 0
	default:
		return false
	}
}

// parseGitGateTargets detects all gated Git invocations (`commit`, `push`, `merge`) across chained
// shell segments and single-level shell wrappers, tracking directory changes, branch switches,
// explicit `--git-dir`/`--work-tree`, and active `GIT_INDEX_FILE` overrides.
func parseGitGateTargets(cmdLine, baseDir string) []commitTarget {
	unknownBranchTainted := false
	unknownRepoMutated := false
	return parseGitGateTargetsWithState(
		cmdLine,
		baseDir,
		os.Getenv("GIT_INDEX_FILE"),
		os.Getenv("GIT_DIR"),
		os.Getenv("GIT_WORK_TREE"),
		map[string]branchHintState{},
		&unknownBranchTainted,
		map[string]bool{},
		&unknownRepoMutated,
		map[string]string{},
		nil,
		false,
		false,
		strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1",
		0,
	)
}

func parseGitGateTargetsWithState(
	cmdLine, baseDir, initIndex, initGitDir, initWorkTree string,
	initHints map[string]branchHintState,
	unknownBranchTainted *bool,
	mutatedRepos map[string]bool,
	unknownRepoMutated *bool,
	repoKeyCache map[string]string,
	initEnv map[string]trackedEnvValue,
	initIgnoreEnv bool,
	isCmdSyntax bool,
	initSkip bool,
	depth int,
) []commitTarget {
	type shellFrame struct {
		dir           string
		indexVal      string
		gitDir        string
		workTree      string
		envOverrides  map[string]trackedEnvValue
		ignoreProcEnv bool
		skipHook      bool
	}
	curDir := baseDir
	sessionIndex := initIndex
	sessionGitDir := initGitDir
	sessionWorkTree := initWorkTree
	sessionBranchHints := initHints
	if sessionBranchHints == nil {
		sessionBranchHints = map[string]branchHintState{}
	}
	if mutatedRepos == nil {
		mutatedRepos = map[string]bool{}
	}
	if unknownBranchTainted == nil {
		var tmp bool
		unknownBranchTainted = &tmp
	}
	if unknownRepoMutated == nil {
		var tmp bool
		unknownRepoMutated = &tmp
	}
	sessionEnv := copyEnvMap(initEnv)
	sessionIgnoreEnv := initIgnoreEnv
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

	segments := splitShellSegmentsWithOp(cmdLine)
	if isCmdSyntax {
		segments = splitCmdSegmentsWithOp(cmdLine)
	}
	for _, seg := range segments {
		if seg.prevSep != "" && seg.prevSep != "&&" {
			for k, h := range sessionBranchHints {
				if h.requiresAndChain && !h.detached && !isProtectedTrunkBranch(h.branch) {
					sessionBranchHints[k] = branchHintState{detached: true}
				}
			}
		}
		workSeg := strings.TrimSpace(seg.text)
		if workSeg == "" {
			continue
		}
		for {
			if isCmdSyntax {
				workSeg = stripCmdEchoPrefix(workSeg)
			}
			if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") {
				subshellStack = append(subshellStack, shellFrame{
					dir:           curDir,
					indexVal:      sessionIndex,
					gitDir:        sessionGitDir,
					workTree:      sessionWorkTree,
					envOverrides:  copyEnvMap(sessionEnv),
					ignoreProcEnv: sessionIgnoreEnv,
					skipHook:      sessionSkip,
				})
				workSeg = strings.TrimSpace(workSeg[1:])
				continue
			}
			break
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
				sessionEnv = top.envOverrides
				sessionIgnoreEnv = top.ignoreProcEnv
				sessionSkip = top.skipHook
			}
		}
		if isCmdSyntax {
			workSeg = stripCmdEchoPrefix(workSeg)
		}
		if workSeg == "" {
			popSubshells()
			continue
		}

		if updates, ok := parseStandaloneEnvUpdates(workSeg); ok {
			for _, u := range updates {
				key := canonicalTrackedEnvKey(u.name)
				if canon := canonicalGitEnvKey(key); canon != "" {
					if u.set {
						applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, canon, u.val)
					} else {
						applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, canon, "")
					}
				}
				if isSkipHookEnvKey(key) {
					sessionSkip = u.set && !u.dynamic && u.val == "1"
				}
				if key != "" {
					if u.set {
						sessionEnv[key] = trackedEnvValue{val: u.val, set: true, dynamic: u.dynamic}
					} else {
						sessionEnv[key] = trackedEnvValue{set: false}
					}
				}
			}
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

		i, segIndex, segGitDir, segWorkTree, segSkip, segEnv, segIgnoreEnv := scanLeadingEnvAndCallWithEnv(tokens, sessionIndex, sessionGitDir, sessionWorkTree, sessionSkip, sessionEnv, sessionIgnoreEnv)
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
					unknownBranchTainted,
					mutatedRepos,
					unknownRepoMutated,
					repoKeyCache,
					segEnv,
					segIgnoreEnv,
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
		configEnvErr := ""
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
				ov, ok, cerr := normalizePushConfigOverride(kv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, resolveIncludeConfigOverride(ov, segDir))
				}
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-c") && len(tok) > 2 {
				kv := strings.Trim(tok[2:], `"'`)
				ov, ok, cerr := normalizePushConfigOverride(kv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, resolveIncludeConfigOverride(ov, segDir))
				}
				i++
				continue
			}
			if tok == "--config-env" {
				if i+1 >= len(tokens) {
					if configEnvErr == "" {
						configEnvErr = "CrossVerify push gate: malformed --config-env option; failing closed."
					}
					i++
					continue
				}
				ov, ok, cerr := resolveConfigEnvSpec(strings.Trim(tokens[i+1], `"'`), segEnv, segIgnoreEnv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, resolveIncludeConfigOverride(ov, segDir))
				}
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "--config-env=") {
				ov, ok, cerr := resolveConfigEnvSpec(strings.Trim(tok[len("--config-env="):], `"'`), segEnv, segIgnoreEnv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, resolveIncludeConfigOverride(ov, segDir))
				}
				i++
				continue
			}
			if (tok == "--namespace" || tok == "--super-prefix") && i+1 < len(tokens) {
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-") {
				i++
				continue
			}

			resolvedGitDir := ""
			if explicitGitDir != "" {
				resolvedGitDir = resolveDirStep(segDir, explicitGitDir)
			}
			resolvedWorkTree := ""
			if explicitWorkTree != "" {
				resolvedWorkTree = resolveDirStep(segDir, explicitWorkTree)
			}
			getKeys := func() (string, bool, string, bool) {
				return resolveRepoKeys(segDir, resolvedGitDir, resolvedWorkTree, repoKeyCache)
			}

			if strings.EqualFold(tok, "checkout") || strings.EqualFold(tok, "switch") {
				repoKey, repoOK, mutKey, mutOK := getKeys()
				isSwitch := strings.EqualFold(tok, "switch")
				isCheckout := !isSwitch
				sawDetach := false
				sawCreate := false
				sawDashDash := false
				sawPathspecAfterDashDash := false
				sawPathOnlyFlag := false
				sawMergeFlag := false
				sawPrevBranchRef := false
				createBranch := ""
				var positional []string
				for j := i + 1; j < len(tokens); j++ {
					arg := strings.Trim(tokens[j], `"'`)
					if arg == "--" {
						sawDashDash = true
						if j+1 < len(tokens) {
							sawPathspecAfterDashDash = true
						}
						break
					}
					if arg == "-" {
						sawPrevBranchRef = true
						positional = append(positional, arg)
						continue
					}
					if isCheckout && (arg == "-p" || arg == "--patch" || arg == "--ours" || arg == "--theirs" ||
						arg == "--pathspec-from-file" || strings.HasPrefix(arg, "--pathspec-from-file=")) {
						sawPathOnlyFlag = true
						if arg == "--pathspec-from-file" && j+1 < len(tokens) {
							j++
						}
						continue
					}
					if arg == "--merge" {
						sawMergeFlag = true
						continue
					}
					if arg == "--conflict" {
						sawMergeFlag = true
						if j+1 < len(tokens) {
							j++
						}
						continue
					}
					if strings.HasPrefix(arg, "--conflict=") {
						sawMergeFlag = true
						continue
					}
					if isSwitch && arg == "--pathspec-from-file" {
						sawPathOnlyFlag = true
						if j+1 < len(tokens) {
							j++
						}
						continue
					}
					if isSwitch && strings.HasPrefix(arg, "--pathspec-from-file=") {
						sawPathOnlyFlag = true
						continue
					}
					if arg == "--detach" {
						sawDetach = true
						continue
					}
					if arg == "--orphan" || (isSwitch && (arg == "--create" || arg == "--force-create")) {
						sawCreate = true
						if j+1 < len(tokens) {
							createBranch = strings.Trim(tokens[j+1], `"'`)
							j++
						}
						continue
					}
					if strings.HasPrefix(arg, "--orphan=") {
						sawCreate = true
						createBranch = arg[len("--orphan="):]
						continue
					}
					if isSwitch && strings.HasPrefix(arg, "--create=") {
						sawCreate = true
						createBranch = arg[len("--create="):]
						continue
					}
					if isSwitch && strings.HasPrefix(arg, "--force-create=") {
						sawCreate = true
						createBranch = arg[len("--force-create="):]
						continue
					}
					if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
						flags := arg[1:]
						for k := 0; k < len(flags); k++ {
							ch := flags[k]
							if ch == 'm' {
								sawMergeFlag = true
								continue
							}
							if isCheckout {
								if ch == 'p' {
									sawPathOnlyFlag = true
									continue
								}
								if ch == 'b' || ch == 'B' {
									sawCreate = true
									if rest := flags[k+1:]; rest != "" {
										createBranch = rest
									} else if j+1 < len(tokens) {
										createBranch = strings.Trim(tokens[j+1], `"'`)
										j++
									}
									break
								}
							} else {
								if ch == 'd' {
									sawDetach = true
									continue
								}
								if ch == 'c' || ch == 'C' {
									sawCreate = true
									if rest := flags[k+1:]; rest != "" {
										createBranch = rest
									} else if j+1 < len(tokens) {
										createBranch = strings.Trim(tokens[j+1], `"'`)
										j++
									}
									break
								}
							}
						}
						continue
					}
					if strings.HasPrefix(arg, "-") {
						continue
					}
					positional = append(positional, arg)
				}

				isPurePathCheckout := isCheckout && !sawCreate && !sawDetach && (sawPathspecAfterDashDash || sawPathOnlyFlag || len(positional) >= 2)
				canChangeHead := isSwitch || (isCheckout && !isPurePathCheckout)
				if canChangeHead {
					if mutOK {
						mutatedRepos[mutKey] = true
					} else {
						*unknownRepoMutated = true
					}
				}
				if !repoOK {
					*unknownBranchTainted = true
					clear(sessionBranchHints)
					break
				}
				if sawDetach {
					sessionBranchHints[repoKey] = branchHintState{detached: true}
					break
				}

				isBranchSwitch := false
				candBranch := ""
				if sawCreate {
					candBranch = createBranch
					isBranchSwitch = candBranch != "" && !sawDashDash && !sawPathOnlyFlag && len(positional) <= 1
				} else if !sawDashDash && !sawPathOnlyFlag && len(positional) == 1 {
					candBranch = positional[0]
					isBranchSwitch = candBranch != ""
				}

				if candBranch == "-" || (isSwitch && sawPrevBranchRef && !sawCreate) || (sawMergeFlag && !isPurePathCheckout) || (sawDashDash && !sawPathspecAfterDashDash && !isPurePathCheckout) {
					sessionBranchHints[repoKey] = branchHintState{detached: true}
					break
				}
				if isBranchSwitch {
					if seg.prevSep == "||" {
						prev, hasPrev := sessionBranchHints[repoKey]
						if !hasPrev || prev.detached || prev.branch != candBranch {
							sessionBranchHints[repoKey] = branchHintState{detached: true}
							break
						}
					}
					sessionBranchHints[repoKey] = branchHintState{
						branch:           candBranch,
						created:          sawCreate,
						requiresAndChain: true,
					}
				} else if sawCreate {
					sessionBranchHints[repoKey] = branchHintState{detached: true}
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
				repoKey, repoOK, mutKey, mutOK := getKeys()
				gitCfgEnvOverrides, gitCfgEnvUnset, gitCfgEnvErr := extractGitConfigEnvState(segEnv)
				effectiveCfgErr := configEnvErr
				if effectiveCfgErr == "" {
					effectiveCfgErr = gitCfgEnvErr
				}
				var pSpec pushTargetSpec
				var targetRefs []string
				mutatedBeforePush := false
				if action == "push" {
					pSpec = parsePushSourceRefs(subArgs)
					if effectiveCfgErr != "" && pSpec.invalidErr == "" {
						pSpec.invalidErr = effectiveCfgErr
					}
					targetRefs = pSpec.sourceRefs
					repoTainted := *unknownRepoMutated || (mutOK && mutatedRepos[mutKey]) || (!mutOK && len(mutatedRepos) > 0)
					if repoTainted && !pSpec.deleteOnly {
						mutatedBeforePush = true
					}
				} else if action == "merge" {
					targetRefs = parseMergeSourceRefs(subArgs)
				}
				var hintState branchHintState
				if repoOK {
					var hasHint bool
					hintState, hasHint = sessionBranchHints[repoKey]
					if !hasHint && *unknownBranchTainted {
						hintState.detached = true
					}
				} else if *unknownBranchTainted {
					hintState.detached = true
				}
				targets = append(targets, commitTarget{
					action:              action,
					workDir:             segDir,
					gitDir:              resolvedGitDir,
					workTree:            resolvedWorkTree,
					indexFile:           segIndex,
					branchHint:          hintState.branch,
					branchHintCreated:   hintState.created,
					branchHintDetached:  hintState.detached,
					mutatedBeforePush:   mutatedBeforePush,
					partialPathspecs:    action == "commit" && hasPartialCommitArgs(subArgs),
					skipHook:            segSkip,
					targetRefs:          targetRefs,
					pushSpec:            pSpec,
					pushDeleteOnly:      pSpec.deleteOnly,
					configOverrides:     cfgOverrides,
					configEnvOverrides:  gitCfgEnvOverrides,
					configEnvUnset:      gitCfgEnvUnset,
					configEnvIgnoreProc: segIgnoreEnv,
					configEnvErr:        effectiveCfgErr,
				})
				if action == "commit" || action == "merge" {
					if mutOK {
						mutatedRepos[mutKey] = true
					} else {
						*unknownRepoMutated = true
					}
				}
				break
			}
			if isMutatingGitSubcommand(tok, tokens[i+1:]) {
				_, _, mutKey, mutOK := getKeys()
				if mutOK {
					mutatedRepos[mutKey] = true
				} else {
					*unknownRepoMutated = true
				}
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
		if isCmdSyntax {
			trimmed = stripCmdEchoPrefix(trimmed)
		}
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
