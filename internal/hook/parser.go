package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// IsGitCommitCommand reports whether any command segment executes `git commit`.
func IsGitCommitCommand(cmdLine string) bool {
	res := ParseCommand(cmdLine, "")
	for _, t := range res.Targets {
		if t.action == "commit" {
			return true
		}
	}
	return false
}

type cdResolveMode int

const (
	cdModeDefault cdResolveMode = iota
	cdModeLogical
	cdModePhysical
)

func isPOSIXCDShortFlags(tv string) bool {
	if len(tv) < 2 || tv[0] != '-' {
		return false
	}
	for i := 1; i < len(tv); i++ {
		switch tv[i] {
		case 'L', 'P', 'e':
		default:
			return false
		}
	}
	return true
}

func parsePOSIXSetPhysicalCD(tokens []shellToken, curPhys, curUnknown bool) (bool, bool) {
	phys := curPhys
	unknown := curUnknown
	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		if isTokenDynamic(tok, DialectPOSIX) {
			return phys, true
		}
		tv := tok.val
		if tv == "--" || tv == "-" {
			break
		}
		isMinus := strings.HasPrefix(tv, "-") && len(tv) > 1
		isPlus := strings.HasPrefix(tv, "+") && len(tv) > 1
		if !isMinus && !isPlus {
			break
		}
		for idx := 1; idx < len(tv); idx++ {
			switch tv[idx] {
			case 'P':
				phys = isMinus
				unknown = false
			case 'o':
				var opt string
				var optDyn bool
				if idx+1 < len(tv) {
					opt = tv[idx+1:]
					optDyn = valueHasDynamicExpansion(opt)
					idx = len(tv)
				} else if k+1 < len(tokens) {
					k++
					opt = tokens[k].val
					optDyn = isTokenDynamic(tokens[k], DialectPOSIX)
				}
				if optDyn {
					unknown = true
				} else if opt == "physical" {
					phys = isMinus
					unknown = false
				}
			}
		}
	}
	return phys, unknown
}

func parseCDFlagsAndTarget(tokens []shellToken, dialect ShellDialect, autoCompat bool) (mode cdResolveMode, targetTok *shellToken, tainted bool) {
	afterDashDash := false
	firstLow := ""
	if len(tokens) > 0 {
		firstLow = strings.ToLower(tokens[0].val)
	}
	isPSCmd := firstLow == "set-location" || firstLow == "sl" || firstLow == "push-location"
	isPushd := firstLow == "pushd" || firstLow == "push-location"

	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		tv := tok.val
		if !afterDashDash {
			if tv == "--" {
				afterDashDash = true
				continue
			}
			if isTokenDynamic(tok, dialect) {
				return mode, nil, true
			}
			if dialect == DialectCmd && !tok.quoted && strings.EqualFold(tv, "/d") {
				continue
			}
			if tv == "-" {
				return mode, nil, true
			}
			if isPushd && strings.HasPrefix(tv, "+") && len(tv) > 1 {
				return mode, nil, true
			}
			if strings.HasPrefix(tv, "-") && len(tv) > 1 {
				low := strings.ToLower(tv)
				if isPSCmd || dialect == DialectPowerShell {
					if low == "-path" || low == "-literalpath" || low == "-passthru" {
						continue
					}
					if strings.HasPrefix(low, "-path:") || strings.HasPrefix(low, "-literalpath:") {
						colonIdx := strings.IndexByte(tv, ':')
						val := tv[colonIdx+1:]
						if strings.TrimSpace(val) == "" || valueHasDynamicExpansion(val) {
							return mode, nil, true
						}
						t := shellToken{val: val, raw: val, hasExpand: valueHasDynamicExpansion(val)}
						return mode, &t, false
					}
				}
				if !isPSCmd && (dialect == DialectPOSIX || autoCompat) && isPOSIXCDShortFlags(tv) {
					for idx := 1; idx < len(tv); idx++ {
						switch tv[idx] {
						case 'L':
							mode = cdModeLogical
						case 'P':
							mode = cdModePhysical
						case 'e':
						}
					}
					continue
				}
				return mode, nil, true
			}
		}
		if isTokenDynamic(tok, dialect) {
			return mode, nil, true
		}
		if !tok.quoted && (tv == "~" || strings.HasPrefix(tv, "~/") || strings.HasPrefix(tv, `~\`)) {
			return mode, nil, true
		}
		return mode, &tokens[k], false
	}
	if dialect == DialectCmd && !isPushd {
		return mode, nil, false
	}
	return mode, nil, true
}

func parseGitGateTargets(cmdLine, baseDir string) []commitTarget {
	return ParseCommand(cmdLine, baseDir).Targets
}

// ParseCommand parses cmdLine in DialectAuto using baseDir as initial working directory.
func ParseCommand(cmdLine, baseDir string) ParseResult {
	return ParseCommandWithContext(cmdLine, ParseContext{
		BaseDir:     baseDir,
		HostDialect: DialectAuto,
	})
}

func hasSingleQuotedAmpOrPipe(cmdLine string) bool {
	var quote byte
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if quote == '\'' {
			if ch == '\'' {
				quote = 0
			} else if ch == '&' || ch == '|' {
				return true
			}
			continue
		}
		if quote == '"' {
			if ch == '\\' && i+1 < len(cmdLine) && (cmdLine[i+1] == '"' || cmdLine[i+1] == '\\') {
				i++
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
		}
	}
	return false
}

func isCmdIfOrForSegment(w string) bool {
	low := strings.ToLower(stripCmdEchoPrefix(strings.TrimSpace(w)))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "start ") || strings.HasPrefix(low, "start\t") {
		rest := strings.TrimSpace(low[len("start"):])
		return strings.HasPrefix(rest, "/")
	}
	if strings.HasPrefix(low, "for/") {
		return true
	}
	if strings.HasPrefix(low, "for ") || strings.HasPrefix(low, "for\t") {
		rest := strings.TrimSpace(low[len("for"):])
		return strings.HasPrefix(rest, "/f") || strings.HasPrefix(rest, "/l") ||
			strings.HasPrefix(rest, "/r") || strings.HasPrefix(rest, "/d") ||
			strings.HasPrefix(rest, "%")
	}
	if strings.HasPrefix(low, "if/") {
		return true
	}
	if strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "if\t") {
		if containsWordFolded(low, "then", false) {
			return false
		}
		rest := strings.TrimSpace(low[len("if"):])
		if strings.HasPrefix(rest, "/i ") || strings.HasPrefix(rest, "/i\t") ||
			strings.HasPrefix(rest, "errorlevel ") || strings.HasPrefix(rest, "errorlevel\t") ||
			strings.HasPrefix(rest, "exist ") || strings.HasPrefix(rest, "exist\t") ||
			strings.HasPrefix(rest, "defined ") || strings.HasPrefix(rest, "defined\t") ||
			strings.HasPrefix(rest, "cmdextversion ") || strings.HasPrefix(rest, "cmdextversion\t") ||
			strings.HasPrefix(rest, "not ") || strings.HasPrefix(rest, "not\t") {
			return true
		}
		return strings.Contains(rest, "==") ||
			strings.Contains(rest, " equ ") || strings.Contains(rest, " neq ") ||
			strings.Contains(rest, " lss ") || strings.Contains(rest, " leq ") ||
			strings.Contains(rest, " gtr ") || strings.Contains(rest, " geq ")
	}
	return false
}

func hasUnquotedHashCmdRisk(cmdLine string) bool {
	inDQuote := false
	inHashComment := false
	lineStart := 0
	hashIdx := -1
	for i := 0; i <= len(cmdLine); i++ {
		var ch byte
		isEOL := i == len(cmdLine)
		if !isEOL {
			ch = cmdLine[i]
			if ch == '\n' || ch == '\r' {
				isEOL = true
			}
		}
		if isEOL {
			if inHashComment && hashIdx >= 0 {
				beforeHash := cmdLine[lineStart:hashIdx]
				afterHash := cmdLine[hashIdx+1 : i]
				if containsSensitiveTokenWord(beforeHash) && containsSensitiveTokenWord(afterHash) {
					return true
				}
			}
			inHashComment = false
			hashIdx = -1
			lineStart = i + 1
			continue
		}
		if inHashComment {
			if ch == '&' || ch == '|' {
				return true
			}
			continue
		}
		if ch == '"' {
			inDQuote = !inDQuote
			continue
		}
		if !inDQuote && ch == '#' {
			inHashComment = true
			hashIdx = i
		}
	}
	return false
}

func hasCmdSensitiveSyntax(cmdLine string) bool {
	if strings.ContainsRune(cmdLine, '^') || hasPercentVarPattern(cmdLine) {
		return true
	}
	trimmed := strings.TrimSpace(cmdLine)
	if strings.HasPrefix(trimmed, "@") {
		return true
	}
	if hasSingleQuotedAmpOrPipe(cmdLine) || hasUnquotedHashCmdRisk(cmdLine) {
		return true
	}
	segs, code, _ := splitSegmentsForDialectWithCompat(cmdLine, DialectCmd, true)
	if code == DenialNone {
		for _, s := range segs {
			if isCmdIfOrForSegment(s.text) {
				return true
			}
		}
	}
	return false
}

func isExplicitWrapperNativeSyntax(cmdLine string, targetDialect ShellDialect) bool {
	segs, segCode, _ := splitSegmentsForDialectWithCompat(cmdLine, targetDialect, true)
	if segCode != DenialNone || len(segs) != 1 {
		return false
	}
	firstSeg := strings.TrimSpace(segs[0].text)
	toks, code, _ := tokenizeSegmentForDialect(firstSeg, targetDialect, false)
	if code != DenialNone || len(toks) == 0 {
		return false
	}
	exe := exeBaseName(toks[0].val)
	switch targetDialect {
	case DialectPOSIX:
		return (exe == "sh" || exe == "sh.exe" || exe == "bash" || exe == "bash.exe" ||
			exe == "zsh" || exe == "zsh.exe" || exe == "dash" || exe == "dash.exe") &&
			strings.Contains(firstSeg, `\"`)
	case DialectPowerShell:
		return (exe == "pwsh" || exe == "pwsh.exe" || exe == "powershell" || exe == "powershell.exe") &&
			strings.Contains(firstSeg, "`\"")
	}
	return false
}

func sameExistingDir(a, b string) bool {
	if strings.TrimSpace(a) == "" || strings.TrimSpace(b) == "" {
		return false
	}
	ia, errA := os.Stat(a)
	if errA != nil || !ia.IsDir() {
		return false
	}
	ib, errB := os.Stat(b)
	if errB != nil || !ib.IsDir() {
		return false
	}
	return os.SameFile(ia, ib)
}

func sameTargetWorkDir(a, b string) bool {
	if a == b {
		return true
	}
	return sameExistingDir(a, b)
}

func sameTargetCore(a, b commitTarget) bool {
	if a.action != b.action ||
		!sameTargetWorkDir(a.workDir, b.workDir) ||
		a.gitDir != b.gitDir ||
		a.workTree != b.workTree ||
		a.indexFile != b.indexFile ||
		a.mutatedBeforePush != b.mutatedBeforePush ||
		a.mutatedBeforeMerge != b.mutatedBeforeMerge ||
		a.partialPathspecs != b.partialPathspecs ||
		a.overrideToken != b.overrideToken ||
		a.pushDeleteOnly != b.pushDeleteOnly ||
		a.configEnvIgnoreProc != b.configEnvIgnoreProc ||
		a.configEnvErr != b.configEnvErr {
		return false
	}
	if len(a.pushSpec.refSpecs) != len(b.pushSpec.refSpecs) {
		return false
	}
	for i := range a.pushSpec.refSpecs {
		if a.pushSpec.refSpecs[i] != b.pushSpec.refSpecs[i] {
			return false
		}
	}
	if len(a.gitCSteps) != len(b.gitCSteps) {
		return false
	}
	for i := range a.gitCSteps {
		if a.gitCSteps[i] != b.gitCSteps[i] {
			return false
		}
	}
	if len(a.targetRefs) != len(b.targetRefs) {
		return false
	}
	for i := range a.targetRefs {
		if a.targetRefs[i] != b.targetRefs[i] {
			return false
		}
	}
	if len(a.configOverrides) != len(b.configOverrides) {
		return false
	}
	for i := range a.configOverrides {
		if a.configOverrides[i] != b.configOverrides[i] {
			return false
		}
	}
	if len(a.configEnvOverrides) != len(b.configEnvOverrides) {
		return false
	}
	for k, v := range a.configEnvOverrides {
		if bv, ok := b.configEnvOverrides[k]; !ok || bv != v {
			return false
		}
	}
	if len(a.configEnvUnset) != len(b.configEnvUnset) {
		return false
	}
	for k, v := range a.configEnvUnset {
		if b.configEnvUnset[k] != v {
			return false
		}
	}
	if a.pushSpec.remote != b.pushSpec.remote ||
		a.pushSpec.hasAll != b.pushSpec.hasAll ||
		a.pushSpec.hasTags != b.pushSpec.hasTags ||
		a.pushSpec.hasMirror != b.pushSpec.hasMirror ||
		a.pushSpec.hasDelete != b.pushSpec.hasDelete ||
		a.pushSpec.followTags != b.pushSpec.followTags ||
		a.pushSpec.deleteOnly != b.pushSpec.deleteOnly ||
		a.pushSpec.implicit != b.pushSpec.implicit ||
		a.pushSpec.invalidErr != b.pushSpec.invalidErr {
		return false
	}
	return true
}

func targetsEqual(a, b []commitTarget) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !sameTargetCore(a[i], b[i]) {
			return false
		}
	}
	return true
}

func stripOuterWrapperToken(cmdLine string) string {
	trimmed := strings.TrimSpace(cmdLine)
	if trimmed == "" {
		return trimmed
	}
	// If command starts with an unquoted outer shell wrapper (sh/bash/pwsh/powershell),
	// inspect the remainder so the outer wrapper name alone does not trigger itself.
	ws := strings.IndexAny(trimmed, " \t\r\n")
	if ws <= 0 {
		return trimmed
	}
	first := exeBaseName(trimmed[:ws])
	if first == "sh" || first == "sh.exe" || first == "bash" || first == "bash.exe" ||
		first == "zsh" || first == "zsh.exe" || first == "dash" || first == "dash.exe" ||
		first == "pwsh" || first == "pwsh.exe" || first == "powershell" || first == "powershell.exe" {
		return strings.TrimSpace(trimmed[ws:])
	}
	return trimmed
}

func containsSensitiveTokenWord(cmdLine string) bool {
	low := strings.ToLower(stripOuterWrapperToken(cmdLine))
	deobf := strings.Map(func(r rune) rune {
		switch r {
		case '\\', '`', '^', '\'', '"', '\r', '\n':
			return -1
		}
		return r
	}, low)
	for _, s := range []string{low, deobf} {
		for _, kw := range []string{
			"git", "crossverify", "eval", "iex", "invoke-expression", "invoke-command", "icm",
			"start-process", "saps", "sudo", "set-item", "new-item", "scriptblock", "doas",
			"runuser", "strace", "busybox", "setsid", "ionice", "taskset", "chrt", "flock",
			"caffeinate", "fakeroot", "xargs", "source",
		} {
			if strings.Contains(s, kw) {
				return true
			}
		}
		for _, cmdKw := range []string{
			"env", "sh", "bash", "zsh", "dash", "pwsh", "powershell", "cmd",
			"timeout", "exec", "command", "nohup", "nice", "stdbuf", "script", "su",
		} {
			if containsWordFolded(s, cmdKw, false) {
				return true
			}
		}
	}
	return false
}

func reconcileAutoDialectResults(cmdLine string, posixRes, psRes ParseResult, hasCmd bool, cmdRes ParseResult) ParseResult {
	results := []ParseResult{posixRes, psRes}
	if hasCmd {
		results = append(results, cmdRes)
	}
	for _, r := range results {
		if r.ForbiddenCmd != "" {
			r.Dialect = DialectAuto
			return r
		}
	}

	// Handle explicit single-dialect outer shell wrapper using its own escape syntax (`\"` for sh/bash, `` `" `` for pwsh).
	if !hasCmd {
		if posixRes.Status != ParseUnsupported && isExplicitWrapperNativeSyntax(cmdLine, DialectPOSIX) {
			if (psRes.Status == ParseUnsupported && psRes.UnsupportedCode == DenialSyntaxUnclosedQuote &&
				(posixRes.Status == ParseOKGated || !containsSensitiveTokenWord(cmdLine))) ||
				(psRes.Status == posixRes.Status && targetsEqual(posixRes.Targets, psRes.Targets)) {
				posixRes.Dialect = DialectAuto
				return posixRes
			}
		}
		if psRes.Status != ParseUnsupported && isExplicitWrapperNativeSyntax(cmdLine, DialectPowerShell) {
			if (posixRes.Status == ParseUnsupported && posixRes.UnsupportedCode == DenialSyntaxUnclosedQuote &&
				(psRes.Status == ParseOKGated || !containsSensitiveTokenWord(cmdLine))) ||
				(posixRes.Status == psRes.Status && targetsEqual(psRes.Targets, posixRes.Targets)) {
				psRes.Dialect = DialectAuto
				return psRes
			}
		}
	}

	var firstUnsupported *ParseResult
	allUnsupportedSame := true
	for idx := range results {
		r := &results[idx]
		if r.Status == ParseUnsupported {
			if firstUnsupported == nil {
				firstUnsupported = r
			} else if r.UnsupportedCode != firstUnsupported.UnsupportedCode {
				allUnsupportedSame = false
			}
		}
	}
	if firstUnsupported != nil {
		// Check if ALL dialects returned ParseUnsupported with the same code
		allUnsupported := true
		for _, r := range results {
			if r.Status != ParseUnsupported {
				allUnsupported = false
				break
			}
		}
		if allUnsupported && allUnsupportedSame {
			out := *firstUnsupported
			out.Dialect = DialectAuto
			return out
		}
		if allUnsupported {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: firstUnsupported.UnsupportedCode,
				UnsupportedErr:  firstUnsupported.UnsupportedErr,
			}
		}
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         DialectAuto,
			UnsupportedCode: DenialSyntaxDialectAmbiguity,
			UnsupportedErr:  RedactSensitiveTokens(fmt.Sprintf("CrossVerify gate: ambiguous cross-dialect command syntax (%s); failing closed.", firstUnsupported.UnsupportedErr)),
		}
	}

	first := results[0]
	for _, r := range results[1:] {
		if r.Status != first.Status {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: shell dialects disagree on whether command executes gated actions; failing closed.",
			}
		}
		if first.Status == ParseOKGated && !targetsEqual(first.Targets, r.Targets) {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: shell dialects disagree on gated Git targets or target directory; failing closed.",
			}
		}
	}
	first.Dialect = DialectAuto
	return first
}

// ParseCommandWithContext parses cmdLine under the given ParseContext (BaseDir and trusted HostDialect).
func ParseCommandWithContext(cmdLine string, pctx ParseContext) ParseResult {
	dialect := pctx.HostDialect
	if dialect == "" {
		dialect = DialectAuto
	}
	if dialect != DialectAuto {
		res := parseCommandWithDialectState(cmdLine, pctx.BaseDir, dialect, false, pctx.RepoKeyResolver)
		res.Dialect = dialect
		return res
	}
	posixRes := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectPOSIX, true, pctx.RepoKeyResolver)
	psRes := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectPowerShell, true, pctx.RepoKeyResolver)
	hasCmd := hasCmdSensitiveSyntax(cmdLine)
	if hasCmd {
		cmdRes := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectCmd, true, pctx.RepoKeyResolver)
		return reconcileAutoDialectResults(cmdLine, posixRes, psRes, true, cmdRes)
	}
	res := reconcileAutoDialectResults(cmdLine, posixRes, psRes, false, ParseResult{})
	if res.ForbiddenCmd == "" && res.Status != ParseUnsupported && strings.ContainsRune(cmdLine, ';') {
		// Guard against cmd.exe-only smuggling (e.g. `git -c foo.bar=1; push origin main`
		// or `git commit -m wip && git -c foo=1; push origin main`, where cmd.exe passes `;`
		// inside an argument instead of splitting commands).
		cmdCheck := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectCmd, true, pctx.RepoKeyResolver)
		if cmdCheck.ForbiddenCmd != "" {
			cmdCheck.Dialect = DialectAuto
			return cmdCheck
		}
		if cmdCheck.Status == ParseOKGated {
			if res.Status == ParseOKNonGated || len(cmdCheck.Targets) > len(res.Targets) {
				return ParseResult{
					Status:          ParseUnsupported,
					Dialect:         DialectAuto,
					UnsupportedCode: DenialSyntaxDialectAmbiguity,
					UnsupportedErr:  "CrossVerify gate: cmd.exe dialect detects gated Git action hidden by cross-dialect syntax; failing closed.",
				}
			}
		}
	}
	return res
}

func parseCommandWithDialectState(cmdLine, baseDir string, dialect ShellDialect, autoCompat bool, repoKeyResolver func(dir string, opts GitTargetOptions) (string, string)) ParseResult {
	unknownBranchTainted := false
	unknownRepoMutated := false
	return parseCommandRecursive(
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
		repoKeyResolver,
		nil,
		false,
		"",
		dialect,
		autoCompat,
		strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
		0,
		0,
		false,
		false,
		false,
		false,
		nil,
		nil,
		nil,
	)
}

func isPSCreateCallString(s string) bool {
	low := strings.ToLower(s)
	start := 0
	for {
		idx := strings.Index(low[start:], "::create")
		if idx < 0 {
			return false
		}
		abs := start + idx
		after := abs + len("::create")
		for after < len(low) && (low[after] == ' ' || low[after] == '\t') {
			after++
		}
		if after < len(low) && low[after] == '(' {
			rb := abs - 1
			for rb >= 0 && (low[rb] == ' ' || low[rb] == '\t') {
				rb--
			}
			if rb >= 0 && low[rb] == ']' {
				lb := strings.LastIndexByte(low[:rb], '[')
				if lb >= 0 {
					typeName := strings.TrimSpace(low[lb+1 : rb])
					if comma := strings.IndexByte(typeName, ','); comma >= 0 {
						typeName = strings.TrimSpace(typeName[:comma])
					}
					if typeName == "scriptblock" || typeName == "powershell" ||
						strings.HasSuffix(typeName, ".scriptblock") || strings.HasSuffix(typeName, ".powershell") {
						return true
					}
				}
			}
		}
		start = abs + len("::create")
	}
}

func hasDynamicPSCreateToken(tokens []shellToken) bool {
	for _, t := range tokens {
		if t.quoted {
			continue
		}
		if isPSCreateCallString(t.val) || isPSCreateCallString(t.raw) {
			return true
		}
	}
	return false
}

func skipCmdIfConditionEnd(tokens []shellToken) (int, bool) {
	if len(tokens) < 2 || tokens[0].quoted || !strings.EqualFold(tokens[0].val, "if") {
		return 0, false
	}
	idx := 1
	if idx < len(tokens) && !tokens[idx].quoted && strings.EqualFold(tokens[idx].val, "/i") {
		idx++
	}
	if idx < len(tokens) && !tokens[idx].quoted && strings.EqualFold(tokens[idx].val, "not") {
		idx++
	}
	if idx >= len(tokens) {
		return 0, false
	}
	c := strings.ToLower(tokens[idx].val)
	if !tokens[idx].quoted && (c == "exist" || c == "defined" || c == "errorlevel" || c == "cmdextversion") {
		if idx+1 >= len(tokens) {
			return 0, false
		}
		return idx + 2, true
	}
	if eq := strings.Index(tokens[idx].val, "=="); eq > 0 {
		if eq+2 < len(tokens[idx].val) {
			return idx + 1, true
		}
		if idx+1 < len(tokens) {
			return idx + 2, true
		}
		return 0, false
	}
	if idx+1 < len(tokens) {
		op := strings.ToLower(tokens[idx+1].val)
		if strings.HasPrefix(tokens[idx+1].val, "==") && len(tokens[idx+1].val) > 2 {
			return idx + 2, true
		}
		if !tokens[idx+1].quoted && (op == "==" || op == "equ" || op == "neq" || op == "lss" || op == "leq" || op == "gtr" || op == "geq") {
			if idx+2 >= len(tokens) {
				return 0, false
			}
			return idx + 3, true
		}
	}
	return 0, false
}

func joinCmdTokensRaw(toks []shellToken) string {
	parts := make([]string, 0, len(toks))
	for _, t := range toks {
		if t.raw != "" {
			parts = append(parts, t.raw)
		} else {
			parts = append(parts, quoteJoinArgsForDialect([]string{t.val}, DialectCmd))
		}
	}
	return strings.TrimSpace(strings.Join(parts, " "))
}

// stripLeadingUnclosedCmdIfOrFor peeks a leading cmd `if <cond> (` or `for ... do (` when
// `&`/`|` split occurred inside the unclosed `(` body.
func stripLeadingUnclosedCmdIfOrFor(seg string) (string, bool) {
	if strings.Count(seg, "(") <= strings.Count(seg, ")") {
		return seg, false
	}
	// Find the first unclosed `(` outside double quotes.
	quote := byte(0)
	depth := 0
	openIdx := -1
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if quote != 0 {
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '^' && i+1 < len(seg) {
			i++
			continue
		}
		if ch == '"' {
			quote = ch
			continue
		}
		if ch == '(' {
			if depth == 0 {
				openIdx = i
			}
			depth++
			continue
		}
		if ch == ')' && depth > 0 {
			depth--
			if depth == 0 {
				openIdx = -1
			}
		}
	}
	if openIdx <= 0 || depth <= 0 {
		return seg, false
	}
	prefix := strings.TrimSpace(seg[:openIdx])
	low := strings.ToLower(prefix)
	isIf := strings.HasPrefix(low, "if ") || strings.HasPrefix(low, "if\t") || strings.HasPrefix(low, "if/")
	isFor := (strings.HasPrefix(low, "for ") || strings.HasPrefix(low, "for\t") || strings.HasPrefix(low, "for/")) &&
		(strings.HasSuffix(low, " do") || strings.HasSuffix(low, "\tdo"))
	if !isIf && !isFor {
		return seg, false
	}
	return strings.TrimSpace(seg[openIdx:]), true
}

func countUnquotedParenDelta(tok shellToken) int {
	delta := 0
	s := tok.raw
	if s == "" {
		s = tok.val
	}
	quote := byte(0)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '^' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '"' {
			quote = ch
			continue
		}
		if ch == '(' {
			delta++
		} else if ch == ')' {
			delta--
		}
	}
	return delta
}

func collectCmdParenGroup(tokens []shellToken, start int) (inner string, nextIdx int, ok bool) {
	if start >= len(tokens) {
		return "", start, false
	}
	first := tokens[start].raw
	if first == "" {
		first = tokens[start].val
	}
	if !strings.HasPrefix(strings.TrimSpace(first), "(") {
		return "", start, false
	}
	bal := 0
	for k := start; k < len(tokens); k++ {
		bal += countUnquotedParenDelta(tokens[k])
		if bal <= 0 {
			joined := joinCmdTokensRaw(tokens[start : k+1])
			if strings.HasPrefix(joined, "(") && strings.HasSuffix(joined, ")") {
				return strings.TrimSpace(joined[1 : len(joined)-1]), k + 1, true
			}
			return "", start, false
		}
	}
	return "", start, false
}

func unwrapCmdControlFlow(tokens []shellToken) (childScripts []string, failOpaque bool, handled bool) {
	if len(tokens) == 0 || tokens[0].quoted {
		return nil, false, false
	}
	cmd := strings.ToLower(tokens[0].val)
	switch cmd {
	case "if":
		restIdx, ok := skipCmdIfConditionEnd(tokens)
		if !ok || restIdx >= len(tokens) {
			return nil, true, true
		}
		var plain []shellToken
		flushPlain := func() {
			if len(plain) > 0 {
				if s := joinCmdTokensRaw(plain); s != "" {
					childScripts = append(childScripts, s)
				}
				plain = nil
			}
		}
		for k := restIdx; k < len(tokens); {
			t := tokens[k]
			if !t.quoted && strings.EqualFold(t.val, "else") {
				flushPlain()
				k++
				continue
			}
			if inner, nxt, matched := collectCmdParenGroup(tokens, k); matched {
				flushPlain()
				if inner != "" {
					childScripts = append(childScripts, inner)
				}
				k = nxt
				continue
			}
			plain = append(plain, t)
			k++
		}
		flushPlain()
		if len(childScripts) == 0 {
			return nil, true, true
		}
		return childScripts, false, true

	case "for":
		inIdx := -1
		doIdx := -1
		sawF := false
		var setInner string
		for k := 1; k < len(tokens); k++ {
			if !tokens[k].quoted && strings.EqualFold(tokens[k].val, "/f") {
				sawF = true
			}
			if !tokens[k].quoted && strings.EqualFold(tokens[k].val, "in") && k+1 < len(tokens) {
				if inner, nxt, matched := collectCmdParenGroup(tokens, k+1); matched &&
					nxt < len(tokens) && !tokens[nxt].quoted && strings.EqualFold(tokens[nxt].val, "do") {
					inIdx = k
					setInner = inner
					doIdx = nxt
					break
				}
			}
		}
		if inIdx < 0 || doIdx+1 >= len(tokens) {
			return nil, true, true
		}
		if sawF && setInner != "" {
			if (strings.HasPrefix(setInner, "'") && strings.HasSuffix(setInner, "'")) ||
				(strings.HasPrefix(setInner, "`") && strings.HasSuffix(setInner, "`")) {
				cmdInner := strings.TrimSpace(setInner[1 : len(setInner)-1])
				if cmdInner != "" {
					childScripts = append(childScripts, cmdInner)
				}
			}
		}
		var plain []shellToken
		for k := doIdx + 1; k < len(tokens); {
			if inner, nxt, matched := collectCmdParenGroup(tokens, k); matched {
				if len(plain) > 0 {
					if s := joinCmdTokensRaw(plain); s != "" {
						childScripts = append(childScripts, s)
					}
					plain = nil
				}
				if inner != "" {
					childScripts = append(childScripts, inner)
				}
				k = nxt
				continue
			}
			plain = append(plain, tokens[k])
			k++
		}
		if len(plain) > 0 {
			if s := joinCmdTokensRaw(plain); s != "" {
				childScripts = append(childScripts, s)
			}
		}
		if len(childScripts) == 0 {
			return nil, true, true
		}
		return childScripts, false, true
	}
	return nil, false, false
}

func parseCommandRecursive(
	cmdLine, baseDir, initIndex, initGitDir, initWorkTree string,
	initHints map[string]branchHintState,
	unknownBranchTainted *bool,
	mutatedRepos map[string]bool,
	unknownRepoMutated *bool,
	repoKeyCache map[string]string,
	repoKeyResolver func(dir string, opts GitTargetOptions) (string, string),
	initEnv map[string]trackedEnvValue,
	initIgnoreEnv bool,
	initDynGitErr string,
	dialect ShellDialect,
	autoCompat bool,
	initOverrideToken string,
	depth int,
	substDepth int,
	inheritedPipedInto bool,
	inheritedInputRedir bool,
	cmdDelayedExp bool,
	initPosixPhysicalCD bool,
	onBranchSwitch func(repoKey string, repoOK bool),
	onRepoMutate func(),
	onEnvMutate func(),
) ParseResult {
	type dirStackEntry struct {
		dir     string
		tainted bool
	}
	type shellFrame struct {
		dir                    string
		indexVal               string
		gitDir                 string
		workTree               string
		envOverrides           map[string]trackedEnvValue
		ignoreProcEnv          bool
		overrideToken          string
		dynUnknownEnv          bool
		unknownDirTainted      bool
		posixPhysicalCD        bool
		posixPhysicalCDUnknown bool
		dirStack               []dirStackEntry
		dirRequiresAndChain    bool
		physCDRequiresAndChain bool
		envRequiresAndChain    bool
		touchedBranchRepos     map[string]bool
		touchedUnknownBranch   bool
	}
	curDir := baseDir
	unknownDirTainted := false
	posixPhysicalCD := initPosixPhysicalCD
	posixPhysicalCDUnknown := false
	dirRequiresAndChain := false
	physCDRequiresAndChain := false
	envRequiresAndChain := false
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
	sessionOverrideToken := initOverrideToken
	sessionDynUnknownEnv := false
	type braceFrame struct {
		outerSep           string
		wasInsideCondScope bool
		savedCurDir        string
		savedUnknownDir    bool
		savedPhysCD        bool
		savedPhysCDUnknown bool
		savedIndex         string
		savedGitDir        string
		savedWorkTree      string
		savedEnv           map[string]trackedEnvValue
		savedOverrideTok   string
		savedDynUnknownEnv bool
		savedHints         map[string]branchHintState
		savedUnknownBranch bool
	}
	type funcSnapshot struct {
		hints         map[string]branchHintState
		unknownBranch bool
	}
	var dirStack []dirStackEntry
	var subshellStack []shellFrame
	var asyncStack []shellFrame
	var posixGroupStack []posixGroupFrame
	var braceStack []braceFrame
	var funcStack []funcSnapshot
	var condStack []funcSnapshot
	condCompoundDepth := 0
	finalPipeCompoundDepth := 0
	var targets []commitTarget

	captureBraceFrame := func(outerSep string) braceFrame {
		inCond := condCompoundDepth > 0 || outerSep == "||"
		if !inCond && len(braceStack) > 0 {
			prev := braceStack[len(braceStack)-1]
			inCond = prev.wasInsideCondScope || prev.outerSep == "||"
		}
		return braceFrame{
			outerSep:           outerSep,
			wasInsideCondScope: inCond,
			savedCurDir:        curDir,
			savedUnknownDir:    unknownDirTainted,
			savedPhysCD:        posixPhysicalCD,
			savedPhysCDUnknown: posixPhysicalCDUnknown,
			savedIndex:         sessionIndex,
			savedGitDir:        sessionGitDir,
			savedWorkTree:      sessionWorkTree,
			savedEnv:           copyEnvMap(sessionEnv),
			savedOverrideTok:   sessionOverrideToken,
			savedDynUnknownEnv: sessionDynUnknownEnv,
			savedHints:         cloneBranchHints(sessionBranchHints),
			savedUnknownBranch: *unknownBranchTainted,
		}
	}
	popBraceFrame := func(bf braceFrame) {
		dirChanged := curDir != bf.savedCurDir || unknownDirTainted != bf.savedUnknownDir
		physChanged := posixPhysicalCD != bf.savedPhysCD || posixPhysicalCDUnknown != bf.savedPhysCDUnknown
		envChanged := sessionIndex != bf.savedIndex ||
			sessionGitDir != bf.savedGitDir ||
			sessionWorkTree != bf.savedWorkTree ||
			sessionOverrideToken != bf.savedOverrideTok ||
			sessionDynUnknownEnv != bf.savedDynUnknownEnv ||
			!mapsEqual(sessionEnv, bf.savedEnv)
		hintsChanged := *unknownBranchTainted != bf.savedUnknownBranch || !branchHintsEqual(sessionBranchHints, bf.savedHints)

		if bf.outerSep == "||" || bf.wasInsideCondScope {
			if dirChanged {
				unknownDirTainted = true
			}
			if physChanged {
				posixPhysicalCDUnknown = true
			}
			if envChanged {
				sessionDynUnknownEnv = true
				if sessionOverrideToken != bf.savedOverrideTok {
					sessionOverrideToken = ""
				}
			}
			if hintsChanged {
				for k, v := range sessionBranchHints {
					if prev, ok := bf.savedHints[k]; !ok || prev != v {
						sessionBranchHints[k] = branchHintState{detached: true}
					}
				}
				if *unknownBranchTainted != bf.savedUnknownBranch {
					*unknownBranchTainted = true
					clear(sessionBranchHints)
				}
			}
			return
		}
		if bf.outerSep == "&&" {
			if dirChanged && !unknownDirTainted {
				dirRequiresAndChain = true
			}
			if physChanged && !posixPhysicalCDUnknown {
				physCDRequiresAndChain = true
			}
			if envChanged && !sessionDynUnknownEnv {
				envRequiresAndChain = true
			}
			if hintsChanged {
				for k, v := range sessionBranchHints {
					if prev, ok := bf.savedHints[k]; (!ok || prev != v) && !v.detached {
						v.requiresAndChain = true
						sessionBranchHints[k] = v
					}
				}
			}
		}
	}

	captureShellFrame := func() shellFrame {
		return shellFrame{
			dir:                    curDir,
			indexVal:               sessionIndex,
			gitDir:                 sessionGitDir,
			workTree:               sessionWorkTree,
			envOverrides:           copyEnvMap(sessionEnv),
			ignoreProcEnv:          sessionIgnoreEnv,
			overrideToken:          sessionOverrideToken,
			dynUnknownEnv:          sessionDynUnknownEnv,
			unknownDirTainted:      unknownDirTainted,
			posixPhysicalCD:        posixPhysicalCD,
			posixPhysicalCDUnknown: posixPhysicalCDUnknown,
			dirStack:               append([]dirStackEntry(nil), dirStack...),
			dirRequiresAndChain:    dirRequiresAndChain,
			physCDRequiresAndChain: physCDRequiresAndChain,
			envRequiresAndChain:    envRequiresAndChain,
		}
	}
	restoreShellFrame := func(top shellFrame) {
		curDir = top.dir
		sessionIndex = top.indexVal
		sessionGitDir = top.gitDir
		sessionWorkTree = top.workTree
		sessionEnv = top.envOverrides
		sessionIgnoreEnv = top.ignoreProcEnv
		sessionOverrideToken = top.overrideToken
		sessionDynUnknownEnv = top.dynUnknownEnv
		unknownDirTainted = top.unknownDirTainted
		posixPhysicalCD = top.posixPhysicalCD
		posixPhysicalCDUnknown = top.posixPhysicalCDUnknown
		dirStack = top.dirStack
		dirRequiresAndChain = top.dirRequiresAndChain
		physCDRequiresAndChain = top.physCDRequiresAndChain
		envRequiresAndChain = top.envRequiresAndChain
	}
	recordBranchSwitch := func(repoKey string, repoOK bool) {
		if onBranchSwitch != nil {
			onBranchSwitch(repoKey, repoOK)
		}
		for idx := range asyncStack {
			if repoOK {
				if asyncStack[idx].touchedBranchRepos == nil {
					asyncStack[idx].touchedBranchRepos = map[string]bool{}
				}
				asyncStack[idx].touchedBranchRepos[repoKey] = true
			} else {
				asyncStack[idx].touchedUnknownBranch = true
			}
		}
	}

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

	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}

	segments, splitCode, splitErr := splitSegmentsForDialectWithCompat(cmdLine, dialect, autoCompat)
	if splitCode != DenialNone {
		return failUnsupported(splitCode, splitErr)
	}
	type execSegment struct {
		shellSegment
		psBraceClose int
		psForceEmpty bool
	}
	execSegs := make([]execSegment, len(segments))
	for idx, s := range segments {
		execSegs[idx] = execSegment{shellSegment: s}
	}
	braceExpandCount := 0

	var asyncListStart, asyncListEnd []int
	var finalPipeStart, finalPipeEnd []int
	if dialect == DialectPOSIX && len(segments) > 0 {
		asyncListStart = make([]int, len(segments))
		asyncListEnd = make([]int, len(segments))
		finalPipeStart = make([]int, len(segments))
		finalPipeEnd = make([]int, len(segments))
		listStart := map[int]int{}
		var groupStack []posixGroupFrame
		for segIdx, seg := range segments {
			workSeg := strings.TrimSpace(seg.text)
			if workSeg == "" {
				continue
			}
			d := len(groupStack)
			isNewList := false
			if _, ok := listStart[d]; !ok {
				isNewList = true
			} else if segIdx > 0 {
				prevNext := segments[segIdx-1].nextSep
				if prevNext == ";" || prevNext == "&" {
					isNewList = true
				}
			}
			if isNewList {
				listStart[d] = segIdx
			}
			_, nextStack, opened, closed, _, depthExceeded := stripPOSIXGroupDelimiters(workSeg, groupStack, segIdx, seg.prevSep == "|")
			if depthExceeded {
				return failUnsupported(DenialUnsupportedSyntax, "POSIX compound group nesting exceeded maximum depth")
			}
			for i := range opened {
				listStart[d+i+1] = segIdx
			}
			groupStack = nextStack
			if seg.nextSep != "&" && seg.nextSep != "|" {
				for _, cf := range closed {
					if cf.openedByPipe && cf.kind != posixGroupParen {
						finalPipeStart[cf.openSegIdx]++
						finalPipeEnd[segIdx]++
					}
				}
			}
			if seg.nextSep == "&" {
				startIdx, ok := listStart[len(groupStack)]
				if !ok {
					startIdx = segIdx
				}
				asyncListStart[startIdx]++
				asyncListEnd[segIdx]++
			} else if seg.nextSep == "|" && len(closed) > 0 {
				outerClosed := closed[len(closed)-1]
				if outerClosed.kind != posixGroupParen {
					asyncListStart[outerClosed.openSegIdx]++
					asyncListEnd[segIdx]++
				}
			}
		}
	}

	isSafePSHeaderCondition := func(toks []shellToken) (handledSafe bool, extraCmdSubs []shellToken) {
		if dialect != DialectPowerShell || len(toks) < 2 || !toks[1].isParenExpr || len(toks[1].cmdSubs) != 1 || toks[0].leadQuoted() {
			return false, nil
		}
		kw := strings.ToLower(toks[0].val)
		condBody := toks[1].cmdSubs[0].body
		condToks, cCode, _ := tokenizeSegmentForDialect(condBody, DialectPowerShell, false)
		if cCode != DenialNone || hasDynamicPSCreateToken(condToks) {
			return false, nil
		}
		switch kw {
		case "if", "elseif", "while", "switch":
			if isSafePowerShellExprRHS(condToks, true) {
				return true, condToks
			}
		case "foreach":
			if len(condToks) >= 3 && strings.HasPrefix(condToks[0].val, "$") && !condToks[0].leadQuoted() &&
				!condToks[1].leadQuoted() && strings.EqualFold(condToks[1].val, "in") {
				rhsToks := condToks[2:]
				if isSafePowerShellExprRHS(rhsToks, true) {
					return true, rhsToks
				}
			}
		}
		return false, nil
	}

	var scanCmdSubs func(toks []shellToken) (forbidden *ParseResult, unsupported *ParseResult)
	scanCmdSubs = func(toks []shellToken) (forbidden *ParseResult, unsupported *ParseResult) {
		skipIdx := -1
		if safeHdr, extraToks := isSafePSHeaderCondition(toks); safeHdr {
			skipIdx = 1
			if forb, unsup := scanCmdSubs(extraToks); forb != nil || unsup != nil {
				return forb, unsup
			}
		}
		for idx, t := range toks {
			if idx == skipIdx {
				continue
			}
			for _, cs := range t.cmdSubs {
				if substDepth >= maxSubstDepth {
					u := failUnsupported(DenialSyntaxWrapperDepth, "command substitution nesting exceeded limit")
					return nil, &u
				}
				subDialect := dialect
				if cs.isBacktick {
					subDialect = DialectPOSIX
				}
				subRes := parseCommandRecursive(
					cs.body,
					curDir,
					sessionIndex,
					sessionGitDir,
					sessionWorkTree,
					sessionBranchHints,
					unknownBranchTainted,
					mutatedRepos,
					unknownRepoMutated,
					repoKeyCache,
					repoKeyResolver,
					sessionEnv,
					sessionIgnoreEnv,
					"",
					subDialect,
					autoCompat,
					sessionOverrideToken,
					depth,
					substDepth+1,
					false,
					false,
					false,
					posixPhysicalCD && !posixPhysicalCDUnknown,
					recordBranchSwitch,
					onRepoMutate,
					nil,
				)
				if subRes.ForbiddenCmd != "" {
					return &subRes, nil
				}
				if subRes.Status == ParseUnsupported {
					return nil, &subRes
				}
				targets = append(targets, subRes.Targets...)
			}
		}
		return nil, nil
	}

	for segIdx := 0; segIdx < len(execSegs); segIdx++ {
		seg := execSegs[segIdx]
		if !seg.psForceEmpty && seg.prevSep != "" && seg.prevSep != "&&" {
			for k, h := range sessionBranchHints {
				if h.requiresAndChain && !h.detached {
					sessionBranchHints[k] = branchHintState{detached: true}
				}
			}
			if dirRequiresAndChain {
				unknownDirTainted = true
				dirRequiresAndChain = false
			}
			if physCDRequiresAndChain {
				posixPhysicalCDUnknown = true
				physCDRequiresAndChain = false
			}
			if envRequiresAndChain {
				sessionDynUnknownEnv = true
				envRequiresAndChain = false
			}
		}
		if seg.psForceEmpty {
			// Line 1330 already processed seg.prevSep when opening the outer brace block;
			// preserve seg.prevSep only for pipedInto checks while keeping effectivePrevSep = "".
		}
		pipedInto := seg.prevSep == "|" || (segIdx == 0 && inheritedPipedInto)
		isPOSIXLeftPipe := dialect == DialectPOSIX && seg.nextSep == "|"
		isPOSIXFinalPipeStage := dialect == DialectPOSIX && pipedInto && !isPOSIXLeftPipe

		workSeg := strings.TrimSpace(seg.text)
		if workSeg == "" {
			continue
		}
		trailingParens := 0
		braceJustOpened := seg.psForceEmpty
		closingBraceCount := seg.psBraceClose
		closingFuncFrames := 0
		closingCondFrames := 0
		if autoCompat && dialect == DialectPowerShell &&
			(workSeg == "{}" || strings.HasPrefix(workSeg, "{ ") || strings.HasPrefix(workSeg, "{\t")) {
			if endIdx, bCode, _ := consumeBalancedBrace(workSeg, 0, DialectPowerShell); bCode == DenialNone && endIdx == len(workSeg)-1 {
				braceExpandCount++
				if braceExpandCount > maxParenDepth {
					return failUnsupported(DenialUnsupportedSyntax, "POSIX compound brace nesting exceeded maximum depth")
				}
				innerBody := strings.TrimSpace(workSeg[1 : len(workSeg)-1])
				braceStack = append(braceStack, captureBraceFrame(seg.prevSep))
				if innerBody == "" {
					for k := 0; k < 1+seg.psBraceClose && len(braceStack) > 0; k++ {
						popBraceFrame(braceStack[len(braceStack)-1])
						braceStack = braceStack[:len(braceStack)-1]
					}
					continue
				}
				innerSegs, inCode, inErr := splitSegmentsForDialectWithCompat(innerBody, DialectPOSIX, true)
				if inCode != DenialNone {
					return failUnsupported(inCode, inErr)
				}
				if len(innerSegs) > 0 {
					expanded := make([]execSegment, len(innerSegs))
					for k, is := range innerSegs {
						expanded[k] = execSegment{shellSegment: is}
					}
					expanded[0].prevSep = seg.prevSep
					expanded[0].psForceEmpty = true
					expanded[len(expanded)-1].psBraceClose += 1 + seg.psBraceClose
					expanded[len(expanded)-1].nextSep = seg.nextSep
					tail := append([]execSegment(nil), execSegs[segIdx+1:]...)
					execSegs = append(execSegs[:segIdx], append(expanded, tail...)...)
					segIdx--
					continue
				}
			}
		}
		if segIdx < len(asyncListStart) {
			for k := 0; k < asyncListStart[segIdx]; k++ {
				asyncStack = append(asyncStack, captureShellFrame())
			}
		}
		if segIdx < len(finalPipeStart) {
			finalPipeCompoundDepth += finalPipeStart[segIdx]
		}
		if dialect == DialectPOSIX {
			var opened []posixGroupFrame
			var closed []posixGroupFrame
			var caseScanPrefixes []string
			var depthExceeded bool
			workSeg, posixGroupStack, opened, closed, caseScanPrefixes, depthExceeded = stripPOSIXGroupDelimiters(workSeg, posixGroupStack, segIdx, seg.prevSep == "|")
			if depthExceeded {
				return failUnsupported(DenialUnsupportedSyntax, "POSIX compound group nesting exceeded maximum depth")
			}
			for okIdx, of := range opened {
				switch of.kind {
				case posixGroupParen:
					subshellStack = append(subshellStack, captureShellFrame())
					if of.isFunc {
						funcStack = append(funcStack, funcSnapshot{
							hints:         cloneBranchHints(sessionBranchHints),
							unknownBranch: *unknownBranchTainted,
						})
						condCompoundDepth++
					}
				case posixGroupBrace:
					if of.isFunc {
						funcStack = append(funcStack, funcSnapshot{
							hints:         cloneBranchHints(sessionBranchHints),
							unknownBranch: *unknownBranchTainted,
						})
						condCompoundDepth++
					} else {
						outerSep := ""
						if okIdx == 0 {
							outerSep = seg.prevSep
						}
						braceStack = append(braceStack, captureBraceFrame(outerSep))
						braceJustOpened = true
					}
				case posixGroupIf, posixGroupLoop, posixGroupCase:
					condStack = append(condStack, funcSnapshot{
						hints:         cloneBranchHints(sessionBranchHints),
						unknownBranch: *unknownBranchTainted,
					})
					condCompoundDepth++
				}
			}
			for _, cf := range closed {
				switch cf.kind {
				case posixGroupParen:
					trailingParens++
					if cf.isFunc {
						closingFuncFrames++
					}
				case posixGroupBrace:
					if cf.isFunc {
						closingFuncFrames++
					} else {
						closingBraceCount++
					}
				case posixGroupIf, posixGroupLoop, posixGroupCase:
					condCompoundDepth--
					closingCondFrames++
				}
			}
			for _, cp := range caseScanPrefixes {
				cpToks, cpCode, cpErr := tokenizeSegmentForDialect(cp, dialect, autoCompat)
				if cpCode != DenialNone {
					return failUnsupported(cpCode, cpErr)
				}
				if forb, unsup := scanCmdSubs(cpToks); forb != nil {
					return *forb
				} else if unsup != nil {
					return *unsup
				}
			}
		} else {
			for {
				if dialect == DialectCmd {
					workSeg = stripCmdEchoPrefix(workSeg)
					if stripped, peeledCmd := stripLeadingUnclosedCmdIfOrFor(workSeg); peeledCmd {
						workSeg = stripped
					}
				}
				if autoCompat && dialect == DialectPowerShell {
					if next, ok := stripLeadingPOSIXNegation(workSeg); ok {
						workSeg = next
						continue
					}
				}
				if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") && !strings.HasPrefix(workSeg, "@(") {
					subshellStack = append(subshellStack, captureShellFrame())
					workSeg = strings.TrimSpace(workSeg[1:])
					continue
				}
				break
			}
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
		}
		popSubshells := func() {
			for k := 0; k < trailingParens && len(subshellStack) > 0; k++ {
				top := subshellStack[len(subshellStack)-1]
				subshellStack = subshellStack[:len(subshellStack)-1]
				restoreShellFrame(top)
			}
		}
		popClosingBracesAndFuncs := func() {
			for k := 0; k < closingBraceCount && len(braceStack) > 0; k++ {
				top := braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
				popBraceFrame(top)
			}
			taintSnapshot := func(snap funcSnapshot) {
				for hk, hv := range sessionBranchHints {
					if prev, ok := snap.hints[hk]; !ok || prev != hv {
						sessionBranchHints[hk] = branchHintState{detached: true}
					}
				}
				if *unknownBranchTainted != snap.unknownBranch {
					*unknownBranchTainted = true
					clear(sessionBranchHints)
				}
			}
			for k := 0; k < closingCondFrames && len(condStack) > 0; k++ {
				snap := condStack[len(condStack)-1]
				condStack = condStack[:len(condStack)-1]
				taintSnapshot(snap)
			}
			for k := 0; k < closingFuncFrames && len(funcStack) > 0; k++ {
				condCompoundDepth--
				snap := funcStack[len(funcStack)-1]
				funcStack = funcStack[:len(funcStack)-1]
				taintSnapshot(snap)
			}
		}
		popAsyncFrames := func() {
			if segIdx >= len(asyncListEnd) {
				return
			}
			for k := 0; k < asyncListEnd[segIdx] && len(asyncStack) > 0; k++ {
				top := asyncStack[len(asyncStack)-1]
				asyncStack = asyncStack[:len(asyncStack)-1]
				restoreShellFrame(top)
				if top.touchedUnknownBranch {
					*unknownBranchTainted = true
					clear(sessionBranchHints)
				} else {
					for repoKey := range top.touchedBranchRepos {
						sessionBranchHints[repoKey] = branchHintState{detached: true}
					}
				}
			}
		}
		finishSegment := func() {
			popClosingBracesAndFuncs()
			popSubshells()
			if segIdx < len(finalPipeEnd) {
				finalPipeCompoundDepth -= finalPipeEnd[segIdx]
			}
			popAsyncFrames()
		}
		effectivePrevSep := seg.prevSep
		if braceJustOpened {
			effectivePrevSep = ""
		}
		if dialect == DialectCmd {
			workSeg = stripCmdEchoPrefix(workSeg)
		}
		if workSeg == "" {
			finishSegment()
			continue
		}

		// Tokenize segment cleanly before standalone env checks so command substitutions & unclosed quotes are never missed.
		tokens, tokCode, tokErr := tokenizeSegmentForDialect(workSeg, dialect, autoCompat)
		if tokCode != DenialNone {
			return failUnsupported(tokCode, tokErr)
		}

		if updates, ok := parseStandaloneEnvUpdatesForDialect(workSeg, dialect, autoCompat); ok {
			if forb, unsup := scanCmdSubs(tokens); forb != nil {
				return *forb
			} else if unsup != nil {
				return *unsup
			}
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if onEnvMutate != nil {
				onEnvMutate()
			}
			isConditionalScope := condCompoundDepth > 0 || effectivePrevSep == "||"
			isFinalPipe := isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0
			for _, u := range updates {
				if u.dynamicUnknown {
					sessionDynUnknownEnv = true
					sessionOverrideToken = ""
					continue
				}
				ci := runtime.GOOS == "windows" || u.caseInsensitive
				key := canonicalTrackedEnvKeyWithCase(u.name, ci)
				isGitOrCfg := canonicalGitEnvKeyWithCase(key, ci) != "" || canonicalGitConfigEnvKeyWithCase(key, ci) != ""
				isOverrideTok := canonicalOverrideTokenEnvKeyWithCase(key, ci) != ""
				if isFinalPipe || isConditionalScope {
					if isGitOrCfg {
						sessionDynUnknownEnv = true
						if key != "" {
							sessionEnv[key] = trackedEnvValue{set: true, dynamic: true}
						}
					} else if key != "" {
						sessionEnv[key] = trackedEnvValue{set: true, dynamic: true}
					}
					if isOverrideTok {
						sessionOverrideToken = ""
					}
					continue
				}
				if canon := canonicalGitEnvKeyWithCase(key, ci); canon != "" {
					if u.set {
						applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, canon, u.val)
					} else {
						applyEnv(&sessionIndex, &sessionGitDir, &sessionWorkTree, canon, "")
					}
				}
				if isOverrideTok {
					if u.set && !u.dynamic {
						sessionOverrideToken = strings.TrimSpace(u.val)
					} else {
						sessionOverrideToken = ""
					}
				}
				if key != "" {
					if u.set {
						sessionEnv[key] = trackedEnvValue{val: u.val, set: true, dynamic: u.dynamic}
					} else {
						sessionEnv[key] = trackedEnvValue{set: false}
					}
				}
				if isGitOrCfg {
					if effectivePrevSep == "&&" {
						envRequiresAndChain = true
					} else if !sessionDynUnknownEnv {
						envRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}

		if len(tokens) == 0 {
			finishSegment()
			continue
		}

		if dialect == DialectPowerShell || autoCompat {
			if rhsStr, isSafe, isAssign := isPowerShellScalarAssign(tokens); isAssign &&
				(dialect == DialectPowerShell || isSafe || (rhsStr != "" && strings.ContainsAny(rhsStr[:1], "&.$(@{"))) {
				if dialect != DialectPowerShell {
					if forb, unsup := scanCmdSubs(tokens); forb != nil {
						return *forb
					} else if unsup != nil {
						return *unsup
					}
				}
				if !isSafe && rhsStr != "" {
					if depth >= maxWrapperDepth {
						return failUnsupported(DenialSyntaxWrapperDepth, "wrapper depth exceeded during assignment evaluation")
					}
					rhsEnvMutated := false
					subRes := parseCommandRecursive(
						rhsStr,
						curDir,
						sessionIndex,
						sessionGitDir,
						sessionWorkTree,
						sessionBranchHints,
						unknownBranchTainted,
						mutatedRepos,
						unknownRepoMutated,
						repoKeyCache,
						repoKeyResolver,
						sessionEnv,
						sessionIgnoreEnv,
						"",
						DialectPowerShell,
						autoCompat,
						sessionOverrideToken,
						depth+1,
						substDepth,
						false,
						false,
						false,
						false,
						recordBranchSwitch,
						onRepoMutate,
						func() { rhsEnvMutated = true },
					)
					if rhsEnvMutated {
						sessionDynUnknownEnv = true
						sessionOverrideToken = ""
					}
					if subRes.ForbiddenCmd != "" || subRes.Status == ParseUnsupported {
						return subRes
					}
					targets = append(targets, subRes.Targets...)
					finishSegment()
					continue
				}
				if dialect == DialectPowerShell {
					if forb, unsup := scanCmdSubs(tokens); forb != nil {
						return *forb
					} else if unsup != nil {
						return *unsup
					}
				}
				finishSegment()
				continue
			}
		}

		// Scan all active command substitutions $(...), @(...), `...` in this segment.
		if forb, unsup := scanCmdSubs(tokens); forb != nil {
			return *forb
		} else if unsup != nil {
			return *unsup
		}

		firstLow := strings.ToLower(tokens[0].val)
		if dialect == DialectPOSIX && firstLow == "set" {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			p1, u1 := parsePOSIXSetPhysicalCD(tokens, false, false)
			p2, u2 := parsePOSIXSetPhysicalCD(tokens, true, false)
			touchedPhys := p1 || !p2 || u1 || u2
			if touchedPhys {
				nextPhys, nextUnk := parsePOSIXSetPhysicalCD(tokens, posixPhysicalCD, posixPhysicalCDUnknown)
				if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 {
					if nextPhys != posixPhysicalCD || nextUnk {
						posixPhysicalCDUnknown = true
					}
				} else if condCompoundDepth > 0 || effectivePrevSep == "||" {
					posixPhysicalCDUnknown = true
				} else {
					posixPhysicalCD, posixPhysicalCDUnknown = nextPhys, nextUnk
					if effectivePrevSep == "&&" {
						physCDRequiresAndChain = true
					} else if !posixPhysicalCDUnknown {
						physCDRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}
		isCDCmd := (dialect == DialectPOSIX || !tokens[0].quoted) && (firstLow == "cd" || firstLow == "set-location" || firstLow == "sl" || firstLow == "chdir")
		isPushdCmd := (dialect == DialectPOSIX || !tokens[0].quoted) && (firstLow == "pushd" || firstLow == "push-location")
		if isCDCmd || isPushdCmd {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 || condCompoundDepth > 0 || effectivePrevSep == "||" {
				unknownDirTainted = true
				finishSegment()
				continue
			}
			if isPushdCmd {
				dirStack = append(dirStack, dirStackEntry{dir: curDir, tainted: unknownDirTainted})
			}
			mode, targetTok, tainted := parseCDFlagsAndTarget(tokens, dialect, autoCompat)
			isPSDirBuiltin := firstLow == "set-location" || firstLow == "sl" || firstLow == "push-location" ||
				dialect == DialectPowerShell || dialect == DialectCmd
			if !isPSDirBuiltin && mode == cdModeDefault && posixPhysicalCDUnknown {
				unknownDirTainted = true
			} else if tainted {
				unknownDirTainted = true
			} else if targetTok != nil {
				if unknownDirTainted && !filepath.IsAbs(targetTok.val) && !isWindowsDriveAbs(targetTok.val) {
					// Relative cd from an unknown working directory stays unknown.
					unknownDirTainted = true
				} else {
					usePhysical := isPSDirBuiltin || mode == cdModePhysical || (mode == cdModeDefault && posixPhysicalCD)
					if usePhysical {
						curDir = resolvePhysicalDirStep(curDir, targetTok.val)
					} else {
						curDir = resolveLogicalDirStep(curDir, targetTok.val)
					}
					unknownDirTainted = false
					if effectivePrevSep == "&&" {
						dirRequiresAndChain = true
					} else {
						dirRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}
		if (dialect == DialectPOSIX || !tokens[0].quoted) && (firstLow == "popd" || firstLow == "pop-location") {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 || condCompoundDepth > 0 || effectivePrevSep == "||" {
				unknownDirTainted = true
				finishSegment()
				continue
			}
			if unknownDirTainted {
				finishSegment()
				continue
			}
			if len(dirStack) > 0 {
				top := dirStack[len(dirStack)-1]
				dirStack = dirStack[:len(dirStack)-1]
				curDir = top.dir
				unknownDirTainted = top.tainted
			}
			if effectivePrevSep == "&&" {
				dirRequiresAndChain = true
			} else if !unknownDirTainted {
				dirRequiresAndChain = false
			}
			finishSegment()
			continue
		}

		segInheritedInputRedir := false
		if segIdx == 0 {
			segInheritedInputRedir = inheritedInputRedir
		}
		segInitDynGitErr := ""
		if segIdx == 0 {
			segInitDynGitErr = initDynGitErr
		}
		evRes := evaluateCommandTokens(
			tokens,
			curDir,
			sessionIndex,
			sessionGitDir,
			sessionWorkTree,
			sessionBranchHints,
			unknownBranchTainted,
			mutatedRepos,
			unknownRepoMutated,
			repoKeyCache,
			repoKeyResolver,
			sessionEnv,
			sessionIgnoreEnv,
			segInitDynGitErr,
			dialect,
			autoCompat,
			sessionOverrideToken,
			depth,
			substDepth,
			pipedInto,
			segInheritedInputRedir,
			cmdDelayedExp,
			sessionDynUnknownEnv,
			unknownDirTainted,
			effectivePrevSep,
			false,
			recordBranchSwitch,
			onRepoMutate,
			onEnvMutate,
		)
		if evRes.ForbiddenCmd != "" || evRes.Status == ParseUnsupported {
			return evRes
		}
		targets = append(targets, evRes.Targets...)
		finishSegment()
	}
	if len(subshellStack) > 0 || len(posixGroupStack) > 0 {
		return failUnsupported(DenialSyntaxUnclosedQuote, "unclosed '(' subshell or compound block in command")
	}
	if len(targets) > 0 {
		return ParseResult{
			Status:  ParseOKGated,
			Dialect: dialect,
			Targets: targets,
		}
	}
	return ParseResult{
		Status:  ParseOKNonGated,
		Dialect: dialect,
	}
}

func evaluateCommandTokens(
	tokens []shellToken,
	curDir, sessionIndex, sessionGitDir, sessionWorkTree string,
	sessionBranchHints map[string]branchHintState,
	unknownBranchTainted *bool,
	mutatedRepos map[string]bool,
	unknownRepoMutated *bool,
	repoKeyCache map[string]string,
	repoKeyResolver func(dir string, opts GitTargetOptions) (string, string),
	sessionEnv map[string]trackedEnvValue,
	sessionIgnoreEnv bool,
	initDynGitErr string,
	dialect ShellDialect,
	autoCompat bool,
	sessionOverrideToken string,
	depth int,
	substDepth int,
	pipedInto bool,
	inheritedInputRedir bool,
	cmdDelayedExp bool,
	sessionDynUnknownEnv bool,
	unknownDirTainted bool,
	prevSep string,
	fromXargs bool,
	onBranchSwitch func(repoKey string, repoOK bool),
	onRepoMutate func(),
	onEnvMutate func(),
) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}

	segHasInputRedir := inheritedInputRedir
	for _, t := range tokens {
		if t.hasInputRedir {
			segHasInputRedir = true
			break
		}
	}

	i, segIndex, segGitDir, segWorkTree, segOverrideToken, segEnv, segIgnoreEnv, segDynGitErr, sawDotCall := scanLeadingEnvAndCallWithTokens(
		tokens, dialect, autoCompat, sessionIndex, sessionGitDir, sessionWorkTree, sessionOverrideToken, sessionEnv, sessionIgnoreEnv,
	)
	if segDynGitErr == "" && initDynGitErr != "" {
		segDynGitErr = initDynGitErr
	}
	if i >= len(tokens) {
		// Bare call operator '&' or '.' with no command (including after leading '!' / env prefix)
		if len(tokens) > 0 {
			lastTok := tokens[len(tokens)-1]
			if !lastTok.quoted && !lastTok.isBlock && !lastTok.isParenExpr && (lastTok.val == "&" || lastTok.val == ".") {
				return failUnsupported(DenialUnsupportedSyntax, fmt.Sprintf("missing target after call operator %q", lastTok.val))
			}
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}

	cmdTok := tokens[i]
	exe := exeBaseName(cmdTok.val)

	if (dialect == DialectPowerShell || autoCompat) && hasDynamicPSCreateToken(tokens[i:]) {
		return failUnsupported(DenialSyntaxOpaqueExec, "PowerShell dynamic scriptblock/PowerShell creation is opaque; failing closed")
	}

	if dialect == DialectCmd {
		if childScripts, failOpaque, handled := unwrapCmdControlFlow(tokens[i:]); handled {
			if failOpaque {
				return failUnsupported(DenialSyntaxOpaqueExec, "cmd control-flow statement is opaque; failing closed")
			}
			subDynErr := segDynGitErr
			if subDynErr == "" && sessionDynUnknownEnv {
				subDynErr = "CrossVerify gate: dynamic environment mutation cannot be resolved statically; failing closed."
			}
			if subDynErr == "" && unknownDirTainted {
				subDynErr = "CrossVerify gate: working directory changed dynamically; failing closed."
			}
			var combinedTargets []commitTarget
			for _, script := range childScripts {
				if depth >= maxWrapperDepth {
					return failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("cmd control-flow nesting exceeded maximum depth (%d)", maxWrapperDepth))
				}
				subHints := cloneBranchHints(sessionBranchHints)
				subUnknownBranch := *unknownBranchTainted
				subRes := parseCommandRecursive(
					script,
					curDir,
					segIndex,
					segGitDir,
					segWorkTree,
					subHints,
					&subUnknownBranch,
					mutatedRepos,
					unknownRepoMutated,
					repoKeyCache,
					repoKeyResolver,
					segEnv,
					segIgnoreEnv,
					subDynErr,
					DialectCmd,
					autoCompat,
					segOverrideToken,
					depth+1,
					substDepth,
					false,
					false,
					cmdDelayedExp,
					false,
					onBranchSwitch,
					onRepoMutate,
					onEnvMutate,
				)
				if subRes.ForbiddenCmd != "" || subRes.Status == ParseUnsupported {
					return subRes
				}
				if subRes.Status == ParseOKGated {
					combinedTargets = append(combinedTargets, subRes.Targets...)
				}
				if subUnknownBranch != *unknownBranchTainted {
					*unknownBranchTainted = true
					clear(sessionBranchHints)
				} else {
					for hk, hv := range subHints {
						if prev, ok := sessionBranchHints[hk]; !ok || prev != hv {
							sessionBranchHints[hk] = branchHintState{detached: true}
						}
					}
				}
			}
			if len(combinedTargets) > 0 {
				return ParseResult{
					Status:  ParseOKGated,
					Dialect: dialect,
					Targets: combinedTargets,
				}
			}
			return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
		}
	}

	// Detect piped or input-redirected shell execution (e.g. `... | sh`, `bash < script`, `sh <<EOF`)
	if !cmdTok.isBlock && !isTokenDynamic(cmdTok, dialect) && isShellExeName(exe) && (pipedInto || segHasInputRedir) {
		return failUnsupported(DenialSyntaxPipeToShell, fmt.Sprintf("piped or redirected shell execution via %q is not supported; failing closed", exe))
	}

	w := unwrapWrapperOrSubshell(
		tokens[i:],
		dialect,
		autoCompat,
		curDir,
		segEnv,
		segIndex,
		segGitDir,
		segWorkTree,
		segOverrideToken,
		segIgnoreEnv,
		segDynGitErr,
	)
	if w.isWrapper {
		if depth >= maxWrapperDepth {
			return failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("shell wrapper nesting exceeded maximum depth (%d)", maxWrapperDepth))
		}
		if w.failCode != DenialNone {
			if fromXargs {
				return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking %q cannot be verified statically; failing closed", exe))
			}
			return failUnsupported(w.failCode, w.failErr)
		}
		if w.noCommand {
			return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
		}
		passPipe := pipedInto && !isShellExeName(exe) && exe != "start-process" && exe != "saps" && exe != "start" && exe != "xargs"
		passInputRedir := segHasInputRedir && !isShellExeName(exe) && exe != "start-process" && exe != "saps" && exe != "start" && exe != "xargs"
		passFromXargs := fromXargs || w.childFromXargs
		childAutoCompat := autoCompat && w.childDialect == dialect
		taintIfOpaqueStateChanged := func(
			touchedBranchOrMutated bool,
			resUnknownBranch, prevUnknownBranch bool,
			resUnknownMutated, prevUnknownMutated bool,
			resHints, prevHints map[string]branchHintState,
			resMutated, prevMutated map[string]bool,
		) {
			if touchedBranchOrMutated ||
				resUnknownBranch != prevUnknownBranch ||
				resUnknownMutated != prevUnknownMutated ||
				!branchHintsEqual(resHints, prevHints) ||
				!boolMapsEqual(resMutated, prevMutated) {
				*unknownBranchTainted = true
				clear(sessionBranchHints)
				*unknownRepoMutated = true
				if onBranchSwitch != nil {
					onBranchSwitch("", false)
				}
				if onRepoMutate != nil {
					onRepoMutate()
				}
			}
		}

		if len(w.childTokens) > 0 {
			childUnknownDir := unknownDirTainted && w.childDir == curDir
			childDynUnknown := sessionDynUnknownEnv && !w.childIgnoreEnv
			childBranchHints := sessionBranchHints
			childUnknownBranchPtr := unknownBranchTainted
			childMutatedRepos := mutatedRepos
			childUnknownMutatedPtr := unknownRepoMutated
			childOnBranchSwitch := onBranchSwitch
			childOnRepoMutate := onRepoMutate
			var childUnknownBranch bool
			var childUnknownMutated bool
			opaqueTouchedBranch := false
			opaqueMutated := false
			if w.childOpaqueGitContext {
				childBranchHints = cloneBranchHints(sessionBranchHints)
				childUnknownBranch = *unknownBranchTainted
				childUnknownBranchPtr = &childUnknownBranch
				childMutatedRepos = cloneBoolMap(mutatedRepos)
				childUnknownMutated = *unknownRepoMutated
				childUnknownMutatedPtr = &childUnknownMutated
				childOnBranchSwitch = func(repoKey string, repoOK bool) {
					opaqueTouchedBranch = true
				}
				childOnRepoMutate = func() {
					opaqueMutated = true
				}
			}
			childRes := evaluateCommandTokens(
				w.childTokens,
				w.childDir,
				w.childIndex,
				w.childGitDir,
				w.childWorkTree,
				childBranchHints,
				childUnknownBranchPtr,
				childMutatedRepos,
				childUnknownMutatedPtr,
				repoKeyCache,
				repoKeyResolver,
				w.childEnv,
				w.childIgnoreEnv,
				w.childDynEnvErr,
				w.childDialect,
				childAutoCompat,
				w.childOverrideToken,
				depth+1,
				substDepth,
				passPipe,
				passInputRedir,
				w.childCmdDelayed,
				childDynUnknown,
				childUnknownDir,
				"",
				passFromXargs,
				childOnBranchSwitch,
				childOnRepoMutate,
				onEnvMutate,
			)
			if childRes.ForbiddenCmd != "" || childRes.Status == ParseUnsupported {
				return childRes
			}
			if fromXargs && isShellExeName(exe) {
				return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking shell %q cannot be verified statically; failing closed", exe))
			}
			if w.childOpaqueGitContext {
				if childRes.Status == ParseOKGated {
					return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("%s alters account/home Git configuration context; failing closed on gated Git command", exe))
				}
				taintIfOpaqueStateChanged(
					opaqueTouchedBranch || opaqueMutated,
					childUnknownBranch, *unknownBranchTainted,
					childUnknownMutated, *unknownRepoMutated,
					childBranchHints, sessionBranchHints,
					childMutatedRepos, mutatedRepos,
				)
			}
			return childRes
		}

		variants := make([]string, 0, 1+len(w.altChildScripts))
		variants = append(variants, w.childScript)
		variants = append(variants, w.altChildScripts...)

		baseHints := cloneBranchHints(sessionBranchHints)
		baseUnknownBranch := *unknownBranchTainted
		baseMutated := cloneBoolMap(mutatedRepos)
		baseUnknownMutated := *unknownRepoMutated

		mergedHints := cloneBranchHints(baseHints)
		mergedUnknownBranch := baseUnknownBranch
		mergedMutated := cloneBoolMap(baseMutated)
		mergedUnknownMutated := baseUnknownMutated
		deletedFromBase := make(map[string]bool)
		anyVariantBecameUnknown := false
		opaqueTouchedBranch := false
		opaqueMutated := false
		vOnBranchSwitch := onBranchSwitch
		vOnRepoMutate := onRepoMutate
		if w.childOpaqueGitContext {
			vOnBranchSwitch = func(repoKey string, repoOK bool) {
				opaqueTouchedBranch = true
			}
			vOnRepoMutate = func() {
				opaqueMutated = true
			}
		}

		var combinedTargets []commitTarget
		var firstUnsupported *ParseResult

		for _, script := range variants {
			vHints := cloneBranchHints(baseHints)
			vUnknownBranch := baseUnknownBranch
			vMutated := cloneBoolMap(baseMutated)
			vUnknownMutated := baseUnknownMutated

			vRes := parseCommandRecursive(
				script,
				w.childDir,
				w.childIndex,
				w.childGitDir,
				w.childWorkTree,
				vHints,
				&vUnknownBranch,
				vMutated,
				&vUnknownMutated,
				repoKeyCache,
				repoKeyResolver,
				w.childEnv,
				w.childIgnoreEnv,
				w.childDynEnvErr,
				w.childDialect,
				childAutoCompat,
				w.childOverrideToken,
				depth+1,
				substDepth,
				passPipe,
				passInputRedir,
				w.childCmdDelayed,
				false,
				vOnBranchSwitch,
				vOnRepoMutate,
				nil,
			)
			if vRes.ForbiddenCmd != "" {
				return vRes
			}
			if vRes.Status == ParseUnsupported {
				if firstUnsupported == nil {
					u := vRes
					firstUnsupported = &u
				}
				continue
			}
			if vRes.Status == ParseOKGated {
				for _, at := range vRes.Targets {
					merged := false
					for idx := range combinedTargets {
						ct := &combinedTargets[idx]
						if sameTargetCore(*ct, at) {
							merged = true
							break
						}
						if ct.action == "commit" && at.action == "commit" {
							tmp := at
							tmp.partialPathspecs = ct.partialPathspecs
							if sameTargetCore(*ct, tmp) {
								ct.partialPathspecs = ct.partialPathspecs || at.partialPathspecs
								merged = true
								break
							}
						}
					}
					if !merged {
						combinedTargets = append(combinedTargets, at)
					}
				}
			}
			if len(variants) == 1 {
				mergedHints = vHints
				mergedUnknownBranch = vUnknownBranch
				mergedMutated = vMutated
				mergedUnknownMutated = vUnknownMutated
			} else {
				variantBecameUnknown := !baseUnknownBranch && vUnknownBranch
				if variantBecameUnknown {
					anyVariantBecameUnknown = true
				}
				mergedUnknownBranch = mergedUnknownBranch || vUnknownBranch
				mergedUnknownMutated = mergedUnknownMutated || vUnknownMutated
				for k, v := range vMutated {
					if v {
						mergedMutated[k] = true
					}
				}
				for k := range baseHints {
					if _, ok := vHints[k]; !ok {
						deletedFromBase[k] = true
						if prev, exists := mergedHints[k]; exists && prev == baseHints[k] {
							delete(mergedHints, k)
						} else if exists {
							mergedHints[k] = branchHintState{detached: true}
						}
					}
				}
				if variantBecameUnknown {
					for k, prev := range mergedHints {
						if _, ok := vHints[k]; !ok {
							if baseVal, hadBase := baseHints[k]; hadBase && prev == baseVal {
								delete(mergedHints, k)
							} else {
								mergedHints[k] = branchHintState{detached: true}
							}
						}
					}
				}
				for k, v := range vHints {
					baseVal, hadBase := baseHints[k]
					if hadBase && v == baseVal {
						continue
					}
					if hadBase && deletedFromBase[k] {
						mergedHints[k] = branchHintState{detached: true}
						continue
					}
					if !hadBase && anyVariantBecameUnknown {
						mergedHints[k] = branchHintState{detached: true}
						continue
					}
					if prev, exists := mergedHints[k]; exists && (!hadBase || prev != baseVal) && prev != v {
						mergedHints[k] = branchHintState{detached: true}
					} else {
						mergedHints[k] = v
					}
				}
			}
		}

		if fromXargs && (isShellExeName(exe) || len(combinedTargets) > 0) {
			return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking %q cannot be verified statically; failing closed", exe))
		}
		if w.childOpaqueGitContext {
			if firstUnsupported != nil {
				return *firstUnsupported
			}
			if len(combinedTargets) > 0 {
				return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("%s alters account/home Git configuration context; failing closed on gated Git command", exe))
			}
			taintIfOpaqueStateChanged(
				opaqueTouchedBranch || opaqueMutated,
				mergedUnknownBranch, baseUnknownBranch,
				mergedUnknownMutated, baseUnknownMutated,
				mergedHints, baseHints,
				mergedMutated, baseMutated,
			)
			return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
		}

		for k := range sessionBranchHints {
			delete(sessionBranchHints, k)
		}
		for k, v := range mergedHints {
			sessionBranchHints[k] = v
		}
		*unknownBranchTainted = mergedUnknownBranch
		for k := range mutatedRepos {
			delete(mutatedRepos, k)
		}
		for k, v := range mergedMutated {
			mutatedRepos[k] = v
		}
		*unknownRepoMutated = mergedUnknownMutated

		if firstUnsupported != nil {
			return *firstUnsupported
		}
		if len(combinedTargets) > 0 {
			return ParseResult{
				Status:  ParseOKGated,
				Dialect: dialect,
				Targets: combinedTargets,
			}
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}

	// Opaque execution commands (including quoted forms like &'iex', &'icm', 'eval')
	if exe == "eval" || exe == "invoke-expression" || exe == "iex" || exe == "invoke-command" || exe == "icm" {
		return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("opaque dynamic execution command %q is not supported; failing closed", exe))
	}

	// POSIX `source` / `.` script sourcing fails closed as opaque execution.
	if !cmdTok.isBlock && (((dialect == DialectPOSIX || autoCompat) && exe == "source") || exe == ".") {
		return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("opaque script sourcing via %q is not supported; failing closed", exe))
	}

	var blockTargets []commitTarget
	if dialect == DialectPowerShell {
		blkDynErr := segDynGitErr
		if blkDynErr == "" && sessionDynUnknownEnv {
			blkDynErr = "CrossVerify gate: dynamic environment mutation cannot be resolved statically; failing closed."
		}
		if blkDynErr == "" && unknownDirTainted {
			blkDynErr = "CrossVerify gate: working directory changed dynamically; failing closed."
		}
		var inspectBlockBody func(body string) (forb *ParseResult, unsup *ParseResult)
		inspectBlockBody = func(body string) (*ParseResult, *ParseResult) {
			if strings.TrimSpace(body) == "" {
				return nil, nil
			}
			if depth >= maxWrapperDepth {
				u := failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("scriptblock nesting exceeded maximum depth (%d)", maxWrapperDepth))
				return nil, &u
			}
			blkHints := cloneBranchHints(sessionBranchHints)
			blkUnknownBranch := *unknownBranchTainted
			blkRes := parseCommandRecursive(
				body,
				curDir,
				segIndex,
				segGitDir,
				segWorkTree,
				blkHints,
				&blkUnknownBranch,
				mutatedRepos,
				unknownRepoMutated,
				repoKeyCache,
				repoKeyResolver,
				segEnv,
				segIgnoreEnv,
				blkDynErr,
				DialectPowerShell,
				autoCompat,
				segOverrideToken,
				depth+1,
				substDepth,
				false,
				false,
				cmdDelayedExp,
				false,
				onBranchSwitch,
				onRepoMutate,
				nil,
			)
			if blkRes.ForbiddenCmd != "" {
				return &blkRes, nil
			}
			if blkRes.Status == ParseUnsupported {
				return nil, &blkRes
			}
			blockTargets = append(blockTargets, blkRes.Targets...)
			if blkUnknownBranch != *unknownBranchTainted {
				*unknownBranchTainted = true
				clear(sessionBranchHints)
			} else {
				for hk, hv := range blkHints {
					if prev, ok := sessionBranchHints[hk]; !ok || prev != hv {
						sessionBranchHints[hk] = branchHintState{detached: true}
					}
				}
			}
			return nil, nil
		}
		var inspectTokBlocks func(toks []shellToken) (*ParseResult, *ParseResult)
		inspectTokBlocks = func(toks []shellToken) (*ParseResult, *ParseResult) {
			for _, bt := range toks {
				if bt.isBlock {
					if forb, unsup := inspectBlockBody(bt.val); forb != nil || unsup != nil {
						return forb, unsup
					}
				}
				if len(bt.commaElems) > 0 {
					if forb, unsup := inspectTokBlocks(bt.commaElems); forb != nil || unsup != nil {
						return forb, unsup
					}
				}
			}
			return nil, nil
		}
		if forb, unsup := inspectTokBlocks(tokens[i:]); forb != nil {
			return *forb
		} else if unsup != nil {
			return *unsup
		}

		// Under DialectAuto compat, recognize POSIX function header `f() { ... }` / `f() (...)`
		// so `f()` does not trigger a false dynamic executable mismatch before block recursion.
		if autoCompat && !cmdTok.quoted && strings.HasSuffix(cmdTok.val, "()") && len(cmdTok.val) > 2 &&
			len(cmdTok.cmdSubs) == 1 && cmdTok.cmdSubs[0].body == "" &&
			i+1 < len(tokens) && (tokens[i+1].isBlock || tokens[i+1].isParenExpr) {
			fnName := cmdTok.val[:len(cmdTok.val)-2]
			validFnName := isIdentStartByte(fnName[0])
			for k := 1; k < len(fnName) && validFnName; k++ {
				if !isIdentContByte(fnName[k]) && fnName[k] != '-' {
					validFnName = false
				}
			}
			if validFnName {
				if len(blockTargets) > 0 {
					return ParseResult{
						Status:  ParseOKGated,
						Dialect: dialect,
						Targets: blockTargets,
					}
				}
				return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
			}
		}
	}

	// Dynamic executable check
	if isTokenDynamic(cmdTok, dialect) || (cmdDelayedExp && hasBangVarPattern(cmdTok.val)) {
		if fromXargs {
			return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs dynamic executable %q cannot be statically verified; failing closed", RedactSensitiveTokens(cmdTok.val)))
		}
		return failUnsupported(DenialSyntaxDynamicExec, fmt.Sprintf("dynamic executable %q cannot be statically verified; failing closed", RedactSensitiveTokens(cmdTok.val)))
	}

	if cvRes, handled := evaluateCrossVerifyCommand(tokens, i, dialect, autoCompat); handled {
		if cvRes.ForbiddenCmd == "" && fromXargs {
			return failUnsupported(DenialSyntaxOpaqueExec, "xargs invoking crossverify cannot be statically verified; failing closed")
		}
		return cvRes
	}
	if exe != "git" && exe != "git.exe" {
		if len(blockTargets) > 0 {
			return ParseResult{
				Status:  ParseOKGated,
				Dialect: dialect,
				Targets: blockTargets,
			}
		}
		if sawDotCall {
			return failUnsupported(DenialSyntaxOpaqueExec, "PowerShell dot-sourced script execution is opaque; failing closed")
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
	}
	if fromXargs {
		return failUnsupported(DenialSyntaxOpaqueExec, "xargs invoking git cannot be verified statically; failing closed")
	}
	gitRes := evaluateGitInvocation(
		tokens,
		i+1,
		curDir,
		segIndex,
		segGitDir,
		segWorkTree,
		sessionBranchHints,
		unknownBranchTainted,
		mutatedRepos,
		unknownRepoMutated,
		repoKeyCache,
		repoKeyResolver,
		segEnv,
		segIgnoreEnv,
		segDynGitErr,
		dialect,
		autoCompat,
		segOverrideToken,
		cmdDelayedExp,
		sessionDynUnknownEnv,
		unknownDirTainted,
		prevSep,
		onBranchSwitch,
		onRepoMutate,
	)
	if len(blockTargets) > 0 && gitRes.Status == ParseOKGated {
		gitRes.Targets = append(blockTargets, gitRes.Targets...)
	} else if len(blockTargets) > 0 && gitRes.Status == ParseOKNonGated {
		return ParseResult{
			Status:  ParseOKGated,
			Dialect: dialect,
			Targets: blockTargets,
		}
	}
	return gitRes
}
