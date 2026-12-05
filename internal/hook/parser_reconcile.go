package hook

import (
	"fmt"
	"os"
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
	exe := exeBaseNameForDialect(toks[0].val, targetDialect)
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
		a.autoStageAll != b.autoStageAll ||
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
		a.pushSpec.hasPrune != b.pushSpec.hasPrune ||
		a.pushSpec.hasDelete != b.pushSpec.hasDelete ||
		a.pushSpec.hasForce != b.pushSpec.hasForce ||
		a.pushSpec.hasExplicitForce != b.pushSpec.hasExplicitForce ||
		a.pushSpec.hasForcedDeleteSpec != b.pushSpec.hasForcedDeleteSpec ||
		a.pushSpec.followTags != b.pushSpec.followTags ||
		a.pushSpec.deleteOnly != b.pushSpec.deleteOnly ||
		a.pushSpec.implicit != b.pushSpec.implicit ||
		a.pushSpec.invalidErr != b.pushSpec.invalidErr ||
		len(a.pushSpec.deletedRefSpecs) != len(b.pushSpec.deletedRefSpecs) ||
		len(a.pushSpec.forceWithLeaseEntries) != len(b.pushSpec.forceWithLeaseEntries) {
		return false
	}
	for i := range a.pushSpec.deletedRefSpecs {
		if a.pushSpec.deletedRefSpecs[i] != b.pushSpec.deletedRefSpecs[i] {
			return false
		}
	}
	for i := range a.pushSpec.forceWithLeaseEntries {
		if a.pushSpec.forceWithLeaseEntries[i] != b.pushSpec.forceWithLeaseEntries[i] {
			return false
		}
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
				(posixRes.Status == psRes.Status && targetsEqual(psRes.Targets, psRes.Targets)) {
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
	var res ParseResult
	if hasCmd {
		cmdRes := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectCmd, true, pctx.RepoKeyResolver)
		res = reconcileAutoDialectResults(cmdLine, posixRes, psRes, true, cmdRes)
	} else {
		res = reconcileAutoDialectResults(cmdLine, posixRes, psRes, false, ParseResult{})
	}
	if !hasCmd && res.ForbiddenCmd == "" && res.Status != ParseUnsupported &&
		(strings.ContainsRune(cmdLine, ';') || strings.ContainsRune(cmdLine, '#') || containsSensitiveTokenWord(cmdLine)) {
		// Guard against cmd.exe-only smuggling (e.g. `;` as arg char, `#` non-comment, `@` echo-suppression
		// prefix like `@git push` / `&@git "push"`, or any other cmd.exe-only gated/forbidden invocation).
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
	if res.Status == ParseOKNonGated {
		// Soundness invariant: DialectAuto must NEVER allow a command as ParseOKNonGated
		// unless at least one real strict dialect (without cross-dialect autoCompat crutches)
		// independently verifies it as ParseOKNonGated, and no strict dialect flags a gated
		// or forbidden action. This blocks hybrid Frankenstein inputs (e.g. `$A=$A&A=$00`)
		// that fail every strict shell dialect individually.
		strictPOSIX := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectPOSIX, false, pctx.RepoKeyResolver)
		if strictPOSIX.ForbiddenCmd != "" {
			strictPOSIX.Dialect = DialectAuto
			return strictPOSIX
		}
		if strictPOSIX.Status == ParseOKGated {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: POSIX dialect detects gated Git action hidden by cross-dialect syntax; failing closed.",
			}
		}
		strictPS := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectPowerShell, false, pctx.RepoKeyResolver)
		if strictPS.ForbiddenCmd != "" {
			strictPS.Dialect = DialectAuto
			return strictPS
		}
		if strictPS.Status == ParseOKGated {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: PowerShell dialect detects gated Git action hidden by cross-dialect syntax; failing closed.",
			}
		}
		anyStrictOK := strictPOSIX.Status == ParseOKNonGated || strictPS.Status == ParseOKNonGated
		if hasCmd {
			strictCmd := parseCommandWithDialectState(cmdLine, pctx.BaseDir, DialectCmd, false, pctx.RepoKeyResolver)
			if strictCmd.ForbiddenCmd != "" {
				strictCmd.Dialect = DialectAuto
				return strictCmd
			}
			if strictCmd.Status == ParseOKGated {
				return ParseResult{
					Status:          ParseUnsupported,
					Dialect:         DialectAuto,
					UnsupportedCode: DenialSyntaxDialectAmbiguity,
					UnsupportedErr:  "CrossVerify gate: cmd.exe dialect detects gated Git action hidden by cross-dialect syntax; failing closed.",
				}
			}
			if strictCmd.Status == ParseUnsupported {
				return ParseResult{
					Status:          ParseUnsupported,
					Dialect:         DialectAuto,
					UnsupportedCode: DenialSyntaxDialectAmbiguity,
					UnsupportedErr:  RedactSensitiveTokens(fmt.Sprintf("CrossVerify gate: cmd.exe dialect rejects command syntax (%s); failing closed.", strictCmd.UnsupportedErr)),
				}
			}
		}
		if !anyStrictOK {
			return ParseResult{
				Status:          ParseUnsupported,
				Dialect:         DialectAuto,
				UnsupportedCode: DenialSyntaxDialectAmbiguity,
				UnsupportedErr:  "CrossVerify gate: mixed cross-dialect syntax is not valid in any single shell dialect; failing closed.",
			}
		}
	}
	return res
}
