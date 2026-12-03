package hook

import (
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

func decodePowerShellEncodedCommand(raw string) (string, bool) {
	s := strings.TrimSpace(strings.Trim(raw, `"'`))
	if s == "" || valueHasDynamicExpansion(s) {
		return "", false
	}
	cleaned := strings.Map(func(r rune) rune {
		if r == ' ' || r == '\t' || r == '\r' || r == '\n' {
			return -1
		}
		return r
	}, s)
	if cleaned == "" {
		return "", false
	}
	rawBytes, err := base64.StdEncoding.DecodeString(cleaned)
	if err != nil || len(rawBytes) < 2 || len(rawBytes)%2 != 0 {
		return "", false
	}
	u16 := make([]uint16, len(rawBytes)/2)
	for k := 0; k < len(u16); k++ {
		u16[k] = uint16(rawBytes[2*k]) | uint16(rawBytes[2*k+1])<<8
	}
	decoded := string(utf16.Decode(u16))
	decoded = strings.TrimPrefix(decoded, "\ufeff")
	if strings.TrimSpace(decoded) == "" || strings.ContainsRune(decoded, '\x00') {
		return "", false
	}
	for _, r := range decoded {
		if r == utf8.RuneError {
			return "", false
		}
	}
	return decoded, true
}

func flattenStartProcessArgs(toks []shellToken) ([]shellToken, bool) {
	var out []shellToken
	for _, t := range toks {
		if len(t.commaElems) > 0 {
			for _, ce := range t.commaElems {
				if ce.val == "" && !ce.quoted {
					continue
				}
				out = append(out, ce)
			}
			continue
		}
		if strings.HasPrefix(t.val, "@(") && strings.HasSuffix(t.val, ")") && !t.quoted {
			inner := strings.TrimSpace(t.val[2 : len(t.val)-1])
			if inner == "" {
				continue
			}
			subToks, code, _ := tokenizeSegmentForDialect(inner, DialectPowerShell, false)
			if code != DenialNone {
				return nil, false
			}
			subFlat, ok := flattenStartProcessArgs(subToks)
			if !ok {
				return nil, false
			}
			out = append(out, subFlat...)
			continue
		}
		out = append(out, t)
	}
	return out, true
}

func sameShellToken(a, b shellToken) bool {
	if a.val != b.val || a.raw != b.raw || a.quoted != b.quoted ||
		a.hasExpand != b.hasExpand || a.hasPctExpand != b.hasPctExpand ||
		a.hasCmdSub != b.hasCmdSub || a.isBlock != b.isBlock ||
		a.isParenExpr != b.isParenExpr || a.hasInputRedir != b.hasInputRedir ||
		len(a.cmdSubs) != len(b.cmdSubs) || len(a.commaElems) != len(b.commaElems) {
		return false
	}
	for i := range a.cmdSubs {
		if a.cmdSubs[i] != b.cmdSubs[i] {
			return false
		}
	}
	for i := range a.commaElems {
		if !sameShellToken(a.commaElems[i], b.commaElems[i]) {
			return false
		}
	}
	return true
}

func sameWrapperChildTokens(a, b wrapperSpec) bool {
	if a.failCode != b.failCode || a.noCommand != b.noCommand ||
		a.childDir != b.childDir || a.childScript != "" || b.childScript != "" ||
		len(a.altChildScripts) != 0 || len(b.altChildScripts) != 0 ||
		a.childIgnoreEnv != b.childIgnoreEnv || a.childIndex != b.childIndex ||
		a.childGitDir != b.childGitDir || a.childWorkTree != b.childWorkTree ||
		a.childOverrideToken != b.childOverrideToken || a.childDynEnvErr != b.childDynEnvErr ||
		len(a.childTokens) == 0 || len(a.childTokens) != len(b.childTokens) {
		return false
	}
	for i := range a.childTokens {
		if !sameShellToken(a.childTokens[i], b.childTokens[i]) {
			return false
		}
	}
	return true
}

func unwrapWindowsWrapper(exe string, tokens []shellToken, dialect ShellDialect, autoCompat bool, res wrapperSpec) (wrapperSpec, bool) {
	switch exe {
	case "cmd", "cmd.exe":
		return unwrapCmdWrapper(tokens, res), true
	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		return unwrapPowerShellWrapper(exe, tokens, dialect, res), true
	case "start-process", "saps", "start":
		if dialect == DialectPOSIX && !autoCompat {
			return res, true
		}
		if dialect == DialectCmd || (autoCompat && exe == "start" && len(tokens) > 1 && strings.HasPrefix(tokens[1].val, "/") && !tokens[1].quoted) {
			return unwrapCmdStartWrapper(tokens, dialect, res), true
		}
		psRes := unwrapStartProcessWrapper(tokens, res)
		if autoCompat && exe == "start" {
			if psRes.failCode != DenialNone {
				return psRes, true
			}
			cmdRes := unwrapCmdStartWrapper(tokens, dialect, res)
			if !sameWrapperChildTokens(psRes, cmdRes) {
				cmdCopy := cmdRes
				psRes.altChild = &cmdCopy
			}
		}
		return psRes, true
	}
	return res, false
}

func unwrapCmdWrapper(tokens []shellToken, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectCmd
	for j := 1; j < len(tokens); j++ {
		low := strings.ToLower(tokens[j].val)
		if low == "/c" || low == "/k" || low == "//c" || low == "//k" {
			if j+1 >= len(tokens) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "cmd /c missing command payload"
				return res
			}
			if j+2 == len(tokens) {
				res.childScript = tokens[j+1].val
			} else {
				res.childScript = quoteJoinArgsForDialect(tokenSliceValues(tokens[j+1:]), DialectCmd)
			}
			return res
		}
		if low == "/v:on" || low == "//v:on" {
			res.childCmdDelayed = true
			continue
		}
		if low == "/v:off" || low == "//v:off" || low == "/e:on" || low == "/e:off" ||
			low == "/f:on" || low == "/f:off" || low == "/q" || low == "/a" || low == "/u" ||
			low == "/d" || low == "/s" || low == "/x" || low == "/y" || strings.HasPrefix(low, "/t:") {
			continue
		}
		if strings.HasPrefix(low, "/") {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unrecognized cmd option %q; failing closed", tokens[j].val)
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "cmd invocation without /c or /k is opaque"
		return res
	}
	res.failCode = DenialSyntaxOpaqueExec
	res.failErr = "cmd invocation without /c or /k is opaque"
	return res
}

func splitPSFlagColon(val string) (flagName, colonVal string, hasColon bool) {
	flagName = strings.ToLower(val)
	if colonIdx := strings.IndexByte(val, ':'); colonIdx > 0 {
		flagName = strings.ToLower(val[:colonIdx])
		colonVal = val[colonIdx+1:]
		hasColon = true
	}
	return flagName, colonVal, hasColon
}

func takePSFlagVal(tokens []shellToken, j *int, hasColon bool, colonVal string) (shellToken, bool) {
	if hasColon {
		return shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)}, colonVal != ""
	}
	if *j+1 >= len(tokens) {
		return shellToken{}, false
	}
	*j++
	return tokens[*j], true
}

func isPSFlagPrefix(name, full, short string) bool {
	if name == short || name == full {
		return true
	}
	return len(name) >= 2 && strings.HasPrefix(full, name) && (short == "" || strings.HasPrefix(name, short) || strings.HasPrefix(full, name))
}

func unwrapPowerShellWrapper(exe string, tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectPowerShell
	for j := 1; j < len(tokens); j++ {
		tok := tokens[j]
		flagName, colonVal, hasColon := splitPSFlagColon(tok.val)

		if flagName == "-file" || flagName == "-f" || (len(flagName) >= 2 && strings.HasPrefix("-file", flagName)) {
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "PowerShell -File execution is opaque; failing closed"
			return res
		}
		if flagName == "-workingdirectory" || flagName == "-wd" || (len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)) {
			vtok, ok := takePSFlagVal(tokens, &j, hasColon, colonVal)
			if !ok || strings.TrimSpace(vtok.val) == "" || isTokenDynamic(vtok, dialect) {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = "PowerShell -WorkingDirectory missing or dynamic value"
				return res
			}
			res.childDir = resolveDirStep(res.childDir, vtok.val)
			continue
		}
		if flagName == "-encodedcommand" || flagName == "-enc" || flagName == "-ec" || flagName == "-e" ||
			(len(flagName) >= 3 && strings.HasPrefix("-encodedcommand", flagName)) {
			vtok, ok := takePSFlagVal(tokens, &j, hasColon, colonVal)
			if !ok || isTokenDynamic(vtok, dialect) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "PowerShell -EncodedCommand missing or dynamic payload"
				return res
			}
			decoded, decOK := decodePowerShellEncodedCommand(vtok.val)
			if !decOK {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "PowerShell -EncodedCommand failed base64/UTF-16LE decoding"
				return res
			}
			res.childScript = decoded
			return res
		}
		if flagName == "-command" || flagName == "-c" || (len(flagName) >= 2 && strings.HasPrefix("-command", flagName) && !strings.HasPrefix(flagName, "-conf")) {
			if hasColon {
				if colonVal == "" || colonVal == "-" {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "PowerShell -Command has empty or stdin payload"
					return res
				}
				if j+1 == len(tokens) {
					res.childScript = colonVal
				} else {
					args := append([]shellToken{{val: colonVal, raw: colonVal}}, tokens[j+1:]...)
					rawJoined, quotedJoined := buildPowerShellCommandVariants(args)
					res.childScript = rawJoined
					if quotedJoined != rawJoined {
						res.altChildScripts = []string{quotedJoined}
					}
				}
				return res
			}
			if j+1 >= len(tokens) || tokens[j+1].val == "-" {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "PowerShell -Command missing payload or reads stdin ('-')"
				return res
			}
			if j+2 == len(tokens) {
				res.childScript = tokens[j+1].val
			} else {
				rawJoined, quotedJoined := buildPowerShellCommandVariants(tokens[j+1:])
				res.childScript = rawJoined
				if quotedJoined != rawJoined {
					res.altChildScripts = []string{quotedJoined}
				}
			}
			return res
		}
		if isPSFlagPrefix(flagName, "-version", "-v") {
			if exe == "powershell" || exe == "powershell.exe" {
				vtok, ok := takePSFlagVal(tokens, &j, hasColon, colonVal)
				if !ok || strings.TrimSpace(vtok.val) == "" {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("PowerShell option %q missing version value", RedactSensitiveTokens(tok.val))
					return res
				}
				continue
			}
			if !hasColon && j+1 >= len(tokens) {
				res.noCommand = true
				return res
			}
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unexpected arguments after pwsh option %q; failing closed", RedactSensitiveTokens(tok.val))
			return res
		}
		if flagName == "-help" || flagName == "-h" || flagName == "-?" {
			res.noCommand = true
			return res
		}
		if isPSFlagPrefix(flagName, "-noprofile", "-nop") ||
			isPSFlagPrefix(flagName, "-noninteractive", "-noni") ||
			isPSFlagPrefix(flagName, "-nologo", "-nol") ||
			isPSFlagPrefix(flagName, "-noexit", "-noe") ||
			flagName == "-sta" || flagName == "-mta" ||
			flagName == "-login" || flagName == "-l" {
			continue
		}
		if isPSFlagPrefix(flagName, "-executionpolicy", "-ep") ||
			isPSFlagPrefix(flagName, "-inputformat", "-if") ||
			isPSFlagPrefix(flagName, "-outputformat", "-of") ||
			isPSFlagPrefix(flagName, "-settingsfile", "") ||
			isPSFlagPrefix(flagName, "-configurationname", "-config") ||
			isPSFlagPrefix(flagName, "-custompipename", "") ||
			isPSFlagPrefix(flagName, "-windowstyle", "-w") {
			if _, ok := takePSFlagVal(tokens, &j, hasColon, colonVal); !ok {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("PowerShell option %q missing value", tok.val)
				return res
			}
			continue
		}
		if strings.HasPrefix(flagName, "-") {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unrecognized PowerShell option %q; failing closed", RedactSensitiveTokens(tok.val))
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "PowerShell positional script execution is opaque"
		return res
	}
	res.failCode = DenialSyntaxOpaqueExec
	res.failErr = "interactive PowerShell invocation without -Command/-EncodedCommand is opaque"
	return res
}

func unwrapCmdStartWrapper(tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	// cmd.exe internal `start`: start ["title"] [/D path] [/I] [/B] [/WAIT] [/MIN] [/MAX] cmd [args...]
	res.isWrapper = true
	res.childDialect = DialectCmd
	j := 1
	sawTitle := false
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		low := strings.ToLower(tok.val)
		if !tok.quoted && strings.HasPrefix(low, "/") {
			if low == "/d" {
				if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "cmd start /D missing or dynamic directory"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, tokens[j+1].val)
				j++
				continue
			}
			if low == "/b" || low == "/wait" || low == "/w" || low == "/min" || low == "/max" || low == "/i" || low == "/separate" || low == "/shared" || low == "/low" || low == "/normal" || low == "/high" || low == "/realtime" || low == "/abovenormal" || low == "/belownormal" {
				continue
			}
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unsupported cmd start flag %q", tok.val)
			return res
		}
		if tok.quoted && !sawTitle && j+1 < len(tokens) {
			sawTitle = true
			continue
		}
		break
	}
	if j >= len(tokens) {
		res.noCommand = true
		return res
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapStartProcessWrapper(tokens []shellToken, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectPowerShell
	var fileTok *shellToken
	var argToks []shellToken
	var pos []shellToken

	for j := 1; j < len(tokens); j++ {
		tok := tokens[j]
		if !tok.leadQuoted() && strings.HasPrefix(tok.val, "-") && !(strings.HasPrefix(tok.val, "--") && tok.val != "--%" && (len(pos) > 0 || fileTok != nil)) {
			flagName, colonVal, hasColon := splitPSFlagColon(tok.val)
			switch {
			case flagName == "-filepath" || (len(flagName) >= 3 && strings.HasPrefix("-filepath", flagName)):
				if fileTok != nil {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "Start-Process duplicate -FilePath; failing closed"
					return res
				}
				vt, ok := takePSFlagVal(tokens, &j, hasColon, colonVal)
				if !ok {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "Start-Process -FilePath missing value"
					return res
				}
				fileTok = &vt
			case flagName == "-workingdirectory" || flagName == "-wd" || (len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)):
				vt, ok := takePSFlagVal(tokens, &j, hasColon, colonVal)
				if !ok || strings.TrimSpace(vt.val) == "" || isTokenDynamic(vt, DialectPowerShell) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "Start-Process -WorkingDirectory missing or dynamic value"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, vt.val)
			case flagName == "-argumentlist" || flagName == "-args" || (len(flagName) >= 4 && strings.HasPrefix("-argumentlist", flagName)):
				if hasColon {
					argToks = append(argToks, shellToken{val: colonVal, quoted: true, hasExpand: valueHasDynamicExpansion(colonVal)})
					continue
				}
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "Start-Process -ArgumentList missing value"
					return res
				}
				for j+1 < len(tokens) {
					nxt := tokens[j+1]
					if !nxt.leadQuoted() && strings.HasPrefix(nxt.val, "-") {
						break
					}
					argToks = append(argToks, nxt)
					j++
				}
			case flagName == "-wait" || flagName == "-nonewwindow" || flagName == "-passthru" ||
				flagName == "-loaduserprofile" || flagName == "-verbose" || flagName == "-vb" ||
				flagName == "-debug" || flagName == "-db" || flagName == "-whatif" || flagName == "-wi" ||
				flagName == "-confirm" || flagName == "-cf":
				continue
			case flagName == "-usenewevironment" || flagName == "-usenewenvironment":
				res.clearChildEnv()
			default:
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("Start-Process unmodeled option %q; failing closed", RedactSensitiveTokens(tok.val))
				return res
			}
			continue
		}
		pos = append(pos, tok)
	}
	if fileTok == nil && len(pos) > 0 {
		fileTok = &pos[0]
		pos = pos[1:]
	}
	if len(argToks) == 0 && len(pos) > 0 {
		argToks = pos
		pos = nil
	}
	if len(pos) > 0 {
		res.failCode = DenialUnsupportedSyntax
		res.failErr = "Start-Process unexpected extra positional arguments; failing closed"
		return res
	}
	if fileTok == nil || strings.TrimSpace(fileTok.val) == "" {
		res.failCode = DenialUnsupportedSyntax
		res.failErr = "Start-Process missing target executable"
		return res
	}
	if isTokenDynamic(*fileTok, DialectPowerShell) || (!fileTok.leadQuoted() && strings.HasPrefix(fileTok.val, "@")) {
		res.failCode = DenialSyntaxDynamicExec
		res.failErr = "Start-Process dynamic -FilePath"
		return res
	}
	flatArgs, ok := flattenStartProcessArgs(argToks)
	if !ok {
		res.failCode = DenialUnsupportedSyntax
		res.failErr = "Start-Process unparseable -ArgumentList"
		return res
	}
	for _, a := range flatArgs {
		if isTokenDynamic(a, DialectPowerShell) {
			res.failCode = DenialSyntaxDynamicExec
			res.failErr = "Start-Process dynamic -ArgumentList"
			return res
		}
	}
	if len(flatArgs) == 0 {
		res.childTokens = []shellToken{*fileTok}
		return res
	}
	if len(flatArgs) == 1 && strings.ContainsAny(flatArgs[0].val, " \t") {
		res.childScript = quoteJoinArgsForDialect([]string{fileTok.val}, DialectPowerShell) + " " + flatArgs[0].val
		return res
	}
	child := make([]shellToken, 0, 1+len(flatArgs))
	child = append(child, *fileTok)
	child = append(child, flatArgs...)
	res.childTokens = child
	return res
}
