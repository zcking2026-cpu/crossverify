package hook

import (
	"fmt"
	"runtime"
	"strings"
)

func unwrapPOSIXWrapper(exe string, tokens []shellToken, dialect ShellDialect, res wrapperSpec) (wrapperSpec, bool) {
	switch exe {
	case "env", "env.exe":
		return unwrapEnvWrapper(tokens, dialect, res), true
	case "sudo", "sudo.exe":
		return unwrapSudoWrapper(tokens, dialect, res), true
	case "script":
		return unwrapScriptWrapper(tokens, res), true
	case "flock":
		return unwrapFlockWrapper(tokens, dialect, res), true
	case "strace":
		return unwrapStraceWrapper(tokens, dialect, res), true
	case "busybox", "busybox.exe":
		return unwrapBusyboxWrapper(tokens, dialect, res), true
	case "runuser", "su":
		return unwrapRunuserOrSuWrapper(exe, tokens, res), true
	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe":
		return unwrapPOSIXShellWrapper(tokens, res), true
	}
	return res, false
}

func unwrapEnvWrapper(tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	if res.childDialect == "" || res.childDialect == DialectAuto {
		res.childDialect = DialectPOSIX
	}
	stopFlags := false
	usedSplitS := false
	spliceSplitPayload := func(payload string, atIdx int) ([]shellToken, bool) {
		if usedSplitS {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = "nested or repeated env -S/--split-string is not supported; failing closed"
			return nil, false
		}
		usedSplitS = true
		splitToks, sc, se := tokenizeSegmentForDialect(payload, DialectPOSIX, false)
		if sc != DenialNone {
			res.failCode = sc
			res.failErr = se
			return nil, false
		}
		out := make([]shellToken, 0, atIdx+1+len(splitToks)+len(tokens)-(atIdx+1))
		out = append(out, tokens[:atIdx+1]...)
		out = append(out, splitToks...)
		out = append(out, tokens[atIdx+1:]...)
		return out, true
	}
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if !stopFlags {
			if tok.val == "--" {
				stopFlags = true
				continue
			}
			if tok.val == "-" || tok.val == "-i" || tok.val == "--ignore-environment" {
				res.clearChildEnv()
				continue
			}
			if tok.val == "-0" || tok.val == "--null" || tok.val == "-v" || tok.val == "--debug" || tok.val == "--list-signal-handling" {
				continue
			}
			if tok.val == "--help" || tok.val == "--version" {
				res.noCommand = true
				return res
			}
			if tok.val == "-u" || tok.val == "--unset" {
				if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env -u/--unset missing or dynamic variable name"
					return res
				}
				res.applyChildEnv(tokens[j+1].val, "", false, false, runtime.GOOS == "windows")
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--unset=") {
				name := tok.val[len("--unset="):]
				if name == "" || valueHasDynamicExpansion(name) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env --unset= missing or dynamic variable name"
					return res
				}
				res.applyChildEnv(name, "", false, false, runtime.GOOS == "windows")
				continue
			}
			if tok.val == "-C" || tok.val == "--chdir" {
				if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env -C/--chdir missing or dynamic directory"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, tokens[j+1].val)
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--chdir=") {
				dir := tok.val[len("--chdir="):]
				if strings.TrimSpace(dir) == "" || valueHasDynamicExpansion(dir) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env --chdir= missing or dynamic directory"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, dir)
				continue
			}
			if strings.HasPrefix(tok.val, "-C") && len(tok.val) > 2 {
				dir := tok.val[2:]
				if valueHasDynamicExpansion(dir) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env -C dynamic directory"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, dir)
				continue
			}
			if tok.val == "-S" || tok.val == "--split-string" {
				if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || valueHasDynamicExpansion(tokens[j+1].val) || strings.TrimSpace(tokens[j+1].val) == "" {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env -S/--split-string missing or dynamic payload"
					return res
				}
				payload := tokens[j+1].val
				j++
				var ok bool
				tokens, ok = spliceSplitPayload(payload, j)
				if !ok {
					return res
				}
				continue
			}
			if strings.HasPrefix(tok.val, "--split-string=") {
				sval := tok.val[len("--split-string="):]
				if strings.TrimSpace(sval) == "" || valueHasDynamicExpansion(sval) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env --split-string= missing or dynamic payload"
					return res
				}
				var ok bool
				tokens, ok = spliceSplitPayload(sval, j)
				if !ok {
					return res
				}
				continue
			}
			if strings.HasPrefix(tok.val, "-S") && len(tok.val) > 2 {
				sval := tok.val[2:]
				if valueHasDynamicExpansion(sval) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "env -S dynamic payload"
					return res
				}
				var ok bool
				tokens, ok = spliceSplitPayload(sval, j)
				if !ok {
					return res
				}
				continue
			}
			if tok.val == "-a" || tok.val == "--argv0" || tok.val == "--block-signal" || tok.val == "--ignore-signal" || tok.val == "--default-signal" {
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("env %s missing argument", tok.val)
					return res
				}
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--argv0=") || strings.HasPrefix(tok.val, "--block-signal=") ||
				strings.HasPrefix(tok.val, "--ignore-signal=") || strings.HasPrefix(tok.val, "--default-signal=") {
				continue
			}
			if strings.HasPrefix(tok.val, "-") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unsupported env flag %q", RedactSensitiveTokens(tok.val))
				return res
			}
		}
		if res.applyEnvAssignToken(tok, runtime.GOOS == "windows") {
			continue
		}
		break
	}
	if j >= len(tokens) {
		res.noCommand = true
		return res
	}
	if usedSplitS {
		res.childDialect = DialectPOSIX
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapSudoWrapper(tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	res.childOpaqueGitContext = true
	stopFlags := false
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if !stopFlags {
			if tok.val == "--" {
				stopFlags = true
				continue
			}
			if tok.val == "-E" || tok.val == "--preserve-env" || tok.val == "-n" || tok.val == "--non-interactive" ||
				tok.val == "-H" || tok.val == "--set-home" || tok.val == "-S" || tok.val == "--stdin" ||
				tok.val == "-b" || tok.val == "--background" || tok.val == "-k" || tok.val == "-K" || tok.val == "-P" {
				continue
			}
			if strings.HasPrefix(tok.val, "--preserve-env=") {
				continue
			}
			if tok.val == "-s" || tok.val == "--shell" || tok.val == "-i" || tok.val == "--login" {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = fmt.Sprintf("sudo shell flag %q is opaque; failing closed", tok.val)
				return res
			}
			if tok.val == "-D" || tok.val == "--chdir" {
				if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "sudo -D/--chdir missing or dynamic directory"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, tokens[j+1].val)
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--chdir=") {
				dir := tok.val[len("--chdir="):]
				if strings.TrimSpace(dir) == "" || valueHasDynamicExpansion(dir) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "sudo --chdir= missing or dynamic directory"
					return res
				}
				res.childDir = resolveDirStep(res.childDir, dir)
				continue
			}
			if tok.val == "-u" || tok.val == "--user" || tok.val == "-g" || tok.val == "--group" ||
				tok.val == "-C" || tok.val == "-p" || tok.val == "--prompt" || tok.val == "-h" || tok.val == "--host" ||
				tok.val == "-r" || tok.val == "--role" || tok.val == "-t" || tok.val == "--type" || tok.val == "-U" {
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("sudo %s missing argument", tok.val)
					return res
				}
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--user=") || strings.HasPrefix(tok.val, "--group=") || strings.HasPrefix(tok.val, "--prompt=") {
				continue
			}
			if strings.HasPrefix(tok.val, "-") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unmodeled sudo option %q; failing closed", RedactSensitiveTokens(tok.val))
				return res
			}
		}
		if res.applyEnvAssignToken(tok, runtime.GOOS == "windows") {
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

func unwrapScriptWrapper(tokens []shellToken, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectPOSIX
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if tok.val == "--" {
			j++
			break
		}
		if tok.val == "--help" || tok.val == "--version" || tok.val == "-h" || tok.val == "-V" {
			res.noCommand = true
			return res
		}
		if tok.val == "--command" {
			if j+1 >= len(tokens) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "script --command missing command payload"
				return res
			}
			payloadTok := tokens[j+1]
			if payloadTok.val == "-" || strings.TrimSpace(payloadTok.val) == "" || (isDollarVarStart(payloadTok.val, 0) && !strings.ContainsAny(payloadTok.val, " \t;&|")) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "script --command has empty or dynamic payload"
				return res
			}
			res.childScript = payloadTok.val
			return res
		}
		if strings.HasPrefix(tok.val, "--command=") {
			payload := tok.val[len("--command="):]
			if payload == "-" || strings.TrimSpace(payload) == "" || (isDollarVarStart(payload, 0) && !strings.ContainsAny(payload, " \t;&|")) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "script --command= has empty or dynamic payload"
				return res
			}
			res.childScript = payload
			return res
		}
		if tok.val == "--append" || tok.val == "--flush" || tok.val == "--force" || tok.val == "--quiet" || tok.val == "--return" ||
			strings.HasPrefix(tok.val, "--log-in=") || strings.HasPrefix(tok.val, "--log-out=") ||
			strings.HasPrefix(tok.val, "--log-timing=") || strings.HasPrefix(tok.val, "--timing=") ||
			strings.HasPrefix(tok.val, "--output-limit=") || strings.HasPrefix(tok.val, "--echo=") {
			continue
		}
		if tok.val == "--log-in" || tok.val == "--log-out" || tok.val == "--log-timing" ||
			tok.val == "--timing" || tok.val == "--output-limit" || tok.val == "--echo" {
			if j+1 >= len(tokens) {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("script %s missing argument", tok.val)
				return res
			}
			j++
			continue
		}
		if strings.HasPrefix(tok.val, "--") {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unrecognized script option %q; failing closed", tok.val)
			return res
		}
		if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
			flags := tok.val[1:]
			if idx := strings.IndexByte(flags, 'c'); idx >= 0 {
				var payload string
				if idx < len(flags)-1 {
					payload = flags[idx+1:]
				} else {
					if j+1 >= len(tokens) {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "script -c missing command payload"
						return res
					}
					payload = tokens[j+1].val
				}
				if payload == "-" || strings.TrimSpace(payload) == "" || (isDollarVarStart(payload, 0) && !strings.ContainsAny(payload, " \t;&|")) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "script -c has empty or dynamic payload"
					return res
				}
				res.childScript = payload
				return res
			}
			last := flags[len(flags)-1]
			if last == 'B' || last == 'I' || last == 'O' || last == 'T' || last == 'o' || last == 'E' {
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("script option %q missing argument", tok.val)
					return res
				}
				j++
				continue
			}
			for k := 0; k < len(flags); k++ {
				switch flags[k] {
				case 'a', 'd', 'e', 'f', 'F', 'k', 'p', 'q', 'r', 't':
				default:
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("unrecognized script option %q; failing closed", tok.val)
					return res
				}
			}
			continue
		}
		break
	}
	if len(tokens[j:]) <= 1 {
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "interactive script session without command is opaque; failing closed"
		return res
	}
	res.childTokens = tokens[j+1:]
	return res
}

func unwrapFlockWrapper(tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	sawLockTarget := false
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if tok.val == "--" {
			j++
			break
		}
		if tok.val == "-h" || tok.val == "--help" || tok.val == "-V" || tok.val == "--version" {
			res.noCommand = true
			return res
		}
		if tok.val == "-s" || tok.val == "--shared" || tok.val == "-x" || tok.val == "--exclusive" ||
			tok.val == "-u" || tok.val == "--unlock" || tok.val == "-n" || tok.val == "--nonblock" || tok.val == "--nb" ||
			tok.val == "-F" || tok.val == "--no-fork" || tok.val == "-o" || tok.val == "--close" || tok.val == "--verbose" {
			continue
		}
		if tok.val == "-w" || tok.val == "--wait" || tok.val == "--timeout" || tok.val == "-E" || tok.val == "--conflict-exit-code" {
			if j+1 >= len(tokens) {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("flock %s missing value", tok.val)
				return res
			}
			j++
			continue
		}
		if strings.HasPrefix(tok.val, "--wait=") || strings.HasPrefix(tok.val, "--timeout=") || strings.HasPrefix(tok.val, "--conflict-exit-code=") {
			continue
		}
		if tok.val == "-c" || tok.val == "--command" {
			if j+1 >= len(tokens) || isTokenDynamic(tokens[j+1], dialect) || strings.TrimSpace(tokens[j+1].val) == "" {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "flock -c missing or dynamic command payload"
				return res
			}
			res.childDialect = DialectPOSIX
			res.childScript = tokens[j+1].val
			return res
		}
		if strings.HasPrefix(tok.val, "--command=") {
			cmdStr := tok.val[len("--command="):]
			if strings.TrimSpace(cmdStr) == "" || valueHasDynamicExpansion(cmdStr) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "flock --command= empty or dynamic payload"
				return res
			}
			res.childDialect = DialectPOSIX
			res.childScript = cmdStr
			return res
		}
		if strings.HasPrefix(tok.val, "-") {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unsupported flock option %q", RedactSensitiveTokens(tok.val))
			return res
		}
		if !sawLockTarget {
			sawLockTarget = true
			continue
		}
		break
	}
	if j >= len(tokens) {
		res.noCommand = true
		return res
	}
	if !sawLockTarget {
		// Skip lockfile/fd right after `--` if present.
		j++
		if j >= len(tokens) {
			res.noCommand = true
			return res
		}
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapStraceWrapper(tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	sawPID := false
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if tok.val == "--" {
			j++
			break
		}
		if tok.val == "-h" || tok.val == "--help" || tok.val == "-V" || tok.val == "--version" {
			res.noCommand = true
			return res
		}
		if strings.HasPrefix(tok.val, "--") {
			switch {
			case tok.val == "--follow-forks" || tok.val == "--output-separately" || tok.val == "--verbose" ||
				tok.val == "--quiet" || tok.val == "--summary" || tok.val == "--summary-only" ||
				tok.val == "--syscall-times" || tok.val == "--seccomp-bpf" || tok.val == "--tips":
				continue
			case tok.val == "--user":
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "strace --user missing argument"
					return res
				}
				res.childOpaqueGitContext = true
				j++
				continue
			case strings.HasPrefix(tok.val, "--user="):
				res.childOpaqueGitContext = true
				continue
			case tok.val == "--env":
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "strace --env missing argument"
					return res
				}
				ev := tokens[j+1]
				if !res.applyEnvAssignToken(ev, runtime.GOOS == "windows") && isEnvAssignKey(ev.val) {
					res.applyChildEnv(ev.val, "", false, false, runtime.GOOS == "windows")
				}
				j++
				continue
			case strings.HasPrefix(tok.val, "--env="):
				raw := tok.val[len("--env="):]
				if eq := strings.IndexByte(raw, '='); eq > 0 && isEnvAssignKey(raw[:eq]) {
					rawVal := raw[eq+1:]
					res.applyChildEnv(raw[:eq], unwrapEnvAssignmentValue(rawVal), valueHasDynamicExpansion(rawVal), true, runtime.GOOS == "windows")
				} else if isEnvAssignKey(raw) {
					res.applyChildEnv(raw, "", false, false, runtime.GOOS == "windows")
				}
				continue
			case tok.val == "--attach":
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = "strace --attach missing PID"
					return res
				}
				sawPID = true
				j++
				continue
			case strings.HasPrefix(tok.val, "--attach="):
				sawPID = true
				continue
			case tok.val == "--output" || tok.val == "--trace" || tok.val == "--string-limit" ||
				tok.val == "--columns" || tok.val == "--sort-by" || tok.val == "--trace-path" ||
				tok.val == "--argv0":
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("strace %s missing argument", tok.val)
					return res
				}
				j++
				continue
			case strings.HasPrefix(tok.val, "--output=") || strings.HasPrefix(tok.val, "--trace=") ||
				strings.HasPrefix(tok.val, "--string-limit=") || strings.HasPrefix(tok.val, "--columns=") ||
				strings.HasPrefix(tok.val, "--sort-by=") || strings.HasPrefix(tok.val, "--trace-path=") ||
				strings.HasPrefix(tok.val, "--argv0="):
				continue
			default:
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unsupported strace option %q", RedactSensitiveTokens(tok.val))
				return res
			}
		}
		if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
			flags := tok.val[1:]
			for k := 0; k < len(flags); k++ {
				fch := flags[k]
				switch fch {
				case 'f', 'F', 'v', 'q', 't', 'T', 'r', 'c', 'C', 'k', 'x', 'y', 'Y', 'z', 'Z', 'd', 'D', 'i', 'n', 'w', 'A', 'X':
					continue
				case 'h', 'V':
					res.noCommand = true
					return res
				case 'e', 'o', 's', 'S', 'p', 'P', 'a', 'E', 'u', 'I', 'O', 'U':
					var valStr string
					var valTok shellToken
					if k+1 < len(flags) {
						valStr = flags[k+1:]
						valTok = shellToken{val: valStr, hasExpand: valueHasDynamicExpansion(valStr)}
						k = len(flags)
					} else {
						if j+1 >= len(tokens) {
							res.failCode = DenialUnsupportedSyntax
							res.failErr = fmt.Sprintf("strace -%c missing argument", fch)
							return res
						}
						j++
						valTok = tokens[j]
						valStr = valTok.val
						k = len(flags)
					}
					if fch == 'u' {
						res.childOpaqueGitContext = true
					} else if fch == 'p' {
						sawPID = true
					} else if fch == 'E' {
						if eq := strings.IndexByte(valStr, '='); eq > 0 && isEnvAssignKey(valStr[:eq]) {
							rawVal := valStr[eq+1:]
							res.applyChildEnv(valStr[:eq], unwrapEnvAssignmentValue(rawVal), valTok.hasExpand || valueHasDynamicExpansion(rawVal), true, runtime.GOOS == "windows")
						} else if isEnvAssignKey(valStr) {
							res.applyChildEnv(valStr, "", false, false, runtime.GOOS == "windows")
						}
					}
				default:
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("unsupported strace option %q", RedactSensitiveTokens(tok.val))
					return res
				}
			}
			continue
		}
		break
	}
	if j >= len(tokens) || sawPID {
		res.noCommand = true
		return res
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapBusyboxWrapper(tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectPOSIX
	if len(tokens) < 2 {
		res.noCommand = true
		return res
	}
	appletTok := tokens[1]
	if appletTok.val == "--help" || appletTok.val == "--list" || appletTok.val == "--list-full" || appletTok.val == "--install" {
		res.noCommand = true
		return res
	}
	if isTokenDynamic(appletTok, dialect) {
		res.failCode = DenialSyntaxDynamicExec
		res.failErr = "busybox dynamic applet cannot be resolved statically"
		return res
	}
	applet := exeBaseNameForDialect(appletTok.val, DialectPOSIX)
	if strings.HasPrefix(applet, "-") {
		res.failCode = DenialUnsupportedSyntax
		res.failErr = fmt.Sprintf("unsupported busybox option %q", RedactSensitiveTokens(appletTok.val))
		return res
	}
	child := make([]shellToken, 0, len(tokens)-1)
	if applet == "ash" || applet == "hush" {
		shTok := appletTok
		shTok.val = "sh"
		child = append(child, shTok)
		child = append(child, tokens[2:]...)
	} else {
		child = append(child, tokens[1:]...)
	}
	res.childTokens = child
	return res
}

func unwrapRunuserOrSuWrapper(exe string, tokens []shellToken, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectPOSIX
	res.childOpaqueGitContext = true
	sawUserFlag := false
	sawPositionalUser := false
	var cmdPayload *shellToken
	stopFlags := false
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if !stopFlags {
			if tok.val == "--" {
				stopFlags = true
				j++
				break
			}
			if exe == "su" && tok.val == "-" {
				continue
			}
			if tok.val == "-h" || tok.val == "--help" || tok.val == "-V" || tok.val == "--version" {
				res.noCommand = true
				return res
			}
			if tok.val == "-l" || tok.val == "--login" || tok.val == "-m" || tok.val == "-p" ||
				tok.val == "--preserve-environment" || tok.val == "-P" || tok.val == "--pty" {
				continue
			}
			if tok.val == "-c" || tok.val == "--command" || tok.val == "--session-command" {
				if j+1 >= len(tokens) {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = fmt.Sprintf("%s %s missing command payload", exe, tok.val)
					return res
				}
				j++
				t := tokens[j]
				cmdPayload = &t
				continue
			}
			if strings.HasPrefix(tok.val, "--command=") {
				val := tok.val[len("--command="):]
				t := shellToken{val: val, hasExpand: tok.hasExpand || valueHasDynamicExpansion(val)}
				cmdPayload = &t
				continue
			}
			if strings.HasPrefix(tok.val, "--session-command=") {
				val := tok.val[len("--session-command="):]
				t := shellToken{val: val, hasExpand: tok.hasExpand || valueHasDynamicExpansion(val)}
				cmdPayload = &t
				continue
			}
			if tok.val == "-u" || tok.val == "--user" || tok.val == "-g" || tok.val == "--group" ||
				tok.val == "-G" || tok.val == "--supp-group" || tok.val == "-s" || tok.val == "--shell" ||
				tok.val == "-w" || tok.val == "--whitelist-environment" || (exe == "su" && tok.val == "-f") {
				if tok.val == "-u" || tok.val == "--user" {
					sawUserFlag = true
				}
				if j+1 >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("%s %s missing argument", exe, tok.val)
					return res
				}
				j++
				continue
			}
			if strings.HasPrefix(tok.val, "--user=") {
				sawUserFlag = true
				continue
			}
			if strings.HasPrefix(tok.val, "--group=") || strings.HasPrefix(tok.val, "--supp-group=") ||
				strings.HasPrefix(tok.val, "--shell=") || strings.HasPrefix(tok.val, "--whitelist-environment=") {
				continue
			}
			if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 && !strings.HasPrefix(tok.val, "--") {
				flags := tok.val[1:]
				handled := true
				sawCInCluster := false
				needOptArg := false
				for k := 0; k < len(flags); k++ {
					switch flags[k] {
					case 'l', 'm', 'p', 'P', 'f':
					case 'h', 'V':
						res.noCommand = true
						return res
					case 'c':
						sawCInCluster = true
						needOptArg = true
					case 's', 'g', 'G', 'w', 'u':
						if flags[k] == 'u' {
							sawUserFlag = true
						}
						needOptArg = true
					default:
						handled = false
					}
					if !handled {
						break
					}
				}
				if handled {
					if needOptArg {
						if j+1 >= len(tokens) {
							if sawCInCluster {
								res.failCode = DenialSyntaxOpaqueExec
								res.failErr = fmt.Sprintf("%s -c missing command payload", exe)
								return res
							}
							res.failCode = DenialUnsupportedSyntax
							res.failErr = fmt.Sprintf("%s %q missing argument", exe, RedactSensitiveTokens(tok.val))
							return res
						}
						j++
						if sawCInCluster {
							t := tokens[j]
							cmdPayload = &t
						}
					}
					continue
				}
			}
			if strings.HasPrefix(tok.val, "-") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unsupported %s option %q", exe, RedactSensitiveTokens(tok.val))
				return res
			}
		}
		if exe == "runuser" && sawUserFlag {
			break
		}
		if !sawPositionalUser {
			sawPositionalUser = true
			continue
		}
		break
	}
	if cmdPayload != nil {
		if cmdPayload.val == "-" || strings.TrimSpace(cmdPayload.val) == "" {
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = fmt.Sprintf("%s -c empty or stdin payload is opaque", exe)
			return res
		}
		if isDollarVarStart(cmdPayload.val, 0) && !strings.ContainsAny(cmdPayload.val, " \t;&|") {
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = fmt.Sprintf("%s -c dynamic payload is opaque", exe)
			return res
		}
		res.childScript = cmdPayload.val
		return res
	}
	if exe == "runuser" && sawUserFlag && j < len(tokens) {
		res.childTokens = tokens[j:]
		return res
	}
	res.failCode = DenialSyntaxOpaqueExec
	res.failErr = fmt.Sprintf("%s interactive session without command is opaque; failing closed", exe)
	return res
}

func unwrapPOSIXShellWrapper(tokens []shellToken, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = DialectPOSIX
	stopFlags := false
	sawC := false
	for j := 1; j < len(tokens); j++ {
		tok := tokens[j]
		if !stopFlags {
			if tok.val == "--" || tok.val == "-" {
				stopFlags = true
				continue
			}
			if strings.HasPrefix(tok.val, "--") {
				if tok.val == "--rcfile" || tok.val == "--init-file" ||
					strings.HasPrefix(tok.val, "--rcfile=") || strings.HasPrefix(tok.val, "--init-file=") {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = fmt.Sprintf("shell init option %q alters execution context; failing closed", RedactSensitiveTokens(tok.val))
					return res
				}
				if tok.val == "--help" || tok.val == "--version" {
					res.noCommand = true
					return res
				}
				if tok.val == "--login" || tok.val == "--norc" || tok.val == "--noprofile" || tok.val == "--posix" {
					continue
				}
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unrecognized shell option %q; failing closed", RedactSensitiveTokens(tok.val))
				return res
			}
			if (strings.HasPrefix(tok.val, "-") || strings.HasPrefix(tok.val, "+")) && len(tok.val) > 1 {
				prefix := tok.val[0]
				flags := tok.val[1:]
				needOptArgs := 0
				for k := 0; k < len(flags); k++ {
					fch := flags[k]
					if prefix == '-' && fch == 's' {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "shell -s reads commands from stdin; failing closed"
						return res
					}
					if prefix == '-' && fch == 'c' {
						sawC = true
					}
					if fch == 'o' || fch == 'O' {
						needOptArgs++
					}
				}
				if j+needOptArgs >= len(tokens) {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("shell option %q missing argument", RedactSensitiveTokens(tok.val))
					return res
				}
				j += needOptArgs
				continue
			}
		}
		if sawC {
			payloadTok := tok
			if payloadTok.val == "-" || strings.TrimSpace(payloadTok.val) == "" {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "shell -c has empty or stdin payload"
				return res
			}
			if isDollarVarStart(payloadTok.val, 0) && !strings.ContainsAny(payloadTok.val, " \t;&|") {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "shell -c with dynamic variable payload is opaque"
				return res
			}
			res.childScript = payloadTok.val
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "POSIX shell positional script execution is opaque"
		return res
	}
	if sawC {
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "shell -c missing command payload"
		return res
	}
	res.failCode = DenialSyntaxOpaqueExec
	res.failErr = "interactive shell invocation without -c is opaque"
	return res
}
