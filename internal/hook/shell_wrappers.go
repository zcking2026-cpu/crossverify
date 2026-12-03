package hook

import (
	"encoding/base64"
	"fmt"
	"runtime"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// isCrossVerifyApproveCommand reports whether any shell segment invokes `crossverify approve`
// or `crossverify override`.
func isCrossVerifyApproveCommand(cmdLine string) bool {
	return ParseCommand(cmdLine, "").ForbiddenCmd != ""
}

type wrapperSpec struct {
	isWrapper             bool
	childTokens           []shellToken
	childScript           string
	altChildScripts       []string
	childDialect          ShellDialect
	childDir              string
	childEnv              map[string]trackedEnvValue
	childIndex            string
	childGitDir           string
	childWorkTree         string
	childOverrideToken    string
	childIgnoreEnv        bool
	childDynEnvErr        string
	childCmdDelayed       bool
	childOpaqueGitContext bool
	failCode              DenialCode
	failErr               string
	noCommand             bool
}

func isShellExeName(exe string) bool {
	switch exe {
	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe",
		"pwsh", "pwsh.exe", "powershell", "powershell.exe", "cmd", "cmd.exe":
		return true
	}
	return false
}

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

type simplePrefixSpec struct {
	boolFlags     []string
	valueFlags    []string
	valuePrefixes []string
	noCmdFlags    []string
	allowClearEnv bool
	allowNegNum   bool
	takesDuration bool
}

var simplePrefixSpecs = map[string]simplePrefixSpec{
	"command": {boolFlags: []string{"-p"}, noCmdFlags: []string{"-v", "-V"}},
	"exec":    {boolFlags: []string{"-l"}, valueFlags: []string{"-a"}, allowClearEnv: true},
	"nohup":   {noCmdFlags: []string{"--help", "--version"}},
	"time":    {boolFlags: []string{"-p", "-a", "--append", "-v", "--verbose", "-q", "--quiet"}, valueFlags: []string{"-o", "--output", "-f", "--format"}, valuePrefixes: []string{"--output=", "--format="}},
	"timeout": {boolFlags: []string{"--preserve-status", "--foreground", "-v", "--verbose"}, valueFlags: []string{"-k", "--kill-after", "-s", "--signal"}, valuePrefixes: []string{"--kill-after=", "--signal=", "-k", "-s"}, takesDuration: true},
	"nice":    {valueFlags: []string{"-n", "--adjustment"}, valuePrefixes: []string{"--adjustment="}, allowNegNum: true},
	"stdbuf":  {valueFlags: []string{"-i", "--input", "-o", "--output", "-e", "--error"}, valuePrefixes: []string{"--input=", "--output=", "--error=", "-i", "-o", "-e"}},
}

func unwrapSimplePrefixWrapper(exe string, spec simplePrefixSpec, tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if tok.val == "--" {
			j++
			break
		}
		if stringInSlice(tok.val, spec.noCmdFlags) {
			res.noCommand = true
			return res
		}
		if spec.allowClearEnv && tok.val == "-c" {
			res.childIndex = ""
			res.childGitDir = ""
			res.childWorkTree = ""
			res.childOverrideToken = ""
			res.childEnv = map[string]trackedEnvValue{}
			res.childIgnoreEnv = true
			continue
		}
		if stringInSlice(tok.val, spec.boolFlags) {
			continue
		}
		if stringInSlice(tok.val, spec.valueFlags) {
			if j+1 >= len(tokens) {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("%s %s missing value", exe, tok.val)
				return res
			}
			j++
			continue
		}
		matchedPrefix := false
		for _, p := range spec.valuePrefixes {
			if strings.HasPrefix(tok.val, p) && len(tok.val) > len(p) {
				matchedPrefix = true
				break
			}
		}
		if matchedPrefix {
			continue
		}
		if spec.allowNegNum && strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
			rest := strings.TrimPrefix(tok.val[1:], "n")
			allDigits := rest != ""
			for k := 0; k < len(rest); k++ {
				if rest[k] < '0' || rest[k] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				continue
			}
		}
		if strings.HasPrefix(tok.val, "-") {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unsupported %s option %q", exe, tok.val)
			return res
		}
		break
	}
	if spec.takesDuration {
		if j >= len(tokens) {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("%s missing duration", exe)
			return res
		}
		j++
	}
	if j >= len(tokens) {
		res.noCommand = true
		return res
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapWrapperOrSubshell(
	tokens []shellToken,
	dialect ShellDialect,
	autoCompat bool,
	curDir string,
	segEnv map[string]trackedEnvValue,
	segIndex, segGitDir, segWorkTree string,
	segOverrideToken string,
	segIgnoreEnv bool,
	segDynErr string,
) wrapperSpec {
	res := wrapperSpec{
		childDir:           curDir,
		childEnv:           copyEnvMap(segEnv),
		childIndex:         segIndex,
		childGitDir:        segGitDir,
		childWorkTree:      segWorkTree,
		childOverrideToken: segOverrideToken,
		childIgnoreEnv:     segIgnoreEnv,
		childDynEnvErr:     segDynErr,
	}
	if len(tokens) == 0 {
		return res
	}
	first := tokens[0]
	if isTokenDynamic(first, dialect) {
		return res
	}
	exe := exeBaseName(first.val)

	// PowerShell literal scriptblock: { ... } (when preceded by '&' or '.')
	// Note: '&' and '.' were stripped by scanLeadingEnvAndCallWithTokens; check if tokens[0].isBlock.
	if first.isBlock && (dialect == DialectPowerShell || autoCompat) {
		res.isWrapper = true
		res.childDialect = DialectPowerShell
		res.childScript = first.val
		return res
	}

	applyChildEnv := func(rawName, val string, dyn, set, ci bool) {
		key := canonicalTrackedEnvKeyWithCase(rawName, ci)
		if canon := canonicalGitEnvKeyWithCase(key, ci); canon != "" {
			if dyn && res.childDynEnvErr == "" {
				res.childDynEnvErr = fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", canon)
			}
			newVal := ""
			if set {
				newVal = val
			}
			switch canon {
			case "GIT_INDEX_FILE":
				res.childIndex = newVal
			case "GIT_DIR":
				res.childGitDir = newVal
			case "GIT_WORK_TREE":
				res.childWorkTree = newVal
			}
		}
		if canon := canonicalOverrideTokenEnvKeyWithCase(key, ci); canon != "" {
			if set && !dyn {
				res.childOverrideToken = strings.TrimSpace(val)
			} else {
				res.childOverrideToken = ""
			}
		}
		if key != "" {
			if set {
				res.childEnv[key] = trackedEnvValue{val: val, set: true, dynamic: dyn}
			} else {
				res.childEnv[key] = trackedEnvValue{set: false}
			}
		}
	}

	if spec, ok := simplePrefixSpecs[exe]; ok {
		return unwrapSimplePrefixWrapper(exe, spec, tokens, dialect, res)
	}

	// Prefix wrappers & shells: env, sudo, sh/bash/zsh/dash, cmd, pwsh/powershell, Start-Process
	switch exe {
	case "env", "env.exe":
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
			rem := make([]shellToken, 0, len(splitToks)+len(tokens)-(atIdx+1))
			rem = append(rem, splitToks...)
			rem = append(rem, tokens[atIdx+1:]...)
			return append(tokens[:atIdx+1], rem...), true
		}
		j := 1
		for ; j < len(tokens); j++ {
			tok := tokens[j]
			if !stopFlags {
				if tok.val == "--" {
					stopFlags = true
					j++
					break
				}
				if tok.val == "-" || tok.val == "-i" || tok.val == "--ignore-environment" {
					res.childIndex = ""
					res.childGitDir = ""
					res.childWorkTree = ""
					res.childOverrideToken = ""
					res.childEnv = map[string]trackedEnvValue{}
					res.childIgnoreEnv = true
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
					applyChildEnv(tokens[j+1].val, "", false, false, runtime.GOOS == "windows")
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
					applyChildEnv(name, "", false, false, runtime.GOOS == "windows")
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
					res.failErr = fmt.Sprintf("unsupported env flag %q", tok.val)
					return res
				}
			}
			if !stopFlags {
				if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
					rawName := tok.val[:eq]
					rawVal := tok.val[eq+1:]
					val := unwrapEnvAssignmentValue(rawVal)
					dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
					applyChildEnv(rawName, val, dyn, true, runtime.GOOS == "windows")
					continue
				}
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

	case "sudo", "sudo.exe":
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
					j++
					break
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
					res.failErr = fmt.Sprintf("unmodeled sudo option %q; failing closed", tok.val)
					return res
				}
			}
			if !stopFlags {
				if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
					rawName := tok.val[:eq]
					rawVal := tok.val[eq+1:]
					val := unwrapEnvAssignmentValue(rawVal)
					dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
					applyChildEnv(rawName, val, dyn, true, runtime.GOOS == "windows")
					continue
				}
			}
			break
		}
		if j >= len(tokens) {
			res.noCommand = true
			return res
		}
		res.childTokens = tokens[j:]
		return res

	case "script":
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

	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe":
		res.isWrapper = true
		res.childDialect = DialectPOSIX
		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			if tok.val == "--" {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "POSIX shell positional script execution is opaque"
				return res
			}
			if strings.HasPrefix(tok.val, "--") {
				if tok.val == "--rcfile" || tok.val == "--init-file" ||
					strings.HasPrefix(tok.val, "--rcfile=") || strings.HasPrefix(tok.val, "--init-file=") {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = fmt.Sprintf("shell init option %q alters execution context; failing closed", tok.val)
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
				res.failErr = fmt.Sprintf("unrecognized shell option %q; failing closed", tok.val)
				return res
			}
			if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
				flags := tok.val[1:]
				if strings.ContainsRune(flags, 's') {
					res.failCode = DenialSyntaxOpaqueExec
					res.failErr = "shell -s reads commands from stdin; failing closed"
					return res
				}
				if strings.ContainsRune(flags, 'c') {
					if j+1 >= len(tokens) {
						res.failCode = DenialSyntaxOpaqueExec
						res.failErr = "shell -c missing command payload"
						return res
					}
					payloadTok := tokens[j+1]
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
				if strings.HasSuffix(flags, "o") || strings.HasSuffix(flags, "O") {
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("shell option %q missing argument", tok.val)
						return res
					}
					j++
				}
				continue
			}
			if strings.HasPrefix(tok.val, "+") && len(tok.val) > 1 {
				flags := tok.val[1:]
				if strings.HasSuffix(flags, "o") || strings.HasSuffix(flags, "O") {
					j++
				}
				continue
			}
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "POSIX shell positional script execution is opaque"
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "interactive shell invocation without -c is opaque"
		return res

	case "cmd", "cmd.exe":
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

	case "pwsh", "pwsh.exe", "powershell", "powershell.exe":
		res.isWrapper = true
		res.childDialect = DialectPowerShell
		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			low := strings.ToLower(tok.val)
			flagName := low
			colonVal := ""
			hasColon := false
			if colonIdx := strings.IndexByte(low, ':'); colonIdx > 0 {
				flagName = low[:colonIdx]
				colonVal = tok.val[colonIdx+1:]
				hasColon = true
			}
			isPSFlagPrefix := func(name, full, short string) bool {
				if name == short || name == full {
					return true
				}
				return len(name) >= 2 && strings.HasPrefix(full, name) && (short == "" || strings.HasPrefix(name, short) || strings.HasPrefix(full, name))
			}
			takeVal := func() (shellToken, bool) {
				if hasColon {
					return shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)}, colonVal != ""
				}
				if j+1 >= len(tokens) {
					return shellToken{}, false
				}
				j++
				return tokens[j], true
			}

			if flagName == "-file" || flagName == "-f" || (len(flagName) >= 2 && strings.HasPrefix("-file", flagName)) {
				res.failCode = DenialSyntaxOpaqueExec
				res.failErr = "PowerShell -File execution is opaque; failing closed"
				return res
			}
			if flagName == "-workingdirectory" || flagName == "-wd" || (len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)) {
				vtok, ok := takeVal()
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
				vtok, ok := takeVal()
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
			if flagName == "-version" || flagName == "-v" || flagName == "-help" || flagName == "-h" || flagName == "-?" {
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
				if _, ok := takeVal(); !ok {
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("PowerShell option %q missing value", tok.val)
					return res
				}
				continue
			}
			if strings.HasPrefix(flagName, "-") {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("unrecognized PowerShell option %q; failing closed", tok.val)
				return res
			}
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = "PowerShell positional script execution is opaque"
			return res
		}
		res.failCode = DenialSyntaxOpaqueExec
		res.failErr = "interactive PowerShell invocation without -Command/-EncodedCommand is opaque"
		return res

	case "start-process", "saps", "start":
		if dialect == DialectPOSIX && !autoCompat {
			return res
		}
		if dialect == DialectCmd {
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

		res.isWrapper = true
		res.childDialect = DialectPowerShell
		var fileTok *shellToken
		var argToks []shellToken
		var pos []shellToken

		for j := 1; j < len(tokens); j++ {
			tok := tokens[j]
			if !tok.leadQuoted() && strings.HasPrefix(tok.val, "-") && !(strings.HasPrefix(tok.val, "--") && tok.val != "--%" && (len(pos) > 0 || fileTok != nil)) {
				low := strings.ToLower(tok.val)
				flagName := low
				colonVal := ""
				hasColon := false
				if c := strings.IndexByte(low, ':'); c > 0 {
					flagName = low[:c]
					colonVal = tok.val[c+1:]
					hasColon = true
				}
				takeSPVal := func() (shellToken, bool) {
					if hasColon {
						return shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)}, colonVal != ""
					}
					if j+1 >= len(tokens) {
						return shellToken{}, false
					}
					j++
					return tokens[j], true
				}
				switch {
				case flagName == "-filepath" || (len(flagName) >= 3 && strings.HasPrefix("-filepath", flagName)):
					vt, ok := takeSPVal()
					if !ok {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = "Start-Process -FilePath missing value"
						return res
					}
					fileTok = &vt
				case flagName == "-workingdirectory" || flagName == "-wd" || (len(flagName) >= 3 && strings.HasPrefix("-workingdirectory", flagName)):
					vt, ok := takeSPVal()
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
					res.childIndex = ""
					res.childGitDir = ""
					res.childWorkTree = ""
					res.childOverrideToken = ""
					res.childEnv = map[string]trackedEnvValue{}
					res.childIgnoreEnv = true
				default:
					res.failCode = DenialUnsupportedSyntax
					res.failErr = fmt.Sprintf("Start-Process unmodeled option %q; failing closed", tok.val)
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
	return res
}

// Block `crossverify approve` and `crossverify override` (and dynamic subcommands / unknown leading flags)
func evaluateCrossVerifyCommand(tokens []shellToken, cmdIdx int, dialect ShellDialect, autoCompat bool) (ParseResult, bool) {
	exe := exeBaseName(tokens[cmdIdx].val)
	if exe != "crossverify" && exe != "crossverify.exe" {
		return ParseResult{}, false
	}
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  msg,
		}
	}
	sawUnknownFlag := false
	foundSub := false
	for j := cmdIdx + 1; j < len(tokens); j++ {
		argTok := tokens[j]
		if strings.HasPrefix(argTok.val, "-") {
			if argTok.val == "-h" || argTok.val == "--help" || argTok.val == "-v" || argTok.val == "--version" {
				continue
			}
			sawUnknownFlag = true
			continue
		}
		if isTokenDynamic(argTok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(argTok.val, "@") && !argTok.quoted) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify subcommand %q cannot be verified; failing closed", argTok.val)), true
		}
		if strings.EqualFold(argTok.val, "approve") {
			return ParseResult{
				Status:          ParseOKGated,
				Dialect:         dialect,
				ForbiddenCmd:    "crossverify approve",
				UnsupportedCode: DenialSelfApprovalForbidden,
			}, true
		}
		if strings.EqualFold(argTok.val, "override") {
			return ParseResult{
				Status:          ParseOKGated,
				Dialect:         dialect,
				ForbiddenCmd:    "crossverify override",
				UnsupportedCode: DenialSelfApprovalForbidden,
			}, true
		}
		if sawUnknownFlag {
			// Keep scanning remainder in case `approve`/`override` followed a value-bearing unknown flag like `--unknown val approve`.
			for k := j + 1; k < len(tokens); k++ {
				if strings.EqualFold(tokens[k].val, "approve") {
					return ParseResult{
						Status:          ParseOKGated,
						Dialect:         dialect,
						ForbiddenCmd:    "crossverify approve",
						UnsupportedCode: DenialSelfApprovalForbidden,
					}, true
				}
				if strings.EqualFold(tokens[k].val, "override") {
					return ParseResult{
						Status:          ParseOKGated,
						Dialect:         dialect,
						ForbiddenCmd:    "crossverify override",
						UnsupportedCode: DenialSelfApprovalForbidden,
					}, true
				}
			}
			return failUnsupported(DenialUnsupportedSyntax, "crossverify invocation with unknown flags before subcommand; failing closed"), true
		}
		foundSub = true
		break
	}
	if sawUnknownFlag && !foundSub {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify invocation with unknown flags; failing closed"), true
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}, true
}
