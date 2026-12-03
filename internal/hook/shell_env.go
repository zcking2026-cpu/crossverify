package hook

import (
	"fmt"
	"os"
	"regexp"
	"runtime"
	"strings"
)

func hasPowerShellEnvPrefix(key string) bool {
	k := strings.TrimSpace(strings.Trim(key, `"'`))
	low := strings.ToLower(k)
	return strings.HasPrefix(low, "$env:") || strings.HasPrefix(low, "${env:") || strings.HasPrefix(low, "env:")
}

func stripEnvPrefix(key string) string {
	k := strings.TrimSpace(strings.Trim(key, `"'`))
	low := strings.ToLower(k)
	if strings.HasPrefix(low, "${env:") && strings.HasSuffix(k, "}") {
		k = k[len("${env:") : len(k)-1]
		return strings.TrimLeft(k, `/\`)
	}
	if strings.HasPrefix(low, "$env:") {
		k = k[len("$env:"):]
		return strings.TrimLeft(k, `/\`)
	}
	if strings.HasPrefix(low, "env:") {
		k = k[len("env:"):]
		return strings.TrimLeft(k, `/\`)
	}
	return k
}

func copyEnvMap(src map[string]trackedEnvValue) map[string]trackedEnvValue {
	dst := make(map[string]trackedEnvValue, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func lookupTrackedEnv(envMap map[string]trackedEnvValue, name string, caseInsensitive bool) (trackedEnvValue, bool) {
	if v, ok := envMap[name]; ok {
		return v, true
	}
	if caseInsensitive || runtime.GOOS == "windows" {
		for k, v := range envMap {
			if strings.EqualFold(k, name) {
				return v, true
			}
		}
	}
	return trackedEnvValue{}, false
}

func scanLeadingEnvAndCallWithTokens(
	tokens []shellToken,
	dialect ShellDialect,
	autoCompat bool,
	initIndex, initGitDir, initWorkTree string,
	initOverrideToken string,
	initEnv map[string]trackedEnvValue,
	initIgnoreEnv bool,
) (cmdIdx int, indexVal, gitDirVal, workTreeVal string, overrideTokenVal string, segEnv map[string]trackedEnvValue, ignoreProcEnv bool, dynGitEnvErr string, sawDotCall bool) {
	indexVal = initIndex
	gitDirVal = initGitDir
	workTreeVal = initWorkTree
	overrideTokenVal = initOverrideToken
	segEnv = copyEnvMap(initEnv)
	ignoreProcEnv = initIgnoreEnv

	applyEnv := func(name, val string, dyn bool) {
		if dyn && dynGitEnvErr == "" {
			dynGitEnvErr = fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", name)
		}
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
	sawEnvOrCall := false
	sawPSCallOp := false
	for i < len(tokens) {
		tok := tokens[i]
		if (dialect == DialectPOSIX || autoCompat) && !sawEnvOrCall && !tok.quoted && tok.raw == "!" {
			i++
			continue
		}
		if !tok.leadQuoted() && !tok.isBlock && !tok.isParenExpr {
			if (dialect == DialectPowerShell || autoCompat) && (tok.val == "&" || (tok.val == "." && i+1 < len(tokens))) {
				if tok.val == "." {
					sawDotCall = true
				}
				sawEnvOrCall = true
				sawPSCallOp = true
				i++
				continue
			}
			if !sawPSCallOp && (dialect == DialectCmd || autoCompat) && strings.EqualFold(tok.val, "call") {
				sawEnvOrCall = true
				i++
				continue
			}
		}
		if !sawPSCallOp && (dialect == DialectPOSIX || (autoCompat && (dialect != DialectCmd || !tok.hasPctExpand))) && !tok.leadQuoted() && !tok.isBlock && !tok.isParenExpr {
			if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
				sawEnvOrCall = true
				rawName := tok.val[:eq]
				tokCI := runtime.GOOS == "windows" || hasPowerShellEnvPrefix(rawName)
				key := canonicalTrackedEnvKeyWithCase(rawName, tokCI)
				rawVal := tok.val[eq+1:]
				val := unwrapEnvAssignmentValue(rawVal)
				dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
				if canon := canonicalGitEnvKeyWithCase(key, tokCI); canon != "" {
					applyEnv(canon, val, dyn)
				}
				if canon := canonicalDisallowedGitEnvKeyWithCase(key, tokCI); canon != "" && dyn {
					applyEnv(canon, val, true)
				}
				if canon := canonicalOverrideTokenEnvKeyWithCase(key, tokCI); canon != "" {
					if dyn {
						overrideTokenVal = ""
					} else {
						overrideTokenVal = strings.TrimSpace(val)
					}
				}
				if key != "" {
					segEnv[key] = trackedEnvValue{val: val, set: true, dynamic: dyn}
				}
				i++
				continue
			}
		}
		break
	}
	return i, indexVal, gitDirVal, workTreeVal, overrideTokenVal, segEnv, ignoreProcEnv, dynGitEnvErr, sawDotCall
}

func canonicalOverrideTokenEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	if k == "CROSSVERIFY_OVERRIDE_TOKEN" {
		return "CROSSVERIFY_OVERRIDE_TOKEN"
	}
	return ""
}

func canonicalDisallowedGitEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	switch k {
	case "GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES":
		return k
	default:
		return ""
	}
}

func canonicalGitEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	switch k {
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

func canonicalGitEnvKey(key string) string {
	return canonicalGitEnvKeyWithCase(key, true)
}

func isEnvAssignKey(key string) bool {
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

func isPowerShellDollarEnvKey(key string) bool {
	k := strings.TrimSpace(strings.Trim(key, `"'`))
	low := strings.ToLower(k)
	switch {
	case strings.HasPrefix(low, "${env:") && strings.HasSuffix(k, "}"):
		k = k[len("${env:") : len(k)-1]
	case strings.HasPrefix(low, "$env:"):
		k = k[len("$env:"):]
	default:
		return false
	}
	return isEnvAssignKey(k)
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

func isPowerShellNullExpr(raw string) bool {
	return strings.EqualFold(strings.TrimSpace(raw), "$null")
}

func isStaticPowerShellEnvRHS(rawVal string) (string, bool) {
	s := strings.TrimSpace(rawVal)
	if s == "" {
		return "", false
	}
	if s[0] == '\'' {
		var buf strings.Builder
		for i := 1; i < len(s); i++ {
			ch := s[i]
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					buf.WriteByte('\'')
					i++
					continue
				}
				if i == len(s)-1 {
					return buf.String(), true
				}
				return "", false
			}
			buf.WriteByte(ch)
		}
		return "", false
	}
	if s[0] == '"' {
		var buf strings.Builder
		for i := 1; i < len(s); i++ {
			ch := s[i]
			if ch == '`' {
				if i+1 >= len(s) {
					return "", false
				}
				buf.WriteByte(unescapePSChar(s[i+1]))
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				buf.WriteByte('"')
				i++
				continue
			}
			if ch == '$' && (isDollarVarStart(s, i) || (i+1 < len(s) && s[i+1] == '(')) {
				return "", false
			}
			if ch == '"' {
				if i == len(s)-1 {
					return buf.String(), true
				}
				return "", false
			}
			buf.WriteByte(ch)
		}
		return "", false
	}
	if strings.ContainsAny(s, " \t\r\n'\"+$`(){},;|&<>@") {
		return "", false
	}
	return s, true
}

func parsePowerShellDollarEnvAssign(trimmed string) (shellEnvUpdate, bool) {
	low := strings.ToLower(trimmed)
	var eq int
	var lhs string
	if strings.HasPrefix(low, "${env:") {
		closeBrace := strings.IndexByte(trimmed, '}')
		if closeBrace <= len("${env:") {
			return shellEnvUpdate{}, false
		}
		rest := strings.TrimSpace(trimmed[closeBrace+1:])
		if !strings.HasPrefix(rest, "=") {
			return shellEnvUpdate{}, false
		}
		lhs = trimmed[:closeBrace+1]
		eq = strings.IndexByte(trimmed, '=')
	} else if strings.HasPrefix(low, "$env:") {
		eq = strings.IndexByte(trimmed, '=')
		if eq <= len("$env:") {
			return shellEnvUpdate{}, false
		}
		lhs = strings.TrimSpace(trimmed[:eq])
		if !isPowerShellDollarEnvKey(lhs) {
			return shellEnvUpdate{}, false
		}
	} else {
		return shellEnvUpdate{}, false
	}

	rawVal := strings.TrimSpace(trimmed[eq+1:])
	if rawVal == "" || strings.HasPrefix(rawVal, "=") {
		return shellEnvUpdate{}, false
	}
	name := canonicalTrackedEnvKeyWithCase(lhs, true)
	if isPowerShellNullExpr(rawVal) {
		return shellEnvUpdate{name: name, set: false, caseInsensitive: true}, true
	}
	if staticVal, ok := isStaticPowerShellEnvRHS(rawVal); ok {
		return shellEnvUpdate{
			name:            name,
			val:             staticVal,
			set:             true,
			dynamic:         false,
			caseInsensitive: true,
		}, true
	}
	return shellEnvUpdate{
		name:            name,
		val:             unwrapEnvAssignmentValue(rawVal),
		set:             true,
		dynamic:         true,
		caseInsensitive: true,
	}, true
}

var psSetEnvVarRe = regexp.MustCompile(`(?is)^(?:\[void\]\s*|\$null\s*=\s*)?\[(?:system\.)?environment\]::setenvironmentvariable\s*\((.*)\)\s*$`)

func splitCommaSeparatedExprs(inner string) ([]string, bool) {
	var args []string
	var cur strings.Builder
	var quote byte
	parenDepth := 0
	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(inner) && inner[i+1] == '\'' {
					cur.WriteString("''")
					i++
					continue
				}
				cur.WriteByte(ch)
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(inner) {
				cur.WriteByte(ch)
				cur.WriteByte(inner[i+1])
				i++
				continue
			}
			if ch == '"' && i+1 < len(inner) && inner[i+1] == '"' {
				cur.WriteString(`""`)
				i++
				continue
			}
			cur.WriteByte(ch)
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '`' && i+1 < len(inner) {
			cur.WriteByte(ch)
			cur.WriteByte(inner[i+1])
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.WriteByte(ch)
			continue
		}
		if ch == '(' {
			parenDepth++
			cur.WriteByte(ch)
			continue
		}
		if ch == ')' {
			if parenDepth > 0 {
				parenDepth--
			}
			cur.WriteByte(ch)
			continue
		}
		if ch == ',' && parenDepth == 0 {
			args = append(args, strings.TrimSpace(cur.String()))
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if quote != 0 || parenDepth != 0 {
		return nil, false
	}
	args = append(args, strings.TrimSpace(cur.String()))
	return args, true
}

func parseEnvironmentSetEnvVar(trimmed string) ([]shellEnvUpdate, bool) {
	m := psSetEnvVarRe.FindStringSubmatch(trimmed)
	if m == nil {
		return nil, false
	}
	rawArgs, ok := splitCommaSeparatedExprs(m[1])
	if !ok || len(rawArgs) < 2 || len(rawArgs) > 3 {
		return []shellEnvUpdate{{dynamicUnknown: true, caseInsensitive: true}}, true
	}
	nameToks, nCode, _ := tokenizeSegmentForDialect(rawArgs[0], DialectPowerShell, false)
	if nCode != DenialNone || len(nameToks) != 1 || nameToks[0].hasExpand || nameToks[0].hasCmdSub || nameToks[0].val == "" {
		return []shellEnvUpdate{{dynamicUnknown: true, caseInsensitive: true}}, true
	}
	name := canonicalTrackedEnvKeyWithCase(nameToks[0].val, true)
	if len(rawArgs) == 3 {
		tgtToks, tCode, _ := tokenizeSegmentForDialect(rawArgs[2], DialectPowerShell, false)
		if tCode != DenialNone || len(tgtToks) != 1 || tgtToks[0].hasExpand || tgtToks[0].hasCmdSub {
			return []shellEnvUpdate{{name: name, set: true, dynamic: true, caseInsensitive: true}}, true
		}
	}
	if isPowerShellNullExpr(rawArgs[1]) {
		return []shellEnvUpdate{{name: name, set: false, caseInsensitive: true}}, true
	}
	if staticVal, ok := isStaticPowerShellEnvRHS(rawArgs[1]); ok {
		return []shellEnvUpdate{{
			name:            name,
			val:             staticVal,
			set:             true,
			dynamic:         false,
			caseInsensitive: true,
		}}, true
	}
	return []shellEnvUpdate{{name: name, set: true, dynamic: true, caseInsensitive: true}}, true
}

func parsePowerShellProviderEnvKey(raw string) (stripped string, isEnvProvider bool, isDynamic bool) {
	s := strings.TrimSpace(raw)
	low := strings.ToLower(s)
	if strings.HasPrefix(low, "env:") || strings.HasPrefix(low, "$env:") || strings.HasPrefix(low, "${env:") {
		if strings.ContainsRune(s, '$') && !strings.HasPrefix(low, "$env:") && !strings.HasPrefix(low, "${env:") {
			return "", true, true
		}
		if strings.HasPrefix(low, "$env:") && strings.Contains(s[len("$env:"):], "$") {
			return "", true, true
		}
		return stripEnvPrefix(s), true, false
	}
	return "", false, false
}

// stripPSAssignPrefixForEnv removes a leading PowerShell scalar assignment prefix
// (e.g. `$x = Set-Item Env:... -PassThru` or `[void](...)`) so inner env mutations
// remain visible even when their return value is captured or discarded.
func stripPSAssignPrefixForEnv(trimmed string) string {
	s := strings.TrimSpace(trimmed)
	for {
		if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
			if closeIdx, code, _ := consumeBalancedParen(s, 0, DialectPowerShell); code == DenialNone && closeIdx == len(s)-1 {
				s = strings.TrimSpace(s[1 : len(s)-1])
				continue
			}
		}
		if len(s) >= 6 && strings.EqualFold(s[:6], "[void]") {
			s = strings.TrimSpace(s[6:])
			continue
		}
		if strings.HasPrefix(s, "$") && !hasPowerShellEnvPrefix(s) {
			i := 1
			if i < len(s) && s[i] == '{' {
				end := strings.IndexByte(s[i+1:], '}')
				if end > 0 && isEnvAssignKey(s[i+1:i+1+end]) {
					i = i + 1 + end + 1
				} else {
					break
				}
			} else {
				nameStart := i
				for i < len(s) && isIdentContByte(s[i]) {
					i++
				}
				if i == nameStart || !isEnvAssignKey(s[nameStart:i]) {
					break
				}
			}
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			if i < len(s) && s[i] == '=' && (i+1 >= len(s) || s[i+1] != '=') {
				rhs := strings.TrimSpace(s[i+1:])
				if rhs != "" {
					return rhs
				}
			}
		}
		break
	}
	return s
}

// parseStandaloneEnvUpdatesForDialect detects shell-level environment assignments or removals
// across PowerShell, POSIX, and cmd syntaxes.
func parseStandaloneEnvUpdatesForDialect(seg string, dialect ShellDialect, autoCompat bool) ([]shellEnvUpdate, bool) {
	trimmed := strings.TrimSpace(seg)
	if trimmed == "" {
		return nil, false
	}

	psCandidate := trimmed
	if dialect == DialectPowerShell || autoCompat {
		if upd, ok := parsePowerShellDollarEnvAssign(trimmed); ok {
			return []shellEnvUpdate{upd}, true
		}
		psCandidate = stripPSAssignPrefixForEnv(trimmed)
		if upds, ok := parseEnvironmentSetEnvVar(psCandidate); ok {
			return upds, true
		}
	}

	tokDialect := dialect
	if tokDialect == "" || tokDialect == DialectAuto {
		tokDialect = DialectPOSIX
	}
	tokens, code, _ := tokenizeSegmentForDialect(trimmed, tokDialect, autoCompat)
	if code != DenialNone || len(tokens) == 0 {
		return nil, false
	}

	var updates []shellEnvUpdate
	cmd := strings.ToLower(tokens[0].val)

	if dialect == DialectPOSIX || autoCompat {
		switch cmd {
		case "export":
			for _, tok := range tokens[1:] {
				if eq := strings.IndexByte(tok.val, '='); eq > 0 && isEnvAssignKey(tok.val[:eq]) {
					rawVal := tok.val[eq+1:]
					ci := runtime.GOOS == "windows"
					updates = append(updates, shellEnvUpdate{
						name:            canonicalTrackedEnvKeyWithCase(tok.val[:eq], ci),
						val:             unwrapEnvAssignmentValue(rawVal),
						set:             true,
						dynamic:         tok.hasExpand || tok.hasCmdSub || valueHasDynamicExpansion(rawVal),
						caseInsensitive: ci,
					})
				}
			}
			return updates, len(updates) > 0
		case "unset":
			for _, tok := range tokens[1:] {
				if isEnvAssignKey(tok.val) {
					ci := runtime.GOOS == "windows"
					updates = append(updates, shellEnvUpdate{
						name:            canonicalTrackedEnvKeyWithCase(tok.val, ci),
						set:             false,
						caseInsensitive: ci,
					})
				}
			}
			return updates, len(updates) > 0
		}
	}

	if (dialect == DialectCmd || autoCompat) && !tokens[0].quoted && cmd == "set" {
		if len(tokens) >= 2 {
			rawRest := strings.TrimSpace(trimmed[len(tokens[0].val):])
			if eq := strings.IndexByte(tokens[1].val, '='); eq > 0 && isEnvAssignKey(tokens[1].val[:eq]) {
				name := canonicalTrackedEnvKeyWithCase(tokens[1].val[:eq], true)
				rawVal := tokens[1].val[eq+1:]
				if len(tokens) > 2 {
					if rawEq := strings.IndexByte(rawRest, '='); rawEq > 0 {
						rawVal = rawRest[rawEq+1:]
					}
				}
				return []shellEnvUpdate{{
					name:            name,
					val:             unwrapEnvAssignmentValue(rawVal),
					set:             true,
					dynamic:         tokens[1].hasExpand || valueHasDynamicExpansionForDialect(rawVal, DialectCmd),
					caseInsensitive: true,
				}}, true
			}
		}
		return nil, false
	}

	if dialect == DialectPowerShell || autoCompat {
		psToks, psCode, _ := tokenizeSegmentForDialect(psCandidate, DialectPowerShell, false)
		if psCode == DenialNone && len(psToks) > 0 && (psCandidate != trimmed || !psToks[0].quoted) {
			psCmd := strings.ToLower(psToks[0].val)
			switch psCmd {
			case "set-item", "si", "new-item", "ni":
				var pathTok *shellToken
				var nameTok *shellToken
				var valTok *shellToken
				var pos []shellToken
				for k := 1; k < len(psToks); k++ {
					t := psToks[k]
					if !t.leadQuoted() && strings.HasPrefix(t.val, "-") {
						low := strings.ToLower(t.val)
						flagName := low
						colonVal := ""
						hasColon := false
						if ci := strings.IndexByte(t.val, ':'); ci > 0 {
							flagName = strings.ToLower(t.val[:ci])
							colonVal = t.val[ci+1:]
							hasColon = true
						}
						takeArg := func() (shellToken, bool) {
							if hasColon {
								rawAfterColon := colonVal
								if rawCi := strings.IndexByte(t.raw, ':'); rawCi > 0 {
									rawAfterColon = t.raw[rawCi+1:]
								}
								return shellToken{val: colonVal, raw: rawAfterColon, hasExpand: valueHasDynamicExpansion(colonVal)}, true
							}
							if k+1 >= len(psToks) {
								return shellToken{}, false
							}
							k++
							return psToks[k], true
						}
						switch flagName {
						case "-path", "-literalpath", "-lp", "-pspath":
							if v, ok := takeArg(); ok {
								pathTok = &v
							}
						case "-name":
							if v, ok := takeArg(); ok {
								nameTok = &v
							}
						case "-value", "-v":
							if v, ok := takeArg(); ok {
								valTok = &v
							}
						case "-itemtype", "-type", "-erroraction", "-ea", "-warningaction", "-credential", "-confirm", "-whatif":
							if !hasColon && (flagName == "-itemtype" || flagName == "-type" || flagName == "-erroraction" || flagName == "-ea" || flagName == "-warningaction" || flagName == "-credential") && k+1 < len(psToks) {
								k++
							}
						case "-force", "-passthru":
						}
						continue
					}
					pos = append(pos, t)
				}
				if pathTok == nil && len(pos) > 0 {
					pathTok = &pos[0]
					pos = pos[1:]
				}
				if valTok == nil && len(pos) > 0 {
					valTok = &pos[0]
				}
				if pathTok == nil {
					return nil, false
				}
				targetPath := pathTok.val
				if nameTok != nil && strings.EqualFold(strings.TrimRight(strings.ToLower(targetPath), `/\`), "env:") {
					targetPath = "Env:" + nameTok.val
				}
				stripped, isEnvProv, isDynPath := parsePowerShellProviderEnvKey(targetPath)
				if !isEnvProv {
					// If canonical env key matches directly without Env: (legacy compatibility), allow only if static
					if canonicalGitEnvKeyWithCase(targetPath, true) == "" &&
						canonicalGitConfigEnvKeyWithCase(targetPath, true) == "" &&
						canonicalOverrideTokenEnvKeyWithCase(targetPath, true) == "" {
						return nil, false
					}
					stripped = stripEnvPrefix(targetPath)
				}
				if isDynPath || pathTok.hasExpand || pathTok.hasCmdSub || (nameTok != nil && (nameTok.hasExpand || nameTok.hasCmdSub)) {
					return []shellEnvUpdate{{dynamicUnknown: true, caseInsensitive: true}}, true
				}
				key := canonicalTrackedEnvKeyWithCase(stripped, true)
				if valTok == nil {
					if psCmd == "new-item" || psCmd == "ni" {
						return []shellEnvUpdate{{name: key, val: "", set: true, caseInsensitive: true}}, true
					}
					return nil, false
				}
				if isPowerShellNullExpr(valTok.raw) || isPowerShellNullExpr(valTok.val) {
					return []shellEnvUpdate{{name: key, set: false, caseInsensitive: true}}, true
				}
				rawExpr := valTok.raw
				if rawExpr == "" {
					rawExpr = valTok.val
				}
				if staticVal, ok := isStaticPowerShellEnvRHS(rawExpr); ok && len(pos) <= 1 && !valTok.hasExpand && !valTok.hasCmdSub && !valTok.isParenExpr {
					return []shellEnvUpdate{{
						name:            key,
						val:             staticVal,
						set:             true,
						dynamic:         false,
						caseInsensitive: true,
					}}, true
				}
				return []shellEnvUpdate{{
					name:            key,
					val:             valTok.val,
					set:             true,
					dynamic:         true,
					caseInsensitive: true,
				}}, true

			case "remove-item", "ri", "clear-item", "cli", "del", "rm", "erase":
				var pathToks []shellToken
				for k := 1; k < len(psToks); k++ {
					t := psToks[k]
					if !t.leadQuoted() && strings.HasPrefix(t.val, "-") {
						low := strings.ToLower(t.val)
						flagName := low
						colonVal := ""
						hasColon := false
						if ci := strings.IndexByte(t.val, ':'); ci > 0 {
							flagName = strings.ToLower(t.val[:ci])
							colonVal = t.val[ci+1:]
							hasColon = true
						}
						switch flagName {
						case "-path", "-literalpath", "-lp", "-pspath":
							if hasColon {
								pathToks = append(pathToks, shellToken{val: colonVal, hasExpand: valueHasDynamicExpansion(colonVal)})
							} else if k+1 < len(psToks) {
								k++
								pathToks = append(pathToks, psToks[k])
							}
						case "-erroraction", "-ea", "-include", "-exclude", "-filter", "-credential":
							if !hasColon && k+1 < len(psToks) {
								k++
							}
						}
						continue
					}
					pathToks = append(pathToks, t)
				}
				flatPaths, ok := flattenStartProcessArgs(pathToks)
				if !ok {
					flatPaths = pathToks
				}
				var remUpdates []shellEnvUpdate
				for _, pt := range flatPaths {
					stripped, isEnvProv, isDynPath := parsePowerShellProviderEnvKey(pt.val)
					if !isEnvProv {
						if canonicalGitEnvKeyWithCase(pt.val, true) == "" &&
							canonicalGitConfigEnvKeyWithCase(pt.val, true) == "" &&
							canonicalOverrideTokenEnvKeyWithCase(pt.val, true) == "" {
							continue
						}
						stripped = stripEnvPrefix(pt.val)
					}
					if isDynPath || pt.hasExpand || pt.hasCmdSub {
						remUpdates = append(remUpdates, shellEnvUpdate{dynamicUnknown: true, caseInsensitive: true})
						continue
					}
					remUpdates = append(remUpdates, shellEnvUpdate{
						name:            canonicalTrackedEnvKeyWithCase(stripped, true),
						set:             false,
						caseInsensitive: true,
					})
				}
				if len(remUpdates) > 0 {
					return remUpdates, true
				}
				return nil, false
			}
		}
	}

	if dialect == DialectPOSIX || autoCompat {
		allAssign := true
		for _, tok := range tokens {
			if tok.leadQuoted() {
				allAssign = false
				break
			}
			eq := strings.IndexByte(tok.val, '=')
			if eq <= 0 || !isEnvAssignKey(tok.val[:eq]) {
				allAssign = false
				break
			}
			rawName := tok.val[:eq]
			ci := runtime.GOOS == "windows" || hasPowerShellEnvPrefix(rawName)
			rawVal := tok.val[eq+1:]
			updates = append(updates, shellEnvUpdate{
				name:            canonicalTrackedEnvKeyWithCase(rawName, ci),
				val:             unwrapEnvAssignmentValue(rawVal),
				set:             true,
				dynamic:         tok.hasExpand || tok.hasCmdSub || valueHasDynamicExpansion(rawVal),
				caseInsensitive: ci,
			})
		}
		if allAssign && len(updates) > 0 {
			return updates, true
		}
	}
	return nil, false
}

func parseStandaloneEnvUpdates(seg string) ([]shellEnvUpdate, bool) {
	return parseStandaloneEnvUpdatesForDialect(seg, DialectPOSIX, true)
}

func resolveConfigEnvSpec(specArg string, segEnv map[string]trackedEnvValue, ignoreProcEnv bool, caseInsensitive bool) (override string, ok bool, errMsg string) {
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
	if b, tracked := lookupTrackedEnv(segEnv, envName, caseInsensitive); tracked {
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
	if isTrackedGitConfigOverride(kv) {
		return kv, true, ""
	}
	return "", false, ""
}

func canonicalGitConfigEnvKeyWithCase(key string, caseInsensitive bool) string {
	k := stripEnvPrefix(key)
	if caseInsensitive || hasPowerShellEnvPrefix(key) {
		k = strings.ToUpper(k)
	}
	switch k {
	case "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM",
		"GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_COUNT",
		"HOME", "XDG_CONFIG_HOME", "USERPROFILE", "HOMEDRIVE", "HOMEPATH":
		return k
	}
	if strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
		return k
	}
	return ""
}

func canonicalGitConfigEnvKey(key string) string {
	return canonicalGitConfigEnvKeyWithCase(key, runtime.GOOS == "windows")
}

func canonicalTrackedEnvKeyWithCase(key string, caseInsensitive bool) string {
	stripped := stripEnvPrefix(key)
	if canon := canonicalGitConfigEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if canon := canonicalGitEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if canon := canonicalDisallowedGitEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if canon := canonicalOverrideTokenEnvKeyWithCase(key, caseInsensitive); canon != "" {
		return canon
	}
	if caseInsensitive {
		return strings.ToUpper(stripped)
	}
	return stripped
}

func canonicalTrackedEnvKey(key string) string {
	return canonicalTrackedEnvKeyWithCase(key, runtime.GOOS == "windows")
}

func isGitConfigEnvKey(key string) bool {
	return canonicalGitConfigEnvKeyWithCase(key, runtime.GOOS == "windows") != ""
}

func extractGitConfigEnvState(segEnv map[string]trackedEnvValue, caseInsensitive bool) (overrides map[string]string, unsets map[string]bool, errMsg string) {
	for rawKey, b := range segEnv {
		up := canonicalGitConfigEnvKeyWithCase(rawKey, caseInsensitive || runtime.GOOS == "windows")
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

func segEnvHasAliasConfig(segEnv map[string]trackedEnvValue) bool {
	for rawKey, b := range segEnv {
		if !b.set || b.dynamic {
			continue
		}
		up := strings.ToUpper(stripEnvPrefix(rawKey))
		if strings.HasPrefix(up, "GIT_CONFIG_KEY_") {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(b.val)), "alias.") {
				return true
			}
		}
		if up == "GIT_CONFIG_PARAMETERS" {
			if strings.Contains(strings.ToLower(b.val), "alias.") {
				return true
			}
		}
	}
	return false
}

func segEnvHasDynamicGitEnv(segEnv map[string]trackedEnvValue, caseInsensitive bool) string {
	for rawKey, b := range segEnv {
		canon := canonicalGitEnvKeyWithCase(rawKey, caseInsensitive || runtime.GOOS == "windows")
		if canon == "" {
			canon = canonicalDisallowedGitEnvKeyWithCase(rawKey, caseInsensitive || runtime.GOOS == "windows")
		}
		if canon != "" && b.set && b.dynamic {
			return fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", canon)
		}
	}
	return ""
}

func segEnvHasDisallowedGitEnv(segEnv map[string]trackedEnvValue, ignoreProcEnv bool, caseInsensitive bool) string {
	disallowed := []string{
		"GIT_COMMON_DIR",
		"GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES",
	}
	trackedSet := map[string]trackedEnvValue{}
	for rawKey, b := range segEnv {
		canon := canonicalDisallowedGitEnvKeyWithCase(rawKey, caseInsensitive || runtime.GOOS == "windows")
		if canon == "" {
			continue
		}
		trackedSet[canon] = b
		if b.set && (b.dynamic || strings.TrimSpace(b.val) != "") {
			return fmt.Sprintf("CrossVerify gate: %s override is not permitted on gated Git operations; failing closed.", canon)
		}
	}
	if ignoreProcEnv {
		return ""
	}
	for _, k := range disallowed {
		if b, tracked := trackedSet[k]; tracked && !b.set {
			continue
		}
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return fmt.Sprintf("CrossVerify gate: %s environment override is not permitted on gated Git operations; failing closed.", k)
		}
	}
	return ""
}
