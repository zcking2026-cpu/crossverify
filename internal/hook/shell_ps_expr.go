package hook

import "strings"

func hasPSInlineAssignPrefix(s string) (int, bool) {
	if !strings.HasPrefix(s, "$") || hasPowerShellEnvPrefix(s) {
		return 0, false
	}
	eq := strings.IndexByte(s, '=')
	if eq <= 1 {
		return 0, false
	}
	lhsName := s[1:eq]
	if strings.HasPrefix(lhsName, "{") && strings.HasSuffix(lhsName, "}") {
		lhsName = lhsName[1 : len(lhsName)-1]
	}
	if lhsName == "" || !isEnvAssignKey(lhsName) {
		return 0, false
	}
	return eq + 1, true
}

func isSafePSExprOperandGroup(s string, allowComma bool) bool {
	if s == "" {
		return false
	}
	if !allowComma {
		return isSafePSCompositeToken(s, true)
	}
	start := 0
	var quote byte
	parenDepth := 0
	bracketDepth := 0
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone {
					return false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '(' {
			parenDepth++
			continue
		}
		if ch == ')' && parenDepth > 0 {
			parenDepth--
			continue
		}
		if ch == '[' {
			bracketDepth++
			continue
		}
		if ch == ']' && bracketDepth > 0 {
			bracketDepth--
			continue
		}
		if ch == ',' && parenDepth == 0 && bracketDepth == 0 {
			part := strings.TrimSpace(s[start:i])
			if part == "" || !isSafePSCompositeToken(part, true) {
				return false
			}
			start = i + 1
		}
	}
	lastPart := strings.TrimSpace(s[start:])
	return lastPart != "" && isSafePSCompositeToken(lastPart, true)
}

func isSafePSExprRootPrefix(s string, rootStart int, exprMode, allowInlineAssign, allowComma bool) bool {
	if rootStart == 0 {
		return true
	}
	if !exprMode || rootStart < 0 || rootStart > len(s) {
		return false
	}
	before := s[:rootStart]
	if allowInlineAssign {
		if rhsOff, ok := hasPSInlineAssignPrefix(before); ok {
			before = before[rhsOff:]
			if before == "" {
				return true
			}
		}
	}
	if before == "-" || before == "+" || before == "!" {
		return true
	}
	last := before[len(before)-1]
	isArith := last == '+' || last == '-' || last == '*' || last == '/' || last == '%'
	if !isArith && !(allowComma && last == ',') {
		return false
	}
	left := before[:len(before)-1]
	if left == "" {
		return last == '+' || last == '-' || last == '!'
	}
	return isSafePSExprOperandGroup(left, allowComma)
}

func findPSOpenDelim(s string, closeIdx int) (int, bool) {
	if closeIdx < 0 || closeIdx >= len(s) {
		return -1, false
	}
	type delimEntry struct {
		ch  byte
		idx int
	}
	var stack []delimEntry
	var quote byte
	quoteStart := -1
	for i := 0; i <= closeIdx; i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					if i == closeIdx {
						return quoteStart, true
					}
					quote = 0
					quoteStart = -1
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone || endIdx > closeIdx {
					return -1, false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				if i == closeIdx {
					return quoteStart, true
				}
				quote = 0
				quoteStart = -1
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			quoteStart = i
			continue
		}
		if ch == '`' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '[' || ch == '(' || ch == '{' {
			stack = append(stack, delimEntry{ch: ch, idx: i})
			continue
		}
		if ch == ']' || ch == ')' || ch == '}' {
			if len(stack) == 0 {
				return -1, false
			}
			top := stack[len(stack)-1]
			want := byte('[')
			if ch == ')' {
				want = '('
			} else if ch == '}' {
				want = '{'
			}
			if top.ch != want {
				return -1, false
			}
			stack = stack[:len(stack)-1]
			if i == closeIdx {
				return top.idx, true
			}
		}
	}
	return -1, false
}

func hasValidPSStaticTypePrefix(s string, typeEnd int, exprMode, allowInlineAssign, allowComma bool) bool {
	if !exprMode || typeEnd <= 0 || s[typeEnd-1] != ']' {
		return false
	}
	openBr, ok := findPSOpenDelim(s, typeEnd-1)
	if !ok || openBr+1 >= typeEnd-1 {
		return false
	}
	inner := s[openBr+1 : typeEnd-1]
	if strings.ContainsAny(inner, "$();&|<>\"'") {
		return false
	}
	return isSafePSExprRootPrefix(s, openBr, exprMode, allowInlineAssign, allowComma)
}

func hasValidPSMemberReceiverWithDepth(s string, dotIdx int, exprMode, allowInlineAssign, allowComma bool, chainDepth, verifiedParenEnd int) bool {
	if chainDepth > maxParenDepth {
		return false
	}
	pos := dotIdx
	for pos > 0 {
		ch := s[pos-1]
		switch ch {
		case '"', '\'':
			openQ, ok := findPSOpenDelim(s, pos-1)
			return ok && isSafePSExprRootPrefix(s, openQ, exprMode, allowInlineAssign, allowComma)
		case '}':
			openBrace, ok := findPSOpenDelim(s, pos-1)
			return ok && openBrace >= 1 && s[openBrace-1] == '$' && isSafePSExprRootPrefix(s, openBrace-1, exprMode, allowInlineAssign, allowComma)
		case ']':
			openBr, ok := findPSOpenDelim(s, pos-1)
			if !ok || openBr+1 >= pos-1 {
				return false
			}
			if exprMode && isSafePSExprRootPrefix(s, openBr, true, allowInlineAssign, allowComma) {
				inner := s[openBr+1 : pos-1]
				return !strings.ContainsAny(inner, "$();&|<>\"'")
			}
			if openBr == 0 {
				return false
			}
			pos = openBr
			continue
		case ')':
			if verifiedParenEnd >= 0 && pos-1 == verifiedParenEnd {
				return true
			}
			openParen, ok := findPSOpenDelim(s, pos-1)
			if !ok {
				return false
			}
			if openParen == 0 {
				return true
			}
			prev := s[openParen-1]
			if prev == '$' || prev == '@' {
				return isSafePSExprRootPrefix(s, openParen-1, exprMode, allowInlineAssign, allowComma)
			}
			if exprMode && isSafePSExprRootPrefix(s, openParen, true, allowInlineAssign, allowComma) {
				return true
			}
			return isPowerShellMethodCallPrefixWithDepth(s[:openParen], exprMode, allowInlineAssign, allowComma, chainDepth+1, verifiedParenEnd)
		default:
			if !isIdentContByte(ch) {
				return false
			}
			identStart := pos
			for identStart > 0 && isIdentContByte(s[identStart-1]) {
				identStart--
			}
			if identStart > 0 && s[identStart-1] == '$' {
				return isSafePSExprRootPrefix(s, identStart-1, exprMode, allowInlineAssign, allowComma)
			}
			if identStart >= 2 && s[identStart-2:identStart] == "::" {
				return hasValidPSStaticTypePrefix(s, identStart-2, exprMode, allowInlineAssign, allowComma)
			}
			if identStart >= 2 && s[identStart-1] == ':' {
				scopeEnd := identStart - 1
				scopeStart := scopeEnd
				for scopeStart > 0 && isIdentContByte(s[scopeStart-1]) {
					scopeStart--
				}
				if scopeStart > 0 && s[scopeStart-1] == '$' && isSafePSExprRootPrefix(s, scopeStart-1, exprMode, allowInlineAssign, allowComma) {
					scope := strings.ToLower(s[scopeStart:scopeEnd])
					return scope == "env" || scope == "global" || scope == "script" || scope == "local" || scope == "private"
				}
				return false
			}
			if identStart > 0 && s[identStart-1] == '.' {
				if identStart >= 2 && s[identStart-2] == '.' {
					return false
				}
				pos = identStart - 1
				continue
			}
			return false
		}
	}
	return false
}

// isPowerShellMethodCallPrefixWithDepth returns true ONLY when prefix ends with a valid
// PowerShell member (.Method) or static (::Method) method access (optionally
// followed by generic type arguments [TypeArg,...]), anchored on a valid receiver
// permitted by the active PowerShell mode (expression mode vs command argument mode).
func isPowerShellMethodCallPrefixWithDepth(prefix string, exprMode, allowInlineAssign, allowComma bool, chainDepth, verifiedParenEnd int) bool {
	if prefix == "" || chainDepth > maxParenDepth {
		return false
	}
	end := len(prefix)
	if prefix[end-1] == ']' {
		if !exprMode {
			return false
		}
		openBr, ok := findPSOpenDelim(prefix, end-1)
		if !ok || openBr+1 >= end-1 {
			return false
		}
		typeArgs := prefix[openBr+1 : end-1]
		if strings.ContainsAny(typeArgs, "$();&|<>\"'") {
			return false
		}
		first := typeArgs[0]
		if !isIdentStartByte(first) {
			return false
		}
		end = openBr
	}
	if end <= 0 {
		return false
	}
	identStart := end
	for identStart > 0 && isIdentContByte(prefix[identStart-1]) {
		identStart--
	}
	if identStart == end || !isIdentStartByte(prefix[identStart]) {
		return false
	}
	if identStart >= 2 && prefix[identStart-2:identStart] == "::" {
		return hasValidPSStaticTypePrefix(prefix, identStart-2, exprMode, allowInlineAssign, allowComma)
	}
	if identStart >= 1 && prefix[identStart-1] == '.' {
		if identStart >= 2 && prefix[identStart-2] == '.' {
			return false
		}
		return hasValidPSMemberReceiverWithDepth(prefix, identStart-1, exprMode, allowInlineAssign, allowComma, chainDepth, verifiedParenEnd)
	}
	return false
}

type psTokenMode int

const (
	psModeDefault psTokenMode = iota
	psModeAssignRHS
	psModeMethodArgs
)

type psExprContextTracker struct {
	psMode        psTokenMode
	isAssign      bool
	valid         bool
	expectOperand bool
	parenDepth    int
}

func newPSExprContextTracker(psMode psTokenMode, parenDepth int) psExprContextTracker {
	return psExprContextTracker{
		psMode:        psMode,
		valid:         true,
		expectOperand: true,
		parenDepth:    parenDepth,
	}
}

func (tr *psExprContextTracker) onToken(tokens []shellToken) {
	if tr.psMode == psModeMethodArgs {
		return
	}
	n := len(tokens)
	if n == 0 {
		return
	}
	if tr.psMode == psModeAssignRHS {
		tr.valid, tr.expectOperand = stepPSSafeExprState(tokens[n-1], tr.valid, tr.expectOperand)
		return
	}
	// psModeDefault
	if n == 1 {
		if _, rhsRawFirst, ok := extractPSScalarAssignPrefix(tokens); ok {
			tr.isAssign = true
			tr.valid = true
			tr.expectOperand = true
			if rhsRawFirst != "" {
				firstToks, code, _ := tokenizeSegmentForDialectWithDepth(rhsRawFirst, DialectPowerShell, false, psModeAssignRHS, tr.parenDepth+1)
				if code != DenialNone {
					tr.valid = false
					tr.expectOperand = false
					return
				}
				for _, ft := range firstToks {
					tr.valid, tr.expectOperand = stepPSSafeExprState(ft, tr.valid, tr.expectOperand)
				}
			}
			return
		}
		tr.valid, tr.expectOperand = stepPSSafeExprState(tokens[0], tr.valid, tr.expectOperand)
		return
	}
	if n == 2 && !tr.isAssign {
		if rhsIdx, _, ok := extractPSScalarAssignPrefix(tokens); ok && rhsIdx == 2 {
			tr.isAssign = true
			tr.valid = true
			tr.expectOperand = true
			return
		}
	}
	tr.valid, tr.expectOperand = stepPSSafeExprState(tokens[n-1], tr.valid, tr.expectOperand)
}

func (tr *psExprContextTracker) query(numTokens int) (exprMode, allowInlineAssign, allowComma bool) {
	switch tr.psMode {
	case psModeMethodArgs:
		return true, false, true
	case psModeAssignRHS:
		if numTokens == 0 {
			return true, false, true
		}
		if tr.valid && tr.expectOperand {
			return true, false, true
		}
		return false, false, false
	}
	if numTokens == 0 {
		return true, true, false
	}
	if tr.isAssign {
		if tr.valid && tr.expectOperand {
			return true, false, true
		}
		return false, false, false
	}
	if tr.valid && tr.expectOperand {
		return true, false, false
	}
	return false, false, false
}

var psExprOperators = map[string]bool{
	"+": true, "-": true, "*": true, "/": true, "%": true, ",": true,
	"-eq": true, "-ne": true, "-gt": true, "-ge": true, "-lt": true, "-le": true,
	"-ceq": true, "-cne": true, "-cgt": true, "-cge": true, "-clt": true, "-cle": true,
	"-ieq": true, "-ine": true, "-igt": true, "-ige": true, "-ilt": true, "-ile": true,
	"-and": true, "-or": true, "-xor": true, "-band": true, "-bor": true, "-bxor": true,
	"-like": true, "-notlike": true, "-clike": true, "-ilike": true, "-cnotlike": true, "-inotlike": true,
	"-match": true, "-notmatch": true, "-cmatch": true, "-imatch": true, "-cnotmatch": true, "-inotmatch": true,
	"-replace": true, "-creplace": true, "-ireplace": true,
	"-split": true, "-csplit": true, "-isplit": true, "-join": true,
	"-contains": true, "-notcontains": true, "-ccontains": true, "-icontains": true,
	"-in": true, "-notin": true, "-cin": true, "-iin": true, "-cnotin": true, "-inotin": true,
	"-is": true, "-isnot": true, "-as": true, "-f": true, "-shl": true, "-shr": true,
}

func isPSNumberLiteral(s string) bool {
	if s == "" {
		return false
	}
	if s[0] == '-' || s[0] == '+' {
		s = s[1:]
		if s == "" {
			return false
		}
	}
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		hex := s[2:]
		for i := 0; i < len(hex); i++ {
			c := hex[i]
			if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
				return false
			}
		}
		return true
	}
	sawDigit := false
	sawDot := false
	sawExp := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= '0' && c <= '9' {
			sawDigit = true
			continue
		}
		if c == '.' && !sawDot && !sawExp {
			sawDot = true
			continue
		}
		if (c == 'e' || c == 'E') && sawDigit && !sawExp {
			sawExp = true
			if i+1 < len(s) && (s[i+1] == '+' || s[i+1] == '-') {
				i++
			}
			sawDigit = false
			continue
		}
		return false
	}
	return sawDigit
}

func isSafePSQuotedLiteral(raw string, allowScannedCmdSub bool) bool {
	s := strings.TrimSpace(raw)
	if len(s) < 2 {
		return false
	}
	if s[0] == '\'' {
		for i := 1; i < len(s); i++ {
			if s[i] == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				return i == len(s)-1
			}
		}
		return false
	}
	if s[0] == '"' {
		for i := 1; i < len(s); i++ {
			if s[i] == '`' {
				if i+1 >= len(s) {
					return false
				}
				i++
				continue
			}
			if s[i] == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if s[i] == '$' && i+1 < len(s) && s[i+1] == '(' {
				if !allowScannedCmdSub {
					return false
				}
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone {
					return false
				}
				i = endIdx
				continue
			}
			if s[i] == '"' {
				return i == len(s)-1
			}
		}
		return false
	}
	return false
}

func isSafePSSubExprToken(raw string) bool {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	if strings.HasPrefix(s, "$(") || strings.HasPrefix(s, "@(") {
		endIdx, c, _ := consumeBalancedParen(s, 1, DialectPowerShell)
		return c == DenialNone && endIdx == len(s)-1
	}
	if strings.HasPrefix(s, "(") {
		endIdx, c, _ := consumeBalancedParen(s, 0, DialectPowerShell)
		return c == DenialNone && endIdx == len(s)-1
	}
	return false
}

func isSafePSVarName(v string, allowScannedParen bool) bool {
	if len(v) < 2 || v[0] != '$' {
		return false
	}
	pos := 1
	if v[1] == '{' {
		closeBrace := strings.IndexByte(v[2:], '}')
		if closeBrace <= 0 {
			return false
		}
		inner := v[2 : 2+closeBrace]
		if strings.ContainsAny(inner, "$(){};&|<>\"'`+-*/%") {
			return false
		}
		pos = 2 + closeBrace + 1
	} else {
		identStart := pos
		for pos < len(v) && isIdentContByte(v[pos]) {
			pos++
		}
		if pos == identStart {
			return false
		}
		if pos < len(v) && v[pos] == ':' {
			scope := strings.ToLower(v[identStart:pos])
			if scope != "env" && scope != "global" && scope != "script" && scope != "local" && scope != "private" {
				return false
			}
			pos++
			nameStart := pos
			for pos < len(v) && isIdentContByte(v[pos]) {
				pos++
			}
			if pos == nameStart {
				return false
			}
		}
	}
	for pos < len(v) {
		switch v[pos] {
		case '.':
			pos++
			propStart := pos
			for pos < len(v) && isIdentContByte(v[pos]) {
				pos++
			}
			if pos == propStart {
				return false
			}
		case '[':
			if pos+1 >= len(v) {
				return false
			}
			bracketDepth := 1
			var quote byte
			i := pos + 1
			for ; i < len(v); i++ {
				ch := v[i]
				if quote != 0 {
					if quote == '\'' {
						if ch == '\'' && i+1 < len(v) && v[i+1] == '\'' {
							i++
							continue
						}
						if ch == '\'' {
							quote = 0
						}
						continue
					}
					if ch == '`' {
						if i+1 >= len(v) {
							return false
						}
						i++
						continue
					}
					if ch == '"' && i+1 < len(v) && v[i+1] == '"' {
						i++
						continue
					}
					if ch == '$' && i+1 < len(v) && v[i+1] == '(' {
						if !allowScannedParen {
							return false
						}
						endIdx, c, _ := consumeBalancedParen(v, i+1, DialectPowerShell)
						if c != DenialNone {
							return false
						}
						i = endIdx
						continue
					}
					if ch == '"' {
						quote = 0
					}
					continue
				}
				if ch == '\'' || ch == '"' {
					quote = ch
					continue
				}
				if (ch == '$' || ch == '@') && i+1 < len(v) && v[i+1] == '(' {
					if !allowScannedParen {
						return false
					}
					endIdx, c, _ := consumeBalancedParen(v, i+1, DialectPowerShell)
					if c != DenialNone {
						return false
					}
					i = endIdx
					continue
				}
				if ch == '(' {
					if !allowScannedParen {
						return false
					}
					endIdx, c, _ := consumeBalancedParen(v, i, DialectPowerShell)
					if c != DenialNone {
						return false
					}
					i = endIdx
					continue
				}
				if ch == ')' || ch == ';' || ch == '&' || ch == '|' || ch == '<' || ch == '>' || ch == '{' || ch == '}' || ch == '`' {
					return false
				}
				if ch == '[' {
					bracketDepth++
					continue
				}
				if ch == ']' {
					bracketDepth--
					if bracketDepth == 0 {
						break
					}
				}
			}
			if quote != 0 || bracketDepth != 0 || i >= len(v) || i == pos+1 {
				return false
			}
			pos = i + 1
		default:
			return false
		}
	}
	return true
}

func isSafeStaticDotNetCall(t shellToken, allowAlreadyScannedCmdSub bool) bool {
	if t.hasExpand || ((t.hasCmdSub || len(t.cmdSubs) > 0) && !allowAlreadyScannedCmdSub) {
		return false
	}
	v := strings.TrimSpace(t.val)
	if !strings.HasPrefix(v, "[") || !strings.HasSuffix(v, ")") {
		return false
	}
	sep := strings.Index(v, "::")
	if sep < 3 || v[sep-1] != ']' {
		return false
	}
	typePart := v[1 : sep-1]
	if typePart == "" || strings.ContainsAny(typePart, "$();&|<>\"'`") {
		return false
	}
	baseType := typePart
	if comma := strings.IndexByte(baseType, ','); comma >= 0 {
		baseType = baseType[:comma]
	}
	baseType = strings.ToLower(strings.TrimSpace(baseType))
	if baseType == "scriptblock" || baseType == "powershell" || baseType == "process" ||
		strings.HasSuffix(baseType, ".scriptblock") || strings.HasSuffix(baseType, ".powershell") ||
		strings.HasSuffix(baseType, ".process") {
		return false
	}
	afterSep := v[sep+2:]
	paren := strings.IndexByte(afterSep, '(')
	if paren <= 0 {
		return false
	}
	methodName := afterSep[:paren]
	if !isIdentStartByte(methodName[0]) {
		return false
	}
	for i := 1; i < len(methodName); i++ {
		if !isIdentContByte(methodName[i]) {
			return false
		}
	}
	closeIdx, code, _ := consumeBalancedParen(afterSep, paren, DialectPowerShell)
	return code == DenialNone && closeIdx == len(afterSep)-1
}

func isSafePSCompositeToken(raw string, allowScannedParen bool) bool {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	if s == "" || !allowScannedParen {
		return false
	}
	var parts []string
	start := 0
	bracketDepth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				continue
			}
			if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
				endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
				if c != DenialNone {
					return false
				}
				i = endIdx
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if (ch == '$' || ch == '@') && i+1 < len(s) && s[i+1] == '(' {
			endIdx, c, _ := consumeBalancedParen(s, i+1, DialectPowerShell)
			if c != DenialNone {
				return false
			}
			i = endIdx
			continue
		}
		if ch == '(' {
			endIdx, c, _ := consumeBalancedParen(s, i, DialectPowerShell)
			if c != DenialNone {
				return false
			}
			i = endIdx
			continue
		}
		if ch == '[' {
			bracketDepth++
			continue
		}
		if ch == ']' {
			if bracketDepth > 0 {
				bracketDepth--
			}
			continue
		}
		if bracketDepth == 0 && (ch == '+' || ch == '-' || ch == '*' || ch == '/' || ch == '%') {
			if i == start {
				return false
			}
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	if quote != 0 || bracketDepth != 0 || start >= len(s) {
		return false
	}
	parts = append(parts, s[start:])
	for _, p := range parts {
		if p == "" {
			return false
		}
		if strings.HasPrefix(p, "$(") || strings.HasPrefix(p, "@(") || strings.HasPrefix(p, "(") {
			if !isSafePSSubExprToken(p) {
				return false
			}
			continue
		}
		if isSafePSAttachedUnaryOrCast(p, allowScannedParen) {
			continue
		}
		if strings.HasPrefix(p, "[") && strings.HasSuffix(p, ")") && isSafeStaticDotNetCall(shellToken{val: p, raw: p}, allowScannedParen) {
			continue
		}
		if p[0] == '\'' || p[0] == '"' {
			if !isSafePSQuotedLiteral(p, allowScannedParen) {
				return false
			}
			continue
		}
		if !isSafePSVarName(p, allowScannedParen) && !isPSNumberLiteral(p) {
			return false
		}
	}
	return true
}

func isSafePSValueToken(t shellToken, allowAlreadyScannedCmdSub bool) bool {
	if t.isBlock {
		return false
	}
	if (t.hasCmdSub || len(t.cmdSubs) > 0) && !allowAlreadyScannedCmdSub {
		return false
	}
	if !t.leadQuoted() && (t.val == "&" || t.val == "." || t.val == "|") {
		return false
	}
	if len(t.commaElems) > 0 {
		nonEmpty := 0
		for _, ce := range t.commaElems {
			if ce.val == "" && !ce.quoted {
				continue
			}
			nonEmpty++
			if !isSafePSValueToken(ce, allowAlreadyScannedCmdSub) {
				return false
			}
		}
		return nonEmpty > 0
	}
	if t.isParenExpr {
		return !strings.HasPrefix(t.val, "(") || allowAlreadyScannedCmdSub
	}
	if t.leadQuoted() {
		rawCheck := strings.TrimSuffix(strings.TrimSpace(t.raw), ",")
		if rawCheck != "" {
			if isSafePSQuotedLiteral(rawCheck, allowAlreadyScannedCmdSub) {
				return true
			}
			return allowAlreadyScannedCmdSub && isSafePSCompositeToken(rawCheck, true)
		}
		return !strings.ContainsAny(t.val, "+()$`;|&")
	}
	v := strings.TrimSuffix(t.val, ",")
	if allowAlreadyScannedCmdSub {
		subCheck := strings.TrimSuffix(strings.TrimSpace(t.raw), ",")
		if subCheck == "" {
			subCheck = v
		}
		if isSafePSSubExprToken(subCheck) {
			return true
		}
	}
	if isSafePSVarName(v, allowAlreadyScannedCmdSub) || isPSNumberLiteral(v) || isSafeStaticDotNetCall(t, allowAlreadyScannedCmdSub) {
		return true
	}
	return allowAlreadyScannedCmdSub && t.raw != "" && isSafePSCompositeToken(t.raw, true)
}

func splitPSAttachedSubExpr(raw string) (prefix string, ok bool) {
	s := strings.TrimSpace(strings.TrimSuffix(raw, ","))
	parenIdx := strings.IndexByte(s, '(')
	if parenIdx <= 0 {
		return "", false
	}
	if strings.HasSuffix(s[:parenIdx], "$") || strings.HasSuffix(s[:parenIdx], "@") {
		parenIdx--
	}
	if parenIdx <= 0 || !isSafePSSubExprToken(s[parenIdx:]) {
		return "", false
	}
	return s[:parenIdx], true
}

func isSafePSAttachedUnaryOrCast(raw string, allowAlreadyScannedCmdSub bool) bool {
	if !allowAlreadyScannedCmdSub {
		return false
	}
	prefix, ok := splitPSAttachedSubExpr(raw)
	if !ok {
		return false
	}
	low := strings.ToLower(prefix)
	if low == "-not" || low == "-bnot" || prefix == "!" {
		return true
	}
	if strings.HasPrefix(prefix, "[") && strings.HasSuffix(prefix, "]") {
		return hasValidPSStaticTypePrefix(prefix, len(prefix), true, false, false)
	}
	return false
}

func isSafePSAttachedBinaryOp(raw string, allowAlreadyScannedCmdSub bool) bool {
	if !allowAlreadyScannedCmdSub {
		return false
	}
	prefix, ok := splitPSAttachedSubExpr(raw)
	if !ok {
		return false
	}
	return psExprOperators[strings.ToLower(prefix)]
}

func allCmdSubsCoveredByParent(parentToks, rhsToks []shellToken) bool {
	covered := make(map[string]bool)
	for _, pt := range parentToks {
		for _, cs := range pt.cmdSubs {
			covered[cs.body] = true
		}
	}
	for _, rt := range rhsToks {
		for _, cs := range rt.cmdSubs {
			if !covered[cs.body] {
				return false
			}
		}
	}
	return true
}

func stepPSSafeExprState(t shellToken, valid, expectOperand bool) (bool, bool) {
	return stepPSSafeExprStateWithAllow(t, valid, expectOperand, true)
}

func stepPSSafeExprStateWithAllow(t shellToken, valid, expectOperand, allowAlreadyScannedCmdSub bool) (bool, bool) {
	if !valid {
		return false, false
	}
	if t.isBlock || (!t.leadQuoted() && (t.val == "&" || t.val == "." || t.val == "|")) {
		return false, false
	}
	low := strings.ToLower(t.val)
	if expectOperand {
		if !t.leadQuoted() && (low == "-not" || low == "-bnot" || t.val == "!") {
			return true, true
		}
		rawCheck := t.raw
		if rawCheck == "" {
			rawCheck = t.val
		}
		if !t.leadQuoted() && isSafePSAttachedUnaryOrCast(rawCheck, allowAlreadyScannedCmdSub) {
			return true, strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
		}
		if !isSafePSValueToken(t, allowAlreadyScannedCmdSub) {
			return false, false
		}
		return true, strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
	}
	if !t.leadQuoted() && psExprOperators[low] {
		return true, true
	}
	rawCheck := t.raw
	if rawCheck == "" {
		rawCheck = t.val
	}
	if !t.leadQuoted() && isSafePSAttachedBinaryOp(rawCheck, allowAlreadyScannedCmdSub) {
		return true, strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
	}
	return false, false
}

func evalPSSafeExprPrefix(toks []shellToken, allowAlreadyScannedCmdSub bool) (valid bool, expectOperand bool) {
	if len(toks) == 0 {
		return true, true
	}
	valid = true
	expectOperand = true
	for _, t := range toks {
		valid, expectOperand = stepPSSafeExprStateWithAllow(t, valid, expectOperand, allowAlreadyScannedCmdSub)
		if !valid {
			return false, false
		}
	}
	return true, expectOperand
}

func isSafePowerShellExprRHS(toks []shellToken, allowAlreadyScannedCmdSub bool) bool {
	valid, expectOperand := evalPSSafeExprPrefix(toks, allowAlreadyScannedCmdSub)
	return valid && !expectOperand
}

func extractPSScalarAssignPrefix(tokens []shellToken) (rhsStartIdx int, rhsRawFirst string, matched bool) {
	if len(tokens) == 0 || tokens[0].leadQuoted() {
		return 0, "", false
	}
	t0 := tokens[0].val
	if !strings.HasPrefix(t0, "$") || hasPowerShellEnvPrefix(t0) {
		return 0, "", false
	}
	if eq := strings.IndexByte(t0, '='); eq > 1 {
		lhsName := t0[1:eq]
		if strings.HasPrefix(lhsName, "{") && strings.HasSuffix(lhsName, "}") {
			lhsName = lhsName[1 : len(lhsName)-1]
		}
		if lhsName == "" || !isEnvAssignKey(lhsName) {
			return 0, "", false
		}
		if rawEq := strings.IndexByte(tokens[0].raw, '='); rawEq >= 0 {
			rhsRawFirst = tokens[0].raw[rawEq+1:]
		} else {
			rhsRawFirst = t0[eq+1:]
		}
		return 1, rhsRawFirst, true
	}
	if len(tokens) >= 2 && !tokens[1].leadQuoted() && tokens[1].val == "=" {
		lhsName := t0[1:]
		if strings.HasPrefix(lhsName, "{") && strings.HasSuffix(lhsName, "}") {
			lhsName = lhsName[1 : len(lhsName)-1]
		}
		if lhsName == "" || !isEnvAssignKey(lhsName) {
			return 0, "", false
		}
		return 2, "", true
	}
	return 0, "", false
}

func isPowerShellScalarAssign(tokens []shellToken) (rhsStart string, isScalarLiteralOrVar bool, matched bool) {
	rhsStartIdx, rhsRawFirst, ok := extractPSScalarAssignPrefix(tokens)
	if !ok {
		return "", false, false
	}
	rhsRest := tokens[rhsStartIdx:]

	var rhsParts []string
	if rhsRawFirst != "" {
		rhsParts = append(rhsParts, rhsRawFirst)
	}
	for _, rt := range rhsRest {
		if rt.raw != "" {
			rhsParts = append(rhsParts, rt.raw)
		} else {
			rhsParts = append(rhsParts, quoteJoinArgsForDialect([]string{rt.val}, DialectPowerShell))
		}
	}
	rhsStr := strings.TrimSpace(strings.Join(rhsParts, " "))
	if rhsStr == "" {
		return "", false, false
	}
	rhsToks, code, _ := tokenizeSegmentForDialectWithMode(rhsStr, DialectPowerShell, false, psModeAssignRHS)
	if code != DenialNone {
		return rhsStr, false, true
	}
	covered := allCmdSubsCoveredByParent(tokens, rhsToks)
	return rhsStr, isSafePowerShellExprRHS(rhsToks, covered), true
}

var psPredicateCompOps = map[string]bool{
	"-eq": true, "-ne": true, "-gt": true, "-ge": true, "-lt": true, "-le": true,
	"-like": true, "-notlike": true, "-match": true, "-notmatch": true,
	"-ceq": true, "-cne": true, "-cgt": true, "-cge": true, "-clt": true, "-cle": true,
	"-clike": true, "-cnotlike": true, "-cmatch": true, "-cnotmatch": true,
	"-ieq": true, "-ine": true, "-igt": true, "-ige": true, "-ilt": true, "-ile": true,
	"-ilike": true, "-inotlike": true, "-imatch": true, "-inotmatch": true,
	"-in": true, "-notin": true, "-contains": true, "-notcontains": true,
	"-is": true, "-isnot": true,
}

func isPlainUnquotedPSTok(tok shellToken) bool {
	return !tok.quoted && !tok.leadQuoted() && (tok.raw == "" || tok.raw == tok.val)
}

func isSafePSPipelineProp(tok shellToken) bool {
	if !isPlainUnquotedPSTok(tok) {
		return false
	}
	s := tok.val
	for strings.HasPrefix(s, "!") {
		s = s[1:]
	}
	var rest string
	if strings.HasPrefix(s, "$_") {
		rest = s[2:]
	} else if len(s) >= len("$psitem") && strings.EqualFold(s[:len("$psitem")], "$psitem") {
		rest = s[len("$psitem"):]
	} else {
		return false
	}
	for len(rest) > 0 {
		if rest[0] != '.' {
			return false
		}
		rest = rest[1:]
		if len(rest) == 0 || !isIdentStartByte(rest[0]) {
			return false
		}
		j := 1
		for j < len(rest) && isIdentContByte(rest[j]) {
			j++
		}
		rest = rest[j:]
	}
	return true
}

func isSafePSPredicateCompOp(tok shellToken) bool {
	if !isPlainUnquotedPSTok(tok) || tok.hasExpand {
		return false
	}
	return psPredicateCompOps[strings.ToLower(tok.val)]
}

func isSafePSPredicateLogicalOp(tok shellToken) bool {
	if !isPlainUnquotedPSTok(tok) || tok.hasExpand {
		return false
	}
	switch strings.ToLower(tok.val) {
	case "-and", "-or", "-xor":
		return true
	}
	return false
}

func isSafePSPredicateNumber(s string) bool {
	if s == "" {
		return false
	}
	i := 0
	if s[0] == '-' {
		i = 1
		if i >= len(s) {
			return false
		}
	}
	intStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == intStart {
		return false
	}
	if i == len(s) {
		return true
	}
	if s[i] != '.' {
		return false
	}
	i++
	fracStart := i
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i > fracStart && i == len(s)
}

func isSafePSPredicateLiteralOperand(tok shellToken) bool {
	if tok.quoted {
		if tok.hasCmdSub || len(tok.cmdSubs) > 0 || tok.hasExpand || tok.hasPctExpand {
			return false
		}
		if tok.raw != "" && !isSafePSQuotedLiteral(tok.raw, false) {
			return false
		}
		return true
	}
	if !isPlainUnquotedPSTok(tok) {
		return false
	}
	if !tok.hasExpand && isSafePSPredicateNumber(tok.val) {
		return true
	}
	switch strings.ToLower(tok.val) {
	case "$true", "$false", "$null":
		return true
	}
	return false
}

// isSafePSPipelinePredicateExpr strictly validates pure PowerShell pipeline-item
// predicate/property expressions inside scriptblocks (e.g. Where-Object / ForEach-Object):
//
//	Expr := Term (LogicalOp Term)*
//	Term := ('!' | '-not')* (PipelineProp (CompOp LiteralOperand)?)
func isSafePSPipelinePredicateExpr(tokens []shellToken) bool {
	if len(tokens) == 0 {
		return false
	}
	for _, tok := range tokens {
		if tok.isBlock || tok.isParenExpr || tok.hasCmdSub || len(tok.cmdSubs) > 0 ||
			tok.hasInputRedir || tok.hasPctExpand || len(tok.commaElems) > 0 {
			return false
		}
	}
	idx := 0
	parseTerm := func() bool {
		for idx < len(tokens) {
			t := tokens[idx]
			if isPlainUnquotedPSTok(t) && !t.hasExpand && (t.val == "!" || strings.EqualFold(t.val, "-not")) {
				idx++
				continue
			}
			break
		}
		if idx >= len(tokens) || !isSafePSPipelineProp(tokens[idx]) {
			return false
		}
		idx++
		if idx < len(tokens) && isSafePSPredicateCompOp(tokens[idx]) {
			idx++
			if idx >= len(tokens) || !isSafePSPredicateLiteralOperand(tokens[idx]) {
				return false
			}
			idx++
		}
		return true
	}
	if !parseTerm() {
		return false
	}
	for idx < len(tokens) {
		if !isSafePSPredicateLogicalOp(tokens[idx]) {
			return false
		}
		idx++
		if !parseTerm() {
			return false
		}
	}
	return idx == len(tokens)
}
