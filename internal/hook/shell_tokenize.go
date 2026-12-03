package hook

import (
	"fmt"
	"strings"
)

func isIdentStartByte(ch byte) bool {
	return (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
}

func isIdentContByte(ch byte) bool {
	return isIdentStartByte(ch) || (ch >= '0' && ch <= '9')
}

func isDollarVarStart(s string, i int) bool {
	if i+1 >= len(s) {
		return false
	}
	nxt := s[i+1]
	return isIdentStartByte(nxt) || nxt == '{' || (nxt >= '0' && nxt <= '9') || nxt == '@' || nxt == '*' || nxt == '?' || nxt == '$'
}

func hasPercentVarPattern(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			continue
		}
		if i+1 < len(s) && s[i+1] == '~' {
			return true
		}
		if i+2 < len(s) && isIdentStartByte(s[i+1]) {
			j := i + 2
			for j < len(s) && isIdentContByte(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '%' {
				return true
			}
		}
	}
	return false
}

func hasBangVarPattern(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] != '!' {
			continue
		}
		if i+2 < len(s) && isIdentStartByte(s[i+1]) {
			j := i + 2
			for j < len(s) && isIdentContByte(s[j]) {
				j++
			}
			if j < len(s) && s[j] == '!' {
				return true
			}
		}
	}
	return false
}

func consumeBalancedParen(s string, openIdx int, dialect ShellDialect) (closeIdx int, code DenialCode, errMsg string) {
	return consumeBalancedParenWithDepth(s, openIdx, dialect, 1)
}

func consumeBalancedParenWithDepth(s string, openIdx int, dialect ShellDialect, parenDepth int) (closeIdx int, code DenialCode, errMsg string) {
	if parenDepth > maxParenDepth {
		return 0, DenialUnsupportedSyntax, "parenthesis nesting exceeded limit"
	}
	depth := 1
	var quote byte
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(s) {
					nxt := s[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						i++
						continue
					}
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParenWithDepth(s, i+1, dialect, parenDepth+1)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(s, i)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
			} else if dialect == DialectPowerShell {
				if ch == '`' && i+1 < len(s) {
					i++
					continue
				}
				if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
					i++
					continue
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParenWithDepth(s, i+1, dialect, parenDepth+1)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}

		if dialect == DialectPOSIX && ch == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '#' && (i == openIdx+1 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ';' || s[i-1] == '(' || s[i-1] == '{') {
			for i+1 < len(s) && s[i+1] != '\n' && s[i+1] != '\r' {
				i++
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(s, i)
			if c != DenialNone {
				return 0, c, msg
			}
			i = endIdx
			continue
		}
		if ch == '(' {
			depth++
			if depth+parenDepth-1 > maxParenDepth {
				return 0, DenialUnsupportedSyntax, "parenthesis nesting exceeded limit"
			}
			continue
		}
		if ch == ')' {
			depth--
			if depth == 0 {
				return i, DenialNone, ""
			}
		}
	}
	if quote != 0 {
		return 0, DenialSyntaxUnclosedQuote, "unclosed quote inside subexpression"
	}
	return 0, DenialSyntaxUnclosedQuote, "unclosed '(' or '$(...)' subexpression"
}

func consumeBalancedBacktick(s string, openIdx int) (closeIdx int, code DenialCode, errMsg string) {
	var quote byte
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '`' {
			return i, DenialNone, ""
		}
	}
	return 0, DenialSyntaxUnclosedQuote, "unclosed backtick command substitution"
}

func unescapePOSIXBacktickBody(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			nxt := raw[i+1]
			if nxt == '`' || nxt == '\\' || nxt == '$' {
				b.WriteByte(nxt)
				i++
				continue
			}
		}
		b.WriteByte(raw[i])
	}
	return b.String()
}

func consumeBalancedBrace(s string, openIdx int, dialect ShellDialect) (closeIdx int, code DenialCode, errMsg string) {
	depth := 1
	var quote byte
	for i := openIdx + 1; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if dialect == DialectPowerShell {
				if ch == '`' && i+1 < len(s) {
					i++
					continue
				}
				if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
					i++
					continue
				}
				if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
					if c != DenialNone {
						return 0, c, msg
					}
					i = endIdx
					continue
				}
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '#' && (i == openIdx+1 || s[i-1] == ' ' || s[i-1] == '\t' || s[i-1] == '\n' || s[i-1] == '\r' || s[i-1] == ';' || s[i-1] == '{') {
			for i+1 < len(s) && s[i+1] != '\n' && s[i+1] != '\r' {
				i++
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '$' && i+1 < len(s) && s[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
			if c != DenialNone {
				return 0, c, msg
			}
			i = endIdx
			continue
		}
		if ch == '{' {
			depth++
			if depth > maxParenDepth {
				return 0, DenialUnsupportedSyntax, "brace nesting exceeded limit"
			}
			continue
		}
		if ch == '}' {
			depth--
			if depth == 0 {
				return i, DenialNone, ""
			}
		}
	}
	if quote != 0 {
		return 0, DenialSyntaxUnclosedQuote, "unclosed quote inside PowerShell scriptblock"
	}
	return 0, DenialSyntaxUnclosedQuote, "unclosed '{' scriptblock"
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func matchLineCont(s string, escIdx int) int {
	if escIdx+1 >= len(s) {
		return 0
	}
	if s[escIdx+1] == '\n' {
		return 2
	}
	if s[escIdx+1] == '\r' && escIdx+2 < len(s) && s[escIdx+2] == '\n' {
		return 3
	}
	return 0
}

type segBufTracker struct {
	buf              strings.Builder
	firstNonWS       byte
	lastNonWS1       byte
	lastNonWS2       byte
	nonWSCount       int
	sawWS            bool
	hasContentForAmp bool
}

func (t *segBufTracker) reset() {
	t.buf.Reset()
	t.firstNonWS = 0
	t.lastNonWS1 = 0
	t.lastNonWS2 = 0
	t.nonWSCount = 0
	t.sawWS = false
	t.hasContentForAmp = false
}

func (t *segBufTracker) writeByte(b byte) {
	t.buf.WriteByte(b)
	if b == ' ' || b == '\t' || b == '\n' || b == '\r' || b == '\v' || b == '\f' {
		t.sawWS = true
		return
	}
	if t.nonWSCount == 0 {
		t.firstNonWS = b
	}
	t.lastNonWS2 = t.lastNonWS1
	t.lastNonWS1 = b
	t.nonWSCount++
	if b != '(' || t.sawWS {
		t.hasContentForAmp = true
	}
}

func (t *segBufTracker) writeString(s string) {
	for i := 0; i < len(s); i++ {
		t.writeByte(s[i])
	}
}

func isPSScalarAssignBufferPrefix(buf string) bool {
	trimmed := strings.TrimSpace(buf)
	if len(trimmed) < 3 || trimmed[0] != '$' || trimmed[len(trimmed)-1] != '=' {
		return false
	}
	rawLHS := strings.TrimRight(trimmed[1:len(trimmed)-1], " \t")
	if strings.HasPrefix(rawLHS, "{") && strings.HasSuffix(rawLHS, "}") {
		rawLHS = rawLHS[1 : len(rawLHS)-1]
	}
	if rawLHS == "" || !isIdentStartByte(rawLHS[0]) {
		return false
	}
	for i := 1; i < len(rawLHS); i++ {
		if !isIdentContByte(rawLHS[i]) {
			return false
		}
	}
	return true
}

func isPSScalarAssignBraceCallPrefix(buf string) bool {
	trimmed := strings.TrimRight(buf, " \t\n\r\v\f")
	if len(trimmed) == 0 {
		return false
	}
	last := trimmed[len(trimmed)-1]
	if last != '&' && last != '.' {
		return false
	}
	return isPSScalarAssignBufferPrefix(trimmed[:len(trimmed)-1])
}

func splitSegmentsForDialectWithCompat(cmdLine string, dialect ShellDialect, autoCompat bool) ([]shellSegment, DenialCode, string) {
	if dialect == DialectCmd {
		return splitCmdSegmentsChecked(cmdLine)
	}
	if dialect != DialectPowerShell {
		dialect = DialectPOSIX
	}
	var segs []shellSegment
	var cur segBufTracker
	var quote byte
	prevSep := ""
	flush := func(nextSep string) {
		if cur.hasContentForAmp || cur.nonWSCount > 0 {
			if s := strings.TrimSpace(cur.buf.String()); s != "" {
				segs = append(segs, shellSegment{text: s, prevSep: prevSep, nextSep: nextSep})
			}
		}
		cur.reset()
		prevSep = nextSep
	}
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(cmdLine) && cmdLine[i+1] == '\'' {
					cur.writeString("''")
					i++
					continue
				}
				cur.writeByte(ch)
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(cmdLine) {
					if step := matchLineCont(cmdLine, i); step > 0 {
						i += step - 1
						continue
					}
					nxt := cmdLine[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						cur.writeByte(ch)
						cur.writeByte(nxt)
						i++
						continue
					}
				}
				if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.writeString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(cmdLine, i)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.writeString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			} else { // DialectPowerShell
				if ch == '`' && i+1 < len(cmdLine) {
					cur.writeByte(ch)
					cur.writeByte(cmdLine[i+1])
					i++
					continue
				}
				if ch == '"' && i+1 < len(cmdLine) && cmdLine[i+1] == '"' {
					cur.writeString(`""`)
					i++
					continue
				}
				if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.writeString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.writeByte(ch)
			if ch == '"' {
				quote = 0
			}
			continue
		}

		// Unquoted
		if dialect == DialectPOSIX && ch == '\\' && i+1 < len(cmdLine) {
			if step := matchLineCont(cmdLine, i); step > 0 {
				i += step - 1
				continue
			}
			cur.writeByte(ch)
			cur.writeByte(cmdLine[i+1])
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(cmdLine) {
			if step := matchLineCont(cmdLine, i); step > 0 {
				i += step - 1
				continue
			}
			cur.writeByte(ch)
			cur.writeByte(cmdLine[i+1])
			i++
			continue
		}
		if ch == '#' {
			atWordStart := i == 0
			if !atWordStart {
				prev := cmdLine[i-1]
				atWordStart = prev == ' ' || prev == '\t' || prev == '\n' || prev == '\r' ||
					prev == ';' || prev == '&' || prev == '|' || prev == '(' || prev == '{'
			}
			if atWordStart {
				for i+1 < len(cmdLine) && cmdLine[i+1] != '\n' && cmdLine[i+1] != '\r' {
					i++
				}
				continue
			}
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			cur.writeByte(ch)
			continue
		}
		if (ch == '$' || ((dialect == DialectPowerShell || autoCompat) && ch == '@')) && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.writeString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		if (dialect == DialectPOSIX || autoCompat) && (ch == '<' || ch == '>') && i+1 < len(cmdLine) && cmdLine[i+1] == '(' &&
			(i == 0 || (cmdLine[i-1] != '<' && cmdLine[i-1] != '>')) {
			endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.writeString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(cmdLine, i)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.writeString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		if ch == '{' && (dialect == DialectPowerShell || autoCompat) {
			isPSBraceCall := dialect == DialectPowerShell ||
				(cur.nonWSCount == 1 && (cur.lastNonWS1 == '&' || cur.lastNonWS1 == '.')) ||
				(cur.firstNonWS == '$' && cur.lastNonWS2 == '=' && (cur.lastNonWS1 == '&' || cur.lastNonWS1 == '.') && isPSScalarAssignBraceCallPrefix(cur.buf.String()))
			if isPSBraceCall {
				// Skip PowerShell ${...} variable braces here; only scriptblock '{' needs brace balancing.
				if i == 0 || cmdLine[i-1] != '$' {
					endIdx, c, msg := consumeBalancedBrace(cmdLine, i, DialectPowerShell)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.writeString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			}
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
			isPSCallContext := (dialect == DialectPowerShell && (cur.lastNonWS1 == '=' ||
				cur.lastNonWS1 == '(' ||
				cur.lastNonWS1 == '{' ||
				cur.lastNonWS1 == ',')) ||
				(autoCompat && cur.firstNonWS == '$' && cur.lastNonWS1 == '=' && isPSScalarAssignBufferPrefix(cur.buf.String()))
			if !prevIsRedir && !nextIsRedir && !isPSCallContext && cur.hasContentForAmp {
				flush("&")
				continue
			}
			cur.writeByte(ch)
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
		cur.writeByte(ch)
	}
	if quote != 0 {
		return nil, DenialSyntaxUnclosedQuote, fmt.Sprintf("unclosed %c quote in command", quote)
	}
	flush("")
	return segs, DenialNone, ""
}

func splitCmdSegmentsChecked(cmdLine string) ([]shellSegment, DenialCode, string) {
	var segs []shellSegment
	var cur strings.Builder
	inQuotes := false
	prevRedir := false
	prevSep := ""
	flush := func(nextSep string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, prevSep: prevSep, nextSep: nextSep})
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
			if step := matchLineCont(cmdLine, i); step > 0 {
				prevRedir = false
				i += step - 1
				continue
			}
			if i+1 < len(cmdLine) {
				cur.WriteByte(ch)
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
	if inQuotes {
		return nil, DenialSyntaxUnclosedQuote, "unclosed double quote in cmd command"
	}
	flush("")
	return segs, DenialNone, ""
}

func unescapePSChar(ch byte) byte {
	switch ch {
	case 'n':
		return '\n'
	case 'r':
		return '\r'
	case 't':
		return '\t'
	case '0':
		return 0
	default:
		return ch
	}
}

func stripPSLineCont(s string) string {
	if !strings.ContainsRune(s, '`') {
		return s
	}
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			b.WriteByte(ch)
			if quote == '\'' {
				if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
					i++
					b.WriteByte(s[i])
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if ch == '`' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				continue
			}
			if ch == '"' && i+1 < len(s) && s[i+1] == '"' {
				i++
				b.WriteByte(s[i])
				continue
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			b.WriteByte(ch)
			continue
		}
		if ch == '`' {
			if step := matchLineCont(s, i); step > 0 {
				i += step - 1
				continue
			}
			b.WriteByte(ch)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func tokenizeSegmentForDialect(seg string, dialect ShellDialect, autoCompat bool) ([]shellToken, DenialCode, string) {
	return tokenizeSegmentForDialectWithMode(seg, dialect, autoCompat, psModeDefault)
}

func tokenizeSegmentForDialectWithMode(seg string, dialect ShellDialect, autoCompat bool, psMode psTokenMode) ([]shellToken, DenialCode, string) {
	return tokenizeSegmentForDialectWithDepth(seg, dialect, autoCompat, psMode, 0)
}

func tokenizeSegmentForDialectWithDepth(seg string, dialect ShellDialect, autoCompat bool, psMode psTokenMode, parenDepth int) ([]shellToken, DenialCode, string) {
	if parenDepth > maxParenDepth {
		return nil, DenialUnsupportedSyntax, "expression nesting exceeded limit"
	}
	if dialect == "" || dialect == DialectAuto {
		dialect = DialectPOSIX
	}
	var tokens []shellToken
	psCtx := newPSExprContextTracker(psMode, parenDepth)
	pushToken := func(tok shellToken) {
		tokens = append(tokens, tok)
		if dialect == DialectPowerShell {
			psCtx.onToken(tokens)
		}
	}
	var cur strings.Builder
	var elemCur strings.Builder
	var commaElems []shellToken
	var quote byte

	tokStart := 0
	elemStart := 0
	hasToken := false
	tokQuoted := false
	tokExpand := false
	tokPctExpand := false
	tokCmdSub := false
	var tokCmdSubs []cmdSubst
	tokRedir := false
	tokHasBacktick := false
	verifiedPSReceiverEnd := -1

	elemHas := false
	elemQuoted := false
	elemExpand := false
	elemPctExpand := false
	elemCmdSub := false
	var elemCmdSubs []cmdSubst
	sawComma := false

	flushElem := func(endIdx int) {
		if !elemHas && elemCur.Len() == 0 && !elemQuoted {
			return
		}
		rawElem := ""
		if elemStart >= 0 && elemStart <= endIdx && endIdx <= len(seg) {
			rawElem = strings.TrimSpace(seg[elemStart:endIdx])
		}
		commaElems = append(commaElems, shellToken{
			val:          elemCur.String(),
			raw:          rawElem,
			quoted:       elemQuoted,
			hasExpand:    elemExpand,
			hasPctExpand: elemPctExpand,
			hasCmdSub:    elemCmdSub,
			cmdSubs:      elemCmdSubs,
		})
		elemCur.Reset()
		elemHas = false
		elemQuoted = false
		elemExpand = false
		elemPctExpand = false
		elemCmdSub = false
		elemCmdSubs = nil
	}

	flushToken := func(endIdx int) {
		if !hasToken && cur.Len() == 0 && !tokQuoted {
			return
		}
		if sawComma {
			flushElem(endIdx)
		}
		val := cur.String()
		if dialect == DialectCmd {
			if hasPercentVarPattern(val) {
				tokExpand = true
				tokPctExpand = true
			}
			if hasBangVarPattern(val) {
				tokExpand = true
			}
		} else if autoCompat && hasPercentVarPattern(val) {
			tokPctExpand = true
		}
		var elems []shellToken
		if sawComma {
			elems = commaElems
		}
		pushToken(shellToken{
			val:           val,
			raw:           seg[tokStart:endIdx],
			quoted:        tokQuoted,
			hasExpand:     tokExpand,
			hasPctExpand:  tokPctExpand,
			hasCmdSub:     tokCmdSub,
			cmdSubs:       tokCmdSubs,
			hasInputRedir: tokRedir,
			commaElems:    elems,
		})
		cur.Reset()
		elemCur.Reset()
		commaElems = nil
		hasToken = false
		tokQuoted = false
		tokExpand = false
		tokPctExpand = false
		tokCmdSub = false
		tokCmdSubs = nil
		tokRedir = false
		tokHasBacktick = false
		verifiedPSReceiverEnd = -1
		elemHas = false
		elemQuoted = false
		elemExpand = false
		elemPctExpand = false
		elemCmdSub = false
		elemCmdSubs = nil
		sawComma = false
	}

	writeBoth := func(b byte) {
		cur.WriteByte(b)
		elemCur.WriteByte(b)
		hasToken = true
		elemHas = true
	}

	writeStrBoth := func(s string) {
		cur.WriteString(s)
		elemCur.WriteString(s)
		hasToken = true
		elemHas = true
	}

	for i := 0; i < len(seg); i++ {
		ch := seg[i]

		if dialect == DialectCmd {
			if quote != 0 {
				if ch == '"' {
					quote = 0
					continue
				}
				writeBoth(ch)
				continue
			}
			if ch == '"' {
				if !hasToken {
					tokStart = i
				}
				quote = '"'
				tokQuoted = true
				hasToken = true
				elemQuoted = true
				elemHas = true
				continue
			}
			if ch == '^' {
				if step := matchLineCont(seg, i); step > 0 {
					i += step - 1
					continue
				}
				if !hasToken {
					tokStart = i
				}
				if i+1 < len(seg) {
					writeBoth(seg[i+1])
					i++
				}
				continue
			}
			if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
				flushToken(i)
				continue
			}
			if ch == '<' && !tokRedir && hasToken && !isAllDigits(cur.String()) {
				flushToken(i)
				tokStart = i
				tokRedir = true
				writeBoth(ch)
				continue
			}
			if !hasToken {
				tokStart = i
			}
			if ch == '<' {
				tokRedir = true
			}
			writeBoth(ch)
			continue
		}

		// POSIX or PowerShell
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(seg) && seg[i+1] == '\'' {
					writeBoth('\'')
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
					continue
				}
				writeBoth(ch)
				continue
			}
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(seg) {
					if step := matchLineCont(seg, i); step > 0 {
						i += step - 1
						continue
					}
					nxt := seg[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						writeBoth(nxt)
						i++
						continue
					}
					writeBoth(ch)
					writeBoth(nxt)
					i++
					continue
				}
				if ch == '$' && i+1 < len(seg) && seg[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(seg, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					body := seg[i+2 : endIdx]
					cs := cmdSubst{body: body}
					tokCmdSub = true
					tokExpand = true
					tokCmdSubs = append(tokCmdSubs, cs)
					elemCmdSub = true
					elemExpand = true
					elemCmdSubs = append(elemCmdSubs, cs)
					writeStrBoth(seg[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(seg, i)
					if c != DenialNone {
						return nil, c, msg
					}
					body := unescapePOSIXBacktickBody(seg[i+1 : endIdx])
					cs := cmdSubst{body: body, isBacktick: true}
					tokCmdSub = true
					tokExpand = true
					tokCmdSubs = append(tokCmdSubs, cs)
					elemCmdSub = true
					elemExpand = true
					elemCmdSubs = append(elemCmdSubs, cs)
					writeStrBoth(seg[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '$' && isDollarVarStart(seg, i) {
					tokExpand = true
					elemExpand = true
				}
			} else { // DialectPowerShell
				if ch == '`' && i+1 < len(seg) {
					writeBoth(unescapePSChar(seg[i+1]))
					i++
					continue
				}
				if ch == '"' && i+1 < len(seg) && seg[i+1] == '"' {
					writeBoth('"')
					i++
					continue
				}
				if ch == '$' && i+1 < len(seg) && seg[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(seg, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					body := seg[i+2 : endIdx]
					cs := cmdSubst{body: body}
					tokCmdSub = true
					tokExpand = true
					tokCmdSubs = append(tokCmdSubs, cs)
					elemCmdSub = true
					elemExpand = true
					elemCmdSubs = append(elemCmdSubs, cs)
					writeStrBoth(seg[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '$' && isDollarVarStart(seg, i) {
					tokExpand = true
					elemExpand = true
				}
			}
			if ch == '"' {
				quote = 0
				continue
			}
			writeBoth(ch)
			continue
		}

		// Unquoted POSIX / PowerShell
		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			flushToken(i)
			continue
		}
		if !hasToken {
			tokStart = i
			elemStart = i
		} else if !elemHas && !elemQuoted {
			elemStart = i
		}
		if (dialect == DialectPowerShell || autoCompat) && cur.Len() == 0 && !tokQuoted && (ch == '&' || ch == '.') {
			atCallOpPos := len(tokens) == 0
			if !atCallOpPos {
				last := tokens[len(tokens)-1]
				if !last.leadQuoted() && (last.val == "=" || last.val == "&" || last.val == "." || last.val == "!") {
					atCallOpPos = true
				} else {
					allLeadingPrefix := true
					for _, pt := range tokens {
						if !pt.leadQuoted() && (pt.val == "!" || pt.val == "&" || pt.val == ".") {
							continue
						}
						if !pt.leadQuoted() {
							if eq := strings.IndexByte(pt.val, '='); eq > 0 && isEnvAssignKey(pt.val[:eq]) {
								continue
							}
						}
						allLeadingPrefix = false
						break
					}
					atCallOpPos = allLeadingPrefix
				}
			}
			var nxt byte
			if i+1 < len(seg) {
				nxt = seg[i+1]
			}
			splitCall := atCallOpPos && (nxt == '"' || nxt == '\'' || nxt == '{' || nxt == '(' || nxt == '$')
			if !splitCall && ch == '&' && len(tokens) == 0 && nxt != 0 && nxt != ' ' && nxt != '\t' && nxt != '\n' && nxt != '\r' && nxt != '&' && nxt != '>' {
				splitCall = true
			}
			if splitCall {
				pushToken(shellToken{val: string(ch), raw: string(ch)})
				hasToken = false
				continue
			}
		}
		if (dialect == DialectPowerShell || autoCompat) && ch == ',' {
			sawComma = true
			flushElem(i)
			elemStart = i + 1
			cur.WriteByte(ch)
			hasToken = true
			continue
		}
		if ch == '{' && (i == 0 || seg[i-1] != '$') &&
			((dialect == DialectPowerShell) ||
				(autoCompat && !hasToken && len(tokens) > 0 && !tokens[len(tokens)-1].leadQuoted() && (tokens[len(tokens)-1].val == "&" || tokens[len(tokens)-1].val == "."))) {
			if hasToken {
				flushToken(i)
				tokStart = i
				elemStart = i
			}
			endIdx, c, msg := consumeBalancedBrace(seg, i, DialectPowerShell)
			if c != DenialNone {
				return nil, c, msg
			}
			body := strings.TrimSpace(seg[i+1 : endIdx])
			pushToken(shellToken{
				val:     body,
				raw:     seg[i : endIdx+1],
				isBlock: true,
			})
			hasToken = false
			i = endIdx
			continue
		}
		if ch == '(' && !hasToken {
			endIdx, c, msg := consumeBalancedParen(seg, i, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			inner := strings.TrimSpace(seg[i+1 : endIdx])
			var cs []cmdSubst
			if dialect == DialectPowerShell && inner != "" {
				cs = []cmdSubst{{body: inner}}
			}
			pushToken(shellToken{
				val:         seg[i : endIdx+1],
				raw:         seg[i : endIdx+1],
				hasExpand:   dialect == DialectPowerShell,
				hasCmdSub:   dialect == DialectPowerShell && len(cs) > 0,
				cmdSubs:     cs,
				isParenExpr: true,
			})
			hasToken = false
			i = endIdx
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			tokQuoted = true
			hasToken = true
			elemQuoted = true
			elemHas = true
			continue
		}
		if dialect == DialectPOSIX && ch == '\\' && i+1 < len(seg) {
			if step := matchLineCont(seg, i); step > 0 {
				i += step - 1
				continue
			}
			writeBoth(seg[i+1])
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(seg) {
			tokHasBacktick = true
			if step := matchLineCont(seg, i); step > 0 {
				i += step - 1
				continue
			}
			writeBoth(unescapePSChar(seg[i+1]))
			i++
			continue
		}
		if (ch == '$' || ((dialect == DialectPowerShell || autoCompat) && ch == '@')) && i+1 < len(seg) && seg[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(seg, i+1, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			body := seg[i+2 : endIdx]
			cs := cmdSubst{body: body}
			tokCmdSub = true
			tokExpand = true
			tokCmdSubs = append(tokCmdSubs, cs)
			elemCmdSub = true
			elemExpand = true
			elemCmdSubs = append(elemCmdSubs, cs)
			writeStrBoth(seg[i : endIdx+1])
			i = endIdx
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(seg, i)
			if c != DenialNone {
				return nil, c, msg
			}
			body := unescapePOSIXBacktickBody(seg[i+1 : endIdx])
			cs := cmdSubst{body: body, isBacktick: true}
			tokCmdSub = true
			tokExpand = true
			tokCmdSubs = append(tokCmdSubs, cs)
			elemCmdSub = true
			elemExpand = true
			elemCmdSubs = append(elemCmdSubs, cs)
			writeStrBoth(seg[i : endIdx+1])
			i = endIdx
			continue
		}
		if ch == '$' && isDollarVarStart(seg, i) {
			tokExpand = true
			elemExpand = true
		}
		if ch == '<' {
			if !tokRedir && hasToken && !isAllDigits(cur.String()) {
				flushToken(i)
				tokStart = i
				tokRedir = true
				writeBoth(ch)
				continue
			}
			tokRedir = true
		}
		if ch == '(' && cur.Len() > 0 {
			// Check balanced paren inside token like foo=(a b) or [Environment]::SetEnvironmentVariable(...)
			endIdx, c, msg := consumeBalancedParen(seg, i, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			inner := seg[i+1 : endIdx]
			isCallArgList := false
			isProcessSubst := (dialect == DialectPOSIX || autoCompat) && i >= 1 && (seg[i-1] == '<' || seg[i-1] == '>') &&
				(i < 2 || (seg[i-2] != '<' && seg[i-2] != '>' && seg[i-2] != '\\'))
			if dialect == DialectPowerShell && !isProcessSubst {
				rawPrefix := seg[tokStart:i]
				vEnd := -1
				if tokHasBacktick {
					rawPrefix = stripPSLineCont(rawPrefix)
				} else if verifiedPSReceiverEnd >= tokStart {
					vEnd = verifiedPSReceiverEnd - tokStart
				}
				exprMode, allowInlineAssign, allowComma := psCtx.query(len(tokens))
				isCallArgList = isPowerShellMethodCallPrefixWithDepth(rawPrefix, exprMode, allowInlineAssign, allowComma, 0, vEnd)
				if isCallArgList {
					verifiedPSReceiverEnd = endIdx
				}
			} else if dialect == DialectPOSIX && !isProcessSubst {
				prevByte := seg[i-1]
				isCallArgList = isIdentContByte(prevByte)
			}
			if (dialect == DialectPowerShell && !isCallArgList) || isProcessSubst {
				cs := cmdSubst{body: inner}
				tokCmdSub = true
				tokExpand = true
				tokCmdSubs = append(tokCmdSubs, cs)
				elemCmdSub = true
				elemExpand = true
				elemCmdSubs = append(elemCmdSubs, cs)
			} else {
				// Scan command substitutions / expansions inside POSIX array literals or PowerShell .NET/method calls.
				needSubScan := (dialect == DialectPOSIX || dialect == DialectPowerShell) &&
					(strings.ContainsRune(inner, '$') ||
						(dialect == DialectPOSIX && strings.ContainsRune(inner, '`')) ||
						(dialect == DialectPowerShell && strings.ContainsRune(inner, '(')))
				if needSubScan {
					childMode := psModeDefault
					if dialect == DialectPowerShell {
						childMode = psModeMethodArgs
					}
					if subToks, sc, smsg := tokenizeSegmentForDialectWithDepth(inner, dialect, autoCompat, childMode, parenDepth+1); sc == DenialNone {
						isAssignParen := strings.ContainsRune(cur.String(), '=')
						for _, st := range subToks {
							if st.hasExpand && isAssignParen {
								tokExpand = true
								elemExpand = true
							}
							if st.hasCmdSub {
								tokCmdSub = true
								tokCmdSubs = append(tokCmdSubs, st.cmdSubs...)
								elemCmdSub = true
								elemCmdSubs = append(elemCmdSubs, st.cmdSubs...)
							}
						}
					} else {
						return nil, sc, smsg
					}
				}
			}
			writeStrBoth(seg[i : endIdx+1])
			i = endIdx
			continue
		}
		writeBoth(ch)
	}
	if quote != 0 {
		return nil, DenialSyntaxUnclosedQuote, fmt.Sprintf("unclosed %c quote in segment", quote)
	}
	flushToken(len(seg))
	return tokens, DenialNone, ""
}

func quoteJoinArgsForDialect(args []string, dialect ShellDialect) string {
	parts := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" {
			parts = append(parts, `""`)
			continue
		}
		if !strings.ContainsAny(a, " \t\n\r\"'`$&|;<>(){}*?~#\\^%!") {
			parts = append(parts, a)
			continue
		}
		switch dialect {
		case DialectPowerShell:
			parts = append(parts, `'`+strings.ReplaceAll(a, `'`, `''`)+`'`)
		case DialectCmd:
			if !strings.ContainsRune(a, '"') {
				parts = append(parts, `"`+a+`"`)
			} else {
				// Split on '"' and splice literal '^"' between double-quoted segments.
				segs := strings.Split(a, `"`)
				var b strings.Builder
				for idx, seg := range segs {
					if idx > 0 {
						b.WriteString(`^"`)
					}
					if seg != "" {
						b.WriteByte('"')
						b.WriteString(seg)
						b.WriteByte('"')
					}
				}
				parts = append(parts, b.String())
			}
		default: // DialectPOSIX / DialectAuto
			parts = append(parts, `'`+strings.ReplaceAll(a, `'`, `'\''`)+`'`)
		}
	}
	return strings.Join(parts, " ")
}

func quoteJoinArgs(args []string) string {
	return quoteJoinArgsForDialect(args, DialectPOSIX)
}

func buildPowerShellCommandVariants(toks []shellToken) (rawJoined string, quotedJoined string) {
	rawParts := make([]string, 0, len(toks))
	quotedParts := make([]string, 0, len(toks))
	for idx, t := range toks {
		if t.isBlock && t.raw != "" {
			rawParts = append(rawParts, t.raw)
			quotedParts = append(quotedParts, t.raw)
			continue
		}
		rawParts = append(rawParts, t.val)
		if t.val == "&" || t.val == "." || t.val == ";" || t.val == "&&" || t.val == "||" || t.val == "|" {
			quotedParts = append(quotedParts, t.val)
			continue
		}
		if (idx == 0 || !t.leadQuoted()) && strings.HasPrefix(t.val, "&") && len(t.val) > 1 {
			quotedParts = append(quotedParts, "& "+quoteJoinArgsForDialect([]string{t.val[1:]}, DialectPowerShell))
			continue
		}
		if (idx == 0 || !t.leadQuoted()) && t.quoted && strings.HasPrefix(t.val, ".") && len(t.val) > 1 {
			quotedParts = append(quotedParts, ". "+quoteJoinArgsForDialect([]string{t.val[1:]}, DialectPowerShell))
			continue
		}
		quotedParts = append(quotedParts, quoteJoinArgsForDialect([]string{t.val}, DialectPowerShell))
	}
	return strings.Join(rawParts, " "), strings.Join(quotedParts, " ")
}

func stripCmdEchoPrefix(seg string) string {
	return strings.TrimSpace(strings.TrimLeft(seg, "@ \t"))
}

func valueHasDynamicExpansion(raw string) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "$null") {
		return false
	}
	return strings.Contains(trimmed, "$(") || strings.ContainsRune(trimmed, '`') || strings.ContainsRune(trimmed, '$')
}

func valueHasDynamicExpansionForDialect(raw string, dialect ShellDialect) bool {
	trimmed := strings.TrimSpace(raw)
	if strings.EqualFold(trimmed, "$null") {
		return false
	}
	if dialect == DialectCmd {
		return hasPercentVarPattern(trimmed) || hasBangVarPattern(trimmed)
	}
	// If single-quoted literal with no escapes breaking out, static.
	if len(trimmed) >= 2 && trimmed[0] == '\'' && trimmed[len(trimmed)-1] == '\'' {
		if dialect == DialectPOSIX && !strings.ContainsRune(trimmed[1:len(trimmed)-1], '\'') {
			return false
		}
		if dialect == DialectPowerShell && !strings.Contains(strings.ReplaceAll(trimmed[1:len(trimmed)-1], "''", ""), "'") {
			return false
		}
	}
	return strings.Contains(trimmed, "$(") || strings.ContainsRune(trimmed, '`') || strings.ContainsRune(trimmed, '$')
}

func isTokenDynamic(tok shellToken, dialect ShellDialect) bool {
	if tok.hasExpand || tok.hasCmdSub || tok.isParenExpr || tok.hasPctExpand {
		return true
	}
	if dialect == DialectCmd {
		return hasPercentVarPattern(tok.val) || hasBangVarPattern(tok.val)
	}
	if dialect == DialectAuto && hasPercentVarPattern(tok.val) {
		return true
	}
	return false
}
