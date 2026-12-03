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
					endIdx, c, msg := consumeBalancedParen(s, i+1, dialect)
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

func splitSegmentsForDialect(cmdLine string, dialect ShellDialect) ([]shellSegment, DenialCode, string) {
	return splitSegmentsForDialectWithCompat(cmdLine, dialect, false)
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

func splitSegmentsForDialectWithCompat(cmdLine string, dialect ShellDialect, autoCompat bool) ([]shellSegment, DenialCode, string) {
	if dialect == DialectCmd {
		return splitCmdSegmentsChecked(cmdLine)
	}
	if dialect != DialectPowerShell {
		dialect = DialectPOSIX
	}
	var segs []shellSegment
	var cur strings.Builder
	var quote byte
	prevSep := ""
	flush := func(nextSep string) {
		if s := strings.TrimSpace(cur.String()); s != "" {
			segs = append(segs, shellSegment{text: s, prevSep: prevSep, nextSep: nextSep})
		}
		cur.Reset()
		prevSep = nextSep
	}
	for i := 0; i < len(cmdLine); i++ {
		ch := cmdLine[i]
		if quote != 0 {
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(cmdLine) && cmdLine[i+1] == '\'' {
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
			// quote == '"'
			if dialect == DialectPOSIX {
				if ch == '\\' && i+1 < len(cmdLine) {
					if step := matchLineCont(cmdLine, i); step > 0 {
						i += step - 1
						continue
					}
					nxt := cmdLine[i+1]
					if nxt == '"' || nxt == '\\' || nxt == '$' || nxt == '`' || nxt == '\n' {
						cur.WriteByte(ch)
						cur.WriteByte(nxt)
						i++
						continue
					}
				}
				if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.WriteString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
				if ch == '`' {
					endIdx, c, msg := consumeBalancedBacktick(cmdLine, i)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.WriteString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			} else { // DialectPowerShell
				if ch == '`' && i+1 < len(cmdLine) {
					cur.WriteByte(ch)
					cur.WriteByte(cmdLine[i+1])
					i++
					continue
				}
				if ch == '"' && i+1 < len(cmdLine) && cmdLine[i+1] == '"' {
					cur.WriteString(`""`)
					i++
					continue
				}
				if ch == '$' && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
					if c != DenialNone {
						return nil, c, msg
					}
					cur.WriteString(cmdLine[i : endIdx+1])
					i = endIdx
					continue
				}
			}
			cur.WriteByte(ch)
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
			cur.WriteByte(ch)
			cur.WriteByte(cmdLine[i+1])
			i++
			continue
		}
		if dialect == DialectPowerShell && ch == '`' && i+1 < len(cmdLine) {
			if step := matchLineCont(cmdLine, i); step > 0 {
				i += step - 1
				continue
			}
			cur.WriteByte(ch)
			cur.WriteByte(cmdLine[i+1])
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
			cur.WriteByte(ch)
			continue
		}
		if (ch == '$' || ((dialect == DialectPowerShell || autoCompat) && ch == '@')) && i+1 < len(cmdLine) && cmdLine[i+1] == '(' {
			endIdx, c, msg := consumeBalancedParen(cmdLine, i+1, dialect)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.WriteString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		if dialect == DialectPOSIX && ch == '`' {
			endIdx, c, msg := consumeBalancedBacktick(cmdLine, i)
			if c != DenialNone {
				return nil, c, msg
			}
			cur.WriteString(cmdLine[i : endIdx+1])
			i = endIdx
			continue
		}
		trimmedCurPre := strings.TrimSpace(cur.String())
		isPSBraceCall := dialect == DialectPowerShell || (autoCompat && (trimmedCurPre == "&" || trimmedCurPre == "." ||
			(strings.HasPrefix(trimmedCurPre, "$") && (strings.HasSuffix(trimmedCurPre, "=&") || strings.HasSuffix(trimmedCurPre, "= &") || strings.HasSuffix(trimmedCurPre, "=.") || strings.HasSuffix(trimmedCurPre, "= .")))))
		if isPSBraceCall && ch == '{' {
			// Skip PowerShell ${...} variable braces here; only scriptblock '{' needs brace balancing.
			if i == 0 || cmdLine[i-1] != '$' {
				endIdx, c, msg := consumeBalancedBrace(cmdLine, i, DialectPowerShell)
				if c != DenialNone {
					return nil, c, msg
				}
				cur.WriteString(cmdLine[i : endIdx+1])
				i = endIdx
				continue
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
			trimmedCur := strings.TrimSpace(cur.String())
			isPSCallContext := (dialect == DialectPowerShell && (strings.HasSuffix(trimmedCur, "=") ||
				strings.HasSuffix(trimmedCur, "(") ||
				strings.HasSuffix(trimmedCur, "{") ||
				strings.HasSuffix(trimmedCur, ","))) ||
				(autoCompat && strings.HasPrefix(trimmedCur, "$") && strings.HasSuffix(trimmedCur, "="))
			if !prevIsRedir && !nextIsRedir && !isPSCallContext && strings.TrimSpace(strings.TrimLeft(cur.String(), "(")) != "" {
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

func splitShellSegmentsWithOp(cmdLine string) []shellSegment {
	segs, _, _ := splitSegmentsForDialect(cmdLine, DialectPOSIX)
	return segs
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

func splitCmdSegmentsWithOp(cmdLine string) []shellSegment {
	segs, _, _ := splitCmdSegmentsChecked(cmdLine)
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

func hasValidPSMemberReceiver(s string, dotIdx int, exprMode, allowInlineAssign, allowComma bool) bool {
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
			return isPowerShellMethodCallPrefixWithMode(s[:openParen], exprMode, allowInlineAssign, allowComma)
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

// isPowerShellMethodCallPrefixWithMode returns true ONLY when prefix ends with a valid
// PowerShell member (.Method) or static (::Method) method access (optionally
// followed by generic type arguments [TypeArg,...]), anchored on a valid receiver
// permitted by the active PowerShell mode (expression mode vs command argument mode).
func isPowerShellMethodCallPrefixWithMode(prefix string, exprMode, allowInlineAssign, allowComma bool) bool {
	if prefix == "" {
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
		return hasValidPSMemberReceiver(prefix, identStart-1, exprMode, allowInlineAssign, allowComma)
	}
	return false
}

func isPowerShellMethodCallPrefix(prefix string) bool {
	return isPowerShellMethodCallPrefixWithMode(prefix, true, true, true)
}

type psTokenMode int

const (
	psModeDefault psTokenMode = iota
	psModeAssignRHS
	psModeMethodArgs
)

func psMethodCallContext(tokens []shellToken, psMode psTokenMode) (exprMode, allowInlineAssign, allowComma bool) {
	switch psMode {
	case psModeMethodArgs:
		return true, false, true
	case psModeAssignRHS:
		if len(tokens) == 0 {
			return true, false, true
		}
		valid, expectOp := evalPSSafeExprPrefix(tokens, true)
		if valid && expectOp {
			return true, false, true
		}
		return false, false, false
	}
	if len(tokens) == 0 {
		return true, true, false
	}
	if rhsIdx, rhsRawFirst, ok := extractPSScalarAssignPrefix(tokens); ok {
		var rhsToks []shellToken
		if rhsRawFirst != "" {
			firstToks, code, _ := tokenizeSegmentForDialectWithMode(rhsRawFirst, DialectPowerShell, false, psModeAssignRHS)
			if code != DenialNone {
				return false, false, false
			}
			rhsToks = make([]shellToken, 0, len(firstToks)+len(tokens)-rhsIdx)
			rhsToks = append(rhsToks, firstToks...)
			rhsToks = append(rhsToks, tokens[rhsIdx:]...)
		} else {
			rhsToks = tokens[rhsIdx:]
		}
		if len(rhsToks) == 0 {
			return true, false, true
		}
		valid, expectOp := evalPSSafeExprPrefix(rhsToks, true)
		if valid && expectOp {
			return true, false, true
		}
		return false, false, false
	}
	valid, expectOp := evalPSSafeExprPrefix(tokens, true)
	if valid && expectOp {
		return true, false, false
	}
	return false, false, false
}

func tokenizeSegmentForDialect(seg string, dialect ShellDialect, autoCompat bool) ([]shellToken, DenialCode, string) {
	return tokenizeSegmentForDialectWithMode(seg, dialect, autoCompat, psModeDefault)
}

func tokenizeSegmentForDialectWithMode(seg string, dialect ShellDialect, autoCompat bool, psMode psTokenMode) ([]shellToken, DenialCode, string) {
	if dialect == "" || dialect == DialectAuto {
		dialect = DialectPOSIX
	}
	var tokens []shellToken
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
		tokens = append(tokens, shellToken{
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
			var nxt byte
			if i+1 < len(seg) {
				nxt = seg[i+1]
			}
			splitCall := nxt == '"' || nxt == '\'' || nxt == '{' || nxt == '(' || nxt == '$'
			if !splitCall && ch == '&' && len(tokens) == 0 && nxt != 0 && nxt != ' ' && nxt != '\t' && nxt != '\n' && nxt != '\r' && nxt != '&' && nxt != '>' {
				splitCall = true
			}
			if splitCall {
				tokens = append(tokens, shellToken{val: string(ch), raw: string(ch)})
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
		if (dialect == DialectPowerShell || (autoCompat && len(tokens) > 0 && !tokens[len(tokens)-1].leadQuoted() && (tokens[len(tokens)-1].val == "&" || tokens[len(tokens)-1].val == "."))) && ch == '{' && !hasToken {
			endIdx, c, msg := consumeBalancedBrace(seg, i, DialectPowerShell)
			if c != DenialNone {
				return nil, c, msg
			}
			body := strings.TrimSpace(seg[i+1 : endIdx])
			tokens = append(tokens, shellToken{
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
			tokens = append(tokens, shellToken{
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
			if dialect == DialectPowerShell {
				rawPrefix := stripPSLineCont(seg[tokStart:i])
				exprMode, allowInlineAssign, allowComma := psMethodCallContext(tokens, psMode)
				isCallArgList = isPowerShellMethodCallPrefixWithMode(rawPrefix, exprMode, allowInlineAssign, allowComma)
			} else if dialect == DialectPOSIX {
				prevByte := seg[i-1]
				isCallArgList = isIdentContByte(prevByte)
			}
			if dialect == DialectPowerShell && !isCallArgList {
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
					if subToks, sc, smsg := tokenizeSegmentForDialectWithMode(inner, dialect, autoCompat, childMode); sc == DenialNone {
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

func tokenizeSegment(seg string) []string {
	toks, _, _ := tokenizeSegmentForDialect(seg, DialectPOSIX, true)
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.val
	}
	return out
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

func evalPSSafeExprPrefix(toks []shellToken, allowAlreadyScannedCmdSub bool) (valid bool, expectOperand bool) {
	if len(toks) == 0 {
		return true, true
	}
	if len(toks) == 1 && toks[0].isBlock {
		return true, false
	}
	expectOperand = true
	for _, t := range toks {
		if t.isBlock || (!t.leadQuoted() && (t.val == "&" || t.val == "." || t.val == "|")) {
			return false, false
		}
		low := strings.ToLower(t.val)
		if expectOperand {
			if !t.leadQuoted() && (low == "-not" || low == "-bnot" || t.val == "!") {
				continue
			}
			rawCheck := t.raw
			if rawCheck == "" {
				rawCheck = t.val
			}
			if !t.leadQuoted() && isSafePSAttachedUnaryOrCast(rawCheck, allowAlreadyScannedCmdSub) {
				expectOperand = strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
				continue
			}
			if !isSafePSValueToken(t, allowAlreadyScannedCmdSub) {
				return false, false
			}
			if strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",") {
				expectOperand = true
			} else {
				expectOperand = false
			}
			continue
		}
		if !t.leadQuoted() && psExprOperators[low] {
			expectOperand = true
			continue
		}
		rawCheck := t.raw
		if rawCheck == "" {
			rawCheck = t.val
		}
		if !t.leadQuoted() && isSafePSAttachedBinaryOp(rawCheck, allowAlreadyScannedCmdSub) {
			expectOperand = strings.HasSuffix(t.raw, ",") || strings.HasSuffix(t.val, ",")
			continue
		}
		return false, false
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
		return "", true, true
	}
	rhsToks, code, _ := tokenizeSegmentForDialectWithMode(rhsStr, DialectPowerShell, false, psModeAssignRHS)
	if code != DenialNone {
		return rhsStr, false, true
	}
	covered := allCmdSubsCoveredByParent(tokens, rhsToks)
	return rhsStr, isSafePowerShellExprRHS(rhsToks, covered), true
}

type posixGroupKind uint8

const (
	posixGroupParen posixGroupKind = '('
	posixGroupBrace posixGroupKind = '{'
	posixGroupIf    posixGroupKind = 'i'
	posixGroupLoop  posixGroupKind = 'l'
	posixGroupCase  posixGroupKind = 'c'
)

type posixGroupFrame struct {
	kind         posixGroupKind
	openSegIdx   int
	caseSawIn    bool
	openedByPipe bool
}

func hasEvenQuoteParity(s string) bool {
	return strings.Count(s, `"`)%2 == 0 && strings.Count(s, `'`)%2 == 0
}

func stripLeadingPOSIXBrace(s string) (string, bool) {
	if s == "{" {
		return "", true
	}
	if strings.HasPrefix(s, "{ ") || strings.HasPrefix(s, "{\t") {
		return strings.TrimSpace(s[1:]), true
	}
	return s, false
}

func stripTrailingPOSIXBrace(s string) (string, bool) {
	if !hasEvenQuoteParity(s) {
		return s, false
	}
	if s == "}" {
		return "", true
	}
	if strings.HasSuffix(s, " }") || strings.HasSuffix(s, "\t}") {
		return strings.TrimSpace(s[:len(s)-1]), true
	}
	if strings.HasSuffix(s, ";}") {
		return strings.TrimSpace(s[:len(s)-2]), true
	}
	return s, false
}

func cutLeadingPOSIXKeyword(s string) (kw, rest string, ok bool) {
	if s == "" || s[0] == '"' || s[0] == '\'' || s[0] == '\\' {
		return "", s, false
	}
	end := len(s)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == ' ' || ch == '\t' || ch == '(' || ch == '{' {
			end = i
			break
		}
	}
	kw = s[:end]
	switch kw {
	case "if", "then", "elif", "else", "fi",
		"for", "while", "until", "do", "done",
		"case", "in", "esac":
		return kw, strings.TrimSpace(s[end:]), true
	}
	return "", s, false
}

func hasOpenPOSIXCompound(stack []posixGroupFrame) bool {
	for _, f := range stack {
		if f.kind == posixGroupIf || f.kind == posixGroupLoop || f.kind == posixGroupCase {
			return true
		}
	}
	return false
}

func skipPOSIXQuotedOrSubst(s string, i int) (int, bool) {
	switch s[i] {
	case '\'':
		closeIdx := strings.IndexByte(s[i+1:], '\'')
		if closeIdx < 0 {
			return 0, false
		}
		return i + 1 + closeIdx + 1, true
	case '"':
		for j := i + 1; j < len(s); j++ {
			ch := s[j]
			if ch == '\\' && j+1 < len(s) {
				j++
				continue
			}
			if ch == '$' && j+1 < len(s) && s[j+1] == '(' {
				endIdx, code, _ := consumeBalancedParen(s, j+1, DialectPOSIX)
				if code != DenialNone {
					return 0, false
				}
				j = endIdx
				continue
			}
			if ch == '`' {
				endIdx, code, _ := consumeBalancedBacktick(s, j)
				if code != DenialNone {
					return 0, false
				}
				j = endIdx
				continue
			}
			if ch == '"' {
				return j + 1, true
			}
		}
		return 0, false
	case '\\':
		if i+1 < len(s) {
			return i + 2, true
		}
		return i + 1, true
	case '$':
		if i+1 < len(s) && s[i+1] == '(' {
			endIdx, code, _ := consumeBalancedParen(s, i+1, DialectPOSIX)
			if code != DenialNone {
				return 0, false
			}
			return endIdx + 1, true
		}
	case '`':
		endIdx, code, _ := consumeBalancedBacktick(s, i)
		if code != DenialNone {
			return 0, false
		}
		return endIdx + 1, true
	}
	return i + 1, true
}

func stripPOSIXCaseHeaderIn(rest string) (wordAndIn, afterIn string, sawIn bool) {
	i := 0
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
		i++
	}
	wordStart := i
	for i < len(rest) && rest[i] != ' ' && rest[i] != '\t' {
		next, ok := skipPOSIXQuotedOrSubst(rest, i)
		if !ok {
			return "", "", false
		}
		i = next
	}
	if i == wordStart {
		return "", "", false
	}
	for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t') {
		i++
	}
	if !strings.HasPrefix(rest[i:], "in") {
		return "", "", false
	}
	endIn := i + 2
	if endIn < len(rest) && rest[endIn] != ' ' && rest[endIn] != '\t' && rest[endIn] != '(' {
		return "", "", false
	}
	return strings.TrimSpace(rest[:endIn]), strings.TrimSpace(rest[endIn:]), true
}

func startsWithPOSIXRedirection(s string) bool {
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	return i < len(s) && (s[i] == '<' || s[i] == '>')
}

func stripPOSIXCasePattern(s string) (patPrefix, rest string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", "", false
	}
	startsWithParen := s[0] == '('
	i := 0
	if startsWithParen {
		i = 1
	}
	for i < len(s) {
		ch := s[i]
		if ch == ' ' || ch == '\t' {
			return "", "", false
		}
		if ch == '\'' || ch == '"' || ch == '\\' || ch == '`' || (ch == '$' && i+1 < len(s) && s[i+1] == '(') {
			next, stepOK := skipPOSIXQuotedOrSubst(s, i)
			if !stepOK {
				return "", "", false
			}
			i = next
			continue
		}
		if ch == ')' {
			if (startsWithParen && i == 1) || (!startsWithParen && i == 0) {
				return "", "", false
			}
			after := strings.TrimSpace(s[i+1:])
			if startsWithParen && (after == "" || startsWithPOSIXRedirection(after)) {
				return "", "", false
			}
			return s[:i+1], after, true
		}
		i++
	}
	return "", "", false
}

func matchTrailingCompoundCloser(s string, kind posixGroupKind) bool {
	switch s {
	case "fi":
		return kind == posixGroupIf
	case "done":
		return kind == posixGroupLoop
	case "esac":
		return kind == posixGroupCase
	}
	return false
}

// stripPOSIXGroupDelimiters peels leading POSIX subshell/brace/compound openers and
// trailing matching closers while tracking stack state uniformly for prepass and execution.
func stripPOSIXGroupDelimiters(
	workSeg string,
	stack []posixGroupFrame,
	segIdx int,
	pipedInto bool,
) (stripped string, nextStack []posixGroupFrame, opened []posixGroupKind, closed []posixGroupFrame, caseScanPrefixes []string) {
	cur := append([]posixGroupFrame(nil), stack...)
	for {
		workSeg = strings.TrimSpace(workSeg)
		if workSeg == "" {
			break
		}
		if len(cur) > 0 && cur[len(cur)-1].kind == posixGroupCase && cur[len(cur)-1].caseSawIn {
			if patPrefix, rest, ok := stripPOSIXCasePattern(workSeg); ok {
				caseScanPrefixes = append(caseScanPrefixes, patPrefix)
				workSeg = rest
				continue
			}
		}
		if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") && !strings.HasPrefix(workSeg, "@(") {
			cur = append(cur, posixGroupFrame{kind: posixGroupParen, openSegIdx: segIdx})
			opened = append(opened, posixGroupParen)
			workSeg = strings.TrimSpace(workSeg[1:])
			continue
		}
		if next, ok := stripLeadingPOSIXBrace(workSeg); ok {
			cur = append(cur, posixGroupFrame{
				kind:         posixGroupBrace,
				openSegIdx:   segIdx,
				openedByPipe: pipedInto && len(opened) == 0,
			})
			opened = append(opened, posixGroupBrace)
			workSeg = next
			continue
		}
		if kw, rest, ok := cutLeadingPOSIXKeyword(workSeg); ok {
			switch kw {
			case "if":
				cur = append(cur, posixGroupFrame{
					kind:         posixGroupIf,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				})
				opened = append(opened, posixGroupIf)
				workSeg = rest
				continue
			case "while", "until":
				cur = append(cur, posixGroupFrame{
					kind:         posixGroupLoop,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				})
				opened = append(opened, posixGroupLoop)
				workSeg = rest
				continue
			case "for":
				cur = append(cur, posixGroupFrame{
					kind:         posixGroupLoop,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				})
				opened = append(opened, posixGroupLoop)
			case "case":
				f := posixGroupFrame{
					kind:         posixGroupCase,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				}
				if wordAndIn, afterIn, sawIn := stripPOSIXCaseHeaderIn(rest); sawIn {
					f.caseSawIn = true
					cur = append(cur, f)
					opened = append(opened, posixGroupCase)
					caseScanPrefixes = append(caseScanPrefixes, "case "+wordAndIn)
					workSeg = afterIn
					if workSeg != "" {
						continue
					}
				} else {
					cur = append(cur, f)
					opened = append(opened, posixGroupCase)
					caseScanPrefixes = append(caseScanPrefixes, workSeg)
					workSeg = ""
				}
			case "then", "elif", "else", "do":
				if hasOpenPOSIXCompound(cur) {
					workSeg = rest
					continue
				}
			case "in":
				if len(cur) > 0 && cur[len(cur)-1].kind == posixGroupCase && !cur[len(cur)-1].caseSawIn {
					cur[len(cur)-1].caseSawIn = true
					workSeg = rest
					if workSeg != "" {
						continue
					}
				}
			}
		}
		break
	}

	openParens := 0
	openBraces := 0
	for _, f := range cur {
		switch f.kind {
		case posixGroupParen:
			openParens++
		case posixGroupBrace:
			openBraces++
		}
	}

	type peelStep struct {
		kind   posixGroupKind
		before string
	}
	var peeled []peelStep
	cand := workSeg
	peeledParens := 0
	peeledBraces := 0
	for {
		if strings.HasSuffix(cand, ")") && hasEvenQuoteParity(cand) && peeledParens < openParens {
			peeled = append(peeled, peelStep{kind: posixGroupParen, before: cand})
			peeledParens++
			cand = strings.TrimSpace(cand[:len(cand)-1])
			continue
		}
		if next, ok := stripTrailingPOSIXBrace(cand); ok && peeledBraces < openBraces {
			peeled = append(peeled, peelStep{kind: posixGroupBrace, before: cand})
			peeledBraces++
			cand = next
			continue
		}
		break
	}

	// Match compound closer (`fi`/`done`/`esac`) if cand is literally one, then verify
	// peeled trailing `)` / `}` unwind cur in exact LIFO stack order.
	if len(cur) > 0 && matchTrailingCompoundCloser(cand, cur[len(cur)-1].kind) {
		closed = append(closed, cur[len(cur)-1])
		cur = cur[:len(cur)-1]
		cand = ""
	}
	matchedAll := true
	for idx := len(peeled) - 1; idx >= 0; idx-- {
		if len(cur) > 0 && cur[len(cur)-1].kind == peeled[idx].kind {
			closed = append(closed, cur[len(cur)-1])
			cur = cur[:len(cur)-1]
		} else {
			matchedAll = false
			break
		}
	}
	if !matchedAll {
		// Partial mismatch: keep original workSeg and stack state before peeling trailing closers.
		if len(closed) > 0 {
			// Undo only if a compound closer was popped before a mismatched peeled closer.
			for k := len(closed) - 1; k >= 0; k-- {
				cur = append(cur, closed[k])
			}
			closed = nil
		}
		cand = workSeg
	}

	return cand, cur, opened, closed, caseScanPrefixes
}
