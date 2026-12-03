package hook

import "strings"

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
	isFunc       bool
}

func hasEvenQuoteParity(s string) bool {
	return strings.Count(s, `"`)%2 == 0 && strings.Count(s, `'`)%2 == 0
}

func stripLeadingPOSIXNegation(s string) (string, bool) {
	if s == "!" {
		return "", true
	}
	if strings.HasPrefix(s, "!") && (s[1] == ' ' || s[1] == '\t' || s[1] == '\n' || s[1] == '\r') {
		return strings.TrimSpace(s[1:]), true
	}
	return s, false
}

func stripLeadingPOSIXFunctionHeader(s string) (rest string, bodyKind posixGroupKind, ok bool) {
	i := 0
	sawFunctionKw := false
	if strings.HasPrefix(s, "function") && len(s) > len("function") && (s[len("function")] == ' ' || s[len("function")] == '\t') {
		sawFunctionKw = true
		i = len("function")
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	nameStart := i
	for i < len(s) {
		ch := s[i]
		if isIdentContByte(ch) || ch == '-' || ch == '.' || ch == ':' {
			i++
			continue
		}
		break
	}
	if i == nameStart {
		return s, 0, false
	}
	if !sawFunctionKw && i-nameStart == 1 && (s[nameStart] < 'A' || s[nameStart] > 'Z') && (s[nameStart] < 'a' || s[nameStart] > 'z') && s[nameStart] != '_' {
		// 1-char valid POSIX names allowed; only exclude pure digit unless preceded by function keyword.
		if s[nameStart] >= '0' && s[nameStart] <= '9' {
			return s, 0, false
		}
	}
	for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
		i++
	}
	sawParens := false
	if i+1 < len(s) && s[i] == '(' && s[i+1] == ')' {
		sawParens = true
		i += 2
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	if !sawFunctionKw && !sawParens {
		return s, 0, false
	}
	if i >= len(s) {
		return s, 0, false
	}
	switch s[i] {
	case '{':
		return strings.TrimSpace(s[i+1:]), posixGroupBrace, true
	case '(':
		return strings.TrimSpace(s[i+1:]), posixGroupParen, true
	}
	return s, 0, false
}

func stripLeadingPOSIXBrace(s string, inBraceGroup bool) (string, bool) {
	if s == "{" {
		return "", true
	}
	if !strings.HasPrefix(s, "{") {
		return s, false
	}
	if s[1] == ' ' || s[1] == '\t' || s[1] == '{' || s[1] == '(' || s[1] == '}' {
		return strings.TrimSpace(s[1:]), true
	}
	if inBraceGroup {
		firstWord := s
		if sp := strings.IndexAny(s, " \t"); sp > 0 {
			firstWord = s[:sp]
		}
		if !strings.Contains(firstWord, ",") && !strings.Contains(firstWord, "..") && !strings.Contains(firstWord, "}") {
			return strings.TrimSpace(s[1:]), true
		}
	}
	return s, false
}

func hasUnclosedUnquotedBrace(s string) bool {
	depth := 0
	var quote byte
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if quote != 0 {
			if quote == '"' && ch == '\\' && i+1 < len(s) {
				i++
				continue
			}
			if ch == quote {
				quote = 0
			}
			continue
		}
		if ch == '\\' && i+1 < len(s) {
			i++
			continue
		}
		if ch == '\'' || ch == '"' {
			quote = ch
			continue
		}
		if ch == '{' {
			depth++
		} else if ch == '}' && depth > 0 {
			depth--
		}
	}
	return depth > 0
}

func stripTrailingPOSIXBraceWithParity(s string, evenQuotes bool) (string, bool) {
	if !evenQuotes {
		return s, false
	}
	if s == "}" {
		return "", true
	}
	if strings.HasSuffix(s, " }") || strings.HasSuffix(s, "\t}") {
		prefix := strings.TrimSpace(s[:len(s)-1])
		if hasUnclosedUnquotedBrace(prefix) {
			return s, false
		}
		return prefix, true
	}
	if strings.HasSuffix(s, ";}") {
		prefix := strings.TrimSpace(s[:len(s)-2])
		if hasUnclosedUnquotedBrace(prefix) {
			return s, false
		}
		return prefix, true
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
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
	}
	for {
		atomStart := i
		for i < len(s) {
			ch := s[i]
			if ch == ' ' || ch == '\t' || ch == '|' || ch == ')' {
				break
			}
			if ch == '\'' || ch == '"' || ch == '\\' || ch == '`' || (ch == '$' && i+1 < len(s) && s[i+1] == '(') {
				next, stepOK := skipPOSIXQuotedOrSubst(s, i)
				if !stepOK {
					return "", "", false
				}
				i = next
				continue
			}
			i++
		}
		if i == atomStart {
			return "", "", false
		}
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i < len(s) && s[i] == '|' {
			i++
			for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
				i++
			}
			continue
		}
		if i < len(s) && s[i] == ')' {
			after := strings.TrimSpace(s[i+1:])
			if startsWithParen && (after == "" || startsWithPOSIXRedirection(after)) {
				return "", "", false
			}
			return s[:i+1], after, true
		}
		return "", "", false
	}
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
) (stripped string, nextStack []posixGroupFrame, opened []posixGroupFrame, closed []posixGroupFrame, caseScanPrefixes []string, depthExceeded bool) {
	if len(stack) > maxParenDepth {
		return "", nil, nil, nil, nil, true
	}
	cur := append([]posixGroupFrame(nil), stack...)
	pushFrame := func(f posixGroupFrame) bool {
		if len(cur) >= maxParenDepth {
			return false
		}
		cur = append(cur, f)
		opened = append(opened, f)
		return true
	}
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
		if next, ok := stripLeadingPOSIXNegation(workSeg); ok {
			workSeg = next
			continue
		}
		if next, bodyKind, ok := stripLeadingPOSIXFunctionHeader(workSeg); ok {
			if !pushFrame(posixGroupFrame{
				kind:         bodyKind,
				openSegIdx:   segIdx,
				openedByPipe: pipedInto && len(opened) == 0,
				isFunc:       true,
			}) {
				return "", nil, nil, nil, nil, true
			}
			workSeg = next
			continue
		}
		if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") && !strings.HasPrefix(workSeg, "@(") {
			if !pushFrame(posixGroupFrame{kind: posixGroupParen, openSegIdx: segIdx}) {
				return "", nil, nil, nil, nil, true
			}
			workSeg = strings.TrimSpace(workSeg[1:])
			continue
		}
		inBraceGroup := len(cur) > 0 && cur[len(cur)-1].kind == posixGroupBrace
		if next, ok := stripLeadingPOSIXBrace(workSeg, inBraceGroup); ok {
			if !pushFrame(posixGroupFrame{
				kind:         posixGroupBrace,
				openSegIdx:   segIdx,
				openedByPipe: pipedInto && len(opened) == 0,
			}) {
				return "", nil, nil, nil, nil, true
			}
			workSeg = next
			continue
		}
		if kw, rest, ok := cutLeadingPOSIXKeyword(workSeg); ok {
			switch kw {
			case "if":
				if !pushFrame(posixGroupFrame{
					kind:         posixGroupIf,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				}) {
					return "", nil, nil, nil, nil, true
				}
				workSeg = rest
				continue
			case "while", "until":
				if !pushFrame(posixGroupFrame{
					kind:         posixGroupLoop,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				}) {
					return "", nil, nil, nil, nil, true
				}
				workSeg = rest
				continue
			case "for":
				if !pushFrame(posixGroupFrame{
					kind:         posixGroupLoop,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				}) {
					return "", nil, nil, nil, nil, true
				}
			case "case":
				f := posixGroupFrame{
					kind:         posixGroupCase,
					openSegIdx:   segIdx,
					openedByPipe: pipedInto && len(opened) == 0,
				}
				if wordAndIn, afterIn, sawIn := stripPOSIXCaseHeaderIn(rest); sawIn {
					f.caseSawIn = true
					if !pushFrame(f) {
						return "", nil, nil, nil, nil, true
					}
					caseScanPrefixes = append(caseScanPrefixes, "case "+wordAndIn)
					workSeg = afterIn
					if workSeg != "" {
						continue
					}
				} else {
					if !pushFrame(f) {
						return "", nil, nil, nil, nil, true
					}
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

	var peeled []posixGroupKind
	cand := workSeg
	evenQuotes := hasEvenQuoteParity(cand)
	peeledParens := 0
	peeledBraces := 0
	for {
		if strings.HasSuffix(cand, ")") && evenQuotes && peeledParens < openParens {
			peeled = append(peeled, posixGroupParen)
			peeledParens++
			cand = strings.TrimSpace(cand[:len(cand)-1])
			continue
		}
		if next, ok := stripTrailingPOSIXBraceWithParity(cand, evenQuotes); ok && peeledBraces < openBraces {
			peeled = append(peeled, posixGroupBrace)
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
		if len(cur) > 0 && cur[len(cur)-1].kind == peeled[idx] {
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

	return cand, cur, opened, closed, caseScanPrefixes, false
}
