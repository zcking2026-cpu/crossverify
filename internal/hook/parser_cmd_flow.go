package hook

import "strings"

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
