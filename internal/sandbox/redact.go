package sandbox

import (
	"regexp"
	"strings"

	"crossverify/internal/types"
)

// RedactionMarker is the deterministic placeholder substituted for redacted secret material.
const RedactionMarker = "[REDACTED_SECRET]"

var (
	pemBeginRe = regexp.MustCompile(`-----BEGIN [A-Z0-9 -]*PRIVATE KEY[A-Z0-9 -]*-----`)
	pemEndRe   = regexp.MustCompile(`-----END [A-Z0-9 -]*PRIVATE KEY[A-Z0-9 -]*-----`)

	crossverifyEnvTokenRe = regexp.MustCompile(`(?i)\b(CROSSVERIFY_OVERRIDE_TOKEN\s*=\s*)(?:"([^"\r\n]+)"|'([^'\r\n]+)'|([^\s"'` + "`" + `;|&)]+))`)
	ovrTokenRe            = regexp.MustCompile(`\bovr_[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+)*`)

	authBearerQuotedRe = regexp.MustCompile(`(?i)(["']Authorization["']\s*:\s*["']Bearer\s+)([^"'\s]{6,})(["'])`)
	authBearerHeaderRe = regexp.MustCompile(`(?i)\b(Authorization\s*:\s*Bearer\s+)(\$\{[^}\s]+\}|\{\{[^}\s]+\}\}|[^\s"'` + "`" + `,;}\]]{6,})`)

	openAIAnthropicKeyRe = regexp.MustCompile(`\bsk-[A-Za-z0-9][A-Za-z0-9_\-]{16,}`)
	githubTokenRe        = regexp.MustCompile(`\b(?:gh[pousr]_[A-Za-z0-9_]{10,}|github_pat_[A-Za-z0-9_]{10,})`)
	awsAccessKeyRe       = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	googleAPIKeyRe       = regexp.MustCompile(`\bAIza[0-9A-Za-z_\-]{20,}`)
	slackTokenRe         = regexp.MustCompile(`\bxox[baprs]-[0-9A-Za-z\-]{10,}`)

	credAssignRe = regexp.MustCompile(
		`(?i)((?:"[A-Za-z0-9_]*?(?:api_?key|secret_?key|secret|access_?token|auth_?token|password|passwd|private_?key)"|'[A-Za-z0-9_]*?(?:api_?key|secret_?key|secret|access_?token|auth_?token|password|passwd|private_?key)'|\b[A-Za-z0-9_]*?(?:api_?key|secret_?key|secret|access_?token|auth_?token|password|passwd|private_?key))\s*(?::=|=|:)\s*)(?:"([^"\r\n]*)"|'([^'\r\n]*)'|` + "`" + `([^` + "`" + `\r\n]*)` + "`" + `|(\$\{[^}\s]+\}|\{\{[^}\s]+\}\}|[^\s"'` + "`" + `,;#)}\]&]+))`,
	)

	envVarPlaceholderRe = regexp.MustCompile(`^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|%[A-Za-z_][A-Za-z0-9_]*%|\{\{[^}]+\}\}|<[^>\s]+>)$`)
	codeSelectorRe      = regexp.MustCompile(`^(?:cfg|config|req|res|opts|options|this|self|env|ctx|s|c|m|p|r)\.[A-Za-z_][A-Za-z0-9_]*$`)
	pemBase64LineRe     = regexp.MustCompile(`^[A-Za-z0-9+/]{12,}={0,2}$`)
)

func containsRedactionMarker(s string) bool {
	return strings.Contains(s, "[REDACTED")
}

func isPlaceholderSecretValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" || containsRedactionMarker(trimmed) {
		return true
	}
	if envVarPlaceholderRe.MatchString(trimmed) {
		return true
	}
	switch strings.ToLower(trimmed) {
	case "true", "false", "null", "none", "nil", "undefined", "placeholder", "changeme":
		return true
	}
	return false
}

func isUnquotedCodeExpression(val, prefixWithSep string) bool {
	if strings.HasSuffix(strings.TrimSpace(prefixWithSep), ":=") {
		return true
	}
	if strings.ContainsAny(val, "()[]{}") {
		return true
	}
	if codeSelectorRe.MatchString(val) && !strings.ContainsAny(val, "0123456789") {
		return true
	}
	return false
}

func appendMergedLineRange(ranges []types.LineRange, lineNo int) []types.LineRange {
	if lineNo <= 0 {
		return ranges
	}
	if len(ranges) > 0 && ranges[len(ranges)-1].EndLine+1 == lineNo {
		ranges[len(ranges)-1].EndLine = lineNo
		return ranges
	}
	return append(ranges, types.LineRange{StartLine: lineNo, EndLine: lineNo})
}

// advancePEMState tracks whether line-by-line scanning is inside an open PEM private key block.
func advancePEMState(line string, inPEM bool) bool {
	if inPEM {
		if pemEndRe.MatchString(line) {
			return false
		}
		return true
	}
	if beginLoc := pemBeginRe.FindStringIndex(line); beginLoc != nil {
		if pemEndRe.FindStringIndex(line[beginLoc[1]:]) != nil {
			return false
		}
		return true
	}
	return false
}

func replaceMatchesWithFunc(s string, re *regexp.Regexp, fn func(match string, submatches []string) (string, bool)) (string, int) {
	locs := re.FindAllStringSubmatchIndex(s, -1)
	if len(locs) == 0 {
		return s, 0
	}
	var b strings.Builder
	b.Grow(len(s))
	last := 0
	count := 0
	for _, loc := range locs {
		start, end := loc[0], loc[1]
		subCount := len(loc) / 2
		subs := make([]string, subCount)
		for i := 0; i < subCount; i++ {
			if loc[2*i] >= 0 && loc[2*i+1] >= 0 {
				subs[i] = s[loc[2*i]:loc[2*i+1]]
			}
		}
		repl, changed := fn(s[start:end], subs)
		if !changed {
			continue
		}
		b.WriteString(s[last:start])
		b.WriteString(repl)
		last = end
		count++
	}
	if count == 0 {
		return s, 0
	}
	b.WriteString(s[last:])
	return b.String(), count
}

func redactInlinePatterns(s string) (string, int) {
	if s == "" {
		return s, 0
	}
	total := 0
	out := s

	// 1. CROSSVERIFY_OVERRIDE_TOKEN=<val>
	out, n := replaceMatchesWithFunc(out, crossverifyEnvTokenRe, func(_ string, subs []string) (string, bool) {
		prefix := subs[1]
		switch {
		case subs[2] != "":
			if isPlaceholderSecretValue(subs[2]) {
				return "", false
			}
			return prefix + `"` + RedactionMarker + `"`, true
		case subs[3] != "":
			if isPlaceholderSecretValue(subs[3]) {
				return "", false
			}
			return prefix + `'` + RedactionMarker + `'`, true
		case subs[4] != "":
			if isPlaceholderSecretValue(subs[4]) {
				return "", false
			}
			return prefix + RedactionMarker, true
		default:
			return "", false
		}
	})
	total += n

	// 2. CrossVerify override bearer tokens (ovr_..., min 8 chars after prefix)
	out, n = replaceMatchesWithFunc(out, ovrTokenRe, func(match string, _ []string) (string, bool) {
		if len(match) < len("ovr_")+8 || containsRedactionMarker(match) {
			return "", false
		}
		return RedactionMarker, true
	})
	total += n

	// 3. Authorization: Bearer <token> (quoted dict/JSON and raw header)
	out, n = replaceMatchesWithFunc(out, authBearerQuotedRe, func(_ string, subs []string) (string, bool) {
		if isPlaceholderSecretValue(subs[2]) {
			return "", false
		}
		return subs[1] + RedactionMarker + subs[3], true
	})
	total += n
	out, n = replaceMatchesWithFunc(out, authBearerHeaderRe, func(_ string, subs []string) (string, bool) {
		if isPlaceholderSecretValue(subs[2]) {
			return "", false
		}
		return subs[1] + RedactionMarker, true
	})
	total += n

	// 4. Provider-specific high-confidence secret formats
	for _, re := range []*regexp.Regexp{
		openAIAnthropicKeyRe,
		githubTokenRe,
		awsAccessKeyRe,
		googleAPIKeyRe,
		slackTokenRe,
	} {
		out, n = replaceMatchesWithFunc(out, re, func(match string, _ []string) (string, bool) {
			if containsRedactionMarker(match) {
				return "", false
			}
			return RedactionMarker, true
		})
		total += n
	}

	// 5. Generic credential assignments with non-placeholder values >= 8 chars
	out, n = replaceMatchesWithFunc(out, credAssignRe, func(_ string, subs []string) (string, bool) {
		prefix := subs[1]
		var quote, val string
		quoted := false
		switch {
		case subs[2] != "":
			quote = `"`
			val = subs[2]
			quoted = true
		case subs[3] != "":
			quote = `'`
			val = subs[3]
			quoted = true
		case subs[4] != "":
			quote = "`"
			val = subs[4]
			quoted = true
		case subs[5] != "":
			val = subs[5]
		default:
			return "", false
		}
		if len(val) < 8 || isPlaceholderSecretValue(val) {
			return "", false
		}
		if !quoted && isUnquotedCodeExpression(val, prefix) {
			return "", false
		}
		if quoted {
			return prefix + quote + RedactionMarker + quote, true
		}
		return prefix + RedactionMarker, true
	})
	total += n

	return out, total
}

func redactSingleLine(line string, inPEM bool, pemDiffMode bool) (redacted string, nextInPEM bool, nextDiffMode bool, count int) {
	if inPEM {
		// In unified diff output, terminate PEM tracking at section/hunk boundaries so a partial
		// diff hunk cannot redact unrelated subsequent files.
		if pemDiffMode && (strings.HasPrefix(line, "diff --git ") ||
			strings.HasPrefix(line, "@@ ") ||
			strings.HasPrefix(line, "--- ") ||
			strings.HasPrefix(line, "+++ ") ||
			strings.HasPrefix(line, "... [truncated")) {
			return redactSingleLine(line, false, false)
		}
		diffPrefix := ""
		if pemDiffMode && len(line) > 0 && (line[0] == '+' || line[0] == '-' || line[0] == ' ') {
			diffPrefix = line[:1]
		}
		if endLoc := pemEndRe.FindStringIndex(line); endLoc != nil {
			suffix, n := redactInlinePatterns(line[endLoc[1]:])
			return diffPrefix + RedactionMarker + suffix, false, false, 1 + n
		}
		return diffPrefix + RedactionMarker, true, pemDiffMode, 1
	}

	if beginLoc := pemBeginRe.FindStringIndex(line); beginLoc != nil {
		prefixRaw := line[:beginLoc[0]]
		afterBegin := line[beginLoc[1]:]
		if endLoc := pemEndRe.FindStringIndex(afterBegin); endLoc != nil {
			prefixRed, n1 := redactInlinePatterns(prefixRaw)
			suffixRed, n2 := redactInlinePatterns(afterBegin[endLoc[1]:])
			return prefixRed + RedactionMarker + suffixRed, false, false, 1 + n1 + n2
		}
		prefixRed, n1 := redactInlinePatterns(prefixRaw)
		diffMode := prefixRaw == "+" || prefixRaw == "-" || prefixRaw == " "
		return prefixRed + RedactionMarker, true, diffMode, 1 + n1
	}

	out, n := redactInlinePatterns(line)
	return out, false, false, n
}

func isPEMInteriorBodyCandidate(line string, diffMode bool) bool {
	body := line
	if diffMode {
		if len(body) == 0 || (body[0] != '+' && body[0] != '-' && body[0] != ' ') {
			return false
		}
		body = body[1:]
	}
	trimmed := strings.TrimSpace(body)
	if trimmed == "" {
		return false
	}
	if pemBase64LineRe.MatchString(trimmed) {
		return true
	}
	low := strings.ToLower(trimmed)
	return strings.HasPrefix(low, "proc-type:") ||
		strings.HasPrefix(low, "dek-info:") ||
		strings.HasPrefix(low, "version:") ||
		strings.HasPrefix(low, "comment:")
}

func isPEMDiffBoundaryLine(line string) bool {
	return strings.HasPrefix(line, "diff --git ") ||
		strings.HasPrefix(line, "@@ ") ||
		strings.HasPrefix(line, "--- ") ||
		strings.HasPrefix(line, "+++ ") ||
		strings.HasPrefix(line, "... [truncated")
}

func redactLinesWithRangesState(raw string, startLine int, initialInPEM bool) (redacted string, visible []types.LineRange, redactedRanges []types.LineRange, count int) {
	if raw == "" {
		return "", nil, nil, 0
	}
	if startLine < 1 {
		startLine = 1
	}

	type lineEntry struct {
		orig       string
		red        string
		lineEnding string
		lineCount  int
		modified   bool
	}

	var entries []lineEntry
	inPEM := initialInPEM
	pemDiffMode := false
	offset := 0
	for offset < len(raw) {
		relNL := strings.IndexByte(raw[offset:], '\n')
		var contentEnd, nextOffset int
		var lineEnding string
		if relNL < 0 {
			contentEnd = len(raw)
			nextOffset = len(raw)
		} else {
			contentEnd = offset + relNL
			nextOffset = contentEnd + 1
			lineEnding = "\n"
			if contentEnd > offset && raw[contentEnd-1] == '\r' {
				contentEnd--
				lineEnding = "\r\n"
			}
		}

		origLine := raw[offset:contentEnd]
		wasInPEM := inPEM
		redLine, nextPEM, nextDiff, lineCount := redactSingleLine(origLine, inPEM, pemDiffMode)
		inPEM = nextPEM
		pemDiffMode = nextDiff

		// Handle orphan "-----END ... PRIVATE KEY-----" lines whose BEGIN fell outside a diff hunk
		// or windowed slice: redact the END line itself and walk backwards across contiguous PEM
		// body lines up to the nearest diff/section boundary.
		if !wasInPEM && !inPEM {
			if endLoc := pemEndRe.FindStringIndex(origLine); endLoc != nil {
				prefixRaw := origLine[:endLoc[0]]
				diffMode := prefixRaw == "+" || prefixRaw == "-" || prefixRaw == " "
				diffPrefix := ""
				if diffMode {
					diffPrefix = prefixRaw
				}
				suffixRed, nSuf := redactInlinePatterns(origLine[endLoc[1]:])
				if diffMode {
					redLine = diffPrefix + RedactionMarker + suffixRed
				} else {
					prefixRed, nPre := redactInlinePatterns(prefixRaw)
					redLine = prefixRed + RedactionMarker + suffixRed
					nSuf += nPre
				}
				lineCount = 1 + nSuf
				for j := len(entries) - 1; j >= 0; j-- {
					prevOrig := entries[j].orig
					if isPEMDiffBoundaryLine(prevOrig) {
						break
					}
					if !isPEMInteriorBodyCandidate(prevOrig, diffMode) {
						break
					}
					prevPrefix := ""
					if diffMode && len(prevOrig) > 0 && (prevOrig[0] == '+' || prevOrig[0] == '-' || prevOrig[0] == ' ') {
						prevPrefix = prevOrig[:1]
					}
					if !entries[j].modified {
						entries[j].lineCount = 1
					}
					entries[j].red = prevPrefix + RedactionMarker
					entries[j].modified = true
				}
			}
		}

		entries = append(entries, lineEntry{
			orig:       origLine,
			red:        redLine,
			lineEnding: lineEnding,
			lineCount:  lineCount,
			modified:   lineCount > 0 || redLine != origLine,
		})
		offset = nextOffset
	}

	var b strings.Builder
	b.Grow(len(raw))
	for i, e := range entries {
		lineNo := startLine + i
		b.WriteString(e.red)
		b.WriteString(e.lineEnding)
		if e.modified {
			redactedRanges = appendMergedLineRange(redactedRanges, lineNo)
			if e.lineCount > 0 {
				count += e.lineCount
			} else {
				count++
			}
		} else {
			visible = appendMergedLineRange(visible, lineNo)
		}
	}
	return b.String(), visible, redactedRanges, count
}

// RedactLinesWithRanges masks secret values across lines starting at startLine (>= 1),
// returning the redacted text, merged contiguous visible line ranges, merged contiguous
// redacted line ranges, and the total redaction count.
func RedactLinesWithRanges(raw string, startLine int) (redacted string, visible []types.LineRange, redactedRanges []types.LineRange, count int) {
	return redactLinesWithRangesState(raw, startLine, false)
}

// RedactSecrets masks high-confidence secrets, private key blocks, bearer headers,
// override tokens, and credential assignments in raw text before egress to models.
func RedactSecrets(raw string) (redacted string, count int) {
	redacted, _, _, count = redactLinesWithRangesState(raw, 1, false)
	return redacted, count
}
