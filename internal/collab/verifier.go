package collab

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// VerifyRequest configures server-side read-only and trusted-command verification
// for canonical findings (F-005, F-004).
type VerifyRequest struct {
	Sandbox         *sandbox.Sandbox
	SnapshotSHA     string
	FindingIDs      []string
	Enrichments     map[string]types.FindingEnrichment
	TrustedCommands map[string]types.VerifyCommand
	CommandIDs      []string
	FindingChecks   []types.FindingValidationCheck
	CreatedBy       string
	Now             time.Time
}

// VerifyResult contains newly observed EvidenceReferences, updated FindingEnrichments,
// and non-fatal verification warnings.
type VerifyResult struct {
	NewEvidence        []types.EvidenceReference
	UpdatedEnrichments map[string]types.FindingEnrichment
	Warnings           []string
}

type fileCheckOutcome struct {
	evidence         *types.EvidenceReference
	evidenceIdx      int
	verified         bool
	rejected         bool
	isBinary         bool
	fullyVisible     bool
	visibilityReason string
	visibleText      string
	reason           string
	path             string
}

var (
	boilerplatePackageRe    = regexp.MustCompile(`^package\s+[A-Za-z_][A-Za-z0-9_]*$`)
	boilerplateImportRe     = regexp.MustCompile(`^import(?:\s+\(|\s+"[^"]*")$`)
	boilerplateFuncDeclRe   = regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)(?:\s*[^\{]*)(?:\{\s*\}|\{)?\s*$`)
	boilerplateTypeDeclRe   = regexp.MustCompile(`^type\s+[A-Za-z_][A-Za-z0-9_]*\s+(?:struct|interface)\s*(?:\{\s*\}|\{)?\s*$`)
	boilerplateCommentRe    = regexp.MustCompile(`^(?://|/\*)`)
	blankDiscardPredicateRe = regexp.MustCompile(`^\s*_\s*=\s*\S+`)
	claimClauseSplitRe      = regexp.MustCompile(`[\r\n;]+|\.(?:\s+|$)|,\s*(?:but|yet|while|whereas|however)\b|\b(?:but|whereas|however)\b`)
	postPosedAbsenceRe      = regexp.MustCompile(
		`\b(?:is|are|was|were)\s+(?:absent|omitted|skipped|unimplemented|not\s+(?:called|used|checked|set|validated|enforced|implemented|present|found|invoked|applied|rotated|configured)|never\s+(?:called|used|checked|set|validated|enforced|invoked|applied|rotated|configured))\b` +
			`|\b(?:is|are|was|were)\s+(?:missing|lacking)\s*(?:$|(?:on|in|at|from|for|when|during|after|before|across|within|here|there|and|or|so|which|that|,)\b)` +
			`|\b(?:missing|absent|omitted|unimplemented|not\s+(?:called|used|checked|set|validated|enforced|implemented|present|found|invoked|applied|rotated|configured)|never\s+(?:called|used|checked|set|validated|enforced|invoked|applied|rotated|configured))\s*$`,
	)
	prePosedAbsenceCueRe = regexp.MustCompile(
		"(?:^|[^a-z0-9_./\"'`-])(" +
			`absence\s+of|omission\s+of|lack\s+of|` +
			`missing|lacks?|lacking|omits?|omitting|omitted|without|skips?|skipping|skipped|absent|never|no|forgets?|forgetting|` +
			`fails?\s+to|failing\s+to|failed\s+to|` +
			`does\s+not|do\s+not|doesn't|don't|did\s+not|didn't|cannot|can't|won't|will\s+not|` +
			`not\s+(?:calling|using|checking|setting|validating|enforcing|rotating|verifying|handling|applying|requiring|implementing|including|honoring|waiting)|` +
			`instead\s+of|rather\s+than|` +
			`(?:should|must)\s+(?:use|call|check|set|validate|enforce|verify|rotate|include|have|require|apply|implement|be)|` +
			`needs?\s+to|expected\s+to|supposed\s+to|` +
			`with\s+zero|zero-value` +
			`)\s+`,
	)
	commaAffirmativeVerbRe = regexp.MustCompile(
		`,\s+(?:calls|uses|returns|sets|assigns|writes|reads|checks|initializes|spawns|discards|invokes|executes|passes|sends|logs|prints|stores|compares|builds|creates|opens|closes|releases|acquires|runs|registers)\b`,
	)
	claimTokenNoiseWordsSet = map[string]bool{
		"var": true, "const": true, "type": true, "func": true, "package": true, "import": true,
		"return": true, "true": true, "false": true, "nil": true, "err": true, "error": true,
		"string": true, "int": true, "bool": true, "byte": true, "any": true, "for": true,
		"else": true, "switch": true, "case": true, "break": true, "continue": true, "defer": true,
		"select": true, "chan": true, "map": true, "make": true, "len": true, "cap": true,
		"append": true, "fmt": true, "the": true, "and": true, "not": true, "with": true,
		"from": true, "that": true, "this": true, "api": true, "http": true, "only": true,
		"out": true, "run": true, "test": true, "line": true, "file": true, "code": true,
		"path": true, "new": true, "get": true, "set": true, "req": true, "res": true,
	}
)

func rejectBoilerplateContentPredicate(fieldName, raw string) error {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) < 4 {
		return fmt.Errorf("%s %q is blank or too short (minimum 4 non-whitespace chars)", fieldName, raw)
	}
	if boilerplatePackageRe.MatchString(trimmed) {
		return fmt.Errorf("%s %q matches only a boilerplate Go package declaration", fieldName, raw)
	}
	if boilerplateImportRe.MatchString(trimmed) {
		return fmt.Errorf("%s %q matches only a boilerplate import declaration", fieldName, raw)
	}
	if !strings.Contains(trimmed, "\n") {
		if boilerplateFuncDeclRe.MatchString(trimmed) {
			return fmt.Errorf("%s %q matches only a bare function/method declaration header", fieldName, raw)
		}
		if boilerplateTypeDeclRe.MatchString(trimmed) {
			return fmt.Errorf("%s %q matches only a bare type declaration header", fieldName, raw)
		}
		if boilerplateCommentRe.MatchString(trimmed) {
			return fmt.Errorf("%s %q matches only a comment", fieldName, raw)
		}
	}
	return nil
}

// ValidateClaimSpecificCheck verifies that chk states a non-trivial, non-declaration
// visible-content predicate or finding-scoped trusted command expectation (F-004).
func ValidateClaimSpecificCheck(chk types.FindingValidationCheck) error {
	hasExpected := chk.ExpectedSubstring != ""
	hasForbidden := chk.ForbiddenSubstring != ""
	cmdID := strings.TrimSpace(chk.CommandID)
	hasCmd := cmdID != ""
	if !hasExpected && !hasForbidden && !hasCmd {
		return errors.New("verification_check must specify expected_substring, forbidden_substring, or command_id")
	}

	if hasExpected {
		if err := rejectBoilerplateContentPredicate("expected_substring", chk.ExpectedSubstring); err != nil {
			return err
		}
	}

	if hasForbidden {
		if err := rejectBoilerplateContentPredicate("forbidden_substring", chk.ForbiddenSubstring); err != nil {
			return err
		}
	}

	if hasCmd {
		trimmedOut := strings.TrimSpace(chk.ExpectedOutput)
		if chk.ExpectedExitCode == nil && !chk.ExpectNonZeroExit && trimmedOut == "" {
			return fmt.Errorf("command %q lacks explicit expected outcome", cmdID)
		}
		if chk.ExpectedExitCode != nil && *chk.ExpectedExitCode == 0 && !chk.ExpectNonZeroExit && trimmedOut == "" {
			return fmt.Errorf("command %q uses generic exit_code=0 without claim-specific expected_output", cmdID)
		}
		if chk.ExpectedExitCode != nil && *chk.ExpectedExitCode == 0 && chk.ExpectNonZeroExit {
			return fmt.Errorf("command %q cannot simultaneously expect exit_code=0 and nonzero exit", cmdID)
		}
		if chk.ExpectedOutput != "" && len(trimmedOut) < 4 {
			return fmt.Errorf("expected_output %q for command %q is blank or too short (minimum 4 non-whitespace chars)", chk.ExpectedOutput, cmdID)
		}
	}

	return nil
}

// isDeterministicGrepAbsenceCommand detects deterministic `git grep` / `grep` absence probes
// expecting exact exit code 1 (zero matches, distinct from exit code >= 2 errors) and extracts
// the concrete search pattern argument.
func isDeterministicGrepAbsenceCommand(chk types.FindingValidationCheck, cmdArgv []string) (string, bool) {
	if chk.ExpectedExitCode == nil || *chk.ExpectedExitCode != 1 || chk.ExpectNonZeroExit {
		return "", false
	}
	if len(cmdArgv) < 2 {
		return "", false
	}
	base := strings.ToLower(strings.TrimSuffix(filepath.Base(strings.TrimSpace(cmdArgv[0])), ".exe"))
	idx := 0
	switch {
	case base == "git" && len(cmdArgv) >= 3 && strings.EqualFold(strings.TrimSpace(cmdArgv[1]), "grep"):
		idx = 2
	case base == "grep":
		idx = 1
	default:
		return "", false
	}
	for i := idx; i < len(cmdArgv); i++ {
		arg := cmdArgv[i]
		if arg == "--" {
			break
		}
		if arg == "-e" || arg == "--regexp" {
			if i+1 < len(cmdArgv) {
				pat := strings.TrimSpace(cmdArgv[i+1])
				if len(pat) >= 3 {
					return pat, true
				}
			}
			return "", false
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		pat := strings.TrimSpace(arg)
		if len(pat) >= 3 {
			return pat, true
		}
		return "", false
	}
	return "", false
}

func splitCamelAndAlphaNumTokens(s string) []string {
	var rawParts []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			rawParts = append(rawParts, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()

	seen := map[string]bool{}
	var out []string
	addTok := func(tok string) {
		low := strings.ToLower(strings.TrimSpace(tok))
		if len(low) < 3 || claimTokenNoiseWordsSet[low] || seen[low] {
			return
		}
		seen[low] = true
		out = append(out, low)
	}
	for _, part := range rawParts {
		addTok(part)
		// Also split camelCase sub-identifiers (e.g., maskSecret -> mask, secret; StatusConflict -> status, conflict).
		runes := []rune(part)
		start := 0
		for i := 1; i < len(runes); i++ {
			prev := runes[i-1]
			curr := runes[i]
			nextIsLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
			isUpper := curr >= 'A' && curr <= 'Z'
			prevLower := prev >= 'a' && prev <= 'z'
			prevUpper := prev >= 'A' && prev <= 'Z'
			if isUpper && (prevLower || (prevUpper && nextIsLower)) {
				addTok(string(runes[start:i]))
				start = i
			}
		}
		if start > 0 && start < len(runes) {
			addTok(string(runes[start:]))
		}
	}
	return out
}

func buildFindingClaimCorpus(enr types.FindingEnrichment) string {
	parts := []string{
		enr.Summary,
		enr.ClaimEvidence,
		enr.ExpectedBehavior,
		enr.ActualBehavior,
		enr.RootCause,
		enr.UserImpact,
		enr.Lineage.ClaimLocation,
		enr.Lineage.RawID,
	}
	return strings.ToLower(strings.Join(parts, "\n"))
}

func isPredicateGroundedInCorpus(fieldName, predicate, corpusLower string) error {
	trimmed := strings.ToLower(strings.TrimSpace(predicate))
	if trimmed != "" && strings.Contains(corpusLower, trimmed) {
		return nil
	}
	tokens := splitCamelAndAlphaNumTokens(predicate)
	if len(tokens) == 0 {
		return fmt.Errorf("%s %q contains no significant identifier/code tokens to anchor to finding claim", fieldName, predicate)
	}
	for _, tok := range tokens {
		if strings.Contains(corpusLower, tok) {
			return nil
		}
	}
	return fmt.Errorf("%s %q is not grounded in the finding's claim or evidence", fieldName, predicate)
}

type claimPolaritySpans struct {
	affirmative []string
	absence     []string
}

func classifyClaimClause(clause string, out *claimPolaritySpans) {
	trimmed := strings.TrimSpace(clause)
	if trimmed == "" {
		return
	}

	if loc := postPosedAbsenceRe.FindStringIndex(trimmed); loc != nil {
		subject := strings.TrimSpace(trimmed[:loc[0]])
		if subject != "" {
			out.absence = append(out.absence, subject)
		}
		trailing := strings.TrimSpace(trimmed[loc[1]:])
		if trailing != "" {
			classifyClaimClause(trailing, out)
		}
		return
	}

	if loc := prePosedAbsenceCueRe.FindStringSubmatchIndex(trimmed); loc != nil {
		prefix := strings.TrimSpace(trimmed[:loc[2]])
		if prefix != "" {
			out.affirmative = append(out.affirmative, prefix)
		}
		suffix := strings.TrimSpace(trimmed[loc[1]:])
		if suffix != "" {
			if cLoc := commaAffirmativeVerbRe.FindStringIndex(suffix); cLoc != nil {
				absPart := strings.TrimSpace(suffix[:cLoc[0]])
				if absPart != "" {
					out.absence = append(out.absence, absPart)
				}
				rest := strings.TrimSpace(strings.TrimPrefix(suffix[cLoc[0]:], ","))
				if rest != "" {
					classifyClaimClause(rest, out)
				}
			} else {
				out.absence = append(out.absence, suffix)
			}
		}
		return
	}

	out.affirmative = append(out.affirmative, trimmed)
}

func extractClaimPolarity(enr types.FindingEnrichment) claimPolaritySpans {
	var out claimPolaritySpans
	for _, field := range []string{
		enr.Summary,
		enr.ClaimEvidence,
		enr.ActualBehavior,
		enr.RootCause,
		enr.UserImpact,
	} {
		low := strings.ToLower(strings.TrimSpace(field))
		if low == "" {
			continue
		}
		for _, clause := range claimClauseSplitRe.Split(low, -1) {
			classifyClaimClause(clause, &out)
		}
	}
	if exp := strings.ToLower(strings.TrimSpace(enr.ExpectedBehavior)); exp != "" {
		out.absence = append(out.absence, exp)
	}
	return out
}

func anySpanContains(spans []string, needle string) bool {
	if needle == "" {
		return false
	}
	for _, s := range spans {
		if strings.Contains(s, needle) {
			return true
		}
	}
	return false
}

func validateExpectedSubstringPolarity(predicate string, polarity claimPolaritySpans) error {
	if blankDiscardPredicateRe.MatchString(predicate) {
		return nil
	}
	trimmed := strings.ToLower(strings.TrimSpace(predicate))
	if trimmed != "" {
		exactAff := anySpanContains(polarity.affirmative, trimmed)
		exactAbs := anySpanContains(polarity.absence, trimmed)
		if exactAff || exactAbs {
			if exactAbs && !exactAff {
				return fmt.Errorf("expected_substring %q contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", predicate)
			}
			return nil
		}
	}

	tokens := splitCamelAndAlphaNumTokens(predicate)
	var (
		anyAff, anyAbs       bool
		longestMatchedLen    int
		longestMatchedHasAff bool
		longestMatchedHasAbs bool
	)
	for _, tok := range tokens {
		aff := anySpanContains(polarity.affirmative, tok)
		abs := anySpanContains(polarity.absence, tok)
		if !aff && !abs {
			continue
		}
		if aff {
			anyAff = true
		}
		if abs {
			anyAbs = true
		}
		if len(tok) > longestMatchedLen {
			longestMatchedLen = len(tok)
			longestMatchedHasAff = aff
			longestMatchedHasAbs = abs
		} else if len(tok) == longestMatchedLen {
			longestMatchedHasAff = longestMatchedHasAff || aff
			longestMatchedHasAbs = longestMatchedHasAbs || abs
		}
	}
	if anyAbs && !anyAff {
		return fmt.Errorf("expected_substring %q contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", predicate)
	}
	if longestMatchedLen > 0 && longestMatchedHasAbs && !longestMatchedHasAff {
		return fmt.Errorf("expected_substring %q target token contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", predicate)
	}
	return nil
}

func validateForbiddenSubstringPolarity(predicate string, polarity claimPolaritySpans) error {
	trimmed := strings.ToLower(strings.TrimSpace(predicate))
	if trimmed != "" {
		exactAff := anySpanContains(polarity.affirmative, trimmed)
		exactAbs := anySpanContains(polarity.absence, trimmed)
		if exactAff || exactAbs {
			if !exactAbs {
				return fmt.Errorf("forbidden_substring %q contradicts affirmative presence claim (missing absence/replacement context in finding claim)", predicate)
			}
			return nil
		}
	}

	tokens := splitCamelAndAlphaNumTokens(predicate)
	var (
		anyAbs               bool
		longestMatchedLen    int
		longestMatchedHasAff bool
		longestMatchedHasAbs bool
	)
	for _, tok := range tokens {
		aff := anySpanContains(polarity.affirmative, tok)
		abs := anySpanContains(polarity.absence, tok)
		if !aff && !abs {
			continue
		}
		if abs {
			anyAbs = true
		}
		if len(tok) > longestMatchedLen {
			longestMatchedLen = len(tok)
			longestMatchedHasAff = aff
			longestMatchedHasAbs = abs
		} else if len(tok) == longestMatchedLen {
			longestMatchedHasAff = longestMatchedHasAff || aff
			longestMatchedHasAbs = longestMatchedHasAbs || abs
		}
	}
	if !anyAbs {
		return fmt.Errorf("forbidden_substring %q lacks absence/missing/replacement context in finding claim (contradicts presence claim or is ambiguous)", predicate)
	}
	if longestMatchedLen > 0 && longestMatchedHasAff && !longestMatchedHasAbs {
		return fmt.Errorf("forbidden_substring %q primary target token appears only in affirmative presence claim", predicate)
	}
	return nil
}

// ValidateCheckBoundToFinding verifies both check shape (ValidateClaimSpecificCheck),
// executable command specificity (rejecting generic nonzero exit without claim-grounded
// expected_output except for deterministic git grep/grep absence probes), claim-corpus
// grounding, and target-specific polarity consistency so opposite-polarity or unrelated
// stored checks cannot confirm a finding (F-003, F-004).
func ValidateCheckBoundToFinding(chk types.FindingValidationCheck, enr types.FindingEnrichment, cmdArgv []string) error {
	if err := ValidateClaimSpecificCheck(chk); err != nil {
		return err
	}
	corpusLower := buildFindingClaimCorpus(enr)
	if strings.TrimSpace(corpusLower) == "" {
		return errors.New("finding lacks claim summary/evidence text to ground verification_check")
	}

	polarity := extractClaimPolarity(enr)

	if chk.ExpectedSubstring != "" {
		if err := isPredicateGroundedInCorpus("expected_substring", chk.ExpectedSubstring, corpusLower); err != nil {
			return err
		}
		if err := validateExpectedSubstringPolarity(chk.ExpectedSubstring, polarity); err != nil {
			return err
		}
	}
	if chk.ForbiddenSubstring != "" {
		if err := isPredicateGroundedInCorpus("forbidden_substring", chk.ForbiddenSubstring, corpusLower); err != nil {
			return err
		}
		if err := validateForbiddenSubstringPolarity(chk.ForbiddenSubstring, polarity); err != nil {
			return err
		}
	}

	if cmdID := strings.TrimSpace(chk.CommandID); cmdID != "" {
		if pat, isGrep := isDeterministicGrepAbsenceCommand(chk, cmdArgv); isGrep {
			if err := isPredicateGroundedInCorpus("grep pattern", pat, corpusLower); err != nil {
				return fmt.Errorf("command %q %w", cmdID, err)
			}
		} else {
			if chk.ExpectedExitCode == nil && !chk.ExpectNonZeroExit {
				return fmt.Errorf("command %q requires explicit exit expectation alongside expected_output", cmdID)
			}
			if strings.TrimSpace(chk.ExpectedOutput) == "" {
				return fmt.Errorf("non-grep command %q requires claim-specific expected_output alongside exit expectation (generic nonzero exit is insufficient)", cmdID)
			}
			if err := isPredicateGroundedInCorpus("expected_output", chk.ExpectedOutput, corpusLower); err != nil {
				return fmt.Errorf("command %q %w", cmdID, err)
			}
		}
	}
	return nil
}

type cachedCommandExec struct {
	cmdSlice []string
	execRes  sandbox.VerifyExecResult
	err      error
}

func appendUniqueString(dst []string, items ...string) []string {
	for _, item := range items {
		if item == "" || slices.Contains(dst, item) {
			continue
		}
		dst = append(dst, item)
	}
	return dst
}

func isASCIIPositiveDigits(s string) bool {
	if s == "" {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != '0' {
			nonZero = true
		}
	}
	return nonZero
}

// extractVisibleSpanText strips sandbox read_file line-number prefixes ("%d: ")
// and truncation footer markers to expose exact visible line contents.
func extractVisibleSpanText(readFileOut string) string {
	if readFileOut == "" {
		return ""
	}
	raw := strings.ReplaceAll(readFileOut, "\r\n", "\n")
	raw = strings.TrimSuffix(raw, "\n")
	if raw == "" {
		return ""
	}
	lines := strings.Split(raw, "\n")
	visible := make([]string, 0, len(lines))
	for _, line := range lines {
		colon := strings.Index(line, ": ")
		if colon <= 0 || !isASCIIPositiveDigits(line[:colon]) {
			continue
		}
		visible = append(visible, line[colon+2:])
	}
	return strings.Join(visible, "\n")
}

func truncateCheckPreview(s string) string {
	const maxLen = 64
	clean := strings.ReplaceAll(s, "\n", `\n`)
	if len(clean) <= maxLen {
		return clean
	}
	return clean[:maxLen] + "..."
}

func verifyFindingFileSpan(
	ctx context.Context,
	sb *sandbox.Sandbox,
	canonicalID string,
	claimLocation string,
	snapshotSHA string,
	createdBy string,
	now time.Time,
) (fileCheckOutcome, string) {
	parsed := parseFindingLocation(claimLocation)
	if parsed.isInline {
		return fileCheckOutcome{evidenceIdx: -1}, ""
	}
	if !parsed.valid {
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           parsed.path,
			SnapshotSHA:    snapshotSHA,
			Summary:        fmt.Sprintf("invalid line span in location %q", claimLocation),
			ServerObserved: true,
			ClaimVerified:  false,
			ProofSource:    "file_span",
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:    ev,
			evidenceIdx: -1,
			rejected:    true,
			reason:      "cited workspace line span is invalid",
		}, ""
	}
	if sb == nil {
		return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: sandbox is nil; cannot verify workspace path %q", canonicalID, parsed.path)
	}
	if err := ctx.Err(); err != nil {
		return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: read aborted: %v", canonicalID, err)
	}

	out, fe, truncated, anyLineTruncated, totalLines, err := sb.ReadFileSpanDetailed(parsed.path, parsed.startLine, parsed.endLine)
	if err == nil && fe != nil {
		sha := fe.SourceContentSHA256
		if sha == "" {
			sha = fe.ContentSHA256
		}
		var visReasons []string
		if len(fe.RedactedLineRanges) > 0 {
			visReasons = append(visReasons, "redacted lines")
		}
		if truncated {
			visReasons = append(visReasons, "span truncated")
		}
		if anyLineTruncated {
			visReasons = append(visReasons, "line truncated at MaxLineBytes")
		}
		spanComplete := false
		if parsed.startLine > 0 {
			spanComplete = fe.StartLine == parsed.startLine && fe.EndLine == parsed.endLine && totalLines >= parsed.endLine
			if !spanComplete {
				visReasons = append(visReasons, fmt.Sprintf("partial span (%d-%d of %d total lines, requested %d-%d)", fe.StartLine, fe.EndLine, totalLines, parsed.startLine, parsed.endLine))
			}
		} else {
			spanComplete = fe.StartLine == 1 && !truncated && totalLines > 0 && fe.EndLine == totalLines
			if !spanComplete {
				visReasons = append(visReasons, fmt.Sprintf("incomplete file visibility (%d-%d of %d total lines)", fe.StartLine, fe.EndLine, totalLines))
			}
		}
		fullyVisible := len(fe.RedactedLineRanges) == 0 && !truncated && !anyLineTruncated && spanComplete

		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           fe.Path,
			StartLine:      fe.StartLine,
			EndLine:        fe.EndLine,
			ContentSHA256:  sha,
			SnapshotSHA:    snapshotSHA,
			Summary:        fmt.Sprintf("verified file span %s:%d-%d", fe.Path, fe.StartLine, fe.EndLine),
			ServerObserved: true,
			ClaimVerified:  false,
			ProofSource:    "file_span",
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:         ev,
			evidenceIdx:      -1,
			verified:         true,
			fullyVisible:     fullyVisible,
			visibilityReason: strings.Join(visReasons, "; "),
			visibleText:      extractVisibleSpanText(out),
			path:             fe.Path,
		}, ""
	}

	if err == nil && fe == nil {
		reason := "cited workspace line span past EOF on snapshot"
		if trimmedOut := strings.TrimSpace(out); trimmedOut != "" {
			reason = trimmedOut
		}
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           parsed.path,
			StartLine:      parsed.startLine,
			EndLine:        parsed.endLine,
			SnapshotSHA:    snapshotSHA,
			Summary:        reason,
			ServerObserved: true,
			ClaimVerified:  false,
			ProofSource:    "file_span",
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:    ev,
			evidenceIdx: -1,
			rejected:    true,
			reason:      "cited workspace path or line span not found on snapshot",
		}, ""
	}

	errMsg := err.Error()
	if strings.Contains(errMsg, "appears to be binary") {
		if sha, herr := sb.HashWorkspaceFile(parsed.path); herr == nil {
			ev := &types.EvidenceReference{
				ID:             NewEvidenceID(),
				Kind:           types.EvidenceFileSpan,
				FindingIDs:     []string{canonicalID},
				Path:           parsed.path,
				ContentSHA256:  sha,
				SnapshotSHA:    snapshotSHA,
				Summary:        fmt.Sprintf("verified binary workspace file %s", parsed.path),
				ServerObserved: true,
				ClaimVerified:  false,
				ProofSource:    "file_span",
				CreatedBy:      createdBy,
				CreatedAt:      now,
			}
			return fileCheckOutcome{
				evidence:    ev,
				evidenceIdx: -1,
				verified:    true,
				isBinary:    true,
				path:        parsed.path,
			}, ""
		}
	}

	if strings.Contains(errMsg, "sensitive file denylist") {
		return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: %s", canonicalID, errMsg)
	}

	if errors.Is(err, os.ErrNotExist) ||
		strings.Contains(errMsg, "escapes workspace root") ||
		strings.Contains(errMsg, "not a regular file") ||
		strings.Contains(errMsg, "is a directory") {
		reason := "cited workspace path not found on snapshot"
		if strings.Contains(errMsg, "escapes workspace root") {
			reason = "cited workspace path escapes workspace root"
		}
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           parsed.path,
			StartLine:      parsed.startLine,
			EndLine:        parsed.endLine,
			SnapshotSHA:    snapshotSHA,
			Summary:        reason,
			ServerObserved: true,
			ClaimVerified:  false,
			ProofSource:    "file_span",
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:    ev,
			evidenceIdx: -1,
			rejected:    true,
			reason:      reason,
		}, ""
	}

	return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: read_file %q failed: %v", canonicalID, parsed.path, err)
}

func runTrustedVerifyCommand(
	ctx context.Context,
	sb *sandbox.Sandbox,
	cmdID string,
	cmd types.VerifyCommand,
) (sandbox.VerifyExecResult, error) {
	if slices.Contains(sb.TrustedCommandIDs(), cmdID) {
		return sb.RunVerifyCommand(ctx, cmdID)
	}
	scopedSB, err := sandbox.New(sb.Root(), map[string]types.VerifyCommand{cmdID: cmd}, nil)
	if err != nil {
		return sandbox.VerifyExecResult{}, err
	}
	return scopedSB.RunVerifyCommand(ctx, cmdID)
}

func getOrRunTrustedVerifyCommand(
	ctx context.Context,
	req VerifyRequest,
	cmdID string,
	cache map[string]cachedCommandExec,
	scopeLabel string,
) (cachedCommandExec, string, bool) {
	cmd, ok := req.TrustedCommands[cmdID]
	if !ok || len(cmd.Cmd) == 0 {
		return cachedCommandExec{}, fmt.Sprintf("%s: command_id %q is untrusted or unknown; execution skipped", scopeLabel, cmdID), false
	}
	if req.Sandbox == nil {
		return cachedCommandExec{}, fmt.Sprintf("%s: command_id %q skipped: sandbox is nil", scopeLabel, cmdID), false
	}

	if cached, hit := cache[cmdID]; hit {
		if cached.err != nil {
			return cached, fmt.Sprintf("%s: command_id %q failed: %v", scopeLabel, cmdID, cached.err), false
		}
		if cached.execRes.Status == "unavailable" {
			return cached, fmt.Sprintf("%s: command_id %q unavailable: %s", scopeLabel, cmdID, cached.execRes.Reason), false
		}
		if cached.execRes.Status == "timeout" {
			return cached, fmt.Sprintf("%s: command_id %q timed out: %s", scopeLabel, cmdID, cached.execRes.Reason), false
		}
		if cached.execRes.Status != "executed" {
			return cached, fmt.Sprintf("%s: command_id %q status=%s", scopeLabel, cmdID, cached.execRes.Status), false
		}
		return cached, "", true
	}

	execRes, err := runTrustedVerifyCommand(ctx, req.Sandbox, cmdID, cmd)
	cmdSlice := slices.Clone(execRes.Command)
	if len(cmdSlice) == 0 {
		cmdSlice = slices.Clone(cmd.Cmd)
	}
	entry := cachedCommandExec{
		cmdSlice: cmdSlice,
		execRes:  execRes,
		err:      err,
	}
	cache[cmdID] = entry

	if err != nil {
		return entry, fmt.Sprintf("%s: command_id %q failed: %v", scopeLabel, cmdID, err), false
	}
	if execRes.Status == "unavailable" {
		return entry, fmt.Sprintf("%s: command_id %q unavailable: %s", scopeLabel, cmdID, execRes.Reason), false
	}
	if execRes.Status == "timeout" {
		return entry, fmt.Sprintf("%s: command_id %q timed out: %s", scopeLabel, cmdID, execRes.Reason), false
	}
	if execRes.Status != "executed" {
		return entry, fmt.Sprintf("%s: command_id %q status=%s", scopeLabel, cmdID, execRes.Status), false
	}
	return entry, "", true
}

type checkEvalOutcome struct {
	passed         bool
	hasContent     bool
	hasCmd         bool
	contentDetails []string
	cmdID          string
	cmdCached      cachedCommandExec
	cmdDetails     []string
	warnings       []string
}

func evaluateValidationCheck(
	ctx context.Context,
	req VerifyRequest,
	chk types.FindingValidationCheck,
	outcome fileCheckOutcome,
	cmdCache map[string]cachedCommandExec,
	scopeLabel string,
) checkEvalOutcome {
	res := checkEvalOutcome{
		hasContent: chk.ExpectedSubstring != "" || chk.ForbiddenSubstring != "",
		cmdID:      strings.TrimSpace(chk.CommandID),
	}
	res.hasCmd = res.cmdID != ""

	if res.hasContent {
		if !outcome.verified || outcome.isBinary {
			return res
		}
		if chk.ForbiddenSubstring != "" && !outcome.fullyVisible {
			reason := outcome.visibilityReason
			if reason == "" {
				reason = "incomplete file span"
			}
			res.warnings = append(res.warnings, fmt.Sprintf("%s: cannot prove forbidden_substring absence without complete unredacted/untruncated visibility (%s)", scopeLabel, reason))
			return res
		}
		if chk.ExpectedSubstring != "" {
			if !strings.Contains(outcome.visibleText, chk.ExpectedSubstring) {
				return res
			}
			res.contentDetails = append(res.contentDetails, fmt.Sprintf("matched %q", truncateCheckPreview(chk.ExpectedSubstring)))
		}
		if chk.ForbiddenSubstring != "" {
			if strings.Contains(outcome.visibleText, chk.ForbiddenSubstring) {
				return res
			}
			res.contentDetails = append(res.contentDetails, fmt.Sprintf("absent %q", truncateCheckPreview(chk.ForbiddenSubstring)))
		}
	}

	if res.hasCmd {
		cached, warn, execOK := getOrRunTrustedVerifyCommand(ctx, req, res.cmdID, cmdCache, scopeLabel)
		if warn != "" {
			res.warnings = append(res.warnings, warn)
		}
		if !execOK {
			return res
		}
		res.cmdCached = cached
		if chk.ExpectedExitCode != nil {
			if cached.execRes.ExitCode != *chk.ExpectedExitCode {
				return res
			}
			res.cmdDetails = append(res.cmdDetails, fmt.Sprintf("exit_code=%d", cached.execRes.ExitCode))
		}
		if chk.ExpectNonZeroExit {
			if cached.execRes.ExitCode == 0 {
				return res
			}
			res.cmdDetails = append(res.cmdDetails, fmt.Sprintf("nonzero_exit=%d", cached.execRes.ExitCode))
		}
		if chk.ExpectedOutput != "" {
			if !strings.Contains(cached.execRes.Output, chk.ExpectedOutput) {
				return res
			}
			res.cmdDetails = append(res.cmdDetails, fmt.Sprintf("output matched %q", truncateCheckPreview(chk.ExpectedOutput)))
		}
	}

	res.passed = res.hasContent || res.hasCmd
	return res
}

// VerifyEvidenceRefs performs deterministic read-only workspace span inspection and
// claim-specific content/command validation to ground finding claims in server-observed
// evidence (F-005, F-004). Only findings satisfying their immutable finding-owned
// VerificationCheck (validated by ValidateClaimSpecificCheck) earn ValidationConfirmed
// with ClaimVerified=true and ProofSource="finding_check". Ad-hoc caller-supplied
// FindingChecks never mutate VerificationCheck and only emit ad_hoc_probe observations.
func VerifyEvidenceRefs(ctx context.Context, req VerifyRequest) VerifyResult {
	if ctx == nil {
		ctx = context.Background()
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	createdBy := strings.TrimSpace(req.CreatedBy)
	if createdBy == "" {
		createdBy = "verifier"
	}
	snapshotSHA := strings.TrimSpace(req.SnapshotSHA)
	if snapshotSHA == "" && req.Sandbox != nil {
		if treeSHA, err := req.Sandbox.HashWorkspaceTree(); err == nil {
			snapshotSHA = strings.TrimSpace(treeSHA)
		}
	}

	res := VerifyResult{
		UpdatedEnrichments: make(map[string]types.FindingEnrichment, len(req.Enrichments)),
	}
	for k, v := range req.Enrichments {
		res.UpdatedEnrichments[k] = cloneEnrichment(v)
	}

	resolvedTargets := make([]string, 0, len(req.FindingIDs))
	seenTargets := make(map[string]bool, len(req.FindingIDs))
	for _, rawID := range req.FindingIDs {
		cid, err := ResolveFindingID(rawID, res.UpdatedEnrichments)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("finding %q skipped: %v", rawID, err))
			continue
		}
		if seenTargets[cid] {
			continue
		}
		seenTargets[cid] = true
		resolvedTargets = append(resolvedTargets, cid)
	}

	checksByFinding := make(map[string][]types.FindingValidationCheck)
	for _, rawChk := range req.FindingChecks {
		rawFID := strings.TrimSpace(rawChk.FindingID)
		if rawFID == "" {
			res.Warnings = append(res.Warnings, "finding check skipped: finding_id is empty")
			continue
		}
		cid, err := ResolveFindingID(rawFID, res.UpdatedEnrichments)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %q skipped: %v", rawFID, err))
			continue
		}
		if !seenTargets[cid] {
			res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s skipped: finding not in target list", cid))
			continue
		}
		chk := rawChk
		chk.FindingID = cid
		checksByFinding[cid] = append(checksByFinding[cid], chk)
	}

	outcomes := make(map[string]fileCheckOutcome, len(resolvedTargets))
	for _, cid := range resolvedTargets {
		enr := res.UpdatedEnrichments[cid]
		outcome, warn := verifyFindingFileSpan(ctx, req.Sandbox, cid, enr.Lineage.ClaimLocation, snapshotSHA, createdBy, now)
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		if outcome.evidence != nil {
			outcome.evidenceIdx = len(res.NewEvidence)
			res.NewEvidence = append(res.NewEvidence, *outcome.evidence)
			enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, outcome.evidence.ID)
		}
		if outcome.path != "" && len(enr.AffectedFiles) == 0 {
			enr.AffectedFiles = []string{outcome.path}
		}
		res.UpdatedEnrichments[cid] = enr
		outcomes[cid] = outcome
	}

	cmdCache := make(map[string]cachedCommandExec)
	seenCmds := map[string]bool{}
	for _, rawCmdID := range req.CommandIDs {
		cmdID := strings.TrimSpace(rawCmdID)
		if cmdID == "" || seenCmds[cmdID] {
			continue
		}
		seenCmds[cmdID] = true

		cached, warn, _ := getOrRunTrustedVerifyCommand(ctx, req, cmdID, cmdCache, "global verify_command")
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		if cached.err != nil || (cached.execRes.Status != "executed" && cached.execRes.Status != "timeout") {
			continue
		}

		exitCode := cached.execRes.ExitCode
		summary := fmt.Sprintf("command %s executed (exit_code=%d)", cmdID, exitCode)
		if cached.execRes.Status == "timeout" && cached.execRes.Reason != "" {
			summary = cached.execRes.Reason
		}
		ev := types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceVerifyCommand,
			FindingIDs:     nil,
			CommandID:      cmdID,
			Command:        slices.Clone(cached.cmdSlice),
			ExitCode:       &exitCode,
			OutputDigest:   types.SHA256Hex([]byte(cached.execRes.Output)),
			SnapshotSHA:    snapshotSHA,
			Summary:        summary,
			ServerObserved: true,
			ClaimVerified:  false,
			ProofSource:    "global_command",
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		res.NewEvidence = append(res.NewEvidence, ev)
	}

	for _, cid := range resolvedTargets {
		enr := res.UpdatedEnrichments[cid]
		outcome := outcomes[cid]

		if outcome.rejected {
			enr.ValidationState = types.ValidationRejected
			enr.ValidationReason = outcome.reason
			enr.ValidationSnapshotSHA = snapshotSHA
			enr.ValidationUpdatedAt = now
			res.UpdatedEnrichments[cid] = enr
			continue
		}

		confirmed := false
		var confirmReasons []string

		// Path A: Immutable finding-owned VerificationCheck only.
		if enr.VerificationCheck != nil {
			ownChk := *enr.VerificationCheck
			ownChk.FindingID = cid
			var cmdArgv []string
			if cmdID := strings.TrimSpace(ownChk.CommandID); cmdID != "" {
				if tcmd, ok := req.TrustedCommands[cmdID]; ok {
					cmdArgv = tcmd.Cmd
				}
			}
			if snapshotSHA == "" {
				res.Warnings = append(res.Warnings, fmt.Sprintf("finding %s verification_check skipped: missing snapshot_sha", cid))
			} else if verr := ValidateCheckBoundToFinding(ownChk, enr, cmdArgv); verr != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("finding %s verification_check rejected: %v", cid, verr))
			} else {
				evalRes := evaluateValidationCheck(ctx, req, ownChk, outcome, cmdCache, fmt.Sprintf("finding %s verification_check", cid))
				res.Warnings = append(res.Warnings, evalRes.warnings...)
				parsedLoc := parseFindingLocation(enr.Lineage.ClaimLocation)
				spanProofReady := !evalRes.hasContent || (outcome.evidenceIdx >= 0 &&
					outcome.evidence != nil &&
					strings.TrimSpace(outcome.evidence.Path) != "" &&
					outcome.evidence.StartLine > 0 &&
					outcome.evidence.EndLine >= outcome.evidence.StartLine &&
					strings.TrimSpace(outcome.evidence.ContentSHA256) != "" &&
					(parsedLoc.isInline || parsedLoc.startLine <= 0 || (outcome.evidence.StartLine <= parsedLoc.startLine && outcome.evidence.EndLine >= parsedLoc.endLine)))
				cmdProofReady := !evalRes.hasCmd || (len(evalRes.cmdCached.cmdSlice) > 0 && strings.TrimSpace(evalRes.cmdCached.cmdSlice[0]) != "")
				if evalRes.passed && spanProofReady && cmdProofReady {
					if evalRes.hasContent && outcome.evidenceIdx >= 0 {
						contentSummary := strings.Join(evalRes.contentDetails, "; ")
						if strings.TrimSpace(contentSummary) == "" {
							contentSummary = "file span check verified"
						}
						res.NewEvidence[outcome.evidenceIdx].FindingIDs = appendUniqueString(res.NewEvidence[outcome.evidenceIdx].FindingIDs, cid)
						res.NewEvidence[outcome.evidenceIdx].SnapshotSHA = snapshotSHA
						res.NewEvidence[outcome.evidenceIdx].ClaimVerified = true
						res.NewEvidence[outcome.evidenceIdx].ProofSource = "finding_check"
						res.NewEvidence[outcome.evidenceIdx].CheckSummary = contentSummary
						enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, res.NewEvidence[outcome.evidenceIdx].ID)
						confirmReasons = append(confirmReasons, fmt.Sprintf("file span predicate (%s)", contentSummary))
					}
					if evalRes.hasCmd {
						exitCode := evalRes.cmdCached.execRes.ExitCode
						cmdSummary := fmt.Sprintf("command %s (%s)", evalRes.cmdID, strings.Join(evalRes.cmdDetails, ", "))
						cmdEv := types.EvidenceReference{
							ID:             NewEvidenceID(),
							Kind:           types.EvidenceVerifyCommand,
							FindingIDs:     []string{cid},
							CommandID:      evalRes.cmdID,
							Command:        slices.Clone(evalRes.cmdCached.cmdSlice),
							ExitCode:       &exitCode,
							OutputDigest:   types.SHA256Hex([]byte(evalRes.cmdCached.execRes.Output)),
							SnapshotSHA:    snapshotSHA,
							Summary:        fmt.Sprintf("finding-bound command %s executed (exit_code=%d)", evalRes.cmdID, exitCode),
							ServerObserved: true,
							ClaimVerified:  true,
							ProofSource:    "finding_check",
							CheckSummary:   cmdSummary,
							CreatedBy:      createdBy,
							CreatedAt:      now,
						}
						res.NewEvidence = append(res.NewEvidence, cmdEv)
						enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, cmdEv.ID)
						confirmReasons = append(confirmReasons, cmdSummary)
					}
					confirmed = true
				}
			}
		}

		// Path B: Ad-hoc caller-supplied req.FindingChecks NEVER mutate enr.VerificationCheck,
		// NEVER set ClaimVerified=true, and NEVER promote to ValidationConfirmed.
		checks := checksByFinding[cid]
		probeObserved := false
		if !confirmed {
			for _, chk := range checks {
				hasContentCheck := chk.ExpectedSubstring != "" || chk.ForbiddenSubstring != ""
				cmdID := strings.TrimSpace(chk.CommandID)
				hasCmdCheck := cmdID != ""

				if !hasContentCheck && !hasCmdCheck {
					res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s lacks content predicate or command_id", cid))
					continue
				}
				if hasCmdCheck && chk.ExpectedExitCode == nil && !chk.ExpectNonZeroExit && strings.TrimSpace(chk.ExpectedOutput) == "" {
					res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s command %q lacks expected outcome", cid, cmdID))
					continue
				}

				evalRes := evaluateValidationCheck(ctx, req, chk, outcome, cmdCache, fmt.Sprintf("finding check for %s", cid))
				res.Warnings = append(res.Warnings, evalRes.warnings...)
				if !evalRes.passed {
					continue
				}

				if evalRes.hasContent && outcome.evidence != nil {
					contentSummary := "ad-hoc probe observed: " + strings.Join(evalRes.contentDetails, "; ")
					probeSpanEv := types.EvidenceReference{
						ID:             NewEvidenceID(),
						Kind:           types.EvidenceFileSpan,
						FindingIDs:     []string{cid},
						Path:           outcome.evidence.Path,
						StartLine:      outcome.evidence.StartLine,
						EndLine:        outcome.evidence.EndLine,
						ContentSHA256:  outcome.evidence.ContentSHA256,
						SnapshotSHA:    snapshotSHA,
						Summary:        fmt.Sprintf("ad-hoc file span probe %s:%d-%d", outcome.evidence.Path, outcome.evidence.StartLine, outcome.evidence.EndLine),
						ServerObserved: true,
						ClaimVerified:  false,
						ProofSource:    "ad_hoc_probe",
						CheckSummary:   contentSummary,
						CreatedBy:      createdBy,
						CreatedAt:      now,
					}
					res.NewEvidence = append(res.NewEvidence, probeSpanEv)
					enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, probeSpanEv.ID)
				}
				if evalRes.hasCmd {
					exitCode := evalRes.cmdCached.execRes.ExitCode
					cmdSummary := "ad-hoc probe observed: " + fmt.Sprintf("command %s (%s)", evalRes.cmdID, strings.Join(evalRes.cmdDetails, ", "))
					probeCmdEv := types.EvidenceReference{
						ID:             NewEvidenceID(),
						Kind:           types.EvidenceVerifyCommand,
						FindingIDs:     []string{cid},
						CommandID:      evalRes.cmdID,
						Command:        slices.Clone(evalRes.cmdCached.cmdSlice),
						ExitCode:       &exitCode,
						OutputDigest:   types.SHA256Hex([]byte(evalRes.cmdCached.execRes.Output)),
						SnapshotSHA:    snapshotSHA,
						Summary:        fmt.Sprintf("ad-hoc command probe %s executed (exit_code=%d)", evalRes.cmdID, exitCode),
						ServerObserved: true,
						ClaimVerified:  false,
						ProofSource:    "ad_hoc_probe",
						CheckSummary:   cmdSummary,
						CreatedBy:      createdBy,
						CreatedAt:      now,
					}
					res.NewEvidence = append(res.NewEvidence, probeCmdEv)
					enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, probeCmdEv.ID)
				}
				probeObserved = true
				break
			}
		}

		switch {
		case confirmed:
			enr.ValidationState = types.ValidationConfirmed
			enr.ValidationReason = "claim-specific verification confirmed: " + strings.Join(confirmReasons, " and ")
		case probeObserved:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "ad-hoc caller probe observed; claim confirmation requires an immutable finding-owned verification check"
		case outcome.verified && enr.VerificationCheck != nil:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "cited workspace file span verified, but finding-owned verification_check did not pass"
		case outcome.verified && len(checks) > 0:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "cited workspace file span verified, but ad-hoc probe did not pass"
		case outcome.verified:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "server-observed file span verified; claim-specific proof not yet verified"
		case enr.VerificationCheck != nil || len(checks) > 0:
			enr.ValidationState = types.ValidationUnknown
			enr.ValidationReason = "claim-specific verification check did not pass without verified file span"
		default:
			enr.ValidationState = types.ValidationUnknown
			enr.ValidationReason = "no server-observed claim-specific evidence"
		}

		enr.ValidationSnapshotSHA = snapshotSHA
		enr.ValidationUpdatedAt = now
		res.UpdatedEnrichments[cid] = enr
	}

	return res
}
