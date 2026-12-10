package collab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// VerifyRequest configures server-side read-only and trusted-command verification
// for canonical findings (F-005, F-004).
type VerifyRequest struct {
	Sandbox                 *sandbox.Sandbox
	SnapshotSHA             string
	DisableSnapshotFallback bool
	FindingIDs              []string
	Enrichments             map[string]types.FindingEnrichment
	TrustedCommands         map[string]types.VerifyCommand
	CommandIDs              []string
	FindingChecks           []types.FindingValidationCheck
	CreatedBy               string
	Now                     time.Time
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
	boilerplatePackageRe       = regexp.MustCompile(`^package\s+[A-Za-z_][A-Za-z0-9_]*$`)
	boilerplateImportRe        = regexp.MustCompile(`^import(?:\s+\(|\s+"[^"]*")$`)
	boilerplateFuncDeclRe      = regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?[A-Za-z_][A-Za-z0-9_]*\s*\([^)]*\)(?:\s*[^\{]*)(?:\{\s*\}|\{)?\s*$`)
	boilerplateTypeDeclRe      = regexp.MustCompile(`^type\s+[A-Za-z_][A-Za-z0-9_]*\s+(?:struct|interface)\s*(?:\{\s*\}|\{)?\s*$`)
	boilerplateCommentRe       = regexp.MustCompile(`^(?://|/\*)`)
	blankDiscardPredicateRe    = regexp.MustCompile(`^\s*_\s*=\s*\S+`)
	distinctiveExprPredicateRe = regexp.MustCompile(`:=|!=|==|<=|>=|<-|&&|\|\||(?:^|[^!<>=])=(?:[^=]|$)`)
	claimClauseSplitRe         = regexp.MustCompile(`[\r\n;]+|\.(?:\s+|$)|,\s*(?:but|yet|while|whereas|however|although|though)\b|\b(?:but|whereas|however|although|though|while)\b`)
	clauseCodeSyntaxRe         = regexp.MustCompile(`[a-z_][a-z0-9_]*\(|[{}=\x60]|:=|!=|==|<=|>=|<-|&&|\|\||[a-z_][a-z0-9_]*\.[a-z_][a-z0-9_]*`)
	affirmativeAssertionRe     = regexp.MustCompile(
		`\b(?:is|are|was|were|has|have|had|does|do|did|will|can|may|always|directly|unconditionally|synchronously|hardcoded|` +
			`calls?|called|calling|uses?|used|using|runs?|ran|running|returns?|returned|returning|sets?|assigns?|assigned|` +
			`writes?|wrote|written|reads?|read|checks?|checked|verifies|verified|validates?|validated|enforces?|enforced|` +
			`invokes?|invoked|executes?|executed|passes?|passed|sends?|sent|logged|prints?|printed|outputs?|emits?|emitted|` +
			`reports?|reported|stores?|stored|compares?|compared|builds?|built|creates?|created|opens?|opened|closes?|closed|` +
			`releases?|released|acquires?|acquired|registers?|registered|spawns?|spawned|buffers?|buffered|initializes?|initialized|` +
			`discards?|discarded|ignores?|ignored|accepts?|accepted|allows?|allowed|permits?|permitted|bypasses?|bypassed|` +
			`touches?|touched|leaks?|leaked|exposes?|exposed|panics|crashes?|hangs?|loops?|resets?|overwrites?|replays?|` +
			`retries|retried|fails?|failed|failure|dereferences?|mutates?|modifies?|modified|contains?|includes?|included|` +
			`present|exists?|found|occurs?|appears?|happens?|` +
			`race|toctou|bug|flaw|defect|issue|vulnerability|vuln|bypass|leak|deadlock|overflow|injection|traversal|` +
			`corruption|corrupt|infinite|unbounded|non-atomic|non-positive|plaintext|unvalidated|unverified|unauthenticated|` +
			`unauthorized|spoofed|forged|broken|wrong|incorrect|stale|unsafe)\b`,
	)
	verbLogsAssertionRe = regexp.MustCompile(`(?:^|[^a-z0-9_])(?:server|app|handler|cmd|command|test|repro[a-z0-9_]*|unit[a-z0-9_]*|[a-z0-9_]+\.[a-z0-9]+:\d+(?:-\d+)?)\s+logs\b|\blogs\s+(?:plaintext|raw|secret|token|key|password|credential|verified|reproduced|error|failure|warning)\b`)
	postPosedAbsenceRe  = regexp.MustCompile(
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

type wholeIdentToken struct {
	raw string
	low string
}

func splitWholeIdentTokens(s string) []wholeIdentToken {
	var rawParts []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			rawParts = append(rawParts, cur.String())
			cur.Reset()
		}
	}
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()

	seen := map[string]bool{}
	var out []wholeIdentToken
	for _, part := range rawParts {
		trimmed := strings.Trim(part, "_")
		low := strings.ToLower(trimmed)
		if len(low) < 3 || claimTokenNoiseWordsSet[low] || seen[low] {
			continue
		}
		seen[low] = true
		out = append(out, wholeIdentToken{raw: trimmed, low: low})
	}
	return out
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
	neutral     []string
}

func clauseAssertsPresence(clause string) bool {
	if clauseCodeSyntaxRe.MatchString(clause) {
		return true
	}
	if affirmativeAssertionRe.MatchString(clause) {
		return true
	}
	return verbLogsAssertionRe.MatchString(clause)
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
			if clauseAssertsPresence(prefix) {
				out.affirmative = append(out.affirmative, prefix)
			} else {
				out.neutral = append(out.neutral, prefix)
			}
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

	if clauseAssertsPresence(trimmed) {
		out.affirmative = append(out.affirmative, trimmed)
		return
	}
	out.neutral = append(out.neutral, trimmed)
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

// resolveWholeTokenPolarity determines whether a whole identifier token appears in
// affirmative spans, absence spans, or both (mixed polarity). When the whole identifier
// does not appear verbatim, its camelCase/underscore sub-tokens are evaluated as a unit.
func resolveWholeTokenPolarity(wholeTok wholeIdentToken, polarity claimPolaritySpans) (aff, abs, matched bool) {
	aff = anySpanContains(polarity.affirmative, wholeTok.low)
	abs = anySpanContains(polarity.absence, wholeTok.low)
	if aff || abs {
		return aff, abs, true
	}

	subs := splitCamelAndAlphaNumTokens(wholeTok.raw)
	var subAnyAff, subAnyAbs, subAffOnly, subAbsOnly bool
	for _, sub := range subs {
		if sub == wholeTok.low {
			continue
		}
		sAff := anySpanContains(polarity.affirmative, sub)
		sAbs := anySpanContains(polarity.absence, sub)
		if !sAff && !sAbs {
			continue
		}
		if sAff {
			subAnyAff = true
		}
		if sAbs {
			subAnyAbs = true
		}
		if sAff && !sAbs {
			subAffOnly = true
		}
		if sAbs && !sAff {
			subAbsOnly = true
		}
	}
	if !subAnyAff && !subAnyAbs {
		return false, false, false
	}
	switch {
	case subAffOnly && !subAbsOnly:
		return true, false, true
	case subAbsOnly && !subAffOnly:
		return false, true, true
	default:
		return true, true, true
	}
}

func validateExpectedSubstringPolarity(fieldName, predicate string, polarity claimPolaritySpans) error {
	trimmed := strings.ToLower(strings.TrimSpace(predicate))
	if blankDiscardPredicateRe.MatchString(predicate) {
		if trimmed != "" && anySpanContains(polarity.absence, trimmed) {
			return fmt.Errorf("%s %q contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", fieldName, predicate)
		}
		return nil
	}
	exactAff := trimmed != "" && anySpanContains(polarity.affirmative, trimmed)
	exactAbs := trimmed != "" && anySpanContains(polarity.absence, trimmed)
	if exactAff && exactAbs {
		return fmt.Errorf("%s %q has mixed/ambiguous claim polarity across affirmative and absence spans", fieldName, predicate)
	}
	if exactAbs && !exactAff {
		return fmt.Errorf("%s %q contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", fieldName, predicate)
	}
	if exactAff && !exactAbs && distinctiveExprPredicateRe.MatchString(predicate) {
		return nil
	}

	wholeTokens := splitWholeIdentTokens(predicate)
	var (
		anyAff, anyAbs, anyAffOnly bool
		longestMatchedLen          int
		longestMatchedHasAff       bool
		longestMatchedHasAbs       bool
	)
	for _, tok := range wholeTokens {
		aff, abs, matched := resolveWholeTokenPolarity(tok, polarity)
		if !matched {
			continue
		}
		if aff {
			anyAff = true
		}
		if abs {
			anyAbs = true
		}
		if aff && !abs {
			anyAffOnly = true
		}
		if len(tok.low) > longestMatchedLen {
			longestMatchedLen = len(tok.low)
			longestMatchedHasAff = aff
			longestMatchedHasAbs = abs
		} else if len(tok.low) == longestMatchedLen {
			longestMatchedHasAff = longestMatchedHasAff || aff
			longestMatchedHasAbs = longestMatchedHasAbs || abs
		}
	}
	if !anyAff {
		if anyAbs {
			return fmt.Errorf("%s %q contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", fieldName, predicate)
		}
		if exactAff {
			return nil
		}
		return fmt.Errorf("%s %q lacks affirmative presence polarity in finding claim (unresolved polarity)", fieldName, predicate)
	}
	if !anyAffOnly {
		return fmt.Errorf("%s %q has mixed claim polarity across affirmative and absence spans without an affirmative-only defect scope token", fieldName, predicate)
	}
	if longestMatchedLen > 0 && longestMatchedHasAbs {
		if longestMatchedHasAff {
			return fmt.Errorf("%s %q primary target token has mixed polarity across affirmative and absence spans", fieldName, predicate)
		}
		return fmt.Errorf("%s %q target token contradicts absence/missing claim polarity (use forbidden_substring to prove absence)", fieldName, predicate)
	}
	return nil
}

func validateForbiddenSubstringPolarity(fieldName, predicate string, polarity claimPolaritySpans) error {
	trimmed := strings.ToLower(strings.TrimSpace(predicate))
	exactAff := trimmed != "" && anySpanContains(polarity.affirmative, trimmed)
	exactAbs := trimmed != "" && anySpanContains(polarity.absence, trimmed)
	if exactAff && exactAbs {
		return fmt.Errorf("%s %q has mixed/ambiguous claim polarity across affirmative and absence spans", fieldName, predicate)
	}
	if exactAff && !exactAbs {
		return fmt.Errorf("%s %q contradicts affirmative presence claim (missing absence/replacement context in finding claim)", fieldName, predicate)
	}
	if exactAbs && !exactAff {
		return nil
	}

	wholeTokens := splitWholeIdentTokens(predicate)
	var (
		anyAff, anyAbs, anyAbsOnly bool
		longestMatchedLen          int
		longestMatchedHasAff       bool
		longestMatchedHasAbs       bool
	)
	for _, tok := range wholeTokens {
		aff, abs, matched := resolveWholeTokenPolarity(tok, polarity)
		if !matched {
			continue
		}
		if aff {
			anyAff = true
		}
		if abs {
			anyAbs = true
		}
		if abs && !aff {
			anyAbsOnly = true
		}
		if len(tok.low) > longestMatchedLen {
			longestMatchedLen = len(tok.low)
			longestMatchedHasAff = aff
			longestMatchedHasAbs = abs
		} else if len(tok.low) == longestMatchedLen {
			longestMatchedHasAff = longestMatchedHasAff || aff
			longestMatchedHasAbs = longestMatchedHasAbs || abs
		}
	}
	if !anyAbs {
		if exactAbs && !anyAff {
			return nil
		}
		return fmt.Errorf("%s %q lacks absence/missing/replacement context in finding claim (contradicts presence claim or is ambiguous)", fieldName, predicate)
	}
	if !anyAbsOnly {
		return fmt.Errorf("%s %q has mixed claim polarity across affirmative and absence spans without an absence-only scope token", fieldName, predicate)
	}
	if longestMatchedLen > 0 && longestMatchedHasAff {
		if longestMatchedHasAbs {
			return fmt.Errorf("%s %q primary target token has mixed polarity across affirmative and absence spans", fieldName, predicate)
		}
		return fmt.Errorf("%s %q primary target token appears only in affirmative presence claim", fieldName, predicate)
	}
	return nil
}

// ValidateCheckBoundToFinding verifies both check shape (ValidateClaimSpecificCheck),
// executable command specificity (rejecting generic nonzero exit without claim-grounded
// expected_output except for deterministic git grep/grep absence probes), claim-corpus
// grounding, and target-specific polarity consistency so opposite-polarity, mixed-polarity,
// unresolved, or unrelated stored checks cannot confirm a finding (F-003, F-004).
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
		if err := validateExpectedSubstringPolarity("expected_substring", chk.ExpectedSubstring, polarity); err != nil {
			return err
		}
	}
	if chk.ForbiddenSubstring != "" {
		if err := isPredicateGroundedInCorpus("forbidden_substring", chk.ForbiddenSubstring, corpusLower); err != nil {
			return err
		}
		if err := validateForbiddenSubstringPolarity("forbidden_substring", chk.ForbiddenSubstring, polarity); err != nil {
			return err
		}
	}

	if cmdID := strings.TrimSpace(chk.CommandID); cmdID != "" {
		if pat, isGrep := isDeterministicGrepAbsenceCommand(chk, cmdArgv); isGrep {
			if err := isPredicateGroundedInCorpus("grep pattern", pat, corpusLower); err != nil {
				return fmt.Errorf("command %q %w", cmdID, err)
			}
			if err := validateForbiddenSubstringPolarity("grep pattern", pat, polarity); err != nil {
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
			if err := validateExpectedSubstringPolarity("expected_output", chk.ExpectedOutput, polarity); err != nil {
				return fmt.Errorf("command %q %w", cmdID, err)
			}
		}
	}
	return nil
}

// ComputeFindingCheckProofDigest computes a canonical deterministic SHA-256 hex digest
// binding a passing finding-owned VerificationCheck predicate to the server-observed
// EvidenceReference (file span or trusted command) and workspace snapshot (F-004).
func ComputeFindingCheckProofDigest(
	findingID, snapshotSHA string,
	chk types.FindingValidationCheck,
	ev types.EvidenceReference,
) string {
	fid := strings.TrimSpace(findingID)
	snap := strings.TrimSpace(snapshotSHA)
	switch ev.Kind {
	case types.EvidenceFileSpan:
		payload := struct {
			FindingID          string             `json:"finding_id"`
			SnapshotSHA        string             `json:"snapshot_sha"`
			Kind               types.EvidenceKind `json:"kind"`
			ProofSource        string             `json:"proof_source"`
			ClaimVerified      bool               `json:"claim_verified"`
			ExpectedSubstring  string             `json:"expected_substring"`
			ForbiddenSubstring string             `json:"forbidden_substring"`
			Path               string             `json:"path"`
			StartLine          int                `json:"start_line"`
			EndLine            int                `json:"end_line"`
			ContentSHA256      string             `json:"content_sha256"`
			ExpectedMatched    bool               `json:"expected_matched"`
			ForbiddenAbsent    bool               `json:"forbidden_absent"`
		}{
			FindingID:          fid,
			SnapshotSHA:        snap,
			Kind:               ev.Kind,
			ProofSource:        "finding_check",
			ClaimVerified:      true,
			ExpectedSubstring:  chk.ExpectedSubstring,
			ForbiddenSubstring: chk.ForbiddenSubstring,
			Path:               normalizeEvidencePath(ev.Path),
			StartLine:          ev.StartLine,
			EndLine:            ev.EndLine,
			ContentSHA256:      strings.TrimSpace(ev.ContentSHA256),
			ExpectedMatched:    chk.ExpectedSubstring != "",
			ForbiddenAbsent:    chk.ForbiddenSubstring != "",
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return ""
		}
		return types.SHA256Hex(raw)
	case types.EvidenceVerifyCommand:
		payload := struct {
			FindingID         string             `json:"finding_id"`
			SnapshotSHA       string             `json:"snapshot_sha"`
			Kind              types.EvidenceKind `json:"kind"`
			ProofSource       string             `json:"proof_source"`
			ClaimVerified     bool               `json:"claim_verified"`
			CheckCommandID    string             `json:"check_command_id"`
			ExpectedExitCode  *int               `json:"expected_exit_code"`
			ExpectNonZeroExit bool               `json:"expect_nonzero_exit"`
			ExpectedOutput    string             `json:"expected_output"`
			CommandID         string             `json:"command_id"`
			Command           []string           `json:"command"`
			ExitCode          *int               `json:"exit_code"`
			OutputDigest      string             `json:"output_digest"`
			CommandPassed     bool               `json:"command_passed"`
		}{
			FindingID:         fid,
			SnapshotSHA:       snap,
			Kind:              ev.Kind,
			ProofSource:       "finding_check",
			ClaimVerified:     true,
			CheckCommandID:    strings.TrimSpace(chk.CommandID),
			ExpectedExitCode:  cloneIntPtr(chk.ExpectedExitCode),
			ExpectNonZeroExit: chk.ExpectNonZeroExit,
			ExpectedOutput:    chk.ExpectedOutput,
			CommandID:         strings.TrimSpace(ev.CommandID),
			Command:           slices.Clone(ev.Command),
			ExitCode:          cloneIntPtr(ev.ExitCode),
			OutputDigest:      strings.TrimSpace(ev.OutputDigest),
			CommandPassed:     true,
		}
		raw, err := json.Marshal(payload)
		if err != nil {
			return ""
		}
		return types.SHA256Hex(raw)
	default:
		return ""
	}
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
	res := VerifyResult{
		UpdatedEnrichments: make(map[string]types.FindingEnrichment, len(req.Enrichments)),
	}
	snapshotSHA := strings.TrimSpace(req.SnapshotSHA)
	if snapshotSHA == "" && !req.DisableSnapshotFallback && req.Sandbox != nil {
		treeSHA, err := req.Sandbox.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{
			ExcludeSensitive: true,
			MaxNonGitBytes:   50 * 1024 * 1024,
		})
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("workspace snapshot_sha computation failed: %v", err))
		} else {
			snapshotSHA = strings.TrimSpace(treeSHA)
		}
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
			updateVerifiedTargetEpistemicTier(&enr, res.NewEvidence)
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
				res.Warnings = append(res.Warnings, fmt.Sprintf("finding %s verification_check skipped: missing snapshot_sha (cannot attest claim_verified proof without snapshot binding)", cid))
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
						res.NewEvidence[outcome.evidenceIdx].CheckDigest = ComputeFindingCheckProofDigest(cid, snapshotSHA, ownChk, res.NewEvidence[outcome.evidenceIdx])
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
						cmdEv.CheckDigest = ComputeFindingCheckProofDigest(cid, snapshotSHA, ownChk, cmdEv)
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
		updateVerifiedTargetEpistemicTier(&enr, res.NewEvidence)
		res.UpdatedEnrichments[cid] = enr
	}

	return res
}

func isSpeculativeFinding(fe types.FindingEnrichment) bool {
	if fe.RequirementClass == types.ReqOptional || len(fe.Assumptions) > 0 {
		return true
	}
	originLower := strings.ToLower(fe.DiscoveryOrigin)
	return strings.Contains(originLower, "speculative") || strings.Contains(originLower, "evolution")
}

func hasConfirmedFindingCheckEvidence(fe types.FindingEnrichment, evidence []types.EvidenceReference) bool {
	if fe.ValidationState != types.ValidationConfirmed {
		return false
	}
	fid := strings.TrimSpace(fe.FindingID)
	if fid == "" || len(evidence) == 0 {
		return false
	}
	// Enforce the exact same finding-owned EvidenceRefs, CheckDigest, and full predicate
	// coverage checks as ReplayAuditState (F-005).
	return HasClaimVerifiedEvidence(fid, map[string]types.FindingEnrichment{fid: fe}, evidence)
}

func isDirectServerEvidenceKind(kind types.EvidenceKind) bool {
	switch kind {
	case types.EvidenceFileSpan,
		types.EvidenceGitDiff,
		types.EvidenceVerifyCommand,
		types.EvidenceStaticCheck,
		types.EvidenceReproduction:
		return true
	default:
		return false
	}
}

func hasDirectServerObservedEvidence(fe types.FindingEnrichment, evidence []types.EvidenceReference) bool {
	fid := strings.TrimSpace(fe.FindingID)
	if fid == "" {
		return false
	}
	for _, ev := range evidence {
		if !ev.ServerObserved || !isDirectServerEvidenceKind(ev.Kind) {
			continue
		}
		if slices.Contains(ev.FindingIDs, fid) {
			return true
		}
	}
	return false
}

func extractReviewerAliasFromFindingID(id string) string {
	trimmed := strings.TrimSpace(id)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "fnd:") {
		parts := strings.SplitN(trimmed, ":", 4)
		if len(parts) == 4 && strings.HasPrefix(parts[1], "r") && len(parts[1]) >= 2 {
			return strings.TrimSpace(parts[2])
		}
		return ""
	}
	if parts := strings.SplitN(trimmed, ":", 3); len(parts) == 3 &&
		strings.HasPrefix(parts[0], "r") && len(parts[0]) >= 2 && isASCIIPositiveDigits(parts[0][1:]) {
		return strings.TrimSpace(parts[1])
	}
	if colon := strings.IndexByte(trimmed, ':'); colon > 0 {
		return strings.TrimSpace(trimmed[:colon])
	}
	return ""
}

func parseCanonicalReviewerFindingID(id string) (roundScope, alias, rawID string, seq int, ok bool) {
	trimmed := strings.TrimSpace(id)
	if !strings.HasPrefix(trimmed, "fnd:") {
		return "", "", "", 0, false
	}
	parts := strings.SplitN(trimmed, ":", 4)
	if len(parts) != 4 || !strings.HasPrefix(parts[1], "r") || len(parts[1]) < 2 {
		return "", "", "", 0, false
	}
	roundScope = strings.TrimSpace(parts[1])
	alias = strings.TrimSpace(parts[2])
	rest := strings.TrimSpace(parts[3])
	if alias == "" || rest == "" {
		return "", "", "", 0, false
	}
	seq = 1
	rawID = rest
	if hash := strings.LastIndexByte(rest, '#'); hash > 0 && hash+1 < len(rest) {
		suffix := rest[hash+1:]
		if isASCIIPositiveDigits(suffix) {
			var parsed int
			for i := 0; i < len(suffix); i++ {
				parsed = parsed*10 + int(suffix[i]-'0')
			}
			rawID = rest[:hash]
			seq = parsed
		}
	}
	return roundScope, alias, rawID, seq, rawID != ""
}

func resolveEffectiveModelKey(aliasOrModel string, usedModels map[string]string) string {
	raw := strings.TrimSpace(aliasOrModel)
	if raw == "" {
		return ""
	}
	if usedModels != nil {
		if mapped := strings.TrimSpace(usedModels[raw]); mapped != "" {
			raw = mapped
		}
	}
	return normalizeEffectiveModelID(raw)
}

func distinctEffectiveModelCount(models []string, findingIDs []string, usedModels map[string]string) int {
	seen := make(map[string]struct{})
	if len(models) > 0 {
		for _, m := range models {
			if key := resolveEffectiveModelKey(m, usedModels); key != "" {
				seen[key] = struct{}{}
			}
		}
		return len(seen)
	}
	for _, fid := range findingIDs {
		if alias := extractReviewerAliasFromFindingID(fid); alias != "" {
			if key := resolveEffectiveModelKey(alias, usedModels); key != "" {
				seen[key] = struct{}{}
			}
		}
	}
	return len(seen)
}

type enrichmentIdentity struct {
	fid             string
	canonID         string
	dispID          string
	synthID         string
	alias           string
	rawID           string
	roundScope      string
	seq             int
	baseSynthID     string
	disambigSynthID string
	derivedDispBase string
	derivedDispSeq  string
	isDisambiguated bool
}

func extractEnrichmentIdentity(fe types.FindingEnrichment) enrichmentIdentity {
	fid := strings.TrimSpace(fe.FindingID)
	canonID := strings.TrimSpace(fe.Lineage.CanonicalID)
	dispID := strings.TrimSpace(fe.Lineage.DisplayID)
	synthID := strings.TrimSpace(fe.Lineage.SynthesizedID)
	alias := strings.TrimSpace(fe.Lineage.ReviewerAlias)
	rawID := strings.TrimSpace(fe.Lineage.RawID)
	round := fe.Lineage.SourceRound

	var roundScope string
	seq := 0
	if parsedScope, parsedAlias, parsedRaw, parsedSeq, ok := parseCanonicalReviewerFindingID(fid); ok {
		roundScope = parsedScope
		seq = parsedSeq
		if alias == "" {
			alias = parsedAlias
		}
		if rawID == "" {
			rawID = parsedRaw
		}
	} else if parsedScope, parsedAlias, parsedRaw, parsedSeq, ok := parseCanonicalReviewerFindingID(canonID); ok {
		roundScope = parsedScope
		seq = parsedSeq
		if alias == "" {
			alias = parsedAlias
		}
		if rawID == "" {
			rawID = parsedRaw
		}
	}
	if roundScope == "" && round > 0 {
		roundScope = fmt.Sprintf("r%d", round)
	}

	baseSynthID := ""
	disambigSynthID := ""
	if alias != "" && rawID != "" {
		baseSynthID = alias + ":" + rawID
		if seq > 0 {
			disambigSynthID = fmt.Sprintf("%s#%d", baseSynthID, seq)
		}
	}
	derivedDispBase := ""
	derivedDispSeq := ""
	if roundScope != "" && baseSynthID != "" {
		derivedDispBase = roundScope + ":" + baseSynthID
		if seq > 0 {
			derivedDispSeq = fmt.Sprintf("%s:%s#%d", roundScope, baseSynthID, seq)
		}
	}

	synthHasSeq := synthID != "" &&
		((disambigSynthID != "" && synthID == disambigSynthID) ||
			(baseSynthID == "" && strings.Contains(synthID, "#")) ||
			(baseSynthID != "" && strings.HasPrefix(synthID, baseSynthID+"#") && isASCIIPositiveDigits(strings.TrimPrefix(synthID, baseSynthID+"#"))))
	dispHasSeq := dispID != "" &&
		((derivedDispSeq != "" && dispID == derivedDispSeq) ||
			(derivedDispBase != "" && strings.HasPrefix(dispID, derivedDispBase+"#") && isASCIIPositiveDigits(strings.TrimPrefix(dispID, derivedDispBase+"#"))))

	return enrichmentIdentity{
		fid:             fid,
		canonID:         canonID,
		dispID:          dispID,
		synthID:         synthID,
		alias:           alias,
		rawID:           rawID,
		roundScope:      roundScope,
		seq:             seq,
		baseSynthID:     baseSynthID,
		disambigSynthID: disambigSynthID,
		derivedDispBase: derivedDispBase,
		derivedDispSeq:  derivedDispSeq,
		isDisambiguated: synthHasSeq || dispHasSeq || seq > 1,
	}
}

func extractMapEnrichmentIdentity(mapKey string, fe types.FindingEnrichment) enrichmentIdentity {
	if strings.TrimSpace(fe.FindingID) == "" && strings.TrimSpace(mapKey) != "" {
		fe.FindingID = mapKey
	}
	return extractEnrichmentIdentity(fe)
}

func sameRoundScope(scopeA, scopeB string) bool {
	if scopeA == "" || scopeB == "" {
		return true
	}
	return scopeA == scopeB
}

func (id enrichmentIdentity) matchesCanonicalRef(ref string) bool {
	return (id.fid != "" && ref == id.fid) ||
		(id.canonID != "" && ref == id.canonID)
}

func (id enrichmentIdentity) matchesDisambiguatedRef(ref string) bool {
	if (id.disambigSynthID != "" && ref == id.disambigSynthID) ||
		(id.derivedDispSeq != "" && ref == id.derivedDispSeq) {
		return true
	}
	if id.isDisambiguated {
		return (id.synthID != "" && ref == id.synthID) ||
			(id.dispID != "" && ref == id.dispID)
	}
	return false
}

func (id enrichmentIdentity) matchesUniqueExactRef(ref string) bool {
	if id.isDisambiguated {
		return false
	}
	return (id.synthID != "" && ref == id.synthID) ||
		(id.dispID != "" && ref == id.dispID)
}

func (id enrichmentIdentity) matchesBareRef(ref string, targetModels []string) bool {
	return (id.baseSynthID != "" && ref == id.baseSynthID) ||
		(id.derivedDispBase != "" && ref == id.derivedDispBase) ||
		(id.rawID != "" && id.alias != "" && ref == id.rawID && slices.Contains(targetModels, id.alias))
}

func countSameRoundBareMatches(
	ref string,
	roundScope string,
	targetModels []string,
	enrichments map[string]types.FindingEnrichment,
) (count int, anyDisambiguated bool, singleAlias string) {
	for k, other := range enrichments {
		otherID := extractMapEnrichmentIdentity(k, other)
		if !sameRoundScope(roundScope, otherID.roundScope) {
			continue
		}
		if otherID.matchesUniqueExactRef(ref) || otherID.matchesBareRef(ref, targetModels) {
			count++
			if otherID.isDisambiguated {
				anyDisambiguated = true
			}
			if count == 1 {
				singleAlias = otherID.alias
			} else {
				singleAlias = ""
			}
		}
	}
	return count, anyDisambiguated, singleAlias
}

func filterUnambiguousLinkTargets(
	link types.AdvisoryFindingRelation,
	roundScope string,
	enrichments map[string]types.FindingEnrichment,
) ([]string, []string) {
	if len(enrichments) == 0 || len(link.FindingIDs) == 0 {
		return link.FindingIDs, link.Models
	}
	validFindingIDs := make([]string, 0, len(link.FindingIDs))
	resolvedAliases := make([]string, 0, len(link.FindingIDs))
	filteredAny := false

	for _, rawRef := range link.FindingIDs {
		ref := strings.TrimSpace(rawRef)
		if ref == "" {
			continue
		}

		// 1. Canonical ID match across enrichments.
		canonicalCount := 0
		canonicalAlias := ""
		for k, other := range enrichments {
			otherID := extractMapEnrichmentIdentity(k, other)
			if otherID.matchesCanonicalRef(ref) {
				canonicalCount++
				canonicalAlias = otherID.alias
			}
		}
		if canonicalCount == 1 {
			validFindingIDs = append(validFindingIDs, ref)
			if canonicalAlias != "" {
				resolvedAliases = append(resolvedAliases, canonicalAlias)
			}
			continue
		}
		if canonicalCount > 1 {
			filteredAny = true
			continue
		}

		// 2. Explicitly sequence-disambiguated ref match within the same round.
		disambigCount := 0
		disambigAlias := ""
		for k, other := range enrichments {
			otherID := extractMapEnrichmentIdentity(k, other)
			if !sameRoundScope(roundScope, otherID.roundScope) {
				continue
			}
			if otherID.matchesDisambiguatedRef(ref) {
				disambigCount++
				disambigAlias = otherID.alias
			}
		}
		if disambigCount == 1 {
			validFindingIDs = append(validFindingIDs, ref)
			if disambigAlias != "" {
				resolvedAliases = append(resolvedAliases, disambigAlias)
			}
			continue
		}
		if disambigCount > 1 {
			filteredAny = true
			continue
		}

		// 3. Legacy bare reference (alias:rawID, rN:alias:rawID, or bare rawID without #seq):
		// allow only if it matches at most 1 non-disambiguated claim in the same round
		// (0 matches preserves partial-map callers where peer findings aren't loaded).
		bareCount, anyDisambig, bareAlias := countSameRoundBareMatches(ref, roundScope, link.Models, enrichments)
		if bareCount > 1 || anyDisambig {
			filteredAny = true
			continue
		}
		validFindingIDs = append(validFindingIDs, ref)
		if bareAlias != "" {
			resolvedAliases = append(resolvedAliases, bareAlias)
		} else if alias := extractReviewerAliasFromFindingID(ref); alias != "" {
			resolvedAliases = append(resolvedAliases, alias)
		}
	}

	if !filteredAny {
		return validFindingIDs, link.Models
	}
	return validFindingIDs, resolvedAliases
}

func findingMatchesRelationTarget(
	fe types.FindingEnrichment,
	targetIDs []string,
	targetModels []string,
	targetStage int,
	enrichments map[string]types.FindingEnrichment,
) bool {
	if len(targetIDs) == 0 {
		return false
	}
	id := extractEnrichmentIdentity(fe)

	for _, rawRef := range targetIDs {
		ref := strings.TrimSpace(rawRef)
		if ref == "" {
			continue
		}
		// Exact canonical or sequence-disambiguated identity matches ONLY that exact claim.
		if id.matchesCanonicalRef(ref) || id.matchesDisambiguatedRef(ref) {
			return true
		}

		// Disambiguated multi-claim siblings (#1, #2, ...) MUST NEVER match legacy bare references;
		// no location-tolerance fallback is permitted.
		if id.isDisambiguated {
			continue
		}

		matchedUniqueExact := id.matchesUniqueExactRef(ref)
		matchedBare := id.matchesBareRef(ref, targetModels)
		if !matchedUniqueExact && !matchedBare {
			continue
		}

		// When an enrichment map is available, refuse any bare reference that matches >1 claim
		// (or any disambiguated sibling) within the same round.
		if len(enrichments) > 0 {
			bareCount, anyDisambig, _ := countSameRoundBareMatches(ref, id.roundScope, targetModels, enrichments)
			if bareCount > 1 || anyDisambig {
				continue
			}
		}

		if !matchedUniqueExact && targetStage != 0 && fe.Stage != 0 && targetStage != fe.Stage {
			continue
		}
		return true
	}
	return false
}

func distinctFindingRefCount(findingIDs []string) int {
	seen := make(map[string]struct{}, len(findingIDs))
	for _, raw := range findingIDs {
		if trimmed := strings.TrimSpace(raw); trimmed != "" {
			seen[trimmed] = struct{}{}
		}
	}
	return len(seen)
}

func hasMultiModelCorroboration(
	fe types.FindingEnrichment,
	synth *types.SynthesizedReport,
	enrichments map[string]types.FindingEnrichment,
) bool {
	if synth == nil {
		return false
	}
	feIdentity := extractEnrichmentIdentity(fe)
	// Multi-model epistemic promotion requires an explicit claim-specific RelationDuplicate
	// or RelationRefinement advisory relation spanning >=2 distinct effective models (INV-6).
	// Legacy location-only ConsensusIssues groups MUST NOT promote unrelated or unlinked
	// findings to EpistemicStronglySupported.
	for _, link := range synth.AdvisoryLinks {
		if link.RelationKind != types.RelationDuplicate && link.RelationKind != types.RelationRefinement {
			// RelationConflict (or unknown relation kinds) NEVER counts as multi-model corroboration.
			continue
		}
		validFindingIDs, validModels := filterUnambiguousLinkTargets(link, feIdentity.roundScope, enrichments)
		if distinctFindingRefCount(validFindingIDs) < 2 {
			continue
		}
		if !findingMatchesRelationTarget(fe, validFindingIDs, validModels, link.Stage, enrichments) {
			continue
		}
		if distinctEffectiveModelCount(validModels, validFindingIDs, synth.UsedModels) >= 2 {
			return true
		}
	}
	return false
}

func computeFindingEpistemicTierWithEnrichments(
	fe types.FindingEnrichment,
	evidence []types.EvidenceReference,
	synth *types.SynthesizedReport,
	enrichments map[string]types.FindingEnrichment,
) types.EpistemicTier {
	if isSpeculativeFinding(fe) {
		return types.EpistemicSpeculative
	}
	if hasConfirmedFindingCheckEvidence(fe, evidence) {
		return types.EpistemicConfirmed
	}
	if fe.ValidationState == types.ValidationPartiallyConfirmed ||
		hasMultiModelCorroboration(fe, synth, enrichments) ||
		hasDirectServerObservedEvidence(fe, evidence) {
		return types.EpistemicStronglySupported
	}
	return types.EpistemicInferred
}

// ComputeFindingEpistemicTier deterministically computes the 4-tier epistemic grounding
// for a single FindingEnrichment from its validation state, direct server-observed evidence,
// and explicit multi-model duplicate/refinement corroboration (INV-6) without inheriting
// CONFIRMED across siblings.
func ComputeFindingEpistemicTier(
	fe types.FindingEnrichment,
	evidence []types.EvidenceReference,
	synth *types.SynthesizedReport,
) types.EpistemicTier {
	return computeFindingEpistemicTierWithEnrichments(fe, evidence, synth, nil)
}

// RefreshFindingEpistemicTiers deterministically recomputes EpistemicTier across all
// enrichments without mutating ValidationState or inheriting CONFIRMED across siblings.
func RefreshFindingEpistemicTiers(
	enrichments map[string]types.FindingEnrichment,
	evidence []types.EvidenceReference,
	synth *types.SynthesizedReport,
) {
	if len(enrichments) == 0 {
		return
	}
	keys := make([]string, 0, len(enrichments))
	for k := range enrichments {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		enr := enrichments[k]
		enr.EpistemicTier = computeFindingEpistemicTierWithEnrichments(enr, evidence, synth, enrichments)
		enrichments[k] = enr
	}
}

func updateVerifiedTargetEpistemicTier(enr *types.FindingEnrichment, evidence []types.EvidenceReference) {
	if enr == nil {
		return
	}
	prevTier := enr.EpistemicTier
	tier := ComputeFindingEpistemicTier(*enr, evidence, nil)
	if tier == types.EpistemicInferred &&
		prevTier == types.EpistemicStronglySupported &&
		enr.ValidationState != types.ValidationRejected &&
		len(enr.RelatedFindingIDs) > 0 &&
		(enr.RelationKind == types.RelationDuplicate ||
			enr.RelationKind == types.RelationRefinement ||
			enr.RelationKind == types.RelationConflict) {
		tier = types.EpistemicStronglySupported
	}
	enr.EpistemicTier = tier
}
