package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"unicode"

	"crossverify/internal/types"
)

// ReviewerProvenance captures a participating reviewer's policy version and evidence digest.
type ReviewerProvenance struct {
	Alias          string
	PolicyVersion  string
	EvidenceDigest string
}

// ComputeMultiModelEvidenceDigest returns a canonical SHA-256 hex digest over
// participating reviewers' provenance records, sorted by alias.
func ComputeMultiModelEvidenceDigest(provenances map[string]ReviewerProvenance) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "crossverify:multi_model_provenance:v1\n")
	keys := make([]string, 0, len(provenances))
	for k := range provenances {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	writeIntLine(h, len(keys))
	for _, k := range keys {
		p := provenances[k]
		writeLenStr(h, k)
		writeLenStr(h, p.Alias)
		writeLenStr(h, p.PolicyVersion)
		writeLenStr(h, p.EvidenceDigest)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func parseLocationRangeWithFacts(loc string, facts PathFactsView, hasWorkspaceRoot bool) parsedLoc {
	pl, ok := parseLocationWithFacts(loc, facts, hasWorkspaceRoot)
	if !ok {
		return parsedLoc{file: strings.ToLower(strings.TrimSpace(loc))}
	}
	return pl
}

func locationsOverlap(a, b parsedLoc) bool {
	if a.file == "" || b.file == "" || a.file != b.file {
		return false
	}
	return rangesOverlap(a.startLine, a.endLine, b.startLine, b.endLine, 5)
}

func namespaceFindingID(alias, id string) string {
	prefix := alias + ":"
	if strings.HasPrefix(id, prefix) {
		return id
	}
	return prefix + id
}

// SynthesizeMultiModel performs deterministic Go correlation across multiple reviewer results
// without an extra LLM call, preserving 100% of raw per-model verdicts and single-model catches.
func SynthesizeMultiModel(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string) types.SynthesizedReport {
	return SynthesizeMultiModelForWorkspace(perModel, modelOrder, failedModels, "", nil)
}

// SynthesizeMultiModelForWorkspace pre-captures workspace path facts and delegates to
// the pure SynthesizeMultiModelWithFacts decision synthesizer.
func SynthesizeMultiModelForWorkspace(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string, workspaceRoot string, usedModels map[string]string) types.SynthesizedReport {
	facts := CaptureSynthPathFacts(workspaceRoot, perModel)
	return SynthesizeMultiModelWithFacts(perModel, modelOrder, failedModels, usedModels, facts)
}

// SynthesizeMultiModelWithFacts performs pure, deterministic multi-model correlation using
// pre-captured PathFactsView (zero live filesystem I/O) without mutating or aliasing caller inputs.
func SynthesizeMultiModelWithFacts(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string, usedModels map[string]string, facts PathFactsView) types.SynthesizedReport {
	hasWorkspaceRoot := factsHasWorkspaceRoot(facts)
	if facts == nil {
		facts = emptyPathFactsView{hasWorkspaceRoot: false}
	}

	order := modelOrder
	if len(order) == 0 {
		for k := range perModel {
			order = append(order, k)
		}
		for k := range failedModels {
			if _, ok := perModel[k]; !ok {
				order = append(order, k)
			}
		}
		sort.Strings(order)
	}

	report := types.SynthesizedReport{
		PerModelVerdicts:    map[string]types.Verdict{},
		PerModelResults:     map[string]*types.RoundResult{},
		FailedModels:        map[string]string{},
		ConsensusIssues:     []types.CorrelationGroup{},
		SingleModelCatches:  []types.SingleModelCatch{},
		DirectDisagreements: []types.Disagreement{},
	}
	if len(usedModels) > 0 {
		report.UsedModels = map[string]string{}
		for k, v := range usedModels {
			report.UsedModels[k] = v
		}
	}

	effectiveModelFor := func(alias string) string {
		if m := strings.TrimSpace(usedModels[alias]); m != "" {
			return strings.ToLower(m)
		}
		return strings.ToLower(alias)
	}

	var all []synthTaggedFinding
	reqCmdBest := map[string]string{}
	seenEffective := map[string]string{} // effectiveModel -> first alias
	duplicateEffective := false

	for _, alias := range order {
		if errMsg, failed := failedModels[alias]; failed {
			report.FailedModels[alias] = errMsg
			continue
		}
		res, ok := perModel[alias]
		if !ok || res == nil {
			continue
		}
		eff := effectiveModelFor(alias)
		if firstAlias, dup := seenEffective[eff]; dup {
			duplicateEffective = true
			report.DirectDisagreements = append(report.DirectDisagreements, types.Disagreement{
				Area: "duplicate_effective_model",
				Note: fmt.Sprintf("Reviewer slots %q and %q both evaluated using effective model %q after failover; results cannot count as independent multi-model consensus.", firstAlias, alias, eff),
			})
		} else {
			seenEffective[eff] = alias
		}

		// Deep-copy per-model result and canonically sort per-model findings BEFORE clustering.
		cp := cloneRoundResult(res)
		modelTagged := make([]synthTaggedFinding, len(cp.Findings))
		for i, f := range cp.Findings {
			f.ID = namespaceFindingID(alias, f.ID)
			modelTagged[i] = synthTaggedFinding{
				model:          alias,
				effectiveModel: eff,
				finding:        f,
				loc:            parseLocationRangeWithFacts(f.Location, facts, hasWorkspaceRoot),
			}
		}
		sort.Slice(modelTagged, func(i, j int) bool {
			return compareSynthTaggedFindings(modelTagged[i], modelTagged[j]) < 0
		})
		for i, tf := range modelTagged {
			cp.Findings[i] = tf.finding
		}
		all = append(all, modelTagged...)

		report.PerModelVerdicts[alias] = cp.Verdict
		report.PerModelResults[alias] = cp
		for _, cmd := range cp.Stage2CodeAndTests.RequestedHostCommands {
			nc := normalizeCmd(cmd)
			if nc == "" {
				continue
			}
			trimmed := strings.TrimSpace(cmd)
			if cur, exists := reqCmdBest[nc]; !exists || trimmed < cur {
				reqCmdBest[nc] = trimmed
			}
		}
	}
	if len(reqCmdBest) > 0 {
		report.AllRequestedHostCmds = make([]string, 0, len(reqCmdBest))
		for _, rep := range reqCmdBest {
			report.AllRequestedHostCmds = append(report.AllRequestedHostCmds, rep)
		}
		sort.Strings(report.AllRequestedHostCmds)
	}

	// Deterministic clustering of overlapping findings across >=2 distinct effective models.
	used := make([]bool, len(all))
	consensusSeq := 0
	for i := 0; i < len(all); i++ {
		if used[i] {
			continue
		}
		cluster := []int{i}
		effInCluster := map[string]bool{all[i].effectiveModel: true}
		for j := i + 1; j < len(all); j++ {
			if used[j] || effInCluster[all[j].effectiveModel] {
				continue
			}
			if all[i].finding.Stage == all[j].finding.Stage && locationsOverlap(all[i].loc, all[j].loc) {
				cluster = append(cluster, j)
				effInCluster[all[j].effectiveModel] = true
			}
		}
		if len(effInCluster) >= 2 {
			consensusSeq++
			var ids []string
			var models []string
			maxSev := all[i].finding.Severity
			for _, idx := range cluster {
				used[idx] = true
				ids = append(ids, all[idx].finding.ID)
				models = append(models, all[idx].model)
				if severityRank(all[idx].finding.Severity) > severityRank(maxSev) {
					maxSev = all[idx].finding.Severity
				}
			}
			report.ConsensusIssues = append(report.ConsensusIssues, types.CorrelationGroup{
				ID:         fmt.Sprintf("C-%03d", consensusSeq),
				Location:   all[i].finding.Location,
				Stage:      all[i].finding.Stage,
				Severity:   maxSev,
				FindingIDs: ids,
				Models:     models,
			})
		}
	}

	for i, tf := range all {
		if !used[i] {
			report.SingleModelCatches = append(report.SingleModelCatches, types.SingleModelCatch{
				ModelAlias: tf.model,
				Finding:    tf.finding,
			})
		}
	}

	// Detect direct disagreements across participating models (verdict split OR option recommendation split).
	hasPass := false
	hasFail := false
	hasNeedsEvidence := false
	hasEscalate := false
	optionPicks := map[string]string{} // alias -> recommended_option
	uniquePicks := map[string]bool{}
	for _, alias := range order {
		v, ok := report.PerModelVerdicts[alias]
		if !ok {
			continue
		}
		switch v {
		case types.VerdictPass:
			hasPass = true
		case types.VerdictFail:
			hasFail = true
		case types.VerdictNeedsHostEvidence:
			hasNeedsEvidence = true
		case types.VerdictEscalate:
			hasEscalate = true
		}
		if res := report.PerModelResults[alias]; res != nil && res.OptionEvaluation != nil {
			if pick := strings.TrimSpace(res.OptionEvaluation.RecommendedOption); pick != "" && v == types.VerdictPass {
				optionPicks[alias] = pick
				uniquePicks[pick] = true
			}
		}
	}
	if hasPass && (hasFail || hasEscalate) {
		mv := map[string]types.Verdict{}
		for k, v := range report.PerModelVerdicts {
			mv[k] = v
		}
		report.DirectDisagreements = append(report.DirectDisagreements, types.Disagreement{
			Area:          "overall_verdict",
			ModelVerdicts: mv,
			Note:          "Models disagreed on overall PASS vs FAIL/ESCALATE verdict; unanimous gate requires resolving all blocking findings.",
		})
	}
	optionSplit := len(uniquePicks) >= 2
	if optionSplit {
		mv := map[string]types.Verdict{}
		var parts []string
		for _, alias := range order {
			if pick, ok := optionPicks[alias]; ok {
				mv[alias] = report.PerModelVerdicts[alias]
				parts = append(parts, fmt.Sprintf("%s=%s", alias, pick))
			}
		}
		report.DirectDisagreements = append(report.DirectDisagreements, types.Disagreement{
			Area:          "recommended_option",
			ModelVerdicts: mv,
			Note:          fmt.Sprintf("Reviewers recommended different options (%s); escalating to human for final choice.", strings.Join(parts, ", ")),
		})
	}

	// Unanimous gate precedence: ESCALATE (or failed/duplicate/option-split model) > FAIL > NEEDS_HOST_EVIDENCE > PASS.
	switch {
	case len(report.FailedModels) > 0 || hasEscalate || optionSplit || duplicateEffective || len(report.PerModelVerdicts) == 0:
		report.AggregateVerdict = types.VerdictEscalate
	case hasFail:
		report.AggregateVerdict = types.VerdictFail
	case hasNeedsEvidence:
		report.AggregateVerdict = types.VerdictNeedsHostEvidence
	default:
		report.AggregateVerdict = types.VerdictPass
	}

	// Phase 3 additive advisory clustering (strictly advisory, >=2 distinct effective models).
	if len(seenEffective) >= 2 && len(all) >= 2 {
		report.AdvisoryLinks = buildAdvisoryLinks(all)
	}

	return report
}

type synthTaggedFinding struct {
	model          string
	effectiveModel string
	finding        types.Finding
	loc            parsedLoc
}

func compareSynthTaggedFindings(a, b synthTaggedFinding) int {
	if a.loc.isInline != b.loc.isInline {
		if !a.loc.isInline && b.loc.isInline {
			return -1
		}
		return 1
	}
	if c := compareStrings(a.loc.file, b.loc.file); c != 0 {
		return c
	}
	if a.loc.startLine != b.loc.startLine {
		if a.loc.startLine < b.loc.startLine {
			return -1
		}
		return 1
	}
	if a.loc.endLine != b.loc.endLine {
		if a.loc.endLine < b.loc.endLine {
			return -1
		}
		return 1
	}
	if c := compareStrings(a.finding.Location, b.finding.Location); c != 0 {
		return c
	}
	if a.finding.Stage != b.finding.Stage {
		if a.finding.Stage < b.finding.Stage {
			return -1
		}
		return 1
	}
	if sa, sb := severityRank(a.finding.Severity), severityRank(b.finding.Severity); sa != sb {
		if sa > sb {
			return -1
		}
		return 1
	}
	if c := compareStrings(a.finding.ID, b.finding.ID); c != 0 {
		return c
	}
	if c := compareStrings(a.finding.Summary, b.finding.Summary); c != 0 {
		return c
	}
	return compareFindingsCanonical(a.finding, b.finding)
}

type safetyPolarity uint8

const (
	polarityUnknown safetyPolarity = iota
	polaritySafe
	polarityDefect
)

func (p safetyPolarity) label() string {
	switch p {
	case polaritySafe:
		return "safe/valid/dismiss"
	case polarityDefect:
		return "unsafe/broken/defect"
	default:
		return "neutral"
	}
}

type actionPolarity uint8

const (
	actionUnknown actionPolarity = iota
	actionAddRetain
	actionRemoveDelete
)

func (a actionPolarity) label() string {
	switch a {
	case actionAddRetain:
		return "add/retain"
	case actionRemoveDelete:
		return "remove/delete"
	default:
		return "unspecified"
	}
}

type advisoryFindingMeta struct {
	tf           synthTaggedFinding
	canonicalLoc string
	fullTokens   map[string]struct{}
	detailTokens [4]map[string]struct{} // Evidence, CounterexampleOrImpact, WhyTestsMissedIt, MinimalFix
	safety       safetyPolarity
	pureKeep     bool
	pureAdd      bool
	claimAction  actionPolarity
	fullAction   actionPolarity
}

var advStopWords = map[string]bool{
	"a": true, "an": true, "the": true, "and": true, "or": true, "but": true,
	"for": true, "from": true, "into": true, "onto": true, "upon": true, "via": true,
	"per": true, "with": true, "without": true, "to": true, "of": true, "in": true,
	"on": true, "at": true, "by": true, "as": true, "is": true, "are": true,
	"was": true, "were": true, "be": true, "been": true, "being": true,
	"has": true, "have": true, "had": true, "do": true, "does": true, "did": true,
	"will": true, "would": true, "should": true, "could": true, "can": true,
	"may": true, "might": true, "must": true, "shall": true,
	"it": true, "its": true, "this": true, "that": true, "these": true, "those": true,
	"we": true, "our": true, "you": true, "your": true, "they": true, "their": true,
	"if": true, "then": true, "else": true, "when": true, "while": true, "where": true,
	"which": true, "who": true, "whom": true, "whose": true, "what": true,
	"not": true, "no": true, "yes": true, "all": true, "any": true, "some": true,
	"each": true, "every": true, "both": true, "few": true, "more": true, "most": true,
	"only": true, "also": true, "even": true, "still": true, "just": true, "very": true,
	"than": true, "so": true, "such": true, "yet": true, "there": true, "here": true,
	"before": true, "after": true, "during": true, "because": true, "since": true,
	"about": true, "between": true, "through": true, "under": true, "over": true,
}

var (
	advDefect3Phrases = map[string]bool{
		"must be fixed":     true,
		"should be fixed":   true,
		"needs to be":       true,
		"fails to validate": true,
		"fails to check":    true,
		"fails to guard":    true,
		"fails to sanitize": true,
		"fails to handle":   true,
	}
	advSafeDismiss3Phrases = map[string]bool{
		"not a bug":           true,
		"not a defect":        true,
		"not an issue":        true,
		"not a vulnerability": true,
		"not a flaw":          true,
		"working as intended": true,
		"safe to ignore":      true,
		"no fix needed":       true,
		"no change needed":    true,
	}
	advSafeNonDismiss3Phrases = map[string]bool{
		"does not need": true,
		"ok to keep":    true,
	}
	advAddRetain3Phrases = map[string]bool{
		"do not remove":     true,
		"should not remove": true,
		"must not remove":   true,
		"do not delete":     true,
		"should not delete": true,
		"must not delete":   true,
		"do not drop":       true,
		"should not drop":   true,
		"must not drop":     true,
	}
	advRemove3Phrases = map[string]bool{
		"do not add":        true,
		"should not add":    true,
		"must not add":      true,
		"do not keep":       true,
		"should not keep":   true,
		"must not keep":     true,
		"do not retain":     true,
		"should not retain": true,
		"must not retain":   true,
	}
	advDefect2Phrases = map[string]bool{
		"not safe":           true,
		"not valid":          true,
		"not sound":          true,
		"not correct":        true,
		"not secure":         true,
		"not properly":       true,
		"not handled":        true,
		"not guarded":        true,
		"not validated":      true,
		"not checked":        true,
		"not sanitized":      true,
		"never checked":      true,
		"never validated":    true,
		"never guarded":      true,
		"never sanitized":    true,
		"no guard":           true,
		"no check":           true,
		"no validation":      true,
		"no sanitization":    true,
		"lacks valid":        true,
		"missing valid":      true,
		"missing check":      true,
		"missing guard":      true,
		"without check":      true,
		"without guard":      true,
		"without validation": true,
		"must fix":           true,
		"needs fix":          true,
		"should fix":         true,
		"fix required":       true,
		"nil pointer":        true,
		"null pointer":       true,
		"nil deref":          true,
		"nil dereference":    true,
		"null deref":         true,
		"null dereference":   true,
		"nil panic":          true,
		"swallowed error":    true,
		"error swallowed":    true,
		"ignored error":      true,
		"unchecked error":    true,
		"unhandled error":    true,
		"race condition":     true,
		"buffer overflow":    true,
		"integer overflow":   true,
		"sql injection":      true,
		"command injection":  true,
		"path traversal":     true,
	}
	advSafeDismiss2Phrases = map[string]bool{
		"false positive":     true,
		"non issue":          true,
		"not vulnerable":     true,
		"not broken":         true,
		"not unsafe":         true,
		"not missing":        true,
		"not exploitable":    true,
		"not affected":       true,
		"no bug":             true,
		"no defect":          true,
		"no issue":           true,
		"no vulnerability":   true,
		"no risk":            true,
		"already handled":    true,
		"already guarded":    true,
		"already validated":  true,
		"already checked":    true,
		"already sanitized":  true,
		"already enforced":   true,
		"already protected":  true,
		"already performed":  true,
		"already exists":     true,
		"properly handled":   true,
		"properly guarded":   true,
		"properly validated": true,
		"properly checked":   true,
		"correctly handled":  true,
	}
	advSafeNonDismiss2Phrases = map[string]bool{
		"need not":      true,
		"is safe":       true,
		"is valid":      true,
		"remains safe":  true,
		"remains valid": true,
	}
	advAddRetain2Phrases = map[string]bool{
		"dont remove":      true,
		"never remove":     true,
		"cannot remove":    true,
		"avoid removing":   true,
		"without removing": true,
		"dont delete":      true,
		"never delete":     true,
		"cannot delete":    true,
		"avoid deleting":   true,
		"without deleting": true,
		"never drop":       true,
		"cannot drop":      true,
		"must retain":      true,
		"must keep":        true,
		"keep existing":    true,
	}
	advRemove2Phrases = map[string]bool{
		"dont add":     true,
		"never add":    true,
		"avoid adding": true,
		"dont keep":    true,
		"never keep":   true,
		"dont retain":  true,
		"never retain": true,
	}
	advDefectWords = map[string]bool{
		"unsafe": true, "invalid": true, "broken": true, "vulnerable": true,
		"vulnerability": true, "vulnerabilities": true, "exploit": true, "exploitable": true,
		"bypass": true, "bypasses": true, "bypassable": true, "missing": true,
		"absent": true, "omitted": true, "lacks": true, "lacking": true,
		"unvalidated": true, "unchecked": true, "unhandled": true, "unguarded": true,
		"unsanitized": true, "insecure": true, "corrupt": true, "corrupts": true,
		"corruption": true, "crash": true, "crashes": true, "panic": true, "panics": true,
		"leak": true, "leaks": true, "deadlock": true, "deadlocks": true,
		"race": true, "races": true, "overflow": true, "overflows": true,
		"injection": true, "traversal": true, "defect": true, "defects": true,
		"flaw": true, "flaws": true, "bug": true, "bugs": true,
		"incorrect": true, "wrong": true, "fails": true, "failure": true,
		"dereference": true, "dereferences": true, "deref": true,
		"unbounded": true, "swallows": true, "swallowed": true,
		"sqli": true, "xss": true, "csrf": true, "ssrf": true, "rce": true,
	}
	advSafeWords = map[string]bool{
		"safe": true, "safely": true, "valid": true, "sound": true,
		"harmless": true, "benign": true, "redundant": true, "unnecessary": true,
		"acceptable": true, "properly": true, "correctly": true,
	}
	advRemoveWords = map[string]bool{
		"remove": true, "delete": true, "drop": true, "strip": true,
		"eliminate": true, "purge": true, "deprecate": true,
	}
	advKeepWords = map[string]bool{
		"retain": true, "keep": true, "preserve": true, "maintain": true,
	}
	advAddWords = map[string]bool{
		"add": true, "introduce": true, "restore": true, "include": true,
	}
)

func canonicalLocationString(tf synthTaggedFinding) string {
	if tf.loc.isInline {
		return tf.loc.file
	}
	if tf.loc.file != "" {
		if tf.loc.startLine <= 0 {
			return tf.loc.file
		}
		if tf.loc.endLine <= tf.loc.startLine {
			return fmt.Sprintf("%s:%d", tf.loc.file, tf.loc.startLine)
		}
		return fmt.Sprintf("%s:%d-%d", tf.loc.file, tf.loc.startLine, tf.loc.endLine)
	}
	return strings.TrimSpace(tf.finding.Location)
}

func stripLocationEcho(text, rawLoc, normFile string) string {
	if strings.TrimSpace(text) == "" {
		return ""
	}
	rawTrim := strings.TrimSpace(strings.Trim(rawLoc, "`\"'"))
	var b strings.Builder
	b.Grow(len(text))
	for _, field := range strings.Fields(text) {
		trimmed := strings.Trim(field, "`\"'()[]{}")
		trimmed = strings.TrimRight(trimmed, ".:,;!?")
		if trimmed == "" {
			continue
		}
		isLocEcho := false
		if rawTrim != "" && strings.EqualFold(trimmed, rawTrim) {
			isLocEcho = true
		} else if normFile != "" {
			cand := filepath.ToSlash(trimmed)
			cand = strings.TrimPrefix(cand, "./")
			if cand == normFile {
				isLocEcho = true
			} else if pathPart, _, _, valid := splitLocationLineSuffix(cand); valid && pathPart != "" {
				normPart := strings.TrimPrefix(filepath.ToSlash(pathPart), "./")
				if normPart == normFile || strings.HasSuffix(normPart, "/"+normFile) {
					isLocEcho = true
				}
			}
		}
		if isLocEcho {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(' ')
		}
		b.WriteString(field)
	}
	return b.String()
}

func splitIdentifierTokens(s string) []string {
	if s == "" {
		return nil
	}
	var out []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			out = append(out, string(cur))
			cur = cur[:0]
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if i > 0 && unicode.IsUpper(r) && len(cur) > 0 {
			prev := runes[i-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, unicode.ToLower(r))
	}
	flush()
	return out
}

func singularizeToken(tok string) string {
	n := len(tok)
	if n < 4 {
		return tok
	}
	if strings.HasSuffix(tok, "sses") || strings.HasSuffix(tok, "xes") ||
		strings.HasSuffix(tok, "ches") || strings.HasSuffix(tok, "shes") ||
		strings.HasSuffix(tok, "zzes") {
		return tok[:n-2]
	}
	if tok[n-1] == 's' {
		switch tok[n-2] {
		case 's', 'u', 'i', 'a', 'o':
			return tok
		default:
			return tok[:n-1]
		}
	}
	return tok
}

func tokenizeSubjectTokens(text string) map[string]struct{} {
	raw := splitIdentifierTokens(text)
	if len(raw) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(raw))
	for _, tok := range raw {
		norm := singularizeToken(tok)
		if len(norm) < 2 || advStopWords[norm] {
			continue
		}
		out[norm] = struct{}{}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func splitPolarityWords(text string) []string {
	if text == "" {
		return nil
	}
	var words []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			words = append(words, cur.String())
			cur.Reset()
		}
	}
	for _, r := range text {
		switch {
		case r == '\'':
			// Collapse apostrophes ("don't" -> "dont") to match negated phrase entries.
			continue
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			cur.WriteRune(unicode.ToLower(r))
		default:
			flush()
		}
	}
	flush()
	return words
}

func analyzePolarityText(text string) (safety safetyPolarity, explicitDismiss bool, action actionPolarity, pureKeep, pureAdd bool) {
	words := splitPolarityWords(text)
	if len(words) == 0 {
		return polarityUnknown, false, actionUnknown, false, false
	}
	defectHits := 0
	safeHits := 0
	keepHits := 0
	addHits := 0
	removeHits := 0

	for i := 0; i < len(words); {
		if i+2 < len(words) {
			p3 := words[i] + " " + words[i+1] + " " + words[i+2]
			switch {
			case advDefect3Phrases[p3]:
				defectHits += 2
				i += 3
				continue
			case advSafeDismiss3Phrases[p3]:
				safeHits += 2
				explicitDismiss = true
				i += 3
				continue
			case advSafeNonDismiss3Phrases[p3]:
				safeHits += 2
				i += 3
				continue
			case advAddRetain3Phrases[p3]:
				keepHits += 2
				i += 3
				continue
			case advRemove3Phrases[p3]:
				removeHits += 2
				i += 3
				continue
			}
		}
		if i+1 < len(words) {
			p2 := words[i] + " " + words[i+1]
			switch {
			case advDefect2Phrases[p2]:
				defectHits += 2
				i += 2
				continue
			case advSafeDismiss2Phrases[p2]:
				safeHits += 2
				explicitDismiss = true
				i += 2
				continue
			case advSafeNonDismiss2Phrases[p2]:
				safeHits += 2
				i += 2
				continue
			case advAddRetain2Phrases[p2]:
				keepHits += 2
				i += 2
				continue
			case advRemove2Phrases[p2]:
				removeHits += 2
				i += 2
				continue
			}
		}

		w := words[i]
		if advDefectWords[w] {
			defectHits++
		}
		if advSafeWords[w] {
			safeHits++
		}
		if advRemoveWords[w] {
			removeHits++
		}
		if advKeepWords[w] {
			keepHits++
		}
		if advAddWords[w] {
			addHits++
		}
		i++
	}

	switch {
	case explicitDismiss && safeHits >= defectHits:
		safety = polaritySafe
	case defectHits > 0:
		safety = polarityDefect
	case safeHits > 0:
		safety = polaritySafe
	default:
		safety = polarityUnknown
	}

	totalAddRetain := addHits + keepHits
	switch {
	case totalAddRetain > 0 && removeHits == 0:
		action = actionAddRetain
	case removeHits > 0 && totalAddRetain == 0:
		action = actionRemoveDelete
	default:
		action = actionUnknown
	}

	pureKeep = keepHits > 0 && addHits == 0 && removeHits == 0 && defectHits == 0
	pureAdd = addHits > 0 && keepHits == 0 && removeHits == 0 && defectHits == 0 && safeHits == 0

	return safety, explicitDismiss, action, pureKeep, pureAdd
}

func buildAdvisoryFindingMeta(tf synthTaggedFinding) advisoryFindingMeta {
	f := tf.finding
	normFile := tf.loc.file
	summaryClean := stripLocationEcho(f.Summary, f.Location, normFile)
	evidenceClean := stripLocationEcho(f.Evidence, f.Location, normFile)
	impactClean := stripLocationEcho(f.CounterexampleOrImpact, f.Location, normFile)
	missedClean := stripLocationEcho(f.WhyTestsMissedIt, f.Location, normFile)
	fixClean := stripLocationEcho(f.MinimalFix, f.Location, normFile)

	claimText := strings.Join([]string{summaryClean, impactClean, evidenceClean, missedClean}, " ")
	fullText := strings.Join([]string{claimText, fixClean}, " ")

	safety, explicitDismiss, claimAction, pureKeep, pureAdd := analyzePolarityText(claimText)
	fullSafety, fullDismiss, fullAction, fullKeep, fullAdd := analyzePolarityText(fullText)
	if safety == polarityUnknown {
		safety = fullSafety
		if !pureKeep && !pureAdd {
			pureKeep = fullKeep
			pureAdd = fullAdd
		}
	} else if !explicitDismiss && fullDismiss && fullSafety == polaritySafe {
		safety = polaritySafe
	}

	return advisoryFindingMeta{
		tf:           tf,
		canonicalLoc: canonicalLocationString(tf),
		fullTokens:   tokenizeSubjectTokens(fullText),
		detailTokens: [4]map[string]struct{}{
			tokenizeSubjectTokens(evidenceClean),
			tokenizeSubjectTokens(impactClean),
			tokenizeSubjectTokens(missedClean),
			tokenizeSubjectTokens(fixClean),
		},
		safety:      safety,
		pureKeep:    pureKeep,
		pureAdd:     pureAdd,
		claimAction: claimAction,
		fullAction:  fullAction,
	}
}

func countSharedTokens(a, b map[string]struct{}) int {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	if len(a) > len(b) {
		a, b = b, a
	}
	count := 0
	for k := range a {
		if _, ok := b[k]; ok {
			count++
		}
	}
	return count
}

func jaccardSimilarity(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := countSharedTokens(a, b)
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func countNovelTokens(subset, baseline map[string]struct{}) int {
	if len(subset) == 0 {
		return 0
	}
	novel := 0
	for k := range subset {
		if _, exists := baseline[k]; !exists {
			novel++
		}
	}
	return novel
}

func hasSubstantiveExtraSpecificity(richer, sparser advisoryFindingMeta) bool {
	// Fields 1..3 are CounterexampleOrImpact, WhyTestsMissedIt, MinimalFix.
	for idx := 1; idx < len(richer.detailTokens); idx++ {
		if len(sparser.detailTokens[idx]) == 0 && countNovelTokens(richer.detailTokens[idx], sparser.fullTokens) >= 3 {
			return true
		}
	}
	// Root-cause Evidence detail supplied only by richer finding.
	if len(sparser.detailTokens[0]) == 0 && countNovelTokens(richer.detailTokens[0], sparser.fullTokens) >= 4 {
		return true
	}
	// Overall token expansion: substantially richer explanation beyond sparser claim.
	if len(richer.fullTokens) >= 6 && len(sparser.fullTokens) > 0 {
		novel := countNovelTokens(richer.fullTokens, sparser.fullTokens)
		if novel >= 4 && len(richer.fullTokens)*2 >= len(sparser.fullTokens)*3 {
			return true
		}
	}
	return false
}

func parsedLineMidpoint(pl parsedLoc) int {
	if pl.startLine <= 0 {
		return 0
	}
	if pl.endLine <= pl.startLine {
		return pl.startLine * 2
	}
	return pl.startLine + pl.endLine
}

func parsedLineDistance(a, b parsedLoc) int {
	if a.startLine <= 0 || b.startLine <= 0 {
		return 0
	}
	diff := parsedLineMidpoint(a) - parsedLineMidpoint(b)
	if diff < 0 {
		return -diff
	}
	return diff
}

func isClosedFindingStatus(st types.FindingStatus) bool {
	return st == types.StatusFixed || st == types.StatusWithdrawn
}

type advisoryPair struct {
	i, j           int
	kind           types.FindingRelationKind
	overlap        bool
	jaccard        float64
	sharedNonStop  int
	lineDist       int
	opposingOptID  bool
	opposingStatus bool
	conflictNote   string
}

func evaluateAdvisoryPair(i, j int, a, b advisoryFindingMeta) (advisoryPair, bool) {
	if a.tf.effectiveModel == b.tf.effectiveModel {
		return advisoryPair{}, false
	}
	if a.tf.loc.file == "" || a.tf.loc.file != b.tf.loc.file {
		return advisoryPair{}, false
	}
	if a.tf.finding.Stage != b.tf.finding.Stage {
		return advisoryPair{}, false
	}

	// Canonically order first/second finding in notes so descriptions are invariant to input order
	// and match the cluster anchor location.
	first, second := a, b
	if compareSynthTaggedFindings(second.tf, first.tf) < 0 {
		first, second = second, first
	}
	canonLoc := canonicalLocationString(first.tf)

	var reasons []string
	opposingOpt := false
	opt1 := strings.TrimSpace(first.tf.finding.OptionID)
	opt2 := strings.TrimSpace(second.tf.finding.OptionID)
	if opt1 != "" && opt2 != "" && !strings.EqualFold(opt1, opt2) {
		opposingOpt = true
		reasons = append(reasons, fmt.Sprintf("opposing OptionID conclusions (%s=%s vs %s=%s)", first.tf.finding.ID, opt1, second.tf.finding.ID, opt2))
	}

	opposingStatus := false
	if (isClosedFindingStatus(first.tf.finding.Status) && IsUnresolvedFindingStatus(second.tf.finding.Status)) ||
		(isClosedFindingStatus(second.tf.finding.Status) && IsUnresolvedFindingStatus(first.tf.finding.Status)) {
		opposingStatus = true
		reasons = append(reasons, fmt.Sprintf("opposing status conclusions (%s=%s vs %s=%s)", first.tf.finding.ID, first.tf.finding.Status, second.tf.finding.ID, second.tf.finding.Status))
	}

	if (first.safety == polaritySafe && second.safety == polarityDefect) ||
		(first.safety == polarityDefect && second.safety == polaritySafe) {
		reasons = append(reasons, fmt.Sprintf("opposing safety/defect stances (%s=%s vs %s=%s)", first.tf.finding.ID, first.safety.label(), second.tf.finding.ID, second.safety.label()))
	} else if (first.pureKeep && second.safety == polarityDefect) ||
		(second.pureKeep && first.safety == polarityDefect) {
		reasons = append(reasons, fmt.Sprintf("opposing keep-as-is vs defect stances (%s vs %s)", first.tf.finding.ID, second.tf.finding.ID))
	} else if (first.pureAdd && second.safety == polaritySafe) ||
		(second.pureAdd && first.safety == polaritySafe) {
		reasons = append(reasons, fmt.Sprintf("opposing add vs safe/redundant stances (%s vs %s)", first.tf.finding.ID, second.tf.finding.ID))
	}

	act1, act2 := first.claimAction, second.claimAction
	if !(first.safety == polarityDefect && second.safety == polarityDefect) {
		if act1 == actionUnknown {
			act1 = first.fullAction
		}
		if act2 == actionUnknown {
			act2 = second.fullAction
		}
	}
	if (act1 == actionAddRetain && act2 == actionRemoveDelete) ||
		(act1 == actionRemoveDelete && act2 == actionAddRetain) {
		reasons = append(reasons, fmt.Sprintf("opposing action stances (%s=%s vs %s=%s)", first.tf.finding.ID, act1.label(), second.tf.finding.ID, act2.label()))
	}

	hasConflict := len(reasons) > 0
	overlap := locationsOverlap(a.tf.loc, b.tf.loc)
	jacc := jaccardSimilarity(a.fullTokens, b.fullTokens)
	shared := countSharedTokens(a.fullTokens, b.fullTokens)

	if !overlap && jacc < 0.65 && !(hasConflict && shared >= 2) {
		return advisoryPair{}, false
	}

	p := advisoryPair{
		i:              i,
		j:              j,
		overlap:        overlap,
		jaccard:        jacc,
		sharedNonStop:  shared,
		lineDist:       parsedLineDistance(a.tf.loc, b.tf.loc),
		opposingOptID:  opposingOpt,
		opposingStatus: opposingStatus,
	}

	if hasConflict {
		p.kind = types.RelationConflict
		p.conflictNote = fmt.Sprintf("Conflict at %s: %s", canonLoc, strings.Join(reasons, "; "))
		return p, true
	}

	if !overlap {
		p.kind = types.RelationDuplicate
		return p, true
	}

	if len(a.fullTokens) == 0 && len(b.fullTokens) == 0 {
		p.kind = types.RelationDuplicate
		return p, true
	}
	if hasSubstantiveExtraSpecificity(a, b) || hasSubstantiveExtraSpecificity(b, a) || jacc < 0.55 {
		p.kind = types.RelationRefinement
		return p, true
	}
	p.kind = types.RelationDuplicate
	return p, true
}

func advisoryRelationKindRank(k types.FindingRelationKind) int {
	switch k {
	case types.RelationConflict:
		return 0
	case types.RelationDuplicate:
		return 1
	case types.RelationRefinement:
		return 2
	default:
		return 3
	}
}

func buildAdvisoryLinks(all []synthTaggedFinding) []types.AdvisoryFindingRelation {
	metas := make([]advisoryFindingMeta, len(all))
	for i, tf := range all {
		metas[i] = buildAdvisoryFindingMeta(tf)
	}

	type pairKey struct{ i, j int }
	pairMap := map[pairKey]advisoryPair{}
	var nonConflictPairs []advisoryPair
	var conflictPairs []advisoryPair

	for i := 0; i < len(metas); i++ {
		for j := i + 1; j < len(metas); j++ {
			p, ok := evaluateAdvisoryPair(i, j, metas[i], metas[j])
			if !ok {
				continue
			}
			pairMap[pairKey{i, j}] = p
			if p.kind == types.RelationConflict {
				conflictPairs = append(conflictPairs, p)
			} else {
				nonConflictPairs = append(nonConflictPairs, p)
			}
		}
	}

	if len(nonConflictPairs) == 0 && len(conflictPairs) == 0 {
		return nil
	}

	// Sort non-conflict candidate pairs by strongest match quality first so closely matching
	// defects across models pair before incidental adjacent-line overlaps.
	sort.Slice(nonConflictPairs, func(a, b int) bool {
		pa, pb := nonConflictPairs[a], nonConflictPairs[b]
		if pa.kind != pb.kind {
			return advisoryRelationKindRank(pa.kind) < advisoryRelationKindRank(pb.kind)
		}
		if pa.jaccard != pb.jaccard {
			return pa.jaccard > pb.jaccard
		}
		if pa.overlap != pb.overlap {
			return pa.overlap && !pb.overlap
		}
		if pa.lineDist != pb.lineDist {
			return pa.lineDist < pb.lineDist
		}
		if c := compareSynthTaggedFindings(metas[pa.i].tf, metas[pb.i].tf); c != 0 {
			return c < 0
		}
		return compareSynthTaggedFindings(metas[pa.j].tf, metas[pb.j].tf) < 0
	})

	groupOf := make([]int, len(metas))
	groups := make([][]int, len(metas))
	for i := range metas {
		groupOf[i] = i
		groups[i] = []int{i}
	}

	lookupPair := func(u, v int) (advisoryPair, bool) {
		if u > v {
			u, v = v, u
		}
		p, ok := pairMap[pairKey{u, v}]
		return p, ok
	}

	for _, p := range nonConflictPairs {
		ga := groupOf[p.i]
		gb := groupOf[p.j]
		if ga == gb {
			continue
		}
		compatible := true
		for _, u := range groups[ga] {
			for _, v := range groups[gb] {
				if metas[u].tf.effectiveModel == metas[v].tf.effectiveModel {
					compatible = false
					break
				}
				uv, ok := lookupPair(u, v)
				if !ok || uv.kind == types.RelationConflict {
					compatible = false
					break
				}
			}
			if !compatible {
				break
			}
		}
		if !compatible {
			continue
		}
		for _, v := range groups[gb] {
			groupOf[v] = ga
		}
		groups[ga] = append(groups[ga], groups[gb]...)
		groups[gb] = nil
	}

	type rawRelation struct {
		rel     types.AdvisoryFindingRelation
		sortLoc parsedLoc
	}
	var out []rawRelation

	for gIdx, members := range groups {
		if len(members) < 2 || groupOf[gIdx] != gIdx {
			continue
		}
		sortedMembers := slices.Clone(members)
		sort.Slice(sortedMembers, func(a, b int) bool {
			return compareSynthTaggedFindings(metas[sortedMembers[a]].tf, metas[sortedMembers[b]].tf) < 0
		})
		kind := types.RelationDuplicate
		var maxJacc float64
		for a := 0; a < len(sortedMembers); a++ {
			for b := a + 1; b < len(sortedMembers); b++ {
				if p, ok := lookupPair(sortedMembers[a], sortedMembers[b]); ok {
					if p.kind == types.RelationRefinement {
						kind = types.RelationRefinement
					}
					if p.jaccard > maxJacc {
						maxJacc = p.jaccard
					}
				}
			}
		}
		ids := make([]string, 0, len(sortedMembers))
		modelSeen := map[string]bool{}
		var models []string
		for _, idx := range sortedMembers {
			ids = append(ids, metas[idx].tf.finding.ID)
			m := metas[idx].tf.model
			if !modelSeen[m] {
				modelSeen[m] = true
				models = append(models, m)
			}
		}
		sort.Strings(ids)
		sort.Strings(models)

		anchor := metas[sortedMembers[0]]
		var note string
		if kind == types.RelationDuplicate {
			note = fmt.Sprintf("Cross-model duplicate across %d models at %s (jaccard=%.2f)", len(models), anchor.canonicalLoc, maxJacc)
		} else {
			note = fmt.Sprintf("Cross-model refinement across %d models at %s (adds specificity or complementary detail)", len(models), anchor.canonicalLoc)
		}
		out = append(out, rawRelation{
			sortLoc: anchor.tf.loc,
			rel: types.AdvisoryFindingRelation{
				RelationKind: kind,
				Location:     anchor.canonicalLoc,
				Stage:        anchor.tf.finding.Stage,
				FindingIDs:   ids,
				Models:       models,
				Note:         note,
			},
		})
	}

	// Suppress incidental 0-shared-token neighbor conflicts when the same finding already has
	// a subject-matched or option/status-level conflict with the same opposing effectiveModel.
	type nodeEffKey struct {
		idx int
		eff string
	}
	hasAnchoredConflict := map[nodeEffKey]bool{}
	for _, p := range conflictPairs {
		if p.sharedNonStop > 0 || p.opposingOptID || p.opposingStatus {
			hasAnchoredConflict[nodeEffKey{idx: p.i, eff: metas[p.j].tf.effectiveModel}] = true
			hasAnchoredConflict[nodeEffKey{idx: p.j, eff: metas[p.i].tf.effectiveModel}] = true
		}
	}

	for _, p := range conflictPairs {
		if p.sharedNonStop == 0 && !p.opposingOptID && !p.opposingStatus {
			if hasAnchoredConflict[nodeEffKey{idx: p.i, eff: metas[p.j].tf.effectiveModel}] ||
				hasAnchoredConflict[nodeEffKey{idx: p.j, eff: metas[p.i].tf.effectiveModel}] {
				continue
			}
		}
		pairMembers := []int{p.i, p.j}
		sort.Slice(pairMembers, func(a, b int) bool {
			return compareSynthTaggedFindings(metas[pairMembers[a]].tf, metas[pairMembers[b]].tf) < 0
		})
		anchor := metas[pairMembers[0]]
		ids := []string{metas[p.i].tf.finding.ID, metas[p.j].tf.finding.ID}
		sort.Strings(ids)
		models := []string{metas[p.i].tf.model, metas[p.j].tf.model}
		if models[0] == models[1] {
			models = models[:1]
		} else {
			sort.Strings(models)
		}
		out = append(out, rawRelation{
			sortLoc: anchor.tf.loc,
			rel: types.AdvisoryFindingRelation{
				RelationKind: types.RelationConflict,
				Location:     anchor.canonicalLoc,
				Stage:        anchor.tf.finding.Stage,
				FindingIDs:   ids,
				Models:       models,
				Note:         p.conflictNote,
			},
		})
	}

	if len(out) == 0 {
		return nil
	}

	sort.Slice(out, func(a, b int) bool {
		ra, rb := out[a], out[b]
		if ra.sortLoc.isInline != rb.sortLoc.isInline {
			return !ra.sortLoc.isInline && rb.sortLoc.isInline
		}
		if c := compareStrings(ra.sortLoc.file, rb.sortLoc.file); c != 0 {
			return c < 0
		}
		if ra.sortLoc.startLine != rb.sortLoc.startLine {
			return ra.sortLoc.startLine < rb.sortLoc.startLine
		}
		if ra.sortLoc.endLine != rb.sortLoc.endLine {
			return ra.sortLoc.endLine < rb.sortLoc.endLine
		}
		if ra.rel.Stage != rb.rel.Stage {
			return ra.rel.Stage < rb.rel.Stage
		}
		if ra.rel.RelationKind != rb.rel.RelationKind {
			return advisoryRelationKindRank(ra.rel.RelationKind) < advisoryRelationKindRank(rb.rel.RelationKind)
		}
		if c := slices.Compare(ra.rel.FindingIDs, rb.rel.FindingIDs); c != 0 {
			return c < 0
		}
		return slices.Compare(ra.rel.Models, rb.rel.Models) < 0
	})

	relations := make([]types.AdvisoryFindingRelation, len(out))
	for i, item := range out {
		rel := item.rel
		rel.ClusterID = fmt.Sprintf("ADV-%03d", i+1)
		relations[i] = rel
	}
	return relations
}
