package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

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
		// Assign claim-unique advisoryIDs in the exact original res.Findings order to match collab ingestion.
		cp := cloneRoundResult(res)
		rawIDTotals := make(map[string]int, len(cp.Findings))
		for _, f := range cp.Findings {
			rawIDTotals[normalizeAdvisoryRawFindingID(alias, f.ID)]++
		}
		rawIDSeqs := make(map[string]int, len(rawIDTotals))
		modelTagged := make([]synthTaggedFinding, len(cp.Findings))
		for i, f := range cp.Findings {
			rawID := normalizeAdvisoryRawFindingID(alias, f.ID)
			rawIDSeqs[rawID]++
			advisoryID := alias + ":" + rawID
			if rawIDTotals[rawID] > 1 {
				advisoryID = fmt.Sprintf("%s:%s#%d", alias, rawID, rawIDSeqs[rawID])
			}
			f.ID = namespaceFindingID(alias, f.ID)
			modelTagged[i] = synthTaggedFinding{
				model:          alias,
				effectiveModel: eff,
				advisoryID:     advisoryID,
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
	advisoryID     string
	finding        types.Finding
	loc            parsedLoc
}

func normalizeAdvisoryRawFindingID(alias, raw string) string {
	trimmed := strings.TrimSpace(raw)
	if alias != "" && strings.HasPrefix(trimmed, alias+":") && len(trimmed) > len(alias)+1 {
		trimmed = strings.TrimSpace(trimmed[len(alias)+1:])
	}
	if trimmed == "" {
		return "UNSPECIFIED"
	}
	return trimmed
}

func advisoryFindingRef(tf synthTaggedFinding) string {
	if tf.advisoryID != "" {
		return tf.advisoryID
	}
	return tf.finding.ID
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

type concreteValueKind uint8

const (
	valDuration concreteValueKind = iota + 1
	valSize
	valPercent
	valBool
	valQuoted
	valNumber
)

type concreteValueRole uint8

const (
	roleClaimSummary concreteValueRole = iota + 1
	roleRecommendation
	roleObservation
)

type concreteValue struct {
	kind          concreteValueKind
	role          concreteValueRole
	key           string
	keyTokens     map[string]struct{}
	normVal       string
	exactVal      string
	raw           string
	ctxTokens     map[string]struct{}
	subjectTokens map[string]struct{}
}

type orderedClause struct {
	relGroup     string
	relCanonical string
	leftTokens   map[string]struct{}
	rightTokens  map[string]struct{}
}

type orderedClauseSet struct {
	clauses         []orderedClause
	standalonePairs map[string]bool
}

type semanticQualifiers struct {
	opposingKeys map[string]struct{}
	negations    map[string]struct{}
	critical     map[string]struct{}
}

type advisoryFindingMeta struct {
	tf             synthTaggedFinding
	canonicalLoc   string
	fullTokens     map[string]struct{}
	detailTokens   [4]map[string]struct{} // Evidence, CounterexampleOrImpact, WhyTestsMissedIt, MinimalFix
	concreteVals   []concreteValue
	summaryQuals   semanticQualifiers
	claimQuals     semanticQualifiers
	fullQuals      semanticQualifiers
	summaryClauses orderedClauseSet
	claimClauses   orderedClauseSet
	fixClauses     orderedClauseSet
	safety         safetyPolarity
	pureKeep       bool
	pureAdd        bool
	claimAction    actionPolarity
	fullAction     actionPolarity
}

var advStopWords = map[string]bool{
	"a": true, "an": true, "the": true, "and": true, "or": true, "but": true,
	"for": true, "from": true, "into": true, "onto": true, "upon": true, "via": true,
	"per": true, "with": true, "to": true, "of": true, "in": true,
	"on": true, "at": true, "by": true, "as": true, "is": true, "are": true,
	"was": true, "were": true, "be": true, "been": true, "being": true,
	"has": true, "have": true, "had": true, "do": true, "does": true, "did": true,
	"would": true, "could": true, "might": true, "shall": true,
	"it": true, "its": true, "this": true, "that": true, "these": true, "those": true,
	"we": true, "our": true, "you": true, "your": true, "they": true, "their": true,
	"if": true, "then": true, "else": true, "when": true, "while": true, "where": true,
	"which": true, "who": true, "whom": true, "whose": true, "what": true,
	"some": true, "also": true, "even": true, "still": true, "just": true, "very": true,
	"than": true, "so": true, "such": true, "yet": true, "there": true, "here": true,
	"because": true, "about": true, "through": true,
}

type opposingQualifierPair struct {
	id                 string
	asymmetricCritical bool
	sideA              []string
	sideB              []string
}

type opposingSideRef struct {
	pairID             string
	side               uint8
	key                string
	asymmetricCritical bool
}

var (
	advOpposingQualifierPairs = []opposingQualifierPair{
		{id: "order", asymmetricCritical: true, sideA: []string{"before", "prior", "earlier"}, sideB: []string{"after", "subsequent", "later"}},
		{id: "vert_rel", asymmetricCritical: true, sideA: []string{"above"}, sideB: []string{"below"}},
		{id: "over_under", asymmetricCritical: true, sideA: []string{"over"}, sideB: []string{"under"}},
		{id: "level", asymmetricCritical: true, sideA: []string{"higher"}, sideB: []string{"lower"}},
		{id: "qty", asymmetricCritical: true, sideA: []string{"more", "greater"}, sideB: []string{"less", "fewer"}},
		{id: "trend", sideA: []string{"increase", "increases", "increased", "increasing"}, sideB: []string{"decrease", "decreases", "decreased", "decreasing"}},
		{id: "containment", asymmetricCritical: true, sideA: []string{"inside"}, sideB: []string{"outside"}},
		{id: "bounds", asymmetricCritical: true, sideA: []string{"within"}, sideB: []string{"beyond"}},
		{id: "position", asymmetricCritical: true, sideA: []string{"first"}, sideB: []string{"last"}},
		{id: "freq", asymmetricCritical: true, sideA: []string{"always"}, sideB: []string{"never"}},
		{id: "quantifier", asymmetricCritical: true, sideA: []string{"all"}, sideB: []string{"none"}},
		{id: "exclusivity", asymmetricCritical: true, sideA: []string{"inclusive"}, sideB: []string{"exclusive"}},
		{id: "sort", asymmetricCritical: true, sideA: []string{"ascending", "asc"}, sideB: []string{"descending", "desc"}},
		{id: "sync", asymmetricCritical: true, sideA: []string{"sync", "synchronous"}, sideB: []string{"async", "asynchronous"}},
		{id: "blocking", asymmetricCritical: true, sideA: []string{"blocking"}, sideB: []string{"nonblocking"}},
		{id: "role", sideA: []string{"client"}, sideB: []string{"server"}},
		{id: "rw", sideA: []string{"read", "reads", "reading"}, sideB: []string{"write", "writes", "writing"}},
		{id: "codec", sideA: []string{"encode", "encodes", "encoded", "encoding"}, sideB: []string{"decode", "decodes", "decoded", "decoding"}},
		{id: "crypto", sideA: []string{"encrypt", "encrypts", "encrypted", "encrypting"}, sideB: []string{"decrypt", "decrypts", "decrypted", "decrypting"}},
		{id: "comp", sideA: []string{"compress", "compresses", "compressed", "compressing"}, sideB: []string{"decompress", "decompresses", "decompressed", "decompressing"}},
		{id: "stream", sideA: []string{"upstream"}, sideB: []string{"downstream"}},
		{id: "net_dir", sideA: []string{"ingress"}, sideB: []string{"egress"}},
		{id: "traffic", sideA: []string{"inbound"}, sideB: []string{"outbound"}},
		{id: "affix", sideA: []string{"prefix"}, sideB: []string{"suffix"}},
		{id: "sign", sideA: []string{"positive"}, sideB: []string{"negative"}},
		{id: "presence", sideA: []string{"present"}, sideB: []string{"absent"}},
		{id: "emptiness", asymmetricCritical: true, sideA: []string{"empty"}, sideB: []string{"nonempty"}},
		{id: "nullability", asymmetricCritical: true, sideA: []string{"nil", "null"}, sideB: []string{"nonnil", "nonnull"}},
		{id: "permission", sideA: []string{"allow", "allows", "allowed", "allowing"}, sideB: []string{"deny", "denies", "denied", "denying", "disallow", "disallows", "disallowed", "disallowing", "forbid", "forbids", "forbidden", "forbidding", "prohibit", "prohibits", "prohibited", "prohibiting"}},
		{id: "mandate", sideA: []string{"require", "requires", "required", "requiring"}, sideB: []string{"forbid", "forbids", "forbidden", "forbidding", "prohibit", "prohibits", "prohibited", "prohibiting"}},
		{id: "toggle", sideA: []string{"enable", "enables", "enabled", "enabling"}, sideB: []string{"disable", "disables", "disabled", "disabling"}},
	}
	advQualifierSideLookup = buildQualifierSideLookup()
	advNegationQualifiers  = map[string]bool{
		"not": true, "never": true, "no": true, "none": true,
		"cannot": true, "cant": true, "dont": true, "doesnt": true, "didnt": true,
		"isnt": true, "arent": true, "wasnt": true, "werent": true,
		"hasnt": true, "havent": true, "hadnt": true,
		"wont": true, "wouldnt": true, "couldnt": true, "shouldnt": true, "mustnt": true,
		"unless": true, "except": true,
	}
	advCriticalStandaloneQualifiers = map[string]string{
		"only": "only", "until": "until", "instead": "instead", "rather": "rather",
		"any": "any", "each": "quant:each", "every": "quant:each", "between": "between",
		"without": "without",
	}
	advNonCompoundSuffixes = map[string]bool{
		"blocking": true, "empty": true, "nil": true, "null": true,
		"negative": true, "positive": true, "zero": true,
	}
	advPronounObjects = map[string]bool{
		"it": true, "this": true, "that": true, "them": true,
	}
)

func buildQualifierSideLookup() map[string][]opposingSideRef {
	lookup := make(map[string][]opposingSideRef)
	for _, p := range advOpposingQualifierPairs {
		k0 := p.id + ":0"
		k1 := p.id + ":1"
		for _, w := range p.sideA {
			lookup[w] = append(lookup[w], opposingSideRef{pairID: p.id, side: 0, key: k0, asymmetricCritical: p.asymmetricCritical})
		}
		for _, w := range p.sideB {
			lookup[w] = append(lookup[w], opposingSideRef{pairID: p.id, side: 1, key: k1, asymmetricCritical: p.asymmetricCritical})
		}
	}
	return lookup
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
	prevEnd := -1
	droppedSincePrev := false
	for i := 0; i < len(text); {
		r, sz := utf8.DecodeRuneInString(text[i:])
		if unicode.IsSpace(r) {
			i += sz
			continue
		}
		tokStart := i
		i += sz
		for i < len(text) {
			r, sz = utf8.DecodeRuneInString(text[i:])
			if unicode.IsSpace(r) {
				break
			}
			i += sz
		}
		tokEnd := i
		field := text[tokStart:tokEnd]
		trimmed := strings.Trim(field, "`\"'()[]{}")
		trimmed = strings.TrimRight(trimmed, ".:,;!?")
		isLocEcho := false
		if trimmed != "" {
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
		}
		if isLocEcho {
			droppedSincePrev = true
			continue
		}
		if prevEnd >= 0 {
			if droppedSincePrev {
				b.WriteByte(' ')
			} else {
				b.WriteString(text[prevEnd:tokStart])
			}
		}
		b.WriteString(field)
		prevEnd = tokEnd
		droppedSincePrev = false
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

func stripIntraWordApostrophes(text string) string {
	if !strings.ContainsRune(text, '\'') {
		return text
	}
	runes := []rune(text)
	var b strings.Builder
	b.Grow(len(text))
	for i, r := range runes {
		if r == '\'' && i > 0 && i+1 < len(runes) && unicode.IsLetter(runes[i-1]) && unicode.IsLetter(runes[i+1]) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func extractSemanticQualifiers(text string) semanticQualifiers {
	var res semanticQualifiers
	if strings.TrimSpace(text) == "" {
		return res
	}
	raw := splitIdentifierTokens(stripIntraWordApostrophes(text))
	if len(raw) == 0 {
		return res
	}

	var pairSideSeen map[string]uint8
	addOpposing := func(ref opposingSideRef) {
		if res.opposingKeys == nil {
			res.opposingKeys = map[string]struct{}{}
		}
		res.opposingKeys[ref.key] = struct{}{}
		if ref.asymmetricCritical {
			if res.critical == nil {
				res.critical = map[string]struct{}{}
			}
			res.critical["qual:"+ref.key] = struct{}{}
		}
		if pairSideSeen == nil {
			pairSideSeen = map[string]uint8{}
		}
		mask := uint8(1 << ref.side)
		pairSideSeen[ref.pairID] |= mask
	}

	for i := 0; i < len(raw); {
		tok := raw[i]
		// Combine "non-blocking", "non_empty", "nonNil", etc. into "nonblocking", "nonempty", "nonnil".
		if tok == "non" && i+1 < len(raw) && advNonCompoundSuffixes[raw[i+1]] {
			tok = "non" + raw[i+1]
			i += 2
		} else if i+1 < len(raw) && (tok == "false" || tok == "true") && (raw[i+1] == "positive" || raw[i+1] == "negative") {
			// Skip "false positive" / "false negative" diagnostic idioms from numeric sign opposition.
			i += 2
			continue
		} else if tok == "without" && i+1 < len(raw) && advPronounObjects[raw[i+1]] {
			// Skip pronoun-backed causal "without it/this/that/them".
			i += 2
			continue
		} else {
			i++
		}

		if advNegationQualifiers[tok] {
			if res.negations == nil {
				res.negations = map[string]struct{}{}
			}
			res.negations[tok] = struct{}{}
		}
		if canon, ok := advCriticalStandaloneQualifiers[tok]; ok {
			if res.critical == nil {
				res.critical = map[string]struct{}{}
			}
			res.critical[canon] = struct{}{}
		}
		if refs, ok := advQualifierSideLookup[tok]; ok {
			for _, ref := range refs {
				addOpposing(ref)
			}
		}
	}

	// Cancel opposing-side stance for any pair where a single text mentions both sides (e.g., "read and write").
	for pairID, mask := range pairSideSeen {
		if mask == 0x3 {
			delete(res.opposingKeys, pairID+":0")
			delete(res.opposingKeys, pairID+":1")
		}
	}
	return res
}

func tokenizeSubjectTokens(text string) map[string]struct{} {
	raw := splitIdentifierTokens(normalizeValueTokens(text))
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

var (
	advGenericActionWords = map[string]bool{
		"keep": true, "retain": true, "preserve": true, "maintain": true,
		"set": true, "use": true, "add": true, "remove": true, "delete": true,
		"drop": true, "change": true, "update": true, "make": true,
		"configure": true, "prefer": true, "require": true, "ensure": true,
		"leave": true, "specify": true, "pass": true, "return": true,
		"default": true, "value": true, "setting": true, "option": true,
		"parameter": true, "config": true,
	}
	advNonConfigNumberPrefixes = map[string]bool{
		"line": true, "lines": true, "col": true, "column": true, "columns": true,
		"stage": true, "stages": true, "step": true, "steps": true,
		"phase": true, "round": true, "rounds": true, "row": true, "rows": true,
		"issue": true, "issues": true, "pr": true, "prs": true,
		"cve": true, "cwe": true, "rule": true, "rules": true, "inv": true,
	}
	advFileExtSuffixes = []string{
		".go", ".py", ".js", ".ts", ".tsx", ".jsx", ".rs", ".java",
		".c", ".cc", ".cpp", ".h", ".hpp", ".md", ".json", ".yaml", ".yml", ".toml", ".txt",
	}
	reGoDurationVal = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*\*\s*time\.(Nanosecond|Microsecond|Millisecond|Second|Minute|Hour)\b`)
	reDurationVal   = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*(?i:(ns|nanoseconds?|us|µs|μs|microseconds?|ms|msecs?|milliseconds?|sec|secs|seconds?|min|mins|minutes?|hr|hrs|hours?|days?))\b|(\d+(?:\.\d+)?)(?i:(s|m|h|d))\b`)
	reSizeVal       = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*(?i:(KiB|MiB|GiB|TiB|KB|MB|GB|TB|bytes?))\b|(\d+(?:\.\d+)?)B\b`)
	rePercentVal    = regexp.MustCompile(`(\d+(?:\.\d+)?)\s*(%|(?i:percent\b))`)
	reQuotedVal     = regexp.MustCompile(`"([^"\r\n]{1,80})"|'([^'\r\n]{1,80})'`)
	reBoolVal       = regexp.MustCompile(`(?i)\b(true|false|enabled|disabled|on|off)\b`)
	reNumberVal     = regexp.MustCompile(`-?\d+(?:\.\d+)?`)
)

func isASCIIWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_'
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isASCIIDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func isMemberDotBoundary(s string, idx int) bool {
	return idx < len(s) && s[idx] == '.' && idx+1 < len(s) && isASCIIWordChar(s[idx+1])
}

func hasUnitTokenBoundary(s string, start, end int) bool {
	if start > 0 {
		prev := s[start-1]
		if isASCIIWordChar(prev) || prev == '.' {
			return false
		}
		if prev == '-' && start >= 2 && isASCIILetter(s[start-2]) {
			return false
		}
	}
	if end < len(s) {
		next := s[end]
		if isASCIIWordChar(next) || isMemberDotBoundary(s, end) {
			return false
		}
	}
	return true
}

func durationUnitMultiplierNs(unit string) (float64, bool) {
	switch strings.ToLower(unit) {
	case "ns", "nanosecond", "nanoseconds":
		return 1, true
	case "us", "µs", "μs", "microsecond", "microseconds":
		return 1e3, true
	case "ms", "msec", "msecs", "millisecond", "milliseconds":
		return 1e6, true
	case "s", "sec", "secs", "second", "seconds":
		return 1e9, true
	case "m", "min", "mins", "minute", "minutes":
		return 60 * 1e9, true
	case "h", "hr", "hrs", "hour", "hours":
		return 3600 * 1e9, true
	case "d", "day", "days":
		return 86400 * 1e9, true
	default:
		return 0, false
	}
}

func sizeUnitMultiplierBytes(unit string) (float64, bool) {
	switch strings.ToLower(unit) {
	case "b", "byte", "bytes":
		return 1, true
	case "kb":
		return 1e3, true
	case "kib":
		return 1024, true
	case "mb":
		return 1e6, true
	case "mib":
		return 1024 * 1024, true
	case "gb":
		return 1e9, true
	case "gib":
		return 1024 * 1024 * 1024, true
	case "tb":
		return 1e12, true
	case "tib":
		return 1024 * 1024 * 1024 * 1024, true
	default:
		return 0, false
	}
}

func formatCanonicalDurationNs(numStr, unit string) (string, string, bool) {
	num, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return "", "", false
	}
	mult, ok := durationUnitMultiplierNs(unit)
	if !ok {
		return "", "", false
	}
	ns := math.Round(num * mult)
	if math.IsNaN(ns) || math.IsInf(ns, 0) {
		return "", "", false
	}
	digits := strconv.FormatFloat(ns, 'f', 0, 64)
	return digits + "ns", "dur" + digits + "nsval", true
}

func formatCanonicalSizeBytes(numStr, unit string) (string, string, bool) {
	num, err := strconv.ParseFloat(numStr, 64)
	if err != nil {
		return "", "", false
	}
	mult, ok := sizeUnitMultiplierBytes(unit)
	if !ok {
		return "", "", false
	}
	bytesVal := math.Round(num * mult)
	if math.IsNaN(bytesVal) || math.IsInf(bytesVal, 0) {
		return "", "", false
	}
	digits := strconv.FormatFloat(bytesVal, 'f', 0, 64)
	return digits + "B", "size" + digits + "bval", true
}

func formatCanonicalPercent(numStr string) (string, string, bool) {
	num, err := strconv.ParseFloat(numStr, 64)
	if err != nil || math.IsNaN(num) || math.IsInf(num, 0) {
		return "", "", false
	}
	formatted := strconv.FormatFloat(num, 'f', -1, 64)
	tok := "pct" + strings.ReplaceAll(formatted, ".", "dot") + "val"
	return formatted + "%", tok, true
}

func normalizeValueTokens(text string) string {
	if text == "" {
		return ""
	}
	type textRepl struct {
		start, end int
		tok        string
	}
	var repls []textRepl
	overlaps := func(s, e int) bool {
		for _, r := range repls {
			if s < r.end && e > r.start {
				return true
			}
		}
		return false
	}

	for _, m := range reGoDurationVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if !hasUnitTokenBoundary(text, start, end) || overlaps(start, end) {
			continue
		}
		if _, tok, ok := formatCanonicalDurationNs(text[m[2]:m[3]], text[m[4]:m[5]]); ok {
			repls = append(repls, textRepl{start: start, end: end, tok: tok})
		}
	}
	for _, m := range reDurationVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if !hasUnitTokenBoundary(text, start, end) || overlaps(start, end) {
			continue
		}
		var numStr, unit string
		if m[2] >= 0 {
			numStr = text[m[2]:m[3]]
			unit = text[m[4]:m[5]]
		} else {
			numStr = text[m[6]:m[7]]
			unit = text[m[8]:m[9]]
		}
		if _, tok, ok := formatCanonicalDurationNs(numStr, unit); ok {
			repls = append(repls, textRepl{start: start, end: end, tok: tok})
		}
	}
	for _, m := range reSizeVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if !hasUnitTokenBoundary(text, start, end) || overlaps(start, end) {
			continue
		}
		var numStr, unit string
		if m[2] >= 0 {
			numStr = text[m[2]:m[3]]
			unit = text[m[4]:m[5]]
		} else {
			numStr = text[m[6]:m[7]]
			unit = "B"
		}
		if _, tok, ok := formatCanonicalSizeBytes(numStr, unit); ok {
			repls = append(repls, textRepl{start: start, end: end, tok: tok})
		}
	}
	for _, m := range rePercentVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if start > 0 && (isASCIIWordChar(text[start-1]) || text[start-1] == '.') {
			continue
		}
		if end < len(text) && (isASCIIWordChar(text[end]) || isMemberDotBoundary(text, end)) {
			continue
		}
		if overlaps(start, end) {
			continue
		}
		if _, tok, ok := formatCanonicalPercent(text[m[2]:m[3]]); ok {
			repls = append(repls, textRepl{start: start, end: end, tok: tok})
		}
	}

	if len(repls) == 0 {
		return text
	}
	sort.Slice(repls, func(i, j int) bool { return repls[i].start < repls[j].start })
	var b strings.Builder
	b.Grow(len(text))
	pos := 0
	for _, r := range repls {
		if r.start < pos {
			continue
		}
		b.WriteString(text[pos:r.start])
		b.WriteString(r.tok)
		pos = r.end
	}
	b.WriteString(text[pos:])
	return b.String()
}

func isIdentKeyChar(b byte) bool {
	return isASCIIWordChar(b) || b == '.' || b == '-'
}

func extractPrecedingKey(text string, valStart int) (key string, rawIdent string, keyStart int, negated bool) {
	i := valStart
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	if i == 0 {
		return "", "", valStart, false
	}
	opEnd := i
	switch {
	case i >= 2 && text[i-2:i] == "!=":
		return "", "", valStart, true
	case i >= 2 && (text[i-2:i] == ":=" || text[i-2:i] == "=="):
		i -= 2
	case text[i-1] == '=' || text[i-1] == ':':
		i--
	default:
		return "", "", valStart, false
	}
	if opEnd == i {
		return "", "", valStart, false
	}
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	identEnd := i
	for i > 0 && isIdentKeyChar(text[i-1]) {
		i--
	}
	if i == identEnd {
		return "", "", valStart, false
	}
	ident := text[i:identEnd]
	if !isASCIILetter(ident[0]) && ident[0] != '_' {
		return "", "", valStart, false
	}
	if i > 0 && (text[i-1] == '/' || text[i-1] == '\\') {
		return "", "", valStart, false
	}
	lowerIdent := strings.ToLower(ident)
	for _, ext := range advFileExtSuffixes {
		if strings.HasSuffix(lowerIdent, ext) {
			return "", "", valStart, false
		}
	}
	if advNonConfigNumberPrefixes[lowerIdent] || lowerIdent == "id" || lowerIdent == "finding" {
		return "", "", valStart, false
	}
	return lowerIdent, ident, i, false
}

func precedingPlainWord(text string, pos int) string {
	i := pos
	for i > 0 && (text[i-1] == ' ' || text[i-1] == '\t') {
		i--
	}
	end := i
	for i > 0 && isASCIILetter(text[i-1]) {
		i--
	}
	if i == end {
		return ""
	}
	return strings.ToLower(text[i:end])
}

func nextPlainWord(text string, pos int) string {
	i := pos
	for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
		i++
	}
	start := i
	for i < len(text) && isASCIILetter(text[i]) {
		i++
	}
	if i == start {
		return ""
	}
	return strings.ToLower(text[start:i])
}

func extractLocalContextTokens(text string, spanStart, spanEnd int) (ctxTokens, subjectTokens map[string]struct{}) {
	leftBound := 0
	if spanStart > 80 {
		leftBound = spanStart - 80
	}
	for i := spanStart - 1; i >= leftBound; i-- {
		switch text[i] {
		case '.', ';', ',', '\n', '\r', '!', '?':
			leftBound = i + 1
			i = leftBound - 1 // break
		}
	}
	rightBound := len(text)
	if spanEnd+80 < rightBound {
		rightBound = spanEnd + 80
	}
	for i := spanEnd; i < rightBound; i++ {
		switch text[i] {
		case '.', ';', ',', '\n', '\r', '!', '?':
			rightBound = i
			i = rightBound // break
		}
	}

	leftWords := splitIdentifierTokens(text[leftBound:spanStart])
	rightWords := splitIdentifierTokens(text[spanEnd:rightBound])

	ctxTokens = map[string]struct{}{}
	subjectTokens = map[string]struct{}{}

	collect := func(words []string, fromLeft bool, limit int) {
		added := 0
		if fromLeft {
			for idx := len(words) - 1; idx >= 0 && added < limit; idx-- {
				norm := singularizeToken(words[idx])
				if len(norm) < 2 || advStopWords[norm] {
					continue
				}
				ctxTokens[norm] = struct{}{}
				if !advGenericActionWords[norm] {
					subjectTokens[norm] = struct{}{}
				}
				added++
			}
			return
		}
		for idx := 0; idx < len(words) && added < limit; idx++ {
			norm := singularizeToken(words[idx])
			if len(norm) < 2 || advStopWords[norm] {
				continue
			}
			ctxTokens[norm] = struct{}{}
			if !advGenericActionWords[norm] {
				subjectTokens[norm] = struct{}{}
			}
			added++
		}
	}

	collect(leftWords, true, 4)
	collect(rightWords, false, 3)

	if len(ctxTokens) == 0 {
		ctxTokens = nil
	}
	if len(subjectTokens) == 0 {
		subjectTokens = nil
	}
	return ctxTokens, subjectTokens
}

func extractConcreteValues(text string, role concreteValueRole) []concreteValue {
	if strings.TrimSpace(text) == "" {
		return nil
	}
	type valSpan struct {
		start, end int
		kind       concreteValueKind
		normVal    string
		exactVal   string
		raw        string
	}
	var spans []valSpan
	overlaps := func(s, e int) bool {
		for _, sp := range spans {
			if s < sp.end && e > sp.start {
				return true
			}
		}
		return false
	}

	// 1. Quoted strings ("..." or '...').
	for _, m := range reQuotedVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if overlaps(start, end) {
			continue
		}
		var inner string
		if m[2] >= 0 {
			inner = text[m[2]:m[3]]
		} else {
			inner = text[m[4]:m[5]]
			// Skip English apostrophes/possessives like "don't ... user's".
			if start > 0 && isASCIIWordChar(text[start-1]) {
				continue
			}
			if end < len(text) && isASCIILetter(text[end]) {
				continue
			}
		}
		norm := strings.ToLower(strings.Join(strings.Fields(inner), " "))
		if inner == "" {
			continue
		}
		spans = append(spans, valSpan{
			start:    start,
			end:      end,
			kind:     valQuoted,
			normVal:  norm,
			exactVal: inner,
			raw:      text[start:end],
		})
	}

	// 2. Durations (including Go time.<Unit> multiplications).
	for _, m := range reGoDurationVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if !hasUnitTokenBoundary(text, start, end) || overlaps(start, end) {
			continue
		}
		if norm, _, ok := formatCanonicalDurationNs(text[m[2]:m[3]], text[m[4]:m[5]]); ok {
			spans = append(spans, valSpan{
				start:   start,
				end:     end,
				kind:    valDuration,
				normVal: norm,
				raw:     strings.TrimSpace(text[start:end]),
			})
		}
	}
	for _, m := range reDurationVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if !hasUnitTokenBoundary(text, start, end) || overlaps(start, end) {
			continue
		}
		var numStr, unit string
		if m[2] >= 0 {
			numStr = text[m[2]:m[3]]
			unit = text[m[4]:m[5]]
		} else {
			numStr = text[m[6]:m[7]]
			unit = text[m[8]:m[9]]
		}
		if norm, _, ok := formatCanonicalDurationNs(numStr, unit); ok {
			spans = append(spans, valSpan{
				start:   start,
				end:     end,
				kind:    valDuration,
				normVal: norm,
				raw:     strings.TrimSpace(text[start:end]),
			})
		}
	}

	// 3. Sizes.
	for _, m := range reSizeVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if !hasUnitTokenBoundary(text, start, end) || overlaps(start, end) {
			continue
		}
		var numStr, unit string
		if m[2] >= 0 {
			numStr = text[m[2]:m[3]]
			unit = text[m[4]:m[5]]
		} else {
			numStr = text[m[6]:m[7]]
			unit = "B"
		}
		if norm, _, ok := formatCanonicalSizeBytes(numStr, unit); ok {
			spans = append(spans, valSpan{
				start:   start,
				end:     end,
				kind:    valSize,
				normVal: norm,
				raw:     strings.TrimSpace(text[start:end]),
			})
		}
	}

	// 4. Percentages.
	for _, m := range rePercentVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if start > 0 && (isASCIIWordChar(text[start-1]) || text[start-1] == '.') {
			continue
		}
		if end < len(text) && (isASCIIWordChar(text[end]) || isMemberDotBoundary(text, end)) {
			continue
		}
		if overlaps(start, end) {
			continue
		}
		if norm, _, ok := formatCanonicalPercent(text[m[2]:m[3]]); ok {
			spans = append(spans, valSpan{
				start:   start,
				end:     end,
				kind:    valPercent,
				normVal: norm,
				raw:     strings.TrimSpace(text[start:end]),
			})
		}
	}

	// 5. Booleans.
	for _, m := range reBoolVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if overlaps(start, end) {
			continue
		}
		if start > 0 && (text[start-1] == '.' || text[start-1] == '_' || text[start-1] == '-') {
			continue
		}
		if end < len(text) && (isMemberDotBoundary(text, end) || text[end] == '_' || text[end] == '-') {
			continue
		}
		lower := strings.ToLower(text[start:end])
		if lower == "false" {
			nw := nextPlainWord(text, end)
			if nw == "positive" || nw == "positives" || nw == "negative" || nw == "negatives" || nw == "alarm" {
				continue
			}
		}
		var normBool string
		switch lower {
		case "true":
			normBool = "true"
		case "false":
			normBool = "false"
		case "enabled", "on":
			key, _, _, _ := extractPrecedingKey(text, start)
			if key == "" {
				continue
			}
			normBool = "true"
		case "disabled", "off":
			key, _, _, _ := extractPrecedingKey(text, start)
			if key == "" {
				continue
			}
			normBool = "false"
		}
		spans = append(spans, valSpan{
			start:   start,
			end:     end,
			kind:    valBool,
			normVal: normBool,
			raw:     text[start:end],
		})
	}

	// 6. Numbers.
	for _, m := range reNumberVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if overlaps(start, end) {
			continue
		}
		if start > 0 {
			prev := text[start-1]
			if isASCIIWordChar(prev) || prev == '.' || prev == '#' {
				continue
			}
			if text[start] == '-' && prev != ' ' && prev != '\t' && prev != '=' && prev != ':' && prev != '(' && prev != '[' && prev != ',' {
				continue
			}
			if prev == '-' && text[start] != '-' {
				continue
			}
		}
		if end < len(text) {
			next := text[end]
			if isASCIIWordChar(next) || isMemberDotBoundary(text, end) || next == '-' {
				continue
			}
		}
		if advNonConfigNumberPrefixes[precedingPlainWord(text, start)] {
			continue
		}
		num, err := strconv.ParseFloat(text[start:end], 64)
		if err != nil || math.IsNaN(num) || math.IsInf(num, 0) {
			continue
		}
		spans = append(spans, valSpan{
			start:   start,
			end:     end,
			kind:    valNumber,
			normVal: strconv.FormatFloat(num, 'f', -1, 64),
			raw:     text[start:end],
		})
	}

	if len(spans) == 0 {
		return nil
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start < spans[j].start })

	out := make([]concreteValue, 0, len(spans))
	for _, sp := range spans {
		key, rawIdent, keyStart, negated := extractPrecedingKey(text, sp.start)
		if negated {
			continue
		}
		if sp.kind == valQuoted && sp.normVal == "" && key == "" {
			continue
		}
		spanLeft := sp.start
		if key != "" && keyStart < spanLeft {
			spanLeft = keyStart
		}
		ctxTokens, subjectTokens := extractLocalContextTokens(text, spanLeft, sp.end)
		var keyTokens map[string]struct{}
		if key != "" {
			keyTokens = tokenizeSubjectTokens(rawIdent)
			for tok := range keyTokens {
				if ctxTokens == nil {
					ctxTokens = map[string]struct{}{}
				}
				ctxTokens[tok] = struct{}{}
				if !advGenericActionWords[tok] {
					if subjectTokens == nil {
						subjectTokens = map[string]struct{}{}
					}
					subjectTokens[tok] = struct{}{}
				}
			}
		}
		out = append(out, concreteValue{
			kind:          sp.kind,
			role:          role,
			key:           key,
			keyTokens:     keyTokens,
			normVal:       sp.normVal,
			exactVal:      sp.exactVal,
			raw:           sp.raw,
			ctxTokens:     ctxTokens,
			subjectTokens: subjectTokens,
		})
	}
	return out
}

type clauseTextSpan struct {
	start, end int
}

func findQuotedSpans(text string) []clauseTextSpan {
	var spans []clauseTextSpan
	for _, m := range reQuotedVal.FindAllStringSubmatchIndex(text, -1) {
		start, end := m[0], m[1]
		if m[2] < 0 {
			// Skip English apostrophes/possessives like "don't ... user's".
			if start > 0 && isASCIIWordChar(text[start-1]) {
				continue
			}
			if end < len(text) && isASCIILetter(text[end]) {
				continue
			}
		}
		spans = append(spans, clauseTextSpan{start: start, end: end})
	}
	return spans
}

func spanOverlapsAny(start, end int, spans []clauseTextSpan) bool {
	for _, sp := range spans {
		if start < sp.end && end > sp.start {
			return true
		}
	}
	return false
}

func splitClauseSegments(text string, quoted []clauseTextSpan) []clauseTextSpan {
	var segs []clauseTextSpan
	segStart := 0
	for i := 0; i < len(text); i++ {
		if spanOverlapsAny(i, i+1, quoted) {
			continue
		}
		split := false
		switch text[i] {
		case ',', ';', '\n', '\r', '!', '?':
			split = true
		case '.':
			prevWord := i > 0 && isASCIIWordChar(text[i-1])
			nextWord := i+1 < len(text) && isASCIIWordChar(text[i+1])
			if !(prevWord && nextWord) {
				split = true
			}
		case ':':
			if i+1 >= len(text) || text[i+1] == ' ' || text[i+1] == '\t' || text[i+1] == '\n' || text[i+1] == '\r' {
				split = true
			}
		}
		if split {
			if segStart < i {
				segs = append(segs, clauseTextSpan{start: segStart, end: i})
			}
			segStart = i + 1
		}
	}
	if segStart < len(text) {
		segs = append(segs, clauseTextSpan{start: segStart, end: len(text)})
	}
	return segs
}

type orderedConnectorDef struct {
	relGroup     string
	relCanonical string
	inverse      bool
}

var (
	advTwoWordConnectors = map[string]orderedConnectorDef{
		"prior to":      {relGroup: "order", relCanonical: "before", inverse: false},
		"subsequent to": {relGroup: "order", relCanonical: "before", inverse: true},
		"earlier than":  {relGroup: "order", relCanonical: "before", inverse: false},
		"later than":    {relGroup: "order", relCanonical: "before", inverse: true},
		"greater than":  {relGroup: "cmp", relCanonical: "gt", inverse: false},
		"more than":     {relGroup: "cmp", relCanonical: "gt", inverse: false},
		"higher than":   {relGroup: "cmp", relCanonical: "gt", inverse: false},
		"less than":     {relGroup: "cmp", relCanonical: "gt", inverse: true},
		"fewer than":    {relGroup: "cmp", relCanonical: "gt", inverse: true},
		"lower than":    {relGroup: "cmp", relCanonical: "gt", inverse: true},
		"instead of":    {relGroup: "prefer", relCanonical: "prefer", inverse: false},
		"rather than":   {relGroup: "prefer", relCanonical: "prefer", inverse: false},
	}
	advOneWordConnectors = map[string]orderedConnectorDef{
		"before":  {relGroup: "order", relCanonical: "before", inverse: false},
		"after":   {relGroup: "order", relCanonical: "before", inverse: true},
		"above":   {relGroup: "vert_rel", relCanonical: "above", inverse: false},
		"below":   {relGroup: "vert_rel", relCanonical: "above", inverse: true},
		"over":    {relGroup: "over_under", relCanonical: "over", inverse: false},
		"under":   {relGroup: "over_under", relCanonical: "over", inverse: true},
		"inside":  {relGroup: "containment", relCanonical: "inside", inverse: false},
		"outside": {relGroup: "containment", relCanonical: "outside", inverse: false},
		"within":  {relGroup: "bounds", relCanonical: "within", inverse: false},
		"beyond":  {relGroup: "bounds", relCanonical: "beyond", inverse: false},
		"until":   {relGroup: "until", relCanonical: "until", inverse: false},
		"unless":  {relGroup: "unless", relCanonical: "unless", inverse: false},
	}
	advStandaloneQualWordPair = map[string]string{
		"before":     "order",
		"after":      "order",
		"prior":      "order",
		"subsequent": "order",
		"earlier":    "order",
		"later":      "order",
		"above":      "vert_rel",
		"below":      "vert_rel",
		"over":       "over_under",
		"under":      "over_under",
		"higher":     "level",
		"lower":      "level",
		"more":       "qty",
		"greater":    "qty",
		"less":       "qty",
		"fewer":      "qty",
		"inside":     "containment",
		"outside":    "containment",
		"within":     "bounds",
		"beyond":     "bounds",
		"instead":    "prefer",
		"rather":     "prefer",
	}
)

func isConnectorBoundaryDisallowed(seg string, start, end int) bool {
	isBad := func(b byte) bool {
		return b == '-' || b == '/' || b == '\\' || b == '.' || b == '=' || b == ':'
	}
	if start > 0 && isBad(seg[start-1]) {
		return true
	}
	if end < len(seg) && isBad(seg[end]) {
		return true
	}
	return false
}

func onlySpacesBetween(s string, a, b int) bool {
	if b <= a {
		return false
	}
	for i := a; i < b; i++ {
		if s[i] != ' ' && s[i] != '\t' {
			return false
		}
	}
	return true
}

func extractOrderedClauses(text string) orderedClauseSet {
	var out orderedClauseSet
	if strings.TrimSpace(text) == "" {
		return out
	}
	quoted := findQuotedSpans(text)
	segs := splitClauseSegments(text, quoted)

	type segWord struct {
		word  string
		start int // segment-relative
		end   int // segment-relative
		valid bool
	}
	type matchedConn struct {
		def   orderedConnectorDef
		start int // segment-relative
		end   int // segment-relative
	}

	markStandalone := func(pairID string) {
		if pairID == "" {
			return
		}
		if out.standalonePairs == nil {
			out.standalonePairs = map[string]bool{}
		}
		out.standalonePairs[pairID] = true
	}

	for _, segSpan := range segs {
		seg := text[segSpan.start:segSpan.end]
		var words []segWord
		for i := 0; i < len(seg); {
			if !isASCIIWordChar(seg[i]) {
				i++
				continue
			}
			ws := i
			for i < len(seg) && isASCIIWordChar(seg[i]) {
				i++
			}
			we := i
			absStart := segSpan.start + ws
			absEnd := segSpan.start + we
			valid := !spanOverlapsAny(absStart, absEnd, quoted) && !isConnectorBoundaryDisallowed(seg, ws, we)
			words = append(words, segWord{
				word:  strings.ToLower(seg[ws:we]),
				start: ws,
				end:   we,
				valid: valid,
			})
		}
		if len(words) == 0 {
			continue
		}

		consumed := make([]bool, len(words))
		var regConns []matchedConn
		for wi := 0; wi < len(words); {
			w := words[wi]
			if !w.valid {
				wi++
				continue
			}
			if wi+1 < len(words) && words[wi+1].valid && onlySpacesBetween(seg, w.end, words[wi+1].start) {
				pair := w.word + " " + words[wi+1].word
				if def, ok := advTwoWordConnectors[pair]; ok {
					consumed[wi] = true
					consumed[wi+1] = true
					regConns = append(regConns, matchedConn{
						def:   def,
						start: w.start,
						end:   words[wi+1].end,
					})
					wi += 2
					continue
				}
			}
			if def, ok := advOneWordConnectors[w.word]; ok {
				consumed[wi] = true
				regConns = append(regConns, matchedConn{
					def:   def,
					start: w.start,
					end:   w.end,
				})
				wi++
				continue
			}
			if pairID, ok := advStandaloneQualWordPair[w.word]; ok {
				markStandalone(pairID)
			}
			wi++
		}

		for ci, mc := range regConns {
			leftStart := 0
			if ci > 0 {
				leftStart = regConns[ci-1].end
			}
			rightEnd := len(seg)
			if ci+1 < len(regConns) {
				rightEnd = regConns[ci+1].start
			}
			leftTokens := tokenizeSubjectTokens(seg[leftStart:mc.start])
			rightTokens := tokenizeSubjectTokens(seg[mc.end:rightEnd])
			if mc.def.inverse {
				leftTokens, rightTokens = rightTokens, leftTokens
			}
			out.clauses = append(out.clauses, orderedClause{
				relGroup:     mc.def.relGroup,
				relCanonical: mc.def.relCanonical,
				leftTokens:   leftTokens,
				rightTokens:  rightTokens,
			})
		}

		// Scan unconsumed words for "from <left> to <right>" directional clauses.
		hasRegConnBetween := func(a, b int) bool {
			for _, rc := range regConns {
				if rc.start >= a && rc.end <= b {
					return true
				}
			}
			return false
		}
		for wi := 0; wi < len(words); wi++ {
			if consumed[wi] || !words[wi].valid || words[wi].word != "from" {
				continue
			}
			fromW := words[wi]
			toIdx := -1
			for wj := wi + 1; wj < len(words); wj++ {
				if !words[wj].valid || consumed[wj] {
					continue
				}
				if words[wj].word == "from" || hasRegConnBetween(fromW.end, words[wj].start) {
					break
				}
				if words[wj].word == "to" {
					toIdx = wj
					break
				}
			}
			if toIdx < 0 {
				continue
			}
			toW := words[toIdx]
			rightEnd := len(seg)
			for _, rc := range regConns {
				if rc.start >= toW.end && rc.start < rightEnd {
					rightEnd = rc.start
				}
			}
			for wk := toIdx + 1; wk < len(words); wk++ {
				if !consumed[wk] && words[wk].valid && words[wk].word == "from" {
					if words[wk].start < rightEnd {
						rightEnd = words[wk].start
					}
					break
				}
			}
			out.clauses = append(out.clauses, orderedClause{
				relGroup:     "dir",
				relCanonical: "from_to",
				leftTokens:   tokenizeSubjectTokens(seg[fromW.end:toW.start]),
				rightTokens:  tokenizeSubjectTokens(seg[toW.end:rightEnd]),
			})
			wi = toIdx
		}
	}

	return out
}

func mergeOrderedClauseSets(sets ...orderedClauseSet) orderedClauseSet {
	var merged orderedClauseSet
	for _, s := range sets {
		if len(s.clauses) > 0 {
			merged.clauses = append(merged.clauses, s.clauses...)
		}
		if len(s.standalonePairs) > 0 {
			if merged.standalonePairs == nil {
				merged.standalonePairs = map[string]bool{}
			}
			for k, v := range s.standalonePairs {
				if v {
					merged.standalonePairs[k] = true
				}
			}
		}
	}
	return merged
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

	var concreteVals []concreteValue
	if strings.TrimSpace(summaryClean) != "" || strings.TrimSpace(fixClean) != "" {
		concreteVals = append(concreteVals, extractConcreteValues(summaryClean, roleClaimSummary)...)
		concreteVals = append(concreteVals, extractConcreteValues(fixClean, roleRecommendation)...)
		for _, text := range []string{evidenceClean, impactClean} {
			for _, cv := range extractConcreteValues(text, roleObservation) {
				if cv.kind == valQuoted || cv.key != "" {
					concreteVals = append(concreteVals, cv)
				}
			}
		}
	} else {
		concreteVals = append(concreteVals, extractConcreteValues(evidenceClean, roleObservation)...)
		for _, cv := range extractConcreteValues(impactClean, roleObservation) {
			if cv.kind == valQuoted || cv.key != "" {
				concreteVals = append(concreteVals, cv)
			}
		}
	}

	summaryClauses := extractOrderedClauses(summaryClean)
	impactClauses := extractOrderedClauses(impactClean)
	evidenceClauses := extractOrderedClauses(evidenceClean)
	missedClauses := extractOrderedClauses(missedClean)
	fixClauses := extractOrderedClauses(fixClean)
	claimClauses := mergeOrderedClauseSets(summaryClauses, impactClauses, evidenceClauses, missedClauses)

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
		concreteVals:   concreteVals,
		summaryQuals:   extractSemanticQualifiers(summaryClean),
		claimQuals:     extractSemanticQualifiers(claimText),
		fullQuals:      extractSemanticQualifiers(fullText),
		summaryClauses: summaryClauses,
		claimClauses:   claimClauses,
		fixClauses:     fixClauses,
		safety:         safety,
		pureKeep:       pureKeep,
		pureAdd:        pureAdd,
		claimAction:    claimAction,
		fullAction:     fullAction,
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
	i, j             int
	kind             types.FindingRelationKind
	overlap          bool
	jaccard          float64
	sharedNonStop    int
	lineDist         int
	opposingOptID    bool
	opposingStatus   bool
	concreteConflict bool
	conflictNote     string
}

type concreteValueComparison struct {
	conflicts          []string
	matchedCount       int
	unmatchedA         int
	unmatchedB         int
	matchedKeyConflict bool
}

func tokenSetsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func countConcreteKind(vals []concreteValue, k concreteValueKind) int {
	n := 0
	for _, v := range vals {
		if v.kind == k {
			n++
		}
	}
	return n
}

func concreteValuesComparable(a, b advisoryFindingMeta, valsA, valsB []concreteValue, va, vb concreteValue, overlap bool) (comparable bool, sameKey bool) {
	if va.key != "" && vb.key != "" {
		if strings.EqualFold(va.key, vb.key) || tokenSetsEqual(va.keyTokens, vb.keyTokens) {
			return true, true
		}
		return false, false
	}
	if va.kind != vb.kind {
		return false, false
	}
	if va.key != "" && len(va.keyTokens) > 0 {
		need := len(va.keyTokens)
		if need > 2 {
			need = 2
		}
		if countSharedTokens(va.keyTokens, vb.ctxTokens) >= need {
			return true, true
		}
		return false, false
	}
	if vb.key != "" && len(vb.keyTokens) > 0 {
		need := len(vb.keyTokens)
		if need > 2 {
			need = 2
		}
		if countSharedTokens(vb.keyTokens, va.ctxTokens) >= need {
			return true, true
		}
		return false, false
	}

	if countSharedTokens(va.subjectTokens, vb.subjectTokens) >= 1 {
		return true, false
	}
	if len(va.subjectTokens) > 0 && len(vb.subjectTokens) > 0 {
		return false, false
	}
	if !overlap {
		return false, false
	}
	switch va.kind {
	case valDuration, valSize, valPercent, valBool:
		if countConcreteKind(valsA, va.kind) == 1 && countConcreteKind(valsB, vb.kind) == 1 {
			return true, false
		}
	case valQuoted:
		sameNormalizedQuoteCaseDiff := va.normVal != "" && va.normVal == vb.normVal && va.exactVal != vb.exactVal
		if (!(a.safety == polarityDefect && b.safety == polarityDefect) || sameNormalizedQuoteCaseDiff) &&
			countConcreteKind(valsA, valQuoted) == 1 &&
			countConcreteKind(valsB, valQuoted) == 1 {
			return true, false
		}
	case valNumber:
		if countSharedTokens(va.ctxTokens, vb.ctxTokens) >= 1 &&
			countConcreteKind(valsA, valNumber) == 1 &&
			countConcreteKind(valsB, valNumber) == 1 {
			return true, false
		}
	}
	return false, false
}

func concreteValuesMatch(va, vb concreteValue) bool {
	if va.kind != vb.kind {
		return false
	}
	// Preserve exact case and significant whitespace for all quoted literals (keyed and unkeyed prose).
	if va.kind == valQuoted {
		return va.exactVal == vb.exactVal
	}
	return va.normVal == vb.normVal
}

func roleConcreteIndices(vals []concreteValue, role concreteValueRole) []int {
	var idx []int
	for i, v := range vals {
		if v.role == role {
			idx = append(idx, i)
		}
	}
	return idx
}

func collectConcreteByIndex(vals []concreteValue, indices []int) []concreteValue {
	if len(indices) == 0 {
		return nil
	}
	out := make([]concreteValue, len(indices))
	for i, idx := range indices {
		out[i] = vals[idx]
	}
	return out
}

func hasInternalSummaryFixConflict(meta advisoryFindingMeta, sumIdx, fixIdx []int) bool {
	if len(sumIdx) == 0 || len(fixIdx) == 0 {
		return false
	}
	sumVals := collectConcreteByIndex(meta.concreteVals, sumIdx)
	fixVals := collectConcreteByIndex(meta.concreteVals, fixIdx)
	for _, vs := range sumVals {
		for _, vf := range fixVals {
			comp, _ := concreteValuesComparable(meta, meta, sumVals, fixVals, vs, vf, true)
			if comp && !concreteValuesMatch(vs, vf) {
				return true
			}
		}
	}
	return false
}

func compareConcreteRoleSlice(
	first, second advisoryFindingMeta,
	idxA, idxB []int,
	matchedA, matchedB []bool,
	overlap bool,
	res *concreteValueComparison,
	seenConflict map[string]bool,
) {
	if len(idxA) == 0 || len(idxB) == 0 {
		return
	}
	valsA := collectConcreteByIndex(first.concreteVals, idxA)
	valsB := collectConcreteByIndex(second.concreteVals, idxB)
	firstRef := advisoryFindingRef(first.tf)
	secondRef := advisoryFindingRef(second.tf)

	for _, ia := range idxA {
		va := first.concreteVals[ia]
		for _, ib := range idxB {
			vb := second.concreteVals[ib]
			comp, _ := concreteValuesComparable(first, second, valsA, valsB, va, vb, overlap)
			if comp && concreteValuesMatch(va, vb) {
				if !matchedA[ia] && !matchedB[ib] {
					res.matchedCount++
				}
				matchedA[ia] = true
				matchedB[ib] = true
			}
		}
	}

	for _, ia := range idxA {
		if matchedA[ia] {
			continue
		}
		va := first.concreteVals[ia]
		for _, ib := range idxB {
			if matchedB[ib] {
				continue
			}
			vb := second.concreteVals[ib]
			comp, sameKey := concreteValuesComparable(first, second, valsA, valsB, va, vb, overlap)
			if !comp || concreteValuesMatch(va, vb) {
				continue
			}
			if sameKey {
				res.matchedKeyConflict = true
			}
			label := va.raw + "|" + vb.raw
			if va.key != "" {
				label = va.key + ":" + label
			} else if vb.key != "" {
				label = vb.key + ":" + label
			}
			if seenConflict[label] {
				continue
			}
			seenConflict[label] = true
			if va.key != "" {
				res.conflicts = append(res.conflicts, fmt.Sprintf("conflicting %s values (%s=%s vs %s=%s)", va.key, firstRef, va.raw, secondRef, vb.raw))
			} else if vb.key != "" {
				res.conflicts = append(res.conflicts, fmt.Sprintf("conflicting %s values (%s=%s vs %s=%s)", vb.key, firstRef, va.raw, secondRef, vb.raw))
			} else {
				res.conflicts = append(res.conflicts, fmt.Sprintf("conflicting concrete values (%s=%s vs %s=%s)", firstRef, va.raw, secondRef, vb.raw))
			}
		}
	}
}

func compareConcreteValues(first, second advisoryFindingMeta, overlap bool) concreteValueComparison {
	var res concreteValueComparison
	if len(first.concreteVals) == 0 && len(second.concreteVals) == 0 {
		return res
	}
	matchedA := make([]bool, len(first.concreteVals))
	matchedB := make([]bool, len(second.concreteVals))
	seenConflict := map[string]bool{}

	obsIdxA := roleConcreteIndices(first.concreteVals, roleObservation)
	obsIdxB := roleConcreteIndices(second.concreteVals, roleObservation)
	sumIdxA := roleConcreteIndices(first.concreteVals, roleClaimSummary)
	sumIdxB := roleConcreteIndices(second.concreteVals, roleClaimSummary)
	fixIdxA := roleConcreteIndices(first.concreteVals, roleRecommendation)
	fixIdxB := roleConcreteIndices(second.concreteVals, roleRecommendation)

	// Pass 1: Compare strictly within matching roles (Observation<->Observation, Summary<->Summary, MinimalFix<->MinimalFix).
	compareConcreteRoleSlice(first, second, obsIdxA, obsIdxB, matchedA, matchedB, overlap, &res, seenConflict)
	compareConcreteRoleSlice(first, second, sumIdxA, sumIdxB, matchedA, matchedB, overlap, &res, seenConflict)
	compareConcreteRoleSlice(first, second, fixIdxA, fixIdxB, matchedA, matchedB, overlap, &res, seenConflict)

	// Pass 2: Allow Summary<->MinimalFix ONLY when one side omitted MinimalFix values and neither side
	// holds contradictory values between its own Summary and MinimalFix. Observation values NEVER cross-match.
	if !hasInternalSummaryFixConflict(first, sumIdxA, fixIdxA) && !hasInternalSummaryFixConflict(second, sumIdxB, fixIdxB) {
		if len(fixIdxA) == 0 && len(fixIdxB) > 0 && len(sumIdxA) > 0 {
			compareConcreteRoleSlice(first, second, sumIdxA, fixIdxB, matchedA, matchedB, overlap, &res, seenConflict)
		} else if len(fixIdxB) == 0 && len(fixIdxA) > 0 && len(sumIdxB) > 0 {
			compareConcreteRoleSlice(first, second, fixIdxA, sumIdxB, matchedA, matchedB, overlap, &res, seenConflict)
		}
	}

	for i := range first.concreteVals {
		if !matchedA[i] {
			res.unmatchedA++
		}
	}
	for j := range second.concreteVals {
		if !matchedB[j] {
			res.unmatchedB++
		}
	}
	return res
}

func qualifierSetsEqual(a, b map[string]struct{}) bool {
	if len(a) != len(b) {
		return false
	}
	for k := range a {
		if _, ok := b[k]; !ok {
			return false
		}
	}
	return true
}

func isQualifierSubset(sub, sup map[string]struct{}) bool {
	for k := range sub {
		if _, ok := sup[k]; !ok {
			return false
		}
	}
	return true
}

type clauseOperandMatch uint8

const (
	clauseAmbiguous clauseOperandMatch = iota
	clauseAligned
	clauseReversed
)

type orderedClauseEval struct {
	conflicts       []string
	reconciledPairs map[string]bool
	hasAmbiguity    bool
	unmatchedGroupA bool
	unmatchedGroupB bool
}

func splitDistinctClauseOperands(left, right map[string]struct{}) (leftOnly, rightOnly map[string]struct{}) {
	if len(left) == 0 || len(right) == 0 {
		return nil, nil
	}
	for k := range left {
		if _, shared := right[k]; !shared {
			if leftOnly == nil {
				leftOnly = map[string]struct{}{}
			}
			leftOnly[k] = struct{}{}
		}
	}
	for k := range right {
		if _, shared := left[k]; !shared {
			if rightOnly == nil {
				rightOnly = map[string]struct{}{}
			}
			rightOnly[k] = struct{}{}
		}
	}
	return leftOnly, rightOnly
}

func classifyClauseOperands(ca, cb orderedClause) clauseOperandMatch {
	if ca.relCanonical != cb.relCanonical {
		return clauseAmbiguous
	}
	leftA, rightA := splitDistinctClauseOperands(ca.leftTokens, ca.rightTokens)
	leftB, rightB := splitDistinctClauseOperands(cb.leftTokens, cb.rightTokens)
	if len(leftA) == 0 || len(rightA) == 0 || len(leftB) == 0 || len(rightB) == 0 {
		return clauseAmbiguous
	}
	alignedL := countSharedTokens(leftA, leftB)
	alignedR := countSharedTokens(rightA, rightB)
	revAB := countSharedTokens(leftA, rightB)
	revBA := countSharedTokens(rightA, leftB)

	alignedBoth := alignedL > 0 && alignedR > 0
	reversedBoth := revAB > 0 && revBA > 0
	alignedSum := alignedL + alignedR
	reversedSum := revAB + revBA

	if reversedBoth && (!alignedBoth || reversedSum > alignedSum) {
		return clauseReversed
	}
	if alignedBoth && (!reversedBoth || alignedSum > reversedSum) {
		return clauseAligned
	}
	return clauseAmbiguous
}

func markReconciledClausePairs(relGroup string, aSet, bSet orderedClauseSet, out map[string]bool) {
	mark := func(pairID string) {
		if aSet.standalonePairs[pairID] || bSet.standalonePairs[pairID] {
			return
		}
		out[pairID] = true
	}
	switch relGroup {
	case "order":
		mark("order")
	case "vert_rel":
		mark("vert_rel")
	case "over_under":
		mark("over_under")
	case "cmp":
		mark("level")
		mark("qty")
	case "prefer":
		mark("prefer")
	}
}

func evaluateOrderedClauseSets(aSet, bSet orderedClauseSet, aRef, bRef string) orderedClauseEval {
	var res orderedClauseEval
	if len(aSet.clauses) == 0 && len(bSet.clauses) == 0 {
		return res
	}
	byGroupA := map[string][]orderedClause{}
	byGroupB := map[string][]orderedClause{}
	groupSeen := map[string]bool{}
	var groups []string
	for _, c := range aSet.clauses {
		byGroupA[c.relGroup] = append(byGroupA[c.relGroup], c)
		if !groupSeen[c.relGroup] {
			groupSeen[c.relGroup] = true
			groups = append(groups, c.relGroup)
		}
	}
	for _, c := range bSet.clauses {
		byGroupB[c.relGroup] = append(byGroupB[c.relGroup], c)
		if !groupSeen[c.relGroup] {
			groupSeen[c.relGroup] = true
			groups = append(groups, c.relGroup)
		}
	}
	sort.Strings(groups)

	for _, grp := range groups {
		listA := byGroupA[grp]
		listB := byGroupB[grp]
		if len(listA) > 0 && len(listB) == 0 {
			res.unmatchedGroupA = true
			continue
		}
		if len(listB) > 0 && len(listA) == 0 {
			res.unmatchedGroupB = true
			continue
		}

		alignedA := make([]bool, len(listA))
		alignedB := make([]bool, len(listB))
		sawReversed := false
		for ia, ca := range listA {
			for ib, cb := range listB {
				switch classifyClauseOperands(ca, cb) {
				case clauseReversed:
					sawReversed = true
				case clauseAligned:
					alignedA[ia] = true
					alignedB[ib] = true
				}
			}
		}
		if sawReversed {
			res.conflicts = append(res.conflicts, fmt.Sprintf("reversed %s operands (%s vs %s)", grp, aRef, bRef))
			continue
		}
		allAligned := true
		for _, ok := range alignedA {
			if !ok {
				allAligned = false
				break
			}
		}
		if allAligned {
			for _, ok := range alignedB {
				if !ok {
					allAligned = false
					break
				}
			}
		}
		if !allAligned {
			res.hasAmbiguity = true
			continue
		}
		if res.reconciledPairs == nil {
			res.reconciledPairs = map[string]bool{}
		}
		markReconciledClausePairs(grp, aSet, bSet, res.reconciledPairs)
	}
	return res
}

func isReconciledCriticalKey(k string, reconciled map[string]bool) bool {
	if len(reconciled) == 0 {
		return false
	}
	if strings.HasPrefix(k, "qual:") {
		rest := strings.TrimPrefix(k, "qual:")
		if idx := strings.LastIndexByte(rest, ':'); idx > 0 {
			return reconciled[rest[:idx]]
		}
	}
	if (k == "instead" || k == "rather") && reconciled["prefer"] {
		return true
	}
	return false
}

func isCriticalQualifierSubset(sub, sup map[string]struct{}, reconciled map[string]bool) bool {
	for k := range sub {
		if _, ok := sup[k]; ok {
			continue
		}
		if isReconciledCriticalKey(k, reconciled) {
			continue
		}
		return false
	}
	return true
}

func criticalQualifiersEquivalent(a, b map[string]struct{}, reconciled map[string]bool) bool {
	return isCriticalQualifierSubset(a, b, reconciled) && isCriticalQualifierSubset(b, a, reconciled)
}

func hasOpposingSemanticQualifiers(a, b advisoryFindingMeta, overlap bool, shared int, reconciledPairs map[string]bool) (string, bool) {
	if len(a.fullTokens) == 0 || len(b.fullTokens) == 0 {
		return "", false
	}
	minTokens := min(len(a.fullTokens), len(b.fullTokens))
	if minTokens == 0 {
		return "", false
	}
	sameSubject := shared >= 2 || (overlap && shared >= 1 && float64(shared)/float64(minTokens) >= 0.45)
	if !sameSubject {
		return "", false
	}

	bothDefect := a.safety == polarityDefect && b.safety == polarityDefect
	qa, qb := a.claimQuals, b.claimQuals
	if !bothDefect {
		qa, qb = a.fullQuals, b.fullQuals
	}

	aRef := advisoryFindingRef(a.tf)
	bRef := advisoryFindingRef(b.tf)
	for _, pair := range advOpposingQualifierPairs {
		if reconciledPairs[pair.id] {
			continue
		}
		k0 := pair.id + ":0"
		k1 := pair.id + ":1"
		_, a0 := qa.opposingKeys[k0]
		_, a1 := qa.opposingKeys[k1]
		_, b0 := qb.opposingKeys[k0]
		_, b1 := qb.opposingKeys[k1]
		if a0 && b1 {
			return fmt.Sprintf("opposing %s/%s qualifiers (%s vs %s)", pair.sideA[0], pair.sideB[0], aRef, bRef), true
		}
		if a1 && b0 {
			return fmt.Sprintf("opposing %s/%s qualifiers (%s vs %s)", pair.sideB[0], pair.sideA[0], aRef, bRef), true
		}
	}
	return "", false
}

func hasAsymmetricCriticalQualifiers(a, b advisoryFindingMeta, sumOrdEval, claimOrdEval orderedClauseEval) bool {
	if !qualifierSetsEqual(a.claimQuals.negations, b.claimQuals.negations) {
		bothDefect := a.safety == polarityDefect && b.safety == polarityDefect
		if !bothDefect || !qualifierSetsEqual(a.summaryQuals.negations, b.summaryQuals.negations) {
			return true
		}
	}
	if !criticalQualifiersEquivalent(a.summaryQuals.critical, b.summaryQuals.critical, sumOrdEval.reconciledPairs) {
		richerRefinesDefect := (hasSubstantiveExtraSpecificity(a, b) && b.safety == polarityDefect && isCriticalQualifierSubset(b.summaryQuals.critical, a.summaryQuals.critical, sumOrdEval.reconciledPairs)) ||
			(hasSubstantiveExtraSpecificity(b, a) && a.safety == polarityDefect && isCriticalQualifierSubset(a.summaryQuals.critical, b.summaryQuals.critical, sumOrdEval.reconciledPairs))
		if !richerRefinesDefect {
			return true
		}
	}
	if sumOrdEval.unmatchedGroupA || sumOrdEval.unmatchedGroupB {
		richerRefinesDefect := (hasSubstantiveExtraSpecificity(a, b) && b.safety == polarityDefect && !sumOrdEval.unmatchedGroupB) ||
			(hasSubstantiveExtraSpecificity(b, a) && a.safety == polarityDefect && !sumOrdEval.unmatchedGroupA)
		if !richerRefinesDefect {
			return true
		}
	}
	if !criticalQualifiersEquivalent(a.claimQuals.critical, b.claimQuals.critical, claimOrdEval.reconciledPairs) {
		richerRefines := (hasSubstantiveExtraSpecificity(a, b) && isCriticalQualifierSubset(b.claimQuals.critical, a.claimQuals.critical, claimOrdEval.reconciledPairs)) ||
			(hasSubstantiveExtraSpecificity(b, a) && isCriticalQualifierSubset(a.claimQuals.critical, b.claimQuals.critical, claimOrdEval.reconciledPairs))
		if !richerRefines {
			return true
		}
	}
	if claimOrdEval.unmatchedGroupA || claimOrdEval.unmatchedGroupB {
		richerRefines := (hasSubstantiveExtraSpecificity(a, b) && !claimOrdEval.unmatchedGroupB) ||
			(hasSubstantiveExtraSpecificity(b, a) && !claimOrdEval.unmatchedGroupA)
		if !richerRefines {
			return true
		}
	}
	return false
}

func mergeReconciledPairs(sets ...map[string]bool) map[string]bool {
	var out map[string]bool
	for _, s := range sets {
		for k, v := range s {
			if !v {
				continue
			}
			if out == nil {
				out = map[string]bool{}
			}
			out[k] = true
		}
	}
	return out
}

func hasAffirmativeSemanticAgreement(a, b advisoryFindingMeta, jacc float64, shared int, valCmp concreteValueComparison, sumOrdEval, claimOrdEval, fixOrdEval, crossOrdEval orderedClauseEval) bool {
	if len(a.fullTokens) == 0 || len(b.fullTokens) == 0 {
		return false
	}
	minTokens := len(a.fullTokens)
	if len(b.fullTokens) < minTokens {
		minTokens = len(b.fullTokens)
	}
	containment := float64(shared) / float64(minTokens)
	if shared < 2 {
		return false
	}
	if jacc < 0.20 && containment < 0.40 && !(shared >= 3 && containment >= 0.30) {
		return false
	}

	if (a.safety == polaritySafe && b.safety != polaritySafe) ||
		(b.safety == polaritySafe && a.safety != polaritySafe) {
		return false
	}

	bothDefect := a.safety == polarityDefect && b.safety == polarityDefect
	if !bothDefect {
		if (a.pureKeep && b.pureAdd) || (b.pureKeep && a.pureAdd) {
			return false
		}
	}

	if sumOrdEval.hasAmbiguity || claimOrdEval.hasAmbiguity || fixOrdEval.hasAmbiguity || crossOrdEval.hasAmbiguity {
		return false
	}

	effClaimOrdEval := claimOrdEval
	if len(crossOrdEval.reconciledPairs) > 0 {
		effClaimOrdEval.reconciledPairs = mergeReconciledPairs(claimOrdEval.reconciledPairs, crossOrdEval.reconciledPairs)
		if len(a.claimClauses.clauses) == 0 && len(b.fixClauses.clauses) == 0 {
			effClaimOrdEval.unmatchedGroupA = false
			effClaimOrdEval.unmatchedGroupB = false
		} else if len(b.claimClauses.clauses) == 0 && len(a.fixClauses.clauses) == 0 {
			effClaimOrdEval.unmatchedGroupA = false
			effClaimOrdEval.unmatchedGroupB = false
		}
	}
	effSumOrdEval := sumOrdEval
	if len(crossOrdEval.reconciledPairs) > 0 && len(effClaimOrdEval.reconciledPairs) > 0 {
		effSumOrdEval.reconciledPairs = mergeReconciledPairs(sumOrdEval.reconciledPairs, crossOrdEval.reconciledPairs)
		if (len(a.summaryClauses.clauses) == 0 && len(b.fixClauses.clauses) == 0) ||
			(len(b.summaryClauses.clauses) == 0 && len(a.fixClauses.clauses) == 0) {
			effSumOrdEval.unmatchedGroupA = false
			effSumOrdEval.unmatchedGroupB = false
		}
	}

	if hasAsymmetricCriticalQualifiers(a, b, effSumOrdEval, effClaimOrdEval) {
		return false
	}

	lenA, lenB := len(a.concreteVals), len(b.concreteVals)
	if lenA > 0 && lenB > 0 {
		if valCmp.matchedCount == 0 {
			return false
		}
		if valCmp.unmatchedA > 0 && valCmp.unmatchedB > 0 {
			return false
		}
		if valCmp.unmatchedA > 0 || valCmp.unmatchedB > 0 {
			if valCmp.unmatchedA > 0 && !hasSubstantiveExtraSpecificity(a, b) {
				return false
			}
			if valCmp.unmatchedB > 0 && !hasSubstantiveExtraSpecificity(b, a) {
				return false
			}
		}
	} else if lenA > 0 || lenB > 0 {
		// One finding specifies concrete parameters while the other does not:
		// allow only when both agree on a defect (or one refines an agreed defect diagnosis).
		if !(a.safety == polarityDefect || b.safety == polarityDefect) {
			return false
		}
		if lenA > 0 && !bothDefect && !hasSubstantiveExtraSpecificity(a, b) {
			return false
		}
		if lenB > 0 && !bothDefect && !hasSubstantiveExtraSpecificity(b, a) {
			return false
		}
	}

	return true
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
	firstRef := advisoryFindingRef(first.tf)
	secondRef := advisoryFindingRef(second.tf)

	var reasons []string
	opposingOpt := false
	opt1 := strings.TrimSpace(first.tf.finding.OptionID)
	opt2 := strings.TrimSpace(second.tf.finding.OptionID)
	if opt1 != "" && opt2 != "" && !strings.EqualFold(opt1, opt2) {
		opposingOpt = true
		reasons = append(reasons, fmt.Sprintf("opposing OptionID conclusions (%s=%s vs %s=%s)", firstRef, opt1, secondRef, opt2))
	}

	opposingStatus := false
	if (isClosedFindingStatus(first.tf.finding.Status) && IsUnresolvedFindingStatus(second.tf.finding.Status)) ||
		(isClosedFindingStatus(second.tf.finding.Status) && IsUnresolvedFindingStatus(first.tf.finding.Status)) {
		opposingStatus = true
		reasons = append(reasons, fmt.Sprintf("opposing status conclusions (%s=%s vs %s=%s)", firstRef, first.tf.finding.Status, secondRef, second.tf.finding.Status))
	}

	if (first.safety == polaritySafe && second.safety == polarityDefect) ||
		(first.safety == polarityDefect && second.safety == polaritySafe) {
		reasons = append(reasons, fmt.Sprintf("opposing safety/defect stances (%s=%s vs %s=%s)", firstRef, first.safety.label(), secondRef, second.safety.label()))
	} else if (first.pureKeep && second.safety == polarityDefect) ||
		(second.pureKeep && first.safety == polarityDefect) {
		reasons = append(reasons, fmt.Sprintf("opposing keep-as-is vs defect stances (%s vs %s)", firstRef, secondRef))
	} else if (first.pureAdd && second.safety == polaritySafe) ||
		(second.pureAdd && first.safety == polaritySafe) {
		reasons = append(reasons, fmt.Sprintf("opposing add vs safe/redundant stances (%s vs %s)", firstRef, secondRef))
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
		reasons = append(reasons, fmt.Sprintf("opposing action stances (%s=%s vs %s=%s)", firstRef, act1.label(), secondRef, act2.label()))
	}

	overlap := locationsOverlap(a.tf.loc, b.tf.loc)
	jacc := jaccardSimilarity(a.fullTokens, b.fullTokens)
	shared := countSharedTokens(a.fullTokens, b.fullTokens)

	bothDefect := first.safety == polarityDefect && second.safety == polarityDefect
	sumOrdEval := evaluateOrderedClauseSets(first.summaryClauses, second.summaryClauses, firstRef, secondRef)
	claimOrdEval := evaluateOrderedClauseSets(first.claimClauses, second.claimClauses, firstRef, secondRef)
	fixOrdEval := evaluateOrderedClauseSets(first.fixClauses, second.fixClauses, firstRef, secondRef)
	var crossOrdEval orderedClauseEval
	if !bothDefect {
		noInternalFirst := len(evaluateOrderedClauseSets(first.claimClauses, first.fixClauses, firstRef, firstRef).conflicts) == 0
		noInternalSecond := len(evaluateOrderedClauseSets(second.claimClauses, second.fixClauses, secondRef, secondRef).conflicts) == 0
		if noInternalFirst && noInternalSecond {
			if len(first.fixClauses.clauses) == 0 && len(second.fixClauses.clauses) > 0 && len(second.claimClauses.clauses) == 0 {
				crossOrdEval = evaluateOrderedClauseSets(first.claimClauses, second.fixClauses, firstRef, secondRef)
			} else if len(second.fixClauses.clauses) == 0 && len(first.fixClauses.clauses) > 0 && len(first.claimClauses.clauses) == 0 {
				crossOrdEval = evaluateOrderedClauseSets(first.fixClauses, second.claimClauses, firstRef, secondRef)
			}
		}
	}

	reasons = append(reasons, claimOrdEval.conflicts...)
	reasons = append(reasons, fixOrdEval.conflicts...)
	reasons = append(reasons, crossOrdEval.conflicts...)

	reconciledPairs := claimOrdEval.reconciledPairs
	if !bothDefect {
		reconciledPairs = mergeReconciledPairs(claimOrdEval.reconciledPairs, fixOrdEval.reconciledPairs, crossOrdEval.reconciledPairs)
	}
	if qualReason, opposed := hasOpposingSemanticQualifiers(first, second, overlap, shared, reconciledPairs); opposed {
		reasons = append(reasons, qualReason)
	}

	valCmp := compareConcreteValues(first, second, overlap)
	concreteConflict := len(valCmp.conflicts) > 0
	if concreteConflict {
		reasons = append(reasons, valCmp.conflicts...)
	}

	hasConflict := len(reasons) > 0
	if !overlap && jacc < 0.65 && !(hasConflict && (shared >= 2 || valCmp.matchedKeyConflict)) {
		return advisoryPair{}, false
	}

	p := advisoryPair{
		i:                i,
		j:                j,
		overlap:          overlap,
		jaccard:          jacc,
		sharedNonStop:    shared,
		lineDist:         parsedLineDistance(a.tf.loc, b.tf.loc),
		opposingOptID:    opposingOpt,
		opposingStatus:   opposingStatus,
		concreteConflict: concreteConflict,
	}

	if hasConflict {
		p.kind = types.RelationConflict
		p.conflictNote = fmt.Sprintf("Conflict at %s: %s", canonLoc, strings.Join(reasons, "; "))
		return p, true
	}

	if !hasAffirmativeSemanticAgreement(first, second, jacc, shared, valCmp, sumOrdEval, claimOrdEval, fixOrdEval, crossOrdEval) {
		return advisoryPair{}, false
	}

	if !overlap {
		p.kind = types.RelationDuplicate
		return p, true
	}

	exactMatchedActionDup := valCmp.matchedCount > 0 &&
		valCmp.unmatchedA == 0 &&
		valCmp.unmatchedB == 0 &&
		a.claimAction != actionUnknown &&
		a.claimAction == b.claimAction
	if hasSubstantiveExtraSpecificity(a, b) || hasSubstantiveExtraSpecificity(b, a) || (jacc < 0.55 && !exactMatchedActionDup) {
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
			ids = append(ids, advisoryFindingRef(metas[idx].tf))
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
		if p.sharedNonStop > 0 || p.opposingOptID || p.opposingStatus || p.concreteConflict {
			hasAnchoredConflict[nodeEffKey{idx: p.i, eff: metas[p.j].tf.effectiveModel}] = true
			hasAnchoredConflict[nodeEffKey{idx: p.j, eff: metas[p.i].tf.effectiveModel}] = true
		}
	}

	for _, p := range conflictPairs {
		if p.sharedNonStop == 0 && !p.opposingOptID && !p.opposingStatus && !p.concreteConflict {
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
		ids := []string{advisoryFindingRef(metas[p.i].tf), advisoryFindingRef(metas[p.j].tf)}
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
