package orchestrator

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"crossverify/internal/intel"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

var (
	deepCiteColonRangeRe = regexp.MustCompile(`:(\d+)(?:-(\d+))?(?::\d+)?$`)
	deepCiteHashRangeRe  = regexp.MustCompile(`#[lL](\d+)(?:-[lL]?(\d+))?$`)
)

type deepModelProposalPayload struct {
	Proposals     []json.RawMessage `json:"proposals"`
	Opportunities []json.RawMessage `json:"opportunities"`
	Risks         []json.RawMessage `json:"evolution_risks"`
}

type rawDeepProposalItem struct {
	ID                         string   `json:"id"`
	Title                      string   `json:"title"`
	Perspective                string   `json:"perspective"`
	Classification             string   `json:"classification"`
	ActionTier                 string   `json:"action_tier"`
	Bucket                     string   `json:"recommendation_bucket"`
	EvolutionCategory          string   `json:"evolution_category"`
	EpistemicTier              string   `json:"epistemic_tier"`
	WhatIsMissing              string   `json:"what_is_missing"`
	WhyItMatters               string   `json:"why_it_matters"`
	Problem                    string   `json:"problem"`
	ImpactScope                string   `json:"impact_scope"`
	WhyWorthHandling           string   `json:"why_worth_handling"`
	AffectedWorkflow           string   `json:"affected_workflow"`
	EvidenceRefs               []string `json:"evidence_refs"`
	ConsequenceIfUnresolved    string   `json:"consequence_if_unresolved"`
	RecommendedSolution        string   `json:"recommended_solution"`
	RecommendedAction          string   `json:"recommended_action"`
	Alternatives               []string `json:"alternatives"`
	EstimatedCost              string   `json:"estimated_cost"`
	ExpectedBenefit            string   `json:"expected_benefit"`
	PotentialSideEffects       []string `json:"potential_side_effects"`
	VerificationMethod         string   `json:"verification_method"`
	Assumptions                []string `json:"assumptions"`
	UserValue                  int      `json:"user_value"`
	FunctionalImpact           int      `json:"functional_impact"`
	EngineeringImpact          int      `json:"engineering_impact"`
	ExistingCapabilityOverlap  string   `json:"existing_capability_overlap"`
	OverlappingCapabilityRefs  []string `json:"overlapping_capability_refs"`
	ImplementationCost         int      `json:"implementation_cost"`
	MaintenanceCost            int      `json:"maintenance_cost"`
	TechnicalRisk              int      `json:"technical_risk"`
	DependencyImpact           int      `json:"dependency_impact"`
	LongTermMaintenanceBenefit int      `json:"long_term_maintenance_benefit"`
	Confidence                 float64  `json:"confidence"`
	TimingUrgency              string   `json:"timing_urgency"`
	UrgencyRationale           string   `json:"urgency_rationale"`
	JudgmentFlags              []string `json:"judgment_flags"`
	SimplerAlternative         string   `json:"simpler_alternative"`
	Disposition                string   `json:"disposition"`
	DispositionReason          string   `json:"disposition_reason"`
}

type rawDeepDiscussionResponse struct {
	Disagreements    []rawDeepDisagreement `json:"disagreements"`
	RefinedProposals []json.RawMessage     `json:"refined_proposals"`
	NoNovelty        bool                  `json:"no_novelty"`
}

type rawDeepDisagreement struct {
	ID              string   `json:"id"`
	Topic           string   `json:"topic"`
	TargetID        string   `json:"target_id"`
	Stance          string   `json:"stance"`
	PrimaryPosition string   `json:"primary_position"`
	PeerPosition    string   `json:"peer_position"`
	EvidenceRefs    []string `json:"evidence_refs"`
	Resolution      string   `json:"resolution"`
}

type rawDeepAdjudicationResponse struct {
	Adjudications []rawDeepAdjudication `json:"adjudications"`
}

type rawDeepAdjudication struct {
	ProposalID             string   `json:"proposal_id"`
	Title                  string   `json:"title"`
	ProposedBy             string   `json:"proposed_by"`
	Disposition            string   `json:"disposition"`
	Rationale              string   `json:"rationale"`
	EvidenceRefs           []string `json:"evidence_refs"`
	ResolvedDisagreementID string   `json:"resolved_disagreement_id"`
	Bucket                 string   `json:"recommendation_bucket"`
	ActionTier             string   `json:"action_tier"`
}

// -----------------------------------------------------------------------------
// Deterministic F-015 Citation, Line-Range Anchor & Claim-Locality Validators
// -----------------------------------------------------------------------------

// validateCitationPathAndLineAnchors verifies that rawRef names an existing regular
// non-sensitive live file in sb and graph, AND validates any :line / :start-end / #Lstart-Lend
// line anchor strictly against actual file line bounds [1, lineCount].
func validateCitationPathAndLineAnchors(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	rawRef string,
	lineCache map[string]int,
) (normCitation string, relPath string, err error) {
	if sb == nil {
		return "", "", errors.New("sandbox is nil")
	}
	clean := strings.TrimSpace(strings.Trim(strings.TrimSpace(rawRef), "`\"'"))
	if clean == "" {
		return "", "", errors.New("empty citation")
	}

	parsedPath, startLine, endLine, hasLine, anchorSuffix, perr := parseCitationWithLineAnchor(clean)
	if perr != nil {
		return "", "", perr
	}
	if parsedPath == "" {
		return "", "", errors.New("citation does not reference a workspace file path")
	}

	absPath, relSlash, missing, rerr := pathutil.ResolveWorkspacePath(parsedPath, sb.Root(), true)
	if rerr != nil || missing {
		return "", "", fmt.Errorf("citation path %q does not exist in workspace", parsedPath)
	}
	info, lerr := os.Lstat(absPath)
	if lerr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return "", "", fmt.Errorf("citation path %q is not a regular non-symlink file", parsedPath)
	}
	relNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(relSlash)), "./")
	if relNorm == "" || relNorm == "." {
		return "", "", errors.New("citation resolved to empty or root path")
	}
	if sb.IsSensitivePath(relNorm) {
		return "", "", fmt.Errorf("citation path %q matches deny policy", relNorm)
	}
	if graph != nil && len(graph.Files) > 0 {
		fs, ok := graph.Files[relNorm]
		if !ok {
			return "", "", fmt.Errorf("citation path %q is not in indexed knowledge graph", relNorm)
		}
		if fs.Path != "" && sb.IsSensitivePath(fs.Path) {
			return "", "", fmt.Errorf("indexed citation path %q matches deny policy", relNorm)
		}
	}

	if hasLine {
		lineCount, ok := lineCache[relNorm]
		if !ok {
			data, _, _, _, readErr := sb.ReadWorkspaceBytes(relNorm)
			if readErr != nil {
				return "", "", fmt.Errorf("read cited file %q for line bounds check: %w", relNorm, readErr)
			}
			lineCount = countFileLines(data)
			lineCache[relNorm] = lineCount
		}
		if lineCount <= 0 || startLine < 1 || startLine > lineCount || endLine < startLine || endLine > lineCount {
			return "", "", fmt.Errorf("citation line range %d-%d out of bounds for %q (1..%d)", startLine, endLine, relNorm, lineCount)
		}
	}

	redactedCite, _ := sandbox.RedactSecrets(relNorm + anchorSuffix)
	return strings.TrimSpace(redactedCite), relNorm, nil
}

func countFileLines(data []byte) int {
	if len(data) == 0 {
		return 0
	}
	trimmed := bytes.TrimSuffix(data, []byte("\n"))
	trimmed = bytes.TrimSuffix(trimmed, []byte("\r"))
	if len(trimmed) == 0 {
		return 1
	}
	return bytes.Count(trimmed, []byte("\n")) + 1
}

func parseCitationWithLineAnchor(clean string) (rawPath string, startLine, endLine int, hasLine bool, suffix string, err error) {
	if m := deepCiteHashRangeRe.FindStringSubmatchIndex(clean); m != nil {
		suffix = clean[m[0]:m[1]]
		pathPart := strings.TrimSpace(clean[:m[0]])
		s, err1 := strconv.Atoi(clean[m[2]:m[3]])
		e := s
		if m[4] >= 0 && m[5] > m[4] {
			e, err1 = strconv.Atoi(clean[m[4]:m[5]])
		}
		if err1 != nil || s < 1 || e < s {
			return "", 0, 0, true, "", fmt.Errorf("invalid line anchor %q", suffix)
		}
		return pathPart, s, e, true, suffix, nil
	}
	if m := deepCiteColonRangeRe.FindStringSubmatchIndex(clean); m != nil && m[0] > 1 {
		suffix = clean[m[0]:m[1]]
		pathPart := strings.TrimSpace(clean[:m[0]])
		s, err1 := strconv.Atoi(clean[m[2]:m[3]])
		e := s
		if m[4] >= 0 && m[5] > m[4] {
			e, err1 = strconv.Atoi(clean[m[4]:m[5]])
		}
		if err1 != nil || s < 1 || e < s {
			return "", 0, 0, true, "", fmt.Errorf("invalid line anchor %q", suffix)
		}
		return pathPart, s, e, true, suffix, nil
	}
	// Reject malformed trailing anchors like "file.go:abc", "file.go:-5", "file.go:10-2".
	if idx := strings.LastIndex(clean, ":"); idx > 1 {
		// Ignore Windows drive letters like C:\... (idx==1 handled above).
		tail := strings.TrimSpace(clean[idx+1:])
		if tail != "" && !strings.ContainsAny(tail, "/\\") {
			return "", 0, 0, false, "", fmt.Errorf("malformed citation suffix %q", ":"+tail)
		}
	}
	if idx := strings.LastIndex(clean, "#"); idx > 0 {
		return "", 0, 0, false, "", fmt.Errorf("malformed hash anchor %q", clean[idx:])
	}
	return intel.ParseCitationPath(clean), 0, 0, false, "", nil
}

func isCitationClaimLocalToFiles(
	candRelPath string,
	targetRelFiles []string,
	importAdj map[string]map[string]bool,
) bool {
	if candRelPath == "" || len(targetRelFiles) == 0 {
		return false
	}
	candMod := reasoningModuleDir(candRelPath)
	for _, tf := range targetRelFiles {
		tfNorm := strings.TrimPrefix(path.Clean(filepath.ToSlash(tf)), "./")
		if tfNorm == "" {
			continue
		}
		if tfNorm == candRelPath {
			return true
		}
		tMod := reasoningModuleDir(tfNorm)
		if candMod != "" && tMod == candMod {
			return true
		}
		if tMod != "" && candMod != "" && importAdj[tMod][candMod] {
			return true
		}
	}
	return false
}

func resolveProposalFileAnchors(
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	opp types.DiscoveryOpportunity,
) []string {
	var paths []string
	seen := map[string]bool{}
	for _, r := range opp.EvidenceRefs {
		if sb != nil {
			_, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, r, lineCache)
			if err != nil || relNorm == "" {
				continue
			}
			if !seen[relNorm] {
				seen[relNorm] = true
				paths = append(paths, relNorm)
			}
			continue
		}
		p := intel.ParseCitationPath(r)
		if p == "" {
			continue
		}
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(p)), "./")
		if norm == "" || norm == "." || norm == ".." || strings.HasPrefix(norm, "../") {
			continue
		}
		if graph != nil && len(graph.Files) > 0 {
			if _, ok := graph.Files[norm]; !ok {
				continue
			}
		}
		if !seen[norm] {
			seen[norm] = true
			paths = append(paths, norm)
		}
	}
	return paths
}

func parseAndValidateDeepProposals(
	raw string,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	sourceKind string,
	authorAlias string,
) ([]types.DiscoveryOpportunity, int, error) {
	cleaned := stripDeepJSONFence(raw)
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, 0, fmt.Errorf("decode JSON object: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, 0, errors.New("trailing data after proposals JSON")
	}

	var payload deepModelProposalPayload
	if err := json.Unmarshal([]byte(cleaned), &payload); err != nil {
		return nil, 0, err
	}
	rawList := append([]json.RawMessage(nil), payload.Proposals...)
	rawList = append(rawList, payload.Opportunities...)
	rawList = append(rawList, payload.Risks...)
	if len(rawList) == 0 {
		// Require at least one recognized array key when JSON was empty of keys.
		hasKnownKey := false
		for k := range top {
			switch strings.ToLower(strings.TrimSpace(k)) {
			case "proposals", "opportunities", "evolution_risks":
				hasKnownKey = true
			}
		}
		if !hasKnownKey {
			return nil, 0, errors.New("missing proposals/opportunities array in JSON response")
		}
		return nil, 0, nil
	}

	var valid []types.DiscoveryOpportunity
	rejected := 0
	for _, itemRaw := range rawList {
		if len(valid) >= deepImproveMaxModelSuggestions {
			break
		}
		var item rawDeepProposalItem
		if err := json.Unmarshal(itemRaw, &item); err != nil {
			rejected++
			continue
		}
		opp, ok := validateAndNormalizeDeepProposal(item, sb, graph, lineCache, importAdj, sourceKind, authorAlias)
		if !ok {
			rejected++
			continue
		}
		valid = append(valid, opp)
	}
	return valid, rejected, nil
}

func validateAndNormalizeDeepProposal(
	item rawDeepProposalItem,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	sourceKind string,
	authorAlias string,
) (types.DiscoveryOpportunity, bool) {
	persp := types.DiscoveryPerspective(strings.ToLower(strings.TrimSpace(item.Perspective)))
	if persp == "" {
		persp = types.PerspectiveReliability
	}
	if !persp.IsValid() {
		return types.DiscoveryOpportunity{}, false
	}

	tier := types.EpistemicTier(strings.ToUpper(strings.TrimSpace(item.EpistemicTier)))
	evoCat := types.EvolutionRiskCategory(strings.ToLower(strings.TrimSpace(item.EvolutionCategory)))
	// Never permit model proposals to assert CONFIRMED or STRONGLY_SUPPORTED; clamp strictly to INFERRED / SPECULATIVE.
	if evoCat != "" || tier == types.EpistemicSpeculative {
		tier = types.EpistemicSpeculative
	} else {
		tier = types.EpistemicInferred
	}

	if len(item.EvidenceRefs) == 0 {
		return types.DiscoveryOpportunity{}, false
	}
	var validRefs []string
	var citedRelFiles []string
	seenRef := map[string]bool{}
	for _, rawRef := range item.EvidenceRefs {
		normCite, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, rawRef, lineCache)
		if err != nil {
			return types.DiscoveryOpportunity{}, false
		}
		if !seenRef[normCite] {
			seenRef[normCite] = true
			validRefs = append(validRefs, normCite)
			citedRelFiles = append(citedRelFiles, relNorm)
		}
	}
	if len(validRefs) == 0 {
		return types.DiscoveryOpportunity{}, false
	}

	// Verify claim-locality: if ImpactScope/AffectedWorkflow names specific indexed paths/modules,
	// ensure at least one cited file overlaps or lies within 1-hop EdgeImports adjacency.
	if !proposalScopeClaimLocal(item, citedRelFiles, graph, importAdj) {
		return types.DiscoveryOpportunity{}, false
	}

	sol := strings.TrimSpace(item.RecommendedSolution)
	if sol == "" {
		sol = strings.TrimSpace(item.RecommendedAction)
	}
	cand := types.DiscoveryOpportunity{
		ID:                         strings.TrimSpace(item.ID),
		Title:                      strings.TrimSpace(item.Title),
		Perspective:                persp,
		ActionTier:                 types.DiscoveryActionTier(strings.ToLower(strings.TrimSpace(item.ActionTier))),
		Bucket:                     types.NormalizeRecommendationBucket(item.Bucket),
		SourceKind:                 "model_inference",
		EvolutionCategory:          evoCat,
		EpistemicTier:              tier,
		WhatIsMissing:              strings.TrimSpace(item.WhatIsMissing),
		WhyItMatters:               strings.TrimSpace(item.WhyItMatters),
		Problem:                    strings.TrimSpace(item.Problem),
		ImpactScope:                strings.TrimSpace(item.ImpactScope),
		WhyWorthHandling:           strings.TrimSpace(item.WhyWorthHandling),
		AffectedWorkflow:           strings.TrimSpace(item.AffectedWorkflow),
		EvidenceRefs:               validRefs,
		ConsequenceIfUnresolved:    strings.TrimSpace(item.ConsequenceIfUnresolved),
		RecommendedSolution:        sol,
		Alternatives:               types.CloneStringSlice(item.Alternatives),
		EstimatedCost:              strings.TrimSpace(item.EstimatedCost),
		ExpectedBenefit:            strings.TrimSpace(item.ExpectedBenefit),
		PotentialSideEffects:       types.CloneStringSlice(item.PotentialSideEffects),
		VerificationMethod:         strings.TrimSpace(item.VerificationMethod),
		Assumptions:                types.CloneStringSlice(item.Assumptions),
		UserValue:                  item.UserValue,
		FunctionalImpact:           item.FunctionalImpact,
		EngineeringImpact:          item.EngineeringImpact,
		ExistingCapabilityOverlap:  strings.TrimSpace(item.ExistingCapabilityOverlap),
		OverlappingCapabilityRefs:  types.CloneStringSlice(item.OverlappingCapabilityRefs),
		ImplementationCost:         item.ImplementationCost,
		MaintenanceCost:            item.MaintenanceCost,
		TechnicalRisk:              item.TechnicalRisk,
		DependencyImpact:           item.DependencyImpact,
		LongTermMaintenanceBenefit: item.LongTermMaintenanceBenefit,
		Confidence:                 item.Confidence,
		TimingUrgency:              strings.TrimSpace(item.TimingUrgency),
		UrgencyRationale:           strings.TrimSpace(item.UrgencyRationale),
		JudgmentFlags:              types.CloneStringSlice(item.JudgmentFlags),
		SimplerAlternative:         strings.TrimSpace(item.SimplerAlternative),
		Disposition:                strings.TrimSpace(item.Disposition),
		DispositionReason:          strings.TrimSpace(item.DispositionReason),
	}

	validated, err := intel.ValidateDiscoveryOpportunity(sb, graph, cand)
	if err != nil {
		return types.DiscoveryOpportunity{}, false
	}
	// Preserve line-range anchors checked above (intel.ValidateDiscoveryOpportunity preserves :line and #L..).
	if validated.ID == "" {
		validated.ID = fmt.Sprintf("deep:%s:%s", authorAlias, types.SHA256Hex([]byte(validated.Title + "\x00" + strings.Join(validRefs, ",")))[:10])
	}
	validated.SourceKind = sourceKind
	validated.EpistemicTier = tier
	validated, _ = intel.EvaluateOpportunityJudgment(graph, validated)
	return validated, true
}

var explicitRepoPathTokenRe = regexp.MustCompile(`[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)+(?:\.[A-Za-z0-9]+)?`)

func proposalScopeClaimLocal(
	item rawDeepProposalItem,
	citedRelFiles []string,
	graph *types.ProjectKnowledgeGraph,
	importAdj map[string]map[string]bool,
) bool {
	if graph == nil || len(graph.Files) == 0 {
		return true
	}
	scopeText := item.ImpactScope + "\n" + item.AffectedWorkflow
	matches := explicitRepoPathTokenRe.FindAllString(scopeText, -1)
	if len(matches) == 0 {
		return true
	}
	var indexedMentioned []string
	for _, m := range matches {
		norm := strings.TrimPrefix(path.Clean(filepath.ToSlash(m)), "./")
		if _, isFile := graph.Files[norm]; isFile {
			indexedMentioned = append(indexedMentioned, norm)
			continue
		}
		if _, isMod := graph.Nodes["module:"+norm]; isMod {
			indexedMentioned = append(indexedMentioned, norm+"/dummy")
		}
	}
	if len(indexedMentioned) == 0 {
		return true
	}
	for _, cited := range citedRelFiles {
		if isCitationClaimLocalToFiles(cited, indexedMentioned, importAdj) {
			return true
		}
	}
	return false
}

func decodeStrictDeepDiscussionJSON(raw string) (rawDeepDiscussionResponse, error) {
	cleaned := stripDeepJSONFence(raw)
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return rawDeepDiscussionResponse{}, fmt.Errorf("decode discussion JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return rawDeepDiscussionResponse{}, errors.New("trailing data after discussion JSON")
	}
	var parsed rawDeepDiscussionResponse
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return rawDeepDiscussionResponse{}, err
	}
	return parsed, nil
}

func validateDiscussionOutputs(
	parsed rawDeepDiscussionResponse,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	primaryAlias string,
	peerAlias string,
	knownProposals map[string]types.DiscoveryOpportunity,
) ([]types.ModelDisagreement, []types.DiscoveryOpportunity, int) {
	var (
		validDis []types.ModelDisagreement
		validRef []types.DiscoveryOpportunity
		dropped  int
	)
	seenDis := map[string]bool{}
	for _, d := range parsed.Disagreements {
		if len(validDis) >= deepImproveMaxDisagreements {
			break
		}
		stance := strings.ToUpper(strings.TrimSpace(d.Stance))
		if stance != "CORROBORATE" && stance != "CHALLENGE" && stance != "REFINE" {
			dropped++
			continue
		}
		topic, _ := sandbox.RedactSecrets(strings.TrimSpace(d.Topic))
		pPos, _ := sandbox.RedactSecrets(strings.TrimSpace(d.PrimaryPosition))
		peerPos, _ := sandbox.RedactSecrets(strings.TrimSpace(d.PeerPosition))
		resText, _ := sandbox.RedactSecrets(strings.TrimSpace(d.Resolution))
		if topic == "" || pPos == "" || peerPos == "" || len(d.EvidenceRefs) == 0 {
			dropped++
			continue
		}
		if sb != nil && (textMentionsDeniedPath(sb, topic, nil) || textMentionsDeniedPath(sb, pPos, nil) || textMentionsDeniedPath(sb, peerPos, nil)) {
			dropped++
			continue
		}

		targetID := strings.TrimSpace(d.TargetID)
		if targetID == "" {
			dropped++
			continue
		}
		tProp, ok := knownProposals[targetID]
		if !ok {
			dropped++
			continue
		}
		targetFiles := resolveProposalFileAnchors(sb, graph, lineCache, tProp)
		if len(targetFiles) == 0 {
			dropped++
			continue
		}

		var safeRefs []string
		invalidCite := false
		for _, rawRef := range d.EvidenceRefs {
			normCite, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, rawRef, lineCache)
			if err != nil {
				invalidCite = true
				break
			}
			if !isCitationClaimLocalToFiles(relNorm, targetFiles, importAdj) {
				invalidCite = true
				break
			}
			safeRefs = append(safeRefs, normCite)
		}
		if invalidCite || len(safeRefs) == 0 {
			dropped++
			continue
		}

		id := strings.TrimSpace(d.ID)
		if id == "" {
			id = "dis_" + types.SHA256Hex([]byte(topic + "\x00" + targetID + "\x00" + strings.Join(safeRefs, ",")))[:8]
		}
		if seenDis[id] {
			continue
		}
		seenDis[id] = true
		validDis = append(validDis, types.ModelDisagreement{
			ID:              id,
			Topic:           topic,
			TargetID:        targetID,
			Stance:          stance,
			PrimaryModel:    primaryAlias,
			PeerModel:       peerAlias,
			PrimaryPosition: pPos,
			PeerPosition:    peerPos,
			EvidenceRefs:    safeRefs,
			Resolution:      resText,
		})
	}

	for _, rawProp := range parsed.RefinedProposals {
		var item rawDeepProposalItem
		if err := json.Unmarshal(rawProp, &item); err != nil {
			dropped++
			continue
		}
		opp, ok := validateAndNormalizeDeepProposal(item, sb, graph, lineCache, importAdj, "cross_model_synthesized", peerAlias)
		if !ok {
			dropped++
			continue
		}
		validRef = append(validRef, opp)
	}
	return validDis, validRef, dropped
}

func mergeDisagreementsDedup(base, extra []types.ModelDisagreement) []types.ModelDisagreement {
	seen := make(map[string]bool, len(base)+len(extra))
	out := make([]types.ModelDisagreement, 0, len(base)+len(extra))
	for _, d := range base {
		seen[d.ID] = true
		out = append(out, d)
	}
	for _, d := range extra {
		if seen[d.ID] || len(out) >= deepImproveMaxDisagreements {
			continue
		}
		seen[d.ID] = true
		out = append(out, d)
	}
	return out
}

func parseAndValidateAdjudications(
	raw string,
	sb *sandbox.Sandbox,
	graph *types.ProjectKnowledgeGraph,
	lineCache map[string]int,
	importAdj map[string]map[string]bool,
	knownProposals map[string]types.DiscoveryOpportunity,
	proposalAuthorByID map[string]string,
	validDisagreements []types.ModelDisagreement,
) ([]types.ProposalAdjudication, int, error) {
	cleaned := stripDeepJSONFence(raw)
	dec := json.NewDecoder(strings.NewReader(cleaned))
	var top map[string]json.RawMessage
	if err := dec.Decode(&top); err != nil {
		return nil, 0, fmt.Errorf("decode adjudication JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, 0, errors.New("trailing data after adjudication JSON")
	}
	var parsed rawDeepAdjudicationResponse
	if err := json.Unmarshal([]byte(cleaned), &parsed); err != nil {
		return nil, 0, err
	}
	if _, hasKey := top["adjudications"]; !hasKey {
		return nil, 0, errors.New("missing adjudications array in JSON response")
	}

	knownDisSet := make(map[string]bool, len(validDisagreements))
	for _, d := range validDisagreements {
		knownDisSet[d.ID] = true
	}

	var valid []types.ProposalAdjudication
	dropped := 0
	seenProp := map[string]bool{}
	for _, adj := range parsed.Adjudications {
		if len(valid) >= deepImproveMaxAdjudications {
			break
		}
		propID := strings.TrimSpace(adj.ProposalID)
		targetProp, knownProp := knownProposals[propID]
		if propID == "" || !knownProp || seenProp[propID] {
			dropped++
			continue
		}
		disp := strings.ToLower(strings.TrimSpace(adj.Disposition))
		switch disp {
		case "accepted", "refined", "rejected", "deferred":
		default:
			dropped++
			continue
		}
		rationale, _ := sandbox.RedactSecrets(strings.TrimSpace(adj.Rationale))
		if rationale == "" || (sb != nil && textMentionsDeniedPath(sb, rationale, nil)) {
			dropped++
			continue
		}
		if len(adj.EvidenceRefs) == 0 {
			dropped++
			continue
		}

		// Phase 9 / F-015 fail-closed target proposal anchor resolution:
		// Reject adjudications targeting proposals without validated live workspace anchors.
		targetFiles := resolveProposalFileAnchors(sb, graph, lineCache, targetProp)
		if len(targetFiles) == 0 {
			dropped++
			continue
		}

		var safeRefs []string
		failedValidation := false
		for _, rawRef := range adj.EvidenceRefs {
			normCite, relNorm, err := validateCitationPathAndLineAnchors(sb, graph, rawRef, lineCache)
			if err != nil {
				failedValidation = true
				break
			}
			// F-015 Strict Target-Proposal Evidence Binding:
			// Every citation on an adjudication MUST overlap target proposal's validated files,
			// module, or 1-hop EdgeImports adjacency.
			if !isCitationClaimLocalToFiles(relNorm, targetFiles, importAdj) {
				failedValidation = true
				break
			}
			safeRefs = append(safeRefs, normCite)
		}
		if failedValidation || len(safeRefs) == 0 {
			dropped++
			continue
		}

		resolvedDisID := strings.TrimSpace(adj.ResolvedDisagreementID)
		if resolvedDisID != "" && !knownDisSet[resolvedDisID] {
			resolvedDisID = ""
		}
		title := strings.TrimSpace(adj.Title)
		if title == "" {
			title = targetProp.Title
		}
		title, _ = sandbox.RedactSecrets(title)

		proposedBy := strings.TrimSpace(adj.ProposedBy)
		if proposedBy == "" {
			proposedBy = proposalAuthorByID[propID]
		}
		bucket := types.NormalizeRecommendationBucket(adj.Bucket)
		if bucket == "" {
			bucket = targetProp.Bucket
		}
		if bucket == "" {
			bucket = types.BucketValuableImprovement
		}
		actionTier := intel.ActionTierForRecommendationBucket(bucket)

		seenProp[propID] = true
		valid = append(valid, types.ProposalAdjudication{
			ProposalID:             propID,
			Title:                  title,
			ProposedBy:             proposedBy,
			Disposition:            disp,
			Rationale:              rationale,
			EvidenceVerified:       true,
			EvidenceRefs:           safeRefs,
			ResolvedDisagreementID: resolvedDisID,
			Bucket:                 bucket,
			ActionTier:             actionTier,
		})
	}
	return valid, dropped, nil
}

func stripDeepJSONFence(raw string) string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "```") {
		if nl := strings.IndexByte(s, '\n'); nl >= 0 {
			s = strings.TrimSpace(s[nl+1:])
			s = strings.TrimSpace(strings.TrimSuffix(s, "```"))
		}
	}
	return s
}
