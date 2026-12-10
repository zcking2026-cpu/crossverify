package intel

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"crossverify/internal/types"
)

// Canonical opportunity judgment constants (Phase 9).
const (
	OverlapNone      = "none"
	OverlapPartial   = "partial"
	OverlapDuplicate = "duplicate"

	UrgencyNow              = "now"
	UrgencyNextMilestone    = "next_milestone"
	UrgencyDeferUntilNeeded = "defer_until_needed"

	DispositionRecommended = "recommended"
	DispositionDeferred    = "deferred"
	DispositionRejected    = "rejected"

	JudgmentFlagDuplicateCapability              = "duplicate_capability"
	JudgmentFlagUnnecessaryFeatureExpansion      = "unnecessary_feature_expansion"
	JudgmentFlagOverengineering                  = "overengineering"
	JudgmentFlagInsufficientProductJustification = "insufficient_product_justification"
	JudgmentFlagSimplerAlternativePreferred      = "simpler_alternative_preferred"
	JudgmentFlagShouldDefer                      = "should_defer"
)

var (
	discRoutePatternRe      = regexp.MustCompile(`(?i)(?:^|[\s"'` + "`" + `(\[=:,])(?:(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+)?(/[a-z0-9][a-z0-9_./:{}-]{1,64})`)
	discUpperHTTPMethodRe   = regexp.MustCompile(`\b(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b`)
	discLeadingHTTPMethodRe = regexp.MustCompile(`(?i)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)(?:\s+|\s*\()`)

	discHTTPVerbTokens = map[string]string{
		"get":     "GET",
		"post":    "POST",
		"put":     "PUT",
		"patch":   "PATCH",
		"delete":  "DELETE",
		"head":    "HEAD",
		"options": "OPTIONS",
	}

	discCapabilityGenericTokens = map[string]bool{
		"add": true, "adding": true, "added": true,
		"create": true, "creating": true, "created": true,
		"build": true, "building": true, "built": true,
		"implement": true, "implementing": true, "implemented": true, "implementation": true,
		"introduce": true, "introducing": true, "introduced": true,
		"expose": true, "exposing": true, "exposed": true,
		"support": true, "supporting": true, "supported": true,
		"provide": true, "providing": true, "provided": true,
		"enable": true, "enabling": true, "enabled": true,
		"consider": true, "improve": true, "improving": true, "improvement": true,
		"enhance": true, "enhancing": true, "extend": true, "extending": true,
		"refactor": true, "update": true, "fix": true, "fixing": true,
		"new": true, "missing": true, "lacks": true, "lack": true, "without": true,
		"internal": true, "public": true, "external": true, "direct": true,
		"endpoint": true, "endpoints": true, "route": true, "routes": true,
		"handler": true, "handlers": true, "service": true, "services": true,
		"module": true, "modules": true, "package": true, "packages": true,
		"function": true, "functions": true, "func": true, "method": true, "methods": true,
		"api": true, "apis": true, "cli": true, "http": true, "rpc": true, "grpc": true, "mcp": true,
		"tool": true, "tools": true, "surface": true, "surfaces": true, "command": true, "commands": true,
		"feature": true, "features": true, "capability": true, "capabilities": true,
		"system": true, "systems": true, "component": true, "components": true,
		"user": true, "users": true, "facing": true, "client": true, "clients": true,
		"existing": true, "duplicate": true, "redundant": true, "separate": true, "standalone": true,
		"dedicated": true, "custom": true, "optional": true, "additional": true,
		"file": true, "files": true, "code": true, "codebase": true, "workspace": true, "repo": true,
		"via": true, "for": true, "the": true, "with": true, "from": true, "into": true, "onto": true,
		"and": true, "that": true, "this": true, "already": true, "still": true,
		"pkg": true, "cmd": true, "src": true, "lib": true, "app": true, "main": true,
	}

	discSubsystemKeywordTokens = []string{
		"subsystem", "daemon", "worker", "queue", "broker", "cache", "plugin",
		"framework", "microservice", "engine", "scheduler", "pipeline", "webhook",
		"cli subcommand", "api route", "endpoint", "public api", "new table", "schema migration",
	}
)

// NormalizeCapabilityOverlap normalizes an ExistingCapabilityOverlap enum string.
func NormalizeCapabilityOverlap(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case OverlapNone:
		return OverlapNone
	case OverlapPartial:
		return OverlapPartial
	case OverlapDuplicate:
		return OverlapDuplicate
	default:
		return ""
	}
}

// NormalizeTimingUrgency normalizes a TimingUrgency enum string.
func NormalizeTimingUrgency(raw string) string {
	norm := strings.ToLower(strings.TrimSpace(raw))
	norm = strings.ReplaceAll(norm, "-", "_")
	norm = strings.ReplaceAll(norm, " ", "_")
	switch norm {
	case UrgencyNow, "immediate", "urgent":
		return UrgencyNow
	case UrgencyNextMilestone, "next", "planned":
		return UrgencyNextMilestone
	case UrgencyDeferUntilNeeded, "defer", "deferred", "later":
		return UrgencyDeferUntilNeeded
	default:
		return ""
	}
}

// NormalizeOpportunityDisposition normalizes a Disposition enum string.
func NormalizeOpportunityDisposition(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case DispositionRecommended:
		return DispositionRecommended
	case DispositionDeferred:
		return DispositionDeferred
	case DispositionRejected:
		return DispositionRejected
	default:
		return ""
	}
}

// PopulateOpportunityTenDimensions deterministically populates all 10 candidate
// evaluation dimensions on opp without fabricating ungrounded paths or claims.
func PopulateOpportunityTenDimensions(graph *types.ProjectKnowledgeGraph, opp *types.DiscoveryOpportunity) {
	if opp == nil {
		return
	}

	// Ensure Bucket / Classification / ActionTier are synchronized before deriving dimensions.
	opp.Classification = ClassifyDiscoveryOpportunity(*opp)
	opp.Bucket = RecommendationBucketForOpportunity(*opp)
	opp.ActionTier = ActionTierForRecommendationBucket(opp.Bucket)

	// 1. UserValue (1-5).
	if opp.UserValue < 1 || opp.UserValue > 5 {
		switch opp.Bucket {
		case types.BucketMandatoryCorrection:
			opp.UserValue = 4
		case types.BucketValuableImprovement:
			opp.UserValue = 3
		case types.BucketProductOpportunity:
			opp.UserValue = 3
		default:
			opp.UserValue = 2
		}
	}

	// 4. ImplementationCost / Effort (1-5).
	if opp.ImplementationCost < 1 || opp.ImplementationCost > 5 {
		opp.ImplementationCost = 2
	}

	// 6. TechnicalRisk (1-5).
	if opp.TechnicalRisk < 1 || opp.TechnicalRisk > 5 {
		opp.TechnicalRisk = 2
	}

	// 7. DependencyImpact (1-5).
	if opp.DependencyImpact < 1 || opp.DependencyImpact > 5 {
		opp.DependencyImpact = deriveDependencyImpact(graph, *opp)
	}

	// 8. Confidence (0-1).
	if opp.Confidence < 0 {
		opp.Confidence = 0
	}
	if opp.Confidence > 1 {
		opp.Confidence = 1
	}
	if opp.Confidence == 0 {
		switch opp.EpistemicTier {
		case types.EpistemicConfirmed:
			opp.Confidence = 0.90
		case types.EpistemicStronglySupported:
			opp.Confidence = 0.80
		case types.EpistemicSpeculative:
			opp.Confidence = 0.50
		default:
			opp.Confidence = 0.65
		}
	}

	// 2. FunctionalImpact (1-5).
	if opp.FunctionalImpact < 1 || opp.FunctionalImpact > 5 {
		opp.FunctionalImpact = deriveFunctionalImpact(*opp)
	}

	// 5. MaintenanceCost (1-5).
	if opp.MaintenanceCost < 1 || opp.MaintenanceCost > 5 {
		opp.MaintenanceCost = deriveMaintenanceCost(*opp)
	}

	// 3. ExistingCapabilityOverlap + OverlappingCapabilityRefs.
	overlap, overlapRefs := detectExistingCapabilityOverlap(graph, *opp)
	existingNorm := NormalizeCapabilityOverlap(opp.ExistingCapabilityOverlap)
	callerRefs := cleanOverlapRefs(opp.OverlappingCapabilityRefs)
	if overlapRank(existingNorm) > overlapRank(overlap) {
		overlap = existingNorm
	}
	if overlap == "" {
		overlap = OverlapNone
	}
	mergedRefs := cleanOverlapRefs(append(callerRefs, overlapRefs...))
	if len(mergedRefs) > 6 {
		mergedRefs = mergedRefs[:6]
	}
	opp.ExistingCapabilityOverlap = overlap
	opp.OverlappingCapabilityRefs = mergedRefs

	// 9. TimingUrgency + UrgencyRationale.
	urgency := NormalizeTimingUrgency(opp.TimingUrgency)
	rationale := cleanOptionalJudgmentProse(opp.UrgencyRationale)
	if urgency == "" || rationale == "" {
		derivedUrg, derivedRat := deriveTimingUrgency(*opp)
		if urgency == "" {
			urgency = derivedUrg
		}
		if rationale == "" {
			rationale = derivedRat
		}
	}
	opp.TimingUrgency = urgency
	opp.UrgencyRationale = rationale

	// 10. VerificationMethod (non-empty concrete check).
	vm := cleanOptionalJudgmentProse(opp.VerificationMethod)
	if vm == "" {
		vm = deriveDefaultVerificationMethod(opp.Perspective, opp.EvolutionCategory, opp.EvidenceRefs)
	}
	opp.VerificationMethod = vm
}

// EvaluateOpportunityJudgment populates all 10 candidate dimensions on opp, applies
// deterministic engineering judgment rules (duplicate capability, unnecessary feature
// expansion, overengineering, insufficient product justification, simpler alternative,
// deferral timing), and returns the annotated opportunity plus an explicit
// FilteredOpportunityDecision ledger entry whenever disposition is "deferred" or "rejected".
func EvaluateOpportunityJudgment(
	graph *types.ProjectKnowledgeGraph,
	opp types.DiscoveryOpportunity,
) (types.DiscoveryOpportunity, *types.FilteredOpportunityDecision) {
	cp := types.CloneDiscoveryOpportunity(opp)
	EnsureRecommendationNineFields(&cp)
	PopulateOpportunityTenDimensions(graph, &cp)

	flags := make([]string, 0, 4)
	flagSet := make(map[string]bool, 4)
	addFlag := func(flag string) {
		if flag == "" || flagSet[flag] {
			return
		}
		flagSet[flag] = true
		flags = append(flags, flag)
	}
	for _, existing := range cp.JudgmentFlags {
		if trimmed := strings.ToLower(strings.TrimSpace(existing)); trimmed != "" && !discIsExplicitFillerToken(trimmed) {
			addFlag(trimmed)
		}
	}

	simplerAlt := cleanOptionalJudgmentProse(cp.SimplerAlternative)
	disposition := ""
	var reasons []string
	isMandatory := cp.Bucket == types.BucketMandatoryCorrection

	// Rule 1: duplicate_capability
	if cp.ExistingCapabilityOverlap == OverlapDuplicate {
		addFlag(JudgmentFlagDuplicateCapability)
		addFlag(JudgmentFlagSimplerAlternativePreferred)
		disposition = DispositionRejected
		if len(cp.OverlappingCapabilityRefs) > 0 {
			refList := strings.Join(discCapStrings(cp.OverlappingCapabilityRefs, 3), ", ")
			if simplerAlt == "" {
				simplerAlt = fmt.Sprintf("Reuse or extend existing capability at %s instead of implementing a parallel duplicate.", refList)
			}
			reasons = append(reasons, fmt.Sprintf("an equivalent capability already exists at %s", refList))
		} else {
			if simplerAlt == "" {
				simplerAlt = "Reuse or extend the existing workspace capability instead of building a duplicate implementation."
			}
			reasons = append(reasons, "an equivalent capability already exists in the codebase")
		}
	}

	// Rule 2: overengineering (high effort + high maintenance + high risk vs low/modest impact/value)
	if !isMandatory &&
		cp.ImplementationCost >= 4 &&
		cp.MaintenanceCost >= 4 &&
		cp.TechnicalRisk >= 4 &&
		(cp.FunctionalImpact <= 2 || cp.UserValue <= 2) {
		addFlag(JudgmentFlagOverengineering)
		addFlag(JudgmentFlagSimplerAlternativePreferred)
		if disposition != DispositionRejected {
			if cp.UserValue <= 1 || cp.FunctionalImpact <= 1 {
				disposition = DispositionRejected
			} else {
				disposition = DispositionDeferred
			}
		}
		if simplerAlt == "" {
			simplerAlt = deriveSimplerAlternative(cp)
		}
		reasons = append(reasons, fmt.Sprintf("high implementation cost (%d/5), maintenance cost (%d/5), and technical risk (%d/5) outweigh modest impact (user_value=%d, functional_impact=%d)",
			cp.ImplementationCost, cp.MaintenanceCost, cp.TechnicalRisk, cp.UserValue, cp.FunctionalImpact))
	}

	// Rule 3: unnecessary_feature_expansion (optional/product expansion with low value or weak grounding and high cost)
	isOptionalProduct := cp.Bucket == types.BucketProductOpportunity ||
		cp.Bucket == types.BucketSpeculativeIdea ||
		cp.Perspective == types.PerspectiveProductOpportunities
	weakGrounding := cp.EpistemicTier == types.EpistemicSpeculative || cp.Confidence < 0.55
	highOngoingCost := (cp.ImplementationCost+cp.MaintenanceCost) >= 7 ||
		(cp.ImplementationCost >= 3 && cp.MaintenanceCost >= 3 && cp.UserValue <= 2)
	if !isMandatory && isOptionalProduct && cp.EvolutionCategory == "" && (cp.UserValue <= 2 || weakGrounding) && highOngoingCost {
		addFlag(JudgmentFlagUnnecessaryFeatureExpansion)
		addFlag(JudgmentFlagSimplerAlternativePreferred)
		if disposition != DispositionRejected {
			if cp.UserValue <= 2 && (cp.Confidence < 0.60 || cp.ImplementationCost >= 4) {
				disposition = DispositionRejected
			} else {
				disposition = DispositionDeferred
			}
		}
		if simplerAlt == "" {
			simplerAlt = deriveSimplerAlternative(cp)
		}
		reasons = append(reasons, fmt.Sprintf("optional feature expansion has weak justification (user_value=%d, confidence=%.2f) relative to implementation (%d/5) and maintenance (%d/5) cost",
			cp.UserValue, cp.Confidence, cp.ImplementationCost, cp.MaintenanceCost))
	}

	// Rule 4: insufficient_product_justification
	if (cp.Bucket == types.BucketProductOpportunity || cp.Bucket == types.BucketSpeculativeIdea) &&
		cp.EvolutionCategory == "" &&
		cp.UserValue <= 2 && cp.FunctionalImpact <= 2 {
		addFlag(JudgmentFlagInsufficientProductJustification)
		disposition = DispositionRejected
		reasons = append(reasons, fmt.Sprintf("lacks sufficient evidence-grounded user impact (user_value=%d, functional_impact=%d)", cp.UserValue, cp.FunctionalImpact))
	}

	// Rule 5: simpler_alternative_preferred for partial overlap with substantial effort
	if !isMandatory && cp.ExistingCapabilityOverlap == OverlapPartial && len(cp.OverlappingCapabilityRefs) > 0 && cp.ImplementationCost >= 3 {
		addFlag(JudgmentFlagSimplerAlternativePreferred)
		if simplerAlt == "" {
			refList := strings.Join(discCapStrings(cp.OverlappingCapabilityRefs, 3), ", ")
			simplerAlt = fmt.Sprintf("Extend existing capability at %s incrementally instead of introducing a separate implementation.", refList)
		}
	}

	// Rule 6: should_defer (timing urgency is defer_until_needed)
	if cp.TimingUrgency == UrgencyDeferUntilNeeded {
		addFlag(JudgmentFlagShouldDefer)
		if disposition == "" {
			disposition = DispositionDeferred
		}
		reasons = append(reasons, fmt.Sprintf("timing urgency is %s (%s)", UrgencyDeferUntilNeeded, cp.UrgencyRationale))
	}

	// Fallback disposition: recommended with clear grounded rationale.
	if disposition == "" {
		disposition = DispositionRecommended
	}

	cp.JudgmentFlags = flags
	cp.SimplerAlternative = simplerAlt
	cp.Disposition = disposition

	dispReason := cleanOptionalJudgmentProse(cp.DispositionReason)
	if dispReason == "" || disposition != DispositionRecommended {
		switch disposition {
		case DispositionRejected:
			cp.DispositionReason = discRedactTrim(fmt.Sprintf("Rejected: %s.", strings.Join(reasons, "; ")))
		case DispositionDeferred:
			cp.DispositionReason = discRedactTrim(fmt.Sprintf("Deferred: %s.", strings.Join(reasons, "; ")))
		default:
			cp.DispositionReason = discRedactTrim(buildRecommendedDispositionReason(cp))
		}
	} else {
		cp.DispositionReason = dispReason
	}

	if cp.Disposition == DispositionRecommended {
		return cp, nil
	}

	dec := &types.FilteredOpportunityDecision{
		ID:                 cp.ID,
		Title:              cp.Title,
		Bucket:             cp.Bucket,
		Disposition:        cp.Disposition,
		ReasonCodes:        types.CloneStringSlice(cp.JudgmentFlags),
		Rationale:          cp.DispositionReason,
		SimplerAlternative: cp.SimplerAlternative,
		OverlappingRefs:    types.CloneStringSlice(cp.OverlappingCapabilityRefs),
	}
	return cp, dec
}

// ShouldFilterOpportunityFromActiveList reports whether a judged opportunity should be
// excluded from active Opportunities (while always preserved in FilteredOpportunities).
// It removes rejected duplicates, overengineered proposals, unnecessary feature expansions,
// and rejected product opportunities, while keeping non-duplicate speculative engineering
// notes annotated in place for backward compatibility with Phase 6/8 callers.
func ShouldFilterOpportunityFromActiveList(opp types.DiscoveryOpportunity) bool {
	if opp.Disposition != DispositionRejected && opp.Disposition != DispositionDeferred {
		return false
	}
	hasFlag := func(target string) bool {
		for _, f := range opp.JudgmentFlags {
			if f == target {
				return true
			}
		}
		return false
	}
	if hasFlag(JudgmentFlagDuplicateCapability) ||
		hasFlag(JudgmentFlagOverengineering) ||
		hasFlag(JudgmentFlagUnnecessaryFeatureExpansion) {
		return true
	}
	if opp.Disposition == DispositionRejected &&
		(opp.Bucket == types.BucketProductOpportunity || opp.Perspective == types.PerspectiveProductOpportunities) {
		return true
	}
	return false
}

// EnsureImprovementItemTenDimensions ensures all 10 candidate dimensions and judgment
// fields are populated on an ImprovementItem (used for cross-session / trend items and
// merged model items).
func EnsureImprovementItemTenDimensions(graph *types.ProjectKnowledgeGraph, item *types.ImprovementItem) {
	if item == nil {
		return
	}
	EnsureImprovementItemNineFields(item)

	if item.UserValue < 1 || item.UserValue > 5 {
		switch item.Category {
		case "regressed_or_rolled_back_task":
			item.UserValue = 5
		case "repeated_defect":
			item.UserValue = 4
		case "unfinished_task", "stale_decision", "architectural_degradation", "missing_tests", "recent_change_gap":
			item.UserValue = 3
		default:
			if item.Bucket == types.BucketMandatoryCorrection {
				item.UserValue = 4
			} else if item.Bucket == types.BucketSpeculativeIdea {
				item.UserValue = 2
			} else {
				item.UserValue = 3
			}
		}
	}
	if item.EngineeringImpact < 1 || item.EngineeringImpact > 5 {
		switch item.Category {
		case "repeated_defect", "regressed_or_rolled_back_task":
			item.EngineeringImpact = 5
		case "architectural_degradation", "missing_tests", "unfinished_task", "stale_decision":
			item.EngineeringImpact = 4
		default:
			if item.Bucket == types.BucketMandatoryCorrection {
				item.EngineeringImpact = 5
			} else {
				item.EngineeringImpact = 3
			}
		}
	}
	if item.FunctionalImpact < 1 || item.FunctionalImpact > 5 {
		if item.Bucket == types.BucketMandatoryCorrection {
			item.FunctionalImpact = maxInt(4, maxInt(item.UserValue, item.EngineeringImpact))
		} else {
			item.FunctionalImpact = clampScore1To5((item.UserValue + item.EngineeringImpact + 1) / 2)
		}
	}
	if item.TechnicalRisk < 1 || item.TechnicalRisk > 5 {
		switch item.Category {
		case "regressed_or_rolled_back_task":
			item.TechnicalRisk = 3
		case "stale_decision":
			item.TechnicalRisk = 1
		default:
			item.TechnicalRisk = 2
		}
	}
	if item.DependencyImpact < 1 || item.DependencyImpact > 5 {
		if graph != nil && len(item.EvidenceRefs) > 0 {
			item.DependencyImpact = deriveDependencyImpact(graph, types.DiscoveryOpportunity{
				Perspective:  types.PerspectiveArchitecture,
				EvidenceRefs: item.EvidenceRefs,
			})
		} else if item.Category == "architectural_degradation" {
			item.DependencyImpact = 4
		} else if item.Category == "repeated_defect" || item.Category == "regressed_or_rolled_back_task" {
			item.DependencyImpact = 3
		} else {
			item.DependencyImpact = 2
		}
	}
	if item.MaintenanceCost < 1 || item.MaintenanceCost > 5 {
		item.MaintenanceCost = deriveMaintenanceCost(types.DiscoveryOpportunity{
			Bucket:              item.Bucket,
			EvidenceRefs:        item.EvidenceRefs,
			ImplementationCost:  item.ImplementationCost,
			DependencyImpact:    item.DependencyImpact,
			TechnicalRisk:       item.TechnicalRisk,
			RecommendedSolution: item.RecommendedAction,
			Title:               item.Title,
		})
	}
	if item.Confidence <= 0 || item.Confidence > 1 {
		switch item.EpistemicTier {
		case types.EpistemicConfirmed:
			item.Confidence = 0.92
		case types.EpistemicStronglySupported:
			item.Confidence = 0.85
		case types.EpistemicSpeculative:
			item.Confidence = 0.55
		default:
			item.Confidence = 0.70
		}
	}

	if normOv := NormalizeCapabilityOverlap(item.ExistingCapabilityOverlap); normOv != "" {
		item.ExistingCapabilityOverlap = normOv
	} else {
		item.ExistingCapabilityOverlap = OverlapNone
	}
	item.OverlappingCapabilityRefs = cleanOverlapRefs(item.OverlappingCapabilityRefs)

	if normUrg := NormalizeTimingUrgency(item.TimingUrgency); normUrg != "" {
		item.TimingUrgency = normUrg
	} else {
		urg, rat := deriveTimingUrgency(types.DiscoveryOpportunity{
			Bucket:             item.Bucket,
			Classification:     classificationForImprovementItem(*item),
			UserValue:          item.UserValue,
			EngineeringImpact:  item.EngineeringImpact,
			FunctionalImpact:   item.FunctionalImpact,
			ImplementationCost: item.ImplementationCost,
			MaintenanceCost:    item.MaintenanceCost,
			TechnicalRisk:      item.TechnicalRisk,
			Confidence:         item.Confidence,
		})
		item.TimingUrgency = urg
		if cleanOptionalJudgmentProse(item.UrgencyRationale) == "" {
			item.UrgencyRationale = rat
		}
	}
	item.UrgencyRationale = cleanOptionalJudgmentProse(item.UrgencyRationale)
	if item.UrgencyRationale == "" {
		_, rat := deriveTimingUrgency(types.DiscoveryOpportunity{
			Bucket:             item.Bucket,
			Classification:     classificationForImprovementItem(*item),
			UserValue:          item.UserValue,
			EngineeringImpact:  item.EngineeringImpact,
			FunctionalImpact:   item.FunctionalImpact,
			ImplementationCost: item.ImplementationCost,
			MaintenanceCost:    item.MaintenanceCost,
			TechnicalRisk:      item.TechnicalRisk,
			Confidence:         item.Confidence,
		})
		item.UrgencyRationale = rat
	}

	item.SimplerAlternative = cleanOptionalJudgmentProse(item.SimplerAlternative)
	item.DispositionReason = cleanOptionalJudgmentProse(item.DispositionReason)

	if normDisp := NormalizeOpportunityDisposition(item.Disposition); normDisp != "" {
		item.Disposition = normDisp
	} else if item.TimingUrgency == UrgencyDeferUntilNeeded {
		item.Disposition = DispositionDeferred
		item.JudgmentFlags = appendUniqueFlag(item.JudgmentFlags, JudgmentFlagShouldDefer)
	} else {
		item.Disposition = DispositionRecommended
	}
	if item.DispositionReason == "" {
		if item.Disposition == DispositionDeferred {
			item.DispositionReason = discRedactTrim(fmt.Sprintf("Deferred: timing urgency is %s (%s).", item.TimingUrgency, item.UrgencyRationale))
		} else if item.Disposition == DispositionRejected {
			item.DispositionReason = "Rejected: insufficient evidence-grounded value relative to implementation and maintenance cost."
		} else {
			item.DispositionReason = discRedactTrim(buildRecommendedDispositionReason(types.DiscoveryOpportunity{
				Bucket:             item.Bucket,
				UserValue:          item.UserValue,
				EngineeringImpact:  item.EngineeringImpact,
				FunctionalImpact:   item.FunctionalImpact,
				ImplementationCost: item.ImplementationCost,
				MaintenanceCost:    item.MaintenanceCost,
				TimingUrgency:      item.TimingUrgency,
			}))
		}
	}
}

// MergeFilteredOpportunityDecisions merges and deterministically deduplicates
// FilteredOpportunityDecision slices without leaking sensitive paths or secrets.
func MergeFilteredOpportunityDecisions(lists ...[]types.FilteredOpportunityDecision) []types.FilteredOpportunityDecision {
	var total int
	for _, l := range lists {
		total += len(l)
	}
	if total == 0 {
		return nil
	}
	byKey := make(map[string]types.FilteredOpportunityDecision, total)
	for _, list := range lists {
		for _, item := range list {
			cp := types.CloneFilteredOpportunityDecision(item)
			cp.ID = discRedactTrim(cp.ID)
			cp.Title = discRedactTrim(cp.Title)
			cp.Disposition = NormalizeOpportunityDisposition(cp.Disposition)
			if cp.Disposition == "" || cp.Disposition == DispositionRecommended {
				cp.Disposition = DispositionDeferred
			}
			cp.Rationale = discRedactTrim(cp.Rationale)
			cp.SimplerAlternative = cleanOptionalJudgmentProse(cp.SimplerAlternative)
			cp.OverlappingRefs = cleanOverlapRefs(cp.OverlappingRefs)
			cp.ReasonCodes = cleanRedactedUniqueSlice(cp.ReasonCodes, 80)
			if cp.ID == "" && cp.Title == "" {
				continue
			}
			key := strings.ToLower(cp.ID) + "|" + strings.ToLower(cp.Title)
			if prev, exists := byKey[key]; exists {
				// Prefer rejected over deferred if both recorded for the same candidate.
				if prev.Disposition != DispositionRejected && cp.Disposition == DispositionRejected {
					byKey[key] = cp
				} else {
					prev.ReasonCodes = cleanRedactedUniqueSlice(append(prev.ReasonCodes, cp.ReasonCodes...), 80)
					prev.OverlappingRefs = cleanOverlapRefs(append(prev.OverlappingRefs, cp.OverlappingRefs...))
					if prev.SimplerAlternative == "" && cp.SimplerAlternative != "" {
						prev.SimplerAlternative = cp.SimplerAlternative
					}
					if prev.Rationale == "" && cp.Rationale != "" {
						prev.Rationale = cp.Rationale
					}
					byKey[key] = prev
				}
				continue
			}
			byKey[key] = cp
		}
	}
	if len(byKey) == 0 {
		return nil
	}
	out := make([]types.FilteredOpportunityDecision, 0, len(byKey))
	for _, v := range byKey {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Disposition != out[j].Disposition {
			return out[i].Disposition == DispositionRejected
		}
		if out[i].ID != out[j].ID {
			return out[i].ID < out[j].ID
		}
		return out[i].Title < out[j].Title
	})
	return out
}

// -----------------------------------------------------------------------------
// Deterministic Dimension Derivation & KG Overlap Detection Helpers
// -----------------------------------------------------------------------------

func deriveFunctionalImpact(opp types.DiscoveryOpportunity) int {
	switch {
	case opp.Bucket == types.BucketMandatoryCorrection ||
		opp.Classification == types.DiscoveryConfirmedDefect ||
		opp.Classification == types.DiscoveryRequiredOmission:
		return clampScore1To5(maxInt(4, maxInt(opp.UserValue, opp.EngineeringImpact)))
	case opp.Perspective == types.PerspectiveUserExperience || opp.Perspective == types.PerspectiveProductOpportunities:
		return clampScore1To5(opp.UserValue)
	case opp.Perspective == types.PerspectiveFunctionalCompleteness ||
		opp.Perspective == types.PerspectiveReliability ||
		opp.Perspective == types.PerspectiveCompatibility:
		score := (opp.UserValue + opp.EngineeringImpact + 1) / 2
		if opp.EvolutionCategory != "" && score > 3 && (opp.UserValue < 4 || opp.EngineeringImpact < 4) {
			score = 3
		}
		return clampScore1To5(score)
	default:
		score := (opp.UserValue + opp.EngineeringImpact) / 2
		if opp.EvolutionCategory != "" && score > 3 && (opp.UserValue < 4 || opp.EngineeringImpact < 4) {
			score = 3
		}
		return clampScore1To5(score)
	}
}

func deriveMaintenanceCost(opp types.DiscoveryOpportunity) int {
	mods := deriveModulesFromEvidenceRefs(opp.EvidenceRefs)
	score := 2
	if opp.DependencyImpact >= 4 {
		score++
	}
	if len(mods) >= 2 {
		score++
	}
	if len(opp.EvidenceRefs) >= 4 {
		score++
	}
	if opp.Bucket == types.BucketProductOpportunity ||
		opp.Perspective == types.PerspectiveProductOpportunities ||
		opp.Perspective == types.PerspectiveCompatibility {
		score++
	}
	combinedText := strings.ToLower(opp.Title + " " + opp.RecommendedSolution + " " + opp.WhatIsMissing)
	for _, kw := range discSubsystemKeywordTokens {
		if strings.Contains(combinedText, kw) {
			score++
			break
		}
	}
	if opp.ImplementationCost >= 5 && score < 4 {
		score = 4
	} else if opp.ImplementationCost >= 4 && score < 3 {
		score = 3
	}
	if opp.ImplementationCost == 1 && opp.TechnicalRisk == 1 && len(mods) <= 1 &&
		opp.Bucket != types.BucketProductOpportunity && opp.Perspective != types.PerspectiveProductOpportunities {
		score = 1
	}
	return clampScore1To5(score)
}

func deriveTimingUrgency(opp types.DiscoveryOpportunity) (string, string) {
	if opp.Bucket == types.BucketMandatoryCorrection ||
		opp.Classification == types.DiscoveryConfirmedDefect ||
		opp.Classification == types.DiscoveryRequiredOmission {
		return UrgencyNow, "Mandatory correctness or requirement gap affects current contracts/reliability and should be resolved now."
	}
	if opp.Bucket == types.BucketSpeculativeIdea || opp.EvolutionCategory != "" {
		return UrgencyDeferUntilNeeded, "Speculative idea or forward-looking risk depends on future growth assumptions and should be deferred until triggered by live metrics or requirements."
	}
	if opp.Bucket == types.BucketProductOpportunity {
		if opp.UserValue <= 2 || opp.Confidence < 0.55 || (opp.ImplementationCost >= 4 && opp.MaintenanceCost >= 4) {
			return UrgencyDeferUntilNeeded, "Optional product expansion has low near-term value or high ongoing cost relative to evidence and should be deferred until validated by concrete user demand."
		}
		return UrgencyNextMilestone, "Optional product/UX opportunity delivers user value but should be explicitly prioritized and opted into during milestone planning rather than auto-implemented."
	}
	// BucketValuableImprovement
	if opp.EngineeringImpact >= 4 && opp.TechnicalRisk <= 2 && opp.ImplementationCost <= 2 && opp.Confidence >= 0.75 {
		return UrgencyNow, "High-impact, low-risk engineering improvement with strong codebase grounding yields immediate reliability/maintainability gains."
	}
	if opp.ImplementationCost >= 4 && opp.MaintenanceCost >= 4 && opp.FunctionalImpact <= 2 {
		return UrgencyDeferUntilNeeded, "High implementation and ongoing maintenance cost outweighs modest near-term functional impact; defer until workload or complexity warrants the refactor."
	}
	return UrgencyNextMilestone, "Grounded engineering improvement with moderate effort or blast radius fits cleanly into the next planned milestone."
}

func buildRecommendedDispositionReason(opp types.DiscoveryOpportunity) string {
	switch opp.Bucket {
	case types.BucketMandatoryCorrection:
		return fmt.Sprintf("Recommended (%s): grounded correctness/requirement gap (user_value=%d, functional_impact=%d, timing=%s) should be resolved promptly.",
			opp.Bucket, opp.UserValue, opp.FunctionalImpact, opp.TimingUrgency)
	case types.BucketProductOpportunity:
		return fmt.Sprintf("Recommended (%s): grounded user-facing opportunity (user_value=%d, effort=%d, maintenance=%d, timing=%s); advisory only and requires explicit human opt-in before implementation.",
			opp.Bucket, opp.UserValue, opp.ImplementationCost, opp.MaintenanceCost, opp.TimingUrgency)
	default:
		return fmt.Sprintf("Recommended (%s): grounded engineering improvement (engineering_impact=%d, functional_impact=%d, effort=%d, maintenance=%d, timing=%s).",
			opp.Bucket, opp.EngineeringImpact, opp.FunctionalImpact, opp.ImplementationCost, opp.MaintenanceCost, opp.TimingUrgency)
	}
}

func deriveSimplerAlternative(opp types.DiscoveryOpportunity) string {
	for _, alt := range opp.Alternatives {
		if clean := cleanOptionalJudgmentProse(alt); clean != "" {
			return clean
		}
	}
	scope := "the cited files"
	if len(opp.EvidenceRefs) > 0 {
		scope = strings.Join(discCapStrings(opp.EvidenceRefs, 2), ", ")
	}
	return fmt.Sprintf("Prefer a minimal localized change confined to %s rather than introducing broad new abstractions or feature surface.", scope)
}

func isStructuralMaintenanceStaticID(id string) bool {
	low := strings.ToLower(strings.TrimSpace(id))
	for _, prefix := range []string{
		"disc:code_quality:",
		"disc:reliability:",
		"disc:performance:",
		"disc:extensibility:",
		"disc:maintainability:",
		"disc:compatibility:",
		"disc:architecture:",
		"disc:workflow:",
		"disc:user_experience:",
		"risk:",
		"improve:repeated_defect:",
		"improve:rollback_conflict:",
		"improve:rolled_back_task:",
		"improve:unfinished_task:",
		"improve:stale_decision:",
		"improve:architectural_degradation:",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

func detectExistingCapabilityOverlap(graph *types.ProjectKnowledgeGraph, opp types.DiscoveryOpportunity) (string, []string) {
	if graph == nil || len(graph.Nodes) == 0 {
		return OverlapNone, nil
	}
	if isStructuralMaintenanceStaticID(opp.ID) {
		return OverlapNone, nil
	}

	// Build cited code-file and module sets (excluding markdown docs so doc-cited requirements
	// can match existing code implementations in the KG).
	citedCodeFiles := make(map[string]bool, len(opp.EvidenceRefs))
	citedCodeMods := make(map[string]bool, len(opp.EvidenceRefs))
	for _, r := range opp.EvidenceRefs {
		p := normalizeSlashPath(ParseCitationPath(r))
		if p == "" || isDocFocusPath(p) {
			continue
		}
		citedCodeFiles[p] = true
		if mod := moduleDirForPath(p); mod != "" {
			citedCodeMods[mod] = true
		}
	}

	// Special-case static product_opportunities surface suggestion: check if another module
	// already exposes an API/feature matching the cited module's exported models/symbols.
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(opp.ID)), "disc:product_opportunities:surface:") {
		return detectSurfaceExposureOverlap(graph, opp, citedCodeMods)
	}

	// Extract proposed routes with optional HTTP methods (e.g. "POST /orders", "/api/v1/export"),
	// excluding real workspace file paths.
	proposedRoutes := extractProposedRouteSpecs(opp, graph)
	proposedMethods := make(map[string]bool, len(proposedRoutes))
	for _, pr := range proposedRoutes {
		if pr.Method != "" {
			proposedMethods[pr.Method] = true
		}
	}

	// Extract significant domain tokens from the opportunity title (excluding generic verbs/nouns
	// and module/file path segments already cited in EvidenceRefs).
	titleTokens := extractCapabilityDomainTokens(opp.Title, opp.EvidenceRefs)
	bodyTokens := extractCapabilityDomainTokens(opp.Title+" "+opp.WhatIsMissing+" "+opp.Problem, opp.EvidenceRefs)
	if len(proposedRoutes) == 0 && len(titleTokens) == 0 {
		return OverlapNone, nil
	}

	nodeIDs := make([]string, 0, len(graph.Nodes))
	for id := range graph.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	// Pre-index NodeAPI route specs and their bound handler functions so a handler for a
	// different/unknown-method route on the same path does not falsely trigger exact duplicate
	// rejection via fuzzy token overlap unless the candidate names the exact symbol.
	apiRoutesByID := make(map[string][]apiRouteSpec)
	var allAPIRoutes []apiRouteSpec
	handlerRoutesByNodeID := make(map[string][]apiRouteSpec)
	handlerRoutesByModSym := make(map[string][]apiRouteSpec)
	if len(proposedRoutes) > 0 {
		for _, id := range nodeIDs {
			n := graph.Nodes[id]
			if n.Kind != types.NodeAPI || discNodeHasDefaultSensitivePath(n) || (n.Path != "" && isTestFocusPath(n.Path)) {
				continue
			}
			nr := extractNodeAPIRouteSpecs(n)
			if len(nr) == 0 {
				continue
			}
			apiRoutesByID[id] = nr
			allAPIRoutes = append(allAPIRoutes, nr...)
			if n.Metadata != nil {
				if sym := strings.ToLower(strings.TrimSpace(n.Metadata["handler_symbol"])); sym != "" {
					key := normalizeSlashPath(n.Module) + "::" + sym
					handlerRoutesByModSym[key] = normalizeRouteSpecs(append(handlerRoutesByModSym[key], nr...))
				}
			}
		}
		for _, e := range graph.Edges {
			if e.Kind != types.EdgeCalls {
				continue
			}
			if nr, ok := apiRoutesByID[e.FromID]; ok {
				handlerRoutesByNodeID[e.ToID] = normalizeRouteSpecs(append(handlerRoutesByNodeID[e.ToID], nr...))
			}
		}
	}

	var dupRefs []string
	var partialRefs []string
	proposesNewCapability := opportunityProposesNewCapability(opp)

	for _, id := range nodeIDs {
		n := graph.Nodes[id]
		if discNodeHasDefaultSensitivePath(n) {
			continue
		}
		switch n.Kind {
		case types.NodeAPI, types.NodeFunction, types.NodeDataModel, types.NodeFeature, types.NodeModule:
		default:
			continue
		}
		if n.Path != "" && isTestFocusPath(n.Path) {
			continue
		}
		// Avoid self-matching a non-API node inside the exact cited source file unless the
		// opportunity explicitly proposes adding a new capability/route that already exists.
		normNodePath := normalizeSlashPath(n.Path)
		if normNodePath != "" && citedCodeFiles[normNodePath] && n.Kind != types.NodeAPI && !proposesNewCapability {
			continue
		}
		if n.Kind == types.NodeModule && citedCodeMods[normalizeSlashPath(n.Module)] && !proposesNewCapability {
			continue
		}

		ref := nodeOverlapRef(n)
		if ref == "" {
			continue
		}

		disallowExactDup := false
		exactSymbolMatch := nodeMatchesExactSymbol(opp, n)

		// 1. Direct HTTP/API route match against NodeAPI (method-aware).
		if n.Kind == types.NodeAPI && len(proposedRoutes) > 0 {
			nodeRoutes := apiRoutesByID[id]
			if len(nodeRoutes) == 0 {
				nodeRoutes = extractNodeAPIRouteSpecs(n)
			}
			if len(nodeRoutes) > 0 {
				sameM, unkM, diffM := compareRouteSpecSlices(proposedRoutes, nodeRoutes)
				if sameM {
					// Require exact coverage of EVERY proposed route operation across the entire API graph
					// (both same-path and mixed-path proposals, e.g. "Add POST /billing alongside GET /orders")
					// before rejecting as duplicate; incomplete coverage stays partial overlap.
					if !unkM && !diffM && allProposedRoutesCoveredByAPI(proposedRoutes, allAPIRoutes) {
						dupRefs = append(dupRefs, ref)
					} else {
						partialRefs = append(partialRefs, ref)
					}
					continue
				}
				if unkM {
					// Same path, but one or both HTTP methods cannot be established -> partial overlap,
					// NEVER duplicate_capability rejection unless an exact symbol match exists elsewhere.
					partialRefs = append(partialRefs, ref)
					continue
				}
				if diffM {
					// Same path with a DIFFERENT known HTTP method (e.g. GET /orders vs POST /orders)
					// -> NEVER duplicate; allow at most partial overlap if semantically related.
					disallowExactDup = true
				}
			}
		}

		if n.Kind == types.NodeFunction && len(proposedRoutes) > 0 && !exactSymbolMatch {
			if !allProposedRoutesCoveredByAPI(proposedRoutes, allAPIRoutes) {
				disallowExactDup = true
			}
			var boundRoutes []apiRouteSpec
			if rs := handlerRoutesByNodeID[n.ID]; len(rs) > 0 {
				boundRoutes = append(boundRoutes, rs...)
			}
			if sym := strings.ToLower(strings.TrimSpace(n.Name)); sym != "" {
				key := normalizeSlashPath(n.Module) + "::" + sym
				if rs := handlerRoutesByModSym[key]; len(rs) > 0 {
					boundRoutes = append(boundRoutes, rs...)
				}
			}
			if len(boundRoutes) > 0 {
				_, unkM, diffM := compareRouteSpecSlices(proposedRoutes, boundRoutes)
				if unkM || diffM {
					disallowExactDup = true
				}
			}
		}

		// 2. Normalized symbol / capability token matching.
		nodeText := n.Name
		if n.Metadata != nil {
			if r := n.Metadata["route"]; r != "" {
				nodeText += " " + r
			}
			if m := n.Metadata["method"]; m != "" {
				nodeText += " " + m
			}
		}
		if n.Kind == types.NodeModule {
			nodeText = n.Module + " " + n.Name
		} else if n.Kind == types.NodeFeature {
			nodeText += " " + n.Summary
		}
		nodeTokens := extractNodeCapabilityTokens(nodeText, normNodePath)
		if len(nodeTokens) == 0 {
			continue
		}

		if !exactSymbolMatch && hasConflictingHTTPVerb(proposedMethods, nodeTokens) {
			disallowExactDup = true
		}

		matchedTitle := countTokenMatches(titleTokens, nodeTokens)
		if matchedTitle == 0 {
			continue
		}

		// Exact/full capability match:
		// - All significant title capability tokens (>= 2) match the existing symbol/API/feature/module, OR
		// - 2+ title tokens match with >= 66% coverage on a NodeAPI/NodeFunction/NodeFeature/NodeDataModel, OR
		// - Single specific domain token (>= 6 chars) matches an exact NodeAPI/NodeFeature/exported NodeFunction stem.
		isExactDup := false
		if !disallowExactDup {
			if len(titleTokens) >= 2 && matchedTitle == len(titleTokens) {
				isExactDup = true
			} else if len(titleTokens) >= 3 && matchedTitle >= 2 && float64(matchedTitle)/float64(len(titleTokens)) >= 0.66 &&
				(n.Kind == types.NodeAPI || n.Kind == types.NodeFunction || n.Kind == types.NodeFeature) {
				isExactDup = true
			} else if len(titleTokens) == 1 && matchedTitle == 1 && len(titleTokens[0]) >= 6 &&
				(n.Kind == types.NodeAPI || n.Kind == types.NodeFeature || (n.Kind == types.NodeFunction && n.Exported)) &&
				proposesNewCapability {
				isExactDup = true
			}
		}

		if isExactDup {
			dupRefs = append(dupRefs, ref)
			continue
		}

		// Partial overlap: meaningful shared domain terms (>= 2 tokens across title/body,
		// or 1 strong >= 5 char token on NodeAPI/NodeFeature).
		matchedBody := countTokenMatches(bodyTokens, nodeTokens)
		if matchedTitle >= 2 || (matchedTitle >= 1 && matchedBody >= 2) ||
			(matchedTitle >= 1 && len(titleTokens[0]) >= 5 && (n.Kind == types.NodeAPI || n.Kind == types.NodeFeature)) {
			partialRefs = append(partialRefs, ref)
		}
	}

	dupRefs = cleanOverlapRefs(dupRefs)
	if len(dupRefs) > 0 {
		return OverlapDuplicate, dupRefs
	}
	partialRefs = cleanOverlapRefs(partialRefs)
	if len(partialRefs) > 0 {
		return OverlapPartial, partialRefs
	}
	return OverlapNone, nil
}

func detectSurfaceExposureOverlap(
	graph *types.ProjectKnowledgeGraph,
	opp types.DiscoveryOpportunity,
	citedCodeMods map[string]bool,
) (string, []string) {
	// Collect exported domain model/function tokens from the cited module.
	modTokens := make(map[string]bool)
	for _, n := range graph.Nodes {
		if discNodeHasDefaultSensitivePath(n) || isTestFocusPath(n.Path) {
			continue
		}
		if !citedCodeMods[normalizeSlashPath(n.Module)] {
			continue
		}
		if n.Kind == types.NodeDataModel || (n.Kind == types.NodeFunction && n.Exported) {
			for _, tok := range extractNodeCapabilityTokens(n.Name, "") {
				if len(tok) >= 4 {
					modTokens[tok] = true
				}
			}
		}
	}
	if len(modTokens) == 0 {
		return OverlapNone, nil
	}
	var refs []string
	for _, n := range graph.Nodes {
		if discNodeHasDefaultSensitivePath(n) || isTestFocusPath(n.Path) {
			continue
		}
		if n.Kind != types.NodeAPI && n.Kind != types.NodeFeature {
			continue
		}
		if citedCodeMods[normalizeSlashPath(n.Module)] {
			continue
		}
		apiToks := extractNodeCapabilityTokens(n.Name+" "+n.Metadata["route"]+" "+n.Summary, "")
		hits := 0
		for _, t := range apiToks {
			if modTokens[t] {
				hits++
			}
		}
		if hits >= 2 {
			if ref := nodeOverlapRef(n); ref != "" {
				refs = append(refs, ref)
			}
		}
	}
	refs = cleanOverlapRefs(refs)
	if len(refs) > 0 {
		return OverlapDuplicate, refs
	}
	return OverlapNone, nil
}

func opportunityProposesNewCapability(opp types.DiscoveryOpportunity) bool {
	if opp.Bucket == types.BucketProductOpportunity ||
		opp.Perspective == types.PerspectiveProductOpportunities ||
		opp.Perspective == types.PerspectiveFunctionalCompleteness {
		return true
	}
	low := strings.ToLower(strings.TrimSpace(opp.Title + " " + opp.RecommendedSolution))
	for _, verb := range []string{
		"add ", "create ", "implement ", "introduce ", "build ", "expose ", "new ", "support ",
	} {
		if strings.HasPrefix(low, verb) || strings.Contains(low, " "+verb) {
			return true
		}
	}
	return false
}

type apiRouteSpec struct {
	Method string
	Path   string
}

func normalizeHTTPMethod(raw string) string {
	m := strings.ToUpper(strings.TrimSpace(raw))
	switch m {
	case "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS":
		return m
	default:
		return ""
	}
}

func parseRouteSpec(raw string) apiRouteSpec {
	s := strings.TrimSpace(raw)
	if s == "" {
		return apiRouteSpec{}
	}
	method := ""
	fields := strings.Fields(s)
	if len(fields) >= 2 && strings.HasPrefix(fields[len(fields)-1], "/") {
		if m := normalizeHTTPMethod(fields[0]); m != "" {
			method = m
		}
		s = fields[len(fields)-1]
	}
	p := normalizeRoutePath(s)
	if p == "" || p == "/" {
		return apiRouteSpec{}
	}
	return apiRouteSpec{Method: method, Path: p}
}

func normalizeRouteSpecs(in []apiRouteSpec) []apiRouteSpec {
	if len(in) == 0 {
		return nil
	}
	hasMethodForPath := make(map[string]bool, len(in))
	for _, sp := range in {
		if sp.Path != "" && sp.Path != "/" && sp.Method != "" {
			hasMethodForPath[sp.Path] = true
		}
	}
	seen := make(map[apiRouteSpec]bool, len(in))
	out := make([]apiRouteSpec, 0, len(in))
	for _, sp := range in {
		if sp.Path == "" || sp.Path == "/" {
			continue
		}
		if sp.Method == "" && hasMethodForPath[sp.Path] {
			continue
		}
		if !seen[sp] {
			seen[sp] = true
			out = append(out, sp)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		return out[i].Method < out[j].Method
	})
	return out
}

func extractRouteSpecsFromText(text string, graph *types.ProjectKnowledgeGraph) []apiRouteSpec {
	matches := discRoutePatternRe.FindAllStringSubmatch(text, -1)
	if len(matches) == 0 {
		return nil
	}
	inferredMethod := ""
	upperMatches := discUpperHTTPMethodRe.FindAllStringSubmatch(text, -1)
	if len(upperMatches) > 0 {
		uniq := make(map[string]bool, len(upperMatches))
		for _, um := range upperMatches {
			if len(um) >= 2 {
				if m := normalizeHTTPMethod(um[1]); m != "" {
					uniq[m] = true
				}
			}
		}
		if len(uniq) == 1 {
			for m := range uniq {
				inferredMethod = m
			}
		}
	}
	var specs []apiRouteSpec
	for _, m := range matches {
		if len(m) < 3 {
			continue
		}
		r := normalizeRoutePath(m[2])
		if r == "" || r == "/" {
			continue
		}
		// Ignore workspace file paths that happen to look like "/pkg/foo.go".
		trimmedRel := strings.TrimPrefix(r, "/")
		if strings.Contains(path.Base(trimmedRel), ".") {
			continue
		}
		if graph != nil {
			if _, isFile := graph.Files[trimmedRel]; isFile {
				continue
			}
		}
		method := normalizeHTTPMethod(m[1])
		if method == "" && inferredMethod != "" {
			method = inferredMethod
		}
		specs = append(specs, apiRouteSpec{Method: method, Path: r})
	}
	return normalizeRouteSpecs(specs)
}

func extractProposedRouteSpecs(opp types.DiscoveryOpportunity, graph *types.ProjectKnowledgeGraph) []apiRouteSpec {
	var primary []apiRouteSpec
	primary = append(primary, extractRouteSpecsFromText(opp.Title, graph)...)
	primary = append(primary, extractRouteSpecsFromText(opp.RecommendedSolution, graph)...)
	primary = normalizeRouteSpecs(primary)

	var secondary []apiRouteSpec
	secondary = append(secondary, extractRouteSpecsFromText(opp.WhatIsMissing, graph)...)
	secondary = append(secondary, extractRouteSpecsFromText(opp.Problem, graph)...)
	if len(opp.EvidenceRefs) > 0 {
		secondary = append(secondary, extractRouteSpecsFromText(strings.Join(opp.EvidenceRefs, " "), graph)...)
	}
	secondary = normalizeRouteSpecs(secondary)

	if len(primary) == 0 {
		return secondary
	}
	combined := append([]apiRouteSpec(nil), primary...)
	for _, sr := range secondary {
		// If primary proposal fields (Title / RecommendedSolution) already specify an explicit
		// HTTP method for this route path, do not let contextual mentions of existing endpoints
		// in Problem/WhatIsMissing (e.g. "Only GET /orders exists") inject a conflicting method.
		primaryHasExplicitMethod := false
		for _, pr := range primary {
			if pr.Method != "" && routesEquivalent(pr.Path, sr.Path) {
				primaryHasExplicitMethod = true
				break
			}
		}
		if primaryHasExplicitMethod {
			continue
		}
		combined = append(combined, sr)
	}
	return normalizeRouteSpecs(combined)
}

func extractNodeAPIRouteSpecs(n types.KnowledgeNode) []apiRouteSpec {
	nodeMethod := ""
	if n.Metadata != nil {
		for _, key := range []string{"method", "http_method", "handler_call"} {
			if m := normalizeHTTPMethod(n.Metadata[key]); m != "" {
				nodeMethod = m
				break
			}
		}
	}
	if nodeMethod == "" {
		if m := discLeadingHTTPMethodRe.FindStringSubmatch(n.Name); len(m) >= 2 {
			nodeMethod = normalizeHTTPMethod(m[1])
		}
	}
	if nodeMethod == "" {
		if m := discLeadingHTTPMethodRe.FindStringSubmatch(n.Signature); len(m) >= 2 {
			nodeMethod = normalizeHTTPMethod(m[1])
		}
	}
	if nodeMethod == "" && n.Metadata != nil {
		if r := strings.TrimSpace(n.Metadata["route"]); r != "" {
			if m := discLeadingHTTPMethodRe.FindStringSubmatch(r); len(m) >= 2 {
				nodeMethod = normalizeHTTPMethod(m[1])
			}
		}
	}

	var specs []apiRouteSpec
	addRaw := func(raw string) {
		sp := parseRouteSpec(raw)
		if sp.Path == "" {
			return
		}
		if sp.Method == "" {
			sp.Method = nodeMethod
		}
		specs = append(specs, sp)
	}
	if n.Metadata != nil {
		if r := strings.TrimSpace(n.Metadata["route"]); r != "" {
			addRaw(r)
		}
	}
	if strings.Contains(n.Name, "/") {
		addRaw(n.Name)
	}
	if strings.Contains(n.Summary, "/") {
		for _, sp := range extractRouteSpecsFromText(n.Summary, nil) {
			if sp.Method == "" {
				sp.Method = nodeMethod
			}
			specs = append(specs, sp)
		}
	}
	return normalizeRouteSpecs(specs)
}

func allProposedRoutesCoveredByAPI(proposed, allExisting []apiRouteSpec) bool {
	if len(proposed) == 0 || len(allExisting) == 0 {
		return false
	}
	for _, pr := range proposed {
		if pr.Method == "" {
			return false
		}
		covered := false
		for _, er := range allExisting {
			if routesEquivalent(pr.Path, er.Path) && er.Method != "" && pr.Method == er.Method {
				covered = true
				break
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

func filterProposedRoutesForPaths(proposed, target []apiRouteSpec) []apiRouteSpec {
	var out []apiRouteSpec
	for _, pr := range proposed {
		for _, tr := range target {
			if routesEquivalent(pr.Path, tr.Path) {
				out = append(out, pr)
				break
			}
		}
	}
	return out
}

func compareRouteSpecSlices(proposed, existing []apiRouteSpec) (sameMethod, unknownMethod, diffMethod bool) {
	for _, pr := range proposed {
		matchedPath := false
		matchedSame := false
		matchedUnknown := false
		for _, nr := range existing {
			if !routesEquivalent(pr.Path, nr.Path) {
				continue
			}
			matchedPath = true
			if pr.Method != "" && nr.Method != "" {
				if pr.Method == nr.Method {
					matchedSame = true
				}
			} else {
				matchedUnknown = true
			}
		}
		if !matchedPath {
			continue
		}
		switch {
		case matchedSame:
			sameMethod = true
		case matchedUnknown:
			unknownMethod = true
		default:
			diffMethod = true
		}
	}
	return sameMethod, unknownMethod, diffMethod
}

func nodeMatchesExactSymbol(opp types.DiscoveryOpportunity, n types.KnowledgeNode) bool {
	name := strings.TrimSpace(n.Name)
	if len(name) < 4 || strings.Contains(name, "/") || strings.ContainsAny(name, " \t\r\n") {
		return false
	}
	lowName := strings.ToLower(name)
	haystack := strings.ToLower(opp.Title + " " + opp.WhatIsMissing + " " + opp.Problem + " " + opp.RecommendedSolution)
	isWordChar := func(b byte) bool {
		return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_'
	}
	offset := 0
	for {
		idx := strings.Index(haystack[offset:], lowName)
		if idx < 0 {
			return false
		}
		pos := offset + idx
		beforeOK := pos == 0 || !isWordChar(haystack[pos-1])
		end := pos + len(lowName)
		afterOK := end == len(haystack) || !isWordChar(haystack[end])
		if beforeOK && afterOK {
			return true
		}
		offset = pos + 1
	}
}

func hasConflictingHTTPVerb(proposedMethods map[string]bool, nodeTokens []string) bool {
	if len(proposedMethods) == 0 || len(nodeTokens) == 0 {
		return false
	}
	nodeVerbs := make(map[string]bool)
	for _, tok := range nodeTokens {
		if m, ok := discHTTPVerbTokens[tok]; ok {
			nodeVerbs[m] = true
		}
	}
	if len(nodeVerbs) == 0 {
		return false
	}
	for pm := range proposedMethods {
		if !nodeVerbs[pm] {
			return true
		}
	}
	return false
}

func normalizeRoutePath(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip leading HTTP verb if present ("GET /api/v1/users").
	fields := strings.Fields(s)
	if len(fields) >= 2 && strings.HasPrefix(fields[len(fields)-1], "/") {
		s = fields[len(fields)-1]
	}
	s = strings.Trim(s, "\"'`.,;:!?()")
	if !strings.HasPrefix(s, "/") {
		return ""
	}
	s = strings.ToLower(path.Clean(s))
	if s != "/" {
		s = strings.TrimRight(s, "/")
	}
	return s
}

func routesEquivalent(a, b string) bool {
	if a == "" || b == "" {
		return false
	}
	if a == b {
		return true
	}
	// Match when one has a version prefix like /api/v1/health vs /health or /v1/export vs /api/v1/export.
	trimPrefix := func(r string) string {
		r = strings.TrimPrefix(r, "/api/v1")
		r = strings.TrimPrefix(r, "/api/v2")
		r = strings.TrimPrefix(r, "/api")
		r = strings.TrimPrefix(r, "/v1")
		r = strings.TrimPrefix(r, "/v2")
		if r == "" {
			return "/"
		}
		return r
	}
	ta, tb := trimPrefix(a), trimPrefix(b)
	return ta != "/" && ta == tb
}

func extractCapabilityDomainTokens(text string, evidenceRefs []string) []string {
	evIgnore := make(map[string]bool)
	for _, ref := range evidenceRefs {
		p := normalizeSlashPath(ParseCitationPath(ref))
		if p == "" {
			continue
		}
		// Ignore directory/extension tokens from cited paths so "Add X in pkg/billing/invoice.go"
		// focuses on the capability "X", while NOT stripping actual domain words if the title
		// specifically names the capability itself.
		dir := path.Dir(p)
		if dir != "." && dir != "" {
			for _, seg := range strings.Split(dir, "/") {
				low := strings.ToLower(seg)
				if low == "pkg" || low == "internal" || low == "cmd" || low == "src" || low == "lib" {
					evIgnore[low] = true
				}
			}
		}
		ext := strings.TrimPrefix(strings.ToLower(path.Ext(p)), ".")
		if ext != "" {
			evIgnore[ext] = true
		}
	}

	rawTokens := discExtractTokens(text)
	seen := make(map[string]bool, len(rawTokens))
	var out []string
	for _, tok := range rawTokens {
		if len(tok) < 3 || discStopWords[tok] || discCapabilityGenericTokens[tok] || evIgnore[tok] {
			continue
		}
		stem := discSimpleStem(tok)
		if stem == "" {
			stem = tok
		}
		if discStopWords[stem] || discCapabilityGenericTokens[stem] {
			continue
		}
		if !seen[stem] {
			seen[stem] = true
			out = append(out, stem)
		}
	}
	return out
}

func extractNodeCapabilityTokens(nodeText, normPath string) []string {
	combined := nodeText
	if normPath != "" {
		base := strings.TrimSuffix(path.Base(normPath), path.Ext(normPath))
		combined += " " + base
	}
	rawTokens := discExtractTokens(combined)
	seen := make(map[string]bool, len(rawTokens))
	var out []string
	for _, tok := range rawTokens {
		if len(tok) < 3 || discStopWords[tok] || discCapabilityGenericTokens[tok] {
			continue
		}
		stem := discSimpleStem(tok)
		if stem == "" {
			stem = tok
		}
		if discStopWords[stem] || discCapabilityGenericTokens[stem] {
			continue
		}
		if !seen[stem] {
			seen[stem] = true
			out = append(out, stem)
		}
	}
	return out
}

func countTokenMatches(queryTokens, nodeTokens []string) int {
	if len(queryTokens) == 0 || len(nodeTokens) == 0 {
		return 0
	}
	nodeSet := make(map[string]bool, len(nodeTokens))
	for _, nt := range nodeTokens {
		nodeSet[nt] = true
	}
	matched := 0
	for _, qt := range queryTokens {
		if nodeSet[qt] {
			matched++
			continue
		}
		// Substring containment for compound stems >= 5 chars (e.g. "ratelimit" vs "limiter").
		if len(qt) >= 5 {
			for _, nt := range nodeTokens {
				if len(nt) >= 5 && (strings.Contains(nt, qt) || strings.Contains(qt, nt)) {
					matched++
					break
				}
			}
		}
	}
	return matched
}

func nodeOverlapRef(n types.KnowledgeNode) string {
	if p := normalizeSlashPath(n.Path); p != "" && !discIsDefaultSensitivePath(p) {
		return discFormatCitation(p, n.Line)
	}
	for _, sp := range n.SourcePaths {
		if p := normalizeSlashPath(sp); p != "" && !discIsDefaultSensitivePath(p) {
			return p
		}
	}
	if m := normalizeSlashPath(n.Module); m != "" && m != "." && !discIsDefaultSensitivePath(m) {
		return m
	}
	return ""
}

func cleanOverlapRefs(refs []string) []string {
	if len(refs) == 0 {
		return nil
	}
	seen := make(map[string]bool, len(refs))
	var out []string
	for _, r := range refs {
		clean := discRedactTrim(r)
		if clean == "" {
			continue
		}
		if p := ParseCitationPath(clean); p != "" && discIsDefaultSensitivePath(p) {
			continue
		}
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func cleanOptionalJudgmentProse(s string) string {
	clean := discRedactTrim(s)
	if clean == "" || discIsExplicitFillerToken(clean) || discIsLowEffortProseFiller(clean) {
		return ""
	}
	return clean
}

func overlapRank(ov string) int {
	switch ov {
	case OverlapDuplicate:
		return 3
	case OverlapPartial:
		return 2
	case OverlapNone:
		return 1
	default:
		return 0
	}
}

func clampScore1To5(v int) int {
	if v < 1 {
		return 1
	}
	if v > 5 {
		return 5
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func appendUniqueFlag(flags []string, flag string) []string {
	for _, existing := range flags {
		if existing == flag {
			return flags
		}
	}
	return append(flags, flag)
}

func classificationForImprovementItem(item types.ImprovementItem) types.DiscoveryClassification {
	switch item.Bucket {
	case types.BucketMandatoryCorrection:
		if item.EpistemicTier == types.EpistemicConfirmed {
			return types.DiscoveryConfirmedDefect
		}
		return types.DiscoveryRequiredOmission
	case types.BucketSpeculativeIdea:
		return types.DiscoverySpeculativeFutureIdea
	default:
		if item.EpistemicTier == types.EpistemicConfirmed || item.EpistemicTier == types.EpistemicStronglySupported {
			return types.DiscoveryStronglySupportedOpportunity
		}
		return types.DiscoveryInferredOpportunity
	}
}
