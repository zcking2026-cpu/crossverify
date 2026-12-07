package intel

import (
	"fmt"
	"slices"
	"strings"

	"crossverify/internal/roles"
	"crossverify/internal/types"
)

const (
	AutonomyModeAdvisory      = "advisory"
	AutonomyModeCollaborative = "collaborative"
	AutonomyModeAutonomous    = "autonomous"
)

const (
	UnderstandingFocused  = "focused"
	UnderstandingStandard = "standard"
	UnderstandingDeep     = "deep"
)

const (
	DiscoveryModeNone          = "none"
	DiscoveryModeFocused       = "focused"
	DiscoveryModeLightweight   = "lightweight"
	DiscoveryModeStandard      = "standard"
	DiscoveryModeDeep          = "deep"
	DiscoveryModeComprehensive = "comprehensive"
)

// WorkflowPlanInput carries caller and operator inputs for deriving an EffectiveWorkflowPlan.
type WorkflowPlanInput struct {
	AuditType             types.AuditType
	Objective             string
	FocusPaths            []string
	TaskType              types.TaskType
	WorkflowDepth         types.WorkflowDepth
	IncludeDiscovery      *bool
	IncludeImpactAnalysis *bool
	UseKnowledgeGraph     *bool
	AutonomyMode          string
	OperatorAutonomyMode  string
}

type taskPlanDefaults struct {
	understandingDepth            string
	enableDiscovery               bool
	discoveryMode                 string
	discoveryPerspectives         []types.DiscoveryPerspective
	discoveryMaxItems             int
	enableImpact                  bool
	impactMaxDepth                int
	recommendModelReasoning       bool
	recommendMultiModelDiscussion bool
	roles                         []types.ReviewerRoleID
	maxDebateRounds               int
}

var taskMatrix = map[types.TaskType]taskPlanDefaults{
	types.TaskBugFix: {
		understandingDepth: UnderstandingFocused,
		enableDiscovery:    true,
		discoveryMode:      DiscoveryModeFocused,
		discoveryPerspectives: []types.DiscoveryPerspective{
			types.PerspectiveReliability,
			types.PerspectiveCodeQuality,
			types.PerspectiveFunctionalCompleteness,
		},
		discoveryMaxItems:             5,
		enableImpact:                  true,
		impactMaxDepth:                2,
		recommendModelReasoning:       false,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleCorrectness, roles.RoleTesting},
		maxDebateRounds:               2,
	},
	types.TaskFeatureImplementation: {
		understandingDepth: UnderstandingStandard,
		enableDiscovery:    true,
		discoveryMode:      DiscoveryModeLightweight,
		discoveryPerspectives: []types.DiscoveryPerspective{
			types.PerspectiveFunctionalCompleteness,
			types.PerspectiveReliability,
			types.PerspectiveUserExperience,
			types.PerspectiveCodeQuality,
		},
		discoveryMaxItems:             8,
		enableImpact:                  true,
		impactMaxDepth:                3,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleFunctionalCompleteness, roles.RoleCorrectness, roles.RoleTesting},
		maxDebateRounds:               3,
	},
	types.TaskFeatureExtension: {
		understandingDepth: UnderstandingStandard,
		enableDiscovery:    true,
		discoveryMode:      DiscoveryModeDeep,
		discoveryPerspectives: []types.DiscoveryPerspective{
			types.PerspectiveFunctionalCompleteness,
			types.PerspectiveUserExperience,
			types.PerspectiveProductOpportunities,
			types.PerspectiveCompatibility,
			types.PerspectiveReliability,
		},
		discoveryMaxItems:             15,
		enableImpact:                  true,
		impactMaxDepth:                3,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleFunctionalCompleteness, roles.RoleArchitecture, roles.RoleUXWorkflow},
		maxDebateRounds:               3,
	},
	types.TaskRequirementAnalysis: {
		understandingDepth: UnderstandingDeep,
		enableDiscovery:    true,
		discoveryMode:      DiscoveryModeDeep,
		discoveryPerspectives: []types.DiscoveryPerspective{
			types.PerspectiveFunctionalCompleteness,
			types.PerspectiveUserExperience,
			types.PerspectiveProductOpportunities,
			types.PerspectiveCompatibility,
		},
		discoveryMaxItems:             20,
		enableImpact:                  false,
		impactMaxDepth:                3,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: true,
		roles:                         []types.ReviewerRoleID{roles.RoleFunctionalCompleteness, roles.RoleUXWorkflow},
		maxDebateRounds:               4,
	},
	types.TaskArchitectureReview: {
		understandingDepth:            UnderstandingDeep,
		enableDiscovery:               true,
		discoveryMode:                 DiscoveryModeDeep,
		discoveryMaxItems:             20,
		enableImpact:                  true,
		impactMaxDepth:                5,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: true,
		roles:                         []types.ReviewerRoleID{roles.RoleArchitecture, roles.RoleReliability, roles.RoleMaintainability},
		maxDebateRounds:               5,
	},
	types.TaskRefactoring: {
		understandingDepth: UnderstandingStandard,
		enableDiscovery:    true,
		discoveryMode:      DiscoveryModeLightweight,
		discoveryPerspectives: []types.DiscoveryPerspective{
			types.PerspectiveArchitecture,
			types.PerspectiveMaintainability,
			types.PerspectiveCompatibility,
			types.PerspectiveCodeQuality,
		},
		discoveryMaxItems:             8,
		enableImpact:                  true,
		impactMaxDepth:                3,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleArchitecture, roles.RoleMaintainability, roles.RoleCorrectness},
		maxDebateRounds:               3,
	},
	types.TaskPerformanceOptimization: {
		understandingDepth: UnderstandingFocused,
		enableDiscovery:    true,
		discoveryMode:      DiscoveryModeFocused,
		discoveryPerspectives: []types.DiscoveryPerspective{
			types.PerspectivePerformance,
			types.PerspectiveReliability,
		},
		discoveryMaxItems:             5,
		enableImpact:                  true,
		impactMaxDepth:                2,
		recommendModelReasoning:       false,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RolePerformance, roles.RoleReliability},
		maxDebateRounds:               3,
	},
	types.TaskCodeMaintenance: {
		understandingDepth:            UnderstandingFocused,
		enableDiscovery:               false,
		discoveryMode:                 DiscoveryModeNone,
		enableImpact:                  false,
		impactMaxDepth:                2,
		recommendModelReasoning:       false,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleMaintainability, roles.RoleCorrectness},
		maxDebateRounds:               2,
	},
	types.TaskTestImprovement: {
		understandingDepth:            UnderstandingFocused,
		enableDiscovery:               false,
		discoveryMode:                 DiscoveryModeNone,
		enableImpact:                  false,
		impactMaxDepth:                2,
		recommendModelReasoning:       false,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleTesting, roles.RoleCorrectness},
		maxDebateRounds:               2,
	},
	types.TaskDocumentation: {
		understandingDepth:            UnderstandingFocused,
		enableDiscovery:               false,
		discoveryMode:                 DiscoveryModeNone,
		enableImpact:                  false,
		impactMaxDepth:                1,
		recommendModelReasoning:       false,
		recommendMultiModelDiscussion: false,
		roles:                         []types.ReviewerRoleID{roles.RoleUXWorkflow, roles.RoleFunctionalCompleteness},
		maxDebateRounds:               1,
	},
	types.TaskTechnicalResearch: {
		understandingDepth:            UnderstandingDeep,
		enableDiscovery:               true,
		discoveryMode:                 DiscoveryModeDeep,
		discoveryMaxItems:             20,
		enableImpact:                  false,
		impactMaxDepth:                4,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: true,
		roles:                         []types.ReviewerRoleID{roles.RoleArchitecture, roles.RoleAdversarialChallenger},
		maxDebateRounds:               4,
	},
	types.TaskProductImprovement: {
		understandingDepth:            UnderstandingDeep,
		enableDiscovery:               true,
		discoveryMode:                 DiscoveryModeComprehensive,
		discoveryMaxItems:             25,
		enableImpact:                  true,
		impactMaxDepth:                4,
		recommendModelReasoning:       true,
		recommendMultiModelDiscussion: true,
		roles:                         []types.ReviewerRoleID{roles.RoleFunctionalCompleteness, roles.RoleUXWorkflow, roles.RoleArchitecture},
		maxDebateRounds:               4,
	},
}

// ValidateTaskType validates an optional TaskType (empty string is accepted as unset).
func ValidateTaskType(tt types.TaskType) error {
	if tt == "" {
		return nil
	}
	if tt.IsValid() {
		return nil
	}
	all := types.AllTaskTypes()
	names := make([]string, len(all))
	for i, item := range all {
		names[i] = string(item)
	}
	return fmt.Errorf("invalid task_type %q (allowed: %s)", tt, strings.Join(names, ", "))
}

// ValidateWorkflowDepth validates an optional WorkflowDepth (empty string is accepted as unset).
func ValidateWorkflowDepth(d types.WorkflowDepth) error {
	if d == "" {
		return nil
	}
	if d.IsValid() {
		return nil
	}
	all := types.AllWorkflowDepths()
	names := make([]string, len(all))
	for i, item := range all {
		names[i] = string(item)
	}
	return fmt.Errorf("invalid workflow_depth %q (allowed: %s)", d, strings.Join(names, ", "))
}

func autonomyRank(raw string) (string, int, error) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case AutonomyModeAdvisory:
		return AutonomyModeAdvisory, 0, nil
	case AutonomyModeCollaborative:
		return AutonomyModeCollaborative, 1, nil
	case AutonomyModeAutonomous:
		return AutonomyModeAutonomous, 2, nil
	default:
		return "", -1, fmt.Errorf("invalid autonomy mode %q (allowed: %s, %s, %s)",
			raw, AutonomyModeAdvisory, AutonomyModeCollaborative, AutonomyModeAutonomous)
	}
}

// TightenAutonomyMode validates operatorMode (defaulting to "collaborative" when empty)
// and requestedMode, enforcing strict monotonicity:
// advisory (0) < collaborative (1) < autonomous (2).
// It returns min(operatorMode, requestedMode) when requestedMode is non-empty and NEVER escalates.
func TightenAutonomyMode(operatorMode, requestedMode string) (string, error) {
	opRaw := strings.TrimSpace(operatorMode)
	if opRaw == "" {
		opRaw = AutonomyModeCollaborative
	}
	opMode, opRank, err := autonomyRank(opRaw)
	if err != nil {
		return "", fmt.Errorf("operator %w", err)
	}

	reqRaw := strings.TrimSpace(requestedMode)
	if reqRaw == "" {
		return opMode, nil
	}
	reqMode, reqRank, err := autonomyRank(reqRaw)
	if err != nil {
		return "", fmt.Errorf("requested %w", err)
	}

	if reqRank < opRank {
		return reqMode, nil
	}
	return opMode, nil
}

type taskRule struct {
	taskType types.TaskType
	phrases  []weightedPhrase
}

type weightedPhrase struct {
	phrase string
	weight int
}

// Deterministic keyword rules ordered for stable tie-breaking.
var classifyRules = []taskRule{
	{
		taskType: types.TaskBugFix,
		phrases: []weightedPhrase{
			{"bug fix", 5},
			{"bugfix", 5},
			{"hotfix", 5},
			{"nil pointer", 4},
			{"race condition", 4},
			{"data race", 4},
			{"deadlock", 4},
			{"regression", 4},
			{"root cause", 3},
			{"crash", 3},
			{"panic", 3},
			{"defect", 3},
			{"broken", 3},
			{"bug", 3},
			{"fix", 2},
		},
	},
	{
		taskType: types.TaskTestImprovement,
		phrases: []weightedPhrase{
			{"test coverage", 6},
			{"unit test", 5},
			{"unit tests", 5},
			{"integration test", 5},
			{"integration tests", 5},
			{"flaky test", 6},
			{"flaky tests", 6},
			{"regression test", 5},
			{"regression tests", 5},
			{"fuzz test", 5},
			{"test suite", 5},
			{"test harness", 5},
			{"improve test", 5},
			{"improve tests", 5},
			{"add test", 4},
			{"add tests", 4},
			{"testing", 2},
		},
	},
	{
		taskType: types.TaskDocumentation,
		phrases: []weightedPhrase{
			{"documentation", 6},
			{"api doc", 5},
			{"api docs", 5},
			{"readme", 5},
			{"changelog", 5},
			{"runbook", 5},
			{"docstring", 5},
			{"docstrings", 5},
			{"user guide", 5},
			{"markdown", 4},
			{"docs", 4},
			{"document", 3},
			{"comments", 2},
		},
	},
	{
		taskType: types.TaskPerformanceOptimization,
		phrases: []weightedPhrase{
			{"performance optimization", 7},
			{"optimize performance", 7},
			{"memory leak", 5},
			{"hot path", 5},
			{"bottleneck", 5},
			{"throughput", 5},
			{"latency", 5},
			{"allocations", 4},
			{"allocation", 4},
			{"profiling", 4},
			{"benchmark", 4},
			{"performance", 4},
			{"optimize", 3},
			{"speedup", 4},
			{"slow", 2},
		},
	},
	{
		taskType: types.TaskRefactoring,
		phrases: []weightedPhrase{
			{"refactor", 6},
			{"refactoring", 6},
			{"restructure", 5},
			{"restructuring", 5},
			{"decouple", 5},
			{"modularize", 5},
			{"decompose", 4},
			{"split module", 5},
			{"reorganize", 4},
			{"simplify architecture", 4},
			{"extract", 2},
		},
	},
	{
		taskType: types.TaskCodeMaintenance,
		phrases: []weightedPhrase{
			{"code maintenance", 7},
			{"maintenance", 5},
			{"housekeeping", 5},
			{"dead code", 5},
			{"technical debt", 5},
			{"tech debt", 5},
			{"upgrade dependencies", 5},
			{"upgrade dependency", 5},
			{"dependency update", 5},
			{"bump version", 5},
			{"deprecate", 4},
			{"cleanup", 4},
			{"clean up", 4},
			{"chore", 4},
			{"tidy", 4},
			{"lint", 3},
		},
	},
	{
		taskType: types.TaskRequirementAnalysis,
		phrases: []weightedPhrase{
			{"requirement analysis", 7},
			{"requirements analysis", 7},
			{"acceptance criteria", 6},
			{"functional requirements", 6},
			{"functional analysis", 6},
			{"business rules", 5},
			{"business rule", 5},
			{"user story", 5},
			{"user stories", 5},
			{"gap analysis", 5},
			{"specification", 4},
			{"requirements", 4},
			{"requirement", 4},
			{"prd", 4},
		},
	},
	{
		taskType: types.TaskArchitectureReview,
		phrases: []weightedPhrase{
			{"architecture review", 7},
			{"architectural review", 7},
			{"system design", 6},
			{"design review", 6},
			{"module boundaries", 5},
			{"module boundary", 5},
			{"option selection", 5},
			{"architecture", 5},
			{"architectural", 5},
			{"trade off", 4},
			{"tradeoff", 4},
			{"adr", 4},
			{"topology", 4},
			{"schema design", 4},
		},
	},
	{
		taskType: types.TaskTechnicalResearch,
		phrases: []weightedPhrase{
			{"technical research", 7},
			{"proof of concept", 6},
			{"feasibility", 5},
			{"investigate", 5},
			{"investigation", 5},
			{"research", 5},
			{"prototype", 4},
			{"spike", 4},
			{"poc", 4},
			{"evaluate", 3},
			{"explore", 3},
			{"survey", 3},
		},
	},
	{
		taskType: types.TaskProductImprovement,
		phrases: []weightedPhrase{
			{"product improvement", 7},
			{"product opportunity", 6},
			{"product opportunities", 6},
			{"user experience", 6},
			{"workflow ergonomics", 6},
			{"customer journey", 5},
			{"discoverability", 5},
			{"onboarding", 5},
			{"usability", 5},
			{"ergonomics", 5},
			{"ux", 4},
			{"user workflow", 4},
		},
	},
	{
		taskType: types.TaskFeatureExtension,
		phrases: []weightedPhrase{
			{"feature extension", 7},
			{"extend feature", 6},
			{"add support for", 6},
			{"support additional", 5},
			{"enhancement", 5},
			{"enhance", 4},
			{"extend", 4},
			{"augment", 4},
			{"add option", 4},
			{"add flag", 4},
			{"expand", 3},
		},
	},
	{
		taskType: types.TaskFeatureImplementation,
		phrases: []weightedPhrase{
			{"feature implementation", 7},
			{"new feature", 6},
			{"add feature", 5},
			{"build feature", 5},
			{"implement", 4},
			{"implementation", 4},
			{"scaffold", 4},
			{"introduce", 3},
			{"create", 2},
			{"build", 2},
		},
	},
}

func normalizeObjectiveText(objective string) string {
	low := strings.ToLower(strings.TrimSpace(objective))
	if low == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(low) + 2)
	b.WriteByte(' ')
	prevSpace := true
	for i := 0; i < len(low); i++ {
		c := low[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteByte(c)
			prevSpace = false
		} else if !prevSpace {
			b.WriteByte(' ')
			prevSpace = true
		}
	}
	if !prevSpace {
		b.WriteByte(' ')
	}
	return b.String()
}

func isDocFocusPath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if low == "" {
		return false
	}
	if strings.HasPrefix(low, "docs/") || strings.Contains(low, "/docs/") {
		return true
	}
	for _, ext := range []string{".md", ".markdown", ".rst", ".adoc", ".txt"} {
		if strings.HasSuffix(low, ext) {
			return true
		}
	}
	base := low
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	return strings.HasPrefix(base, "readme") || strings.HasPrefix(base, "changelog")
}

func isTestFocusPath(p string) bool {
	low := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	if low == "" {
		return false
	}
	base := low
	if idx := strings.LastIndex(base, "/"); idx >= 0 {
		base = base[idx+1:]
	}
	if strings.HasPrefix(low, "tests/") || strings.Contains(low, "/tests/") || strings.Contains(low, "/__tests__/") {
		return true
	}
	if strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py") {
		return true
	}
	if strings.Contains(base, "_test.") || strings.Contains(base, ".test.") || strings.Contains(base, ".spec.") || strings.Contains(base, "_spec.") {
		return true
	}
	return false
}

// ClassifyTask deterministically maps an objective, auditType, and focusPaths onto one
// of the 12 TaskType classes.
func ClassifyTask(objective string, auditType types.AuditType, focusPaths []string) types.TaskType {
	normText := normalizeObjectiveText(objective)

	bestType := types.TaskType("")
	bestScore := 0

	allDocs := len(focusPaths) > 0
	allTests := len(focusPaths) > 0
	hasNonEmptyPath := false
	for _, fp := range focusPaths {
		if strings.TrimSpace(fp) == "" {
			continue
		}
		hasNonEmptyPath = true
		if !isDocFocusPath(fp) {
			allDocs = false
		}
		if !isTestFocusPath(fp) {
			allTests = false
		}
	}
	if !hasNonEmptyPath {
		allDocs = false
		allTests = false
	}

	if normText != "" {
		for _, rule := range classifyRules {
			score := 0
			for _, wp := range rule.phrases {
				needle := " " + wp.phrase + " "
				if strings.Contains(normText, needle) {
					score += wp.weight
				}
			}
			if rule.taskType == types.TaskDocumentation && allDocs {
				score += 2
			}
			if rule.taskType == types.TaskTestImprovement && allTests {
				score += 2
			}
			if score > bestScore {
				bestScore = score
				bestType = rule.taskType
			}
		}
	}

	if bestScore > 0 {
		return bestType
	}

	if allDocs {
		return types.TaskDocumentation
	}
	if allTests {
		return types.TaskTestImprovement
	}

	switch auditType {
	case types.AuditCodeDelivery:
		return types.TaskFeatureImplementation
	case types.AuditDesignOrPlan, types.AuditOptionSelection:
		return types.TaskArchitectureReview
	case types.AuditGeneralArtifact:
		return types.TaskCodeMaintenance
	default:
		return types.TaskCodeMaintenance
	}
}

func roleStrings(ids []types.ReviewerRoleID) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

func perspectiveStrings(ids []types.DiscoveryPerspective) []string {
	if len(ids) == 0 {
		return nil
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = string(id)
	}
	return out
}

// PlanWorkflow computes a deterministic EffectiveWorkflowPlan from the 12-class adaptive matrix,
// depth modifiers, explicit tri-state boolean overrides, and monotonic autonomy tightening.
func PlanWorkflow(in WorkflowPlanInput) (types.EffectiveWorkflowPlan, error) {
	if err := ValidateTaskType(in.TaskType); err != nil {
		return types.EffectiveWorkflowPlan{}, err
	}
	if err := ValidateWorkflowDepth(in.WorkflowDepth); err != nil {
		return types.EffectiveWorkflowPlan{}, err
	}
	effectiveAutonomy, err := TightenAutonomyMode(in.OperatorAutonomyMode, in.AutonomyMode)
	if err != nil {
		return types.EffectiveWorkflowPlan{}, err
	}

	taskType := in.TaskType
	taskSource := "explicit"
	if taskType == "" {
		taskType = ClassifyTask(in.Objective, in.AuditType, in.FocusPaths)
		taskSource = "classified"
	}

	depth := in.WorkflowDepth
	if depth == "" {
		depth = types.WorkflowDepthStandard
	}

	base, ok := taskMatrix[taskType]
	if !ok {
		return types.EffectiveWorkflowPlan{}, fmt.Errorf("no workflow defaults registered for task_type %q", taskType)
	}

	plan := types.EffectiveWorkflowPlan{
		PlanVersion:                   types.CurrentWorkflowPlanVersion,
		TaskType:                      taskType,
		Depth:                         depth,
		AuditType:                     in.AuditType,
		UnderstandingDepth:            base.understandingDepth,
		ReasoningDepth:                base.understandingDepth,
		EnableDiscovery:               base.enableDiscovery,
		DiscoveryMode:                 base.discoveryMode,
		DiscoveryPerspectives:         perspectiveStrings(base.discoveryPerspectives),
		DiscoveryMaxItems:             base.discoveryMaxItems,
		EnableImpactAnalysis:          base.enableImpact,
		ImpactMaxDepth:                base.impactMaxDepth,
		RecommendModelReasoning:       base.recommendModelReasoning,
		RecommendMultiModelDiscussion: base.recommendMultiModelDiscussion,
		RecommendedRoles:              roleStrings(base.roles),
		SuggestedMaxDebateRounds:      base.maxDebateRounds,
		UseKnowledgeGraph:             true,
		EffectiveAutonomyMode:         effectiveAutonomy,
	}

	switch depth {
	case types.WorkflowDepthFast:
		plan.UnderstandingDepth = UnderstandingFocused
		plan.ReasoningDepth = UnderstandingFocused
		plan.EnableDiscovery = false
		plan.DiscoveryMode = DiscoveryModeNone
		plan.DiscoveryPerspectives = nil
		plan.DiscoveryMaxItems = 0
		if plan.ImpactMaxDepth == 0 || plan.ImpactMaxDepth > 2 {
			plan.ImpactMaxDepth = 2
		}
		plan.RecommendModelReasoning = false
		plan.RecommendMultiModelDiscussion = false
		if plan.SuggestedMaxDebateRounds > 2 {
			plan.SuggestedMaxDebateRounds = 2
		}
	case types.WorkflowDepthStandard:
		// Use matrix defaults.
	case types.WorkflowDepthDeep:
		plan.UnderstandingDepth = UnderstandingDeep
		plan.ReasoningDepth = UnderstandingDeep
		plan.EnableDiscovery = true
		if plan.DiscoveryMode != DiscoveryModeComprehensive {
			plan.DiscoveryMode = DiscoveryModeDeep
		}
		plan.DiscoveryPerspectives = nil // all 10 perspectives on deep
		if plan.DiscoveryMaxItems < 20 {
			plan.DiscoveryMaxItems = 20
		}
		plan.EnableImpactAnalysis = true
		if plan.ImpactMaxDepth < 4 {
			plan.ImpactMaxDepth = 4
		}
		plan.RecommendModelReasoning = true
		plan.RecommendMultiModelDiscussion = true
		if plan.SuggestedMaxDebateRounds < 4 {
			plan.SuggestedMaxDebateRounds = 4
		}
		if plan.SuggestedMaxDebateRounds > 5 {
			plan.SuggestedMaxDebateRounds = 5
		}
	}

	var overrides []string
	if in.IncludeDiscovery != nil {
		plan.EnableDiscovery = *in.IncludeDiscovery
		if !plan.EnableDiscovery {
			plan.DiscoveryMode = DiscoveryModeNone
			plan.DiscoveryPerspectives = nil
			plan.DiscoveryMaxItems = 0
		} else if plan.DiscoveryMode == "" || plan.DiscoveryMode == DiscoveryModeNone {
			plan.DiscoveryMode = DiscoveryModeLightweight
			if plan.DiscoveryMaxItems == 0 {
				plan.DiscoveryMaxItems = 8
			}
		}
		overrides = append(overrides, fmt.Sprintf("discovery=%t", *in.IncludeDiscovery))
	}
	if in.IncludeImpactAnalysis != nil {
		plan.EnableImpactAnalysis = *in.IncludeImpactAnalysis
		overrides = append(overrides, fmt.Sprintf("impact=%t", *in.IncludeImpactAnalysis))
	}
	if in.UseKnowledgeGraph != nil {
		plan.UseKnowledgeGraph = *in.UseKnowledgeGraph
		overrides = append(overrides, fmt.Sprintf("knowledge_graph=%t", *in.UseKnowledgeGraph))
	}

	plan.RecommendedRoles = slices.Clone(plan.RecommendedRoles)
	plan.DiscoveryPerspectives = slices.Clone(plan.DiscoveryPerspectives)
	if len(overrides) > 0 {
		plan.Rationale = fmt.Sprintf("task_type=%s (%s), depth=%s, reasoning=%s, discovery=%s, overrides=[%s], autonomy=%s",
			plan.TaskType, taskSource, plan.Depth, plan.ReasoningDepth, plan.DiscoveryMode, strings.Join(overrides, ", "), plan.EffectiveAutonomyMode)
	} else {
		plan.Rationale = fmt.Sprintf("task_type=%s (%s), depth=%s, reasoning=%s, discovery=%s, autonomy=%s",
			plan.TaskType, taskSource, plan.Depth, plan.ReasoningDepth, plan.DiscoveryMode, plan.EffectiveAutonomyMode)
	}

	return plan, nil
}

// AdaptiveProjectReasoningDepth resolves the bounded reasoning depth (fast|standard|deep)
// for verify_project calls from an EffectiveWorkflowPlan unless explicitly overridden.
// Trivial/focused tasks map to fast (single lightweight pass if use_model=true),
// feature implementation/extension map to standard, and architecture/product tasks map to deep.
func AdaptiveProjectReasoningDepth(plan types.EffectiveWorkflowPlan, explicit types.WorkflowDepth) types.WorkflowDepth {
	if explicit != "" && explicit.IsValid() {
		return explicit
	}
	if plan.RecommendMultiModelDiscussion || plan.ReasoningDepth == UnderstandingDeep {
		return types.WorkflowDepthDeep
	}
	if plan.RecommendModelReasoning || plan.ReasoningDepth == UnderstandingStandard {
		return types.WorkflowDepthStandard
	}
	return types.WorkflowDepthFast
}

// ProjectReasoningPolicyInput carries all request, workflow-plan, and config inputs needed
// to make a single deterministic reasoning execution decision shared by MCP, CLI, and Go callers.
type ProjectReasoningPolicyInput struct {
	UseModel              bool
	UseModelExplicitFalse bool
	DisableModel          bool
	AdaptiveReasoning     *bool
	ConfigAdaptiveDefault bool
	HasTaskContext        bool
	ExplicitModelsCount   int
	ExplicitDepth         types.WorkflowDepth
	MaxModelCalls         int
	HighBlastRadius       bool
	Plan                  *types.EffectiveWorkflowPlan
}

// ProjectReasoningPolicy describes the resolved reasoning execution plan for a verify_project request.
type ProjectReasoningPolicy struct {
	ShouldUseModel  bool
	TriggerMode     string // explicit_model | adaptive | static_only
	AllowDegrade    bool
	SkipReason      string
	TargetCount     int
	AllowRebuttal   bool
	MaxTurnsPerCall int
	EffectiveDepth  types.WorkflowDepth
	MaxModelCalls   int
	PrimarySlots    int
	RebuttalSlots   int
	RetryMargin     int
}

// ResolveProjectReasoningPolicy is the single shared precedence resolver for project model reasoning:
//  1. Hard opt-out (disable_model, explicit use_model=false, or adaptive_reasoning=false without use_model=true) -> $0 static_only.
//  2. Explicit use_model=true -> explicit_model (fail-closed on policy/egress/budget).
//  3. Explicit adaptive_reasoning=true (or operator config defaults.adaptive_project_reasoning=true when unset)
//     -> task-adaptive escalation with graceful degradation to static_only_degraded when providers are unavailable.
//  4. Legacy default -> $0 static_only (preserves backward compatibility for legacy callers).
func ResolveProjectReasoningPolicy(in ProjectReasoningPolicyInput) ProjectReasoningPolicy {
	out := ProjectReasoningPolicy{
		TriggerMode:   "static_only",
		MaxModelCalls: in.MaxModelCalls,
	}

	// 1. Hard opt-out unconditionally wins (contradictory disable_model + use_model is rejected by request validation).
	if in.DisableModel || in.UseModelExplicitFalse || (in.AdaptiveReasoning != nil && !*in.AdaptiveReasoning && !in.UseModel) {
		out.SkipReason = "disabled_by_caller"
		return out
	}

	// Determine effective reasoning depth.
	depth := in.ExplicitDepth
	if depth == "" && in.Plan != nil {
		depth = AdaptiveProjectReasoningDepth(*in.Plan, "")
	}
	if depth == "" {
		depth = types.WorkflowDepthStandard
	}
	out.EffectiveDepth = depth

	applyModelPlan := func(triggerMode string, allowDegrade bool) ProjectReasoningPolicy {
		out.ShouldUseModel = true
		out.TriggerMode = triggerMode
		out.AllowDegrade = allowDegrade

		wantMulti := depth == types.WorkflowDepthDeep || in.ExplicitModelsCount >= 2
		highBlastUpgrade := false
		if in.Plan != nil {
			if in.Plan.RecommendMultiModelDiscussion {
				wantMulti = true
			}
			// Feature extension / refactoring escalates to multi-model when blast radius is high.
			if in.HighBlastRadius && (in.Plan.TaskType == types.TaskFeatureExtension || in.Plan.TaskType == types.TaskRefactoring) {
				wantMulti = true
				highBlastUpgrade = true
			}
		}

		targetCount := 1
		if wantMulti {
			targetCount = 2
		}
		allowRebuttal := targetCount >= 2
		maxTurns := 2
		if depth == types.WorkflowDepthFast || (in.Plan != nil && in.Plan.TaskType == types.TaskFeatureImplementation && !wantMulti) {
			maxTurns = 1
		}

		primarySlots := targetCount
		rebuttalSlots := 0
		if allowRebuttal {
			rebuttalSlots = 1
		}
		retryMargin := 0
		maxModelCalls := in.MaxModelCalls

		switch {
		case in.MaxModelCalls == 1:
			targetCount = 1
			allowRebuttal = false
			maxTurns = 1
			primarySlots = 1
			rebuttalSlots = 0
			retryMargin = 0
		case in.MaxModelCalls == 2:
			allowRebuttal = false
			maxTurns = 1
			rebuttalSlots = 0
			if wantMulti {
				targetCount = 2
				primarySlots = 2
				retryMargin = 0
			} else {
				targetCount = 1
				primarySlots = 1
				retryMargin = 1
			}
		case in.MaxModelCalls == 3:
			if wantMulti {
				targetCount = 2
				allowRebuttal = true
				maxTurns = 1
				primarySlots = 2
				rebuttalSlots = 1
				retryMargin = 0
			} else {
				targetCount = 1
				allowRebuttal = false
				primarySlots = 1
				rebuttalSlots = 0
				retryMargin = 2
			}
		case in.MaxModelCalls >= 4:
			if wantMulti {
				targetCount = 2
				allowRebuttal = true
				primarySlots = 2
				rebuttalSlots = 1
				retryMargin = in.MaxModelCalls - 3
			} else {
				targetCount = 1
				allowRebuttal = false
				primarySlots = 1
				rebuttalSlots = 0
				retryMargin = in.MaxModelCalls - 1
			}
		case triggerMode == "adaptive":
			// Bounded adaptive default call ceilings when caller omitted max_model_calls:
			//  - moderate single-model: Primary=1, Rebuttal=0, RetryMargin=1, MaxModelCalls=2
			//  - high-blast standard escalation: Primary=2, Rebuttal=1, RetryMargin=0, MaxModelCalls=3
			//  - deep / architecture / product / 2+ explicit models: Primary=2, Rebuttal=1, RetryMargin=1, MaxModelCalls=4
			if !wantMulti {
				targetCount = 1
				allowRebuttal = false
				primarySlots = 1
				rebuttalSlots = 0
				retryMargin = 1
				maxModelCalls = 2
			} else if highBlastUpgrade && depth != types.WorkflowDepthDeep && (in.Plan == nil || !in.Plan.RecommendMultiModelDiscussion) && in.ExplicitModelsCount < 2 {
				targetCount = 2
				allowRebuttal = true
				maxTurns = 1
				primarySlots = 2
				rebuttalSlots = 1
				retryMargin = 0
				maxModelCalls = 3
			} else {
				targetCount = 2
				allowRebuttal = true
				maxTurns = 2
				primarySlots = 2
				rebuttalSlots = 1
				retryMargin = 1
				maxModelCalls = 4
			}
		}

		out.TargetCount = targetCount
		out.AllowRebuttal = allowRebuttal
		out.MaxTurnsPerCall = maxTurns
		out.MaxModelCalls = maxModelCalls
		out.PrimarySlots = primarySlots
		out.RebuttalSlots = rebuttalSlots
		out.RetryMargin = retryMargin
		return out
	}

	// 2. Explicit use_model=true preserves existing fail-closed behavior.
	if in.UseModel {
		return applyModelPlan("explicit_model", false)
	}

	// 3. Adaptive reasoning enabled via explicit request flag or operator config default.
	adaptiveEnabled := (in.AdaptiveReasoning != nil && *in.AdaptiveReasoning) ||
		(in.AdaptiveReasoning == nil && in.ConfigAdaptiveDefault)
	if !adaptiveEnabled {
		out.SkipReason = "legacy_static_default"
		return out
	}

	if !in.HasTaskContext || in.Plan == nil {
		out.SkipReason = "no_task_context"
		return out
	}
	lowBlastRefactoring := in.Plan.TaskType == types.TaskRefactoring && !in.HighBlastRadius
	if (!in.Plan.RecommendModelReasoning || lowBlastRefactoring) && in.ExplicitDepth != types.WorkflowDepthDeep {
		out.SkipReason = "task_type_static_sufficient"
		return out
	}
	return applyModelPlan("adaptive", true)
}

// TaskReasoningFocusGuidance returns task-tailored prompt instructions for tool-free
// engineering reasoning so model analysis adapts cleanly to task complexity.
func TaskReasoningFocusGuidance(taskType types.TaskType, depth types.WorkflowDepth) string {
	switch taskType {
	case types.TaskBugFix:
		return "TASK FOCUS (BUG_FIX / focused): Prioritize root-cause analysis, adjacent edge-case defects in the same call path, and direct regression risks. Keep output concise and avoid speculative feature expansion."
	case types.TaskFeatureImplementation:
		return "TASK FOCUS (FEATURE_IMPLEMENTATION / standard): Prioritize missing functional workflows, boundary/error-handling omissions, API contract gaps, and immediate integration risks."
	case types.TaskFeatureExtension:
		return "TASK FOCUS (FEATURE_EXTENSION / exploratory): Prioritize overlooked requirement extensions, user-experience friction, backward compatibility with existing workflows, and state-transition edge cases."
	case types.TaskArchitectureReview:
		return "TASK FOCUS (ARCHITECTURE_REVIEW / deep): Prioritize system-level invariants, cross-module coupling, boundary violations, extensibility bottlenecks, failure recovery, and concrete architectural tradeoffs."
	case types.TaskProductImprovement:
		return "TASK FOCUS (PRODUCT_IMPROVEMENT / comprehensive): Prioritize high-value product opportunities, competing alternative solutions, workflow simplification, and user-facing usability gaps ranked by practical ROI."
	case types.TaskRefactoring:
		return "TASK FOCUS (REFACTORING / standard): Prioritize structural simplification, behavior preservation, interface stability, and test-coverage gaps."
	case types.TaskPerformanceOptimization:
		return "TASK FOCUS (PERFORMANCE_OPTIMIZATION / focused): Prioritize hot-path complexity, memory/I/O bottlenecks, and measurable correctness regressions."
	case types.TaskCodeMaintenance, types.TaskTestImprovement, types.TaskDocumentation:
		return fmt.Sprintf("TASK FOCUS (%s / focused): Keep analysis tightly scoped to direct correctness, maintainability, or test/documentation gaps without speculative architectural churn.", taskType)
	default:
		if depth == types.WorkflowDepthDeep {
			return "TASK FOCUS (deep): Perform system-level architectural, cross-module, and forward-looking tradeoff analysis grounded strictly in indexed workspace files."
		}
		if depth == types.WorkflowDepthFast {
			return "TASK FOCUS (fast): Keep analysis concise, focused on high-confidence defects and immediate regressions."
		}
		return "TASK FOCUS (standard): Balance functional completeness, reliability, maintainability, and practical engineering ROI."
	}
}

// LegacyDefaultWorkflowPlan returns the deterministic legacy fallback plan when adaptive
// workflow planning is not active (PlanVersion 0).
func LegacyDefaultWorkflowPlan(auditType types.AuditType, operatorAutonomyMode string) types.EffectiveWorkflowPlan {
	effAutonomy, err := TightenAutonomyMode(operatorAutonomyMode, "")
	if err != nil {
		// Fail closed to the most restrictive autonomy mode on malformed operator input.
		effAutonomy = AutonomyModeAdvisory
	}
	return types.EffectiveWorkflowPlan{
		PlanVersion:              0,
		AuditType:                auditType,
		Depth:                    types.WorkflowDepthStandard,
		UnderstandingDepth:       UnderstandingStandard,
		EnableDiscovery:          false,
		EnableImpactAnalysis:     false,
		UseKnowledgeGraph:        false,
		SuggestedMaxDebateRounds: 5,
		EffectiveAutonomyMode:    effAutonomy,
		Rationale:                fmt.Sprintf("legacy default workflow plan (audit_type=%s, autonomy=%s)", auditType, effAutonomy),
	}
}
