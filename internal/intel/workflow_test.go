package intel

import (
	"reflect"
	"strings"
	"testing"

	"crossverify/internal/roles"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func boolPtr(v bool) *bool { return &v }

func TestValidateTaskTypeAndWorkflowDepth(t *testing.T) {
	if err := ValidateTaskType(""); err != nil {
		t.Fatalf("expected empty TaskType valid, got %v", err)
	}
	for _, tt := range types.AllTaskTypes() {
		if err := ValidateTaskType(tt); err != nil {
			t.Fatalf("expected %q valid, got %v", tt, err)
		}
	}
	for _, bad := range []types.TaskType{"bug_fix", "UNKNOWN", "  "} {
		if err := ValidateTaskType(bad); err == nil {
			t.Fatalf("expected ValidateTaskType(%q) to fail", bad)
		}
	}

	if err := ValidateWorkflowDepth(""); err != nil {
		t.Fatalf("expected empty WorkflowDepth valid, got %v", err)
	}
	for _, d := range types.AllWorkflowDepths() {
		if err := ValidateWorkflowDepth(d); err != nil {
			t.Fatalf("expected %q valid, got %v", d, err)
		}
	}
	for _, bad := range []types.WorkflowDepth{"FAST", "turbo", "  "} {
		if err := ValidateWorkflowDepth(bad); err == nil {
			t.Fatalf("expected ValidateWorkflowDepth(%q) to fail", bad)
		}
	}
}

func TestTightenAutonomyModeMonotonicity(t *testing.T) {
	cases := []struct {
		operator  string
		requested string
		want      string
		wantErr   bool
	}{
		// Defaults when operator is empty -> collaborative
		{"", "", "collaborative", false},
		{"", "advisory", "advisory", false},
		{"", "collaborative", "collaborative", false},
		{"", "autonomous", "collaborative", false}, // NEVER escalates above default collaborative

		// Operator = advisory (strictest ceiling)
		{"advisory", "", "advisory", false},
		{"advisory", "advisory", "advisory", false},
		{"advisory", "collaborative", "advisory", false},
		{"advisory", "autonomous", "advisory", false},

		// Operator = collaborative
		{"collaborative", "", "collaborative", false},
		{"collaborative", "advisory", "advisory", false},
		{"collaborative", "collaborative", "collaborative", false},
		{"collaborative", "autonomous", "collaborative", false},

		// Operator = autonomous
		{"autonomous", "", "autonomous", false},
		{"autonomous", "advisory", "advisory", false},
		{"autonomous", "collaborative", "collaborative", false},
		{"autonomous", "autonomous", "autonomous", false},

		// Case/whitespace normalization
		{"  AUTONOMOUS ", " Advisory ", "advisory", false},

		// Errors on unknown modes
		{"bogus", "", "", true},
		{"collaborative", "yolo", "", true},
		{"advisory", "super_autonomous", "", true},
	}

	for _, tc := range cases {
		got, err := TightenAutonomyMode(tc.operator, tc.requested)
		if tc.wantErr {
			if err == nil {
				t.Errorf("TightenAutonomyMode(%q, %q) expected error, got %q", tc.operator, tc.requested, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("TightenAutonomyMode(%q, %q) unexpected error: %v", tc.operator, tc.requested, err)
			continue
		}
		if got != tc.want {
			t.Errorf("TightenAutonomyMode(%q, %q) = %q, want %q", tc.operator, tc.requested, got, tc.want)
		}
	}
}

func TestClassifyTaskCoversAll12ClassesAndFallbacks(t *testing.T) {
	cases := []struct {
		name       string
		objective  string
		auditType  types.AuditType
		focusPaths []string
		want       types.TaskType
	}{
		{"bug_fix", "Fix nil pointer panic and data race in session lock", types.AuditCodeDelivery, nil, types.TaskBugFix},
		{"bug_fix_hyphen", "Apply bug-fix for empty token", types.AuditCodeDelivery, nil, types.TaskBugFix},
		{"feature_impl", "Implement new feature for OAuth2 device flow", types.AuditCodeDelivery, nil, types.TaskFeatureImplementation},
		{"feature_ext", "Extend feature to add support for custom webhook retries", types.AuditCodeDelivery, nil, types.TaskFeatureExtension},
		{"req_analysis", "Perform requirement analysis and verify acceptance criteria", types.AuditDesignOrPlan, nil, types.TaskRequirementAnalysis},
		{"arch_review", "Architecture review of module boundaries and system design", types.AuditDesignOrPlan, nil, types.TaskArchitectureReview},
		{"refactoring", "Refactor orchestrator to decouple persistence and split module", types.AuditCodeDelivery, nil, types.TaskRefactoring},
		{"perf_opt", "Optimize latency, throughput, and reduce allocations on hot path", types.AuditCodeDelivery, nil, types.TaskPerformanceOptimization},
		{"maintenance", "Code maintenance: upgrade dependencies and remove dead code", types.AuditCodeDelivery, nil, types.TaskCodeMaintenance},
		{"test_improve", "Improve test coverage and fix flaky integration tests", types.AuditCodeDelivery, nil, types.TaskTestImprovement},
		{"docs", "Update README and API documentation runbook", types.AuditGeneralArtifact, nil, types.TaskDocumentation},
		{"research", "Technical research spike and proof of concept for graph storage feasibility", types.AuditDesignOrPlan, nil, types.TaskTechnicalResearch},
		{"product", "Product improvement for CLI user experience and workflow ergonomics", types.AuditDesignOrPlan, nil, types.TaskProductImprovement},

		// Path-driven inference when objective is neutral/empty
		{"docs_by_paths", "", types.AuditCodeDelivery, []string{"README.md", "docs/guide.md"}, types.TaskDocumentation},
		{"tests_by_paths", "", types.AuditCodeDelivery, []string{"internal/intel/workflow_test.go", "web/app.test.ts"}, types.TaskTestImprovement},

		// AuditType fallbacks when no keywords or specialized paths match
		{"fallback_code_delivery", "Update billing handler", types.AuditCodeDelivery, []string{"internal/billing/handler.go"}, types.TaskFeatureImplementation},
		{"fallback_design_or_plan", "Plan Q4 rollout", types.AuditDesignOrPlan, nil, types.TaskArchitectureReview},
		{"fallback_option_selection", "Compare storage engines", types.AuditOptionSelection, nil, types.TaskArchitectureReview},
		{"fallback_general_artifact", "Prepare policy checklist", types.AuditGeneralArtifact, nil, types.TaskCodeMaintenance},
	}

	seen := map[types.TaskType]bool{}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := ClassifyTask(tc.objective, tc.auditType, tc.focusPaths)
			if got != tc.want {
				t.Fatalf("ClassifyTask(%q, %q, %v) = %q, want %q", tc.objective, tc.auditType, tc.focusPaths, got, tc.want)
			}
			seen[got] = true
		})
	}
	for _, tt := range types.AllTaskTypes() {
		if !seen[tt] {
			t.Fatalf("ClassifyTask test suite did not cover TaskType %q", tt)
		}
	}
}

func TestPlanWorkflowAll12MatrixDefaults(t *testing.T) {
	expected := []struct {
		taskType        types.TaskType
		depthStr        string
		discovery       bool
		discoveryMode   string
		impact          bool
		modelReasoning  bool
		multiModelDebate bool
		roles           []string
		debateRounds    int
	}{
		{
			types.TaskBugFix, "focused", true, DiscoveryModeFocused, true, false, false,
			[]string{string(roles.RoleCorrectness), string(roles.RoleTesting)}, 2,
		},
		{
			types.TaskFeatureImplementation, "standard", true, DiscoveryModeLightweight, true, true, false,
			[]string{string(roles.RoleFunctionalCompleteness), string(roles.RoleCorrectness), string(roles.RoleTesting)}, 3,
		},
		{
			types.TaskFeatureExtension, "standard", true, DiscoveryModeDeep, true, true, false,
			[]string{string(roles.RoleFunctionalCompleteness), string(roles.RoleArchitecture), string(roles.RoleUXWorkflow)}, 3,
		},
		{
			types.TaskRequirementAnalysis, "deep", true, DiscoveryModeDeep, false, true, true,
			[]string{string(roles.RoleFunctionalCompleteness), string(roles.RoleUXWorkflow)}, 4,
		},
		{
			types.TaskArchitectureReview, "deep", true, DiscoveryModeDeep, true, true, true,
			[]string{string(roles.RoleArchitecture), string(roles.RoleReliability), string(roles.RoleMaintainability)}, 5,
		},
		{
			types.TaskRefactoring, "standard", true, DiscoveryModeLightweight, true, true, false,
			[]string{string(roles.RoleArchitecture), string(roles.RoleMaintainability), string(roles.RoleCorrectness)}, 3,
		},
		{
			types.TaskPerformanceOptimization, "focused", true, DiscoveryModeFocused, true, false, false,
			[]string{string(roles.RolePerformance), string(roles.RoleReliability)}, 3,
		},
		{
			types.TaskCodeMaintenance, "focused", false, DiscoveryModeNone, false, false, false,
			[]string{string(roles.RoleMaintainability), string(roles.RoleCorrectness)}, 2,
		},
		{
			types.TaskTestImprovement, "focused", false, DiscoveryModeNone, false, false, false,
			[]string{string(roles.RoleTesting), string(roles.RoleCorrectness)}, 2,
		},
		{
			types.TaskDocumentation, "focused", false, DiscoveryModeNone, false, false, false,
			[]string{string(roles.RoleUXWorkflow), string(roles.RoleFunctionalCompleteness)}, 1,
		},
		{
			types.TaskTechnicalResearch, "deep", true, DiscoveryModeDeep, false, true, true,
			[]string{string(roles.RoleArchitecture), string(roles.RoleAdversarialChallenger)}, 4,
		},
		{
			types.TaskProductImprovement, "deep", true, DiscoveryModeComprehensive, true, true, true,
			[]string{string(roles.RoleFunctionalCompleteness), string(roles.RoleUXWorkflow), string(roles.RoleArchitecture)}, 4,
		},
	}

	if len(expected) != len(types.AllTaskTypes()) {
		t.Fatalf("expected table size %d != AllTaskTypes %d", len(expected), len(types.AllTaskTypes()))
	}

	for _, exp := range expected {
		t.Run(string(exp.taskType), func(t *testing.T) {
			plan, err := PlanWorkflow(WorkflowPlanInput{
				AuditType:            types.AuditCodeDelivery,
				TaskType:             exp.taskType,
				OperatorAutonomyMode: "collaborative",
			})
			if err != nil {
				t.Fatalf("PlanWorkflow(%s): %v", exp.taskType, err)
			}
			if plan.PlanVersion != types.CurrentWorkflowPlanVersion {
				t.Errorf("PlanVersion = %d, want %d", plan.PlanVersion, types.CurrentWorkflowPlanVersion)
			}
			if plan.TaskType != exp.taskType {
				t.Errorf("TaskType = %q, want %q", plan.TaskType, exp.taskType)
			}
			if plan.Depth != types.WorkflowDepthStandard {
				t.Errorf("Depth = %q, want %q", plan.Depth, types.WorkflowDepthStandard)
			}
			if plan.UnderstandingDepth != exp.depthStr {
				t.Errorf("UnderstandingDepth = %q, want %q", plan.UnderstandingDepth, exp.depthStr)
			}
			if plan.EnableDiscovery != exp.discovery {
				t.Errorf("EnableDiscovery = %v, want %v", plan.EnableDiscovery, exp.discovery)
			}
			if plan.DiscoveryMode != exp.discoveryMode {
				t.Errorf("DiscoveryMode = %q, want %q", plan.DiscoveryMode, exp.discoveryMode)
			}
			if plan.ReasoningDepth != exp.depthStr {
				t.Errorf("ReasoningDepth = %q, want %q", plan.ReasoningDepth, exp.depthStr)
			}
			if plan.RecommendModelReasoning != exp.modelReasoning {
				t.Errorf("RecommendModelReasoning = %v, want %v", plan.RecommendModelReasoning, exp.modelReasoning)
			}
			if plan.RecommendMultiModelDiscussion != exp.multiModelDebate {
				t.Errorf("RecommendMultiModelDiscussion = %v, want %v", plan.RecommendMultiModelDiscussion, exp.multiModelDebate)
			}
			if plan.EnableImpactAnalysis != exp.impact {
				t.Errorf("EnableImpactAnalysis = %v, want %v", plan.EnableImpactAnalysis, exp.impact)
			}
			if !reflect.DeepEqual(plan.RecommendedRoles, exp.roles) {
				t.Errorf("RecommendedRoles = %v, want %v", plan.RecommendedRoles, exp.roles)
			}
			if plan.SuggestedMaxDebateRounds != exp.debateRounds {
				t.Errorf("SuggestedMaxDebateRounds = %d, want %d", plan.SuggestedMaxDebateRounds, exp.debateRounds)
			}
			if !plan.UseKnowledgeGraph {
				t.Errorf("UseKnowledgeGraph = false, want true by default")
			}
			if plan.EffectiveAutonomyMode != AutonomyModeCollaborative {
				t.Errorf("EffectiveAutonomyMode = %q, want %q", plan.EffectiveAutonomyMode, AutonomyModeCollaborative)
			}
			if _, err := roles.ValidateRoleIDs(plan.RecommendedRoles); err != nil {
				t.Errorf("RecommendedRoles invalid: %v", err)
			}

			// Mutating returned slice must not corrupt subsequent calls.
			plan.RecommendedRoles[0] = "MUTATED"
			plan2, err := PlanWorkflow(WorkflowPlanInput{AuditType: types.AuditCodeDelivery, TaskType: exp.taskType})
			if err != nil || !reflect.DeepEqual(plan2.RecommendedRoles, exp.roles) {
				t.Fatalf("mutating RecommendedRoles affected internal table: got %v want %v", plan2.RecommendedRoles, exp.roles)
			}
		})
	}
}

func TestPlanWorkflowDepthModifiersAndTriStateOverrides(t *testing.T) {
	// fast depth on ARCHITECTURE_REVIEW (default deep, discovery=true, impact=true, debate=5)
	fastArch, err := PlanWorkflow(WorkflowPlanInput{
		AuditType:     types.AuditDesignOrPlan,
		TaskType:      types.TaskArchitectureReview,
		WorkflowDepth: types.WorkflowDepthFast,
	})
	if err != nil {
		t.Fatalf("fastArch: %v", err)
	}
	if fastArch.UnderstandingDepth != UnderstandingFocused || fastArch.EnableDiscovery || !fastArch.EnableImpactAnalysis || fastArch.SuggestedMaxDebateRounds != 2 {
		t.Fatalf("unexpected fast ARCHITECTURE_REVIEW plan: %+v", fastArch)
	}

	// fast depth on DOCUMENTATION (default debate=1 must stay min(1,2)=1)
	fastDocs, err := PlanWorkflow(WorkflowPlanInput{
		AuditType:     types.AuditGeneralArtifact,
		TaskType:      types.TaskDocumentation,
		WorkflowDepth: types.WorkflowDepthFast,
	})
	if err != nil {
		t.Fatalf("fastDocs: %v", err)
	}
	if fastDocs.SuggestedMaxDebateRounds != 1 {
		t.Fatalf("fast DOCUMENTATION debate rounds = %d, want 1", fastDocs.SuggestedMaxDebateRounds)
	}

	// deep depth on BUG_FIX (default focused, discovery=false, impact=false, debate=2 -> deep, true, true, 4)
	deepBug, err := PlanWorkflow(WorkflowPlanInput{
		AuditType:     types.AuditCodeDelivery,
		TaskType:      types.TaskBugFix,
		WorkflowDepth: types.WorkflowDepthDeep,
	})
	if err != nil {
		t.Fatalf("deepBug: %v", err)
	}
	if deepBug.UnderstandingDepth != UnderstandingDeep || !deepBug.EnableDiscovery || !deepBug.EnableImpactAnalysis || deepBug.SuggestedMaxDebateRounds != 4 {
		t.Fatalf("unexpected deep BUG_FIX plan: %+v", deepBug)
	}

	// deep depth on ARCHITECTURE_REVIEW keeps debate=5 (min(max(5,4),5)=5)
	deepArch, err := PlanWorkflow(WorkflowPlanInput{
		AuditType:     types.AuditDesignOrPlan,
		TaskType:      types.TaskArchitectureReview,
		WorkflowDepth: types.WorkflowDepthDeep,
	})
	if err != nil {
		t.Fatalf("deepArch: %v", err)
	}
	if deepArch.SuggestedMaxDebateRounds != 5 {
		t.Fatalf("deep ARCHITECTURE_REVIEW debate rounds = %d, want 5", deepArch.SuggestedMaxDebateRounds)
	}

	// Explicit *bool tri-state overrides take precedence over depth defaults.
	overridden, err := PlanWorkflow(WorkflowPlanInput{
		AuditType:             types.AuditDesignOrPlan,
		TaskType:              types.TaskArchitectureReview,
		WorkflowDepth:         types.WorkflowDepthDeep,
		IncludeDiscovery:      boolPtr(false),
		IncludeImpactAnalysis: boolPtr(false),
		UseKnowledgeGraph:     boolPtr(false),
		OperatorAutonomyMode:  "advisory",
		AutonomyMode:          "autonomous", // clamped to advisory
	})
	if err != nil {
		t.Fatalf("overridden: %v", err)
	}
	if overridden.EnableDiscovery || overridden.EnableImpactAnalysis || overridden.UseKnowledgeGraph {
		t.Fatalf("explicit false *bool overrides failed: %+v", overridden)
	}
	if overridden.EffectiveAutonomyMode != AutonomyModeAdvisory {
		t.Fatalf("expected autonomy clamped to advisory, got %q", overridden.EffectiveAutonomyMode)
	}
	if !strings.Contains(overridden.Rationale, "overrides=") {
		t.Errorf("expected overrides note in rationale, got %q", overridden.Rationale)
	}

	// Explicit true override beats fast depth discovery=false.
	fastForcedDiscovery, err := PlanWorkflow(WorkflowPlanInput{
		AuditType:        types.AuditCodeDelivery,
		TaskType:         types.TaskBugFix,
		WorkflowDepth:    types.WorkflowDepthFast,
		IncludeDiscovery: boolPtr(true),
	})
	if err != nil {
		t.Fatalf("fastForcedDiscovery: %v", err)
	}
	if !fastForcedDiscovery.EnableDiscovery {
		t.Fatalf("explicit IncludeDiscovery=true should override fast depth")
	}

	// Validation errors propagate cleanly.
	if _, err := PlanWorkflow(WorkflowPlanInput{TaskType: "NO_SUCH_TASK"}); err == nil {
		t.Fatalf("expected invalid TaskType error")
	}
	if _, err := PlanWorkflow(WorkflowPlanInput{WorkflowDepth: "extreme"}); err == nil {
		t.Fatalf("expected invalid WorkflowDepth error")
	}
	if _, err := PlanWorkflow(WorkflowPlanInput{AutonomyMode: "root"}); err == nil {
		t.Fatalf("expected invalid AutonomyMode error")
	}
}

func TestLegacyDefaultWorkflowPlan(t *testing.T) {
	p := LegacyDefaultWorkflowPlan(types.AuditCodeDelivery, "")
	if p.PlanVersion != 0 ||
		p.AuditType != types.AuditCodeDelivery ||
		p.Depth != types.WorkflowDepthStandard ||
		p.EnableDiscovery ||
		p.EnableImpactAnalysis ||
		p.UseKnowledgeGraph ||
		p.SuggestedMaxDebateRounds != 5 ||
		p.EffectiveAutonomyMode != AutonomyModeCollaborative {
		t.Fatalf("unexpected LegacyDefaultWorkflowPlan default: %+v", p)
	}

	pAdv := LegacyDefaultWorkflowPlan(types.AuditDesignOrPlan, "advisory")
	if pAdv.EffectiveAutonomyMode != AutonomyModeAdvisory {
		t.Fatalf("expected advisory mode, got %q", pAdv.EffectiveAutonomyMode)
	}

	pBad := LegacyDefaultWorkflowPlan(types.AuditGeneralArtifact, "invalid-mode")
	if pBad.EffectiveAutonomyMode != AutonomyModeAdvisory {
		t.Fatalf("expected fail-closed advisory mode on invalid operator mode, got %q", pBad.EffectiveAutonomyMode)
	}
}

func TestAdaptiveProjectReasoningDepthAndTaskGuidance(t *testing.T) {
	cases := []struct {
		taskType           types.TaskType
		wantDepth          types.WorkflowDepth
		wantImpact         bool
		wantImpactMaxDepth int
		wantMultiDiscuss   bool
		wantGuidanceSubstr string
	}{
		{types.TaskBugFix, types.WorkflowDepthFast, true, 2, false, "root-cause"},
		{types.TaskFeatureImplementation, types.WorkflowDepthStandard, true, 3, false, "functional workflows"},
		{types.TaskFeatureExtension, types.WorkflowDepthStandard, true, 3, false, "backward compatibility"},
		{types.TaskArchitectureReview, types.WorkflowDepthDeep, true, 5, true, "system-level invariants"},
		{types.TaskProductImprovement, types.WorkflowDepthDeep, true, 4, true, "alternative solutions"},
		{types.TaskDocumentation, types.WorkflowDepthFast, false, 1, false, "tightly scoped"},
	}
	for _, tc := range cases {
		t.Run(string(tc.taskType), func(t *testing.T) {
			plan, err := PlanWorkflow(WorkflowPlanInput{
				AuditType: types.AuditCodeDelivery,
				TaskType:  tc.taskType,
			})
			if err != nil {
				t.Fatalf("PlanWorkflow(%s): %v", tc.taskType, err)
			}
			gotDepth := AdaptiveProjectReasoningDepth(plan, "")
			if gotDepth != tc.wantDepth {
				t.Fatalf("AdaptiveProjectReasoningDepth(%s) = %q, want %q", tc.taskType, gotDepth, tc.wantDepth)
			}
			if plan.EnableImpactAnalysis != tc.wantImpact || plan.ImpactMaxDepth != tc.wantImpactMaxDepth {
				t.Fatalf("impact=(%t,%d), want (%t,%d)", plan.EnableImpactAnalysis, plan.ImpactMaxDepth, tc.wantImpact, tc.wantImpactMaxDepth)
			}
			if plan.RecommendMultiModelDiscussion != tc.wantMultiDiscuss {
				t.Fatalf("RecommendMultiModelDiscussion=%t, want %t", plan.RecommendMultiModelDiscussion, tc.wantMultiDiscuss)
			}
			if override := AdaptiveProjectReasoningDepth(plan, types.WorkflowDepthFast); override != types.WorkflowDepthFast {
				t.Fatalf("explicit depth override not honored: got %q", override)
			}
			guidance := TaskReasoningFocusGuidance(tc.taskType, gotDepth)
			if !strings.Contains(strings.ToLower(guidance), strings.ToLower(tc.wantGuidanceSubstr)) {
				t.Fatalf("guidance %q missing %q", guidance, tc.wantGuidanceSubstr)
			}
		})
	}
}

func TestResolveProjectReasoningPolicyTruthTableAndSlotBudgets(t *testing.T) {
	mustPlan := func(tt types.TaskType) *types.EffectiveWorkflowPlan {
		p, err := PlanWorkflow(WorkflowPlanInput{
			AuditType: types.AuditCodeDelivery,
			TaskType:  tt,
		})
		if err != nil {
			t.Fatalf("PlanWorkflow(%s): %v", tt, err)
		}
		return &p
	}

	archPlan := mustPlan(types.TaskArchitectureReview)
	featImplPlan := mustPlan(types.TaskFeatureImplementation)
	featExtPlan := mustPlan(types.TaskFeatureExtension)
	refacPlan := mustPlan(types.TaskRefactoring)
	bugPlan := mustPlan(types.TaskBugFix)
	docPlan := mustPlan(types.TaskDocumentation)
	prodPlan := mustPlan(types.TaskProductImprovement)

	// 1. Precedence truth table rows.
	truthRows := []struct {
		name         string
		in           ProjectReasoningPolicyInput
		wantUse      bool
		wantMode     string
		wantDegrade  bool
		wantSkip     string
	}{
		{
			name: "disable_model_true_beats_adaptive_true",
			in: ProjectReasoningPolicyInput{
				DisableModel:      true,
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				Plan:              archPlan,
			},
			wantUse:  false,
			wantMode: "static_only",
			wantSkip: "disabled_by_caller",
		},
		{
			name: "explicit_use_model_false_beats_adaptive_true",
			in: ProjectReasoningPolicyInput{
				UseModelExplicitFalse: true,
				AdaptiveReasoning:     boolPtr(true),
				ConfigAdaptiveDefault: true,
				HasTaskContext:        true,
				Plan:                  archPlan,
			},
			wantUse:  false,
			wantMode: "static_only",
			wantSkip: "disabled_by_caller",
		},
		{
			name: "use_model_true_with_adaptive_false_runs_explicit_fail_closed",
			in: ProjectReasoningPolicyInput{
				UseModel:          true,
				AdaptiveReasoning: boolPtr(false),
				HasTaskContext:    true,
				Plan:              bugPlan,
			},
			wantUse:     true,
			wantMode:    "explicit_model",
			wantDegrade: false,
		},
		{
			name: "adaptive_false_with_omitted_use_model_stays_static",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning:     boolPtr(false),
				ConfigAdaptiveDefault: true,
				HasTaskContext:        true,
				Plan:                  archPlan,
			},
			wantUse:  false,
			wantMode: "static_only",
			wantSkip: "disabled_by_caller",
		},
		{
			name: "adaptive_nil_uses_config_default_true",
			in: ProjectReasoningPolicyInput{
				ConfigAdaptiveDefault: true,
				HasTaskContext:        true,
				Plan:                  featImplPlan,
			},
			wantUse:     true,
			wantMode:    "adaptive",
			wantDegrade: true,
		},
		{
			name: "adaptive_nil_and_config_default_false_preserves_legacy_static",
			in: ProjectReasoningPolicyInput{
				ConfigAdaptiveDefault: false,
				HasTaskContext:        true,
				Plan:                  archPlan,
			},
			wantUse:  false,
			wantMode: "static_only",
			wantSkip: "legacy_static_default",
		},
		{
			name: "adaptive_true_without_task_context_skips_no_task_context",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    false,
				Plan:              archPlan,
			},
			wantUse:  false,
			wantMode: "static_only",
			wantSkip: "no_task_context",
		},
	}

	for _, tc := range truthRows {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveProjectReasoningPolicy(tc.in)
			if got.ShouldUseModel != tc.wantUse || got.TriggerMode != tc.wantMode || got.AllowDegrade != tc.wantDegrade || got.SkipReason != tc.wantSkip {
				t.Fatalf("got=%+v, want ShouldUseModel=%t TriggerMode=%q AllowDegrade=%t SkipReason=%q",
					got, tc.wantUse, tc.wantMode, tc.wantDegrade, tc.wantSkip)
			}
		})
	}

	// 2. Adaptive task-gating & explicit layer slot allocation invariants.
	staticTasks := []struct {
		name string
		plan *types.EffectiveWorkflowPlan
	}{
		{"BUG_FIX", bugPlan},
		{"DOCUMENTATION", docPlan},
		{"low_blast_REFACTORING", refacPlan},
	}
	for _, tc := range staticTasks {
		t.Run("adaptive_static_"+tc.name, func(t *testing.T) {
			got := ResolveProjectReasoningPolicy(ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				Plan:              tc.plan,
			})
			if got.ShouldUseModel || got.TriggerMode != "static_only" || got.SkipReason != "task_type_static_sufficient" {
				t.Fatalf("%s expected static_only (task_type_static_sufficient), got %+v", tc.name, got)
			}
		})
	}

	slotCases := []struct {
		name         string
		in           ProjectReasoningPolicyInput
		wantTargets  int
		wantRebuttal bool
		wantPrimary  int
		wantRebSlots int
		wantRetry    int
		wantMaxCalls int
	}{
		{
			name: "moderate_FEATURE_IMPLEMENTATION",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				Plan:              featImplPlan,
			},
			wantTargets:  1,
			wantRebuttal: false,
			wantPrimary:  1,
			wantRebSlots: 0,
			wantRetry:    1,
			wantMaxCalls: 2,
		},
		{
			name: "moderate_low_blast_FEATURE_EXTENSION",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				HighBlastRadius:   false,
				Plan:              featExtPlan,
			},
			wantTargets:  1,
			wantRebuttal: false,
			wantPrimary:  1,
			wantRebSlots: 0,
			wantRetry:    1,
			wantMaxCalls: 2,
		},
		{
			name: "high_blast_FEATURE_EXTENSION",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				HighBlastRadius:   true,
				Plan:              featExtPlan,
			},
			wantTargets:  2,
			wantRebuttal: true,
			wantPrimary:  2,
			wantRebSlots: 1,
			wantRetry:    0,
			wantMaxCalls: 3,
		},
		{
			name: "high_blast_REFACTORING",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				HighBlastRadius:   true,
				Plan:              refacPlan,
			},
			wantTargets:  2,
			wantRebuttal: true,
			wantPrimary:  2,
			wantRebSlots: 1,
			wantRetry:    0,
			wantMaxCalls: 3,
		},
		{
			name: "deep_ARCHITECTURE_REVIEW",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				Plan:              archPlan,
			},
			wantTargets:  2,
			wantRebuttal: true,
			wantPrimary:  2,
			wantRebSlots: 1,
			wantRetry:    1,
			wantMaxCalls: 4,
		},
		{
			name: "deep_PRODUCT_IMPROVEMENT",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				Plan:              prodPlan,
			},
			wantTargets:  2,
			wantRebuttal: true,
			wantPrimary:  2,
			wantRebSlots: 1,
			wantRetry:    1,
			wantMaxCalls: 4,
		},
		{
			name: "explicit_max_calls_1_on_deep",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				MaxModelCalls:     1,
				Plan:              archPlan,
			},
			wantTargets:  1,
			wantRebuttal: false,
			wantPrimary:  1,
			wantRebSlots: 0,
			wantRetry:    0,
			wantMaxCalls: 1,
		},
		{
			name: "explicit_max_calls_2_on_deep",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				MaxModelCalls:     2,
				Plan:              archPlan,
			},
			wantTargets:  2,
			wantRebuttal: false,
			wantPrimary:  2,
			wantRebSlots: 0,
			wantRetry:    0,
			wantMaxCalls: 2,
		},
		{
			name: "explicit_max_calls_5_on_deep",
			in: ProjectReasoningPolicyInput{
				AdaptiveReasoning: boolPtr(true),
				HasTaskContext:    true,
				MaxModelCalls:     5,
				Plan:              archPlan,
			},
			wantTargets:  2,
			wantRebuttal: true,
			wantPrimary:  2,
			wantRebSlots: 1,
			wantRetry:    2,
			wantMaxCalls: 5,
		},
		{
			name: "explicit_use_model_preserves_unlimited_calls_when_zero",
			in: ProjectReasoningPolicyInput{
				UseModel:       true,
				HasTaskContext: true,
				Plan:           archPlan,
			},
			wantTargets:  2,
			wantRebuttal: true,
			wantPrimary:  2,
			wantRebSlots: 1,
			wantRetry:    0,
			wantMaxCalls: 0,
		},
	}

	for _, tc := range slotCases {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveProjectReasoningPolicy(tc.in)
			if !got.ShouldUseModel ||
				got.TargetCount != tc.wantTargets ||
				got.AllowRebuttal != tc.wantRebuttal ||
				got.PrimarySlots != tc.wantPrimary ||
				got.RebuttalSlots != tc.wantRebSlots ||
				got.RetryMargin != tc.wantRetry ||
				got.MaxModelCalls != tc.wantMaxCalls {
				t.Fatalf("%s mismatch:\ngot:  %+v\nwant: targets=%d reb=%t primary=%d rebSlots=%d retry=%d maxCalls=%d",
					tc.name, got, tc.wantTargets, tc.wantRebuttal, tc.wantPrimary, tc.wantRebSlots, tc.wantRetry, tc.wantMaxCalls)
			}
			if got.MaxModelCalls > 0 && got.PrimarySlots+got.RebuttalSlots+got.RetryMargin != got.MaxModelCalls {
				t.Fatalf("%s invariant failed: PrimarySlots(%d)+RebuttalSlots(%d)+RetryMargin(%d) != MaxModelCalls(%d)",
					tc.name, got.PrimarySlots, got.RebuttalSlots, got.RetryMargin, got.MaxModelCalls)
			}
		})
	}
}

func TestEstimateStaticScopeBlastRadius(t *testing.T) {
	ws := t.TempDir()
	sb, err := sandbox.New(ws, nil, []string{"secrets/**"})
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	if d, tot, hb := EstimateStaticScopeBlastRadius(sb, nil, []string{"core"}); d != 0 || tot != 0 || hb {
		t.Fatalf("nil graph expected (0,0,false), got (%d,%d,%t)", d, tot, hb)
	}

	addMod := func(g *types.ProjectKnowledgeGraph, mod string) {
		g.Nodes["module:"+mod] = types.KnowledgeNode{
			ID:     "module:" + mod,
			Kind:   types.NodeModule,
			Name:   mod,
			Module: mod,
			Path:   mod,
		}
	}
	addImp := func(g *types.ProjectKnowledgeGraph, fromMod, toMod string, kind types.GraphEdgeKind) {
		g.Edges = append(g.Edges, types.KnowledgeEdge{
			ID:     fromMod + "->" + toMod,
			Kind:   kind,
			FromID: "module:" + fromMod,
			ToID:   "module:" + toMod,
		})
	}

	t.Run("low_blast_and_sensitive_exclusion_and_depth_3_cap", func(t *testing.T) {
		g := &types.ProjectKnowledgeGraph{Nodes: map[string]types.KnowledgeNode{}}
		for _, m := range []string{"core", "d1a", "d1b", "d2a", "d3a", "d4_too_deep", "secrets"} {
			addMod(g, m)
		}
		addImp(g, "d1a", "core", types.EdgeImports)
		addImp(g, "d1b", "core", types.EdgeDependsOn)
		addImp(g, "d2a", "d1a", types.EdgeImports)
		addImp(g, "d3a", "d2a", types.EdgeImports)
		addImp(g, "d4_too_deep", "d3a", types.EdgeImports) // depth 4: must NOT count
		addImp(g, "secrets", "core", types.EdgeImports)     // denied by sandbox: must NOT count

		direct, total, high := EstimateStaticScopeBlastRadius(sb, g, []string{"core", "secrets/key.txt"})
		if direct != 2 || total != 4 || high {
			t.Fatalf("expected direct=2 total=4 high=false, got (%d,%d,%t)", direct, total, high)
		}
	})

	t.Run("direct_3_triggers_high_blast", func(t *testing.T) {
		g := &types.ProjectKnowledgeGraph{Nodes: map[string]types.KnowledgeNode{}}
		for _, m := range []string{"core", "m1", "m2", "m3"} {
			addMod(g, m)
		}
		addImp(g, "m1", "core", types.EdgeImports)
		addImp(g, "m2", "core", types.EdgeImports)
		addImp(g, "m3", "core", types.EdgeDependsOn)

		direct, total, high := EstimateStaticScopeBlastRadius(sb, g, []string{"core/a.go"})
		if direct != 3 || total != 3 || !high {
			t.Fatalf("expected direct=3 total=3 high=true, got (%d,%d,%t)", direct, total, high)
		}
	})

	t.Run("total_6_across_3_hops_triggers_high_blast", func(t *testing.T) {
		g := &types.ProjectKnowledgeGraph{Nodes: map[string]types.KnowledgeNode{}}
		for _, m := range []string{"core", "d1", "d2a", "d2b", "d3a", "d3b", "d3c"} {
			addMod(g, m)
		}
		addImp(g, "d1", "core", types.EdgeImports)
		addImp(g, "d2a", "d1", types.EdgeImports)
		addImp(g, "d2b", "d1", types.EdgeImports)
		addImp(g, "d3a", "d2a", types.EdgeImports)
		addImp(g, "d3b", "d2a", types.EdgeImports)
		addImp(g, "d3c", "d2b", types.EdgeDependsOn)

		direct, total, high := EstimateStaticScopeBlastRadius(sb, g, []string{"core"})
		if direct != 1 || total != 6 || !high {
			t.Fatalf("expected direct=1 total=6 high=true, got (%d,%d,%t)", direct, total, high)
		}
	})
}
