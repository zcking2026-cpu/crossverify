package roles

import (
	"reflect"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func roleIDs(specs []types.ReviewerRoleSpec) []types.ReviewerRoleID {
	out := make([]types.ReviewerRoleID, len(specs))
	for i, s := range specs {
		out[i] = s.ID
	}
	return out
}

func TestAllRolesCatalogInvariantsAndDeepClone(t *testing.T) {
	wantOrder := []types.ReviewerRoleID{
		RoleArchitecture,
		RoleSecurity,
		RoleCorrectness,
		RoleFunctionalCompleteness,
		RoleReliability,
		RolePerformance,
		RoleTesting,
		RoleUXWorkflow,
		RoleMaintainability,
		RoleAdversarialChallenger,
	}

	got1 := AllRoles()
	got2 := AllRoles()
	if len(got1) != 10 {
		t.Fatalf("AllRoles() len = %d, want 10", len(got1))
	}
	if !reflect.DeepEqual(roleIDs(got1), wantOrder) {
		t.Fatalf("AllRoles() order = %v, want %v", roleIDs(got1), wantOrder)
	}
	if !reflect.DeepEqual(got1, got2) {
		t.Fatalf("AllRoles() is not deterministic across calls")
	}

	seen := make(map[types.ReviewerRoleID]struct{}, len(got1))
	for _, spec := range got1 {
		if spec.ID == "" {
			t.Fatalf("role has empty ID: %+v", spec)
		}
		if _, dup := seen[spec.ID]; dup {
			t.Fatalf("duplicate role ID %q", spec.ID)
		}
		seen[spec.ID] = struct{}{}

		if strings.TrimSpace(spec.Name) == "" {
			t.Errorf("role %q has empty Name", spec.ID)
		}
		if strings.TrimSpace(spec.Objective) == "" {
			t.Errorf("role %q has empty Objective", spec.ID)
		}
		if len(spec.FocusAreas) == 0 {
			t.Errorf("role %q has empty FocusAreas", spec.ID)
		}
		if len(spec.InputBounds) == 0 {
			t.Errorf("role %q has empty InputBounds", spec.ID)
		}
		if len(spec.OutputContract) == 0 {
			t.Errorf("role %q has empty OutputContract", spec.ID)
		}
		if len(spec.EvaluationCriteria) == 0 {
			t.Errorf("role %q has empty EvaluationCriteria", spec.ID)
		}
		if spec.DefaultWeight <= 0 {
			t.Errorf("role %q has non-positive DefaultWeight %v", spec.ID, spec.DefaultWeight)
		}
	}

	// Mutating returned slices must not affect subsequent AllRoles() or Lookup() results.
	origFocus := got1[0].FocusAreas[0]
	origBound := got1[0].InputBounds[0]
	origContract := got1[0].OutputContract[0]
	origCriteria := got1[0].EvaluationCriteria[0]

	got1[0].FocusAreas[0] = "MUTATED_FOCUS"
	got1[0].InputBounds[0] = "MUTATED_BOUND"
	got1[0].OutputContract[0] = "MUTATED_CONTRACT"
	got1[0].EvaluationCriteria[0] = "MUTATED_CRITERIA"

	fresh, ok := Lookup(string(wantOrder[0]))
	if !ok {
		t.Fatalf("Lookup(%q) failed", wantOrder[0])
	}
	if fresh.FocusAreas[0] != origFocus ||
		fresh.InputBounds[0] != origBound ||
		fresh.OutputContract[0] != origContract ||
		fresh.EvaluationCriteria[0] != origCriteria {
		t.Fatalf("mutating AllRoles() corrupted registry state: %+v", fresh)
	}
}

func TestLookupCaseInsensitiveAndTrimmed(t *testing.T) {
	spec, ok := Lookup("  SECURITY_REVIEWER \t\n")
	if !ok {
		t.Fatalf("expected Lookup to succeed for case-insensitive trimmed security_reviewer")
	}
	if spec.ID != RoleSecurity {
		t.Fatalf("Lookup ID = %q, want %q", spec.ID, RoleSecurity)
	}

	spec.FocusAreas[0] = "MUTATED"
	again, ok := Lookup("security_reviewer")
	if !ok || again.FocusAreas[0] == "MUTATED" {
		t.Fatalf("Lookup did not deep-clone FocusAreas")
	}

	for _, bad := range []string{"", "   ", "unknown_role", "security"} {
		if _, found := Lookup(bad); found {
			t.Errorf("Lookup(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestValidateRoleIDsNormalizationDedupAndErrors(t *testing.T) {
	empty, err := ValidateRoleIDs(nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("ValidateRoleIDs(nil) = (%v, %v), want (nil, nil)", empty, err)
	}

	got, err := ValidateRoleIDs([]string{
		"  SECURITY_REVIEWER ",
		"testing_reviewer",
		"security_reviewer",
		"UX_Workflow_Reviewer",
		"TESTING_REVIEWER",
	})
	if err != nil {
		t.Fatalf("ValidateRoleIDs unexpected error: %v", err)
	}
	want := []types.ReviewerRoleID{RoleSecurity, RoleTesting, RoleUXWorkflow}
	if !reflect.DeepEqual(roleIDs(got), want) {
		t.Fatalf("ValidateRoleIDs = %v, want %v", roleIDs(got), want)
	}

	// Single unknown role must fail and list valid roles.
	_, err = ValidateRoleIDs([]string{"correctness_reviewer", "nonexistent_role"})
	if err == nil {
		t.Fatalf("expected error for unknown role, got nil")
	}
	if !strings.Contains(err.Error(), "nonexistent_role") {
		t.Errorf("error %q missing unknown role name", err.Error())
	}
	for _, spec := range AllRoles() {
		if !strings.Contains(err.Error(), string(spec.ID)) {
			t.Errorf("error %q missing valid role %q", err.Error(), spec.ID)
		}
	}

	// Empty/whitespace entry and multiple unknowns must fail cleanly.
	_, err = ValidateRoleIDs([]string{" ", "bogus_a", "bogus_b", "bogus_a"})
	if err == nil {
		t.Fatalf("expected error for empty and unknown roles, got nil")
	}
	if !strings.Contains(err.Error(), "bogus_a") || !strings.Contains(err.Error(), "bogus_b") {
		t.Errorf("error %q missing expected unknown entries", err.Error())
	}
}

func TestSelectRolesByAuditTypePriorities(t *testing.T) {
	tests := []struct {
		name  string
		input SelectionInput
		want  []types.ReviewerRoleID
	}{
		{
			name: "design_or_plan_top4",
			input: SelectionInput{
				AuditType:     types.AuditDesignOrPlan,
				ChangedPaths:  []string{"docs/plans/v2-plan.md"},
				Objective:     "Review phase 2 plan",
				ReviewerCount: 4,
			},
			want: []types.ReviewerRoleID{
				RoleArchitecture,
				RoleFunctionalCompleteness,
				RoleAdversarialChallenger,
				RoleSecurity,
			},
		},
		{
			name: "option_selection_top4",
			input: SelectionInput{
				AuditType:     types.AuditOptionSelection,
				Objective:     "Compare option A vs option B",
				ReviewerCount: 4,
			},
			want: []types.ReviewerRoleID{
				RoleArchitecture,
				RoleFunctionalCompleteness,
				RoleAdversarialChallenger,
				RoleSecurity,
			},
		},
		{
			name: "general_artifact_top3",
			input: SelectionInput{
				AuditType:     types.AuditGeneralArtifact,
				ChangedPaths:  []string{"docs/release-checklist.md"},
				Objective:     "Review release checklist",
				ReviewerCount: 3,
			},
			want: []types.ReviewerRoleID{
				RoleSecurity,
				RoleFunctionalCompleteness,
				RoleMaintainability,
			},
		},
		{
			name: "code_delivery_default_single_and_zero_count",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/math/calc.go"},
				Objective:     "Fix rounding",
				ReviewerCount: 0,
			},
			want: []types.ReviewerRoleID{RoleCorrectness},
		},
		{
			name: "code_delivery_tie_breaking_by_weight_then_canonical_order",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/math/calc.go"},
				ReviewerCount: 10,
			},
			want: []types.ReviewerRoleID{
				RoleCorrectness,            // score 70
				RoleSecurity,               // score 0, weight 0.95
				RoleArchitecture,           // score 0, weight 0.90, canonical 0
				RoleFunctionalCompleteness, // score 0, weight 0.90, canonical 3
				RoleReliability,            // score 0, weight 0.85, canonical 4
				RoleTesting,                // score 0, weight 0.85, canonical 6
				RolePerformance,            // score 0, weight 0.80, canonical 5
				RoleUXWorkflow,             // score 0, weight 0.80, canonical 7
				RoleMaintainability,        // score 0, weight 0.75, canonical 8
				RoleAdversarialChallenger,  // score 0, weight 0.75, canonical 9
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SelectRoles(tc.input)
			if err != nil {
				t.Fatalf("SelectRoles unexpected error: %v", err)
			}
			if !reflect.DeepEqual(roleIDs(got), tc.want) {
				t.Fatalf("SelectRoles = %v, want %v", roleIDs(got), tc.want)
			}
		})
	}
}

func TestSelectRolesCodeDeliveryAdaptiveBoosts(t *testing.T) {
	tests := []struct {
		name  string
		input SelectionInput
		want  []types.ReviewerRoleID
	}{
		{
			name: "security_paths_boost_security_reviewer",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/hook/auth.go", "internal/sandbox/redact.go"},
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RoleSecurity},
		},
		{
			name: "security_paths_plus_objective_adapts_even_for_single_reviewer",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/hook/override.go", "internal/crypto/sign.go"},
				Objective:     "Harden auth override token verification against bypasses",
				ReviewerCount: 1,
			},
			want: []types.ReviewerRoleID{RoleSecurity},
		},
		{
			name: "reliability_paths_boost_reliability_reviewer",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/session/store.go", "internal/orchestrator/recovery.go"},
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RoleReliability},
		},
		{
			name: "ux_workflow_paths_boost_ux_reviewer",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/mcp/handler.go", "internal/cli/route.go"},
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RoleUXWorkflow},
		},
		{
			name: "testing_paths_boost_testing_reviewer_without_displacing_baseline_at_1",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/math/calc.go", "internal/math/calc_test.go"},
				ReviewerCount: 1,
			},
			want: []types.ReviewerRoleID{RoleCorrectness},
		},
		{
			name: "testing_paths_selected_second_at_count_2",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/math/calc_test.go", "eval/fuzz.go"},
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RoleTesting},
		},
		{
			name: "performance_paths_boost_performance_reviewer",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/cache/pool.go", "internal/buffer/ringbuffer.go"},
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RolePerformance},
		},
		{
			name: "bench_path_boosts_both_performance_and_testing",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/engine/bench_test.go"},
				ReviewerCount: 3,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RolePerformance, RoleTesting},
		},
		{
			name: "multi_package_4_distinct_dirs_boosts_architecture",
			input: SelectionInput{
				AuditType: types.AuditCodeDelivery,
				ChangedPaths: []string{
					"internal/alpha/a.go",
					"internal/beta/b.go",
					"internal/gamma/c.go",
					"internal/delta/d.go",
				},
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RoleArchitecture},
		},
		{
			name: "3_distinct_dirs_does_not_trigger_architecture_structural_boost",
			input: SelectionInput{
				AuditType: types.AuditCodeDelivery,
				ChangedPaths: []string{
					"internal/alpha/a.go",
					"internal/alpha/a2.go",
					"internal/beta/b.go",
					"internal/gamma/c.go",
				},
				ReviewerCount: 2,
			},
			// Without structural boost, falls back to weight tie-break (RoleSecurity 0.95 > RoleArchitecture 0.90).
			want: []types.ReviewerRoleID{RoleCorrectness, RoleSecurity},
		},
		{
			name: "objective_only_boost_lifts_reliability",
			input: SelectionInput{
				AuditType:     types.AuditCodeDelivery,
				ChangedPaths:  []string{"internal/foo/bar.go"},
				Objective:     "Eliminate race condition and improve crash recovery",
				ReviewerCount: 2,
			},
			want: []types.ReviewerRoleID{RoleCorrectness, RoleReliability},
		},
		{
			name: "false_positive_paths_do_not_misroute",
			input: SelectionInput{
				AuditType: types.AuditCodeDelivery,
				ChangedPaths: []string{
					"internal/audit/builder.go", // contains "ui" substring, must not trigger UX
					"internal/notes/author.go",  // contains "auth" prefix, must not trigger Security
					"internal/net/block.go",     // contains "lock" suffix, must not trigger Reliability
					"internal/core/routine.go",  // contains "route" prefix, must not trigger UX
					"internal/math/perfect.go",  // contains "perf" prefix, must not trigger Performance
				},
				// Note: 5 distinct dirs triggers structural architecture boost only, not UX/Security/Reliability/Perf.
				ReviewerCount: 3,
			},
			// Expect Correctness (70), Architecture (52 from 5 dirs), then default tie-break Security (0, wt 0.95).
			want: []types.ReviewerRoleID{RoleCorrectness, RoleArchitecture, RoleSecurity},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := SelectRoles(tc.input)
			if err != nil {
				t.Fatalf("SelectRoles unexpected error: %v", err)
			}
			if !reflect.DeepEqual(roleIDs(got), tc.want) {
				t.Fatalf("SelectRoles = %v, want %v", roleIDs(got), tc.want)
			}
		})
	}
}

func TestSelectRolesCapAt10AndPathNormalizationDeterminism(t *testing.T) {
	capped, err := SelectRoles(SelectionInput{
		AuditType:     types.AuditCodeDelivery,
		ReviewerCount: 99,
	})
	if err != nil {
		t.Fatalf("SelectRoles cap error: %v", err)
	}
	if len(capped) != 10 {
		t.Fatalf("SelectRoles(ReviewerCount=99) len = %d, want 10", len(capped))
	}

	// Reordering paths or mixing Windows/POSIX slashes and duplicates must produce identical results.
	inA := SelectionInput{
		AuditType: types.AuditCodeDelivery,
		ChangedPaths: []string{
			"internal/hook/auth.go",
			"internal/session/lock.go",
			"internal/mcp/handler.go",
			"internal/cache/pool.go",
		},
		ReviewerCount: 5,
	}
	inB := SelectionInput{
		AuditType: types.AuditCodeDelivery,
		ChangedPaths: []string{
			`internal\cache\pool.go`,
			`./internal/mcp/handler.go`,
			`internal\session\lock.go`,
			`internal/hook/auth.go`,
			`internal\hook\auth.go`, // duplicate with Windows slash
		},
		ReviewerCount: 5,
	}

	resA, err := SelectRoles(inA)
	if err != nil {
		t.Fatalf("SelectRoles(inA) error: %v", err)
	}
	resB, err := SelectRoles(inB)
	if err != nil {
		t.Fatalf("SelectRoles(inB) error: %v", err)
	}
	if !reflect.DeepEqual(roleIDs(resA), roleIDs(resB)) {
		t.Fatalf("SelectRoles not invariant to path order/normalization: %v vs %v", roleIDs(resA), roleIDs(resB))
	}
}

func TestSelectRolesExplicitOverridePrecedence(t *testing.T) {
	got, err := SelectRoles(SelectionInput{
		AuditType:     types.AuditDesignOrPlan,
		ChangedPaths:  []string{"internal/hook/auth.go", "internal/session/store.go"},
		Objective:     "Audit security architecture",
		ExplicitRoles: []string{" MAINTAINABILITY_REVIEWER ", "testing_reviewer", "maintainability_reviewer"},
		ReviewerCount: 1, // ExplicitRoles must NOT be truncated or silently overridden
	})
	if err != nil {
		t.Fatalf("SelectRoles explicit override error: %v", err)
	}
	want := []types.ReviewerRoleID{RoleMaintainability, RoleTesting}
	if !reflect.DeepEqual(roleIDs(got), want) {
		t.Fatalf("SelectRoles explicit override = %v, want %v", roleIDs(got), want)
	}

	if _, err := SelectRoles(SelectionInput{
		AuditType:     types.AuditCodeDelivery,
		ExplicitRoles: []string{"not_a_real_role"},
		ReviewerCount: 2,
	}); err == nil {
		t.Fatalf("expected error for unknown ExplicitRoles, got nil")
	}
}

func TestAssignRolesToReviewersDeterministicRoundRobin(t *testing.T) {
	selected, err := ValidateRoleIDs([]string{string(RoleCorrectness), string(RoleSecurity)})
	if err != nil {
		t.Fatalf("ValidateRoleIDs error: %v", err)
	}

	aliases := []string{"codex", "gemini", "claude", "deepseek", " ", "codex"}
	assigned := AssignRolesToReviewers(aliases, selected)
	if len(assigned) != 4 {
		t.Fatalf("AssignRolesToReviewers len = %d, want 4", len(assigned))
	}
	if assigned["codex"].ID != RoleCorrectness {
		t.Errorf("codex role = %q, want %q", assigned["codex"].ID, RoleCorrectness)
	}
	if assigned["gemini"].ID != RoleSecurity {
		t.Errorf("gemini role = %q, want %q", assigned["gemini"].ID, RoleSecurity)
	}
	if assigned["claude"].ID != RoleCorrectness {
		t.Errorf("claude role = %q, want %q", assigned["claude"].ID, RoleCorrectness)
	}
	if assigned["deepseek"].ID != RoleSecurity {
		t.Errorf("deepseek role = %q, want %q", assigned["deepseek"].ID, RoleSecurity)
	}

	// Mutating one round-robin copy must not mutate the sibling alias or selected slice.
	assigned["codex"].FocusAreas[0] = "MUTATED"
	if assigned["claude"].FocusAreas[0] == "MUTATED" {
		t.Fatalf("round-robin assigned roles share mutable FocusAreas backing slice")
	}
	if selected[0].FocusAreas[0] == "MUTATED" {
		t.Fatalf("AssignRolesToReviewers shared mutable slice with caller's selected slice")
	}

	// Empty inputs return empty non-nil maps.
	if empty := AssignRolesToReviewers(nil, selected); empty == nil || len(empty) != 0 {
		t.Fatalf("AssignRolesToReviewers(nil, selected) = %#v, want empty map", empty)
	}
	if empty := AssignRolesToReviewers([]string{"codex"}, nil); empty == nil || len(empty) != 0 {
		t.Fatalf("AssignRolesToReviewers(aliases, nil) = %#v, want empty map", empty)
	}
}

func TestRenderRolePromptSectionFormatting(t *testing.T) {
	for _, spec := range AllRoles() {
		rendered := RenderRolePromptSection(spec)
		if rendered == "" {
			t.Fatalf("RenderRolePromptSection(%q) returned empty string", spec.ID)
		}
		for _, wantSubstr := range []string{
			"## Assigned Reviewer Role: " + spec.Name + " (`" + string(spec.ID) + "`)",
			"**Objective:** " + spec.Objective,
			"### Focus Areas",
			"### Input Bounds",
			"### Output Contract",
			"### Evaluation Criteria",
			"- " + spec.FocusAreas[0],
			"- " + spec.InputBounds[0],
			"- " + spec.OutputContract[0],
			"- " + spec.EvaluationCriteria[0],
		} {
			if !strings.Contains(rendered, wantSubstr) {
				t.Errorf("RenderRolePromptSection(%q) missing %q\nrendered:\n%s", spec.ID, wantSubstr, rendered)
			}
		}
	}

	if got := RenderRolePromptSection(types.ReviewerRoleSpec{}); got != "" {
		t.Fatalf("RenderRolePromptSection(empty) = %q, want empty string", got)
	}

	partial := RenderRolePromptSection(types.ReviewerRoleSpec{
		ID:         RoleSecurity,
		Objective:  "Check trust boundaries",
		FocusAreas: []string{"  ", "Auth bypasses"},
	})
	if !strings.Contains(partial, "## Assigned Reviewer Role: `security_reviewer`") ||
		!strings.Contains(partial, "**Objective:** Check trust boundaries") ||
		!strings.Contains(partial, "- Auth bypasses") ||
		strings.Contains(partial, "### Input Bounds") {
		t.Fatalf("unexpected partial RenderRolePromptSection output:\n%s", partial)
	}
}

func TestEngineeringPartnerRolesAndEpistemicDiscipline(t *testing.T) {
	partnerRoles := []types.ReviewerRoleID{
		RoleArchitecture,
		RoleFunctionalCompleteness,
		RoleReliability,
		RoleUXWorkflow,
		RoleMaintainability,
		RoleAdversarialChallenger,
	}

	for _, id := range partnerRoles {
		spec, ok := Lookup(string(id))
		if !ok {
			t.Fatalf("Lookup(%q) failed", id)
		}
		rendered := RenderRolePromptSection(spec)
		lower := strings.ToLower(rendered)

		for _, want := range []string{
			"isolated line-level nitpicks",
			"cross-module",
			"simplification",
			"flag concrete conflicts with other perspectives",
			"glossing over disagreements",
			"confirmed",
			"inferred",
			"speculative",
		} {
			if !strings.Contains(lower, want) {
				t.Errorf("role %q missing engineering-partner guidance %q\nrendered:\n%s", id, want, rendered)
			}
		}
	}

	epistemicChecks := []string{
		"### Epistemic Discipline",
		"confirmed facts",
		"strongly supported inferences",
		"speculative risks",
		"CRITICAL/HIGH",
	}

	for _, spec := range AllRoles() {
		rendered := RenderRolePromptSection(spec)
		for _, want := range epistemicChecks {
			if !strings.Contains(rendered, want) {
				t.Errorf("RenderRolePromptSection(%q) missing epistemic-discipline clause %q", spec.ID, want)
			}
		}
	}

	partial := RenderRolePromptSection(types.ReviewerRoleSpec{
		ID:        RoleArchitecture,
		Objective: "Check package boundaries",
	})
	for _, want := range epistemicChecks {
		if !strings.Contains(partial, want) {
			t.Errorf("partial RenderRolePromptSection missing epistemic-discipline clause %q", want)
		}
	}
}
