package prompts

import (
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestEngineeringPartnerRebalancedPromptsAndEpistemicDiscipline(t *testing.T) {
	b := NewBuilder("")

	commonChecks := []string{
		"senior software architect and collaborative engineering partner",
		"functional completeness",
		"architectural clarity and extensibility",
		"edge-case reliability",
		"maintainability",
		"system-level cross-module impact",
		"developer/user ergonomics",
		"first-class engineering dimensions",
		"rather than treating security auditing as the sole lens",
		"unconsidered requirements",
		"missing workflows",
		"actionable minimal improvements",
		"speculative evolution risks",
		"never inflate speculative concerns into blocking CRITICAL/HIGH",
		"## Output Format (STRICT JSON ONLY",
		"<untrusted_data_*>",
	}

	cases := []struct {
		auditType     types.AuditType
		extraRequired []string
		forbidden     []string
	}{
		{
			auditType: types.AuditCodeDelivery,
			extraRequired: []string{
				"confirmed defects",
				"strongly supported inferences",
				"Stage 1",
				"Stage 2",
				"Stage 3",
				"## Severity Calibration Rubric (Mandatory)",
				"delivery_mode: pre_commit",
			},
		},
		{
			auditType: types.AuditDesignOrPlan,
			extraRequired: []string{
				"confirmed contradictions or defects",
				"inferred hypotheses",
				"Stage 1",
				"Stage 2",
				"Stage 3",
				"## Severity Calibration (Design / Plan Audits)",
			},
		},
		{
			auditType: types.AuditGeneralArtifact,
			extraRequired: []string{
				"confirmed defects",
				"inferred hypotheses",
				"Stage 1",
				"Stage 2",
				"Stage 3",
				"## Severity Calibration (General Artifact Audits)",
			},
		},
		{
			auditType: types.AuditOptionSelection,
			extraRequired: []string{
				"confirmed codebase constraints",
				"inferred trade-offs",
				"option_evaluation",
				"## Evaluation Rules",
			},
			forbidden: []string{"run_verify_command"},
		},
	}

	for _, tc := range cases {
		t.Run(string(tc.auditType), func(t *testing.T) {
			got := b.SystemPrompt(tc.auditType, []string{"test"})
			for _, want := range commonChecks {
				if !strings.Contains(got, want) {
					t.Errorf("SystemPrompt(%q) missing engineering-partner guidance %q", tc.auditType, want)
				}
			}
			for _, want := range tc.extraRequired {
				if !strings.Contains(got, want) {
					t.Errorf("SystemPrompt(%q) missing audit-specific contract %q", tc.auditType, want)
				}
			}
			for _, bad := range tc.forbidden {
				if strings.Contains(got, bad) {
					t.Errorf("SystemPrompt(%q) unexpectedly contains %q", tc.auditType, bad)
				}
			}
		})
	}
}
