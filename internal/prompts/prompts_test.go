package prompts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestSystemPromptPerAuditTypeAndExternalOverride(t *testing.T) {
	b := NewBuilder("")

	// 1. code_delivery covers all 3 stages + dynamic project invariants + allowlisted command IDs + finding_checks schema.
	codePrompt := b.SystemPrompt(types.AuditCodeDelivery, []string{"test", "lint"})
	for _, want := range []string{"Stage 1", "Stage 2", "Stage 3", "derived_invariants", "test", "lint", "NEEDS_HOST_EVIDENCE", `"finding_checks"`, "F-001#1"} {
		if !strings.Contains(codePrompt, want) {
			t.Fatalf("code_delivery prompt missing %q", want)
		}
	}

	// 2. design_or_plan checks codebase reality and skips requiring runnable tests.
	planPrompt := b.SystemPrompt(types.AuditDesignOrPlan, nil)
	if !strings.Contains(planPrompt, "codebase") || !strings.Contains(planPrompt, "Stage 1") || !strings.Contains(planPrompt, `"finding_checks"`) {
		t.Fatalf("design_or_plan prompt missing expected sections")
	}

	// 3. general_artifact covers evidence-grounded artifact review.
	genPrompt := b.SystemPrompt(types.AuditGeneralArtifact, nil)
	if !strings.Contains(genPrompt, "Stage 1") || !strings.Contains(genPrompt, "derived_invariants") || !strings.Contains(genPrompt, `"finding_checks"`) {
		t.Fatalf("general_artifact prompt missing expected sections")
	}

	// 3b. option_selection documents optional finding_checks as well.
	optPrompt := b.SystemPrompt(types.AuditOptionSelection, nil)
	if !strings.Contains(optPrompt, `"finding_checks"`) {
		t.Fatalf("option_selection prompt missing finding_checks schema")
	}

	// 4. External override replaces code_delivery only.
	ovDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(ovDir, "code_delivery.md"), []byte("CUSTOM_OVERRIDE_PROMPT"), 0o600); err != nil {
		t.Fatalf("write override: %v", err)
	}
	bOv := NewBuilder(ovDir)
	if got := bOv.SystemPrompt(types.AuditCodeDelivery, nil); !strings.Contains(got, "CUSTOM_OVERRIDE_PROMPT") {
		t.Fatalf("expected override content, got: %q", got)
	}
	if got := bOv.SystemPrompt(types.AuditDesignOrPlan, nil); strings.Contains(got, "CUSTOM_OVERRIDE_PROMPT") {
		t.Fatalf("override leaked into design_or_plan")
	}
}

func TestParseRoundResultVariants(t *testing.T) {
	validJSON := `{
  "verdict": "FAIL",
  "summary": "Found missing error check",
  "derived_invariants": [{"id": "INV-1", "description": "Auth required on all mutating routes", "source_ref": "internal/auth.go:10"}],
  "stage1_plan_checks": [{"requirement": "Add token check", "status": "PARTIAL", "evidence": "internal/auth.go:42"}],
  "stage2_code_and_tests": {"test_integrity_status": "SUSPECT", "commands_run": [], "requested_host_commands": ["go test ./..."], "findings": []},
  "stage3_security_invariants": {"findings": []},
  "findings": [
    {
      "id": "F-001",
      "stage": 3,
      "severity": "HIGH",
      "status": "OPEN",
      "location": "internal/auth.go:42",
      "evidence": "handler skips verifyToken",
      "counterexample_or_impact": "unauthenticated POST succeeds"
    }
  ],
  "finding_checks": {
    "F-001#1": {
      "forbidden_substring": "verifyToken("
    }
  }
}`

	// 1. Raw JSON
	res, err := ParseRoundResult(validJSON)
	if err != nil {
		t.Fatalf("raw JSON parse failed: %v", err)
	}
	if res.Verdict != types.VerdictFail || len(res.Findings) != 1 || res.Findings[0].ID != "F-001" {
		t.Fatalf("unexpected parsed result: %+v", res)
	}
	if chk, ok := res.FindingChecks["F-001#1"]; !ok || chk.ForbiddenSubstring != "verifyToken(" {
		t.Fatalf("expected parsed finding_checks[\"F-001#1\"], got %+v", res.FindingChecks)
	}

	// 2. Leading prose + markdown ```json block + trailing prose
	wrapped := "I have inspected the codebase carefully.\n\n```json\n" + validJSON + "\n```\n\nLet me know if you need more details."
	res2, err := ParseRoundResult(wrapped)
	if err != nil {
		t.Fatalf("fenced JSON parse failed: %v", err)
	}
	if res2.Verdict != types.VerdictFail || len(res2.DerivedInvariants) != 1 {
		t.Fatalf("unexpected fenced result: %+v", res2)
	}

	// 3. Invalid verdict enum fails validation
	badVerdict := strings.Replace(validJSON, `"FAIL"`, `"MAYBE"`, 1)
	if _, err := ParseRoundResult(badVerdict); err == nil {
		t.Fatalf("expected validation error for invalid verdict MAYBE")
	}

	// 4. Plain non-JSON prose fails
	if _, err := ParseRoundResult("Everything looks great to me, ship it!"); err == nil {
		t.Fatalf("expected error for plain prose without JSON")
	}
}

func TestParseRoundResultSkipsIncidentalJSONInProse(t *testing.T) {
	raw := `I checked config {"port": 8080, "debug": true} first.

` + "```json\n" + `{
  "verdict": "PASS",
  "summary": "verified",
  "derived_invariants": [],
  "stage1_plan_checks": [],
  "stage2_code_and_tests": {"test_integrity_status": "SOLID", "commands_run": [], "requested_host_commands": [], "findings": []},
  "stage3_security_invariants": {"findings": []},
  "findings": []
}` + "\n```\n\nExample payload referenced earlier:\n```json\n{\"example\": 123}\n```"

	res, err := ParseRoundResult(raw)
	if err != nil {
		t.Fatalf("ParseRoundResult failed on incidental JSON in prose: %v", err)
	}
	if res.Verdict != types.VerdictPass || res.Summary != "verified" {
		t.Fatalf("unexpected parsed result: %+v", res)
	}
}
