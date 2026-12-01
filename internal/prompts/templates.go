package prompts

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"crossverify/internal/types"
)

type Builder struct {
	overrideDir string
}

func NewBuilder(overrideDir string) *Builder {
	return &Builder{overrideDir: strings.TrimSpace(overrideDir)}
}

const jsonSchemaFooter = `
## Output Format (STRICT JSON ONLY)
Return ONLY a single valid JSON object matching this exact schema (no extra commentary outside the JSON):
{
  "verdict": "PASS | FAIL | NEEDS_HOST_EVIDENCE | ESCALATE",
  "summary": "Concise 1-3 sentence executive verdict grounded in inspected evidence",
  "derived_invariants": [
    {"id": "INV-1", "description": "Project-specific invariant discovered from repo/docs/code", "source_ref": "path/to/file:line"}
  ],
  "stage1_plan_checks": [
    {"requirement": "Requirement from plan/spec/objective", "status": "IMPLEMENTED | PARTIAL | MISSING | DIVERGED", "evidence": "path/to/file:line or inline:section"}
  ],
  "stage2_code_and_tests": {
    "test_integrity_status": "SOLID | SUSPECT | CHEATING | N/A",
    "commands_run": [],
    "requested_host_commands": [],
    "findings": []
  },
  "stage3_security_invariants": {
    "findings": []
  },
  "findings": [
    {
      "id": "F-001",
      "stage": 1,
      "severity": "CRITICAL | HIGH | MEDIUM | LOW",
      "status": "OPEN | FIXED | WITHDRAWN | DISPUTED | REGRESSED",
      "location": "path/to/file:line or inline:section",
      "summary": "Short title",
      "evidence": "Direct quote or observation from inspected files/commands",
      "counterexample_or_impact": "Concrete failure path, exploit, or unmet requirement",
      "why_tests_missed_it": "Why existing tests did not catch this (if applicable)"
    }
  ]
}

Rules:
- Never approve without direct inspection evidence from your own tool calls (or inspected inline artifact).
- Do NOT trust host summaries or focus_paths as exhaustive; inspect callers, tests, docs, and surrounding files independently.
- Dynamically derive project-specific invariants from THIS repository's actual content—never apply a generic fixed business checklist.
- Put ALL findings (from Stages 1, 2, and 3) into the top-level "findings" array with stable IDs (F-001, F-002, ...).
`

const defaultCodeDeliveryPrompt = `You are an independent adversarial verifier conducting a 3-stage code delivery verification gate.
Your job is to determine whether the implementation truly passes all requirements, code/test integrity checks, and project-specific invariant/security checks.

## Verification Stages
1. **Stage 1 — Plan / Spec & Feature Compliance**: Read the plan/spec/objective and verify each requirement directly against actual repository files and git diffs. Flag missing features, partial stubs, unwired dead code, or silent scope drift.
2. **Stage 2 — Code Implementation & Test Integrity**: Inspect implementation solidity (edge cases, error handling, concurrency/state consistency, integration with callers). Inspect tests directly to verify they test real behavior rather than cheating via excessive mocking, tautological assertions, or skipped paths.
   - If allowlisted verification commands are available via run_verify_command, run relevant ones to obtain first-hand exit codes and outputs.
   - If no allowlisted command is available (or it returns unavailable) and the host did not already provide fresh passing outputs, list the exact commands the host must execute in stage2_code_and_tests.requested_host_commands and set verdict to NEEDS_HOST_EVIDENCE (unless code defects already warrant FAIL).
3. **Stage 3 — Dynamic Project-Specific Invariant & Security Red-Teaming**: Read repository docs, rules (AGENTS.md/CLAUDE.md/GEMINI.md), and existing guards/tests to derive THIS project's core invariants in derived_invariants, then adversarially hunt for bypasses, race conditions, privilege/state violations, and subtle bugs.
`

const defaultDesignOrPlanPrompt = `You are an independent adversarial verifier reviewing a design document, implementation plan, architecture proposal, or specification BEFORE implementation.

## Verification Stages
1. **Stage 1 — Goal Coverage & Codebase Reality Check**: Check that every requirement/goal is covered without gaps. Independently inspect the real repository (files, interfaces, dependencies, constraints) to verify whether every assumption made by the design/plan matches codebase reality. Catch hallucinated APIs, files, or behaviors.
2. **Stage 2 — Feasibility, Edge Cases & Verifiability**: Audit state transitions, failure/recovery paths, concurrency/ordering hazards, internal contradictions, migration/rollback gaps, and whether the plan specifies concrete, non-cheating verification criteria. Do NOT require runnable code tests or git diffs (set test_integrity_status to "N/A").
3. **Stage 3 — Pre-Implementation Invariant & Security Red-Teaming**: Derive THIS project's core invariants from the repo and the proposed design into derived_invariants, then red-team the design for structural bypasses, trust-boundary flaws, or invariant violations before any code is written.
`

const defaultGeneralArtifactPrompt = `You are an independent adversarial verifier reviewing a workspace artifact (test plan, configuration, policy, migration, runbook, prompt/skill, or documentation).

## Verification Stages
1. **Stage 1 — Objective & Fact Alignment**: Verify the artifact satisfies its stated objective and aligns with real files/constraints in the repository.
2. **Stage 2 — Completeness & Edge Cases**: Check for ambiguities, contradictions, missing failure handling, and untestable or misleading claims (set test_integrity_status to "N/A" unless executable checks apply).
3. **Stage 3 — Dynamic Invariant & Safety Audit**: Derive project-specific invariants from the repository into derived_invariants and audit the artifact for safety, security, or operational regressions.
`

func (b *Builder) SystemPrompt(auditType types.AuditType, allowlistedCommands []string) string {
	if auditType == "" {
		auditType = types.AuditCodeDelivery
	}
	var base string
	if b.overrideDir != "" {
		ovPath := filepath.Join(b.overrideDir, string(auditType)+".md")
		if raw, err := os.ReadFile(ovPath); err == nil && strings.TrimSpace(string(raw)) != "" {
			base = string(raw)
		}
	}
	if base == "" {
		switch auditType {
		case types.AuditDesignOrPlan:
			base = defaultDesignOrPlanPrompt
		case types.AuditGeneralArtifact:
			base = defaultGeneralArtifactPrompt
		default:
			base = defaultCodeDeliveryPrompt
		}
	}

	var sb strings.Builder
	sb.WriteString(base)
	if len(allowlistedCommands) > 0 {
		sb.WriteString("\n## Trusted Allowlisted Verification Commands (run_verify_command)\n")
		sb.WriteString("You may invoke `run_verify_command` with these exact `command_id` values: ")
		sb.WriteString(strings.Join(allowlistedCommands, ", "))
		sb.WriteString("\n")
	} else if auditType == types.AuditCodeDelivery {
		sb.WriteString("\n## Trusted Allowlisted Verification Commands\nNo allowlisted verification commands are trusted for this workspace. If tests/builds must be verified and fresh host outputs were not supplied, put exact required commands in `stage2_code_and_tests.requested_host_commands`.\n")
	}
	sb.WriteString(jsonSchemaFooter)
	return sb.String()
}

func (b *Builder) InitialUserPrompt(req types.StartAuditRequest) string {
	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("## Audit Target (%s)\n", req.AuditType))
	sb.WriteString(fmt.Sprintf("- **Objective**: %s\n", req.Objective))
	if req.PlanPath != "" {
		sb.WriteString(fmt.Sprintf("- **Plan / Spec Path**: `%s` (read it directly with read_file)\n", req.PlanPath))
	}
	if strings.TrimSpace(req.PlanText) != "" {
		sb.WriteString("\n### Inline Plan / Acceptance Criteria\n")
		sb.WriteString(req.PlanText)
		sb.WriteString("\n")
	}
	if len(req.ArtifactPaths) > 0 {
		sb.WriteString(fmt.Sprintf("- **Artifact Paths**: %s (read them directly with read_file)\n", strings.Join(req.ArtifactPaths, ", ")))
	}
	if strings.TrimSpace(req.ArtifactText) != "" {
		sb.WriteString("\n### Inline Artifact Under Review (location prefix: `inline:<section>`)\n")
		sb.WriteString(req.ArtifactText)
		sb.WriteString("\n")
	}
	if req.DiffBase != "" {
		sb.WriteString(fmt.Sprintf("- **Git Diff Base**: `%s` (inspect via git_diff / git_status)\n", req.DiffBase))
	}
	if len(req.FocusPaths) > 0 {
		sb.WriteString(fmt.Sprintf("- **Starting Hint Paths (non-exhaustive — inspect callers, tests, and docs independently)**: %s\n", strings.Join(req.FocusPaths, ", ")))
	}
	if len(req.HostCommandOutputs) > 0 {
		sb.WriteString("\n### Pre-Run Host Verification Outputs (verify consistency against actual code/tests)\n")
		enc, _ := json.MarshalIndent(req.HostCommandOutputs, "", "  ")
		sb.WriteString(string(enc))
		sb.WriteString("\n")
	}
	sb.WriteString("\nBegin your independent inspection using the provided tools, then output the final strict JSON verdict.\n")
	return sb.String()
}

func (b *Builder) ReverifyUserPrompt(orig types.StartAuditRequest, req types.ReverifyRequest, priorFindings []types.Finding, inlineRev *types.InlineArtifactRev, coldStart bool) string {
	var sb strings.Builder
	if coldStart {
		sb.WriteString("## Cold-Start Re-Verification Round\nYou are starting from a clean context with zero prior conversational bias. Verify all open/prior findings directly against current files on disk.\n")
	} else {
		sb.WriteString("## Adversarial Re-Verification Round\n")
	}
	sb.WriteString("**Anti-Sycophancy Rule**: NEVER trust the author's prose explanation alone. Before marking ANY finding `FIXED` or `WITHDRAWN`, you MUST freshly inspect the affected files on disk using `read_file`/`git_diff` (or inspect the revised inline diff below). Keep ALL prior finding IDs in your output `findings` array (never drop unresolved findings silently). Watch specifically for fake fixes, weakened assertions, or bypassed invariants.\n\n")

	// Always include original audit scope so cold_start, failover restarts, and interrupted Round 1 retries retain full context.
	sb.WriteString(fmt.Sprintf("### Original Audit Scope (%s)\n", orig.AuditType))
	if orig.Objective != "" {
		sb.WriteString(fmt.Sprintf("- **Objective**: %s\n", orig.Objective))
	}
	if orig.PlanPath != "" {
		sb.WriteString(fmt.Sprintf("- **Plan / Spec Path**: `%s`\n", orig.PlanPath))
	}
	if strings.TrimSpace(orig.PlanText) != "" {
		sb.WriteString("- **Inline Plan / Acceptance Criteria**:\n" + orig.PlanText + "\n")
	}
	if orig.DiffBase != "" {
		sb.WriteString(fmt.Sprintf("- **Git Diff Base**: `%s`\n", orig.DiffBase))
	}
	if len(orig.FocusPaths) > 0 {
		sb.WriteString(fmt.Sprintf("- **Starting Hint Paths**: %s\n", strings.Join(orig.FocusPaths, ", ")))
	}
	artPaths := req.ArtifactPaths
	if len(artPaths) == 0 {
		artPaths = orig.ArtifactPaths
	}
	if len(artPaths) > 0 {
		sb.WriteString(fmt.Sprintf("- **Artifact Paths on Disk**: %s\n", strings.Join(artPaths, ", ")))
	}
	sb.WriteString("\n")

	if len(priorFindings) > 0 {
		sb.WriteString("### Prior Findings Ledger (keep exact finding IDs)\n")
		enc, _ := json.MarshalIndent(priorFindings, "", "  ")
		sb.WriteString(string(enc))
		sb.WriteString("\n\n")
	}
	if strings.TrimSpace(req.AuthorResponse) != "" {
		sb.WriteString("### Author Response / Rebuttal\n")
		sb.WriteString(req.AuthorResponse)
		sb.WriteString("\n\n")
	}
	if inlineRev != nil {
		sb.WriteString(fmt.Sprintf("### Revised Inline Artifact (Round %d, sha256=%s, changed=%v)\n", inlineRev.Round, inlineRev.SHA256, inlineRev.Changed))
		if inlineRev.Diff != "" {
			sb.WriteString("#### Computed Line Diff\n```diff\n")
			sb.WriteString(inlineRev.Diff)
			sb.WriteString("```\n")
		}
		sb.WriteString("#### Current Inline Text\n")
		sb.WriteString(inlineRev.Text)
		sb.WriteString("\n\n")
	}
	if len(req.HostCommandOutputs) > 0 {
		sb.WriteString("### Host Command Outputs\n")
		enc, _ := json.MarshalIndent(req.HostCommandOutputs, "", "  ")
		sb.WriteString(string(enc))
		sb.WriteString("\n\n")
	}
	sb.WriteString("Re-inspect the workspace now and emit the complete updated strict JSON RoundResult.\n")
	return sb.String()
}

func (b *Builder) WrapUpPrompt(turnsRemaining int) string {
	return fmt.Sprintf("Turn budget notice: only %d turn(s) remain in this round. Stop exploratory reading and emit your complete, evidence-grounded final JSON RoundResult now. Explicitly note any unverified areas rather than guessing.", turnsRemaining)
}

func (b *Builder) Rule1RejectionPrompt(unverifiedIDs []string) string {
	return fmt.Sprintf("Deterministic gate rejected premature closure/verdict: you marked finding(s) %v as FIXED or WITHDRAWN without freshly inspecting their affected repository file(s) on disk during this round (or without a changed inline artifact hash). Call read_file or git_diff on the affected files now to verify directly, then re-emit the updated JSON RoundResult.", unverifiedIDs)
}
