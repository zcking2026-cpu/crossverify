---
name: crossverify
description: Use before declaring designs, implementation plans, code deliveries, or critical artifacts complete—delegates independent cross-model 3-stage verification via the crossverify MCP server to catch shared-family blind spots, fake tests, and broken project invariants.
---

# Cross-Model Independent Verification (`crossverify`)

Use the `crossverify` MCP tools to get an independent, evidence-backed `PASS` / `FAIL` / `NEEDS_HOST_EVIDENCE` / `ESCALATE` verdict from a different model family before finalizing high-value work.

## When to Invoke
- **Before coding (`audit_type: "design_or_plan"`):** After drafting a design doc, architecture spec, RFC, or implementation plan—pass `artifact_paths` (or `artifact_text`) so the reviewer verifies codebase assumptions and security/invariant risks before implementation starts.
- **Before claiming code complete (`audit_type: "code_delivery"`):** After finishing a feature or fix—pass `plan_path`/`plan_text`, `diff_base`, and any fresh `host_command_outputs` from tests you already ran.
- **Other deliverables (`audit_type: "general_artifact"`):** Migrations, test plans, policy/config changes, or runbooks.

## Anti-Bias Handoff Rules
1. **Stay strictly neutral:** Provide `workspace_path`, a concise 1–3 sentence `objective`, and direct file/plan pointers. Do **NOT** lobby the reviewer ("this is safe because...", "everything is already verified") or cherry-pick a narrative that hides unedited callers or mocks.
2. **Respect token budgets:** Leave `reviewer_count` at default (`1`) for routine checks. Only pass `reviewer_count: 2` or explicit `models: [...]` for critical milestones or when the user asks for multi-model review.
3. **Attach fresh test outputs upfront when available:** For `code_delivery`, if you just ran the project's test suite, pass `{command, exit_code, output}` in `host_command_outputs` on `verify_start` so the audit can complete in one round without an extra `NEEDS_HOST_EVIDENCE` turn.

## Handling Tool Responses
- **`status: "running"`:** Call `verify_status(audit_id, wait_seconds=25)` repeatedly until terminal (`completed`, `failed`, `cancelled`, or `interrupted`). Do not give up on the first poll.
- **`verdict: "NEEDS_HOST_EVIDENCE"`:** Run the exact commands listed in `requested_host_commands` verbatim in the workspace, capture their real exit codes and raw outputs without editing, and pass them to `verify_reverify(audit_id, host_command_outputs=...)`.
- **`verdict: "FAIL"`:**
  - Fix legitimate defects in the code/tests/document (never weaken tests or mock away invariants to make findings disappear).
  - If you believe a finding is a false positive, cite exact `file:line` code evidence in `author_response`.
  - Call `verify_reverify(audit_id, author_response=..., artifact_text=...)` (default `reverify_scope: "failing_only"` saves tokens; pass `reverify_scope: "all"` if you want regression checks across all participating models, or `cold_start: true` for a zero-bias fresh context).
- **`verdict: "ESCALATE"`:** Stop the loop immediately and present both the reviewer's findings/evidence and your rebuttal clearly to the user for a human decision.
- **`verdict: "PASS"`:** Proceed to deliver / merge with the verification summary attached.
