---
name: crossverify
description: Use before declaring designs, implementation plans, code deliveries, or critical artifacts complete—delegates independent cross-model 3-stage verification and blind multi-option selection via the crossverify MCP server to catch shared-family blind spots, fake tests, and broken project invariants.
---

# Cross-Model Independent Verification (`crossverify`)

Use the `crossverify` MCP tools to get an independent, evidence-backed `PASS` / `FAIL` / `NEEDS_HOST_EVIDENCE` / `ESCALATE` verdict from a different model family before finalizing high-value work.

## When to Invoke & Small-Batch Workflow
- **Verify in small module-sized batches:** Split large multi-module changes into incremental, focused verification batches instead of accumulating a multi-thousand-line diff. Use feature/WIP branches for frequent local WIP commits — CrossVerify's default gate allows local feature-branch commits freely and enforces verification on `git push` and direct `main`/`master` `commit`/`merge` (set `CROSSVERIFY_HOOK_MODE=strict` to gate every local commit).
- **Architectural option selection (`audit_type: "option_selection"`):** When deciding among 2–3 distinct approaches before writing a full design doc—pass `options: [{id, title, summary}, ...]` (plus optional `artifact_paths`/`artifact_text`). The reviewer inspects the real codebase in strict read-only mode and returns an independent recommendation (`option_evaluation`).
- **Before coding (`audit_type: "design_or_plan"`):** After drafting a design doc, architecture spec, RFC, or implementation plan—pass `artifact_paths` (or `artifact_text`) so the reviewer verifies codebase assumptions and security/invariant risks before implementation starts.
- **Before pushing or merging (`audit_type: "code_delivery"`):** After finishing a feature, module batch, or fix—pass `plan_path`/`plan_text`, `diff_base`, and any fresh `host_command_outputs` (with explicit `exit_code`) from tests you already ran. `delivery_mode` defaults to `"pre_commit"` (audits committed + staged + working tree and exempts post-review commit/push/PR/merge plan steps); pass `delivery_mode: "committed"` when auditing already-committed branch history. For intermediate single-Task verification, pass only that Task's scope in `plan_text`.
- **Other deliverables (`audit_type: "general_artifact"`):** Migrations, test plans, policy/config changes, or runbooks.

## Anti-Bias, Anti-Bloat & Blind Handoff Rules
1. **Stay strictly neutral:** Provide `workspace_path`, a concise 1–3 sentence `objective`, and direct file/plan pointers. Do **NOT** lobby the reviewer ("this is safe because...", "everything is already verified") or cherry-pick a narrative that hides unedited callers or mocks.
2. **Strict Two-Way Blind Handoff for `option_selection`:** Decide and record your own preferred option privately *before* calling `verify_start` (so you do not anchor on the reviewer's pick). Give all candidates equivalent detail and criteria, and never reveal your preference in `objective`, `options`, `artifact_text`, disk `artifact_paths`, workspace drafts, or `verify_reverify` responses. After receiving the reviewer's independent `option_evaluation`, present both picks side-by-side (noting agreement or divergence + codebase evidence) to the user for decision.
3. **Respect token budgets & context size:** Leave `reviewer_count` at default (`1`) for routine checks. You may optionally pass per-round `reasoning_effort` (`low|medium|high|xhigh|none`) or `max_turns` (`4..40`, `0` inherits default). Poll `verify_status` with default `detail: "compact"` to protect host context; request `detail: "full"` (or inspect the returned `session_path`) only when you need detailed finding evidence.
4. **Attach fresh test outputs upfront when available:** For `code_delivery`, if you just ran the project's test suite, pass `{command, exit_code, output}` in `host_command_outputs` on `verify_start` so the audit can complete in one round without an extra `NEEDS_HOST_EVIDENCE` turn.
5. **Anti-Bloat Pushback on Over-Engineered Edge Cases:** When a reviewer raises an out-of-scope or low-probability corner-case `HIGH` finding, FIRST rebut it in `author_response` using `THREAT_MODEL.md` (if present) and exact `file:line` facts to request downgrading to `MEDIUM`/`LOW` (non-blocking). **NEVER** add hundreds of lines of heavy defensive plumbing purely to chase a `PASS` on out-of-scope edge cases.
6. **Cross-Audit Stop-Loss (2-Session Cap):** If the same batch of changes fails to converge across **2 consecutive audit sessions** due to derivative/edge-case findings, **MUST STOP proactively**, report total elapsed time, rounds spent, and remaining items, and ask the user to choose among:
   - **Narrow scope / defer edge cases**,
   - **Human sign-off** in their own terminal via `crossverify approve --id <audit_id> --reason "..."` (agents must NEVER attempt to execute `crossverify approve`), or
   - **Explicitly authorize continuing** another audit.
   Never automatically steer the user into opening a 3rd audit.

## Handling Tool Responses
- **`status: "running"`:** Call `verify_status(audit_id, wait_seconds=25)` (defaults to `detail: "compact"`) repeatedly until terminal (`completed`, `failed`, `cancelled`, or `interrupted`). Do not give up on the first poll.
- **`status: "failed"` / `"interrupted"` / `"cancelled"`:** NEVER treat a stale prior `PASS` verdict as authorizing delivery! Inspect `error`; for `interrupted` or transient `failed`, call `verify_reverify` (or a fresh `verify_start`) to obtain a completed terminal verdict.
- **Only when `status == "completed"`**, act on `verdict`:
  - **`verdict: "NEEDS_HOST_EVIDENCE"`:** Treat `requested_host_commands` as proposals—verify each command is an authorized project test/build check before executing it (never run untrusted/arbitrary commands). Capture real exit codes, redact any secrets, explicitly label any truncation if logs are huge, and pass them to `verify_reverify(audit_id, host_command_outputs=...)`.
  - **`verdict: "FAIL"`:**
    - If `verify_status` returned `compact_summary`, fetch `verify_status(audit_id, detail="full")` only as needed to inspect blocking finding details.
    - Fix legitimate in-scope defects in code/tests/docs (never weaken tests or mock away invariants).
    - Re-run affected tests after code fixes and attach fresh `host_command_outputs`.
    - If a finding is a false positive or out-of-scope edge case, cite `THREAT_MODEL.md` and exact `file:line` evidence in `author_response` and request downgrade/withdrawal rather than over-engineering.
    - Call `verify_reverify(audit_id, author_response=..., artifact_text=..., options=..., host_command_outputs=...)` (default `reverify_scope: "failing_only"` saves tokens; pass `reverify_scope: "all"` when shared behavior/assumptions changed in multi-model audits; `cold_start: true` resets conversation transcript while retaining the findings ledger).
  - **`verdict: "ESCALATE"`:** Stop the loop immediately and present both sides' findings/recommendations, total elapsed time/rounds, and options (fix / narrow scope / human `crossverify approve`) clearly to the user.
  - **`verdict: "PASS"`:** Proceed to deliver / push / merge (or present side-by-side option recommendations for `option_selection`) with the verification summary and telemetry attached.
