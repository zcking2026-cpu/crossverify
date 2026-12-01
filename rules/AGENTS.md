# CrossVerify (Cross-Model Independent Verification Gate)

An independent cross-model verifier MCP server (`crossverify`) is installed to catch same-family blind spots, incomplete plan implementations, fake tests, and broken project invariants.

## Mandatory Trigger Timings
- **Design docs & implementation plans (`audit_type: "design_or_plan"`):** After finishing a non-trivial design spec, architecture proposal, or multi-step implementation plan — before asking the user to approve or starting implementation — call `verify_start` with `audit_type: "design_or_plan"` and `artifact_paths` (or `artifact_text`).
- **Substantial code delivery / pre-commit (`audit_type: "code_delivery"`):** After completing a feature, bugfix, or refactor — before declaring the task complete or running `git commit` — run local tests, then call `verify_start` with `audit_type: "code_delivery"`, `plan_path`/`plan_text`, `diff_base`, and `host_command_outputs` containing the fresh test results.

## Token-Saving Exemptions (Do NOT Trigger)
- Pure Q&A, code explanation, brainstorming questions, or exploratory searches with no deliverable.
- Trivial 1–2 line edits (typos, comments, formatting, single config tweak) unless the user explicitly asks to verify.
- If the user explicitly instructs you to skip CrossVerify for a commit, run `git commit` with `CROSSVERIFY_SKIP_HOOK=1`.

## Handoff & Loop Rules
- Keep `reviewer_count` at default (`1`) unless the user requests multi-model verification or explicit `models`.
- Stay strictly neutral: pass file/plan pointers and concise `objective`, never lobby the reviewer.
- Poll `verify_status` until terminal; follow `SKILL.md` for `NEEDS_HOST_EVIDENCE`, `FAIL` (`verify_reverify`), and `ESCALATE` (stop and ask the user).
