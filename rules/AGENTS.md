# CrossVerify (Cross-Model Independent Verification Gate)

An independent cross-model verifier MCP server (`crossverify`) is installed to catch same-family blind spots, incomplete plan implementations, fake tests, and broken project invariants.

## Mandatory Trigger Timings
- **Blind multi-option architectural selection (`audit_type: "option_selection"`):** When choosing among 2–3 distinct architectural approaches BEFORE drafting a full design doc — record your own recommendation privately FIRST, then call `verify_start` with `audit_type: "option_selection"` and structured `options: [{id, title, summary}, ...]`. **Strict Two-Way Blind Handoff:** do NOT disclose your own preferred option anywhere in `objective`, `options`, `artifact_text`, disk `artifact_paths`, workspace drafts, or `verify_reverify` responses; after receiving the reviewer's independent pick, present both recommendations side-by-side to the user.
- **Design docs & implementation plans (`audit_type: "design_or_plan"`):** After finishing a non-trivial design spec, architecture proposal, or multi-step implementation plan — before asking the user to approve or starting implementation — call `verify_start` with `audit_type: "design_or_plan"` and `artifact_paths` (or `artifact_text`).
- **Substantial code delivery / pre-commit (`audit_type: "code_delivery"`):** After completing a feature, bugfix, or refactor — before declaring the task complete or running `git commit` — run local tests, then call `verify_start` with `audit_type: "code_delivery"` (defaults to `delivery_mode: "pre_commit"`, which audits committed + staged + working-tree changes and exempts post-review commit/push/PR/merge steps), `plan_path`/`plan_text`, `diff_base`, and `host_command_outputs` containing fresh test results.
  - **Multi-Task incremental commits:** When committing an individual intermediate Task out of a larger multi-Task plan, pass ONLY that Task's scope in `plan_text` (not the unfinished full multi-Task plan); run a full-plan `code_delivery` audit before final branch delivery/merge.
- **Critical standalone artifacts (`audit_type: "general_artifact"`):** Before finalizing high-impact migrations, test plans, security/policy configs, or operational runbooks — call `verify_start` with `audit_type: "general_artifact"` and `artifact_paths` (or `artifact_text`).

## Token-Saving Exemptions (Do NOT Trigger)
- Pure Q&A, code explanation, single-obvious-path brainstorming, or exploratory searches with no deliverable.
- Trivial 1–2 line edits (typos, comments, formatting, single config tweak) unless the user explicitly asks to verify. Note: because the `PreToolUse` / Git commit hook checks for a recent `code_delivery` `PASS` regardless of diff size, ask the user before committing a trivial exempted edit with `CROSSVERIFY_SKIP_HOOK=1`.
- If the user explicitly instructs you to skip CrossVerify for a commit, run `git commit` with `CROSSVERIFY_SKIP_HOOK=1` as a leading environment assignment (never inside commit message text).

## Handoff & Loop Rules
- Keep `reviewer_count` at default (`1`) unless the user requests multi-model verification or explicit `models`.
- Stay strictly neutral: pass file/plan pointers and concise `objective`, never lobby the reviewer.
- Poll `verify_status` until terminal; only act on `PASS` when `status == "completed"`; follow `SKILL.md` for `NEEDS_HOST_EVIDENCE`, `FAIL` (`verify_reverify`), `ESCALATE`, and `failed`/`interrupted`/`cancelled` recovery.
