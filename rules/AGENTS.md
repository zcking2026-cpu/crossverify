# CrossVerify (Cross-Model Independent Verification Gate)

An independent cross-model verifier MCP server (`crossverify`) is installed to catch same-family blind spots, incomplete plan implementations, fake tests, and broken project invariants.

## Mandatory Trigger Timings & Small-Batch Discipline
- **Small-Batch Module Verification:** Break large multi-module changes into smaller, focused per-module verification batches instead of accumulating a massive multi-thousand-line diff. Develop on feature/WIP branches (default gate allows free local WIP commits on non-protected branches and gates `git push` plus direct `main`/`master` `commit`/`merge`; set `CROSSVERIFY_HOOK_MODE=strict` to gate every local commit).
- **Blind multi-option architectural selection (`audit_type: "option_selection"`):** When choosing among 2–3 distinct architectural approaches BEFORE drafting a full design doc — record your own recommendation privately FIRST, then call `verify_start` with `audit_type: "option_selection"` and structured `options: [{id, title, summary}, ...]`. **Strict Two-Way Blind Handoff:** do NOT disclose your own preferred option anywhere in `objective`, `options`, `artifact_text`, disk `artifact_paths`, workspace drafts, or `verify_reverify` responses; after receiving the reviewer's independent pick, present both recommendations side-by-side to the user.
- **Design docs & implementation plans (`audit_type: "design_or_plan"`):** After finishing a non-trivial design spec, architecture proposal, or multi-step implementation plan — before asking the user to approve or starting implementation — call `verify_start` with `audit_type: "design_or_plan"` and `artifact_paths` (or `artifact_text`).
- **Substantial code delivery (`audit_type: "code_delivery"`):** After completing a feature, bugfix, or module batch — before pushing (`git push`) or committing/merging directly onto `main`/`master` — run local tests, then call `verify_start` with `audit_type: "code_delivery"` (defaults to `delivery_mode: "pre_commit"`, which audits committed + staged + working-tree changes and exempts post-review commit/push/PR/merge steps), `plan_path`/`plan_text`, `diff_base`, and `host_command_outputs` containing fresh test results.
  - **Multi-Task incremental scope:** When verifying an individual intermediate Task out of a larger multi-Task plan, pass ONLY that Task's scope in `plan_text` (not the unfinished full multi-Task plan).
- **Critical standalone artifacts (`audit_type: "general_artifact"`):** Before finalizing high-impact migrations, test plans, security/policy configs, or operational runbooks — call `verify_start` with `audit_type: "general_artifact"` and `artifact_paths` (or `artifact_text`).

## Token-Saving Exemptions (Do NOT Trigger)
- Pure Q&A, code explanation, single-obvious-path brainstorming, or exploratory searches with no deliverable.
- Trivial 1–2 line edits (typos, comments, formatting, single config tweak) unless the user explicitly asks to verify.
- If the user explicitly instructs you to skip CrossVerify for a gated Git operation, run it with `CROSSVERIFY_SKIP_HOOK=1` as a leading environment assignment (never inside commit message text).

## Handoff, Anti-Bloat & Stop-Loss Rules
- Keep `reviewer_count` at default (`1`) unless the user requests multi-model verification or explicit `models`.
- Stay strictly neutral: pass file/plan pointers and concise `objective`, never lobby the reviewer.
- Poll `verify_status` until terminal (default `detail: "compact"` saves context; pass `detail: "full"` only when full findings/evidence are needed); only act on `PASS` when `status == "completed"`.
- **Anti-Bloat Pushback:** If a reviewer raises an over-engineered or out-of-scope edge-case `HIGH` finding, FIRST push back in `author_response` citing `THREAT_MODEL.md` (if present) and concrete `file:line` facts to request downgrading it to `MEDIUM`/`LOW`. Do **NOT** pile on hundreds of lines of heavy defensive code merely to appease the reviewer.
- **Cross-Audit Stop-Loss (Max 2 Audits per Batch):** If the same batch of changes fails to converge across **2 consecutive audit sessions** due to derivative/edge-case findings, **STOP proactively**, report total elapsed time, rounds, and remaining items to the user, and offer three explicit options: **(1) narrow scope / defer edge cases, (2) human terminal sign-off via `crossverify approve --id <audit_id> --reason "..."`, or (3) explicitly authorize continuing**. Never auto-steer into opening a 3rd audit.
- **Human-Only Sign-Off:** Never run `crossverify approve` yourself (it requires an interactive human TTY and is blocked by `PreToolUse`).
- Follow `SKILL.md` for `NEEDS_HOST_EVIDENCE`, `FAIL` (`verify_reverify`), `ESCALATE`, and `failed`/`interrupted`/`cancelled` recovery.
