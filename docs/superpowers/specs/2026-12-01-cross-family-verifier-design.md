# Cross-Model Independent Verifier (`crossverify`) — Design Document

- **Date:** 2026-12-01
- **Status:** Ready for User Approval
- **Target Workspace:** `d:\Project\ai程序插件\互相审查`

---

## 1. Intent & Why

When an AI coding agent implements a feature or writes a design/plan and then reviews its own work (or asks another instance of the same model family to review it), both share the same architectural biases and implicit assumptions. Subtle gaps—skipped plan items, superficially wired code, self-deceiving tests that mock away the real behavior, hallucinated codebase assumptions in plans, or broken project invariants—regularly slip through self-review.

This project builds a **cross-client, multi-model Independent Verification Gate (`crossverify`)** designed primarily for **Windows Desktop AI coding apps** (Antigravity Desktop, Codex Desktop, Claude Desktop, and any other MCP-capable client). Its purpose is to let the current host agent hand off code deliveries, design docs, implementation plans, or other reviewable artifacts to one or more independent reviewer models—using existing subscriptions/quotas routed through the local **`yetone/magpie`** gateway (with a clean extension point for native headless CLIs in V2)—to independently inspect the repository and issue an evidence-backed **`PASS` / `FAIL` / `NEEDS_HOST_EVIDENCE` / `ESCALATE`** judgment.

---

## 2. Core Verification Model (Full-Lifecycle 3-Stage Gate)

Every audit enforces a progressive three-stage verification flow tailored to the artifact under review (`audit_type`). In **all** modes, the reviewer inspects real repository artifacts directly rather than trusting prose summaries from the host agent:

### Mode A: `code_delivery` (Default — Implemented Code & Feature Verification)
1. **Stage 1 — Plan / Spec & Feature Compliance**
   - Reads the plan, specification, or stated task objective and verifies requirement by requirement against the actual codebase.
   - Catches missing requirements, half-implemented stubs, unwired dead code, or silent scope drift.
2. **Stage 2 — Code Implementation & Test Integrity**
   - Audits implementation solidity (edge cases, error handling, state/concurrency correctness, real integration with existing modules).
   - Audits whether tests genuinely verify the behavior rather than cheating via excessive mocking, tautological assertions, or skipped paths.
   - Executes project-allowlisted verification commands directly when configured & trusted (or falls back to requesting exact command execution from the host agent and inspecting raw outputs on re-verification).
3. **Stage 3 — Dynamic Project-Specific Invariant & Security Red-Teaming**
   - **Never relies on a hardcoded domain checklist.** The reviewer dynamically derives the current project's critical invariants from the repo's architecture, docs, rules (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, specs), and existing guards/tests.
   - Conducts adversarial red-teaming against those derived invariants and general security/safety boundaries (bypass paths, race conditions, privilege/state violations, resource/budget leaks, etc.).

### Mode B: `design_or_plan` (Design Docs, Implementation Plans, RFCs, Specs)
Allows any design document, implementation plan, architecture proposal, or migration spec to be independently audited by a different model family **before code is written** (and re-verified across revision rounds):
1. **Stage 1 — Goal Coverage & Codebase Reality Check**
   - Verifies the design/plan covers all stated requirements and goals without silent gaps.
   - Independently reads the real repository to verify every assumption the design/plan makes about existing modules, interfaces, dependencies, and constraints (catches "hallucinated codebase assumptions").
2. **Stage 2 — Feasibility, Edge Cases & Verifiability**
   - Audits state transitions, failure/recovery paths, concurrency/ordering hazards, internal contradictions, missing rollback/migration steps, and whether the plan defines concrete, non-cheating verification criteria.
   - Does not require runnable tests or code diffs (Stage 2 verification commands are skipped unless explicitly applicable).
3. **Stage 3 — Pre-Implementation Invariant & Security Red-Teaming**
   - Dynamically derives the project's core invariants from the repo and the proposed design, then red-teams the design itself to catch structural bypasses, trust-boundary flaws, or invariant violations before a single line of code is written.

### Mode C: `general_artifact` (Other Reviewable Artifacts)
Covers any other workspace artifact requiring cross-family peer review (e.g., test plans, config/policy changes, SQL/schema migrations, runbooks, prompts/skills). Applies the same evidence-grounded 3-stage structure (Objective & Fact Alignment → Completeness & Edge Cases → Dynamic Invariant & Safety Audit) without assuming code diffs or test commands exist.

Across all modes, every finding requires concrete evidence (`file:line`, section quote, `git diff`, or actual command exit code + output). "Looks good" without direct inspection evidence is forbidden.

---

## 3. Goals, Non-Goals, and Anti-Goals

### Goals
- **Desktop-first cross-client universality:** Works identically in Antigravity Desktop, Codex Desktop, and Claude Desktop via a single local **Stdio MCP Server** (plus a thin CLI for local testing/diagnostics and a portable `SKILL.md` instructing host agents on neutral handoff).
- **Full-lifecycle review:** Supports code deliveries (`code_delivery`), design docs & implementation plans (`design_or_plan`), and general workspace artifacts (`general_artifact`).
- **Flexible, cost-aware multi-model selection:**
  - Configurable reviewer count (`reviewer_count`, defaulting to **`1`** to preserve token budget, scalable to `2`, `3`, ... per call or in config).
  - Supports **explicit model pinning** (`models: [...]`) for exact cost/strength control per task.
  - When auto-selecting, automatically identifies the host model family and strictly excludes it from reviewer selection (preferring distinct non-host families first when `reviewer_count > 1`); fails closed if host family is unknown and no explicit models are passed.
- **Multi-round adversarial loop & token-saving re-verification:**
  - Independent cold audit → host fixes or submits code-backed rebuttal → same-session re-verification reading fresh disk files to catch fake fixes or loosened tests → `PASS` or `ESCALATE` to the human upon round cap/stalemate (plus optional `cold_start: true` to shed prior context).
  - When multiple models participate, findings are deterministically correlated into consensus issues vs. single-model catches; on `verify_reverify`, defaults to **re-running only the model(s) that did not `PASS`** (`reverify_scope: "failing_only"`) to conserve tokens, with an explicit `reverify_scope: "all"` option for full regression sweeps.
- **Hybrid tool permissions & strict test-evidence gate:** Strictly read-only file/search/git inspection by default; optional execution of explicitly trusted per-project verification commands (e.g., `go test ./...`, `pytest`). When no trusted commands are available on `code_delivery` and the reviewer requests test execution, the gate strictly blocks `PASS` (`NEEDS_HOST_EVIDENCE`) until the host supplies real command outputs (and allows pre-attaching outputs on `verify_start` to avoid extra round-trips).
- **Desktop MCP timeout resilience:** Hybrid sync-wait + automatic async background continuation (`audit_id` polling) so 1–5 minute deep reasoning audits never die on Desktop MCP ~60s tool timeouts.
- **Pluggable dual-backend architecture (Approach C):** Clean `ReviewerEngine` boundary with **V1 shipping `magpie-api`** (talking to local `yetone/magpie` at `http://127.0.0.1:3425/v1`) and **V2 slot for `native-cli`** (`agy -p`, `codex exec`, `claude -p`).

### Non-Goals
- **Not an auto-fixer:** The verifier never edits, creates, or deletes repository files.
- **Not a credential/OAuth manager:** Delegates all subscription/key management to Magpie (V1) or native CLIs (V2).
- **Not a hardcoded compliance scanner:** No static business-domain rulebook baked into the tool.
- **Not a GitHub PR bot / cloud service:** Local-first desktop workflow in V1.
- **Not implementing `native-cli` in V1:** Interface and data contracts are designed for it, but implementation is deferred to V2.

### Anti-Goals (Failure Conditions Even If Technically Working)
- **Rubber-stamping / Sycophancy:** Approving a host rebuttal on persuasive prose without re-reading the changed files from disk.
- **Context poisoning:** Letting the host agent cherry-pick files or frame the prompt so the reviewer misses unedited callers, middleware, or test mocks.
- **Silent desktop timeout death:** Losing an in-progress multi-minute audit because Claude Desktop or Codex Desktop aborted a blocking MCP call.
- **Accidental same-family self-review:** Routing a Gemini host to a Gemini fallback model (e.g., via Magpie bare-model auto pools).
- **Repo-poisoned arbitrary command execution:** Blindly executing commands defined inside an untrusted repository's config file without user trust approval.

---

## 4. Approaches Considered & Selection

Three architectural approaches were evaluated before selecting the design:

| Approach | Summary | Trade-offs | Decision |
| :--- | :--- | :--- | :--- |
| **A. Pure Magpie API Gateway** | Built-in read-only tool loop calling `yetone/magpie` (`127.0.0.1:3425/v1`) for all models. | Lowest client dependency (no need to install `agy`/`codex`/`claude` CLIs); works immediately with Desktop apps; full control over anti-bias isolation and quota routing. **Trade-off:** Proxying personal OAuth subscriptions via Magpie carries provider ToS/rate-limit/ban risk; requires maintaining our own lightweight tool loop and cross-protocol tolerance. | Not chosen as sole permanent path (too locked in if provider ToS tightens). |
| **B. Native Official CLI Orchestration** | Outer MCP/CLI orchestrator spawns official headless CLIs (`agy -p`, `codex exec`, `claude -p`) in read-only mode. | Lowest account/ToS risk (direct official clients; Magpie can stay in `switch-only` mode); reuses each vendor's native agent loop. **Trade-off:** Requires installing & authenticating every CLI locally (currently none of `agy`/`codex`/`claude` are installed on the user's Windows PATH — the user works purely in Desktop apps); three divergent CLI flag/non-TTY/session-resume quirks to maintain. | Deferred to V2 backend. |
| **C. Pluggable Dual-Backend Architecture** | Shared upper verification protocol (3-stage gate, anti-bias framing, cross-family exclusion, configurable multi-model fan-out, session/round state machine, timeout-safe MCP/CLI) over a pluggable `ReviewerEngine` interface supporting both `magpie-api` and `native-cli`. | Ships fast on Desktop apps today via `magpie-api` (V1) while preserving a zero-rewrite migration path to `native-cli` (V2) or mixed per-model routing (e.g., sensitive primary account via CLI, API keys/secondary accounts via Magpie). Small extra cost of one clean engine interface. | **Selected by user (V1: `magpie-api`).** |

---

## 5. System Architecture & Key Design Decisions

> **Decision Attribution Legend:**
> - **[User Decided]** = Explicitly confirmed by the user during brainstorming.
> - **[Author Call]** = Engineering call proposed by the author for user review/override.

### 5.1 Distribution, Language & Entry Points
- **[Author Call] Language & Packaging:** Written in **Go**, compiled into a **single zero-dependency binary (`crossverify.exe` on Windows)**.
  - *Why:* Windows Desktop apps (Antigravity, Codex, Claude Desktop) often spawn Stdio MCP servers with stripped `PATH` environments. A single static `.exe` avoids Python `venv`/GBK encoding issues and Node `nvm`/`node_modules` resolution failures, while Go goroutines fit concurrent multi-model auditing and async job management naturally.
  - All model mappings, family routing, trusted commands, and optional prompt overrides live in external config/template files so users can tune behavior without recompiling.
- **[Author Call] Binary Subcommands:**
  - `crossverify mcp` — Stdio MCP server (primary entry point for Desktop apps).
  - `crossverify audit` / `reverify` / `status` / `cancel` — Thin CLI over the exact same core service for direct terminal testing/debugging.
  - `crossverify doctor` — Checks config validity, Magpie gateway connectivity, available models per configured family, and host-family exclusion setup.
  - `crossverify trust add <workspace_path>` — Registers/updates trusted allowlisted verification commands for a workspace.
- **[Author Call] Cross-Client Companion Skill (`skills/crossverify/SKILL.md`):**
  - A portable Markdown Skill installable into Antigravity (`~/.gemini/config/skills/`), Codex, and Claude (via `magpie library` or client skill folder).
  - Covers the full delivery lifecycle: calling `design_or_plan` review on design docs and implementation plans before coding, calling `code_delivery` review before declaring implementation complete, and calling `general_artifact` on any other reviewable deliverable.
  - Instructs the host agent: (1) pass neutral scope/artifact/plan pointers without editorializing; (2) poll `verify_status` cleanly when an audit returns `running`; (3) when responding to `FAIL`, actually revise the artifact/code or provide concrete `file:line`/command output evidence rather than arguing abstractly; (4) stop and escalate to the user on `ESCALATE`.

### 5.2 Pluggable Backend Boundary (`ReviewerEngine`)
- **[User Decided]** Approach C with V1 implementing `magpie-api` and V2 slot for `native-cli`.
- **[Author Call] Abstraction Level:** Because `magpie-api` requires our own multi-turn tool loop while `native-cli` runs an opaque vendor tool loop, the pluggable boundary sits at the **audit round** level rather than the raw LLM turn level:

```go
type ReviewerEngine interface {
    Kind() string // "magpie-api" | "native-cli"
    Health(ctx context.Context, target ModelTarget) EngineHealth
    RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundResult, error)
}
```

- **`MagpieAPIEngine` (V1):**
  - Connects to local Magpie gateway (`http://127.0.0.1:3425/v1` by default, configurable URL and gateway key).
  - Uses explicit `provider/model` identifiers (e.g., `codex/gpt-5.4`, `claude/claude-opus-4-6`, `antigravity/gemini-2.5-pro`) so Magpie never performs ambiguous bare-name routing into an unintended model family.
  - **Protocol resilience (specifically addressing known Magpie cross-protocol edge cases):**
    - Uses **non-streaming** requests (`stream: false`) per tool-calling turn to avoid SSE tool-delta `index` bugs and fragmented JSON streams (progress updates are emitted cleanly after every completed turn/tool call).
    - Normalizes empty tool arguments `""` → `"{}"`; retries malformed tool-call JSON up to 2 times with a corrective message before failing the turn.
    - Supports `openai_chat` (`/v1/chat/completions`, default) and optionally `anthropic_messages` (`/v1/messages`) per target entry if a specific upstream provider behaves better on its native dialect.
  - **Failover & Target Validation Rules [Author Call]:**
    - On HTTP `429`/`403`/5xx, when no explicit `models` list was specified (auto-routing), failover tries remaining configured candidates (preferring same target family first, then other eligible non-host families)—never silently falling back into `host_family`.
    - When the caller **explicitly** passed `models` (or `target_families`), failover is strictly constrained to candidates matching that explicit request (if a pinned model fails, return an explicit error rather than silently switching to a different model the user did not authorize).
    - Transcripts stay dialect-native per candidate; if failover switches to a different model or API dialect mid-round or on Round 2, the engine restarts that round cold (seeded with the original scope + open findings ledger, equivalent to `cold_start: true`) instead of brittle cross-dialect transcript translation.
    - All explicitly requested `models` must map to an entry declared in `config.yaml` (so every model carries a verified `family` tag for fail-closed same-family protection); unmapped model IDs are rejected with an actionable message pointing to `config.yaml` / `crossverify doctor`.
- **`NativeCLIEngine` (V2 extension slot — not built in V1):**
  - Will adapt `agy -p --output-format json`, `codex exec`, and `claude -p --output-format json` into `RunRound` with session-resume tokens and OS-level read-only flags, reusing 100% of the MCP server, session store, 3-stage prompt contract, verdict gate, and multi-model correlation synthesizer.

### 5.3 MCP Tool Surface & Desktop Timeout Protection
- **[Author Call] Timeout-Safe Hybrid Async Pattern:**
  - Every long-running call (`verify_start`, `verify_reverify`) spawns an internal background job managed by the MCP server process and waits up to `wait_seconds` (default `25`s, configurable `0`–`50`s; also sends MCP `notifications/progress` if the client provided a progress token).
  - If the audit finishes within `wait_seconds`, the full report is returned immediately.
  - If still running, the tool returns cleanly with `status: "running"`, `audit_id`, current phase/turn summary (e.g., `"round 1, turn 6/20, reading internal/auth/policy.go"`), and `next_action: "call verify_status"`. The host agent then calls `verify_status(audit_id, wait_seconds=25)` until terminal (`completed` / `failed` / `cancelled` / `interrupted`).
  - *Why:* Eliminates silent ~60s timeouts in Claude Desktop, Codex Desktop, and IDE MCP clients without dropping state.
- **[Author Call] MCP Tools (5 tools):**
  1. `verify_start`:
     - Required: `workspace_path` (absolute path to repo root), `objective` (neutral 1–3 sentence description of what is being verified).
     - Artifact Type: `audit_type` (`"code_delivery"` default | `"design_or_plan"` | `"general_artifact"`).
     - Scope: `artifact_paths` (required for `design_or_plan` / `general_artifact` unless `artifact_text` is provided — e.g., design doc, implementation plan, migration spec inside workspace), `artifact_text` (optional inline document if not yet saved to disk), `plan_path` / `plan_text` (for `code_delivery`, the plan or acceptance criteria to verify against), `diff_base` (for `code_delivery`, e.g., `HEAD`, `main`, or `uncommitted`), `focus_paths` (optional hint paths — explicitly labeled to the reviewer as *starting hints only, not exhaustive*), `host_command_outputs` (optional pre-run `{command, exit_code, output}` array for `code_delivery`, allowing the host to supply fresh test outputs upfront and pass in a single round without an extra `NEEDS_HOST_EVIDENCE` round-trip).
     - Model Selection **[User Decided]**: `models` (optional explicit list of configured model IDs/aliases to run, e.g. `["codex/gpt-5.4"]` or `["claude/claude-opus-4-6", "codex/gpt-5.4"]`), `reviewer_count` (optional integer overriding config default of `1`; ignored when explicit `models` is provided), `target_families` (optional family filter for auto-selection), `caller_family` (optional host-family override), `allow_same_family` (bool, default `false`).
     - Execution: `wait_seconds` (default `25`).
  2. `verify_status`:
     - Inputs: `audit_id`, `wait_seconds` (default `25`).
     - Returns live progress snapshot while running, or the full structured verification report when complete.
  3. `verify_reverify`:
     - Inputs: `audit_id`, `author_response` (neutral summary of fixes made or code-backed dispute per finding ID), `artifact_text` (optional revised inline draft when re-verifying an inline `design_or_plan` / `general_artifact` audit), `artifact_paths` (optional workspace file paths when promoting an inline draft to disk), `host_command_outputs` (optional array of `{command, exit_code, output}` for commands the verifier asked the host to run), `reverify_scope` (`"failing_only"` default | `"all"` — controls whether multi-model audits re-run only non-passing models to save tokens or re-run every participating model for regression checking), `cold_start` (bool, default `false`), `wait_seconds` (default `25`).
     - Default (`cold_start: false`): Resumes each selected reviewer's session so it remembers prior findings, while **explicitly instructing and enforcing** fresh disk reads (or revised inline artifact hash diff) before closing any finding.
     - Cold-start (`cold_start: true`): Starts a brand-new model context containing only the original objective/plan, the open finding list, and current workspace files—eliminating any chance the prior session was talked into leniency.
  4. `verify_cancel`:
     - Inputs: `audit_id`. Cancels the active HTTP request and terminates any running verification subprocess tree cleanly.
  5. `verify_models`:
     - Inputs: optional `caller_family`.
     - Reports detected `host_family`, configured reviewer models (with IDs/aliases, families, default `reviewer_count`), Magpie gateway health, and which models Magpie currently exposes via `/v1/models`.

### 5.4 Host Family Detection & Model Selection Rules
- **[Author Call] Detection Precedence (Fail-Closed):**
  1. Explicit `caller_family` argument on the MCP tool call.
  2. Server-process environment variable `CROSSVERIFY_HOST_FAMILY` (recommended in each Desktop app's MCP config: Antigravity sets `google`, Codex sets `openai`, Claude Desktop sets `anthropic` — deterministic and zero-guesswork).
  3. MCP `initialize` handshake `clientInfo.name` heuristic (`antigravity` → `google`; `codex` → `openai`; `claude` → `anthropic`).
- **Model Selection & Exclusion Rules [User Decided + Author Call]:**
  - **Explicit `models` specified:** Runs those exact configured models (rejecting any model matching `host_family` unless `allow_same_family: true` is explicitly passed).
  - **Auto-selection (`models` omitted):** Strips all models where `family == host_family`, applies optional `target_families` filter, and selects `reviewer_count` (default `1`) models in configured priority order—when `reviewer_count > 1`, picks distinct non-host families first before adding additional models from the same family if more reviewers were requested.
  - **Fail-Closed Safety:** If `host_family` cannot be determined AND the caller did not pass explicit `models` or `target_families`, the tool fails closed with an actionable message asking the user to set `CROSSVERIFY_HOST_FAMILY` or pass `caller_family`/`models`.

### 5.5 Verifier Toolset & Hybrid Permission Sandbox
- **[User Decided]** Default strictly read-only code & git inspection + optional project-level allowlisted verification command execution with automatic fallback to host-run verification.
- **Strictly Read-Only Tools (Always Available):**
  - `read_file(path, start_line, end_line)` — line-numbered output, capped per call (default 250 lines / 32 KB).
  - `list_dir(path, max_depth)` — respects `.gitignore` and skips `.git/`, `node_modules/`, `vendor/` noise by default.
  - `glob_files(pattern)` — workspace-scoped file pattern matching.
  - `grep_search(pattern, path, glob, max_matches)` — bounded regex/literal search.
  - `git_status()`, `git_diff(base, paths)`, `git_log(limit, path)`, `git_show(rev, path)` — invoked via direct `git` argv (no shell), strictly read-only subcommands.
- **Filesystem & Privacy Guardrails [Author Call]:**
  - All paths resolved via `filepath.EvalSymlinks` + containment check against `workspace_path` (blocks `..` traversal and symlink escapes).
  - Default sensitive-file denylist blocks reading `.env`, `.env.*`, `*.pem`, `*.key`, `*secret*`, `*credentials*`, `id_rsa*` (configurable per project) so credentials are never leaked to external LLM providers.
- **Allowlisted Verification Command Execution (`run_verify_command`) [Author Call on Trust Boundary]:**
  - The reviewer **cannot** execute arbitrary shell commands; it can only invoke a named `command_id` (e.g., `"test"`, `"lint"`) from the workspace's active allowlist.
  - **Trust-Before-Run Security Rule:** A repository may optionally include `.crossverify.yaml` suggesting `verify_commands`, **but `crossverify` never executes commands from a repo-local file unless the user has explicitly trusted that exact command set** in the global config (`%APPDATA%\crossverify\config.yaml` on Windows / `~/.config/crossverify/config.yaml` on Unix — either defined directly under `projects.<path>.verify_commands` or approved by SHA-256 hash via `crossverify trust add <workspace>`). Untrusted or modified `.crossverify.yaml` files are ignored with a clear warning, preventing malicious-repo RCE.
  - Commands execute via direct `argv` array (no `cmd.exe /c` or `sh -c`), fixed `cwd = workspace_path`, per-command timeout (default `120`s), output cap (default `32 KB` keeping head + tail), and Windows process-tree termination on timeout/cancel (Job Objects / `taskkill /T /F`).
  - **Automatic Fallback:** If no trusted allowlist is configured for the workspace, or a command fails with executable-not-found / environment setup error, the tool returns `{status: "unavailable", reason: ...}`, and the reviewer records `requested_host_commands` in Stage 2 so the host agent can run them in its own environment and submit the raw output to `verify_reverify`.

### 5.6 Multi-Round State Machine, Anti-Sycophancy & Verdict Gate Rules
- **[User Decided]** Unified multi-model review (`reviewer_count` default `1`, configurable count & explicit model pinning) with multi-round adversarial verification (`reverify_scope` defaulting to `"failing_only"` to conserve tokens) and strict host-evidence gating (`NEEDS_HOST_EVIDENCE`).
- **[Author Call] Structured Schema (`RoundResult`):**
  Every reviewer outputs a structured schema containing:
  - `verdict`: `"PASS"` | `"FAIL"` | `"NEEDS_HOST_EVIDENCE"` | `"ESCALATE"`
  - `derived_invariants[]`: `{id, description, source_ref}` (project invariants dynamically extracted by the reviewer)
  - `stage1_plan_checks[]`: `{requirement, status: IMPLEMENTED|PARTIAL|MISSING|DIVERGED, evidence}`
  - `stage2_code_and_tests`: `{test_integrity_status: SOLID|SUSPECT|CHEATING, commands_run[], requested_host_commands[], findings[]}`
  - `stage3_security_invariants`: `{findings[]}`
  - `findings[]`: stable IDs (`F-001`, ... for single-model audits; namespaced `<model_alias>:F-001` for multi-model audits) with `stage` (`1|2|3`), `severity` (`CRITICAL|HIGH|MEDIUM|LOW`), `status` (`OPEN|FIXED|WITHDRAWN|DISPUTED|REGRESSED`), `location` (`file:line` or `inline:section`), `evidence`, `counterexample_or_impact`, `why_tests_missed_it`.
- **Deterministic Post-Processing Rules enforced by Go code (overrides model leniency):**
  1. **Evidence & anti-sycophancy requirement (`FIXED` & `WITHDRAWN`) [Author Call]:**
     - Closing any repository-backed finding as `FIXED` or retracting a false positive as `WITHDRAWN` during `verify_reverify` requires that the reviewer actually invoked `read_file` or `git_diff` on the relevant file(s) during *that* round (preventing prose-only persuasion).
     - For inline `artifact_text` audits, closing an inline-document finding as `FIXED` requires a new `artifact_text` whose SHA-256 hash differs from the prior round (orchestrator supplies the computed diff to the reviewer), while closing/withdrawing any codebase-assumption finding still strictly requires fresh disk inspection.
     - If the model attempts to emit `PASS` without meeting this evidence rule, the orchestrator rejects the premature verdict and forces one corrective turn.
  2. **Hard `PASS` preconditions & Strict Host-Evidence Gate [User Decided + Author Call]:**
     - Orchestrator downgrades `PASS` → `FAIL` if:
       - Any Stage 1 item is `MISSING`, `PARTIAL`, or `DIVERGED`; OR
       - Any `CRITICAL` or `HIGH` finding remains `OPEN`, `DISPUTED`, or `REGRESSED` (only `FIXED` and evidence-verified `WITHDRAWN` clear a blocking finding); OR
       - (`code_delivery` only) Stage 2 `test_integrity_status` is `CHEATING`; OR
       - (`code_delivery` only) Any verifier-executed allowlisted command exited non-zero; OR
       - (`code_delivery` only) Any host-submitted `host_command_outputs` entry exited non-zero (`exit_code != 0`).
     - **Strict Host-Evidence Handshake (`code_delivery` only) [User Decided]:** If no blocking code/plan defect exists, yet `requested_host_commands` is non-empty (or a previous round's requested host command was omitted from `host_command_outputs` in `verify_reverify`), orchestrator deterministically blocks `PASS` and sets `verdict = "NEEDS_HOST_EVIDENCE"`. A `NEEDS_HOST_EVIDENCE` handshake does **not** increment the `max_rounds` adversarial rebuttal counter, and hosts can avoid this extra turn entirely by attaching pre-run `host_command_outputs` on `verify_start`.
  3. **Round Cap & Early / Stalemate Escalation [Author Call]:**
     - Default `max_rounds = 3` (configurable; counts substantive defect/rebuttal rounds, excluding pure `NEEDS_HOST_EVIDENCE` handshakes). If a session reaches `max_rounds` with any blocking item still `OPEN` or `DISPUTED`, orchestrator sets `verdict = "ESCALATE"` and formats a side-by-side summary of the reviewer's evidence and the host agent's rebuttal for the human to decide.
     - If the reviewer itself emits `verdict: "ESCALATE"` before `max_rounds` (e.g., genuinely ambiguous requirements requiring a human ruling), the round immediately returns `ESCALATE` to pause for human input; the host may still resume the session via `verify_reverify` once the user supplies a decision.
- **Multi-Model Concurrent Execution & Synthesis (`len(reviewers) > 1`) [User Decided + Author Call]:**
  - Runs each selected reviewer model concurrently in isolated goroutines (zero cross-visibility between models on Round 1 or `verify_reverify`, preventing herding).
  - Each reviewer maintains its own namespaced findings (`<model_alias>:F-001`, ...) and independent Rule 1 evidence check.
  - **Token-Saving Re-Verification (`reverify_scope`) [User Decided]:** On `verify_reverify`, defaults to `"failing_only"` (re-running only models whose latest verdict was not `PASS`, keeping previously `PASS`ed models cached to cut token usage). Callers may explicitly pass `reverify_scope: "all"` when they want every participating model to re-verify for regressions.
  - **Deterministic Go Synthesis (no extra LLM call) [Author Call]:** Avoids extra token spend, latency, and neutrality conflicts. Deterministic Go logic correlates findings across models by normalized file path + overlapping line range + stage/severity into correlation groups (`C-001` → `["claude-opus:F-001", "gpt-5.4:F-002"]`), preserving 100% of raw per-model verdicts and findings:
    - **Consensus Issues** (flagged by ≥2 models on overlapping file/line — highest priority)
    - **Single-Model Catches** (preserved in full, tagged by model — catching blind spots unique to one model is a primary goal)
    - **Direct Disagreements** (one model `PASS`, another `FAIL` on the same item/stage)
  - **Aggregate Multi-Model Gate Rule [Author Call]:** Strict unanimous gate — aggregate `verdict` is `PASS` only if **every** participating model's current verdict is `PASS`; any model at `FAIL` yields aggregate `FAIL`; if no model is `FAIL` but any is `NEEDS_HOST_EVIDENCE`, aggregate is `NEEDS_HOST_EVIDENCE`; any unrecoverable model execution outage or stalemate yields `ESCALATE`.

### 5.7 Session Persistence, Process Lifecycle & Context Budget
- **[Author Call] Process Lifecycle & Persistence (Option A — In-Process Jobs + Atomic Round Persistence):**
  - In-flight async jobs run as goroutines inside `crossverify mcp` (no persistent Windows background IPC daemon in V1).
  - Completed rounds (scope, versioned inline `artifact_text` hashes/diffs, round history, findings ledger, dialect-native model transcript, and audit metadata) are atomically persisted as JSON under `%APPDATA%\crossverify\sessions\<audit_id>.json` (Windows) / `~/.config/crossverify/sessions/` (Unix), so `verify_status` (for completed audits) and `verify_reverify` survive MCP server restarts cleanly.
  - If the Desktop app kills/restarts the MCP process mid-round, `verify_status` detects the stale in-flight lock/PID and reports `status: "interrupted"` while preserving all prior completed rounds so the host can cleanly re-run that round.
  - CLI `status` reads persisted session JSON directly; CLI `cancel` writes a lightweight `.cancel` marker file alongside the session JSON that the running loop checks between turns and tool calls (or marks an orphaned job `cancelled` immediately if its owner PID is dead).
- **[Author Call] Turn & Context Guardrails:**
  - Default `max_turns_per_round = 20` (configurable).
  - At `max_turns - 2`, orchestrator injects a wrap-up nudge instructing the reviewer to stop exploring and emit the structured final report with whatever evidence it has gathered (marking unverified items explicitly rather than crashing with no verdict).
  - Tool outputs truncated cleanly with explicit pagination hints (`start_line` / `end_line`) so large files never blow up the context window.

### 5.8 Configuration Layout
Global config at `%APPDATA%\crossverify\config.yaml` (overrideable via `CROSSVERIFY_CONFIG`):

```yaml
magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie" # or ${MAGPIE_GATEWAY_KEY}
  request_timeout_seconds: 180

defaults:
  wait_seconds: 25
  max_rounds: 3
  max_turns_per_round: 20
  reviewer_count: 1          # Default 1 model to save tokens; set 2+ or pass models[] for multi-model review
  reverify_scope: failing_only # failing_only | all
  allow_same_family: false

# Ordered by auto-selection priority; auto-routing skips entries matching host_family
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: "claude/claude-opus-4-6"
    reasoning_effort: "high"
  - alias: codex-gpt
    family: openai
    engine: magpie-api
    model: "codex/gpt-5.4"
    reasoning_effort: "high"
  - alias: agy-gemini
    family: google
    engine: magpie-api
    model: "antigravity/gemini-2.5-pro"
    reasoning_effort: "high"

# Explicitly trusted per-project verification commands (Option 2)
projects:
  "D:/Project/example-repo":
    verify_commands:
      test:
        cmd: ["go", "test", "./..."]
        timeout_seconds: 120
```

*(Exact model IDs above are illustrative placeholders; `crossverify doctor` will validate configured model IDs against live `GET /v1/models` on the user's Magpie instance.)*

---

## 6. Operational Constraints & Known Risks

1. **Magpie Subscription Proxy ToS Risk:** Using Magpie to proxy personal OAuth subscriptions (Claude Pro/Max, ChatGPT Plus/Pro, Google Antigravity via community plugin) carries vendor throttling or account-restriction risk. `crossverify` mitigates operational failure via non-host-family failover and clear error surfacing, and V2's `native-cli` engine provides the zero-proxy migration path without changing any upper workflow.
2. **Windows Process & Path Quirks:** File paths must be normalized cleanly (`\` vs `/`), UTF-8 enforced for subprocess stdout/stderr, and child verify commands bound to Windows Job Objects so cancelled/timed-out tests never leave orphan processes holding file locks.
3. **Magpie Gateway Availability:** `crossverify` does not start Magpie automatically; if `127.0.0.1:3425` is unreachable, tools fail fast with a clear diagnostic telling the user to start Magpie (and `crossverify doctor` verifies connectivity upfront).

---

## 7. What's Left to the Builder

The implementation planner / builder owns the following details without needing further user approval:
- Go module path, internal package structure, and selection of Go MCP SDK (`github.com/modelcontextprotocol/go-sdk` vs. lightweight JSON-RPC stdio server).
- Exact JSON Schema definitions for MCP tool inputs/outputs and structured `RoundResult` parsing/validation (including fallback extraction if a model wraps JSON in markdown fences).
- Concrete prompt templates for Stage 1–3 audit (`code_delivery`, `design_or_plan`, `general_artifact`) and re-verification anti-sycophancy instructions (embedded defaults with optional external override directory).
- Automated test strategy (mock Magpie HTTP server covering cross-protocol quirks like empty tool args and 429 failover, temporary git repo fixtures testing all 3 stages, symlink escape & untrusted `.crossverify.yaml` security tests, async timeout/polling & cancel tests).
- Desktop installation snippets/docs for Antigravity Desktop (`mcp_config.json`), Codex Desktop, and Claude Desktop (including `magpie library mcp add` command examples).
