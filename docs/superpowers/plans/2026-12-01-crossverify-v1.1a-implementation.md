# CrossVerify v1.1a Implementation Plan

**Scope (v1.1a — approved high-ROI release):**
1. **P0-1 Schema & Canonical Parser (`internal/prompts/templates.go`, `internal/prompts/parser.go`, `internal/types/types.go`)**:
   - Remove redundant nested `"findings": []` from `stage2_code_and_tests` / `stage3_security_invariants` in `jsonSchemaFooter`; preserve persisted struct fields for backward compatibility.
   - Tolerant nested `[]json.RawMessage` decoding (resolving string IDs against top-level `findings[]`, merging nested-only objects, rejecting dangling unknown IDs and field conflicts on `Severity`/`Status`/`Stage`/`Location`/`OptionID`).
   - Authoritative RoundResult candidate isolation, duplicate JSON key detection, top-level duplicate ID rejection, collision-free legacy ID assignment, and Stage 1/Stage 2/OptionEvaluation enum validation.
2. **P0-2/3/4 Compaction, Wire Budget & Failed-Command Persistence (`internal/engine/magpie.go`, `internal/prompts/templates.go`, `internal/orchestrator/orchestrator.go`)**:
   - Warm-resume transcript pairing validation + OpenAI `oaiMsgs[0]` system prompt refresh.
   - Compact prior-round tool outputs (>256B), superseded `Prior Findings Ledger` blocks, superseded `Current Inline Text` blocks, and large prior assistant messages (>4KB), keeping saved transcripts bounded to `SoftContextBytes`.
   - Compact closed findings (`FIXED`/`WITHDRAWN`) retaining `id`, `stage`, `severity`, `status`, `location`, `summary` (+ `option_id`).
   - Exact marshaled wire request measurement against `SoftContextBytes` (256 KB) and `HardContextBytes` (512 KB), single grace turn capped at 64 KB (with post-cap evidence recomputation), and hard denial setting `BudgetExhausted = true`.
   - Persist `FailedVerifyCmds` (preserving `CommandID` and exact `Command` argv), recover from legacy history, propagate primary failed commands into same-round failover, require exact argv match to clear.
3. **P1-5/6/7 Calibration, Telemetry & Overrides (`internal/prompts/templates.go`, `internal/engine/magpie.go`, `internal/config/config.go`, `internal/orchestrator/orchestrator.go`, `internal/mcp/server.go`, `internal/cli/cli.go`)**:
   - Design severity calibration and re-verification convergence discipline prompts.
   - OpenAI & Anthropic `usage` extraction (`Calls`, `ReportedCalls`, `UsageComplete`), `AttemptTelemetry` across failover/errors/cancellations, wall-clock `RoundTelemetry`, idempotent `AttemptLog` + `CumulativeUsage` (never double-counting cached `failing_only` reviewers).
   - Backward-compatible `DefaultsConfig` overrides (`design_max_turns`, `option_selection_max_turns=12`, `reverify_max_turns`, scene/reverify `reasoning_effort`, `soft_context_bytes`, `hard_context_bytes`) and per-request MCP/CLI overrides (`--effort`, `--max-turns`) with `[4, 40]` validation on new keys, deterministic precedence, one-round lifetime (never mutating stored baseline effort), and Anthropic dialect warning.
4. **Gate, Sandbox & Hook Security Hardening (`internal/gate/gate.go`, `internal/gate/synth.go`, `internal/sandbox/fs.go`, `internal/sandbox/git.go`, `internal/hook/hook.go`, `internal/types/types.go`)**:
   - Atomic Rule 1 rollback of `Status`, `Severity`, `Location`, and `OptionID` on unverified closures, blocking downgrades, relocations, or ownership reassignments.
   - Range-aware `FileEvidence` from delivered `read_file` content and eligible working-tree `git_diff` hunks (preserving `git diff HEAD`, excluding `staged`/`git_show`, stopping hunk counting at truncation splices).
   - Hardened `git` flags (`--no-optional-locks`, `--no-ext-diff`, `--no-textconv`, disabled filters/hooks/fsmonitor, sanitized git env vars).
   - Stream-bounded `ReadFile` (`io.LimitReader` 10 MB cap, `ReadSlice` 4096B line cap, advancing pagination with 128B footer reserve).
   - Unified `parseLocation` (`#L` and `:` ranges + canonical `EvalSymlinks` path resolution + missing-target ancestor containment) shared across `gate.go` and `synth.go`.
   - Scope coverage (`RequiredInspectPaths`, Stage 1 citation binding, non-empty Stage 1 & invariants, `BudgetExhausted` blocks `PASS`, `HostCommandOutput` required `exit_code` JSON validation, `NEEDS_HOST_EVIDENCE` precedence).
   - Multi-model failover effective-model deduplication in `synth.go`.
   - `hook.go` commit gate restricted strictly to `code_delivery` (or legacy empty `audit_type`).
5. **Blind Multi-Option Selection (`audit_type: "option_selection"`)**:
   - Authoritative `Options []CandidateOption` (>=2 unique IDs), `Finding.OptionID`, `OptionEvaluation`, dedicated prompt & schema, hard read-only isolation (`trustedCmds = nil`, `allowCmd = false`, hardened git).
   - Deterministic gate: 1-to-1 roster coverage, range-verified `CodebaseEvidence`, valid `RecommendedOption` with empty `Dealbreakers`, shared/recommended blockers vs rejected-option findings, archived removed-option findings on roster update, content-based `CandidateRevHash` bypassing `failing_only`, multi-model recommendation split -> `ESCALATE`.
   - Updated `rules/AGENTS.md`, `skills/crossverify/SKILL.md`, `docs/setup-desktop.md`, and `Version = "1.1.0"`.
6. **Pre-Commit Gate / `code_delivery` Deadlock Fix (`internal/types/types.go`, `internal/sandbox/git.go`, `internal/prompts/templates.go`, `internal/gate/gate.go`, `internal/orchestrator/orchestrator.go`, `internal/hook/hook.go`, `internal/cli/cli.go`, `internal/mcp/server.go`)**:
   - Explicit `delivery_mode: "pre_commit" | "committed"` (defaulting `code_delivery` to `pre_commit`), server-verified `TrustedGitContext` injection (sanitized paths/branch, incomplete and unavailable Git disclosure), post-review Git action Stage 1 exemption, and incremental task scope documentation.
   - Server-observed change & mode inventory for the docs-only execution-evidence exemption, committed-mode HEAD blob/deletion verification and clean-tree enforcement, pre-commit post-round evidence consistency against pre-round snapshot, and commit-hook binding to pre-round HEAD, modes, OIDs, submodules, and deletions (rejecting `VerifiedGitUnavailable`).

**Task 0–12 Traceability Mapping (Tasks 0–12 -> Scope Groups 1–6):**
- **Task 0 (Shared Path Containment & Identity):** `internal/pathutil/pathutil.go` (shared by `internal/sandbox/fs.go` and `internal/gate/gate.go`) -> Scope Group 4.
- **Task 1 (P0-1 Schema & Canonical Parser):** `internal/prompts/templates.go`, `internal/prompts/parser.go`, `internal/types/types.go` -> Scope Group 1.
- **Task 2 (P0-2 Warm-Resume Validation, System Refresh & Compaction):** `internal/engine/magpie.go` -> Scope Group 2.
- **Task 3 (P0-3 Compact Closed Findings Ledger):** `internal/prompts/templates.go` -> Scope Group 2.
- **Task 4 (P0-4 Exact Wire Payload Budget, Hard Cap & Bounded Grace Turn):** `internal/engine/magpie.go`, `internal/config/config.go` -> Scope Group 2.
- **Task 5 (Lifecycle-Safe Failed Verifier Command Persistence & Failover):** `internal/engine/magpie.go`, `internal/orchestrator/orchestrator.go`, `internal/gate/gate.go` -> Scope Group 2.
- **Task 6 (P1-5 Severity Calibration & Convergence Discipline):** `internal/prompts/templates.go` -> Scope Group 3.
- **Task 7 (P1-6 Idempotent Attempt Ledger & Token Usage Telemetry):** `internal/types/types.go`, `internal/engine/magpie.go`, `internal/orchestrator/orchestrator.go`, `internal/session/store.go`, `internal/cli/cli.go` -> Scope Group 3.
- **Task 8 (P1-7 Backward-Compatible Overrides & Precedence):** `internal/config/config.go`, `internal/orchestrator/orchestrator.go`, `internal/mcp/server.go`, `internal/cli/cli.go` -> Scope Group 3.
- **Task 9 (Gate, Sandbox & Hook Security Hardening):** `internal/gate/gate.go`, `internal/gate/synth.go`, `internal/sandbox/fs.go`, `internal/sandbox/git.go`, `internal/hook/hook.go` -> Scope Group 4.
- **Task 10 (Blind Multi-Option Selection):** `internal/types/types.go`, `internal/prompts/`, `internal/gate/`, `internal/orchestrator/`, `internal/mcp/`, `internal/cli/` -> Scope Group 5.
- **Task 11 (Version 1.1.0, Rules, Skill & Windows Cutover/Rollback Guide):** `internal/cli/cli.go`, `internal/mcp/server.go`, `rules/AGENTS.md`, `skills/crossverify/SKILL.md`, `docs/setup-desktop.md` -> Scope Group 5.
- **Task 12 (Pre-Commit Gate / `code_delivery` Deadlock Fix & Full Race Verification):** `internal/sandbox/git.go`, `internal/prompts/templates.go`, `internal/gate/gate.go`, `internal/orchestrator/orchestrator.go`, `internal/hook/hook.go`, `*_v11_test.go` -> Scope Group 6.

**Deferred to v1.1b (explicitly out of v1.1a scope):** `os.OpenRoot` microsecond TOCTOU open, per-directory NTFS case-sensitive sibling workspace lookup, cross-process OS file locking, zero-millisecond Windows atomic installer.
