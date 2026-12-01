# CrossVerify v1.1 Optimization, Gate Hardening & Blind Option Selection Design

**Date:** 2026-12-01  
**Status:** Proposed (Revision 4 — clean, complete design addressing all 20 findings from `aud_98aa4bf14e862e07` plus blind `option_selection`)  
**Scope:** Hardening deterministic verification gates and sandbox containment, eliminating Round-1 JSON parse retries, bounding multi-round and single-round wire/transcript growth, adding idempotent token/duration telemetry, adding per-scene/per-round overrides, stream-bounded `ReadFile` long-line pagination, blind multi-option review (`option_selection`), and safe Windows cutover/rollback.

---

## 1. Preserved Project Invariants

1. **INV-1 (Rule 1 Freshness & Obligation Preservation):** Unresolved findings retain stable IDs, blocking status/severity, original location, and option ownership until fresh current-round working-tree evidence justifies closing, downgrading, relocating, or reassigning ownership. Inline `FIXED` requires `InlineRev.Changed`.
2. **INV-2 (Hard Blocking Preconditions & Host-Evidence Precedence):** PASS requires validated coverage of stated requirements and execution evidence where applicable. Grounded `code_delivery` reviews awaiting host commands return `NEEDS_HOST_EVIDENCE` without consuming a substantive round.
3. **INV-3 (Observed Command Authority & Read-Only Scene Isolation):** Gate decisions use deterministically observed executions under the workspace's current trusted configuration; `option_selection` enforces read-only isolation at BOTH command-tool and Git execution boundaries.
4. **INV-4 (Unified Sandbox & Gate File Identity):** One shared filesystem-aware containment/identity helper governs BOTH sandbox reads and gate evidence matching; freshness credit belongs exclusively to current working-tree content that actually survived final tool-response capping and reached the reviewer.
5. **INV-5 (Dialect, Warm Resume & Failover Integrity):** Warm resume validates pairing, refreshes provider system instructions, and bounds runtime transcript size; cold failover starts fresh while preserving structured audit scope, prior findings, and failed-command obligations (including observations from the failing primary attempt).
6. **INV-6 (Durable Idempotent Attempt Continuity):** Each round attempt receives a unique `AttemptID` prior to execution and finalizes through a single idempotent path so completed, failed, cancelled, and interrupted runs preserve prior completed verdicts/inline revisions and count usage exactly once.
7. **INV-7 (Multi-Model Synthesis & Option Consensus):** Synthesis preserves per-model verdicts/findings, requires unanimous `PASS`, escalates when passing `option_selection` reviewers recommend different options, and binds cached assessments to actual candidate content hashes.
8. **INV-8 (Commit Gate Isolation Across Rollout & Rollback):** Pre-commit hooks accept ONLY recent `PASS` verdicts from `code_delivery` (or legacy empty `audit_type`), enforced continuously across cutover and any rollback period.

---

## 2. Gate Security, Sandbox Containment & Evidence Contracts

### 2.1 Atomic Rule 1 Rollback for Closure, Downgrade, Relocation & Ownership Change
- **Files:** `internal/gate/gate.go`, `internal/engine/magpie.go`, `internal/orchestrator/orchestrator.go`
- **Protected transitions** on any prior unresolved finding (`prev.Status` in `{OPEN, DISPUTED, REGRESSED}`):
  1. **Closure:** `cur.Status` becomes `FIXED` or `WITHDRAWN` (inline `FIXED` also requires `InlineRev != nil && InlineRev.Changed`).
  2. **Blocking severity downgrade:** `prev.Severity` is `CRITICAL`/`HIGH` and `cur.Severity` becomes `MEDIUM`/`LOW` (inline requires `InlineRev.Changed`).
  3. **Location relocation:** canonical `cur.Location` differs from canonical `prev.Location` (even at identical status & severity).
  4. **Option ownership reassignment:** `cur.OptionID != prev.OptionID` (prevents reassigning a shared `HIGH` blocker onto a rejected candidate option without fresh evidence).
- **Required evidence:** Fresh current-round `FileEvidence` covering BOTH `prev.Location` AND (if changed) `cur.Location` (with line-range overlap when line numbers are cited).
- **Single atomic rollback:** If ANY protected transition lacks fresh evidence (or a prior unresolved finding is omitted), Rule 1 marks `prev.ID` unverified (`NeedsRule1Retry = true`) AND atomically restores ALL gate-relevant fields on `res.Findings[idx]` from `prev`: `Status`, `Severity`, `Location`, and `OptionID`.
- **Removed-candidate auditability:** On `option_selection` re-verification when a previously submitted option is removed from the revised roster, any prior finding owned by that removed option remains preserved in `Session.History` and in the closed/archived ledger (`WITHDRAWN` with reason `candidate option removed` after candidate revision change) rather than silently disappearing.

### 2.2 Visible-Content Range-Aware Evidence & Hardened Git Inspection
- **Files:** `internal/types/types.go`, `internal/sandbox/fs.go`, `internal/sandbox/git.go`, `internal/gate/gate.go`, `internal/engine/magpie.go`
- **Structured evidence type:**
  ```go
  type FileEvidence struct {
      Path       string `json:"path"`                  // canonical workspace-relative slash path
      StartLine  int    `json:"start_line,omitempty"`  // 1-based inclusive; 0 = whole-file deletion
      EndLine    int    `json:"end_line,omitempty"`    // 1-based inclusive; 0 = whole-file deletion
      IsDeletion bool   `json:"is_deletion,omitempty"` // confirmed working-tree file deletion
      Source     string `json:"source"`                // "read_file" | "git_diff"
  }
  ```
- **Evidence derived strictly from final delivered tool output:**
  - `ExecuteTool("read_file")` uses a single `resolveSafePath` and emits `FileEvidence{Path: canonicalRel, StartLine: firstLineRead, EndLine: lastLineRead, Source: "read_file"}` ONLY when actual lines were returned (`linesRead > 0`, or genuine 0-byte file read from line 1 -> `StartLine: 1, EndLine: 1`). Past-EOF or 0-line notices return `nil`.
  - **Grace-turn truncation consistency:** If the engine's grace-turn output cap truncates a `read_file` or `git_diff` response before handing it to the model, `FileEvidence` is recomputed strictly from the **post-grace-cap delivered text** (never crediting lines stripped out after sandbox execution).
  - `ExecuteTool("git_diff")`:
    - **Eligible working-tree endpoints ONLY:** `base == ""` or `base == "uncommitted"` (`git diff`), OR a single commit ref verified via `git rev-parse --verify --quiet <base>^{commit}` diffed directly against the live working tree (`git diff <commit>` — rejecting commit-range `A..B` / `A...B` and excluding `base == "staged"` / `--cached` from Rule 1 freshness credit!).
    - **Actual visible hunk-line parsing:** Walk the **final delivered diff lines** line-by-line (NOT trusting the hunk header's declared `newCount` when the hunk body was cut off by truncation!). Track the running new-file line counter `curNewLine` for context (`' '`) and added (`'+'`) lines that actually survive in the delivered response:
      - Emit `FileEvidence{Path: p, StartLine: minObservedNewLine, EndLine: maxObservedNewLine, Source: "git_diff"}` for each file/hunk that has at least 1 actually visible context/added line;
      - For pure-deletion hunks (`newCount == 0`, lines removed at `newStart` with visible `'-'` lines), emit `FileEvidence{Path: p, StartLine: max(newStart, 1), EndLine: max(newStart, 1), Source: "git_diff"}`;
      - For whole-file deletion (`--- a/<p>` paired with `+++ /dev/null` AND confirmed absent on disk via `os.Stat` + ancestor containment), emit `FileEvidence{Path: p, IsDeletion: true, Source: "git_diff"}`.
  - `ExecuteTool("git_show")`: always returns `nil` evidence.
- **Hardened Git execution boundary (all scenes, especially read-only `option_selection`):**
  - Every `git` invocation in `internal/sandbox/git.go` MUST pass `-c diff.external= -c core.fsmonitor=false -c core.pager=cat -c core.quotePath=false`, use `git diff --no-ext-diff --no-textconv` on diff calls, and sanitize git hook/helper env vars (`GIT_EXTERNAL_DIFF`, `GIT_PAGER`, `GIT_SSH_COMMAND`) so repository-configured Git helpers can NEVER spawn external subprocesses during read-only inspection.

### 2.3 Unified Filesystem-Aware Containment & Location Parser (`sandbox` + `gate` + `synth`)
- **Files:** `internal/sandbox/fs.go`, `internal/gate/gate.go`, `internal/gate/synth.go`, `internal/orchestrator/orchestrator.go`
- **Single shared containment & canonical identity helper** (shared by BOTH `sandbox.Sandbox` at file access time AND `gate`/`synth` at evidence matching time — eliminating the split Windows lowercasing in `sandbox/fs.go:159`):
  - **Root identity:** Canonical `workspaceRoot` is established once via `filepath.EvalSymlinks(filepath.Abs(root))` and verified by `os.Stat`.
  - **Filesystem-aware containment (`isWithinRoot(canonicalRoot, target)`):**
    - On Windows, NEVER blindly compare `strings.ToLower(root)` against `strings.ToLower(target)` (which can equate two case-distinct sibling directories in a case-sensitive NTFS parent!).
    - Instead, split volume prefix (`filepath.VolumeName`, case-insensitive on Windows), verify identical volume, walk path components, and compare the resolved root prefix using exact `EvalSymlinks` casing **plus** `os.SameFile(statRoot, statPrefix)` when the prefix exists on disk!
  - **Existing targets on disk:** Resolve via `filepath.EvalSymlinks`, verify containment with `isWithinRoot`, and return exact on-disk casing relative to `canonicalRoot`. On a case-insensitive Windows directory, `App.go` and `app.go` both resolve to exact on-disk `app.go`; on a case-sensitive Linux or Windows NTFS directory, `App.go` and `app.go` remain distinct canonical paths with zero collision.
  - **Missing targets (e.g., confirmed deleted files):** Walk upward to the deepest existing ancestor directory, resolve that ancestor via `filepath.EvalSymlinks`, verify `isWithinRoot(canonicalRoot, resolvedAncestor)` (blocking symlinked-parent escapes!), reject any `..` segments in the remaining missing tail, and return the canonical relative path marked `missingOnDisk = true`. Missing targets match ONLY `FileEvidence` with `IsDeletion == true`.
  - **Unified line-range parsing (`parseLocation(loc, canonicalRoot)`):** Supports both `#L42` / `#L42-L50` / `#L42-50` and `:42` / `:42-50` / `:42:10` (preserving Windows drive letters), returning exact `(startLine, endLine)` for BOTH `gate.go` (Rule 1 ±5-line range overlap) and `synth.go` (`locationsOverlap`).

### 2.4 Scope Coverage Validation, Execution Evidence & `NEEDS_HOST_EVIDENCE` Precedence
- **Files:** `internal/prompts/parser.go`, `internal/gate/gate.go`, `internal/engine/magpie.go`, `internal/orchestrator/orchestrator.go`
- **Parser field validation:**
  - Every `Stage1PlanChecks[i]` must have non-empty `Requirement`, non-empty `Evidence`, and `Status` strictly in `{IMPLEMENTED, PARTIAL, MISSING, DIVERGED}`.
  - For `code_delivery`, `Stage2CodeAndTests.TestIntegrityStatus` must be strictly in `{SOLID, SUSPECT, CHEATING, N/A}` (non-empty). For other audit types, empty defaults to `"N/A"`.
- **Deterministic scope & citation binding (applies equally to voluntary wrap-up and hard budget wrap-up):**
  - `RequiredInspectPaths` (canonicalized `req.ArtifactPaths` + `req.PlanPath`): every disk path in `RequiredInspectPaths` MUST be covered by actual `InspectedEvidence` in the current round (on Round 1, or whenever artifacts changed / cold start) before `PASS`.
  - **Stage 1 evidence binding:** For every `Stage1PlanChecks[i].Evidence` that parses as a repository file location (not `inline:`), its canonical file path MUST appear in `InspectedEvidence` observed during this round (preventing fabricated `Stage1PlanChecks` citing unread files!).
  - Non-empty `Stage1PlanChecks` and non-empty `DerivedInvariants` are mandatory for `PASS` on `code_delivery`, `design_or_plan`, and `general_artifact`.
  - **Mandatory execution evidence for `code_delivery` `PASS` (no self-asserted `SOLID` bypass!):**
    - `CommandsRun` entries with `Status == "unavailable"` NEVER count as execution evidence.
    - A `code_delivery` `PASS` REQUIRES at least one passing observed command (`CommandsRun` with `Status == "executed" && ExitCode == 0`) **OR** at least one passing `HostCommandOutputs` (`ExitCode == 0`), **UNLESS** all changed/inspected files are strictly non-executable docs/markdown/text (`docs-only` exception, where `TestIntegrityStatus == "N/A"` is explicitly valid). Otherwise, if executable source/test files were modified and zero commands ran, the reviewer CANNOT auto-`PASS` solely by writing `TestIntegrityStatus: "SOLID"` — it MUST either run an allowlisted command, request host commands (`NEEDS_HOST_EVIDENCE`), or `FAIL`!
  - **Hard budget guard:** When `BudgetExhausted == true` (exploratory tool calls were forcibly denied), `PASS` is unconditionally downgraded to `FAIL`.
- **Strict `code_delivery` verdict precedence:**
  1. Blocking defects: Rule 1 failure, Stage 1 `MISSING`/`PARTIAL`/`DIVERGED`/empty, uncited/unread Stage 1 repo file, missing `RequiredInspectPaths`, zero `InspectedEvidence`, unresolved `CRITICAL`/`HIGH` findings, `TestIntegrityStatus == CHEATING`, failed/timed-out observed or host commands, or unresolved `PriorFailedCommands`.
  2. If NO blocking defects exist AND `len(missingHostCmds) > 0`: verdict is **`NEEDS_HOST_EVIDENCE`** (does NOT consume a substantive round!).
  3. Only when `len(missingHostCmds) == 0` and verdict is `PASS`: enforce PASS-only preconditions (non-empty `DerivedInvariants`, `!BudgetExhausted`, and mandatory execution evidence unless docs-only).

---

## 3. P0 Optimizations (Schema, Compaction, Ledger & Wire Budget)

### 3.1 P0-1: Simplified Schema & Ambiguity-Free Canonical Parser
- **Files:** `internal/prompts/templates.go`, `internal/prompts/parser.go`, `internal/types/types.go`
- Remove redundant `"findings": []` from `stage2_code_and_tests` and `stage3_security_invariants` in `jsonSchemaFooter`; keep persisted Go struct fields (`Stage2Result.Findings`, `Stage3Result.Findings`) unchanged for old-session compatibility.
- **Authoritative candidate & duplicate-key safety (`parser.go`):**
  - Classify JSON candidates as authoritative RoundResult objects (containing `"verdict"`, `"findings"`, `"stage1_plan_checks"`, or `"option_evaluation"`) vs. incidental snippets; evaluate the authoritative candidate and NEVER fall back to an earlier competing fragment on semantic failure.
  - Run a lightweight `json.NewDecoder` token walker on the authoritative candidate to **reject duplicate JSON object member keys** at top-level and inside nested `stage2_code_and_tests`/`stage3_security_invariants`/`option_evaluation` objects (preventing a second `"findings"` key from silently overwriting the first!).
  - Decode nested `stage2.findings`/`stage3.findings` as `[]json.RawMessage`:
    - String ID -> must exist in normalized top-level `findings[]` (dangling unknown ID -> parse error).
    - Full `Finding` object -> merge if new; if ID already exists, reject if ANY gate-relevant field (`Severity`, `Status`, non-zero `Stage`, trimmed `Location`, trimmed `OptionID`) differs.
    - Other JSON types -> parse error.
  - Reject duplicate explicit IDs inside top-level `findings[]`, generate missing legacy IDs using the next unused `F-%03d` slot (guaranteed collision-free), and run a **final uniqueness assertion across the complete normalized `res.Findings` slice**.

### 3.2 P0-2: Compaction, OpenAI System Refresh & Lifecycle-Safe Failed-Command Obligations
- **Files:** `internal/engine/magpie.go`, `internal/engine/engine.go`, `internal/types/types.go`, `internal/gate/gate.go`, `internal/orchestrator/orchestrator.go`, `internal/prompts/templates.go`
- **Transcript validation & OpenAI system refresh:** Validate OpenAI and Anthropic message/tool pairing on resume (cold fallback if invalid); overwrite or prepend `oaiMsgs[0]` with current `req.SystemPrompt` on OpenAI warm resume.
- **Lifecycle-safe failed verifier command obligations:**
  - Persist `FailedVerifyCmds []types.ExecutedCommandResult` (preserving `CommandID` and exact `Command []string` argv) on `ReviewerState`.
  - **Full legacy history recovery:** When `st.FailedVerifyCmds == nil` on a legacy v1.0 session, scan `sess.History` chronologically (plus `st.LatestResult`) to compute all commands whose most recent observed execution failed or timed out without a subsequent identical-argv pass!
  - **Same-round failover propagation:** Inside `MagpieAPIEngine.RunRound`, accumulate any failed/timed-out `ExecutedCommandResult` observed during an aborted primary candidate attempt and **feed them directly into `attemptReq.PriorFailedCommands` for the fallback candidate** (so a fallback cannot `PASS` while ignoring a verification failure already observed by the primary!), AND return all observed `ExecutedCmds` in `RoundOutcome` even on error/cancellation for orchestrator persistence.
  - **Exact argv equivalence & revoked-trust handling:**
    - A prior failed obligation `{CommandID, Command}` is cleared ONLY by a current-round observed `CommandsRun` entry with identical `CommandID` AND `slices.Equal(Command)` and `Status == "executed" && ExitCode == 0`.
    - If workspace trust changed/removed that command ID (so no matching trusted command exists): do NOT silently flatten argv with `strings.Join` and auto-re-request a revoked command! Instead, mark the obligation explicitly in `gate_notes` (`Rule 2: previously failed verifier command %q (%v) is no longer trusted with identical argv; re-trust or supply explicit host command verification`) — blocking `PASS` unless an equivalent exact-argv host output is supplied in `HostCommandOutputs` (matched by normalized command tokens) OR a newly trusted replacement command explicitly passes!
- **Warm-resume compaction:**
  - Compact prior-round tool outputs (>256B) in both dialects into 1-line stubs (preserving explicit failure line for failed `run_verify_command`).
  - Collapse superseded `### Prior Findings Ledger` blocks and superseded `#### Current Inline Text` blocks in older user turns.
  - Compact older prior-round assistant messages (>4 KB) to a compact JSON summary retaining `verdict`, `summary`, and finding ID/status/location map, and truncate older `### Author Response` blocks (>2 KB), maintaining a strict runtime saved-transcript cap (`MaxTranscriptBytes = SoftContextBytes`, pruning oldest non-initial compacted turns while preserving strict tool-call pairing!).

### 3.3 P0-3: Compact Closed Findings Ledger
- **Files:** `internal/prompts/templates.go`
- Keep full fields for `OPEN`/`DISPUTED`/`REGRESSED`; emit compact closed entries retaining `id`, `stage`, `severity`, `status`, `location`, `summary` (+ `option_id` if non-empty); full records remain in `Session.History`.

### 3.4 P0-4: Exact Wire Payload Budget, Hard Ceiling & Measurable Acceptance Criteria
- **Files:** `internal/engine/magpie.go`, `internal/config/config.go`, `internal/engine/magpie_test.go`
- Config defaults: `SoftContextBytes = 262144` (256 KB), `HardContextBytes = 524288` (512 KB, configurable `>= SoftContextBytes`).
- Measure **exact marshaled HTTP request body `len(rawBody)`** built by shared `buildOpenAIRequestBody` / `buildAnthropicRequestBody` right before sending:
  - If `len(rawBody) > HardContextBytes` before sending (even on Turn 1), return a clear actionable error (`request payload %d bytes exceeds hard_context_bytes (%d); trim inline artifact or use cold_start`) instead of sending an un-fittable request.
  - If `len(rawBody) >= SoftContextBytes` on Turn 1 (within `HardContextBytes`), allow Turn 1 inspection then inject wrap-up nudge before Turn 2.
  - Otherwise inject wrap-up once when `turn == maxTurns-1` OR (`len(rawBody) >= SoftContextBytes && len(toolCalls) > 0`).
  - Rule 1 corrective headroom: trigger byte nudge leaving >= 2 turns (`turn <= maxTurns-2`) whenever possible so at least 1 corrective read + 1 final JSON turn remain; single grace turn after byte nudge caps batch tool outputs at `64 KB` (recomputing `FileEvidence` strictly from delivered post-cap text!); further non-corrective exploration is denied with `BudgetExhausted = true` (which deterministically blocks `PASS`).
- **Acceptance tests (`magpie_test.go`):** 3-round OpenAI & Anthropic suites verifying: (1) Round-2 wire body <=50% uncompacted, (2) saved transcript strictly `<= SoftContextBytes` across rounds 1..3 (runtime bound, not just one fixture ratio!), (3) Turn-1 `> HardContextBytes` fails cleanly, (4) Turn-1 between soft and hard gets 1 read then wraps up, (5) grace batch capped <=64 KB with honest post-cap evidence, (6) string-ID nested findings have 0 parse retries, (7) identical verdicts with/without compaction.

---

## 4. P1 Enhancements (Calibration, Idempotent Telemetry & Overrides)

### 4.1 P1-5: Convergence Discipline & Severity Calibration
- **Files:** `internal/prompts/templates.go`
- `defaultDesignOrPlanPrompt`: reserve `CRITICAL`/`HIGH` for architecture/contract/state-machine flaws, codebase contradictions, security/trust-boundary bypasses, data-loss/cost leaks, and required scope gaps; classify optional implementation refinements as `MEDIUM`/`LOW`.
- `ReverifyUserPrompt`: focus Rounds 2+ on open blockers and edit-induced regressions while keeping genuinely material (`CRITICAL`/`HIGH`) newly discovered defects reportable and noting Rule 1 guards closures, downgrades, relocations, and ownership changes.

### 4.2 P1-6: Idempotent Attempt Ledger & Partial-Usage Telemetry
- **Files:** `internal/types/types.go`, `internal/engine/engine.go`, `internal/engine/magpie.go`, `internal/orchestrator/orchestrator.go`, `internal/session/store.go`, `internal/cli/cli.go`
- `TokenUsage` tracks `PromptTokens`, `CompletionTokens`, `ReasoningTokens`, `CacheReadTokens`, `CacheWriteTokens`, `TotalTokens`, `Calls`, `ReportedCalls`, and `UsageComplete = (Calls > 0 && ReportedCalls == Calls)`.
- **Pre-allocated `AttemptID` & Single Idempotent Finalizer:**
  - Before launching round goroutines, generate `AttemptID` (`att_<hex>`), persist `Session.ActiveAttempt = &ActiveAttempt{AttemptID, StartedAt}` on `s.store.Save(sess)`.
  - Route ALL terminal transitions (`completed`, `failed`, `cancelled`, AND `store.Load` dead-PID `interrupted` recovery) through ONE idempotent `finalizeAttempt` helper:
    - Checks if `attemptID` is already present in `sess.AttemptLog`; if so, no-ops (guaranteeing **exact-once** accumulation into `sess.CumulativeUsage` even if `Cancel()` and `launchRound` race!).
    - Appends `AttemptRecord` (`RoundNumber: 0` for non-completed attempts, leaving `TotalRounds`, `SubstantiveRound`, `History`, `LatestVerdict`, and `InlineRevs` untouched).
    - Clears `Session.ActiveAttempt = nil`.
    - Handles `s.store.Save(sess)` errors explicitly (recording warning / surfacing error to caller instead of silently discarding `_ = s.store.Save`).
  - Expose `LatestTelemetry` and `CumulativeUsage` in `AuditResponse` and non-JSON CLI summary; USD pricing explicitly out of scope.

### 4.3 P1-7: Backward-Compatible Overrides, Precedence & One-Round Lifetime
- **Files:** `internal/config/config.go`, `internal/types/types.go`, `internal/orchestrator/orchestrator.go`, `internal/engine/magpie.go`, `internal/mcp/server.go`, `internal/cli/cli.go`
- Preserve legacy `defaults.max_turns_per_round` (any positive value loads cleanly; `<= 0` defaults to `20`).
- New optional `DefaultsConfig` keys (`design_max_turns`, `option_selection_max_turns=12`, `reverify_max_turns`, `design_reasoning_effort`, `option_selection_reasoning_effort`, `reverify_reasoning_effort`, `soft_context_bytes=262144`, `hard_context_bytes=524288`) and per-request `max_turns` / `reasoning_effort` (MCP + CLI `audit`/`reverify`).
- Explicit `0` / omitted = inherit; `< 0` = validation error; non-zero new turn override must be in `[4, 40]`; non-empty effort in `{low, medium, high, xhigh, none}`.
- Precedence: explicit request > reverify default (only when `isReverify && sess.SubstantiveRound > 0`) > scene default > base/model default.
- Apply effort only to ephemeral per-round model copies; restore configured baseline `ModelConfig.ReasoningEffort` when updating `st.Model`; emit non-fatal warning on `anthropic_messages`.

---

## 5. P2-9: Stream-Bounded `ReadFile` & Advancing Pagination

- **Files:** `internal/sandbox/fs.go`
- Enforce `MaxReadFileBytes = 10 * 1024 * 1024` via `io.LimitReader(f, MaxReadFileBytes+1)` on the opened `*os.File` (immune to TOCTOU growth).
- Stream via `bufio.NewReaderSize(limited, 8192)` + `ReadSlice('\n')`, buffering at most `MaxLineBytes = 4096` bytes per line and discarding overlong line tails directly from the stream while counting total line bytes (zero unbounded allocation).
- Check binary NUL bytes in first 512 bytes, strip `\r\n`/`\n`, preserve 1-based line numbers, cap overlong lines on valid UTF-8 boundaries, reserve `128` bytes inside `MaxOutputBytes` (32 KB) for the pagination footer, and guarantee `lastWritten >= startLine` so pagination always advances (`lastWritten + 1`).

---

## 6. NEW: Blind Multi-Option Selection (`audit_type: "option_selection"`)

- **Authoritative Roster & Finding Ownership (`types.go`):**
  - `AuditOptionSelection = "option_selection"`, `CandidateOption{ID, Title, Summary}` (`len(req.Options) >= 2`, unique non-empty IDs), `Finding.OptionID`, and `RoundResult.OptionEvaluation{RecommendedOption, Rationale, Options[]OptionAssessment, SuggestedAlternative}`.
- **Hard Read-Only Enforcement (`orchestrator.go`, `magpie.go`, `sandbox/git.go`):**
  - Pass `trustedCmds = nil`, set `allowCmd = false` across initial/reverify/failover, AND enforce Git helper/external-diff neutralization (§2.2).
- **Deterministic Gate (`gate.go`) for `option_selection`:**
  - Exact 1-to-1 roster match between `OptionEvaluation.Options` and `SubmittedOptionIDs`.
  - Every `OptionAssessment` must cite >= 1 `CodebaseEvidence` entry whose canonical path **and cited line range** (when lines are cited) match actual current-round `InspectedEvidence`.
  - Every non-empty `Finding.OptionID` must belong to `SubmittedOptionIDs`.
  - **`PASS` preconditions:**
    1. Roster & range-verified `CodebaseEvidence` complete;
    2. `RecommendedOption` is a submitted `CandidateOption.ID` whose `Feasibility` is `VIABLE` or `RISKY` (never `INFEASIBLE`, `""`, `"NONE"`, or unverified `"ALTERNATIVE"`);
    3. The recommended `OptionAssessment` itself has **empty `Dealbreakers`** (`len(rec.Dealbreakers) == 0` — an option with an admitted dealbreaker CANNOT `PASS`!);
    4. Zero unresolved `CRITICAL`/`HIGH` findings with `OptionID == ""` (shared) OR `OptionID == RecommendedOption`;
    5. Rule 1 compliance (including protected `OptionID` transitions per §2.1).
  - Unresolved `CRITICAL`/`HIGH` findings owned strictly by a **non-recommended** submitted `OptionID` do not block `PASS` on a clean `RecommendedOption`.
  - All options `INFEASIBLE` -> `FAIL` (preserving `SuggestedAlternative` for user review); valid technical tie -> `ESCALATE`.
- **Multi-Model Consensus & Content-Bound Candidate Revision Hash (`synth.go`, `orchestrator.go`):**
  - If >= 2 passing `option_selection` reviewers return different `RecommendedOption` values -> append `Disagreement{Area: "recommended_option"}` and set `AggregateVerdict = types.VerdictEscalate`.
  - Compute `CandidateRevHash` by hashing canonical JSON of `req.Options` + `inlineRev.SHA256` + **actual SHA-256 content bytes of every disk file in `req.ArtifactPaths`** (read safely through `Sandbox`!). On `Reverify`, if `currentHash != st.EvaluatedCandidateHash`, force re-running ALL reviewers (overriding `failing_only` reuse) AND stamp `EvaluatedCandidateHash` on synthesis inputs so synthesis never mixes assessments from different candidate revisions!
- **Commit Hook Isolation (`hook.go`):**
  - `CheckWorkspacePass` accepts ONLY `sess.AuditType == types.AuditCodeDelivery || sess.AuditType == ""`.
- **Rules & Skill (`rules/AGENTS.md`, `skills/crossverify/SKILL.md`):**
  - Trigger on 2–3 architectural option decisions before drafting a design doc; enforce strict **Blind Handoff across all channels** (initial `objective`, `options`, `artifact_text`, disk `artifact_paths`, and `verify_reverify` `author_response` / revised files).

---

## 7. P2-10: Safe Windows Cutover, Atomic Swap & INV-8-Safe Rollback

- **Version identity:** Add `crossverify version` (`1.1.0`) and bump MCP `serverInfo.version` to `1.1.0`.
- **Cutover:**
  1. Pre-validate `go vet ./...`, `go test ./... -race -count=1`, `go build -o bin/crossverify.exe ./cmd/crossverify`, and run `bin\crossverify.exe version` + `bin\crossverify.exe doctor`.
  2. Quiesce desktop MCP clients and confirm zero `status: "running"` sessions in configured session directories.
  3. Stage `bin\crossverify.exe` to `"$HOME\.local\bin\crossverify.exe.new"`. Execute guarded swap: move `crossverify.exe -> crossverify.exe.bak`, then move `crossverify.exe.new -> crossverify.exe`; **if the second move fails, immediately restore `crossverify.exe.bak -> crossverify.exe` and abort**.
  4. Sync updated `rules/AGENTS.md` and `skills/crossverify/SKILL.md` to Antigravity, Codex, and Claude (config changes remain optional).
  5. Restart desktop clients and verify: `crossverify.exe version == 1.1.0`, `doctor`, `status --id <v1_session>`, MCP `verify_models`, and `hook pre-tool` rejecting `option_selection` `PASS` while accepting `code_delivery` `PASS`.
- **INV-8-Safe Rollback:**
  - Never allow the legacy v1.0 hook (which lacks `audit_type` filtering) to read any session directory containing v1.1 or new non-`code_delivery` sessions!
  - If rolling back MCP/CLI to v1.0:
    1. Quiesce clients and point hooks to a dedicated `crossverify-hook.exe` copy of the audit-type-aware binary (or, if reverting the hook binary as well, isolate `CROSSVERIFY_SESSIONS_DIR` to a clean rollback directory containing only verified `code_delivery` sessions for the entire rollback period and quarantine non-`code_delivery` `PASS` files across every configured session store);
    2. Restore `crossverify.exe.bak -> crossverify.exe` with guarded swap and restore prior `AGENTS.md`/`SKILL.md` from git;
    3. Re-run `doctor` and hook smoke test confirming non-`code_delivery` records cannot authorize `git commit`.
