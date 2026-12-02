# CrossVerify Architecture Refactoring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` (recommended) or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Incrementally refactor CrossVerify from large monolithic files (`orchestrator.go`, `hook.go`, `gate.go`, `types.go`) into a cleanly modular, concurrency-safe, policy-version-bound AI Coding Security Gate with comprehensive security/integration test suites and cross-platform CI, while preserving 100% of existing CLI/MCP contracts and strengthening all security invariants.

**Architecture:** Execute strictly **producers-before-strict-readers** along the dependency DAG — **Task 1 (Workstream 4: Data Architecture & Versioned Store) → Task 2 (Workstream 3: Pure Deterministic Gate Engine) → Task 3 (Workstream 1: Orchestrator Decomposition, Cross-Process Transactions & v2 Binding Writers) → Task 4 (Workstream 2: Git Hooks Decomposition & Fail-Closed v2 Authorizer) → Task 5 (Workstream 5: E2E Real-Git/Worktree QA, 5-Tool MCP Contract & Cross-Platform CI)**. Ordinary store updates preserve a legacy session's original on-disk schema version until a v2 writer installs a native binding, and dual-writing legacy `Verified*` fields keeps every intermediate workstream boundary working end-to-end with a live producer-to-hook round-trip test.

**Tech Stack:** Go 1.27 (`gopkg.in/yaml.v3` only external dependency; zero CGO), Stdio JSON-RPC 2.0 MCP, Git CLI, GitHub Actions CI.

**Spec:** User-supplied *CrossVerify Architecture Refactoring Directive* (2026-12-02) + [THREAT_MODEL.md](../../../THREAT_MODEL.md) + [docs/setup-desktop.md](../../setup-desktop.md).

## Global Constraints

1. **No big-bang rewrite:** Refactor one bounded workstream/package at a time on branch `refactor/architecture-v2`; every task must compile, pass `go vet ./...`, `go test -race -count=1 ./...`, a producer-to-hook round-trip check, and CrossVerify (`code_delivery`) before starting the next.
2. **Never weaken security or tests:** Preserve all Rule 1/2/3 invariants, snapshot/evidence checks, internal test hooks (`cancelWaitTimeout`, `onPostRoundValidation`, `onReverifyPrep`, `onCancelBeforeReload`), and existing assertions, with **two explicit security-tightening updates** in Task 4:
   - Retiring timestamp-only / partially-tracked mtime-based delivery authorization (`internal/hook/hook_test.go:106,124` updated to an explicit snapshot-bound `PassBinding` and content/mode mutation for post-PASS denial, paired with negative tests proving timestamp-only and partially-tracked legacy sessions load for status/history but are denied for delivery);
   - Removing the dirty-HEAD push shortcut so every non-delete push matches its outgoing commit tree (`internal/hook/hook_v11_test.go:1163` updated to keep pre-commit approval allow, deny `git push` while the approved edit is staged-only, allow `git push` once the approved edit is committed, and deny a distinct unreviewed follow-up commit).
3. **Preserve external CLI & MCP contracts:** Keep all 5 MCP tool names, schemas, enums, required sets, limits (`verify_start`, `verify_status`, `verify_reverify`, `verify_cancel`, `verify_models`), JSON-RPC framing, CLI commands/flags/exit codes, and existing JSON field names intact (new commands/fields are strictly additive).
4. **No AI self-authorization:** AI-generated verdicts never independently unlock delivery; deterministic Gate evaluation + snapshot/evidence/policy binding (or TTY-verified human `crossverify approve`) is always required.
5. **Immutable delivery binding & non-Git PASS preservation:** Every **Git delivery authorization** (`PASS` or `HumanApproval`) MUST bind to the exact reviewed Git snapshot, canonical `EvidenceDigest`, and `PolicyVersion`. Non-Git workspaces continue to allow audit `PASS` with `VerifiedGitUnavailable = true` (and `PassBinding.GitUnavailable = true`, zero inherited snapshot hashes) as strictly **non-authorizing** for Git delivery (preserving `orchestrator_v11_test.go:1594`).
6. **Explicit schema migrations:** Persisted v0/v1 sessions (`schema_version < 2`) load cleanly through `session.MigrateSessionRaw`, setting a non-serialized transient `MigratedFromLegacy = true` flag (`json:"-"`) while **preserving `Session.SchemaVersion` at its original on-disk value (`0` or `1`)** so ordinary updates (e.g., `GetStatus`/`Cancel`) never accidentally promote a legacy record to `schema_version: 2` before a v2 writer installs a native binding.
7. **Threat-model alignment & anti-bloat:** Follow [THREAT_MODEL.md](../../../THREAT_MODEL.md) — prioritize simplicity, correctness, maintainability, and verifiable security over unnecessary abstractions.

## Review Focus

1. **Cross-process attempt transactions, lock re-entrancy & late-worker merges:** Competing MCP/CLI processes must serialize conditional attempt claims, terminal commits, cancellations (via transaction-local `tx.WriteCancelMarker`), approvals, and interrupted finalization through `Store.UpdateTx`. Slow Git validation and test callbacks (`onPostRoundValidation`, `onReverifyPrep`, `onCancelBeforeReload`) stay strictly outside the file lock, and late-worker backfill merges failed verifier commands into the current ledger without clearing newer attempts' failures. Pinned in Task 1 & Task 3.
2. **Legacy schema preservation & complete-snapshot migration boundaries:** Ordinary saves of migrated v0/v1 sessions must preserve original `schema_version` on disk and only promote to `schema_version = 2` when a writer installs a native v2 binding. Migrated legacy delivery eligibility (both automated `PASS` and legacy TTY `HumanApproval` migrated using `ApprovedAt`) requires a **complete** tracked snapshot (`(FileHashesTracked && DeletedFilesTracked)` or clean `TreeSHA != ""`) with zero mtime fallback; ambiguous/partial/timestamp-only legacy records stay readable for status/history but require fresh verification/sign-off for delivery. Pinned in Task 1, Task 3, & Task 4.
3. **Complete 5-class evidence digest & multi-model/approval provenance:** `ComputeEvidenceDigest` must hash all 5 decision-bearing evidence classes including actual staged diff/blob content digests (not just filenames), harness-executed verifier commands, host outputs, inspected files/diffs, and fingerprinted prior/current verified Stage 1 citations. `ReviewerState` persists `EvaluatedPolicyVersion` + `EvaluatedEvidenceDigest` so cached reviewers lacking compatible provenance are re-evaluated before issuing a v2 aggregate binding. `HumanApproval` has its own immutable `Binding *PassBinding` with canonical sign-off digest and independent `BoundAt` freshness. Pinned in Task 2, Task 3, & Task 4.
4. **Fail-closed Git target resolution & exact outgoing push checks:** Remove the dirty-HEAD push shortcut, resolve implicit `git push` targets using local Git push config (`remote.<name>.push`, `push.default`, `branch.<cur>.remote`/`merge`) and fail closed when `PreToolUse` cannot unambiguously determine the outgoing ref set, resolve full `refs/` for `--mirror`, and require a positively identified non-protected branch before granting a default-mode commit exemption. Pinned in Task 4.
5. **Pure deterministic Gate & real-hook E2E / 5-tool MCP contract:** Production `EvaluateRound` pre-captures immutable filesystem path and doc-mode facts (preserving `stripPunctuation` structured-path vs model-prose semantics in `pathutil.ResolveWorkspacePath`) into a read-only `PathFactsView` before invoking pure `DecisionEngine.Evaluate` on a deep copy of `in.Result` with deterministically sorted `GateNotes`. E2E tests seed real commits/staged edits and assert CrossVerify denial messages on installed `pre-commit` and `pre-push` hooks across both main and linked-worktree checkouts. Pinned in Task 2 & Task 5.

---

## Dependency Graph, Cutover & Rollback Strategy

```text
Task 1 (WS4): internal/types + internal/session (schema types, migration, cross-process store)
          │   [preserves legacy schema_version on ordinary saves until v2 binding installed]
          ▼
Task 2 (WS3): internal/gate (pure DecisionEngine + pre-captured PathFactsView + 5-class digest)
          │
          ▼
Task 3 (WS1): internal/orchestrator + cli approve (6 modules, per-audit locks, Store.UpdateTx,
          │   reviewer provenance, installs native v2 PassBinding / HumanApproval.Binding)
          ▼
Task 4 (WS2): internal/hook + cli hook git-pre-push (4 modules, fail-closed Authorizer,
          │   exact outgoing push + implicit push config resolution, docs cutover/rollback)
          ▼
Task 5 (WS5): E2E real-Git/bare-remote/worktree installed hooks, 5-tool MCP contract & CI matrix
```

### Shared-Store Cutover & Rollback Procedure (Documented in `docs/setup-desktop.md` in Task 4)
- **All-store quiesced cutover:** Inventory **every** configured session store (default `%APPDATA%\crossverify\sessions` plus any `CROSSVERIFY_SESSIONS_DIR` override per `docs/setup-desktop.md:34`), verify 0 `"running"` sessions across all stores, stop/restart all desktop MCP hosts (Antigravity, Codex, Claude) so unlocked v1.1.0 and file-locked v2 binaries never concurrently access the same store, and update all installed executable/hook entry points (`pre-tool`, `git-pre-commit`, `git-pre-push`) together.
- **Staging isolation & rollback pairing:**
  - *Recommended staging:* Validate new binaries against an isolated `CROSSVERIFY_SESSIONS_DIR` before switching shared stores.
  - *Rolling back while preserving v2 enforcement:* Prefer rolling back to an earlier v2-capable binary paired with the same v2 store (keeping native `git-pre-push` and v2 policy/binding/approval-freshness checks active).
  - *Emergency rollback to v1.1.0:* Keep a compatible v2 enforcer and store paired with installed delivery hooks during an app rollback; if a v2-capable enforcer pairing is unavailable, keep delivery hooks disabled/blocked until an enforcing pair is restored rather than silently dropping push enforcement, and smoke-test **all** installed hooks (`pre-tool`, `pre-commit`, and `pre-push`) against both reviewed (allow) and unreviewed (deny) updates before reopening delivery.

---

## Task 1 (Workstream 4): Data Architecture & Concurrency-Safe Versioned Session Store

**Goal:** Split `internal/types/types.go` into `domain.go`, `transport.go`, and `persistence.go` (preserving exact package name and wire JSON tags), define `CurrentSessionSchemaVersion = 2`, `PassBinding`, `HumanApproval.Binding`, and `ReviewerState` provenance fields (`EvaluatedPolicyVersion`, `EvaluatedEvidenceDigest`), implement explicit v0/v1 migration (`MigratedFromLegacy`, `json:"-"`) that preserves original on-disk `SchemaVersion` through ordinary updates (promoting to `schema_version = 2` ONLY when a v2 writer installs a native binding), migrate unambiguous legacy v1.1 TTY approvals into `HumanApproval.Binding` using `ApprovedAt`, and harden `internal/session/` with cross-process file locks, atomic Windows `MoveFileExW` replacement, transaction-local cancel markers (`StoreTx`), `Store.UpdateTx`, `Store.ListSessions`, and Unix `EPERM`-safe PID liveness.

**Files:**
- Create: `internal/types/domain.go` (enums, core review/evidence/finding/verdict/snapshot types, `StagedEvidenceDigest`, `PassBinding`, `CurrentSessionSchemaVersion = 2`)
- Create: `internal/types/transport.go` (MCP/CLI DTOs: `StartAuditRequest`, `ReverifyRequest`, `CompactAuditSummary`, `AuditResponse`, `ModelStatusInfo`, `ModelsResponse`)
- Create: `internal/types/persistence.go` (`Session` with `SchemaVersion`, `PassBinding`, `MigratedFromLegacy bool` (`json:"-"`), `ReviewerState` with `EvaluatedPolicyVersion`/`EvaluatedEvidenceDigest`, `HumanApproval` with `Binding *PassBinding`, `RoundHistoryEntry`, `ActiveAttempt`, `AttemptRecord`, `InlineArtifactRev`, `VerifiedStage1Citation`, `ProgressSnapshot`)
- Delete: `internal/types/types.go`
- Create: `internal/session/migration.go` (`LegacyPolicyVersion = "v1-legacy"`, `MigrateSessionRaw([]byte) (*types.Session, bool, error)`, `BuildPassBinding(...)`, `BindPassSnapshot(...)`, `ComputeHumanApprovalDigest(...)`)
- Create: `internal/session/filelock_windows.go` & `internal/session/filelock_unix.go` (cross-process advisory lock on `<audit_id>.lock` via `LockFileEx`/`UnlockFileEx` and `syscall.Flock`, closing the lock file handle immediately upon unlock)
- Create: `internal/session/replace_windows.go` & `internal/session/replace_unix.go` (atomic replacement via Windows `MoveFileExW(MOVEFILE_REPLACE_EXISTING|MOVEFILE_WRITE_THROUGH)` and POSIX `os.Rename` + parent dir `Sync`)
- Modify: `internal/session/store.go` (cross-process lock + atomic replace in `Save`, `Load`, `Update`, `UpdateTx`, `WriteCancelMarkerForAttempt`, `IsCancelRequestedForAttempt`, `ClearCancelMarker`; add `StoreTx` with lock-reentrant `WriteCancelMarker(attemptID)`, `IsCancelRequested(attemptID)`, `ClearCancelMarker()`; add `ListSessions()`)
- Modify: `internal/session/pid_other.go` (treat `errors.Is(err, syscall.EPERM)` from `kill(pid, 0)` as alive)
- Test: `internal/session/migration_test.go`, `internal/session/concurrency_test.go`, `internal/types/types_test.go`

**Interfaces:**
- Consumes: `internal/config`, `internal/types`
- Produces:
  - `types.CurrentSessionSchemaVersion = 2`
  - `types.StagedEvidenceDigest` (`Path string`, `DiffSHA256 string`)
  - `types.PassBinding` (`PolicyVersion`, `EvidenceDigest`, `HeadSHA`, `TreeSHA`, `FileHashes`, `StagedFileHashes`, `DeletedFiles`, `DeletedFilesTracked`, `FileHashesTracked`, `GitUnavailable`, `BoundAt`)
  - `types.Session.MigratedFromLegacy bool` (`json:"-"`, set ONLY by `MigrateSessionRaw` when decoded `raw.SchemaVersion < 2`; `MigrateSessionRaw` preserves `sess.SchemaVersion` at its original `0`/`1` value so ordinary `Save`/`Update` never prematurely promotes legacy records to `2`, and omits synthesized `PassBinding`/`HumanApproval.Binding` from re-serialization unless promoted via `SchemaVersion == 2`)
  - `types.HumanApproval.Binding *types.PassBinding` (`json:"binding,omitempty"`)
  - `types.ReviewerState.EvaluatedPolicyVersion string`, `EvaluatedEvidenceDigest string`
  - `session.MigrateSessionRaw(raw []byte) (sess *types.Session, migrated bool, err error)`:
    - Rejects `schema_version > CurrentSessionSchemaVersion`.
    - Defaults empty `AuditType` to `types.AuditCodeDelivery`.
    - For pre-v2 (`raw.SchemaVersion < 2`) with `LatestVerdict == VerdictPass` and `!VerifiedGitUnavailable` and complete snapshot (`(VerifiedFileHashesTracked && VerifiedDeletedFilesTracked)` or `VerifiedTreeSHA != ""`): synthesizes in-memory `PassBinding` with `PolicyVersion = "v1-legacy"` and `BoundAt = sess.UpdatedAt`.
    - For pre-v2 with `HumanApproval != nil && HumanApproval.ApprovedByTTY && !HumanApproval.ApprovedAt.IsZero()` and `!VerifiedGitUnavailable` and complete snapshot (`(VerifiedFileHashesTracked && VerifiedDeletedFilesTracked)` or `VerifiedTreeSHA != ""`) and `LatestVerdict != VerdictPass` **and** no `History` entry with `Verdict == VerdictPass && CompletedAt.After(HumanApproval.ApprovedAt)` (ruling out approve → PASS → FAIL overwriting the approved snapshot): synthesizes in-memory `HumanApproval.Binding` with `PolicyVersion = "v1-legacy"` and `BoundAt = HumanApproval.ApprovedAt`; whenever ownership cannot be unambiguously established, leaves `HumanApproval.Binding = nil` so Task 4 requires fresh sign-off.
  - `session.BindPassSnapshot(sess *types.Session, gc *types.TrustedGitContext, policyVersion, evidenceDigest string, boundAt time.Time)` (sets `sess.SchemaVersion = CurrentSessionSchemaVersion`, `sess.MigratedFromLegacy = false`, populates `sess.PassBinding`, and dual-writes legacy `Verified*` fields; when `gc == nil || !gc.Available`, sets `GitUnavailable = true` and clears all snapshot hashes).
  - `session.BindHumanApproval(sess *types.Session, gc *types.TrustedGitContext, policyVersion, reason string, ackIDs []string, boundAt time.Time)` (sets `sess.SchemaVersion = CurrentSessionSchemaVersion`, `sess.MigratedFromLegacy = false`, builds `HumanApproval.Binding` with `ComputeHumanApprovalDigest`, and dual-writes legacy `Verified*` fields).
  - `(*session.Store).UpdateTx(auditID string, fn func(*types.Session, *StoreTx) error) (*types.Session, error)` where `StoreTx` provides `WriteCancelMarker(attemptID string) error`, `IsCancelRequested(attemptID string) bool`, `ClearCancelMarker() error` under the already-held cross-process lock.
  - `(*session.Store).ListSessions() ([]*types.Session, error)` (skips `.tmp`/`.lock`/`.cancel` and individual corrupt `.json` files, runs `MigrateSessionRaw` and stale-PID check consistently).

- [ ] **Step 1: Write failing regression tests (`internal/session/migration_test.go`, `internal/session/concurrency_test.go`)**
  - `TestMigrateLegacyV1SnapshotPreservesSchemaAcrossOrdinaryUpdate`: saves raw v1 JSON (`schema_version` omitted, `verified_file_hashes_tracked: true`, `verified_deleted_files_tracked: true`) -> `Load` asserts `MigratedFromLegacy == true`, `SchemaVersion == 0`, `PassBinding.PolicyVersion == "v1-legacy"` -> performs an ordinary `Store.Update` (e.g. changing `Progress`/`Warnings` without installing a v2 binding) -> reloads raw JSON & `store.Load` -> asserts on-disk `schema_version` is STILL `< 2`, `MigratedFromLegacy == true`, and legacy PASS authorization eligibility survives intact!
  - `TestMigrateLegacyHumanApprovalWithCompleteSnapshotAndAmbiguousFallback`:
    - Complete v1.1 `ESCALATE` + `HumanApproval` (`ApprovedByTTY: true`, `ApprovedAt` set, `VerifiedFileHashesTracked && VerifiedDeletedFilesTracked`) -> migrates `HumanApproval.Binding` with `BoundAt == ApprovedAt` and `PolicyVersion == "v1-legacy"`.
    - Partial/ambiguous v1.1 approval (missing `VerifiedDeletedFilesTracked`, or `LatestVerdict == VerdictPass` sharing legacy `Verified*`) -> leaves `HumanApproval.Binding == nil` (forces fresh sign-off in Task 4).
  - `TestMigrateNativeV2CannotSpoofLegacyFlag`: native `"schema_version": 2` JSON even with `"policy_version": "v1-legacy"` -> `MigratedFromLegacy == false`.
  - `TestMigrateLegacyTimestampOnlySessionReadable`: pre-v2 timestamp-only JSON loads cleanly for status/history with `PassBinding == nil`.
  - `TestMigrateRejectsFutureSchemaVersion`: `"schema_version": 999` -> error.
  - `TestListSessionsSkipsCorruptAndNonSessionFiles`: valid v1 + valid v2 + truncated `.json` + `.cancel` + `.lock` -> returns the 2 valid sessions.
  - `TestStoreUpdateTxSerializesConcurrentGoroutinesAndMarkerOps`: 16 goroutines call `UpdateTx` incrementing `TotalRounds` and exercising `tx.WriteCancelMarker`/`tx.IsCancelRequested`/`tx.ClearCancelMarker` with zero deadlocks or lost updates under `-race`.
  - `TestStoreCrossProcessUpdateAndLoadNoENOENT`: spawns 2 real child subprocesses executing `store.UpdateTx` on the same `audit_id` while parent continuously calls `store.Load` -> asserts 0 `ENOENT`, 0 JSON corruption, and exact counter sum.
  - `TestHumanApprovalDigestDistinctForReasonAndSnapshot`: differing rationale, acknowledged IDs, or snapshot hashes yield distinct SHA-256 digests.

- [ ] **Step 2: Run new tests to verify failure**
  - Run: `go test -race -count=1 ./internal/session/... ./internal/types/...`
  - Expected: FAIL (undefined new symbols).

- [ ] **Step 3: Split `internal/types/types.go` into `domain.go`, `transport.go`, `persistence.go` and implement `internal/session/` upgrades**
  - Ensure `Store.Save` preserves `sess.SchemaVersion` (never auto-bumping legacy `0`/`1` records to `2`; when `sess.SchemaVersion < 2`, serialize without writing native v2 `PassBinding`/`HumanApproval.Binding` fields onto disk so reloaded files remain genuine legacy records until a v2 writer calls `BindPassSnapshot`/`BindHumanApproval`!).
  - Implement `StoreTx` (`WriteCancelMarker`, `IsCancelRequested`, `ClearCancelMarker`), `filelock_{windows,unix}.go`, `replace_{windows,unix}.go`, `migration.go`, and Unix `EPERM` PID fix (`pid_other.go`).
  - Delete `internal/types/types.go`.

- [ ] **Step 4: Verify diff, run full tests + producer-to-hook round-trip check, CrossVerify Task 1, and commit**
  - Run: `go vet ./... && go test -race -count=1 ./...`
  - Verify existing `orchestrator` PASS -> `hook.CheckWorkspacePass` tests pass cleanly.
  - Run CrossVerify (`audit_type: "code_delivery"`, scoped ONLY to Task 1 in `plan_text`, `diff_base: "main"`). Fix any valid findings until `PASS`.
  - Commit on `refactor/architecture-v2`: `refactor(data): split types layers, add v2 migration, cross-process transactions, and atomic replacement`.

---

## Task 2 (Workstream 3): Pure Deterministic Gate Decision Engine

**Goal:** Split `internal/gate/gate.go` into Evidence Validation (`evidence.go`), Finding Evaluation (`findings.go`), and Pure Deterministic Policy Decisions (`policy.go`), make `DecisionEngine.Evaluate` strictly pure (operates on a deep copy of `in.Result`, performs **zero** live filesystem queries by consuming a pre-captured read-only `PathFactsView` preserving `pathutil.ResolveWorkspacePath`'s `stripPunctuation` structured-path vs model-prose semantics, and emits deterministically sorted diagnostic note groups), stamp `CurrentPolicyVersion = "v2.0"`, and compute a complete canonical 5-class `EvidenceDigest` including actual staged diff/blob content digests (not just filenames).

**Files:**
- Create: `internal/gate/evidence.go` (command matching, path/location parsing, Stage 1 citation extraction, `EvidenceCoversPath`, `evidenceMatchesParsedLoc*`, `PathFactsView` read-only interface + `CapturedPathFacts` immutable pre-capture collector `CapturePathFacts(in EvalInput) *CapturedPathFacts` using `pathutil.ResolveWorkspacePath(raw, root, stripPunctuation)` and `os.Lstat`, docs-only classification over `PathFactsView`, `EvidenceDigestInput` + `ComputeEvidenceDigest(EvidenceDigestInput) string`)
- Create: `internal/gate/findings.go` (`findingEvalResult`, `evaluateFindingTransitions(in EvalInput, res *types.RoundResult, evs []types.FileEvidence, facts PathFactsView) findingEvalResult`)
- Create: `internal/gate/policy.go` (`CurrentPolicyVersion = "v2.0"`, `IsSupportedPolicyVersion(v string) bool`, `DecisionEngine`, `NewDecisionEngine() *DecisionEngine`, `(e *DecisionEngine) Evaluate(in EvalInput, facts PathFactsView) EvalOutput` on a deep copy of `in.Result` with deterministically sorted note groups, `EvaluateRound(in EvalInput) EvalOutput` production wrapper that calls `CapturePathFacts(in)` BEFORE invoking `defaultEngine.Evaluate(in, facts)`, `evaluateOptionSelectionRound`)
- Delete: `internal/gate/gate.go`
- Modify: `internal/gate/synth.go` (add `ReviewerProvenance` + `ComputeMultiModelEvidenceDigest(map[string]ReviewerProvenance) string`)
- Modify: `internal/sandbox/fs.go`, `internal/engine/engine.go`, & `internal/engine/magpie.go` (when `git_diff(base="staged")` delivers staged diff output to the reviewer, compute SHA-256 of the delivered staged diff / staged blob content per path as `types.StagedEvidenceDigest` and forward `InspectedStagedDigests []types.StagedEvidenceDigest` into `EvalInput` alongside `InspectedStagedPaths`)
- Test: `internal/gate/policy_determinism_test.go`

**Interfaces:**
- Consumes: `internal/types` (Task 1), `internal/pathutil`
- Produces:
  - `gate.CurrentPolicyVersion = "v2.0"`
  - `gate.IsSupportedPolicyVersion(v string) bool` (`v == "v2.0"` only; legacy `"v1-legacy"` requires `MigratedFromLegacy == true` in Task 4!)
  - `gate.PathFactsView` read-only interface:
    - `ResolveWorkspacePath(raw string, stripPunctuation bool) (rel string, missing bool, ok bool)` (preserves exact structured-path `stripPunctuation=false` vs model-prose `stripPunctuation=true` semantics of `pathutil.ResolveWorkspacePath`!)
    - `IsRegularNonExecDoc(rel string) bool`
  - `gate.CapturePathFacts(in EvalInput) *CapturedPathFacts`: pre-captures immutable filesystem path resolutions (both `stripPunctuation=false` for structured scope/evidence paths and `stripPunctuation=true` for model-emitted finding/Stage1/invariant/option citations) and regular non-exec doc `Lstat` modes BEFORE `DecisionEngine.Evaluate` runs, so mutating the filesystem after capture cannot alter evaluation!
  - `gate.EvidenceDigestInput` covering ALL 5 decision-bearing evidence classes:
    1. `InspectedEvidence []types.FileEvidence` (path, range, deletion, source, `ContentSHA256`, `ContentLFSHA256`)
    2. `ExecutedCmds []types.ExecutedCommandResult` (id, command, exit code, output digest)
    3. `HostCommandOutputs []types.HostCommandOutput` (command, argv, exit code, output digest)
    4. `InspectedStagedDigests []types.StagedEvidenceDigest` (path + SHA-256 of delivered staged diff/blob content)
    5. `VerifiedStage1Citations []types.VerifiedStage1Citation` (prior fingerprinted citations relied on + current citations enriched with `toolTimeHashes` in Task 3)
  - `gate.ComputeEvidenceDigest(EvidenceDigestInput) string` & `gate.ComputeMultiModelEvidenceDigest(map[string]ReviewerProvenance) string`
  - `gate.DecisionEngine.Evaluate(in EvalInput, facts PathFactsView) EvalOutput` (pure, zero live FS calls, deep-copies `in.Result`, returns `PolicyVersion` and `EvidenceDigest`).
  - Preserved backward-compatible package functions (`EvaluateRound`, `SynthesizeMultiModel`, `SynthesizeMultiModelForWorkspace`, `SplitCommandArgsStrict`, `SplitCommandArgs`, `HostCommandMatchesArgv`, `EvidenceCoversPath`, `ExtractCitedWorkspacePaths`, `IsReservedOptionID`).

- [ ] **Step 1: Write failing purity, determinism, pre-capture, and 5-class digest tests (`internal/gate/policy_determinism_test.go`)**
  - `TestDecisionEnginePureNonMutatingAndOrderIndependent`: reuses the **same** `in.Result` pointer across repeated calls with shuffled `InspectedEvidence`, shuffled multiple failing `HostCommandOutputs`, shuffled `RequiredInspectPaths`, and an in-memory `PathFactsView` -> asserts caller's `in.Result` is unmutated and `Verdict`, `GateNotes` (exact slice order), `PolicyVersion == "v2.0"`, and `EvidenceDigest` are byte-identical.
  - `TestCapturePathFactsIsolatesEvaluationFromLiveFSChanges`: captures `facts := CapturePathFacts(in)` on a temp repo with a regular `README.md`, then deletes/chmods `README.md` on disk, then runs `engine.Evaluate(in, facts)` twice -> asserts identical decision matching captured facts, AND asserts `stripPunctuation=false` preserves leading-space structured filenames while `stripPunctuation=true` trims trailing model punctuation (`internal/pathutil/pathutil.go:71`).
  - `TestEvidenceDigestSensitiveToAllFiveEvidenceClasses`: mutates each of the 5 classes independently — including **identical staged path names with different `StagedEvidenceDigest.DiffSHA256` bytes** while holding working-tree hashes constant — and asserts every mutation changes `EvidenceDigest`.
  - `TestPolicyVersionValidation` & `TestFindingEvaluationIsolatedUnit`.

- [ ] **Step 2: Run gate tests to verify failure**
  - Run: `go test -race -count=1 ./internal/gate/...`
  - Expected: FAIL.

- [ ] **Step 3: Decompose `internal/gate/gate.go` into `evidence.go`, `findings.go`, `policy.go` and wire staged diff digests in `sandbox`/`engine`**
  - Implement `CapturePathFacts` + read-only `PathFactsView`, pure `DecisionEngine.Evaluate` (deep-copy `in.Result`, sort order-independent note groups), `ComputeEvidenceDigest` over all 5 classes, and `ComputeMultiModelEvidenceDigest` in `synth.go`.
  - Capture SHA-256 of delivered staged diff content in `engine/magpie.go` whenever `git_diff(base="staged")` succeeds, forwarding `InspectedStagedDigests` into `EvalInput` and preserving it on `RoundOutcome`.
  - Delete `internal/gate/gate.go`.

- [ ] **Step 4: Verify diff, run full tests, CrossVerify Task 2, and commit**
  - Run: `go vet ./... && go test -race -count=1 ./...`
  - Expected: All 12 packages PASS.
  - Run CrossVerify (`audit_type: "code_delivery"`, scoped ONLY to Task 2 in `plan_text`, `diff_base` = Task 1 commit SHA). Fix any valid findings until `PASS`.
  - Commit on `refactor/architecture-v2`: `refactor(gate): split pure deterministic decision engine with pre-captured path facts and 5-class evidence digest`.

---

## Task 3 (Workstream 1): Orchestrator Decomposition, Cross-Process Transactions & v2 Binding Writers

**Goal:** Decompose `internal/orchestrator/orchestrator.go` (2,906 lines) into 6 focused files (`service.go`, `coordinator.go`, `dispatcher.go`, `jobs.go`, `recovery.go`, `assembly.go`); replace global `Service.finalizeMu` with per-audit in-memory locks (`auditLockFor`) PLUS atomic cross-process `Store.UpdateTx` transactions (using `tx.WriteCancelMarker`/`tx.IsCancelRequested`/`tx.ClearCancelMarker` inside the transaction while keeping slow Git validation and test callbacks strictly outside the lock); fix late-worker backfill so it merges failed verifier commands without clearing newer attempts' failures; persist reviewer provenance (`EvaluatedPolicyVersion`, `EvaluatedEvidenceDigest`) and re-evaluate cached reviewers lacking compatible provenance; activate native `SchemaVersion = 2` + `PassBinding` / `HumanApproval.Binding` (dual-writing legacy `Verified*` fields) on `orchestrator` PASS (preserving non-Git PASS with `GitUnavailable = true` as non-authorizing) and on CLI `approve`.

**Files:**
- Create: `internal/orchestrator/service.go` (`Service`, `New`, `auditLockFor(auditID string) *sync.Mutex`, `StartAudit`, `Reverify`, `Cancel`, `ListModels`)
- Create: `internal/orchestrator/coordinator.go` (`roundLaunchOptions`, option validation, `isCommonLockfilePath`, candidate/code-rev/artifact hashing, `prepareReverifyRound`, per-reviewer `RequiredInspectPaths`/`deltaHints`/`VerifiedStage1Citations`/`codeRevChanged`, reviewer provenance reuse check (`EvaluatedPolicyVersion == gate.CurrentPolicyVersion && EvaluatedEvidenceDigest != ""`), `recoverFailedVerifyCmds`, `updateFailedVerifyCmds`, `mergeLateFailedVerifyCmds`)
- Create: `internal/orchestrator/dispatcher.go` (`launchRound`, reviewer fan-out, failover candidates, post-round fail-closed `committed`/`pre_commit` snapshot validation **outside** `Store.UpdateTx`, atomic terminal commit inside `Store.UpdateTx` with attempt-ownership + `tx.IsCancelRequested` revalidation, `session.BindPassSnapshot` with enriched fingerprinted 5-class `EvidenceDigest` + `gate.CurrentPolicyVersion`, superseding prior `HumanApproval` on substantive rounds)
- Create: `internal/orchestrator/jobs.go` (`activeJob`, pub/sub progress, `waitForJob`, `GetStatus`, `GetStatusWithDetail`, `hasAttemptRecord`, `finalizeAttempt`, `appendUniqueWarnings`)
- Create: `internal/orchestrator/recovery.go` (`restoreUnresolvedPriorFindings`, atomic `JobInterrupted` finalization via `Store.UpdateTx`, failed-save recovery helpers, late-worker cancel-timeout backfill using `mergeLateFailedVerifyCmds`, snapshot-drift rollback helper)
- Create: `internal/orchestrator/assembly.go` (`isUnresolvedFindingStatus`, `findingModuleGroup`, `summarizeUnresolvedBlockers`, `buildCompactAuditSummary`, `buildAuditResponse`, single-vs-multi-model synthesis with `gate.ComputeMultiModelEvidenceDigest`)
- Delete: `internal/orchestrator/orchestrator.go`
- Modify: `internal/cli/cli.go` (refactor `runApprove` to execute reload + staleness check + `session.BindHumanApproval(fresh, gc, gate.CurrentPolicyVersion, reasonText, openIDs, now)` atomically inside `store.UpdateTx`)
- Test: `internal/orchestrator/concurrent_audits_test.go`

**Interfaces:**
- Consumes: `internal/types` (Task 1), `internal/session` (Task 1), `internal/gate` (Task 2), `internal/engine`, `internal/config`, `internal/prompts`, `internal/sandbox`, `internal/pathutil`
- Produces:
  - Preserved `orchestrator.Service` public API and internal test fields (`cancelWaitTimeout`, `onPostRoundValidation`, `onReverifyPrep`, `onCancelBeforeReload`, `active`).
  - Strict lock discipline: `Service.mu` guards ONLY in-memory maps (`active`, `failedSaves`, `auditLocks`); `Store.UpdateTx` wraps ONLY short conditional state transitions (claim attempt, pre-launch commit, cancel marker + terminal cancel write via `tx.WriteCancelMarker`, post-validation terminal commit, dead-PID interrupted commit); slow Git validation and test callbacks ALWAYS run outside `Store.UpdateTx`.
  - Late-worker backfill (`mergeLateFailedVerifyCmds`) unions late worker's newly observed failed verifier commands into the persisted `st.FailedVerifyCmds` ledger without dropping or overwriting failures recorded by a newer attempt; symmetrically, at terminal commit of an active round, reconcile the persisted `st.FailedVerifyCmds` against obligations actually evaluated by that round so any failure backfilled mid-round by a late worker is preserved and withholds an authorizing `PASS` unless the active round's evidence cleared it!
  - Every new `code_delivery` PASS persists `SchemaVersion = 2`, reviewer provenance (`EvaluatedPolicyVersion = "v2.0"`, `EvaluatedEvidenceDigest`), and `Session.PassBinding` (Git repos: exact snapshot + policy + enriched 5-class digest; non-Git repos: `GitUnavailable = true`, zero snapshot hashes, non-authorizing).
  - Every new CLI `approve` persists `SchemaVersion = 2` and `HumanApproval.Binding` with `BoundAt`, snapshot hashes, `PolicyVersion = "v2.0"`, and canonical `ComputeHumanApprovalDigest` (and substantive rounds clear prior `HumanApproval`).

- [ ] **Step 1: Write failing concurrency, cross-process subprocess, provenance, and binding tests (`internal/orchestrator/concurrent_audits_test.go`)**
  - `TestConcurrentDistinctAuditsDoNotBlockEachOther`: 3 independent audits (`wait_seconds=0`); Audit A blocks in `onPostRoundValidation` until Audits B & C both complete `PASS` under `-race`.
  - `TestCrossProcessCancelNewAttemptAndLateWorkerPreserveNewerFailures`: spawns **separate OS subprocesses** sharing one `sessionsDir` exercising external `Cancel` (using `tx.WriteCancelMarker`), a newer `Reverify` attempt recording a new failed command obligation, and a late cancelled worker attempting backfill -> verifies no deadlock, newer attempt retains terminal ownership, and newer failed command obligation is preserved (never erased by stale late-worker ledger!).
  - `TestCrossProcessCompetingReverifyAttemptClaim`: two separate subprocesses race `Reverify` on the same completed `audit_id` -> exactly one claims the attempt; the other returns running/conflict error.
  - `TestCodeDeliveryPassAndNonGitPassBindingContracts`:
    - Real Git repo `StartAudit` -> `PASS` -> asserts `SchemaVersion == 2`, `PassBinding.PolicyVersion == "v2.0"`, non-empty `PassBinding.EvidenceDigest`, exact `HeadSHA`, AND passes live `hook.CheckWorkspacePass` round trip.
    - Non-Git directory `StartAudit` -> `PASS` -> asserts `PASS`, `VerifiedGitUnavailable == true`, `PassBinding.GitUnavailable == true`, zero hashes, and `hook` denies delivery.
  - `TestMultiModelFailingOnlyReevaluatesLegacyCachedReviewer`: multi-model session with cached Reviewer 1 lacking `EvaluatedPolicyVersion`/`EvaluatedEvidenceDigest` -> `Reverify(failing_only)` re-evaluates Reviewer 1 before issuing v2.0 aggregate `PassBinding`.
  - `TestHumanApprovalIndependentBindingAndSupersession`: verifies `HumanApproval.Binding` has independent `BoundAt` + canonical digest, failed/cancelled retry does NOT refresh `BoundAt`, and subsequent substantive round clears prior `HumanApproval`.

- [ ] **Step 2: Run new orchestrator tests to verify failure**
  - Run: `go test -race -count=1 -run "TestConcurrentDistinctAudits|TestCrossProcess|TestCodeDeliveryPassAndNonGitPass|TestMultiModelFailingOnlyReevaluates|TestHumanApprovalIndependent" ./internal/orchestrator/...`
  - Expected: FAIL.

- [ ] **Step 3: Decompose `internal/orchestrator/orchestrator.go` into the 6 files and update `cli.go` `approve`**
  - Implement per-audit locks, `Store.UpdateTx` transitions (including `tx.WriteCancelMarker` in `Cancel`), `mergeLateFailedVerifyCmds`, reviewer provenance persistence & reuse gating, enriched 5-class `EvidenceDigest`, `session.BindPassSnapshot`, and `cli.go` `session.BindHumanApproval` inside `store.UpdateTx`.
  - Delete `internal/orchestrator/orchestrator.go`.

- [ ] **Step 4: Verify diff, run full tests + producer-to-hook round-trip check, CrossVerify Task 3, and commit**
  - Run: `go vet ./... && go test -race -count=1 ./...`
  - Expected: All 12 packages PASS with 0 races.
  - Run CrossVerify (`audit_type: "code_delivery"`, scoped ONLY to Task 3 in `plan_text`, `diff_base` = Task 2 commit SHA). Fix any valid findings until `PASS`.
  - Commit on `refactor/architecture-v2`: `refactor(orchestrator): split 6 modules, add per-audit locks, cross-process transactions, and v2 binding writers`.

---

## Task 4 (Workstream 2): Git Hooks Decomposition & Fail-Closed Authoritative Authorizer

**Goal:** Split `internal/hook/hook.go` (2,231 lines) into Command Parsing (`parser.go`), Git Target Resolution (`git_target.go`), Authoritative Delivery Authorization (`auth.go`), and Delivery Enforcement (`enforce.go`); route ALL delivery entry points (`PreToolUse`, `git-pre-commit`, and additive `git-pre-push`) through ONE fail-closed `Authorizer` backed by `session.Store.ListSessions()`; enforce v2 `PassBinding` & `HumanApproval.Binding` (freshness strictly from `Binding.BoundAt`), restrict legacy digest exemption strictly to `MigratedFromLegacy == true` with a **complete** tracked snapshot (`(FileHashesTracked && DeletedFilesTracked)` or clean `TreeSHA != ""`, eliminating all mtime fallback authorization), remove the dirty-HEAD push shortcut, resolve implicit Git push targets from local Git push config (`remote.<name>.push` / `push.default`, failing closed if ambiguous), resolve full `refs/` for `--mirror`, fail closed on unresolved branch lookup or `NormalizeWorkspacePath` errors, and update `docs/setup-desktop.md` with the cutover/rollback procedure.

**Files:**
- Create: `internal/hook/parser.go` (shell segment lexer, env/subshell tracker, `parseGitGateTargets`, `IsGitCommitCommand`, `isCrossVerifyApproveCommand`, `parsePushSourceRefs` capturing remote name + explicit refspecs + `--all`/`--tags`/`--mirror` flags, `parseMergeSourceRefs`, `hasPartialCommitArgs`, single-level shell-wrapper unwrapping for `sh`/`bash`/`zsh`/`dash` `-c`/`-lc`, `cmd /c`, `pwsh`/`powershell` `-Command`/`-c`, thin `hasSkipHatch` wrapper delegating to parser)
- Create: `internal/hook/git_target.go` (`GitTargetOptions`, `ResolvedGitTarget`, `ResolveGitTarget` — **fail-closed** on `NormalizeWorkspacePath` error and returning `(branch string, known bool)` so branch lookup failure is NEVER treated as an exempt feature branch; removes unused `resolveGitRoot`; enumerates `refs/heads/*`, `refs/tags/*`, and full `refs/` for `--mirror`; resolves implicit push targets using effective Git config precedence `git config --get-all` for `remote.<remote>.push` / `push.default` / `branch.<cur>.remote` / `branch.<cur>.merge` — never `--local` only — failing closed when `PreToolUse` cannot unambiguously determine outgoing local source refs)
- Create: `internal/hook/auth.go` (`DeliveryAction`, `DeliveryRequest`, `AuthDecision`, `Authorizer`, `NewAuthorizer(sessionsDir string)`, `(a *Authorizer) AuthorizeDelivery(req DeliveryRequest) AuthDecision` backed by `session.Store.ListSessions()`; checks `PassBinding` and `HumanApproval.Binding` independently with freshness from `Binding.BoundAt`; enforces `gate.IsSupportedPolicyVersion` + non-empty `EvidenceDigest` + complete snapshot for native v2; allows legacy digest exemption ONLY when `sess.MigratedFromLegacy == true` AND complete tracked snapshot exists (`(FileHashesTracked && DeletedFilesTracked)` or clean `TreeSHA != ""`), rejecting any path that would fall back to mtime; removes dirty-HEAD push shortcut so every non-delete push matches every outgoing commit tree to an authorized binding; deduplicates LFS/clean-filter helper; preserves backward-compatible `CheckWorkspacePass*` and `CheckTargetRefsPassWithGitOptions` wrappers)
- Create: `internal/hook/enforce.go` (`preToolPayload` parsing, `RunPreTool`, `RunGitPreCommit`, and new `RunGitPrePush` reading Git `pre-push` stdin `<local_ref> <local_sha> <remote_ref> <remote_sha>` lines and invoking `Authorizer.AuthorizeDelivery`)
- Delete: `internal/hook/hook.go`
- Modify: `internal/cli/cli.go` (add additive `case "git-pre-push":` under `crossverify hook`)
- Modify: `internal/hook/hook_test.go` (update legacy timestamp-only fixture at `L106` to an explicit snapshot-bound `PassBinding` fixture) and `internal/hook/hook_v11_test.go` (update staged-only human-approval push assertion at `L1163` per Global Constraint #2: pre-commit approval allow, staged-only push deny, post-commit push allow)
- Modify: `docs/setup-desktop.md` (document `crossverify hook git-pre-push` and the all-store quiesced cutover + rollback pairing & commit/push smoke verification procedure)
- Test: `internal/hook/bypass_test.go`

**Interfaces:**
- Consumes: `internal/types` (Task 1), `internal/session` (Task 1), `internal/gate` (Task 2), `internal/config`, `internal/sandbox`
- Produces:
  - `hook.NewAuthorizer(sessionsDir string) *Authorizer`
  - `(*hook.Authorizer).AuthorizeDelivery(req DeliveryRequest) AuthDecision`
  - `hook.RunPreTool`, `hook.RunGitPreCommit`, `hook.RunGitPrePush`
  - Preserved exported functions: `IsGitCommitCommand`, `CheckWorkspacePass`, `CheckWorkspacePassWithIndex`, `CheckWorkspacePassWithGitOptions`, `CheckTargetRefsPassWithGitOptions`.

- [ ] **Step 1: Write failing security, bypass, implicit-push, partial-snapshot, and fail-closed tests (`internal/hook/bypass_test.go`)**
  - `TestHookBlocksShellWrappedGitPushAndApprove`: `sh -c "git push origin main"`, `bash -lc "git push"`, `cmd /c "git push"`, `pwsh -Command "crossverify approve --id aud_1 --reason x"` -> all blocked via `RunPreTool`.
  - `TestHookPushAllTagsMirrorAndConfiguredImplicitPush`:
    - Unreviewed branch under `--all`, unreviewed tag under `--tags`, unreviewed ref under `refs/custom/x` under `--mirror` -> all blocked;
    - Repo with `git config remote.origin.push refs/heads/other:refs/heads/main` where `HEAD` (`main`) is reviewed PASS but `other` is unreviewed -> `RunPreTool` on bare `git push origin` MUST DENY!
    - Ambiguous `push.default=matching` without explicit refspecs -> `RunPreTool` fails closed!
  - `TestHookRejectsDirtyHeadPushShortcut`: pre-commit PASS covers committed base + staged fix -> pushing unfixed base `HEAD` MUST DENY until the staged fix is committed so outgoing commit tree matches the binding!
  - `TestHookAuthorizerPolicyDigestAndLegacyCompleteness`:
    - Native v2 PASS with `PolicyVersion: "v99.0"`, spoofed `"v1-legacy"`, or empty `EvidenceDigest` -> denied;
    - Genuine migrated v1.1 session with complete tracked snapshot (`FileHashesTracked && DeletedFilesTracked`) -> allowed (even after an ordinary `Store.Update` preserving legacy schema);
    - Genuine migrated v1.1 **partially tracked** session (`FileHashesTracked: true, DeletedFilesTracked: false`) with a working-tree/staged deletion -> DENIED (zero mtime fallback!);
    - Genuine migrated timestamp-only v1.0 session -> readable via `store.Load`, DENIED by `Authorizer`;
    - Genuine migrated v1.1 `ESCALATE` + TTY `HumanApproval` with complete snapshot -> allowed using `ApprovedAt` freshness; expired `ApprovedAt` -> denied even if `Session.UpdatedAt` is fresh!
  - `TestHookDefaultModeBranchLookupFailureFailsClosed`: detached HEAD or broken branch lookup on `git commit` does NOT grant default-mode exemption; `NormalizeWorkspacePath` error fails closed.
  - `TestHookUnifiedMultiSessionSelection`: newest `FAIL`/Git-unavailable + older valid `PASS` behaves identically for `commit`, `push`, and `merge`.
  - `TestRunGitPrePushEnforcesSameAuthorizer`: stdin `<local_ref> <local_sha> <remote_ref> <remote_sha>` blocks unverified SHA (exit 1), allows delete-only (`0000...`), allows verified PASS SHA (exit 0).
  - `TestProducerToHookRoundTripV2PassAndApproval`: live `orchestrator.StartAudit` -> `PASS` -> `hook.Authorizer` allows commit/push; post-PASS edit denies both.

- [ ] **Step 2: Run hook tests to verify failure**
  - Run: `go test -race -count=1 ./internal/hook/...`
  - Expected: FAIL.

- [ ] **Step 3: Decompose `internal/hook/hook.go` into `parser.go`, `git_target.go`, `auth.go`, `enforce.go`, wire `git-pre-push` in `cli.go`, update `hook_test.go:106` & `hook_v11_test.go:1163`, and update `docs/setup-desktop.md`**
  - Delete `internal/hook/hook.go`.

- [ ] **Step 4: Verify diff, run full tests, CrossVerify Task 4, and commit**
  - Run: `go vet ./... && go test -race -count=1 ./...`
  - Expected: All 12 packages PASS with 0 races.
  - Run CrossVerify (`audit_type: "code_delivery"`, scoped ONLY to Task 4 in `plan_text`, `diff_base` = Task 3 commit SHA). Fix any valid findings until `PASS`.
  - Commit on `refactor/architecture-v2`: `refactor(hook): split parser, git target, fail-closed v2 Authorizer, and enforcement with git-pre-push`.

---

## Task 5 (Workstream 5): Real-Git/Worktree E2E QA, 5-Tool MCP Contract & Cross-Platform CI

**Goal:** Close every remaining QA gap — full end-to-end tests with real temporary Git repos, bare remotes, and installed `.git/hooks/pre-commit` & `.git/hooks/pre-push` invoking the built `crossverify` binary (with valid seeded source commits, staged committable edits, explicit CrossVerify denial assertions, remote ref verification, and linked `git worktree` real hook execution), full 5-tool MCP JSON-RPC contract & overlapping per-token progress tests, and a cross-platform GitHub Actions CI matrix.

**Files:**
- Create: `internal/integration/e2e_git_test.go`
- Create: `internal/mcp/contract_test.go`
- Create: `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: Built `cmd/crossverify` binary (in `t.TempDir()`), `internal/orchestrator`, `internal/mcp`, `internal/session`, `internal/types`.
- Produces: Automated E2E security, contract, and multi-OS CI regression suites.

- [ ] **Step 1: Add real-Git installed-hook & linked-worktree E2E tests (`internal/integration/e2e_git_test.go`)**
  - `TestE2EInstalledPreCommitAndPrePushAgainstBareRemote`:
    1. Builds `crossverify` binary into `t.TempDir()`, creates a bare remote + working repo with an initial valid committed `main` ref (`c1`), installs real `.git/hooks/pre-commit` (`crossverify hook git-pre-commit`) and `.git/hooks/pre-push` (`crossverify hook git-pre-push`) pointed at an isolated `CROSSVERIFY_SESSIONS_DIR`.
    2. Runs `git push origin main` on unreviewed `c1` -> asserts non-zero exit, stderr contains `"CrossVerify"` denial message, and bare remote has NO `refs/heads/main`.
    3. Stages a change, runs `orchestrator.StartAudit` -> `PASS` against a mock Magpie server; verifies `git commit` + `git push origin main` succeed and bare remote `refs/heads/main` matches `HEAD`.
    4. Modifies AND stages a committable change to a tracked file without re-verifying: runs `git commit -m "unreviewed"` -> asserts non-zero exit AND stderr contains `"CrossVerify"` denial message!
    5. Commits the staged edit with `CROSSVERIFY_SKIP_HOOK=1` (creating a distinct outgoing SHA `c3`), then runs `git push origin main` WITHOUT skip hatch -> asserts non-zero exit, stderr contains `"CrossVerify"` denial message, and bare remote `refs/heads/main` remains at `c2`!
  - `TestE2ELinkedGitWorktreeRealHookInvocation`: creates a linked `git worktree add`, installs `pre-commit` & `pre-push` in common `.git/hooks`, stages a committable change inside the worktree -> asserts real `git commit` fails with `"CrossVerify"` denial; commits via `CROSSVERIFY_SKIP_HOOK=1` and asserts real `git push` fails with `"CrossVerify"` denial and remote unchanged; runs `StartAudit` -> `PASS` inside the linked worktree -> asserts real `git commit` + `git push` succeed and a subsequent unreviewed commit is denied with `"CrossVerify"` message!

- [ ] **Step 2: Add full 5-tool MCP contract & overlapping progress tests (`internal/mcp/contract_test.go`)**
  - `TestMCPProtocolErrorCodesAndNotifications`: exercises malformed JSON (`-32700`), unknown method (`-32601`), invalid `tools/call` params (`-32602`), unknown tool error, `ping`, `notifications/initialized`, `notifications/cancelled`.
  - `TestMCPConcurrentToolCallsAndPerTokenProgress`: launches 2 overlapping `tools/call` invocations with distinct `progressToken` values (`"tok-A"`, `"tok-B"`) over one stdio pipe -> asserts every line is valid JSON, each request gets exactly 1 matching terminal response, and progress notifications arrive tagged with BOTH `"tok-A"` and `"tok-B"` under `-race`.
  - `TestMCPAllFiveToolSchemasMatchContract`: asserts the public `tools/list` schema for ALL 5 tools (`verify_start`, `verify_status`, `verify_reverify`, `verify_cancel`, `verify_models`) — verifying exact tool names, required arrays, property sets, enum values, integer bounds (`wait_seconds` `[0,50]`, `max_turns` `[0,40]`), and parity with their corresponding Go argument structs!

- [ ] **Step 3: Add cross-platform GitHub Actions CI workflow (`.github/workflows/ci.yml`)**
  - Triggers: `push` and `pull_request`.
  - `test` job matrix: `ubuntu-latest`, `macos-latest`, `windows-latest` using `actions/setup-go` (`go-version-file: go.mod`); runs `go vet ./...`, `go test -count=1 ./...`, and `go test -race -count=1 ./...`.
  - `cross-compile` job (`ubuntu-latest`): builds `CGO_ENABLED=0` for `windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`.

- [ ] **Step 4: Run full verification suite, CrossVerify Task 5, and commit**
  - Run: `go vet ./... && go test -count=1 ./... && go test -race -count=1 ./... && go build -o bin/crossverify.exe ./cmd/crossverify`
  - Expected: 100% PASS across all packages (including `internal/integration` and `internal/mcp`), 0 races, clean build.
  - Run CrossVerify (`audit_type: "code_delivery"`, scoped ONLY to Task 5 in `plan_text`, `diff_base` = Task 4 commit SHA). Fix any valid findings until `PASS`.
  - Commit on `refactor/architecture-v2`: `test(qa): add e2e git/worktree hook tests, 5-tool MCP contract tests, and cross-platform CI`.

---

## Final Delivery Checklist (After Task 5)

- [ ] Verify `git diff --stat main..HEAD` confirms all 4 monoliths (`types.go`, `gate.go`, `hook.go`, `orchestrator.go`) cleanly decomposed with zero breaking CLI/MCP contract regressions.
- [ ] Run full `go vet ./...`, `go test -count=1 ./...`, `go test -race -count=1 ./...`, and 6-target `CGO_ENABLED=0` cross-compile check.
- [ ] Follow the all-store quiesced cutover procedure in `docs/setup-desktop.md` when deploying the rebuilt `crossverify.exe` and verify post-deploy smoke checks (`version`, `doctor`, `mcp tools/list`, `hook pre-tool`, plus installed `pre-commit` & `pre-push` allow/deny checks).
- [ ] Present final summary, telemetry, and options to merge `refactor/architecture-v2` into `main` and publish a new GitHub Release upon user approval.
