# CrossVerify Architecture Refactoring Plan (Workstreams 1–5)

**Branch:** `refactor/architecture-workstreams` (branched from `8fb9d59`)  
**Directive:** CrossVerify Architecture Refactoring Directive (Workstreams 1–5)  
**Constraints:** No big-bang rewrites; zero weakened tests, security checks, Git hook enforcement, or evidence validation; 100% preserved external CLI/MCP JSON wire contracts and persisted v1/v2 session/override compatibility; every step bounded, independently testable, and reversible.

---

## Baseline & Pre-Flight Fixes

1. Fix Darwin PTY test timing bug in `internal/cli/cli_test.go` (`TestHelperReadSecretPTY` / `TestPhase3ReadSecretLineNoEchoRealPTY`): on macOS/XNU, exiting a session leader revokes its controlling TTY (`ENOTTY` on subsequent `termios.tcgetattr(slave_fd)`). Synchronize via a completion marker + `"done\n"` exit handshake so `termios` restoration (`after_lflag == orig_lflag`) AND active `ECHO=0` are asserted on the live PTY slave BEFORE process exit on both macOS and Linux.
2. Clean stale `// indirect` annotation on `gopkg.in/yaml.v3` in `go.mod` via `go mod tidy`.

---

## Workstream 4: Data Architecture (Foundational Layer — Executed First)

### Objective
Physically separate **Domain models** (`internal/types` as pure domain core), **Persistence models** (`internal/persistence`), and **Transport DTOs** (`internal/transport`) with compiler-enforced acyclic package dependencies, while closing audited session migration, locking, and MCP deserialization defects.

### Pre-Refactor Regression Tests & Defect Fixes (Step 4A)
1. **Golden wire/disk contract locks:** Add tests locking exact JSON wire shapes for `AuditResponse` (compact & full), `CompactAuditSummary`, `ModelsResponse`, `Session` v1/v2 (including `request.wait_seconds`), `HumanOverride` v1/v2, and `HumanOverrideAuth` v1.
2. **`internal/session/migration.go`:**
   - Fail closed in `hasPassAfter` when any `VerdictPass` history entry has `CompletedAt.IsZero()`.
   - Anchor `synthesizeLegacyBinding` `BoundAt` to `lastPass.CompletedAt` when present so non-PASS updates bumping `UpdatedAt` cannot extend legacy PASS freshness.
3. **`internal/session/store.go`, `override.go`, `filelock_unix.go`, `replace_unix.go`:**
   - Avoid creating orphaned 0-byte `.lock` files on nonexistent `audit_id` or forged override token lookups; place override locks under `sessions/overrides/` with distinct `KeyedMutex` namespace (`"override:" + id`).
   - Add read-only shared-lock (`LOCK_SH`) fallback in `Store.Load` / `Store.ListSessions` so read-only session directories do not silently drop valid PASS sessions.
   - Pass `syscall.O_NOFOLLOW` in `filelock_unix.go` (closing symlink TOCTOU); check `dir.Sync()` errors in `replace_unix.go`; propagate `cryptoRandHex` errors instead of panicking in `randomHex`; validate `auditID` in `ClearCancelMarker`.
   - Encapsulate persistence projections in `internal/session`:
     - `PassAuthCandidate` + `Store.ListAuthCandidates()` (encapsulating `MigratedFromLegacy`, `PassBinding`, `HumanApproval.Binding`, `VerifiedGitUnavailable` so `internal/hook` stops inspecting raw `*Session` internals).
     - `HumanOverride` v1/v2 evaluation capability helper in `internal/session` (removing `rec.SchemaVersion` branching from `internal/hook/auth.go`).
     - `ApproveAudit(...)` helper in `internal/session` (decoupling `internal/cli/cli.go` from `sess.Reviewers`/`sess.Request` and fixing `StatusRegressed` omission in open-finding collection!).
4. **`internal/mcp/server.go:286`:** Return tool error when `verify_models` receives malformed JSON arguments instead of discarding `_ = json.Unmarshal(...)`.

### Compiler-Enforced Package Separation (Step 4B)
- **Pure domain core (`internal/types`):** Keep domain enums, value objects, evidence/telemetry/report types, `PassBinding`, `TrustedGitContext`, plus re-homed runtime domain types (`ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation`). Imports stdlib ONLY.
- **Persistence layer (`internal/persistence`):** `CurrentSessionSchemaVersion`, `ActiveAttempt`, `AttemptRecord`, `ReviewerState`, `RoundHistoryEntry`, `HumanApproval`, `PersistedAuditSpec` (preserving `wait_seconds,omitempty`), `Session`, `CurrentOverride*SchemaVersion`, `AuthorizedRefSnapshot`, `HumanOverrideAuth`, `HumanOverride`. Imports `internal/types` + stdlib ONLY (NEVER `internal/transport`).
- **Transport layer (`internal/transport`):** `StartAuditRequest`, `ReverifyRequest`, `StatusRequest`, `CancelRequest`, `ModelsRequest`, `CompactAuditSummary`, `ApprovalSummary` (byte-identical JSON keys to `HumanApproval`), `AuditResponse`, `ModelStatusInfo`, `ModelsResponse`. Imports `internal/types` + stdlib ONLY (NEVER `internal/persistence`).
- **Decouple `internal/prompts` from `internal/transport`:** Introduce `prompts.InitialAuditInput` / `prompts.ReverifyInput` (mapped at `orchestrator`).
- **Update `internal/mcp/contract_test.go`** atomically for `"transport.StartAuditRequest"` / `"transport.ReverifyRequest"` while proving 100% identical JSON schemas.
- **AST boundary guardrail (`internal/types/boundaries_test.go`):** Enforce acyclic layer rules across the entire repo.

---

## Workstream 3: Gate (`internal/gate/`)

### Objective
Establish ONE authoritative, strictly deterministic, pure Gate decision engine and remove duplicated Gate rules from `orchestrator` and `cli`.

### Key Changes
1. **Regression tests first (`internal/gate/policy_determinism_test.go`):** Cover duplicate `Finding.ID` (exact collapse vs conflicting duplicate fail-closed + prior `Location`/`OptionID` preservation + clean next-round recovery), canonical omitted-prior sorting, duplicate `OptionID` (trimmed, exact vs conflicting fail-closed, `viableCount`/`allInfeasible` agreement), normalized-before-sorted `PriorVerifiedStage1`, sorted `VerifiedStage1Citations`, permutation-invariant `SynthesizeMultiModelWithFacts` (zero live FS I/O + lexicographic `AllRequestedHostCmds`).
2. **Authoritative exported Gate helpers:**
   - `gate.IsUnresolvedFindingStatus` (replaces duplicates in `orchestrator/assembly.go`, `orchestrator/recovery.go`, and fixes `cli/cli.go` `StatusRegressed` omission).
   - `gate.RestoreUnresolvedPriorFindings` (replaces duplicate in `orchestrator/recovery.go`).
   - `gate.ApplyPostRoundDowngrade` & `gate.ApplyTriageOnlyCap` (replaces 6 duplicated downgrade sites across `orchestrator/dispatcher.go`, `recovery.go`, `assembly.go`).
   - `gate.ReconcileFailedVerifyCommands` (replaces duplicate clearing logic in `orchestrator/coordinator.go`).
   - `gate.CaptureSynthPathFacts` + `gate.SynthesizeMultiModelWithFacts` (eliminates live FS I/O under `Store.UpdateTx`!).
   - `gate.ExtractCitedWorkspacePathsWithFacts` + unified `rangesOverlap` helper + consistent `InspectedStagedPaths`/normalized `EvidenceDigest` propagation.

---

## Workstream 1: Orchestrator (`internal/orchestrator/`)

### Objective
Eliminate monolithic `coordinator.go` (1,444 LOC) and `dispatcher.go` (1,041 LOC) hotspots, remove backward file-level coupling, make all audit state transitions explicit and guarded, and eliminate long-running memory/lifecycle leaks.

### Key Changes
1. **Regression tests first:** Pre-save reservation & `ctx.Err()` check in `StartAudit`; failed post-claim cancel write recording `RecordSaveErr`; `triage_only` & non-PASS revoking `PassBinding` + legacy `Verified*`; `FinalizeInterruptedAudit` updating `Progress.Status`; `backfillLateWorker` respecting `maxRounds`/multi-model disagreements; bounded `jobManager.failedSaves` eviction + high-water empty-map reclamation (`KeyedMutex` + `jobManager`); concurrency stress suite (`internal/orchestrator/stress_test.go`).
2. **Bounded internal decomposition (`package orchestrator`):**
   - Split `coordinator.go` -> `coordinator.go`, `failed_commands.go`, `revision.go` (sorted `computeCodeRevHash` slices + sorted `artifactHashes`), `reviewer_selection.go`, `reverify.go` (shared per-call file-hash cache).
   - Split `dispatcher.go` -> `dispatcher.go` + `post_round.go` (pre-capturing `CaptureSynthPathFacts` outside `Store.UpdateTx`, deduping repeated blob reads).
   - Encapsulate `activeJob` methods inside `jobs.go`; extract `setCancelledSessionFields`, `buildWorkspaceSandbox`, and `waitOnJob`; protect `orchestratorTestSeams` with a mutex; remove dead `Service.lockAudit`; extend `components_test.go` to cover `assembly.go` + all new files.

---

## Workstream 2: Git Hooks (`internal/hook/`)

### Objective
Enforce a clean acyclic layering (`Enforce -> Auth -> Git Target -> Shared Types/Plumbing`, with `Parser` pure) and decompose the 7 oversized monoliths while keeping 100% of existing security invariants and single authoritative `Authorizer.AuthorizeDelivery`.

### Key Changes
1. **Regression tests first:** Nil-`stderr` safety for `RunGitPreCommit*`/`RunGitPrePush*`; unified `DenialChainedMutation` for `mutatedBeforePush`/`mutatedBeforeMerge`; single `resolveRepoContext` execution per `RunPreTool`/`RunGitPreCommit`; `guardGitExec` coverage on all plumbing helpers.
2. **Step 2A (Acyclic Layering + L2/L3/L4 splits):**
   - Extract `git_plumbing.go` (unified `guardGitExec`) and shared `hook_types.go`; inject optional `RepoKeyResolver` on `ParseContext`; remove 14 dead internal wrappers; reuse pre-resolved `*ResolvedGitTarget` in `authorizeDeliveryWithResolved`.
   - Split `auth.go` -> `auth.go` + `auth_override.go` + `auth_snapshot.go`.
   - Split `git_target.go` -> `git_target.go` + `git_target_merge.go` + `git_target_push.go`.
   - Split `enforce.go` -> `pretool_protocol.go` + `enforce.go`.
3. **Step 2B (L1 Parser Monolith Decomposition):**
   - Introduce `parseChainState` struct eliminating 25/28/23 raw positional params across `parser.go` and `git_grammar.go` (strictly preserving clone vs shared-ref semantics!).
   - Split `parser.go` -> `parser.go` + `parser_reconcile.go` + `parser_cmd_flow.go`.
   - Split `shell_tokenize.go` -> `shell_tokenize.go` + `shell_ps_expr.go` + `shell_posix_groups.go`.
   - Split `shell_wrappers.go` -> `shell_wrappers.go` + `shell_wrappers_posix.go` + `shell_wrappers_windows.go` (with declarative option table removing duplicated flag loops).
   - Extract `evaluateCheckoutOrSwitch` / `evaluateGatedGitSubcommand` in `git_grammar.go`.
   - Add `internal/hook/boundaries_test.go` (AST check keeping L1 parser files stdlib-only and preventing reverse-layer calls).

---

## Workstream 5: Quality Assurance & Cross-Platform CI

1. Expand `internal/mcp/contract_test.go`: full 5-tool error-shape matrix, golden output schema checks, `verify_status` `_meta.progressToken`, `triage_only`, `caller_family`, Magpie unreachable error.
2. Add missing E2E / concurrency / crash-recovery / security tests:
   - `DeliveryCommitted` E2E real-Git lifecycle + compiled `crossverify mcp` stdio smoke test + `crossverify approve` TTY -> real Git hook E2E.
   - Real OS subprocess kill (`Process.Kill`) crash-recovery test.
   - Cross-process `HumanOverride` concurrency test & concurrent `hook.Authorizer` vs active `orchestrator` writer test.
   - Read-only `sessionsDir` hook test & submodule (`160000` gitlink) post-PASS invalidation test.
3. Harden `.github/workflows/ci.yml`: add `CGO_ENABLED=0` `internal/session` test step on Linux/macOS and `go mod tidy` cleanliness verification.
4. Full verification: `go vet ./...`, 6-target `CGO_ENABLED=0` cross-compile, `go test -count=1 -timeout 25m ./...`, `go test -race -count=1 -timeout 25m ./...`, fuzz target smoke runs, native `Mac.lan` verification, and live 4-job GitHub Actions CI (`ubuntu-latest`, `macos-latest`, `windows-latest`, `cross-compile`).
