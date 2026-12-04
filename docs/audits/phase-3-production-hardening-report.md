# CrossVerify Phase 3 — Production Hardening, Adversarial Verification & Architecture Refactoring Report

**Repository:** `https://github.com/zcking2026-cpu/crossverify`  
**Base `main` Commit:** `bd661a7c4a2b08cd882705da75b3302f69b6b8d1` (`bd661a7`)  
**Working Branch:** `refactor/architecture-workstreams` (contains all Phase 3 P0/P1 hardening commits `1aa74b8`..`8fb9d59` plus Architecture Refactoring Directive Workstreams 1–5 commits `40947d4`..`5ff1cb8`)  
**Tooling & Environment:** Go `1.27.4` (`gopkg.in/yaml.v3 v3.0.1` sole external dependency), verified locally on Windows 11 (`16` CPUs, `AMD Ryzen 7 9700X`), natively on macOS `darwin/arm64` (`Mac.lan`, `macOS 27.2.1`), and via GitHub Actions 3-OS + 6-target cross-compilation CI.

---

## A. Executive Summary

This report documents the combined execution of **CrossVerify Phase 3 (Production Hardening & Adversarial Verification)** and the **Architecture Refactoring Directive (Workstreams 1–5)** starting from verified `main` baseline `bd661a7`:

1. **Zero confirmed P0 bypasses remain open:** Eliminated 8 classes of shell-parser P0 evasions plus 7 fuzz-discovered edge-case/monotonicity defects across POSIX, PowerShell, CMD, and `DialectAuto`; bound push overrides to canonical `(Ref, RemoteRef, CommitSHA, TreeSHA)` and merge overrides to `TargetBranch` with 3-state effective branch tracking (`BranchStateDirectOnDisk` / `BranchStateShellKnown` / `BranchStateShellUnknown`); enforced pure-stdlib no-echo terminal passphrase reading on Windows, Linux, and macOS (real PTY verified); added credential redaction across CLI and all hook wire formats; closed symlink TOCTOU (`O_NOFOLLOW`), read-only store, orphaned lockfile, and legacy migration fail-open defects.
2. **Architectural boundaries compiler- and AST-enforced:** Physically separated pure domain models (`internal/types`, stdlib-only), persistence models (`internal/persistence`), and wire transport DTOs (`internal/transport`); established a single pure deterministic Gate engine (`internal/gate`) with zero live filesystem I/O inside `Store.UpdateTx`; decomposed `internal/orchestrator/coordinator.go` (`1,444 -> 336 LOC`) and `dispatcher.go` (`1,041 -> 637 LOC`) with full `activeJob` encapsulation and zero `Service` reverse dependencies; decomposed `internal/hook/` into 4 acyclic layers (`L1` stdlib-only parser, `L2` git target, `L3` auth, `L4` enforce) with single `resolveRepoContext` execution per hook call.
3. **Long-running stability verified at 10,000 audits:** Eliminated unbounded `jobManager.failedSaves` growth and Go map bucket retention (`KeyedMutex` + `jobManager`); verified across 10,000 real `Service` audits on both Windows (`+0.03 MiB` normal / `+0.05 MiB` `-race`, `0` goroutine delta, `0` handle delta) and macOS APFS (`+0.09 MiB`, `0` goroutine delta, `0` `/dev/fd` delta).
4. **Release Readiness Verdict:** Ready for final CrossVerify independent `code_delivery` sign-off and verified 4-job 3-OS CI on the exact final commit SHA (pending explicit user approval before merging into `main`).

---

## B. Security Findings & Remediations (P0 / P1 / P2)

### P0 — Critical Security Blockers (All Resolved with Regression Tests)

| ID | Module(s) | Root Cause & Exploit Path | Fix & Commit | Regression Coverage |
|---|---|---|---|---|
| **P0-01** | `internal/hook/shell_tokenize.go`, `shell_ps_expr.go`, `shell_posix_groups.go` | Unbounded recursion in `tokenizeSegmentForDialectWithMode`/`consumeBalancedParen` (stack-overflow DoS) and $O(N^2)$ `TrimSpace`/rescanning in segment splitting & POSIX group stripping. | Added strict depth caps (`maxParenDepth=64`, `maxSubstDepth=16`, `maxWrapperDepth=6`) returning `ParseUnsupported`, plus linear-time `segBufTracker` and `psExprContextTracker` (`c8dd22b`). | `TestPhase1Adversarial_P0_01_RecursionAndQuadraticDoS` |
| **P0-02** | `internal/hook/shell_env.go`, `parser.go` | Leading POSIX pipeline negation `!` (`! git push`, `! crossverify approve`) bypassed command dispatch and returned `ParseOKNonGated`. | Strip leading `!` pipeline negation tokens before command evaluation (`c8dd22b`). | `TestPhase1Adversarial_P0_02_POSIXPipelineNegation` |
| **P0-03** | `internal/hook/shell_wrappers_posix.go` | Greedy `-c` option scanning broke on `sh -c -- "git push"` and `bash -co errexit "git push"`. | Proper POSIX short/long option cluster, `-o/+o <opt>`, and `--` parsing (`c8dd22b`). | `TestPhase1Adversarial_P0_03_POSIXShellCOptions` |
| **P0-04** | `internal/hook/shell_wrappers.go`, `shell_wrappers_posix.go` | 13 command-executing wrappers (`setsid`, `doas`, `runuser`, `su -c`, `strace`, `busybox`, `ionice`, `taskset`, `chrt`, `flock`, `caffeinate`, `fakeroot`, `xargs`) were unhandled. | Unwrapped deterministically via declarative prefix table + complex POSIX handlers; `xargs` fails closed on gated/dynamic targets (`c8dd22b`, `3d4aa58`). | `TestPhase1Adversarial_P0_04_UnhandledWrappers`, `TestPrefixWrapperTableParity` |
| **P0-05** | `internal/hook/shell_tokenize.go` | POSIX process substitution `<(...)` / `>(...)` bypassed inner command inspection. | Emits `cmdSubst` for `<(...)`/`>(...)` in `DialectPOSIX` and `DialectAuto` (`c8dd22b`). | `TestPhase1Adversarial_P0_05_ProcessSubstitution` |
| **P0-06** | `internal/hook/parser.go` | Sourcing arbitrary scripts (`. ./script.sh`, `source ./script.sh`, PowerShell `. .\script.ps1`) returned `ParseOKNonGated`. | Returns fail-closed `ParseUnsupported(DenialSyntaxOpaqueExec)` while guarding path-qualified executables (`c8dd22b`, `bdde7bc`). | `TestPhase1Adversarial_P0_06_ScriptSourcing` |
| **P0-07** | `internal/hook/parser.go`, `shell_tokenize.go`, `shell_ps_expr.go`, `shell_wrappers_cmd_ps.go` | Quoted `& "iex"`, `[scriptblock]::Create()`, `[PowerShell]::Create()`, non-leading `{ ... }` blocks (`1 \| % { git push }`), `powershell -v 5.1 -Command`, `$x = [Environment]::SetEnvironmentVariable(...)`, and UTF-16LE BOM `\ufeff` evaded inspection. | Removed quoted opaque-exec exemptions, blocked dynamic `.NET` scriptblock/PowerShell creation, recursively inspected non-leading `tok.isBlock`, fixed `-Version`, tainted assigned env mutations, stripped UTF-16LE BOM (`c8dd22b`). | `TestPhase1Adversarial_P0_07_PowerShellEvasions` |
| **P0-08** | `internal/hook/git_grammar.go`, `git_context.go`, `parser_cmd_flow.go` | `git --attr-source <tree>`, `git merge -`, `cmd` `if`/`for` & `start /b`, function/case headers, quoted `env -- "K=V"`, inherited/shell `GIT_COMMON_DIR` / `GIT_OBJECT_DIRECTORY` / `GIT_ALTERNATE_OBJECT_DIRECTORIES`, and Audit #2 brace/sudo tainting. | Consumed `--attr-source`, handled `merge -` as `@{-1}`, parsed `cmd` control flow, consistently rejected all 3 Git object/common dir overrides across every entry point (`c8dd22b`). | `TestPhase1Adversarial_P0_08_GitFlagsControlFlowEnvRedactionAudit2` |
| **P0-09** | `internal/hook/parser.go`, `parser_reconcile.go`, `shell_tokenize.go`, `parse_types.go` | 7 fuzz-discovered bugs: UTF-8 `ToLower` slice-bounds panic (`pwsh "\x80:"`), non-call-op `.` split (`git .$0`), `cmd.exe` semicolon smuggling (`git -c foo.bar=1; push`), spaceless Zsh `A(){git push}`, `!{& }` block swallowing, `"'git push '"` `exeBaseName` single-quote stripping, `"A=/. 0"` path-qualified builtin, and `"$=& ."` PS scalar prefix. | Fixed byte-index slicing, restricted call-op splits, added `DialectAuto` `;` cmd smuggling guard, fixed Zsh function header & `isBlock`, introduced `exeBaseNameForDialect` + `isPSScalarAssignBufferPrefix` (`c8dd22b`, `a3a0dd4`, `bdde7bc`). | `TestPhase1FuzzDiscoveredRegressions` |
| **P0-10/11/12** | `internal/persistence/override.go`, `internal/session/override.go`, `internal/hook/git_target_push.go`, `auth_override.go` | Push overrides lacked destination `RemoteRef` (`feat:refs/heads/main`, `HEAD:refs/heads/main`, `branch.feat.merge=refs/heads/main`), allowed `authRef.Ref == ""` wildcard, deduplicated push updates on source-only, and contradicted `PreToolUse` vs `RunGitPrePush` on `git push origin HEAD`. | Introduced independent `CurrentOverrideRecordSchemaVersion = 2` (keeping `override_auth.json` at v1), bound `(Ref, RemoteRef, CommitSHA, TreeSHA)`, peeled annotated tags via `^{commit}`/`^{tree}`, removed empty-ref wildcard, rejected detached/raw-SHA override minting, unified `HEAD` symbolic resolution (`3f3d097`, `4e48c47`). | `TestHookDifferential16ScenarioMatrix` (#8, #9, #17), `TestPhase2HookDifferentialAndOverrideBypassRegressions` |
| **P0-13** | `internal/hook/auth_override.go`, `git_grammar.go`, `enforce.go` | Merge overrides lacked `TargetBranch` binding (allowing `git checkout master && git merge feat` with a `main` override), lacked chained-mutation merge invalidation, and `hasPartialCommitArgs` misclassified `git commit -am "msg"`. | Added `HumanOverride.TargetBranch`, 3-state `TargetBranchState` (`BranchStateDirectOnDisk` / `BranchStateShellKnown` / `BranchStateShellUnknown`), `MutatedBeforeMerge`/`MutatedBeforePush` with `DenialChainedMutation`, and fixed combined short commit flags + `--pathspec-from=` (`3f3d097`, `176c277`). | `TestHookDifferential16ScenarioMatrix` (#2, #16), `TestChainedMutationDenialCodeConsistency` |
| **P0-14/15** | `internal/cli/tty_*.go`, `cli.go`, `internal/session/override.go`, `store.go`, `filelock_unix.go`, `migration.go`, `internal/hook/parse_types.go` | Passphrase echoed on real TTY; CLI/hook diagnostics could echo pasted `ovr_*.*` tokens; `RotateHumanOverrideAuth` raced readers; `sessions/` created `0o755`; `O_TRUNC` atomic temp file; symlink TOCTOU on Unix filelock; `migration.go` `hasPassAfter` failed open on zero `CompletedAt` and extended legacy `BoundAt` on `UpdatedAt` bumps. | Implemented pure-stdlib no-echo (`GetConsoleMode`/`SetConsoleMode`, `TCGETS`/`TCSETS`, `TIOCGETA`/`TIOCSETA`) with deferred restore; applied `RedactSensitiveTokens` across CLI & all hook wire formats; added `override_auth.lock`, `0o700`, `O_EXCL`+64-bit random suffix, `syscall.O_NOFOLLOW`, `cryptoRandHex`, strict `!now.Before(ExpiresAt)`, `hasPassAfter` fail-closed on zero timestamp, and `BoundAt` anchored to `lastPass.CompletedAt` (`8fb9d59`, `40947d4`, `4e48c47`). | `TestPhase3ReadSecretLineNoEchoRealPTY`, `TestPhase3CLICredentialRedaction`, `TestPhase3CredentialRedactionAllHookWireFormats`, `TestPhase3OverridePermissionsAndSymlinkRefusal`, `TestMigrateLegacyHasPassAfterFailsClosedOnZeroCompletedAt`, `TestMigrateLegacyPassBindingAnchoredToLastPassCompletedAt` |

### P1 — High-Impact Correctness, Concurrency & Maintainability Remediations

| Area | Root Cause | Fix & Commit |
|---|---|---|
| **Gate Determinism (12 gaps)** | Duplicate `Finding.ID` & `OptionID` used last-wins / conflicting `viableCount`; omitted priors & `VerifiedStage1Citations` & `AllRequestedHostCmds` unsorted; `PriorVerifiedStage1` sorted before path normalization; greedy clustering depended on raw input order; `synth.go` ran live `os.Lstat`/`EvalSymlinks` under `Store.UpdateTx`; `cli.go` omitted `StatusRegressed` from `approve` ack list; Gate rules duplicated across `orchestrator`/`cli`. | Canonical duplicate/conflict handling forcing deterministic non-PASS while preserving verified prior `Location`/`OptionID` and all option owners; pure `SynthesizeMultiModelWithFacts` + `CaptureSynthPathFacts` pre-captured outside `Store.UpdateTx`; unified exported Gate helpers (`IsUnresolvedFindingStatus`, `RestoreUnresolvedPriorFindings`, `ApplyPostRoundDowngrade`, `ApplyTriageOnlyCap`, `ReconcileFailedVerifyCommandsWithTrust`) (`4e48c47`, `c6be218`). |
| **Orchestrator Lifecycle & Leaks** | Unbounded `jobManager.failedSaves` map; Go map bucket retention on `KeyedMutex` & `jobManager`; `StartAudit` saved `JobRunning` before registering placeholder or checking `ctx.Err()`; failed cancel writes & Unix read-only cancel marker failures did not cancel worker or record `failedSave`; `triage_only`/non-PASS left stale `PassBinding`/legacy `Verified*`; `FinalizeInterruptedAudit` left `Progress.Status == "running"`. | Bounded `failedSaves` with out-of-lock disk-verified sweep (`maxFailedSaves=1024`, `failedSaveTTL=60m`); empty-map reclamation (`reclaimThreshold=1024`); pre-save placeholder + `ctx.Err()` check; immediate worker cancel + `RecordSaveErr` on cancel marker/tx failures; unified `PassBinding` + legacy revocation; progress finalization (`8b5b40e`, `f61e47e`). |
| **Store Locking, Read-Only & MCP** | `Store.Load` / `VerifyHumanOverrideToken` left orphaned 0-byte `.lock` files on nonexistent IDs/forged tokens; read-only `sessionsDir` caused `ListSessions` to drop all sessions; `verify_models` discarded `json.Unmarshal` errors; `shell_wrappers_windows.go` accidentally triggered Go's implicit `_windows` build tag. | `os.Lstat` pre-check before lock creation; isolated `overrides/*.lock`; `acquireFileLockReadOnly` (`LOCK_SH` / shared read fallback); `verify_models` returns tool error on malformed JSON; renamed to `shell_wrappers_cmd_ps.go` (`4e48c47`, `a185749`). |

### P2 — Structural Hygiene & Code Quality

- Removed 14+ dead internal helpers across `internal/hook/` and dead `Service.lockAudit` in `internal/orchestrator/service.go`.
- Eliminated double `resolveRepoContext` execution in `RunPreTool` / `RunGitPreCommit` via `authorizeDeliveryWithResolved` and guarded `nil stderr` in `RunGitPreCommit*`/`RunGitPrePush*`.
- Protected `orchestratorTestSeams` with `sync.RWMutex`, deduplicated repeated blob/file hashes in `prepareReverifyRound` and `validatePostRoundPreCommit`, and added `go mod tidy` + `CGO_ENABLED=0 ./internal/session` checks in `.github/workflows/ci.yml`.

---

## C. Shell Parser Adversarial & Fuzz Testing Results

All 6 fuzz targets in [internal/hook/fuzz_test.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/fuzz_test.go) enforce strict **zero-subprocess execution** via `ParseContext.RepoKeyResolver` + `gitExecGuardHook` (any accidental `git` exec panics immediately).

### Campaign Totals (`36,888,889` Combined Mutated Inputs Across 3 Campaigns — `0` Unhandled Panics, `0` Failures, `0` Subprocess Launches, `testdata_exists=False`)

- **Sustained `2m` Campaign on `0378838`:** **`26,638,816` mutated executions** across all 6 fuzz targets (`0` unhandled panics, `0` failures, `0` subprocess launches, `testdata_exists=False` — no `internal/hook/testdata/` directory).
- **Earlier Campaigns:** Phase 1 `60s` (`c8dd22b` / `a3a0dd4`, `8,703,185` execs) and Post-Refactor `10s` (`bdde7bc`, `1,546,888` execs).

| Fuzz Target | Phase 1 Sustained (`60s`, `c8dd22b`/`a3a0dd4`) | Post-Refactor Replay (`10s`, `bdde7bc`) | Sustained `2m` Run (`0378838`) | Outcome |
|---|---:|---:|---:|---|
| `FuzzParseCommand` *(DialectAuto monotonicity oracle)* | `1,098,532` execs (`547` interesting) | `103,212` execs | **`3,883,951` execs** (`121.564s`, `+174` new interesting, total `6,927`) | **PASS** |
| `FuzzParsePOSIX` | `2,133,830` execs (`729` interesting) | `398,981` execs | **`4,661,398` execs** (`121.534s`, `+229` new interesting, total `4,239`) | **PASS** |
| `FuzzParsePowerShell` | `617,349` execs (`539` interesting) | `257,908` execs | **`4,585,834` execs** (`121.470s`, `+255` new interesting, total `4,372`) | **PASS** |
| `FuzzParseCMD` | `2,126,181` execs (`888` interesting) | `408,577` execs | **`5,477,323` execs** (`121.370s`, `+377` new interesting, total `4,385`) | **PASS** |
| `FuzzParseWrapper` | `842,448` execs (`865` interesting) | `191,244` execs | **`2,663,377` execs** (`121.417s`, `+1,023` new interesting, total `3,526`) | **PASS** |
| `FuzzParseGitCommand` | `1,884,845` execs (`535` interesting) | `186,966` execs | **`5,366,933` execs** (`121.236s`, `+355` new interesting, total `1,442`) | **PASS** |

### Fuzz-Discovered Regressions Closed (`TestPhase1FuzzDiscoveredRegressions`, [internal/hook/adversarial_phase1_test.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/adversarial_phase1_test.go#L863-L1344))

- **Phase 1 & Post-Refactor (`c8dd22b`, `a3a0dd4`, `bdde7bc`):** Zsh spaceless `A(){git push}`, non-call-op `.` split (`git .$0`), `cmd.exe` semicolon smuggling (`git -c foo.bar=1; push`), leading `!{& }` block swallowing, `DialectAuto` PS scalar prefix (`$=& .`), `exeBaseNameForDialect` single-quote handling (`'git push '`), `A=/. 0` path-qualified builtin false positive, and strict POSIX `$env:` `isEnvAssignKey` monotonicity (`$env:A= .`).
- **`Start-Process` & Dual-Dialect `start` (`60a7f68`):** Duplicate `-FilePath` and extra positional args alongside `-ArgumentList` fail closed (`DenialUnsupportedSyntax`); dual-dialect `start` evaluation under `DialectAuto` vs `DialectCmd`/`DialectPowerShell` gates `/D` target dirs, blocks `crossverify approve`, and taints diverging branch hints (`StartProcessAndDualDialectStart`).
- **Dot-Sourcing & Windows `EvalSymlinks` (`f171f67`):** Dot-source trailing env/call monotonicity (`. A=0`, `. call`, `. env`, `. env echo hi`, `. git status`, `. crossverify status` fail closed with `DenialSyntaxOpaqueExec` in `DotCallOpaqueSourcingMonotonicity`); guarded Windows `filepath.EvalSymlinks` against non-UTF8 and UTF-8-expanding volume panics (`canSafelyEvalSymlinks` in [internal/hook/path_steps.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/path_steps.go#L60-L79), e.g., `Cd \x9f:`, `cd \\ȿ\share`).
- **POSIX Compound, CMD `%VAR%`, Zsh Nested Braces, PowerShell `\&` & `cmd.exe` `#`/`@` (`f171f67`):** POSIX compound constructs reject PowerShell scalar/`$env:` `autoCompat` (`($A=0)`, `($env:A=0)`, `{ $A=0; }`, `if true; then $A=0; fi`); CMD `%VAR%` first-token expansion fails closed under `DialectAuto` (`A0=0%A%`, `$A=0%B%`, `$env:A=0%B%`); Zsh nested spaceless brace parsing (`A(){ { git push; } & }`, `A(){{git push }&}`); PowerShell `{ \&sh }` / `{ \&git push }` brace expansion dialect scoping; and `cmd.exe` `#` non-comment & `@` echo-suppression smuggling (`git -c #a=b push`, `echo # && git push`, `git commit -m ok # && git push`, `@git push`, `&@git "push"`).
- **PowerShell `autoCompat` Scoping & Strict Soundness Invariant (`7012d9f`, `39c366d`, `316854c`, `0378838`):** PowerShell-only expression/scriptblock/cmdSub `autoCompat` scoping (`0 (A=())`, `&A(){0}`, `0{A(){}}`, `{A(){0}}` in `7012d9f`); strict single-dialect `ParseOKNonGated` soundness invariant when `hasCmd` is true (`$A=$A&A=$00`, `$A=$A&A=^$0` in `316854c`); POSIX double-quoted backtick `autoCompat` (`$env:A="`1"&"`0"` in `39c366d`); and POSIX process-substitution / command-substitution + PowerShell scalar RHS `autoCompat` scoping (`A<($A=00)`, `A>($A=00)`, `echo $($A=00)`, ``echo `$A=00` `` in `0378838`).

### Reproducible Extended Fuzz Commands

```bash
go test ./internal/hook -run=^$ -fuzz=^FuzzParsePOSIX$ -fuzztime=10m
go test ./internal/hook -run=^$ -fuzz=^FuzzParsePowerShell$ -fuzztime=10m
go test ./internal/hook -run=^$ -fuzz=^FuzzParseCMD$ -fuzztime=10m
go test ./internal/hook -run=^$ -fuzz=^FuzzParseCommand$ -fuzztime=10m
go test ./internal/hook -run=^$ -fuzz=^FuzzParseWrapper$ -fuzztime=10m
go test ./internal/hook -run=^$ -fuzz=^FuzzParseGitCommand$ -fuzztime=10m
```

---

## D. PreToolUse / Git Hook Differential Consistency Results

All delivery entry points (`RunPreTool*`, `RunGitPreCommit*`, `RunGitPrePush*`, `(*Authorizer).AuthorizeDelivery`, and `Check*` wrappers) route exclusively through the single authoritative `(*Authorizer).AuthorizeDelivery` / `authorizeDeliveryCore` engine (`internal/hook/auth.go`).

- **17-Scenario Real-Git Differential Matrix ([internal/integration/hook_parity_test.go](file:///d:/Project/ai程序插件/互相审查/internal/integration/hook_parity_test.go)):** Executed against real temporary Git repositories, bare remotes, linked Git worktrees, annotated tags, custom Git configs, and alternate index files across Windows, Linux, and macOS (`darwin/arm64` native verified: `52.03s`, **17/17 PASS**):
  1. `01_No_PASS` · 2. `02_Valid_v2_PASS` (incl. `git commit -am`) · 3. `03_Expired_PASS` · 4. `04_Modified_After_PASS` (`4a` commit drift + `4b` outgoing object/amend/LFS drift) · 5. `05_Incomplete_Evidence` (`5a` missing digest, `5b` unsupported policy, `5c` git unavailable) · 6. `06_Wrong_Workspace` · 7. `07_Wrong_GitDir` · 8. `08_Multi_Ref_Push` (incl. 1-source 2-dest) · 9. `09_CrossRef_Push_And_Tag_Parity` · 10. `10_Commit_Override_For_Push` · 11. `11_Push_Override_For_Commit` · 12. `12_Expired_Override` · 13. `13_Revoked_Override` · 14. `14_Wrong_Token` · 15. `15_Incomplete_Unsupported_Git_Target` (incl. `GIT_COMMON_DIR`/`GIT_OBJECT_DIRECTORY`/`GIT_ALTERNATE_OBJECT_DIRECTORIES`) · 16. `16_Shell_Evasion_And_Branch_Transitions` · 17. `17_Mixed_V1_V2_And_Auth_Rotate`.
- **Additional E2E Integration Suites ([internal/integration/e2e_git_test.go](file:///d:/Project/ai程序插件/互相审查/internal/integration/e2e_git_test.go), [qa_workstream5_test.go](file:///d:/Project/ai程序插件/互相审查/internal/integration/qa_workstream5_test.go)):** Verified `DeliveryCommitted` real-Git push/amend-invalidation lifecycle, compiled `crossverify mcp` stdio JSON-RPC smoke test, `TestE2ECLIApproveUnlocksRealGitHooksAndInvalidatesOnEdit` (executing the compiled `crossverify approve` binary under a real PTY on Linux/macOS and Win32 ConPTY on Windows before real installed-hook enforcement and post-edit invalidation), real OS `Process.Kill()` crash-recovery, submodule (`160000` gitlink) pointer-change post-PASS invalidation, and concurrent `Authorizer` vs active `orchestrator` writers.
- **Canonical Push Destinations, Delete Parity & Prospective `-am` Commit Verification:** Canonical `refs/...` push destination verification (`requireCanonicalPushDest` in [internal/hook/git_target_push.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/git_target_push.go#L184-L198)) covers outgoing non-delete push refspecs across explicit CLI refspecs, `remote.<name>.push`, and `branch.<name>.merge`, while valid shorthand remote deletions retain `delete_only` parity with native `pre-push` ([internal/hook/git_plumbing.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/git_plumbing.go#L167-L191)) and malformed `--delete` positional arguments (`""`, `:`, `^...`) fail closed ([internal/hook/git_grammar.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/git_grammar.go#L202-L215)). For `git commit -a`/`-am`/`--all`, `parseCommitArgs` ([internal/hook/git_grammar.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/git_grammar.go#L310-L377)) forwards `AutoStageAll` through `DeliveryRequest` so `workspaceMatchesBindingDetailedWithOptions` ([internal/hook/auth_snapshot.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/auth_snapshot.go#L388-L650)) validates prospective tracked auto-staging strictly read-only without mutating `.git/index` or running clean filters, while still denying partial commits (`DenialPartialCommit`), post-PASS mutations, and unstaged untracked files (`DenialReviewedChangeUnstaged`).

---

## E. Human Override Security Audit Results

| Security Property | Verification Method & Status |
|---|---|
| **Entropy & Storage** | 64-bit ID + 256-bit secret via `crypto/rand` (`cryptoRandHex` error-checked); only SHA-256 hex digest persisted (`TokenSHA256`), compared via `crypto/subtle.ConstantTimeCompare`; PBKDF2-SHA256 `600,000` iterations; `0o700` dirs / `0o600` files; `O_CREATE\|O_WRONLY\|O_EXCL` atomic temp files; symlink refusal + `syscall.O_NOFOLLOW`. **VERIFIED.** |
| **No-Echo Interactive Passphrase** | Pure-stdlib `disableTerminalEcho` on Windows (`GetConsoleMode`/`SetConsoleMode`), Linux (`TCGETS`/`TCSETS`), and macOS (`TIOCGETA`/`TIOCSETA`) with guaranteed `defer` restore. Verified via real PTY tests (`TestPhase3ReadSecretLineNoEchoRealPTY`) on both `ubuntu-latest` and `macos-latest` (`Mac.lan`: `0.22s` PASS confirming `ECHO=0` during prompts and exact `orig_lflag` restoration before exit) and console unit tests (`tty_windows_test.go`) on Windows. **VERIFIED.** |
| **Diagnostic Redaction** | `RedactSensitiveTokens` verified across 15 CLI error cases (`TestPhase3CLICredentialRedaction`) and all 3 PreToolUse formats (`antigravity`, `claude`, `codex`) + `git-pre-commit` + `git-pre-push` + direct `Authorizer` (`TestPhase3CredentialRedactionAllHookWireFormats`). **VERIFIED.** |
| **Schema v1/v2 Upgrade & Rollback** | `override_auth.json` stays unchanged at v1 (`CurrentOverrideAuthSchemaVersion=1`); `overrides/ovr_*.json` upgraded to v2 (`CurrentOverrideRecordSchemaVersion=2`) with `RemoteRef` & `TargetBranch`. Verified v1 commit compat, v1 same-ref push compat vs cross-ref denial, v1 merge fail-closed denial, and `--rotate` serialization under `override_auth.lock` + cross-process override concurrency (`TestHumanOverrideCrossProcessConcurrency`). Documented in `docs/setup-desktop.md` and `docs/architecture-types-evaluation.md`. **VERIFIED.** |

---

## F. Architecture Refactoring Results (Workstreams 1–5)

### Repository Scale Delta (`bd661a7` -> `5ff1cb8`)

- **Baseline (`bd661a7`):** `90` Go files (`57` prod / `30,493 LOC`; `33` test / `30,739 LOC`) across `14` packages.
- **Current (`5ff1cb8`):** `131` Go files (`79` prod / `35,985 LOC`; `52` test / `44,087 LOC`) across `16` packages (`+13,348 LOC` of security, determinism, fuzz, concurrency, contract, and lifecycle tests).

### Key Structural Improvements & Enforced Invariants

1. **Data Architecture (Workstream 4):**
   - `crossverify/internal/types` (`355 LOC`) -> stdlib only (`encoding/json`, `errors`, `time`).
   - `crossverify/internal/persistence` (`190 LOC`) -> `internal/types` + stdlib only (never `transport`).
   - `crossverify/internal/transport` (`126 LOC`) -> `internal/types` + stdlib only (never `persistence`).
   - `config`, `sandbox`, `gate`, `prompts`, `engine` never import `persistence`, `transport`, or `session`; `hook` production files have zero `persistence`/`transport` imports; `mcp` has zero `persistence`/`session` imports. Enforced in CI by `TestPackageDataArchitectureBoundaries` ([internal/types/boundaries_test.go](file:///d:/Project/ai程序插件/互相审查/internal/types/boundaries_test.go)) and `TestMCPAllFiveToolSchemasMatchContract` ([internal/mcp/contract_test.go](file:///d:/Project/ai程序插件/互相审查/internal/mcp/contract_test.go)).
2. **Orchestrator Decomposition (Workstream 1 & Phase 5):**
   - `coordinator.go` (`1,444 -> 336 LOC`) split into `coordinator.go`, `failed_commands.go` (`181`), `revision.go` (`235`), `reviewer_selection.go` (`118`), `reverify.go` (`640`).
   - `dispatcher.go` (`1,041 -> 637 LOC`) split into `dispatcher.go` and `post_round.go` (`575`).
   - `activeJob` mutex fully encapsulated in `jobs.go` (`466`); all 10 component files verified free of `Service` dependencies by `TestOrchestratorComponentFilesHaveZeroServiceDependencies`.
3. **Git Hooks Acyclic Layering (Workstream 2):**
   - `auth.go` (`1,497 -> 603 LOC` + `auth_override.go` `262` + `auth_snapshot.go` `630`), `git_target.go` (`1,096 -> 109 LOC` + `git_target_merge.go` `249` + `git_target_push.go` `724`), `enforce.go` (`898 -> 334 LOC` + `pretool_protocol.go` `487`), `shell_tokenize.go` (`3,136 -> 1,429 LOC` + `shell_ps_expr.go` `1,134` + `shell_posix_groups.go` `509`), `shell_wrappers.go` (`2,127 -> 560 LOC` + `shell_wrappers_posix.go` `901` + `shell_wrappers_cmd_ps.go` `444`), `parser.go` (`2,665 -> 1,693 LOC` + `parser_reconcile.go` `489` + `parser_cmd_flow.go` `277`) with `parseChainState`, `git_plumbing.go` (`193`), `hook_types.go` (`83`), and `path_steps.go` (`68`). Enforced by `TestHookInternalLayeringAndGuardInvariants`.
4. **Gate Single Authoritative Engine (Workstream 3 & Phase 4):**
   - Pure evidence/finding/policy/synthesis layers with pre-captured `PathFactsView`, zero FS calls in `UpdateTx`, and zero cross-package rule duplication.

---

## G. Performance, Memory & 10,000-Audit Leak Profiling Results (Phase 6)

### Microbenchmarks (`go test -run=^$ -bench=. -benchmem`, Windows 11, AMD Ryzen 7 9700X, Go `1.27.4`)

| Benchmark | ns/op | B/op | allocs/op |
|---|---:|---:|---:|
| `BenchmarkKeyedMutex/UncontendedDistinctKeys-16` | `87.94` | `80` | `3` |
| `BenchmarkKeyedMutex/ContendedSharedKeys-16` | `170.5` | `66` | `2` |
| `BenchmarkGateEvaluate/EvaluateRound-16` | `7,669,953` | `189,049` | `2,710` |
| `BenchmarkGateEvaluate/SynthesizeMultiModelWithFacts-16` | `5,054` | `9,842` | `62` |
| `BenchmarkParseCommand/POSIX-16` | `10,955` | `14,632` | `166` |
| `BenchmarkParseCommand/PowerShell-16` | `15,812` | `12,464` | `168` |
| `BenchmarkParseCommand/CMD-16` | `15,504` | `10,776` | `132` |
| `BenchmarkParseCommand/WrapperAuto-16` | `52,865` | `69,767` | `693` |
| `BenchmarkAuditLifecycle-16` | `4,108,188` | `78,293` | `577` |

### 10,000-Audit Lifecycle Stress & Leak Profile (`TestStress10000AuditLifecycle`)

50-audit warmup + 2 identical 5,000-audit bursts (`10,000` real `Service` audits: standard single/2-round reverifies, `1,050` simultaneous active audits crossing `reclaimThreshold=1024`, `350` cancel loops, and `1,050` failed-save sweeps crossing `maxFailedSaves=1024` + cross-service recovery):

| Environment & Mode | Elapsed | Burst 1 Quiescence | Burst 2 Quiescence | Deltas (Pass Bounds) | Reclaim Counts |
|---|---:|---|---|---|---|
| **Windows (`windows/amd64`, normal + `-memprofile`)** | `26.83s` | `HeapInuse=5.77 MiB`, `goroutines=2`, `handles=755` | `HeapInuse=5.80 MiB`, `goroutines=2`, `handles=755` | `heapDelta=+0.03 MiB` (`<=8 MiB`), `goroutineDelta=0` (`<=2`), `fdDelta=0` (`<=16`) | `lockReclaim=2`, `jobReclaim=6` |
| **Windows (`windows/amd64`, `-race`)** | `29.05s` | `HeapInuse=5.73 MiB`, `goroutines=2`, `handles=762` | `HeapInuse=5.78 MiB`, `goroutines=2`, `handles=762` | `heapDelta=+0.05 MiB` (`<=8 MiB`), `goroutineDelta=0` (`<=2`), `fdDelta=0` (`<=16`) | `lockReclaim=2`, `jobReclaim=6` |
| **macOS APFS (`darwin/arm64`, `Mac.lan` native)** | `106.59s` | `HeapInuse=4.76 MiB`, `goroutines=2`, `/dev/fd=6` | `HeapInuse=4.84 MiB`, `goroutines=2`, `/dev/fd=6` | `heapDelta=+0.09 MiB` (`<=8 MiB`), `goroutineDelta=0` (`<=2`), `fdDelta=0` (`<=16`) | `lockReclaim=2`, `jobReclaim=6` |

- **`go tool pprof -top -inuse_space mem.out`:** `100%` of live `inuse_space` (`10.26 MiB`) resides in Go runtime allocator/scheduler/GC structures (`runtime.allocm` `90.01%`, `runtime.gcStart` `10.00%`); **zero** leaked `Session`, `KeyedMutex`, `jobManager`, or `failedSaves` entries (`Len() == 0`, `ActiveCount() == 0`, `FailedSaveCount() == 0`).
- **`go tool pprof -top mem.out` (`alloc_space` = `1006.36 MiB` across `10,050` audits, ~`100 KiB`/audit):** Dominated by expected OS path/UTF-16 conversion (`12.67%`), JSON formatting/parsing (`~24%`), file I/O (`~8.2%`), and `MigrateSessionRaw` (`3.18%` flat).

---

## H. CI & Verification Evidence

| Verification Gate | Commit SHA | Result | Evidence / Run Link |
|---|---|---|---|
| **Phase 0 Baseline CI (`main`)** | `bd661a7` | **4/4 `success`** | Run `#47068475789` (`ubuntu-latest`, `macos-latest`, `windows-latest`, `cross-compile`) |
| **Workstreams 1–5 Complete CI (`refactor/architecture-workstreams`)** | `f61e47e` | **4/4 `success`** | [Run #47164425487](https://github.com/zcking2026-cpu/crossverify/actions/runs/47164425487) (attempt 2): `ubuntu-latest` (`go mod tidy` + `vet` + `test` + `CGO_ENABLED=0 ./internal/session` + `-race`), `macos-latest` (`vet` + `test` + `CGO_ENABLED=0 ./internal/session` + `-race`), `windows-latest` (`vet` + `test` + `-race`), `cross-compile` (6 targets) |
| **Phase 6 Native macOS (`Mac.lan`, `darwin/arm64`)** | `5ff1cb8` | **PASS** | `TestCurrentProcessFDCountDetectsOpenFile` (`0.00s`) + `TestStress10000AuditLifecycle` (`106.59s`, `/dev/fd` delta `0`, heap delta `+0.09 MiB`) |
| **Final Commit Verification & 4-Job CI** | *TBD (final commit SHA)* | **PENDING** *(not executed)* | Pending CrossVerify `code_delivery` `PASS` unlocking `git push`, recording the actual final commit SHA and audit IDs, running `go vet ./...`, 6-target `CGO_ENABLED=0` cross-compilation, `go test -count=1 -timeout 25m ./...`, `go test -race -count=1 -timeout 25m ./...`, and completing the live exact-SHA 4-job GitHub Actions CI run |

---

## I. Remaining Risks & Honest Status Classification

### Solved
- All P0 shell parser evasions (P0-01 through P0-09, including 7 fuzz-discovered edge cases) and DoS recursion/quadratic complexity bugs.
- Push destination ref spoofing (`RemoteRef`), empty-ref wildcard, annotated tag OID peeling, merge destination branch spoofing (`TargetBranch` + 3-state branch tracking + chained mutation invalidation), and `git commit -am` false denial.
- Real TTY passphrase echo leak, diagnostic bearer token leakage, unlocked override auth rotation, `O_EXCL` atomic temp files, Unix `O_NOFOLLOW` lockfiles, orphaned lockfile creation, read-only session store drops, and legacy migration zero-timestamp / `BoundAt` drift.
- All 12 Gate determinism/conflict gaps, live FS I/O inside `Store.UpdateTx`, cross-package Gate rule duplication, and `StatusRegressed` omission in `crossverify approve`.
- Data Architecture 3-package separation (`types`/`persistence`/`transport`) with AST boundary guardrails, Orchestrator & Hook monolith decomposition, unbounded `failedSaves` leak, and high-water map bucket retention (proven across 10,000 audits on Windows and macOS).

### Partially Solved
- **Arbitrary dynamic shell constructs (`eval`, `source`, indirect variables, nested scripting languages):** Deterministically rejected fail-closed (`ParseUnsupported`), and cannot be statically proven safe. `PreToolUse` rejects `ParseUnsupported` dynamic shell wrappers ([internal/hook/enforce.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/enforce.go#L171)) **before** creating the `Authorizer` ([internal/hook/enforce.go](file:///d:/Project/ai程序插件/互相审查/internal/hook/enforce.go#L189)) or checking any override token; workflows relying on dynamic wrappers must submit explicit statically parseable Git invocations (an eligible human override only authorizes a separately submitted, statically parseable Git delivery action).
- **Native Git merge hook absence:** Git does not provide a built-in `pre-merge` hook covering all fast-forward and non-fast-forward merges (`pre-merge-commit` only fires on non-FF merge commits). Merge enforcement therefore relies on `PreToolUse` + `Authorizer.AuthorizeDelivery`, whereas `commit` and `push` have dual-layer `PreToolUse` + native Git hook enforcement.
- **Windows Roaming AppData redirection:** Windows `DefaultOverrideAuthPath` intentionally avoids environment variables (`%APPDATA%`) by deriving `<UserProfile>\AppData\Roaming` via OS SID/registry lookup; non-default shell folder redirections (`SHGetKnownFolderPath`) are not followed to prevent env-based override auth hijacking.

### Unsolved / Out of Scope
- **Root / local-admin host compromise:** Per `THREAT_MODEL.md`, a local attacker with unrestricted filesystem write permissions to the user's home directory, `.git/hooks/`, or `override_auth.json` is outside the local AI-agent containment boundary.
- **Continuous CI fuzzing:** Seed corpora run on every CI build (`go test ./...`), while multi-minute mutational fuzzing (`-fuzztime=10m`) remains an operator-triggered workflow rather than a per-PR CI job due to runner budget limits.

### Unverified
- **Live upstream LLM provider latency/rate-limit behavior under 10,000-audit scale:** Phase 6 lifecycle profiling exercises real `Service`, `Store`, `KeyedMutex`, `jobManager`, and atomic file locking with a deterministic fake engine; live Magpie/provider network soak testing is not included in automated CI.
- **Non-Windows/Linux/macOS exotic OSes (e.g., FreeBSD/OpenBSD):** Cross-compiled cleanly (`fdcount_other_test.go`, `tty_other.go`), but runtime integration tests are executed only on `ubuntu-latest`, `macos-latest` (`Mac.lan` + GH Actions), and `windows-latest`.
