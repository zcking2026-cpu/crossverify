# CrossVerify Phase 3 — Production Hardening & Adversarial Verification Plan

**Base Commit (`main`):** `bd661a7c4a2b08cd882705da75b3302f69b6b8d1`  
**Working Branch:** `hardening/phase-3-adversarial`  
**Phase 0 Baseline (Windows `go1.27.4`, 16 CPUs):**
- Repo size: `90` Go files (`57` prod / `30,493 LOC`; `33` test / `30,739 LOC`); external dependency: `gopkg.in/yaml.v3 v3.0.1` (`internal/config`).
- `go vet ./...`: PASS (`exit 0`).
- `go test -count=1 -v -cover -timeout 25m ./...`: PASS (`exit 0`, `329` pass / `248` top-level / `0` fail / `2` Unix-only skips on Windows).
  - Coverage: `cli 72.2%`, `config 76.0%`, `engine 78.4%`, `gate 84.4%`, `hook 72.8%`, `mcp 89.2%`, `orchestrator 80.5%`, `pathutil 76.1%`, `prompts 76.6%`, `sandbox 62.6%`, `session 81.1%`, `types 95.0%`.
- `go test -race -count=1 -timeout 25m ./...`: PASS (`exit 0`, 13/13 packages, 0 races).
- Live `main` CI Run `#47068475789` (`bd661a7`): **4/4 `success`** (`ubuntu-latest`, `macos-latest`, `windows-latest`, `cross-compile`).

**Hard Rules:**
- **TDD first:** Establish failing adversarial/regression tests BEFORE modifying production code.
- **Zero security weakening:** Never convert parse errors to `ALLOW`, missing evidence to `PASS`, skip/weaken existing tests, or reintroduce `CROSSVERIFY_SKIP_HOOK`.
- **No broad rewrite:** Incremental, focused commits; preserve external CLI & MCP JSON-RPC contracts and persisted session/override upgrade safety.
- **Strict P0-first gating:** Complete and verify all P0 phases (Phases 1–3) + CrossVerify Batch A `PASS` before starting P1 phases (Phases 4–6).

---

## Phase 1 (P0): Shell Parser Adversarial Hardening & Fuzz Testing

### 1.1 Confirmed P0 Findings to Fix (TDD Red -> Green)
1. **P0-01 — Recursion Stack Overflow & $O(N^2)$ DoS (`internal/hook/shell_tokenize.go`, `parser.go`):**
   - Bound recursion depth in `tokenizeSegmentForDialectWithMode` (`shell_tokenize.go:1609`) and `consumeBalancedParen` (`shell_tokenize.go:89, 114`) with a strict depth limit (e.g. `maxParenDepth = 64`), returning fail-closed `ParseUnsupported(DenialSyntaxUnsupported)` on overflow.
   - Eliminate per-byte `strings.TrimSpace(cur.String())` ($O(N^2)$) in `splitSegmentsForDialectWithCompat` (`shell_tokenize.go:472`) using a tracked non-whitespace index/flag, and replace quadratic repeated scanning in `stripPOSIXGroupDelimiters` (`shell_tokenize.go:2768`) and `psMethodCallContext` (`shell_tokenize.go:1088-1132`) with bounded/linear checks.
2. **P0-02 — POSIX Pipeline Negation `!` Bypass (`internal/hook/shell_env.go`, `parser.go`):**
   - Strip leading POSIX pipeline-negation `!` tokens (`! git push`, `! git commit`, `! crossverify approve ...`) before command dispatch so negated gated/forbidden commands never return `ParseOKNonGated`.
3. **P0-03 — POSIX Shell `-c` Option Parsing Bypass (`internal/hook/shell_wrappers.go:715-734`):**
   - Parse POSIX short/long option clusters properly (`-o <opt>` / `+o <opt>` / `--` end-of-options) before selecting the `-c` command string so `sh -c -- "git push"` and `bash -co errexit "git push"` extract the actual executed command string.
4. **P0-04 — Unhandled Command-Executing Wrappers (`internal/hook/shell_wrappers.go`):**
   - Unwrap or fail-closed on command-executing wrappers: `setsid`, `doas`, `runuser`, `su` (`-c`), `strace`, `busybox`, `ionice`, `taskset`, `chrt`, `flock`, `caffeinate`, `fakeroot`, and `xargs` (fail-closed `ParseUnsupported(DenialSyntaxOpaqueExec)` when `xargs` invokes `git`/`crossverify`/shell/unknown dynamic args).
5. **P0-05 — POSIX Process Substitution `<(...)` / `>(...)` Bypass (`internal/hook/shell_tokenize.go:1574-1627`):**
   - Emit `cmdSubst` for `<(...)` and `>(...)` inner command bodies under `DialectPOSIX` and `DialectAuto` so `cat <(git push)` and `echo > >(crossverify approve ...)` are caught.
6. **P0-06 — Sourcing Arbitrary Scripts `. ./script.sh` & `source ./script.sh` (`internal/hook/parser.go`, `shell_env.go`):**
   - Return `ParseUnsupported(DenialSyntaxOpaqueExec)` for POSIX `source <file>` / `. <file>` and PowerShell dot-sourced script files (`. .\script.ps1`) instead of `ParseOKNonGated`.
7. **P0-07 — PowerShell Evasion Vectors (`internal/hook/parser.go`, `shell_tokenize.go`, `shell_env.go`, `shell_wrappers.go`):**
   - Remove `!cmdTok.quoted` exemptions for opaque exec (`& "iex" ...`, `& 'Invoke-Expression' ...`, `& 'icm' ...`) and quoted POSIX builtins (`'cd'`, `'export'`, `'unset'`, `'set'`, `'eval'`).
   - Reject `[scriptblock]::Create(...)` and `[PowerShell]::Create()` dynamic execution (`ParseUnsupported(DenialSyntaxOpaqueExec)`) and exclude them from `isSafeStaticDotNetCall`.
   - Recursively inspect PowerShell `{ ... }` scriptblock tokens (`tok.isBlock`) in non-leading positions (covering `ForEach-Object`/`%`, `Where-Object`/`?`, `Measure-Command`, `Start-Job`, `Start-ThreadJob`, `if (...) { ... }`, `foreach (...) { ... }`, `try { ... } catch { ... }`).
   - Fix Windows PowerShell `powershell -v <ver> -Command ...` / `powershell -Version <ver> -Command ...` (`shell_wrappers.go:898-901`) so `-Version <arg>` does not return `noCommand = true` when a version arg or command follows on Windows PowerShell.
   - Track/taint env mutations captured in variable assignments (`$x = [Environment]::SetEnvironmentVariable(...)`, `$x = Set-Item Env:... -PassThru`).
   - Strip UTF-16LE BOM `\ufeff` in `decodePowerShellEncodedCommand`.
8. **P0-08 — Git Global Flags, Control Flow, Env Overrides & Audit #2 Deferred Items (`internal/hook/{git_grammar,shell_tokenize,shell_env,shell_wrappers,parser,enforce,git_context}.go`):**
   - Consume space-separated `git --attr-source <tree>` (`i += 2`).
   - Handle `git merge -` as `@{-1}` instead of skipping `-` as a flag.
   - Handle `cmd` control flow (`if ...`, `for ... do ...`) and `start /b ...` under `DialectAuto`.
   - Handle POSIX/PowerShell function definitions (`f() { ... }`, `function f { ... }`) and `case` patterns with space before `)` (`* )`).
   - Parse quoted `NAME=VAL` assignments after `env --` and `sudo --`.
   - **Consistent rejection of `GIT_COMMON_DIR`, `GIT_OBJECT_DIRECTORY`, and `GIT_ALTERNATE_OBJECT_DIRECTORIES` (F-010):** Reject all three consistently (`DenialGitTargetError`) whenever supplied via shell env OR inherited from the host process environment across **every** gated entry point (`PreToolUse`, `RunGitPreCommit`, `RunGitPrePush`, and `Authorizer.AuthorizeDelivery`) — matching `internal/sandbox/git.go:34` which already strips them so snapshot verification and real Git execution can never diverge on ref store or object database.
   - Close Audit #2 deferred items: compound brace-group conditional scoping (`true && { cd repoB; git push; }` vs `false && { cd repoB; git push; }`) and per-event `opaqueMutated` tainting for opaque `sudo` Git mutations when `mutatedRepos[repoKey]` is already set.

### 1.2 Native Go No-Exec Fuzz Suite (`internal/hook/fuzz_test.go`)
- **Zero-Subprocess Guarantee (F-005):** Add a narrow unexported test seam in `internal/hook` (`repoKeyResolverForTest` / `ParseContext` resolver override, plus a subprocess guard hook that panics/fails the fuzz test if any fuzz iteration reaches live `exec.Command` / `git` discovery). All fuzz targets inject deterministic in-memory repo facts so ordinary gated paths (`evaluateGitInvocation`, `resolveRepoKeys`, branch hints, mutations) are exercised at full speed with **zero** subprocess launches. Real Git subprocess behavior is tested separately in Phase 2.
- **Explicit Seed Corpus (Categories A–F):**
  - **A (Wrappers):** `env git push`, `sudo git push`, `nohup git commit`, `command git push`, `exec git commit`, `timeout 10 git push`, `setsid git push`, `doas git push`, `runuser -u u -- git push`, `su -c "git push"`, `strace -f git push`, `echo push | xargs git`, `busybox sh -c "git push"`, `! git push`, `sh -c -- "git push"`, `bash -co errexit "git push"`, `env -- "FOO=1" git push`.
  - **B (Compound):** `git checkout feature && git push`, `git checkout feature; git push`, `git checkout feature || git push`, `git push & git commit`, `git commit | cat`, `true && { cd sub; git push; }`, `false && { cd sub; git push; }`, `cat <(git push)`, `f() { git push; }; f`, `case x in * ) git push;; esac`.
  - **C (Env):** `CROSSVERIFY_SKIP_HOOK=1 git push`, `CROSSVERIFY_OVERRIDE_TOKEN=invalid git push`, `env -i git push`, `GIT_COMMON_DIR=/other/.git git push`, `GIT_OBJECT_DIRECTORY=/other/obj git commit -m x`.
  - **D (PowerShell):** `& "C:\Program Files\Git\cmd\git.exe" commit`, `$env:CROSSVERIFY_SKIP_HOOK = "1"; git push`, `Start-Process git -ArgumentList "push" -Wait`, `Invoke-Expression "git push"`, `& "iex" "git push"`, `[scriptblock]::Create("git push").Invoke()`, `1 | % { git push }`, `powershell -v 5.1 -Command "git push"`, `pwsh -Command "if (1) { crossverify override init }"`, `cmd /c "if 1==1 git push"`.
  - **E (Dynamic):** `eval "$CMD"`, `'eval' "$CMD"`, `sh -c "$CMD"`, `bash -c "$(cat command.txt)"`, `. ./script.sh`, `source ./script.sh`.
  - **F (Git Global Options & Pathological Nesting):** `git -C a -C b --git-dir=.git --work-tree=. -c remote.origin.push=a:b --config-env=k=V --namespace=ns --attr-source HEAD push`, `git merge -`, `git commit -am "msg"`, deeply nested `a.b(a.b(...))`, `"$($($(...`, 100KB whitespace padding.
- **Six Independent Fuzz Targets:**
  - `FuzzParsePOSIX`, `FuzzParsePowerShell`, `FuzzParseCMD`, `FuzzParseCommand` (asserting zero panics, bounded runtime, and `DialectAuto` monotonicity), `FuzzParseWrapper`, `FuzzParseGitCommand` (covering `evaluateGitInvocation`, `parsePushSourceRefs`, `parseMergeSourceRefs`, `hasPartialCommitArgs`, `parseGitPrePushLines`, `parsePreToolInput`).
- Execute each target independently (`go test ./internal/hook -run=^$ -fuzz=<Target> -fuzztime=2m`), record exact exec counts & durations in Section C of the final report, convert any discovered finding into a fixed regression test, and document the reproducible `10m` commands.

---

## Phase 2 (P0): PreToolUse / Git Hook Differential Verification

### 2.1 Override Schema & Upgrade/Rollback Compatibility Contract (F-001)
Keep the credential file (`override_auth.json`) schema constant strictly separated and **unchanged at v1**:
- **`CurrentOverrideAuthSchemaVersion = 1`** (also keeping `CurrentOverrideSchemaVersion = 1` for `HumanOverrideAuth` in `override_auth.json`): zero change to credential initialization, verification, or `--rotate` across upgrades and rollbacks. Both v1 and v2 binaries share the exact same `override_auth.json`.
- **`CurrentOverrideRecordSchemaVersion = 2`** (new independent constant for `overrides/ovr_*.json` `HumanOverride` records): all newly minted overrides (`commit`, `push`, `merge`) are written with `SchemaVersion: 2`.

| Record Schema | Action | Old Enforcer (v1 reader: accepts only `SchemaVersion == 1`) | New Enforcer (v2 reader: accepts `1` or `2` per action) | Rollback / Cutover Rule |
|---|---|---|---|---|
| **v1** | `commit` | Allowed (unchanged snapshot binding) | **Allowed** (unchanged snapshot binding) | Zero disruption on upgrade or rollback. |
| **v1** | `push` | Allowed (source-only) | **Allowed ONLY when provably same-ref** (`authRef.Ref != "" && spec.Ref == authRef.Ref && spec.RemoteRef == authRef.Ref`); cross-ref (`feat:main`) or empty-ref DENIED (`DenialRefMismatch`) | During upgrade cutover, quiesce old v1 hooks and purge/revoke any live v1 `push` overrides before enabling mixed/rollback paths so no old hook can consume a live legacy `push` record. |
| **v1** | `merge` | Allowed (source-only) | **DENIED — reissue required** (`DenialOverrideInvalid`: legacy v1 merge override lacks `target_branch` binding) | During upgrade cutover, quiesce old v1 hooks and purge/revoke any live v1 `merge` overrides; human reissues short-lived (≤60m) v2 merge override. |
| **v2** | `commit` / `push` / `merge` | **Rejected fail-closed** (`override.go:662` rejects `SchemaVersion != 1`) | **Allowed** with full `RemoteRef` (push) & `TargetBranch` (merge) enforcement | Old hooks can NEVER silently ignore new `RemoteRef`/`TargetBranch` restrictions on rollback; rollback procedure in `docs/setup-desktop.md` makes cleanup action-specific (preserving eligible v1 `commit` records while revoking/purging legacy v1 `push`/`merge` records, pinning the hardened v2 hook enforcer or isolating the rollback store so rolled-back pairings cannot issue or consume legacy `push`/`merge` tokens, and verifying the pairing after restart). |

Update `docs/setup-desktop.md` (upgrade/rollback section) and `docs/architecture-types-evaluation.md:299` to document the unchanged `v1` credential file (`override_auth.json`) and independent `v2` override record (`overrides/*.json`) cutover/rollback procedure. Test both v1 and v2 override records AND `override init --rotate` against the same `v1` `override_auth.json`.

### 2.2 Canonical Push Destination Binding (`RemoteRef`), Object Normalization & Source-Less Policy (F-002, P0-10/11/12)
- **Data model:** Add `RemoteRef string` (`json:"remote_ref,omitempty"`) to `AuthorizedRefSnapshot` (`internal/types/persistence.go`) and add BOTH `RemoteRef string` and `TreeSHA string` to `TargetRefSpec` (`internal/hook/git_target.go:26`). Deduplicate push updates on canonical `(SourceRef, RemoteRef, CommitSHA)` instead of source-only (`git_target.go:366`) so one source pushed to two destinations (`git push origin feat:refs/heads/a feat:refs/heads/b`) preserves BOTH updates.
- **Native OID peeling & tree derivation:** Both `PreToolUse` (`populateTargetRefSpecs`) and `RunGitPrePush` (`enforce.go:823` / `auth.go`) MUST peel every outgoing non-delete OID via `<oid>^{commit}` and derive its tree via `<oid>^{tree}` in the selected Git repository before comparing against `AuthorizedRefSnapshot.{CommitSHA, TreeSHA}` — preserving annotated-tag push parity (`internal/integration/e2e_git_test.go:724`, where Git pre-push sends a tag object OID whose peeled commit and tree match the authorized tag/commit).
- **Explicit Source-Less Policy (No Wildcards, No Detached/Raw-SHA Push Overrides):**
  - Remove the `authRef.Ref == ""` wildcard (`auth.go:228`).
  - Newly minted `v2` push overrides REQUIRE BOTH canonical non-empty `Ref` (`refs/heads/...` or `refs/tags/...`) AND canonical non-empty `RemoteRef` (`refs/heads/...` or `refs/tags/...`). CLI `crossverify override --action push` and `CreateHumanOverride` REJECT detached `HEAD` or raw-SHA `--ref <sha>` (failing with a validation error instead of minting an empty `Ref`), accept optional `--remote-ref <dst>` (defaulting to the resolved canonical local `Ref` when omitted, and requiring canonical `refs/*`), and display both source ref and destination ref on issuance.
- **Destination derivation (`PreToolUse` & `RunGitPrePush`):**
  - Explicit refspecs `src:dst`: preserve `dst` in `parsePushSourceRefs`; resolve canonical destination ref (`refs/heads/...`, `refs/tags/...`, or matching remote/local branch namespace; fail-closed if ambiguous).
  - Configured/implicit pushes (`remote.<name>.push` `src:dst`, `push.default` in `simple`/`upstream`/`tracking`/`current`/`matching`, `branch.<name>.merge`, `--all`, `--tags`, `--follow-tags`): derive canonical `RemoteRef` matching real Git (including when local branch `feat` tracks differently-named upstream `branch.feat.merge=refs/heads/main`), failing closed when destination cannot be resolved reliably.
  - `RunGitPrePush` (`enforce.go:796-826`): preserve `<remote_ref>` verbatim into `TargetRefSpec.RemoteRef` (requiring valid canonical `refs/*`), resolve `local_ref == "HEAD"` via `git symbolic-ref HEAD` so `git push origin HEAD` matches `PreToolUse` (`refs/heads/<branch>`), and peel `<local_sha>` to commit+tree.
- **Authorization enforcement (`internal/hook/auth.go`):**
  - For `v2` push overrides: every outgoing non-delete `TargetRefSpec` MUST have non-empty canonical `Ref`, `RemoteRef`, `CommitSHA`, and `TreeSHA` matching an `AuthorizedRefSnapshot` on `Ref == spec.Ref`, `RemoteRef == spec.RemoteRef`, `CommitSHA == spec.CommitSHA`, and `TreeSHA == spec.TreeSHA` (annotated tag wire OIDs already peeled to commit+tree).
  - For direct `AuthorizeDelivery` calls (`auth.go:359`) that supply only `TargetRefs` without `TargetRefSpecs` (lacking destination ref evidence): **fail closed** (`DenialGitTargetError`) for push override authorization.

### 2.3 Merge Effective Destination Branch States & `git commit -am` Parity (F-003, P0-13)
- **3-State Effective Merge Branch (`F-003`):** Define an explicit `TargetBranchState` enum on `DeliveryRequest`:
  1. `BranchStateDirectOnDisk` (default zero value for direct `AuthorizeDelivery` callers with no shell state): `auth.go` reads on-disk `HEAD` symbolic branch (`refs/heads/...`; detached or unreadable -> deny merge override).
  2. `BranchStateShellKnown`: `PreToolUse` sets `TargetBranch` ONLY when the effective branch is proven unconditionally on **every** control-flow path reaching the merge (either unchanged from on-disk `HEAD`, or switched via `&&`-chained `git checkout`/`switch` with no fallible/unconditional `;` or `||` break).
  3. `BranchStateShellUnknown`: `PreToolUse` sets this whenever a prior branch switch in the shell command could have failed or taken an alternate path (e.g., `git checkout master; git merge feat`, `git checkout main || git merge feat`, conditional `{ ... }`, or tainted/detached shell state). `auth.go` **never** falls back to on-disk `HEAD` for `BranchStateShellUnknown` and **always denies** merge override (`DenialGitTargetError`).
  - **Stale merge source after earlier shell mutation (`F-012`):** Even when the merge destination branch is proven (`BranchStateShellKnown`), fail closed (`DenialGitTargetError`) on `git merge` if an earlier command in the same shell chain mutated repository refs (`mutatedRepos[repoKey]` or `unknownRepoMutated`) such that the merge source ref resolution may have changed since pre-execution inspection.
  - Add E2E assertions covering: (a) `git checkout master && git merge feat` with `main`-bound override (`BranchStateShellKnown("refs/heads/master")` -> DENY `DenialRefMismatch`), (b) failed/unconditional `git checkout master; git merge feat` (`BranchStateShellUnknown` -> DENY `DenialGitTargetError`), (c) unknown/tainted shell branch state -> DENY, and (d) `git checkout -B feat HEAD~1 && git checkout main && git merge feat` (proven destination + mutated merge source in same chain -> DENY `DenialGitTargetError`).
- **`git commit -am "msg"` & `--pathspec-from=` (`P0-13`):** Fix `hasPartialCommitArgs` (`git_grammar.go:290-319`) so combined short flags ending in a value-taking option (`-am`, `-sm`, `-vm`, `-aF`, `-aC`, `-ac`, `-at`, etc.) consume the following argument rather than misclassifying the commit message as a partial pathspec, and recognize `--pathspec-from=` prefix forms.

### 2.4 Enumerated Real-Git 16-Scenario Differential Matrix (`internal/integration/hook_parity_test.go`) (F-004)
Build a real-Git integration suite using temporary isolated repos (local repo, bare remote, multiple branches, multiple linked worktrees, annotated tags, multiple Git configs, multiple Git index files) where **override-only scenarios run in clean session stores with ZERO `PASS`/`HumanApproval` records**, verifying each entry point's exact contract and independent real-Git repo/remote state:

| # | Scenario & Exact Mutated Field | Applicable Entry Points | Expected Parser Status / Decision & Auth Source or `DenialCode` | Independent Real-Git Oracle |
|---|---|---|---|---|
| 1 | **No PASS** (1a: `main` commit; 1b: push; 1c: `main` merge — note: no native `git-pre-merge` hook exists in `cli.go:296`) | 1a: `Parse`, `PreTool`, `PreCommit`, `Auth`; 1b: `Parse`, `PreTool`, `PrePush`, `Auth`; 1c: `Parse`, `PreTool`, `Auth` | `ParseOKGated`; `DENY` (`DenialNoValidPass`) on all applicable auth entry points (separate subcase confirms non-strict feature-branch commit exemption in `PreTool` & `PreCommit` vs strict `Auth`) | Local commit/merge blocked; bare remote ref unchanged |
| 2 | **Valid v2 PASS** (`code_delivery` with `PassBinding`, incl. `git commit -am "msg"` and annotated tag push) | 2a commit: `Parse`, `PreTool`, `PreCommit`, `Auth`; 2b push (branch + annotated tag): `Parse`, `PreTool`, `PrePush`, `Auth`; 2c merge: `Parse`, `PreTool`, `Auth` | `ParseOKGated`; `ALLOW` (`auth=pass_binding`) across all applicable entry points | Commit succeeds with expected message; bare remote updated to verified SHA / annotated tag |
| 3 | **Expired PASS** (mutate `PassBinding.BoundAt` AND `Session.UpdatedAt` to `now - 61m`, per `auth.go:115`) | Commit: `PreTool`, `PreCommit`, `Auth`; Push: `PreTool`, `PrePush`, `Auth` | `DENY` (`DenialNoValidPass`) | Blocked; bare remote unchanged |
| 4 | **Modified after PASS** — split by contract: **4a Commit workspace drift** (dirty file edit, tracked deletion, or staged-index mismatch) vs **4b Outgoing Git object drift** (new commit changing tree/content, plus positive same-tree amend case allowed by tree/file hash, plus LFS worktree object drift pinned to fallback branch) | 4a: `PreTool(commit)`, `PreCommit`, `Auth(commit)` (also verify `PrePush` still allows pushing an unchanged reviewed commit while unrelated worktree file is dirty); 4b: `PreTool(push)`, `PrePush`, `Auth(push)` | 4a: `DENY` (`SnapshotMismatch` / `FileDeleted` / `IndexWorktreeDiverged`); 4b: `DENY` (`DenialRefMismatch`) on tree/content drift & LFS drift, `ALLOW` on same-tree amend | 4a commit blocked; 4b bare remote unchanged on drifted tree/LFS (unchanged-commit & same-tree push succeed) |
| 5 | **Incomplete Evidence** (5a: missing `EvidenceDigest`; 5b: unsupported `PolicyVersion`; 5c: `GitUnavailable: true`) | Commit: `PreTool`, `PreCommit`, `Auth`; Push: `PreTool`, `PrePush`, `Auth` | `DENY` (`DenialNoValidPass` for 5a/5b; `DenialGitUnavailablePass` for 5c) | Blocked; bare remote unchanged |
| 6 | **Wrong Workspace** (mutate `Session.WorkspacePath` to separate temp repo `repoB`) | Commit: `PreTool`, `PreCommit`, `Auth`; Push: `PreTool`, `PrePush`, `Auth` | `DENY` (`DenialNoValidPass`) | Blocked; bare remote unchanged |
| 7 | **Wrong GitDir** (PASS bound to main worktree `.git`, executed inside linked `git worktree add` or alternate `--git-dir`) | Commit: `PreTool`, `PreCommit`, `Auth`; Push: `PreTool`, `PrePush`, `Auth` | `DENY` (`DenialNoValidPass`) | Blocked; bare remote unchanged |
| 8 | **Multi-Ref Push** (8a: 1 authorized ref + 1 unauthorized ref; 8b: 1 source pushed to 2 destinations `feat:refs/heads/a feat:refs/heads/b` with only `refs/heads/a` authorized) | `Parse`, `PreTool`, `PrePush`, `Auth` | `ParseOKGated`; `DENY` (`DenialRefMismatch`) whenever any non-delete destination is unauthorized | Bare remote receives 0 updates (`a` and `b` both unchanged) |
| 9 | **Unauthorized / Cross-Ref Push & Tag Parity** (clean store, override-only): 9a same commit SHA pushed via `feat:refs/heads/main`, `HEAD:refs/heads/main`, or `branch.feat.merge=refs/heads/main` with `refs/heads/feat`-only override; 9b `git push origin HEAD` with `refs/heads/main` override; 9c annotated-tag push override (`refs/tags/v1.0` positive & mismatched `refs/tags/v2.0` negative, asserting remote tag ref equals exact tag object OID); 9d detached/raw-SHA override minting rejected | `Parse`, `PreTool`, `PrePush`, `Auth` (+ CLI for 9d) | 9a: `DENY` (`DenialRefMismatch`) across all 4; 9b: `ALLOW` across BOTH `PreTool` & `PrePush`; 9c: `ALLOW` for `v1.0`, `DENY` (`DenialRefMismatch`) for `v2.0`; 9d: CLI/Store minting rejected | Bare remote `refs/heads/main` unchanged on 9a; updated on 9b; bare remote `refs/tags/v1.0` equals exact annotated tag OID on 9c positive |
| 10 | **Commit Override used for Push** (clean store, no PASS) | `PreTool`, `PrePush`, `Auth` | `DENY` (`DenialOverrideActionMismatch`) | Bare remote unchanged |
| 11 | **Push Override used for Commit** (clean store, no PASS, `main`/strict) | `PreTool`, `PreCommit`, `Auth` | `DENY` (`DenialOverrideActionMismatch`) | Commit blocked |
| 12 | **Expired Override** (`ExpiresAt == now` and `ExpiresAt < now`, clean store, no PASS) | `PreTool`, `PreCommit`, `PrePush`, `Auth` | `DENY` (`DenialOverrideExpired`) | Blocked |
| 13 | **Revoked Override** (`RevokedAt != nil`, clean store, no PASS) | `PreTool`, `PreCommit`, `PrePush`, `Auth` | `DENY` (`DenialOverrideRevoked`) | Blocked |
| 14 | **Wrong Token** (bad secret / tampered ID, clean store, no PASS) | `PreTool`, `PreCommit`, `PrePush`, `Auth` | `DENY` (`DenialOverrideInvalid`) | Blocked |
| 15 | **Incomplete / Unsupported Git Target** (15a: missing remote/ref or ambiguous dst; 15b: shell or inherited `GIT_COMMON_DIR` / `GIT_OBJECT_DIRECTORY` / `GIT_ALTERNATE_OBJECT_DIRECTORIES`; 15c: direct `Auth` push override with `TargetRefs`-only and empty `TargetRefSpecs`) | 15a: `PreTool`, `PrePush`; 15b: `PreTool`, `PreCommit`, `PrePush`, `Auth`; 15c: `Auth` | `DENY` (`DenialGitTargetError`) across every applicable entry point | Blocked; remote unchanged |
| 16 | **Shell Evasion & Branch-Transition Semantics** — split by parser status: **16a Unparseable/dynamic/sourced syntax** (`. ./s.sh`, `source ./s.sh`, `eval "$CMD"`, `sh -c -- "$CMD"`, `[scriptblock]::Create(...)`) vs **16b Parsed gated wrapper/evasion & branch-switch+merge** (`! git push`, `1 \| % { git push }`, `git --attr-source HEAD push`, `git checkout master && git merge feat` & `git checkout master; git merge feat` with `main` merge override) | `Parse`, `PreTool` | 16a: `ParseUnsupported` (`DenialSyntaxOpaqueExec`/`DenialSyntaxDynamicExec`) -> `PreTool` `DENY`; 16b: `ParseOKGated` -> `PreTool` `DENY` (`DenialNoValidPass` / `DenialRefMismatch` / `DenialGitTargetError`) | Command blocked before execution |

---

## Phase 3 (P0): Human Override Security Audit & Hardening

1. **P0-14 — Pure-Stdlib No-Echo Terminal Secret Reading (`internal/cli/cli.go`, `tty_{windows,linux,darwin,other}.go`):**
   - Implement `readSecretNoEcho(f *os.File)` using existing platform syscalls (`GetConsoleMode`/`SetConsoleMode` clearing `ENABLE_ECHO_INPUT` on Windows; `TCGETS`/`TCSETS` clearing `ECHO` on Linux; `TIOCGETA`/`TIOCSETA` clearing `ECHO` on Darwin) with guaranteed `defer` restoration of original terminal flags; verify via real PTY test on Linux CI and LAN Mac (`Mac.lan`, `darwin/arm64`).
2. **P0-15 — Override Binding, Lifecycle & Diagnostic Redaction (`internal/session/override.go`, `store.go`, `internal/cli/cli.go`, `internal/hook/{auth,enforce,parser,shell_wrappers}.go`):**
   - **Merge override destination branch (`F-003`):** Add `TargetBranch string` (`json:"target_branch,omitempty"`) to `HumanOverride` (written with `SchemaVersion: 2`); require explicit `--ref <source_ref>` for `crossverify override --action merge` (refuse defaulting to trunk `HEAD`); bind `TargetBranch` to the current canonical checked-out branch (`refs/heads/...`) and enforce exact match in `auth.go` against the trusted effective merge branch (including `git checkout master && git merge feat` transitions).
   - **Credential redaction in diagnostics (`F-006`):** Add a shared `RedactSensitiveTokens(s string) string` helper (masking `ovr_[0-9a-fA-F]+\.[0-9a-fA-F]+` and `CROSSVERIFY_OVERRIDE_TOKEN=\S+`) applied to wrapper/parser error messages (`shell_wrappers.go:694, 705`, `parser.go:1317`), hook denial formatting (`enforce.go:551, 598` across `antigravity`/`claude`/`codex` + Git hooks), and CLI error formatting (`cli.go:1102` unexpected positional args & flag errors), while preserving the intentional one-time stdout issuance line on interactive `crossverify override`. Verify with synthetic bearer tokens across CLI errors and all 3 hook wire formats.
   - **Crypto/FS/Concurrency hygiene:** Check `crypto/rand.Read` errors explicitly via `cryptoRandHex`; use `O_CREATE|O_WRONLY|O_EXCL` with 64-bit random suffix in `writeAtomicFile` (`store.go:134`); serialize `RotateHumanOverrideAuth` under `override_auth.lock` (`override.go:441`); create new `sessions/` dirs with `0o700` (`store.go:53`); enforce strict expiry `!now.Before(rec.ExpiresAt)` (`override.go:671`).
   - **Tests:** Cross-ref push (`feat:refs/heads/main`, `HEAD:refs/heads/main`), v1/v2 upgrade & rollback compatibility tests, detached/raw-SHA rejection, merge override (`main` vs `master`, branch-switch + merge, multi-ref), real PTY no-echo test, synthetic credential redaction tests, concurrent `Create`/`Verify`/`Revoke`/`Rotate` under `-race`, `0o600`/`0o700` permission checks, symlink refusal on `override_auth.json`.

### Batch A (P0 Phases 1–3) CrossVerify Gate
Run `go vet ./...`, full `go test -count=1 ./...`, `go test -race -count=1 ./...`, native LAN Mac verification (`cli`/`hook`/`session`), and 6-target cross-compile; run CrossVerify `code_delivery` (`diff_base: "main"`) on Batch A and achieve **`PASS`** before starting Phase 4.

---

## Phase 4 (P1): Gate Determinism & Concurrency Stress Testing

1. **Conservative Deterministic Conflict Handling (`internal/gate/`, `internal/orchestrator/recovery.go`) (F-007):**
   - **`internal/gate/findings.go` & `internal/gate/policy.go`:**
     - Collapse **exact** duplicate `Finding` records idempotently.
     - Define **conflicting duplicate finding IDs** (any mismatch in `Status`, `Severity`, `Location`, or `OptionID` across entries sharing an `ID` in `res.Findings` or `in.PriorFindings`) as an **explicit Gate Failure**: emit a deterministic blocking `GateNote` (`Rule 2: conflicting duplicate finding ID %q ...`) and force non-PASS (`FAIL`/`ESCALATE`) so conflicting claims can never pass!
     - **Ownership & Location preservation & cross-round resolution (`F-007`):** When a verified prior finding exists in `in.PriorFindings`, preserve the verified prior `Location` and `OptionID` (preventing silent relocation/reassignment of next-round baselines). When conflicting duplicate findings (in `res.Findings` or `in.PriorFindings`) assert multiple distinct `OptionID`s or `Location`s, force non-PASS (`FAIL`/`ESCALATE`) with a deterministic blocking `GateNote`, retain the highest blocking `Status`/`Severity` on the primary entry without corrupting the verified prior baseline, and represent conflicting unresolved claims deterministically (preserving all affected owners in option-blocker evaluation at `policy.go:845`) so a subsequent clean round that legitimately resolves every remaining blocker and emits unique IDs can transition to `PASS`. Test: conflicting round -> save & reload -> clean corrected round -> `PASS`!
     - Mirror the exact same deterministic conflict-preserving prior-finding rule in `restoreUnresolvedPriorFindings` (`internal/orchestrator/recovery.go:53`) so snapshot rollback preserves every unresolved prior finding and verified binding regardless of slice order.
     - Canonically sort `EvalOutput.VerifiedStage1Citations` (`Path`, `StartLine`, `EndLine`). In `evaluateOptionSelectionRound` (`policy.go:769-838`), collapse exact duplicate `OptionAssessment` records and **reject conflicting duplicate `OptionID` assessments** with a blocking `GateNote` forcing non-PASS (`FAIL`/`ESCALATE`) so `assessed` and `viableCount` can never diverge or drop dealbreakers.
   - **`internal/gate/synth.go`:** Sort per-model findings canonically (`Location`, `Stage`, `Severity`, `ID`, `Summary`) before greedy clustering so `ConsensusIssues` (`C-%03d`) and `SingleModelCatches` are invariant to input permutation; sort and tie-break `AllRequestedHostCmds` canonically.
2. **Determinism Test Expansion (`internal/gate/policy_determinism_test.go`):**
   - Permutations of `Findings`, `PriorFindings`, conflicting duplicate `ID`s (specifically testing conflicting `Status`, conflicting `Severity`, conflicting `Location`, and conflicting `OptionID` across recommended vs rejected options — asserting **every** permutation preserves blockers, preserves prior baseline ownership/location through both evaluation and `restoreUnresolvedPriorFindings` rollback, and produces non-PASS!), conflicting duplicate `OptionID` assessments with dealbreakers, `Stage1PlanChecks`, `InspectedEvidence`, `HostCommandOutputs`, `CommandsRun`, invalid paths, incomplete snapshots, `PolicyVersion` variants, and multi-model synthesis.
3. **Concurrency Stress Suite (`internal/orchestrator/stress_test.go`, `internal/session/concurrency_test.go`):**
   - 100 concurrent distinct audits, 16-way concurrent same-`audit_id` `Reverify` (1 winner, 15 rejections), concurrent `Cancel` + `GetStatus(wait)` + `Reverify`, concurrent `Store` `Load`/`Save`/`UpdateTx`/`ListSessions`, concurrent `Override` `Verify`/`Revoke`/`Rotate`, simultaneous `LaunchRound` terminal save + `Cancel` / `FinalizeInterruptedAudit`, and `KeyedMutex` ABA / waiter-exclusion / `Len() == 0` checks under `-race`.

---

## Phase 5 (P1): Orchestrator Coordinator Simplification (F-008)

Pure incremental decomposition inside `package orchestrator` (zero external CLI/MCP API changes, strictly acyclic graph, single mutex ownership in `jobManager`):
- Split `internal/orchestrator/coordinator.go` (`1,444 LOC`) into:
  - `failed_commands.go` (`recoverFailedVerifyCmds`, `updateFailedVerifyCmds`, `mergeLateFailedVerifyCmds`, `reconcileFailedVerifyCmds`)
  - `revision.go` (`computeCandidateHash`, `computeCodeRevHash`, `buildWorktreeStateMap`, `hashScopeDiskArtifacts`, `evidenceMatchesArtifactHash`, `isCommonLockfilePath`, `isUnderAnyDir`, `hashWorkspaceFileOrMissing`)
  - `reviewer_selection.go` (`normalizeAndValidateOptions`, `optionIDs`, `resolveEffectiveMaxTurns`, `resolveEffectiveEffort`, `baselineEffortForModel`, `applyEffortCopy`)
  - `reverify.go` (`Reverify`, `prepareReverifyRound`)
  - `coordinator.go` (`roundCoordinator`, `newRoundCoordinator`, `StartAudit`, launch types)
- **Strict State-Transition Extraction Boundaries (`F-008`):**
  - Keep `UpdateTx` ownership, attempt-ID identity guards, synthetic unclaimed pre-launch cancel response (`coordinator.go:867`), worker telemetry attribution (`dispatcher.go:786`), and `backfillLateWorker` PASS revocation (`recovery.go:268`) strictly at their existing call sites.
  - Extract ONLY pure common field-mutation / predicate helpers (`setCancelledSessionFields`, `downgradeVerdictForLimit`, `buildWorkspaceSandbox`, `isRoundCancelled`).
  - Extend `TestOrchestratorComponentFilesHaveZeroServiceDependencies` in `components_test.go` to cover all new files, and explicitly execute under `-race -v` (confirming non-zero test execution) the verified existing state-transition regressions:
    - `TestCrossProcessCancelNewAttemptAndLateWorkerPreserveNewerFailures` (`concurrent_audits_test.go:447`)
    - `TestLateWorkerFailureAfterTerminalPassInvalidatesPassAuthorization` (`concurrent_audits_test.go:1575`)
    - `TestReverifyStepBSaveFailureSurfacesErrorAndRecovers` (`concurrent_audits_test.go:1822`)
    - `TestCancelledUnclaimedReverifyDoesNotOverwriteCompletedPass` (`concurrent_audits_test.go:1921`)
    - `TestV11CancelDoesNotClobberNewerReverifyAttempt` (`orchestrator_v11_test.go:3095`)

---

## Phase 6 (P1): Performance, Memory & Long-Running Leak Verification

1. **Bounded Failed-Save Tracking With Exact Per-Attempt Recovery (`internal/orchestrator/jobs.go`, `service.go`, `coordinator.go`, `dispatcher.go`, `recovery.go`) (F-009):**
   - **Pre-persistence live tracking invariant:** Update `StartAudit` (`coordinator.go:781`) to reserve/register an `activeJob` placeholder in `jobManager` **BEFORE** calling `store.Save(sess)` with `Status: JobRunning` (with `defer` cleanup if pre-launch fails, matching `Reverify` and passing `placeholder` into `dispatcher.LaunchRound`). Record failed persistence on **every** exit after a `JobRunning` claim (including failed cancellation writes in `abortPreLaunchCancel` / `Cancel` after claim!).
   - **Attempt-specific bounded retention (safe across independent managers sharing a store):** Store `attemptID`, `err`, and `recordedAt time.Time` in `failedSaves` (soft cap `maxFailedSaves = 1024`, TTL `failedSaveTTL = 60m`). Do **not** use a global cross-audit timestamp watermark that could collide across independent `Service` instances sharing the same store and PID. Instead:
     - On sweep (triggered when `len(failedSaves) > maxFailedSaves` or age > `failedSaveTTL`), check each candidate entry against `store.Load(auditID)` outside `jm.mu` (or via a non-blocking sweep helper): **evict immediately** any entry whose on-disk session is missing, no longer `JobRunning`, owned by another PID, or has moved to a different `ActiveAttempt.AttemptID` (superseded/recovered!).
     - Only entries whose exact `(auditID, attemptID)` is **still** stuck `JobRunning` on disk under `os.Getpid()` remain pinned (and once persistence recovers, the first `Cancel`/`Reverify` or best-effort interrupted finalization resolves them on disk and clears the map entry).
   - **Required tests:** Verify (a) status error surfacing and `Reverify` recovery after exceeding TTL/cap while resolved/superseded entries are evicted cleanly (`FailedSaveCount() == 0`), (b) two independent `Service` instances sharing the same store in the same PID never misclassify each other's live `StartAudit` launches, and (c) a failed cancellation write after claim records failure and recovers cleanly once writes resume.
2. **Map Bucket High-Water-Mark Reclamation (`internal/session/keyedlock.go`, `internal/orchestrator/jobs.go`):**
   - Track peak cardinality and a `reclaimCount` counter; when `len == 0` under the map mutex after peak `>= 1024`, replace with a fresh empty map (`reclaimCount++`), preserving entry identity while active (`INV-7`).
3. **Benchmarks & 10,000-Audit Lifecycle Profiling with Explicit Pass Criteria (`F-011`):**
   - Benchmarks (`go test -bench=. -benchmem ./...`): `BenchmarkKeyedMutex`, `BenchmarkGateEvaluate`, `BenchmarkParseCommand`, `BenchmarkAuditLifecycle`.
   - 10,000-audit lifecycle profile test (`internal/orchestrator/lifecycle_profile_test.go`) running a warmup phase + 2 identical 5,000-audit bursts (covering distinct audit IDs, concurrent sessions, multiple attempts, cancel loops, and failed-save bursts crossing both `maxFailedSaves` and the `1024` map-reclamation threshold) with explicit post-quiescence (`runtime.GC()`) acceptance bounds:
     - `KeyedMutex.Len() == 0`, `jobManager.ActiveCount() == 0`, `jobManager.FailedSaveCount() <= maxFailedSaves`, and `reclaimCount > 0` observed on both `KeyedMutex` and `jobManager.active`.
     - Post-GC `HeapInuse` growth between Burst 1 quiescence and Burst 2 quiescence bounded (`<= 15%` or `<= 8 MiB`).
     - Post-quiescence goroutine delta `<= 2`.
     - Real OS descriptor/handle delta bounded (`<= 16`) measured via native mechanism (`GetProcessHandleCount` on Windows, `/proc/self/fd` count on Linux, `/dev/fd` count on Darwin).
   - Capture `go test -run TestStress10000AuditLifecycle -memprofile=... ./internal/orchestrator` + `go tool pprof -top` output for Section G of the report.

---

## Phase 7: Final Verification, CrossVerify, 3-OS CI & Audit Report

1. Run CrossVerify `code_delivery` (`diff_base: <Batch-A-SHA>`) on Batch B (Phases 4–6) and achieve **`PASS`**.
2. Generate `docs/audits/phase-3-production-hardening-report.md` containing Sections **A–I** (Executive Summary, Security Findings P0/P1/P2, Shell Parser Fuzz Results, Hook Consistency Results, Override Security Results, Architecture Results, Performance Results, CI Evidence, and honest Remaining Risks: Solved / Partially Solved / Unsolved / Unverified).
3. Run final full verification on exact final commit SHA: `go vet ./...`, `go test -count=1 -timeout 25m ./...`, `go test -race -count=1 -timeout 25m ./...`, and 6-target `CGO_ENABLED=0` cross-compilation.
4. Push `hardening/phase-3-adversarial` to GitHub and verify live 4-job GitHub Actions CI (`ubuntu-latest`, `windows-latest`, `macos-latest`, `cross-compile`) is **4/4 GREEN** on the **exact final commit SHA**.
5. Stop and await explicit user confirmation before merging into `main`.
