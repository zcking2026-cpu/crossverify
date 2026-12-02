# CrossVerify Post-Refactoring Audit — Remediation Sprint Plan

> **For agentic workers:** Execute Phase 1 (P0 Security Blockers + CI Recovery, Tasks 1–4) completely and verify green local tests (`go vet`, `go test`, `go test -race`), CrossVerify `code_delivery` PASS, and green Linux/Windows/macOS GitHub Actions CI (recording the exact pushed commit SHA and Actions run ID) before starting Phase 2 (P1 Architecture Follow-up, Tasks 5–8). Do not merge or release while any P0 issue remains unresolved.

**Goal:** Eliminate all 6 confirmed P0 Git Hook security bypasses, restore 100% green Linux/Windows/macOS CI across all 5 failing tests from baseline run `#46924842736` without weakening assertions, and execute the 5 P1 architectural follow-ups in small, verified batches.

**Architecture:** Fix P0 security blockers and CI failures first on feature branch `fix/remediation-sprint` through four bounded tasks: (1) dialect-aware shell/PowerShell parsing, context-preserving wrapper unwrapping, and fail-closed unsupported/ambiguous syntax classification; (2) explicit, independently verifiable human override (`crossverify override init` + salted PBKDF2-SHA256 secret verifier + per-action snapshot binding) replacing env-only `CROSSVERIFY_SKIP_HOOK=1`, plus structured `DenialCode` assertions; (3) exact Git `includeIf.gitdir` / ordered `-C` traversal / push-target parity with actual Git; (4) launcher-configured fail-closed `PreToolUse` payload handling. After Phase 1 passes local `-race`, CrossVerify `code_delivery` PASS, and live 4-job GitHub Actions CI, complete Phase 2 incrementally (ref-counted keyed locks across all orchestrator and store acquisition sites, strictly acyclic explicit orchestrator component wiring, dialect/grammar hook decomposition + git-target/gate-evidence decomposition, and types package-boundary evaluation).

**Tech Stack:** Go 1.27.4 standard library (`crypto/pbkdf2`, `crypto/rand`, `crypto/sha256`, `crypto/subtle`, `encoding/base64`, `unicode/utf16`, `sync`), Git CLI, GitHub Actions (`ubuntu-latest`, `macos-latest`, `windows-latest`).

**Spec:** User directive `# CrossVerify Post-Refactoring Audit — Remediation Sprint` (2026-12-03) and [THREAT_MODEL.md](../../../THREAT_MODEL.md).

---

## Inspected Baseline CI Failures

- **Baseline Commit:** `7932169ad7bdaacb36d6b887e17286b89666b515` (`main`)
- **GitHub Actions Run:** `#46924842736` (`https://github.com/zcking2026-cpu/crossverify/actions/runs/46924842736`, workflow `.github/workflows/ci.yml`, status `completed`, conclusion `failure`)
- **Matrix Jobs:**
  - `test (ubuntu-latest)` — Job ID `143616567150` — FAILED at Step `#5 Test` (`go test -count=1 -timeout 25m ./...`)
  - `test (windows-latest)` — Job ID `143616567631` — FAILED at Step `#5 Test` (`go test -count=1 -timeout 25m ./...`)
  - `test (macos-latest)` — Job ID `143616567701` — FAILED at Step `#5 Test` (`go test -count=1 -timeout 25m ./...`)
  - `cross-compile` — Job ID `143616567487` — PASSED

| # | Failing Test | Failed Runners & Step | Exact Failing Assertion | Root Cause | Owning Task & Targeted Selector |
|---|---|---|---|---|---|
| 1 | `TestHookCmdSingleAmpersandSeparatorDoesNotBreakPowerShellCall` | `ubuntu-latest`, `macos-latest` (`#5 Test`) | `bypass_test.go:1142`: `expected IsGitCommitCommand("& \"C:\\Program Files\\Git\\cmd\\git.exe\" commit -m \"ship\"") == true` | `filepath.Base` on Unix does not split on `\` (`parser.go:1733`). | Task 1 (`-run TestHookCmdSingleAmpersandSeparatorDoesNotBreakPowerShellCall`) |
| 2 | `TestV11HookSkipHatchNotTriggeredByCommitMessageAndPowerShellGitDetected` | `ubuntu-latest`, `macos-latest` (`#5 Test`) | `hook_v11_test.go:108`: `PowerShell call operator with git.exe must be detected as git commit` | `filepath.Base` on Unix does not split on `\` (`parser.go:1733`); skip-hatch portion also replaced by P0 #4. | Task 1 + Task 2 (`-run TestV11HookSkipHatchNotTriggeredByCommitMessageAndPowerShellGitDetected`) |
| 3 | `TestV11HookRejectsPartiallyStagedMMAndStagedContentMismatchAllowsCleanAdd` | `ubuntu-latest`, `macos-latest` (`#5 Test`) | `hook_v11_test.go:271`: denied with `app.go (index/worktree diverged), app.go (reviewed change dropped after PASS)` while test matched natural-language `"differs from verified review"` | On Unix (`core.filemode=true`), `update-index --chmod=+x` without disk chmod creates `MM` (`index/worktree diverged`), whereas Windows (`core.filemode=false`) reports `M `. Test matched fragile prose instead of structured denial codes + clean staged mode-only case. | Task 2 (`-run TestV11HookRejectsPartiallyStagedMMAndStagedContentMismatchAllowsCleanAdd`) |
| 4 | `TestV11Step2PushTrunkGateApproveBlockAndHumanSignOff` | `ubuntu-latest`, `macos-latest` (`#5 Test`) | `hook_v11_test.go:1116`: `PreToolUse must unconditionally deny "$env:CROSSVERIFY_SKIP_HOOK=1; & \"C:\\bin\\crossverify.exe\" approve --id aud_1 --reason \"bypass\"", got {"decision":"allow"}` | `filepath.Base` on Unix does not split on `\` (`parser.go:377`). | Task 1 + Task 2 (`-run TestV11Step2PushTrunkGateApproveBlockAndHumanSignOff`) |
| 5 | `TestHookGitConfigIsolationAndIncludePathOverrides` | `windows-latest`, `macos-latest` (`#5 Test`) | `bypass_test.go:1901`: `includeIf.gitdir:<t.TempDir()>/...` allowed instead of denied (`RUNNER~1` 8.3 short path on Windows; `/var/folders/...` symlink on macOS) | (a) `runGitConfigQuery` ran in pre-resolved `res.RepoRoot` with slash-mangled `GitDir` instead of caller's unresolved `WorkDir`/verbatim `GitDir`; (b) test passed raw `t.TempDir()` short/symlink path where real `git push` without `GIT_DIR` resolves canonical `toplevel`. | Task 3 (`-run "TestHookGitConfigIsolationAndIncludePathOverrides|TestHookSoleRemoteConfiguredMirrorAndEmptyPushConfigReset"`) |

---

## Global Constraints

- Do not modify unrelated functionality or perform another broad architectural rewrite.
- Do not weaken existing tests, security rules, Git Hook enforcement, or evidence validation.
- Do not accept a green test suite achieved by skipping tests.
- Do not mark any security issue fixed without a dedicated regression test.
- Preserve existing external MCP JSON-RPC contracts and `PreToolUse` wire protocols (Antigravity: JSON on stdout + exit 0; Claude Code / Codex: stderr reason + exit 2).
- Do not merge to `main` or cut a release while any P0 issue remains unresolved.

## Review Focus

- Cross-OS path separator & PowerShell call/env variations: `C:\Program Files\Git\cmd\git.exe` on Linux/macOS, `&"..."` / `&'...'` without space, backtick escapes `` `" ``, `${env:KEY}`, `Env:\KEY`, `Set-Item`/`New-Item`/`Remove-Item`/`Clear-Item` named parameters, `-WorkingDirectory`/`-wd`, `-EncodedCommand`, and wrapper depth >6.
- Real Git execution context parity: preserve ordered `-C` directory steps (never lexically folding symlinks + `..` via `filepath.Join`), verbatim `GIT_DIR`/`GIT_WORK_TREE` spellings, and exact `-c` overrides across both repo discovery and `runGitConfigQuery`; preserve real-Git failure parity for empty `remote.<name>.push` (`TestHookSoleRemoteConfiguredMirrorAndEmptyPushConfigReset`) and `--tags` precedence.
- Independently verifiable human override outside agent tool authority: `CROSSVERIFY_SKIP_HOOK=1` has zero bypass power; human overrides require a one-time human-initialized salted PBKDF2-SHA256 secret verifier (`crossverify override init`, passphrase NEVER on disk/flags/env), interactive TTY + verified human secret, explicit per-action snapshot binding (`commit` -> working tree/index `PassBinding`; `push`/`merge` -> explicit resolved `{Ref, CommitSHA, TreeSHA}` list), bounded TTL, revocation, and exact `PreToolUse` + native Git hook parity.
- Trusted launcher protocol selection before reading stdin: `crossverify hook pre-tool --format <auto|antigravity|claude|codex>` (or `CROSSVERIFY_PRETOOL_FORMAT`) locks in the denial wire protocol prior to reading stdin so 0-byte, unreadable, malformed, and oversized (>2 MiB) inputs always emit a denial the host recognizes.
- Acyclic orchestrator component ownership and complete keyed-lock migration: single mutex owner for `active` + `failedSaves` with atomic read; all 4 production lock callers (`service.go`, `dispatcher.go`, `recovery.go`, `store.go`) migrated while preserving `store.go`'s inner cross-process file lock order.

---

## Phase 1: P0 Security Blockers & CI Recovery

### Task 1: PowerShell Call-Operator, Env Tracking, Context-Aware Wrappers & Unsupported Syntax Classification (P0 #1, #2, #6; CI Tests #1, #2, #4)

**Files:**
- Modify: `internal/hook/parser.go`
- Modify: `internal/hook/enforce.go` (pass trusted `HostDialect` from tool name into `ParseCommandWithContext`, deny on `ForbiddenCmd` / `ParseUnsupported`)
- Test: `internal/hook/hook_v11_test.go`, `internal/hook/bypass_test.go`

**Interfaces:**
- Produces in `internal/hook`:
  - `type ShellDialect string` (`DialectAuto`, `DialectPOSIX`, `DialectPowerShell`, `DialectCmd`)
  - `type ParseContext struct { BaseDir string; HostDialect ShellDialect }`
  - `type ParseStatus string` (`ParseOKNonGated`, `ParseOKGated`, `ParseUnsupported`)
  - `type DenialCode string` (`DenialNone`, `DenialSelfApprovalForbidden`, `DenialUnsupportedSyntax`, `DenialSyntaxUnclosedQuote`, `DenialSyntaxWrapperDepth`, `DenialSyntaxOpaqueExec`, `DenialSyntaxDynamicExec`, `DenialSyntaxDynamicGitSubcmd`, `DenialSyntaxDynamicAlias`, `DenialSyntaxPipeToShell`, `DenialSyntaxDialectAmbiguity`, `DenialChainedMutation`, plus authorization/payload codes defined in Tasks 2 & 4)
  - `type ParseResult struct { Status ParseStatus; Dialect ShellDialect; ForbiddenCmd string; Targets []commitTarget; UnsupportedCode DenialCode; UnsupportedErr string }`
  - `func ParseCommand(cmdLine, baseDir string) ParseResult`
  - `func ParseCommandWithContext(cmdLine string, pctx ParseContext) ParseResult`
  - `func exeBaseName(raw string) string` (splits on both `/` and `\` regardless of `runtime.GOOS`)

- [ ] **Step 1: Write failing regression tests** covering:
  - CI Test #1 (`TestHookCmdSingleAmpersandSeparatorDoesNotBreakPowerShellCall`), CI Test #2 (`TestV11HookSkipHatchNotTriggeredByCommitMessageAndPowerShellGitDetected` PowerShell check), CI Test #4 (`TestV11Step2PushTrunkGateApproveBlockAndHumanSignOff` PowerShell `crossverify.exe approve` check).
  - PowerShell call-operator forms with spaces on all OSes: `& "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`, `&"C:\Program Files\Git\cmd\git.exe" commit -m "ship"`, `&'C:\Program Files\Git\cmd\git.exe' commit -m "ship"`, `. "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`, `pwsh -Command "& `"C:\Program Files\Git\cmd\git.exe`" commit -m ship"`.
  - PowerShell env tracking: `${env:GIT_CONFIG_GLOBAL} = "..."`, `Set-Item -Path Env:\GIT_CONFIG_GLOBAL -Value "..."`, `New-Item -Path Env:GIT_DIR -Value "..." -Force`, `Remove-Item -Path Env:\GIT_CONFIG_GLOBAL`, `Clear-Item Env:GIT_DIR`, `[Environment]::SetEnvironmentVariable(...)` (marked dynamic -> fail closed on gated Git command).
  - Context-changing wrappers: for EVERY supported wrapper (`sh`/`bash`/`zsh`/`dash`, `pwsh`/`powershell`, `cmd`, `env`, `Start-Process`/`saps`/`start`, `command`/`exec`/`nohup`/`time`/`timeout`/`nice`/`stdbuf`/`sudo`), either explicitly apply context-changing options (`pwsh -WorkingDirectory`/`-wd`, `env -C`/`--chdir`, `Start-Process -WorkingDirectory`) into child parsing OR fail closed (`ParseUnsupported`) on unrecognized/dynamic/context-changing options (`bash --rcfile`/`--init-file`, `pwsh -File`/`-Command -`, `Start-Process -Credential`/`-Verb`/dynamic args). Test `pwsh -WorkingDirectory <otherRepo> -Command "git push origin main"`, `env -C <otherRepo> git push origin main`, and `Start-Process -WorkingDirectory <otherRepo> -FilePath git -ArgumentList "push","origin","main"` verifying `<otherRepo>` (not outer `baseDir`) is audited, plus dynamic/missing directory values failing closed!
  - Self-approval bypasses through wrappers (unconditionally denied for `crossverify approve` AND `crossverify override`):
    - `& "C:\bin\crossverify.exe" approve ...` and `&"C:\bin\crossverify.exe" override ...` on all OSes
    - 3-level nested wrappers `sh -c 'sh -c "sh -c \"crossverify approve --id aud_1 --reason x\""'`
    - Wrapper depth > 6 -> fail closed (`ParseUnsupported` / `DenialSyntaxWrapperDepth`)
    - `/usr/bin/env crossverify approve ...`, `env -- crossverify approve ...`, `env -S "crossverify approve ..."`
    - `command`/`exec`/`nohup`/`time`/`timeout 10`/`nice`/`stdbuf -oL`/`sudo` wrapping `crossverify approve` or `git push`
    - `pwsh -EncodedCommand <utf16le-base64("crossverify approve --id aud_1 --reason x")>` (decoded & denied) and invalid `-EncodedCommand` (fail closed)
    - `pwsh -c "& { crossverify approve --id aud_1 --reason x }"`
    - `Start-Process crossverify -ArgumentList "approve","--id","aud_1","--reason","x"`
    - Command substitution `echo $(crossverify approve ...)` and backtick `` echo `crossverify approve ...` ``
    - Unknown flags before `approve`/`override` (`crossverify --foo bar approve ...`)
  - Explicit `ParseStatus` and dialect reconciliation:
    - Clean non-gated commands (`go test ./...`, `git status`, `git diff`, `echo "a; b"`, `cat f | head`, `$x = "ok"; Write-Output $x`, `echo $(git rev-parse --short HEAD)`) -> `ParseOKNonGated` (ALLOW).
    - Unclosed quotes/subshells/`$()`/backticks, wrapper depth overflow, `eval`, `Invoke-Expression`/`iex`, `Invoke-Command`/`icm`, piped/heredoc shells (`... | sh`, `bash <<EOF`), `pwsh -File`/`-Command -`, `sh -c "$CMD"`, dynamic executables (`$GIT push`, `& $exe commit`, `& (Get-Command git) push`), dynamic git/crossverify subcommand (`git $sub`, `crossverify $sub`), `-c alias.*=...` -> `ParseUnsupported` (DENY).
    - Host-supplied dialect (`tool_name: "Bash"` -> `DialectPOSIX`; `tool_name: "powershell"` -> `DialectPowerShell`; `tool_name: "cmd"` -> `DialectCmd`) vs `DialectAuto` reconciliation: when `DialectAuto` detects plausible POSIX vs PowerShell/cmd interpretations that disagree on forbidden command, gated action, target directory, or targets (e.g., ambiguous backtick/quote/caret quoting hiding a `git push`), return `ParseUnsupported` (`DenialSyntaxDialectAmbiguity`) and DENY!
- [ ] **Step 2: Run targeted tests** (`go test -run "TestHookCmdSingleAmpersandSeparatorDoesNotBreakPowerShellCall|TestV11HookSkipHatchNotTriggeredByCommitMessageAndPowerShellGitDetected|TestV11Step2PushTrunkGateApproveBlockAndHumanSignOff|TestHookPowerShell|TestHookParseStatus" ./internal/hook`) to verify failure.
- [ ] **Step 3: Implement parser & wrapper hardening in `internal/hook/parser.go` and wire `ParseCommandWithContext` in `internal/hook/enforce.go`.**
  - Replace all `filepath.Base` executable checks with `exeBaseName`.
  - Support `&"..."`, `&'...'`, `. "..."`, PowerShell backtick escapes, POSIX backslash escapes, safe `quoteJoinArgs`, and explicit `ParseContext` (`HostDialect`).
  - Carry `-WorkingDirectory` / `-wd` (PowerShell), `-WorkingDirectory` (Start-Process), and `-C` / `--chdir` (env) into child `baseDir` (fail closed if dynamic/missing), and fail closed (`ParseUnsupported`) on any unmodeled context-altering wrapper option (`bash --rcfile`/`--init-file`, `pwsh -File`/`-Command -`, `Start-Process` unparsed/dynamic options).
  - Decode PowerShell `-EncodedCommand` (UTF-16LE base64), unwrap literal `{ ... }` scriptblocks, handle wrapper prefixes (`/usr/bin/env`, `env --`, `env -S`, `command`, `exec`, `nohup`, `time`, `timeout`, `nice`, `stdbuf`, `sudo`, `Start-Process`), recursively scan `$(...)` and backticks, fail closed on wrapper depth > 6, and unconditionally block `crossverify approve` and `crossverify override`.
  - Reconcile plausible shell interpretations under `DialectAuto` and fail closed (`DenialSyntaxDialectAmbiguity`) when interpretations disagree on forbidden command, gated action, working directory, or targets.
- [ ] **Step 4: Run targeted tests** and confirm all pass.
- [ ] **Step 5: Commit Task 1** on `fix/remediation-sprint`.

---

### Task 2: Replace `CROSSVERIFY_SKIP_HOOK` with Independently Verifiable Human Override & Structured Denial Reason Codes (P0 #4; CI Tests #2, #3)

**Files:**
- Modify: `internal/types/persistence.go` (add `AuthorizedRefSnapshot`, `HumanOverride`, `HumanOverrideAuth`)
- Create: `internal/session/override.go` (PBKDF2-SHA256 human secret verifier store, atomic locked override record persistence, constant-time token verification, revocation)
- Create: `internal/session/override_test.go`
- Modify: `internal/cli/cli.go` (add `crossverify override init`, `crossverify override`, `crossverify override revoke`; update `printUsage`)
- Modify: `internal/cli/cli_test.go`
- Modify: `internal/hook/auth.go` (add `DenialCode` on `AuthDecision`, `OverrideToken` on `DeliveryRequest`, `CheckWorkspacePassDecision`, per-action override verification in `AuthorizeDelivery`, remove `CROSSVERIFY_SKIP_HOOK` prose)
- Modify: `internal/hook/parser.go`, `internal/hook/enforce.go` (completely remove `CROSSVERIFY_SKIP_HOOK` bypass logic; extract `CROSSVERIFY_OVERRIDE_TOKEN` from leading/session env only; unconditionally block `crossverify override` in PreToolUse)
- Modify: `internal/hook/hook_test.go`, `internal/hook/hook_v11_test.go`, `internal/hook/bypass_test.go`, `internal/integration/e2e_git_test.go`
- Modify: `rules/AGENTS.md`, `docs/setup-desktop.md`

**Interfaces:**
- Produces in `internal/types`:
  - `type AuthorizedRefSnapshot struct { Ref string; CommitSHA string; TreeSHA string }` (`Ref` is canonical symbolic ref from `git rev-parse --symbolic-full-name`, e.g. `refs/heads/feat`, or `""` for raw detached SHA)
  - `type HumanOverrideAuth struct { SchemaVersion int; Algorithm string; Iterations int; SaltHex string; HashHex string; UpdatedAt time.Time }` (`Algorithm: "pbkdf2-sha256"`, `Iterations: 600000`, plaintext passphrase NEVER stored)
  - `type HumanOverride struct { SchemaVersion int; OverrideID, WorkspacePath, GitDir, Action, Reason, TokenSHA256, AuthFingerprint string; CreatedByTTY bool; HumanSecretVerified bool; CreatedAt, ExpiresAt time.Time; RevokedAt *time.Time; CommitBinding *PassBinding; AuthorizedRefs []AuthorizedRefSnapshot }`
    - `Action` MUST be one of `"commit"`, `"push"`, or `"merge"` (no wildcard `"all"`).
    - `AuthFingerprint` binds the override record to `sha256(SaltHex + ":" + HashHex)` of the enrolled `override_auth.json` at issuance; verification fails closed if `override_auth.json` is missing, tampered, or its fingerprint does not match!
    - `Action == "commit"` requires non-nil complete `CommitBinding` (`PassBinding`).
    - `Action == "push"` or `"merge"` requires non-empty `AuthorizedRefs` where every entry has canonical `Ref` (when symbolic), exact `CommitSHA`, and exact `TreeSHA`.
- Produces in `internal/session`:
  - `func DefaultOverrideAuthPath() (string, error)` (environment-independent trust root: resolves the OS account's real home directory via `os/user.Current()` — NEVER reading `HOME`, `XDG_CONFIG_HOME`, `APPDATA`, `USERPROFILE`, `CROSSVERIFY_CONFIG_DIR`, or `CROSSVERIFY_OVERRIDE_AUTH` and NEVER falling back to CWD; returns an error failing closed if OS user resolution fails; unit tests pass explicit temp paths directly to internal helpers)
  - `func InitHumanOverrideAuth(authPath, passphrase string, now time.Time) error` (validates min length ≥ 8, refuses to overwrite an existing `override_auth.json` unless rotating via `RotateHumanOverrideAuth(authPath, oldPass, newPass, now)` which verifies `oldPass` first, generates 32-byte random salt, derives 32-byte key via stdlib `crypto/pbkdf2.Key(sha256.New, passphrase, salt, 600000, 32)`, writes atomically mode `0600`)
  - `func LoadOverrideAuthFingerprint(authPath string) (string, error)`
  - `func VerifyHumanOverridePassphrase(authPath, passphrase string) (authFingerprint string, err error)` (constant-time PBKDF2-SHA256 verification; fails closed if file missing/corrupt)
  - `func (s *Store) CreateHumanOverride(rec *types.HumanOverride) (rawToken string, err error)` (validates per-action snapshot invariants + `CreatedByTTY && HumanSecretVerified && AuthFingerprint != ""`, generates `ovr_<16-hex>.<64-hex>`, stores ONLY `TokenSHA256`, writes atomically mode `0600` under `overrides/<id>.json`)
  - `func (s *Store) LoadHumanOverride(overrideID string) (*types.HumanOverride, error)`
  - `func (s *Store) RevokeHumanOverride(overrideID string, now time.Time) error`
  - `func (s *Store) VerifyHumanOverrideToken(rawToken, authPath string, now time.Time) (*types.HumanOverride, error)` (constant-time SHA-256 comparison, checks `CreatedByTTY`, `HumanSecretVerified`, non-empty `Reason`, `RevokedAt == nil`, `!now.After(ExpiresAt)`, `rec.AuthFingerprint == currentAuthFingerprint`, and valid per-action snapshot fields)
- Produces in `internal/hook`:
  - `type TargetRefSpec struct { Ref string; CommitSHA string }` (canonical source ref + commit OID carried from BOTH `ResolveGitTarget` in `PreToolUse` and `parseGitPrePushLines` in native `RunGitPrePush`!)
  - `AuthDecision.Code DenialCode` (`DenialNoValidPass`, `DenialGitUnavailablePass`, `DenialPartialCommit`, `DenialIndexWorktreeDiverged`, `DenialSnapshotMismatch`, `DenialFileDeleted`, `DenialRenameUnreviewed`, `DenialReviewedChangeUnstaged`, `DenialReviewedChangeDropped`, `DenialRefUnresolvable`, `DenialRefMismatch`, `DenialOverrideInvalid`, `DenialOverrideExpired`, `DenialOverrideActionMismatch`, `DenialOverrideSnapshotStale`, etc.)
  - `func CheckWorkspacePassDecision(sessionsDir, workspaceDir string, now time.Time) AuthDecision`
  - `DeliveryRequest.TargetRefSpecs []TargetRefSpec` (alongside existing `TargetRefs []string` for compatibility; `PreToolUse` populates canonical ref via `git rev-parse --symbolic-full-name` + commit OID, and `RunGitPrePush` preserves `<local_ref>` + raw `<local_sha>` from Git's pre-push stdin — and `Authorizer` normalizes every target's raw OID via `<oid>^{commit}` and `<oid>^{tree}` so annotated tags whose `<local_sha>` is a tag object peel cleanly to their commit & tree while preserving `Ref` for canonical matching!)
  - `DeliveryRequest.OverrideToken string`
  - `Authorizer.overrideAuthPath string` (defaults to `session.DefaultOverrideAuthPath()`, never read from env vars; injectable via `NewAuthorizerWithOverrideAuth` for unit/integration tests only)
- CLI commands:
  - `crossverify override init [--rotate]` (one-time human workstation enrollment performed outside any agent session, documented in `docs/setup-desktop.md`; interactive TTY only; refuses overwrite unless `--rotate` verifies existing passphrase; NEVER accepts passphrase via flags or env)
  - `crossverify override --action <commit|push|merge> --reason "..." [--workspace .] [--ref <ref> ...] [--ttl 15m]` (interactive TTY only; verifies passphrase against pinned `DefaultOverrideAuthPath()`; captures exact per-action snapshot (`commit`: working tree/index `PassBinding`; `push`/`merge`: canonical symbolic ref + `CommitSHA` + `TreeSHA` for each `--ref`, defaulting to `HEAD` if omitted); displays exact bound refs/commit/tree SHAs; requires typing `"OVERRIDE"`; prints `CROSSVERIFY_OVERRIDE_TOKEN=<rawToken>` to stdout)
  - `crossverify override revoke --id <ovr_id>` (interactive TTY + verified human passphrase; revokes override immediately)
- Native-hook propagation & ref parity:
  - `PreToolUse` extracts `CROSSVERIFY_OVERRIDE_TOKEN` strictly from leading/session env assignments (NEVER commit messages) and passes canonical `TargetRefSpecs` + `OverrideToken` to `Authorizer.AuthorizeDelivery`.
  - When the gated `git commit` / `git push` executes with `CROSSVERIFY_OVERRIDE_TOKEN=<rawToken>` in its environment, Git propagates it to `.git/hooks/pre-commit` (`RunGitPreCommit`) and `.git/hooks/pre-push` (`RunGitPrePush`), both of which read `os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")` and invoke the exact same `Authorizer.AuthorizeDelivery` (with `RunGitPrePush` passing Git's exact `<local_ref>` + `<local_sha>` in `TargetRefSpecs`).
  - For `push`/`merge` override verification, EVERY outgoing/incoming `TargetRefSpec` MUST match an entry in `rec.AuthorizedRefs` on exact `CommitSHA` AND `TreeSHA`, AND when the override entry pinned a canonical symbolic `Ref`, the target's canonical `Ref` MUST ALSO match (so a same-commit different-ref `refs/heads/other` cannot reuse an override minted for `refs/heads/feat`)!

- [ ] **Step 1: Write failing tests** covering:
  - `session`: `InitHumanOverrideAuth` writes only PBKDF2 hash/salt (never plaintext), refuses overwrite without `--rotate` old-passphrase verification, rejects short passphrase; `VerifyHumanOverridePassphrase` rejects missing file / wrong passphrase / accepts valid passphrase; `CreateHumanOverride` & `VerifyHumanOverrideToken` validate `AuthFingerprint` pinning and per-action snapshot invariants, reject forged/expired/revoked/non-TTY/unverified-secret/mismatched-fingerprint tokens.
  - `cli`:
    - Uninitialized `override_auth.json` -> `crossverify override` fails closed.
    - Agent-controlled env variables (`HOME`, `XDG_CONFIG_HOME`, `APPDATA`, `USERPROFILE`, `CROSSVERIFY_OVERRIDE_AUTH`, `CROSSVERIFY_CONFIG_DIR`) and CWD changes CANNOT redirect enrollment or verification away from the OS-account `os/user.Current()` trust root; test first enrollment refusal under agent-controlled PTY / `PreToolUse`.
    - Automated PTY / mocked TTY supplying `"OVERRIDE"` with wrong or empty passphrase -> `crossverify override` denies issuance!
    - Human `override init` + `override --action commit` / `--action push --ref feat` -> succeeds, binds exact snapshot + `AuthFingerprint`, outputs `CROSSVERIFY_OVERRIDE_TOKEN=...`; `override revoke` revokes it.
  - `hook`:
    - `CROSSVERIFY_SKIP_HOOK=1` (process env, POSIX prefix, PowerShell `$env:`, `cmd set`) **NEVER** bypasses `PreToolUse`, `RunGitPreCommit`, or `RunGitPrePush`.
    - `CROSSVERIFY_OVERRIDE_TOKEN=<valid>` inside commit message text MUST NOT authorize.
    - `commit` override authorizes `DeliveryCommit` for exact snapshot ONLY; post-override edit invalidates it; `commit` override DENIES `DeliveryPush` (`DenialOverrideActionMismatch`).
    - `push` override bound to `refs/heads/feat` (`commitA`/`treeA`) authorizes `git push origin feat`, DENIES `git push origin other` even when `other` points to the **exact same commit SHA `commitA`** (same-object, different-ref parity tested across BOTH `PreToolUse` and native `RunGitPrePush`!), DENIES multi-ref `git push origin feat other` when `other` is unauthorized, and DENIES after `feat` advances to `commitB`.
    - `merge` override bound to `feat` authorizes `git merge feat` on `main`, DENIES `git merge other` (including same-commit different-ref).
    - `PreToolUse` unconditionally denies `crossverify override`, `crossverify override init`, `crossverify override revoke` (even with valid token or wrappers).
    - CI Test #3 (`TestV11HookRejectsPartiallyStagedMMAndStagedContentMismatchAllowsCleanAdd`): assert via `CheckWorkspacePassDecision` structured `DenialCode` both (a) `update-index --chmod=+x` without disk chmod (`DenialIndexWorktreeDiverged` on `core.filemode=true`, `DenialSnapshotMismatch` on `core.filemode=false`) and (b) `os.Chmod(0o755)` + `update-index --chmod=+x` (`DenialSnapshotMismatch` on all OSes).
  - `integration` (`e2e_git_test.go`):
    - Real Git repo + bare remote + installed `pre-commit` & `pre-push` hooks: verify `CROSSVERIFY_SKIP_HOOK=1` FAILS to bypass both hooks; verify `PreToolUse` + real `pre-commit` AGREE on valid `commit` override token (and real `pre-push` STILL DENIES that `commit` token!); verify `PreToolUse` + real `pre-push` AGREE on valid `push` override token bound to exact ref+SHA (including an annotated tag whose pre-push `<local_sha>` is a tag object peeled to `<oid>^{commit}`/`<oid>^{tree}`!), DENY same-commit different-ref push, and DENY after a new unapproved commit!
- [ ] **Step 2: Run targeted tests** to verify failure before implementation.
- [ ] **Step 3: Implement `HumanOverride` persistence, CLI `override` commands, `Authorizer` verification & structured `DenialCode`, removal of `CROSSVERIFY_SKIP_HOOK=1`, and doc updates (`rules/AGENTS.md`, `docs/setup-desktop.md`).**
- [ ] **Step 4: Run targeted tests** across `./internal/types ./internal/session ./internal/cli ./internal/hook ./internal/integration`.
- [ ] **Step 5: Commit Task 2** on `fix/remediation-sprint`.

---

### Task 3: Ordered Git Context Preservation, `includeIf.gitdir` Resolution & Effective Push Target Parity (P0 #3; CI Test #5)

**Files:**
- Modify: `internal/hook/parser.go` (preserve ordered `GitCSteps []string`, raw `BaseDir`, verbatim `RawGitDir`/`RawWorkTree`, verbatim `-c` overrides without lexical `filepath.Join` folding or relative include rewriting; pass `(BaseDir, GitCSteps)` into `resolveRepoKeys` for parser branch-hint and mutation-taint keying; add Windows `HOMEDRIVE`/`HOMEPATH` env tracking)
- Modify: `internal/hook/git_target.go` (run BOTH repository discovery in `resolveRepoContext` AND `runGitConfigQuery` with `cmd.Dir = BaseDir`, ordered `-C` steps, and verbatim explicit `GIT_DIR`/`GIT_WORK_TREE`)
- Modify: `internal/hook/auth.go` (accept `GitCSteps []string` on `DeliveryRequest` and forward to `resolveRepoContext` so authorization resolves the exact same repository context as parser state keying and target resolution)
- Modify: `internal/hook/enforce.go` (pass ordered `BaseDir`, `GitCSteps`, `RawGitDir`, `RawWorkTree` to `ResolveGitTarget` AND `AuthorizeDelivery`)
- Test: `internal/hook/bypass_test.go`, `internal/integration/e2e_git_test.go`

**Interfaces:**
- Internal struct additions in `internal/hook`:
  - `commitTarget`, `GitTargetOptions`, and `DeliveryRequest` carry `BaseDir`/`WorkDir` (unresolved directory before Git `-C` flags) AND `GitCSteps []string` (ordered verbatim `-C` arguments passed to `git`) alongside verbatim `GitDir`/`WorkTree` strings.
  - `resolveRepoKeys` (parser state tracking), `resolveRepoContext` (target resolution AND `Authorizer.AuthorizeDelivery`), and `runGitConfigQuery` all execute Git from `cmd.Dir = BaseDir` with ordered `-C <step>` arguments and verbatim explicit `GIT_DIR`/`GIT_WORK_TREE` (never overwriting with realpathed `selectedGitDir` or mangling `/` to `\` on Windows). After hardened metadata discovery resolves the exact effective `RepoRoot`, `SelectedGitDir`, and effective `IndexFile` (resolved relative to the original invocation context when `GIT_INDEX_FILE` is relative, or `<SelectedGitDir>/index` by default), `resolveRepoContext` pins those concrete effective paths onto `ResolvedGitTarget.GitOpts` so every subsequent hardened snapshot read (`workspaceMatchesBinding`, `commitMatchesBinding`) reads the exact effective repository & index!
- Real-Git parity contracts preserved (NEVER altered against real Git):
  - Empty `remote.<name>.push =` entries MUST continue to fail closed (`TestHookSoleRemoteConfiguredMirrorAndEmptyPushConfigReset`).
  - `--tags` precedence verified empirically against real Git: `git push --tags origin` pushes only `refs/tags/*` (overriding `remote.origin.push`), while `git push --tags origin main` pushes both `main` and `refs/tags/*`.

- [ ] **Step 1: Write failing regression tests** covering:
  - CI Test #5 (`TestHookGitConfigIsolationAndIncludePathOverrides`): canonical `includeIf.gitdir:<git-toplevel>/`, case-insensitive `includeIf.gitdir/i:`, explicit forward-slash `GIT_DIR` targeting a Windows junction / 8.3 short path (on Windows) or symlink (on Unix), and real `git push --dry-run` parity against a local bare remote confirming CrossVerify's resolved push targets match actual Git behavior.
  - Full `RunPreTool` end-to-end ordered `-C` symlink traversal regression: construct two distinct repos where `repoA` has PASS and `repoB` (reached via `git -C <symlinkIntoRepoBSubdir> -C .. push`) has NO PASS while lexical `filepath.Clean` points to `repoA` -> assert `RunPreTool` DENIES (matching real `git push` discovering `repoB`), and verify parser branch-hint/mutation-taint keying + `includeIf.gitdir:` config resolution agree with real Git! Also add a `RunPreTool` `commit` regression with differing indexes at `BaseDir` vs the effective `-C` repository verifying hardened snapshot reads inspect the effective repository's index!
  - Windows `HOMEDRIVE` / `HOMEPATH` forwarding for `includeIf.gitdir:~/...` when `HOME` is unset.
  - Real-Git `--tags` parity tests (`--tags` alone with `remote.origin.push` vs `--tags origin main`).
- [ ] **Step 2: Run targeted tests** (`go test -run "TestHookGitConfigIsolationAndIncludePathOverrides|TestHookSoleRemoteConfiguredMirrorAndEmptyPushConfigReset|TestHookOrderedGitC|TestHookTagsParity" ./internal/hook`) to verify failure.
- [ ] **Step 3: Implement ordered `-C` / verbatim `GIT_DIR` / `cmd.Dir` preservation in `parser.go`, `git_target.go`, and `enforce.go`, plus Windows `HOMEDRIVE`/`HOMEPATH` forwarding.**
- [ ] **Step 4: Run targeted tests** (including `TestHookSoleRemoteConfiguredMirrorAndEmptyPushConfigReset` and all `bypass_test.go` config tests) to confirm 100% pass.
- [ ] **Step 5: Commit Task 3** on `fix/remediation-sprint`.

---

### Task 4: Launcher-Configured Fail-Closed `PreToolUse` Payload Handling (P0 #5)

**Files:**
- Modify: `internal/hook/enforce.go`
- Modify: `internal/cli/cli.go` (add `--format <auto|antigravity|claude|codex>` flag to `crossverify hook pre-tool` + `CROSSVERIFY_PRETOOL_FORMAT` env support)
- Modify: `docs/setup-desktop.md` (document `--format antigravity` / `--format claude` / `--format codex` on host hook launchers)
- Test: `internal/hook/bypass_test.go`, `internal/hook/hook_test.go`, `internal/cli/cli_test.go`

**Interfaces:**
- Produces in `internal/hook`:
  - `type PreToolFormat string` (`PreToolFormatAuto`, `PreToolFormatAntigravity`, `PreToolFormatClaude`, `PreToolFormatCodex`)
  - `const maxPreToolBytes = 2 * 1024 * 1024`
  - `func ParsePreToolFormat(raw string) (PreToolFormat, error)`
  - `func RunPreToolWithFormat(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string, format PreToolFormat) int`
  - `func RunPreTool(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int` (reads `CROSSVERIFY_PRETOOL_FORMAT`, defaulting to `PreToolFormatAuto`, and delegates to `RunPreToolWithFormat`)

- [ ] **Step 1: Write failing regression tests** covering ALL configured protocols (`PreToolFormatAntigravity`, `PreToolFormatClaude`, `PreToolFormatCodex`, `PreToolFormatAuto`):
  - `nil` stdin and failing `io.Reader` (0 bytes read) -> DENY (`DenialPayloadUnreadable`): Antigravity format emits JSON `{"decision":"deny","reason":"..."}` + exit 0; Claude/Codex/Auto emit stderr reason + exit 2.
  - Empty / whitespace-only stdin -> DENY (`DenialMalformedPayload`) under every format.
  - Oversized/truncated payload (`> 2 MiB`) both with and without early host markers -> DENY (`DenialPayloadTruncated`) using configured protocol.
  - Malformed JSON, non-object JSON (`[]`, `"str"`), trailing garbage after valid JSON object -> DENY (`DenialMalformedPayload`) using configured protocol.
  - Recognized host payload with malformed JSON string in `arguments`, wrong-typed `CommandLine`/`command`/`cmd` (number/bool/object/array with non-string element), or recognized shell tool (`run_command`, `Bash`, `sh`, `shell`, `exec_command`, `execute_command`, `run_shell_command`, `terminal`, `powershell`, `pwsh`, `cmd`) with missing/empty command -> DENY (`DenialMalformedPayload`).
  - Valid non-shell tool payload (`read_file`, `edit_file`, `write_file` without command field) -> ALLOW cleanly.
  - CLI test verifying `crossverify hook pre-tool --format antigravity` vs `--format claude` vs invalid `--format bogus` (exit 2).
- [ ] **Step 2: Run targeted tests** (`go test -run "TestPreToolFailClosed|TestCLIHookPreToolFormat" ./internal/hook ./internal/cli`) to verify failure.
- [ ] **Step 3: Implement `PreToolFormat`, `RunPreToolWithFormat`, strict `parsePreToolInput` (`io.LimitReader(stdin, maxPreToolBytes+1)`, single-object JSON decoding rejecting trailing tokens, strict field validation), CLI `--format` flag, and mandatory `docs/setup-desktop.md` launcher cutover:**
  - Update `docs/setup-desktop.md` fresh setup AND upgrade/cutover runbook to make updating existing Antigravity hook launchers to `crossverify hook pre-tool --format antigravity` (and Claude/Codex launchers to `--format claude` / `--format codex`) a **mandatory pre-activation step** before enabling the upgraded hook binary, plus a mandatory post-cutover smoke check piping markerless invalid input (`""` and `"{bad"`) through the installed launcher verifying `{"decision":"deny",...}` with exit code `0` for Antigravity (and stderr + exit `2` for Claude/Codex).
- [ ] **Step 4: Run full Phase 1 (P0) Verification Gate:**
  - `go vet ./...`
  - `go test -count=1 -timeout 25m ./...`
  - `go test -race -count=1 -timeout 25m ./...`
  - 6-target `CGO_ENABLED=0` cross-compilation (`windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`).
  - Commit Task 4 on `fix/remediation-sprint`.
  - Run CrossVerify (`audit_type: "code_delivery"`, `diff_base: "main"`) on Phase 1 batch (Tasks 1–4) with fresh `host_command_outputs` and resolve all findings to `PASS`.
  - Push `fix/remediation-sprint` to GitHub and verify **all 4 GitHub Actions jobs** (`test (ubuntu-latest)`, `test (windows-latest)`, `test (macos-latest)`, `cross-compile`) pass 100% green on the exact pushed commit SHA BEFORE starting Phase 2!

---

## Phase 2: P1 Architecture Follow-up (Strictly After Phase 1 Is Verified Green Across All 3 OSes)

### Task 5: Lifecycle-Managed Keyed Locks in Session Store & Orchestrator (P1 #2)

**Files:**
- Create: `internal/session/keyedlock.go`
- Create: `internal/session/keyedlock_test.go`
- Modify: `internal/session/store.go` (replace `locks map[string]*sync.Mutex` with `*KeyedMutex`; preserve outer in-process `KeyedMutex` -> inner cross-process `filelock` order in `withAuditLock`)
- Modify: `internal/orchestrator/service.go` (replace `auditLocks map[string]*sync.Mutex` with `*session.KeyedMutex` and migrate all lock sites in `service.go`)
- Modify: `internal/orchestrator/dispatcher.go` (migrate `dispatcher.go:743` acquisition site to `KeyedMutex` unlock-func API)
- Modify: `internal/orchestrator/recovery.go` (migrate `recovery.go:102` acquisition site to `KeyedMutex` unlock-func API)
- Test: `internal/session/keyedlock_test.go`, `internal/session/concurrency_test.go`, `internal/orchestrator/concurrent_audits_test.go`

**Interfaces:**
- Produces in `internal/session`:
  - `type KeyedMutex struct`
  - `func NewKeyedMutex() *KeyedMutex`
  - `func (k *KeyedMutex) Lock(key string) (unlock func())` (ref-counted, idempotent `unlock`, deletes map entry when `refs == 0`)
  - `func (k *KeyedMutex) Len() int`

- [ ] **Step 1: Write failing tests** for `KeyedMutex`: mutual exclusion per key, parallelism across distinct keys, idempotent double-unlock safety, ABA re-acquire during unlock under `-race`, and `Len() == 0` after 100-goroutine × 100-key storm + Store & Service lock-table eviction after completed operations.
- [ ] **Step 2: Implement `KeyedMutex` and migrate EVERY lock site in `store.go`, `service.go`, `dispatcher.go`, and `recovery.go` in one atomic commit** while preserving `store.go`'s separate cross-process filelock and exact lock order.
- [ ] **Step 3: Run `go test -race -count=1 ./internal/session ./internal/orchestrator`** and commit.

---

### Task 6: Explicit Component Dependencies in Orchestrator (P1 #1)

**Files:**
- Modify: `internal/orchestrator/jobs.go` (`jobManager` — sole mutex owner of `active` + `failedSaves` with atomic `SnapshotState(auditID)` read and register/complete/record/clear methods)
- Modify: `internal/orchestrator/recovery.go` (`recoveryCoordinator` — explicit deps: `store`, `locks`, `jobs`, `cancelWaitTimeout`, `onCancelBeforeReload`)
- Modify: `internal/orchestrator/dispatcher.go` (`roundDispatcher` — explicit deps: `cfg`, `store`, `engines`, `locks`, `jobs`, `onPostRoundValidation`)
- Modify: `internal/orchestrator/coordinator.go` (`roundCoordinator` — explicit deps: `cfg`, `store`, `prompts`, `locks`, `jobs`, `dispatcher`, `onReverifyPrep`)
- Modify: `internal/orchestrator/service.go` (`Service` thin public facade wiring strictly acyclic constructor graph `KeyedMutex + Store -> jobManager -> recoveryCoordinator / roundDispatcher -> roundCoordinator -> Service`, keeping status-to-recovery orchestration in `Service.GetStatus` and preserving 100% of existing public API + test seam fields)
- Test: `internal/orchestrator/...` (add component-level unit tests verifying atomic `jobManager.SnapshotState` and isolated component construction alongside full existing suite)

- [ ] **Step 1: Define strictly acyclic component structs & constructors** with single mutex ownership of `active` + `failedSaves` in `jobManager` and atomic `SnapshotState(auditID)` read.
- [ ] **Step 2: Migrate methods cleanly onto explicit components, preserve `Service` public API and test seam forwarding (`cancelWaitTimeout`, `onPostRoundValidation`, `onReverifyPrep`, `onCancelBeforeReload`), and add focused component tests.**
- [ ] **Step 3: Run `go test -race -count=1 ./internal/orchestrator ./internal/cli ./internal/mcp ./internal/integration`** and commit.

---

### Task 7: Decompose Hook Parser, Git Target Resolution & Gate Evidence Processing (P1 #3, #4)

**Files:**
- Split `internal/hook/parser.go` by shell dialect & Git grammar:
  - Create: `internal/hook/parse_types.go` (dialect/status/context/result/denial types + `exeBaseName`)
  - Create: `internal/hook/shell_tokenize.go` (POSIX/PowerShell/cmd splitting, tokenization, quote/escape/substitution parsing)
  - Create: `internal/hook/shell_env.go` (dialect env tracking, `CROSSVERIFY_OVERRIDE_TOKEN` extraction, Git config env extraction)
  - Create: `internal/hook/shell_wrappers.go` (wrapper unwrapping with `-WorkingDirectory`/`env -C`, `-EncodedCommand`, scriptblocks, `crossverify approve`/`override` detection)
  - Create: `internal/hook/git_grammar.go` (Git global flags, ordered `-C` steps, `checkout`/`switch`, `commit`, `push`, `merge`, mutating subcommands)
  - Modify: `internal/hook/parser.go` (thin stateful command-chain coordinator & `DialectAuto` reconciliation)
- Split `internal/hook/git_target.go`:
  - Create: `internal/hook/git_context.go` (ordered `-C` repo root, git-dir, common-dir, branch discovery, `resolveRepoContext`)
  - Create: `internal/hook/git_config_query.go` (isolated `runGitConfigQuery`, typed getters, remote enumeration)
  - Modify: `internal/hook/git_target.go` (`ResolveGitTarget`, push & merge target resolution)
- Split `internal/gate/evidence.go`:
  - Create: `internal/gate/path_facts.go` (`PathFactsView`, `CapturedPathFacts`, `CapturePathFacts`, workspace path canonicalization)
  - Create: `internal/gate/evidence_checks.go` (docs-only, staged-diff, ignored-file helpers)
  - Modify: `internal/gate/evidence.go` (finding/Stage1/Stage2 evidence citation & hash verification)

- [ ] **Step 1: Split `internal/hook/parser.go` and `internal/hook/git_target.go` cleanly** with zero behavior weakening.
- [ ] **Step 2: Split `internal/gate/evidence.go` cleanly** with zero behavior weakening.
- [ ] **Step 3: Run `go vet ./...`, `go test -count=1 ./internal/hook ./internal/gate ./internal/integration`, and `go test -race -count=1 ./internal/hook ./internal/gate`** and commit.

---

### Task 8: Evaluate Separate Go Package Boundaries for Domain, Transport & Persistence Models + Final Verification & Remediation Report (P1 #5)

**Files:**
- Create: `docs/architecture-types-evaluation.md` (concrete dependency audit across all 49 importing files, exact cross-layer coupling points such as `Session.Request -> StartAuditRequest` and `AuditResponse -> HumanApproval/ProgressSnapshot`, package-boundary design options, tradeoffs against the non-rewrite constraint, and an actionable incremental migration plan)

- [ ] **Step 1: Produce concrete evidence-backed dependency audit and recommendation in `docs/architecture-types-evaluation.md`.**
- [ ] **Step 2: Commit Task 8** on `fix/remediation-sprint`.
- [ ] **Step 3: Run full final verification suite:**
  - `go vet ./...`
  - `go test -count=1 -timeout 25m ./...`
  - `go test -race -count=1 -timeout 25m ./...`
  - 6-target `CGO_ENABLED=0` cross-compilation (`windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`).
- [ ] **Step 4: Run CrossVerify (`audit_type: "code_delivery"`) on Phase 2 batch** with fresh `host_command_outputs` to obtain `PASS`.
- [ ] **Step 5: Push `fix/remediation-sprint` to GitHub and verify live Linux, Windows, and macOS GitHub Actions CI + cross-compile all pass 100% green**, recording the exact final pushed commit SHA and Actions run ID.
- [ ] **Step 6: Deliver the Remediation Report** (exact changed files, root causes, local + 3-OS CI + 6-target cross-compile evidence, types package evaluation, and remaining risks).
