# Cross-Model Independent Verifier (`crossverify`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build `crossverify`, a Windows-first single-binary Go Stdio MCP server + thin CLI + portable Skill that routes cross-model 3-stage verification (`code_delivery`, `design_or_plan`, `general_artifact`) through the local `yetone/magpie` gateway with strict anti-sycophancy gating and a pluggable `ReviewerEngine` boundary for future `native-cli` support.

**Architecture:** A modular Go binary (`cmd/crossverify`) layered over clean internal boundaries: `types` (domain contracts), `config` (YAML config, SHA-256 trust store, fail-closed cross-family model router), `sandbox` (read-only workspace/git tools + Windows Job-Object allowlisted command runner), `session` (atomic round JSON persistence, inline diffing, cancel markers), `prompts` (embedded/overridable 3-stage templates & tolerant JSON parser), `gate` (deterministic Go Rules 1–3 + deterministic multi-model correlation synthesizer), `engine` (pluggable `ReviewerEngine` + V1 `MagpieAPIEngine`), `orchestrator` (in-process async job manager with `wait_seconds` hybrid polling & multi-model fan-out), `mcp` (JSON-RPC 2.0 Stdio server), and `cli`.

**Tech Stack:** Go 1.27+ standard library, `gopkg.in/yaml.v3` (only external dependency), Windows `kernel32.dll` Job Objects via `syscall.NewLazyDLL` (with build-tagged Unix fallback), `git` CLI via direct argv.

**Spec:** [2026-12-01-cross-family-verifier-design.md](../specs/2026-12-01-cross-family-verifier-design.md)

## Global Constraints

- Go 1.27+, single zero-dependency static binary `crossverify.exe` on Windows; only external Go module dependency is `gopkg.in/yaml.v3`.
- Global config default path: `%APPDATA%\crossverify\config.yaml` (Windows) / `~/.config/crossverify/config.yaml` (Unix), overridable via `CROSSVERIFY_CONFIG`.
- Session persistence path: `%APPDATA%\crossverify\sessions\<audit_id>.json` (Windows) / `~/.config/crossverify/sessions/<audit_id>.json` (Unix).
- Default values from spec: `magpie.base_url = "http://127.0.0.1:3425/v1"`, `magpie.api_key = "magpie"`, `magpie.request_timeout_seconds = 180`, `defaults.wait_seconds = 25` (valid `0`–`50`), `defaults.max_rounds = 3`, `defaults.max_turns_per_round = 20`, `defaults.reviewer_count = 1`, `defaults.reverify_scope = "failing_only"`, `defaults.allow_same_family = false`, per-command timeout `120`s, tool output cap `32 KB` / `read_file` `250` lines.
- All file/git/command invocations use direct `argv` execution (never `cmd.exe /c` or `sh -c`), enforce UTF-8, and normalize Windows/Unicode paths cleanly.
- Never mutate repository files; never execute commands from an untrusted `.crossverify.yaml`; never route a reviewer to `host_family` unless `allow_same_family: true`.
- Verdicts are strictly `"PASS" | "FAIL" | "NEEDS_HOST_EVIDENCE" | "ESCALATE"`; finding statuses are `"OPEN" | "FIXED" | "WITHDRAWN" | "DISPUTED" | "REGRESSED"`.

## Review Focus

1. **Windows drive-letter casing, slash variants, and Unicode/CJK workspace paths** (e.g. `d:\Project\ai程序插件\互相审查` vs `D:/Project/ai程序插件/互相审查/`) must normalize identically across workspace jail checks, sensitive-file checks, and `projects.<path>` trusted-command lookup — pinned in Task 1 & Task 2.
2. **Non-git workspaces or fresh git repos with zero commits** (common when running `design_or_plan` on a new project folder) must return structured `"not a git repository / no commits"` tool responses instead of aborting the audit — pinned in Task 2.
3. **Empty/malformed Magpie tool-call arguments (`""` or broken JSON) and markdown-fenced or trailing-prose final JSON responses** must be normalized/repaired/retried cleanly without dropping the round — pinned in Task 4 & Task 6.
4. **Concurrent `verify_reverify` / `verify_status` calls against an already-running or `interrupted` audit** must reject overlapping mutations safely and preserve completed-round JSON atomically without corruption — pinned in Task 3 & Task 7.
5. **Command-string whitespace variations or extra failing commands in `host_command_outputs`** (e.g. `go  test  ./...` vs `go test ./...`, or an omitted required command) must match requested commands deterministically and block `PASS` on any omission or non-zero exit code — pinned in Task 5.

---

## File Map

| Path | Responsibility |
| :--- | :--- |
| `go.mod`, `go.sum` | Go module (`crossverify`) + `gopkg.in/yaml.v3` |
| `internal/types/types.go` | Shared domain structs, enums, tool/MCP request-response payloads |
| `internal/config/config.go` | Global YAML config loader, env var expansion (`${VAR}`), `.crossverify.yaml` hash & trust management |
| `internal/config/router.go` | Fail-closed host family detection, explicit `models[]` validation, cross-family auto-selection |
| `internal/sandbox/fs.go` | Path jail (`EvalSymlinks`), sensitive-file denylist, `read_file`, `list_dir`, `glob_files`, `grep_search` |
| `internal/sandbox/git.go` | Read-only `git` argv tools (`git_status`, `git_diff`, `git_log`, `git_show`) with non-git/unborn-HEAD handling |
| `internal/sandbox/exec.go` | Trusted allowlisted `run_verify_command` with timeout, head+tail truncation, `unavailable` classification |
| `internal/sandbox/proc_windows.go`, `proc_other.go` | OS process-tree termination (Windows Job Objects + `taskkill /T /F` fallback; Unix PGID kill) |
| `internal/session/store.go` | Atomic session JSON store, inline `artifact_text` SHA-256 + diff builder, PID-based interrupted detection, `.cancel` marker |
| `internal/prompts/templates.go` | Embedded default prompts (`code_delivery`, `design_or_plan`, `general_artifact`, reverify, wrap-up) + external override loader |
| `internal/prompts/parser.go` | Tolerant JSON extractor and schema validator for `RoundResult` |
| `internal/gate/gate.go` | Deterministic Rules 1–3 (`FIXED`/`WITHDRAWN` read/hash checks, hard `PASS` preconditions, `NEEDS_HOST_EVIDENCE`, `max_rounds` & early `ESCALATE`) |
| `internal/gate/synth.go` | Deterministic multi-model correlation (`Consensus`, `Single-Model Catches`, `Direct Disagreements`) & unanimous aggregate verdict |
| `internal/engine/engine.go` | `ReviewerEngine` interface & registry (`magpie-api` in V1; `native-cli` extension point) |
| `internal/engine/magpie.go` | `MagpieAPIEngine` (`openai_chat` + `anthropic_messages`, non-streaming tool loop, retries, wrap-up nudge, failover, `/v1/models` probe) |
| `internal/orchestrator/orchestrator.go` | Async job manager, `wait_seconds` hybrid polling, concurrent multi-model execution, `reverify_scope`, `ListModels` |
| `internal/mcp/server.go` | Stdio JSON-RPC 2.0 MCP server exposing `verify_start`, `verify_status`, `verify_reverify`, `verify_cancel`, `verify_models` |
| `internal/cli/cli.go`, `cmd/crossverify/main.go` | CLI (`mcp`, `audit`, `reverify`, `status`, `cancel`, `doctor`, `trust add`) & binary entrypoint |
| `skills/crossverify/SKILL.md`, `docs/setup-desktop.md` | Cross-client portable Skill + Windows Desktop MCP setup instructions |

---

### Task 1: Module Scaffold, Domain Types, Config Store & Model Router

**Files:**
- Create: `go.mod`
- Create: `internal/types/types.go`
- Create: `internal/config/config.go`
- Create: `internal/config/router.go`
- Test: `internal/config/config_test.go`

**Interfaces:**
- Consumes: Go stdlib, `gopkg.in/yaml.v3`.
- Produces:
  - `types`: `AuditType` (`AuditCodeDelivery`, `AuditDesignOrPlan`, `AuditGeneralArtifact`), `Verdict` (`VerdictPass`, `VerdictFail`, `VerdictNeedsHostEvidence`, `VerdictEscalate`), `FindingStatus` (`StatusOpen`, `StatusFixed`, `StatusWithdrawn`, `StatusDisputed`, `StatusRegressed`), `Severity` (`SeverityCritical`, `SeverityHigh`, `SeverityMedium`, `SeverityLow`), `ReverifyScope` (`ScopeFailingOnly`, `ScopeAll`), `JobStatus` (`JobRunning`, `JobCompleted`, `JobFailed`, `JobCancelled`, `JobInterrupted`), `ModelConfig`, `VerifyCommand`, `HostCommandOutput`, `ToolCallRecord`, `Finding`, `Stage1Check`, `Stage2Result`, `Stage3Result`, `DerivedInvariant`, `RoundResult`, `SynthesizedReport`, `ReviewerState`, `Session`, `ProgressSnapshot`, `StartAuditRequest`, `ReverifyRequest`.
  - `config`:
    - `DefaultConfigPath() string`
    - `Load(path string) (*Config, error)`
    - `Save(path string, cfg *Config) error`
    - `NormalizeWorkspacePath(p string) (string, error)`
    - `TrustWorkspaceCommands(cfgPath, workspacePath string) (string, []string, error)`
    - `ResolveTrustedCommands(cfg *Config, workspacePath string) (map[string]types.VerifyCommand, []string)` (second return = warnings for untrusted/modified `.crossverify.yaml`)
    - `DetectHostFamily(explicitCaller, envFamily, mcpClientName string) string`
    - `SelectReviewers(cfg *Config, req SelectionRequest) ([]types.ModelConfig, error)`

- [ ] **Step 1: Initialize git repo (if not yet initialized) and Go module**

Run: `git init` (only if `.git` does not exist) and `go mod init crossverify && go get gopkg.in/yaml.v3`
Expected: `go.mod` lists `module crossverify` and `gopkg.in/yaml.v3`.

- [ ] **Step 2: Write failing tests in `internal/config/config_test.go`**

```go
package config

import (
    "os"
    "path/filepath"
    "testing"
)

func TestLoadConfigDefaultsAndEnvExpansion(t *testing.T) {
    t.Setenv("TEST_MAGPIE_KEY", "secret-123")
    dir := t.TempDir()
    p := filepath.Join(dir, "config.yaml")
    os.WriteFile(p, []byte("magpie:\n  api_key: \"${TEST_MAGPIE_KEY}\"\nmodels:\n  - alias: claude-opus\n    family: anthropic\n    engine: magpie-api\n    model: claude/claude-opus-4-6\n"), 0o600)
    cfg, err := Load(p)
    // Assert err == nil, cfg.Magpie.BaseURL == "http://127.0.0.1:3425/v1", cfg.Magpie.APIKey == "secret-123",
    // cfg.Defaults.WaitSeconds == 25, cfg.Defaults.MaxRounds == 3, cfg.Defaults.MaxTurnsPerRound == 20,
    // cfg.Defaults.ReviewerCount == 1, cfg.Defaults.ReverifyScope == "failing_only", cfg.Defaults.AllowSameFamily == false.
}

func TestDetectHostFamilyPrecedence(t *testing.T) {
    // Explicit overrides env & clientInfo; env overrides clientInfo;
    // clientInfo heuristics: "antigravity-desktop" -> "google", "Codex" -> "openai", "claude-ai" -> "anthropic", unknown -> "".
}

func TestSelectReviewersCrossFamilyAndExplicitPinning(t *testing.T) {
    // 1. Auto-select with host="google", count=1 -> picks first non-google ("claude-opus").
    // 2. Auto-select with host="google", count=2 -> picks distinct non-google families first ("claude-opus", "codex-gpt").
    // 3. Auto-select with host="" and no explicit models/target_families -> returns fail-closed error.
    // 4. Explicit models=["agy-gemini"] with host="google" and allow_same_family=false -> returns error.
    // 5. Explicit models=["agy-gemini"] with host="google" and allow_same_family=true -> succeeds.
    // 6. Explicit unmapped model ["unknown/foo"] -> returns error referencing config.yaml / doctor.
    // 7. Explicit models=["codex-gpt"] overrides reviewer_count=2 and returns only ["codex-gpt"].
}

func TestTrustedCommandsAndWindowsUnicodePathNormalization(t *testing.T) {
    // Create temp dir with CJK subdir "测试项目" and ".crossverify.yaml" defining cmd ["go","test","./..."].
    // 1. Before trusting: ResolveTrustedCommands returns empty map + warning that .crossverify.yaml is untrusted.
    // 2. Call TrustWorkspaceCommands with mixed slash/case variant of the workspace path.
    // 3. ResolveTrustedCommands using the opposite slash/case variant returns the trusted command with zero warnings.
    // 4. Mutate ".crossverify.yaml" -> SHA-256 mismatch causes ResolveTrustedCommands to reject commands + emit warning.
}
```

- [ ] **Step 3: Run tests to verify failure**

Run: `go test ./internal/config/... -v`
Expected: FAIL with package/symbol compilation errors.

- [ ] **Step 4: Implement `internal/types/types.go`, `internal/config/config.go`, and `internal/config/router.go`**

- `internal/types/types.go`: Define all domain enums and JSON/YAML-tagged structs matching Spec §§2, 5.2–5.8 (`AuditType`, `Verdict`, `FindingStatus`, `Severity`, `ReverifyScope`, `JobStatus`, `ModelConfig` including `APIFormat` defaulting to `"openai_chat"`, `VerifyCommand`, `HostCommandOutput`, `ToolCallRecord`, `Finding`, `Stage1Check`, `Stage2Result`, `Stage3Result`, `DerivedInvariant`, `RoundResult`, `CorrelationGroup`, `SynthesizedReport`, `ReviewerState`, `InlineArtifactRev`, `Session`, `ProgressSnapshot`, `StartAuditRequest`, `ReverifyRequest`).
- `internal/config/config.go`: Implement `DefaultConfigPath`, `Load` (returns `os.ErrNotExist` wrapped when file is missing so `doctor` can print starter setup guidance; applies spec defaults, supports optional `prompts_dir`, and expands `${ENV}` in `magpie.api_key` and `magpie.base_url`), `Save` (atomic temp-file + rename), `NormalizeWorkspacePath` (`filepath.Abs` + `filepath.Clean` + lowercase Windows drive letter via `strings.ToLower` on `filepath.VolumeName` + `filepath.ToSlash`), `TrustWorkspaceCommands` (reads `.crossverify.yaml`, computes canonical SHA-256 of command definitions, writes to global `projects.<normalized_path>` with `trusted_sha256`), and `ResolveTrustedCommands` (merges global explicit `projects.<path>.verify_commands` and hash-verified `.crossverify.yaml`; emits warnings if untrusted or hash-mismatched).
- `internal/config/router.go`: Implement `DetectHostFamily` and `SelectReviewers` enforcing fail-closed exclusion, alias-or-full-model lookup against `cfg.Models`, and distinct-family-first priority when `count > 1`.

- [ ] **Step 5: Run tests to verify pass**

Run: `go test ./internal/types/... ./internal/config/... -v`
Expected: PASS (all 4 test functions green).

- [ ] **Step 6: Commit**

```bash
git add go.mod go.sum internal/types internal/config
git commit -m "feat: add core domain types, config/trust store, and cross-family model router"
```

---

### Task 2: Read-Only Workspace Sandbox & Allowlisted Command Runner

**Files:**
- Create: `internal/sandbox/fs.go`
- Create: `internal/sandbox/git.go`
- Create: `internal/sandbox/exec.go`
- Create: `internal/sandbox/proc_windows.go`
- Create: `internal/sandbox/proc_other.go`
- Test: `internal/sandbox/sandbox_test.go`

**Interfaces:**
- Consumes: `types.VerifyCommand`, `config.NormalizeWorkspacePath`.
- Produces:
  - `type Sandbox struct` created via `New(workspacePath string, trustedCmds map[string]types.VerifyCommand, extraDenyGlobs []string) (*Sandbox, error)`
  - `func (s *Sandbox) ReadFile(relPath string, startLine, endLine int) (string, bool, error)` (returns numbered content, truncated flag)
  - `func (s *Sandbox) ListDir(relPath string, maxDepth int) ([]string, error)`
  - `func (s *Sandbox) GlobFiles(pattern string) ([]string, error)`
  - `func (s *Sandbox) GrepSearch(pattern, relPath, fileGlob string, maxMatches int) ([]GrepMatch, bool, error)`
  - `func (s *Sandbox) GitStatus(ctx context.Context) (GitResult, error)`
  - `func (s *Sandbox) GitDiff(ctx context.Context, base string, paths []string) (GitResult, error)`
  - `func (s *Sandbox) GitLog(ctx context.Context, limit int, path string) (GitResult, error)`
  - `func (s *Sandbox) GitShow(ctx context.Context, rev, path string) (GitResult, error)`
  - `func (s *Sandbox) RunVerifyCommand(ctx context.Context, commandID string) (VerifyExecResult, error)` (`VerifyExecResult` has `Status` `"executed"|"unavailable"|"timeout"`, `Command []string`, `ExitCode int`, `Output string`, `Reason string`)
  - `func (s *Sandbox) ExecuteTool(ctx context.Context, name string, argsJSON string) (string, []string, error)` (dispatches reviewer tool calls; returns JSON/text result plus list of normalized workspace-relative file paths read/diffed for Rule 1 tracking)

- [ ] **Step 1: Write failing tests in `internal/sandbox/sandbox_test.go`**

```go
package sandbox

import "testing"

func TestPathJailSymlinkEscapeAndSensitiveDenylist(t *testing.T) {
    // 1. Traversal ("../outside.txt") returns jail error.
    // 2. Symlink inside workspace pointing outside workspace (skip if OS lacks symlink privilege) returns jail error.
    // 3. Sensitive files (".env", ".env.local", "tls.key", "cert.pem", "db_credentials.json", "id_rsa") are denied.
    // 4. Normal file under CJK directory ("模块/说明.md") reads with 1-based line numbers and respects 250-line / 32KB cap.
}

func TestListGlobGrepRespectNoiseExclusions(t *testing.T) {
    // Verify .git/, node_modules/, vendor/ are skipped; grep_search enforces maxMatches and returns matches with file:line.
}

func TestGitToolsInRepoAndNonGitAndUnbornHead(t *testing.T) {
    // 1. Non-git temp dir: GitStatus and GitDiff return GitResult{Available: false, Message: "..."} with err == nil (no crash).
    // 2. Fresh `git init` with 0 commits: GitDiff("HEAD", nil) returns Available: false / unborn-HEAD message with err == nil.
    // 3. Real commit + unstaged edit: GitStatus lists modified file; GitDiff("uncommitted", nil) includes diff hunk; GitLog & GitShow succeed.
}

func TestRunVerifyCommandAllowlistUnavailableAndTimeoutKill(t *testing.T) {
    // 1. Unknown commandID -> Status == "unavailable" (never executes shell).
    // 2. Missing executable binary -> Status == "unavailable" with clear reason.
    // 3. Valid command (e.g., `go version`) -> Status == "executed", ExitCode == 0, non-empty Output.
    // 4. Long-running command with timeout_seconds=1 -> Status == "timeout" within ~3s and child process tree is killed cleanly.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/sandbox/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `fs.go`, `git.go`, `exec.go`, `proc_windows.go`, `proc_other.go`**

- `fs.go`: Resolve `workspacePath` with `filepath.EvalSymlinks`; check every target path via `filepath.Rel(root, resolved)` rejecting `..` prefix or absolute escape; default denylist matching basename/path globs for `.env`, `.env.*`, `*.pem`, `*.key`, `*secret*`, `*credentials*`, `id_rsa*`; `read_file` caps at 250 lines and 32 KB with pagination hint `[truncated: pass start_line=N end_line=M]`; `list_dir`/`glob_files`/`grep_search` skip `.git`, `node_modules`, `vendor` and honor basic `.gitignore` directory entries.
- `git.go`: Execute `git` with `-C <workspacePath>` and strictly read-only subcommands (`status --porcelain=v1`, `diff`, `log`, `show`); detect non-git / unborn HEAD stderr cleanly and return `GitResult{Available: false, Message: ...}` without fatal error; cap diff output at 32 KB with path-filtering hint.
- `exec.go` + `proc_windows.go` + `proc_other.go`: Look up `commandID` strictly in `s.trustedCmds` (default timeout `120`s); run direct `exec.CommandContext(ctx, argv[0], argv[1:]...)` with `Dir = workspacePath`; on Windows attach child to a Job Object (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`) via `syscall.NewLazyDLL("kernel32.dll")` and fall back to `taskkill /T /F /PID` on cancel/timeout; detect `exec.ErrNotFound` / `os.ErrNotExist` and return `Status: "unavailable"`; truncate combined output > 32 KB keeping head (16 KB) + `...[truncated]...` + tail (16 KB).
- `ExecuteTool`: Dispatches `read_file`, `list_dir`, `glob_files`, `grep_search`, `git_status`, `git_diff`, `git_log`, `git_show`, `run_verify_command` and reports workspace-relative paths inspected (for `read_file` and paths present in `git_diff` output) so `gate` can enforce Rule 1.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/sandbox/... -v`
Expected: PASS (all 4 tests pass, including timeout process cleanup).

- [ ] **Step 5: Commit**

```bash
git add internal/sandbox
git commit -m "feat: add read-only workspace/git sandbox and trusted command runner with Windows job cleanup"
```

---

### Task 3: Atomic Session Store, Inline Artifact Diffing & Cancel Markers

**Files:**
- Create: `internal/session/store.go`
- Test: `internal/session/store_test.go`

**Interfaces:**
- Consumes: `types.Session`, `types.InlineArtifactRev`, `types.JobStatus`.
- Produces:
  - `DefaultSessionsDir() string`
  - `type Store struct` created via `NewStore(dir string) (*Store, error)`
  - `func (s *Store) Save(sess *types.Session) error` (atomic write temp file + rename; mutex-serialized per audit ID)
  - `func (s *Store) Load(auditID string) (*types.Session, error)` (reconciles stale in-flight PID → `JobInterrupted` when `OwnerPID != currentPID` and PID is dead)
  - `func (s *Store) WriteCancelMarker(auditID string) error`
  - `func (s *Store) IsCancelRequested(auditID string) bool`
  - `func (s *Store) ClearCancelMarker(auditID string) error`
  - `func ComputeInlineRev(round int, prevText, newText string) types.InlineArtifactRev` (SHA-256 hex digest, `Changed bool`, unified line diff summary)

- [ ] **Step 1: Write failing tests in `internal/session/store_test.go`**

```go
package session

import "testing"

func TestAtomicSaveLoadAndConcurrentSafety(t *testing.T) {
    // Save session, reload and verify fields round-trip; run 10 concurrent Save/Load goroutines verifying valid JSON (no partial writes).
}

func TestStalePIDMarksInFlightSessionInterrupted(t *testing.T) {
    // Persist a session with Status=JobRunning and dead OwnerPID=999999999 plus completed Round 1.
    // Load() returns Status=JobInterrupted while preserving Round 1 intact.
}

func TestCancelMarkerLifecycle(t *testing.T) {
    // Initially false -> WriteCancelMarker -> IsCancelRequested true -> ClearCancelMarker -> false.
}

func TestComputeInlineRevHashAndDiff(t *testing.T) {
    // Identical text -> Changed == false, same SHA-256.
    // Modified text -> Changed == true, different SHA-256, non-empty diff containing removed/added lines.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/session/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/session/store.go`**

- Validate `auditID` matches `^[a-zA-Z0-9_-]+$` (prevents path traversal in session filename).
- Atomic `Save`: marshal indented JSON, write to `<id>.json.tmp.<rand>` in same directory, `Sync()`, close, then `os.Rename` (on Windows remove target or rename cleanly under per-ID mutex).
- Stale PID check in `Load`: when `sess.Status == types.JobRunning` and `sess.OwnerPID != os.Getpid()`, probe process liveness (`procAlive(pid)` via `OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` on Windows / `kill(pid, 0)` on Unix); if dead, transition `Status` to `JobInterrupted`.
- `ComputeInlineRev`: SHA-256 hex of UTF-8 text; simple deterministic line diff when `prevText != ""` and hashes differ.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/session/... -v`
Expected: PASS (all 4 tests green).

- [ ] **Step 5: Commit**

```bash
git add internal/session
git commit -m "feat: add atomic session store, inline artifact diffing, and cancel markers"
```

---

### Task 4: Prompt Templates & Tolerant `RoundResult` Parser

**Files:**
- Create: `internal/prompts/templates.go`
- Create: `internal/prompts/parser.go`
- Test: `internal/prompts/prompts_test.go`

**Interfaces:**
- Consumes: `types.AuditType`, `types.RoundResult`, `types.StartAuditRequest`, `types.ReverifyRequest`, `types.Finding`, `types.InlineArtifactRev`.
- Produces:
  - `type Builder struct` created via `NewBuilder(overrideDir string) *Builder`
  - `func (b *Builder) SystemPrompt(auditType types.AuditType, allowlistedCommands []string) string`
  - `func (b *Builder) InitialUserPrompt(req types.StartAuditRequest) string`
  - `func (b *Builder) ReverifyUserPrompt(req types.ReverifyRequest, priorFindings []types.Finding, inlineRev *types.InlineArtifactRev, coldStart bool) string`
  - `func (b *Builder) WrapUpPrompt(turnsRemaining int) string`
  - `func (b *Builder) Rule1RejectionPrompt(unverifiedIDs []string) string`
  - `func ParseRoundResult(raw string) (*types.RoundResult, error)`

- [ ] **Step 1: Write failing tests in `internal/prompts/prompts_test.go`**

```go
package prompts

import "testing"

func TestSystemPromptPerAuditTypeAndExternalOverride(t *testing.T) {
    // 1. code_delivery mentions Stage 1 plan compliance, Stage 2 code+test integrity, Stage 3 dynamic project invariants (no hardcoded business domain list), and lists allowlisted command IDs.
    // 2. design_or_plan instructs checking codebase reality and does NOT demand test execution.
    // 3. general_artifact instructs evidence-grounded 3-stage document audit.
    // 4. Putting "code_delivery.md" in overrideDir replaces embedded default for code_delivery only.
}

func TestParseRoundResultVariants(t *testing.T) {
    // 1. Clean raw JSON parses into RoundResult.
    // 2. Leading prose + ```json ... ``` fenced block + trailing prose parses cleanly.
    // 3. Invalid verdict enum ("MAYBE") or missing derived_invariants/findings structure returns validation error.
    // 4. Non-JSON prose returns error.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/prompts/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/prompts/templates.go` and `internal/prompts/parser.go`**

- `templates.go`: Embed concise, strict adversarial prompts covering all 3 `AuditType`s, anti-bias framing ("focus_paths are starting hints only; inspect callers/tests/docs independently"), explicit JSON output contract matching `types.RoundResult`, re-verification anti-sycophancy mandate ("never accept host prose without re-reading disk files or inspecting the new artifact diff"), wrap-up nudge, and Rule 1 rejection prompt. If `overrideDir` contains `<audit_type>.md`, load it instead of the embedded default.
- `parser.go`: Extract JSON from raw text, ```` ```json ```` / ```` ``` ```` blocks, or outermost balanced `{...}` object; unmarshal into `types.RoundResult`; validate `verdict`, `stage1_plan_checks`, `findings` statuses/severities, and normalize default slices to empty (non-nil).

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/prompts/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/prompts
git commit -m "feat: add 3-stage prompt templates with overrides and tolerant RoundResult JSON parser"
```

---

### Task 5: Deterministic Verdict Gate & Multi-Model Correlation Synthesizer

**Files:**
- Create: `internal/gate/gate.go`
- Create: `internal/gate/synth.go`
- Test: `internal/gate/gate_test.go`

**Interfaces:**
- Consumes: `types.AuditType`, `types.RoundResult`, `types.Finding`, `types.HostCommandOutput`, `types.InlineArtifactRev`, `types.SynthesizedReport`, `types.Verdict`.
- Produces:
  - `type EvalInput struct` (`AuditType`, `SubstantiveRound int`, `MaxRounds int`, `PriorFindings []types.Finding`, `PriorRequestedCommands []string`, `HostCommandOutputs []types.HostCommandOutput`, `FilesInspectedThisRound []string`, `InlineRev *types.InlineArtifactRev`, `Result *types.RoundResult`)
  - `type EvalOutput struct` (`Result *types.RoundResult`, `NeedsRule1Retry bool`, `UnverifiedFindingIDs []string`, `ConsumesSubstantiveRound bool`, `GateNotes []string`)
  - `func EvaluateRound(in EvalInput) EvalOutput`
  - `func SynthesizeMultiModel(perModel map[string]*types.RoundResult, modelOrder []string, failedModels map[string]string) types.SynthesizedReport`

- [ ] **Step 1: Write failing tests in `internal/gate/gate_test.go`**

```go
package gate

import "testing"

func TestRule1FreshReadAndInlineHashEnforcement(t *testing.T) {
    // 1. Reverify closes repo finding F-001 (location "internal/auth.go:42") as FIXED without reading "internal/auth.go" -> NeedsRule1Retry == true, UnverifiedFindingIDs == ["F-001"].
    // 2. Same for WITHDRAWN -> NeedsRule1Retry == true.
    // 3. Reverify reads "internal/auth.go" -> NeedsRule1Retry == false.
    // 4. Inline finding ("inline:section-2") closed as FIXED with unchanged inline hash -> NeedsRule1Retry == true; with changed hash -> false.
}

func TestRule2HardPassPreconditionsAndStrictHostEvidence(t *testing.T) {
    // 1. Model returns PASS while Stage1 has PARTIAL -> downgraded to FAIL.
    // 2. Model returns PASS while HIGH finding is DISPUTED -> downgraded to FAIL.
    // 3. code_delivery: test_integrity_status == CHEATING -> downgraded to FAIL.
    // 4. code_delivery: verifier-executed command exit_code=1 -> downgraded to FAIL.
    // 5. code_delivery: host_command_outputs has exit_code=1 -> downgraded to FAIL.
    // 6. code_delivery: clean code + requested_host_commands=["go test ./..."] -> downgraded to NEEDS_HOST_EVIDENCE, ConsumesSubstantiveRound == false.
    // 7. code_delivery reverify: host submits "go  test  ./..." (whitespace variant) with exit_code=0 -> matches requested command, PASS allowed.
    // 8. code_delivery reverify: host omits one of two PriorRequestedCommands -> blocked at NEEDS_HOST_EVIDENCE.
    // 9. design_or_plan: ignores test_integrity_status/commands and allows PASS when Stage1/findings clean.
}

func TestRule3MaxRoundsAndEarlyEscalate(t *testing.T) {
    // 1. SubstantiveRound == MaxRounds (3) with OPEN HIGH finding -> Verdict == ESCALATE.
    // 2. Model emits ESCALATE on Round 1 -> preserved as ESCALATE immediately.
}

func TestSynthesizeMultiModelCorrelationAndUnanimousGate(t *testing.T) {
    // 1. Model A flags auth.go:40-45 (HIGH) and Model B flags auth.go:42 (CRITICAL) -> correlated into Consensus group C-001; Model B's unique cache.go:10 preserved in SingleModelCatches.
    // 2. Model A PASS + Model B FAIL -> DirectDisagreements populated, AggregateVerdict == FAIL.
    // 3. Model A PASS + Model B NEEDS_HOST_EVIDENCE -> AggregateVerdict == NEEDS_HOST_EVIDENCE.
    // 4. All PASS -> AggregateVerdict == PASS; any unrecoverable failed model -> AggregateVerdict == ESCALATE.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/gate/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/gate/gate.go` and `internal/gate/synth.go`**

- `gate.go`:
  - Normalize file paths and command strings (`strings.Join(strings.Fields(cmd), " ")`) for deterministic matching.
  - Rule 1: Compare `PriorFindings` transitioned to `FIXED` or `WITHDRAWN`; for repo paths verify path appears in `FilesInspectedThisRound`; for `inline:*` locations verify `InlineRev != nil && InlineRev.Changed`.
  - Rule 2: Enforce every spec precondition in order; distinguish `FAIL` (defects, cheating, non-zero verifier/host commands) vs `NEEDS_HOST_EVIDENCE` (no blocking defects, but `requested_host_commands` non-empty or a `PriorRequestedCommands` entry missing from `HostCommandOutputs`); set `ConsumesSubstantiveRound = (verdict != VerdictNeedsHostEvidence)`.
  - Rule 3: Escalate when `SubstantiveRound >= MaxRounds` and any blocking finding/stage1 item remains unresolved; preserve early model `ESCALATE`.
- `synth.go`: Namespace findings `<alias>:<id>` if not already namespaced; group across ≥2 distinct models where normalized file path matches and line ranges overlap (within ±5 lines) into `C-001`, `C-002`, ...; keep every ungrouped finding in `SingleModelCatches`; record `DirectDisagreements` when models disagree on verdict; compute unanimous aggregate verdict (`ESCALATE` > `FAIL` > `NEEDS_HOST_EVIDENCE` > `PASS`).

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/gate/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/gate
git commit -m "feat: add deterministic verdict gate rules and multi-model correlation synthesizer"
```

---

### Task 6: Pluggable `ReviewerEngine` & `MagpieAPIEngine`

**Files:**
- Create: `internal/engine/engine.go`
- Create: `internal/engine/magpie.go`
- Test: `internal/engine/magpie_test.go`

**Interfaces:**
- Consumes: `types.*`, `config.Config`, `sandbox.Sandbox`, `prompts.Builder`, `prompts.ParseRoundResult`, `gate.EvaluateRound`.
- Produces:
  - `type ProgressCallback func(snap types.ProgressSnapshot)`
  - `type EngineHealth struct { Reachable bool; AvailableModels []string; Error string }`
  - `type RoundRequest struct` (`AuditID`, `AuditType`, `Target types.ModelConfig`, `FallbackTargets []types.ModelConfig`, `AllowFailover bool`, `Sandbox *sandbox.Sandbox`, `SystemPrompt`, `UserPrompt string`, `PriorTranscript []byte`, `PriorDialect string`, `ColdStart bool`, `MaxTurns int`, `SubstantiveRound int`, `MaxRounds int`, `PriorFindings []types.Finding`, `PriorRequestedCommands []string`, `HostCommandOutputs []types.HostCommandOutput`, `InlineRev *types.InlineArtifactRev`, `IsCancelled func() bool`)
  - `type RoundOutcome struct` (`Eval gate.EvalOutput`, `UsedModel types.ModelConfig`, `Transcript []byte`, `Dialect string`, `TurnsUsed int`, `ToolCalls []types.ToolCallRecord`)
  - `type ReviewerEngine interface { Kind() string; Health(ctx context.Context) EngineHealth; RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) }`
  - `type Registry struct` (`Register(ReviewerEngine)`, `Get(kind string) (ReviewerEngine, error)`)
  - `func NewMagpieAPIEngine(cfg config.MagpieConfig, promptBuilder *prompts.Builder) *MagpieAPIEngine`

- [ ] **Step 1: Write failing tests in `internal/engine/magpie_test.go`**

```go
package engine

import "testing"

func TestMagpieOpenAIChatToolLoopAndEmptyArgsTolerance(t *testing.T) {
    // httptest.Server mocking /v1/chat/completions:
    // Turn 1 returns tool_call "git_status" with arguments "" (empty string — Magpie quirk) and "read_file" on a real temp file.
    // Turn 2 returns fenced ```json RoundResult PASS.
    // Verify stream == false on wire, "" normalized to "{}", file read recorded in ToolCalls, final verdict PASS.
}

func TestMagpieMalformedToolJSONRetryAndRule1CorrectiveTurn(t *testing.T) {
    // 1. Mock returns invalid JSON "{bad" in tool call -> engine sends corrective tool error up to 2 times -> model recovers and succeeds.
    // 2. Reverify round: Turn 1 tries to close F-001 as FIXED without calling read_file -> gate returns NeedsRule1Retry -> engine injects Rule1RejectionPrompt -> Turn 2 calls read_file -> Turn 3 returns PASS.
}

func TestMagpieWrapUpNudgeAtMaxTurnsMinus2(t *testing.T) {
    // Set MaxTurns=4; mock keeps requesting tool calls on turns 1-2; verify Turn 3 receives wrap-up nudge and produces RoundResult.
}

func TestMagpieAnthropicMessagesDialect(t *testing.T) {
    // Target with APIFormat="anthropic_messages" hits /v1/messages with x-api-key + anthropic-version headers, executes tool_use -> tool_result, returns RoundResult.
}

func TestMagpieFailoverAutoVsExplicitAndColdRestart(t *testing.T) {
    // 1. AllowFailover=true: primary returns HTTP 429 -> falls over to FallbackTargets[0], discards prior dialect transcript (cold restart), succeeds.
    // 2. AllowFailover=false (explicit pinned model): primary returns HTTP 429 -> returns error without calling fallback.
}

func TestMagpieHealthProbeModelsEndpoint(t *testing.T) {
    // Mock GET /v1/models -> Health() returns Reachable=true and model ID list.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/engine/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/engine/engine.go` and `internal/engine/magpie.go`**

- `engine.go`: Define `ReviewerEngine` interface, `Registry`, `RoundRequest`, `RoundOutcome`, `EngineHealth`.
- `magpie.go`:
  - `Health`: `GET <base_url>/models` with `Authorization: Bearer <api_key>`, parses OpenAI `{data: [{id: ...}]}` list.
  - `RunRound`:
    - Build tool definitions for the 9 sandbox tools (`read_file`, `list_dir`, `glob_files`, `grep_search`, `git_status`, `git_diff`, `git_log`, `git_show`, plus `run_verify_command` only when workspace has trusted commands or to report availability cleanly).
    - Support both `openai_chat` (`POST /v1/chat/completions`, `stream: false`, optional `reasoning_effort`) and `anthropic_messages` (`POST /v1/messages`, `stream: false`, `max_tokens: 8192`).
    - Resume `PriorTranscript` only if `!req.ColdStart && req.PriorDialect == target.APIFormat && len(req.PriorTranscript) > 0`; otherwise start fresh cold messages.
    - Loop up to `MaxTurns`: check `ctx.Err()` & `req.IsCancelled()` before every HTTP call and tool execution; emit `onProgress` after each turn/tool call; normalize `""` tool arguments to `"{}"`; on malformed JSON arguments, send corrective tool result message (up to 2 retries); at `turn == MaxTurns-2`, append `promptBuilder.WrapUpPrompt(2)`.
    - Parse final assistant response via `prompts.ParseRoundResult` (if unparseable, send 1 corrective JSON-format prompt before failing).
    - Run `gate.EvaluateRound`; if `NeedsRule1Retry` (once per round), inject `promptBuilder.Rule1RejectionPrompt` and continue loop so reviewer must inspect disk/diff before closing findings.
    - Failover wrapper: on HTTP `429`/`403`/5xx, if `req.AllowFailover` try next `FallbackTargets` entry with a cold restart (`ColdStart: true`, empty transcript); if `!req.AllowFailover`, return error immediately.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/engine/... -v`
Expected: PASS (all 6 tests green).

- [ ] **Step 5: Commit**

```bash
git add internal/engine
git commit -m "feat: add pluggable ReviewerEngine interface and MagpieAPIEngine with cross-protocol resilience"
```

---

### Task 7: Async Audit Orchestrator & Multi-Model Runner

**Files:**
- Create: `internal/orchestrator/orchestrator.go`
- Test: `internal/orchestrator/orchestrator_test.go`

**Interfaces:**
- Consumes: `types.*`, `config.*`, `sandbox.New`, `session.Store`, `prompts.Builder`, `engine.Registry`, `gate.SynthesizeMultiModel`.
- Produces:
  - `type Service struct` created via `New(cfg *config.Config, store *session.Store, engines *engine.Registry, prompts *prompts.Builder) *Service`
  - `func (s *Service) StartAudit(ctx context.Context, req types.StartAuditRequest, hostClientName string, onProgress engine.ProgressCallback) (*types.AuditResponse, error)`
  - `func (s *Service) GetStatus(ctx context.Context, auditID string, waitSeconds int, onProgress engine.ProgressCallback) (*types.AuditResponse, error)`
  - `func (s *Service) Reverify(ctx context.Context, req types.ReverifyRequest, onProgress engine.ProgressCallback) (*types.AuditResponse, error)`
  - `func (s *Service) Cancel(auditID string) (*types.AuditResponse, error)`
  - `func (s *Service) ListModels(ctx context.Context, explicitCaller, hostClientName string) (*types.ModelsResponse, error)`

- [ ] **Step 1: Write failing tests in `internal/orchestrator/orchestrator_test.go`**

```go
package orchestrator

import "testing"

func TestHybridSyncWaitReturnsRunningThenCompletedOnPoll(t *testing.T) {
    // Fake ReviewerEngine sleeps 300ms then returns PASS.
    // StartAudit with wait_seconds=0 returns immediately with status="running" + audit_id.
    // GetStatus(audit_id, wait_seconds=5) blocks until done and returns status="completed" + Verdict="PASS".
}

func TestMultiModelConcurrentExecutionAndFailingOnlyReverify(t *testing.T) {
    // 2 models (claude-opus PASS, codex-gpt FAIL on Round 1).
    // 1. Round 1 runs both concurrently; aggregate verdict is FAIL.
    // 2. Reverify with default reverify_scope="failing_only" -> ONLY codex-gpt is invoked (claude-opus call count stays 1); codex-gpt PASSes -> aggregate PASS.
    // 3. Separate audit: Reverify with reverify_scope="all" -> BOTH models are invoked on Round 2.
}

func TestReverifyRejectsRunningAuditAndHandlesInterruptedSession(t *testing.T) {
    // 1. Calling Reverify while audit is still JobRunning returns conflict error without corrupting session.
    // 2. Calling StartAudit/GetStatus/Reverify after simulated restart (new Service over same Store) loads persisted completed rounds cleanly and can run Round 2.
}

func TestCancelStopsInFlightEngineCleanly(t *testing.T) {
    // Fake engine blocks on ctx.Done(); Cancel(auditID) cancels context, writes cancel marker, and status becomes JobCancelled.
}

func TestNeedsHostEvidenceDoesNotConsumeMaxRounds(t *testing.T) {
    // Round 1 returns NEEDS_HOST_EVIDENCE -> SubstantiveRound stays 0 -> Reverify with host_command_outputs runs as SubstantiveRound 1.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/orchestrator/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/orchestrator/orchestrator.go`**

- Maintain `mu sync.Mutex` + `active map[string]*activeJob` (holding `cancel context.CancelFunc`, `done chan struct{}`, live `ProgressSnapshot`, subscriber list for `onProgress`).
- `StartAudit`: detect host family (`config.DetectHostFamily`), resolve selected reviewers (`config.SelectReviewers`), resolve trusted workspace commands (`config.ResolveTrustedCommands`), create `sandbox.New`, initialize & persist `types.Session` (`OwnerPID: os.Getpid()`, `Status: JobRunning`), launch background goroutine running all selected models concurrently (each via its `ReviewerEngine`), wait up to `waitSeconds` (clamped `0..50`, default from `cfg.Defaults.WaitSeconds`) for `done` or `ctx.Done()`.
- When all model goroutines finish a round: synthesize multi-model report if `len > 1`, update `Session` (`SubstantiveRound` incremented only if aggregate verdict != `NEEDS_HOST_EVIDENCE`), persist atomically via `store.Save`, close `done`.
- `Reverify`: guard against overlapping run on `auditID`; compute `InlineArtifactRev` if `artifact_text` supplied (or update `artifact_paths`); select subset of reviewers per `reverify_scope` (`failing_only` keeps previously `PASS`ed models' `RoundResult` intact; `all` re-runs everyone); preserve `PriorFindings`, `PriorRequestedCommands`, and per-model transcripts (unless `cold_start: true`); run asynchronously with `wait_seconds`.
- `Cancel`: cancel active job context if in-process, write `.cancel` marker via `store.WriteCancelMarker`, mark dead/orphaned running sessions `JobCancelled` immediately.
- `ListModels`: detect host family, query registered engine health (`/v1/models`), return configured models annotated with `eligible` / `excluded_same_family` / `present_in_magpie`.

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/orchestrator/... -v`
Expected: PASS (all 5 tests green).

- [ ] **Step 5: Commit**

```bash
git add internal/orchestrator
git commit -m "feat: add async hybrid-polling orchestrator with multi-model fan-out and failing_only reverify"
```

---

### Task 8: Stdio MCP Server (JSON-RPC 2.0)

**Files:**
- Create: `internal/mcp/server.go`
- Test: `internal/mcp/server_test.go`

**Interfaces:**
- Consumes: `orchestrator.Service`, `types.*`.
- Produces:
  - `type Server struct` created via `NewServer(svc *orchestrator.Service, version string) *Server`
  - `func (s *Server) Serve(ctx context.Context, r io.Reader, w io.Writer) error` (newline-delimited JSON-RPC 2.0 over stdio; thread-safe writer mutex; captures `clientInfo.name` on `initialize`; supports `notifications/initialized`, `ping`, `tools/list`, `tools/call`, and emits `notifications/progress` when `_meta.progressToken` is present)

- [ ] **Step 1: Write failing tests in `internal/mcp/server_test.go`**

```go
package mcp

import "testing"

func TestMCPInitializeToolsListAndProgressNotifications(t *testing.T) {
    // Pipe JSON-RPC requests into Server.Serve:
    // 1. initialize with clientInfo.name="antigravity-desktop" -> returns protocolVersion, serverInfo, tools capability.
    // 2. tools/list -> returns exact 5 tools: verify_start, verify_status, verify_reverify, verify_cancel, verify_models with JSON schemas.
    // 3. tools/call verify_models -> detects host_family="google" from captured clientInfo.name.
    // 4. tools/call verify_start with _meta.progressToken="tok-1" against mock Magpie server -> emits notifications/progress and returns structured report JSON.
}

func TestMCPEndToEndDesignPlanAndCodeDeliveryOverStdio(t *testing.T) {
    // Spin up mock Magpie HTTP server + temp git repo.
    // 1. Call verify_start(audit_type="design_or_plan", artifact_text=...) -> FAIL -> call verify_reverify with revised artifact_text -> PASS.
    // 2. Call verify_start(audit_type="code_delivery", ...) -> NEEDS_HOST_EVIDENCE -> call verify_reverify with host_command_outputs -> PASS.
    // 3. Call verify_cancel on slow audit -> returns cancelled cleanly.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/mcp/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/mcp/server.go`**

- Use `bufio.Reader` (`ReadBytes('\n')`) instead of `bufio.Scanner` so arbitrarily large inline `artifact_text` / `host_command_outputs` JSON payloads never hit `bufio.MaxScanTokenSize` (64 KB)!
- Serialize all stdout writes with a `sync.Mutex` so concurrent `notifications/progress` messages never interleave with responses.
- Handle each `tools/call` in a goroutine (or cleanly track request contexts) so `verify_cancel` or `verify_status` can still be processed even if another call is waiting.
- Return tool responses as MCP `content: [{type: "text", text: <pretty JSON + concise markdown summary>}]` with `isError: true` on validation/runtime failures (never crashing the stdio loop).

- [ ] **Step 4: Run tests to verify pass**

Run: `go test ./internal/mcp/... -v`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add internal/mcp
git commit -m "feat: add JSON-RPC 2.0 Stdio MCP server with progress notifications and 5 verify tools"
```

---

### Task 9: CLI, Single Binary Entrypoint, Companion Skill & Desktop Setup Docs

**Files:**
- Create: `internal/cli/cli.go`
- Create: `cmd/crossverify/main.go`
- Create: `skills/crossverify/SKILL.md`
- Create: `docs/setup-desktop.md`
- Test: `internal/cli/cli_test.go`

**Interfaces:**
- Consumes: `config.*`, `session.*`, `prompts.*`, `engine.*`, `orchestrator.*`, `mcp.*`.
- Produces:
  - `func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int` (exit code)
  - Subcommands:
    - `crossverify mcp` (default when invoked with `mcp` or `--stdio`)
    - `crossverify audit --workspace <dir> --objective <text> [--type code_delivery|design_or_plan|general_artifact] [--plan <path>] [--artifact <path>] [--diff-base <ref>] [--models m1,m2] [--count N] [--caller-family <fam>] [--json]`
    - `crossverify reverify --id <audit_id> --response <text> [--artifact <path>] [--scope failing_only|all] [--cold-start] [--json]`
    - `crossverify status --id <audit_id> [--wait N] [--json]`
    - `crossverify cancel --id <audit_id>`
    - `crossverify doctor` (prints config path, Magpie reachability, configured models vs live `/v1/models`, detected host family, and any config issues)
    - `crossverify trust add <workspace_path>` (hashes and trusts workspace `.crossverify.yaml` in global config)

- [ ] **Step 1: Write failing tests in `internal/cli/cli_test.go`**

```go
package cli

import "testing"

func TestCLIDoctorTrustAndAuditReverifyFlow(t *testing.T) {
    // 1. `crossverify doctor` against mock Magpie HTTP server exits 0 and prints reachable status + matched model IDs.
    // 2. `crossverify trust add <temp_workspace>` hashes .crossverify.yaml and writes trusted entry into temp CROSSVERIFY_CONFIG.
    // 3. `crossverify audit --workspace ... --objective ... --caller-family google --json` runs end-to-end against mock Magpie and prints valid JSON with Verdict.
    // 4. `crossverify status --id <id> --json` reads persisted session JSON and exits 0.
    // 5. `crossverify cancel --id <id>` writes cancel marker cleanly and exits 0.
}
```

- [ ] **Step 2: Run tests to verify failure**

Run: `go test ./internal/cli/... -v`
Expected: FAIL with undefined package/symbols.

- [ ] **Step 3: Implement `internal/cli/cli.go`, `cmd/crossverify/main.go`, `skills/crossverify/SKILL.md`, and `docs/setup-desktop.md`**

- `internal/cli/cli.go` + `cmd/crossverify/main.go`: Wire all 7 subcommands using Go `flag.FlagSet` (zero extra CLI dependencies), create default starter `config.yaml` guidance on `doctor` if missing, handle SIGINT/SIGTERM cleanly.
- `skills/crossverify/SKILL.md`: Write portable cross-client Skill covering:
  - When to invoke `design_or_plan`, `code_delivery`, and `general_artifact` audits;
  - Neutral anti-bias handoff rules (pass file/plan pointers + concise objective, attach fresh `host_command_outputs` when tests already ran, never lobby the reviewer);
  - Polling `verify_status` while `status == "running"`;
  - Handling `NEEDS_HOST_EVIDENCE` (run requested commands verbatim and return raw outputs to `verify_reverify`), `FAIL` (fix code/artifact or submit concrete `file:line` rebuttal to `verify_reverify`), and `ESCALATE` (stop and present both sides to the user).
- `docs/setup-desktop.md`: Provide copy-paste JSON/CLI configs for **Antigravity Desktop** (`~/.gemini/config/mcp_config.json` with `CROSSVERIFY_HOST_FAMILY=google`), **Codex Desktop** (`magpie library mcp add` or Codex MCP config with `CROSSVERIFY_HOST_FAMILY=openai`), and **Claude Desktop** (`claude_desktop_config.json` with `CROSSVERIFY_HOST_FAMILY=anthropic`), plus `crossverify doctor` & `crossverify trust add` usage.

- [ ] **Step 4: Run full test suite & build Windows single binary**

Run: `go test ./... -race -v` and `go build -o bin/crossverify.exe ./cmd/crossverify` and `.\bin\crossverify.exe --help`
Expected: All tests PASS with `-race`, `bin/crossverify.exe` builds cleanly, `--help` prints all subcommands.

- [ ] **Step 5: Commit**

```bash
git add cmd internal/cli skills docs/setup-desktop.md
git commit -m "feat: add CLI subcommands, crossverify binary entrypoint, portable Skill, and Desktop setup guide"
```

---

## Final Verification Gate (Before Declaring Complete)

- Run `go vet ./...`
- Run `go test ./... -race -count=1`
- Run `go build -o bin/crossverify.exe ./cmd/crossverify`
- Verify `bin/crossverify.exe --help` and `bin/crossverify.exe doctor` execute cleanly on Windows.
