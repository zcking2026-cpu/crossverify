# `crossverify` Desktop Setup Guide (Windows, macOS & Linux)

**CrossVerify 10X** is a **Multi-Model Collaborative Engineering & Independent Software Verification Platform + Production-Grade AI Coding Security Gate** compiled into a single zero-dependency executable (`crossverify.exe` on Windows, `crossverify` on macOS/Linux) providing:
- **Stdio MCP Server** (`crossverify mcp`) for Antigravity, Codex, and Claude exposing **11 tools** (5 preserved core verification tools + 6 additive intelligence & collaboration tools: `verify_baseline`, `verify_findings`, `verify_discuss`, `verify_decide`, `verify_tasks`, `verify_project`);
- **Universal PreToolUse, Lifecycle & Git Gate Hooks** (`crossverify hook pre-tool --format <antigravity|codex|claude>` / `user-prompt` / `pre-invocation` / `post-tool` / `stop` / `install` / `git-pre-commit` / `git-pre-push`):
  - **Default `protected` mode** (when unconfigured and via `crossverify init`): feature-branch commits, merges, and non-protected pushes proceed freely, while `protected_branches` (default `["main", "master"]`) and `protected_ref_patterns` stay gated; unconditionally blocks agents from running operator-only commands (`crossverify approve`, `crossverify override`, `crossverify authorize`, `crossverify tasks approve|confirm|rollback`, `crossverify eval human attest`, `crossverify hook user-prompt|pre-invocation`, and write-granting `crossverify init` flags `--allow-writes`, `--allow-unconfined-tests`, `--workspace`).
  - **Optional `strict` / `legacy` modes**: set `git_policy.mode: strict` (or `CROSSVERIFY_HOOK_MODE=strict` / `CROSSVERIFY_STRICT_COMMIT_GATE=1`) to gate every `git commit` on every branch, or `git_policy.mode: legacy` to gate all `git push` operations plus direct `main`/`master` commits and merges.
  - **Human sign-off & verified emergency override**: humans can sign off on an audited `code_delivery` session interactively in a local terminal via `crossverify approve --id <audit_id> --reason "..."`, or issue a cryptographically bound, short-lived override token via `crossverify override --action <commit|push|merge> --reason "..."` after one-time workstation passphrase enrollment (`crossverify override init`). (`CROSSVERIFY_SKIP_HOOK=1` is removed and ignored.)
  - **Strict advisory isolation (`INV-1`):** Intelligence, collaboration, local auto-review, and task outputs (`verify_project`, `verify_baseline`, `verify_findings`, `verify_discuss`, `verify_decide`, `verify_tasks`, `crossverify review`) are strictly advisory and never unlock gated/protected-branch Git commit/push/merge operations.
- **Always-on Timing Rule** (`rules/AGENTS.md`) + **Portable Workflow Skill** (`skills/crossverify/SKILL.md`).

---

## 1. Build, Cutover & Rollback (Single Binary)

Install to an ASCII-only path (`~/.local/bin/crossverify.exe`) so Desktop apps never hit Unicode path or `PATH` issues.

### Fresh Install (Windows)
```powershell
go build -o bin/crossverify.exe ./cmd/crossverify
New-Item -ItemType Directory -Force "$HOME\.local\bin" | Out-Null
Copy-Item -Force bin/crossverify.exe "$HOME\.local\bin\crossverify.exe"
& "$HOME\.local\bin\crossverify.exe" version
```

### Fresh Install (macOS & Linux)
Install to `$HOME/.local/bin/crossverify` (config lives at `~/.config/crossverify/config.yaml`, sessions at `~/.config/crossverify/sessions/`, and workstation override auth at `~/.config/crossverify/override_auth.json`):
```sh
go build -o bin/crossverify ./cmd/crossverify
mkdir -p "$HOME/.local/bin"
cp bin/crossverify "$HOME/.local/bin/crossverify"
chmod +x "$HOME/.local/bin/crossverify"
"$HOME/.local/bin/crossverify" version
```

### Safe Windows Upgrade Cutover (All-Store Quiesced v2 Procedure)
1. Validate the newly built binary and run a **staging validation** against an isolated `CROSSVERIFY_SESSIONS_DIR` before touching any shared session store:
   ```powershell
   go vet ./...
   go test -race -count=1 ./...
   go build -o bin/crossverify.exe ./cmd/crossverify
   .\bin\crossverify.exe version
   .\bin\crossverify.exe doctor
   ```
   Optional staging check in an isolated directory (capture any existing production-store `$env:CROSSVERIFY_SESSIONS_DIR` and Step 2's inventory **before** applying any staging override, then scope the staging override in `try` / `finally` or a child `pwsh` process so the original value is restored):
   ```powershell
   $stageRepo = Join-Path $env:TEMP ("cv_stage_repo_" + [guid]::NewGuid().ToString("N"))
   $stageDir = Join-Path $env:TEMP ("cv_stage_sess_" + [guid]::NewGuid().ToString("N"))
   New-Item -ItemType Directory -Force $stageRepo, $stageDir | Out-Null
   $origSessDir = $env:CROSSVERIFY_SESSIONS_DIR
   try {
     $env:CROSSVERIFY_SESSIONS_DIR = $stageDir
     git -C $stageRepo init -b main -q; git -C $stageRepo config user.email t@e.com; git -C $stageRepo config user.name T
     [System.IO.File]::WriteAllText((Join-Path $stageRepo "app.go"), "package main`n", [System.Text.UTF8Encoding]::new($false))
     git -C $stageRepo add app.go; git -C $stageRepo commit -q -m init
     $stageHead = (git -C $stageRepo rev-parse HEAD).Trim()
     .\bin\crossverify.exe hook git-pre-commit $stageRepo
     if ($LASTEXITCODE -eq 0) { throw "Expected staging git-pre-commit deny on unreviewed repo" }
     "refs/heads/main $stageHead refs/heads/main 0000000000000000000000000000000000000000" | .\bin\crossverify.exe hook git-pre-push $stageRepo
     if ($LASTEXITCODE -eq 0) { throw "Expected staging git-pre-push deny on unreviewed SHA" }
   } finally {
     if ($null -ne $origSessDir) { $env:CROSSVERIFY_SESSIONS_DIR = $origSessDir } else { Remove-Item Env:CROSSVERIFY_SESSIONS_DIR -ErrorAction SilentlyContinue }
     Remove-Item -Recurse -Force $stageRepo, $stageDir -ErrorAction SilentlyContinue
   }
   ```
2. **Quiesce ALL desktop clients and session stores** (Antigravity, Codex, Claude Code) so unlocked v1.1.0 and file-locked v2 binaries **never** share a store concurrently. Inventory `%APPDATA%\crossverify\sessions\`, any shell `$env:CROSSVERIFY_SESSIONS_DIR`, and any `CROSSVERIFY_SESSIONS_DIR` overrides across desktop client MCP configs (`~/.gemini/config/plugins/crossverify/mcp_config.json`, `~/.gemini/antigravity/mcp_config.json`, `~/.codex/config.toml`, `~/.claude.json`), and confirm **zero** sessions currently have `"status": "running"`:
   ```powershell
   $dirs = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
   [void]$dirs.Add("$env:APPDATA\crossverify\sessions")
   if ($env:CROSSVERIFY_SESSIONS_DIR) { [void]$dirs.Add($env:CROSSVERIFY_SESSIONS_DIR) }
   # Automatically extract any client-only CROSSVERIFY_SESSIONS_DIR overrides from all desktop MCP configs:
   $clientCfgs = @(
     "$HOME\.gemini\config\plugins\crossverify\mcp_config.json",
     "$HOME\.gemini\antigravity\mcp_config.json",
     "$HOME\.codex\config.toml",
     "$HOME\.claude.json"
   )
   foreach ($cfg in $clientCfgs) {
     if (Test-Path $cfg) {
       $raw = Get-Content -Raw $cfg
       foreach ($m in [regex]::Matches($raw, '(?i)"?CROSSVERIFY_SESSIONS_DIR"?\s*[:=]\s*["'']([^"'']+)["'']')) {
         $p = $m.Groups[1].Value -replace '\\\\', '\'
         if ($p) { [void]$dirs.Add($p) }
       }
     }
   }
   foreach ($d in $dirs) {
     if (Test-Path $d) {
       Select-String -Path "$d\*.json" -Pattern '"status"\s*:\s*"running"'
     }
   }
   ```
   Stop all active MCP hosts/clients, verify zero running sessions remain, perform **action-specific override store cleanup** before restarting mixed or upgraded hooks (`override_auth.json` remains unchanged on `SchemaVersion: 1`, so `--rotate` and existing workstation passphrases work without re-enrollment; preserve eligible `v1 commit` records in `overrides/ovr_*.json` while revoking/purging any live legacy `v1` (`"schema_version": 1`) `push` or `merge` override records since v1 `push` lacked destination `remote_ref` and v1 `merge` lacked `target_branch`), then stage into the target directory, perform the guarded rename swap (Windows allows renaming a running `.exe` while locking in-place overwrites), and update **all** hook entry points (`pre-tool`, `git-pre-commit`, and `.git/hooks/pre-push` -> `git-pre-push`) together:
   ```powershell
   $bin = "$HOME\.local\bin\crossverify.exe"
   Copy-Item -Force -ErrorAction Stop bin/crossverify.exe "$bin.new"
   Move-Item -Force -ErrorAction Stop $bin "$bin.bak"
   try {
     Move-Item -Force -ErrorAction Stop "$bin.new" $bin
   } catch {
     Move-Item -Force -ErrorAction Stop "$bin.bak" $bin
     throw
   }
   ```
   **Mandatory Pre-Activation Step — Update Existing PreToolUse Launchers to Explicit `--format`:** BEFORE restarting or enabling any desktop client with the upgraded binary, update every existing `PreToolUse` hook launcher config to pass its host-specific `--format` flag explicitly (so the reply wire protocol is selected by trusted launcher config before reading stdin, ensuring fail-closed denials on unreadable, empty, truncated, or markerless malformed payloads always use the host's exact wire protocol):
   - Antigravity (`~/.gemini/config/plugins/crossverify/hooks.json`): `crossverify.exe hook pre-tool --format antigravity`
   - Codex (`~/.codex/hooks.json`): `crossverify.exe hook pre-tool --format codex`
   - Claude Code (`~/.claude/settings.json`): `crossverify.exe hook pre-tool --format claude`
   *(Alternatively, set `CROSSVERIFY_PRETOOL_FORMAT=antigravity|codex|claude` in the launcher environment if arguments cannot be customized. Do not leave production launchers on implicit `auto` mode.)*
3. Sync updated `rules/AGENTS.md` and `skills/crossverify/SKILL.md` to Antigravity, Codex, and Claude, restart active desktop MCP hosts, and run the **post-cutover smoke checklist** across **all** hook entry points (`pre-tool`, `git-pre-commit`, `git-pre-push`):
   - `& "$HOME\.local\bin\crossverify.exe" version` -> prints current version;
   - `& "$HOME\.local\bin\crossverify.exe" doctor` -> reports reachable Magpie gateway and configured reviewer models;
   - Call MCP `verify_models` from the restarted host -> confirms `magpie_reachable: true` and cross-family eligibility;
   - `& "$HOME\.local\bin\crossverify.exe" status --id <old_v1_audit_id>` -> confirms backward compatibility reading legacy v1.0/v1.1 sessions;
   - **Mandatory Post-Cutover Fail-Closed Protocol Smoke Check (Markerless Invalid Payloads):** pipe markerless invalid inputs (`""` and `"{bad"`) through the installed launcher for every configured client format and confirm fail-closed wire responses (`--format antigravity` -> stdout `"decision":"deny"` with exit `0`; `--format claude` and `--format codex` -> stderr denial reason with exit `2`):
     ```powershell
     $bin = "$HOME\.local\bin\crossverify.exe"
     foreach ($bad in @("", "{bad")) {
       $agOut = ($bad | & $bin hook pre-tool --format antigravity) | Out-String
       if ($LASTEXITCODE -ne 0 -or $agOut -notmatch '"decision":"deny"') {
         throw "Expected Antigravity JSON deny (exit 0) for invalid input '$bad', got exit=$LASTEXITCODE out=$agOut"
       }
       foreach ($fmt in @("claude", "codex")) {
         $errText = ($bad | & $bin hook pre-tool --format $fmt 2>&1) | Out-String
         if ($LASTEXITCODE -ne 2 -or $errText -notmatch 'CrossVerify') {
           throw "Expected $fmt stderr deny (exit 2) for invalid input '$bad', got exit=$LASTEXITCODE out=$errText"
         }
       }
     }
     Write-Host "Fail-closed PreToolUse wire-protocol smoke checks passed for antigravity, claude, and codex."
     ```
   - Verify v2 `Authorizer` isolation across `hook pre-tool`, `hook git-pre-commit`, and `hook git-pre-push` (`option_selection`-only `PASS` and unreviewed SHAs MUST be **denied**, while native v2 `code_delivery` `PASS` with `pass_binding` MUST be **allowed**):
     ```powershell
     $tmpRepo = Join-Path $env:TEMP ("cv_smoke_" + [guid]::NewGuid().ToString("N"))
     $tmpSess = Join-Path $env:TEMP ("cv_sess_" + [guid]::NewGuid().ToString("N"))
     $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
     New-Item -ItemType Directory -Force $tmpRepo, $tmpSess | Out-Null
     $origSessDir = $env:CROSSVERIFY_SESSIONS_DIR
     try {
       git -C $tmpRepo init -b main -q; git -C $tmpRepo config user.email t@e.com; git -C $tmpRepo config user.name T
       [System.IO.File]::WriteAllText((Join-Path $tmpRepo "app.go"), "package main`n", $utf8NoBom)
       git -C $tmpRepo add app.go; git -C $tmpRepo commit -q -m init
       $head = (git -C $tmpRepo rev-parse HEAD).Trim()
       $tree = (git -C $tmpRepo rev-parse "HEAD^{tree}").Trim()
       $now = (Get-Date).ToUniversalTime().ToString("o")
       $optJson = @{ schema_version=2; audit_id="aud_opt"; status="completed"; audit_type="option_selection"; workspace_path=$tmpRepo; latest_verdict="PASS"; updated_at=$now; reviewers=@{} } | ConvertTo-Json -Compress
       [System.IO.File]::WriteAllText((Join-Path $tmpSess "aud_opt.json"), $optJson, $utf8NoBom)
       $payload = @{ hookEventName="PreToolUse"; cwd=$tmpRepo; toolCall=@{ name="run_command"; args=@{ CommandLine='git commit -m "smoke"' } } } | ConvertTo-Json -Depth 5 -Compress
       $env:CROSSVERIFY_SESSIONS_DIR = $tmpSess
       $denyOut = $payload | & "$HOME\.local\bin\crossverify.exe" hook pre-tool --format antigravity
       if ($denyOut -notmatch '"decision":"deny"') { throw "Expected deny for option_selection-only PASS, got: $denyOut" }
       & "$HOME\.local\bin\crossverify.exe" hook git-pre-commit $tmpRepo
       if ($LASTEXITCODE -eq 0) { throw "Expected git-pre-commit deny for option_selection-only PASS" }
       $pushLine = "refs/heads/main $head refs/heads/main 0000000000000000000000000000000000000000"
       $pushLine | & "$HOME\.local\bin\crossverify.exe" hook git-pre-push $tmpRepo
       if ($LASTEXITCODE -eq 0) { throw "Expected git-pre-push deny for unreviewed SHA" }
       $codeJson = @{
         schema_version=2; audit_id="aud_code"; status="completed"; audit_type="code_delivery"; workspace_path=$tmpRepo; latest_verdict="PASS";
         pass_binding=@{ policy_version="v2.0"; evidence_digest="smoke_digest"; head_sha=$head; tree_sha=$tree; file_hashes_tracked=$true; deleted_files_tracked=$true; bound_at=$now };
         verified_head_sha=$head; verified_tree_sha=$tree; verified_file_hashes_tracked=$true; verified_file_hashes=@{}; verified_deleted_files_tracked=$true; verified_deleted_files=@(); updated_at=$now; reviewers=@{}
       } | ConvertTo-Json -Depth 5 -Compress
       [System.IO.File]::WriteAllText((Join-Path $tmpSess "aud_code.json"), $codeJson, $utf8NoBom)
       $allowOut = $payload | & "$HOME\.local\bin\crossverify.exe" hook pre-tool --format antigravity
       if ($allowOut -notmatch '"decision":"allow"') { throw "Expected allow for code_delivery v2 PASS, got: $allowOut" }
       & "$HOME\.local\bin\crossverify.exe" hook git-pre-commit $tmpRepo
       if ($LASTEXITCODE -ne 0) { throw "Expected git-pre-commit allow for code_delivery v2 PASS" }
       $pushLine | & "$HOME\.local\bin\crossverify.exe" hook git-pre-push $tmpRepo
       if ($LASTEXITCODE -ne 0) { throw "Expected git-pre-push allow for code_delivery v2 PASS" }
       Write-Host "Smoke assertions passed across pre-tool, git-pre-commit, and git-pre-push."
     } finally {
       if ($null -ne $origSessDir) { $env:CROSSVERIFY_SESSIONS_DIR = $origSessDir } else { Remove-Item Env:CROSSVERIFY_SESSIONS_DIR -ErrorAction SilentlyContinue }
       Remove-Item -Recurse -Force $tmpRepo, $tmpSess -ErrorAction SilentlyContinue
     }
     ```

> **Note on custom `CROSSVERIFY_SESSIONS_DIR`:** If you customize the session store via `CROSSVERIFY_SESSIONS_DIR`, keep the exact same path configured consistently across the MCP server `env`, PreToolUse/Git hook environment (`pre-tool`, `git-pre-commit`, `git-pre-push`), and any local terminal running `crossverify approve` or `crossverify override`. Otherwise hooks and `approve`/`override` will inspect a different directory than the MCP server. (Note: `override_auth.json` is ALWAYS read from your OS user profile directory — `<UserProfile>\AppData\Roaming\crossverify\override_auth.json` on Windows, `~/.config/crossverify/override_auth.json` on macOS/Linux — ignoring environment overrides; on Windows CrossVerify derives `<UserProfile>` from the OS account profile / SID registry lookup rather than `%APPDATA%` or `%USERPROFILE%` so environment tampering cannot redirect credential lookup.)

> **Note on Override Schema v1/v2 Compatibility:** `override_auth.json` stays unchanged at `SchemaVersion: 1` (`CurrentOverrideAuthSchemaVersion = 1`) across v1 and v2 binaries (`--rotate` and passphrase checks require zero migration). Issued `overrides/ovr_*.json` records use `SchemaVersion: 2` (`CurrentOverrideRecordSchemaVersion = 2`) to bind `remote_ref` on `push` and `target_branch` on `merge`. The v2 enforcer accepts v1 `commit` overrides unchanged, restricts v1 `push` overrides to provably same-ref non-empty `Ref == RemoteRef`, and rejects v1 `merge` overrides (`DenialOverrideInvalid`, reissue required), while old v1 hooks fail closed (`SchemaVersion != 1`) on newly minted v2 records.

### Rollback (v2 Pairing Rules & Continuous Hook Enforcement)
Never mix an unlocked v1.1.0 writer with a file-locked v2 binary on the same session store, never let legacy v1 hooks consume legacy `push`/`merge` override tokens, and never silently drop `git-pre-push` or commit-gate enforcement during rollback:
1. **Quiesce all desktop clients** and confirm zero `"status": "running"` sessions remain across **all** session stores (`%APPDATA%\crossverify\sessions\` and every configured `CROSSVERIFY_SESSIONS_DIR`), stopping all MCP hosts before swapping binaries.
2. **Action-specific override cleanup (both upgrade and rollback):** `override_auth.json` (`v1`) stays intact. In `overrides\ovr_*.json`, preserve valid `v1 commit` records if needed, and **revoke or purge all live `v1` `push` and `merge` records** (`"schema_version": 1` with `"action": "push"` or `"action": "merge"`) so rolled-back v1 hooks cannot consume source-only `push`/`merge` tokens, and reissue short-lived `v2` tokens after cutover. (Any `v2` override records on disk fail closed under v1 readers.)
   ```powershell
   foreach ($d in $dirs) {
     $ovrDir = Join-Path $d "overrides"
     if (Test-Path $ovrDir) {
       Get-ChildItem -Path $ovrDir -Filter "ovr_*.json" | ForEach-Object {
         $rec = Get-Content -Raw $_.FullName | ConvertFrom-Json
         if ($rec.schema_version -eq 1 -and ($rec.action -eq "push" -or $rec.action -eq "merge")) {
           Remove-Item -Force $_.FullName
         }
       }
     }
   }
   ```
3. Choose the appropriate rollback pairing:
   - **Preferred — Roll back to a v2-capable binary on the same v2 store:** Restore the prior v2 binary (`Move-Item -Force -ErrorAction Stop $bin.bak $bin`), keeping the v2 session store, file locking, `PassBinding` / `HumanApproval.Binding`, and all three hook entry points (`pre-tool`, `git-pre-commit`, `git-pre-push`) paired together.
   - **Emergency rollback to v1.1.0 / v1 overrides:** Because v1.1.0 does **not** write native v2 `pass_binding`/`human_approval.binding`, does **not** use cross-process store locking, lacks `hook git-pre-push`, and v1 override enforcement lacks `RemoteRef`/`TargetBranch` binding, do **not** point v1 directly at a shared v2 store or silently remove push gating. Either:
     - **Option A (Recommended — Pinned v2 Hook Enforcer):** Copy the hardened v2 binary to `$HOME\.local\bin\crossverify-hook.exe` and pin `pre-tool`, `git-pre-commit`, and `git-pre-push` to `crossverify-hook.exe` against a dedicated v2-compatible store (so v1 `push`/`merge` overrides cannot be accepted or issued by rolled-back hooks), and ensure v1 writes only to an isolated `CROSSVERIFY_SESSIONS_DIR` if restarted; **OR**
     - **Option B (Isolated Rollback Store with Explicit Hook Re-Pairing):** Switch `CROSSVERIFY_SESSIONS_DIR` across MCP + hooks to a clean dedicated rollback store (purged of legacy `v1` `push`/`merge` tokens, keeping `v1` `override_auth.json` unchanged), keep delivery hooks disabled/blocked until re-validated if `git-pre-push` is unavailable in the target binary, and restore `AGENTS.md` / `SKILL.md` to match.
4. Restart desktop MCP hosts and run a **post-rollback smoke check** against **all installed hooks** (`pre-tool`, `git-pre-commit`, `git-pre-push`) verifying the active pairing:
   - An **unreviewed** commit/push update is **DENIED**;
   - A **reviewed** update is **ALLOWED** (alongside `version` and `doctor`); and
   - No legacy v1 `push`/`merge` override tokens remain active before reopening normal delivery.

---

## 2. Configure `%APPDATA%\crossverify\config.yaml` (or `~/.config/crossverify/config.yaml` on macOS/Linux)

### Starter Local Magpie Config (Backward-Compatible)
Use the exact `provider/model` IDs exposed by your running local **Magpie** gateway (`http://127.0.0.1:3425/v1`):

```yaml
magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie" # or ${MAGPIE_GATEWAY_KEY}
  request_timeout_seconds: 360

defaults:
  wait_seconds: 25
  max_rounds: 3
  max_turns_per_round: 20
  reviewer_count: 1            # Default 1 model to save tokens; override per call anytime
  reverify_scope: failing_only # failing_only (saves tokens) | all
  allow_same_family: false

models:
  - alias: gpt-sol62
    family: openai
    engine: magpie-api
    model: "codex/gpt-6.2-sol"
    reasoning_effort: "high"
  - alias: agy-gemini4-neon
    family: google
    engine: magpie-api
    model: "agy-cli/gemini-4-neon"
    reasoning_effort: "high"
```

### CrossVerify 10X Multi-Provider, Egress Policy & Cost Budget Config
CrossVerify 10X supports **5 provider adapters** (`magpie`, `openai_compat`, `anthropic`, `google_gemini`, `ollama`). Always store cloud API keys using `${ENV_VAR}` placeholders — `internal/config` keeps on-disk `RawConfig` separate from in-memory `RuntimeConfig`, so `crossverify trust add` and other config writers never expand secrets onto disk.

```yaml
providers:
  magpie:
    type: magpie
    base_url: "http://127.0.0.1:3425/v1"
    api_key: "${MAGPIE_GATEWAY_KEY}"
    api_format: "openai_chat"           # openai_chat | anthropic_messages
    request_timeout_seconds: 360
    # Required for configurable gateways when running budgeted audits (cost_budget_usd > 0):
    billing_overhead_multiplier: 1.15
    fallback_pricing_per_1m:
      input_per_1m: 3.00
      output_per_1m: 15.00

  openai:
    type: openai_compat
    base_url: "https://api.openai.com/v1"
    api_key: "${OPENAI_API_KEY}"
    api_format: "openai_chat"           # openai_chat | openai_responses
    request_timeout_seconds: 360
    pricing:
      "gpt-5.4":
        input_per_1m: 2.50
        output_per_1m: 10.00
        reasoning_per_1m: 10.00

  anthropic:
    type: anthropic
    base_url: "https://api.anthropic.com"
    api_key: "${ANTHROPIC_API_KEY}"
    api_format: "anthropic_messages"
    request_timeout_seconds: 360
    pricing:
      "claude-opus-4-6":
        input_per_1m: 15.00
        output_per_1m: 75.00
        cache_read_per_1m: 1.50
        cache_write_per_1m: 18.75

  gemini:
    type: google_gemini
    base_url: "https://generativelanguage.googleapis.com"
    api_key: "${GEMINI_API_KEY}"
    api_format: "gemini_generate_content"
    request_timeout_seconds: 360
    pricing:
      "gemini-2.5-pro":
        input_per_1m: 1.25
        output_per_1m: 10.00

  local-ollama:
    type: ollama
    base_url: "http://127.0.0.1:11434"
    api_format: "ollama_chat"           # Zero API key, explicit $0.00 cost, local loopback
    request_timeout_seconds: 360

defaults:
  wait_seconds: 25
  max_rounds: 3
  max_turns_per_round: 20
  reviewer_count: 1
  reverify_scope: failing_only
  allow_same_family: false

models:
  - alias: claude-opus
    family: anthropic
    provider: anthropic
    model: "claude-opus-4-6"
    reasoning_effort: "high"
  - alias: openai-gpt
    family: openai
    provider: openai
    model: "gpt-5.4"
    reasoning_effort: "high"
  - alias: gemini-pro
    family: google
    provider: gemini
    model: "gemini-2.5-pro"
    reasoning_effort: "high"
  - alias: magpie-codex
    family: openai
    provider: magpie
    model: "codex/gpt-5.4"
    reasoning_effort: "high"
  - alias: ollama-qwen
    family: local
    provider: local-ollama
    model: "qwen2.5-coder:32b"

# Per-workspace egress governance (enforced before every primary and fallback send; HTTP 3xx redirects are blocked fail-closed)
projects:
  "d:/Project/airgapped-repo":
    egress_policy:
      local_only: true                  # Allows only loopback ollama / loopback magpie; rejects external URLs & proxy vars
      allowed_providers: ["local-ollama"]
      allowed_hosts: ["127.0.0.1:11434", "localhost:11434"]
  "d:/Project/cloud-reviewed-repo":
    egress_policy:
      allowed_providers: ["anthropic", "openai", "magpie"]
      allowed_hosts: ["api.anthropic.com", "api.openai.com", "127.0.0.1:3425"]
```

- **Audit Cost Budgets (`cost_budget_usd`):** Pass `cost_budget_usd` on `verify_start` / `verify_reverify` / `verify_baseline` (or `--cost-budget` on `crossverify audit` / `reverify`) to enforce audit-wide pre-send cost admission across all reviewers, retries, and collaboration turns. Non-Ollama models require configured pricing (or `fallback_pricing_per_1m`), and configurable gateways (`magpie`) strictly require a finite `billing_overhead_multiplier >= 1.0` when budgeted until real provider-backed preflight token counting is implemented (`supports_preflight_count` does not bypass this overhead requirement).
- **10 Logical Reviewer Roles:** Decoupled from physical models (`architecture_reviewer`, `security_reviewer`, `correctness_reviewer`, `functional_completeness_reviewer`, `reliability_reviewer`, `performance_reviewer`, `testing_reviewer`, `ux_workflow_reviewer`, `maintainability_reviewer`, `adversarial_challenger`). Pass explicit `roles` on `verify_start` (or `--roles` on `crossverify audit`) or let CrossVerify assign roles adaptively from `audit_type`, changed paths, and `objective`.

Verify connectivity, circuit-breaker state, and model names:

```powershell
& "$HOME\.local\bin\crossverify.exe" doctor
& "$HOME\.local\bin\crossverify.exe" models --providers
```

---

### Host Capability & Hook Installation Matrix (`crossverify hook install`)

Use the built-in non-destructive hook installer to preview (`--dry-run`, default) or atomically write (`--write`, `0600`) merged host hook configurations while preserving existing user hooks and existing `PreToolUse` entries:

```powershell
# Preview merged JSON (default --dry-run)
crossverify.exe hook install --host antigravity --dry-run
crossverify.exe hook install --host claude --dry-run
crossverify.exe hook install --host codex --dry-run

# Apply atomically to the host's canonical hook config path
crossverify.exe hook install --host antigravity --write
crossverify.exe hook install --host claude --write
crossverify.exe hook install --host codex --write
# Codex experimental lifecycle hooks (opt-in only):
crossverify.exe hook install --host codex --include-experimental --write
```

| Host (`--host`) | Target Config Path | Installed Events & Matchers (Default) | Layout & Notes |
|---|---|---|---|
| `antigravity` | `~/.gemini/config/plugins/crossverify/hooks.json` | Preserves `"crossverify-commit-gate"` (`PreToolUse`, `run_command`) + adds `"crossverify-workflow"`: flat `PreInvocation`, grouped `PostToolUse` (`edit_file\|write_file\|run_command`), flat `Stop` | `UserPromptSubmit` does not exist in Antigravity; `PreInvocation` (`invocationNum==0`, `lastUserInput`) captures the prompt objective. Outputs strict protojson (`exit 0`). |
| `claude` | `~/.claude/settings.json` | Grouped under `"hooks"`: `PreToolUse` (`Bash`), `UserPromptSubmit`, `PostToolUse` (`Edit\|Write\|MultiEdit\|NotebookEdit\|Bash`), `Stop` | `PreToolUse` uses exit `0`/`2` (`stderr` deny reason); lifecycle hooks emit `hookSpecificOutput.additionalContext` JSON (`exit 0`, empty when idle). |
| `codex` | `~/.codex/hooks.json` | Verified `PreToolUse` (`shell\|exec_command`) only by default | Experimental `UserPromptSubmit`, `PostToolUse` (`apply_patch\|shell\|exec_command`), and `Stop` are installed **only** with `--include-experimental`. Default explicit fallback: `crossverify authorize` + `crossverify review`. |

---

## 3. Connect Desktop Clients (MCP + Always-On Rule + Hooks)

*(The examples below show the Windows executable path `C:\Users\Administrator\.local\bin\crossverify.exe`. On macOS/Linux, substitute `/Users/<you>/.local/bin/crossverify` or `/home/<you>/.local/bin/crossverify` with identical `args`, `env`, and `--format` flags.)*

> **Static Desktop vs. Trusted Per-Session Launcher (`CROSSVERIFY_CALLER_SESSION_ID`):**
> - **Standard static desktop setup** (no host-isolated `CROSSVERIFY_HOOK_AUTH_SECRET` launcher): configure `CROSSVERIFY_HOST_FAMILY` only and omit `CROSSVERIFY_CALLER_SESSION_ID`. Run interactive TTY `crossverify authorize` in your terminal to issue **workspace-bound** objective grants (`host_session_id: ""`), which require no `CROSSVERIFY_CALLER_SESSION_ID`.
> - **Trusted per-session launcher setup** (issuing authenticated **session-bound** hook grants via `CROSSVERIFY_HOOK_AUTH_SECRET`): the per-session launcher **MUST** pass the **same** session identifier in `CROSSVERIFY_CALLER_SESSION_ID` to `crossverify mcp` as the `session_id` (or `conversationId` on Antigravity) supplied to `crossverify hook user-prompt` / `crossverify hook pre-invocation`. (If an authenticated hook payload omits `session_id`, `hook user-prompt` / `hook pre-invocation` falls back to `CROSSVERIFY_CALLER_SESSION_ID`.) Missing or mismatched `CROSSVERIFY_CALLER_SESSION_ID` fails closed for session-bound grants.

### Antigravity (Native Plugin Bundle: `~/.gemini/config/plugins/crossverify/`)
Place all four files inside `~/.gemini/config/plugins/crossverify/`:
- `plugin.json`: plugin manifest
- `mcp_config.json` (standard static setup; uses interactive TTY `crossverify authorize` with no `CROSSVERIFY_CALLER_SESSION_ID`):
  ```json
  {
    "mcpServers": {
      "crossverify": {
        "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe",
        "args": ["mcp"],
        "env": {
          "CROSSVERIFY_HOST_FAMILY": "google"
        }
      }
    }
  }
  ```
  Per-session launcher `mcp_config.json` (when using authenticated `hook pre-invocation` grants via `CROSSVERIFY_HOOK_AUTH_SECRET`, pass the matching Antigravity `conversationId` / `session_id` as `CROSSVERIFY_CALLER_SESSION_ID`):
  ```json
  {
    "mcpServers": {
      "crossverify": {
        "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe",
        "args": ["mcp"],
        "env": {
          "CROSSVERIFY_HOST_FAMILY": "google",
          "CROSSVERIFY_CALLER_SESSION_ID": "<conversationId-matching-pre-invocation>"
        }
      }
    }
  }
  ```
- `rules/AGENTS.md`: copy from `rules/AGENTS.md` (always active while plugin is enabled)
- `skills/crossverify/SKILL.md`: copy from `skills/crossverify/SKILL.md`
- `hooks.json`:
  ```json
  {
    "crossverify-commit-gate": {
      "PreToolUse": [
        {
          "matcher": "run_command",
          "hooks": [
            {
              "type": "command",
              "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe hook pre-tool --format antigravity",
              "timeout": 10
            }
          ]
        }
      ]
    }
  }
  ```

### Codex Desktop (`~/.codex/`)
1. **MCP** — append to `~/.codex/config.toml` (standard static setup uses `CROSSVERIFY_HOST_FAMILY = "openai"` with TTY `crossverify authorize`; trusted per-session launchers injecting `CROSSVERIFY_HOOK_AUTH_SECRET` on `hook user-prompt` MUST also set `CROSSVERIFY_CALLER_SESSION_ID` to the exact same `session_id`):
   ```toml
   [mcp_servers.crossverify]
   command = 'C:\Users\Administrator\.local\bin\crossverify.exe'
   args = ["mcp"]

   [mcp_servers.crossverify.env]
   CROSSVERIFY_HOST_FAMILY = "openai"
   # Per-session launcher setups only (must match hook user-prompt session_id; omit for static TTY `crossverify authorize`):
   # CROSSVERIFY_CALLER_SESSION_ID = "<session_id-matching-user-prompt>"
   ```
2. **Always-on Rule & Skill** — copy `rules/AGENTS.md` to `~/.codex/AGENTS.md` and `skills/crossverify/SKILL.md` to `~/.codex/skills/crossverify/SKILL.md`.
3. **Commit Gate Hook** — `~/.codex/hooks.json`:
   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "shell|exec_command",
           "hooks": [
             {
               "type": "command",
               "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe hook pre-tool --format codex",
               "timeout": 10
             }
           ]
         }
       ]
     }
   }
   ```

### Claude Code / Claude Desktop Code (`~/.claude/`)
1. **MCP** — for standard static desktop setup (using interactive TTY `crossverify authorize`), register with `CROSSVERIFY_HOST_FAMILY=anthropic` only:
   ```sh
   magpie library mcp add crossverify "C:\Users\Administrator\.local\bin\crossverify.exe" mcp agents=claude env=CROSSVERIFY_HOST_FAMILY=anthropic
   # Or with Claude CLI:
   claude mcp add crossverify -e CROSSVERIFY_HOST_FAMILY=anthropic -- "C:\Users\Administrator\.local\bin\crossverify.exe" mcp
   ```
   For trusted per-session launcher setups issuing session-bound `hook user-prompt` grants via `CROSSVERIFY_HOOK_AUTH_SECRET`, pass the **same** `session_id` in `CROSSVERIFY_CALLER_SESSION_ID` alongside `CROSSVERIFY_HOST_FAMILY`:
   ```json
   {
     "mcpServers": {
       "crossverify": {
         "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe",
         "args": ["mcp"],
         "env": {
           "CROSSVERIFY_HOST_FAMILY": "anthropic",
           "CROSSVERIFY_CALLER_SESSION_ID": "<session_id-matching-user-prompt>"
         }
       }
     }
   }
   ```
2. **Always-on Rule & Skill** — append `rules/AGENTS.md` to `~/.claude/CLAUDE.md` and copy `skills/crossverify/SKILL.md` to `~/.claude/skills/crossverify/SKILL.md`.
3. **Commit Gate Hook** — merge into `~/.claude/settings.json`:
   ```json
   {
     "hooks": {
       "PreToolUse": [
         {
           "matcher": "Bash",
           "hooks": [
             {
               "type": "command",
               "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe hook pre-tool --format claude",
               "timeout": 10
             }
           ]
         }
       ]
     }
   }
   ```

### Universal Fallback (Any Git Client)
In any repository's `.git/hooks/pre-commit`:
```sh
#!/bin/sh
"C:/Users/Administrator/.local/bin/crossverify.exe" hook git-pre-commit
```
And in `.git/hooks/pre-push` — **only for repositories without an existing `pre-push` hook** (reads `<local_ref> <local_sha> <remote_ref> <remote_sha>` from Git stdin and enforces the same v2 `Authorizer` on every non-delete pushed commit SHA):
```sh
#!/bin/sh
"C:/Users/Administrator/.local/bin/crossverify.exe" hook git-pre-push
```
**Repositories with an existing `pre-push` hook (e.g., Git LFS):** do **not** overwrite the existing hook (replacing `git lfs pre-push "$@"` silently skips LFS object uploads and breaks pushes). Preserve the existing hook first (e.g., rename `.git/hooks/pre-push` to `.git/hooks/pre-push.orig`, or call `git lfs pre-push "$@"` directly for Git LFS), then buffer stdin once so both hooks receive the exact original update lines and remote arguments (`"$@"`):
```sh
#!/bin/sh
tmp=$(mktemp) || exit 1
trap 'rm -f "$tmp"' EXIT
cat > "$tmp" || exit 1
"C:/Users/Administrator/.local/bin/crossverify.exe" hook git-pre-push < "$tmp" || exit $?
"$(dirname "$0")/pre-push.orig" "$@" < "$tmp" || exit $?
# Or, if invoking Git LFS directly instead of pre-push.orig:
# git lfs pre-push "$@" < "$tmp" || exit $?
```
Humans can bypass with `git commit --no-verify` / `git push --no-verify` directly in a local terminal, or use the human-only override workflow (`crossverify override init` once per workstation, then `crossverify override --action <commit|push|merge> --reason "..."` to mint a short-lived `CROSSVERIFY_OVERRIDE_TOKEN=...` bound to the exact workspace snapshot/refs). `CROSSVERIFY_SKIP_HOOK=1` has no bypass effect.

---

## 4. Optional: Enable Trusted Self-Run Verification Commands (Per Project)

1. Add `.crossverify.yaml` to the repository root:
   ```yaml
   verify_commands:
     test:
       cmd: ["go", "test", "./..."]
       timeout_seconds: 120
   ```
2. Explicitly trust its SHA-256 hash once:
   ```powershell
   & "$HOME\.local\bin\crossverify.exe" trust add "D:\Project\your-repo"
   ```

---

## 5. Zero-Friction Local Workflow & 4-Way Approval Guide

### One-Time Scoped Workspace Setup (`crossverify init --workspace`)
Authorize a repository for scoped local writes once without overwriting existing `config.yaml` entries or expanding `${ENV_VAR}` placeholders (`INV-9`):

```sh
# Non-destructive scoped workspace grant (preserves existing config.yaml & ${ENV_VAR} placeholders; pass --force only to recreate)
crossverify init --workspace /path/to/repo \
  [--scope-paths "internal/**,docs/**"] \
  [--sandbox-wrapper "bwrap --unshare-net"] \
  [--enable-auto-review]

# Interactive TTY wizard for scoped writes, sandbox wrapper preference, and auto-review
crossverify init --interactive
```

### Objective-Level Authorization (`crossverify authorize`)
Bind a scoped engineering objective in your local terminal (interactive TTY `"AUTHORIZE"` / `"REVOKE"`) so ordinary scoped tasks inherit `user_authorized_request` lineage without repeated per-task `APPROVE` prompts:

```sh
# Issue a scoped objective grant (default TTL 4h, range 5m..24h)
crossverify authorize --workspace /path/to/repo --objective "Implement Phase 10 workflow docs" [--scope-paths "docs/**,README.md"] [--select-opportunity "opp_123"]

# Inspect active grants (read-only, no TTY required) or revoke interactively
crossverify authorize --status [--workspace /path/to/repo] [--json]
crossverify authorize --revoke <objective_grant_id> --reason "Completed"
```

- Unselected optional opportunities (`product_opportunity` / `speculative_idea`) remain advisory recommendations; once selected (via `--select-opportunity` or trusted prompt selection), tasks upgrade in one step to `user_authorized_request` with zero redundant second approval.

### Explicit Local Review (`crossverify review`)
Run an immediate, strictly local advisory multi-model review over uncommitted workspace changes (zero GitHub upload, zero `PassBinding` mutation, dual per-review + workspace budget ledgers, `INV-1`):

```sh
crossverify review [--workspace /path/to/repo] [--force] [--static-only] [--json]
```

Use `crossverify review` whenever native lifecycle hooks (`post-tool`, `stop`, `pre-invocation`, `user-prompt`) are disabled or unavailable (such as Codex without `--include-experimental`).

### Optional Feature-Branch Publication (`crossverify publish`)
Keep local review and Git publication strictly decoupled. Feature-branch commits/pushes are disabled until explicitly opted in under `git_policy` in global `config.yaml`. Commit publication **strictly requires** a configured `autonomy.exec_sandbox_wrapper` to mint a fresh materialized-tree validation receipt from operator-configured `execution_safe: true` `verify_commands` (`crossverify publish` **ignores** `allow_unconfined_test_subprocesses` and fails closed unless `exec_sandbox_wrapper` is configured):

```yaml
git_policy:
  mode: protected
  auto_commit_feature_branches: true    # Required opt-in for `crossverify publish --commit`
  auto_push_feature_branches: true      # Optional opt-in for `crossverify publish --push`
  allowed_remote_names: ["origin"]      # Required allowlist for `--push`
  allowed_branch_patterns: ["feat/*", "fix/*", "wip/*"]  # Explicit feature-branch allowlist

autonomy:
  # Confinement wrapper for materialized-tree checks (Linux Bubblewrap example; CrossVerify
  # substitutes {staging_dir} and {staging_tmp}, then appends the verify_command argv):
  exec_sandbox_wrapper:
    - "bwrap"
    - "--ro-bind"
    - "/"
    - "/"
    - "--dev"
    - "/dev"
    - "--proc"
    - "/proc"
    - "--bind"
    - "{staging_dir}"
    - "{staging_dir}"
    - "--bind"
    - "{staging_tmp}"
    - "{staging_tmp}"
    - "--chdir"
    - "{staging_dir}"
    - "--setenv"
    - "GOCACHE"
    - "{staging_tmp}/gocache"
    - "--setenv"
    - "TMPDIR"
    - "{staging_tmp}"
    - "--unshare-net"
    - "--"
  # macOS: point exec_sandbox_wrapper at the `sandbox-exec` wrapper script below:
  #   exec_sandbox_wrapper: ["/Users/<you>/.config/crossverify/publish-wrapper-macos.sh", "{staging_dir}", "{staging_tmp}"]
  # Windows: see the Windows OS confinement guidance below (do not use a passthrough .cmd/.ps1 script).

projects:
  "/path/to/repo":
    verify_commands:
      test:
        cmd: ["go", "test", "./..."]
        timeout_seconds: 120
        execution_safe: true            # Must be set in operator global config.yaml (stripped if set in repo .crossverify.yaml)
```

Example **macOS** `sandbox-exec` wrapper script (`~/.config/crossverify/publish-wrapper-macos.sh`, `chmod +x`):
```sh
#!/bin/sh
set -eu
staging_dir="$(cd "${1:?missing staging_dir}" && pwd -P)"
staging_tmp="$(cd "${2:?missing staging_tmp}" && pwd -P)"
shift 2
export TMPDIR="$staging_tmp"
export GOCACHE="$staging_tmp/gocache"
mkdir -p "$GOCACHE"
cd "$staging_dir"
sbpl="(version 1)(allow default)(deny network*)(deny file-write*)(allow file-write* (subpath \"${staging_dir}\") (subpath \"${staging_tmp}\") (subpath \"/dev\"))"
exec sandbox-exec -p "$sbpl" "$@"
```

**Windows:** Do **not** configure a passthrough `.cmd` or PowerShell script as `autonomy.exec_sandbox_wrapper`, because changing the working directory and temp environment variables alone does not enforce OS-level filesystem or network confinement. Before enabling `crossverify publish` on Windows, configure a wrapper that enforces a real OS isolation boundary (for example, invoking checks inside an ephemeral container with only `{staging_dir}` and `{staging_tmp}` bind-mounted and `--network=none`, WSL2 `bwrap`, or an AppContainer / restricted-token sandbox enforcing write isolation and network denial). If you do not yet have an OS confinement wrapper on Windows, keep `git_policy.auto_commit_feature_branches: false` and `git_policy.auto_push_feature_branches: false` and run Git commits/pushes directly.

```sh
# 1. Preview materialized-tree checks, branch/remote policy, and Git gates (mints fresh validation receipt; zero Git mutations)
crossverify publish --workspace /path/to/repo --dry-run --run-checks --branch feat/my-feature --create-branch

# 2. Commit the validated prospective tree reusing that fresh receipt (creates feat/my-feature; never silently pushes)
crossverify publish --workspace /path/to/repo --commit --branch feat/my-feature --create-branch --message "feat: my feature"

# 3. Push-only single-ref publish of the resulting commit (--no-follow-tags; protected branches are unconditionally rejected)
crossverify publish --workspace /path/to/repo --commit=false --push --branch feat/my-feature --remote origin
```

### Consolidated 11-Field Status (`crossverify status`)
Inspect the full observational workspace status (objective, local changes, models & host capabilities, local review freshness, confirmed issues, suggested improvements, disagreements, tests executed, repairs, 5 distinct verification badges, and Git publication status) with zero workspace writes or model calls:

```sh
crossverify status [--workspace /path/to/repo] [--json]
# Or inspect a single audit session by ID:
crossverify status --id <audit_id> [--wait 25] [--json]
```

### 4-Way Approval & Confirmation Guide

| Command / Action | Who Runs It | Applies To | When Required vs NOT Required |
|---|---|---|---|
| `crossverify approve --id <audit_id> --reason "..."` | Human in local TTY (blocked in `PreToolUse`) | **Gated / protected-branch Git delivery** (`code_delivery` audits) | Required only when signing off on an unpassed/blocked `code_delivery` commit/merge/push targeting protected branches (or any commit in `strict` mode / push in `legacy` mode). **NOT** needed for local auto-review, feature-branch work in `protected` mode, or design/option/artifact audits. |
| `crossverify tasks approve --audit <id> --task <id> --reason "..." [--opt-in-optional]` | Human in local TTY (blocked in `PreToolUse`) | **Per-task execution opt-in** | Required for unselected `optional_product_opportunity` (`--opt-in-optional`), unlinked `unclassified_agent` tasks, or when operator sets `autonomy.require_task_approval: true`. **NOT** needed for ordinary scoped `verified_finding`, `accepted_decision`, or `user_authorized_request` tasks when `require_task_approval: false`. |
| `crossverify tasks confirm --audit <id> --task <id> --attempt <id> --patch-sha <sha> --base-sha <sha> --reason "..."` | Human in local TTY (blocked in `PreToolUse`) | **Consequential / restricted promotions** | **Always** required before promoting `destructive_ops`, `irreversible_migrations`, `major_architecture_changes`, `external_publish_or_deploy`, `outside_workspace` / `affected_files` scope expansion, or `autonomy.restricted_paths` matches. |
| GitHub PR Approval | Repository reviewer on GitHub | **Remote PR merge policy** | Standard remote repository code review / branch protection on GitHub; completely separate from CrossVerify local reviews and `PassBinding` (`crossverify review` never uploads to GitHub). |

---

## 6. CrossVerify 10X MCP Tools & CLI Reference

### MCP Tools (`crossverify mcp` — 5 Preserved + 6 Additive = 11 Tools)
- **Preserved Core Verification Tools (5):**
  - `verify_start` (supports additive `roles`, `baseline_id`, `cost_budget_usd`, `idempotency_key`, `detail`, `task_type`, `workflow_depth`, `include_discovery`, `include_impact_analysis`, `autonomy_mode`, `use_knowledge_graph`)
  - `verify_status` (defaults to `detail: "compact"`, auto-recovers orphaned core & collaboration attempts)
  - `verify_reverify` (`triage_only: true` pre-code alignment, `cold_start`, `cost_budget_usd`, `idempotency_key`)
  - `verify_cancel` (optional `attempt_id` fence and `idempotency_key`)
  - `verify_models` (optional `include_providers: true` and `include_profiles: true`)
- **Additive CrossVerify 10X Intelligence & Collaboration Tools (6):**
  - `verify_project` (`sync | invalidate | query | understand | discover | impact | improve | review | workflow_status`) — Read-only workspace knowledge graph, business workflow understanding, 4-bucket discovery, 9-dimension impact, improvement scans (`improve --deep` opt-in), and strictly observational `review` / `workflow_status` views ($0, zero writes/calls).
  - `verify_baseline` (`create | get | compare`) — Pre-rationale functional requirements baseline & gap diffing.
  - `verify_findings` (`list | get | validate | replay`) — Canonical finding inspection, server-observed evidence validation, and deterministic SHA-256 audit replay.
  - `verify_discuss` (`start | respond | rebut | history | summarize | park`) — Bounded 5-round multi-model technical debate.
  - `verify_decide` (`record | list | get`) — Immutable SHA-256 advisory decision ledger (never bypasses Git gates).
  - `verify_tasks` (`create | list | get | update | verify | plan | execute | pause | resume | cancel | rollback`) — Tracked improvement tasks with `expected_revision` CAS, DAG cycle checks, lineage classification (`user_authorized_request`, etc.), isolated materialized-snapshot command verification, and live post-closure drift detection.

### New Inspection & Workflow CLI Subcommands
```powershell
# Inspect consolidated 11-field workflow status (read-only) or a single audit session:
& "$HOME\.local\bin\crossverify.exe" status
& "$HOME\.local\bin\crossverify.exe" status --id <audit_id>

# Manage scoped objective grants, run explicit local review, or preview feature-branch publication:
& "$HOME\.local\bin\crossverify.exe" authorize --status
& "$HOME\.local\bin\crossverify.exe" review
& "$HOME\.local\bin\crossverify.exe" publish --dry-run --run-checks --branch feat/my-feature --create-branch

# Inspect configured models, cross-family eligibility, and per-provider health/circuit state:
& "$HOME\.local\bin\crossverify.exe" models --providers

# List immutable advisory decision records for an audit:
& "$HOME\.local\bin\crossverify.exe" decisions --id <audit_id>

# Filter enriched findings or verify deterministic replay digests for an audit:
& "$HOME\.local\bin\crossverify.exe" findings --id <audit_id> --severity HIGH
& "$HOME\.local\bin\crossverify.exe" findings --id <audit_id> --replay

# Inspect improvement tasks and live workspace drift status:
& "$HOME\.local\bin\crossverify.exe" tasks --id <audit_id>
```

For full architectural details, lock ordering, and subsystem designs, see [docs/architecture/crossverify-10x-architecture.md](architecture/crossverify-10x-architecture.md).
