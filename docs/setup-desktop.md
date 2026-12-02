# `crossverify` Desktop Setup Guide (Windows)

`crossverify` compiles into a single zero-dependency Windows executable (`crossverify.exe`) providing:
- **Stdio MCP Server** (`crossverify mcp`) for Antigravity, Codex, and Claude;
- **Universal PreToolUse & Git Gate Hook** (`crossverify hook pre-tool` / `crossverify hook git-pre-commit`):
  - **Default mode**: gates `git push` (all branches) and direct `git commit`/`git merge` on protected trunk branches (`main`/`master`), while allowing free local WIP commits on feature/WIP branches; also unconditionally blocks agents from running `crossverify approve`.
  - **Optional strict mode**: set `CROSSVERIFY_HOOK_MODE=strict` (or `CROSSVERIFY_STRICT_COMMIT_GATE=1`) to gate every `git commit` on every branch.
  - **Human sign-off & escape hatch**: humans can sign off interactively in a local terminal via `crossverify approve --id <audit_id> --reason "..."`, or bypass explicitly with `CROSSVERIFY_SKIP_HOOK=1`.
- **Always-on Timing Rule** (`rules/AGENTS.md`) + **Portable Workflow Skill** (`skills/crossverify/SKILL.md`).

---

## 1. Build, Cutover & Rollback (Single Binary)

Install to an ASCII-only path (`~/.local/bin/crossverify.exe`) so Desktop apps never hit Unicode path or `PATH` issues.

### Fresh Install
```powershell
go build -o bin/crossverify.exe ./cmd/crossverify
New-Item -ItemType Directory -Force "$HOME\.local\bin" | Out-Null
Copy-Item -Force bin/crossverify.exe "$HOME\.local\bin\crossverify.exe"
& "$HOME\.local\bin\crossverify.exe" version
```

### Safe Windows Upgrade Cutover (Handles Running MCP Hosts)
1. Validate the newly built binary before touching the installed executable:
   ```powershell
   go vet ./...
   go test ./... -race -count=1
   go build -o bin/crossverify.exe ./cmd/crossverify
   .\bin\crossverify.exe version
   .\bin\crossverify.exe doctor
   ```
2. **Quiesce active desktop clients** (Antigravity, Codex, Claude Code) and verify that **zero** audit sessions across **all** session stores — the default `%APPDATA%\crossverify\sessions\`, any shell `$env:CROSSVERIFY_SESSIONS_DIR`, and any `CROSSVERIFY_SESSIONS_DIR` env overrides configured inside desktop client MCP configs (`~/.gemini/config/plugins/crossverify/mcp_config.json`, `~/.gemini/antigravity/mcp_config.json`, `~/.codex/config.toml`, `~/.claude.json`) — currently have `"status": "running"`:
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
   Once no running sessions remain, stage into the target directory and perform a guarded rename swap (Windows allows renaming a running `.exe` while locking in-place overwrites):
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
3. Sync updated `rules/AGENTS.md` and `skills/crossverify/SKILL.md` to Antigravity, Codex, and Claude, restart active desktop MCP hosts, and run the **post-cutover smoke checklist**:
   - `& "$HOME\.local\bin\crossverify.exe" version` -> prints `crossverify 1.1.0`;
   - `& "$HOME\.local\bin\crossverify.exe" doctor` -> reports reachable Magpie gateway and configured reviewer models;
   - Call MCP `verify_models` from the restarted host -> confirms `magpie_reachable: true` and cross-family eligibility;
   - `& "$HOME\.local\bin\crossverify.exe" status --id <old_v10_audit_id>` -> confirms backward compatibility reading legacy v1.0 sessions;
   - Verify commit-hook audit-type isolation (`option_selection`-only `PASS` MUST be **denied**, while `code_delivery` `PASS` MUST be **allowed**):
     ```powershell
     $tmpRepo = Join-Path $env:TEMP ("cv_smoke_" + [guid]::NewGuid().ToString("N"))
     $tmpSess = Join-Path $env:TEMP ("cv_sess_" + [guid]::NewGuid().ToString("N"))
     $utf8NoBom = [System.Text.UTF8Encoding]::new($false)
     New-Item -ItemType Directory -Force $tmpRepo, $tmpSess | Out-Null
     try {
       git -C $tmpRepo init -b main -q; git -C $tmpRepo config user.email t@e.com; git -C $tmpRepo config user.name T
       [System.IO.File]::WriteAllText((Join-Path $tmpRepo "app.go"), "package main`n", $utf8NoBom)
       git -C $tmpRepo add app.go; git -C $tmpRepo commit -q -m init
       $head = (git -C $tmpRepo rev-parse HEAD).Trim()
       $now = (Get-Date).ToUniversalTime().ToString("o")
       $optJson = @{ audit_id="aud_opt"; status="completed"; audit_type="option_selection"; workspace_path=$tmpRepo; latest_verdict="PASS"; updated_at=$now; reviewers=@{} } | ConvertTo-Json -Compress
       [System.IO.File]::WriteAllText((Join-Path $tmpSess "aud_opt.json"), $optJson, $utf8NoBom)
       $payload = @{ hookEventName="PreToolUse"; cwd=$tmpRepo; toolCall=@{ name="run_command"; args=@{ CommandLine='git commit -m "smoke"' } } } | ConvertTo-Json -Depth 5 -Compress
       $env:CROSSVERIFY_SESSIONS_DIR = $tmpSess
       $denyOut = $payload | & "$HOME\.local\bin\crossverify.exe" hook pre-tool
       if ($denyOut -notmatch '"decision":"deny"') { throw "Expected deny for option_selection-only PASS, got: $denyOut" }
       $codeJson = @{ audit_id="aud_code"; status="completed"; audit_type="code_delivery"; workspace_path=$tmpRepo; latest_verdict="PASS"; verified_head_sha=$head; verified_file_hashes_tracked=$true; verified_file_hashes=@{}; verified_deleted_files_tracked=$true; verified_deleted_files=@(); updated_at=$now; reviewers=@{} } | ConvertTo-Json -Compress
       [System.IO.File]::WriteAllText((Join-Path $tmpSess "aud_code.json"), $codeJson, $utf8NoBom)
       $allowOut = $payload | & "$HOME\.local\bin\crossverify.exe" hook pre-tool
       if ($allowOut -notmatch '"decision":"allow"') { throw "Expected allow for code_delivery PASS, got: $allowOut" }
       Write-Host "Smoke assertions passed: option_selection_only=$denyOut | code_delivery=$allowOut"
     } finally {
       Remove-Item Env:CROSSVERIFY_SESSIONS_DIR -ErrorAction SilentlyContinue
       Remove-Item -Recurse -Force $tmpRepo, $tmpSess -ErrorAction SilentlyContinue
     }
     ```

> **Note on custom `CROSSVERIFY_SESSIONS_DIR`:** If you customize the session store via `CROSSVERIFY_SESSIONS_DIR`, keep the exact same path configured consistently across the MCP server `env`, PreToolUse/Git hook environment, and any local terminal running `crossverify approve`. Otherwise hooks and `approve` will inspect a different directory than the MCP server.

### Rollback (Preserving Continuous Commit-Gate Isolation)
If rolling back from v1.1+ to v1.0, remember that v1.0 commit hooks did **not** filter by `audit_type` — a one-time quarantine of existing sessions alone is **not** sufficient once desktop clients resume, because any newly created non-`code_delivery` `PASS` session (`option_selection`, `design_or_plan`, `general_artifact`) could still authorize a commit through a legacy v1.0 hook. Keep commit-gate protection active and audit-type-isolated across the **entire** rollback period:
1. Quiesce all desktop clients and confirm no audit in any session directory is `status: "running"`. Move/quarantine existing non-`code_delivery` `PASS` sessions across **all** configured session directories (`%APPDATA%\crossverify\sessions\` and any custom `CROSSVERIFY_SESSIONS_DIR`).
2. Restore prior `AGENTS.md` and `SKILL.md` from git (removing `option_selection` instructions) and choose one of these two **continuous, gated** rollback topologies:
   - **Option A (Recommended — Pinned v1.1+ Hook Binary):** Copy the v1.1+ binary to `$HOME\.local\bin\crossverify-hook.exe` and point `PreToolUse` / `git-pre-commit` hooks to `crossverify-hook.exe` (keeping `audit_type == code_delivery` filtering active), then revert only `$HOME\.local\bin\crossverify.exe` from `crossverify.exe.bak` using `Move-Item -Force -ErrorAction Stop`; **OR**
   - **Option B (Isolated `code_delivery`-Only Rollback Store):** Point `CROSSVERIFY_SESSIONS_DIR` to a dedicated clean rollback directory used strictly for `code_delivery` audits during the entire rollback period (never running `design_or_plan`, `option_selection`, or `general_artifact` audits against that store while v1.0 hooks are active), then restore `crossverify.exe.bak` -> `crossverify.exe` using `Move-Item -Force -ErrorAction Stop`.
3. Restart desktop MCP hosts and run a **post-rollback smoke check**:
   - `& "$HOME\.local\bin\crossverify.exe" version` and `& "$HOME\.local\bin\crossverify.exe" doctor`;
   - Verify the active commit hook (`hook pre-tool` / `hook git-pre-commit`) rejects an unverified commit and denies any non-`code_delivery` session in the rollback store.

---

## 2. Configure `%APPDATA%\crossverify\config.yaml`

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

Verify connectivity and model names:

```powershell
& "$HOME\.local\bin\crossverify.exe" doctor
```

---

## 3. Connect Desktop Clients (MCP + Always-On Rule + PreToolUse Commit Hook)

### Antigravity (Native Plugin Bundle: `~/.gemini/config/plugins/crossverify/`)
Place all four files inside `~/.gemini/config/plugins/crossverify/`:
- `plugin.json`: plugin manifest
- `mcp_config.json`:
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
              "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe hook pre-tool",
              "timeout": 10
            }
          ]
        }
      ]
    }
  }
  ```

### Codex Desktop (`~/.codex/`)
1. **MCP** — append to `~/.codex/config.toml`:
   ```toml
   [mcp_servers.crossverify]
   command = 'C:\Users\Administrator\.local\bin\crossverify.exe'
   args = ["mcp"]

   [mcp_servers.crossverify.env]
   CROSSVERIFY_HOST_FAMILY = "openai"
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
               "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe hook pre-tool",
               "timeout": 10
             }
           ]
         }
       ]
     }
   }
   ```

### Claude Code / Claude Desktop Code (`~/.claude/`)
1. **MCP** — register via `magpie library mcp add crossverify "C:\Users\Administrator\.local\bin\crossverify.exe" mcp agents=claude env=CROSSVERIFY_HOST_FAMILY=anthropic` (or `claude mcp add`).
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
               "command": "C:\\Users\\Administrator\\.local\\bin\\crossverify.exe hook pre-tool",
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
Humans can bypass with `git commit --no-verify` or `CROSSVERIFY_SKIP_HOOK=1`.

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
