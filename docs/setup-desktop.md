# `crossverify` Desktop Setup Guide (Windows)

`crossverify` compiles into a single zero-dependency Windows executable (`crossverify.exe`) providing:
- **Stdio MCP Server** (`crossverify mcp`) for Antigravity, Codex, and Claude;
- **Universal PreToolUse & Git Commit Gate Hook** (`crossverify hook pre-tool` / `crossverify hook git-pre-commit`) that blocks `git commit` until the current workspace has a fresh `PASS` verdict (with `CROSSVERIFY_SKIP_HOOK=1` escape hatch);
- **Always-on Timing Rule** (`rules/AGENTS.md`) + **Portable Workflow Skill** (`skills/crossverify/SKILL.md`).

---

## 1. Build & Install the Single Binary

Install to an ASCII-only path (`~/.local/bin/crossverify.exe`) so Desktop apps never hit Unicode path or `PATH` issues:

```powershell
go build -o bin/crossverify.exe ./cmd/crossverify
New-Item -ItemType Directory -Force "$HOME\.local\bin" | Out-Null
Copy-Item -Force bin/crossverify.exe "$HOME\.local\bin\crossverify.exe"
```

---

## 2. Configure `%APPDATA%\crossverify\config.yaml`

Use the exact `provider/model` IDs exposed by your running local **Magpie** gateway (`http://127.0.0.1:3425/v1`):

```yaml
magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie" # or ${MAGPIE_GATEWAY_KEY}
  request_timeout_seconds: 180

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
