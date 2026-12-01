# `crossverify` Desktop Setup Guide (Windows)

`crossverify` compiles into a single zero-dependency Windows executable (`bin/crossverify.exe`) so Antigravity Desktop, Codex Desktop, and Claude Desktop can launch it cleanly via Stdio MCP without PATH/venv issues.

---

## 1. Build the Single Binary

```powershell
go build -o bin/crossverify.exe ./cmd/crossverify
```

Verify installation:

```powershell
.\bin\crossverify.exe --help
```

---

## 2. Configure `config.yaml`

Create `%APPDATA%\crossverify\config.yaml` (or point `CROSSVERIFY_CONFIG` to a custom file). Model IDs must match the `provider/model` names exposed by your running local **Magpie** gateway (`http://127.0.0.1:3425/v1`):

```yaml
magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie" # or ${MAGPIE_GATEWAY_KEY}
  request_timeout_seconds: 180

defaults:
  wait_seconds: 25
  max_rounds: 3
  max_turns_per_round: 20
  reviewer_count: 1            # Default 1 model to save tokens; pass models[] or reviewer_count=2+ anytime
  reverify_scope: failing_only # failing_only (saves tokens) | all
  allow_same_family: false

# Ordered by auto-selection priority; auto-routing strictly skips host_family
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: "claude/claude-opus-4-6"
    reasoning_effort: "high"
  - alias: codex-gpt
    family: openai
    engine: magpie-api
    model: "codex/gpt-5.4"
    reasoning_effort: "high"
  - alias: agy-gemini
    family: google
    engine: magpie-api
    model: "antigravity/gemini-2.5-pro"
    reasoning_effort: "high"
```

Run `doctor` while Magpie is running to verify gateway reachability and confirm every configured model appears in Magpie's `/v1/models`:

```powershell
.\bin\crossverify.exe doctor
```

---

## 3. Connect Desktop Clients (Set `CROSSVERIFY_HOST_FAMILY` per Client)

Setting `CROSSVERIFY_HOST_FAMILY` guarantees deterministic cross-family exclusion in each Desktop app.

### Antigravity Desktop (`~/.gemini/config/mcp_config.json`)
```json
{
  "mcpServers": {
    "crossverify": {
      "command": "D:/Project/ai程序插件/互相审查/bin/crossverify.exe",
      "args": ["mcp"],
      "env": {
        "CROSSVERIFY_HOST_FAMILY": "google"
      }
    }
  }
}
```
Copy `skills/crossverify/SKILL.md` into `~/.gemini/config/skills/crossverify/SKILL.md` so Antigravity knows the neutral handoff and polling workflow.

### Claude Desktop (`%APPDATA%\Claude\claude_desktop_config.json`)
```json
{
  "mcpServers": {
    "crossverify": {
      "command": "D:/Project/ai程序插件/互相审查/bin/crossverify.exe",
      "args": ["mcp"],
      "env": {
        "CROSSVERIFY_HOST_FAMILY": "anthropic"
      }
    }
  }
}
```

### Codex Desktop / Magpie Shared MCP Library
You can register `crossverify` directly in Codex's MCP config with `CROSSVERIFY_HOST_FAMILY=openai`, or sync it via Magpie's MCP library:

```powershell
magpie library mcp add crossverify "D:/Project/ai程序插件/互相审查/bin/crossverify.exe" mcp agents=codex env=CROSSVERIFY_HOST_FAMILY=openai
```

---

## 4. Optional: Enable Trusted Self-Run Verification Commands (Per Project)

By default, `crossverify` runs in strictly read-only mode and asks the host agent to run tests (`NEEDS_HOST_EVIDENCE`). To let the verifier execute project test commands directly:

1. Add `.crossverify.yaml` to the repository root:
   ```yaml
   verify_commands:
     test:
       cmd: ["go", "test", "./..."]
       timeout_seconds: 120
     vet:
       cmd: ["go", "vet", "./..."]
       timeout_seconds: 60
   ```
2. Explicitly trust its SHA-256 hash once from your terminal (untrusted or modified `.crossverify.yaml` files are always ignored):
   ```powershell
   .\bin\crossverify.exe trust add "D:\Project\your-repo"
   ```
