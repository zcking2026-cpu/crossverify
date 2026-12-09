# CrossVerify

**Multi-Model AI Software Engineering Intelligence Platform — System Understanding, Requirements Discovery, Architectural Tradeoff Analysis, Collaborative Decision Tracking & Proportionate Verification.**

CrossVerify compiles into a single Go binary (`stdlib` + `gopkg.in/yaml.v3` only, zero daemon) for **Windows, macOS, and Linux**. It connects AI coding agents (Antigravity, Codex, Claude Code, and Git hooks) with independent cross-family models to help developers understand complex codebases, uncover missing requirements before coding, evaluate competing architectural tradeoffs, debate and record engineering decisions, track verified improvement tasks, and enforce proportionate Git and security guardrails as a supporting capability.

---

## Why CrossVerify?

- **Multi-Model Software Engineering Intelligence:** Pair your primary coding agent with independent model families (`openai`, `anthropic`, `google`, local `ollama`, etc.) across the full engineering lifecycle—understanding systems, catching blind spots early, evaluating architecture tradeoffs, and tracking decisions through verified completion.
- **Proportionate Delivery & Security Guardrails (Supporting Capability):**
  - Deterministic 3-stage verification (`code_delivery`, `design_or_plan`, `general_artifact`, and strict two-way blind `option_selection`) evaluated by a pure Gate `v2.0` engine.
  - Operator-governed `git_policy` (`protected` default when unconfigured, `legacy`, `advisory`, `strict`) enforced via universal `PreToolUse` hooks (multi-dialect POSIX/PowerShell/CMD shell parser) and native Git `pre-commit` / `pre-push` hooks, paired with operator-configured `autonomy` boundaries (`advisory`, `collaborative` default, `autonomous`).
  - Cryptographically snapshot-bound `PassBinding`, human-only interactive TTY sign-off (`crossverify approve`), and passphrase-enrolled short-lived emergency overrides (`crossverify override`, bound to exact workspace/refs/`RemoteRef`/`TargetBranch`; `CROSSVERIFY_SKIP_HOOK=1` is permanently disabled).
- **Multi-Provider, Egress-Governed & Budget-Bounded:**
  - Native support for **5 provider adapters** (`magpie`, `openai_compat`, `anthropic`, `google_gemini`, `ollama`) with circuit breakers, jittered retries, and heterogeneous failover.
  - Per-workspace `egress_policy` (`local_only`, `allowed_providers`, `allowed_hosts`), fail-closed HTTP 3xx redirect blocking, digest-bound `TranscriptRecipientBinding` warm-resume, Dual-Plane secret redaction, and provider-backed audit-wide `cost_budget_usd` admission.
- **Engineering Intelligence & Structured Multi-Model Collaboration (6 Additive MCP Tools):**
  - **`verify_project`** — Read-only single v2 multi-language workspace knowledge graph & engineering intelligence (`sync`, `invalidate`, `query`, `understand`, `discover`, `impact`, `improve`): Go AST + pure-Go TS/JS & Python structural parsers + cross-language HTTP service edges + `CODEOWNERS`/package-doc module ownership & responsibilities + focus-first bounded **business workflow understanding** (entities, state transitions, multi-hop workflows, error/compensation paths, tests, explicit boundary markers `cross_module`/`cross_language`/`external_service`/`async`/`dynamic`, transparent `WorkflowScanCoverage` with `denied_subtree_pruned` lower-bound accounting, disjoint extension partitioning separating declarative schema/infra files like `.proto`/`.prisma`/`.tf`/DDL `.sql` from executable `.sh`/SQL triggers and unsupported runtime languages like `.rs`/`.zig`, zero denied path leakage, and 7 gap detectors covering 8 real-world patterns with conservative abstention and an unconditional absence ceiling strictly below `CONFIRMED`). Emits 4-bucket proactive recommendations (`mandatory_correction`, `valuable_improvement`, `product_opportunity`, `speculative_idea`, preserving backward-compatible 3-tier `action_tier`) with 9 structured fields + **10 candidate judgment dimensions** (`user_value`, `functional_impact`, `existing_capability_overlap`, `implementation_cost`, `maintenance_cost`, `technical_risk`, `dependency_impact`, `confidence`, `timing_urgency`, `verification_method`), KG duplicate/overengineering/unnecessary-expansion/deferral filtering (`filtered_opportunities` with `simpler_alternative` & `rationale`), exclusion of `product_opportunity`/`speculative_idea` from `suggested_tasks`, and top-down developer-first CLI rendering. Exposes **7 explicit `reasoning_status` states** (`Static Only`, `Single Model`, `Multi-Model`, `Deep Improvement`, `Degraded` — taking precedence over `Budget Exhausted` on partial success — `Provider Unavailable`, `Budget Exhausted`) and single-point fail-closed empty/blank/all-filtered `focus_paths` short-circuiting (0 broadened files, 0 provider calls). Fresh Collaborative/Autonomous `crossverify init` enables `defaults.adaptive_project_reasoning: true` with a `$0.25` per-request budget (`defaults.project_reasoning_budget_usd`) enforced atomically alongside durable workspace/suite ceilings while legacy omitted configs and `read-only` mode remain `$0` static-first; `improve` defaults to `$0` static read-only (zero config required, never writes persistent KG) and supports opt-in **Deep Improvement Mode** (`deep_mode: true` / `--deep` or operator `defaults.deep_improve_default: true`, with conflict-first caller opt-outs `deep_mode=false`/`disable_model=true`/`use_model=false`/`adaptive_reasoning=false`) running budgeted primary + cross-family peer analysis, bounded discussion, and deterministic pre-merge adjudication with zero unauthorized edits or KG writes. Long-term engineering memory joins verified decisions (acceptance & rejection reasons, cross-session unchanged-rejection suppression until live code changes, drift-triggered `reconsideration_reason`), tasks, recurring root causes, longitudinal `architectural_trend`, repeated rollbacks, and 4-outcome baseline coverage (`INV-10`, `INV-13`).
  - **`verify_baseline`** — Pre-rationale functional requirements extraction & gap diffing before coding starts.
  - **`verify_findings`** — Claim-unique canonical findings, additive advisory `duplicate`/`refinement`/`conflict` links, 4-tier epistemic model (`CONFIRMED` non-inherited across siblings, `STRONGLY_SUPPORTED`, `INFERRED`, `SPECULATIVE`), server-observed evidence validation, and deterministic SHA-256 audit replay.
  - **`verify_discuss`** — Bounded 5-round technical debates with fresh-evidence withdrawal guards, deterministic novelty-key stopping (`CONVERGED` vs `STALLED` when open conflicts remain), and stalemate tie-breaking.
  - **`verify_decide`** — Append-only SHA-256 digest-bound engineering decision records (preserving frozen pre-Phase-9 canonical digests) with structured `AlternativeEvaluation`, `DecisionBrief` (`host_or_human_only`) combining the backward-compatible 9-dimension `tradeoff_comparison` matrix (`correctness`, `functional_completeness`, `simplicity`, `maintainability`, `extensibility`, `performance`, `compatibility`, `operational_cost`, `implementation_effort`) with the additive 9-dimension `judgment_comparison` matrix (`existing_alternatives` strictly unscored, `simplicity`, `long_term_complexity`, `operational_cost`, `user_impact` with `user_experience` fallback, `compatibility`, `migration_requirements`, `reversibility`, `evidence_and_uncertainty` — `5 = most favorable`), persisted `accepted_recommendations`, `accepted_recommendation_reasons`, and `rejected_alternative_reasons`, explicit `proposal_dispositions` sync, strictly policy-bound 4-level live freshness (`workspace_fingerprint_v2`, `contract_baseline`, `requirement_baseline`, `code_inventory_sha256`), and cross-session knowledge graph indexing (`INV-10`).
  - **`verify_tasks`** — Dependency-checked improvement tasks with optimistic CAS revisions, authoritative server-side task lineage classification (`verified_finding`, `accepted_decision`, `optional_product_opportunity`, `unclassified_agent` — optional product opportunities and unlinked unclassified tasks are blocked pre-execution in `AWAITING_APPROVAL` even in `autonomous` mode until revision- & scope-bound operator TTY `crossverify tasks approve [--opt-in-optional]`), 3 separated verification milestones (`code_modified`, `tests_passed`/`tests_status`, `independent_review_passed`), `workflow_coordination` (`ready_task_ids`, `blocked_tasks`, `topological_order`, per-task `re_review_plan_text`), metadata-only host `pause`/`resume`/`cancel` even when `allow_writes=false`, autonomy-bounded staged execution (`plan`, `execute`, `pause`, `resume`, `cancel`, `rollback`), crash-safe `PromotionIntent` quarantine & `ROLLBACK_CONFLICT` recovery, isolated materialized-snapshot command verification, and live post-closure drift detection (`INV-1`, `INV-4`).

> **Hard Security Boundaries (`INV-1` & `INV-4`):** Engineering intelligence, collaboration, and task execution (`verify_project`, `verify_baseline`, `verify_findings`, `verify_discuss`, `verify_decide`, `verify_tasks`) are **strictly advisory** for Git delivery authorization (`INV-1`): they NEVER mint `PassBinding`, NEVER modify `HumanApproval`, and NEVER bypass active `code_delivery` Git commit/push/merge gates. Staged task promotion ALWAYS transitions tasks to `IMPLEMENTED`, NEVER directly to `VERIFIED` (`INV-4`).

---

## Quick Start (Windows, macOS, Linux)

### 1. Build & Install Single Binary

**Windows (PowerShell):**
```powershell
go build -o bin/crossverify.exe ./cmd/crossverify
New-Item -ItemType Directory -Force "$HOME\.local\bin" | Out-Null
Copy-Item -Force bin/crossverify.exe "$HOME\.local\bin\crossverify.exe"
& "$HOME\.local\bin\crossverify.exe" version
```

**macOS & Linux:**
```sh
go build -o bin/crossverify ./cmd/crossverify
mkdir -p "$HOME/.local/bin"
cp bin/crossverify "$HOME/.local/bin/crossverify"
"$HOME/.local/bin/crossverify" version
```

### 2. Initialize & Configure `config.yaml`

Bootstrap a fresh operator configuration with `crossverify init` by selecting one of the **three clear working modes** (**Read-only**, **Collaborative Development**, or **Autonomous Development**):

```sh
# 1. Read-only mode (analysis, discovery, review, and verification only — no workspace writes; adaptive reasoning off by default)
crossverify init --working-mode read-only

# 2. Collaborative Development mode (default: adaptive_project_reasoning=true with $0.25 per-request budget; add --allow-writes for scoped edits)
crossverify init --working-mode collaborative --allow-writes --restricted-paths "auth/**,billing/**"

# 3. Autonomous Development mode (adaptive reasoning enabled by default; staged execution + confined tests, reserving confirmation for consequential/restricted operations)
crossverify init --working-mode autonomous --allow-writes

# Override adaptive defaults during init if desired:
crossverify init --working-mode collaborative --adaptive-reasoning=false --project-budget-usd 0.25
```

Operator configuration locations:
- **Windows:** `%APPDATA%\crossverify\config.yaml`
- **macOS / Linux:** `~/.config/crossverify/config.yaml`
- *(Or set `CROSSVERIFY_CONFIG=/path/to/config.yaml`)*

CrossVerify separates on-disk `RawConfig` from in-memory resolved `RuntimeConfig` so `${ENV_VAR}` placeholders are **never** expanded back to disk when commands like `crossverify trust add` update `config.yaml`. Both `git_policy` and `autonomy` are exclusively operator-configured in the global config and are **never** loaded from repo-local `.crossverify.yaml`.

```yaml
# All 5 supported provider types: magpie, openai_compat, anthropic, google_gemini, ollama
providers:
  magpie:
    type: magpie
    base_url: "http://127.0.0.1:3425/v1"
    api_key: "${MAGPIE_GATEWAY_KEY}"
    api_format: "openai_chat"           # openai_chat | anthropic_messages
    request_timeout_seconds: 360
    # Required for configurable gateways when cost_budget_usd > 0:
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
    api_format: "ollama_chat"           # Zero API key, explicit $0.00 pricing, local loopback
    request_timeout_seconds: 360

defaults:
  wait_seconds: 25
  max_rounds: 3
  max_turns_per_round: 20
  reviewer_count: 1                     # Default 1 reviewer to conserve tokens
  reverify_scope: failing_only          # failing_only | all
  allow_same_family: false
  adaptive_project_reasoning: true      # Enabled by fresh collaborative/autonomous `crossverify init` (omitted in legacy configs defaults to $0 static-first)
  project_reasoning_budget_usd: 0.25    # Per-request adaptive reasoning budget cap enforced alongside durable workspace & suite ledgers
  deep_improve_default: false           # Optional operator opt-in to run Deep Improvement by default on `improve` (overridable per-call)

git_policy:
  mode: protected                       # protected (default) | legacy | advisory | strict
  protected_branches: ["main", "master"] # Literal (case-insensitive) or path.Match globs (e.g. "release/*")
  protected_ref_patterns: []            # Optional full-ref patterns (e.g. ["refs/tags/v*"])
  pass_ttl_minutes: 480                 # PASS binding TTL (480m in protected default; 60m in legacy)
  human_approval_ttl_minutes: 60        # Separate TTL for human `crossverify approve` sign-offs
  gate_non_protected_force_push: false
  gate_non_protected_deletes: false

autonomy:
  mode: collaborative                   # advisory | collaborative (default) | autonomous
  allow_writes: false                   # Explicit operator opt-in required for staged task writes
  require_task_approval: false          # Opt-in true to require per-task TTY `crossverify tasks approve` in collaborative mode
  exec_sandbox_wrapper: []              # Optional OS confinement argv wrapper (e.g. ["bwrap", ...])
  allow_unconfined_test_subprocesses: false # Fail-closed without wrapper unless explicitly opted in
  require_confirmation_for:
    - destructive_ops
    - irreversible_migrations
    - major_architecture_changes
    - external_publish_or_deploy
    - outside_workspace
  restricted_paths: []                  # Optional workspace-relative globs (e.g. ["auth/**", "billing/*.go"]) that always require patch-bound confirmation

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

# Per-workspace egress governance, deny globs, and trusted verification commands
projects:
  "d:/Project/airgapped-repo":
    egress_policy:
      local_only: true                  # Allows only loopback ollama / loopback magpie; blocks proxies & external hosts
      allowed_providers: ["local-ollama"]
      allowed_hosts: ["127.0.0.1:11434", "localhost:11434"]
    deny_globs: ["secrets/**", "*.pem"]
  "d:/Project/cloud-reviewed-repo":
    egress_policy:
      allowed_providers: ["anthropic", "openai", "magpie"]
      allowed_hosts: ["api.anthropic.com", "api.openai.com", "127.0.0.1:3425"]
```

*(Legacy `magpie:` top-level blocks remain 100% backward compatible; if both `magpie:` and `providers.magpie` are set with differing `base_url`s, `providers.magpie` takes precedence with a diagnostic warning.)*

### 3. Verify Health & Connect Desktop Clients

```sh
crossverify doctor
crossverify models --providers
```

For full desktop setup (Antigravity plugin bundle, Codex Desktop, Claude Code, `crossverify hook install`, `PreToolUse --format`, universal Git `pre-commit` / `pre-push` hooks, Git LFS chaining, safe Windows upgrade cutover, and rollback), see [docs/setup-desktop.md](docs/setup-desktop.md).

---

## Zero-Friction Local Multi-Model Workflow (Phase 10)

CrossVerify Phase 10 removes repetitive approval friction for ordinary scoped engineering work while keeping strict `INV-1` / `INV-4` boundaries intact:

1. **One-Time Scoped Workspace Write Setup (`crossverify init --workspace`):**
   - Run `crossverify init --workspace <dir> [--scope-paths "internal/**,docs/**"] [--sandbox-wrapper "bwrap --unshare-net"] [--enable-auto-review]` (or interactive `crossverify init --interactive`) to authorize a repository under `autonomy.authorized_workspaces`.
   - Non-destructive on existing `config.yaml` (without `--force`), preserving `${ENV_VAR}` placeholders (`INV-9`), existing settings, and your preferred `exec_sandbox_wrapper`.
2. **Objective-Level Authorization (`crossverify authorize` & `user_authorized_request`):**
   - Authorize an engineering objective once in your local TTY via `crossverify authorize --objective "..." [--scope-paths <csv>] [--select-opportunity <csv>]` (or via trusted native prompt hooks). Ordinary scoped tasks inherit **`user_authorized_request`** lineage with **zero** repeated per-task `APPROVE` prompts.
   - Optional product opportunities stay advisory recommendations until explicitly selected; once selected, they upgrade in one step to `user_authorized_request` with zero second approval, while consequential edits (`destructive_ops`, migrations, deploy/publish, `outside_workspace`, `restricted_paths`) still require patch-bound `crossverify tasks confirm`.
3. **Automatic Local Multi-Model Review on Meaningful Change Boundaries:**
   - Install verified host lifecycle hooks non-destructively via `crossverify hook install --host <antigravity|claude|codex> [--dry-run|--write]` (`hook user-prompt`, `hook pre-invocation`, `hook post-tool`, `hook stop`) or run **`crossverify review`** anytime as the explicit CLI fallback (e.g., Codex default without `--include-experimental`).
   - 100% local, strictly advisory (`INV-1` — zero GitHub upload, zero `PassBinding` mutation), bounded atomically by dual ledgers (per-review `auto_review.max_budget_usd_per_review` `$0.15` default + durable workspace budget).
4. **Separate Opt-In Feature-Branch Publication (`crossverify publish`):**
   - Explicitly opt in via `git_policy` (`auto_commit_feature_branches`, `auto_push_feature_branches`, `allowed_remote_names`, `allowed_branch_patterns`), then run `crossverify publish [--dry-run] [--run-checks] [--commit] [--push]`.
   - Validates exact prospective materialized Git trees, reconciles the live index safely, defaults to `--commit` only (never silently pushes), enforces single-ref `--no-follow-tags` pushes (disabling `push.followTags`), and unconditionally rejects protected branches.
5. **Consolidated 11-Field Status, Observational Views & 4-Way `APPROVE` Semantics:**
   - Run **`crossverify status`** (or MCP `verify_project(action="workflow_status"|"review")` — preserving the exact **11 MCP tools** with `$0` zero-write observational reads) to inspect all 11 fields: `current_objective`, `local_changes`, `participating_models`, `local_review`, `confirmed_issues`, `suggested_improvements`, `disagreements`, `tests_executed`, `repairs_completed`, `verification_status` (5 non-conflated authority badges), and `git_publication`.
   - **4-Way `APPROVE` Semantics:** (1) `crossverify approve` = gated/protected-branch Git delivery sign-off; (2) `crossverify tasks approve` = optional/unclassified or `require_task_approval` per-task opt-in; (3) `crossverify tasks confirm` = patch-bound consequential/`restricted_paths` promotion; (4) GitHub PR approval = remote repository merge review.

---

## Operator Governance: `git_policy` & `autonomy`

CrossVerify separates **where Git gates apply** (`git_policy`) from **what operational autonomy an agent has** (`autonomy`). Both sections live strictly in the global operator `config.yaml` (`RawConfig` / `RuntimeConfig`) and are ignored if placed in repo-local `.crossverify.yaml`.

### `git_policy` Modes & TTLs

| Mode | Scope & Behavior | Typical Use |
|---|---|---|
| `protected` *(default when unconfigured and via `crossverify init`)* | Feature-branch commits, merges, and non-protected pushes run freely without blocking; commits, merges, and pushes targeting `protected_branches` (default `["main", "master"]`, supports `path.Match` globs) or `protected_ref_patterns` stay gated. Optional `gate_non_protected_force_push` and `gate_non_protected_deletes` add extra branch safety. | Default daily engineering workflow on feature branches with protected release/main branches. |
| `legacy` *(opt-in via `git_policy.mode: legacy`)* | Preserves legacy gating: allows local feature-branch commits while gating `git push` and direct `main`/`master` commits and merges. | Repositories explicitly wanting all `git push` operations gated. |
| `advisory` | Non-blocking mode for Git operations: allows Git commits, merges, and pushes without blocking (no per-operation hook reports are emitted), while unconditionally blocking agent self-approval/self-override/self-attestation (`crossverify approve`, `crossverify override`, `crossverify tasks approve`, `crossverify tasks confirm`, `crossverify eval human attest`). | Evaluation, onboarding, or non-blocking workflows. |
| `strict` *(or `CROSSVERIFY_HOOK_MODE=strict`)* | Opt-in maximum gating: requires verification on every local commit across all branches, plus merges and pushes. | High-assurance repositories requiring per-commit verification. |

`git_policy` also configures independent lifetimes for **`pass_ttl_minutes`** (default `480` in `protected`, `60` in `legacy`) and **`human_approval_ttl_minutes`** (default `60`).

### Three Working Modes (`autonomy`) & Confirmation Boundaries

CrossVerify organizes workspace autonomy into **three clear working modes** configured strictly in operator global `config.yaml` (never in repo-local `.crossverify.yaml`):

| Working Mode | `crossverify init` Flag | Config (`autonomy.mode`) | Routine Scoped Edits & Local Tests | Confirmation-Gated Operations |
|---|---|---|---|---|
| **Read-only** | `--working-mode read-only` | `advisory` | Disabled (analysis, project understanding, discovery, debate, and verification only) | All workspace writes denied |
| **Collaborative Development** *(default)* | `--working-mode collaborative [--allow-writes]` | `collaborative` | Enabled once operator opts in via `allow_writes: true` — routine edits inside declared `affected_files` and confined local tests run without repeated per-task approvals (unless opt-in `require_task_approval: true`) | Destructive deletes, irreversible migrations, major architecture changes, external publish/deploy, scope expansion beyond `affected_files`, and any `restricted_paths` match require patch-bound TTY `crossverify tasks confirm` |
| **Autonomous Development** | `--working-mode autonomous --allow-writes` | `autonomous` | Enabled once `allow_writes: true`; never requires per-task pre-approval | Same consequential & `restricted_paths` guardrails, sandbox isolation, SHA-256 integrity checks, rollback, and `INV-4` (`IMPLEMENTED` != `VERIFIED`) remain strictly enforced |

> **Operator-Only Enforcement (`INV-1` & `INV-4`):** All `autonomy` settings and `verify_commands.*.execution_safe: true` live exclusively in the global operator `config.yaml` (any repo-local `.crossverify.yaml` attempt to set `execution_safe: true` is stripped to `false` with a warning). Reviewer/model inspection tools remain read-only; workspace writes happen only via autonomy-bounded `verify_tasks` execution with explicit operator opt-in (`autonomy.allow_writes: true`), patch-bound out-of-band interactive TTY CLI confirmation (`crossverify tasks confirm`) for consequential or `restricted_paths` edits (plus optional per-task pre-approval `crossverify tasks approve` when `autonomy.require_task_approval: true`; both unconditionally blocked for agents in `PreToolUse`), and crash-safe `PromotionIntent` quarantine. Task promotion always transitions to `IMPLEMENTED`—never directly to `VERIFIED` (`INV-4`)—and never unlocks Git delivery gates (`INV-1`).

| Field | Values / Default | Active Enforcement Behavior |
|---|---|---|
| `autonomy.mode` | `advisory` \| `collaborative` *(default)* \| `autonomous` | Operator autonomy ceiling (request `autonomy_mode` can only tighten). |
| `autonomy.allow_writes` | `false` *(default)* | Explicit operator opt-in required before `verify_tasks` (`execute`/`resume`) may stage or promote workspace edits. |
| `autonomy.require_task_approval` | `false` *(default, opt-in)* | When `true` in `collaborative` mode, requires out-of-band TTY `crossverify tasks approve` per task revision before execution; when `false` (default), routine scoped edits proceed without repeated per-task approval once `allow_writes: true`. |
| `verify_commands.<id>.execution_safe` | `false` *(default)* | Operator global config opt-in required on trusted verification commands run during staged task execution (stripped to `false` if declared in repo `.crossverify.yaml`). |
| `autonomy.exec_sandbox_wrapper` | `[]string` *(optional)* | Optional OS sandbox argv prefix (e.g., `["bwrap", ...]`) wrapping staged verification subprocesses. |
| `autonomy.allow_unconfined_test_subprocesses` | `false` *(default)* | Fail-closed when `exec_sandbox_wrapper` is empty; set `true` only to explicitly allow unconfined staged verification subprocesses. |
| `autonomy.require_confirmation_for` | `["destructive_ops", "irreversible_migrations", "major_architecture_changes", "external_publish_or_deploy", "outside_workspace"]` | Triggers `AWAITING_CONFIRMATION` on matching high-impact edits or scope expansion beyond `affected_files`, requiring out-of-band TTY `crossverify tasks confirm` bound to exact `attempt_id`, `staged_patch_sha256`, and `base_manifest_sha256`. |
| `autonomy.restricted_paths` | `[]string` *(optional)* | Operator-defined workspace-relative path/glob patterns (e.g. `["auth/**", "billing/*.go"]`) that ALWAYS trigger `AWAITING_CONFIRMATION` (`restricted_actions`) before promotion. |

### Host Coding Agent vs CrossVerify Responsibilities

CrossVerify acts as a **multi-model engineering intelligence, staging, verification, and knowledge partner** alongside your host coding agent (Antigravity, Codex, Claude Code):

- **Host Coding Agent** owns authoring feature designs, generating and repairing source code edits, choosing between architectural approaches, and issuing MCP tool calls.
- **CrossVerify** owns deterministic Knowledge Graph indexing (`verify_project`), adaptive task-complexity engineering reasoning (`task_type`: `BUG_FIX` -> `fast`, `FEATURE_IMPLEMENTATION`/`FEATURE_EXTENSION` -> `standard`, `ARCHITECTURE_REVIEW`/`PRODUCT_IMPROVEMENT` -> `deep`), 4-bucket / 7-factor opportunity ranking (`mandatory_correction`, `valuable_improvement`, `product_opportunity`, `speculative_idea` with 9 structured recommendation fields and backward-compatible `action_tier`), opt-in Deep Improvement Mode (`verify_project(action="improve", deep_mode=true)` / `crossverify project improve --deep`), independent cross-family model reviews (`verify_start`, `verify_baseline`, `verify_discuss`), collaborative task coordination & 3-milestone verification (`code_modified`, `tests_passed`/`tests_status`, `independent_review_passed`), isolated staging + confined test execution + atomic promotion/rollback (`verify_tasks`), immutable decision persistence (`verify_decide`), and server-verified task closure (`VERIFIED`). CrossVerify never misrepresents external host-generated code patches as native CrossVerify code generation.

---

## 5 Supported Provider Adapters

| Provider `type` | Default `base_url` | Supported `api_format`(s) | Discovery Endpoint | Cost / Egress Notes |
|---|---|---|---|---|
| `magpie` | `http://127.0.0.1:3425/v1` | `openai_chat`, `anthropic_messages` | `GET /models` | Default gateway; requires a finite `billing_overhead_multiplier >= 1.0` on budgeted runs until real provider-backed preflight token counting is implemented. |
| `openai_compat` | `https://api.openai.com/v1` | `openai_chat`, `openai_responses` | `GET /models` | Works with OpenAI or any OpenAI-compatible gateway; blocks all 3xx redirects fail-closed. |
| `anthropic` | `https://api.anthropic.com` | `anthropic_messages` | `GET /v1/models` | Native `x-api-key`, `anthropic-version`, prompt `cache_control`, and `thinking.budget_tokens`. |
| `google_gemini` | `https://generativelanguage.googleapis.com` | `gemini_generate_content` | `GET /v1beta/models` (paginated, `generateContent`-filtered) | Native `x-goog-api-key`, tool declarations, `thinkingConfig`, `usageMetadata`, and `F-002` fail-closed allowlisted `thinkingBudget` billing bounds under active cost budgets. |
| `ollama` | `http://127.0.0.1:11434` | `ollama_chat` | `GET /api/tags` | No API key required, explicit zero cost, `local_only: true` compatible on loopback. |

---

## 10 Decoupled Logical Reviewer Roles & Engineering-Partner Prompts

Logical reviewer specializations are decoupled from physical models, and reviewer prompts/roles are balanced as collaborative senior engineering partners—evaluating functional completeness, architectural clarity and extensibility, system-level cross-module impact, edge-case reliability, maintainability, developer/user ergonomics, and proportional security as first-class lenses (distinguishing confirmed defects from inferred/speculative risks rather than treating security auditing as the sole lens). Pass explicit `roles` on `verify_start` (or `--roles` on `crossverify audit`), or omit `roles` to let `internal/roles.SelectRoles` adaptively score and assign roles from `audit_type`, changed paths, and `objective`:

1. `architecture_reviewer` — System boundaries, dependency direction, acyclicity, modularity.
2. `security_reviewer` — Trust boundaries, auth/authz, injection, redaction, egress, `THREAT_MODEL.md`.
3. `correctness_reviewer` — Control flow, invariants, state transitions, edge cases, error propagation.
4. `functional_completeness_reviewer` — Explicit & implied requirements, end-to-end user flows, acceptance criteria.
5. `reliability_reviewer` — Concurrency, lock ordering, crash recovery, atomic persistence, retry/timeout bounds.
6. `performance_reviewer` — Algorithmic complexity, allocations, I/O amplification, lock contention, token budgets.
7. `testing_reviewer` — Test integrity (`SOLID`/`SUSPECT`/`CHEATING`), assertion strength, adversarial coverage.
8. `ux_workflow_reviewer` — CLI/MCP/API ergonomics, error clarity, safe defaults, backward compatibility.
9. `maintainability_reviewer` — Clarity, dead code, abstraction debt, schema & documentation accuracy.
10. `adversarial_challenger` — Red-teaming core assumptions, counterexamples, hidden failure modes.

---

## MCP Tools Reference (5 Preserved + 6 Additive = 11 Tools)

### Preserved Core Verification Tools (5)
- **`verify_start`** — Start an independent audit (`code_delivery`, `design_or_plan`, `general_artifact`, or two-way blind `option_selection`) with balanced engineering-partner prompts and adaptive logical roles. Additive optional parameters: `roles`, `baseline_id`, `cost_budget_usd`, `idempotency_key`, `detail` (`compact|full`), plus workflow parameters `task_type` (`BUG_FIX`, `FEATURE_IMPLEMENTATION`, `FEATURE_EXTENSION`, `REQUIREMENT_ANALYSIS`, `ARCHITECTURE_REVIEW`, `REFACTORING`, `PERFORMANCE_OPTIMIZATION`, `CODE_MAINTENANCE`, `TEST_IMPROVEMENT`, `DOCUMENTATION`, `TECHNICAL_RESEARCH`, `PRODUCT_IMPROVEMENT`), `workflow_depth` (`fast|standard|deep`), `include_discovery`, `include_impact_analysis`, `autonomy_mode` (tighten-only relative to operator `autonomy.mode`), and `use_knowledge_graph` (static `$0` deny-filtered context injection). `audit_type` remains authoritative for Gate `v2.0` rules.
- **`verify_status`** — Poll active or completed audits (`detail: "compact"` by default to save host context; pass `detail: "full"` for full evidence); auto-recovers crashed core and collaboration attempts.
- **`verify_reverify`** — Continue an audit after fixes, code-backed rebuttals, `triage_only: true` pre-code alignment, `cold_start: true`, or fresh `host_command_outputs`. Supports optional `cost_budget_usd` and `idempotency_key`.
- **`verify_cancel`** — Cancel a running audit cleanly, with optional `attempt_id` fence and `idempotency_key`.
- **`verify_models`** — Inspect detected host family, configured models, cross-family eligibility, optional `include_providers: true` (per-provider health & circuit state), and optional `include_profiles: true` (Wilson lower-bound reviewer performance profiles).

### Additive CrossVerify 10X Intelligence & Collaboration Tools (6)
- **`verify_project`** (`sync | invalidate | query | understand | discover | impact | improve | review | workflow_status`) — Read-only engineering intelligence and single workspace knowledge graph tool (plus strictly observational `$0` `review` and `workflow_status` views). Supports Go AST + pure-Go TS/JS & Python structural parsers, cross-language HTTP edges, `CODEOWNERS`/package-doc module ownership & responsibilities, bounded focus-first **business workflow understanding** (entities, state transitions, multi-hop workflows, error/compensation paths, tests, boundary markers, transparent `WorkflowScanCoverage` with disjoint declarative schema/infra vs executable script/trigger vs unsupported runtime language partitioning, and 7 gap detectors covering 8 real-world patterns with conservative abstention and an unconditional absence ceiling strictly below `CONFIRMED`), 4-bucket proactive recommendations with 9 structured fields + **10 candidate judgment dimensions** (`user_value`, `functional_impact`, `existing_capability_overlap`, `implementation_cost`, `maintenance_cost`, `technical_risk`, `dependency_impact`, `confidence`, `timing_urgency`, `verification_method`), KG duplicate/overengineering/deferral filtering (`filtered_opportunities` with `simpler_alternative` & `rationale`; `suggested_tasks` excludes `product_opportunity`/`speculative_idea`), **7 explicit `reasoning_status` states** (`Static Only`, `Single Model`, `Multi-Model`, `Deep Improvement`, `Degraded`, `Provider Unavailable`, `Budget Exhausted`), single-point fail-closed empty/blank/all-filtered `focus_paths` short-circuiting (0 broadened files, 0 model calls), long-term engineering memory (`discover` / `improve`: separated unchanged-rejection suppression until live code changes vs accepted-decision suppression, `reconsideration_reason`, `recurring_root_causes`, `architectural_trend`, repeated rollbacks, 4-outcome baseline coverage), and cross-session `DecisionRecord` nodes (`INV-10`, `INV-13`). Fresh Collaborative/Autonomous `crossverify init` enables `defaults.adaptive_project_reasoning: true` with a `$0.25` per-request budget (`defaults.project_reasoning_budget_usd`) while legacy omitted configs and `read-only` mode remain `$0` static-first; `sync|invalidate|query` remain strictly static-only, `review|workflow_status` are strictly observational (`$0`, zero writes/model calls), while `improve` defaults to `$0` static read-only (in-memory auto-sync, never writes persistent KG) and supports opt-in **Deep Improvement Mode** (`deep_mode: true` / `--deep` or operator `defaults.deep_improve_default: true`, with conflict-first opt-outs `deep_mode=false`, `disable_model=true`, `use_model=false`, `adaptive_reasoning=false`) with zero unauthorized edits or KG writes. All model calls honor workspace `egress_policy`, `deny_globs`, and active cost ledgers. Strictly advisory (`INV-1`).
- **`verify_baseline`** (`create | get | compare`) — Create a standalone, immutable, digest-bound pre-rationale functional requirements baseline (`EXPLICIT`, `IMPLIED`, `OPTIONAL`, `NEEDS_CLARIFICATION`) on a workspace before planning/coding, adopt it into `verify_start(baseline_id=...)`, and run `compare` to emit canonical gap findings (`OPTIONAL` gaps capped at non-blocking `LOW`).
- **`verify_findings`** (`list | get | validate | replay`) — Filter claim-unique canonical findings (`severity`, `category`, `requirement_class`, `validation_state`) with additive advisory `duplicate`/`refinement`/`conflict` links (`AdvisoryLinks`) and a 4-tier epistemic model (`CONFIRMED`—strictly per-finding server-observed proof, never inherited across cluster siblings—`STRONGLY_SUPPORTED`, `INFERRED`, `SPECULATIVE`), execute server-observed file-span and trusted `verify_commands` evidence validation (`validate`), and verify cryptographic digest/provenance integrity across all baselines, findings, evidence, threads, and decisions (`replay`).
- **`verify_discuss`** (`start | respond | rebut | history | summarize | park`) — Coordinate bounded 5-round technical debates over canonical findings and structured `proposal` alternatives (including validated 1..5 dimension scores across correctness, functional completeness, simplicity, maintainability, extensibility, performance, compatibility, operational cost, and implementation effort) with Rule 1 fresh-evidence withdrawal guards, deterministic novelty-key stopping (terminating immediately after a zero-novelty round as `CONVERGED` when no conflicts remain open or `STALLED` when `open_conflict_ids` is non-empty), lossless 5-slot summaries, and server-side stalemate verification.
- **`verify_decide`** (`record | list | get`) — Record append-only SHA-256 `RecordDigest`-bound engineering decisions (`ACCEPT`, `PARTIAL_ACCEPT`, `REJECT`, `DEFER`, `NEEDS_MORE_EVIDENCE`; frozen pre-Phase-9 canonical digests remain byte-identical) with `rationale`, `accepted_risks`, `accepted_recommendations`, `accepted_recommendation_reasons`, `rejected_alternatives`, `rejected_alternative_reasons`, structured `evaluation` (supporting Phase 9 `long_term_complexity`, `user_impact`, `migration_requirements`, `reversibility`, `evidence_quality`, `existing_alternatives_considered`, `migration_plan`, `reversibility_notes`, `evidence_uncertainty_summary`), `proposal_dispositions`, and `supersedes_decision_id`. Emits a `decision_brief` containing both the backward-compatible 9-dimension `tradeoff_comparison` matrix and the additive 9-dimension `judgment_comparison` matrix (`existing_alternatives` strictly unscored; `5 = most favorable` for `long_term_complexity`, `user_impact` with `user_experience` fallback, `migration_requirements`, `reversibility`, `evidence_and_uncertainty`), persisted `accepted_recommendation_reasons`, and a strictly policy-bound 4-level live freshness check (`workspace_fingerprint_v2`, `contract_baseline`, `requirement_baseline`, `code_inventory_sha256`). Digest-verified records are automatically indexed across sessions into the workspace knowledge graph (`INV-10`, without persisting unverified free-text rationale). Strictly advisory (`INV-1`); never bypasses Git hooks.
- **`verify_tasks`** (`create | list | get | update | verify | plan | execute | pause | resume | cancel | rollback`) — Track accepted improvements through an acyclic dependency DAG with `expected_revision` CAS (required on `update`, `verify`, `plan`, `execute`, `pause`, `cancel`; optional CAS guard on `resume`, `rollback`), optional creation-only `accepted_solution_keys`, `source_opportunity_id`, `recommendation_bucket`, and `optional_product_opportunity`, authoritative server-side lineage classification (`verified_finding`, `accepted_decision`, `user_authorized_request`, `optional_product_opportunity`, `unclassified_agent` — ordinary scoped `user_authorized_request` tasks run with zero per-task `AWAITING_APPROVAL`, while unselected optional product opportunities and unlinked unclassified tasks are blocked in `AWAITING_APPROVAL` before staged commands run on both `execute` and `resume`, even in `autonomous` mode, until revision- & scope-bound operator TTY `crossverify tasks approve [--opt-in-optional]`), **3 separated verification milestones** (`code_modified`, `tests_passed`/`tests_status`, `independent_review_passed`), **`workflow_coordination`** (`ready_task_ids`, `blocked_tasks`, `topological_order`, per-task `re_review_plan_text`), and metadata-only host `pause`/`resume`/`cancel` even when `autonomy.allow_writes=false`. Staged workspace execution (`plan`, `execute`, `pause`, `resume`, `cancel`, `rollback`) remains gated by operator global `autonomy.allow_writes`, `execution_safe: true` on trusted commands, `exec_sandbox_wrapper` / `allow_unconfined_test_subprocesses`, and patch-bound out-of-band TTY confirmation for consequential operations (`crossverify tasks confirm`; per-task `crossverify tasks approve` is also required for optional/unclassified tasks or when `autonomy.require_task_approval: true`, and both are unconditionally blocked for agents in `PreToolUse`). Uses durable `PromotionIntent` write-ahead logs and workspace execution leases: interrupted promotions quarantine the workspace (`QUARANTINED`) until recovered via `rollback`, while externally modified files are preserved untouched as `ROLLBACK_CONFLICT` (`recovery_entries`) until reconciled (`rollback` with `reconcile: true`). Promotion ALWAYS transitions tasks to `IMPLEMENTED`, NEVER directly to `VERIFIED` (`INV-4`); closure to `VERIFIED` remains exclusively server-owned via `action="verify"` (snapshot delta, isolated materialized-snapshot command proof or `independent_review_only`, distinct-effective-model passing re-review, commit-time recheck, and live drift detection to `REGRESSED`), and never unlocks Git gates (`INV-1`).

---

## CLI Subcommands Reference

```text
crossverify init [flags]                    Initialize config.yaml or non-destructively grant workspace writes (--workspace)
crossverify authorize [flags]               Interactive TTY scoped objective authorization (--objective, --status, --revoke)
crossverify review [flags]                  Run explicit budgeted local multi-model review on uncommitted changes
crossverify publish [flags]                 Opt-in feature-branch materialized validation, commit, and single-ref push
crossverify mcp                             Run Stdio MCP server (Antigravity, Codex, Claude)
crossverify audit [flags]                   Run a 3-stage verification audit (--roles, --cost-budget, --idempotency-key, ...)
crossverify reverify --id <id> [flags]      Continue an audit (--triage-only, --cold-start, --cost-budget, ...)
crossverify status [--workspace|--id <id>] [flags]  Inspect consolidated 11-field workflow status or single audit session (--wait, --json)
crossverify models [flags]                  List configured models, cross-family eligibility, and provider health (--providers, --caller-family, --json)
crossverify project <sync|invalidate|query|understand|discover|impact|improve|review|workflow-status> [flags]  Query workspace knowledge graph, architecture & business workflows, 4-bucket discovery, impact, improvement scans, and observational review/workflow views (read-only)
crossverify decisions --id <id> [flags]     List immutable advisory decision records for an audit (--json)
crossverify findings --id <id> [flags]      List/filter enriched findings (--severity, --category, --validation-state) or verify replay (--replay, --json)
crossverify tasks [list] --id|--audit <id> [flags]  List improvement tasks and live workspace drift status (--json)
crossverify tasks approve --audit <id> --task <id> --reason "..." [--opt-in-optional]  Human-only interactive TTY approval for task execution (`--opt-in-optional` required for optional product opportunities; blocked in PreToolUse)
crossverify tasks confirm --audit <id> --task <id> --attempt <id> --patch-sha <sha> --base-sha <sha> --reason "..."  Human-only TTY patch-bound confirmation for consequential task promotions (blocked in PreToolUse)
crossverify approve --id <id> --reason "..."  Human-only interactive TTY sign-off for code_delivery Git gate (blocked in PreToolUse)
crossverify override init [--rotate]        Human-only TTY passphrase enrollment / rotation
crossverify override --action <commit|push|merge> --reason "..." [flags]  Mint short-lived bound override token (TTY only)
crossverify override revoke --id <id>       Revoke an issued override token (TTY only)
crossverify cancel --id <id> [flags]        Cancel a running audit (--attempt-id, --idempotency-key)
crossverify gc [flags]                      Run 4-root pinned session GC & crash-safe archival (--max-age 30d, --dry-run, --archive=true|false, --sessions-dir, --json)
crossverify eval [flags]                    Run 12-dimension engineering quality, 3-arm independent, workflow FP/FN & coding-task benchmarks (--benchmarks-dir, --phase5=true|false, --live, --enable-live-runner, --budget-usd, --human-eval-dir, --json)
crossverify eval coding-live [flags]        Run 10-stage real coding agent live validation with strict authorization/budget/confinement gates (separate from scripted regression)
crossverify eval human export --out <dir> [flags]  Export blind human engineer evaluation packets + sealed key map + trusted export-time manifest + submission template
crossverify eval human attest --dir <dir> --by <operator> [flags]  Human-only interactive TTY attestation writing trusted external operator receipt (unconditionally blocked in PreToolUse)
crossverify eval human import --dir <dir> [--min-raters <n>] [--json]  Validate export manifest + external receipt and score all 7 human-eval metrics with applicability flags
crossverify doctor [--config <path>]        Verify config, provider connectivity, circuit states, and usable cross-family models
crossverify trust add <workspace_path>      Trust SHA-256 hash of repo-local .crossverify.yaml verify_commands
crossverify hook <pre-tool|user-prompt|pre-invocation|post-tool|stop|install|git-pre-commit|git-pre-push>  Host lifecycle, installer & Git gate hooks
crossverify --help | --version
```

---

## Session Lifecycle, Fingerprinting & Quality Evaluation

- **4-Root Pinned Session GC & Archival (`crossverify gc`):** Retains sessions pinned by active jobs/leases, unexpired Git auth bindings (`PassBinding`/`HumanApproval`), transitive baseline/re-review/knowledge-graph links, or unexpired idempotency receipts. Expired unpinned sessions are atomically archived into self-verifying `archive/<audit_id>.bundle.json` bundles (or deleted with `--archive=false`), supporting read-only lookup fallback by stable `audit_id` while Git hook authorization scans strictly live sessions only.
- **12-Dimension, 3-Arm Independent, Real-World Workflow FP/FN, Coding-Task, 10-Stage Live Coding & Blind Human Benchmarks (`crossverify eval` & `internal/eval`):** Runs the offline deterministic Phase 5 12-dimension engineering quality suite (`--phase5=true`, enforcing all 7 extended quantitative release floors) plus the **12-project independent real-world benchmark corpus** separated into **disjoint cohorts** (`CuratedFixtures` 5, `ExternalRepos` 5 pinned MIT/BSD slices `go-chi/chi`/`honojs/hono`/`Kludex/starlette`/`hibiken/asynq`/`encode/httpx`, `LiveInternalRepos` 2 internal Go slices), paired with a dedicated **Real-World Business Workflow FP/FN evaluator** (`WorkflowAccuracy`: 24+ built-in cases + 5 external OSS slices covering all 8 real-world patterns across `go`/`typescript`/`python`/`polyglot`, per-language `ByLanguage` & per-detector `ByDetector` metrics, scoped abstention assertions, and zero `absence_confirmed_violations`), scripted offline **Coding Task Quality benchmark** (`CodingTaskQuality`), `CrossLanguageQuality`, and separate **3-arm evaluation** (`StaticOnly`, `SingleModel`, `MultiModel`, reporting paired `SingleVsStatic`, `MultiVsStatic`, and `MultiVsSingle` deltas under one engine-owned suite-wide `SecondaryCostLedger` ceiling when live; offline `ModelAssisted.executed=false`). Separately from scripted offline regression, **`crossverify eval coding-live`** (`eval.RunLiveCodingEval`) executes **10-stage real coding agent validation** (`project_understanding` -> `requirement_discovery` -> `implementation_planning` -> `code_generation` -> `workspace_modification` -> `test_execution` -> `failure_diagnosis` -> `iterative_repair` -> `independent_verification` -> `knowledge_update`) under strict fail-closed admission (`AuthorizeLiveCoding`, `EnableLiveRunner`, positive finite `BudgetUSD`, cross-family enforcement, sandbox confinement / ambient secret scrubbing, reviewer commands disabled via `WithSuiteDisableReviewerCommands(true)`, and shared async suite budget accounting), reporting `HostAgentMetrics` separately from CrossVerify `OrchestrationMetrics` (`depends_on_host_coding_agent: true`, never claiming autonomous code authoring). Live execution requires explicit `--live --enable-live-runner --budget-usd <cap>` (no env-var override) plus configured credentials and fails closed without synthesizing metrics. **Hardened Independent Human Engineer Evaluation** defaults strictly to `executed=false`, `status="not_conducted"` with all 7 metric applicability flags `false` (`useful_recommendation_precision`, `missed_requirement_rate`, `architecture_insight_quality`, `functional_improvement_value`, `false_positive_rate`, `developer_acceptance_rate`, `inter_rater_agreement`) and maintains strict **3-way unpooled `provenance_breakdown`** (`pooled: false` across `self_generated_fixtures`, `live_model_results`, and `independent_human_evaluations`); real blind scoring uses `crossverify eval human export --out <dir>` (writing an authoritative export-time manifest in the trusted operator state root), interactive TTY-only `crossverify eval human attest --dir <dir> --by <operator>` (writing an external operator receipt in the trusted root and unconditionally blocked for agents in `PreToolUse` across all 4 hook modes), `crossverify eval human import --dir <dir> [--min-raters <n>]` (supporting mixed legacy + new submissions without fabricating missing metrics), and `crossverify eval --human-eval-dir <dir>`. (`--phase5=false` runs 7-archetype CI replay.)
- **Streaming `v2:` Workspace Fingerprints:** Computes `v2:<sha256>` workspace fingerprints via a Git fast path (index blob OIDs + live dirty/untracked files) with a bounded streaming non-Git directory-walk fallback, maintaining backward compatibility with legacy `v1` improvement task snapshots.
- **Gemini Discovery & `F-002` Billing Bounds:** `google_gemini` paginates `GET /v1beta/models` filtering for `generateContent`-capable models and enforces `F-002` fail-closed `thinkingBudget` reservation bounds on an explicit allowlist of documented models whenever `cost_budget_usd` is active.

---

## Documentation Index

- **Setup & Operations:** [docs/setup-desktop.md](docs/setup-desktop.md) · [THREAT_MODEL.md](THREAT_MODEL.md)
- **Agent Rules & Workflow Skill:** [rules/AGENTS.md](rules/AGENTS.md) · [skills/crossverify/SKILL.md](skills/crossverify/SKILL.md)
- **Architecture & Subsystem Designs:**
  - [docs/architecture/crossverify-10x-architecture.md](docs/architecture/crossverify-10x-architecture.md) — Full 19-package modular-monolith architecture, AST boundaries, lock hierarchy, and security invariants.
  - [docs/architecture/provider-adapter-design.md](docs/architecture/provider-adapter-design.md) — 5 provider adapters, egress policy, redirect blocking, recipient binding, cost ledger, and Dual-Plane redaction.
  - [docs/architecture/discussion-engine-design.md](docs/architecture/discussion-engine-design.md) — Atomic `CollabStore`, canonical finding IDs, 14-state lifecycle, and bounded 5-round debate protocol.
  - [docs/architecture/decision-ledger-design.md](docs/architecture/decision-ledger-design.md) — Immutable SHA-256 advisory decision ledger.
  - [docs/architecture/independent-analysis-design.md](docs/architecture/independent-analysis-design.md) — Pre-rationale functional baseline & standalone `BaselineStore`.
  - [docs/architecture/improvement-engine-design.md](docs/architecture/improvement-engine-design.md) — Improvement task DAG, CAS concurrency, materialized verification, and drift invalidation.
- **Benchmarks & Audit Reports:**
  - [docs/benchmarks/functional-blind-spot-benchmark.md](docs/benchmarks/functional-blind-spot-benchmark.md) — Functional blind-spot benchmark (Config A vs B vs C).
  - [docs/audits/crossverify-10x-implementation-report.md](docs/audits/crossverify-10x-implementation-report.md) — CrossVerify 10X implementation & verification report.
  - [docs/audits/phase-3-production-hardening-report.md](docs/audits/phase-3-production-hardening-report.md) — Core security gate hardening, fuzzing, and 10,000-audit stress profiling report.
