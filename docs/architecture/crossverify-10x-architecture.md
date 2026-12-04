# CrossVerify 10X — Modular-Monolith Architecture Guide

CrossVerify 10X is a single-binary, zero-daemon Go modular monolith (`stdlib` + `gopkg.in/yaml.v3` only) that combines:
1. A **Production-Grade AI Coding Security Gate** (deterministic 3-stage cross-family verification, Gate `v2.0` policy synthesis, fail-closed `PreToolUse` shell parser + native Git `pre-commit`/`pre-push` enforcement, and human-only `approve`/`override` authorization); and
2. A **Multi-Model Collaborative Engineering & Independent Software Verification Platform** (5 heterogeneous provider adapters, workspace egress governance, audit-wide cost admission, 10 decoupled logical reviewer roles, pre-rationale functional baselines, bounded 5-round technical debates, immutable advisory decision records, and server-verified improvement tasks).

---

## 1. 19-Package Modular-Monolith Layout

CrossVerify 10X is organized into **19 Go packages** (`cmd/crossverify` + 18 `internal/*` packages) with strict unidirectional layering enforced by AST tests in `internal/types/boundaries_test.go`:

| Layer | Package | Responsibility | AST Import Contract |
|---|---|---|---|
| **Entrypoint** | `cmd/crossverify` | Thin OS-signal-aware CLI entrypoint delegating to `internal/cli.Run`. | Must never import `persistence` or `transport`. |
| **Domain Core** | `internal/types` | Pure value types, enums, comparable `Finding`, 14-state `CollaborationState`, `ModelPricing`, `RecipientIdentity`, `TranscriptRecipientBinding`, `CostLedgerSnapshot`, `ReviewerRoleSpec`, and `ReviewerPerformanceProfile` (`WilsonScoreLowerBound`). | **Go stdlib ONLY** (including unit tests); zero displaced persistence/transport structs. |
| **Shared Utilities** | `internal/pathutil` | Canonical workspace root resolution and symlink containment (`ResolveWorkspacePath`) shared by `sandbox`, `gate`, and `orchestrator`. | Stdlib only. |
| **Schema & Wire Contracts** | `internal/persistence` | On-disk JSON schema models ONLY: v2 `Session`, v1 `CollabState`, v1 `StandaloneBaselineRecord`, v1 `IdempotencyLedger`, v1 `ReviewerProfileLedger`, v1 `HumanOverrideAuth`, v2 `HumanOverride`. | Stdlib + `internal/types` only (never `transport`). |
| **Schema & Wire Contracts** | `internal/transport` | MCP/CLI wire request & response DTOs ONLY (`StartAuditRequest`, `ReverifyRequest`, `AuditResponse`, `ModelsResponse`, `Baseline*`, `Findings*`, `Discuss*`, `Decide*`, `Tasks*`). | Stdlib + `internal/types` only (never `persistence`). |
| **Configuration** | `internal/config` | Separates on-disk `RawConfig` (preserving `${ENV_VAR}` placeholders verbatim, sole input to `Save`) from resolved `RuntimeConfig` (`*Config`); 5 provider configs, `EgressPolicy`, pricing resolution, cross-family model selection & failover, `.crossverify.yaml` SHA-256 trust store. | Never imports `persistence`, `transport`, or `session`. |
| **Workspace Sandbox** | `internal/sandbox` | Strict read-only workspace reads, hardened Git snapshot/diff collection, trusted `RunVerifyCommand`, and Dual-Plane secret redaction (`RedactSecrets`, Plane 1 raw hashes vs Plane 2 post-redaction ranges). | Never imports `persistence`, `transport`, or `session`. |
| **Prompting** | `internal/prompts` | 3-stage, option-selection, triage, collaboration, and pre-rationale baseline prompt builders with `WrapUntrustedData` inter-model delimiters and structured JSON extraction. | Never imports `persistence`, `transport`, or `session`. |
| **Role Specialization** | `internal/roles` | 10 declarative logical reviewer roles, deterministic `SelectRoles`, `AssignRolesToReviewers`, and `RenderRolePromptSection`. | **Imports `internal/types` ONLY** (+ stdlib). |
| **Deterministic Gate** | `internal/gate` | Single authoritative pure deterministic Gate `v2.0` policy & synthesis engine (Rules 1–3, zero-tolerance `RedactedLineRanges`, `PathFactsView`, `SynthesizeMultiModelWithFacts`). Zero live filesystem I/O inside store transactions. | Never imports `persistence`, `transport`, `session`, `collab`, `roles`, or `eval`. |
| **Model Engine** | `internal/engine` | Gate-free multi-provider transport (`magpie`, `openai_compat`, `anthropic`, `google_gemini`, `ollama`), canonical conversation IR, compaction, retry/backoff, circuit breakers, workspace `egress_policy`, fail-closed 3xx redirect blocking, digest-bound `TranscriptRecipientBinding`, audit-wide `CostLedger`, and `MultiProviderEngine` / `AgenticRunner`. | Never imports `gate`, `collab`, `persistence`, `transport`, or `session`. |
| **Collaboration Core** | `internal/collab` | Pure domain engines for 14-state lifecycle validation, claim-unique `CanonicalFindingID`, 5-round bounded debate & Rule 1 fresh-evidence withdrawal guard, server-side evidence verifier, immutable digest-bound `DecisionRecord` ledger, pre-rationale `AnalysisBaseline` & gap diffing, deterministic `ReplayAuditState`, and `ImprovementTask` DAG + materialized-snapshot verification. | Never imports `persistence`, `transport`, `session`, `gate`, or `hook`. |
| **Evaluation & Profiling** | `internal/eval` | Functional blind-spot benchmark harness (comparing Config A single-model, Config B cross-model review, and Config C baseline-first + debate + validation) and Wilson lower-bound reviewer performance evaluation. | Isolated from `gate` and `hook`. |
| **Atomic Persistence** | `internal/session` | Cross-process file-locked atomic storage (`Store`, `CollabStore`, `BaselineStore`, `IdempotencyStore`, reviewer profile store), `KeyedMutex` with empty-map bucket reclamation, and legacy v1-to-v2 migration. | Never imports `transport`. |
| **Security Enforcement** | `internal/hook` | 4-layer acyclic delivery gate (`L1` stdlib-only POSIX/PowerShell/CMD shell parser, `L2` Git target resolver, `L3` `Authorizer` & override verification, `L4` `PreToolUse` / `git-pre-commit` / `git-pre-push` enforcer). | Never imports `transport`, `collab`, `roles`, or `eval`; only `auth.go` may import `persistence`. |
| **Orchestration** | `internal/orchestrator` | Thin `Service` facade over decomposed coordinators (`coordinator`, `dispatcher`, `post_round`, `reverify`, `recovery`, `jobs`, `baseline`, `findings`, `discuss`, `decide`, `tasks`) owning authoritative Gate evaluation, attempt ownership, and crash recovery. | Connects `engine`, `gate`, `collab`, `roles`, `session`, `persistence`, `transport`. |
| **MCP Interface** | `internal/mcp` | Stdio JSON-RPC 2.0 server exposing all 10 tools (5 preserved + 5 additive), progress notifications, in-flight cancellation, and recursive response secret redaction. | Never imports `persistence` or `session`. |
| **CLI Interface** | `internal/cli` | Terminal subcommands (`mcp`, `audit`, `reverify`, `status`, `models`, `decisions`, `findings`, `tasks`, `approve`, `override`, `cancel`, `doctor`, `trust`, `hook`), pure-stdlib no-echo TTY prompts, and credential redaction. | Wires `config`, `session`, `engine`, `orchestrator`, `mcp`, `hook`. |
| **E2E Verification** | `internal/integration` | Real-Git 17-scenario hook differential parity matrix, real PTY / Win32 ConPTY interactive terminal tests, process-kill crash recovery, and multi-component integration tests. | Test-only verification package. |

---

## 2. AST-Enforced Dependency Graph

`TestPackageDataArchitectureBoundaries` (`internal/types/boundaries_test.go`) parses every `.go` file via `go/parser` and verifies the acyclic dependency graph on every test and CI run:

```mermaid
flowchart TD
    CMD["cmd/crossverify"] --> CLI["internal/cli"]
    CLI --> MCP["internal/mcp"]
    CLI --> ORCH["internal/orchestrator"]
    CLI --> HOOK["internal/hook"]
    CLI --> SESS["internal/session"]
    CLI --> ENG["internal/engine"]
    CLI --> CFG["internal/config"]

    MCP --> ORCH
    MCP --> TRANS["internal/transport"]
    MCP --> SBX["internal/sandbox"]

    ORCH --> ENG
    ORCH --> GATE["internal/gate"]
    ORCH --> COLLAB["internal/collab"]
    ORCH --> ROLES["internal/roles"]
    ORCH --> SESS
    ORCH --> PERS["internal/persistence"]
    ORCH --> TRANS
    ORCH --> PRM["internal/prompts"]
    ORCH --> SBX
    ORCH --> CFG

    HOOK --> SESS
    HOOK --> PERS
    HOOK --> SBX
    HOOK --> CFG

    ENG --> CFG
    ENG --> SBX
    ENG --> PRM
    ENG --> PATH["internal/pathutil"]

    COLLAB --> SBX
    COLLAB --> PRM
    COLLAB --> PATH

    EVAL["internal/eval"] --> COLLAB
    EVAL --> ROLES
    EVAL --> SESS
    EVAL --> PERS

    SESS --> PERS
    SESS --> CFG

    GATE --> PATH
    SBX --> PATH

    PERS --> TYPES["internal/types (stdlib only)"]
    TRANS --> TYPES
    ROLES --> TYPES
    CFG --> TYPES
    GATE --> TYPES
    ENG --> TYPES
    COLLAB --> TYPES
    SBX --> TYPES
    PRM --> TYPES
```

**Hard Security & Modularity Firewalls Enforced by AST:**
- **`internal/engine` is strictly Gate-free and Collab-free:** `engine` never imports `gate`, `collab`, `persistence`, `transport`, or `session`.
- **`internal/gate` and `internal/hook` are strictly Advisory-free (`INV-1`):** Neither `gate` nor `hook` may ever import `collab`, `roles`, or `eval`. Advisory discussions, finding enrichments, baselines, decisions, and tasks are structurally incapable of mutating `PassBinding` or unlocking Git hooks.
- **`internal/types` is stdlib-only:** Guarantees zero transitive leakage of YAML, HTTP, persistence, or wire DTO dependencies into the core domain model.

---

## 3. Gate-Free `internal/engine` -> Authoritative Gate Ownership (`F-003`)

CrossVerify 10X cleanly decouples model transport and multi-turn tool execution from deterministic Gate policy enforcement:

1. **Engine Execution Seam (`internal/engine/engine.go`):**
   - `MultiProviderEngine.RunRound` drives the agentic read-only tool loop across primary and failover `ProviderAdapter`s, tracking server-observed `FileEvidence`, `StagedPaths`, `StagedDigests`, `ExecutedCmds`, and `CarriedFailedCmds`.
   - When the model returns a non-tool-call candidate response, `engine` invokes the caller-supplied `PostTurnValidator(TurnValidationInput) -> TurnValidationResult` callback without knowing any Gate policy rule.
2. **Authoritative Orchestrator Evaluation (`internal/orchestrator/dispatcher.go`, `post_round.go`):**
   - `internal/orchestrator` supplies the `PostTurnValidator` closure calling `internal/gate` (`EvaluateRound`).
   - It **unconditionally overwrites** model-reported `Stage2CodeAndTests.CommandsRun` with server-observed command executions, carries failed-command obligations (`CarriedFailedCmds`) across failover candidates, and enforces Rule 1 (verified evidence), Rule 2 (staged coverage), and Rule 3 (failed command non-PASS).
   - Before accepting, persisting, or minting `PassBinding`, `orchestrator` asserts exact 6-tuple identity via `authoritativeEvalKey`:
     `(AuditID, AttemptID, Round, ReviewerAlias, CandidateIndex, Turn)`.
   - Any stale, out-of-band, or unvalidated candidate turn is rejected fail-closed.

---

## 4. Persistence Architecture & Storage Layout (`F-002`, `F-004`, `F-016`)

All CrossVerify runtime state lives under `<sessionsDir>` (default `%APPDATA%\crossverify\sessions\` on Windows, `~/.config/crossverify/sessions/` on macOS/Linux, overridable via `CROSSVERIFY_SESSIONS_DIR`), while workstation override credentials live exclusively in the OS user profile directory:

```text
<UserProfileConfigDir>/
  config.yaml                      # RawConfig (${ENV_VAR} preserved verbatim; Save rejects resolved Config)
  override_auth.json               # HumanOverrideAuth (SchemaVersion = 1, PBKDF2-SHA256 600k iters, env-tamper-proof)
  override_auth.lock               # Dedicated rotation/auth lock

<sessionsDir>/                     # Mode 0700 (files 0600, O_EXCL atomic temp + fsync + rename, O_NOFOLLOW)
  <auditID>.json                   # Core v2 delivery Session (SchemaVersion = 2, PassBinding, HumanApproval)
  <auditID>.lock                   # Per-audit OS advisory file lock
  <auditID>.cancel                 # Attempt-scoped cancellation marker
  collab/
    <auditID>.json                 # Unified atomic CollabState sidecar (CollabSchemaVersion = 1)
    <auditID>.lock                 # Per-audit collaboration sidecar lock
  baselines/
    <baselineID>.json              # Immutable standalone StandaloneBaselineRecord (BaselineSchemaVersion = 1)
    <baselineID>.lock              # Per-baseline file lock
    idempotency.json               # Standalone baseline idempotency receipts (max 512 / 7d TTL)
    idempotency.lock               # Baseline idempotency ledger lock
  idempotency/
    ledger.json                    # Two-step verify_start intent ledger (SchemaVersion = 1, max 4096 / 7d TTL)
    ledger.lock                    # Start-intent ledger lock
  profiles/
    reviewers.json                 # Cross-session ReviewerProfileLedger (ProfileSchemaVersion = 1, Wilson scores)
    reviewers.lock                 # Dedicated profile lock (strictly separate from audit/collab locks)
  overrides/
    ovr_<hex>.json                 # HumanOverride record (SchemaVersion = 2; binds RemoteRef & TargetBranch)
    ovr_<hex>.lock                 # Per-override file lock
```

### Core Storage Guarantees
- **v2 Core Session Preservation (`F-002`):** `<sessionsDir>/<auditID>.json` stays strictly on `SchemaVersion = 2` with its exact v2 `PassBinding` and `HumanApproval` contracts. Existing v2 hooks and rollback pairings continue working unchanged because all 10X collaboration, cost, and recipient-binding state lives in sidecar stores.
- **Single Atomic Collaboration Commit Point (`F-004`):** `CollabStore.UpdateTx` and `CollabStore.UpdateTxCAS` co-publish `CollaborationState`, `PendingDecisionThreadIDs`, `ActiveAttempt`, `AttemptLog`, `CostLedger`, `RecipientBindings`, `AppliedOpIDs` (bounded to `256` entries / `7d` TTL), `Baselines`, `Enrichments`, `Evidence`, `Threads`, `Proposals`, `Decisions`, and `Tasks` in one atomic `O_EXCL` temp write + `fsync` + rename with monotonic `Revision` bumping.
- **Standalone Pre-Audit Baselines (`F-016`):** `BaselineStore` allows `verify_baseline(action="create")` on a fresh workspace with zero prerequisite `audit_id`, binding `(NormalizedWorkspacePath, RequirementsSHA256, WorkspaceSnapshotSHA, BaselineDigest)` immutably before `verify_start(baseline_id=...)` adopts a digest-verified copy into `collab/<auditID>.json`.
- **Recoverable Two-Step Start Idempotency (`F-009`):** `IdempotencyStore.ExecuteStartIntent` persists a `PENDING` lease (`OwnerPID`, `LeaseExpiresAt`) before calling `Store.SaveNew`, healing or reclaiming crashed starts deterministically without duplicate audits or wedged live-PID leases.
- **Separately Locked Reviewer Profiles (`F-004`):** `<sessionsDir>/profiles/reviewers.json` uses its own `profiles/reviewers.lock` so cross-session profile updates never contend with or deadlock against per-audit `<auditID>.lock` or `collab/<auditID>.lock`.
- **Independent Completed-Audit Crash Recovery (`INV-7`):** `CollabStore.FinalizeInterruptedCollab` tracks `CollabActiveAttempt` (`AttemptID`, `OwnerPID`, `Kind`, `ThreadID`, `TaskID`) independently of core `Session.Status == JobCompleted`, cleanly recovering orphaned mid-debate or mid-validation crashes while preserving all prior thread turns.

---

## 5. Deadlock-Free Lock Hierarchy

CrossVerify enforces a strict acyclic lock ordering across in-process `session.KeyedMutex` locks and cross-process OS advisory file locks (`flock` on Unix with `O_NOFOLLOW`, `LockFileEx` on Windows):

| Level | Lock Resource | Owner | Nesting Rule |
|---|---|---|---|
| **L0 (Outer)** | `idempotency/ledger.lock` | `IdempotencyStore` | May acquire **L1 (`<auditID>.lock`)** inside `ExecuteStartIntent` (`Claim -> SaveNew -> Commit/Reconcile`). Never acquired while holding L1, L2, or any leaf lock. |
| **L1** | `<sessionsDir>/<auditID>.lock` | `session.Store` | Owns atomic core `Session` writes (`Store.UpdateTx`, `ApproveAudit`). Never performs live Git/FS reads or network calls while held; never acquires L0. |
| **L2** | `<sessionsDir>/collab/<auditID>.lock` | `session.CollabStore` | Owns atomic `CollabState` commits (`UpdateTx`, `UpdateTxCAS`, `ClaimCollabAttempt`, `ReleaseCollabAttempt`). Never acquires L0 or L1 while held. |
| **Leaf A** | `baselines/idempotency.lock` -> `baselines/<baselineID>.lock` | `session.BaselineStore` | Independent leaf locks; never nested inside L0/L1/L2. |
| **Leaf B** | `profiles/reviewers.lock` | Profile store | Strictly standalone cross-session lock (`F-004`); updated strictly outside L1 and L2. |
| **Leaf C** | `override_auth.lock` / `overrides/ovr_<id>.lock` | `session.Store` (overrides) | Strictly standalone authorization locks; never nested with audit/collab locks. |

**In-Process Synchronization Invariants:**
- **`KeyedMutex` Non-Nesting & Memory Reclamation (`internal/session/keyedlock.go`):** `KeyedMutex` never holds its internal table mutex `k.mu` and per-key `entry.mu` simultaneously. Once active entries drain after crossing `reclaimThreshold = 1024`, the empty Go map is reallocated to release backing hash buckets (verified to `0` leaked locks and `+0.03–0.09 MiB` heap delta across 10,000-audit stress tests).
- **Zero Blocking I/O Under Store Locks:** All LLM HTTP requests, sandbox command executions, Git snapshots, and `gate.CaptureSynthPathFacts` run strictly outside `Store.UpdateTx` and `CollabStore.UpdateTx`.

---

## 6. Multi-Provider Engine, Egress Security & Cost Admission (`F-006`, `F-008`)

Detailed specification: [provider-adapter-design.md](provider-adapter-design.md).

### 6.1 Five Supported Provider Adapters (`internal/engine`)
1. **`magpie`** (`provider_magpie.go`): Local Magpie gateway supporting `openai_chat` (`/chat/completions`) and `anthropic_messages` (`/messages` with `cache_control` and `thinking`), discovery via `GET /models`. Explicit `providers.magpie` overrides legacy `magpie:` with a diagnostic warning on `base_url` conflict.
2. **`openai_compat`** (`provider_openai.go`): OpenAI and OpenAI-compatible gateways supporting `openai_chat` (`/chat/completions`) and `openai_responses` (`/responses`), discovery via `GET /models`.
3. **`anthropic`** (`provider_anthropic.go`): Native Anthropic Messages API (`/v1/messages`) with `x-api-key`, `anthropic-version`, prompt `cache_control`, and `thinking.budget_tokens`, discovery via `GET /v1/models`.
4. **`google_gemini`** (`provider_gemini.go`): Native Gemini API (`/v1beta/models/<model>:generateContent`) with `x-goog-api-key`, function declarations, `thinkingConfig`, and `usageMetadata`, discovery via `GET /v1beta/models`.
5. **`ollama`** (`provider_ollama.go`): Local Ollama (`/api/chat`, discovery via `GET /api/tags`), zero API key required, explicit zero-cost pricing, `IsExternal() == false` on loopback.

### 6.2 Workspace `egress_policy` & Fail-Closed 3xx Redirect Blocking
- Configured per repository under `projects.<workspace>.egress_policy` (`local_only`, `allowed_providers`, `allowed_hosts`).
- Enforced before every primary and failover dispatch (`CheckEgressPolicy`) and inside `egressCheckedTransport`. When `local_only: true`, non-loopback URLs, non-local provider types (only `ollama` and loopback `magpie` allowed), and proxy environment variables are rejected fail-closed (`ErrEgressPolicyDenied`).
- `NewProviderHTTPClient` installs a `CheckRedirect` hook that unconditionally blocks **all HTTP 3xx redirects** (`ErrRedirectBlocked`) on LLM `Chat` POST calls, preventing both cross-host transcript leakage and unbudgeted redirect resends.
- Neither `ErrEgressPolicyDenied` nor `ErrCostBudgetExceeded` ever triggers silent provider failover.

### 6.3 Digest-Bound `TranscriptRecipientBinding`
- Every persisted reviewer wire transcript is paired in `collab/<auditID>.json` with a 5-field `RecipientIdentity` (`ProviderName`, `NormalizedEndpoint`, `RoutingIdentity`, `CanonicalModelID`, `Dialect`), exact `TranscriptSHA256`, and `TranscriptGeneration`.
- Warm-resume is allowed **only** when all 5 recipient dimensions plus exact transcript SHA-256 and generation match identically. Any endpoint/routing change, failover, split-write crash, legacy overwrite, or missing binding forces `ColdStart = true`.

### 6.4 Provider-Backed Audit `CostLedger` (`F-008`)
- Shared across all parallel reviewers, retries, failovers, and collaboration turns for an audit and durably persisted in `collab/<auditID>.json`.
- **Pre-Send Upper Bound:** Direct adapters conservatively bound input tokens from exact serialized UTF-8 HTTP request bytes plus protocol framing overhead and explicit wire output/reasoning caps. Configurable gateways (`magpie`) fail closed (`ErrUnboundedGatewayBilling`) under active `cost_budget_usd > 0` unless explicitly configured with a finite `billing_overhead_multiplier >= 1.0` until real provider-backed preflight token counting is implemented (`supports_preflight_count` does not bypass this overhead requirement). Unpriced non-Ollama models fail closed (`ErrUnknownModelPricing`) unless model/provider pricing or `fallback_pricing_per_1m` is configured.
- **Settlement & Uncertain Retention:** Complete responses settle exact `actualCost` into `SpentUSD`; if `actualCost > reservedMaxCost`, the ledger records true spend and permanently trips `BoundViolated = true` fail-closed. Ambiguous post-write timeouts/EOF or unreported usage move the full reservation into `UncertainUSD` (retained against remaining budget across restarts) before any retry is admitted.

---

## 7. Dual-Plane Egress Redaction & Gate Integrity (`F-007`)

CrossVerify separates server-side integrity hashing from reviewer-visible evidence delivery so secrets never leave the workstation and redacted lines can never be falsely credited as inspected:

- **Plane 1 — Server-Only Raw Fingerprinting (`sandbox/fs.go`, `orchestrator/post_round.go`):** Captures exact raw file hashes (`ContentSHA256` / `SourceContentSHA256`, `ContentLFSHA256` / `SourceLFSHA256`) strictly in-process for committed-blob verification and mid-round drift detection.
- **Plane 2 — Post-Redaction Delivered Evidence (`sandbox/redact.go`, `sandbox/git.go`):** Before any file content, diff, tool output, MCP response, or CLI diagnostic is returned or sent to an LLM provider, `sandbox.RedactSecrets` masks secrets (API keys `sk-*`, GitHub/AWS/Google/Slack tokens, PEM private keys, `Bearer` headers, `ovr_*` tokens, credential assignments) and records explicit `VisibleLineRanges` and `RedactedLineRanges`.
- **Zero-Tolerance Gate Rule 1 (`gate/evidence.go`):** Evaluates `RedactedLineRanges` with **zero tolerance** before applying the +-5-line tolerance window, ensuring adjacent visible lines never credit redacted target lines.
- **Post-Redaction Gate Rule 2 Staged Credit (`sandbox/git.go`):** Computes staged coverage strictly on final delivered bytes after both redaction and truncation, excluding truncated sections or content-hunk files containing redacted lines while crediting verified untruncated metadata-only changes separately.

---

## 8. Ten Decoupled Logical Reviewer Roles (`internal/roles`)

Reviewer perspectives are declarative logical roles decoupled from physical model aliases, selected deterministically by `roles.SelectRoles` (honoring explicit caller `roles` overrides or scoring adaptively from `AuditType`, `ChangedPaths`, and `Objective`) and assigned round-robin across configured cross-family reviewers:

| # | Role ID | Name | Primary Focus | Default Weight |
|---|---|---|---|---:|
| 1 | `architecture_reviewer` | Architecture Reviewer | Package boundaries, acyclicity, module ownership, structural scalability | `0.90` |
| 2 | `security_reviewer` | Security Reviewer | Trust boundaries, auth/authz, injection, secret redaction, egress & `THREAT_MODEL.md` | `0.95` |
| 3 | `correctness_reviewer` | Correctness Reviewer | Functional logic, boundary conditions, finite state machines, error propagation | `1.00` |
| 4 | `functional_completeness_reviewer` | Functional Completeness Reviewer | Explicit/implied requirements, end-to-end user flows, business rules, acceptance criteria | `0.90` |
| 5 | `reliability_reviewer` | Reliability Reviewer | Concurrency safety, lock hierarchy, crash recovery, atomic persistence, retry/timeout bounds | `0.85` |
| 6 | `performance_reviewer` | Performance Reviewer | Complexity regressions, allocations, I/O amplification, lock contention, token efficiency | `0.80` |
| 7 | `testing_reviewer` | Testing Reviewer | Test integrity (`SOLID`/`SUSPECT`/`CHEATING`), assertion strength, adversarial regression coverage | `0.85` |
| 8 | `ux_workflow_reviewer` | UX & Workflow Reviewer | CLI/MCP/API ergonomics, actionable errors, safe defaults, backward compatibility | `0.80` |
| 9 | `maintainability_reviewer` | Maintainability Reviewer | Code clarity, dead code, abstraction debt, schema & documentation accuracy | `0.75` |
| 10 | `adversarial_challenger` | Adversarial Challenger | Red-teaming core assumptions, concrete counterexamples, second-order failure modes | `0.75` |

---

## 9. 14-State Collaboration Lifecycle & Advisory Boundary

CrossVerify 10X maintains an orthogonal 14-state audit-level `CollaborationState` (`internal/types/collab_lifecycle.go`, `internal/collab/state_machine.go`) separate from both core `JobStatus` (`running | completed | failed | cancelled | interrupted`) and thread-scoped `ThreadStatus` (`OPEN | CONVERGED | STALLED | UNRESOLVED | DECIDED`):

```mermaid
stateDiagram-v2
    [*] --> REVIEW_PENDING
    REVIEW_PENDING --> REVIEW_RUNNING
    REVIEW_PENDING --> CANCELLED
    REVIEW_RUNNING --> FINDINGS_AVAILABLE
    REVIEW_RUNNING --> VERIFIED
    REVIEW_RUNNING --> FAILED
    REVIEW_RUNNING --> CANCELLED

    FINDINGS_AVAILABLE --> DISCUSSION_PENDING
    FINDINGS_AVAILABLE --> DISCUSSION_ACTIVE
    FINDINGS_AVAILABLE --> VERIFICATION_RUNNING
    FINDINGS_AVAILABLE --> DECISION_PENDING
    FINDINGS_AVAILABLE --> REVIEW_RUNNING

    DISCUSSION_PENDING --> DISCUSSION_ACTIVE
    DISCUSSION_PENDING --> VERIFICATION_RUNNING
    DISCUSSION_PENDING --> DECISION_PENDING
    DISCUSSION_PENDING --> UNRESOLVED
    DISCUSSION_PENDING --> CANCELLED

    DISCUSSION_ACTIVE --> VERIFICATION_RUNNING
    DISCUSSION_ACTIVE --> DECISION_PENDING
    DISCUSSION_ACTIVE --> UNRESOLVED
    DISCUSSION_ACTIVE --> DISCUSSION_PENDING
    DISCUSSION_ACTIVE --> FAILED
    DISCUSSION_ACTIVE --> CANCELLED

    VERIFICATION_RUNNING --> DISCUSSION_ACTIVE
    VERIFICATION_RUNNING --> DECISION_PENDING
    VERIFICATION_RUNNING --> FINDINGS_AVAILABLE
    VERIFICATION_RUNNING --> FAILED
    VERIFICATION_RUNNING --> CANCELLED

    DECISION_PENDING --> IMPROVEMENT_PENDING
    DECISION_PENDING --> UNRESOLVED
    DECISION_PENDING --> VERIFIED
    DECISION_PENDING --> DISCUSSION_ACTIVE
    DECISION_PENDING --> REVIEW_RUNNING

    IMPROVEMENT_PENDING --> IMPLEMENTATION_RUNNING
    IMPROVEMENT_PENDING --> UNRESOLVED
    IMPROVEMENT_PENDING --> CANCELLED

    IMPLEMENTATION_RUNNING --> RE_REVIEW_PENDING
    IMPLEMENTATION_RUNNING --> UNRESOLVED
    IMPLEMENTATION_RUNNING --> CANCELLED

    RE_REVIEW_PENDING --> VERIFIED
    RE_REVIEW_PENDING --> DISCUSSION_ACTIVE
    RE_REVIEW_PENDING --> IMPLEMENTATION_RUNNING
    RE_REVIEW_PENDING --> FAILED
    RE_REVIEW_PENDING --> CANCELLED

    VERIFIED --> RE_REVIEW_PENDING
    VERIFIED --> REVIEW_RUNNING
    UNRESOLVED --> DISCUSSION_ACTIVE
    UNRESOLVED --> VERIFICATION_RUNNING
    UNRESOLVED --> DECISION_PENDING
    UNRESOLVED --> IMPROVEMENT_PENDING
    UNRESOLVED --> REVIEW_RUNNING
    FAILED --> REVIEW_RUNNING
    FAILED --> DISCUSSION_ACTIVE
    FAILED --> VERIFICATION_RUNNING
    FAILED --> RE_REVIEW_PENDING
    CANCELLED --> REVIEW_RUNNING
```

**Key Collaboration Subsystems:**
- **Claim-Unique Finding Identity (`F-015`):** `types.Finding` stays value-comparable (`==`, `slices.Equal`). Extended 10X metadata lives in `FindingEnrichment` keyed by server-owned `CanonicalFindingID` (`fnd:r<round>:<reviewer>:<raw_id>#<seq>`, `fnd:baseline:<baseline_id>:<item_id>#<seq>`, `fnd:discuss:<thread_id>:m<seq>:<local_id>#<seq>`). Ambiguous raw IDs fail closed with `AMBIGUOUS_FINDING_ID`.
- **Bounded 5-Round Debate (`discussion-engine-design.md`):** Enforces Rule 1 fresh-evidence checks on reviewer withdrawals/downgrades, lossless 5-slot `ThreadSummary`, stalemate detection (2 stagnant turns -> `ThreadStatus = STALLED`), and deterministic server-side evidence verification tie-break (`DECISION_PENDING` only when every disputed finding reaches `CONFIRMED|PARTIALLY_CONFIRMED|REJECTED` backed by `>= 1` `ServerObserved` evidence ref; otherwise `UNRESOLVED`).
- **Immutable Decision Ledger (`decision-ledger-design.md`):** Append-only SHA-256 `RecordDigest`-bound `DecisionRecord`s (`ACCEPT`, `PARTIAL_ACCEPT`, `REJECT`, `DEFER`, `NEEDS_MORE_EVIDENCE`) with `SupersedesDecisionID` chaining. Strictly advisory (`INV-1`): never mints `PassBinding` and never unlocks Git hooks.
- **Pre-Rationale Functional Baseline (`independent-analysis-design.md`):** Extracts `EXPLICIT`, `IMPLIED`, `OPTIONAL` (capped at advisory `SeverityLow` under Gate `v2.0`, `F-001`), and `NEEDS_CLARIFICATION` requirements before implementation rationale exists.
- **Server-Verified Improvement Tasks (`improvement-engine-design.md`):** Enforces `expected_revision` CAS, acyclic task DAGs, and 5 server-owned proofs for `VERIFIED` closure (snapshot delta, `MaterializeSnapshotDir` isolated trusted command execution, distinct-effective-model passing re-review, commit-time live snapshot recheck, and post-closure automatic drift invalidation to `REGRESSED`).

---

## 10. Tool & CLI Surface (5 Preserved + 5 Additive = 10 MCP Tools)

| Category | MCP Tool | Actions / Purpose | CLI Parity |
|---|---|---|---|
| **Preserved Core (5)** | `verify_start` | Start 3-stage audit (`code_delivery`, `design_or_plan`, `general_artifact`, blind `option_selection`); supports additive `roles`, `baseline_id`, `cost_budget_usd`, `idempotency_key`. | `crossverify audit` |
| **Preserved Core** | `verify_status` | Poll active/completed audit (`detail: compact|full`), auto-recovering orphaned core & collab attempts. | `crossverify status` |
| **Preserved Core** | `verify_reverify` | Continue audit with fixes, `triage_only: true` pre-code alignment, `cold_start`, `cost_budget_usd`, `idempotency_key`. | `crossverify reverify` |
| **Preserved Core** | `verify_cancel` | Cancel running audit/attempt with optional `attempt_id` fence and `idempotency_key`. | `crossverify cancel` |
| **Preserved Core** | `verify_models` | List host family, configured models, cross-family eligibility, optional `include_providers` health & `include_profiles` Wilson metrics. | `crossverify models`, `crossverify doctor` |
| **Additive 10X (5)** | `verify_baseline` | `create`, `get`, `compare` standalone or audit-attached pre-rationale functional baselines. | — *(MCP-driven workflow)* |
| **Additive 10X** | `verify_findings` | `list`, `get`, `validate` (server-observed file/command checks), `replay` (deterministic digest verification). | `crossverify findings` |
| **Additive 10X** | `verify_discuss` | `start`, `respond`, `rebut`, `history`, `summarize`, `park` bounded 5-round technical debates. | — *(MCP-driven workflow)* |
| **Additive 10X** | `verify_decide` | `record`, `list`, `get` immutable digest-bound advisory engineering decisions. | `crossverify decisions` |
| **Additive 10X** | `verify_tasks` | `create`, `list`, `get`, `update`, `verify` tracked improvement tasks with CAS, DAG checks, and live drift detection. | `crossverify tasks` |

---

## 11. Related Architecture, Setup, Benchmark & Audit Documentation

- **Detailed Component Designs:**
  - [provider-adapter-design.md](provider-adapter-design.md) — 5 provider adapters, resilience, egress policy, redirect blocking, recipient binding, cost admission, and Dual-Plane redaction.
  - [discussion-engine-design.md](discussion-engine-design.md) — Unified atomic `CollabStore`, canonical finding identity, 14-state lifecycle, 5-round debate protocol, and crash recovery.
  - [decision-ledger-design.md](decision-ledger-design.md) — Immutable SHA-256 decision records, outcomes, and advisory security boundary.
  - [independent-analysis-design.md](independent-analysis-design.md) — Pre-rationale functional baseline extraction and standalone `BaselineStore` contract.
  - [improvement-engine-design.md](improvement-engine-design.md) — Improvement task DAG, `expected_revision` CAS, materialized-snapshot execution, and drift invalidation.
- **Operations, Security & Setup:**
  - [setup-desktop.md](../setup-desktop.md) — Windows, macOS, and Linux build, multi-provider configuration, desktop MCP/hook wiring, upgrade cutover, and rollback procedures.
  - [THREAT_MODEL.md](../../THREAT_MODEL.md) — Explicit in-scope vs out-of-scope threat boundaries and severity calibration anchor.
- **Benchmarks & Audit Reports:**
  - [functional-blind-spot-benchmark.md](../benchmarks/functional-blind-spot-benchmark.md) — Functional blind-spot evaluation methodology and Config A vs B vs C benchmark results.
  - [crossverify-10x-implementation-report.md](../audits/crossverify-10x-implementation-report.md) — CrossVerify 10X end-to-end verification, security audit, and release readiness report.
  - [phase-3-production-hardening-report.md](../audits/phase-3-production-hardening-report.md) — Core security gate hardening, shell parser fuzzing (36.8M+ inputs), differential hook parity, and 10,000-audit leak profiling report.
