# CrossVerify 10X — Multi-Provider Adapter & Egress Security Design

## 1. Architectural Overview

CrossVerify 10X decouples model transport and provider dialects (`internal/engine`) from deterministic policy enforcement (`internal/gate`) and session orchestration (`internal/orchestrator`):

- **`internal/engine`** owns provider HTTP transport, canonical conversation IR, compaction, retry/backoff, circuit breakers, workspace egress enforcement, digest-bound transcript ownership, audit-wide pre-send cost admission (`CostLedger`), and the reusable `AgenticRunner`. It has **zero** dependency on `internal/gate` (enforced via AST test in `internal/types/boundaries_test.go`).
- **`internal/orchestrator`** owns authoritative Gate evaluation via `engine.PostTurnValidator`, unconditionally overwriting model-reported `commands_run` with server-observed executions, carrying failed-command obligations across failover candidates, and asserting exact `(AuditID, AttemptID, Round, ReviewerAlias, CandidateIndex, Turn)` identity before persistence or `PassBinding`.
- **`internal/config`** separates on-disk `RawConfig` (preserving `${ENV_VAR}` placeholders verbatim — the sole input accepted by `config.Save`) from in-memory resolved `RuntimeConfig` (`*Config`).

## 2. Supported Provider Adapters (`internal/engine`)

| Provider Type | Adapter File | Wire Protocol(s) | Discovery / Health | Notes |
|---|---|---|---|---|
| `magpie` | `provider_magpie.go` | `openai_chat` (`/chat/completions`), `anthropic_messages` (`/messages` + `cache_control` + `thinking`) | `GET /models` | Default backward-compatible gateway; explicit `providers.magpie` overrides legacy `magpie:` with diagnostic warning on `base_url` conflict. |
| `openai_compat` | `provider_openai.go` | `openai_chat` (`/chat/completions`), `openai_responses` (`/responses`) | `GET /models` | Supports OpenAI and OpenAI-compatible gateways with strict `api_format` validation. |
| `anthropic` | `provider_anthropic.go` | `anthropic_messages` (`/v1/messages`) | `GET /v1/models` | Native `x-api-key`, `anthropic-version`, prompt `cache_control`, and `thinking.budget_tokens`. |
| `google_gemini` | `provider_gemini.go` | `gemini_generate_content` (`/v1beta/models/<model>:generateContent`) | `GET /v1beta/models` | Native `x-goog-api-key`, function declarations, `thinkingConfig`, and `usageMetadata` (`cachedContentTokenCount`, `thoughtsTokenCount`). |
| `ollama` | `provider_ollama.go` | `ollama_chat` (`/api/chat`) | `GET /api/tags` | Local execution, zero API key required, zero-cost explicit pricing, `IsExternal() == false` on loopback. |

### Verification Scope Honesty
- All 5 adapters are verified via deterministic `httptest.Server` contract, retry, timeout, redirect-blocking, budget-bounding, and error-sanitization suites.
- Live end-to-end verification is explicitly attributed only to endpoints actually tested against live servers (e.g., local Magpie Gateway or configured local Ollama); unconfigured external cloud providers are reported as contract-tested / live-unverified.

## 3. Resilience & Fault Isolation (`resilience.go`)

- **Retry policy:** Full-jitter exponential backoff retrying HTTP `429` (honoring `Retry-After` integer seconds or HTTP-date clamped to `[1s, 60s]`), `500`/`502`/`503`/`504`, and transient transport/timeout/EOF errors.
- **Failover policy:** Triggered across heterogeneous `ProviderAdapter`s on HTTP `429`/`403`/`>=500`, open circuit breaker, and exhausted transport/timeout/DNS/EOF errors. Never fails over on `context.Canceled`, `ErrEgressPolicyDenied`, `ErrCostBudgetExceeded`, or billing-bound violations.
- **Per-provider circuit breaker:** Thread-safe `CLOSED -> OPEN -> HALF_OPEN` state machine isolating unhealthy endpoints without stalling healthy reviewers.
- **Error hygiene:** `ProviderError.BodySnippet` truncates raw HTTP error bodies to 4 KiB and runs `sandbox.RedactSecrets` before logging or surfacing.

## 4. Egress Security, Dual-Plane Redaction & Recipient Ownership

### 4.1 Workspace Egress Policy & Fail-Closed Redirect Blocking (`egress.go`)
- Configured per workspace under `projects.<workspace>.egress_policy` (`local_only`, `allowed_providers`, `allowed_hosts`).
- Enforced both before primary/fallback candidate dispatch and per outbound HTTP request via request context (`WithEgressPolicy`) inside the shared production HTTP transport (`NewProviderHTTPClient` / `egressCheckedTransport`).
- When `local_only: true`, non-loopback endpoints and non-local provider types are rejected fail-closed, and requests route through a dedicated proxy-free `http.Transport` (`Proxy = nil`) so ambient proxy environment variables cannot redirect local traffic off-box.
- `NewProviderHTTPClient` installs a `CheckRedirect` hook that unconditionally blocks all HTTP 3xx redirects (`ErrRedirectBlocked`), preventing both cross-host transcript leaks and unbudgeted redirect resends.

### 4.2 Digest-Bound `TranscriptRecipientBinding` (`runner.go`, `collab_store.go`)
- Every persisted reviewer transcript is paired with a 5-field `RecipientIdentity` (`ProviderName`, `NormalizedEndpoint`, `RoutingIdentity`, `CanonicalModelID`, `Dialect`), exact `TranscriptSHA256`, and `TranscriptGeneration` in `<sessionsDir>/collab/<auditID>.json`.
- Warm-resume is allowed **only** when all 5 recipient dimensions, `TranscriptSHA256`, and `TranscriptGeneration` match identically. Any endpoint/routing change, failover, split-write crash, legacy overwrite, or missing binding forces `ColdStart = true`.

### 4.3 Dual-Plane Source Fingerprinting vs Post-Redaction Delivery Credit (`sandbox/redact.go`, `gate/evidence.go`)
- **Plane 1 (Server-Only):** Raw source hashes (`ContentSHA256`/`SourceContentSHA256`, `ContentLFSHA256`/`SourceLFSHA256`) preserve exact committed-blob and drift detection (`orchestrator/post_round.go`).
- **Plane 2 (Delivered Evidence):** `sandbox/redact.go` masks secrets (`sk-*`, GitHub/AWS/Google/Slack tokens, PEM private keys, Bearer headers, `ovr_*`, credential assignments) and populates explicit `VisibleLineRanges` and `RedactedLineRanges`.
- **Gate Rule 1 (`gate/evidence.go`):** Enforces `RedactedLineRanges` with **zero tolerance** before applying the +-5-line tolerance window, preventing adjacent visible lines from crediting redacted targets.
- **Gate Rule 2 Staged Credit (`sandbox/git.go`):** Evaluates the final bytes delivered to the reviewer after both redaction and truncation, excluding any truncated section or any content-hunk file containing a redacted line while crediting verified untruncated metadata-only changes separately.

## 5. Provider-Backed Audit Cost Admission (`cost.go`)

- `CostLedger` is shared across all parallel reviewers, retries, failovers, and collaboration turns for an audit and backed by durable atomic `CollabStore.UpdateTx` reservation, settlement, and uncertain-spend persistence in `collab/<auditID>.json` before outbound sends (`BudgetStore`). Every audit uses the lazily initialized durable `CollabStore` budget authority from the first send, rechecks budget enforcement per turn, and atomically rejects and re-estimates bounds computed before ceiling activation (`ErrBudgetCeilingActivated`), including across retries (`F-005`). Attached operations can tighten the active ceiling (`min` of positive operation and stored budgets) but never raise the stored audit ceiling.
- **Pre-send upper bound (`EstimateMaxBillableUnits`):**
  - Direct adapters bound input tokens conservatively by exact serialized UTF-8 HTTP request bytes plus protocol framing overhead, paired with explicit wire output and reasoning caps (`max_tokens`/`max_output_tokens`/`thinking.budget_tokens`).
  - Configurable gateways (`magpie`) strictly require a finite `billing_overhead_multiplier >= 1.0` on budgeted runs (`cost_budget_usd > 0`), failing closed with `ErrUnboundedGatewayBilling` otherwise until real provider-backed preflight token counting is implemented (`supports_preflight_count` does not bypass this overhead requirement).
  - Unknown model pricing fails closed (`ErrUnknownModelPricing`) unless pricing or `fallback_pricing_per_1m` is configured (local Ollama resolves explicit zero pricing).
- **Settlement, uncertain retention & crash recovery:**
  - Complete responses durably settle exact `actualCost` into `SpentUSD`. If `actualCost > reservedMaxCost`, the ledger atomically persists true spend and trips `BoundViolated = true` fail-closed, blocking all further budgeted sends on the miscalibrated endpoint.
  - Only proven pre-send failures release reservations. Post-dispatch HTTP error responses (including `408`, `499`, and `5xx` gateway errors such as `502`/`504`), unreported usage, ambiguous post-write transport timeouts/EOF, post-dispatch cancellation, persistence write failures, or dead-PID crash recovery conservatively retain or transition the full reservation into `UncertainUSD`, reducing remaining retry and failover headroom across turns and restarts (`F-006`). Blocked 3xx redirects (`ErrRedirectBlocked`) likewise occur after the initial request was dispatched, so they fail closed without retry and retain their reservation as `UncertainUSD`.

## 6. Reviewer Role Specialization (`internal/roles`)

10 declarative logical roles (`architecture_reviewer`, `security_reviewer`, `correctness_reviewer`, `functional_completeness_reviewer`, `reliability_reviewer`, `performance_reviewer`, `testing_reviewer`, `ux_workflow_reviewer`, `maintainability_reviewer`, `adversarial_challenger`) are decoupled from physical models and selected deterministically by `roles.SelectRoles` (honoring explicit caller `roles` overrides or adaptively weighting by audit type, diff paths, and objective).
