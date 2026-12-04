# CrossVerify 10X — Independent Functional Analysis Engine Design (Phase 4)

## 1. Pre-Rationale Isolation Principle

To catch functional blind spots that a primary model missed in its own plan, the Independent Functional Analysis Engine (`internal/collab/baseline.go`, `internal/orchestrator/baseline.go`, MCP tool `verify_baseline`) runs **before** and **independently of** primary implementation rationale:

- The baseline analyzer receives ONLY the raw user requirements (`requirements_text` or `requirements_path`, wrapped in `prompts.WrapUntrustedData`) plus read-only repository inspection via `sandbox.Sandbox`.
- It produces an immutable, digest-bound `AnalysisBaseline` (`BaselineDigest`) classifying every extracted requirement into:
  - `EXPLICIT`: directly stated user requirements.
  - `IMPLIED`: necessary operational, security, error-handling, or workflow behaviors implied by the domain.
  - `OPTIONAL`: nice-to-have product opportunities (strictly non-blocking advisory items under Gate `v2.0`, `F-001`).
  - `NEEDS_CLARIFICATION`: genuinely ambiguous specifications requiring user input.
- Along with structured `BusinessRules`, `UserJourneys`, `EdgeCases`, `FailureScenarios`, and `ProductOpportunities`.

## 2. Standalone Pre-Audit Resource Contract (`F-016`)

To support baseline-first workflows from a fresh workspace (including Benchmark Config C: `verify_baseline -> verify_start`), `session.BaselineStore` persists immutable workspace-scoped baselines at `<sessionsDir>/baselines/<baselineID>.json` (`BaselineSchemaVersion = 1`) bound to `(NormalizedWorkspacePath, RequirementsSHA256, WorkspaceSnapshotSHA, BaselineDigest)`:

1. `verify_baseline(action="create", workspace_path=..., requirements_text=...)` creates a standalone `bsl_<hex>` artifact with zero prerequisite `audit_id` (supporting atomic `idempotency_key` replay).
2. `verify_start(workspace_path=..., baseline_id=<bsl_id>)` validates workspace equality and `BaselineDigest` integrity, then atomically adopts an immutable copy into `<sessionsDir>/collab/<auditID>.json` (`ActiveBaselineID` + `Baselines`).
3. `verify_baseline(action="compare", audit_id=...)` compares implemented code against the active baseline, emitting claim-unique canonical findings (`fnd:baseline:<baselineID>:<itemID>#<seq>`) where `OPTIONAL` items are strictly capped at advisory `SeverityLow` (`F-001`).
