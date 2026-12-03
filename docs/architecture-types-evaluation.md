# Architecture Evaluation: `internal/types` Package Boundaries (Domain, Transport & Persistence)

**Status:** Evaluation & Incremental Migration Blueprint (Remediation Sprint P1 #5)  
**Baseline Commit:** `c17f936` (`fix/remediation-sprint`, following Task 7 `9bf3579` and Phase 2 review polish)  
**Scope:** Full AST & manual audit of `internal/types/` (`4` files, `80` exported symbols) and all `90` `.go` files across `14` packages in `crossverify`.

---

## 1. Executive Summary & Concrete Recommendation

### Empirical Snapshot at `9bf3579`
- **Repository footprint:** `90` `.go` files (`57` production, `33` `*_test.go`) across `14` packages.
- **`internal/types` reach:** `52` files (`25` production, `27` `*_test.go`) across `11` packages explicitly import `crossverify/internal/types` (always under the default `types` package identifier). *(Note: `docs/superpowers/plans/2026-12-03-remediation-sprint.md:314` cited `49` importing files prior to Task 7 `9bf3579`, which decomposed `internal/hook/parser.go`, `internal/hook/git_target.go`, and `internal/gate/evidence.go` and introduced `internal/gate/evidence_checks.go`.)*
- **Package contents:** `internal/types` is compact (`600` production lines across `domain.go`, `persistence.go`, `transport.go`, plus `105` lines in `types_test.go`) and exports **`80` symbols** (`50` types, `28` constants, `2` methods).
- **Hard compile blocker against naive splitting:** Even inside `internal/types/`, `persistence.go` and `transport.go` form a **direct mutual import cycle**:
  - `persistence` → `transport`: `Session.Request` has type `StartAuditRequest` (`internal/types/persistence.go:105` → `transport.go:3`).
  - `transport` → `persistence`: `AuditResponse.Progress` (`*ProgressSnapshot`, `transport.go:66` → `persistence.go:64`) and `AuditResponse.HumanApproval` (`*HumanApproval`, `transport.go:71` → `persistence.go:87`).

### Recommendation (Aligned with the Non-Rewrite Constraint)
1. **Do NOT execute a multi-package `internal/types` split inside the current remediation sprint.**  
   Per `docs/superpowers/plans/2026-12-03-remediation-sprint.md:37–41`, this sprint explicitly prohibits broad architectural rewrites and requires preserving both external MCP JSON-RPC schemas (enforced via AST reflection in `internal/mcp/contract_test.go:736–782`) and v1/v2 session persistence compatibility (`internal/session/migration.go`, `internal/session/store.go`). A full immediate split (Option 2) would touch **52 files across 11 packages**, force heavy field-by-field mapping boilerplate across `Session`/`RoundResult`/`AuditResponse`, and risk subtle JSON tag or dual-write regressions for zero security gain on top of Tasks 1–7.
2. **Adopt Option 3 (Incremental Strangler Extraction) executed strictly post-sprint, paired immediately with Option 1's lightweight AST guardrails (Phase 0).**
   - **Immediate (Phase 0 — low-risk hygiene):** Keep `crossverify/internal/types` intact as a single Go package, fix obvious in-package conceptual placement drift (e.g., `CurrentSessionSchemaVersion`, `ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation`), and add a `go/parser` + `go/ast` architectural boundary test (mirroring `TestOrchestratorComponentFilesHaveZeroServiceDependencies` in `internal/orchestrator/components_test.go:23–40`) forbidding new cross-layer coupling (e.g., disallowing `internal/gate`, `internal/sandbox`, or `internal/config` from importing `Session`/`AuditResponse`, and preventing new `persistence ↔ transport` edges).
   - **Post-Sprint Phased Extraction (Phases 1–4):** Break the `Session.Request` and `AuditResponse.{Progress,HumanApproval}` structural cycles first via explicit domain value types (`Phase 1`), extract isolated override/session persistence models behind `internal/session` (`Phase 2`), extract MCP/CLI wire DTOs into `internal/transport` (`Phase 3`), and leave `internal/domain` (or slimmed `internal/types`) as a pure, dependency-free domain/policy core (`Phase 4`).

---

## 2. Current `internal/types` Inventory

`internal/types/` contains 4 files:
- `internal/types/domain.go` (`331` lines, `14,479` bytes): `32` types, `27` constants, `2` methods
- `internal/types/persistence.go` (`173` lines, `9,973` bytes): `12` types, `1` constant, `0` methods
- `internal/types/transport.go` (`96` lines, `5,629` bytes): `6` types, `0` constants, `0` methods
- `internal/types/types_test.go` (`105` lines, `3,694` bytes): `package types` white-box tests (`TestHostCommandOutputRequiresExitCodeInJSON`, `TestTokenUsageAddPartialAndCompleteSemantics`, `TestSchemaV2TypesAndTransientLegacyTag`)

### 2.1 `internal/types/domain.go`

| Symbol | Kind & Line | Conceptual Layer | Exact `json` / `yaml` Serialization Surface | Intra-Package Type Deps |
|---|---|---|---|---|
| `CurrentSessionSchemaVersion` | `const` (`domain.go:9`) | **Persistence / Schema** *(misplaced in `domain.go`)* | Value `2` (serialized via `Session.SchemaVersion`) | — |
| `AuditType` + 4 consts (`AuditCodeDelivery`, `AuditDesignOrPlan`, `AuditGeneralArtifact`, `AuditOptionSelection`) | `type` + `const` (`domain.go:11–18`) | Domain / Policy | String enum (`"code_delivery"`, `"design_or_plan"`, `"general_artifact"`, `"option_selection"`) | — |
| `DeliveryMode` + 2 consts (`DeliveryPreCommit`, `DeliveryCommitted`) | `type` + `const` (`domain.go:20–25`) | Domain / Policy | String enum (`"pre_commit"`, `"committed"`) | — |
| `Verdict` + 4 consts (`VerdictPass`, `VerdictFail`, `VerdictNeedsHostEvidence`, `VerdictEscalate`) | `type` + `const` (`domain.go:27–34`) | Domain / Policy | String enum (`"PASS"`, `"FAIL"`, `"NEEDS_HOST_EVIDENCE"`, `"ESCALATE"`) | — |
| `FindingStatus` + 5 consts (`StatusOpen`, `StatusFixed`, `StatusWithdrawn`, `StatusDisputed`, `StatusRegressed`) | `type` + `const` (`domain.go:36–44`) | Domain / Policy | String enum (`"OPEN"`, `"FIXED"`, `"WITHDRAWN"`, `"DISPUTED"`, `"REGRESSED"`) | — |
| `Severity` + 4 consts (`SeverityCritical`, `SeverityHigh`, `SeverityMedium`, `SeverityLow`) | `type` + `const` (`domain.go:46–53`) | Domain / Policy | String enum (`"CRITICAL"`, `"HIGH"`, `"MEDIUM"`, `"LOW"`) | — |
| `ReverifyScope` + 2 consts (`ScopeFailingOnly`, `ScopeAll`) | `type` + `const` (`domain.go:55–60`) | Config / Transport / Domain | String enum (`"failing_only"`, `"all"`) | — |
| `JobStatus` + 5 consts (`JobRunning`, `JobCompleted`, `JobFailed`, `JobCancelled`, `JobInterrupted`) | `type` + `const` (`domain.go:62–70`) | Runtime / Persistence / Transport *(lifecycle enum)* | String enum (`"running"`, `"completed"`, `"failed"`, `"cancelled"`, `"interrupted"`) | — |
| `ModelConfig` | `struct` (`domain.go:72–79`) | **Config + Domain + Persistence** | **Dual tags** `yaml` & `json`: `alias`, `family`, `engine`, `model`, `reasoning_effort,omitempty`, `api_format,omitempty` | — |
| `VerifyCommand` | `struct` (`domain.go:81–84`) | **Config + Sandbox / Gate** | **Dual tags** `yaml` & `json`: `cmd`, `timeout_seconds,omitempty` | — |
| `HostCommandOutput` + `(*HostCommandOutput).UnmarshalJSON` | `struct` + `method` (`domain.go:86–114`) | **Transport Input + Domain Evidence** | `command`, `argv,omitempty`, `exit_code` (custom `UnmarshalJSON` rejects omitted `exit_code`), `output` | — |
| `FileEvidence` | `struct` (`domain.go:116–124`) | Domain / Gate Evidence | `path`, `start_line,omitempty`, `end_line,omitempty`, `is_deletion,omitempty`, `source`, `content_sha256,omitempty`, `content_lf_sha256,omitempty` | — |
| `StagedEvidenceDigest` | `struct` (`domain.go:126–129`) | Domain / Gate Evidence | `path`, `diff_sha256` | — |
| `CandidateOption` | `struct` (`domain.go:131–135`) | **Transport Input + Domain** | `id`, `title`, `summary` | — |
| `OptionAssessment` | `struct` (`domain.go:137–145`) | Domain / Model Output | `option_id`, `title,omitempty`, `feasibility`, `pros`, `cons`, `dealbreakers,omitempty`, `codebase_evidence` | — |
| `OptionEvaluation` | `struct` (`domain.go:147–152`) | Domain / Model Output | `recommended_option,omitempty`, `rationale`, `options`, `suggested_alternative,omitempty` | `OptionAssessment` |
| `TokenUsage` + `(*TokenUsage).Add` | `struct` + `method` (`domain.go:154–176`) | Domain / Telemetry | `prompt_tokens`, `completion_tokens`, `reasoning_tokens,omitempty`, `cache_read_tokens,omitempty`, `cache_write_tokens,omitempty`, `total_tokens`, `calls`, `reported_calls`, `usage_complete` | — |
| `AttemptTelemetry` | `struct` (`domain.go:178–185`) | Domain / Telemetry | `model_alias`, `model`, `succeeded`, `error,omitempty`, `duration_ms`, `usage` | `TokenUsage` |
| `RoundTelemetry` | `struct` (`domain.go:187–192`) | Domain / Telemetry | `duration_ms`, `total_usage`, `by_model,omitempty`, `attempts,omitempty` | `TokenUsage`, `AttemptTelemetry` |
| `ToolCallRecord` | `struct` (`domain.go:194–200`) | Domain / Telemetry | `turn`, `tool`, `args`, `paths_inspected,omitempty`, `error,omitempty` | — |
| `DerivedInvariant` | `struct` (`domain.go:202–206`) | Domain / Model Output | `id`, `description`, `source_ref` | — |
| `Stage1Check` | `struct` (`domain.go:208–212`) | Domain / Model Output | `requirement`, `status`, `evidence` | — |
| `ExecutedCommandResult` | `struct` (`domain.go:214–221`) | Domain / Sandbox Output | `command_id`, `command`, `status`, `exit_code`, `output`, `reason,omitempty` | — |
| `Finding` | `struct` (`domain.go:223–235`) | Domain / Policy | `id`, `stage`, `severity`, `status`, `option_id,omitempty`, `location`, `summary,omitempty`, `evidence`, `counterexample_or_impact`, `why_tests_missed_it,omitempty`, `minimal_fix,omitempty` | `Severity`, `FindingStatus` |
| `Stage2Result` | `struct` (`domain.go:237–242`) | Domain / Model Output | `test_integrity_status,omitempty`, `commands_run`, `requested_host_commands`, `findings` | `ExecutedCommandResult`, `Finding` |
| `Stage3Result` | `struct` (`domain.go:244–246`) | Domain / Model Output | `findings` | `Finding` |
| `RoundResult` | `struct` (`domain.go:248–258`) | Domain / Policy & Wire Output | `verdict`, `summary,omitempty`, `derived_invariants`, `stage1_plan_checks`, `stage2_code_and_tests`, `stage3_security_invariants`, `option_evaluation,omitempty`, `findings`, `gate_notes,omitempty` | `Verdict`, `DerivedInvariant`, `Stage1Check`, `Stage2Result`, `Stage3Result`, `OptionEvaluation`, `Finding` |
| `CorrelationGroup` | `struct` (`domain.go:260–267`) | Domain / Synthesis | `id`, `location`, `stage`, `severity`, `finding_ids`, `models` | `Severity` |
| `SingleModelCatch` | `struct` (`domain.go:269–272`) | Domain / Synthesis | `model_alias`, `finding` | `Finding` |
| `Disagreement` | `struct` (`domain.go:274–278`) | Domain / Synthesis | `area`, `model_verdicts`, `note` | `Verdict` |
| `SynthesizedReport` | `struct` (`domain.go:280–290`) | Domain / Synthesis & Wire Output | `aggregate_verdict`, `per_model_verdicts`, `per_model_results`, `used_models,omitempty`, `failed_models,omitempty`, `consensus_issues`, `single_model_catches`, `direct_disagreements`, `all_requested_host_commands,omitempty` | `Verdict`, `RoundResult`, `CorrelationGroup`, `SingleModelCatch`, `Disagreement` |
| `TrustedGitContext` | `struct` (`domain.go:294–317`) | Domain / Harness Git Snapshot | 22 JSON fields (`available`, `inventory_complete`, `docs_only_eligible`, `branch`, `head_sha`, `head_full_sha`, `head_tree_sha`, `changed_files`, `display_changed_files`, `deleted_files`, `dirty_files`, `display_dirty_files`, `non_doc_mode_paths`, `file_hashes`, `staged_file_hashes`, `filtered_staged_files`, `display_filtered_staged_files`, `file_content_shas`, `ignored_file_shas`, `ignored_skipped_dirs`, `ignored_cap_exceeded`, `ignored_status_failed`) | — |
| `PassBinding` | `struct` (`domain.go:319–331`) | Domain / Security Attestation + Persistence | `policy_version,omitempty`, `evidence_digest,omitempty`, `head_sha,omitempty`, `tree_sha,omitempty`, `file_hashes,omitempty`, `staged_file_hashes,omitempty`, `deleted_files,omitempty`, `deleted_files_tracked,omitempty`, `file_hashes_tracked,omitempty`, `git_unavailable,omitempty`, `bound_at,omitempty` | — |

### 2.2 `internal/types/persistence.go`

| Symbol | Kind & Line | Conceptual Layer | Exact `json` Serialization Surface | Intra-Package Cross-File Deps |
|---|---|---|---|---|
| `ActiveAttempt` | `struct` (`persistence.go:8–11`) | Persistence / Recovery | `attempt_id`, `started_at` | — |
| `AttemptRecord` | `struct` (`persistence.go:13–21`) | Persistence / Audit Log | `attempt_id`, `round_number,omitempty`, `status`, `error,omitempty`, `started_at`, `completed_at`, `telemetry` | `RoundTelemetry` (`domain.go`) |
| `InlineArtifactRev` | `struct` (`persistence.go:23–29`) | **Runtime / Domain + Persistence** *(used by `engine`, `gate`, `prompts`, `session`)* | `round`, `sha256`, `changed`, `diff,omitempty`, `text` | — |
| `VerifiedStage1Citation` | `struct` (`persistence.go:31–36`) | **Domain Evidence + Persistence** *(used by `engine`, `gate`, `orchestrator`)* | `path`, `start_line,omitempty`, `end_line,omitempty`, `content_sha256,omitempty` | — |
| `ReviewerState` | `struct` (`persistence.go:38–62`) | Persistence / Reviewer Checkpoint | `model`, `latest_verdict,omitempty`, `latest_result,omitempty`, `transcript,omitempty` (`[]byte`), `last_failed_transcript,omitempty` (`json.RawMessage`), `dialect,omitempty`, `last_error,omitempty`, `tool_calls,omitempty`, `requested_host_commands,omitempty`, `failed_verify_commands,omitempty`, `failed_verify_commands_tracked,omitempty`, `archived_findings,omitempty`, `evaluated_candidate_hash,omitempty`, `evaluated_code_rev_hash,omitempty`, `evaluated_artifact_hashes,omitempty`, `evaluated_cited_hashes,omitempty`, `verified_stage1_citations,omitempty`, `evaluated_worktree_hashes,omitempty`, `evaluated_policy_version,omitempty`, `evaluated_evidence_digest,omitempty`, `pending_inspect_paths,omitempty`, `last_telemetry,omitempty`, `turns_used` | `ModelConfig`, `Verdict`, `RoundResult`, `ToolCallRecord`, `ExecutedCommandResult`, `Finding`, `RoundTelemetry` (`domain.go`); `VerifiedStage1Citation` (`persistence.go`) |
| `ProgressSnapshot` | `struct` (`persistence.go:64–73`) | **Runtime / Transport + Persistence** *(engine callback + MCP progress + `Session.Progress` + `AuditResponse.Progress`)* | `audit_id`, `status`, `round`, `model_alias,omitempty`, `turn,omitempty`, `max_turns,omitempty`, `activity`, `updated_at` | `JobStatus` (`domain.go`) |
| `RoundHistoryEntry` | `struct` (`persistence.go:75–85`) | Persistence / History | `round_number`, `substantive_round`, `triage_only,omitempty`, `author_response,omitempty`, `verdict`, `report,omitempty`, `single_result,omitempty`, `telemetry,omitempty`, `completed_at` | `Verdict`, `SynthesizedReport`, `RoundResult`, `RoundTelemetry` (`domain.go`) |
| `HumanApproval` | `struct` (`persistence.go:87–94`) | **Persistence + Security + Transport** | `approved_at`, `reason`, `acknowledged_finding_ids,omitempty`, `approved_by_tty`, `original_verdict,omitempty`, `binding,omitempty` | `Verdict`, `PassBinding` (`domain.go`) |
| `Session` | `struct` (`persistence.go:96–138`) | **Persistence Root (with Transport & Legacy v1 Fields)** | `schema_version,omitempty`, `audit_id`, `status`, `owner_pid`, `host_family`, `audit_type`, `delivery_mode,omitempty`, `workspace_path`, `request`, `explicit_targets`, `total_rounds`, `substantive_round`, `last_round_triage_only,omitempty`, `max_rounds`, `latest_verdict,omitempty`, `latest_report,omitempty`, `latest_single,omitempty`, `latest_telemetry,omitempty`, `cumulative_usage,omitempty`, `active_attempt,omitempty`, `attempt_log,omitempty`, `verified_*` (8 v1 legacy fields), `pass_binding,omitempty`, **`MigratedFromLegacy` `json:"-"`**, `human_approval,omitempty`, `reviewers`, `reviewer_order`, `inline_revs,omitempty`, `history,omitempty`, `warnings,omitempty`, `last_error,omitempty`, `progress`, `created_at`, `updated_at` | `JobStatus`, `AuditType`, `DeliveryMode`, `Verdict`, `SynthesizedReport`, `RoundResult`, `RoundTelemetry`, `TokenUsage`, `PassBinding` (`domain.go`); `StartAuditRequest` (**`transport.go`!**); `ActiveAttempt`, `AttemptRecord`, `HumanApproval`, `ReviewerState`, `InlineArtifactRev`, `RoundHistoryEntry`, `ProgressSnapshot` (`persistence.go`) |
| `CurrentOverrideSchemaVersion` / `CurrentOverrideAuthSchemaVersion` / `CurrentOverrideRecordSchemaVersion` | `const` (`persistence.go:140–144`) | Persistence / Override Security | Auth=`1` (`override_auth.json` unchanged), Record=`2` (`overrides/*.json`) | — |
| `AuthorizedRefSnapshot` | `struct` (`persistence.go:146–151`) | Persistence / Override Security | `ref,omitempty`, `remote_ref,omitempty`, `commit_sha`, `tree_sha` | — |
| `HumanOverrideAuth` | `struct` (`persistence.go:153–160`) | Persistence / Override Security | `schema_version`, `algorithm`, `iterations`, `salt_hex`, `hash_hex`, `updated_at` | — |
| `HumanOverride` | `struct` (`persistence.go:162–179`) | Persistence / Override Security | `schema_version`, `override_id`, `workspace_path`, `git_dir`, `action`, `reason`, `token_sha256`, `auth_fingerprint`, `created_by_tty`, `human_secret_verified`, `created_at`, `expires_at`, `revoked_at,omitempty`, `commit_binding,omitempty`, `authorized_refs,omitempty`, `target_branch,omitempty` | `PassBinding` (`domain.go`); `AuthorizedRefSnapshot` (`persistence.go`) |

### 2.3 `internal/types/transport.go`

| Symbol | Kind & Line | Conceptual Layer | Exact `json` Serialization Surface | Intra-Package Cross-File Deps |
|---|---|---|---|---|
| `StartAuditRequest` | `struct` (`transport.go:3–24`) | **Transport Input + Persisted (`Session.Request`)** | `workspace_path`, `objective`, `audit_type,omitempty`, `delivery_mode,omitempty`, `artifact_paths,omitempty`, `artifact_text,omitempty`, `plan_path,omitempty`, `plan_text,omitempty`, `diff_base,omitempty`, `focus_paths,omitempty`, `options,omitempty`, `host_command_outputs,omitempty`, `models,omitempty`, `reviewer_count,omitempty`, `target_families,omitempty`, `caller_family,omitempty`, `allow_same_family,omitempty`, `reasoning_effort,omitempty`, `max_turns,omitempty`, `wait_seconds,omitempty` | `AuditType`, `DeliveryMode`, `CandidateOption`, `HostCommandOutput` (`domain.go`) |
| `ReverifyRequest` | `struct` (`transport.go:26–39`) | Transport Input | `audit_id`, `author_response`, `artifact_text,omitempty`, `artifact_paths,omitempty`, `options,omitempty`, `host_command_outputs,omitempty`, `reverify_scope,omitempty`, `cold_start,omitempty`, `triage_only,omitempty`, `reasoning_effort,omitempty`, `max_turns,omitempty`, `wait_seconds,omitempty` | `CandidateOption`, `HostCommandOutput`, `ReverifyScope` (`domain.go`) |
| `CompactAuditSummary` | `struct` (`transport.go:41–51`) | Transport Output | `summary,omitempty`, `severity_counts,omitempty`, `blocking_summaries,omitempty`, `suggested_fix_groups,omitempty`, `requested_host_commands,omitempty`, `option_evaluation,omitempty`, `per_model_option_evaluations,omitempty`, `gate_notes,omitempty`, `detail_hint,omitempty` | `OptionEvaluation` (`domain.go`) |
| `AuditResponse` | `struct` (`transport.go:53–76`) | **Transport Output (embedding Persistence & Domain types)** | `audit_id`, `status`, `audit_type`, `delivery_mode,omitempty`, `host_family,omitempty`, `reviewers,omitempty`, `round`, `substantive_round`, `triage_only,omitempty`, `max_rounds`, `verdict,omitempty`, `next_action,omitempty`, `progress,omitempty`, `report,omitempty`, `multi_model_report,omitempty`, `compact_summary,omitempty`, `session_path,omitempty`, `human_approval,omitempty`, `latest_telemetry,omitempty`, `cumulative_usage,omitempty`, `warnings,omitempty`, `error,omitempty` | `JobStatus`, `AuditType`, `DeliveryMode`, `Verdict`, `RoundResult`, `SynthesizedReport`, `RoundTelemetry`, `TokenUsage` (`domain.go`); `ProgressSnapshot`, `HumanApproval` (**`persistence.go`!**); `CompactAuditSummary` (`transport.go`) |
| `ModelStatusInfo` | `struct` (`transport.go:78–87`) | Transport Output | `alias`, `family`, `engine`, `model`, `api_format`, `eligible`, `excluded_same_family`, `present_in_magpie` | — |
| `ModelsResponse` | `struct` (`transport.go:89–96`) | Transport Output | `host_family`, `default_reviewer_count`, `default_reverify_scope`, `magpie_reachable`, `magpie_error,omitempty`, `models` | `ReverifyScope` (`domain.go`); `ModelStatusInfo` (`transport.go`) |

### 2.4 Notable Conceptual Misplacements Inside `internal/types`
1. **`CurrentSessionSchemaVersion` (`domain.go:9`)**: Persistence schema versioning sits in `domain.go` rather than `persistence.go` (alongside `CurrentOverrideSchemaVersion`, `persistence.go:140`).
2. **`ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation` (`persistence.go:23–36,64–73`)**: All three are active runtime/domain contracts passed through `internal/engine`, `internal/gate`, `internal/prompts`, and `internal/mcp` independently of on-disk `Session` storage.
3. **`ModelConfig` & `VerifyCommand` (`domain.go:72–84`)**: Carry `yaml` tags exclusively for `internal/config` YAML unmarshaling while also serving as JSON-serialized domain/persistence structs (`ReviewerState.Model`).
4. **`Session.MigratedFromLegacy` (`persistence.go:127`)**: Marked `json:"-"` on the persisted `Session` struct, yet acts as a critical runtime security gate bit inspected in `internal/hook/auth.go:125`.

---

## 3. Repository-Wide Dependency Audit (HEAD `9bf3579`)

Verified by a `go/parser` + `go/ast` scan over all `90` `.go` files (`57` production, `33` test) and `go list -json ./...`:

- **Total importing files:** **`52` / `90`** (**`25` production**, **`27` `*_test.go`**) across **`11` of `14` packages**.
- **Non-importing packages (`3`):** `cmd/crossverify` (`1` prod), `internal/pathutil` (`1` prod, `1` test), and `internal/types` (`3` prod, `1` internal `package types` test `types_test.go`).
- **Import aliases:** All `52` files use bare `"crossverify/internal/types"` (selector `types.*`; zero dot-imports or alternate aliases).

### 3.1 Package-by-Package Matrix

*(Unique symbol counts below measure explicit `types.<Symbol>` AST references by source file inside `internal/types`; parenthetical `(prod)` vs `(all)` shows production-only vs production+test totals. Note that implicit field accesses such as `sess.Request` in `session` or `cfg.Models` in `cli` do not require naming `types.StartAuditRequest`/`types.ModelConfig` in AST selectors and are noted in Section 4.)*

| Package | Total `.go` Files `(Prod / Test)` | Importing `internal/types` `(Prod / Test / Total)` | Importing Files | Conceptual Layers Consumed (`Prod`) | Unique `types.*` Symbols Used `(Prod / All)`: `domain.go` · `persistence.go` · `transport.go` | Other `crossverify/internal/*` Deps (`Prod`) |
|---|---:|---:|---|---|---|---|
| `cmd/crossverify` | 1 (1 / 0) | **0** (0 / 0 / 0) | *(none — `main.go` delegates to `cli`)* | None | — | `cli` |
| `internal/cli` | 6 (5 / 1) | **2** (1 / 1 / 2) | Prod: `cli.go`<br>Test: `cli_test.go` | **Domain + Persistence + Transport + Config** | Prod: `14` · `3` · `3` (`20`)<br>All: `22` · `4` · `3` (`29`) | `config`, `engine`, `gate`, `hook`, `mcp`, `orchestrator`, `prompts`, `sandbox`, `session` |
| `internal/config` | 4 (2 / 2) | **3** (2 / 1 / 3) | Prod: `config.go`, `router.go`<br>Test: `config_test.go` | **Config/Domain** (`ModelConfig`, `VerifyCommand`, `ReverifyScope`, `ScopeFailingOnly`) | Prod: `4` · `0` · `0` (`4`)<br>All: `4` · `0` · `0` (`4`) | *(none — leaf above `types`)* |
| `internal/engine` | 5 (2 / 3) | **5** (2 / 3 / 5) | Prod: `engine.go`, `magpie.go`<br>Test: `magpie_test.go`, `magpie_v11_test.go`, `staged_digest_test.go` | **Domain + Config + Runtime/Persistence** (`ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation`) | Prod: `18` · `3` · `0` (`21`)<br>All: `24` · `3` · `0` (`27`) | `config`, `gate`, `prompts`, `sandbox` |
| `internal/gate` | 9 (6 / 3) | **8** (5 / 3 / 8) | Prod: `evidence.go`, `evidence_checks.go`, `findings.go`, `policy.go`, `synth.go`<br>Test: `gate_test.go`, `gate_v11_test.go`, `policy_determinism_test.go` | **Domain + Runtime/Persistence** (`InlineArtifactRev`, `VerifiedStage1Citation`) | Prod: `33` · `2` · `0` (`35`)<br>All: `38` · `2` · `0` (`40`) | `pathutil` |
| `internal/hook` | 14 (11 / 3) | **4** (1 / 3 / 4) | Prod: `auth.go`<br>Test: `bypass_test.go`, `hook_test.go`, `hook_v11_test.go` | **Domain + Persistence** (`Session`, `PassBinding`; `HumanApproval`/`HumanOverride` via `Session`/store) | Prod: `5` · `1` · `0` (`6`)<br>All: `24` · `6` · `1` (`31`) | `config`, `gate`, `sandbox`, `session` |
| `internal/integration` | 1 (0 / 1) | **1** (0 / 1 / 1) | Test: `e2e_git_test.go` | Test-only (**Domain + Persistence + Transport**) | Prod: `0` · `0` · `0` (`0`)<br>All: `6` · `2` · `1` (`9`) | *(prod empty; test imports all `internal/*`)* |
| `internal/mcp` | 4 (1 / 3) | **4** (1 / 3 / 4) | Prod: `server.go`<br>Test: `contract_test.go`, `server_test.go`, `server_v11_test.go` | **Transport + Runtime/Persistence** (`ProgressSnapshot`; returns `*AuditResponse`, `*ModelsResponse`) | Prod: `0` · `1` · `2` (`3`)<br>All: `22` · `3` · `4` (`29`) | `engine`, `orchestrator` |
| `internal/orchestrator` | 12 (6 / 6) | **10** (6 / 4 / 10) | Prod: `assembly.go`, `coordinator.go`, `dispatcher.go`, `jobs.go`, `recovery.go`, `service.go`<br>Test: `components_test.go`, `concurrent_audits_test.go`, `orchestrator_test.go`, `orchestrator_v11_test.go` | **ALL 4 Layers** (Domain + Config + Persistence + Transport) | Prod: `45` · `8` · `6` (`59`)<br>All: `50` · `8` · `6` (`64`) | `config`, `engine`, `gate`, `pathutil`, `prompts`, `sandbox`, `session` |
| `internal/pathutil` | 2 (1 / 1) | **0** (0 / 0 / 0) | *(none)* | None | — | *(none)* |
| `internal/prompts` | 4 (2 / 2) | **4** (2 / 2 / 4) | Prod: `parser.go`, `templates.go`<br>Test: `prompts_test.go`, `prompts_v11_test.go` | **Domain + Runtime/Persistence** (`InlineArtifactRev`) **+ Transport** (`StartAuditRequest`, `ReverifyRequest`) | Prod: `34` · `1` · `2` (`37`)<br>All: `34` · `1` · `2` (`37`) | *(none — leaf above `types`)* |
| `internal/sandbox` | 9 (7 / 2) | **4** (2 / 2 / 4) | Prod: `fs.go`, `git.go`<br>Test: `sandbox_test.go`, `sandbox_v11_test.go` | **Domain + Config** (`VerifyCommand`, `TrustedGitContext`, `FileEvidence`, `StagedEvidenceDigest`, `DeliveryMode`) | Prod: `6` · `0` · `0` (`6`)<br>All: `7` · `0` · `0` (`7`) | `pathutil` |
| `internal/session` | 15 (10 / 5) | **7** (3 / 4 / 7) | Prod: `migration.go`, `override.go`, `store.go`<br>Test: `concurrency_test.go`, `migration_test.go`, `override_test.go`, `store_test.go` | **Persistence + Domain** (`PassBinding`, `TrustedGitContext`, `Verdict`, `JobStatus`, `AuditType`) + implicit JSON `StartAuditRequest` in `Session` | Prod: `8` · `9` · `0` (`17`)<br>All: `11` · `9` · `0` (`20`) | `config` |
| `internal/types` | 4 (3 / 1) | **0** (0 / 0 / 0) | *(defines package `types`; `types_test.go` is same-package)* | Owner of all definitions | — | *(none)* |
| **Total** | **90 (57 / 33)** | **52 (25 / 27 / 52)** | **25 prod + 27 test files** | — | **80 exported symbols** | — |

### 3.2 Package Dependency Graph Key Observations
1. **Only two production packages are completely decoupled from `types`:** `internal/pathutil` and `cmd/crossverify`. Notice also how Task 7 left `10` of `11` production files in `internal/hook` completely free of `internal/types` (`enforce.go`, `parser.go`, `parse_types.go`, `shell_*.go`, `git_*.go`), isolating `types` usage strictly to `internal/hook/auth.go`.
2. **`internal/sandbox` and `internal/config` touch ZERO persistence or transport types.** They depend only on `domain.go` value objects (`ModelConfig`, `VerifyCommand`, `ReverifyScope`, `TrustedGitContext`, `FileEvidence`, `StagedEvidenceDigest`, `DeliveryMode`).
3. **Every non-`sandbox`/non-`config` consumer reaches across layer lines:**
   - `internal/prompts` imports `transport` (`StartAuditRequest`, `ReverifyRequest`) and `persistence` (`InlineArtifactRev`).
   - `internal/engine` and `internal/gate` import `persistence` types (`ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation`).
   - `internal/mcp` imports `persistence` (`ProgressSnapshot`) and returns `AuditResponse` (which embeds `HumanApproval` and `ProgressSnapshot`).
   - `internal/hook/auth.go` imports `Session` directly from `persistence`.
   - `internal/cli/cli.go` reaches straight into `Session`, `HumanOverride`, `AuthorizedRefSnapshot`, `PassBinding`, and `AuditResponse`.

---

## 4. Confirmed Cross-Layer Coupling Points

The following concrete couplings (all verified at HEAD `9bf3579`) explain why a naive mechanical move of `domain.go` / `persistence.go` / `transport.go` into separate Go packages fails to compile or breaks invariants without intermediate abstraction:

### 4.1 Hard Compile Cycle: `persistence.go` ↔ `transport.go`
1. **`Session.Request` (`persistence` → `transport`):**
   - `internal/types/persistence.go:105`: `Session` embeds `Request StartAuditRequest` (`json:"request"`).
   - Actively read and mutated across layers:
     - `internal/orchestrator/coordinator.go:944` (`ws = sess.Request.WorkspacePath`), `:1038` (`freshSess.Request = prepRes.updatedRequest`), `:1092` (`launchSess.Request`), `:1108` (`updatedReq := sess.Request`).
     - `internal/orchestrator/dispatcher.go:581,583–584` reads `sess.Request.DiffBase`, `sess.Request.TargetFamilies`, `sess.Request.AllowSameFamily`.
     - `internal/cli/cli.go:630` (`runReverify` artifact path fallback `sess.Request.WorkspacePath`) and `:824` (`runApprove` workspace fallback `sess.Request.WorkspacePath`).
     - `internal/session/store.go:184` and `internal/session/migration.go:23` serialize/deserialize `StartAuditRequest` as part of every persisted session JSON file.
2. **`AuditResponse.{Progress,HumanApproval}` (`transport` → `persistence`):**
   - `internal/types/transport.go:66`: `AuditResponse.Progress *ProgressSnapshot` (`json:"progress,omitempty"`).
   - `internal/types/transport.go:71`: `AuditResponse.HumanApproval *HumanApproval` (`json:"human_approval,omitempty"`).
   - Wired directly in `internal/orchestrator/assembly.go:244` (`HumanApproval: sess.HumanApproval`) and `:255–256` (`p := sess.Progress; resp.Progress = &p`), overlaid live in `internal/orchestrator/service.go:229` (`resp.Progress = &snap`), and rendered in `internal/cli/cli.go:445–450` (`printAuditResult` reads `resp.HumanApproval`).

### 4.2 `Session.History` & `AuditResponse` Directly Embedding Domain & Gate Payloads
- `internal/types/persistence.go:75–85,132`: `Session.History []RoundHistoryEntry` embeds `Report *SynthesizedReport`, `SingleResult *RoundResult`, and `Telemetry *RoundTelemetry`.
  - Populated in `internal/orchestrator/dispatcher.go:1013–1023`.
  - Inspected during v1→v2 session migration in `internal/session/migration.go:62,67,90–115` (`latestPassHistory`, `hasPassAfter`).
- `internal/types/transport.go:67–68,72–73`: `AuditResponse` exposes `Report *RoundResult`, `MultiModelReport *SynthesizedReport`, `LatestTelemetry *RoundTelemetry`, and `CumulativeUsage *TokenUsage` directly on the wire.
  - Because `RoundResult`, `SynthesizedReport`, and `RoundTelemetry` are shared verbatim across LLM JSON parsing (`internal/prompts/parser.go:186–252`), gate synthesis (`internal/gate/synth.go:84–111`), disk persistence (`Session.LatestSingle`, `Session.LatestReport`, `Session.History`), and MCP/CLI JSON output (`internal/mcp/server.go:221`, `internal/cli/cli.go:437–494`), splitting persistence or transport structs into separate types requires either a shared `domain` schema or explicit deep-copy mappers for large nested trees (`Findings`, `Stage1PlanChecks`, `Stage2CodeAndTests`, `PerModelResults`).

### 4.3 `Session` Leaking Persistence + Migration State Into `hook` & `cli`
- `internal/hook/auth.go:81,115–129,425–475`: `Authorizer.AuthorizeDelivery` queries `store.ListSessions()` (`auth.go:396`) and inspects `*types.Session` directly:
  - Reads `sess.AuditType`, `sess.WorkspacePath`, `sess.Status`, `sess.LatestVerdict`, `sess.UpdatedAt`, `sess.VerifiedGitUnavailable`, `sess.PassBinding`, `sess.HumanApproval`.
  - **Crucial coupling:** `auth.go:125` reads the transient `json:"-"` field `sess.MigratedFromLegacy` (`internal/types/persistence.go:127`), which is computed solely inside `internal/session/migration.go:37,44` to distinguish legacy v1 synthesized bindings (`LegacyPolicyVersion`) from native v2 bindings. Separating persistence `Session` from domain auth requires exposing a narrow authorization projection (e.g., `session.PassAuthRecord`) rather than exposing `*types.Session`.
- `internal/cli/cli.go:726–863` (`collectOpenFindingIDs` & `runApprove`): Directly reads `sess.Reviewers` and `sess.LatestSingle` and mutates `Session` inside `store.UpdateTx` (`cli.go:839–855`) via `session.BindHumanApproval`.

### 4.4 `ModelConfig` & `VerifyCommand` Spanning 4+ Layers (`config` / `domain` / `persistence` / `transport`)
- `ModelConfig` (`internal/types/domain.go:72–79`):
  - Parsed from YAML in `internal/config/config.go:94` (`Config.Models`).
  - Routed/filtered in `internal/config/router.go:56–195`.
  - Executed by `internal/engine/engine.go:25–26,66` and `internal/engine/magpie.go:249,1596,1693` (and copied with per-round effort override in `internal/orchestrator/coordinator.go:243–260`).
  - Persisted inside `ReviewerState.Model` (`internal/types/persistence.go:39`).
  - Projected in `internal/orchestrator/service.go:278–300` into `ModelsResponse` / `ModelStatusInfo` (`internal/types/transport.go:78–96`) and formatted in `internal/cli/cli.go:206–218`.
- `VerifyCommand` (`internal/types/domain.go:81–84`):
  - Parsed from YAML in `internal/config/config.go:80,86` (`ProjectConfig`, `RepoConfig`).
  - Stored and executed in `internal/sandbox/fs.go:60,66,90`.
  - Evaluated by `internal/gate/policy.go:36` and `internal/engine/engine.go:49`, wired by `internal/orchestrator/coordinator.go:74,713,946`.

### 4.5 Runtime Types Misfiled in `persistence.go`
- `ProgressSnapshot` (`internal/types/persistence.go:64–73`) is used as:
  1. Engine callback payload (`internal/engine/engine.go:13`, emitted in `internal/engine/magpie.go:297,1112`),
  2. MCP progress notification source (`internal/mcp/server.go:192`),
  3. Orchestrator live job state (`internal/orchestrator/jobs.go:130,161,174`),
  4. Persisted checkpoint (`Session.Progress`, `persistence.go:135`), and
  5. HTTP/MCP response payload (`AuditResponse.Progress`, `transport.go:66`).
- `InlineArtifactRev` (`persistence.go:23–29`) is created in `internal/session/store.go:428–459` and passed directly to `engine.RoundRequest` (`engine/engine.go:60`), `gate.EvalInput` (`gate/policy.go:52`), and `prompts.Builder` (`prompts/templates.go:387–399`).
- `VerifiedStage1Citation` (`persistence.go:31–36`) is emitted by `gate.EvalOutput` (`gate/policy.go:62`), hashed in `gate.ComputeEvidenceDigest` (`gate/evidence.go:24`), carried across rounds via `engine.RoundRequest` (`engine/engine.go:47`), and persisted in `ReviewerState.VerifiedStage1Citations` (`persistence.go:55`).

### 4.6 Transport DTOs Consumed Directly by `internal/prompts`
- `internal/prompts/templates.go:330,334` (`InitialUserPrompt`, `InitialUserPromptWithContext`) accepts `types.StartAuditRequest`.
- `internal/prompts/templates.go:387,391,395,399` (`ReverifyUserPrompt*`) accepts both `types.StartAuditRequest` and `types.ReverifyRequest`.
- `internal/prompts` therefore cannot be decoupled from `transport` unless prompt builders take narrow domain-owned prompt input structs (or `StartAuditRequest`/`ReverifyRequest` stay in a shared layer).

### 4.7 Override Types (`HumanOverride`, `HumanOverrideAuth`, `AuthorizedRefSnapshot`) — Cleanest Decoupling Seam
- `HumanOverride`, `HumanOverrideAuth`, `AuthorizedRefSnapshot`, and `CurrentOverrideSchemaVersion` (`internal/types/persistence.go:140–173`) are **only** referenced by:
  - `internal/session/override.go` (PBKDF2 auth & atomic override persistence),
  - `internal/cli/cli.go:1164–1259` (`crossverify override`), and
  - `internal/hook/auth.go:156–246` (`authorizeWithOverride`).
- Only one outgoing type dependency leaves this group: `HumanOverride.CommitBinding *PassBinding` (`persistence.go:171`). Neither `Session`, `orchestrator`, `mcp`, `gate`, `engine`, nor `prompts` touches `HumanOverride*` in production code.

### 4.8 Contract-Test & Legacy-Migration Anchors
- **AST-enforced MCP wire types:** `internal/mcp/contract_test.go:736–782` uses `go/parser` + `go/ast` (`extractServerDecoderBindings`) to assert that `internal/mcp/server.go:233,263` literally unmarshals into `"types.StartAuditRequest"` and `"types.ReverifyRequest"`, and reflects on `reflect.TypeOf(types.StartAuditRequest{})` / `types.ReverifyRequest{}` to validate `tools/list` JSON schemas.
- **Strict model-output parser mirror:** `internal/prompts/parser.go:231–252` defines `rawStage2Result`, `rawStage3Result`, and `rawRoundResult` mirroring `types.RoundResult` to validate raw model JSON before populating `types.RoundResult`.
- **v1/v2 Dual-Write & Strip-on-Save Rules:** `internal/session/migration.go:164–175,236–291`, `internal/session/store.go:172–182`, and `internal/orchestrator/recovery.go:316–364` rely on `Session` simultaneously carrying v2 `PassBinding` / `HumanApproval.Binding` and legacy v1 `Verified*` fields, plus `saveLocked` stripping in-memory synthesized bindings when `SchemaVersion < 2`.

---

## 5. Package-Boundary Design Options & Tradeoffs

| Evaluation Dimension | Option 1: Keep Unified `internal/types` + File Layering & AST Guardrails | Option 2: Immediate Big-Bang Split (`domain`, `transport`, `persistence`, `configtypes`) | Option 3: Incremental Strangler Extraction (Aliases + Phased Seam Isolation) |
|---|---|---|---|
| **Blast radius** | **Minimal** (`0`–`4` files in `internal/types` + `1` AST test file; `0` changes to the `52` importing files unless pruning `prompts` leaks) | **Maximum** (`52` importing files across `11` packages + `internal/mcp/contract_test.go` + `internal/types/types_test.go` rewritten at once) | **Bounded per phase** (`~3`–`12` files per phase; zero flag-day PRs) |
| **Cycle resolution** | Logical only (`persistence.go` ↔ `transport.go` remain in same Go package) | Must immediately replace `Session.Request`, `AuditResponse.{Progress,HumanApproval}`, and `prompts` signatures across all callers | Resolves cycles cleanly in **Phase 1** before moving any packages |
| **Boundary enforcement** | **AST test gate** (CI-enforced via `go test`, like `components_test.go`), not Go compiler package-cycle check | **Go compiler-enforced** immediately across all layers | **Hybrid:** AST gate immediately (Phase 0), upgrading to **Go compiler-enforced** package boundaries progressively (Phases 2–4) |
| **JSON & v1/v2 Session compatibility risk** | **Zero** (`Session`, `PassBinding`, `HumanApproval`, `AuditResponse` structs untouched) | **High** — duplicating `Session` / `RoundResult` / `StartAuditRequest` invites `omitempty` drift, breaking `MigrateSessionRaw`, v1 stripping (`store.go:172`), or `UnmarshalJSON` (`HostCommandOutput`) | **Very Low** — wire/disk structs move whole (with atomic caller updates) or via acyclic Go type aliases (`type X = pkg.X` in a pure top-level `internal/types` facade only when shared domain types already live below `pkg` in `internal/domain`, never forming a `types -> pkg -> types` cycle), preserving exact JSON tags and reflection parity |
| **Mapping boilerplate cost** | **Zero** | **High** (~`300`–`500+` LOC of pure `toTransport*` / `toPersistence*` deep-copy mappers for nested `RoundResult`/`SynthesizedReport`/`ReviewerState`/`Session`) | **Low & selective** — mappers added only at true trust/wire boundaries (`Session.Request`, `AuditResponse`, `hook` pass projection) |
| **Remediation Sprint Non-Rewrite Alignment** | **Full** | **Violates constraint** (`docs/superpowers/plans/2026-12-03-remediation-sprint.md:37`) | **Full** (Phase 0 fits sprint constraints; Phases 1–4 run cleanly post-sprint) |

### Comparative Analysis
- **Why Option 1 alone is only a short-term equilibrium:** Today `internal/types` is only `600` lines of Go source (`3` files), so compile time is not a bottleneck. The actual engineering risk of a single bag-of-structs package is **unintended coupling** (e.g., `internal/prompts` depending on `StartAuditRequest`, `internal/hook` reading `Session.MigratedFromLegacy`, or `Session` coupling persisted disk schemas directly to MCP wire requests). Option 1 + an AST guardrail stops new coupling immediately at near-zero cost, which is ideal **during** the remediation sprint.
- **Why Option 2 is the wrong choice here:** Duplicating complex recursive schemas like `RoundResult` → `SynthesizedReport` → `ReviewerState` → `Session` just to place identically named structs in `persistence` vs `domain` vs `transport` produces massive boilerplate with high regression hazard on v1/v2 migration (`internal/session/migration.go`), late-attempt revocation (`internal/orchestrator/recovery.go:255–364`), and MCP schema reflection (`internal/mcp/contract_test.go`), while delivering no new security invariant.
- **Why Option 3 is optimal long-term:** It keeps shared pure domain models (`AuditType`, `Verdict`, `Finding`, `RoundResult`, `PassBinding`, `TrustedGitContext`) in one canonical location (avoiding pointless 1:1 struct cloning) while **physically isolating the two layers that actually evolve independently for compatibility reasons**: (a) **on-disk persistence envelopes** (`Session`, `ReviewerState`, `HumanOverride`, `HumanOverrideAuth`) and (b) **external wire DTOs** (`StartAuditRequest`, `ReverifyRequest`, `AuditResponse`, `ModelsResponse`).

---

## 6. Actionable Incremental Migration Plan (Option 3)

### 6.1 Entry Criteria
- **Phase 0 (Sprint-safe hygiene):** Can execute immediately or as a tiny post-Task-8 follow-up; touches zero production `.go` signatures.
- **Phases 1–4 (Structural extraction):** Entry strictly requires:
  1. Remediation Sprint Phase 2 (Tasks 5–8) committed on `fix/remediation-sprint`,
  2. Full `go vet ./...`, `go test -count=1 ./...`, `go test -race -count=1 ./...`, and 6-target cross-compile green, and
  3. CrossVerify `code_delivery` `PASS` on Phase 2.

### 6.2 Target Package Ownership Table (All `80` Exported Symbols)

| Target Package | Owned Symbols | Rationale |
|---|---|---|
| **`internal/domain`** *(or slimmed `internal/types`)* | **Enums & Constants (`7` types, `26` constants):** `AuditType` (+4), `DeliveryMode` (+2), `Verdict` (+4), `FindingStatus` (+5), `Severity` (+4), `ReverifyScope` (+2), `JobStatus` (+5)<br>**Core Value/Evidence/Report Types & Methods (`28` structs, `2` methods):** `ModelConfig` *(or `internal/config` shared)*, `VerifyCommand`, `HostCommandOutput` (+`UnmarshalJSON`), `FileEvidence`, `StagedEvidenceDigest`, `CandidateOption`, `OptionAssessment`, `OptionEvaluation`, `TokenUsage` (+`Add`), `AttemptTelemetry`, `RoundTelemetry`, `ToolCallRecord`, `DerivedInvariant`, `Stage1Check`, `ExecutedCommandResult`, `Finding`, `Stage2Result`, `Stage3Result`, `RoundResult`, `CorrelationGroup`, `SingleModelCatch`, `Disagreement`, `SynthesizedReport`, `TrustedGitContext`, `PassBinding`, `ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation`, plus new `AuditSpec` *(replacing `Session.Request` domain usage)* | Shared immutable/value semantics across `config`, `sandbox`, `gate`, `engine`, `prompts`, `orchestrator`, `session`, and `hook` without pulling persistence envelopes or RPC wire contracts. |
| **`internal/session`** *(or `internal/persistence` if shared with `hook`/`orchestrator`)* | **Persistence Schemas & Constants (`9` structs, `2` constants):** `CurrentSessionSchemaVersion`, `ActiveAttempt`, `AttemptRecord`, `ReviewerState`, `RoundHistoryEntry`, `HumanApproval`, `Session` (storing `PersistedAuditSpec` with `wait_seconds,omitempty` retained for v1/v2 disk round-trip fidelity, mapped to/from `domain.AuditSpec`), `CurrentOverrideSchemaVersion`, `AuthorizedRefSnapshot`, `HumanOverrideAuth`, `HumanOverride` | Isolates disk schema evolution (v1/v2 migration, `Verified*` legacy fields, `MigratedFromLegacy`, override PBKDF2/token storage). Exposes narrow `PassAuthCandidate` projection to `internal/hook` and `ApproveAudit` service/store operation to `internal/cli`. |
| **`internal/transport`** *(or `internal/api`)* | **Wire DTOs (`6` structs):** `StartAuditRequest`, `ReverifyRequest`, `CompactAuditSummary`, `AuditResponse` (referencing `domain.ProgressSnapshot` & narrow `ApprovalSummary` DTO), `ModelStatusInfo`, `ModelsResponse` | Isolates MCP JSON-RPC and CLI `--json` wire contracts, schema validation, and presentation fields (`NextAction`, `SessionPath`, `CompactSummary`) from disk storage structs. |

### 6.3 Phased Execution Roadmap & Verification Gates

#### Phase 0 — Zero-Breakage Layer Hygiene & AST Boundary Gate *(Optional Immediate / Pre-Extraction)*
1. Re-home misplaced declarations inside `internal/types` (`CurrentSessionSchemaVersion` → `persistence.go`; `ProgressSnapshot`, `InlineArtifactRev`, `VerifiedStage1Citation` → `domain.go` or `runtime.go`) with zero signature/package changes.
2. Add `internal/types/boundaries_test.go` using `go/parser` + `go/ast` asserting allowed symbol groups per consuming package:
   - `internal/config`, `internal/sandbox`, `internal/gate`, `internal/engine` MUST NOT reference `Session`, `ReviewerState`, `RoundHistoryEntry`, `HumanApproval`, `HumanOverride*`, `StartAuditRequest`, `ReverifyRequest`, `AuditResponse`, or `ModelsResponse`.
   - `internal/prompts` MUST NOT gain new `persistence` or `transport` dependencies beyond existing `StartAuditRequest`, `ReverifyRequest`, `InlineArtifactRev`.
- **Gate:** `go test -count=1 ./...` + `go vet ./...` (`0` production behavior changes).

#### Phase 1 — Break the Two Structural Cycles & Narrow Cross-Layer Reads
1. **Decouple `internal/prompts` from `transport`:** Define `prompts.InitialAuditInput` and `prompts.ReverifyInput` (or `domain.AuditSpec` / `domain.ReverifySpec`) and map `StartAuditRequest`/`ReverifyRequest` in `internal/orchestrator/coordinator.go:797,1092`.
2. **Decouple `Session.Request` from `transport.StartAuditRequest`:** Introduce `domain.AuditSpec` for runtime/domain consumers (which may omit transient RPC-only `WaitSeconds`), and store a persistence representation (`PersistedAuditSpec` on `Session` with `json:"request"`, or dual-decode in `MigrateSessionRaw`) that **MUST retain `WaitSeconds *int` (`json:"wait_seconds,omitempty"`)** during the compatibility phase so existing v1/v2 on-disk `"request"` JSON saved with non-nil `wait_seconds` decodes and re-encodes byte-losslessly. (Runtime `AuditSpec` can omit `WaitSeconds` only if the persistence mapper preserves any existing `wait_seconds` field on disk.) Map `StartAuditRequest ↔ AuditSpec / PersistedAuditSpec` at `orchestrator/coordinator.go` and the `session` store boundary.
3. **Decouple `AuditResponse.HumanApproval` from `persistence.HumanApproval`:** Introduce `ApprovalSummary` on `AuditResponse` (same `json` fields as `HumanApproval` or explicitly omitting internal binding details if desired — keeping exact `json` keys during compatibility phase).
4. **Decouple `internal/hook/auth.go` from `*types.Session`:** Add `session.Store.ListAuthCandidates()` (or `session.PassAuthRecord` slice) so `session.MigrateSessionRaw` encapsulates `MigratedFromLegacy`, `VerifiedGitUnavailable`, `PassBinding`, and `HumanApproval.Binding` without leaking the full `Session` struct or `json:"-"` migration flags into `internal/hook`.
5. **Decouple `internal/cli/cli.go` `runApprove` from direct `Session` internals:** Move finding collection + `UpdateTx` approval binding behind a focused `session.ApproveAudit(...)` helper or `orchestrator.Service` method so `internal/cli` does not directly index `sess.Reviewers` or `sess.Request.WorkspacePath`.
- **Gate:** `go test -race -count=1 ./...`; round-trip golden tests proving v1 and v2 on-disk `sessions/*.json` decode/re-encode identically and `internal/hook/{hook_test.go,hook_v11_test.go,bypass_test.go}` pass unmodified.

#### Phase 2 — Extract Override & Persistence Envelope (`internal/persistence` or `internal/session`)
1. Move `HumanOverride`, `HumanOverrideAuth`, `AuthorizedRefSnapshot`, `CurrentOverrideSchemaVersion` first (zero cycle risk; touches only `session/override.go`, `hook/auth.go`, `cli/cli.go`, and tests).
2. Move `Session`, `ReviewerState`, `RoundHistoryEntry`, `ActiveAttempt`, `AttemptRecord`, `HumanApproval`, `CurrentSessionSchemaVersion` into `internal/persistence` (or keep inside `internal/session` if `orchestrator` maps through narrow `session` DTOs/projections).
3. **Transition safety (zero-cycle rule):** Go type aliases in `internal/types` (`type Session = persistence.Session`) are **ONLY valid** if all shared domain declarations (`RoundResult`, `PassBinding`, `AuditSpec`, etc.) have **already** been extracted downward into a lower-level `internal/domain` package (so `internal/persistence` imports `internal/domain`, making `internal/types` a pure top-level re-export facade that neither `domain` nor `persistence` imports). Otherwise—if shared domain declarations remain in `internal/types` (as permitted by Phase 4)—keeping `type Session = persistence.Session` in `internal/types` while `persistence` imports `internal/types` would create a Go compile-time import cycle (`internal/types -> internal/persistence -> internal/types`); in that case, move the persistence declarations into `internal/persistence` and update all callers (`internal/session`, `internal/hook`, `internal/orchestrator`, `internal/cli`, and tests) **atomically in one commit without any reverse alias in `internal/types`**.
- **Gate:** `go test -race -count=1 ./internal/session ./internal/hook ./internal/orchestrator ./internal/cli ./internal/integration`.

#### Phase 3 — Extract Transport Wire DTOs (`internal/transport`)
1. Move `StartAuditRequest`, `ReverifyRequest`, `CompactAuditSummary`, `AuditResponse`, `ModelStatusInfo`, `ModelsResponse` to `internal/transport`.
2. Update `internal/mcp/server.go:233,263`, `internal/orchestrator/service.go`, `internal/orchestrator/assembly.go`, `internal/cli/cli.go`, and **`internal/mcp/contract_test.go:736–738`** together in one atomic commit (updating `wantNamedType` from `"types.StartAuditRequest"` / `"types.ReverifyRequest"` to `"transport.StartAuditRequest"` / `"transport.ReverifyRequest"` after verifying exact JSON tag parity).
- **Gate:** `go test -count=1 ./internal/mcp ./internal/cli ./internal/orchestrator` — specifically verifying `TestMCPAllFiveToolSchemasMatchContract` and `HostCommandOutput` `exit_code` rejection tests pass without schema drift.

#### Phase 4 — Finalize Pure Domain Core (`internal/domain`)
1. Optionally rename remaining `internal/types` → `internal/domain` (or keep `internal/types` as the well-known pure domain package to avoid churning 30+ `gate`/`engine`/`prompts`/`sandbox` files with negligible architectural gain).
2. Update `internal/types/boundaries_test.go` to enforce the final acyclic graph:
   - `domain` → *(stdlib only)*
   - `config`, `sandbox`, `gate`, `prompts`, `engine` → `domain` *(never `persistence` or `transport`)*
   - `persistence` (`session`) → `domain` *(never `transport`)*
   - `transport` → `domain` *(never `persistence`)*
   - `orchestrator`, `cli`, `mcp`, `hook` → compose at explicit boundaries.
- **Gate:** Full verification gate: `go vet ./...`, `go test -count=1 -timeout 25m ./...`, `go test -race -count=1 -timeout 25m ./...`, and 6-target `CGO_ENABLED=0` cross-compilation (`windows/amd64`, `windows/arm64`, `darwin/amd64`, `darwin/arm64`, `linux/amd64`, `linux/arm64`).

### 6.4 Zero-Downtime Compatibility Invariants (Must Never Break Across Phases)
1. **Persisted v1/v2 `Session` JSON fidelity:** Every JSON key and `omitempty` modifier on `Session`, `PersistedAuditSpec` / `Session.Request` (including `wait_seconds,omitempty`), `PassBinding`, `HumanApproval`, `ReviewerState`, `RoundHistoryEntry`, and legacy `Verified*` fields MUST remain byte-compatible; `store.saveLocked` (`internal/session/store.go:172–182`) MUST continue stripping synthesized bindings when `SchemaVersion < 2`; `MigratedFromLegacy` MUST remain unserialized (`json:"-"`).
2. **Persisted Override & Auth files:** `override_auth.json` (`HumanOverrideAuth`) MUST remain strictly on `CurrentOverrideAuthSchemaVersion = 1` (`CurrentOverrideSchemaVersion = 1`) so v1 and v2 binaries share the same workstation credential file and `--rotate` seamlessly; `overrides/*.json` (`HumanOverride` using `CurrentOverrideRecordSchemaVersion = 2`, adding `AuthorizedRefSnapshot.remote_ref,omitempty` and `HumanOverride.target_branch,omitempty`) MUST retain backward-compatible v1/v2 loading and action-specific verification (`v1 commit` allowed; `v1 push` restricted to provably same-ref non-empty `Ref == RemoteRef`; `v1 merge` denied `DenialOverrideInvalid` until reissued as v2) during cutover/rollback.
3. **MCP JSON-RPC & CLI `--json` Wire Contracts:** `tools/list` schemas in `internal/mcp/server.go:295–413`, `HostCommandOutput.UnmarshalJSON` strict `exit_code` presence check (`internal/types/domain.go:95–114`), and all `AuditResponse` / `CompactAuditSummary` / `ModelsResponse` JSON field names MUST remain identical across migrations.
