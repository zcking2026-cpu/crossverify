# CrossVerify 10X — Improvement Task Engine & Materialized Verification Design (Phase 6)

## 1. Task Lifecycle & Dependency DAG

Accepted `DecisionRecord`s translate into persistent `ImprovementTask` records stored inside `<sessionsDir>/collab/<auditID>.json` (`internal/collab/tasks.go`, `internal/orchestrator/tasks.go`, MCP tool `verify_tasks`):

- **Statuses:** `OPEN -> IN_PROGRESS -> IMPLEMENTED -> RE_REVIEW_PENDING -> VERIFIED` (with `DEFERRED` and drift-triggered `REGRESSED`).
- **Concurrency Safety:** Every mutating `verify_tasks(action="update"|"verify")` requires `expected_revision` CAS matching `task.Revision`, preventing stale updates.
- **DAG Integrity:** `ValidateTaskDAG` validates all `DependsOnTaskIDs` exist and rejects direct or transitive cycles (`ErrTaskCycle`).

## 2. Server-Owned Verification Provenance (`F-010`)

Caller `verify_tasks(action="update")` is strictly forbidden from setting `Status = VERIFIED` (`ErrCallerCannotVerifyTask`), and caller-supplied `HostCommandOutputs` are **strictly advisory** for task closure. Transitioning a task to `VERIFIED` via `verify_tasks(action="verify", expected_revision=...)` is exclusively server-evaluated and requires ALL FIVE server-owned proofs for exact snapshot `S = ImplementedSnapshotSHA`:

1. **Snapshot Delta Proof:** Server computes live snapshot `S` and verifies `S != BaselineSnapshotSHA` (`ErrSnapshotUnchanged`).
2. **Materialized-Snapshot Server Execution:** For executable tasks (`VerificationMode = "server_command_and_review"`, default), `collab.MaterializeSnapshotDir` copies the exact identified snapshot files into an isolated ephemeral directory, verifies exact SHA-256 hashes of every materialized file, and executes trusted `Sandbox.RunVerifyCommand` inside that isolated copy (preventing any command from modifying and restoring live workspace files undetected). Explicitly declared non-executable tasks (`VerificationMode = "independent_review_only"`) record zero test-pass proof transparently.
3. **Passing Independent Effective-Model Re-Review:** A server-recorded `ReReviewAuditID` + `ReReviewRound` executed on exact snapshot `S` by an independent third-party effective model (`DistinctEffectiveModel` rejecting same-family and same-model-alias bypasses) must achieve an acceptable passing/fixed outcome with zero new blocking regressions on `AffectedFiles`.
4. **Commit-Time Live Snapshot Recheck:** Inside `CollabStore.UpdateTx` immediately before publishing `VERIFIED`, the server re-verifies that the live workspace snapshot still matches `S` on `AffectedFiles` / HEAD, failing closed with `SNAPSHOT_DRIFTED` if modified during verification.
5. **Post-Closure Automatic Drift Invalidation:** Subsequent `verify_tasks(list|get)` or `verify_status` calls check `CheckTaskSnapshotDrift` and automatically flag drifted verified tasks as `RE_REVIEW_PENDING` / `REGRESSED`.
