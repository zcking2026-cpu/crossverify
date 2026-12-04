# CrossVerify 10X — Immutable Decision Ledger Design (Phase 3)

## 1. Purpose & Advisory Security Boundary (`INV-1`)

The Decision Ledger (`internal/collab/decisions.go`, `internal/orchestrator/decide.go`, MCP tool `verify_decide`) records explicit, auditable technical decisions made by the primary coding model after independent review and structured debate:

- **Strict Advisory Isolation:** Every `DecisionRecord` is stored inside `<sessionsDir>/collab/<auditID>.json` and is **strictly advisory**. It NEVER mints `PassBinding`, NEVER modifies `HumanApproval`, and NEVER unlocks `git commit`, `git push`, or `git merge` hooks. `internal/gate` and `internal/hook` are forbidden from importing `internal/collab` via AST tests (`internal/types/boundaries_test.go`).
- **Immutability & Canonical Provenance:** Each record computes a deterministic SHA-256 `RecordDigest` over all immutable fields (`ID`, `AuditID`, `ThreadID`, `FindingIDs`, `ProposalIDs`, `Outcome`, `Rationale`, `AcceptedRisks`, `RejectedAlternatives`, `SnapshotSHA`, `SupersedesDecisionID`, `Author`, `CreatedAt`). Prior decisions are never overwritten; changing a decision appends a new `DecisionRecord` referencing `SupersedesDecisionID` (validated against existing decisions).

## 2. Decision Outcomes & State Transitions

| `DecisionOutcome` | Meaning | Audit `CollaborationState` Transition |
|---|---|---|
| `ACCEPT` | Accept proposal/finding remediation | `-> IMPROVEMENT_PENDING` |
| `PARTIAL_ACCEPT` | Adopt subset with explicit accepted risks | `-> IMPROVEMENT_PENDING` |
| `REJECT` | Decline advisory proposal with explicit rationale & risks | `-> VERIFIED` (if 0 open threads/findings/tasks remain) or stays `FINDINGS_AVAILABLE`/`DECISION_PENDING` |
| `DEFER` | Intentionally defer to future work | `-> UNRESOLVED` |
| `NEEDS_MORE_EVIDENCE` | Require further validation or debate | `-> UNRESOLVED` (or `DISCUSSION_ACTIVE` on follow-up) |

## 3. Atomic Publication & Phase 2 Handoff

`verify_decide(action="record")` consumes durable Phase 2 `DECISION_PENDING` threads atomically inside `CollabStore.UpdateTx`, co-publishing the appended `DecisionRecord`, updated `Thread.Status = DECIDED`, cleared `PendingDecisionThreadIDs`, updated `CollaborationState`, and `AppliedOpIDs[key]` idempotency receipt in a single `O_EXCL` temp + `fsync` + atomic rename.
