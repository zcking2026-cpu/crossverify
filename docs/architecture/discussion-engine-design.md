# CrossVerify 10X — Core Collaboration Store & Bounded Discussion Engine Design

## 1. Architectural Separation & Invariants

CrossVerify 10X separates core delivery verification (`persistence.Session`, strictly `SchemaVersion = 2`, `types.JobStatus`) from multi-model technical collaboration (`persistence.CollabState`, `<sessionsDir>/collab/<auditID>.json`, `CollabSchemaVersion = 1`, orthogonal 14-state `types.CollaborationState`):

- **Zero Gate/Hook Weakening (`INV-1`):** `FindingEnrichment` (`Category`, `RequirementClass`, `ValidationState`) and discussion outcomes are strictly advisory for `code_delivery` Gate `v2.0` blockers. `internal/gate` and `internal/hook` never import `internal/collab`.
- **Single Atomic Commit Point (`F-004`):** All collaboration entities (`CollaborationState`, `PendingDecisionThreadIDs`, `ActiveAttempt`, `AttemptLog`, `Enrichments`, `Evidence`, `Threads`, `Proposals`, `AppliedOpIDs`) publish together in one atomic `O_EXCL` temp + `fsync` + rename inside `CollabStore.UpdateTx`.
- **Claim-Unique Canonical Identity (`F-015`, `INV-6`):** `types.Finding` stays 100% value-comparable (`==`, `slices.Equal`). Every preserved claim receives a server-owned `CanonicalFindingID` (`fnd:r<round>:<reviewer_alias>:<raw_id>#<seq>`), ensuring identical raw IDs across reviewers AND conflicting same-slot claims from one reviewer stay individually addressable. Ambiguous raw IDs return `AMBIGUOUS_FINDING_ID`.

## 2. 14-State Collaboration Lifecycle (`internal/collab/state_machine.go`)

`CollaborationState` governs audit-level collaboration (`REVIEW_PENDING`, `REVIEW_RUNNING`, `FINDINGS_AVAILABLE`, `DISCUSSION_PENDING`, `DISCUSSION_ACTIVE`, `VERIFICATION_RUNNING`, `DECISION_PENDING`, `IMPROVEMENT_PENDING`, `IMPLEMENTATION_RUNNING`, `RE_REVIEW_PENDING`, `VERIFIED`, `UNRESOLVED`, `FAILED`, `CANCELLED`), while `ThreadStatus` (`OPEN | CONVERGED | STALLED | UNRESOLVED | DECIDED`) is strictly thread-scoped.

## 3. Bounded 5-Round Debate Protocol (`internal/collab/discussion.go`)

1. **Round 1 — Independent Claim:** Canonical findings ingested from isolated core review rounds (never anchored by peer answers).
2. **Round 2 — Primary Response:** Primary model initiates/responds via `verify_discuss(start|respond)` with stance (`CHALLENGE`, `PROPOSE`, `COUNTER`, etc.) and optional `TechnicalProposal`.
3. **Round 3 — Originating Reviewer Defense / Revision / Withdrawal:** Reviewer inspects workspace read-only via `Sandbox` under `prompts.WrapUntrustedData` inter-model delimiters. Rule 1 fresh-evidence check (`EnforceWithdrawalFreshEvidence`) blocks sycophantic withdrawals/downgrades lacking fresh server-observed `FileEvidence`.
4. **Round 4 — Conditional Cross-Reviewer Input:** Additional reviewers evaluate compact lossless 5-slot `ThreadSummary` + competing proposals without full raw transcript bloat.
5. **Round 5 — Executable Server-Side Evidence Verification (`F-005`):** Transitions `DISCUSSION_ACTIVE -> VERIFICATION_RUNNING` under `CollabActiveAttempt(kind=validate)` and runs `collab.VerifyEvidenceRefs` (verifying cited file spans via `Sandbox` and optional trusted `Sandbox.RunVerifyCommand`, stamping `ServerObserved: true`).

### Stalemate Detection & Deterministic `STALLED` Tie-Break
- If **2 consecutive reviewer turns** add `0` new `EvidenceRefs`, `0` new `TechnicalProposal`s, and `ConclusionChanged == false`, the thread transitions to `ThreadStatus = STALLED`.
- **Qualifying Server-Verified Predicate (`F-005`):** A finding qualifies ONLY if `ValidationState ∈ {CONFIRMED, PARTIALLY_CONFIRMED, REJECTED}` (explicitly excluding `PENDING` and `UNKNOWN`) AND backed by `>= 1` `ServerObserved == true` `EvidenceReference`.
  - All disputed findings qualify -> audit transitions to **`DECISION_PENDING`** (durably persisting `PendingDecisionThreadIDs` & 5-slot `ThreadSummary` for direct consumption by Phase 3 `verify_decide`).
  - Otherwise -> audit transitions to **`UNRESOLVED`** (`insufficient_verified_evidence_stalled`).

### Lossless 5-Slot `ThreadSummary`
Every summary preserves: `(1) OriginalClaim`, `(2) CompetingProposals`, `(3) KeyCounterarguments`, `(4) VerifiedEvidenceRefs` (`ServerObserved == true` only), and `(5) UnresolvedQuestions`.

## 4. Independent Completed-Audit Crash Recovery (`INV-7`)

`CollabStore.FinalizeInterruptedCollab(auditID, force)` checks `CollabState.ActiveAttempt` (`AttemptID`, `OwnerPID`, `Kind`, `ThreadID`) independently of core `Session.Status == JobCompleted`. When a process dies mid-debate or mid-validation on an already-completed audit, the next `verify_status` / `verify_discuss` / `verify_cancel` call automatically logs an interrupted `CollabAttemptRecord`, appends an interrupted turn marker preserving all prior thread messages, clears `ActiveAttempt`, and transitions `CollaborationState` to recoverable `FAILED`.
