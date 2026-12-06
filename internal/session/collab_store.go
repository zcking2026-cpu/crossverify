package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

const (
	// MaxCollabAppliedOpIDs bounds the durable AppliedOpIDs receipt map per audit.
	MaxCollabAppliedOpIDs = 256
	// CollabAppliedOpTTL is the maximum retention age for AppliedOpIDs entries.
	CollabAppliedOpTTL = 7 * 24 * time.Hour
)

var (
	// ErrRevisionMismatch is returned by CollabStore.UpdateTxCAS when the persisted
	// revision differs from expectedRevision.
	ErrRevisionMismatch = errors.New("collab state revision mismatch")
	// ErrCollabAttemptActive is returned by ClaimCollabAttempt when another live
	// collaboration attempt currently owns the audit's collaboration slot.
	ErrCollabAttemptActive = errors.New("collaboration attempt is already running")
	// ErrCollabAttemptMismatch is returned by ReleaseCollabAttempt when no active
	// attempt exists or the active attempt_id does not match the caller's attempt_id (INV-7).
	ErrCollabAttemptMismatch = errors.New("collaboration attempt ownership mismatch")
	// ErrBudgetExceeded is returned by CollabStore.ReserveBudget when projected
	// audit spend would exceed the effective budget ceiling.
	ErrBudgetExceeded = errors.New("audit cost budget exceeded")
	// ErrBudgetBoundViolated is returned when actual provider cost exceeds the
	// reserved upper bound, locking the audit fail-closed against further spend.
	ErrBudgetBoundViolated = errors.New("provider billing bound violated: actual cost exceeded reserved upper bound")
	// ErrBudgetReservationNotFound is returned by CollabStore.SettleBudget when
	// the target reservation_id does not exist.
	ErrBudgetReservationNotFound = errors.New("cost reservation not found")
	// ErrBudgetCeilingActivated is returned by CollabStore.ReserveBudget when a positive
	// audit budget ceiling is active for a reservation whose upper bound was estimated
	// without budget enforcement (pre-ceiling activation).
	ErrBudgetCeilingActivated = errors.New("audit cost budget ceiling activated after estimation")

	errCollabTxNoOp = errors.New("collab transaction no-op")
)

// CollabStore manages durable per-audit sidecar state under <sessionsDir>/collab/.
type CollabStore struct {
	fileStoreCore
	pidLeaseClock
}

// NewCollabStore creates a CollabStore rooted at <sessionsDir>/collab.
func NewCollabStore(sessionsDir string) *CollabStore {
	return &CollabStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, "collab", "collab", "collab"),
		pidLeaseClock: newPIDLeaseClock(),
	}
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (c *CollabStore) ActiveLockCount() int {
	if c == nil {
		return 0
	}
	return c.fileStoreCore.ActiveLockCount()
}

func (c *CollabStore) requireInit() error {
	if c == nil {
		return errors.New("collab store is not initialized")
	}
	return c.fileStoreCore.requireInit("collab")
}

// Path validates auditID against path traversal and returns <sessionsDir>/collab/<auditID>.json.
func (c *CollabStore) Path(auditID string) (string, error) {
	if c == nil {
		return "", errors.New("collab store is not initialized")
	}
	if err := validateID(auditID); err != nil {
		return "", err
	}
	return filepath.Join(c.dir, auditID+".json"), nil
}

func (c *CollabStore) lockPath(auditID string) string {
	return filepath.Join(c.dir, auditID+".lock")
}

func decodeCollabState(raw []byte, auditID string) (*persistence.CollabState, error) {
	var st persistence.CollabState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse collab state %s: %w", auditID, err)
	}
	if st.CollabSchemaVersion != persistence.CurrentCollabSchemaVersion {
		return nil, fmt.Errorf("unsupported collab_schema_version %d (current=%d)",
			st.CollabSchemaVersion, persistence.CurrentCollabSchemaVersion)
	}
	if st.AuditID == "" {
		st.AuditID = auditID
	} else if st.AuditID != auditID {
		return nil, fmt.Errorf("collab state audit_id mismatch: got %q, want %q", st.AuditID, auditID)
	}
	return &st, nil
}

func cloneCollabState(src *persistence.CollabState) *persistence.CollabState {
	if src == nil {
		return nil
	}
	dst := *src
	dst.PendingDecisionThreadIDs = types.CloneStringSlice(src.PendingDecisionThreadIDs)
	if src.ActiveAttempt != nil {
		att := *src.ActiveAttempt
		dst.ActiveAttempt = &att
	}
	if src.AttemptLog != nil {
		dst.AttemptLog = make([]types.CollabAttemptRecord, len(src.AttemptLog))
		copy(dst.AttemptLog, src.AttemptLog)
	}
	dst.CostLedger = types.CloneCostLedgerSnapshot(src.CostLedger)
	if src.RecipientBindings != nil {
		dst.RecipientBindings = make(map[string]types.TranscriptRecipientBinding, len(src.RecipientBindings))
		for k, v := range src.RecipientBindings {
			dst.RecipientBindings[k] = v
		}
	}
	if src.AppliedOpIDs != nil {
		dst.AppliedOpIDs = make(map[string]types.OpReceipt, len(src.AppliedOpIDs))
		for k, v := range src.AppliedOpIDs {
			dst.AppliedOpIDs[k] = v
		}
	}
	if src.Baselines != nil {
		dst.Baselines = make([]types.AnalysisBaseline, len(src.Baselines))
		for i, b := range src.Baselines {
			dst.Baselines[i] = types.CloneAnalysisBaseline(b)
		}
	}
	if src.Enrichments != nil {
		dst.Enrichments = make(map[string]types.FindingEnrichment, len(src.Enrichments))
		for k, v := range src.Enrichments {
			dst.Enrichments[k] = types.CloneFindingEnrichment(v)
		}
	}
	if src.Evidence != nil {
		dst.Evidence = make([]types.EvidenceReference, len(src.Evidence))
		for i, ev := range src.Evidence {
			dst.Evidence[i] = types.CloneEvidenceReference(ev)
		}
	}
	if src.Threads != nil {
		dst.Threads = make([]types.DiscussionThread, len(src.Threads))
		for i, th := range src.Threads {
			dst.Threads[i] = types.CloneDiscussionThread(th)
		}
	}
	if src.Proposals != nil {
		dst.Proposals = make([]types.TechnicalProposal, len(src.Proposals))
		for i, prop := range src.Proposals {
			dst.Proposals[i] = types.CloneTechnicalProposal(prop)
		}
	}
	if src.Decisions != nil {
		dst.Decisions = make([]types.DecisionRecord, len(src.Decisions))
		for i, dec := range src.Decisions {
			dst.Decisions[i] = types.CloneDecisionRecord(dec)
		}
	}
	if src.Tasks != nil {
		dst.Tasks = make([]types.ImprovementTask, len(src.Tasks))
		for i, task := range src.Tasks {
			dst.Tasks[i] = types.CloneImprovementTask(task)
		}
	}
	return &dst
}

func evictAppliedOpIDs(ops map[string]types.OpReceipt, now time.Time) map[string]types.OpReceipt {
	if len(ops) == 0 {
		return nil
	}
	cutoff := now.Add(-CollabAppliedOpTTL)
	for k, rec := range ops {
		if rec.RecordedAt.IsZero() {
			rec.RecordedAt = now
			ops[k] = rec
			continue
		}
		if rec.RecordedAt.Before(cutoff) {
			delete(ops, k)
		}
	}
	if len(ops) == 0 {
		return nil
	}
	if len(ops) > MaxCollabAppliedOpIDs {
		type opEntry struct {
			key        string
			recordedAt time.Time
		}
		items := make([]opEntry, 0, len(ops))
		for k, rec := range ops {
			items = append(items, opEntry{key: k, recordedAt: rec.RecordedAt})
		}
		// Keep newest entries first; deterministic tie-break on key descending.
		sort.Slice(items, func(i, j int) bool {
			if !items[i].recordedAt.Equal(items[j].recordedAt) {
				return items[i].recordedAt.After(items[j].recordedAt)
			}
			return items[i].key > items[j].key
		})
		for _, drop := range items[MaxCollabAppliedOpIDs:] {
			delete(ops, drop.key)
		}
	}
	return ops
}

// Load reads and validates <sessionsDir>/collab/<auditID>.json under lock.
// Returns os.ErrNotExist if absent without creating orphan directories or lock files.
func (c *CollabStore) Load(auditID string) (*persistence.CollabState, error) {
	if err := c.requireInit(); err != nil {
		return nil, err
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, err
	}
	raw, err := c.readFileLocked(auditID, target, c.lockPath(auditID), "", true)
	if err != nil {
		return nil, err
	}
	return decodeCollabState(raw, auditID)
}

// LoadArtifactFree reads and validates <sessionsDir>/collab/<auditID>.json without creating
// or acquiring any .lock file or directory on disk (F-010). Safe alongside atomic replacement.
func (c *CollabStore) LoadArtifactFree(auditID string) (*persistence.CollabState, error) {
	if err := c.requireInit(); err != nil {
		return nil, err
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(c.dir, "collab"); err != nil {
		return nil, err
	}
	raw, err := readFileArtifactFree(target, "collab")
	if err != nil {
		return nil, err
	}
	return decodeCollabState(raw, auditID)
}

// LoadArchived reads and validates <sessionsDir>/archive/<auditID>.bundle.json and returns
// the archived CollabState from that single verified bundle, ignoring any stray live sidecar.
// Returns os.ErrNotExist if the bundle is absent or has no CollabJSON.
func (c *CollabStore) LoadArchived(auditID string) (*persistence.CollabState, error) {
	if err := c.requireInit(); err != nil {
		return nil, err
	}
	if _, err := c.Path(auditID); err != nil {
		return nil, err
	}
	bundle, berr := LoadArchivedAuditBundle(filepath.Dir(c.dir), auditID)
	if berr != nil {
		return nil, berr
	}
	return decodeArchivedCollabFromBundle(auditID, bundle)
}

// LoadWithArchiveFallback reads and validates <sessionsDir>/collab/<auditID>.json when the
// audit is live, and falls back to the verified <sessionsDir>/archive/<auditID>.bundle.json
// archive bundle (F-014, F-004). If the live session file <sessionsDir>/<auditID>.json is
// absent and an archive bundle exists, it loads strictly from the verified archive bundle so
// an orphaned live collab/<auditID>.json sidecar can never shadow archived state.
func (c *CollabStore) LoadWithArchiveFallback(auditID string) (*persistence.CollabState, error) {
	if err := c.requireInit(); err != nil {
		return nil, err
	}
	if _, err := c.Path(auditID); err != nil {
		return nil, err
	}
	sessionsDir := filepath.Dir(c.dir)
	liveSessPath := filepath.Join(sessionsDir, auditID+".json")
	if serr := lstatNoSymlink(liveSessPath, "session"); serr != nil {
		if !errors.Is(serr, os.ErrNotExist) {
			return nil, serr
		}
		if aerr := checkExistingNoSymlinkDir(archiveDirPath(sessionsDir), "archive"); aerr == nil {
			if berr := lstatNoSymlink(archiveBundlePath(sessionsDir, auditID), "archive bundle"); berr == nil {
				return c.LoadArchived(auditID)
			} else if !errors.Is(berr, os.ErrNotExist) {
				return nil, berr
			}
		} else if !errors.Is(aerr, os.ErrNotExist) {
			return nil, aerr
		}
	}
	st, err := c.Load(auditID)
	if err == nil {
		return st, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return c.LoadArchived(auditID)
}

type updateTxOptions struct {
	checkCAS         bool
	expectedRevision uint64
	requireExisting  bool
}

func (c *CollabStore) updateTxWithOptions(
	auditID string,
	opts updateTxOptions,
	fn func(*persistence.CollabState) error,
) (*persistence.CollabState, bool, error) {
	if err := c.requireInit(); err != nil {
		return nil, false, err
	}
	if fn == nil {
		return nil, false, errors.New("collab update callback is nil")
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, false, err
	}

	var (
		result  *persistence.CollabState
		changed bool
	)
	err = c.withWriteLock(auditID, target, c.lockPath(auditID), writeLockOpts{
		requireExisting: opts.requireExisting,
		fastPathMissing: opts.requireExisting,
	}, func() error {
		var base *persistence.CollabState
		raw, err := readFileArtifactFree(target, "collab")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if opts.requireExisting {
				return os.ErrNotExist
			}
			base = &persistence.CollabState{
				CollabSchemaVersion: persistence.CurrentCollabSchemaVersion,
				AuditID:             auditID,
				Revision:            0,
			}
		} else {
			base, err = decodeCollabState(raw, auditID)
			if err != nil {
				return err
			}
		}

		if opts.checkCAS && base.Revision != opts.expectedRevision {
			return fmt.Errorf("%w: audit %s has revision %d, expected %d",
				ErrRevisionMismatch, auditID, base.Revision, opts.expectedRevision)
		}

		work := cloneCollabState(base)
		if err := fn(work); err != nil {
			if errors.Is(err, errCollabTxNoOp) {
				result = cloneCollabState(base)
				return nil
			}
			return err
		}
		if work.AuditID != auditID {
			return fmt.Errorf("collab state audit_id mismatch: got %q, want %q", work.AuditID, auditID)
		}
		if work.CollabSchemaVersion != persistence.CurrentCollabSchemaVersion {
			return fmt.Errorf("unsupported collab_schema_version %d (current=%d)",
				work.CollabSchemaVersion, persistence.CurrentCollabSchemaVersion)
		}

		now := c.nowUTC()
		if work.CreatedAt.IsZero() {
			work.CreatedAt = now
		}
		work.UpdatedAt = now
		work.Revision = base.Revision + 1
		work.AppliedOpIDs = evictAppliedOpIDs(work.AppliedOpIDs, now)

		if err := writeAtomicJSON(target, work, "collab state "+auditID); err != nil {
			return err
		}
		result = cloneCollabState(work)
		changed = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return result, changed, nil
}

// UpdateTx atomically loads (or initializes) CollabState for auditID under lock,
// passes a deep clone to fn, increments Revision monotonically, evicts stale/excess
// AppliedOpIDs, updates UpdatedAt, and publishes atomically.
func (c *CollabStore) UpdateTx(auditID string, fn func(*persistence.CollabState) error) (*persistence.CollabState, error) {
	st, _, err := c.updateTxWithOptions(auditID, updateTxOptions{}, fn)
	return st, err
}

// UpdateTxCAS performs UpdateTx only when the persisted revision equals expectedRevision,
// failing closed with ErrRevisionMismatch for stale writers without invoking fn.
func (c *CollabStore) UpdateTxCAS(auditID string, expectedRevision uint64, fn func(*persistence.CollabState) error) (*persistence.CollabState, error) {
	st, _, err := c.updateTxWithOptions(auditID, updateTxOptions{
		checkCAS:         true,
		expectedRevision: expectedRevision,
	}, fn)
	return st, err
}

func appendInterruptedAttempt(st *persistence.CollabState, now time.Time) {
	att := st.ActiveAttempt
	if att == nil {
		return
	}
	st.AttemptLog = append(st.AttemptLog, types.CollabAttemptRecord{
		AttemptID:   att.AttemptID,
		Kind:        att.Kind,
		ThreadID:    att.ThreadID,
		TaskID:      att.TaskID,
		Status:      "interrupted",
		Error:       "collaboration attempt interrupted: owner process exited unexpectedly",
		StartedAt:   att.StartedAt,
		CompletedAt: now,
	})
	if att.Kind == types.CollabAttemptDiscuss && att.ThreadID != "" {
		for i := range st.Threads {
			if st.Threads[i].ID == att.ThreadID {
				th := &st.Threads[i]
				th.Messages = append(th.Messages, types.DiscussionMessage{
					ID:          "msg_int_" + att.AttemptID,
					ThreadID:    att.ThreadID,
					Sequence:    len(th.Messages) + 1,
					Round:       th.CurrentRound,
					Author:      "system",
					AuthorType:  "system",
					Stance:      types.StanceSummarize,
					Content:     "previous debate turn interrupted before completion; prior history preserved",
					Interrupted: true,
					CreatedAt:   now,
				})
				th.UpdatedAt = now
				break
			}
		}
	}
	st.ActiveAttempt = nil
}

func recoverDeadLedgerReservations(ledger *types.CostLedgerSnapshot, isAlive func(int) bool, force bool, targetAttemptID string) bool {
	if ledger == nil {
		return false
	}
	if isAlive == nil {
		isAlive = isProcessAlive
	}
	changed := false
	for i := range ledger.Entries {
		entry := &ledger.Entries[i]
		if entry.Status != "reserved" {
			continue
		}
		shouldRecover := force ||
			(targetAttemptID != "" && entry.AttemptID == targetAttemptID) ||
			entry.OwnerPID <= 0 ||
			!isAlive(entry.OwnerPID)
		if !shouldRecover {
			continue
		}
		ledger.ReservedUSD -= entry.ReservedUSD
		if ledger.ReservedUSD < 1e-12 {
			ledger.ReservedUSD = 0
		}
		ledger.UncertainUSD += entry.ReservedUSD
		entry.UncertainUSD = entry.ReservedUSD
		entry.Status = "uncertain"
		changed = true
	}
	return changed
}

func recoverDeadCostReservations(st *persistence.CollabState, isAlive func(int) bool, force bool, targetAttemptID string) bool {
	if st == nil {
		return false
	}
	return recoverDeadLedgerReservations(&st.CostLedger, isAlive, force, targetAttemptID)
}

func validateReserveBudgetInputs(operationBudgetUSD float64, entry types.CostEntry) error {
	if math.IsNaN(entry.ReservedUSD) || math.IsInf(entry.ReservedUSD, 0) || entry.ReservedUSD < 0 {
		return fmt.Errorf("invalid reserved_usd %v", entry.ReservedUSD)
	}
	if math.IsNaN(operationBudgetUSD) || math.IsInf(operationBudgetUSD, 0) {
		return fmt.Errorf("invalid operation_budget_usd %v", operationBudgetUSD)
	}
	return nil
}

func reserveLedgerBudget(
	ledger *types.CostLedgerSnapshot,
	scopeLabel, scopeID, defaultAuditID string,
	operationBudgetUSD float64,
	boundUnenforced bool,
	entry types.CostEntry,
	clock *pidLeaseClock,
) (types.CostEntry, error) {
	recoverDeadLedgerReservations(ledger, clock.isAlive, false, "")

	stored := ledger.BudgetUSD
	if stored <= 0 && operationBudgetUSD > 0 {
		ledger.BudgetUSD = operationBudgetUSD
		stored = operationBudgetUSD
	}
	effectiveCeiling := stored
	if operationBudgetUSD > 0 && (effectiveCeiling <= 0 || operationBudgetUSD < effectiveCeiling) {
		effectiveCeiling = operationBudgetUSD
	}

	if ledger.BoundViolated {
		return types.CostEntry{}, fmt.Errorf("%w: %s", ErrBudgetBoundViolated, ledger.BoundViolationReason)
	}
	if effectiveCeiling > 0 && boundUnenforced {
		return types.CostEntry{}, fmt.Errorf("%w: %s %s effective ceiling %.6f USD is active; re-estimation required",
			ErrBudgetCeilingActivated, scopeLabel, scopeID, effectiveCeiling)
	}
	if effectiveCeiling > 0 {
		projected := ledger.SpentUSD + ledger.ReservedUSD + ledger.UncertainUSD + entry.ReservedUSD
		if projected > effectiveCeiling+1e-12 {
			return types.CostEntry{}, fmt.Errorf("%w: projected %.6f USD (spent=%.6f reserved=%.6f uncertain=%.6f new=%.6f) exceeds budget %.6f USD",
				ErrBudgetExceeded, projected, ledger.SpentUSD, ledger.ReservedUSD, ledger.UncertainUSD, entry.ReservedUSD, effectiveCeiling)
		}
	}

	hasReservationID := func(id string) bool {
		if id == "" {
			return false
		}
		for _, existing := range ledger.Entries {
			if existing.ReservationID == id {
				return true
			}
		}
		return false
	}

	candidate := entry
	candidate.ReservationID = strings.TrimSpace(candidate.ReservationID)
	if candidate.ReservationID == "" || hasReservationID(candidate.ReservationID) {
		generated := ""
		for i := 0; i < 8; i++ {
			hexPart, rerr := cryptoRandHex(6)
			if rerr != nil {
				return types.CostEntry{}, fmt.Errorf("generate reservation_id: %w", rerr)
			}
			cand := "res_" + hexPart
			if !hasReservationID(cand) {
				generated = cand
				break
			}
		}
		if generated == "" {
			return types.CostEntry{}, errors.New("failed to generate unique reservation_id")
		}
		candidate.ReservationID = generated
	}

	if strings.TrimSpace(candidate.AuditID) == "" && defaultAuditID != "" {
		candidate.AuditID = defaultAuditID
	}
	candidate.Status = "reserved"
	candidate.ActualUSD = 0
	candidate.UncertainUSD = 0
	candidate.BoundViolated = false
	if candidate.OwnerPID <= 0 {
		candidate.OwnerPID = clock.getPID()
	}
	if candidate.RecordedAt.IsZero() {
		candidate.RecordedAt = clock.nowUTC()
	}

	ledger.ReservedUSD += candidate.ReservedUSD
	ledger.Entries = append(ledger.Entries, candidate)
	return candidate, nil
}

func settleLedgerBudget(
	ledger *types.CostLedgerSnapshot,
	reservationID string,
	actualUSD float64,
	usageComplete bool,
	enforceBound bool,
) (bool, error) {
	for i := range ledger.Entries {
		entry := &ledger.Entries[i]
		if entry.ReservationID != reservationID {
			continue
		}
		if entry.Status != "reserved" {
			return false, fmt.Errorf("cost reservation %s has status %q, expected \"reserved\"", reservationID, entry.Status)
		}
		ledger.ReservedUSD -= entry.ReservedUSD
		if ledger.ReservedUSD < 1e-12 {
			ledger.ReservedUSD = 0
		}
		ledger.SpentUSD += actualUSD
		entry.ActualUSD = actualUSD
		entry.UsageComplete = usageComplete

		if (enforceBound || ledger.BudgetUSD > 0) && actualUSD > entry.ReservedUSD+1e-9 {
			ledger.BoundViolated = true
			reason := fmt.Sprintf("reservation %s actual cost %.6f USD exceeded reserved upper bound %.6f USD",
				reservationID, actualUSD, entry.ReservedUSD)
			if ledger.BoundViolationReason == "" {
				ledger.BoundViolationReason = reason
			} else {
				ledger.BoundViolationReason += "; " + reason
			}
			entry.BoundViolated = true
			entry.Status = "bound_violated"
			return true, nil
		}
		entry.Status = "settled"
		return false, nil
	}
	return false, fmt.Errorf("%w: %s", ErrBudgetReservationNotFound, reservationID)
}

func markLedgerBudgetUncertain(ledger *types.CostLedgerSnapshot, reservationID string) bool {
	for i := range ledger.Entries {
		entry := &ledger.Entries[i]
		if entry.ReservationID != reservationID {
			continue
		}
		if entry.Status != "reserved" {
			return false
		}
		ledger.ReservedUSD -= entry.ReservedUSD
		if ledger.ReservedUSD < 1e-12 {
			ledger.ReservedUSD = 0
		}
		ledger.UncertainUSD += entry.ReservedUSD
		entry.UncertainUSD = entry.ReservedUSD
		entry.Status = "uncertain"
		return true
	}
	return false
}

func releaseLedgerBudget(ledger *types.CostLedgerSnapshot, reservationID string) bool {
	for i := range ledger.Entries {
		entry := &ledger.Entries[i]
		if entry.ReservationID != reservationID {
			continue
		}
		if entry.Status != "reserved" {
			return false
		}
		ledger.ReservedUSD -= entry.ReservedUSD
		if ledger.ReservedUSD < 1e-12 {
			ledger.ReservedUSD = 0
		}
		entry.Status = "released"
		return true
	}
	return false
}

// FinalizeInterruptedCollab recovers an orphaned in-flight collaboration attempt and/or
// dead/interrupted cost reservations independently of core Session.Status (F-005, F-006, INV-7).
// If collab/<auditID>.json does not exist, it returns (nil, false, os.ErrNotExist) without
// creating any file or lock. If neither an interruptible active attempt nor any recoverable
// cost reservation exists, it returns (state, false, nil) without bumping Revision or rewriting disk.
func (c *CollabStore) FinalizeInterruptedCollab(auditID string, force bool) (*persistence.CollabState, bool, error) {
	return c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		now := c.nowUTC()
		changed := false
		if st.ActiveAttempt != nil {
			if force || st.ActiveAttempt.OwnerPID <= 0 || !c.isAlive(st.ActiveAttempt.OwnerPID) {
				interruptedAttemptID := st.ActiveAttempt.AttemptID
				appendInterruptedAttempt(st, now)
				st.CollaborationState = types.CollabFailed
				recoverDeadCostReservations(st, c.isAlive, force, interruptedAttemptID)
				changed = true
			} else if recoverDeadCostReservations(st, c.isAlive, false, "") {
				changed = true
			}
		} else if recoverDeadCostReservations(st, c.isAlive, force, "") {
			changed = true
		}
		if !changed {
			return errCollabTxNoOp
		}
		return nil
	})
}

// RecoverInterruptedBudget transitions orphaned "reserved" cost ledger entries for auditID
// into "uncertain" inside a single atomic transaction without creating orphan collab files or
// bumping Revision when nothing changes (F-006).
func (c *CollabStore) RecoverInterruptedBudget(auditID string, force bool, attemptID string) (*persistence.CollabState, bool, error) {
	attemptID = strings.TrimSpace(attemptID)
	return c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		if !recoverDeadCostReservations(st, c.isAlive, force, attemptID) {
			return errCollabTxNoOp
		}
		return nil
	})
}

// ClaimCollabAttempt atomically claims the per-audit collaboration execution slot with a fresh
// attempt_id. If a live owner already holds ActiveAttempt, it fails with ErrCollabAttemptActive.
// If the prior owner's PID is dead (or <= 0), it finalizes the interrupted attempt inline before
// claiming the new attempt in the same atomic publish.
func (c *CollabStore) ClaimCollabAttempt(
	auditID string,
	kind types.CollabAttemptKind,
	threadID, taskID string,
	activeState types.CollaborationState,
) (*persistence.CollabState, string, error) {
	if err := c.requireInit(); err != nil {
		return nil, "", err
	}
	if _, err := c.Path(auditID); err != nil {
		return nil, "", err
	}
	kind = types.CollabAttemptKind(strings.TrimSpace(string(kind)))
	if kind == "" {
		return nil, "", errors.New("collaboration attempt kind is required")
	}
	if activeState != "" && !activeState.IsValid() {
		return nil, "", fmt.Errorf("invalid collaboration state %q", activeState)
	}
	threadID = strings.TrimSpace(threadID)
	taskID = strings.TrimSpace(taskID)

	attemptID, err := NewAttemptID()
	if err != nil {
		return nil, "", err
	}
	updated, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		now := c.nowUTC()
		if st.ActiveAttempt != nil {
			if st.ActiveAttempt.OwnerPID > 0 && c.isAlive(st.ActiveAttempt.OwnerPID) {
				return fmt.Errorf("%w: audit %s attempt %s (kind=%s, pid=%d)",
					ErrCollabAttemptActive, auditID, st.ActiveAttempt.AttemptID, st.ActiveAttempt.Kind, st.ActiveAttempt.OwnerPID)
			}
			interruptedAttemptID := st.ActiveAttempt.AttemptID
			appendInterruptedAttempt(st, now)
			recoverDeadCostReservations(st, c.isAlive, false, interruptedAttemptID)
		} else {
			recoverDeadCostReservations(st, c.isAlive, false, "")
		}
		st.ActiveAttempt = &types.CollabActiveAttempt{
			AttemptID: attemptID,
			OwnerPID:  c.getPID(),
			Kind:      kind,
			ThreadID:  threadID,
			TaskID:    taskID,
			StartedAt: now,
		}
		if activeState != "" {
			st.CollaborationState = activeState
		}
		return nil
	})
	if err != nil {
		return nil, "", err
	}
	return updated, attemptID, nil
}

// ReleaseCollabAttempt atomically verifies attemptID ownership (INV-7), records the terminal
// CollabAttemptRecord, clears ActiveAttempt, and invokes optional mutate(st) within the exact
// same atomic publish. If ActiveAttempt is nil or owned by a different attemptID, it fails
// closed with ErrCollabAttemptMismatch without invoking mutate.
func (c *CollabStore) ReleaseCollabAttempt(
	auditID, attemptID, status, errMsg string,
	mutate func(*persistence.CollabState) error,
) (*persistence.CollabState, error) {
	if err := c.requireInit(); err != nil {
		return nil, err
	}
	if _, err := c.Path(auditID); err != nil {
		return nil, err
	}
	attemptID = strings.TrimSpace(attemptID)
	if attemptID == "" {
		return nil, fmt.Errorf("%w: attempt_id is required", ErrCollabAttemptMismatch)
	}
	status = strings.TrimSpace(status)
	switch status {
	case "completed", "failed", "cancelled", "interrupted":
	default:
		return nil, fmt.Errorf("invalid collab attempt status %q", status)
	}

	var mutateCalled bool
	updated, _, err := c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		if st.ActiveAttempt == nil {
			return fmt.Errorf("%w: audit %s has no active attempt (expected %s)",
				ErrCollabAttemptMismatch, auditID, attemptID)
		}
		if st.ActiveAttempt.AttemptID != attemptID {
			return fmt.Errorf("%w: audit %s active attempt is %s, not %s",
				ErrCollabAttemptMismatch, auditID, st.ActiveAttempt.AttemptID, attemptID)
		}
		now := c.nowUTC()
		att := *st.ActiveAttempt
		st.AttemptLog = append(st.AttemptLog, types.CollabAttemptRecord{
			AttemptID:   att.AttemptID,
			Kind:        att.Kind,
			ThreadID:    att.ThreadID,
			TaskID:      att.TaskID,
			Status:      status,
			Error:       errMsg,
			StartedAt:   att.StartedAt,
			CompletedAt: now,
		})
		st.ActiveAttempt = nil
		if mutate != nil {
			mutateCalled = true
			if err := mutate(st); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		if !mutateCalled && errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: audit %s (%w)", ErrCollabAttemptMismatch, auditID, err)
		}
		return nil, err
	}
	return updated, nil
}

// UpsertRecipientBinding atomically records or replaces the digest-bound recipient
// identity for reviewerAlias on auditID.
func (c *CollabStore) UpsertRecipientBinding(auditID, reviewerAlias string, binding types.TranscriptRecipientBinding) error {
	alias := strings.TrimSpace(reviewerAlias)
	if alias == "" {
		return errors.New("reviewer_alias is required")
	}
	_, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if st.RecipientBindings == nil {
			st.RecipientBindings = make(map[string]types.TranscriptRecipientBinding, 1)
		}
		st.RecipientBindings[alias] = binding
		return nil
	})
	return err
}

// SaveCostLedger atomically persists the audit's cost accounting snapshot.
func (c *CollabStore) SaveCostLedger(auditID string, snap types.CostLedgerSnapshot) error {
	copied := types.CloneCostLedgerSnapshot(snap)
	_, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.CostLedger = types.CloneCostLedgerSnapshot(copied)
		return nil
	})
	return err
}

// LoadCostLedger reads and returns a cloned CostLedgerSnapshot for auditID.
// Returns a zero CostLedgerSnapshot without error if collab/<auditID>.json does not exist.
func (c *CollabStore) LoadCostLedger(auditID string) (types.CostLedgerSnapshot, error) {
	st, err := c.Load(auditID)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return types.CostLedgerSnapshot{}, nil
		}
		return types.CostLedgerSnapshot{}, err
	}
	return types.CloneCostLedgerSnapshot(st.CostLedger), nil
}

// EnsureBudgetCeiling atomically initializes st.CostLedger.BudgetUSD if it is not yet
// positive, without ever raising an existing positive ceiling or creating orphan files
// when budgetUSD <= 0 or non-finite.
func (c *CollabStore) EnsureBudgetCeiling(auditID string, budgetUSD float64) error {
	if math.IsNaN(budgetUSD) || math.IsInf(budgetUSD, 0) || budgetUSD <= 0 {
		return nil
	}
	_, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		if st.CostLedger.BudgetUSD > 0 {
			return errCollabTxNoOp
		}
		st.CostLedger.BudgetUSD = budgetUSD
		return nil
	})
	return err
}

// ReserveBudget atomically recovers dead-owner reservations, checks the effective audit
// budget ceiling and fail-closed bound state, and appends a new "reserved" CostEntry in
// a single UpdateTx transaction (F-005).
func (c *CollabStore) ReserveBudget(
	auditID string,
	operationBudgetUSD float64,
	boundUnenforced bool,
	entry types.CostEntry,
) (types.CostEntry, types.CostLedgerSnapshot, error) {
	if err := c.requireInit(); err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}
	if _, err := c.Path(auditID); err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}
	if err := validateReserveBudgetInputs(operationBudgetUSD, entry); err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}

	var reserved types.CostEntry
	updated, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		var rerr error
		reserved, rerr = reserveLedgerBudget(
			&st.CostLedger,
			"audit",
			auditID,
			auditID,
			operationBudgetUSD,
			boundUnenforced,
			entry,
			&c.pidLeaseClock,
		)
		return rerr
	})
	if err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}
	return reserved, types.CloneCostLedgerSnapshot(updated.CostLedger), nil
}

// SettleBudget atomically finalizes a "reserved" CostEntry with actualUSD, adjusting
// ReservedUSD and SpentUSD, and durably persisting BoundViolated=true when actualUSD
// exceeds the reserved upper bound under enforcement (F-005).
func (c *CollabStore) SettleBudget(
	auditID, reservationID string,
	actualUSD float64,
	usageComplete bool,
	enforceBound bool,
) (types.CostLedgerSnapshot, bool, error) {
	if err := c.requireInit(); err != nil {
		return types.CostLedgerSnapshot{}, false, err
	}
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return types.CostLedgerSnapshot{}, false, ErrBudgetReservationNotFound
	}
	if math.IsNaN(actualUSD) || math.IsInf(actualUSD, 0) || actualUSD < 0 {
		return types.CostLedgerSnapshot{}, false, fmt.Errorf("invalid actual_usd %v", actualUSD)
	}

	var boundViolated bool
	updated, _, err := c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		var serr error
		boundViolated, serr = settleLedgerBudget(&st.CostLedger, reservationID, actualUSD, usageComplete, enforceBound)
		return serr
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return types.CostLedgerSnapshot{}, false, fmt.Errorf("%w: %s", ErrBudgetReservationNotFound, reservationID)
		}
		return types.CostLedgerSnapshot{}, false, err
	}
	return types.CloneCostLedgerSnapshot(updated.CostLedger), boundViolated, nil
}

// MarkBudgetUncertain atomically transitions a "reserved" CostEntry into "uncertain".
// If the reservation is missing or already in a non-"reserved" state, it is an idempotent no-op.
func (c *CollabStore) MarkBudgetUncertain(auditID, reservationID string) (types.CostLedgerSnapshot, error) {
	if err := c.requireInit(); err != nil {
		return types.CostLedgerSnapshot{}, err
	}
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return c.LoadCostLedger(auditID)
	}
	updated, _, err := c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		if !markLedgerBudgetUncertain(&st.CostLedger, reservationID) {
			return errCollabTxNoOp
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return types.CostLedgerSnapshot{}, nil
		}
		return types.CostLedgerSnapshot{}, err
	}
	return types.CloneCostLedgerSnapshot(updated.CostLedger), nil
}

// ReleaseBudget atomically transitions a "reserved" CostEntry into "released" and frees
// its reserved headroom. Missing or already non-"reserved" entries are idempotent no-ops.
func (c *CollabStore) ReleaseBudget(auditID, reservationID string) (types.CostLedgerSnapshot, error) {
	if err := c.requireInit(); err != nil {
		return types.CostLedgerSnapshot{}, err
	}
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return c.LoadCostLedger(auditID)
	}
	updated, _, err := c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		if !releaseLedgerBudget(&st.CostLedger, reservationID) {
			return errCollabTxNoOp
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return types.CostLedgerSnapshot{}, nil
		}
		return types.CostLedgerSnapshot{}, err
	}
	return types.CloneCostLedgerSnapshot(updated.CostLedger), nil
}
