package session

import (
	"encoding/json"
	"errors"
	"fmt"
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

	errCollabTxNoOp = errors.New("collab transaction no-op")
)

// CollabStore manages durable per-audit sidecar state under <sessionsDir>/collab/.
type CollabStore struct {
	dir        string
	locks      *KeyedMutex
	now        func() time.Time
	pidAlive   func(int) bool
	currentPID func() int
}

// NewCollabStore creates a CollabStore rooted at <sessionsDir>/collab.
func NewCollabStore(sessionsDir string) *CollabStore {
	if strings.TrimSpace(sessionsDir) == "" {
		sessionsDir = DefaultSessionsDir()
	}
	return &CollabStore{
		dir:        filepath.Join(sessionsDir, "collab"),
		locks:      NewKeyedMutex(),
		now:        func() time.Time { return time.Now().UTC() },
		pidAlive:   isProcessAlive,
		currentPID: os.Getpid,
	}
}

func (c *CollabStore) nowUTC() time.Time {
	if c != nil && c.now != nil {
		return c.now().UTC()
	}
	return time.Now().UTC()
}

func (c *CollabStore) isAlive(pid int) bool {
	if c != nil && c.pidAlive != nil {
		return c.pidAlive(pid)
	}
	return isProcessAlive(pid)
}

func (c *CollabStore) getPID() int {
	if c != nil && c.currentPID != nil {
		return c.currentPID()
	}
	return os.Getpid()
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (c *CollabStore) ActiveLockCount() int {
	if c == nil || c.locks == nil {
		return 0
	}
	return c.locks.Len()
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

func checkNoSymlinkDir(dirPath, label string) error {
	fi, err := os.Lstat(dirPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing symlink %s directory %s", label, dirPath)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%s path %s is not a directory", label, dirPath)
	}
	return nil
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

func cloneCostLedgerSnapshot(src types.CostLedgerSnapshot) types.CostLedgerSnapshot {
	dst := src
	if src.Entries != nil {
		dst.Entries = make([]types.CostEntry, len(src.Entries))
		copy(dst.Entries, src.Entries)
	}
	return dst
}

func cloneFindingEnrichment(src types.FindingEnrichment) types.FindingEnrichment {
	dst := src
	dst.EvidenceRefs = cloneStringSlice(src.EvidenceRefs)
	dst.AffectedFiles = cloneStringSlice(src.AffectedFiles)
	dst.ReproductionSteps = cloneStringSlice(src.ReproductionSteps)
	return dst
}

func cloneEvidenceReference(src types.EvidenceReference) types.EvidenceReference {
	dst := src
	dst.FindingIDs = cloneStringSlice(src.FindingIDs)
	dst.Command = cloneStringSlice(src.Command)
	if src.ExitCode != nil {
		code := *src.ExitCode
		dst.ExitCode = &code
	}
	return dst
}

func cloneDiscussionMessage(src types.DiscussionMessage) types.DiscussionMessage {
	dst := src
	dst.EvidenceRefs = cloneStringSlice(src.EvidenceRefs)
	dst.ProposalIDs = cloneStringSlice(src.ProposalIDs)
	return dst
}

func cloneThreadSummary(src *types.ThreadSummary) *types.ThreadSummary {
	if src == nil {
		return nil
	}
	dst := *src
	dst.CompetingProposals = cloneStringSlice(src.CompetingProposals)
	dst.KeyCounterarguments = cloneStringSlice(src.KeyCounterarguments)
	dst.VerifiedEvidenceRefs = cloneStringSlice(src.VerifiedEvidenceRefs)
	dst.UnresolvedQuestions = cloneStringSlice(src.UnresolvedQuestions)
	return &dst
}

func cloneDiscussionThread(src types.DiscussionThread) types.DiscussionThread {
	dst := src
	dst.FindingIDs = cloneStringSlice(src.FindingIDs)
	dst.Participants = cloneStringSlice(src.Participants)
	if src.Messages != nil {
		dst.Messages = make([]types.DiscussionMessage, len(src.Messages))
		for i, msg := range src.Messages {
			dst.Messages[i] = cloneDiscussionMessage(msg)
		}
	}
	dst.Summary = cloneThreadSummary(src.Summary)
	return dst
}

func cloneTechnicalProposal(src types.TechnicalProposal) types.TechnicalProposal {
	dst := src
	dst.AffectedFiles = cloneStringSlice(src.AffectedFiles)
	dst.EvidenceRefs = cloneStringSlice(src.EvidenceRefs)
	return dst
}

func cloneBaselineRequirementItem(src types.BaselineRequirementItem) types.BaselineRequirementItem {
	dst := src
	dst.AcceptanceCriteria = cloneStringSlice(src.AcceptanceCriteria)
	return dst
}

func cloneAnalysisBaseline(src types.AnalysisBaseline) types.AnalysisBaseline {
	dst := src
	if src.Items != nil {
		dst.Items = make([]types.BaselineRequirementItem, len(src.Items))
		for i, item := range src.Items {
			dst.Items[i] = cloneBaselineRequirementItem(item)
		}
	}
	dst.BusinessRules = cloneStringSlice(src.BusinessRules)
	dst.UserJourneys = cloneStringSlice(src.UserJourneys)
	dst.EdgeCases = cloneStringSlice(src.EdgeCases)
	dst.FailureScenarios = cloneStringSlice(src.FailureScenarios)
	dst.ProductOpportunities = cloneStringSlice(src.ProductOpportunities)
	return dst
}

func cloneDecisionRecord(src types.DecisionRecord) types.DecisionRecord {
	dst := src
	dst.FindingIDs = cloneStringSlice(src.FindingIDs)
	dst.ProposalIDs = cloneStringSlice(src.ProposalIDs)
	dst.AcceptedRisks = cloneStringSlice(src.AcceptedRisks)
	dst.RejectedAlternatives = cloneStringSlice(src.RejectedAlternatives)
	return dst
}

func cloneTaskVerificationProof(src types.TaskVerificationProof) types.TaskVerificationProof {
	dst := src
	dst.Command = cloneStringSlice(src.Command)
	if src.ExitCode != nil {
		code := *src.ExitCode
		dst.ExitCode = &code
	}
	return dst
}

func cloneImprovementTask(src types.ImprovementTask) types.ImprovementTask {
	dst := src
	dst.FindingIDs = cloneStringSlice(src.FindingIDs)
	dst.DependsOnTaskIDs = cloneStringSlice(src.DependsOnTaskIDs)
	dst.AffectedFiles = cloneStringSlice(src.AffectedFiles)
	dst.VerifyCommandIDs = cloneStringSlice(src.VerifyCommandIDs)
	dst.ImplementedFileHashes = cloneStringMap(src.ImplementedFileHashes)
	if src.VerificationProofs != nil {
		dst.VerificationProofs = make([]types.TaskVerificationProof, len(src.VerificationProofs))
		for i, proof := range src.VerificationProofs {
			dst.VerificationProofs[i] = cloneTaskVerificationProof(proof)
		}
	}
	if src.History != nil {
		dst.History = make([]types.TaskTransition, len(src.History))
		copy(dst.History, src.History)
	}
	return dst
}

func cloneCollabState(src *persistence.CollabState) *persistence.CollabState {
	if src == nil {
		return nil
	}
	dst := *src
	dst.PendingDecisionThreadIDs = cloneStringSlice(src.PendingDecisionThreadIDs)
	if src.ActiveAttempt != nil {
		att := *src.ActiveAttempt
		dst.ActiveAttempt = &att
	}
	if src.AttemptLog != nil {
		dst.AttemptLog = make([]types.CollabAttemptRecord, len(src.AttemptLog))
		copy(dst.AttemptLog, src.AttemptLog)
	}
	dst.CostLedger = cloneCostLedgerSnapshot(src.CostLedger)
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
			dst.Baselines[i] = cloneAnalysisBaseline(b)
		}
	}
	if src.Enrichments != nil {
		dst.Enrichments = make(map[string]types.FindingEnrichment, len(src.Enrichments))
		for k, v := range src.Enrichments {
			dst.Enrichments[k] = cloneFindingEnrichment(v)
		}
	}
	if src.Evidence != nil {
		dst.Evidence = make([]types.EvidenceReference, len(src.Evidence))
		for i, ev := range src.Evidence {
			dst.Evidence[i] = cloneEvidenceReference(ev)
		}
	}
	if src.Threads != nil {
		dst.Threads = make([]types.DiscussionThread, len(src.Threads))
		for i, th := range src.Threads {
			dst.Threads[i] = cloneDiscussionThread(th)
		}
	}
	if src.Proposals != nil {
		dst.Proposals = make([]types.TechnicalProposal, len(src.Proposals))
		for i, prop := range src.Proposals {
			dst.Proposals[i] = cloneTechnicalProposal(prop)
		}
	}
	if src.Decisions != nil {
		dst.Decisions = make([]types.DecisionRecord, len(src.Decisions))
		for i, dec := range src.Decisions {
			dst.Decisions[i] = cloneDecisionRecord(dec)
		}
	}
	if src.Tasks != nil {
		dst.Tasks = make([]types.ImprovementTask, len(src.Tasks))
		for i, task := range src.Tasks {
			dst.Tasks[i] = cloneImprovementTask(task)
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
	if c == nil || c.locks == nil {
		return nil, errors.New("collab store is not initialized")
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, err
	}
	// Fast path before mutex/file-lock contention when collab directory or sidecar file is absent,
	// while still refusing symlinked collab directories or files.
	if fi, serr := os.Lstat(c.dir); serr != nil {
		if errors.Is(serr, os.ErrNotExist) {
			return nil, os.ErrNotExist
		}
		return nil, serr
	} else if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing symlink collab directory %s", c.dir)
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("collab path %s is not a directory", c.dir)
	}
	if err := lstatNoSymlink(target, "collab"); err != nil {
		return nil, err
	}

	unlock := c.locks.Lock(auditID)
	defer unlock()

	if err := checkNoSymlinkDir(c.dir, "collab"); err != nil {
		return nil, err
	}
	if err := lstatNoSymlink(target, "collab"); err != nil {
		return nil, err
	}

	fl, err := acquireFileLockReadOnly(c.lockPath(auditID))
	if err != nil {
		return nil, err
	}
	if fl != nil {
		defer func() {
			_ = fl.Unlock()
		}()
	}

	raw, err := readFileNoSymlink(target, "collab")
	if err != nil {
		return nil, err
	}
	return decodeCollabState(raw, auditID)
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
	if c == nil || c.locks == nil {
		return nil, false, errors.New("collab store is not initialized")
	}
	if fn == nil {
		return nil, false, errors.New("collab update callback is nil")
	}
	target, err := c.Path(auditID)
	if err != nil {
		return nil, false, err
	}

	if opts.requireExisting {
		if fi, serr := os.Lstat(c.dir); serr != nil {
			if errors.Is(serr, os.ErrNotExist) {
				return nil, false, os.ErrNotExist
			}
			return nil, false, serr
		} else if fi.Mode()&os.ModeSymlink != 0 {
			return nil, false, fmt.Errorf("refusing symlink collab directory %s", c.dir)
		} else if !fi.IsDir() {
			return nil, false, fmt.Errorf("collab path %s is not a directory", c.dir)
		}
		if err := lstatNoSymlink(target, "collab"); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, os.ErrNotExist
			}
			return nil, false, err
		}
	}

	unlock := c.locks.Lock(auditID)
	defer unlock()

	if err := checkNoSymlinkDir(c.dir, "collab"); err != nil {
		return nil, false, err
	}
	if opts.requireExisting {
		if err := lstatNoSymlink(target, "collab"); err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil, false, os.ErrNotExist
			}
			return nil, false, err
		}
	} else {
		if err := lstatNoSymlink(target, "collab"); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
		if err := os.MkdirAll(c.dir, 0o700); err != nil {
			return nil, false, fmt.Errorf("create collab dir %s: %w", c.dir, err)
		}
	}

	fl, err := acquireFileLock(c.lockPath(auditID))
	if err != nil {
		return nil, false, err
	}
	defer func() {
		_ = fl.Unlock()
	}()

	var base *persistence.CollabState
	raw, err := readFileNoSymlink(target, "collab")
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return nil, false, err
		}
		if opts.requireExisting {
			return nil, false, os.ErrNotExist
		}
		base = &persistence.CollabState{
			CollabSchemaVersion: persistence.CurrentCollabSchemaVersion,
			AuditID:             auditID,
			Revision:            0,
		}
	} else {
		base, err = decodeCollabState(raw, auditID)
		if err != nil {
			return nil, false, err
		}
	}

	if opts.checkCAS && base.Revision != opts.expectedRevision {
		return nil, false, fmt.Errorf("%w: audit %s has revision %d, expected %d",
			ErrRevisionMismatch, auditID, base.Revision, opts.expectedRevision)
	}

	work := cloneCollabState(base)
	if err := fn(work); err != nil {
		if errors.Is(err, errCollabTxNoOp) {
			return cloneCollabState(base), false, nil
		}
		return nil, false, err
	}
	if work.AuditID != auditID {
		return nil, false, fmt.Errorf("collab state audit_id mismatch: got %q, want %q", work.AuditID, auditID)
	}
	if work.CollabSchemaVersion != persistence.CurrentCollabSchemaVersion {
		return nil, false, fmt.Errorf("unsupported collab_schema_version %d (current=%d)",
			work.CollabSchemaVersion, persistence.CurrentCollabSchemaVersion)
	}

	now := c.nowUTC()
	if work.CreatedAt.IsZero() {
		work.CreatedAt = now
	}
	work.UpdatedAt = now
	work.Revision = base.Revision + 1
	work.AppliedOpIDs = evictAppliedOpIDs(work.AppliedOpIDs, now)

	data, err := json.MarshalIndent(work, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("marshal collab state %s: %w", auditID, err)
	}
	if err := writeAtomicFile(target, data); err != nil {
		return nil, false, err
	}
	return cloneCollabState(work), true, nil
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

// FinalizeInterruptedCollab recovers an orphaned in-flight collaboration attempt independently
// of core Session.Status (F-005, INV-7). If collab/<auditID>.json does not exist, it returns
// (nil, false, os.ErrNotExist) without creating any file or lock. If no active attempt exists
// or its OwnerPID is still alive (and force is false), it returns (state, false, nil) without
// bumping Revision or rewriting disk.
func (c *CollabStore) FinalizeInterruptedCollab(auditID string, force bool) (*persistence.CollabState, bool, error) {
	return c.updateTxWithOptions(auditID, updateTxOptions{requireExisting: true}, func(st *persistence.CollabState) error {
		if st.ActiveAttempt == nil {
			return errCollabTxNoOp
		}
		if !force && st.ActiveAttempt.OwnerPID > 0 && c.isAlive(st.ActiveAttempt.OwnerPID) {
			return errCollabTxNoOp
		}
		now := c.nowUTC()
		appendInterruptedAttempt(st, now)
		st.CollaborationState = types.CollabFailed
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
	if c == nil || c.locks == nil {
		return nil, "", errors.New("collab store is not initialized")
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
			appendInterruptedAttempt(st, now)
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
	if c == nil || c.locks == nil {
		return nil, errors.New("collab store is not initialized")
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
	copied := cloneCostLedgerSnapshot(snap)
	_, err := c.UpdateTx(auditID, func(st *persistence.CollabState) error {
		st.CostLedger = cloneCostLedgerSnapshot(copied)
		return nil
	})
	return err
}
