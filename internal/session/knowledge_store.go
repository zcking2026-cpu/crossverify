package session

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

var (
	// ErrKnowledgeGenerationMismatch is returned by KnowledgeStore.CommitGraphCAS when
	// the persisted record's Generation differs from expectedGeneration (F-005).
	ErrKnowledgeGenerationMismatch = errors.New("knowledge graph generation mismatch")

	errKnowledgeTxNoOp = errors.New("knowledge transaction no-op")
)

// KnowledgeStore manages workspace-scoped ProjectKnowledgeGraph records and their
// cumulative engineering-intelligence cost ledgers under <sessionsDir>/knowledge/.
// Directory creation is strictly lazy on write under lock (F-005, F-006, F-010).
type KnowledgeStore struct {
	fileStoreCore
	pidLeaseClock
}

// NewKnowledgeStore creates a KnowledgeStore rooted at <sessionsDir>/knowledge
// without creating any directories or files on disk.
func NewKnowledgeStore(sessionsDir string) *KnowledgeStore {
	return &KnowledgeStore{
		fileStoreCore: newSubdirFileStoreCore(sessionsDir, "knowledge", "knowledge", "knowledge"),
		pidLeaseClock: newPIDLeaseClock(),
	}
}

// ActiveLockCount returns the number of currently active in-process lock entries.
func (k *KnowledgeStore) ActiveLockCount() int {
	if k == nil {
		return 0
	}
	return k.fileStoreCore.ActiveLockCount()
}

func (k *KnowledgeStore) requireInit() error {
	if k == nil {
		return errors.New("knowledge store is not initialized")
	}
	return k.fileStoreCore.requireInit("knowledge")
}

// ValidateWorkspaceHash strictly verifies that h is a 64-character lowercase hex SHA-256 digest.
func ValidateWorkspaceHash(h string) error {
	if len(h) != 64 {
		return fmt.Errorf("invalid workspace_hash %q: must be 64 lowercase hex characters", h)
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return fmt.Errorf("invalid workspace_hash %q: must be 64 lowercase hex characters", h)
		}
	}
	return nil
}

// Path validates workspaceHash and returns <sessionsDir>/knowledge/<workspaceHash>.json.
func (k *KnowledgeStore) Path(workspaceHash string) (string, error) {
	if k == nil {
		return "", errors.New("knowledge store is not initialized")
	}
	if err := ValidateWorkspaceHash(workspaceHash); err != nil {
		return "", err
	}
	return filepath.Join(k.dir, workspaceHash+".json"), nil
}

func (k *KnowledgeStore) lockPath(workspaceHash string) string {
	return filepath.Join(k.dir, workspaceHash+".lock")
}

func cloneKnowledgeGraphRecord(src *persistence.KnowledgeGraphRecord) *persistence.KnowledgeGraphRecord {
	if src == nil {
		return nil
	}
	dst := *src
	if src.Graph != nil {
		g := types.CloneProjectKnowledgeGraph(*src.Graph)
		dst.Graph = &g
	}
	dst.CostLedger = types.CloneCostLedgerSnapshot(src.CostLedger)
	return &dst
}

func decodeKnowledgeGraphRecord(raw []byte, workspaceHash string) (*persistence.KnowledgeGraphRecord, error) {
	var rec persistence.KnowledgeGraphRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse knowledge graph record %s: %w", workspaceHash, err)
	}
	if rec.KnowledgeSchemaVersion != persistence.CurrentKnowledgeSchemaVersion {
		return nil, fmt.Errorf("unsupported knowledge_schema_version %d (current=%d)",
			rec.KnowledgeSchemaVersion, persistence.CurrentKnowledgeSchemaVersion)
	}
	if rec.WorkspaceHash != workspaceHash {
		return nil, fmt.Errorf("knowledge record workspace_hash mismatch: got %q, want %q", rec.WorkspaceHash, workspaceHash)
	}
	if rec.Generation < 0 {
		return nil, fmt.Errorf("invalid knowledge record generation %d", rec.Generation)
	}
	return &rec, nil
}

func isWindowsTransientReplaceErr(err error) bool {
	if runtime.GOOS != "windows" || err == nil {
		return false
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	// Win32 ERROR_ACCESS_DENIED (5, delete-pending during MoveFileExW) and
	// ERROR_SHARING_VIOLATION (32, concurrent MoveFileExW atomic replacement).
	return errno == 5 || errno == 32
}

func readKnowledgeFileArtifactFree(target string) ([]byte, error) {
	const maxAttempts = 8
	var lastErr error
	for attempt := 0; attempt < maxAttempts; attempt++ {
		raw, err := readFileNoSymlink(target, "knowledge")
		if err == nil {
			return raw, nil
		}
		lastErr = err
		if !isWindowsTransientReplaceErr(err) || attempt == maxAttempts-1 {
			break
		}
		time.Sleep(time.Duration(attempt+1) * 2 * time.Millisecond)
	}
	return nil, lastErr
}

// Load reads and validates <sessionsDir>/knowledge/<workspaceHash>.json without creating
// or acquiring any .lock file or directory on disk (F-006, F-010). Safe alongside atomic
// file replacement; returns (nil, os.ErrNotExist) when absent.
func (k *KnowledgeStore) Load(workspaceHash string) (*persistence.KnowledgeGraphRecord, error) {
	if err := k.requireInit(); err != nil {
		return nil, err
	}
	target, err := k.Path(workspaceHash)
	if err != nil {
		return nil, err
	}
	if err := checkExistingNoSymlinkDir(k.dir, "knowledge"); err != nil {
		return nil, err
	}
	raw, err := readKnowledgeFileArtifactFree(target)
	if err != nil {
		return nil, err
	}
	rec, err := decodeKnowledgeGraphRecord(raw, workspaceHash)
	if err != nil {
		return nil, err
	}
	return cloneKnowledgeGraphRecord(rec), nil
}

type knowledgeTxOptions struct {
	requireExisting bool
}

func (k *KnowledgeStore) updateTx(
	workspaceHash, workspacePath string,
	opts knowledgeTxOptions,
	fn func(*persistence.KnowledgeGraphRecord) error,
) (*persistence.KnowledgeGraphRecord, bool, error) {
	if err := k.requireInit(); err != nil {
		return nil, false, err
	}
	if fn == nil {
		return nil, false, errors.New("knowledge update callback is nil")
	}
	target, err := k.Path(workspaceHash)
	if err != nil {
		return nil, false, err
	}

	var (
		result  *persistence.KnowledgeGraphRecord
		changed bool
	)
	err = k.withWriteLock(workspaceHash, target, k.lockPath(workspaceHash), writeLockOpts{
		requireExisting: opts.requireExisting,
		fastPathMissing: opts.requireExisting,
	}, func() error {
		var base *persistence.KnowledgeGraphRecord
		raw, err := readFileNoSymlink(target, "knowledge")
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) {
				return err
			}
			if opts.requireExisting {
				return os.ErrNotExist
			}
			base = &persistence.KnowledgeGraphRecord{
				KnowledgeSchemaVersion: persistence.CurrentKnowledgeSchemaVersion,
				WorkspaceHash:          workspaceHash,
				WorkspacePath:          workspacePath,
				Generation:             0,
			}
		} else {
			base, err = decodeKnowledgeGraphRecord(raw, workspaceHash)
			if err != nil {
				return err
			}
		}

		work := cloneKnowledgeGraphRecord(base)
		if err := fn(work); err != nil {
			if errors.Is(err, errKnowledgeTxNoOp) {
				result = cloneKnowledgeGraphRecord(base)
				return nil
			}
			return err
		}
		if work.WorkspaceHash != workspaceHash {
			return fmt.Errorf("knowledge record workspace_hash mismatch: got %q, want %q", work.WorkspaceHash, workspaceHash)
		}
		if work.KnowledgeSchemaVersion != persistence.CurrentKnowledgeSchemaVersion {
			return fmt.Errorf("unsupported knowledge_schema_version %d (current=%d)",
				work.KnowledgeSchemaVersion, persistence.CurrentKnowledgeSchemaVersion)
		}

		now := k.nowUTC()
		if work.CreatedAt.IsZero() {
			work.CreatedAt = now
		}
		work.UpdatedAt = now

		if err := writeAtomicJSON(target, work, "knowledge record "+workspaceHash); err != nil {
			return err
		}
		result = cloneKnowledgeGraphRecord(work)
		changed = true
		return nil
	})
	if err != nil {
		return nil, false, err
	}
	return result, changed, nil
}

// CommitGraphCAS atomically commits graph for workspaceHash only when the persisted
// generation equals expectedGeneration (effective generation 0 when absent), bumping
// Generation by 1 and preserving CostLedger untouched (F-005).
func (k *KnowledgeStore) CommitGraphCAS(
	workspaceHash, workspacePath string,
	expectedGeneration int64,
	graph *types.ProjectKnowledgeGraph,
) (*persistence.KnowledgeGraphRecord, error) {
	if err := k.requireInit(); err != nil {
		return nil, err
	}
	if _, err := k.Path(workspaceHash); err != nil {
		return nil, err
	}
	if graph == nil {
		return nil, errors.New("knowledge graph is nil")
	}
	if graph.WorkspaceHash != "" && graph.WorkspaceHash != workspaceHash {
		return nil, fmt.Errorf("knowledge graph workspace_hash mismatch: got %q, want %q", graph.WorkspaceHash, workspaceHash)
	}

	requireExisting := expectedGeneration != 0
	rec, _, err := k.updateTx(workspaceHash, workspacePath, knowledgeTxOptions{
		requireExisting: requireExisting,
	}, func(rec *persistence.KnowledgeGraphRecord) error {
		if rec.Generation != expectedGeneration {
			return fmt.Errorf("%w: expected generation %d, got %d",
				ErrKnowledgeGenerationMismatch, expectedGeneration, rec.Generation)
		}
		nextGen := rec.Generation + 1
		clonedGraph := types.CloneProjectKnowledgeGraph(*graph)
		clonedGraph.WorkspaceHash = workspaceHash
		if workspacePath != "" {
			rec.WorkspacePath = workspacePath
			if clonedGraph.WorkspacePath == "" {
				clonedGraph.WorkspacePath = workspacePath
			}
		} else if rec.WorkspacePath == "" && clonedGraph.WorkspacePath != "" {
			rec.WorkspacePath = clonedGraph.WorkspacePath
		}
		clonedGraph.Generation = nextGen
		rec.Graph = &clonedGraph
		rec.Generation = nextGen
		return nil
	})
	if err != nil {
		if requireExisting && errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: expected generation %d, got 0",
				ErrKnowledgeGenerationMismatch, expectedGeneration)
		}
		return nil, err
	}
	return rec, nil
}

// InvalidateGraph atomically invalidates the workspace knowledge graph and ALWAYS bumps
// Generation while preserving CostLedger untouched (F-005).
//
// Explicit First-Sync Fence: even when <workspaceHash>.json does not yet exist on disk,
// InvalidateGraph writes a generation-only marker record (Generation: 1, Graph: nil) so
// any concurrent in-flight first sync (expectedGeneration == 0) fails CAS.
func (k *KnowledgeStore) InvalidateGraph(
	workspaceHash, workspacePath string,
	paths []string,
	applyPartial func(g *types.ProjectKnowledgeGraph),
) (*persistence.KnowledgeGraphRecord, error) {
	if err := k.requireInit(); err != nil {
		return nil, err
	}
	if _, err := k.Path(workspaceHash); err != nil {
		return nil, err
	}

	rec, _, err := k.updateTx(workspaceHash, workspacePath, knowledgeTxOptions{}, func(rec *persistence.KnowledgeGraphRecord) error {
		nextGen := rec.Generation + 1
		if workspacePath != "" {
			rec.WorkspacePath = workspacePath
		}
		if len(paths) == 0 {
			rec.Graph = nil
		} else if rec.Graph != nil {
			if applyPartial != nil {
				applyPartial(rec.Graph)
			}
			if rec.Graph != nil {
				rec.Graph.Generation = nextGen
				if rec.Graph.WorkspaceHash == "" {
					rec.Graph.WorkspaceHash = workspaceHash
				}
			}
		}
		rec.Generation = nextGen
		return nil
	})
	if err != nil {
		return nil, err
	}
	return rec, nil
}

// BudgetSnapshot reads and returns a cloned CostLedgerSnapshot for workspaceHash
// without creating or acquiring any .lock file or directory on disk (F-006, F-010).
// Returns a zero CostLedgerSnapshot if absent.
func (k *KnowledgeStore) BudgetSnapshot(workspaceHash string) (types.CostLedgerSnapshot, error) {
	rec, err := k.Load(workspaceHash)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return types.CostLedgerSnapshot{}, nil
		}
		return types.CostLedgerSnapshot{}, err
	}
	return types.CloneCostLedgerSnapshot(rec.CostLedger), nil
}

// ReserveBudget atomically recovers dead-owner reservations, checks the effective
// workspace budget ceiling and fail-closed bound state, and appends a new "reserved"
// CostEntry without modifying Generation or Graph (F-006).
func (k *KnowledgeStore) ReserveBudget(
	workspaceHash, workspacePath string,
	opBudgetUSD float64,
	boundUnenforced bool,
	entry types.CostEntry,
) (types.CostEntry, types.CostLedgerSnapshot, error) {
	if err := k.requireInit(); err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}
	if _, err := k.Path(workspaceHash); err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}
	if err := validateReserveBudgetInputs(opBudgetUSD, entry); err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}

	var reserved types.CostEntry
	updated, _, err := k.updateTx(workspaceHash, workspacePath, knowledgeTxOptions{}, func(rec *persistence.KnowledgeGraphRecord) error {
		if workspacePath != "" {
			rec.WorkspacePath = workspacePath
		}
		var rerr error
		reserved, rerr = reserveLedgerBudget(
			&rec.CostLedger,
			"workspace",
			workspaceHash,
			"",
			opBudgetUSD,
			boundUnenforced,
			entry,
			&k.pidLeaseClock,
		)
		return rerr
	})
	if err != nil {
		return types.CostEntry{}, types.CostLedgerSnapshot{}, err
	}
	return reserved, types.CloneCostLedgerSnapshot(updated.CostLedger), nil
}

// SettleBudget atomically finalizes a "reserved" CostEntry with actualUSD, adjusting
// ReservedUSD and SpentUSD and persisting BoundViolated=true on bound violation,
// without modifying Generation or Graph (F-006).
func (k *KnowledgeStore) SettleBudget(
	workspaceHash, reservationID string,
	actualUSD float64,
	usageComplete bool,
	checkBound bool,
) (types.CostLedgerSnapshot, bool, error) {
	if err := k.requireInit(); err != nil {
		return types.CostLedgerSnapshot{}, false, err
	}
	if _, err := k.Path(workspaceHash); err != nil {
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
	updated, _, err := k.updateTx(workspaceHash, "", knowledgeTxOptions{requireExisting: true}, func(rec *persistence.KnowledgeGraphRecord) error {
		var serr error
		boundViolated, serr = settleLedgerBudget(&rec.CostLedger, reservationID, actualUSD, usageComplete, checkBound)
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

// MarkUncertainBudget atomically transitions a "reserved" CostEntry into "uncertain"
// without modifying Generation or Graph. Missing or already non-"reserved" entries
// are idempotent no-ops (F-006).
func (k *KnowledgeStore) MarkUncertainBudget(workspaceHash, reservationID string) (types.CostLedgerSnapshot, error) {
	if err := k.requireInit(); err != nil {
		return types.CostLedgerSnapshot{}, err
	}
	if _, err := k.Path(workspaceHash); err != nil {
		return types.CostLedgerSnapshot{}, err
	}
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return k.BudgetSnapshot(workspaceHash)
	}
	updated, _, err := k.updateTx(workspaceHash, "", knowledgeTxOptions{requireExisting: true}, func(rec *persistence.KnowledgeGraphRecord) error {
		if !markLedgerBudgetUncertain(&rec.CostLedger, reservationID) {
			return errKnowledgeTxNoOp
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
// its reserved headroom without modifying Generation or Graph. Missing or already
// non-"reserved" entries are idempotent no-ops (F-006).
func (k *KnowledgeStore) ReleaseBudget(workspaceHash, reservationID string) (types.CostLedgerSnapshot, error) {
	if err := k.requireInit(); err != nil {
		return types.CostLedgerSnapshot{}, err
	}
	if _, err := k.Path(workspaceHash); err != nil {
		return types.CostLedgerSnapshot{}, err
	}
	reservationID = strings.TrimSpace(reservationID)
	if reservationID == "" {
		return k.BudgetSnapshot(workspaceHash)
	}
	updated, _, err := k.updateTx(workspaceHash, "", knowledgeTxOptions{requireExisting: true}, func(rec *persistence.KnowledgeGraphRecord) error {
		if !releaseLedgerBudget(&rec.CostLedger, reservationID) {
			return errKnowledgeTxNoOp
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
