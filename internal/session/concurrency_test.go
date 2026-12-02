package session

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
	"time"

	"crossverify/internal/types"
)

func TestStoreUpdateTxSerializesConcurrentGoroutinesAndMarkerOps(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	initSess := &types.Session{
		AuditID:       "aud_tx_conc",
		SchemaVersion: types.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*types.ReviewerState{},
	}
	if err := store.Save(initSess); err != nil {
		t.Fatalf("Save initial: %v", err)
	}

	const workers = 16
	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			attemptID := fmt.Sprintf("att_%d", id)
			_, err := store.UpdateTx("aud_tx_conc", func(s *types.Session, tx *StoreTx) error {
				s.TotalRounds++
				if err := tx.WriteCancelMarker(attemptID); err != nil {
					return fmt.Errorf("tx.WriteCancelMarker: %w", err)
				}
				if !tx.IsCancelRequested(attemptID) {
					return fmt.Errorf("tx.IsCancelRequested(%s) = false, want true", attemptID)
				}
				if tx.IsCancelRequested("att_other") {
					return fmt.Errorf("tx.IsCancelRequested(att_other) = true, want false")
				}
				if err := tx.ClearCancelMarker(); err != nil {
					return fmt.Errorf("tx.ClearCancelMarker: %w", err)
				}
				if tx.IsCancelRequested(attemptID) {
					return fmt.Errorf("tx.IsCancelRequested(%s) = true after ClearCancelMarker", attemptID)
				}
				return nil
			})
			if err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent UpdateTx error: %v", err)
	}

	loaded, err := store.Load("aud_tx_conc")
	if err != nil {
		t.Fatalf("Load after concurrent UpdateTx: %v", err)
	}
	if loaded.TotalRounds != workers {
		t.Fatalf("TotalRounds = %d, want %d (lost update!)", loaded.TotalRounds, workers)
	}

	// Lock file handle must be closed immediately upon unlock so removing lock file succeeds on Windows.
	if err := os.Remove(filepath.Join(dir, "aud_tx_conc.lock")); err != nil {
		t.Fatalf("expected .lock file handle closed after unlock, Remove failed: %v", err)
	}
}

func TestCrossProcessWorkerHelper(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_WORKER") != "1" {
		return
	}
	dir := os.Getenv("CROSSVERIFY_TEST_DIR")
	auditID := os.Getenv("CROSSVERIFY_TEST_AUDIT_ID")
	iters, err := strconv.Atoi(os.Getenv("CROSSVERIFY_TEST_ITERS"))
	if err != nil || iters <= 0 {
		t.Fatalf("invalid CROSSVERIFY_TEST_ITERS: %v", err)
	}
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("worker NewStore: %v", err)
	}
	for i := 0; i < iters; i++ {
		if _, err := store.UpdateTx(auditID, func(s *types.Session, tx *StoreTx) error {
			s.TotalRounds++
			return nil
		}); err != nil {
			t.Fatalf("worker UpdateTx iter %d: %v", i, err)
		}
	}
}

func TestStoreCrossProcessUpdateAndLoadNoENOENT(t *testing.T) {
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	auditID := "aud_xproc"
	if err := store.Save(&types.Session{
		AuditID:       auditID,
		SchemaVersion: types.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*types.ReviewerState{},
	}); err != nil {
		t.Fatalf("Save initial: %v", err)
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	const itersPerChild = 25
	const numChildren = 2

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cmds := make([]*exec.Cmd, 0, numChildren)
	for i := 0; i < numChildren; i++ {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestCrossProcessWorkerHelper$")
		cmd.Env = append(os.Environ(),
			"CROSSVERIFY_TEST_WORKER=1",
			"CROSSVERIFY_TEST_DIR="+dir,
			"CROSSVERIFY_TEST_AUDIT_ID="+auditID,
			"CROSSVERIFY_TEST_ITERS="+strconv.Itoa(itersPerChild),
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start child %d: %v", i, err)
		}
		cmds = append(cmds, cmd)
	}

	// Continuously load in parent while child processes update concurrently.
	stopReader := make(chan struct{})
	readerErr := make(chan error, 1)
	go func() {
		defer close(readerErr)
		prev := 0
		for {
			select {
			case <-stopReader:
				return
			default:
			}
			s, err := store.Load(auditID)
			if err != nil {
				readerErr <- fmt.Errorf("concurrent Load failed: %w", err)
				return
			}
			if s.TotalRounds < prev {
				readerErr <- fmt.Errorf("TotalRounds regressed: %d -> %d", prev, s.TotalRounds)
				return
			}
			prev = s.TotalRounds
		}
	}()

	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			close(stopReader)
			t.Fatalf("child %d failed: %v", i, err)
		}
	}
	close(stopReader)
	if err := <-readerErr; err != nil {
		t.Fatal(err)
	}

	final, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	want := numChildren * itersPerChild
	if final.TotalRounds != want {
		t.Fatalf("final TotalRounds = %d, want %d", final.TotalRounds, want)
	}
}
