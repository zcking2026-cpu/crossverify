package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func TestStoreUpdateTxSerializesConcurrentGoroutinesAndMarkerOps(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	initSess := &persistence.Session{
		AuditID:       "aud_tx_conc",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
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
			_, err := store.UpdateTx("aud_tx_conc", func(s *persistence.Session, tx *StoreTx) error {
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
		if _, err := store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
			s.TotalRounds++
			return nil
		}); err != nil {
			t.Fatalf("worker UpdateTx iter %d: %v", i, err)
		}
	}
}

func TestStoreCrossProcessUpdateAndLoadNoENOENT(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	auditID := "aud_xproc"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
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

func TestStoreUpdateTxCancelMarkerTransactionalIsolation(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	auditID := "aud_tx_rollback"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("Save initial: %v", err)
	}

	// Seed an existing prior cancel marker on disk.
	if err := store.WriteCancelMarkerForAttempt(auditID, "att_prior"); err != nil {
		t.Fatalf("WriteCancelMarkerForAttempt prior: %v", err)
	}
	cancelFile := filepath.Join(dir, auditID+".cancel")
	priorBytes, err := os.ReadFile(cancelFile)
	if err != nil {
		t.Fatalf("read prior cancel marker: %v", err)
	}

	// (a1) Callback error after tx.ClearCancelMarker must leave prior on-disk marker untouched.
	_, err = store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		if err := tx.ClearCancelMarker(); err != nil {
			return err
		}
		if tx.IsCancelRequested("att_prior") {
			t.Fatalf("expected in-tx IsCancelRequested == false immediately after tx.ClearCancelMarker")
		}
		return fmt.Errorf("simulated callback abort after clear")
	})
	if err == nil {
		t.Fatalf("expected UpdateTx error on callback abort")
	}
	gotBytes, err := os.ReadFile(cancelFile)
	if err != nil || string(gotBytes) != string(priorBytes) {
		t.Fatalf("callback abort after ClearCancelMarker mutated disk marker: got %q err=%v, want %q", string(gotBytes), err, string(priorBytes))
	}

	// (a2) Callback error after tx.WriteCancelMarker must leave prior on-disk marker untouched.
	_, err = store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		if err := tx.WriteCancelMarker("att_new"); err != nil {
			return err
		}
		if !tx.IsCancelRequested("att_new") || tx.IsCancelRequested("att_prior") {
			t.Fatalf("expected in-tx IsCancelRequested to reflect buffered att_new marker")
		}
		return fmt.Errorf("simulated callback abort after write")
	})
	if err == nil {
		t.Fatalf("expected UpdateTx error on callback abort")
	}
	gotBytes, err = os.ReadFile(cancelFile)
	if err != nil || string(gotBytes) != string(priorBytes) {
		t.Fatalf("callback abort after WriteCancelMarker mutated disk marker: got %q err=%v, want %q", string(gotBytes), err, string(priorBytes))
	}

	// (b1) AuditID mismatch before saveLocked must leave prior on-disk marker untouched.
	_, err = store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		s.AuditID = "aud_tampered"
		return tx.ClearCancelMarker()
	})
	if err == nil {
		t.Fatalf("expected UpdateTx error on audit_id mismatch")
	}
	gotBytes, err = os.ReadFile(cancelFile)
	if err != nil || string(gotBytes) != string(priorBytes) {
		t.Fatalf("audit_id mismatch mutated disk marker: got %q err=%v, want %q", string(gotBytes), err, string(priorBytes))
	}

	// (b2) Failed saveLocked (invalid SchemaVersion) must leave prior on-disk marker untouched.
	_, err = store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		s.SchemaVersion = 999
		return tx.WriteCancelMarker("att_save_fail")
	})
	if err == nil {
		t.Fatalf("expected UpdateTx error when saveLocked fails")
	}
	gotBytes, err = os.ReadFile(cancelFile)
	if err != nil || string(gotBytes) != string(priorBytes) {
		t.Fatalf("saveLocked failure mutated disk marker: got %q err=%v, want %q", string(gotBytes), err, string(priorBytes))
	}

	// (c) Successful UpdateTx commits buffered write, then subsequent successful UpdateTx commits buffered clear.
	if _, err := store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		s.TotalRounds++
		return tx.WriteCancelMarker("att_committed")
	}); err != nil {
		t.Fatalf("successful UpdateTx write failed: %v", err)
	}
	if !store.IsCancelRequestedForAttempt(auditID, "att_committed") || store.IsCancelRequestedForAttempt(auditID, "att_prior") {
		t.Fatalf("committed cancel marker not applied to disk")
	}
	if _, err := store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		return tx.ClearCancelMarker()
	}); err != nil {
		t.Fatalf("successful UpdateTx clear failed: %v", err)
	}
	if store.IsCancelRequested(auditID) {
		t.Fatalf("committed ClearCancelMarker did not remove cancel marker")
	}

	// (d) When no cancel marker exists beforehand, callback abort after tx.WriteCancelMarker must not create one.
	_, err = store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		if err := tx.WriteCancelMarker("att_never_created"); err != nil {
			return err
		}
		return fmt.Errorf("abort before commit")
	})
	if err == nil {
		t.Fatalf("expected UpdateTx error")
	}
	if _, statErr := os.Stat(cancelFile); !os.IsNotExist(statErr) {
		t.Fatalf("aborted tx created cancel marker unexpectedly: statErr=%v", statErr)
	}

	// (e) If applying the buffered cancel-marker write or clear fails AFTER saveLocked,
	// UpdateTx must atomically roll back the session JSON to pre-transaction bytes.
	blockerDir := cancelFile
	if err := os.MkdirAll(blockerDir, 0o755); err != nil {
		t.Fatalf("mkdir blocker cancel dir: %v", err)
	}
	blockerFile := filepath.Join(blockerDir, "keep")
	if err := os.WriteFile(blockerFile, []byte("x"), 0o600); err != nil {
		t.Fatalf("write blocker file: %v", err)
	}
	preTxSess, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("Load preTx: %v", err)
	}
	preTxRaw, err := os.ReadFile(store.SessionPath(auditID))
	if err != nil {
		t.Fatalf("ReadFile preTx session: %v", err)
	}

	if _, err := store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		s.TotalRounds = 99
		return tx.WriteCancelMarker("att_marker_write_fail")
	}); err == nil {
		t.Fatalf("expected UpdateTx failure when writeCancelMarkerLocked fails")
	}
	afterWriteFail, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("Load after writeCancelMarker failure: %v", err)
	}
	if afterWriteFail.TotalRounds != preTxSess.TotalRounds {
		t.Fatalf("session TotalRounds not rolled back on marker write failure: got %d, want %d",
			afterWriteFail.TotalRounds, preTxSess.TotalRounds)
	}
	if gotRaw, err := os.ReadFile(store.SessionPath(auditID)); err != nil || string(gotRaw) != string(preTxRaw) {
		t.Fatalf("session JSON bytes not restored verbatim on marker write failure: err=%v", err)
	}
	if _, err := os.Stat(blockerFile); err != nil {
		t.Fatalf("marker path blocker unexpectedly modified: %v", err)
	}

	if _, err := store.UpdateTx(auditID, func(s *persistence.Session, tx *StoreTx) error {
		s.TotalRounds = 77
		return tx.ClearCancelMarker()
	}); err == nil {
		t.Fatalf("expected UpdateTx failure when clearCancelMarkerLocked fails")
	}
	afterClearFail, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("Load after clearCancelMarker failure: %v", err)
	}
	if afterClearFail.TotalRounds != preTxSess.TotalRounds {
		t.Fatalf("session TotalRounds not rolled back on marker clear failure: got %d, want %d",
			afterClearFail.TotalRounds, preTxSess.TotalRounds)
	}
	if gotRaw, err := os.ReadFile(store.SessionPath(auditID)); err != nil || string(gotRaw) != string(preTxRaw) {
		t.Fatalf("session JSON bytes not restored verbatim on marker clear failure: err=%v", err)
	}
	if _, err := os.Stat(blockerFile); err != nil {
		t.Fatalf("marker path blocker unexpectedly modified on clear failure: %v", err)
	}
}

func TestStoreKeyedLockEvictionAfterOperations(t *testing.T) {
	t.Parallel()
	if got := (&Store{}).ActiveLockCount(); got != 0 {
		t.Fatalf("zero-value Store.ActiveLockCount() = %d, want 0", got)
	}

	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if store.locks == nil || store.locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("expected initialized empty KeyedMutex on new Store")
	}

	const workers = 16
	const auditsPerWorker = 4
	errAbort := errors.New("intentional abort")

	var wg sync.WaitGroup
	errs := make(chan error, workers)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for a := 0; a < auditsPerWorker; a++ {
				id := fmt.Sprintf("aud_evict_%02d_%02d", workerID, a)
				if err := store.Save(&persistence.Session{
					AuditID:       id,
					SchemaVersion: persistence.CurrentSessionSchemaVersion,
					Status:        types.JobCompleted,
					AuditType:     types.AuditCodeDelivery,
					Reviewers:     map[string]*persistence.ReviewerState{},
				}); err != nil {
					errs <- fmt.Errorf("Save(%s): %w", id, err)
					return
				}
				if _, err := store.Load(id); err != nil {
					errs <- fmt.Errorf("Load(%s): %w", id, err)
					return
				}
				if _, err := store.Update(id, func(s *persistence.Session) error {
					s.TotalRounds++
					return nil
				}); err != nil {
					errs <- fmt.Errorf("Update(%s): %w", id, err)
					return
				}
				if _, err := store.UpdateTx(id, func(s *persistence.Session, tx *StoreTx) error {
					return tx.WriteCancelMarker("att_1")
				}); err != nil {
					errs <- fmt.Errorf("UpdateTx write marker(%s): %w", id, err)
					return
				}
				if !store.IsCancelRequestedForAttempt(id, "att_1") {
					errs <- fmt.Errorf("IsCancelRequestedForAttempt(%s) = false, want true", id)
					return
				}
				if _, err := store.UpdateTx(id, func(s *persistence.Session, tx *StoreTx) error {
					return errAbort
				}); !errors.Is(err, errAbort) {
					errs <- fmt.Errorf("UpdateTx abort(%s): got %v, want errAbort", id, err)
					return
				}
				if err := store.ClearCancelMarker(id); err != nil {
					errs <- fmt.Errorf("ClearCancelMarker(%s): %w", id, err)
					return
				}
				if err := store.WriteCancelMarker(id); err != nil {
					errs <- fmt.Errorf("WriteCancelMarker(%s): %w", id, err)
					return
				}
				if !store.IsCancelRequested(id) {
					errs <- fmt.Errorf("IsCancelRequested(%s) = false, want true", id)
					return
				}
				if err := store.ClearCancelMarker(id); err != nil {
					errs <- fmt.Errorf("ClearCancelMarker2(%s): %w", id, err)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	if sessions, err := store.ListSessions(); err != nil || len(sessions) != workers*auditsPerWorker {
		t.Fatalf("ListSessions got len=%d err=%v, want %d", len(sessions), err, workers*auditsPerWorker)
	}

	// Invalid ID operations must fail without leaving lock entries behind.
	_ = store.Save(&persistence.Session{AuditID: "../bad"})
	_, _ = store.Load("../bad")
	_, _ = store.UpdateTx("../bad", func(s *persistence.Session, tx *StoreTx) error { return nil })

	// HumanOverride store operations share withAuditLock and must also evict keys cleanly.
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	seedSessionOverrideAuthFile(t, authPath)
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	rawTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       "/tmp/ws",
		GitDir:              "/tmp/ws/.git",
		Action:              "commit",
		Reason:              "lock eviction check",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(DefaultOverrideTTL),
		CommitBinding: &types.PassBinding{
			HeadSHA:             strings.Repeat("a", 40),
			TreeSHA:             strings.Repeat("b", 40),
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}
	ovrID, _, _ := strings.Cut(rawTok, ".")
	if _, err := store.LoadHumanOverride(ovrID); err != nil {
		t.Fatalf("LoadHumanOverride: %v", err)
	}
	if _, err := store.VerifyHumanOverrideToken(rawTok, authPath, now.Add(time.Minute)); err != nil {
		t.Fatalf("VerifyHumanOverrideToken: %v", err)
	}
	if err := store.RevokeHumanOverride(ovrID, now.Add(2*time.Minute)); err != nil {
		t.Fatalf("RevokeHumanOverride: %v", err)
	}

	if got := store.locks.Len(); got != 0 {
		t.Fatalf("store.locks.Len() = %d after completed operations, want 0", got)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount() = %d after completed operations, want 0", got)
	}
}

func TestPhase3HumanOverrideConcurrencyStress(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy PBKDF2 concurrency stress test in -short mode; covered by linux-full & ci-full")
	}
	sessDir := filepath.Join(t.TempDir(), "sessions")
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "auth", "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)

	// 1. Concurrent InitHumanOverrideAuth race: exactly 1 succeeds, others return os.ErrExist.
	const initPass = "concurrent-init-pass-0"
	const initRacers = 6
	initErrs := make(chan error, initRacers)
	var initWG sync.WaitGroup
	startInit := make(chan struct{})
	for i := 0; i < initRacers; i++ {
		initWG.Add(1)
		go func() {
			defer initWG.Done()
			<-startInit
			initErrs <- InitHumanOverrideAuth(authPath, initPass, now)
		}()
	}
	close(startInit)
	initWG.Wait()
	close(initErrs)

	var initSuccesses, initExistErrs int
	for ierr := range initErrs {
		switch {
		case ierr == nil:
			initSuccesses++
		case errors.Is(ierr, os.ErrExist):
			initExistErrs++
		default:
			t.Fatalf("unexpected concurrent InitHumanOverrideAuth error: %v", ierr)
		}
	}
	if initSuccesses != 1 || initExistErrs != initRacers-1 {
		t.Fatalf("concurrent InitHumanOverrideAuth: successes=%d existErrs=%d (want 1 and %d)", initSuccesses, initExistErrs, initRacers-1)
	}
	fp0, err := VerifyHumanOverridePassphrase(authPath, initPass)
	if err != nil {
		t.Fatalf("VerifyHumanOverridePassphrase after concurrent init: %v", err)
	}

	// 2. Concurrent CreateHumanOverride + VerifyHumanOverrideToken + RevokeHumanOverride + RotateHumanOverrideAuth.
	commitHash := strings.Repeat("a", 40)
	treeHash := strings.Repeat("b", 40)
	newCommitRec := func(fp string) *persistence.HumanOverride {
		return &persistence.HumanOverride{
			WorkspacePath:       "/tmp/ws",
			GitDir:              "/tmp/ws/.git",
			Action:              "commit",
			Reason:              "phase3 concurrency stress",
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(DefaultOverrideTTL),
			CommitBinding: &types.PassBinding{
				HeadSHA:             commitHash,
				TreeSHA:             treeHash,
				FileHashesTracked:   true,
				DeletedFilesTracked: true,
			},
		}
	}

	const seedCount = 12
	seedTokens := make([]string, seedCount)
	seedIDs := make([]string, seedCount)
	for i := 0; i < seedCount; i++ {
		tok, err := store.CreateHumanOverride(newCommitRec(fp0))
		if err != nil {
			t.Fatalf("seed CreateHumanOverride %d: %v", i, err)
		}
		seedTokens[i] = tok
		seedIDs[i], _, _ = strings.Cut(tok, ".")
	}

	var stopReaders sync.WaitGroup
	done := make(chan struct{})
	errCh := make(chan error, 256)

	// Readers continuously calling LoadOverrideAuthFingerprint & VerifyHumanOverrideToken on seed tokens.
	for r := 0; r < 6; r++ {
		stopReaders.Add(1)
		go func(worker int) {
			defer stopReaders.Done()
			for i := 0; ; i++ {
				select {
				case <-done:
					return
				default:
				}
				fp, ferr := LoadOverrideAuthFingerprint(authPath)
				if ferr != nil || len(fp) != 64 {
					errCh <- fmt.Errorf("reader %d LoadOverrideAuthFingerprint failed: fp=%q err=%v", worker, fp, ferr)
					return
				}
				tok := seedTokens[(worker+i)%seedCount]
				_, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute))
				if verr != nil && !errors.Is(verr, ErrOverrideRevoked) && !errors.Is(verr, ErrOverrideAuthMismatch) {
					errCh <- fmt.Errorf("reader %d VerifyHumanOverrideToken unexpected error: %v", worker, verr)
					return
				}
			}
		}(r)
	}

	// Creators continuously minting new overrides & verifying them immediately.
	var opsWG sync.WaitGroup
	createdIDs := make(chan string, 64)
	for c := 0; c < 4; c++ {
		opsWG.Add(1)
		go func() {
			defer opsWG.Done()
			for j := 0; j < 8; j++ {
				fp, ferr := LoadOverrideAuthFingerprint(authPath)
				if ferr != nil {
					errCh <- fmt.Errorf("creator LoadOverrideAuthFingerprint: %w", ferr)
					return
				}
				tok, cerr := store.CreateHumanOverride(newCommitRec(fp))
				if cerr != nil {
					errCh <- fmt.Errorf("creator CreateHumanOverride: %w", cerr)
					return
				}
				id, _, _ := strings.Cut(tok, ".")
				createdIDs <- id
				if _, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute)); verr != nil && !errors.Is(verr, ErrOverrideAuthMismatch) {
					errCh <- fmt.Errorf("creator VerifyHumanOverrideToken(%s): %w", id, verr)
					return
				}
			}
		}()
	}

	// Revokers concurrently revoking seed overrides multiple times (must be atomic & idempotent).
	for rv := 0; rv < 3; rv++ {
		opsWG.Add(1)
		go func(offset int) {
			defer opsWG.Done()
			for i := 0; i < seedCount; i++ {
				id := seedIDs[(i+offset)%seedCount]
				if rerr := store.RevokeHumanOverride(id, now.Add(2*time.Minute)); rerr != nil {
					errCh <- fmt.Errorf("RevokeHumanOverride(%s): %w", id, rerr)
					return
				}
			}
		}(rv)
	}

	// Rotator rotating pass0 -> pass1 -> pass2 -> pass3 concurrently with readers, creators, revokers,
	// plus competing stale-passphrase rotation attempts.
	rotPasses := []string{initPass, "concurrent-rot-pass-1", "concurrent-rot-pass-2", "concurrent-rot-pass-3"}
	opsWG.Add(1)
	go func() {
		defer opsWG.Done()
		for i := 0; i+1 < len(rotPasses); i++ {
			if rerr := RotateHumanOverrideAuth(authPath, rotPasses[i], rotPasses[i+1], now.Add(time.Duration(i+1)*time.Minute)); rerr != nil {
				errCh <- fmt.Errorf("RotateHumanOverrideAuth step %d: %w", i, rerr)
				return
			}
		}
	}()
	for stale := 0; stale < 2; stale++ {
		opsWG.Add(1)
		go func() {
			defer opsWG.Done()
			// Must fail cleanly without corrupting override_auth.json.
			_ = RotateHumanOverrideAuth(authPath, "wrong-concurrent-pass", "should-never-apply", now.Add(3*time.Minute))
		}()
	}

	opsWG.Wait()
	close(done)
	stopReaders.Wait()
	close(createdIDs)
	close(errCh)

	for e := range errCh {
		t.Fatal(e)
	}

	// Ensure all created IDs were unique.
	seenIDs := map[string]bool{}
	for id := range createdIDs {
		if seenIDs[id] {
			t.Fatalf("duplicate OverrideID generated: %s", id)
		}
		seenIDs[id] = true
	}

	// Verify final rotated passphrase works and pre-rotation seed tokens fail cleanly.
	finalPass := rotPasses[len(rotPasses)-1]
	if _, err := VerifyHumanOverridePassphrase(authPath, finalPass); err != nil {
		t.Fatalf("VerifyHumanOverridePassphrase final pass failed: %v", err)
	}
	for _, tok := range seedTokens {
		if _, err := store.VerifyHumanOverrideToken(tok, authPath, now.Add(4*time.Minute)); !errors.Is(err, ErrOverrideRevoked) && !errors.Is(err, ErrOverrideAuthMismatch) {
			t.Fatalf("seed token after revoke+rotate expected ErrOverrideRevoked or ErrOverrideAuthMismatch, got %v", err)
		}
	}

	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount() = %d after stress, want 0", got)
	}
	if got := overrideAuthLocks.Len(); got != 0 {
		t.Fatalf("overrideAuthLocks.Len() = %d after stress, want 0", got)
	}
}

func TestHelperCrossProcessOverrideOp(t *testing.T) {
	if os.Getenv("CROSSVERIFY_OVERRIDE_XPROC_HELPER") != "1" {
		return
	}
	sessDir := os.Getenv("CROSSVERIFY_OVERRIDE_TEST_DIR")
	authPath := os.Getenv("CROSSVERIFY_OVERRIDE_TEST_AUTH")
	mode := os.Getenv("CROSSVERIFY_OVERRIDE_TEST_MODE")
	iters, err := strconv.Atoi(os.Getenv("CROSSVERIFY_OVERRIDE_TEST_ITERS"))
	if err != nil || iters <= 0 {
		t.Fatalf("invalid CROSSVERIFY_OVERRIDE_TEST_ITERS: %v", err)
	}
	rawToks := strings.Split(strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TEST_TOKENS")), ",")
	var tokens []string
	for _, tok := range rawToks {
		if trimmed := strings.TrimSpace(tok); trimmed != "" {
			tokens = append(tokens, trimmed)
		}
	}

	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("helper NewStore: %v", err)
	}
	nowUnix, err := strconv.ParseInt(os.Getenv("CROSSVERIFY_OVERRIDE_TEST_NOW"), 10, 64)
	if err != nil || nowUnix <= 0 {
		t.Fatalf("invalid CROSSVERIFY_OVERRIDE_TEST_NOW: %v", err)
	}
	now := time.Unix(nowUnix, 0).UTC()

	switch mode {
	case "create_verify":
		for i := 0; i < iters; i++ {
			fp, ferr := LoadOverrideAuthFingerprint(authPath)
			if ferr != nil {
				t.Fatalf("create_verify LoadOverrideAuthFingerprint iter %d: %v", i, ferr)
			}
			tok, cerr := store.CreateHumanOverride(&persistence.HumanOverride{
				WorkspacePath:       "/tmp/xproc_ws",
				GitDir:              "/tmp/xproc_ws/.git",
				Action:              "commit",
				Reason:              fmt.Sprintf("xproc create %d", i),
				AuthFingerprint:     fp,
				CreatedByTTY:        true,
				HumanSecretVerified: true,
				CreatedAt:           now,
				ExpiresAt:           now.Add(DefaultOverrideTTL),
				CommitBinding: &types.PassBinding{
					HeadSHA:             strings.Repeat("a", 40),
					TreeSHA:             strings.Repeat("b", 40),
					FileHashesTracked:   true,
					DeletedFilesTracked: true,
				},
			})
			if cerr != nil {
				t.Fatalf("create_verify CreateHumanOverride iter %d: %v", i, cerr)
			}
			if _, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute)); verr != nil {
				t.Fatalf("create_verify VerifyHumanOverrideToken iter %d: %v", i, verr)
			}
		}
	case "verify_only":
		if len(tokens) == 0 {
			t.Fatalf("verify_only requires non-empty tokens")
		}
		for i := 0; i < iters; i++ {
			tok := tokens[i%len(tokens)]
			if _, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute)); verr != nil && !errors.Is(verr, ErrOverrideRevoked) {
				t.Fatalf("verify_only VerifyHumanOverrideToken iter %d: %v", i, verr)
			}
		}
	case "verify_revoke":
		if len(tokens) == 0 {
			t.Fatalf("verify_revoke requires non-empty tokens")
		}
		reverse := os.Getenv("CROSSVERIFY_OVERRIDE_TEST_REVERSE") == "1"
		for i := 0; i < len(tokens); i++ {
			idx := i
			if reverse {
				idx = len(tokens) - 1 - i
			}
			tok := tokens[idx]
			ovrID, _, _ := strings.Cut(tok, ".")
			if _, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute)); verr != nil && !errors.Is(verr, ErrOverrideRevoked) {
				t.Fatalf("verify_revoke pre-Verify(%s): %v", ovrID, verr)
			}
			if rerr := store.RevokeHumanOverride(ovrID, now.Add(2*time.Minute)); rerr != nil {
				t.Fatalf("verify_revoke RevokeHumanOverride(%s): %v", ovrID, rerr)
			}
			if _, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(3*time.Minute)); !errors.Is(verr, ErrOverrideRevoked) {
				t.Fatalf("verify_revoke post-Verify(%s) expected ErrOverrideRevoked, got %v", ovrID, verr)
			}
		}
	default:
		t.Fatalf("unknown CROSSVERIFY_OVERRIDE_TEST_MODE %q", mode)
	}

	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("helper store.ActiveLockCount() = %d, want 0", got)
	}
}

func TestHumanOverrideCrossProcessConcurrency(t *testing.T) {
	sessDir := filepath.Join(t.TempDir(), "sessions")
	store, err := NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "auth", "override_auth.json")
	now := time.Now().UTC().Truncate(time.Second)
	seedSessionOverrideAuthFile(t, authPath)
	fp, err := LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}

	const seedCount = 8
	seedTokens := make([]string, seedCount)
	for i := 0; i < seedCount; i++ {
		tok, cerr := store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath:       "/tmp/xproc_ws",
			GitDir:              "/tmp/xproc_ws/.git",
			Action:              "commit",
			Reason:              fmt.Sprintf("seed xproc %d", i),
			AuthFingerprint:     fp,
			CreatedByTTY:        true,
			HumanSecretVerified: true,
			CreatedAt:           now,
			ExpiresAt:           now.Add(DefaultOverrideTTL),
			CommitBinding: &types.PassBinding{
				HeadSHA:             strings.Repeat("a", 40),
				TreeSHA:             strings.Repeat("b", 40),
				FileHashesTracked:   true,
				DeletedFilesTracked: true,
			},
		})
		if cerr != nil {
			t.Fatalf("seed CreateHumanOverride %d: %v", i, cerr)
		}
		seedTokens[i] = tok
	}

	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()

	tokList := strings.Join(seedTokens, ",")
	specs := []struct {
		mode    string
		iters   int
		reverse string
	}{
		{mode: "create_verify", iters: 20},
		{mode: "verify_only", iters: 40},
		{mode: "verify_revoke", iters: 1, reverse: "0"},
		{mode: "verify_revoke", iters: 1, reverse: "1"},
	}

	cmds := make([]*exec.Cmd, 0, len(specs))
	for i, sp := range specs {
		cmd := exec.CommandContext(ctx, exe, "-test.run=^TestHelperCrossProcessOverrideOp$")
		cmd.Env = append(os.Environ(),
			"CROSSVERIFY_OVERRIDE_XPROC_HELPER=1",
			"CROSSVERIFY_OVERRIDE_TEST_DIR="+sessDir,
			"CROSSVERIFY_OVERRIDE_TEST_AUTH="+authPath,
			"CROSSVERIFY_OVERRIDE_TEST_MODE="+sp.mode,
			"CROSSVERIFY_OVERRIDE_TEST_ITERS="+strconv.Itoa(sp.iters),
			"CROSSVERIFY_OVERRIDE_TEST_NOW="+strconv.FormatInt(now.Unix(), 10),
			"CROSSVERIFY_OVERRIDE_TEST_TOKENS="+tokList,
			"CROSSVERIFY_OVERRIDE_TEST_REVERSE="+sp.reverse,
		)
		if err := cmd.Start(); err != nil {
			t.Fatalf("start helper child %d (%s): %v", i, sp.mode, err)
		}
		cmds = append(cmds, cmd)
	}

	// Concurrently exercise in-process reads + create/verify against the same sessionsDir & override_auth.json.
	stopReader := make(chan struct{})
	readerErr := make(chan error, 1)
	go func() {
		defer close(readerErr)
		for i := 0; ; i++ {
			select {
			case <-stopReader:
				return
			default:
			}
			if _, ferr := LoadOverrideAuthFingerprint(authPath); ferr != nil {
				readerErr <- fmt.Errorf("parent LoadOverrideAuthFingerprint: %w", ferr)
				return
			}
			tok := seedTokens[i%seedCount]
			if _, verr := store.VerifyHumanOverrideToken(tok, authPath, now.Add(time.Minute)); verr != nil && !errors.Is(verr, ErrOverrideRevoked) {
				readerErr <- fmt.Errorf("parent VerifyHumanOverrideToken(%d): %w", i, verr)
				return
			}
		}
	}()

	for i, cmd := range cmds {
		if err := cmd.Wait(); err != nil {
			close(stopReader)
			t.Fatalf("helper child %d (%s) failed: %v", i, specs[i].mode, err)
		}
	}
	close(stopReader)
	if err := <-readerErr; err != nil {
		t.Fatal(err)
	}

	for i, tok := range seedTokens {
		if _, err := store.VerifyHumanOverrideToken(tok, authPath, now.Add(3*time.Minute)); !errors.Is(err, ErrOverrideRevoked) {
			t.Fatalf("seed token %d after cross-process revoke expected ErrOverrideRevoked, got %v", i, err)
		}
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("parent store.ActiveLockCount() = %d, want 0", got)
	}
	if got := overrideAuthLocks.Len(); got != 0 {
		t.Fatalf("overrideAuthLocks.Len() = %d, want 0", got)
	}
}
