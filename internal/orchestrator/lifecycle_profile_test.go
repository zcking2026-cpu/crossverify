package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

var errFDCountUnsupported = errors.New("native FD count unsupported on this OS")

func TestCurrentProcessFDCountDetectsOpenFile(t *testing.T) {
	base, err := currentProcessFDCount()
	if errors.Is(err, errFDCountUnsupported) {
		t.Skip("native FD count unsupported on this OS")
	}
	if err != nil {
		t.Fatalf("currentProcessFDCount baseline: %v", err)
	}
	if base <= 0 {
		t.Fatalf("currentProcessFDCount baseline = %d, want > 0", base)
	}

	dir := t.TempDir()
	const probeFiles = 8
	files := make([]*os.File, 0, probeFiles)
	for i := 0; i < probeFiles; i++ {
		f, cerr := os.CreateTemp(dir, "fdprobe-*")
		if cerr != nil {
			for _, openF := range files {
				_ = openF.Close()
			}
			t.Fatalf("CreateTemp(%d): %v", i, cerr)
		}
		files = append(files, f)
	}

	opened, err := currentProcessFDCount()
	if err != nil {
		for _, openF := range files {
			_ = openF.Close()
		}
		t.Fatalf("currentProcessFDCount while open: %v", err)
	}
	for _, openF := range files {
		_ = openF.Close()
	}

	if opened < base+probeFiles {
		t.Fatalf("currentProcessFDCount opened=%d, baseline=%d (expected at least +%d)", opened, base, probeFiles)
	}

	closed, err := currentProcessFDCount()
	if err != nil {
		t.Fatalf("currentProcessFDCount after close: %v", err)
	}
	if closed > opened-probeFiles+2 {
		t.Fatalf("currentProcessFDCount after close=%d, opened=%d (expected handles/FDs to drop after close)", closed, opened)
	}
}

func BenchmarkAuditLifecycle(b *testing.B) {
	store, err := session.NewStore(b.TempDir())
	if err != nil {
		b.Fatalf("NewStore: %v", err)
	}
	ws := b.TempDir()

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "artifact verified",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "Inline artifact invariant", SourceRef: "inline:artifact"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "Spec completeness", Status: "IMPLEMENTED", Evidence: "inline:artifact"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
			}
			return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()
	req := transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Benchmark general artifact lifecycle",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactText:  "# Benchmark Artifact\nVerify fast inline audit lifecycle.\n",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(15),
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		resp, err := svc.StartAudit(ctx, req, "", nil)
		if err != nil {
			b.Fatalf("StartAudit: %v", err)
		}
		if resp.Status != types.JobCompleted || resp.Verdict != types.VerdictPass {
			b.Fatalf("unexpected StartAudit response: %+v", resp)
		}
	}
	b.StopTimer()

	if svc.jobs.ActiveCount() != 0 || svc.locks.Len() != 0 || store.ActiveLockCount() != 0 {
		b.Fatalf("leaked state after benchmark: active=%d locks=%d store=%d",
			svc.jobs.ActiveCount(), svc.locks.Len(), store.ActiveLockCount())
	}
}

type lifecycleQuiescenceSnapshot struct {
	memStats    runtime.MemStats
	goroutines  int
	osThreads   int
	fdCount     int
	fdSupported bool
	lockReclaim int
	jobReclaim  int
}

func captureQuiescenceSnapshot(t *testing.T, svc *Service, stores ...*session.Store) lifecycleQuiescenceSnapshot {
	t.Helper()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		allStoreClean := true
		for _, st := range stores {
			if st != nil && st.ActiveLockCount() != 0 {
				allStoreClean = false
				break
			}
		}
		if svc.jobs.ActiveCount() == 0 && svc.locks.Len() == 0 && svc.jobs.FailedSaveCount() == 0 && allStoreClean {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := svc.locks.Len(); got != 0 {
		t.Fatalf("svc.locks.Len() = %d at quiescence, want 0", got)
	}
	if got := svc.jobs.ActiveCount(); got != 0 {
		t.Fatalf("svc.jobs.ActiveCount() = %d at quiescence, want 0", got)
	}
	if got := svc.jobs.FailedSaveCount(); got != 0 {
		t.Fatalf("svc.jobs.FailedSaveCount() = %d at quiescence, want 0 (<= maxFailedSaves=%d)", got, maxFailedSaves)
	}
	for idx, st := range stores {
		if st != nil && st.ActiveLockCount() != 0 {
			t.Fatalf("store[%d].ActiveLockCount() = %d at quiescence, want 0", idx, st.ActiveLockCount())
		}
	}

	// Allow runtime finalizers/timers brief settle time and force full GC before sampling HeapInuse.
	for i := 0; i < 3; i++ {
		runtime.GC()
		debug.FreeOSMemory()
		time.Sleep(15 * time.Millisecond)
	}
	runtime.GC()

	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	fd, fdErr := currentProcessFDCount()
	fdSupported := true
	if errors.Is(fdErr, errFDCountUnsupported) {
		fdSupported = false
	} else if fdErr != nil {
		t.Fatalf("currentProcessFDCount: %v", fdErr)
	}

	osThreads := 0
	if tp := pprof.Lookup("threadcreate"); tp != nil {
		osThreads = tp.Count()
	}

	return lifecycleQuiescenceSnapshot{
		memStats:    ms,
		goroutines:  runtime.NumGoroutine(),
		osThreads:   osThreads,
		fdCount:     fd,
		fdSupported: fdSupported,
		lockReclaim: svc.locks.ReclaimCount(),
		jobReclaim:  svc.jobs.ReclaimCount(),
	}
}

func TestStress10000AuditLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy stress/scale test in -short mode; covered by linux-full & ci-full")
	}
	sessDir := t.TempDir()
	ws := t.TempDir()

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	store2, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore2: %v", err)
	}

	var barrierMu sync.RWMutex
	var barrierChans []chan struct{}
	var barrierEntered atomic.Int32

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.Round == 1 {
				if idxStart := strings.Index(req.UserPrompt, "[MODE:BARRIER:"); idxStart >= 0 {
					rest := req.UserPrompt[idxStart+len("[MODE:BARRIER:"):]
					if idxEnd := strings.IndexByte(rest, ']'); idxEnd > 0 {
						slot, perr := strconv.Atoi(rest[:idxEnd])
						if perr != nil {
							return engine.RoundOutcome{}, fmt.Errorf("parse barrier slot: %w", perr)
						}
						barrierMu.RLock()
						var ch chan struct{}
						if slot >= 0 && slot < len(barrierChans) {
							ch = barrierChans[slot]
						}
						barrierMu.RUnlock()
						barrierEntered.Add(1)
						if ch != nil {
							select {
							case <-ctx.Done():
								return engine.RoundOutcome{}, ctx.Err()
							case <-ch:
							}
						}
					}
				} else if strings.Contains(req.UserPrompt, "[MODE:CANCEL]") {
					select {
					case <-ctx.Done():
						return engine.RoundOutcome{}, ctx.Err()
					case <-time.After(5 * time.Millisecond):
					}
				} else if strings.Contains(req.UserPrompt, "[MODE:FAIL]") {
					res := &types.RoundResult{
						Verdict:           types.VerdictFail,
						Summary:           "round 1 fail",
						DerivedInvariants: testPassInvariants(),
						Findings: []types.Finding{
							{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline:artifact"},
						},
					}
					return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
				}
			}

			var findings []types.Finding
			if req.Round >= 2 {
				findings = []types.Finding{
					{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline:artifact"},
				}
			}
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "artifact verified",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "Inline artifact invariant", SourceRef: "inline:artifact"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "Spec completeness", Status: "IMPLEMENTED", Evidence: "inline:artifact"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
				Findings:           findings,
			}
			return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	svc2 := New(testConfig(), store2, reg, prompts.NewBuilder(""))
	svc.setCancelWaitTimeout(10 * time.Millisecond)

	const workers = 96
	const pollBudget = 90 * time.Second
	ctx := context.Background()

	awaitStatusTerminal := func(auditID string) (*transport.AuditResponse, error) {
		return awaitStatusTerminalWithBudget(ctx, svc, auditID, pollBudget)
	}
	startAndAwait := func(req transport.StartAuditRequest) (*transport.AuditResponse, error) {
		callCtx, cancel := context.WithTimeout(ctx, pollBudget)
		defer cancel()
		resp, err := svc.StartAudit(callCtx, req, "", nil)
		if err != nil {
			if callCtx.Err() != nil {
				return nil, callCtx.Err()
			}
			return resp, err
		}
		if callCtx.Err() != nil {
			return nil, callCtx.Err()
		}
		if resp == nil || resp.Status != types.JobRunning {
			return resp, nil
		}
		return awaitStatusTerminalWithContext(callCtx, svc, resp.AuditID)
	}
	reverifyAndAwait := func(req transport.ReverifyRequest) (*transport.AuditResponse, error) {
		callCtx, cancel := context.WithTimeout(ctx, pollBudget)
		defer cancel()
		resp, err := svc.Reverify(callCtx, req, nil)
		if err != nil {
			if callCtx.Err() != nil {
				return nil, callCtx.Err()
			}
			return resp, err
		}
		if callCtx.Err() != nil {
			return nil, callCtx.Err()
		}
		if resp == nil || resp.Status != types.JobRunning {
			return resp, nil
		}
		return awaitStatusTerminalWithContext(callCtx, svc, resp.AuditID)
	}

	runParallelN := func(total int, fn func(i int) error) {
		t.Helper()
		var next atomic.Int64
		errCh := make(chan error, total)
		var wg sync.WaitGroup
		numWorkers := workers
		if total < numWorkers {
			numWorkers = total
		}
		for w := 0; w < numWorkers; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					idx := int(next.Add(1) - 1)
					if idx >= total {
						return
					}
					if ferr := fn(idx); ferr != nil {
						errCh <- ferr
						return
					}
				}
			}()
		}
		wg.Wait()
		close(errCh)
		for ferr := range errCh {
			if ferr != nil {
				t.Fatal(ferr)
			}
		}
	}

	// Warmup phase: 50 distinct audits covering StartAudit -> PASS, Reverify, and Cancel
	// so runtime pools/caches and lazy OS DLLs stabilize prior to Burst 1 baseline.
	const warmupCount = 50
	runParallelN(warmupCount, func(i int) error {
		switch {
		case i%5 == 0:
			r1, err := startAndAwait(transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("[MODE:FAIL] warmup-%d", i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# Warmup\nv1\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(45),
			})
			if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
				return fmt.Errorf("warmup fail-round %d: resp=%+v err=%w", i, r1, err)
			}
			r2, err := reverifyAndAwait(transport.ReverifyRequest{
				AuditID:        r1.AuditID,
				AuthorResponse: "fixed",
				ArtifactText:   "# Warmup\nv2\n",
				WaitSeconds:    intPtr(45),
			})
			if err != nil || r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
				return fmt.Errorf("warmup reverify %d: resp=%+v err=%w", i, r2, err)
			}
		case i%5 == 1:
			r1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("[MODE:CANCEL] warmup-%d", i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# Warmup cancel\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(0),
			}, "", nil)
			if err != nil {
				return fmt.Errorf("warmup cancel start %d: %w", i, err)
			}
			if _, cerr := svc.Cancel(r1.AuditID); cerr != nil {
				return fmt.Errorf("warmup cancel %d: %w", i, cerr)
			}
			st, serr := awaitStatusTerminal(r1.AuditID)
			if serr != nil || st.Status == types.JobRunning {
				return fmt.Errorf("warmup cancel status %d: st=%+v err=%w", i, st, serr)
			}
		default:
			r1, err := startAndAwait(transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("warmup-%d", i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# Warmup pass\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(45),
			})
			if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictPass {
				return fmt.Errorf("warmup pass %d: resp=%+v err=%w", i, r1, err)
			}
		}
		return nil
	})
	_ = captureQuiescenceSnapshot(t, svc, store, store2)

	// Identical 5,000-audit burst executor:
	// - 2,550 standard audits (2,499 1-round PASS + 51 2-round FAIL -> Reverify -> PASS)
	// - 1,050 concurrent active audits crossing jobManager.active reclaimThreshold (1024) + KeyedMutex reclaimThreshold (1024)
	// - 350 cancel-loop audits
	// - 1,050 failed-save audits crossing maxFailedSaves (1024) + sweep + recovery + reclaim
	runBurst := func(burstNum int) {
		t.Helper()
		lockReclaimsBefore := svc.locks.ReclaimCount()
		jobReclaimsBefore := svc.jobs.ReclaimCount()

		// 1. 2,550 standard single-round and multi-attempt audits.
		tA := time.Now()
		const standardCount = 2550
		runParallelN(standardCount, func(i int) error {
			if i%50 != 0 {
				r1, err := startAndAwait(transport.StartAuditRequest{
					WorkspacePath: ws,
					Objective:     fmt.Sprintf("burst-%d-std-pass-%d", burstNum, i),
					AuditType:     types.AuditGeneralArtifact,
					ArtifactText:  "# Standard Pass\n",
					CallerFamily:  "google",
					WaitSeconds:   intPtr(45),
				})
				if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictPass {
					return fmt.Errorf("b%d std pass %d: resp=%+v err=%w", burstNum, i, r1, err)
				}
				return nil
			}
			r1, err := startAndAwait(transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("[MODE:FAIL] burst-%d-std-reverify-%d", burstNum, i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# Reverify v1\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(45),
			})
			if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
				return fmt.Errorf("b%d std fail %d: resp=%+v err=%w", burstNum, i, r1, err)
			}
			r2, err := reverifyAndAwait(transport.ReverifyRequest{
				AuditID:        r1.AuditID,
				AuthorResponse: "fixed inline artifact",
				ArtifactText:   "# Reverify v2\n",
				WaitSeconds:    intPtr(45),
			})
			if err != nil || r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
				return fmt.Errorf("b%d std reverify %d: resp=%+v err=%w", burstNum, i, r2, err)
			}
			return nil
		})
		elapsedA := time.Since(tA)

		// 2. 1,050 concurrent active audits crossing jobManager.active reclaimThreshold (1024)
		//    plus KeyedMutex reclaimThreshold (1024) on those distinct audit IDs.
		tB := time.Now()
		const activeBurstCount = 1050
		chans := make([]chan struct{}, activeBurstCount)
		for i := range chans {
			chans[i] = make(chan struct{})
		}
		barrierMu.Lock()
		barrierChans = chans
		barrierMu.Unlock()
		barrierEntered.Store(0)

		activeIDs := make([]string, activeBurstCount)
		runParallelN(activeBurstCount, func(i int) error {
			resp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("[MODE:BARRIER:%d] burst-%d-active-%d", i, burstNum, i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# Concurrent Active\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(0),
			}, "", nil)
			if err != nil {
				return fmt.Errorf("b%d concurrent active StartAudit %d: %w", burstNum, i, err)
			}
			activeIDs[i] = resp.AuditID
			return nil
		})

		waitDeadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(waitDeadline) {
			if int(barrierEntered.Load()) == activeBurstCount && svc.jobs.ActiveCount() == activeBurstCount {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := svc.jobs.ActiveCount(); got < reclaimThreshold {
			for _, ch := range chans {
				close(ch)
			}
			t.Fatalf("burst %d: ActiveCount=%d before barrier release, want >= %d", burstNum, got, reclaimThreshold)
		}

		// Release and await in worker-sized waves to avoid spawning hundreds of blocked disk-sync threads at once.
		for start := 0; start < activeBurstCount; start += workers {
			end := start + workers
			if end > activeBurstCount {
				end = activeBurstCount
			}
			for i := start; i < end; i++ {
				close(chans[i])
			}
			runParallelN(end-start, func(offset int) error {
				id := activeIDs[start+offset]
				st, err := awaitStatusTerminal(id)
				if err != nil || st.Status != types.JobCompleted || st.Verdict != types.VerdictPass {
					return fmt.Errorf("b%d active GetStatus(%s): st=%+v err=%w", burstNum, id, st, err)
				}
				return nil
			})
		}

		barrierMu.Lock()
		barrierChans = nil
		barrierMu.Unlock()

		if got := svc.jobs.ActiveCount(); got != 0 {
			t.Fatalf("burst %d: ActiveCount=%d after active wave drain, want 0", burstNum, got)
		}
		if got := svc.jobs.ReclaimCount(); got <= jobReclaimsBefore {
			t.Fatalf("burst %d: jobManager.ReclaimCount()=%d did not increase above %d after active peak drain", burstNum, got, jobReclaimsBefore)
		}

		// Hold 1,050 distinct audit locks concurrently across worker goroutines, then release to trigger KeyedMutex reclamation.
		const lockPeakCount = 1050
		var lockHoldWG sync.WaitGroup
		lockHoldWG.Add(workers)
		releaseLocks := make(chan struct{})
		for w := 0; w < workers; w++ {
			workerIdx := w
			go func() {
				var unlocks []func()
				for i := workerIdx; i < lockPeakCount; i += workers {
					unlocks = append(unlocks, svc.locks.Lock(activeIDs[i]))
				}
				lockHoldWG.Done()
				<-releaseLocks
				for _, u := range unlocks {
					u()
				}
			}()
		}
		lockHoldWG.Wait()
		if got := svc.locks.Len(); got != lockPeakCount {
			close(releaseLocks)
			t.Fatalf("burst %d: svc.locks.Len()=%d while holding peak, want %d", burstNum, got, lockPeakCount)
		}
		close(releaseLocks)

		lockDrainDeadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(lockDrainDeadline) {
			if svc.locks.Len() == 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := svc.locks.Len(); got != 0 {
			t.Fatalf("burst %d: svc.locks.Len()=%d after release, want 0", burstNum, got)
		}
		if got := svc.locks.ReclaimCount(); got <= lockReclaimsBefore {
			t.Fatalf("burst %d: svc.locks.ReclaimCount()=%d did not increase above %d", burstNum, got, lockReclaimsBefore)
		}
		elapsedB := time.Since(tB)

		// 3. 350 cancel-loop audits (including repeated Cancel calls).
		tC := time.Now()
		const cancelCount = 350
		runParallelN(cancelCount, func(i int) error {
			r1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("[MODE:CANCEL] burst-%d-cancel-%d", burstNum, i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# Cancel Loop\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(0),
			}, "", nil)
			if err != nil {
				return fmt.Errorf("b%d cancel StartAudit %d: %w", burstNum, i, err)
			}
			if _, cerr := svc.Cancel(r1.AuditID); cerr != nil {
				return fmt.Errorf("b%d cancel %d: %w", burstNum, i, cerr)
			}
			if i%5 == 0 {
				if _, cerr := svc.Cancel(r1.AuditID); cerr != nil {
					return fmt.Errorf("b%d repeat cancel %d: %w", burstNum, i, cerr)
				}
			}
			st, serr := awaitStatusTerminal(r1.AuditID)
			if serr != nil || st.Status == types.JobRunning {
				return fmt.Errorf("b%d cancel GetStatus %d: st=%+v err=%w", burstNum, i, st, serr)
			}
			return nil
		})
		elapsedC := time.Since(tC)

		// 4. 1,050 failed-save sweep + recovery audits crossing maxFailedSaves (1024) and reclaimThreshold (1024).
		tD := time.Now()
		const failedBatchCount = 1050
		const preSweepFailCount = maxFailedSaves // 1024
		failChans := make([]chan struct{}, preSweepFailCount+1)
		for i := range failChans {
			failChans[i] = make(chan struct{})
		}
		barrierMu.Lock()
		barrierChans = failChans
		barrierMu.Unlock()
		barrierEntered.Store(0)

		failIDs := make([]string, failedBatchCount)
		runParallelN(preSweepFailCount, func(i int) error {
			r1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("[MODE:BARRIER:%d] burst-%d-savefail-%d", i, burstNum, i),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# SaveFail v1\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(0),
			}, "", nil)
			if err != nil {
				return fmt.Errorf("b%d savefail StartAudit %d: %w", burstNum, i, err)
			}
			failIDs[i] = r1.AuditID
			return nil
		})

		failWaitDeadline := time.Now().Add(45 * time.Second)
		for time.Now().Before(failWaitDeadline) {
			if int(barrierEntered.Load()) == preSweepFailCount && svc.jobs.ActiveCount() == preSweepFailCount {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if got := svc.jobs.ActiveCount(); got != preSweepFailCount {
			for _, ch := range failChans {
				close(ch)
			}
			t.Fatalf("burst %d: ActiveCount=%d before save-block, want %d", burstNum, got, preSweepFailCount)
		}

		// Block terminal round persistence across all 1,024 live audits.
		var unblocks []func()
		if runtime.GOOS == "windows" {
			unblocks = make([]func(), 0, preSweepFailCount)
			for i := 0; i < preSweepFailCount; i++ {
				unblocks = append(unblocks, blockSessionSaveForTest(t, sessDir, store.SessionPath(failIDs[i])))
			}
		} else {
			unblocks = append(unblocks, blockSessionSaveForTest(t, sessDir, ""))
		}

		// Release and await in worker waves; GetStatus surfaces the recorded persistence error.
		for start := 0; start < preSweepFailCount; start += workers {
			end := start + workers
			if end > preSweepFailCount {
				end = preSweepFailCount
			}
			for i := start; i < end; i++ {
				close(failChans[i])
			}
			runParallelN(end-start, func(offset int) error {
				id := failIDs[start+offset]
				st, serr := awaitStatusTerminal(id)
				if serr == nil || errors.Is(serr, context.DeadlineExceeded) || !strings.Contains(serr.Error(), "persist audit") {
					return fmt.Errorf("b%d savefail GetStatus(%s) did not surface persistence error while save blocked: st=%+v err=%v", burstNum, id, st, serr)
				}
				return nil
			})
		}
		for _, ub := range unblocks {
			ub()
		}

		if got := svc.jobs.FailedSaveCount(); got != preSweepFailCount {
			close(failChans[preSweepFailCount])
			t.Fatalf("burst %d: FailedSaveCount()=%d before sweep, want %d", burstNum, got, preSweepFailCount)
		}

		// Recover all 1,024 sessions on disk through an independent Service sharing sessDir so their on-disk
		// state becomes JobCancelled while svc.jobs.failedSaves still retains all 1,024 entries until sweep.
		runParallelN(preSweepFailCount, func(i int) error {
			resp, cerr := svc2.Cancel(failIDs[i])
			if cerr != nil {
				return fmt.Errorf("b%d svc2.Cancel(%s): %w", burstNum, failIDs[i], cerr)
			}
			if resp.Status != types.JobCancelled {
				return fmt.Errorf("b%d svc2.Cancel(%s) status=%s, want cancelled", burstNum, failIDs[i], resp.Status)
			}
			return nil
		})

		// Trigger the 1,025th failed save via StartAudit -> blocked post-round save to fire sweepFailedSaves.
		barrierEntered.Store(0)
		trigStart, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     fmt.Sprintf("[MODE:BARRIER:%d] burst-%d-savefail-trigger", preSweepFailCount, burstNum),
			AuditType:     types.AuditGeneralArtifact,
			ArtifactText:  "# SaveFail trigger\n",
			CallerFamily:  "google",
			WaitSeconds:   intPtr(0),
		}, "", nil)
		if err != nil {
			close(failChans[preSweepFailCount])
			t.Fatalf("burst %d: trigger StartAudit: %v", burstNum, err)
		}
		failIDs[preSweepFailCount] = trigStart.AuditID
		trigDeadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(trigDeadline) && barrierEntered.Load() < 1 {
			time.Sleep(2 * time.Millisecond)
		}
		unblockTrigger := blockSessionSaveForTest(t, sessDir, store.SessionPath(trigStart.AuditID))
		close(failChans[preSweepFailCount])
		_, trigErr := awaitStatusTerminal(trigStart.AuditID)
		unblockTrigger()

		barrierMu.Lock()
		barrierChans = nil
		barrierMu.Unlock()

		if trigErr == nil || errors.Is(trigErr, context.DeadlineExceeded) || !strings.Contains(trigErr.Error(), "persist audit") {
			t.Fatalf("burst %d: trigger GetStatus(%s) did not surface persistence error while save blocked: err=%v", burstNum, trigStart.AuditID, trigErr)
		}
		if got := svc.jobs.FailedSaveCount(); got != 1 {
			t.Fatalf("burst %d: FailedSaveCount() after cap sweep = %d, want 1 (only triggerID)", burstNum, got)
		}

		// Recover the final trigger entry cleanly via Reverify and assert FailedSaveCount drains to 0 & reclaims.
		jobReclaimsBeforeFinal := svc.jobs.ReclaimCount()
		recResp, err := reverifyAndAwait(transport.ReverifyRequest{
			AuditID:        trigStart.AuditID,
			AuthorResponse: "recover trigger after save resumes",
			ArtifactText:   "# SaveFail v2\n",
			WaitSeconds:    intPtr(45),
		})
		if err != nil || recResp.Status != types.JobCompleted || recResp.Verdict != types.VerdictPass {
			t.Fatalf("burst %d: trigger recovery failed: resp=%+v err=%v", burstNum, recResp, err)
		}
		if got := svc.jobs.FailedSaveCount(); got != 0 {
			t.Fatalf("burst %d: FailedSaveCount() after trigger recovery = %d, want 0", burstNum, got)
		}
		if got := svc.jobs.ReclaimCount(); got <= jobReclaimsBeforeFinal {
			t.Fatalf("burst %d: jobManager.ReclaimCount()=%d did not increment after failedSaves drained to 0 (prev=%d)", burstNum, got, jobReclaimsBeforeFinal)
		}

		// Complete remaining 25 audits in the 1,050 batch via normal StartAudit -> PASS.
		remStart := preSweepFailCount + 1
		remCount := failedBatchCount - remStart
		runParallelN(remCount, func(offset int) error {
			r1, err := startAndAwait(transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("burst-%d-savefail-rem-%d", burstNum, offset),
				AuditType:     types.AuditGeneralArtifact,
				ArtifactText:  "# SaveFail clean\n",
				CallerFamily:  "google",
				WaitSeconds:   intPtr(45),
			})
			if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictPass {
				return fmt.Errorf("b%d remaining %d: resp=%+v err=%w", burstNum, offset, r1, err)
			}
			return nil
		})
		elapsedD := time.Since(tD)
		t.Logf("Burst %d breakdown: std(2550)=%s active(1050)=%s cancel(350)=%s savefail(1050)=%s",
			burstNum, elapsedA, elapsedB, elapsedC, elapsedD)
	}

	b1Start := time.Now()
	runBurst(1)
	b1Elapsed := time.Since(b1Start)
	snap1 := captureQuiescenceSnapshot(t, svc, store, store2)

	if snap1.lockReclaim == 0 {
		t.Fatalf("after Burst 1: svc.locks.ReclaimCount() = 0, want > 0")
	}
	if snap1.jobReclaim == 0 {
		t.Fatalf("after Burst 1: svc.jobs.ReclaimCount() = 0, want > 0")
	}

	b2Start := time.Now()
	runBurst(2)
	b2Elapsed := time.Since(b2Start)
	snap2 := captureQuiescenceSnapshot(t, svc, store, store2)

	// Settle briefly (up to 1s) if runtime timers/finalizers are still winding down.
	settleDeadline := time.Now().Add(1 * time.Second)
	for snap2.goroutines-snap1.goroutines > 2 && time.Now().Before(settleDeadline) {
		runtime.GC()
		time.Sleep(25 * time.Millisecond)
		snap2.goroutines = runtime.NumGoroutine()
	}

	var heapDelta uint64
	if snap2.memStats.HeapInuse > snap1.memStats.HeapInuse {
		heapDelta = snap2.memStats.HeapInuse - snap1.memStats.HeapInuse
	}
	pctBound := snap1.memStats.HeapInuse * 15 / 100
	maxHeapDelta := uint64(8 << 20)
	if pctBound > maxHeapDelta {
		maxHeapDelta = pctBound
	}

	goroutineDelta := snap2.goroutines - snap1.goroutines
	fdDelta := snap2.fdCount - snap1.fdCount
	threadDelta := snap2.osThreads - snap1.osThreads
	if threadDelta < 0 {
		threadDelta = 0
	}
	maxFDDelta := 16
	if runtime.GOOS == "windows" {
		// On Windows, GetProcessHandleCount counts all kernel handles including permanent
		// Go runtime OS thread handles (thread + waitsema + resumesema + highResTimer, and
		// additional per-thread sync handles under -race — up to 6 kernel handles per M,
		// never destroyed by the Go runtime) created during I/O bursts. Bound total handle
		// growth by 16 + 6*threadDelta while also strictly verifying zero open file handles
		// remain in sessDir and ws via os.RemoveAll below.
		maxFDDelta += 6 * threadDelta
	}

	t.Logf("Burst 1 (5,000 audits): elapsed=%s HeapInuse=%d B (%.2f MiB) HeapAlloc=%d B goroutines=%d osThreads=%d fd=%d (supported=%v) lockReclaim=%d jobReclaim=%d",
		b1Elapsed, snap1.memStats.HeapInuse, float64(snap1.memStats.HeapInuse)/(1024*1024),
		snap1.memStats.HeapAlloc, snap1.goroutines, snap1.osThreads, snap1.fdCount, snap1.fdSupported, snap1.lockReclaim, snap1.jobReclaim)
	t.Logf("Burst 2 (5,000 audits): elapsed=%s HeapInuse=%d B (%.2f MiB) HeapAlloc=%d B goroutines=%d osThreads=%d fd=%d (supported=%v) lockReclaim=%d jobReclaim=%d",
		b2Elapsed, snap2.memStats.HeapInuse, float64(snap2.memStats.HeapInuse)/(1024*1024),
		snap2.memStats.HeapAlloc, snap2.goroutines, snap2.osThreads, snap2.fdCount, snap2.fdSupported, snap2.lockReclaim, snap2.jobReclaim)
	t.Logf("Burst1->Burst2 deltas (10,000 total audits): heapDelta=%d B (%.2f MiB, maxAllowed=%d B) goroutineDelta=%d threadDelta=%d fdDelta=%d (maxAllowed=%d)",
		heapDelta, float64(heapDelta)/(1024*1024), maxHeapDelta, goroutineDelta, threadDelta, fdDelta, maxFDDelta)

	if snap2.lockReclaim <= snap1.lockReclaim {
		t.Fatalf("after Burst 2: svc.locks.ReclaimCount()=%d did not exceed Burst 1 count=%d", snap2.lockReclaim, snap1.lockReclaim)
	}
	if snap2.jobReclaim <= snap1.jobReclaim {
		t.Fatalf("after Burst 2: svc.jobs.ReclaimCount()=%d did not exceed Burst 1 count=%d", snap2.jobReclaim, snap1.jobReclaim)
	}
	if heapDelta > maxHeapDelta {
		t.Fatalf("post-GC HeapInuse growth from Burst 1 (%d B) to Burst 2 (%d B) exceeded bound: delta=%d B > max(%d B)",
			snap1.memStats.HeapInuse, snap2.memStats.HeapInuse, heapDelta, maxHeapDelta)
	}
	if goroutineDelta > 2 {
		t.Fatalf("post-quiescence goroutine growth from Burst 1 (%d) to Burst 2 (%d) exceeded bound: delta=%d > 2",
			snap1.goroutines, snap2.goroutines, goroutineDelta)
	}
	if snap1.fdSupported && snap2.fdSupported && fdDelta > maxFDDelta {
		t.Fatalf("native OS handle/FD growth from Burst 1 (%d) to Burst 2 (%d) exceeded bound: delta=%d > %d (threadDelta=%d)",
			snap1.fdCount, snap2.fdCount, fdDelta, maxFDDelta, threadDelta)
	}
	// Strictly prove zero open file handles remain in sessDir (on Windows NTFS any single
	// leaked file handle causes os.RemoveAll to fail with sharing violation / access denied).
	if err := os.RemoveAll(sessDir); err != nil {
		t.Fatalf("leaked open file handle prevented cleaning sessDir after 10,000 audits: %v", err)
	}
}

func awaitStatusTerminalWithBudget(ctx context.Context, svc *Service, auditID string, budget time.Duration) (*transport.AuditResponse, error) {
	pollCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	return awaitStatusTerminalWithContext(pollCtx, svc, auditID)
}

func awaitStatusTerminalWithContext(pollCtx context.Context, svc *Service, auditID string) (*transport.AuditResponse, error) {
	deadline, hasDeadline := pollCtx.Deadline()
	for {
		if err := pollCtx.Err(); err != nil {
			return nil, err
		}
		waitSec := 45
		if hasDeadline {
			remaining := time.Until(deadline)
			if remaining <= 0 {
				return nil, context.DeadlineExceeded
			}
			waitSec = int(remaining / time.Second)
			if remaining%time.Second != 0 {
				waitSec++
			}
			if waitSec < 1 {
				waitSec = 1
			}
			if waitSec > 45 {
				waitSec = 45
			}
		}
		resp, err := svc.GetStatus(pollCtx, auditID, waitSec, nil)
		if err != nil {
			if pollCtx.Err() != nil {
				return nil, pollCtx.Err()
			}
			return resp, err
		}
		if pollCtx.Err() != nil {
			return nil, pollCtx.Err()
		}
		if resp == nil || resp.Status != types.JobRunning {
			return resp, nil
		}
	}
}

func TestAwaitStatusTerminalWithBudgetStopsAtSharedDeadline(t *testing.T) {
	ws := t.TempDir()
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	entered := make(chan struct{})
	release := make(chan struct{})
	var releaseOnce sync.Once
	defer releaseOnce.Do(func() { close(release) })

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			select {
			case <-entered:
			default:
				close(entered)
			}
			select {
			case <-release:
			case <-ctx.Done():
				return engine.RoundOutcome{}, ctx.Err()
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            "released after gate",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "gate", Status: "IMPLEMENTED", Evidence: "inline:artifact"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
			}
			return fakeValidatedOutcome(req, res, nil, nil, nil, nil)
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	ctx := context.Background()
	startResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "shared deadline poll test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactText:  "# Gate\n",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	select {
	case <-entered:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for fake engine to enter gate")
	}

	const shortBudget = 150 * time.Millisecond
	pollStart := time.Now()
	resp, pollErr := awaitStatusTerminalWithBudget(ctx, svc, startResp.AuditID, shortBudget)
	elapsed := time.Since(pollStart)
	if !errors.Is(pollErr, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded at shared deadline, got resp=%+v err=%v", resp, pollErr)
	}
	if resp != nil {
		t.Fatalf("expected nil resp after deadline expiry, got %+v", resp)
	}
	if elapsed >= 2*time.Second {
		t.Fatalf("awaitStatusTerminalWithBudget exceeded shared budget %s too far: elapsed=%s", shortBudget, elapsed)
	}

	// Releasing the gate allows a subsequent poll with sufficient budget to observe completion cleanly.
	releaseOnce.Do(func() { close(release) })
	doneResp, doneErr := awaitStatusTerminalWithBudget(ctx, svc, startResp.AuditID, 5*time.Second)
	if doneErr != nil || doneResp == nil || doneResp.Status != types.JobCompleted || doneResp.Verdict != types.VerdictPass {
		t.Fatalf("expected completed PASS after releasing gate, got resp=%+v err=%v", doneResp, doneErr)
	}
}
