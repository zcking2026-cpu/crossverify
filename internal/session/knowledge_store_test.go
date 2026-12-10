package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

func testWorkspaceHash(seed string) string {
	sum := sha256.Sum256([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func makeTestKnowledgeGraph(wsHash, wsPath string, filePath string) *types.ProjectKnowledgeGraph {
	return &types.ProjectKnowledgeGraph{
		WorkspaceHash:            wsHash,
		WorkspacePath:            wsPath,
		DenyPolicyDigest:         "deny_v1",
		Complete:                 true,
		AuthoritativeEnumeration: true,
		SourceSnapshotDigest:     "snap_1",
		Files: map[string]types.KnowledgeFileState{
			filePath: {
				Path:                  filePath,
				Language:              "go",
				ExtractorKind:         "go_ast",
				Size:                  128,
				ContentDigestVerified: true,
				IndexedAt:             time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
			},
		},
		Nodes: map[string]types.KnowledgeNode{
			"file:" + filePath: {
				ID:          "file:" + filePath,
				Kind:        types.NodeFile,
				Name:        filepath.Base(filePath),
				Path:        filePath,
				SourcePaths: []string{filePath},
				Metadata:    map[string]string{"pkg": "session"},
			},
		},
		Edges: []types.KnowledgeEdge{
			{
				ID:          "edge:1",
				Kind:        types.EdgeDefines,
				FromID:      "file:" + filePath,
				ToID:        "fn:Foo",
				SourcePaths: []string{filePath},
				Confidence:  1.0,
				Metadata:    map[string]string{"origin": "ast"},
			},
		},
		Warnings: []string{"warn-1"},
		SyncedAt: time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
	}
}

func assertNoLockFilesUnder(t *testing.T, root string) {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if strings.HasSuffix(d.Name(), ".lock") {
			found = append(found, p)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("WalkDir(%s): %v", root, err)
	}
	if len(found) != 0 {
		t.Fatalf("expected ZERO .lock files under %s, found: %v", root, found)
	}
}

func TestKnowledgeStoreValidationNilAndLazyNoArtifacts(t *testing.T) {
	t.Parallel()
	validHash := testWorkspaceHash("ws-valid")
	for _, bad := range []string{
		"",
		"short",
		strings.Repeat("a", 63),
		strings.Repeat("a", 65),
		strings.ToUpper(validHash),
		strings.Repeat("g", 64),
		"../" + strings.Repeat("a", 61),
		strings.Repeat("a", 30) + "/../" + strings.Repeat("a", 30),
		strings.Repeat("a", 63) + " ",
		strings.Repeat("a", 63) + "\x00",
	} {
		if err := ValidateWorkspaceHash(bad); err == nil {
			t.Fatalf("ValidateWorkspaceHash(%q) = nil, want error", bad)
		}
	}
	if err := ValidateWorkspaceHash(validHash); err != nil {
		t.Fatalf("ValidateWorkspaceHash(valid) unexpected error: %v", err)
	}

	// Nil and zero-value safety.
	if got := (*KnowledgeStore)(nil).ActiveLockCount(); got != 0 {
		t.Fatalf("(*KnowledgeStore)(nil).ActiveLockCount() = %d, want 0", got)
	}
	if got := (*Store)(nil).SessionsDir(); got != "" {
		t.Fatalf("(*Store)(nil).SessionsDir() = %q, want empty", got)
	}
	for name, err := range map[string]error{
		"nil Load":  func() error { _, e := (*KnowledgeStore)(nil).Load(validHash); return e }(),
		"zero Load": func() error { _, e := (&KnowledgeStore{}).Load(validHash); return e }(),
		"nil Path":  func() error { _, e := (*KnowledgeStore)(nil).Path(validHash); return e }(),
		"nil CommitGraphCAS": func() error {
			_, e := (*KnowledgeStore)(nil).CommitGraphCAS(validHash, "/ws", 0, makeTestKnowledgeGraph(validHash, "/ws", "a.go"))
			return e
		}(),
		"nil InvalidateGraph": func() error { _, e := (*KnowledgeStore)(nil).InvalidateGraph(validHash, "/ws", nil, nil); return e }(),
		"nil ReserveBudget": func() error {
			_, _, e := (*KnowledgeStore)(nil).ReserveBudget(validHash, "/ws", 1, false, types.CostEntry{ReservedUSD: 0.1})
			return e
		}(),
		"nil SettleBudget": func() error {
			_, _, e := (*KnowledgeStore)(nil).SettleBudget(validHash, "res_1", 0.1, true, false)
			return e
		}(),
		"nil MarkUncertainBudget": func() error { _, e := (*KnowledgeStore)(nil).MarkUncertainBudget(validHash, "res_1"); return e }(),
		"nil ReleaseBudget":       func() error { _, e := (*KnowledgeStore)(nil).ReleaseBudget(validHash, "res_1"); return e }(),
		"nil BudgetSnapshot":      func() error { _, e := (*KnowledgeStore)(nil).BudgetSnapshot(validHash); return e }(),
	} {
		if err == nil || !strings.Contains(err.Error(), "knowledge store is not initialized") {
			t.Fatalf("%s error = %v, want initialized error", name, err)
		}
	}

	// Lazy construction & absent reads must create ZERO directories or files on disk.
	root := t.TempDir()
	sessionsDir := filepath.Join(root, "lazy_sessions")
	ks := NewKnowledgeStore(sessionsDir)
	lazyStore := NewStoreLazy(sessionsDir)
	cs := NewCollabStore(sessionsDir)

	if lazyStore.SessionsDir() != sessionsDir {
		t.Fatalf("SessionsDir() = %q, want %q", lazyStore.SessionsDir(), sessionsDir)
	}

	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("constructors must not create sessionsDir, stat err=%v", err)
	}

	gotPath, err := ks.Path(validHash)
	if err != nil {
		t.Fatalf("ks.Path: %v", err)
	}
	wantPath := filepath.Join(sessionsDir, "knowledge", validHash+".json")
	if gotPath != wantPath {
		t.Fatalf("ks.Path = %q, want %q", gotPath, wantPath)
	}

	if rec, err := ks.Load(validHash); !errors.Is(err, os.ErrNotExist) || rec != nil {
		t.Fatalf("ks.Load(absent) = (%+v, %v), want (nil, os.ErrNotExist)", rec, err)
	}
	if snap, err := ks.BudgetSnapshot(validHash); err != nil || snap.BudgetUSD != 0 || len(snap.Entries) != 0 {
		t.Fatalf("ks.BudgetSnapshot(absent) = (%+v, %v), want zero nil", snap, err)
	}
	if _, _, err := ks.SettleBudget(validHash, "res_missing", 0.25, true, false); !errors.Is(err, ErrBudgetReservationNotFound) {
		t.Fatalf("ks.SettleBudget(absent) err = %v, want ErrBudgetReservationNotFound", err)
	}
	if snap, err := ks.MarkUncertainBudget(validHash, "res_missing"); err != nil || snap.UncertainUSD != 0 {
		t.Fatalf("ks.MarkUncertainBudget(absent) = (%+v, %v), want zero nil", snap, err)
	}
	if snap, err := ks.ReleaseBudget(validHash, "res_missing"); err != nil || snap.ReservedUSD != 0 {
		t.Fatalf("ks.ReleaseBudget(absent) = (%+v, %v), want zero nil", snap, err)
	}
	if _, err := ks.CommitGraphCAS(validHash, "/ws", 2, makeTestKnowledgeGraph(validHash, "/ws", "a.go")); !errors.Is(err, ErrKnowledgeGenerationMismatch) {
		t.Fatalf("ks.CommitGraphCAS(absent, gen=2) err = %v, want ErrKnowledgeGenerationMismatch", err)
	}

	if ids, err := lazyStore.ListAuditIDsArtifactFree(); err != nil || ids != nil {
		t.Fatalf("lazyStore.ListAuditIDsArtifactFree(absent) = (%v, %v), want (nil, nil)", ids, err)
	}
	if sess, err := lazyStore.LoadArtifactFree("aud_absent"); !errors.Is(err, os.ErrNotExist) || sess != nil {
		t.Fatalf("lazyStore.LoadArtifactFree(absent) = (%+v, %v), want (nil, os.ErrNotExist)", sess, err)
	}
	if sess, err := lazyStore.Load("aud_absent"); !errors.Is(err, os.ErrNotExist) || sess != nil {
		t.Fatalf("lazyStore.Load(absent) = (%+v, %v), want (nil, os.ErrNotExist)", sess, err)
	}
	if lazyStore.SessionExists("aud_absent") {
		t.Fatalf("lazyStore.SessionExists(absent) = true, want false")
	}
	if st, err := cs.LoadArtifactFree("aud_absent"); !errors.Is(err, os.ErrNotExist) || st != nil {
		t.Fatalf("cs.LoadArtifactFree(absent) = (%+v, %v), want (nil, os.ErrNotExist)", st, err)
	}

	if _, err := os.Stat(sessionsDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("absent reads created sessionsDir unexpectedly: stat err=%v", err)
	}
	if ks.ActiveLockCount() != 0 || lazyStore.ActiveLockCount() != 0 || cs.ActiveLockCount() != 0 {
		t.Fatalf("non-zero ActiveLockCount after absent ops: ks=%d store=%d cs=%d",
			ks.ActiveLockCount(), lazyStore.ActiveLockCount(), cs.ActiveLockCount())
	}

	// Verify NewStoreLazy creates sessionsDir lazily on Save and reads back cleanly.
	if err := lazyStore.Save(&persistence.Session{
		AuditID:       "aud_lazy_write",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("lazyStore.Save: %v", err)
	}
	loaded, err := lazyStore.Load("aud_lazy_write")
	if err != nil || loaded.AuditID != "aud_lazy_write" {
		t.Fatalf("lazyStore.Load after Save = (%+v, %v)", loaded, err)
	}
}

func TestKnowledgeStoreCommitGraphCASDeepCloneAndSchemaFailClosed(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ks := NewKnowledgeStore(sessionsDir)
	t0 := time.Date(2026, 12, 5, 11, 0, 0, 0, time.UTC)
	now := t0
	ks.now = func() time.Time { return now }

	wsHash := testWorkspaceHash("repo-alpha")
	wsPath := "/repo/alpha"

	// Reject nil graph and workspace_hash mismatch in graph payload.
	if _, err := ks.CommitGraphCAS(wsHash, wsPath, 0, nil); err == nil {
		t.Fatalf("CommitGraphCAS(nil graph) expected error")
	}
	badGraph := makeTestKnowledgeGraph(testWorkspaceHash("other"), wsPath, "a.go")
	if _, err := ks.CommitGraphCAS(wsHash, wsPath, 0, badGraph); err == nil {
		t.Fatalf("CommitGraphCAS(mismatched graph.WorkspaceHash) expected error")
	}

	// Gen 0 -> 1.
	g1 := makeTestKnowledgeGraph(wsHash, wsPath, "pkg/a.go")
	rec1, err := ks.CommitGraphCAS(wsHash, wsPath, 0, g1)
	if err != nil {
		t.Fatalf("CommitGraphCAS(0->1): %v", err)
	}
	if rec1.KnowledgeSchemaVersion != persistence.CurrentKnowledgeSchemaVersion ||
		rec1.WorkspaceHash != wsHash ||
		rec1.WorkspacePath != wsPath ||
		rec1.Generation != 1 ||
		rec1.Graph == nil || rec1.Graph.Generation != 1 ||
		!rec1.CreatedAt.Equal(t0) || !rec1.UpdatedAt.Equal(t0) {
		t.Fatalf("unexpected rec1: %+v", rec1)
	}

	// Mutating input graph and returned record must NOT affect persisted record.
	g1.Warnings[0] = "tampered-input"
	g1.Nodes["file:pkg/a.go"].SourcePaths[0] = "tampered-path"
	g1.Nodes["file:pkg/a.go"].Metadata["pkg"] = "tampered-meta"
	rec1.Graph.Warnings[0] = "tampered-returned"
	rec1.Graph.Edges[0].Metadata["origin"] = "tampered-edge"

	loaded1, err := ks.Load(wsHash)
	if err != nil {
		t.Fatalf("Load after 0->1: %v", err)
	}
	if loaded1.Graph.Warnings[0] != "warn-1" ||
		loaded1.Graph.Nodes["file:pkg/a.go"].SourcePaths[0] != "pkg/a.go" ||
		loaded1.Graph.Nodes["file:pkg/a.go"].Metadata["pkg"] != "session" ||
		loaded1.Graph.Edges[0].Metadata["origin"] != "ast" {
		t.Fatalf("deep-clone isolation broken: %+v", loaded1.Graph)
	}

	// Stale expectedGeneration (0) fails with ErrKnowledgeGenerationMismatch.
	now = t0.Add(time.Minute)
	gStale := makeTestKnowledgeGraph(wsHash, wsPath, "pkg/stale.go")
	if _, err := ks.CommitGraphCAS(wsHash, wsPath, 0, gStale); !errors.Is(err, ErrKnowledgeGenerationMismatch) {
		t.Fatalf("stale CommitGraphCAS(0) err = %v, want ErrKnowledgeGenerationMismatch", err)
	}

	// Gen 1 -> 2 preserves CreatedAt and advances UpdatedAt.
	g2 := makeTestKnowledgeGraph(wsHash, wsPath, "pkg/b.go")
	rec2, err := ks.CommitGraphCAS(wsHash, wsPath, 1, g2)
	if err != nil {
		t.Fatalf("CommitGraphCAS(1->2): %v", err)
	}
	if rec2.Generation != 2 || rec2.Graph.Generation != 2 ||
		!rec2.CreatedAt.Equal(t0) || !rec2.UpdatedAt.Equal(now) {
		t.Fatalf("unexpected rec2: %+v", rec2)
	}
	if _, ok := rec2.Graph.Files["pkg/b.go"]; !ok {
		t.Fatalf("rec2 missing pkg/b.go: %+v", rec2.Graph.Files)
	}

	// Schema version and workspace_hash mismatch on disk fail closed.
	badSchemaHash := testWorkspaceHash("bad-schema")
	badSchemaPath, _ := ks.Path(badSchemaHash)
	if err := os.WriteFile(badSchemaPath, []byte(fmt.Sprintf(`{"knowledge_schema_version":2,"workspace_hash":%q,"generation":1}`, badSchemaHash)), 0o600); err != nil {
		t.Fatalf("write bad schema fixture: %v", err)
	}
	if _, err := ks.Load(badSchemaHash); err == nil || !strings.Contains(err.Error(), "unsupported knowledge_schema_version") {
		t.Fatalf("Load(bad schema) err = %v, want unsupported knowledge_schema_version", err)
	}

	mismatchHash := testWorkspaceHash("hash-mismatch")
	mismatchPath, _ := ks.Path(mismatchHash)
	if err := os.WriteFile(mismatchPath, []byte(fmt.Sprintf(`{"knowledge_schema_version":1,"workspace_hash":%q,"generation":1}`, wsHash)), 0o600); err != nil {
		t.Fatalf("write mismatch hash fixture: %v", err)
	}
	if _, err := ks.Load(mismatchHash); err == nil || !strings.Contains(err.Error(), "workspace_hash mismatch") {
		t.Fatalf("Load(hash mismatch) err = %v, want workspace_hash mismatch", err)
	}
	if ks.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", ks.ActiveLockCount())
	}
}

func TestKnowledgeStoreCommitGraphCASConcurrentTwoInstances(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	// Two separate KnowledgeStore instances share the same sessionsDir (distinct in-process mutexes,
	// so cross-instance serialization exercises the OS file lock + CAS together).
	ks1 := NewKnowledgeStore(sessionsDir)
	ks2 := NewKnowledgeStore(sessionsDir)
	wsHash := testWorkspaceHash("repo-concurrent")
	wsPath := "/repo/concurrent"

	// Wave 1: 12 goroutines racing on expectedGeneration=0 across ks1 and ks2.
	const racers = 12
	start := make(chan struct{})
	errs := make(chan error, racers)
	var wg sync.WaitGroup
	for i := 0; i < racers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			store := ks1
			if id%2 == 1 {
				store = ks2
			}
			<-start
			_, cerr := store.CommitGraphCAS(wsHash, wsPath, 0, makeTestKnowledgeGraph(wsHash, wsPath, fmt.Sprintf("racer_%02d.go", id)))
			errs <- cerr
		}(i)
	}
	close(start)
	wg.Wait()
	close(errs)

	var okCount, mismatchCount int
	for cerr := range errs {
		switch {
		case cerr == nil:
			okCount++
		case errors.Is(cerr, ErrKnowledgeGenerationMismatch):
			mismatchCount++
		default:
			t.Fatalf("unexpected concurrent CommitGraphCAS(0) error: %v", cerr)
		}
	}
	if okCount != 1 || mismatchCount != racers-1 {
		t.Fatalf("Wave 1 CAS: ok=%d mismatch=%d, want 1 and %d", okCount, mismatchCount, racers-1)
	}

	// Wave 2: 8 workers across ks1 & ks2 each perform 3 CAS commits using Load+retry while readers poll Load.
	const workers = 8
	const commitsPerWorker = 3
	doneWriters := make(chan struct{})
	readerErrs := make(chan error, 4)
	var readerWG sync.WaitGroup
	for r := 0; r < 4; r++ {
		readerWG.Add(1)
		go func(rid int) {
			defer readerWG.Done()
			store := ks1
			if rid%2 == 1 {
				store = ks2
			}
			var prevGen int64
			for {
				select {
				case <-doneWriters:
					return
				default:
				}
				rec, err := store.Load(wsHash)
				if err != nil {
					readerErrs <- fmt.Errorf("concurrent Load: %w", err)
					return
				}
				if rec.Generation < prevGen {
					readerErrs <- fmt.Errorf("generation regressed: %d -> %d", prevGen, rec.Generation)
					return
				}
				prevGen = rec.Generation
			}
		}(r)
	}

	writerErrs := make(chan error, workers)
	var writerWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		writerWG.Add(1)
		go func(wid int) {
			defer writerWG.Done()
			store := ks1
			if wid%2 == 1 {
				store = ks2
			}
			for iter := 0; iter < commitsPerWorker; iter++ {
				committed := false
				for attempt := 0; attempt < 200; attempt++ {
					cur, lerr := store.Load(wsHash)
					if lerr != nil {
						writerErrs <- fmt.Errorf("worker %d Load: %w", wid, lerr)
						return
					}
					g := makeTestKnowledgeGraph(wsHash, wsPath, fmt.Sprintf("w%d_i%d.go", wid, iter))
					_, cerr := store.CommitGraphCAS(wsHash, wsPath, cur.Generation, g)
					if cerr == nil {
						committed = true
						break
					}
					if errors.Is(cerr, ErrKnowledgeGenerationMismatch) {
						continue
					}
					writerErrs <- fmt.Errorf("worker %d CommitGraphCAS: %w", wid, cerr)
					return
				}
				if !committed {
					writerErrs <- fmt.Errorf("worker %d iter %d failed to commit after retries", wid, iter)
					return
				}
			}
		}(w)
	}
	writerWG.Wait()
	close(doneWriters)
	readerWG.Wait()
	close(writerErrs)
	close(readerErrs)

	for err := range writerErrs {
		t.Fatal(err)
	}
	for err := range readerErrs {
		t.Fatal(err)
	}

	finalRec, err := ks1.Load(wsHash)
	if err != nil {
		t.Fatalf("final Load: %v", err)
	}
	wantGen := int64(1 + workers*commitsPerWorker)
	if finalRec.Generation != wantGen || finalRec.Graph == nil || finalRec.Graph.Generation != wantGen {
		t.Fatalf("final Generation = %d (graph=%v), want %d", finalRec.Generation, finalRec.Graph, wantGen)
	}
	if ks1.ActiveLockCount() != 0 || ks2.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount non-zero: ks1=%d ks2=%d", ks1.ActiveLockCount(), ks2.ActiveLockCount())
	}
}

func TestKnowledgeStoreInvalidateGraphFirstSyncFenceAndPartial(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ks := NewKnowledgeStore(sessionsDir)
	wsHash := testWorkspaceHash("repo-fence")
	wsPath := "/repo/fence"

	// 1. First-sync fence on ABSENT record creates Generation=1 marker with Graph=nil.
	fenced, err := ks.InvalidateGraph(wsHash, wsPath, nil, nil)
	if err != nil {
		t.Fatalf("InvalidateGraph(absent): %v", err)
	}
	if fenced.KnowledgeSchemaVersion != persistence.CurrentKnowledgeSchemaVersion ||
		fenced.WorkspaceHash != wsHash ||
		fenced.WorkspacePath != wsPath ||
		fenced.Generation != 1 ||
		fenced.Graph != nil ||
		len(fenced.CostLedger.Entries) != 0 {
		t.Fatalf("unexpected first-sync fence record: %+v", fenced)
	}

	// An in-flight first sync (expectedGeneration == 0) MUST fail CAS!
	if _, err := ks.CommitGraphCAS(wsHash, wsPath, 0, makeTestKnowledgeGraph(wsHash, wsPath, "stale.go")); !errors.Is(err, ErrKnowledgeGenerationMismatch) {
		t.Fatalf("in-flight first sync after fence err = %v, want ErrKnowledgeGenerationMismatch", err)
	}

	// 2. First-sync fence with path-scoped invalidation on absent record also fences without invoking applyPartial.
	wsHash2 := testWorkspaceHash("repo-fence-partial")
	partialCalled := false
	fenced2, err := ks.InvalidateGraph(wsHash2, wsPath, []string{"a.go"}, func(*types.ProjectKnowledgeGraph) {
		partialCalled = true
	})
	if err != nil {
		t.Fatalf("InvalidateGraph(absent, paths): %v", err)
	}
	if partialCalled {
		t.Fatalf("applyPartial must not be invoked when Graph is nil")
	}
	if fenced2.Generation != 1 || fenced2.Graph != nil {
		t.Fatalf("unexpected path-scoped absent fence: %+v", fenced2)
	}
	if _, err := ks.CommitGraphCAS(wsHash2, wsPath, 0, makeTestKnowledgeGraph(wsHash2, wsPath, "a.go")); !errors.Is(err, ErrKnowledgeGenerationMismatch) {
		t.Fatalf("in-flight first sync after path-scoped fence err = %v, want ErrKnowledgeGenerationMismatch", err)
	}

	// 3. Re-sync at Generation=1 succeeds -> Generation=2.
	g := makeTestKnowledgeGraph(wsHash, wsPath, "a.go")
	g.Files["b.go"] = types.KnowledgeFileState{Path: "b.go", Language: "go", ExtractorKind: "go_ast"}
	rec2, err := ks.CommitGraphCAS(wsHash, wsPath, 1, g)
	if err != nil || rec2.Generation != 2 {
		t.Fatalf("CommitGraphCAS(1->2) = (%+v, %v)", rec2, err)
	}

	// 4. Path-scoped partial invalidation invokes applyPartial and bumps Generation 2->3 on both record and graph.
	partialCalled = false
	rec3, err := ks.InvalidateGraph(wsHash, wsPath, []string{"a.go"}, func(gr *types.ProjectKnowledgeGraph) {
		partialCalled = true
		fs := gr.Files["a.go"]
		fs.Stale = true
		gr.Files["a.go"] = fs
	})
	if err != nil {
		t.Fatalf("InvalidateGraph(partial): %v", err)
	}
	if !partialCalled {
		t.Fatalf("expected applyPartial to be invoked")
	}
	if rec3.Generation != 3 || rec3.Graph == nil || rec3.Graph.Generation != 3 {
		t.Fatalf("unexpected partial invalidation generation: rec=%d graph=%+v", rec3.Generation, rec3.Graph)
	}
	if !rec3.Graph.Files["a.go"].Stale || rec3.Graph.Files["b.go"].Stale {
		t.Fatalf("partial invalidation state mismatch: files=%+v", rec3.Graph.Files)
	}

	// 5. Full invalidation clears Graph and bumps Generation 3->4.
	rec4, err := ks.InvalidateGraph(wsHash, wsPath, nil, nil)
	if err != nil {
		t.Fatalf("InvalidateGraph(full): %v", err)
	}
	if rec4.Generation != 4 || rec4.Graph != nil {
		t.Fatalf("expected Generation=4 Graph=nil after full invalidation, got %+v", rec4)
	}

	// 6. Another invalidation on nil graph still bumps Generation 4->5 without invoking applyPartial.
	partialCalled = false
	rec5, err := ks.InvalidateGraph(wsHash, wsPath, []string{"a.go"}, func(*types.ProjectKnowledgeGraph) {
		partialCalled = true
	})
	if err != nil || partialCalled || rec5.Generation != 5 || rec5.Graph != nil {
		t.Fatalf("InvalidateGraph(already nil) = (%+v, partial=%v, err=%v)", rec5, partialCalled, err)
	}
	if ks.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", ks.ActiveLockCount())
	}
}

func TestKnowledgeStoreBillingLifecycleAndCostLedgerPreservation(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ks := NewKnowledgeStore(sessionsDir)
	t0 := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	ks.now = func() time.Time { return t0 }

	const livePID = 5151
	const deadPID = 9876
	alive := map[int]bool{livePID: true}
	ks.pidAlive = func(pid int) bool { return alive[pid] }
	ks.currentPID = func() int { return livePID }

	wsHash := testWorkspaceHash("repo-billing")
	wsPath := "/repo/billing"

	// 1. ReserveBudget on absent record creates record at Generation=0, Graph=nil.
	res1, snap1, err := ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		Phase:       "understand",
		ReservedUSD: 1.0,
	})
	if err != nil {
		t.Fatalf("ReserveBudget #1: %v", err)
	}
	if !strings.HasPrefix(res1.ReservationID, "res_") || res1.OwnerPID != livePID || res1.Status != "reserved" {
		t.Fatalf("unexpected res1: %+v", res1)
	}
	if snap1.BudgetUSD != 5.0 || math.Abs(snap1.ReservedUSD-1.0) > 1e-9 {
		t.Fatalf("unexpected snap1: %+v", snap1)
	}
	recAfterRes, err := ks.Load(wsHash)
	if err != nil || recAfterRes.Generation != 0 || recAfterRes.Graph != nil {
		t.Fatalf("ReserveBudget must create record at Generation=0 Graph=nil, got rec=%+v err=%v", recAfterRes, err)
	}

	// 2. CommitGraphCAS(expectedGeneration=0) commits graph (Gen 0->1) WITHOUT touching CostLedger!
	graphV1 := makeTestKnowledgeGraph(wsHash, wsPath, "main.go")
	recGen1, err := ks.CommitGraphCAS(wsHash, wsPath, 0, graphV1)
	if err != nil {
		t.Fatalf("CommitGraphCAS(0->1) after ReserveBudget: %v", err)
	}
	if recGen1.Generation != 1 || recGen1.Graph == nil || recGen1.Graph.Generation != 1 {
		t.Fatalf("unexpected recGen1: %+v", recGen1)
	}
	if !reflect.DeepEqual(recGen1.CostLedger, snap1) {
		t.Fatalf("CommitGraphCAS altered CostLedger:\n got:  %+v\n want: %+v", recGen1.CostLedger, snap1)
	}

	// 3. SettleBudget settles res1 WITHOUT modifying Generation or Graph!
	snapSettled, violated, err := ks.SettleBudget(wsHash, res1.ReservationID, 0.75, true, true)
	if err != nil || violated {
		t.Fatalf("SettleBudget(res1) = (%+v, %v, %v)", snapSettled, violated, err)
	}
	if math.Abs(snapSettled.SpentUSD-0.75) > 1e-9 || snapSettled.ReservedUSD != 0 || snapSettled.BoundViolated {
		t.Fatalf("unexpected snapSettled: %+v", snapSettled)
	}
	recAfterSettle, err := ks.Load(wsHash)
	if err != nil || recAfterSettle.Generation != 1 || !reflect.DeepEqual(recAfterSettle.Graph, recGen1.Graph) {
		t.Fatalf("SettleBudget altered Generation or Graph: got gen=%d graph=%+v", recAfterSettle.Generation, recAfterSettle.Graph)
	}

	// 4. ReleaseBudget frees reserved headroom cleanly and is idempotent, preserving Generation & Graph.
	resRel, _, err := ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		Provider:    "anthropic",
		Model:       "claude",
		ReservedUSD: 1.50,
	})
	if err != nil {
		t.Fatalf("ReserveBudget for release: %v", err)
	}
	snapRel, err := ks.ReleaseBudget(wsHash, resRel.ReservationID)
	if err != nil || snapRel.ReservedUSD != 0 {
		t.Fatalf("ReleaseBudget = (%+v, %v)", snapRel, err)
	}
	if snapRel2, err := ks.ReleaseBudget(wsHash, resRel.ReservationID); err != nil || snapRel2.ReservedUSD != 0 {
		t.Fatalf("idempotent ReleaseBudget = (%+v, %v)", snapRel2, err)
	}

	// 5. MarkUncertainBudget transitions reserved -> uncertain and is idempotent, preserving Generation & Graph.
	resUnc, _, err := ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		Provider:    "google",
		Model:       "gemini",
		ReservedUSD: 1.25,
	})
	if err != nil {
		t.Fatalf("ReserveBudget for uncertain: %v", err)
	}
	snapUnc, err := ks.MarkUncertainBudget(wsHash, resUnc.ReservationID)
	if err != nil || snapUnc.ReservedUSD != 0 || math.Abs(snapUnc.UncertainUSD-1.25) > 1e-9 {
		t.Fatalf("MarkUncertainBudget = (%+v, %v)", snapUnc, err)
	}
	if snapUnc2, err := ks.MarkUncertainBudget(wsHash, resUnc.ReservationID); err != nil || math.Abs(snapUnc2.UncertainUSD-1.25) > 1e-9 {
		t.Fatalf("idempotent MarkUncertainBudget = (%+v, %v)", snapUnc2, err)
	}

	// 6. Dead-PID reservation is auto-recovered to uncertain on subsequent ReserveBudget.
	_, _, err = ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		OwnerPID:    deadPID,
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.50,
	})
	if err != nil {
		t.Fatalf("ReserveBudget deadPID: %v", err)
	}

	// Current totals after dead-PID recovery on next ReserveBudget:
	// spent=0.75 + uncertain=(1.25+0.50)=1.75 => 2.50 used of 5.00 ceiling (2.50 remaining).
	// Unenforced reserve must fail with ErrBudgetCeilingActivated.
	if _, _, err := ks.ReserveBudget(wsHash, wsPath, 0, true, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.10,
	}); !errors.Is(err, ErrBudgetCeilingActivated) {
		t.Fatalf("ReserveBudget(boundUnenforced=true) err = %v, want ErrBudgetCeilingActivated", err)
	}
	// Exceeding ceiling (2.50 + 3.00 = 5.50 > 5.00) must fail with ErrBudgetExceeded.
	if _, _, err := ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 3.00,
	}); !errors.Is(err, ErrBudgetExceeded) {
		t.Fatalf("ReserveBudget(over ceiling) err = %v, want ErrBudgetExceeded", err)
	}

	// 7. Reserve within remaining ceiling (2.50 + 0.50 = 3.00 <= 5.00) also persists deadPID recovery,
	// then settle OVER reserved bound to trigger durable BoundViolated=true.
	resBound, snapPreBound, err := ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.50,
	})
	if err != nil {
		t.Fatalf("ReserveBudget for bound violation: %v", err)
	}
	if math.Abs(snapPreBound.UncertainUSD-1.75) > 1e-9 || math.Abs(snapPreBound.ReservedUSD-0.50) > 1e-9 {
		t.Fatalf("dead PID recovery not reflected in snapPreBound: %+v", snapPreBound)
	}
	snapViolated, violated, err := ks.SettleBudget(wsHash, resBound.ReservationID, 0.90, true, true)
	if err != nil || !violated || !snapViolated.BoundViolated || snapViolated.BoundViolationReason == "" {
		t.Fatalf("SettleBudget(bound violation) = (%+v, %v, %v)", snapViolated, violated, err)
	}
	if _, _, err := ks.ReserveBudget(wsHash, wsPath, 5.0, false, types.CostEntry{
		Provider:    "openai",
		Model:       "gpt-5",
		ReservedUSD: 0.05,
	}); !errors.Is(err, ErrBudgetBoundViolated) {
		t.Fatalf("ReserveBudget after BoundViolated err = %v, want ErrBudgetBoundViolated", err)
	}

	// Verify Generation and Graph remained untouched through ALL billing operations!
	recAfterAllBilling, err := ks.Load(wsHash)
	if err != nil || recAfterAllBilling.Generation != 1 || !reflect.DeepEqual(recAfterAllBilling.Graph, recGen1.Graph) {
		t.Fatalf("billing operations mutated Generation or Graph: gen=%d graph=%+v", recAfterAllBilling.Generation, recAfterAllBilling.Graph)
	}

	// 8. CommitGraphCAS, path-scoped InvalidateGraph, and FULL InvalidateGraph NEVER overwrite or erase CostLedger!
	recGen2, err := ks.CommitGraphCAS(wsHash, wsPath, 1, makeTestKnowledgeGraph(wsHash, wsPath, "v2.go"))
	if err != nil || recGen2.Generation != 2 {
		t.Fatalf("CommitGraphCAS(1->2): rec=%+v err=%v", recGen2, err)
	}
	if !reflect.DeepEqual(recGen2.CostLedger, snapViolated) {
		t.Fatalf("CommitGraphCAS(1->2) altered CostLedger:\n got:  %+v\n want: %+v", recGen2.CostLedger, snapViolated)
	}

	recGen3, err := ks.InvalidateGraph(wsHash, wsPath, []string{"v2.go"}, func(g *types.ProjectKnowledgeGraph) {
		f := g.Files["v2.go"]
		f.Stale = true
		g.Files["v2.go"] = f
	})
	if err != nil || recGen3.Generation != 3 {
		t.Fatalf("InvalidateGraph(partial): rec=%+v err=%v", recGen3, err)
	}
	if !reflect.DeepEqual(recGen3.CostLedger, snapViolated) {
		t.Fatalf("InvalidateGraph(partial) altered CostLedger:\n got:  %+v\n want: %+v", recGen3.CostLedger, snapViolated)
	}

	recGen4, err := ks.InvalidateGraph(wsHash, wsPath, nil, nil)
	if err != nil || recGen4.Generation != 4 || recGen4.Graph != nil {
		t.Fatalf("InvalidateGraph(full): rec=%+v err=%v", recGen4, err)
	}
	if !reflect.DeepEqual(recGen4.CostLedger, snapViolated) {
		t.Fatalf("InvalidateGraph(full) erased or altered CostLedger:\n got:  %+v\n want: %+v", recGen4.CostLedger, snapViolated)
	}

	// Reload via BudgetSnapshot and verify deep-clone isolation.
	finalSnap, err := ks.BudgetSnapshot(wsHash)
	if err != nil || !reflect.DeepEqual(finalSnap, snapViolated) {
		t.Fatalf("BudgetSnapshot mismatch: got=%+v err=%v", finalSnap, err)
	}
	finalSnap.Entries[0].Provider = "tampered"
	reloadedSnap, err := ks.BudgetSnapshot(wsHash)
	if err != nil || reloadedSnap.Entries[0].Provider != "openai" {
		t.Fatalf("BudgetSnapshot clone isolation broken: %+v err=%v", reloadedSnap, err)
	}

	// 9. Concurrent ReserveBudget across two KnowledgeStore instances strictly enforces ceiling.
	ksA := NewKnowledgeStore(sessionsDir)
	ksB := NewKnowledgeStore(sessionsDir)
	wsRace := testWorkspaceHash("repo-billing-race")
	const raceCeiling = 1.0
	const perReserve = 0.20 // max 5 reservations = 1.00; 6th = 1.20 > 1.00
	const raceWorkers = 16
	start := make(chan struct{})
	type reserveRes struct {
		entry types.CostEntry
		err   error
	}
	resCh := make(chan reserveRes, raceWorkers)
	var wg sync.WaitGroup
	for i := 0; i < raceWorkers; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			store := ksA
			if id%2 == 1 {
				store = ksB
			}
			<-start
			e, _, rerr := store.ReserveBudget(wsRace, "/repo/race", raceCeiling, false, types.CostEntry{
				Provider:    "openai",
				Model:       "gpt-5",
				ReservedUSD: perReserve,
			})
			resCh <- reserveRes{entry: e, err: rerr}
		}(i)
	}
	close(start)
	wg.Wait()
	close(resCh)

	var okCount, excCount int
	seenIDs := map[string]struct{}{}
	for r := range resCh {
		switch {
		case r.err == nil:
			okCount++
			if _, dup := seenIDs[r.entry.ReservationID]; dup {
				t.Fatalf("duplicate ReservationID %q", r.entry.ReservationID)
			}
			seenIDs[r.entry.ReservationID] = struct{}{}
		case errors.Is(r.err, ErrBudgetExceeded):
			excCount++
		default:
			t.Fatalf("unexpected concurrent ReserveBudget error: %v", r.err)
		}
	}
	if okCount != 5 || excCount != raceWorkers-5 {
		t.Fatalf("concurrent ReserveBudget: ok=%d exceeded=%d, want 5 and %d", okCount, excCount, raceWorkers-5)
	}
	raceSnap, err := ksA.BudgetSnapshot(wsRace)
	if err != nil || len(raceSnap.Entries) != 5 || raceSnap.ReservedUSD > raceCeiling+1e-12 {
		t.Fatalf("unexpected raceSnap: %+v err=%v", raceSnap, err)
	}
	if ks.ActiveLockCount() != 0 || ksA.ActiveLockCount() != 0 || ksB.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount non-zero: ks=%d ksA=%d ksB=%d",
			ks.ActiveLockCount(), ksA.ActiveLockCount(), ksB.ActiveLockCount())
	}
}

func TestArtifactFreeCrossSessionReads(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	collabDir := filepath.Join(sessionsDir, "collab")
	if err := os.MkdirAll(collabDir, 0o700); err != nil {
		t.Fatalf("MkdirAll collab: %v", err)
	}

	// Seed valid session JSONs and collab JSON directly WITHOUT any .lock files.
	sessB := &persistence.Session{
		AuditID:       "aud_b_002",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: "/repo/demo",
		LatestVerdict: types.VerdictPass,
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     time.Date(2026, 12, 5, 9, 0, 0, 0, time.UTC),
		UpdatedAt:     time.Date(2026, 12, 5, 9, 5, 0, 0, time.UTC),
	}
	sessA := &persistence.Session{
		AuditID:       "aud_a_001",
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobCompleted,
		AuditType:     types.AuditDesignOrPlan,
		WorkspacePath: "/repo/demo",
		LatestVerdict: types.VerdictFail,
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     time.Date(2026, 12, 5, 8, 0, 0, 0, time.UTC),
		UpdatedAt:     time.Date(2026, 12, 5, 8, 5, 0, 0, time.UTC),
	}
	for _, s := range []*persistence.Session{sessB, sessA} {
		raw, err := json.MarshalIndent(s, "", "  ")
		if err != nil {
			t.Fatalf("marshal session %s: %v", s.AuditID, err)
		}
		if err := os.WriteFile(filepath.Join(sessionsDir, s.AuditID+".json"), raw, 0o600); err != nil {
			t.Fatalf("write session %s: %v", s.AuditID, err)
		}
	}

	// Add noise files/dirs that ListAuditIDsArtifactFree must ignore cleanly.
	if err := os.WriteFile(filepath.Join(sessionsDir, "notes.txt"), []byte("ignore"), 0o600); err != nil {
		t.Fatalf("write notes.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(sessionsDir, "bad..id.json"), []byte(`{}`), 0o600); err != nil {
		t.Fatalf("write bad..id.json: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(sessionsDir, "dir_named.json"), 0o700); err != nil {
		t.Fatalf("mkdir dir_named.json: %v", err)
	}

	collabA := &persistence.CollabState{
		CollabSchemaVersion: persistence.CurrentCollabSchemaVersion,
		AuditID:             "aud_a_001",
		Revision:            3,
		Decisions: []types.DecisionRecord{
			{
				ID:        "dec_001",
				AuditID:   "aud_a_001",
				Outcome:   types.DecisionAccept,
				Rationale: "keep artifact-free reads",
			},
		},
		CostLedger: types.CostLedgerSnapshot{
			BudgetUSD: 5.0,
			SpentUSD:  0.42,
		},
	}
	rawCollab, err := json.MarshalIndent(collabA, "", "  ")
	if err != nil {
		t.Fatalf("marshal collabA: %v", err)
	}
	if err := os.WriteFile(filepath.Join(collabDir, "aud_a_001.json"), rawCollab, 0o600); err != nil {
		t.Fatalf("write collabA: %v", err)
	}

	// Sanity: zero .lock files exist before reads.
	assertNoLockFilesUnder(t, sessionsDir)

	store := NewStoreLazy(sessionsDir)
	cs := NewCollabStore(sessionsDir)

	ids, err := store.ListAuditIDsArtifactFree()
	if err != nil {
		t.Fatalf("ListAuditIDsArtifactFree: %v", err)
	}
	wantIDs := []string{"aud_a_001", "aud_b_002"}
	if !reflect.DeepEqual(ids, wantIDs) {
		t.Fatalf("ListAuditIDsArtifactFree() = %v, want %v", ids, wantIDs)
	}

	gotSessA, err := store.LoadArtifactFree("aud_a_001")
	if err != nil {
		t.Fatalf("Store.LoadArtifactFree(aud_a_001): %v", err)
	}
	if gotSessA.AuditID != "aud_a_001" || gotSessA.AuditType != types.AuditDesignOrPlan || gotSessA.LatestVerdict != types.VerdictFail {
		t.Fatalf("unexpected Store.LoadArtifactFree result: %+v", gotSessA)
	}

	gotSessB, err := store.LoadArtifactFree("aud_b_002")
	if err != nil {
		t.Fatalf("Store.LoadArtifactFree(aud_b_002): %v", err)
	}
	if gotSessB.AuditID != "aud_b_002" || gotSessB.LatestVerdict != types.VerdictPass {
		t.Fatalf("unexpected Store.LoadArtifactFree(b) result: %+v", gotSessB)
	}

	gotCollabA, err := cs.LoadArtifactFree("aud_a_001")
	if err != nil {
		t.Fatalf("CollabStore.LoadArtifactFree(aud_a_001): %v", err)
	}
	if gotCollabA.AuditID != "aud_a_001" || gotCollabA.Revision != 3 ||
		len(gotCollabA.Decisions) != 1 || gotCollabA.Decisions[0].ID != "dec_001" ||
		math.Abs(gotCollabA.CostLedger.SpentUSD-0.42) > 1e-9 {
		t.Fatalf("unexpected CollabStore.LoadArtifactFree result: %+v", gotCollabA)
	}

	// Missing and invalid IDs fail cleanly without creating locks.
	if _, err := store.LoadArtifactFree("aud_missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Store.LoadArtifactFree(missing) err = %v, want os.ErrNotExist", err)
	}
	if _, err := store.LoadArtifactFree("../escape"); err == nil {
		t.Fatalf("Store.LoadArtifactFree(../escape) expected validation error")
	}
	if _, err := cs.LoadArtifactFree("aud_b_002"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CollabStore.LoadArtifactFree(missing) err = %v, want os.ErrNotExist", err)
	}
	if _, err := cs.LoadArtifactFree("../escape"); err == nil {
		t.Fatalf("CollabStore.LoadArtifactFree(../escape) expected validation error")
	}

	// CRITICAL invariant: ZERO .lock files anywhere under sessionsDir after all artifact-free reads!
	assertNoLockFilesUnder(t, sessionsDir)
	if store.ActiveLockCount() != 0 || cs.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount non-zero: store=%d cs=%d", store.ActiveLockCount(), cs.ActiveLockCount())
	}
}

func TestKnowledgeStoreLoadPopulatedWithoutLockCreatesZeroArtifacts(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	knowledgeDir := filepath.Join(sessionsDir, "knowledge")
	if err := os.MkdirAll(knowledgeDir, 0o700); err != nil {
		t.Fatalf("MkdirAll knowledge: %v", err)
	}

	wsHash := testWorkspaceHash("populated-no-lock")
	wsPath := "/repo/populated-no-lock"
	ts := time.Date(2026, 12, 5, 13, 0, 0, 0, time.UTC)

	graph := makeTestKnowledgeGraph(wsHash, wsPath, "internal/app/main.go")
	graph.Generation = 7

	seed := &persistence.KnowledgeGraphRecord{
		KnowledgeSchemaVersion: persistence.CurrentKnowledgeSchemaVersion,
		WorkspaceHash:          wsHash,
		WorkspacePath:          wsPath,
		Generation:             7,
		Graph:                  graph,
		CostLedger: types.CostLedgerSnapshot{
			BudgetUSD:    5.0,
			SpentUSD:     1.25,
			ReservedUSD:  0.25,
			UncertainUSD: 0.10,
			Entries: []types.CostEntry{
				{
					ReservationID: "res_seed01",
					Provider:      "openai",
					Model:         "gpt-5",
					Phase:         "understand",
					Status:        "settled",
					ReservedUSD:   1.50,
					ActualUSD:     1.25,
					UsageComplete: true,
					OwnerPID:      4242,
					RecordedAt:    ts,
				},
			},
		},
		CreatedAt: ts,
		UpdatedAt: ts.Add(2 * time.Minute),
	}

	raw, err := json.MarshalIndent(seed, "", "  ")
	if err != nil {
		t.Fatalf("marshal seed knowledge record: %v", err)
	}
	targetFile := filepath.Join(knowledgeDir, wsHash+".json")
	if err := os.WriteFile(targetFile, raw, 0o600); err != nil {
		t.Fatalf("write seed knowledge record: %v", err)
	}

	readEntryNames := func(dir string) []string {
		t.Helper()
		entries, err := os.ReadDir(dir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", dir, err)
		}
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		return names
	}

	beforeSessionsEntries := readEntryNames(sessionsDir)
	beforeKnowledgeEntries := readEntryNames(knowledgeDir)
	wantKnowledgeEntries := []string{wsHash + ".json"}
	if !reflect.DeepEqual(beforeKnowledgeEntries, wantKnowledgeEntries) {
		t.Fatalf("precondition failed: knowledgeDir entries = %v, want %v", beforeKnowledgeEntries, wantKnowledgeEntries)
	}
	assertNoLockFilesUnder(t, sessionsDir)

	ks := NewKnowledgeStore(sessionsDir)

	// Load existing populated record without any .lock file present.
	loaded, err := ks.Load(wsHash)
	if err != nil {
		t.Fatalf("ks.Load(populated): %v", err)
	}
	if !reflect.DeepEqual(loaded, seed) {
		t.Fatalf("ks.Load(populated) mismatch:\n got:  %+v\n want: %+v", loaded, seed)
	}

	// Verify deep-clone isolation on returned record.
	loaded.Graph.Warnings[0] = "mutated"
	loaded.CostLedger.Entries[0].Provider = "mutated"
	reloaded, err := ks.Load(wsHash)
	if err != nil {
		t.Fatalf("ks.Load(second): %v", err)
	}
	if !reflect.DeepEqual(reloaded, seed) {
		t.Fatalf("ks.Load(second) mismatch after mutating prior return:\n got:  %+v\n want: %+v", reloaded, seed)
	}

	// BudgetSnapshot on populated record must also be completely artifact-free.
	snap, err := ks.BudgetSnapshot(wsHash)
	if err != nil {
		t.Fatalf("ks.BudgetSnapshot(populated): %v", err)
	}
	if !reflect.DeepEqual(snap, seed.CostLedger) {
		t.Fatalf("ks.BudgetSnapshot(populated) mismatch:\n got:  %+v\n want: %+v", snap, seed.CostLedger)
	}

	// Absent hash lookup in the same populated knowledge dir also creates zero artifacts.
	absentHash := testWorkspaceHash("absent-in-populated-dir")
	if rec, err := ks.Load(absentHash); !errors.Is(err, os.ErrNotExist) || rec != nil {
		t.Fatalf("ks.Load(absent) = (%+v, %v), want (nil, os.ErrNotExist)", rec, err)
	}
	if absentSnap, err := ks.BudgetSnapshot(absentHash); err != nil || absentSnap.BudgetUSD != 0 || len(absentSnap.Entries) != 0 {
		t.Fatalf("ks.BudgetSnapshot(absent) = (%+v, %v), want zero snapshot", absentSnap, err)
	}

	// CRITICAL F-006 invariant: directory entries must be strictly unchanged (zero .lock or other artifacts).
	afterSessionsEntries := readEntryNames(sessionsDir)
	afterKnowledgeEntries := readEntryNames(knowledgeDir)
	if !reflect.DeepEqual(afterSessionsEntries, beforeSessionsEntries) {
		t.Fatalf("sessionsDir entries changed after read-only Load/BudgetSnapshot: before=%v after=%v",
			beforeSessionsEntries, afterSessionsEntries)
	}
	if !reflect.DeepEqual(afterKnowledgeEntries, beforeKnowledgeEntries) {
		t.Fatalf("knowledgeDir entries changed after read-only Load/BudgetSnapshot: before=%v after=%v",
			beforeKnowledgeEntries, afterKnowledgeEntries)
	}
	assertNoLockFilesUnder(t, sessionsDir)
	if ks.ActiveLockCount() != 0 {
		t.Fatalf("ActiveLockCount = %d, want 0", ks.ActiveLockCount())
	}
}

func TestKnowledgeStoreOpenReadHandleAndReplaceRetryWindow(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ks := NewKnowledgeStore(sessionsDir)
	wsHash := testWorkspaceHash("open-handle-replace")
	wsPath := "/repo/open-handle-replace"

	rec1, err := ks.CommitGraphCAS(wsHash, wsPath, 0, makeTestKnowledgeGraph(wsHash, wsPath, "gen1.go"))
	if err != nil || rec1.Generation != 1 {
		t.Fatalf("CommitGraphCAS(0->1): rec=%+v err=%v", rec1, err)
	}
	target, err := ks.Path(wsHash)
	if err != nil {
		t.Fatalf("ks.Path: %v", err)
	}

	// 1. Concurrent share-delete reads (ks.Load -> readFileNoSymlink with FILE_SHARE_DELETE on Windows)
	//    interleaved with sequential CommitGraphCAS mutations remain 100% consistent.
	const mutations = 12
	stopReads := make(chan struct{})
	readErrCh := make(chan error, 1)
	var readWG sync.WaitGroup
	readWG.Add(1)
	go func() {
		defer readWG.Done()
		var maxSeen int64
		for {
			select {
			case <-stopReads:
				return
			default:
				r, lerr := ks.Load(wsHash)
				if lerr != nil {
					readErrCh <- fmt.Errorf("concurrent ks.Load: %w", lerr)
					return
				}
				if r.Generation < maxSeen {
					readErrCh <- fmt.Errorf("generation regressed: %d < %d", r.Generation, maxSeen)
					return
				}
				maxSeen = r.Generation
			}
		}
	}()
	curGen := rec1.Generation
	for i := 0; i < mutations; i++ {
		next, cerr := ks.CommitGraphCAS(wsHash, wsPath, curGen, makeTestKnowledgeGraph(wsHash, wsPath, fmt.Sprintf("gen_%d.go", curGen+1)))
		if cerr != nil {
			close(stopReads)
			readWG.Wait()
			t.Fatalf("CommitGraphCAS(%d->%d): %v", curGen, curGen+1, cerr)
		}
		curGen = next.Generation
	}
	close(stopReads)
	readWG.Wait()
	select {
	case rerr := <-readErrCh:
		t.Fatalf("concurrent share-delete reader failed: %v", rerr)
	default:
	}

	// 2. Open read handle released INSIDE moveFileExWithRetry's bounded retry window (~425ms)
	//    allows CommitGraphCAS to retry and succeed cleanly without corrupting the held read.
	hShort, err := os.Open(target)
	if err != nil {
		t.Fatalf("os.Open(%s): %v", target, err)
	}
	prevGen := curGen
	shortReadErrCh := make(chan error, 1)
	go func() {
		time.Sleep(60 * time.Millisecond)
		b, rerr := io.ReadAll(hShort)
		_ = hShort.Close()
		if rerr != nil {
			shortReadErrCh <- rerr
			return
		}
		var rec persistence.KnowledgeGraphRecord
		if uerr := json.Unmarshal(b, &rec); uerr != nil || rec.Generation != prevGen {
			shortReadErrCh <- fmt.Errorf("short-handle decoded gen=%d err=%v, want gen=%d", rec.Generation, uerr, prevGen)
			return
		}
		shortReadErrCh <- nil
	}()
	nextGraph := makeTestKnowledgeGraph(wsHash, wsPath, "after_short_handle.go")
	recAfterShort, err := ks.CommitGraphCAS(wsHash, wsPath, curGen, nextGraph)
	if err != nil {
		_ = hShort.Close()
		t.Fatalf("CommitGraphCAS with handle released inside retry window failed: %v", err)
	}
	if srErr := <-shortReadErrCh; srErr != nil {
		t.Fatalf("short-handle concurrent read failed: %v", srErr)
	}
	curGen = recAfterShort.Generation
	loadedShort, err := ks.Load(wsHash)
	if err != nil || loadedShort.Generation != curGen {
		t.Fatalf("Load after short-handle commit: rec=%+v err=%v", loadedShort, err)
	}
	if _, ok := loadedShort.Graph.Files["after_short_handle.go"]; !ok {
		t.Fatalf("expected updated graph file after short-handle commit, got %+v", loadedShort.Graph.Files)
	}

	// 3. On Windows, an open handle lacking FILE_SHARE_DELETE (os.Open) held PAST the retry window
	//    causes MoveFileExW replacement to fail cleanly and preserves the previous record intact.
	if runtime.GOOS == "windows" {
		hLong, err := os.Open(target)
		if err != nil {
			t.Fatalf("os.Open(%s) long: %v", target, err)
		}
		heldBytes, rerr := io.ReadAll(hLong)
		if rerr != nil {
			_ = hLong.Close()
			t.Fatalf("read held handle: %v", rerr)
		}
		var heldRec persistence.KnowledgeGraphRecord
		if uerr := json.Unmarshal(heldBytes, &heldRec); uerr != nil || heldRec.Generation != curGen {
			_ = hLong.Close()
			t.Fatalf("held handle decoded invalid record: rec=%+v err=%v", heldRec, uerr)
		}

		_, cerr := ks.CommitGraphCAS(wsHash, wsPath, curGen, makeTestKnowledgeGraph(wsHash, wsPath, "blocked_by_long_handle.go"))
		_ = hLong.Close()
		if cerr == nil {
			t.Fatal("expected CommitGraphCAS to fail cleanly when open handle is held past Windows retry window")
		}

		preserved, lerr := ks.Load(wsHash)
		if lerr != nil || preserved.Generation != curGen {
			t.Fatalf("expected previous record (gen=%d) preserved intact after failed replace, got rec=%+v err=%v", curGen, preserved, lerr)
		}
		if _, leaked := preserved.Graph.Files["blocked_by_long_handle.go"]; leaked {
			t.Fatalf("failed replacement leaked uncommitted graph state: %+v", preserved.Graph.Files)
		}
		if _, stillThere := preserved.Graph.Files["after_short_handle.go"]; !stillThere {
			t.Fatalf("previous committed file missing after failed replace: %+v", preserved.Graph.Files)
		}

		// Ensure no orphaned .tmp.* files remain in knowledge directory.
		entries, derr := os.ReadDir(filepath.Dir(target))
		if derr != nil {
			t.Fatalf("ReadDir(knowledge): %v", derr)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp.") {
				t.Fatalf("orphaned temp file remained after failed replacement: %s", e.Name())
			}
		}
	}
}
