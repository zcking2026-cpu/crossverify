//go:build windows

package session

import (
	"encoding/json"
	"io"
	"os"
	"syscall"
	"testing"

	"crossverify/internal/persistence"
)

// TestWindowsPosixAtomicReplaceSucceedsWhileShareDeleteHandleHeld proves that
// atomicReplaceFile (SetFileInformationByHandle FileRenameInfoEx + POSIX semantics)
// replaces a target file even while a FILE_SHARE_DELETE reader handle stays open,
// preserving the old snapshot on the held handle and publishing the new snapshot for
// subsequent readers without ERROR_ACCESS_DENIED.
func TestWindowsPosixAtomicReplaceSucceedsWhileShareDeleteHandleHeld(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	ks := NewKnowledgeStore(sessionsDir)
	wsHash := testWorkspaceHash("win-posix-replace")
	wsPath := "/repo/win_posix_replace"

	rec1, err := ks.CommitGraphCAS(wsHash, wsPath, 0, makeTestKnowledgeGraph(wsHash, wsPath, "gen1.go"))
	if err != nil {
		t.Fatalf("CommitGraphCAS gen1: %v", err)
	}
	target, err := ks.Path(wsHash)
	if err != nil {
		t.Fatalf("Path: %v", err)
	}

	// Open target with FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE (matching readFileNoSymlink)
	// and keep the handle open across multiple atomic CommitGraphCAS replacements.
	targetPtr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	h, err := syscall.CreateFile(
		targetPtr,
		syscall.GENERIC_READ,
		fileShareReadWriteDelete,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL|fileFlagOpenReparsePoint,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile(FILE_SHARE_DELETE): %v", err)
	}
	fHeld := os.NewFile(uintptr(h), target)
	defer func() { _ = fHeld.Close() }()

	rec2, err := ks.CommitGraphCAS(wsHash, wsPath, rec1.Generation, makeTestKnowledgeGraph(wsHash, wsPath, "gen2.go"))
	if err != nil {
		t.Fatalf("CommitGraphCAS gen2 while FILE_SHARE_DELETE handle held failed: %v", err)
	}
	rec3, err := ks.CommitGraphCAS(wsHash, wsPath, rec2.Generation, makeTestKnowledgeGraph(wsHash, wsPath, "gen3.go"))
	if err != nil {
		t.Fatalf("CommitGraphCAS gen3 while FILE_SHARE_DELETE handle held failed: %v", err)
	}
	if rec3.Generation != 3 {
		t.Fatalf("expected gen3, got %d", rec3.Generation)
	}

	// Held reader handle must still read the original gen1 snapshot cleanly.
	oldBytes, err := io.ReadAll(fHeld)
	if err != nil {
		t.Fatalf("ReadAll held FILE_SHARE_DELETE handle: %v", err)
	}
	var oldRec persistence.KnowledgeGraphRecord
	if err := json.Unmarshal(oldBytes, &oldRec); err != nil {
		t.Fatalf("Unmarshal held snapshot: %v", err)
	}
	if oldRec.Generation != 1 || oldRec.Graph == nil {
		t.Fatalf("expected held snapshot gen=1, got %+v", oldRec)
	}
	if _, ok := oldRec.Graph.Files["gen1.go"]; !ok {
		t.Fatalf("expected gen1.go in held snapshot, got %+v", oldRec.Graph.Files)
	}

	// New reader must see gen3 immediately.
	latest, err := ks.Load(wsHash)
	if err != nil {
		t.Fatalf("Load latest: %v", err)
	}
	if latest.Generation != 3 || latest.Graph == nil {
		t.Fatalf("expected latest gen=3, got %+v", latest)
	}
	if _, ok := latest.Graph.Files["gen3.go"]; !ok {
		t.Fatalf("expected gen3.go in latest snapshot, got %+v", latest.Graph.Files)
	}
}
