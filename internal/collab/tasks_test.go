package collab

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestHelperMaterializeInspectDirProcess(t *testing.T) {
	if os.Getenv("GO_WANT_MAT_INSPECT_HELPER") != "1" {
		return
	}
	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd: %v\n", err)
		os.Exit(2)
	}
	var found []string
	walkErr := filepath.WalkDir(wd, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == wd || d.IsDir() {
			return nil
		}
		rel, rerr := filepath.Rel(wd, p)
		if rerr != nil {
			return rerr
		}
		found = append(found, filepath.ToSlash(rel))
		return nil
	})
	if walkErr != nil {
		fmt.Fprintf(os.Stderr, "walk: %v\n", walkErr)
		os.Exit(2)
	}
	fmt.Println(strings.Join(found, "\n"))
	os.Exit(0)
}

func sha256HexString(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestMaterializeSnapshotDirDenyGlobsSymlinksAndExactManifest(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "src"), 0o755); err != nil {
		t.Fatalf("mkdir src: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "private_notes", "nested"), 0o755); err != nil {
		t.Fatalf("mkdir private_notes: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "docs", "private"), 0o755); err != nil {
		t.Fatalf("mkdir docs/private: %v", err)
	}

	mainBytes := []byte("package src\n\nfunc Main() string { return \"ok\" }\n")
	if err := os.WriteFile(filepath.Join(ws, "src", "main.go"), mainBytes, 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "private_notes", "nested", "plan.md"), []byte("CONFIDENTIAL"), 0o600); err != nil {
		t.Fatalf("write private_notes: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "src", "keys.secret.txt"), []byte("SECRET_KEY_VALUE"), 0o600); err != nil {
		t.Fatalf("write secret.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "docs", "private", "internal.txt"), []byte("PRIVATE_DOC"), 0o600); err != nil {
		t.Fatalf("write docs/private/internal.txt: %v", err)
	}

	denyGlobs := []string{"private_notes/**", "*.secret.txt", "docs/private"}

	// Add internal symlinks pointing to project-denied targets if OS/privileges allow.
	symlinkSupported := true
	symToDeniedFile := filepath.Join(ws, "src", "alias.txt")
	if err := os.Symlink(filepath.Join(ws, "private_notes", "nested", "plan.md"), symToDeniedFile); err != nil {
		symlinkSupported = false
	}
	symToDeniedDir := filepath.Join(ws, "src", "alias_dir")
	if symlinkSupported {
		if err := os.Symlink(filepath.Join(ws, "docs", "private"), symToDeniedDir); err != nil {
			symlinkSupported = false
		}
	}

	// 1. Full walk with extraDenyGlobs excludes all denied files and symlinks to denied files.
	mat, err := MaterializeSnapshotDir(ws, nil, nil, denyGlobs...)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir failed: %v", err)
	}
	defer mat.Cleanup()

	mainSHA := sha256HexString(mainBytes)
	if len(mat.FileHashes) != 1 || mat.FileHashes["src/main.go"] != mainSHA {
		t.Fatalf("unexpected FileHashes (denied files leaked?): %+v", mat.FileHashes)
	}
	for _, forbiddenRel := range []string{
		"private_notes/nested/plan.md",
		"src/keys.secret.txt",
		"docs/private/internal.txt",
		"src/alias.txt",
		"src/alias_dir/internal.txt",
	} {
		if _, statErr := os.Stat(filepath.Join(mat.Dir, filepath.FromSlash(forbiddenRel))); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("project-denied path %q leaked into materialized snapshot dir (err=%v)", forbiddenRel, statErr)
		}
	}

	// 2. Verify a command inspecting mat.Dir sees ONLY src/main.go and cannot find any denied file.
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_MAT_INSPECT_HELPER", "1")
	sbMat, err := sandbox.New(mat.Dir, map[string]types.VerifyCommand{
		"inspect_dir": {
			Cmd:            []string{exe, "-test.run=^TestHelperMaterializeInspectDirProcess$"},
			TimeoutSeconds: 10,
		},
	}, denyGlobs)
	if err != nil {
		t.Fatalf("sandbox.New(mat.Dir): %v", err)
	}
	execRes, err := sbMat.RunVerifyCommand(context.Background(), "inspect_dir")
	if err != nil || execRes.Status != "executed" || execRes.ExitCode != 0 {
		t.Fatalf("RunVerifyCommand inspect_dir failed: res=%+v err=%v", execRes, err)
	}
	if !strings.Contains(execRes.Output, "src/main.go") {
		t.Fatalf("expected src/main.go in materialized dir command output, got:\n%s", execRes.Output)
	}
	for _, needle := range []string{"private_notes", "plan.md", "keys.secret.txt", "internal.txt", "alias.txt", "alias_dir"} {
		if strings.Contains(execRes.Output, needle) {
			t.Fatalf("command inspecting mat.Dir found denied file %q in output:\n%s", needle, execRes.Output)
		}
	}

	// 3. Explicit filesToCopy also excludes denied paths, symlinked denied targets, and symlinked denied dir components.
	explicitList := []string{"src/main.go", "private_notes/nested/plan.md", "src/keys.secret.txt", "docs/private/internal.txt"}
	if symlinkSupported {
		explicitList = append(explicitList, "src/alias.txt", "src/alias_dir/internal.txt")
	}
	matExplicit, err := MaterializeSnapshotDir(ws, explicitList, map[string]string{"src/main.go": mainSHA}, denyGlobs...)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir explicit failed: %v", err)
	}
	defer matExplicit.Cleanup()
	if len(matExplicit.FileHashes) != 1 || matExplicit.FileHashes["src/main.go"] != mainSHA {
		t.Fatalf("explicit filesToCopy leaked denied or symlinked-denied file: %+v", matExplicit.FileHashes)
	}

	// 4. Exact full path-set + SHA-256 agreement when len(filesToCopy) == 0 && expectedHashes != nil.
	extraBytes := []byte("package src\n\nfunc Extra() {}\n")
	if err := os.WriteFile(filepath.Join(ws, "src", "extra.go"), extraBytes, 0o644); err != nil {
		t.Fatalf("write extra.go: %v", err)
	}
	extraSHA := sha256HexString(extraBytes)

	// Missing src/extra.go from expectedHashes MUST fail closed with ErrSnapshotMaterializationMismatch.
	if snap, err := MaterializeSnapshotDir(ws, nil, map[string]string{"src/main.go": mainSHA}, denyGlobs...); !errors.Is(err, ErrSnapshotMaterializationMismatch) || snap != nil {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch when srcRoot has extra unhashed file, got snap=%v err=%v", snap, err)
	}
	// Empty non-nil expectedHashes map MUST fail closed when srcRoot has regular files.
	if snap, err := MaterializeSnapshotDir(ws, nil, map[string]string{}, denyGlobs...); !errors.Is(err, ErrSnapshotMaterializationMismatch) || snap != nil {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch for empty non-nil expectedHashes, got snap=%v err=%v", snap, err)
	}
	// Hash mismatch MUST fail closed.
	if snap, err := MaterializeSnapshotDir(ws, nil, map[string]string{
		"src/main.go":  mainSHA,
		"src/extra.go": strings.Repeat("0", 64),
	}, denyGlobs...); !errors.Is(err, ErrSnapshotMaterializationMismatch) || snap != nil {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch on hash mismatch, got snap=%v err=%v", snap, err)
	}
	// Exact full manifest (all non-denied regular files, excluding denied files and symlinks) succeeds.
	fullSnap, err := MaterializeSnapshotDir(ws, nil, map[string]string{
		"src/main.go":  mainSHA,
		"src/extra.go": extraSHA,
	}, denyGlobs...)
	if err != nil {
		t.Fatalf("exact full manifest MaterializeSnapshotDir failed: %v", err)
	}
	defer fullSnap.Cleanup()
	if len(fullSnap.FileHashes) != 2 {
		t.Fatalf("expected 2 materialized files, got %+v", fullSnap.FileHashes)
	}

	// Partial filesToCopy with expectedHashes succeeds even when srcRoot has other files.
	partialSnap, err := MaterializeSnapshotDir(ws, []string{"src/main.go"}, map[string]string{
		"src/main.go": mainSHA,
	}, denyGlobs...)
	if err != nil {
		t.Fatalf("partial filesToCopy with expectedHashes failed: %v", err)
	}
	defer partialSnap.Cleanup()
	if len(partialSnap.FileHashes) != 1 || partialSnap.FileHashes["src/main.go"] != mainSHA {
		t.Fatalf("unexpected partial FileHashes: %+v", partialSnap.FileHashes)
	}
}
