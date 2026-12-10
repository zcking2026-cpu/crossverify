package sandbox

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func runGitTestCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestComputeWorkspaceFingerprintV2GitDirtyStagedUntrackedDeletedSensitivity(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	runGitTestCmd(t, repo, "init", "-b", "main")
	runGitTestCmd(t, repo, "config", "user.name", "test")
	runGitTestCmd(t, repo, "config", "user.email", "test@example.com")

	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	writeFile("a.txt", "v1\n")
	writeFile("b.txt", "keep\n")
	writeFile("sub/c.txt", "nested\n")
	runGitTestCmd(t, repo, "add", "-A")
	runGitTestCmd(t, repo, "commit", "-m", "initial")

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	// 1. Clean committed state
	snapClean, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 clean: %v", err)
	}
	fpClean, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint clean: %v", err)
	}
	if !IsV2WorkspaceFingerprint(fpClean) {
		t.Fatalf("expected v2 prefix, got %q", fpClean)
	}
	if fpClean != snapClean.Fingerprint {
		t.Fatalf("ComputeWorkspaceFingerprint %q != Snapshot.Fingerprint %q", fpClean, snapClean.Fingerprint)
	}
	if !snapClean.UsedGitFastPath {
		t.Fatalf("expected UsedGitFastPath=true for git repo")
	}
	if snapClean.FileCount != 3 {
		t.Fatalf("expected FileCount=3, got %d", snapClean.FileCount)
	}
	for _, p := range []string{"a.txt", "b.txt", "sub/c.txt"} {
		if !strings.HasPrefix(snapClean.FileHashes[p], "git:") {
			t.Fatalf("expected clean tracked FileHashes[%q] to start with git:, got %q", p, snapClean.FileHashes[p])
		}
	}

	// 2. Unstaged edit
	writeFile("a.txt", "v2\n")
	snapUnstaged, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 unstaged: %v", err)
	}
	fpUnstaged := snapUnstaged.Fingerprint
	if !IsV2WorkspaceFingerprint(fpUnstaged) || fpUnstaged == fpClean {
		t.Fatalf("unstaged edit should produce distinct v2 fingerprint: clean=%q unstaged=%q", fpClean, fpUnstaged)
	}
	if want := sha256HexString("v2\n"); snapUnstaged.FileHashes["a.txt"] != want {
		t.Fatalf("unstaged FileHashes[a.txt] = %q, want %q", snapUnstaged.FileHashes["a.txt"], want)
	}
	if !strings.HasPrefix(snapUnstaged.FileHashes["b.txt"], "git:") {
		t.Fatalf("untouched tracked file b.txt should retain git: blob hash, got %q", snapUnstaged.FileHashes["b.txt"])
	}

	// 3. Staged edit (even with identical bytes on disk)
	runGitTestCmd(t, repo, "add", "a.txt")
	fpStaged, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint staged: %v", err)
	}
	if !IsV2WorkspaceFingerprint(fpStaged) || fpStaged == fpUnstaged || fpStaged == fpClean {
		t.Fatalf("staged edit should produce distinct v2 fingerprint: clean=%q unstaged=%q staged=%q", fpClean, fpUnstaged, fpStaged)
	}

	// 4. Untracked file
	writeFile("untracked.txt", "hello untracked\n")
	snapUntracked, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 untracked: %v", err)
	}
	fpUntracked := snapUntracked.Fingerprint
	if !IsV2WorkspaceFingerprint(fpUntracked) || fpUntracked == fpStaged || fpUntracked == fpUnstaged || fpUntracked == fpClean {
		t.Fatalf("untracked file should produce distinct v2 fingerprint: got %q", fpUntracked)
	}
	if snapUntracked.FileCount != 4 {
		t.Fatalf("expected FileCount=4 with untracked file, got %d", snapUntracked.FileCount)
	}
	if want := sha256HexString("hello untracked\n"); snapUntracked.FileHashes["untracked.txt"] != want {
		t.Fatalf("untracked FileHashes[untracked.txt] = %q, want %q", snapUntracked.FileHashes["untracked.txt"], want)
	}

	// 5. File deletion (unstaged delete)
	if err := os.Remove(filepath.Join(repo, "b.txt")); err != nil {
		t.Fatalf("remove b.txt: %v", err)
	}
	snapDeleted, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 deleted: %v", err)
	}
	fpDeleted := snapDeleted.Fingerprint
	if !IsV2WorkspaceFingerprint(fpDeleted) ||
		fpDeleted == fpUntracked ||
		fpDeleted == fpStaged ||
		fpDeleted == fpUnstaged ||
		fpDeleted == fpClean {
		t.Fatalf("file deletion should produce distinct v2 fingerprint: got %q", fpDeleted)
	}
	if snapDeleted.FileCount != 3 {
		t.Fatalf("expected FileCount=3 after deleting b.txt, got %d", snapDeleted.FileCount)
	}
	if _, exists := snapDeleted.FileHashes["b.txt"]; exists {
		t.Fatalf("deleted file b.txt must be excluded from FileHashes")
	}

	// 6. Staged deletion also distinct
	runGitTestCmd(t, repo, "rm", "--quiet", "b.txt")
	fpStagedDelete, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint staged delete: %v", err)
	}
	if !IsV2WorkspaceFingerprint(fpStagedDelete) || fpStagedDelete == fpDeleted || fpStagedDelete == fpClean {
		t.Fatalf("staged deletion should produce distinct v2 fingerprint: got %q", fpStagedDelete)
	}

	// 7. Revert all changes back to clean commit -> exact original fingerprint!
	if err := os.Remove(filepath.Join(repo, "untracked.txt")); err != nil {
		t.Fatalf("remove untracked.txt: %v", err)
	}
	runGitTestCmd(t, repo, "reset", "--quiet", "HEAD")
	runGitTestCmd(t, repo, "checkout", "--", "a.txt", "b.txt")

	fpReverted, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint reverted: %v", err)
	}
	if fpReverted != fpClean {
		t.Fatalf("reverted fingerprint %q != original clean fingerprint %q", fpReverted, fpClean)
	}

	// 8. Staged rename removes old path and includes new path
	runGitTestCmd(t, repo, "mv", "a.txt", "a_renamed.txt")
	snapRenamed, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 rename: %v", err)
	}
	if snapRenamed.Fingerprint == fpClean {
		t.Fatalf("rename must change fingerprint")
	}
	if _, hasOld := snapRenamed.FileHashes["a.txt"]; hasOld {
		t.Fatalf("rename source a.txt must not remain in FileHashes")
	}
	if _, hasNew := snapRenamed.FileHashes["a_renamed.txt"]; !hasNew {
		t.Fatalf("rename destination a_renamed.txt missing from FileHashes")
	}
}

func TestComputeWorkspaceFingerprintV2LargeGitRepo5100FilesOver100MiB(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy 5100-file/105MiB scale test in -short mode; covered by linux-full & ci-full")
	}
	t.Parallel()
	startTotal := time.Now()
	repo := t.TempDir()
	runGitTestCmd(t, repo, "init", "-b", "main")
	runGitTestCmd(t, repo, "config", "user.name", "test")
	runGitTestCmd(t, repo, "config", "user.email", "test@example.com")
	runGitTestCmd(t, repo, "config", "core.compression", "0")

	// Create 5,100 small tracked files across 51 directories.
	const numDirs = 51
	const filesPerDir = 100
	smallPayload := []byte("tracked-file-ok\n")
	for d := 0; d < numDirs; d++ {
		dirPath := filepath.Join(repo, fmt.Sprintf("dir_%02d", d))
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dirPath, err)
		}
		for f := 0; f < filesPerDir; f++ {
			filePath := filepath.Join(dirPath, fmt.Sprintf("f_%03d.txt", f))
			if err := os.WriteFile(filePath, smallPayload, 0o600); err != nil {
				t.Fatalf("write %s: %v", filePath, err)
			}
		}
	}

	// Stream-write a 105 MiB file without holding 105 MiB in RAM at once.
	const largeSizeMiB = 105
	largePath := filepath.Join(repo, "large_blob.bin")
	lf, err := os.Create(largePath)
	if err != nil {
		t.Fatalf("create large file: %v", err)
	}
	chunk := make([]byte, 1024*1024)
	for i := 0; i < largeSizeMiB; i++ {
		if _, werr := lf.Write(chunk); werr != nil {
			_ = lf.Close()
			t.Fatalf("write large chunk %d: %v", i, werr)
		}
	}
	if err := lf.Close(); err != nil {
		t.Fatalf("close large file: %v", err)
	}

	runGitTestCmd(t, repo, "add", "-A")
	runGitTestCmd(t, repo, "commit", "-q", "-m", "large synthetic repo")
	setupElapsed := time.Since(startTotal)

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	t0 := time.Now()
	snap, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	snapElapsed := time.Since(t0)
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 large repo: %v", err)
	}
	if !snap.UsedGitFastPath {
		t.Fatalf("expected UsedGitFastPath=true on large Git repo")
	}
	if snap.FileCount < 5101 {
		t.Fatalf("expected FileCount >= 5101, got %d", snap.FileCount)
	}
	if !IsV2WorkspaceFingerprint(snap.Fingerprint) {
		t.Fatalf("expected v2: prefix, got %q", snap.Fingerprint)
	}
	if !strings.HasPrefix(snap.FileHashes["large_blob.bin"], "git:") {
		t.Fatalf("expected large_blob.bin to use git: blob hash in fast path, got %q", snap.FileHashes["large_blob.bin"])
	}

	t1 := time.Now()
	fpOnly, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
	fpElapsed := time.Since(t1)
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint large repo: %v", err)
	}
	if fpOnly != snap.Fingerprint {
		t.Fatalf("ComputeWorkspaceFingerprint %q != Snapshot.Fingerprint %q", fpOnly, snap.Fingerprint)
	}

	// 1-byte dirty edit on one of the 5,100 files must be detected immediately.
	targetSmall := filepath.Join(repo, "dir_25", "f_050.txt")
	if err := os.WriteFile(targetSmall, []byte("tracked-file-ok!"), 0o600); err != nil {
		t.Fatalf("modify targetSmall: %v", err)
	}
	fpDirtySmall, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFingerprint after 1-byte small edit: %v", err)
	}
	if !IsV2WorkspaceFingerprint(fpDirtySmall) || fpDirtySmall == snap.Fingerprint {
		t.Fatalf("1-byte edit on 5,100-file repo was not detected: clean=%q dirty=%q", snap.Fingerprint, fpDirtySmall)
	}

	// Restore small file and verify 1-byte dirty edit on the 105 MiB file is stream-hashed cleanly.
	if err := os.WriteFile(targetSmall, smallPayload, 0o600); err != nil {
		t.Fatalf("restore targetSmall: %v", err)
	}
	rwf, err := os.OpenFile(largePath, os.O_RDWR, 0o600)
	if err != nil {
		t.Fatalf("open large_blob.bin for 1-byte edit: %v", err)
	}
	if _, err := rwf.WriteAt([]byte{'Z'}, 0); err != nil {
		_ = rwf.Close()
		t.Fatalf("writeAt large_blob.bin: %v", err)
	}
	if err := rwf.Close(); err != nil {
		t.Fatalf("close large_blob.bin: %v", err)
	}
	snapDirtyLarge, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 after 1-byte 105MiB edit: %v", err)
	}
	if snapDirtyLarge.Fingerprint == snap.Fingerprint {
		t.Fatalf("1-byte dirty edit on 105 MiB file was not detected")
	}
	if strings.HasPrefix(snapDirtyLarge.FileHashes["large_blob.bin"], "git:") || len(snapDirtyLarge.FileHashes["large_blob.bin"]) != 64 {
		t.Fatalf("expected live 64-hex SHA-256 for dirty 105 MiB file, got %q", snapDirtyLarge.FileHashes["large_blob.bin"])
	}

	// Untracked file on top of 5,100-file repo must also be detected.
	if err := os.WriteFile(filepath.Join(repo, "extra_untracked.txt"), []byte("new\n"), 0o600); err != nil {
		t.Fatalf("write extra_untracked.txt: %v", err)
	}
	snapUntracked, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 with untracked: %v", err)
	}
	if snapUntracked.Fingerprint == snapDirtyLarge.Fingerprint || snapUntracked.FileCount != snap.FileCount+1 {
		t.Fatalf("untracked file not detected cleanly: count=%d fp=%q", snapUntracked.FileCount, snapUntracked.Fingerprint)
	}

	t.Logf("large repo timings: setup=%v snapshot=%v fingerprint=%v total=%v", setupElapsed, snapElapsed, fpElapsed, time.Since(startTotal))
}

func TestComputeWorkspaceFingerprintV2NonGitStreamingAndExcludeSensitive(t *testing.T) {
	t.Parallel()
	t.Run("non_git_over_2100_files_exceeds_v1_limit", func(t *testing.T) {
		ws := t.TempDir()
		const totalFiles = 2150
		for i := 0; i < totalFiles; i++ {
			dir := filepath.Join(ws, fmt.Sprintf("pkg_%02d", i/100))
			if i%100 == 0 {
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatalf("mkdir %s: %v", dir, err)
				}
			}
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f_%04d.txt", i)), []byte("data\n"), 0o600); err != nil {
				t.Fatalf("write file %d: %v", i, err)
			}
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		// Legacy v1 fails at 2,000 files.
		if _, err := sb.HashWorkspaceTree(); err == nil {
			t.Fatalf("expected legacy HashWorkspaceTree to reject >2000 files")
		}

		snap, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFileSnapshotV2 >2100 non-git files failed: %v", err)
		}
		if snap.UsedGitFastPath {
			t.Fatalf("expected UsedGitFastPath=false for non-git dir")
		}
		if snap.FileCount != totalFiles {
			t.Fatalf("expected FileCount=%d, got %d", totalFiles, snap.FileCount)
		}
		if !IsV2WorkspaceFingerprint(snap.Fingerprint) {
			t.Fatalf("expected v2: prefix, got %q", snap.Fingerprint)
		}
		if got, want := snap.FileHashes["pkg_00/f_0000.txt"], sha256HexString("data\n"); got != want {
			t.Fatalf("FileHashes[pkg_00/f_0000.txt] = %q, want %q", got, want)
		}

		// Modifying one file updates the non-Git fingerprint.
		if err := os.WriteFile(filepath.Join(ws, "pkg_21", "f_2149.txt"), []byte("changed\n"), 0o600); err != nil {
			t.Fatalf("modify file: %v", err)
		}
		fp2, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFingerprint after edit: %v", err)
		}
		if fp2 == snap.Fingerprint {
			t.Fatalf("expected non-git fingerprint change after file edit")
		}
	})

	t.Run("non_git_streaming_over_50MiB_exceeds_v1_limit", func(t *testing.T) {
		ws := t.TempDir()
		bigPath := filepath.Join(ws, "stream_60mb.bin")
		f, err := os.Create(bigPath)
		if err != nil {
			t.Fatalf("create 60MB file: %v", err)
		}
		block := make([]byte, 1024*1024)
		for i := 0; i < 60; i++ {
			if _, werr := f.Write(block); werr != nil {
				_ = f.Close()
				t.Fatalf("write block %d: %v", i, werr)
			}
		}
		if err := f.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		if _, err := sb.HashWorkspaceTree(); err == nil {
			t.Fatalf("expected legacy HashWorkspaceTree to reject >50 MiB")
		}
		fp, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFingerprint 60MB non-git failed: %v", err)
		}
		if !IsV2WorkspaceFingerprint(fp) {
			t.Fatalf("expected v2: fingerprint, got %q", fp)
		}
	})

	t.Run("exclude_sensitive_non_git_and_git", func(t *testing.T) {
		ws := t.TempDir()
		files := map[string]string{
			"main.go":                   "package main\n",
			".env":                      "SECRET=alpha\n",
			"certs/server.pem":          "PEMDATA\n",
			"secrets/token.txt":         "TOKEN=1\n",
			"custom_denied/private.txt": "PRIVATE=1\n",
		}
		for rel, body := range files {
			full := filepath.Join(ws, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir: %v", err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}

		sb, err := New(ws, nil, []string{"custom_denied/**"})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		snapAll, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: false})
		if err != nil {
			t.Fatalf("ExcludeSensitive=false: %v", err)
		}
		if snapAll.FileCount != 5 {
			t.Fatalf("expected FileCount=5 with ExcludeSensitive=false, got %d", snapAll.FileCount)
		}

		snapFiltered, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ExcludeSensitive=true: %v", err)
		}
		if snapFiltered.FileCount != 1 {
			t.Fatalf("expected FileCount=1 with ExcludeSensitive=true, got %d (%v)", snapFiltered.FileCount, snapFiltered.FileHashes)
		}
		if _, ok := snapFiltered.FileHashes["main.go"]; !ok {
			t.Fatalf("expected main.go in filtered snapshot")
		}

		// Mutating .env, server.pem, secrets/, custom_denied/ must NOT change ExcludeSensitive=true fingerprint,
		// while changing ExcludeSensitive=false fingerprint.
		if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET=beta\n"), 0o600); err != nil {
			t.Fatalf("update .env: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "custom_denied", "new.txt"), []byte("NEW\n"), 0o600); err != nil {
			t.Fatalf("write custom_denied/new.txt: %v", err)
		}
		fpFilteredAfter, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ExcludeSensitive=true after sensitive edits: %v", err)
		}
		if fpFilteredAfter != snapFiltered.Fingerprint {
			t.Fatalf("ExcludeSensitive=true fingerprint changed after sensitive edit: before=%q after=%q", snapFiltered.Fingerprint, fpFilteredAfter)
		}
		fpAllAfter, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{ExcludeSensitive: false})
		if err != nil {
			t.Fatalf("ExcludeSensitive=false after sensitive edits: %v", err)
		}
		if fpAllAfter == snapAll.Fingerprint {
			t.Fatalf("ExcludeSensitive=false fingerprint did not change after .env edit")
		}

		// Also verify ExcludeSensitive=true inside a Git repo with tracked & untracked sensitive files.
		runGitTestCmd(t, ws, "init", "-b", "main")
		runGitTestCmd(t, ws, "config", "user.name", "test")
		runGitTestCmd(t, ws, "config", "user.email", "test@example.com")
		runGitTestCmd(t, ws, "add", "main.go", ".env")
		runGitTestCmd(t, ws, "commit", "-q", "-m", "init")

		gitSnapFiltered, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("git ExcludeSensitive=true: %v", err)
		}
		if !gitSnapFiltered.UsedGitFastPath || gitSnapFiltered.FileCount != 1 {
			t.Fatalf("expected git ExcludeSensitive=true FileCount=1, got fast=%v count=%d (%v)", gitSnapFiltered.UsedGitFastPath, gitSnapFiltered.FileCount, gitSnapFiltered.FileHashes)
		}
		if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET=gamma\n"), 0o600); err != nil {
			t.Fatalf("update tracked .env: %v", err)
		}
		gitFpAfter, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("git ExcludeSensitive=true after .env edit: %v", err)
		}
		if gitFpAfter != gitSnapFiltered.Fingerprint {
			t.Fatalf("git ExcludeSensitive=true fingerprint changed on tracked .env mutation")
		}
	})

	t.Run("nested_subdir_in_parent_git_repo_uses_non_git_fallback", func(t *testing.T) {
		repo := t.TempDir()
		runGitTestCmd(t, repo, "init", "-b", "main")
		runGitTestCmd(t, repo, "config", "user.name", "test")
		runGitTestCmd(t, repo, "config", "user.email", "test@example.com")
		if err := os.MkdirAll(filepath.Join(repo, "sub"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repo, "root_only.go"), []byte("package root\n"), 0o600); err != nil {
			t.Fatalf("write root_only.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repo, "sub", "child.go"), []byte("package sub\n"), 0o600); err != nil {
			t.Fatalf("write child.go: %v", err)
		}
		runGitTestCmd(t, repo, "add", "-A")
		runGitTestCmd(t, repo, "commit", "-q", "-m", "init")

		subSB, err := New(filepath.Join(repo, "sub"), nil, nil)
		if err != nil {
			t.Fatalf("New subSB: %v", err)
		}
		snap, err := subSB.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("subSB ComputeWorkspaceFileSnapshotV2: %v", err)
		}
		if snap.UsedGitFastPath {
			t.Fatalf("expected UsedGitFastPath=false for nested subdir inside parent Git repo")
		}
		if snap.FileCount != 1 {
			t.Fatalf("expected FileCount=1 for nested subdir, got %d (%v)", snap.FileCount, snap.FileHashes)
		}
		if _, ok := snap.FileHashes["child.go"]; !ok {
			t.Fatalf("expected child.go in nested subdir snapshot, got %v", snap.FileHashes)
		}
		if _, hasRoot := snap.FileHashes["root_only.go"]; hasRoot {
			t.Fatalf("parent repo file leaked into nested subdir snapshot")
		}
	})

	t.Run("non_git_custom_bounds_and_v1_v2_compatibility_helper", func(t *testing.T) {
		ws := t.TempDir()
		for i := 0; i < 4; i++ {
			if err := os.WriteFile(filepath.Join(ws, fmt.Sprintf("f%d.txt", i)), []byte("0123456789"), 0o600); err != nil {
				t.Fatalf("write: %v", err)
			}
		}
		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		// Legacy v1 compatibility check
		v1, err := sb.HashWorkspaceTree()
		if err != nil {
			t.Fatalf("HashWorkspaceTree v1: %v", err)
		}
		if len(v1) != 64 || IsV2WorkspaceFingerprint(v1) {
			t.Fatalf("expected 64-hex legacy v1 digest with IsV2WorkspaceFingerprint=false, got %q", v1)
		}
		if IsV2WorkspaceFingerprint("") || IsV2WorkspaceFingerprint("v1:"+v1) {
			t.Fatalf("empty or v1: prefixed strings must return false for IsV2WorkspaceFingerprint")
		}

		v2, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFingerprint v2: %v", err)
		}
		if !IsV2WorkspaceFingerprint(v2) || !IsV2WorkspaceFingerprint("  "+v2+"\n") {
			t.Fatalf("expected IsV2WorkspaceFingerprint=true for %q", v2)
		}

		// File count bound
		if _, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{MaxNonGitFiles: 3}); err == nil {
			t.Fatalf("expected error when files exceed MaxNonGitFiles=3")
		}
		if _, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{MaxNonGitFiles: 4}); err != nil {
			t.Fatalf("expected success when files == MaxNonGitFiles=4: %v", err)
		}

		// Byte budget bound
		if _, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{MaxNonGitBytes: 35}); err == nil {
			t.Fatalf("expected error when bytes exceed MaxNonGitBytes=35")
		}
		if _, err := sb.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{MaxNonGitBytes: 40}); err != nil {
			t.Fatalf("expected success when bytes == MaxNonGitBytes=40: %v", err)
		}
	})

	t.Run("symlink_handling_exclude_sensitive_vs_include", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "target.txt"), []byte("hello\n"), 0o600); err != nil {
			t.Fatalf("write target: %v", err)
		}
		linkPath := filepath.Join(ws, "link.txt")
		if err := os.Symlink("target.txt", linkPath); err != nil {
			t.Skipf("symlink creation unsupported in this environment: %v", err)
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		snapIncl, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: false})
		if err != nil {
			t.Fatalf("ExcludeSensitive=false with symlink: %v", err)
		}
		if snapIncl.FileCount != 2 {
			t.Fatalf("expected FileCount=2 including symlink, got %d", snapIncl.FileCount)
		}

		snapExcl, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ExcludeSensitive=true with symlink: %v", err)
		}
		if snapExcl.FileCount != 1 {
			t.Fatalf("expected FileCount=1 skipping symlink when ExcludeSensitive=true, got %d", snapExcl.FileCount)
		}

		// Changing symlink target must update ExcludeSensitive=false fingerprint while ExcludeSensitive=true remains invariant.
		if err := os.WriteFile(filepath.Join(ws, "other.txt"), []byte("other\n"), 0o600); err != nil {
			t.Fatalf("write other.txt: %v", err)
		}
		snapExclOther, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ExcludeSensitive=true after other.txt: %v", err)
		}
		if err := os.Remove(linkPath); err != nil {
			t.Fatalf("remove old symlink: %v", err)
		}
		if err := os.Symlink("other.txt", linkPath); err != nil {
			t.Fatalf("recreate symlink: %v", err)
		}
		snapIncl2, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: false})
		if err != nil {
			t.Fatalf("ExcludeSensitive=false after symlink retarget: %v", err)
		}
		if snapIncl2.Fingerprint == snapIncl.Fingerprint {
			t.Fatalf("expected symlink retarget to change ExcludeSensitive=false fingerprint")
		}
		snapExcl2, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ExcludeSensitive=true after symlink retarget: %v", err)
		}
		if snapExcl2.Fingerprint != snapExclOther.Fingerprint {
			t.Fatalf("expected symlink retarget to leave ExcludeSensitive=true fingerprint unchanged")
		}
	})

	t.Run("git_unborn_head_spaces_cjk_deleted_replaced_and_nil_sandbox", func(t *testing.T) {
		var nilSB *Sandbox
		if _, err := nilSB.ComputeWorkspaceFingerprint(WorkspaceFingerprintOptions{}); err == nil {
			t.Fatalf("expected error on nil sandbox")
		}

		repo := t.TempDir()
		runGitTestCmd(t, repo, "init", "-b", "main")
		runGitTestCmd(t, repo, "config", "user.name", "test")
		runGitTestCmd(t, repo, "config", "user.email", "test@example.com")

		sb, err := New(repo, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		snapEmpty, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("empty unborn HEAD repo failed: %v", err)
		}
		if !snapEmpty.UsedGitFastPath || snapEmpty.FileCount != 0 || !IsV2WorkspaceFingerprint(snapEmpty.Fingerprint) {
			t.Fatalf("unexpected empty unborn HEAD snapshot: %+v", snapEmpty)
		}

		// Filenames with spaces and CJK UTF-8 characters.
		cjkRel := "目录/my file 中文.txt"
		fullCJK := filepath.Join(repo, filepath.FromSlash(cjkRel))
		if err := os.MkdirAll(filepath.Dir(fullCJK), 0o755); err != nil {
			t.Fatalf("mkdir CJK: %v", err)
		}
		if err := os.WriteFile(fullCJK, []byte("initial\n"), 0o600); err != nil {
			t.Fatalf("write CJK: %v", err)
		}
		snapUntracked, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("unborn HEAD untracked CJK: %v", err)
		}
		if snapUntracked.FileCount != 1 {
			t.Fatalf("expected FileCount=1, got %d", snapUntracked.FileCount)
		}
		if _, ok := snapUntracked.FileHashes[cjkRel]; !ok {
			t.Fatalf("missing CJK/space key %q in FileHashes: %v", cjkRel, snapUntracked.FileHashes)
		}

		runGitTestCmd(t, repo, "add", "-A")
		runGitTestCmd(t, repo, "commit", "-q", "-m", "init")

		// Staged deletion replaced by untracked file on the exact same path (D  + ??).
		runGitTestCmd(t, repo, "rm", "-q", cjkRel)
		if err := os.MkdirAll(filepath.Dir(fullCJK), 0o755); err != nil {
			t.Fatalf("mkdir CJK recreate: %v", err)
		}
		if err := os.WriteFile(fullCJK, []byte("replacement\n"), 0o600); err != nil {
			t.Fatalf("recreate CJK: %v", err)
		}
		snapReplaced, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{})
		if err != nil {
			t.Fatalf("D + ?? snapshot: %v", err)
		}
		if snapReplaced.FileCount != 1 {
			t.Fatalf("expected FileCount=1 for D + ??, got %d (%v)", snapReplaced.FileCount, snapReplaced.FileHashes)
		}
		if got, want := snapReplaced.FileHashes[cjkRel], sha256HexString("replacement\n"); got != want {
			t.Fatalf("D + ?? FileHashes[%q] = %q, want %q", cjkRel, got, want)
		}
	})
}

func runGitTestOutput(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, string(out))
	}
	return strings.TrimSpace(string(out))
}

func TestComputeWorkspaceFileSnapshotV2SubmoduleMetadataSeparation(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	subRepo := filepath.Join(parent, "sub_upstream")
	mainRepo := filepath.Join(parent, "main_repo")
	for _, d := range []string{subRepo, mainRepo} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	runGitTestCmd(t, subRepo, "init", "-b", "main")
	runGitTestCmd(t, subRepo, "config", "user.name", "test")
	runGitTestCmd(t, subRepo, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(subRepo, "sub.txt"), []byte("sub-v1\n"), 0o600); err != nil {
		t.Fatalf("write sub.txt v1: %v", err)
	}
	runGitTestCmd(t, subRepo, "add", "-A")
	runGitTestCmd(t, subRepo, "commit", "-q", "-m", "sub v1")
	subC1 := runGitTestOutput(t, subRepo, "rev-parse", "HEAD")

	if err := os.WriteFile(filepath.Join(subRepo, "sub.txt"), []byte("sub-v2\n"), 0o600); err != nil {
		t.Fatalf("write sub.txt v2: %v", err)
	}
	runGitTestCmd(t, subRepo, "add", "-A")
	runGitTestCmd(t, subRepo, "commit", "-q", "-m", "sub v2")
	subC2 := runGitTestOutput(t, subRepo, "rev-parse", "HEAD")

	runGitTestCmd(t, mainRepo, "init", "-b", "main")
	runGitTestCmd(t, mainRepo, "config", "user.name", "test")
	runGitTestCmd(t, mainRepo, "config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(mainRepo, "main.go"), []byte("package main\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	runGitTestCmd(t, mainRepo, "add", "main.go")
	runGitTestCmd(t, mainRepo, "commit", "-q", "-m", "init main")
	runGitTestCmd(t, mainRepo, "-c", "protocol.file.allow=always", "submodule", "add", subRepo, "deps/sub")
	runGitTestCmd(t, filepath.Join(mainRepo, "deps", "sub"), "checkout", "-q", subC1)
	runGitTestCmd(t, mainRepo, "add", ".gitmodules", "deps/sub")
	runGitTestCmd(t, mainRepo, "commit", "-q", "-m", "add submodule at c1")

	sb, err := New(mainRepo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	snap1, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 clean submodule: %v", err)
	}
	if !snap1.UsedGitFastPath {
		t.Fatalf("expected UsedGitFastPath=true")
	}
	if _, hasSub := snap1.FileHashes["deps/sub"]; hasSub {
		t.Fatalf("gitlink deps/sub must NOT appear in FileHashes: %+v", snap1.FileHashes)
	}
	for k := range snap1.FileHashes {
		if strings.HasPrefix(k, "deps/sub/") {
			t.Fatalf("submodule child %q must NOT appear in FileHashes: %+v", k, snap1.FileHashes)
		}
	}
	if _, hasMain := snap1.FileHashes["main.go"]; !hasMain {
		t.Fatalf("expected main.go in FileHashes: %+v", snap1.FileHashes)
	}
	if _, hasModules := snap1.FileHashes[".gitmodules"]; !hasModules {
		t.Fatalf("expected .gitmodules in FileHashes: %+v", snap1.FileHashes)
	}
	if snap1.MetadataHashes["deps/sub"] != "git:"+subC1 {
		t.Fatalf("expected MetadataHashes[deps/sub]=git:%s, got %+v", subC1, snap1.MetadataHashes)
	}

	// Moving submodule HEAD in working tree must update Fingerprint & MetadataHashes while keeping FileHashes regular-only.
	runGitTestCmd(t, filepath.Join(mainRepo, "deps", "sub"), "checkout", "-q", subC2)
	snapMoved, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 moved submodule HEAD: %v", err)
	}
	if snapMoved.Fingerprint == snap1.Fingerprint {
		t.Fatalf("submodule HEAD move must change v2 fingerprint")
	}
	if _, hasSub := snapMoved.FileHashes["deps/sub"]; hasSub {
		t.Fatalf("moved gitlink deps/sub must NOT appear in FileHashes: %+v", snapMoved.FileHashes)
	}
	if snapMoved.MetadataHashes["deps/sub"] != "git:"+subC2 {
		t.Fatalf("expected MetadataHashes[deps/sub]=git:%s after HEAD move, got %+v", subC2, snapMoved.MetadataHashes)
	}

	// Committing the submodule bump in superproject also produces distinct fingerprint and clean MetadataHashes.
	runGitTestCmd(t, mainRepo, "add", "deps/sub")
	runGitTestCmd(t, mainRepo, "commit", "-q", "-m", "bump submodule to c2")
	snapCommitted, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 committed submodule bump: %v", err)
	}
	if snapCommitted.Fingerprint == snap1.Fingerprint {
		t.Fatalf("committed submodule bump must change v2 fingerprint")
	}
	if _, hasSub := snapCommitted.FileHashes["deps/sub"]; hasSub {
		t.Fatalf("committed gitlink deps/sub must NOT appear in FileHashes: %+v", snapCommitted.FileHashes)
	}
	if snapCommitted.MetadataHashes["deps/sub"] != "git:"+subC2 {
		t.Fatalf("expected committed MetadataHashes[deps/sub]=git:%s, got %+v", subC2, snapCommitted.MetadataHashes)
	}
}

func TestComputeWorkspaceFileSnapshotV2SparseCheckoutMetadataSeparation(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	runGitTestCmd(t, repo, "init", "-b", "main")
	runGitTestCmd(t, repo, "config", "user.name", "test")
	runGitTestCmd(t, repo, "config", "user.email", "test@example.com")

	writeFile := func(rel, content string) {
		t.Helper()
		full := filepath.Join(repo, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	writeFile("included/keep.go", "package included\n")
	writeFile("excluded/skip.go", "package excluded // v1\n")
	writeFile("excluded/deep/omit.txt", "omit v1\n")
	runGitTestCmd(t, repo, "add", "-A")
	runGitTestCmd(t, repo, "commit", "-q", "-m", "v1")

	// Prepare branch v2 that updates an excluded sparse file without touching included/keep.go.
	runGitTestCmd(t, repo, "checkout", "-q", "-b", "v2")
	writeFile("excluded/skip.go", "package excluded // v2\n")
	runGitTestCmd(t, repo, "add", "excluded/skip.go")
	runGitTestCmd(t, repo, "commit", "-q", "-m", "v2 excluded change")
	runGitTestCmd(t, repo, "checkout", "-q", "main")

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	snapFull, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 full: %v", err)
	}
	if len(snapFull.FileHashes) != 3 {
		t.Fatalf("expected 3 FileHashes in full checkout, got %+v", snapFull.FileHashes)
	}

	// Enable sparse checkout keeping ONLY included/.
	runGitTestCmd(t, repo, "sparse-checkout", "init", "--no-cone")
	runGitTestCmd(t, repo, "sparse-checkout", "set", "--no-cone", "/included/")
	if _, lerr := os.Lstat(filepath.Join(repo, "excluded", "skip.go")); !os.IsNotExist(lerr) {
		t.Fatalf("expected excluded/skip.go to be absent on disk under sparse checkout, lerr=%v", lerr)
	}

	snapSparse1, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 sparse v1: %v", err)
	}
	if snapSparse1.Fingerprint == snapFull.Fingerprint {
		t.Fatalf("sparse checkout should produce distinct fingerprint from full checkout")
	}
	if len(snapSparse1.FileHashes) != 1 {
		t.Fatalf("expected only included/keep.go in sparse FileHashes, got %+v", snapSparse1.FileHashes)
	}
	if _, ok := snapSparse1.FileHashes["included/keep.go"]; !ok {
		t.Fatalf("missing included/keep.go in sparse FileHashes: %+v", snapSparse1.FileHashes)
	}
	for _, omitted := range []string{"excluded/skip.go", "excluded/deep/omit.txt"} {
		if _, leaked := snapSparse1.FileHashes[omitted]; leaked {
			t.Fatalf("sparse-omitted file %q leaked into FileHashes", omitted)
		}
		if !strings.HasPrefix(snapSparse1.MetadataHashes[omitted], "git:") {
			t.Fatalf("expected sparse-omitted file %q in MetadataHashes, got %+v", omitted, snapSparse1.MetadataHashes)
		}
	}

	// Switching to branch v2 changes only a sparse-omitted file's index OID:
	// Fingerprint and MetadataHashes must drift while FileHashes still contains only checked-out files.
	runGitTestCmd(t, repo, "checkout", "-q", "v2")
	snapSparse2, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 sparse v2: %v", err)
	}
	if snapSparse2.Fingerprint == snapSparse1.Fingerprint {
		t.Fatalf("changing sparse-omitted file index OID must trigger v2 fingerprint drift")
	}
	if snapSparse2.MetadataHashes["excluded/skip.go"] == snapSparse1.MetadataHashes["excluded/skip.go"] {
		t.Fatalf("expected MetadataHashes[excluded/skip.go] to update on v2 checkout")
	}
	if len(snapSparse2.FileHashes) != 1 || snapSparse2.FileHashes["included/keep.go"] == "" {
		t.Fatalf("expected sparse v2 FileHashes to contain only included/keep.go, got %+v", snapSparse2.FileHashes)
	}
}

func TestComputeWorkspaceFileSnapshotV2GitSymlinkMetadataSeparation(t *testing.T) {
	t.Parallel()
	repo := t.TempDir()
	runGitTestCmd(t, repo, "init", "-b", "main")
	runGitTestCmd(t, repo, "config", "user.name", "test")
	runGitTestCmd(t, repo, "config", "user.email", "test@example.com")

	if err := os.WriteFile(filepath.Join(repo, "target.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatalf("write target.txt: %v", err)
	}
	// Hash symlink target payload as a Git blob and stage as mode 120000 so the test covers
	// tracked Git symlinks deterministically even on platforms without symlink permissions.
	hashCmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
	hashCmd.Stdin = strings.NewReader("target.txt")
	out, err := hashCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git hash-object: %v\n%s", err, string(out))
	}
	linkOID := strings.TrimSpace(string(out))
	runGitTestCmd(t, repo, "add", "target.txt")
	runGitTestCmd(t, repo, "update-index", "--add", "--cacheinfo", "120000,"+linkOID+",link.txt")
	runGitTestCmd(t, repo, "commit", "-q", "-m", "add symlink")
	if err := os.Symlink("target.txt", filepath.Join(repo, "link.txt")); err == nil {
		// Ensure clean working tree when OS symlinks are supported.
		runGitTestCmd(t, repo, "checkout", "--", "link.txt")
	} else {
		// On Windows without symlink privilege, mark assume-unchanged or write matching file bytes
		// so status doesn't mark link.txt deleted; either way mode 120000 stays in the index.
		runGitTestCmd(t, repo, "update-index", "--skip-worktree", "link.txt")
	}

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	snapIncl, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: false})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 ExcludeSensitive=false: %v", err)
	}
	if _, hasLink := snapIncl.FileHashes["link.txt"]; hasLink {
		t.Fatalf("git symlink link.txt must NOT appear in FileHashes: %+v", snapIncl.FileHashes)
	}
	if snapIncl.MetadataHashes["link.txt"] != "git:"+linkOID {
		t.Fatalf("expected MetadataHashes[link.txt]=git:%s, got %+v", linkOID, snapIncl.MetadataHashes)
	}
	if _, hasTarget := snapIncl.FileHashes["target.txt"]; !hasTarget {
		t.Fatalf("expected target.txt in FileHashes: %+v", snapIncl.FileHashes)
	}

	snapExcl, err := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 ExcludeSensitive=true: %v", err)
	}
	if _, hasLink := snapExcl.FileHashes["link.txt"]; hasLink {
		t.Fatalf("link.txt leaked into FileHashes with ExcludeSensitive=true")
	}
	if _, hasLinkMeta := snapExcl.MetadataHashes["link.txt"]; hasLinkMeta {
		t.Fatalf("expected symlink link.txt excluded from MetadataHashes when ExcludeSensitive=true, got %+v", snapExcl.MetadataHashes)
	}
}
