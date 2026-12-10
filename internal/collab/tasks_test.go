package collab

import (
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

func gitBlobSHA1Hex(data []byte) string {
	h := sha1.New()
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(data)) + "\x00"))
	_, _ = h.Write(data)
	return "git:" + hex.EncodeToString(h.Sum(nil))
}

func gitBlobSHA256Hex(data []byte) string {
	h := sha256.New()
	_, _ = h.Write([]byte("blob " + strconv.Itoa(len(data)) + "\x00"))
	_, _ = h.Write(data)
	return "git:" + hex.EncodeToString(h.Sum(nil))
}

func TestMaterializeSnapshotDirScaleOver5000FilesAndGitBlobs(t *testing.T) {
	if testing.Short() {
		t.Skip("skipping heavy 5000-file snapshot scale test in -short mode; covered by linux-full & ci-full")
	}
	ws := t.TempDir()
	const totalFiles = 5050

	expectedMixed := make(map[string]string, totalFiles)
	expectedRaw := make(map[string]string, totalFiles)
	var sha1SampleRel, sha256SampleRel, rawSampleRel string

	for i := 0; i < totalFiles; i++ {
		dirRel := fmt.Sprintf("pkg_%02d", i/100)
		dirAbs := filepath.Join(ws, dirRel)
		if i%100 == 0 {
			if err := os.MkdirAll(dirAbs, 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", dirAbs, err)
			}
		}
		fileName := fmt.Sprintf("file_%04d.txt", i)
		rel := dirRel + "/" + fileName
		content := []byte(fmt.Sprintf("payload-%04d\n", i))
		if err := os.WriteFile(filepath.Join(dirAbs, fileName), content, 0o644); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
		rawHash := sha256HexString(content)
		expectedRaw[rel] = rawHash
		switch i % 3 {
		case 0:
			expectedMixed[rel] = gitBlobSHA1Hex(content)
			if sha1SampleRel == "" {
				sha1SampleRel = rel
			}
		case 1:
			expectedMixed[rel] = gitBlobSHA256Hex(content)
			if sha256SampleRel == "" {
				sha256SampleRel = rel
			}
		default:
			expectedMixed[rel] = rawHash
			if rawSampleRel == "" {
				rawSampleRel = rel
			}
		}
	}

	matMixed, err := MaterializeSnapshotDir(ws, nil, expectedMixed)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir >5000 mixed files failed: %v", err)
	}
	defer matMixed.Cleanup()

	if len(matMixed.FileHashes) != totalFiles {
		t.Fatalf("expected %d materialized FileHashes, got %d", totalFiles, len(matMixed.FileHashes))
	}
	if matMixed.SnapshotSHA == "" {
		t.Fatalf("expected non-empty SnapshotSHA")
	}
	for rel, wantRaw := range expectedRaw {
		if got := matMixed.FileHashes[rel]; got != wantRaw {
			t.Fatalf("matMixed.FileHashes[%q] = %q, want raw sha256 %q", rel, got, wantRaw)
		}
	}

	// Pure raw SHA-256 verification on the same 5,050 files must yield the identical SnapshotSHA.
	matRaw, err := MaterializeSnapshotDir(ws, nil, expectedRaw)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir >5000 raw files failed: %v", err)
	}
	defer matRaw.Cleanup()
	if matRaw.SnapshotSHA != matMixed.SnapshotSHA {
		t.Fatalf("SnapshotSHA mismatch between git-verified and raw-verified snapshots: %q vs %q", matMixed.SnapshotSHA, matRaw.SnapshotSHA)
	}

	// Verify tamper rejection for ALL three hash modes (raw SHA-256, git:<40hex>, git:<64hex>).
	tamperCases := []struct {
		name      string
		rel       string
		newBytes  []byte
		origBytes []byte
	}{
		{
			name:      "tampered_git_sha1_blob",
			rel:       sha1SampleRel,
			newBytes:  []byte("tampered-sha1\n"),
			origBytes: []byte("payload-0000\n"),
		},
		{
			name:      "tampered_git_sha256_blob",
			rel:       sha256SampleRel,
			newBytes:  []byte("tampered-256!\n"),
			origBytes: []byte("payload-0001\n"),
		},
		{
			name:      "tampered_raw_sha256",
			rel:       rawSampleRel,
			newBytes:  []byte("tampered-raw!\n"),
			origBytes: []byte("payload-0002\n"),
		},
	}

	for _, tc := range tamperCases {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(ws, filepath.FromSlash(tc.rel))
			if err := os.WriteFile(p, tc.newBytes, 0o644); err != nil {
				t.Fatalf("write tampered %s: %v", tc.rel, err)
			}
			defer func() {
				if rerr := os.WriteFile(p, tc.origBytes, 0o644); rerr != nil {
					t.Fatalf("restore %s: %v", tc.rel, rerr)
				}
			}()

			if bad, merr := MaterializeSnapshotDir(ws, nil, expectedMixed); !errors.Is(merr, ErrSnapshotMaterializationMismatch) || bad != nil {
				t.Fatalf("%s: expected ErrSnapshotMaterializationMismatch, got snap=%v err=%v", tc.name, bad, merr)
			}
		})
	}
}

func TestMaterializeSnapshotDirGitBlobEdgeCasesAndSandboxV2(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	emptyBytes := []byte{}
	alphaBytes := []byte("alpha content\n")
	betaBytes := []byte("beta content\n")
	if err := os.WriteFile(filepath.Join(ws, "empty.txt"), emptyBytes, 0o644); err != nil {
		t.Fatalf("write empty.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sub", "alpha.txt"), alphaBytes, 0o644); err != nil {
		t.Fatalf("write alpha.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "sub", "beta.txt"), betaBytes, 0o644); err != nil {
		t.Fatalf("write beta.txt: %v", err)
	}

	// Uppercase "GIT:<40HEX>" and empty-blob git hash normalize and verify cleanly.
	mat, err := MaterializeSnapshotDir(ws, nil, map[string]string{
		"empty.txt":     gitBlobSHA1Hex(emptyBytes),
		"sub/alpha.txt": strings.ToUpper(gitBlobSHA1Hex(alphaBytes)),
		"sub/beta.txt":  strings.ToUpper(gitBlobSHA256Hex(betaBytes)),
	})
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir git blob edge cases failed: %v", err)
	}
	mat.Cleanup()

	// Invalid git: prefix formats and missing files fail closed with ErrSnapshotMaterializationMismatch.
	invalidManifests := []map[string]string{
		{"empty.txt": "git:", "sub/alpha.txt": gitBlobSHA1Hex(alphaBytes), "sub/beta.txt": sha256HexString(betaBytes)},
		{"empty.txt": "git:nothex", "sub/alpha.txt": gitBlobSHA1Hex(alphaBytes), "sub/beta.txt": sha256HexString(betaBytes)},
		{"empty.txt": gitBlobSHA1Hex(emptyBytes), "sub/alpha.txt": gitBlobSHA1Hex(alphaBytes), "sub/beta.txt": sha256HexString(betaBytes), "sub/missing.txt": gitBlobSHA1Hex([]byte("x"))},
	}
	for i, manifest := range invalidManifests {
		if bad, merr := MaterializeSnapshotDir(ws, nil, manifest); !errors.Is(merr, ErrSnapshotMaterializationMismatch) || bad != nil {
			t.Fatalf("case %d: expected ErrSnapshotMaterializationMismatch, got snap=%v err=%v", i, bad, merr)
		}
	}

	// Integration with real sandbox.ComputeWorkspaceFileSnapshotV2 if git is available.
	if _, lookErr := exec.LookPath("git"); lookErr == nil {
		repo := t.TempDir()
		runGit := func(args ...string) {
			t.Helper()
			cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
			if out, cerr := cmd.CombinedOutput(); cerr != nil {
				t.Fatalf("git %v failed: %v\n%s", args, cerr, string(out))
			}
		}
		runGit("init", "-b", "main")
		runGit("config", "user.name", "test")
		runGit("config", "user.email", "test@example.com")
		runGit("config", "core.autocrlf", "false")

		if err := os.WriteFile(filepath.Join(repo, "clean.go"), []byte("package main\n"), 0o644); err != nil {
			t.Fatalf("write clean.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repo, "dirty.go"), []byte("package main // v1\n"), 0o644); err != nil {
			t.Fatalf("write dirty.go: %v", err)
		}
		runGit("add", "clean.go", "dirty.go")
		runGit("commit", "-q", "-m", "init")

		// Make dirty.go unstaged and add untracked.go + sensitive .env
		if err := os.WriteFile(filepath.Join(repo, "dirty.go"), []byte("package main // v2\n"), 0o644); err != nil {
			t.Fatalf("modify dirty.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repo, "untracked.go"), []byte("package main // new\n"), 0o644); err != nil {
			t.Fatalf("write untracked.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(repo, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
			t.Fatalf("write .env: %v", err)
		}

		sb, err := sandbox.New(repo, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		v2Snap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
		if err != nil {
			t.Fatalf("ComputeWorkspaceFileSnapshotV2: %v", err)
		}
		if !strings.HasPrefix(v2Snap.FileHashes["clean.go"], "git:") {
			t.Fatalf("expected clean.go to have git: prefix, got %q", v2Snap.FileHashes["clean.go"])
		}
		if strings.HasPrefix(v2Snap.FileHashes["dirty.go"], "git:") || strings.HasPrefix(v2Snap.FileHashes["untracked.go"], "git:") {
			t.Fatalf("expected dirty/untracked files to use raw sha256, got %+v", v2Snap.FileHashes)
		}

		matRepo, err := MaterializeSnapshotDir(repo, nil, v2Snap.FileHashes)
		if err != nil {
			t.Fatalf("MaterializeSnapshotDir with ComputeWorkspaceFileSnapshotV2 inventory failed: %v", err)
		}
		defer matRepo.Cleanup()
		if matRepo.FileHashes["clean.go"] != sha256HexString([]byte("package main\n")) {
			t.Fatalf("expected raw sha256 in matRepo.FileHashes[clean.go], got %q", matRepo.FileHashes["clean.go"])
		}
		if _, leaked := matRepo.FileHashes[".env"]; leaked {
			t.Fatalf("sensitive .env leaked into materialized snapshot")
		}

		// Tampering clean.go (tracked git: entry) MUST fail closed.
		if err := os.WriteFile(filepath.Join(repo, "clean.go"), []byte("package main // tampered\n"), 0o644); err != nil {
			t.Fatalf("tamper clean.go: %v", err)
		}
		if bad, merr := MaterializeSnapshotDir(repo, nil, v2Snap.FileHashes); !errors.Is(merr, ErrSnapshotMaterializationMismatch) || bad != nil {
			t.Fatalf("expected ErrSnapshotMaterializationMismatch on tampered tracked git file, got snap=%v err=%v", bad, merr)
		}
	}
}

func TestCheckTaskSnapshotDriftRawAndGitBlobInventories(t *testing.T) {
	gitA := gitBlobSHA1Hex([]byte("a-v1"))
	gitB := gitBlobSHA256Hex([]byte("b-v1"))
	rawC := sha256HexString([]byte("c-v1"))

	task := types.ImprovementTask{
		ID:                     "tsk_git_drift",
		Status:                 types.TaskVerified,
		AffectedFiles:          []string{"pkg/a.go", "pkg/b.go", "pkg/c.go"},
		ImplementedSnapshotSHA: "v2:snap_1",
		ImplementedFileHashes: map[string]string{
			"pkg/a.go": gitA,
			"pkg/b.go": gitB,
			"pkg/c.go": rawC,
		},
	}

	// Case-insensitive git: and unchanged mixed hashes -> no drift (even when unrelated files change).
	if drifted, reason := CheckTaskSnapshotDrift(task, "v2:other", map[string]string{
		"pkg/a.go":     strings.ToUpper(gitA),
		"pkg/b.go":     gitB,
		"pkg/c.go":     rawC,
		"pkg/other.go": "git:1111111111111111111111111111111111111111",
	}); drifted || reason != "" {
		t.Fatalf("unchanged mixed raw/git hashes must not drift: drifted=%v reason=%q", drifted, reason)
	}

	// Tracked git: file becomes dirty (switches from git:<oid> to raw sha256) -> drifted.
	if drifted, reason := CheckTaskSnapshotDrift(task, "v2:other", map[string]string{
		"pkg/a.go": sha256HexString([]byte("a-v2")),
		"pkg/b.go": gitB,
		"pkg/c.go": rawC,
	}); !drifted || !strings.Contains(reason, "pkg/a.go") {
		t.Fatalf("expected drift when tracked git file becomes dirty, got drifted=%v reason=%q", drifted, reason)
	}

	// Tracked git: file receives a new commit oid -> drifted.
	if drifted, reason := CheckTaskSnapshotDrift(task, "v2:other", map[string]string{
		"pkg/a.go": gitA,
		"pkg/b.go": gitBlobSHA256Hex([]byte("b-v2")),
		"pkg/c.go": rawC,
	}); !drifted || !strings.Contains(reason, "pkg/b.go") {
		t.Fatalf("expected drift when git:64hex file changes, got drifted=%v reason=%q", drifted, reason)
	}

	// Raw sha256 file modified or deleted -> drifted.
	if drifted, reason := CheckTaskSnapshotDrift(task, "v2:other", map[string]string{
		"pkg/a.go": gitA,
		"pkg/b.go": gitB,
	}); !drifted || !strings.Contains(reason, "pkg/c.go") {
		t.Fatalf("expected drift when raw file deleted, got drifted=%v reason=%q", drifted, reason)
	}
}

func TestMaterializeSnapshotDirGitBlobCRLFAutocrlfSupport(t *testing.T) {
	ws := t.TempDir()
	lfContent := []byte("module example.com/app\n\ngo 1.24.0\n")
	crlfContent := []byte("module example.com/app\r\n\r\ngo 1.24.0\r\n")
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), crlfContent, 0o644); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}

	// Clean Windows autocrlf checkout: disk has CRLF while Git index OID hashes LF bytes.
	mat, err := MaterializeSnapshotDir(ws, nil, map[string]string{
		"go.mod": gitBlobSHA1Hex(lfContent),
	})
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir CRLF autocrlf match failed: %v", err)
	}
	mat.Cleanup()

	// Tampering content must still fail closed even when CRLF is present.
	if err := os.WriteFile(filepath.Join(ws, "go.mod"), []byte("module example.com/tampered\r\n\r\ngo 1.24.0\r\n"), 0o644); err != nil {
		t.Fatalf("tamper go.mod: %v", err)
	}
	if _, err := MaterializeSnapshotDir(ws, nil, map[string]string{
		"go.mod": gitBlobSHA1Hex(lfContent),
	}); !errors.Is(err, ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected mismatch on tampered CRLF file, got %v", err)
	}

	// Binary files containing NUL bytes must NEVER undergo CRLF->LF normalization.
	binWS := t.TempDir()
	binLF := []byte{0x00, 0x01, '\n', 0x02}
	binCRLF := []byte{0x00, 0x01, '\r', '\n', 0x02}
	if err := os.WriteFile(filepath.Join(binWS, "data.bin"), binCRLF, 0o644); err != nil {
		t.Fatalf("write data.bin: %v", err)
	}
	if _, err := MaterializeSnapshotDir(binWS, nil, map[string]string{
		"data.bin": gitBlobSHA1Hex(binLF),
	}); !errors.Is(err, ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected mismatch on binary file with NUL bytes, got %v", err)
	}
}

func TestMaterializeSnapshotDirNonGitSkipsExcludedDirsMatchingV2Snapshot(t *testing.T) {
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "vendor", "dep"), 0o755); err != nil {
		t.Fatalf("mkdir vendor/dep: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "node_modules", "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir node_modules/pkg: %v", err)
	}

	mainBytes := []byte("package main\n\nfunc main() {}\n")
	vendorBytes := []byte("package dep\n\nfunc Dep() int { return 42 }\n")
	nodeBytes := []byte("module.exports = { ok: true };\n")

	if err := os.WriteFile(filepath.Join(ws, "main.go"), mainBytes, 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "vendor", "dep", "lib.go"), vendorBytes, 0o644); err != nil {
		t.Fatalf("write vendor/dep/lib.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "node_modules", "pkg", "index.js"), nodeBytes, 0o644); err != nil {
		t.Fatalf("write node_modules/pkg/index.js: %v", err)
	}

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	v2Snap, err := sb.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2: %v", err)
	}
	if v2Snap.UsedGitFastPath {
		t.Fatalf("expected non-Git workspace snapshot, got UsedGitFastPath=true")
	}

	mainSHA := sha256HexString(mainBytes)
	vendorSHA := sha256HexString(vendorBytes)
	if len(v2Snap.FileHashes) != 1 || v2Snap.FileHashes["main.go"] != mainSHA {
		t.Fatalf("unexpected non-Git v2 FileHashes: %+v", v2Snap.FileHashes)
	}

	// 1. Full workspace materialization matches non-Git v2 snapshot: copies main.go and excludes vendor/ & node_modules/.
	mat, err := MaterializeSnapshotDir(ws, nil, v2Snap.FileHashes)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir(non-Git, nil, v2Snap.FileHashes) failed: %v", err)
	}
	defer mat.Cleanup()

	if len(mat.FileHashes) != 1 || mat.FileHashes["main.go"] != mainSHA {
		t.Fatalf("unexpected materialized FileHashes: %+v", mat.FileHashes)
	}
	gotMain, err := os.ReadFile(filepath.Join(mat.Dir, "main.go"))
	if err != nil || string(gotMain) != string(mainBytes) {
		t.Fatalf("materialized main.go mismatch: got=%q err=%v", string(gotMain), err)
	}
	for _, excludedRel := range []string{"vendor", "vendor/dep/lib.go", "node_modules", "node_modules/pkg/index.js"} {
		if _, statErr := os.Stat(filepath.Join(mat.Dir, filepath.FromSlash(excludedRel))); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("excluded non-Git path %q unexpectedly materialized (err=%v)", excludedRel, statErr)
		}
	}

	// 2. Unexpected non-excluded regular file (extra.go) MUST still fail closed with ErrSnapshotMaterializationMismatch.
	extraPath := filepath.Join(ws, "extra.go")
	if err := os.WriteFile(extraPath, []byte("package main\n\nfunc extra() {}\n"), 0o644); err != nil {
		t.Fatalf("write extra.go: %v", err)
	}
	if bad, merr := MaterializeSnapshotDir(ws, nil, v2Snap.FileHashes); !errors.Is(merr, ErrSnapshotMaterializationMismatch) || bad != nil {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch when unexpected extra.go is present, got snap=%v err=%v", bad, merr)
	}
	if err := os.Remove(extraPath); err != nil {
		t.Fatalf("remove extra.go: %v", err)
	}

	// 3. Tampered main.go MUST still fail closed with ErrSnapshotMaterializationMismatch.
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\n\nfunc main() { panic(1) }\n"), 0o644); err != nil {
		t.Fatalf("tamper main.go: %v", err)
	}
	if bad, merr := MaterializeSnapshotDir(ws, nil, v2Snap.FileHashes); !errors.Is(merr, ErrSnapshotMaterializationMismatch) || bad != nil {
		t.Fatalf("expected ErrSnapshotMaterializationMismatch on tampered main.go, got snap=%v err=%v", bad, merr)
	}
	if err := os.WriteFile(filepath.Join(ws, "main.go"), mainBytes, 0o644); err != nil {
		t.Fatalf("restore main.go: %v", err)
	}

	// 4. Explicit filesToCopy (e.g. Git repo tracking vendor/) STILL materializes and verifies vendor/dep/lib.go cleanly.
	matExplicit, err := MaterializeSnapshotDir(
		ws,
		[]string{"main.go", "vendor/dep/lib.go"},
		map[string]string{
			"main.go":           mainSHA,
			"vendor/dep/lib.go": vendorSHA,
		},
	)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir with explicit vendor path failed: %v", err)
	}
	defer matExplicit.Cleanup()
	if len(matExplicit.FileHashes) != 2 || matExplicit.FileHashes["main.go"] != mainSHA || matExplicit.FileHashes["vendor/dep/lib.go"] != vendorSHA {
		t.Fatalf("unexpected explicit FileHashes: %+v", matExplicit.FileHashes)
	}
	gotVendor, err := os.ReadFile(filepath.Join(matExplicit.Dir, "vendor", "dep", "lib.go"))
	if err != nil || string(gotVendor) != string(vendorBytes) {
		t.Fatalf("explicit materialized vendor/dep/lib.go mismatch: got=%q err=%v", string(gotVendor), err)
	}
	if _, statErr := os.Stat(filepath.Join(matExplicit.Dir, "node_modules", "pkg", "index.js")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("unrequested node_modules path unexpectedly materialized (err=%v)", statErr)
	}

	// 5. Explicit directory in filesToCopy ("vendor") preserves strictExplicit subtree walk without skipping via ShouldSkipDir.
	matExplicitDir, err := MaterializeSnapshotDir(
		ws,
		[]string{"vendor"},
		map[string]string{
			"vendor/dep/lib.go": vendorSHA,
		},
	)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir with explicit vendor dir failed: %v", err)
	}
	defer matExplicitDir.Cleanup()
	if len(matExplicitDir.FileHashes) != 1 || matExplicitDir.FileHashes["vendor/dep/lib.go"] != vendorSHA {
		t.Fatalf("unexpected explicit dir FileHashes: %+v", matExplicitDir.FileHashes)
	}

	// 6. Non-Git workspace with .gitignore-excluded directory also matches v2 snapshot cleanly.
	wsIgnore := t.TempDir()
	if err := os.MkdirAll(filepath.Join(wsIgnore, "build_cache"), 0o755); err != nil {
		t.Fatalf("mkdir build_cache: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsIgnore, ".gitignore"), []byte("build_cache/\n"), 0o644); err != nil {
		t.Fatalf("write .gitignore: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsIgnore, "main.go"), mainBytes, 0o644); err != nil {
		t.Fatalf("write main.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(wsIgnore, "build_cache", "out.txt"), []byte("cached\n"), 0o644); err != nil {
		t.Fatalf("write build_cache/out.txt: %v", err)
	}
	sbIgnore, err := sandbox.New(wsIgnore, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New(wsIgnore): %v", err)
	}
	v2Ignore, err := sbIgnore.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2(wsIgnore): %v", err)
	}
	matIgnore, err := MaterializeSnapshotDir(wsIgnore, nil, v2Ignore.FileHashes)
	if err != nil {
		t.Fatalf("MaterializeSnapshotDir(wsIgnore, nil, v2Ignore.FileHashes) failed: %v", err)
	}
	defer matIgnore.Cleanup()
	if _, statErr := os.Stat(filepath.Join(matIgnore.Dir, "build_cache", "out.txt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf(".gitignore-excluded build_cache/out.txt unexpectedly materialized (err=%v)", statErr)
	}
}
