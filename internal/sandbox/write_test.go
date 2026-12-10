package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"crossverify/internal/types"
)

// TestConfinedSubprocessHelper is an in-process helper entrypoint invoked by RunVerifyCommandConfined tests.
func TestConfinedSubprocessHelper(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_HELPER") != "1" {
		return
	}
	mode := os.Getenv("CROSSVERIFY_TEST_MODE")
	if marker := os.Getenv("CROSSVERIFY_TEST_SENTINEL"); marker != "" {
		_ = os.WriteFile(marker, []byte("SPAWNED"), 0o600)
	}
	switch mode {
	case "sleep":
		time.Sleep(15 * time.Second)
		return
	case "secret_stdout":
		fmt.Println("LEAK_CHECK=sk-proj-abcdefghijklmnopqrstuvwxyz123456")
		return
	case "big_stdout":
		fmt.Print(strings.Repeat("line-of-output-0123456789abcdef\n", 2000))
		return
	}

	wd, _ := os.Getwd()
	fmt.Printf("WD=%s\n", wd)
	fmt.Printf("ARGS=%s\n", strings.Join(os.Args[1:], "|"))
	for _, k := range []string{
		"OPENAI_API_KEY", "AWS_SECRET_ACCESS_KEY", "CROSSVERIFY_OVERRIDE_TOKEN",
		"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY",
		"TMPDIR", "TEMP", "TMP",
	} {
		fmt.Printf("ENV_%s=%s\n", k, os.Getenv(k))
	}
	// Verify lower-case proxy variable is also absent.
	for _, kv := range os.Environ() {
		if eq := strings.IndexByte(kv, '='); eq > 0 && strings.EqualFold(kv[:eq], "http_proxy") {
			fmt.Printf("RAW_PROXY_ENTRY=%s\n", kv)
		}
	}
	os.Exit(0)
}

func createSymlinkOrSkip(t *testing.T, target, linkPath string) bool {
	t.Helper()
	if err := os.Symlink(target, linkPath); err != nil {
		return false
	}
	return true
}

func TestValidateAndNormalizeFileEdits(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	outside := filepath.Join(parent, "outside.txt")
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir ws/pkg: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".git", "config"), []byte("[core]\n"), 0o600); err != nil {
		t.Fatalf("write .git/config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET=1\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "pkg", "a.go"), []byte("package pkg\n"), 0o600); err != nil {
		t.Fatalf("write pkg/a.go: %v", err)
	}
	if err := os.WriteFile(outside, []byte("outside\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	sb, err := New(ws, nil, []string{"custom_private/**"})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Nil sandbox / empty edits rejected.
	if _, _, err := ValidateAndNormalizeFileEdits(nil, []types.FileEditOp{{Path: "a.go", Action: "create", Content: "x"}}); err == nil {
		t.Fatal("expected nil sandbox error")
	}
	if _, _, err := ValidateAndNormalizeFileEdits(sb, nil); err == nil {
		t.Fatal("expected empty edits error")
	}

	// Reject escaping, empty/root, .git, denied globs, invalid actions, oversized payloads, non-empty delete.
	badCases := []struct {
		name string
		edit types.FileEditOp
	}{
		{"empty_path", types.FileEditOp{Path: "", Action: "create", Content: "x"}},
		{"whitespace_path", types.FileEditOp{Path: "   ", Action: "create", Content: "x"}},
		{"root_dot", types.FileEditOp{Path: ".", Action: "modify", Content: "x"}},
		{"escape_dotdot", types.FileEditOp{Path: "../outside.txt", Action: "modify", Content: "x"}},
		{"abs_outside", types.FileEditOp{Path: outside, Action: "modify", Content: "x"}},
		{"git_config", types.FileEditOp{Path: ".git/config", Action: "modify", Content: "x"}},
		{"git_dir", types.FileEditOp{Path: ".git", Action: "delete"}},
		{"nested_git", types.FileEditOp{Path: "sub/.git/HEAD", Action: "create", Content: "x"}},
		{"default_deny_env", types.FileEditOp{Path: ".env", Action: "modify", Content: "x"}},
		{"default_deny_pem", types.FileEditOp{Path: "certs/server.pem", Action: "create", Content: "x"}},
		{"custom_deny_glob", types.FileEditOp{Path: "custom_private/note.txt", Action: "create", Content: "x"}},
		{"invalid_action", types.FileEditOp{Path: "pkg/a.go", Action: "upsert", Content: "x"}},
		{"empty_action", types.FileEditOp{Path: "pkg/a.go", Action: "", Content: "x"}},
		{"delete_with_content", types.FileEditOp{Path: "pkg/a.go", Action: "delete", Content: "leftover"}},
		{"oversized_content", types.FileEditOp{Path: "pkg/big.txt", Action: "create", Content: strings.Repeat("x", MaxReadFileBytes+1)}},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := ValidateAndNormalizeFileEdits(sb, []types.FileEditOp{tc.edit}); err == nil {
				t.Fatalf("expected error for %s (%+v), got nil", tc.name, tc.edit)
			}
		})
	}

	// Reject symlinks (file symlink and symlinked parent directory, relative and absolute).
	t.Run("symlinks_rejected", func(t *testing.T) {
		fileLink := filepath.Join(ws, "link_file.go")
		if !createSymlinkOrSkip(t, filepath.Join(ws, "pkg", "a.go"), fileLink) {
			t.Skip("symlink creation unavailable")
		}
		dirLink := filepath.Join(ws, "link_dir")
		if !createSymlinkOrSkip(t, filepath.Join(ws, "pkg"), dirLink) {
			t.Fatalf("failed to create dir symlink")
		}
		escapeLink := filepath.Join(ws, "link_escape.txt")
		if !createSymlinkOrSkip(t, outside, escapeLink) {
			t.Fatalf("failed to create escape symlink")
		}

		for _, p := range []string{
			"link_file.go",
			"link_dir/a.go",
			"link_dir/new_file.go",
			"link_escape.txt",
			filepath.Join(ws, "link_file.go"),
			filepath.Join(ws, "link_dir", "new_file.go"),
		} {
			if _, _, err := ValidateAndNormalizeFileEdits(sb, []types.FileEditOp{{Path: p, Action: "modify", Content: "x"}}); err == nil {
				t.Fatalf("expected symlink path %q to be rejected", p)
			}
		}
	})

	// Reject duplicate paths (exact and equivalent relative variants).
	if _, _, err := ValidateAndNormalizeFileEdits(sb, []types.FileEditOp{
		{Path: "pkg/a.go", Action: "modify", Content: "1"},
		{Path: "./pkg/a.go", Action: "modify", Content: "2"},
	}); err == nil {
		t.Fatal("expected duplicate normalized path to be rejected")
	}
	if runtime.GOOS == "windows" {
		if _, _, err := ValidateAndNormalizeFileEdits(sb, []types.FileEditOp{
			{Path: "pkg/A.go", Action: "modify", Content: "1"},
			{Path: "pkg/a.go", Action: "modify", Content: "2"},
		}); err == nil {
			t.Fatal("expected case-colliding duplicate path on Windows to be rejected")
		}
	}

	// Valid unsorted batch returns lexicographically sorted normalized paths without mutating input.
	input := []types.FileEditOp{
		{Path: "./z.go", Action: "create", Content: "package main\n"},
		{Path: filepath.Join(ws, "pkg", "a.go"), Action: "modify", Content: "package pkg\n// v2\n"},
		{Path: "a_del.go", Action: "delete"},
	}
	origFirst := input[0].Path
	norm, targets, err := ValidateAndNormalizeFileEdits(sb, input)
	if err != nil {
		t.Fatalf("ValidateAndNormalizeFileEdits valid failed: %v", err)
	}
	if input[0].Path != origFirst {
		t.Fatalf("input slice mutated: got %q want %q", input[0].Path, origFirst)
	}
	wantTargets := []string{"a_del.go", "pkg/a.go", "z.go"}
	if !reflect.DeepEqual(targets, wantTargets) {
		t.Fatalf("targets mismatch: got %v want %v", targets, wantTargets)
	}
	if norm[0].Path != "a_del.go" || norm[1].Path != "pkg/a.go" || norm[2].Path != "z.go" {
		t.Fatalf("normalized edits not sorted: %+v", norm)
	}
}

func TestComputeBaseManifestAndStagedPatchSHA(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	origA := []byte("package p\nconst V = 1\n")
	origB := []byte("package p\nconst Del = true\n")
	if err := os.WriteFile(filepath.Join(ws, "a.go"), origA, 0o600); err != nil {
		t.Fatalf("write a.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "b.go"), origB, 0o600); err != nil {
		t.Fatalf("write b.go: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "subdir"), 0o755); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	edits1 := []types.FileEditOp{
		{Path: "c.go", Action: "create", Content: "package p\nconst C = 1\n", ExpectedBaseSHA256: AbsentFileHashMarker},
		{Path: "a.go", Action: "modify", Content: "package p\nconst V = 2\n", ExpectedBaseSHA256: types.SHA256Hex(origA)},
		{Path: "b.go", Action: "delete", ExpectedBaseSHA256: types.SHA256Hex(origB)},
	}
	base1, patch1, pre1, post1, err := ComputeBaseManifestAndStagedPatchSHA(sb, edits1)
	if err != nil {
		t.Fatalf("ComputeBaseManifestAndStagedPatchSHA(edits1): %v", err)
	}
	// Deterministic regardless of input order.
	editsReordered := []types.FileEditOp{edits1[2], edits1[0], edits1[1]}
	base2, patch2, pre2, post2, err := ComputeBaseManifestAndStagedPatchSHA(sb, editsReordered)
	if err != nil {
		t.Fatalf("ComputeBaseManifestAndStagedPatchSHA(reordered): %v", err)
	}
	if base1 != base2 || patch1 != patch2 || !reflect.DeepEqual(pre1, pre2) || !reflect.DeepEqual(post1, post2) {
		t.Fatalf("digests not deterministic across orderings: (%s,%s) vs (%s,%s)", base1, patch1, base2, patch2)
	}
	if pre1["c.go"] != AbsentFileHashMarker || post1["b.go"] != DeletedFileHashMarker {
		t.Fatalf("unexpected sentinel markers: pre=%+v post=%+v", pre1, post1)
	}

	// 1-byte edit to any content changes stagedPatchSHA while preserving baseManifestSHA.
	edits1Byte := slices.Clone(edits1)
	edits1Byte[1].Content = "package p\nconst V = 3\n"
	base3, patch3, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, edits1Byte)
	if err != nil {
		t.Fatalf("ComputeBaseManifestAndStagedPatchSHA(1byte): %v", err)
	}
	if base3 != base1 {
		t.Fatalf("baseManifestSHA should stay unchanged when live files did not change: got %s want %s", base3, base1)
	}
	if patch3 == patch1 {
		t.Fatalf("expected 1-byte edit to change stagedPatchSHA, both=%s", patch3)
	}

	// Reject pre-write mismatch, create on existing file, modify/delete on absent file, and directories.
	if _, _, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, []types.FileEditOp{
		{Path: "a.go", Action: "modify", Content: "x", ExpectedBaseSHA256: strings.Repeat("0", 64)},
	}); err == nil {
		t.Fatal("expected ExpectedBaseSHA256 mismatch error")
	}
	if _, _, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, []types.FileEditOp{
		{Path: "missing.go", Action: "create", Content: "x", ExpectedBaseSHA256: strings.Repeat("0", 64)},
	}); err == nil {
		t.Fatal("expected ExpectedBaseSHA256 mismatch for absent create target")
	}
	if _, _, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, []types.FileEditOp{
		{Path: "a.go", Action: "create", Content: "x"},
	}); err == nil {
		t.Fatal("expected create on existing file error")
	}
	if _, _, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, []types.FileEditOp{
		{Path: "absent.go", Action: "modify", Content: "x"},
	}); err == nil {
		t.Fatal("expected modify on absent file error")
	}
	if _, _, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, []types.FileEditOp{
		{Path: "absent.go", Action: "delete"},
	}); err == nil {
		t.Fatal("expected delete on absent file error")
	}
	if _, _, _, _, err := ComputeBaseManifestAndStagedPatchSHA(sb, []types.FileEditOp{
		{Path: "subdir", Action: "modify", Content: "x"},
	}); err == nil {
		t.Fatal("expected directory target error")
	}
}

func TestStageWorkspaceForExecutionIsolationAndLiveUntouched(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "pkg"), 0o755); err != nil {
		t.Fatalf("mkdir ws/pkg: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	_ = os.WriteFile(filepath.Join(ws, ".git", "HEAD"), []byte("ref: refs/heads/main\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET_KEY=supersecret\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "keep.go"), []byte("package main\n// keep\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "pkg", "mod.go"), []byte("package pkg\n// old\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "remove.go"), []byte("package main\n// remove\n"), 0o600)

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	liveBefore, err := sb.HashWorkspaceTree()
	if err != nil {
		t.Fatalf("HashWorkspaceTree before: %v", err)
	}

	edits := []types.FileEditOp{
		{Path: "pkg/mod.go", Action: "modify", Content: "package pkg\n// staged new\n"},
		{Path: "nested/created.go", Action: "create", Content: "package nested\n"},
		{Path: "remove.go", Action: "delete"},
	}
	norm, _, err := ValidateAndNormalizeFileEdits(sb, edits)
	if err != nil {
		t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
	}

	// Reject overlap in both directions (staging inside ws, staging == ws, ws inside staging).
	for _, badRoot := range []string{
		ws,
		filepath.Join(ws, "stage"),
		parent, // parent contains ws!
	} {
		if _, _, err := StageWorkspaceForExecution(sb, badRoot, norm); err == nil {
			t.Fatalf("expected overlapping stagingRoot %q to fail", badRoot)
		}
	}

	stagingRoot := filepath.Join(parent, "staging_ok")
	stagingDir, stagingTmpDir, err := StageWorkspaceForExecution(sb, stagingRoot, norm)
	if err != nil {
		t.Fatalf("StageWorkspaceForExecution: %v", err)
	}

	// Verify staging dirs exist and are real directories.
	if st, err := os.Stat(stagingTmpDir); err != nil || !st.IsDir() {
		t.Fatalf("expected valid stagingTmpDir %q, err=%v", stagingTmpDir, err)
	}
	// Verify sensitive/git files are NOT staged.
	for _, hidden := range []string{".env", ".git", ".git/HEAD"} {
		if _, err := os.Lstat(filepath.Join(stagingDir, filepath.FromSlash(hidden))); !os.IsNotExist(err) {
			t.Fatalf("sensitive/git entry %q leaked into stagingDir", hidden)
		}
	}
	// Verify staged edits took effect inside stagingDir.
	if b, err := os.ReadFile(filepath.Join(stagingDir, "keep.go")); err != nil || string(b) != "package main\n// keep\n" {
		t.Fatalf("staged keep.go unexpected: %q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(filepath.Join(stagingDir, "pkg", "mod.go")); err != nil || string(b) != "package pkg\n// staged new\n" {
		t.Fatalf("staged pkg/mod.go unexpected: %q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(filepath.Join(stagingDir, "nested", "created.go")); err != nil || string(b) != "package nested\n" {
		t.Fatalf("staged nested/created.go unexpected: %q err=%v", string(b), err)
	}
	if _, err := os.Lstat(filepath.Join(stagingDir, "remove.go")); !os.IsNotExist(err) {
		t.Fatalf("expected remove.go to be deleted in stagingDir, err=%v", err)
	}

	// Verify live workspace is 100% untouched.
	liveAfter, err := sb.HashWorkspaceTree()
	if err != nil {
		t.Fatalf("HashWorkspaceTree after: %v", err)
	}
	if liveAfter != liveBefore {
		t.Fatalf("live workspace modified by StageWorkspaceForExecution: before=%s after=%s", liveBefore, liveAfter)
	}
	if _, err := os.Lstat(filepath.Join(ws, "nested", "created.go")); !os.IsNotExist(err) {
		t.Fatalf("created.go must not exist in live workspace")
	}
}

func TestAtomicPromotionVerifiedBackupAndRollbackWithConflicts(t *testing.T) {
	t.Parallel()
	t.Run("clean_apply_and_clean_rollback", func(t *testing.T) {
		parent := t.TempDir()
		ws := filepath.Join(parent, "ws")
		if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		origMod := []byte("package sub\nconst M = \"orig\"\n")
		origDel := []byte("package main\nconst D = \"orig\"\n")
		if err := os.WriteFile(filepath.Join(ws, "sub", "mod.go"), origMod, 0o644); err != nil {
			t.Fatalf("write mod.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "del.go"), origDel, 0o600); err != nil {
			t.Fatalf("write del.go: %v", err)
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		edits := []types.FileEditOp{
			{Path: "sub/mod.go", Action: "modify", Content: "package sub\nconst M = \"updated\"\n"},
			{Path: "newpkg/created.go", Action: "create", Content: "package newpkg\n"},
			{Path: "del.go", Action: "delete"},
		}
		norm, targetPaths, err := ValidateAndNormalizeFileEdits(sb, edits)
		if err != nil {
			t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
		}
		_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
		if err != nil {
			t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
		}

		bundlePath := filepath.Join(parent, "backups", "bundle.json")
		// Bundle path inside workspace root must fail closed.
		if _, _, err := CreateVerifiedBackupBundle(sb, targetPaths, filepath.Join(ws, "bundle.json")); err == nil {
			t.Fatal("expected bundle_path inside workspace root to be rejected")
		}
		bundlePre, bundleSHA, err := CreateVerifiedBackupBundle(sb, targetPaths, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}
		if !reflect.DeepEqual(bundlePre, preHashes) {
			t.Fatalf("bundle preWriteHashes mismatch: got %+v want %+v", bundlePre, preHashes)
		}

		// Pre-flight mismatch before applying must abort with ZERO bytes touched.
		badPre := map[string]string{
			"del.go":            preHashes["del.go"],
			"newpkg/created.go": preHashes["newpkg/created.go"],
			"sub/mod.go":        strings.Repeat("f", 64),
		}
		if err := ApplyEditsToWorkspaceAtomic(sb, norm, badPre); err == nil {
			t.Fatal("expected pre-flight mismatch error")
		}
		if b, _ := os.ReadFile(filepath.Join(ws, "sub", "mod.go")); !bytes.Equal(b, origMod) {
			t.Fatalf("sub/mod.go mutated on failed pre-flight")
		}
		if _, err := os.Lstat(filepath.Join(ws, "newpkg", "created.go")); !os.IsNotExist(err) {
			t.Fatalf("newpkg/created.go created despite failed pre-flight")
		}

		// Clean atomic apply.
		if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
			t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
		}
		if b, err := os.ReadFile(filepath.Join(ws, "sub", "mod.go")); err != nil || string(b) != "package sub\nconst M = \"updated\"\n" {
			t.Fatalf("post-apply mod.go unexpected: %q err=%v", string(b), err)
		}
		if b, err := os.ReadFile(filepath.Join(ws, "newpkg", "created.go")); err != nil || string(b) != "package newpkg\n" {
			t.Fatalf("post-apply created.go unexpected: %q err=%v", string(b), err)
		}
		if _, err := os.Lstat(filepath.Join(ws, "del.go")); !os.IsNotExist(err) {
			t.Fatalf("expected del.go deleted after apply, err=%v", err)
		}

		intent := types.PromotionIntent{
			AttemptID:               "att-1",
			Status:                  types.PromotionIntentPromoting,
			TargetFiles:             targetPaths,
			PreWriteHashes:          preHashes,
			ExpectedPostWriteHashes: postHashes,
			BackupBundlePath:        bundlePath,
			BackupBundleSHA256:      bundleSHA,
		}

		// Tampered bundle SHA must fail closed!
		tamperedIntent := intent
		tamperedIntent.BackupBundleSHA256 = strings.Repeat("a", 64)
		if _, _, err := RollbackFromVerifiedBackupBundle(sb, tamperedIntent); err == nil {
			t.Fatal("expected tampered bundle SHA error")
		}

		// Tampered bundle bytes on disk must fail closed!
		origBundleBytes, err := os.ReadFile(bundlePath)
		if err != nil {
			t.Fatalf("read bundle: %v", err)
		}
		tamperedBytes := append(slices.Clone(origBundleBytes), ' ')
		if err := os.WriteFile(bundlePath, tamperedBytes, 0o600); err != nil {
			t.Fatalf("write tampered bundle: %v", err)
		}
		if _, _, err := RollbackFromVerifiedBackupBundle(sb, intent); err == nil {
			t.Fatal("expected tampered bundle file error")
		}
		// Restore genuine bundle bytes.
		if err := os.WriteFile(bundlePath, origBundleBytes, 0o600); err != nil {
			t.Fatalf("restore genuine bundle: %v", err)
		}

		// Clean rollback restores modified + deleted files and removes created file.
		entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
		if err != nil {
			t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
		}
		if hasConflicts {
			t.Fatalf("expected hasConflicts=false, got true: %+v", entries)
		}
		for _, e := range entries {
			if e.Classification != "APPLIED" {
				t.Fatalf("expected APPLIED classification before rollback, got %+v", e)
			}
		}
		if b, err := os.ReadFile(filepath.Join(ws, "sub", "mod.go")); err != nil || !bytes.Equal(b, origMod) {
			t.Fatalf("rollback mod.go mismatch: got %q want %q err=%v", string(b), string(origMod), err)
		}
		if b, err := os.ReadFile(filepath.Join(ws, "del.go")); err != nil || !bytes.Equal(b, origDel) {
			t.Fatalf("rollback del.go mismatch: got %q want %q err=%v", string(b), string(origDel), err)
		}
		if _, err := os.Lstat(filepath.Join(ws, "newpkg", "created.go")); !os.IsNotExist(err) {
			t.Fatalf("expected rollback to remove created.go, err=%v", err)
		}
	})

	t.Run("mid_promotion_partial_write_and_external_user_conflict", func(t *testing.T) {
		parent := t.TempDir()
		ws := filepath.Join(parent, "ws")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		origA := []byte("a-v1\n")
		origC := []byte("c-v1\n")
		origD := []byte("d-v1\n")
		origE := []byte("e-deleted-v1\n")
		_ = os.WriteFile(filepath.Join(ws, "a_applied.go"), origA, 0o600)
		_ = os.WriteFile(filepath.Join(ws, "c_unchanged.go"), origC, 0o600)
		_ = os.WriteFile(filepath.Join(ws, "d_conflict.go"), origD, 0o600)
		_ = os.WriteFile(filepath.Join(ws, "e_deleted.go"), origE, 0o600)

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		edits := []types.FileEditOp{
			{Path: "a_applied.go", Action: "modify", Content: "a-v2\n"},
			{Path: "b_created.go", Action: "create", Content: "b-v2\n"},
			{Path: "c_unchanged.go", Action: "modify", Content: "c-v2\n"},
			{Path: "d_conflict.go", Action: "modify", Content: "d-v2\n"},
			{Path: "e_deleted.go", Action: "delete"},
		}
		norm, targets, err := ValidateAndNormalizeFileEdits(sb, edits)
		if err != nil {
			t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
		}
		_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
		if err != nil {
			t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
		}
		bundlePath := filepath.Join(parent, "partial-bundle.json")
		_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}

		// Simulate crash mid-promotion: a_applied.go (modify), b_created.go (create), and e_deleted.go (delete)
		// were applied, c_unchanged.go was not, AND an external user edited d_conflict.go!
		_ = os.WriteFile(filepath.Join(ws, "a_applied.go"), []byte("a-v2\n"), 0o600)
		_ = os.WriteFile(filepath.Join(ws, "b_created.go"), []byte("b-v2\n"), 0o600)
		_ = os.Remove(filepath.Join(ws, "e_deleted.go"))
		userContent := []byte("user manual edit - MUST BE PRESERVED\n")
		_ = os.WriteFile(filepath.Join(ws, "d_conflict.go"), userContent, 0o600)

		intent := types.PromotionIntent{
			AttemptID:               "att-partial",
			Status:                  types.PromotionIntentInterrupted,
			TargetFiles:             targets,
			PreWriteHashes:          preHashes,
			ExpectedPostWriteHashes: postHashes,
			BackupBundlePath:        bundlePath,
			BackupBundleSHA256:      bundleSHA,
		}

		classified, err := ClassifyPromotionTargets(sb, intent)
		if err != nil {
			t.Fatalf("ClassifyPromotionTargets: %v", err)
		}
		classMap := map[string]string{}
		for _, e := range classified {
			classMap[e.Path] = e.Classification
		}
		if classMap["a_applied.go"] != "APPLIED" ||
			classMap["b_created.go"] != "APPLIED" ||
			classMap["e_deleted.go"] != "APPLIED" ||
			classMap["c_unchanged.go"] != "UNCHANGED" ||
			classMap["d_conflict.go"] != "CONFLICTED" {
			t.Fatalf("unexpected classifications: %+v", classified)
		}

		entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
		if err != nil {
			t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
		}
		if !hasConflicts || len(entries) != 5 {
			t.Fatalf("expected hasConflicts=true and 5 entries, got hasConflicts=%v entries=%+v", hasConflicts, entries)
		}

		// APPLIED files rolled back:
		if b, err := os.ReadFile(filepath.Join(ws, "a_applied.go")); err != nil || !bytes.Equal(b, origA) {
			t.Fatalf("a_applied.go not rolled back: %q err=%v", string(b), err)
		}
		if _, err := os.Lstat(filepath.Join(ws, "b_created.go")); !os.IsNotExist(err) {
			t.Fatalf("b_created.go not removed on rollback, err=%v", err)
		}
		if b, err := os.ReadFile(filepath.Join(ws, "e_deleted.go")); err != nil || !bytes.Equal(b, origE) {
			t.Fatalf("e_deleted.go not restored on rollback: %q err=%v", string(b), err)
		}
		// UNCHANGED file untouched:
		if b, err := os.ReadFile(filepath.Join(ws, "c_unchanged.go")); err != nil || !bytes.Equal(b, origC) {
			t.Fatalf("c_unchanged.go unexpectedly altered: %q err=%v", string(b), err)
		}
		// CONFLICTED user file MUST be preserved untouched!
		if b, err := os.ReadFile(filepath.Join(ws, "d_conflict.go")); err != nil || !bytes.Equal(b, userContent) {
			t.Fatalf("user CONFLICTED file d_conflict.go was overwritten! got=%q want=%q err=%v", string(b), string(userContent), err)
		}
	})
}

func TestClassifyAndRollbackDirectoryConflictPreservesDirectoryAndRestoresSiblings(t *testing.T) {
	t.Parallel()
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	origMod := []byte("mod-v1\n")
	origDel := []byte("del-v1\n")
	origApplied := []byte("applied-v1\n")
	origUnchanged := []byte("unchanged-v1\n")
	for rel, data := range map[string][]byte{
		"mod_to_dir.go":        origMod,
		"del_to_dir.go":        origDel,
		"applied_sibling.go":   origApplied,
		"unchanged_sibling.go": origUnchanged,
	} {
		if err := os.WriteFile(filepath.Join(ws, rel), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	edits := []types.FileEditOp{
		{Path: "mod_to_dir.go", Action: "modify", Content: "mod-v2\n"},
		{Path: "create_to_dir.go", Action: "create", Content: "create-v2\n"},
		{Path: "del_to_dir.go", Action: "delete"},
		{Path: "applied_sibling.go", Action: "modify", Content: "applied-v2\n"},
		{Path: "unchanged_sibling.go", Action: "modify", Content: "unchanged-v2\n"},
	}
	norm, targets, err := ValidateAndNormalizeFileEdits(sb, edits)
	if err != nil {
		t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
	}
	_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
	if err != nil {
		t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
	}
	bundlePath := filepath.Join(parent, "dir-conflict-bundle.json")
	_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
	if err != nil {
		t.Fatalf("CreateVerifiedBackupBundle: %v", err)
	}

	// Simulate promotion + external directories replacing mod/create/delete targets.
	if err := os.WriteFile(filepath.Join(ws, "applied_sibling.go"), []byte("applied-v2\n"), 0o600); err != nil {
		t.Fatalf("write applied_sibling.go: %v", err)
	}
	_ = os.Remove(filepath.Join(ws, "mod_to_dir.go"))
	_ = os.Remove(filepath.Join(ws, "del_to_dir.go"))
	for _, dirRel := range []string{"mod_to_dir.go", "create_to_dir.go", "del_to_dir.go"} {
		dirPath := filepath.Join(ws, dirRel)
		if err := os.MkdirAll(dirPath, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dirRel, err)
		}
		if err := os.WriteFile(filepath.Join(dirPath, "nested.txt"), []byte("keep-"+dirRel+"\n"), 0o600); err != nil {
			t.Fatalf("write nested file in %s: %v", dirRel, err)
		}
	}

	intent := types.PromotionIntent{
		AttemptID:               "att-dir-conflict",
		Status:                  types.PromotionIntentInterrupted,
		TargetFiles:             targets,
		PreWriteHashes:          preHashes,
		ExpectedPostWriteHashes: postHashes,
		BackupBundlePath:        bundlePath,
		BackupBundleSHA256:      bundleSHA,
	}

	classified, err := ClassifyPromotionTargets(sb, intent)
	if err != nil {
		t.Fatalf("ClassifyPromotionTargets with directory conflicts failed: %v", err)
	}
	byPath := map[string]types.PromotionRecoveryEntry{}
	for _, e := range classified {
		byPath[e.Path] = e
	}
	for _, dirRel := range []string{"mod_to_dir.go", "create_to_dir.go", "del_to_dir.go"} {
		e := byPath[dirRel]
		if e.Classification != "CONFLICTED" || e.LiveSHA != DirectoryFileHashMarker {
			t.Fatalf("expected directory target %q CONFLICTED with %s, got %+v", dirRel, DirectoryFileHashMarker, e)
		}
	}
	if byPath["applied_sibling.go"].Classification != "APPLIED" {
		t.Fatalf("expected applied_sibling.go APPLIED, got %+v", byPath["applied_sibling.go"])
	}
	if byPath["unchanged_sibling.go"].Classification != "UNCHANGED" {
		t.Fatalf("expected unchanged_sibling.go UNCHANGED, got %+v", byPath["unchanged_sibling.go"])
	}

	entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
	if err != nil {
		t.Fatalf("RollbackFromVerifiedBackupBundle with directory conflicts failed: %v", err)
	}
	if !hasConflicts || len(entries) != 5 {
		t.Fatalf("expected hasConflicts=true and 5 entries, got hasConflicts=%v entries=%+v", hasConflicts, entries)
	}

	// Eligible APPLIED sibling restored, UNCHANGED sibling untouched, and directories preserved intact.
	if b, err := os.ReadFile(filepath.Join(ws, "applied_sibling.go")); err != nil || !bytes.Equal(b, origApplied) {
		t.Fatalf("applied_sibling.go not rolled back: %q err=%v", string(b), err)
	}
	if b, err := os.ReadFile(filepath.Join(ws, "unchanged_sibling.go")); err != nil || !bytes.Equal(b, origUnchanged) {
		t.Fatalf("unchanged_sibling.go altered: %q err=%v", string(b), err)
	}
	for _, dirRel := range []string{"mod_to_dir.go", "create_to_dir.go", "del_to_dir.go"} {
		info, lerr := os.Lstat(filepath.Join(ws, dirRel))
		if lerr != nil || !info.IsDir() {
			t.Fatalf("conflicted directory %q not preserved: info=%v err=%v", dirRel, info, lerr)
		}
		if b, err := os.ReadFile(filepath.Join(ws, dirRel, "nested.txt")); err != nil || string(b) != "keep-"+dirRel+"\n" {
			t.Fatalf("nested content inside conflicted directory %q altered: %q err=%v", dirRel, string(b), err)
		}
	}

	// Symlink targets must still fail closed without following symlinks.
	t.Run("symlink_target_still_fails_closed", func(t *testing.T) {
		symParent := t.TempDir()
		symWS := filepath.Join(symParent, "ws")
		if err := os.MkdirAll(symWS, 0o755); err != nil {
			t.Fatalf("mkdir symWS: %v", err)
		}
		if err := os.WriteFile(filepath.Join(symWS, "real.go"), []byte("v1\n"), 0o600); err != nil {
			t.Fatalf("write real.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(symWS, "other.go"), []byte("other\n"), 0o600); err != nil {
			t.Fatalf("write other.go: %v", err)
		}
		symSB, err := New(symWS, nil, nil)
		if err != nil {
			t.Fatalf("New symSB: %v", err)
		}
		symEdits := []types.FileEditOp{{Path: "real.go", Action: "modify", Content: "v2\n"}}
		symNorm, symTargets, err := ValidateAndNormalizeFileEdits(symSB, symEdits)
		if err != nil {
			t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
		}
		_, _, symPre, symPost, err := ComputeBaseManifestAndStagedPatchSHA(symSB, symNorm)
		if err != nil {
			t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
		}
		symBundle := filepath.Join(symParent, "bundle.json")
		_, symBundleSHA, err := CreateVerifiedBackupBundle(symSB, symTargets, symBundle)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}
		_ = os.Remove(filepath.Join(symWS, "real.go"))
		if !createSymlinkOrSkip(t, filepath.Join(symWS, "other.go"), filepath.Join(symWS, "real.go")) {
			t.Skip("symlink creation unavailable")
		}
		symIntent := types.PromotionIntent{
			AttemptID:               "att-sym",
			Status:                  types.PromotionIntentInterrupted,
			TargetFiles:             symTargets,
			PreWriteHashes:          symPre,
			ExpectedPostWriteHashes: symPost,
			BackupBundlePath:        symBundle,
			BackupBundleSHA256:      symBundleSHA,
		}
		if _, err := ClassifyPromotionTargets(symSB, symIntent); err == nil {
			t.Fatal("expected symlink target to fail closed in ClassifyPromotionTargets")
		}
		if _, _, err := RollbackFromVerifiedBackupBundle(symSB, symIntent); err == nil {
			t.Fatal("expected symlink target to fail closed in RollbackFromVerifiedBackupBundle")
		}
	})
}

func TestExpectedPostWriteModesAndPermissionConflictPreservation(t *testing.T) {
	// Platform-independent POSIX permission comparison check.
	if classifyModeConflict(0o644, 0o644) {
		t.Fatal("identical modes 0644/0644 reported conflict")
	}
	if classifyModeConflict(0o100644, 0o644) {
		t.Fatal("masked 0100644/0644 should not report conflict")
	}
	if !classifyModeConflict(0o644, 0o755) || !classifyModeConflict(0o755, 0o644) {
		t.Fatal("expected 0644 vs 0755 to report mode conflict")
	}
	// Platform-independent Windows read-only bit (0o200) comparison check.
	if classifyWindowsReadOnlyConflict(0o644, 0o666) || classifyWindowsReadOnlyConflict(0o666, 0o666) || classifyWindowsReadOnlyConflict(0o444, 0o444) {
		t.Fatal("matching Windows writable/read-only states should not report conflict")
	}
	if !classifyWindowsReadOnlyConflict(0o644, 0o444) || !classifyWindowsReadOnlyConflict(0o666, 0o444) || !classifyWindowsReadOnlyConflict(0o444, 0o666) {
		t.Fatal("differing Windows writable/read-only states (0o200 bit) should report conflict")
	}

	t.Run("compute_expected_post_write_modes_and_validation", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "script.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatalf("write script.sh: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "plain.txt"), []byte("plain\n"), 0o644); err != nil {
			t.Fatalf("write plain.txt: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "remove.txt"), []byte("del\n"), 0o600); err != nil {
			t.Fatalf("write remove.txt: %v", err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(filepath.Join(ws, "script.sh"), 0o755); err != nil {
				t.Fatalf("chmod script.sh: %v", err)
			}
			if err := os.Chmod(filepath.Join(ws, "plain.txt"), 0o644); err != nil {
				t.Fatalf("chmod plain.txt: %v", err)
			}
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		edits := []types.FileEditOp{
			{Path: "script.sh", Action: "modify", Content: "#!/bin/sh\necho hi\n"},
			{Path: "plain.txt", Action: "modify", Content: "plain2\n"},
			{Path: "created.sh", Action: "create", Content: "#!/bin/sh\n"},
			{Path: "remove.txt", Action: "delete"},
		}
		modes, err := ComputeExpectedPostWriteModes(sb, edits)
		if err != nil {
			t.Fatalf("ComputeExpectedPostWriteModes: %v", err)
		}
		wantCreatedMode, err := probeEffectiveCreateMode(0o644)
		if err != nil {
			t.Fatalf("probeEffectiveCreateMode: %v", err)
		}
		if modes["created.sh"] != wantCreatedMode {
			t.Fatalf("expected created.sh mode %#o, got %#o", wantCreatedMode, modes["created.sh"])
		}
		if _, hasDel := modes["remove.txt"]; hasDel {
			t.Fatalf("deleted target should not appear in ExpectedPostWriteModes: %+v", modes)
		}
		if _, hasPlain := modes["plain.txt"]; !hasPlain {
			t.Fatalf("missing plain.txt in ExpectedPostWriteModes: %+v", modes)
		}
		if runtime.GOOS != "windows" {
			if modes["script.sh"] != 0o755 {
				t.Fatalf("expected script.sh mode 0755 on Unix, got %#o", modes["script.sh"])
			}
			if modes["plain.txt"] != 0o644 {
				t.Fatalf("expected plain.txt mode 0644 on Unix, got %#o", modes["plain.txt"])
			}
		}

		if _, err := ComputeExpectedPostWriteModes(nil, edits); err == nil {
			t.Fatal("expected nil sandbox error")
		}
		if _, err := ComputeExpectedPostWriteModes(sb, []types.FileEditOp{{Path: "script.sh", Action: "create", Content: "x"}}); err == nil {
			t.Fatal("expected create-on-existing error")
		}
		if _, err := ComputeExpectedPostWriteModes(sb, []types.FileEditOp{{Path: "missing.txt", Action: "modify", Content: "x"}}); err == nil {
			t.Fatal("expected modify-on-absent error")
		}
	})

	t.Run("mode_conflict_cross_platform_and_legacy_fallback", func(t *testing.T) {
		parent := t.TempDir()
		ws := filepath.Join(parent, "ws")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}
		origScript := []byte("#!/bin/sh\necho v1\n")
		origSibling := []byte("package main\nconst V = 1\n")
		if err := os.WriteFile(filepath.Join(ws, "script.sh"), origScript, 0o644); err != nil {
			t.Fatalf("write script.sh: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "sibling.go"), origSibling, 0o644); err != nil {
			t.Fatalf("write sibling.go: %v", err)
		}
		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		edits := []types.FileEditOp{
			{Path: "script.sh", Action: "modify", Content: "#!/bin/sh\necho v2\n"},
			{Path: "created.sh", Action: "create", Content: "#!/bin/sh\necho new\n"},
			{Path: "sibling.go", Action: "modify", Content: "package main\nconst V = 2\n"},
		}
		norm, targets, err := ValidateAndNormalizeFileEdits(sb, edits)
		if err != nil {
			t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
		}
		_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
		if err != nil {
			t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
		}
		expModes, err := ComputeExpectedPostWriteModes(sb, norm)
		if err != nil {
			t.Fatalf("ComputeExpectedPostWriteModes: %v", err)
		}
		bundlePath := filepath.Join(parent, "mode-bundle.json")
		_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}
		if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
			t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
		}

		// Simulate external developer chmod changing script.sh and created.sh (same content bytes).
		origFn := promotionTargetModeConflictFn
		t.Cleanup(func() { promotionTargetModeConflictFn = origFn })
		promotionTargetModeConflictFn = func(expectedMode uint32, liveInfo fs.FileInfo) bool {
			if liveInfo == nil {
				return false
			}
			switch liveInfo.Name() {
			case "script.sh", "created.sh":
				return classifyModeConflict(expectedMode, 0o755)
			default:
				return classifyModeConflict(expectedMode, expectedMode)
			}
		}

		intent := types.PromotionIntent{
			AttemptID:               "att-mode-conflict",
			Status:                  types.PromotionIntentPromoting,
			TargetFiles:             targets,
			PreWriteHashes:          preHashes,
			ExpectedPostWriteHashes: postHashes,
			ExpectedPostWriteModes:  expModes,
			BackupBundlePath:        bundlePath,
			BackupBundleSHA256:      bundleSHA,
		}
		classified, err := ClassifyPromotionTargets(sb, intent)
		if err != nil {
			t.Fatalf("ClassifyPromotionTargets: %v", err)
		}
		classMap := map[string]string{}
		for _, e := range classified {
			classMap[e.Path] = e.Classification
		}
		if classMap["script.sh"] != "CONFLICTED" || classMap["created.sh"] != "CONFLICTED" || classMap["sibling.go"] != "APPLIED" {
			t.Fatalf("unexpected mode-conflict classifications: %+v", classified)
		}

		entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
		if err != nil {
			t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
		}
		if !hasConflicts || len(entries) != 3 {
			t.Fatalf("expected hasConflicts=true and 3 entries, got hasConflicts=%v entries=%+v", hasConflicts, entries)
		}
		// Sibling APPLIED file rolled back, permission-conflicted files preserved!
		if b, err := os.ReadFile(filepath.Join(ws, "sibling.go")); err != nil || !bytes.Equal(b, origSibling) {
			t.Fatalf("sibling.go not rolled back: %q err=%v", string(b), err)
		}
		if b, err := os.ReadFile(filepath.Join(ws, "script.sh")); err != nil || string(b) != "#!/bin/sh\necho v2\n" {
			t.Fatalf("mode-conflicted script.sh was overwritten: %q err=%v", string(b), err)
		}
		if b, err := os.ReadFile(filepath.Join(ws, "created.sh")); err != nil || string(b) != "#!/bin/sh\necho new\n" {
			t.Fatalf("mode-conflicted created.sh was removed: %q err=%v", string(b), err)
		}

		// Legacy intent without ExpectedPostWriteModes must fall back cleanly to content-hash matching.
		legacyIntent := intent
		legacyIntent.ExpectedPostWriteModes = nil
		legacyEntries, err := ClassifyPromotionTargets(sb, legacyIntent)
		if err != nil {
			t.Fatalf("legacy ClassifyPromotionTargets: %v", err)
		}
		for _, e := range legacyEntries {
			if e.Path == "sibling.go" {
				if e.Classification != "UNCHANGED" {
					t.Fatalf("expected sibling.go UNCHANGED after rollback, got %+v", e)
				}
				continue
			}
			if e.Classification != "APPLIED" {
				t.Fatalf("expected legacy intent %q to classify APPLIED, got %+v", e.Path, e)
			}
		}

		// Partial ExpectedPostWriteModes missing a key also falls back cleanly for the missing key.
		partialIntent := intent
		partialIntent.ExpectedPostWriteModes = map[string]uint32{"created.sh": expModes["created.sh"]}
		partialEntries, err := ClassifyPromotionTargets(sb, partialIntent)
		if err != nil {
			t.Fatalf("partial ClassifyPromotionTargets: %v", err)
		}
		for _, e := range partialEntries {
			if e.Path == "script.sh" && e.Classification != "APPLIED" {
				t.Fatalf("expected missing ExpectedPostWriteModes key script.sh to fall back to APPLIED, got %+v", e)
			}
			if e.Path == "created.sh" && e.Classification != "CONFLICTED" {
				t.Fatalf("expected present ExpectedPostWriteModes key created.sh to classify CONFLICTED, got %+v", e)
			}
		}
	})

	if runtime.GOOS != "windows" {
		t.Run("unix_real_os_chmod_preserves_mode_and_detects_conflict", func(t *testing.T) {
			parent := t.TempDir()
			ws := filepath.Join(parent, "ws")
			if err := os.MkdirAll(ws, 0o755); err != nil {
				t.Fatalf("mkdir ws: %v", err)
			}
			origScript := []byte("#!/bin/sh\necho v1\n")
			origShared := []byte("shared v1\n")
			if err := os.WriteFile(filepath.Join(ws, "script.sh"), origScript, 0o644); err != nil {
				t.Fatalf("write script.sh: %v", err)
			}
			if err := os.Chmod(filepath.Join(ws, "script.sh"), 0o644); err != nil {
				t.Fatalf("chmod script.sh: %v", err)
			}
			if err := os.WriteFile(filepath.Join(ws, "shared.txt"), origShared, 0o775); err != nil {
				t.Fatalf("write shared.txt: %v", err)
			}
			if err := os.Chmod(filepath.Join(ws, "shared.txt"), 0o775); err != nil {
				t.Fatalf("chmod shared.txt: %v", err)
			}

			sb, err := New(ws, nil, nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			edits := []types.FileEditOp{
				{Path: "script.sh", Action: "modify", Content: "#!/bin/sh\necho v2\n"},
				{Path: "shared.txt", Action: "modify", Content: "shared v2\n"},
				{Path: "new.txt", Action: "create", Content: "new\n"},
			}
			norm, targets, err := ValidateAndNormalizeFileEdits(sb, edits)
			if err != nil {
				t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
			}
			_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
			if err != nil {
				t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
			}
			expModes, err := ComputeExpectedPostWriteModes(sb, norm)
			if err != nil {
				t.Fatalf("ComputeExpectedPostWriteModes: %v", err)
			}
			wantNewMode, err := probeEffectiveCreateMode(0o644)
			if err != nil {
				t.Fatalf("probeEffectiveCreateMode: %v", err)
			}
			if expModes["script.sh"] != 0o644 || expModes["shared.txt"] != 0o775 || expModes["new.txt"] != wantNewMode {
				t.Fatalf("unexpected pre-write modes: %+v (want new.txt=%#o)", expModes, wantNewMode)
			}
			bundlePath := filepath.Join(parent, "unix-bundle.json")
			_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
			if err != nil {
				t.Fatalf("CreateVerifiedBackupBundle: %v", err)
			}
			if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
				t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
			}
			if info, err := os.Lstat(filepath.Join(ws, "shared.txt")); err != nil || info.Mode().Perm() != 0o775 {
				t.Fatalf("expected shared.txt to preserve 0775 across atomic write, got %#o err=%v", info.Mode().Perm(), err)
			}

			intent := types.PromotionIntent{
				AttemptID:               "att-unix-mode",
				Status:                  types.PromotionIntentPromoting,
				TargetFiles:             targets,
				PreWriteHashes:          preHashes,
				ExpectedPostWriteHashes: postHashes,
				ExpectedPostWriteModes:  expModes,
				BackupBundlePath:        bundlePath,
				BackupBundleSHA256:      bundleSHA,
			}

			// Before external chmod, all targets must classify APPLIED.
			cleanEntries, err := ClassifyPromotionTargets(sb, intent)
			if err != nil {
				t.Fatalf("ClassifyPromotionTargets clean: %v", err)
			}
			for _, e := range cleanEntries {
				if e.Classification != "APPLIED" {
					t.Fatalf("expected APPLIED for %q before chmod, got %+v", e.Path, e)
				}
			}

			// Developer runs chmod +x on script.sh without changing bytes.
			if err := os.Chmod(filepath.Join(ws, "script.sh"), 0o755); err != nil {
				t.Fatalf("chmod +x script.sh: %v", err)
			}
			entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
			if err != nil {
				t.Fatalf("RollbackFromVerifiedBackupBundle after chmod: %v", err)
			}
			if !hasConflicts {
				t.Fatalf("expected hasConflicts=true after external chmod, got %+v", entries)
			}
			for _, e := range entries {
				switch e.Path {
				case "script.sh":
					if e.Classification != "CONFLICTED" {
						t.Fatalf("expected script.sh CONFLICTED after chmod, got %+v", e)
					}
				default:
					if e.Classification != "APPLIED" {
						t.Fatalf("expected sibling %q APPLIED, got %+v", e.Path, e)
					}
				}
			}
			if info, err := os.Lstat(filepath.Join(ws, "script.sh")); err != nil || info.Mode().Perm() != 0o755 {
				t.Fatalf("expected script.sh mode 0755 preserved, got %#o err=%v", info.Mode().Perm(), err)
			}
			if b, err := os.ReadFile(filepath.Join(ws, "shared.txt")); err != nil || !bytes.Equal(b, origShared) {
				t.Fatalf("shared.txt not rolled back: %q err=%v", string(b), err)
			}
			if info, err := os.Lstat(filepath.Join(ws, "shared.txt")); err != nil || info.Mode().Perm() != 0o775 {
				t.Fatalf("expected rolled back shared.txt to restore 0775, got %#o err=%v", info.Mode().Perm(), err)
			}
			if _, err := os.Lstat(filepath.Join(ws, "new.txt")); !os.IsNotExist(err) {
				t.Fatalf("expected new.txt removed on rollback, err=%v", err)
			}
		})
	}

	if runtime.GOOS == "windows" {
		t.Run("windows_real_readonly_attribute_conflict_detection", func(t *testing.T) {
			parent := t.TempDir()
			ws := filepath.Join(parent, "ws")
			if err := os.MkdirAll(ws, 0o755); err != nil {
				t.Fatalf("mkdir ws: %v", err)
			}
			origA := []byte("a-v1\n")
			origB := []byte("b-v1\n")
			aPath := filepath.Join(ws, "a.txt")
			bPath := filepath.Join(ws, "b.txt")
			if err := os.WriteFile(aPath, origA, 0o644); err != nil {
				t.Fatalf("write a.txt: %v", err)
			}
			if err := os.WriteFile(bPath, origB, 0o644); err != nil {
				t.Fatalf("write b.txt: %v", err)
			}

			sb, err := New(ws, nil, nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			edits := []types.FileEditOp{
				{Path: "a.txt", Action: "modify", Content: "a-v2\n"},
				{Path: "b.txt", Action: "modify", Content: "b-v2\n"},
			}
			norm, targets, err := ValidateAndNormalizeFileEdits(sb, edits)
			if err != nil {
				t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
			}
			_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
			if err != nil {
				t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
			}
			expModes, err := ComputeExpectedPostWriteModes(sb, norm)
			if err != nil {
				t.Fatalf("ComputeExpectedPostWriteModes: %v", err)
			}
			bundlePath := filepath.Join(parent, "win-bundle.json")
			_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
			if err != nil {
				t.Fatalf("CreateVerifiedBackupBundle: %v", err)
			}
			if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
				t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
			}

			intent := types.PromotionIntent{
				AttemptID:               "att-win-ro",
				Status:                  types.PromotionIntentPromoting,
				TargetFiles:             targets,
				PreWriteHashes:          preHashes,
				ExpectedPostWriteHashes: postHashes,
				ExpectedPostWriteModes:  expModes,
				BackupBundlePath:        bundlePath,
				BackupBundleSHA256:      bundleSHA,
			}

			// Before marking read-only, real defaultPromotionTargetModeConflict must classify both as APPLIED.
			cleanEntries, err := ClassifyPromotionTargets(sb, intent)
			if err != nil {
				t.Fatalf("ClassifyPromotionTargets before chmod: %v", err)
			}
			for _, e := range cleanEntries {
				if e.Classification != "APPLIED" {
					t.Fatalf("expected %q APPLIED before read-only chmod, got %+v", e.Path, e)
				}
			}

			// Mark a.txt read-only via Windows FILE_ATTRIBUTE_READONLY (0o444) without changing bytes.
			if err := os.Chmod(aPath, 0o444); err != nil {
				t.Fatalf("chmod 0444 a.txt: %v", err)
			}
			defer func() { _ = os.Chmod(aPath, 0o644) }()

			entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
			if err != nil {
				t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
			}
			if !hasConflicts {
				t.Fatalf("expected hasConflicts=true when a.txt is read-only, got %+v", entries)
			}
			byPath := map[string]string{}
			for _, e := range entries {
				byPath[e.Path] = e.Classification
			}
			if byPath["a.txt"] != "CONFLICTED" || byPath["b.txt"] != "APPLIED" {
				t.Fatalf("unexpected Windows rollback classifications: %+v", entries)
			}
			if b, err := os.ReadFile(aPath); err != nil || string(b) != "a-v2\n" {
				t.Fatalf("read-only conflicted a.txt was altered: %q err=%v", string(b), err)
			}
			if info, err := os.Lstat(aPath); err != nil || info.Mode().Perm()&0o200 != 0 {
				t.Fatalf("expected a.txt to remain read-only (0o200 cleared), got perm=%#o err=%v", info.Mode().Perm(), err)
			}
			if b, err := os.ReadFile(bPath); err != nil || !bytes.Equal(b, origB) {
				t.Fatalf("b.txt was not restored cleanly: %q err=%v", string(b), err)
			}
		})

		t.Run("windows_create_modify_writeFileAtomic_and_bidirectional_mode_conflict", func(t *testing.T) {
			parent := t.TempDir()
			ws := filepath.Join(parent, "ws")
			if err := os.MkdirAll(ws, 0o755); err != nil {
				t.Fatalf("mkdir ws: %v", err)
			}
			origMod := []byte("existing-v1\n")
			modPath := filepath.Join(ws, "existing.txt")
			if err := os.WriteFile(modPath, origMod, 0o644); err != nil {
				t.Fatalf("write existing.txt: %v", err)
			}

			sb, err := New(ws, nil, nil)
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			edits := []types.FileEditOp{
				{Path: "existing.txt", Action: "modify", Content: "existing-v2\n"},
				{Path: "created_ro.txt", Action: "create", Content: "created-ro\n"},
				{Path: "created_rw.txt", Action: "create", Content: "created-rw\n"},
			}
			norm, targets, err := ValidateAndNormalizeFileEdits(sb, edits)
			if err != nil {
				t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
			}
			_, _, preHashes, postHashes, err := ComputeBaseManifestAndStagedPatchSHA(sb, norm)
			if err != nil {
				t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
			}
			expModes, err := ComputeExpectedPostWriteModes(sb, norm)
			if err != nil {
				t.Fatalf("ComputeExpectedPostWriteModes: %v", err)
			}
			if expModes["created_ro.txt"] != 0o644 || expModes["created_rw.txt"] != 0o644 || expModes["existing.txt"]&0o200 == 0 {
				t.Fatalf("unexpected Windows ComputeExpectedPostWriteModes: %+v", expModes)
			}
			bundlePath := filepath.Join(parent, "win-create-bundle.json")
			_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
			if err != nil {
				t.Fatalf("CreateVerifiedBackupBundle: %v", err)
			}
			if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
				t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
			}

			createdROPath := filepath.Join(ws, "created_ro.txt")
			createdRWPath := filepath.Join(ws, "created_rw.txt")
			for _, p := range []string{modPath, createdROPath, createdRWPath} {
				info, lerr := os.Lstat(p)
				if lerr != nil || info.Mode().Perm()&0o200 == 0 {
					t.Fatalf("expected promoted file %q to be writable, info=%v err=%v", p, info, lerr)
				}
			}

			intent := types.PromotionIntent{
				AttemptID:               "att-win-create-ro",
				Status:                  types.PromotionIntentPromoting,
				TargetFiles:             targets,
				PreWriteHashes:          preHashes,
				ExpectedPostWriteHashes: postHashes,
				ExpectedPostWriteModes:  expModes,
				BackupBundlePath:        bundlePath,
				BackupBundleSHA256:      bundleSHA,
			}

			// Verify defaultPromotionTargetModeConflict directly with real FileInfo in both directions.
			rwInfo, err := os.Lstat(createdRWPath)
			if err != nil {
				t.Fatalf("lstat rw: %v", err)
			}
			if defaultPromotionTargetModeConflict(0o644, rwInfo) {
				t.Fatal("expected 0o644 vs writable FileInfo (0o666) to match on Windows")
			}
			if !defaultPromotionTargetModeConflict(0o444, rwInfo) {
				t.Fatal("expected 0o444 vs writable FileInfo (0o666) to detect conflict on Windows")
			}
			if defaultPromotionTargetModeConflict(0o644, nil) {
				t.Fatal("expected nil FileInfo to return false")
			}

			if err := os.Chmod(createdROPath, 0o444); err != nil {
				t.Fatalf("chmod 0444 created_ro.txt: %v", err)
			}
			defer func() { _ = os.Chmod(createdROPath, 0o644) }()

			roInfo, err := os.Lstat(createdROPath)
			if err != nil {
				t.Fatalf("lstat ro: %v", err)
			}
			if !defaultPromotionTargetModeConflict(0o644, roInfo) {
				t.Fatal("expected 0o644 vs read-only FileInfo (0o444) to detect conflict on Windows")
			}
			if defaultPromotionTargetModeConflict(0o444, roInfo) {
				t.Fatal("expected 0o444 vs read-only FileInfo (0o444) to match on Windows")
			}

			entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
			if err != nil {
				t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
			}
			if !hasConflicts {
				t.Fatalf("expected hasConflicts=true, got %+v", entries)
			}
			byPath := map[string]string{}
			for _, e := range entries {
				byPath[e.Path] = e.Classification
			}
			if byPath["created_ro.txt"] != "CONFLICTED" || byPath["created_rw.txt"] != "APPLIED" || byPath["existing.txt"] != "APPLIED" {
				t.Fatalf("unexpected rollback classifications: %+v", entries)
			}
			if b, err := os.ReadFile(createdROPath); err != nil || string(b) != "created-ro\n" {
				t.Fatalf("read-only created_ro.txt was modified or deleted: %q err=%v", string(b), err)
			}
			if info, err := os.Lstat(createdROPath); err != nil || info.Mode().Perm()&0o200 != 0 {
				t.Fatalf("created_ro.txt did not stay read-only: %#o err=%v", info.Mode().Perm(), err)
			}
			if _, err := os.Lstat(createdRWPath); !os.IsNotExist(err) {
				t.Fatalf("expected created_rw.txt removed on rollback, err=%v", err)
			}
			if b, err := os.ReadFile(modPath); err != nil || !bytes.Equal(b, origMod) {
				t.Fatalf("existing.txt not restored: %q err=%v", string(b), err)
			}

			// Direct writeFileAtomic verification on Windows (new file + replace).
			atomicTarget := filepath.Join(parent, "direct_atomic.txt")
			if err := writeFileAtomic(atomicTarget, []byte("v1"), 0o644, false); err != nil {
				t.Fatalf("writeFileAtomic create: %v", err)
			}
			if err := writeFileAtomic(atomicTarget, []byte("v2"), 0o666, true); err != nil {
				t.Fatalf("writeFileAtomic replace: %v", err)
			}
			if b, err := os.ReadFile(atomicTarget); err != nil || string(b) != "v2" {
				t.Fatalf("direct_atomic.txt content mismatch: %q err=%v", string(b), err)
			}
		})
	}
}

func TestRunVerifyCommandConfined(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}

	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	stagingDir := filepath.Join(parent, "staging_work")
	stagingTmpDir := filepath.Join(parent, "staging_tmp")
	for _, d := range []string{ws, stagingDir, stagingTmpDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}

	helperArgs := []string{exe, "-test.run=^TestConfinedSubprocessHelper$"}
	sb, err := New(ws, map[string]types.VerifyCommand{
		"unsafe_cmd": {Cmd: helperArgs, TimeoutSeconds: 10, ExecutionSafe: false},
		"safe_cmd":   {Cmd: helperArgs, TimeoutSeconds: 10, ExecutionSafe: true},
		"slow_cmd":   {Cmd: helperArgs, TimeoutSeconds: 1, ExecutionSafe: true},
	}, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx := context.Background()

	// 1. Unknown command -> unavailable, nil error.
	res, warns, err := sb.RunVerifyCommandConfined(ctx, "unknown", ConfinedExecOptions{
		StagingDir:    stagingDir,
		StagingTmpDir: stagingTmpDir,
	})
	if err != nil || res.Status != "unavailable" || len(warns) != 0 {
		t.Fatalf("unknown cmd: got res=%+v warns=%v err=%v", res, warns, err)
	}

	// 2. Reject command missing ExecutionSafe=true when RequireExecutionSafe=true (ZERO process spawned!).
	sentinel := filepath.Join(parent, "spawn_sentinel.txt")
	t.Setenv("CROSSVERIFY_TEST_HELPER", "1")
	t.Setenv("CROSSVERIFY_TEST_SENTINEL", sentinel)

	res, warns, err = sb.RunVerifyCommandConfined(ctx, "unsafe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
	})
	if !errors.Is(err, ErrCommandNotExecutionSafe) {
		t.Fatalf("expected ErrCommandNotExecutionSafe, got res=%+v warns=%v err=%v", res, warns, err)
	}
	if _, serr := os.Lstat(sentinel); !os.IsNotExist(serr) {
		t.Fatalf("unsafe command spawned process despite ErrCommandNotExecutionSafe")
	}

	// 3. Reject unconfined command by default (AllowUnconfined=false, empty Wrapper) with ZERO process spawned!
	res, warns, err = sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      false,
		RequireExecutionSafe: true,
	})
	if !errors.Is(err, ErrUnconfinedSubprocessDenied) {
		t.Fatalf("expected ErrUnconfinedSubprocessDenied, got res=%+v warns=%v err=%v", res, warns, err)
	}
	if _, serr := os.Lstat(sentinel); !os.IsNotExist(serr) {
		t.Fatalf("denied unconfined command spawned process despite ErrUnconfinedSubprocessDenied")
	}

	// 4. Reject invalid/missing/symlink staging dirs.
	fileNotDir := filepath.Join(parent, "not_a_dir.txt")
	_ = os.WriteFile(fileNotDir, []byte("x"), 0o600)
	for _, badOpts := range []ConfinedExecOptions{
		{StagingDir: "", StagingTmpDir: stagingTmpDir, AllowUnconfined: true},
		{StagingDir: stagingDir, StagingTmpDir: "", AllowUnconfined: true},
		{StagingDir: filepath.Join(parent, "missing"), StagingTmpDir: stagingTmpDir, AllowUnconfined: true},
		{StagingDir: fileNotDir, StagingTmpDir: stagingTmpDir, AllowUnconfined: true},
	} {
		if _, _, err := sb.RunVerifyCommandConfined(ctx, "safe_cmd", badOpts); err == nil {
			t.Fatalf("expected error for invalid staging dirs %+v", badOpts)
		}
	}
	t.Run("symlink_staging_dirs_rejected", func(t *testing.T) {
		symDir := filepath.Join(parent, "sym_stage")
		if !createSymlinkOrSkip(t, stagingDir, symDir) {
			t.Skip("symlink creation unavailable")
		}
		if _, _, err := sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
			StagingDir:      symDir,
			StagingTmpDir:   stagingTmpDir,
			AllowUnconfined: true,
		}); err == nil {
			t.Fatal("expected symlink StagingDir to be rejected")
		}
		if _, _, err := sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
			StagingDir:      stagingDir,
			StagingTmpDir:   symDir,
			AllowUnconfined: true,
		}); err == nil {
			t.Fatal("expected symlink StagingTmpDir to be rejected")
		}
	})

	// 5. Run unconfined when AllowUnconfined=true: runs inside StagingDir, strips secrets & proxies,
	// isolates TMPDIR/TEMP/TMP, sets NO_PROXY=*, redacts secrets, and emits audit warning!
	t.Setenv("OPENAI_API_KEY", "sk-test-secret-12345678901234567890")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "aws-secret-value-12345678")
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "ovr_test_token_12345678")
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:9001")
	t.Setenv("http_proxy", "http://127.0.0.1:9002")
	t.Setenv("HTTPS_PROXY", "https://127.0.0.1:9003")
	t.Setenv("ALL_PROXY", "socks5://127.0.0.1:9004")
	t.Setenv("FTP_PROXY", "ftp://127.0.0.1:9005")
	t.Setenv("NO_PROXY", "localhost")
	t.Setenv("TMPDIR", "/unsafe/host/tmpdir")
	t.Setenv("TEMP", "/unsafe/host/temp")
	t.Setenv("TMP", "/unsafe/host/tmp")

	res, warns, err = sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
	})
	if err != nil || res.Status != "executed" || res.ExitCode != 0 {
		t.Fatalf("AllowUnconfined execution failed: res=%+v warns=%v err=%v", res, warns, err)
	}
	wantWarn := `unconfined_test_subprocess: executed command "safe_cmd" without OS sandbox wrapper (autonomy.allow_unconfined_test_subprocesses=true)`
	if !slices.Contains(warns, wantWarn) {
		t.Fatalf("expected audit warning %q, got %v", wantWarn, warns)
	}
	canonStagingDir, err := filepath.EvalSymlinks(stagingDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(stagingDir): %v", err)
	}
	canonStagingDir = filepath.Clean(canonStagingDir)
	canonStagingTmpDir, err := filepath.EvalSymlinks(stagingTmpDir)
	if err != nil {
		t.Fatalf("EvalSymlinks(stagingTmpDir): %v", err)
	}
	canonStagingTmpDir = filepath.Clean(canonStagingTmpDir)

	normOut := strings.ReplaceAll(res.Output, "\r\n", "\n")
	wantLines := []string{
		"WD=" + canonStagingDir + "\n",
		"ENV_OPENAI_API_KEY=\n",
		"ENV_AWS_SECRET_ACCESS_KEY=\n",
		"ENV_CROSSVERIFY_OVERRIDE_TOKEN=\n",
		"ENV_HTTP_PROXY=\n",
		"ENV_HTTPS_PROXY=\n",
		"ENV_ALL_PROXY=\n",
		"ENV_FTP_PROXY=\n",
		"ENV_NO_PROXY=*\n",
		"ENV_TMPDIR=" + canonStagingTmpDir + "\n",
		"ENV_TEMP=" + canonStagingTmpDir + "\n",
		"ENV_TMP=" + canonStagingTmpDir + "\n",
	}
	for _, want := range wantLines {
		if !strings.Contains(normOut, want) {
			t.Fatalf("missing expected confined env/wd line %q in output:\n%s", want, normOut)
		}
	}
	if strings.Contains(normOut, "RAW_PROXY_ENTRY=") {
		t.Fatalf("lowercase http_proxy leaked into child env:\n%s", normOut)
	}

	// Secret redaction and output capping on stdout.
	t.Setenv("CROSSVERIFY_TEST_MODE", "secret_stdout")
	resRed, _, err := sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
	})
	if err != nil || resRed.Status != "executed" || !strings.Contains(resRed.Output, "LEAK_CHECK="+RedactionMarker) {
		t.Fatalf("expected secret stdout redaction, got res=%+v err=%v", resRed, err)
	}
	t.Setenv("CROSSVERIFY_TEST_MODE", "big_stdout")
	resBig, _, err := sb.RunVerifyCommandConfined(ctx, "unsafe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: false,
	})
	if err != nil || resBig.Status != "executed" || len(resBig.Output) > MaxOutputBytes+128 || !strings.Contains(resBig.Output, "output truncated to 32KB head+tail") {
		t.Fatalf("expected capped big stdout with RequireExecutionSafe=false, got len=%d status=%s err=%v", len(resBig.Output), resBig.Status, err)
	}
	t.Setenv("CROSSVERIFY_TEST_MODE", "")

	// Empty wrapper element must fail closed.
	if _, _, err := sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		Wrapper:              []string{exe, ""},
		RequireExecutionSafe: true,
	}); err == nil {
		t.Fatal("expected empty wrapper element error")
	}

	// 6. Wrapped command substitutes {staging_dir} and {staging_tmp} and emits NO unconfined warning.
	// Use `go env` or our helper executable as wrapper passing {staging_dir} and {staging_tmp} as flags/args.
	// Using the helper binary itself with `-test.run=^TestConfinedSubprocessHelper$` + `--` + `{staging_dir}` + `{staging_tmp}`:
	// Note Go's test flag parser stops at `--` or unknown flags only after `--`, so `--` passes {staging_dir}/{staging_tmp} verbatim in os.Args!
	resWrap, warnsWrap, err := sb.RunVerifyCommandConfined(ctx, "safe_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		Wrapper:              []string{exe, "-test.run=^TestConfinedSubprocessHelper$", "--", "{staging_dir}", "{staging_tmp}"},
		AllowUnconfined:      false,
		RequireExecutionSafe: true,
	})
	if err != nil || resWrap.Status != "executed" || resWrap.ExitCode != 0 {
		t.Fatalf("wrapped execution failed: res=%+v warns=%v err=%v", resWrap, warnsWrap, err)
	}
	if len(warnsWrap) != 0 {
		t.Fatalf("expected no unconfined warning when wrapper configured, got %v", warnsWrap)
	}
	wantSubArgs := fmt.Sprintf("ARGS=-test.run=^TestConfinedSubprocessHelper$|--|%s|%s|%s|-test.run=^TestConfinedSubprocessHelper$",
		canonStagingDir, canonStagingTmpDir, exe)
	if !strings.Contains(strings.ReplaceAll(resWrap.Output, "\r\n", "\n"), wantSubArgs) {
		t.Fatalf("wrapper substitution mismatch:\nwant substring: %s\ngot:\n%s", wantSubArgs, resWrap.Output)
	}

	// 7. Timeout kills process cleanly.
	t.Setenv("CROSSVERIFY_TEST_MODE", "sleep")
	start := time.Now()
	resSlow, warnsSlow, err := sb.RunVerifyCommandConfined(ctx, "slow_cmd", ConfinedExecOptions{
		StagingDir:           stagingDir,
		StagingTmpDir:        stagingTmpDir,
		AllowUnconfined:      true,
		RequireExecutionSafe: true,
	})
	if err != nil || resSlow.Status != "timeout" || time.Since(start) > 8*time.Second {
		t.Fatalf("expected fast timeout on slow_cmd, got res=%+v elapsed=%v err=%v", resSlow, time.Since(start), err)
	}
	if len(warnsSlow) != 1 {
		t.Fatalf("expected unconfined warning even on timed-out unconfined command, got %v", warnsSlow)
	}
}

func TestValidateRealDirectoryReturnsCanonicalPath(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	want, err := filepath.EvalSymlinks(dir)
	if err != nil {
		t.Fatalf("EvalSymlinks(%q): %v", dir, err)
	}
	want = filepath.Clean(want)
	got, err := validateRealDirectory(dir, "temp_dir")
	if err != nil {
		t.Fatalf("validateRealDirectory(%q): %v", dir, err)
	}
	if got != want {
		t.Fatalf("validateRealDirectory(%q) = %q, want canonical %q", dir, got, want)
	}
}

func TestValidateRealDirectoryDarwinAliasesAndSymlinkRejection(t *testing.T) {
	t.Parallel()
	// Only the three exact Darwin system root aliases (/tmp, /var, /etc) are allowed.
	for _, tc := range []struct {
		goos string
		path string
		want bool
	}{
		{"darwin", "/tmp", true},
		{"darwin", "/var", true},
		{"darwin", "/etc", true},
		{"darwin", "/tmp/sub", false},
		{"darwin", "/var/folders", false},
		{"darwin", "/private/tmp", false},
		{"darwin", "/usr", false},
		{"linux", "/tmp", false},
		{"windows", "/tmp", false},
	} {
		if got := isDarwinSystemRootAlias(tc.goos, tc.path); got != tc.want {
			t.Fatalf("isDarwinSystemRootAlias(%q, %q) = %v, want %v", tc.goos, tc.path, got, tc.want)
		}
	}

	if runtime.GOOS == "darwin" {
		for _, alias := range []string{"/tmp", "/var", "/etc"} {
			want, err := filepath.EvalSymlinks(alias)
			if err != nil {
				t.Fatalf("EvalSymlinks(%q): %v", alias, err)
			}
			got, err := validateRealDirectory(alias, "darwin_alias")
			if err != nil {
				t.Fatalf("validateRealDirectory(%q) failed on darwin: %v", alias, err)
			}
			if got != filepath.Clean(want) {
				t.Fatalf("validateRealDirectory(%q) = %q, want %q", alias, got, filepath.Clean(want))
			}
		}
	}

	// Non-alias symlinked directories MUST always be rejected.
	parent := t.TempDir()
	realDir := filepath.Join(parent, "real")
	if err := os.MkdirAll(realDir, 0o755); err != nil {
		t.Fatalf("mkdir realDir: %v", err)
	}
	symDir := filepath.Join(parent, "sym")
	if !createSymlinkOrSkip(t, realDir, symDir) {
		t.Skip("symlink creation unavailable")
	}
	if _, err := validateRealDirectory(symDir, "sym_dir"); err == nil {
		t.Fatalf("expected validateRealDirectory(%q) to reject symlinked directory", symDir)
	}
}
