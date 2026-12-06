//go:build !windows

package sandbox

import (
	"bytes"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"crossverify/internal/types"
)

func TestUnixUmaskCreateHonoredAndModifyRestorePreserved(t *testing.T) {
	t.Run("restrictive_umask_0077", func(t *testing.T) {
		oldMask := syscall.Umask(0o077)
		t.Cleanup(func() { syscall.Umask(oldMask) })

		parent := t.TempDir()
		ws := filepath.Join(parent, "ws")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}

		origExec := []byte("#!/bin/sh\necho v1\n")
		execPath := filepath.Join(ws, "exec.sh")
		if err := os.WriteFile(execPath, origExec, 0o755); err != nil {
			t.Fatalf("write exec.sh: %v", err)
		}
		if err := os.Chmod(execPath, 0o755); err != nil {
			t.Fatalf("chmod exec.sh: %v", err)
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		edits := []types.FileEditOp{
			{Path: "exec.sh", Action: "modify", Content: "#!/bin/sh\necho v2\n"},
			{Path: "new_private.txt", Action: "create", Content: "created under 0077\n"},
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
		if expModes["new_private.txt"] != 0o600 {
			t.Fatalf("expected ComputeExpectedPostWriteModes to honor umask 0077 (0600), got %#o", expModes["new_private.txt"])
		}
		if expModes["exec.sh"] != 0o755 {
			t.Fatalf("expected ComputeExpectedPostWriteModes to preserve existing 0755, got %#o", expModes["exec.sh"])
		}

		bundlePath := filepath.Join(parent, "umask-0077-bundle.json")
		_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}
		if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
			t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
		}

		createdPath := filepath.Join(ws, "new_private.txt")
		if info, err := os.Lstat(createdPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected newly created file mode 0600 under umask 0077, got %#o err=%v", info.Mode().Perm(), err)
		}
		if info, err := os.Lstat(execPath); err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("expected modified file to retain 0755 under umask 0077, got %#o err=%v", info.Mode().Perm(), err)
		}

		intent := types.PromotionIntent{
			AttemptID:               "att-unix-umask-0077",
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
		for _, e := range classified {
			if e.Classification != "APPLIED" {
				t.Fatalf("expected %q APPLIED under umask 0077, got %+v", e.Path, e)
			}
		}

		entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
		if err != nil {
			t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
		}
		if hasConflicts {
			t.Fatalf("expected hasConflicts=false, got entries=%+v", entries)
		}
		for _, e := range entries {
			if e.Classification != "APPLIED" {
				t.Fatalf("expected rollback entry %q APPLIED, got %+v", e.Path, e)
			}
		}
		if _, err := os.Lstat(createdPath); !os.IsNotExist(err) {
			t.Fatalf("expected new_private.txt removed on rollback, err=%v", err)
		}
		if b, err := os.ReadFile(execPath); err != nil || !bytes.Equal(b, origExec) {
			t.Fatalf("exec.sh content not restored: %q err=%v", string(b), err)
		}
		if info, err := os.Lstat(execPath); err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("expected rollback to restore exec.sh mode 0755 under umask 0077, got %#o err=%v", info.Mode().Perm(), err)
		}

		directNew := filepath.Join(parent, "direct_new.txt")
		if err := writeFileAtomic(directNew, []byte("new\n"), 0o644, false); err != nil {
			t.Fatalf("writeFileAtomic new: %v", err)
		}
		if info, err := os.Lstat(directNew); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected writeFileAtomic(preserveExplicitMode=false) mode 0600, got %#o err=%v", info.Mode().Perm(), err)
		}
		directPreserve := filepath.Join(parent, "direct_preserve.sh")
		if err := writeFileAtomic(directPreserve, []byte("exec\n"), 0o755, true); err != nil {
			t.Fatalf("writeFileAtomic preserve: %v", err)
		}
		if info, err := os.Lstat(directPreserve); err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("expected writeFileAtomic(preserveExplicitMode=true) mode 0755, got %#o err=%v", info.Mode().Perm(), err)
		}
	})

	t.Run("standard_umask_0022", func(t *testing.T) {
		oldMask := syscall.Umask(0o022)
		t.Cleanup(func() { syscall.Umask(oldMask) })

		parent := t.TempDir()
		ws := filepath.Join(parent, "ws")
		if err := os.MkdirAll(ws, 0o755); err != nil {
			t.Fatalf("mkdir ws: %v", err)
		}

		origPriv := []byte("priv-v1\n")
		privPath := filepath.Join(ws, "private_data.txt")
		if err := os.WriteFile(privPath, origPriv, 0o600); err != nil {
			t.Fatalf("write private_data.txt: %v", err)
		}
		if err := os.Chmod(privPath, 0o600); err != nil {
			t.Fatalf("chmod private_data.txt: %v", err)
		}

		origExec := []byte("#!/bin/sh\necho v1\n")
		execPath := filepath.Join(ws, "exec.sh")
		if err := os.WriteFile(execPath, origExec, 0o755); err != nil {
			t.Fatalf("write exec.sh: %v", err)
		}
		if err := os.Chmod(execPath, 0o755); err != nil {
			t.Fatalf("chmod exec.sh: %v", err)
		}

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		edits := []types.FileEditOp{
			{Path: "private_data.txt", Action: "modify", Content: "priv-v2\n"},
			{Path: "exec.sh", Action: "modify", Content: "#!/bin/sh\necho v2\n"},
			{Path: "public.txt", Action: "create", Content: "created under 0022\n"},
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
		if expModes["public.txt"] != 0o644 || expModes["private_data.txt"] != 0o600 || expModes["exec.sh"] != 0o755 {
			t.Fatalf("unexpected modes under umask 0022: %+v", expModes)
		}

		bundlePath := filepath.Join(parent, "umask-0022-bundle.json")
		_, bundleSHA, err := CreateVerifiedBackupBundle(sb, targets, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}
		if err := ApplyEditsToWorkspaceAtomic(sb, norm, preHashes); err != nil {
			t.Fatalf("ApplyEditsToWorkspaceAtomic: %v", err)
		}

		publicPath := filepath.Join(ws, "public.txt")
		if info, err := os.Lstat(publicPath); err != nil || info.Mode().Perm() != 0o644 {
			t.Fatalf("expected public.txt mode 0644 under umask 0022, got %#o err=%v", info.Mode().Perm(), err)
		}
		if info, err := os.Lstat(privPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected private_data.txt mode 0600 preserved, got %#o err=%v", info.Mode().Perm(), err)
		}
		if info, err := os.Lstat(execPath); err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("expected exec.sh mode 0755 preserved, got %#o err=%v", info.Mode().Perm(), err)
		}

		intent := types.PromotionIntent{
			AttemptID:               "att-unix-umask-0022",
			Status:                  types.PromotionIntentPromoting,
			TargetFiles:             targets,
			PreWriteHashes:          preHashes,
			ExpectedPostWriteHashes: postHashes,
			ExpectedPostWriteModes:  expModes,
			BackupBundlePath:        bundlePath,
			BackupBundleSHA256:      bundleSHA,
		}
		entries, hasConflicts, err := RollbackFromVerifiedBackupBundle(sb, intent)
		if err != nil {
			t.Fatalf("RollbackFromVerifiedBackupBundle: %v", err)
		}
		if hasConflicts {
			t.Fatalf("expected hasConflicts=false, got entries=%+v", entries)
		}
		for _, e := range entries {
			if e.Classification != "APPLIED" {
				t.Fatalf("expected rollback entry %q APPLIED, got %+v", e.Path, e)
			}
		}
		if _, err := os.Lstat(publicPath); !os.IsNotExist(err) {
			t.Fatalf("expected public.txt removed on rollback, err=%v", err)
		}
		if info, err := os.Lstat(privPath); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("expected private_data.txt mode 0600 restored, got %#o err=%v", info.Mode().Perm(), err)
		}
		if info, err := os.Lstat(execPath); err != nil || info.Mode().Perm() != 0o755 {
			t.Fatalf("expected exec.sh mode 0755 restored, got %#o err=%v", info.Mode().Perm(), err)
		}
	})
}
