package pathutil

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestResolveWorkspacePathContainmentAndPunctuation(t *testing.T) {
	ws := t.TempDir()
	outside := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600)
	_ = os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret\n"), 0o600)

	// Valid existing file and missing file inside workspace.
	_, rel, missing, err := ResolveWorkspacePath("app.go", ws, false)
	if err != nil || rel != "app.go" || missing {
		t.Fatalf("expected app.go existing, got rel=%q missing=%v err=%v", rel, missing, err)
	}
	_, relMiss, missingMiss, err := ResolveWorkspacePath("sub/new.go", ws, false)
	if err != nil || relMiss != "sub/new.go" || !missingMiss {
		t.Fatalf("expected sub/new.go missing inside workspace, got rel=%q missing=%v err=%v", relMiss, missingMiss, err)
	}

	// Relative traversal and outside absolute path are rejected.
	if _, _, _, err := ResolveWorkspacePath("../outside.go", ws, false); err == nil {
		t.Fatalf("expected relative traversal rejection")
	}
	if _, _, _, err := ResolveWorkspacePath(filepath.Join(outside, "secret.txt"), ws, false); err == nil {
		t.Fatalf("expected outside absolute path rejection")
	}

	// stripModelPunct=true strips surrounding quotes/backticks; false preserves literal punctuation.
	_, relStrip, _, err := ResolveWorkspacePath("`app.go`", ws, true)
	if err != nil || relStrip != "app.go" {
		t.Fatalf("expected stripModelPunct=true to resolve app.go, got rel=%q err=%v", relStrip, err)
	}
	_, relNoStrip, missingNoStrip, err := ResolveWorkspacePath("`app.go`", ws, false)
	if err != nil || relNoStrip != "`app.go`" || !missingNoStrip {
		t.Fatalf("expected stripModelPunct=false to keep literal backticks, got rel=%q missing=%v err=%v", relNoStrip, missingNoStrip, err)
	}

	// Outward symlink inside workspace is rejected when symlink creation is permitted.
	t.Run("outward_symlink", func(t *testing.T) {
		link := filepath.Join(ws, "escape.txt")
		if serr := os.Symlink(filepath.Join(outside, "secret.txt"), link); serr != nil {
			t.Skipf("symlink unavailable: %v", serr)
		}
		if _, _, _, err := ResolveWorkspacePath("escape.txt", ws, false); err == nil {
			t.Fatalf("expected outward symlink to be rejected")
		}
	})

	// Windows drive-letter and NTFS case-alias containment must match IsWithinCanonicalRoot.
	if runtime.GOOS == "windows" {
		t.Run("windows_case_and_drive_letter_canonicalization", func(t *testing.T) {
			caseWS := filepath.Join(t.TempDir(), "MixedCaseWS")
			if err := os.MkdirAll(filepath.Join(caseWS, "SubPkg"), 0o755); err != nil {
				t.Fatalf("mkdir caseWS: %v", err)
			}
			appPath := filepath.Join(caseWS, "SubPkg", "main.go")
			if err := os.WriteFile(appPath, []byte("package subpkg\n"), 0o600); err != nil {
				t.Fatalf("write main.go: %v", err)
			}
			lowerRoot := strings.ToLower(caseWS)
			upperFile := strings.ToUpper(appPath)
			_, rel, missing, err := ResolveWorkspacePath(upperFile, lowerRoot, false)
			if err != nil || missing || !strings.EqualFold(rel, "SubPkg/main.go") {
				t.Fatalf("ResolveWorkspacePath(existing mixed case) = (rel=%q, missing=%v, err=%v)", rel, missing, err)
			}
			upperMissing := filepath.Join(strings.ToUpper(caseWS), "SubPkg", "NewFile.go")
			_, relMiss, missingMiss, err := ResolveWorkspacePath(upperMissing, lowerRoot, false)
			if err != nil || !missingMiss || relMiss != "SubPkg/NewFile.go" {
				t.Fatalf("ResolveWorkspacePath(missing mixed case) = (rel=%q, missing=%v, err=%v)", relMiss, missingMiss, err)
			}
			if _, _, _, err := ResolveWorkspacePath(strings.ToUpper(filepath.Join(outside, "secret.txt")), lowerRoot, false); err == nil {
				t.Fatalf("expected outside path with different case to be rejected")
			}
		})
	}
}

func TestIsDevNullPath(t *testing.T) {
	cases := []struct {
		input string
		want  bool
	}{
		{input: "", want: false},
		{input: "   \t\n ", want: false},
		{input: os.DevNull, want: true},
		{input: " " + os.DevNull + " ", want: true},
		{input: "/dev/null", want: true},
		{input: "  /dev/null  ", want: true},
		{input: "NUL", want: runtime.GOOS == "windows"},
		{input: "nul", want: runtime.GOOS == "windows"},
		{input: "  NuL ", want: runtime.GOOS == "windows"},
		{input: "/dev/null/extra", want: false},
		{input: "NUL.txt", want: false},
		{input: "/tmp/config", want: false},
	}

	for _, tc := range cases {
		if got := IsDevNullPath(tc.input); got != tc.want {
			t.Errorf("IsDevNullPath(%q) = %v, want %v (GOOS=%s)", tc.input, got, tc.want, runtime.GOOS)
		}
	}
}

func TestResolveWorkspacePathAllowsMissingChildUnderRegularFile(t *testing.T) {
	root := t.TempDir()
	// Replace what used to be directory "dir" with a regular file "dir".
	// On POSIX (Linux/macOS), EvalSymlinks("dir/kept.go") returns syscall.ENOTDIR.
	if err := os.WriteFile(filepath.Join(root, "dir"), []byte("now a file\n"), 0o600); err != nil {
		t.Fatalf("write replacement file: %v", err)
	}
	_, rel, missing, err := ResolveWorkspacePath("dir/kept.go", root, true)
	if err != nil {
		t.Fatalf("ResolveWorkspacePath(dir/kept.go) failed when ancestor is regular file: %v", err)
	}
	if !missing || rel != "dir/kept.go" {
		t.Fatalf("expected missing=true rel=dir/kept.go, got missing=%v rel=%q", missing, rel)
	}
}


