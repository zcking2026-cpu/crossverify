package sandbox

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestReadWorkspaceBytesAndHashWorkspaceFile(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(filepath.Join(ws, "sub"), 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "custom_private"), 0o755); err != nil {
		t.Fatalf("mkdir custom_private: %v", err)
	}

	outsidePath := filepath.Join(parent, "outside.txt")
	if err := os.WriteFile(outsidePath, []byte("outside-secret\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	appContent := []byte("package sub\n\nfunc Hello() string { return \"world\" }\n")
	if err := os.WriteFile(filepath.Join(ws, "sub", "app.go"), appContent, 0o600); err != nil {
		t.Fatalf("write sub/app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "empty.txt"), nil, 0o600); err != nil {
		t.Fatalf("write empty.txt: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("API_KEY=secret\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "custom_private", "report.txt"), []byte("private\n"), 0o600); err != nil {
		t.Fatalf("write custom_private/report.txt: %v", err)
	}

	// Create an oversized file (MaxReadFileBytes + 1) using Truncate.
	oversizedPath := filepath.Join(ws, "oversized.bin")
	of, err := os.Create(oversizedPath)
	if err != nil {
		t.Fatalf("create oversized.bin: %v", err)
	}
	if err := of.Truncate(MaxReadFileBytes + 1); err != nil {
		_ = of.Close()
		t.Fatalf("truncate oversized.bin: %v", err)
	}
	_ = of.Close()

	sb, err := New(ws, nil, []string{"custom_private/**"})
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	// 1. Regular file single-read bytes + SHA-256 match HashWorkspaceFile.
	data, shaHex, relSlash, info, err := sb.ReadWorkspaceBytes("sub/app.go")
	if err != nil {
		t.Fatalf("ReadWorkspaceBytes(sub/app.go): %v", err)
	}
	if !bytes.Equal(data, appContent) {
		t.Fatalf("ReadWorkspaceBytes content mismatch: got %q want %q", string(data), string(appContent))
	}
	wantSHA := types.SHA256Hex(appContent)
	if shaHex != wantSHA {
		t.Fatalf("ReadWorkspaceBytes sha256 mismatch: got %q want %q", shaHex, wantSHA)
	}
	if relSlash != "sub/app.go" {
		t.Fatalf("ReadWorkspaceBytes relSlash = %q, want %q", relSlash, "sub/app.go")
	}
	if info == nil || info.Size() != int64(len(appContent)) {
		t.Fatalf("ReadWorkspaceBytes info unexpected: %+v", info)
	}
	hashOnly, err := sb.HashWorkspaceFile("sub/app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile(sub/app.go): %v", err)
	}
	if hashOnly != shaHex {
		t.Fatalf("HashWorkspaceFile (%q) != ReadWorkspaceBytes sha (%q)", hashOnly, shaHex)
	}

	// 2. Absolute path inside workspace root works and returns canonical relSlash.
	absData, absSHA, absRel, _, err := sb.ReadWorkspaceBytes(filepath.Join(ws, "sub", "app.go"))
	if err != nil {
		t.Fatalf("ReadWorkspaceBytes(abs): %v", err)
	}
	if !bytes.Equal(absData, appContent) || absSHA != wantSHA || absRel != "sub/app.go" {
		t.Fatalf("abs ReadWorkspaceBytes mismatch: rel=%q sha=%q", absRel, absSHA)
	}

	// 3. Empty 0-byte regular file matches HashWorkspaceFile.
	emptyData, emptySHA, emptyRel, emptyInfo, err := sb.ReadWorkspaceBytes("empty.txt")
	if err != nil {
		t.Fatalf("ReadWorkspaceBytes(empty.txt): %v", err)
	}
	if len(emptyData) != 0 || emptyRel != "empty.txt" || emptyInfo.Size() != 0 {
		t.Fatalf("empty.txt unexpected result: len=%d rel=%q size=%d", len(emptyData), emptyRel, emptyInfo.Size())
	}
	emptyHashOnly, err := sb.HashWorkspaceFile("empty.txt")
	if err != nil || emptyHashOnly != emptySHA || emptySHA != types.SHA256Hex(nil) {
		t.Fatalf("empty.txt hash mismatch: read=%q hash=%q err=%v", emptySHA, emptyHashOnly, err)
	}

	// 4. Denied paths (.env, custom deny glob) rejected.
	for _, denied := range []string{".env", "custom_private/report.txt"} {
		if _, _, _, _, err := sb.ReadWorkspaceBytes(denied); err == nil {
			t.Fatalf("expected ReadWorkspaceBytes(%q) to reject denied path", denied)
		}
		if _, err := sb.HashWorkspaceFile(denied); err == nil {
			t.Fatalf("expected HashWorkspaceFile(%q) to reject denied path", denied)
		}
	}

	// 5. Traversal, directories, and missing files rejected.
	for _, bad := range []string{"../outside.txt", "sub", ".", ""} {
		if _, _, _, _, err := sb.ReadWorkspaceBytes(bad); err == nil {
			t.Fatalf("expected ReadWorkspaceBytes(%q) to fail", bad)
		}
		if _, err := sb.HashWorkspaceFile(bad); err == nil {
			t.Fatalf("expected HashWorkspaceFile(%q) to fail", bad)
		}
	}
	if _, _, _, _, err := sb.ReadWorkspaceBytes("missing.go"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected os.ErrNotExist for missing.go, got %v", err)
	}

	// 6. Oversized file (> MaxReadFileBytes) rejected.
	if _, _, _, _, err := sb.ReadWorkspaceBytes("oversized.bin"); err == nil || !strings.Contains(err.Error(), "exceeds maximum readable size") {
		t.Fatalf("expected oversized error from ReadWorkspaceBytes, got %v", err)
	}
	if _, err := sb.HashWorkspaceFile("oversized.bin"); err == nil || !strings.Contains(err.Error(), "exceeds maximum readable size") {
		t.Fatalf("expected oversized error from HashWorkspaceFile, got %v", err)
	}

	// 7. Symlinks (both escaping and in-root file/dir symlinks) rejected.
	t.Run("symlinks_rejected", func(t *testing.T) {
		escapeLink := filepath.Join(ws, "escape.txt")
		if serr := os.Symlink(outsidePath, escapeLink); serr != nil {
			t.Skipf("symlink creation unavailable: %v", serr)
		}
		inRootFileLink := filepath.Join(ws, "inroot_link.go")
		if serr := os.Symlink(filepath.Join(ws, "sub", "app.go"), inRootFileLink); serr != nil {
			t.Fatalf("create in-root file symlink: %v", serr)
		}
		inRootDirLink := filepath.Join(ws, "dir_link")
		if serr := os.Symlink(filepath.Join(ws, "sub"), inRootDirLink); serr != nil {
			t.Fatalf("create in-root dir symlink: %v", serr)
		}

		cases := []string{
			"escape.txt",
			"inroot_link.go",
			"dir_link/app.go",
			filepath.Join(ws, "inroot_link.go"),
			filepath.Join(ws, "dir_link", "app.go"),
		}
		for _, tc := range cases {
			if _, _, _, _, err := sb.ReadWorkspaceBytes(tc); err == nil {
				t.Fatalf("expected ReadWorkspaceBytes(%q) to reject symlink", tc)
			}
			if _, err := sb.HashWorkspaceFile(tc); err == nil {
				t.Fatalf("expected HashWorkspaceFile(%q) to reject symlink", tc)
			}
		}
	})
}

func TestEffectiveDenyGlobsAndDenyPolicyDigest(t *testing.T) {
	ws := t.TempDir()

	sb1, err := New(ws, nil, []string{"  Custom_Private/** ", "*.SECRET_EXT", "custom_private/**", ".ENV", "", "   "})
	if err != nil {
		t.Fatalf("New sb1: %v", err)
	}
	sb2, err := New(ws, nil, []string{"*.secret_ext", "CUSTOM_PRIVATE/**"})
	if err != nil {
		t.Fatalf("New sb2: %v", err)
	}
	sbAdded, err := New(ws, nil, []string{"*.secret_ext", "custom_private/**", "vault/**"})
	if err != nil {
		t.Fatalf("New sbAdded: %v", err)
	}
	sbBase, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New sbBase: %v", err)
	}

	g1 := sb1.EffectiveDenyGlobs()
	g2 := sb2.EffectiveDenyGlobs()
	if !reflect.DeepEqual(g1, g2) {
		t.Fatalf("EffectiveDenyGlobs mismatch across reordered/duplicated inputs:\ng1=%v\ng2=%v", g1, g2)
	}
	if !sort.StringsAreSorted(g1) {
		t.Fatalf("EffectiveDenyGlobs must be sorted: %v", g1)
	}
	seen := map[string]bool{}
	for _, g := range g1 {
		if g != strings.ToLower(strings.TrimSpace(g)) || g == "" {
			t.Fatalf("EffectiveDenyGlobs entry not canonical: %q", g)
		}
		if seen[g] {
			t.Fatalf("EffectiveDenyGlobs contains duplicate: %q", g)
		}
		seen[g] = true
	}
	if !seen[".env"] || !seen["custom_private/**"] || !seen["*.secret_ext"] {
		t.Fatalf("EffectiveDenyGlobs missing expected patterns: %v", g1)
	}

	// Mutating returned slice must not mutate sandbox state.
	d1 := sb1.DenyPolicyDigest()
	g1[0] = "MUTATED"
	if sb1.DenyPolicyDigest() != d1 {
		t.Fatalf("mutating EffectiveDenyGlobs return slice affected DenyPolicyDigest")
	}

	d2 := sb2.DenyPolicyDigest()
	if len(d1) != 64 || d1 != d2 {
		t.Fatalf("expected identical 64-char SHA-256 digest for equivalent deny sets: d1=%q d2=%q", d1, d2)
	}
	if dAdded := sbAdded.DenyPolicyDigest(); dAdded == d1 {
		t.Fatalf("expected adding deny glob to change DenyPolicyDigest, both=%q", d1)
	}
	if dBase := sbBase.DenyPolicyDigest(); dBase == d1 {
		t.Fatalf("expected removing custom deny globs to change DenyPolicyDigest, both=%q", d1)
	}
}

func TestWalkWorkspaceFilesFilteringSortingAndTruncation(t *testing.T) {
	parent := t.TempDir()
	ws := filepath.Join(parent, "ws")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}

	outside := filepath.Join(parent, "outside.go")
	if err := os.WriteFile(outside, []byte("package outside\n"), 0o600); err != nil {
		t.Fatalf("write outside: %v", err)
	}

	files := map[string]string{
		".gitignore":                    "build_out/\n# comment\n",
		".git/HEAD":                     "ref: refs/heads/main\n",
		"node_modules/pkg/index.js":     "module.exports = 1;\n",
		"vendor/lib/v.go":               "package lib\n",
		"build_out/artifact.txt":        "ignored\n",
		".env":                          "SECRET=1\n",
		"secrets/token.txt":             "tok\n",
		"custom_private/data.txt":       "priv\n",
		"other/custom_private/keep.txt": "keep-me\n",
		"z.go":                          "package z\n",
		"a-b.go":                        "package ab\n",
		"a/z.go":                        "package az\n",
		"a/a.go":                        "package aa\n",
		"m/sub/file.txt":                "hello world\n",
	}
	for rel, body := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", rel, err)
		}
		if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
			t.Fatalf("write %s: %v", rel, err)
		}
	}

	// Best-effort symlinks: must be skipped cleanly by WalkWorkspaceFiles.
	_ = os.Symlink(filepath.Join(ws, "z.go"), filepath.Join(ws, "link_inroot.go"))
	_ = os.Symlink(outside, filepath.Join(ws, "link_escape.go"))
	_ = os.Symlink(filepath.Join(ws, "a"), filepath.Join(ws, "link_dir"))

	sb, err := New(ws, nil, []string{"custom_private/**"})
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	entries, truncated, err := sb.WalkWorkspaceFiles(0)
	if err != nil {
		t.Fatalf("WalkWorkspaceFiles(0): %v", err)
	}
	if truncated {
		t.Fatalf("expected truncated=false for small workspace, got true (entries=%d)", len(entries))
	}

	wantPaths := []string{
		".gitignore",
		"a-b.go",
		"a/a.go",
		"a/z.go",
		"m/sub/file.txt",
		"other/custom_private/keep.txt",
		"z.go",
	}
	gotPaths := make([]string, 0, len(entries))
	for _, e := range entries {
		gotPaths = append(gotPaths, e.RelPath)
		wantBody, ok := files[e.RelPath]
		if !ok {
			t.Fatalf("unexpected walked file: %+v", e)
		}
		if e.Size != int64(len(wantBody)) {
			t.Fatalf("size mismatch for %s: got %d want %d", e.RelPath, e.Size, len(wantBody))
		}
		if e.ModTimeUnixNano <= 0 {
			t.Fatalf("expected positive ModTimeUnixNano for %s, got %d", e.RelPath, e.ModTimeUnixNano)
		}
	}
	if !reflect.DeepEqual(gotPaths, wantPaths) {
		t.Fatalf("WalkWorkspaceFiles paths mismatch:\ngot =%v\nwant=%v", gotPaths, wantPaths)
	}

	// Repeated walk must be identical.
	entries2, truncated2, err := sb.WalkWorkspaceFiles(0)
	if err != nil || truncated2 || !reflect.DeepEqual(entries, entries2) {
		t.Fatalf("WalkWorkspaceFiles not deterministic: err=%v trunc=%v", err, truncated2)
	}

	// Exact limit (len == maxFiles): not truncated.
	exact, truncExact, err := sb.WalkWorkspaceFiles(len(wantPaths))
	if err != nil {
		t.Fatalf("WalkWorkspaceFiles(exact): %v", err)
	}
	if truncExact || len(exact) != len(wantPaths) {
		t.Fatalf("exact maxFiles=%d: got len=%d truncated=%v, want len=%d truncated=false", len(wantPaths), len(exact), truncExact, len(wantPaths))
	}

	// Below total count: cleanly truncated with no error and sorted output.
	capped, truncCapped, err := sb.WalkWorkspaceFiles(3)
	if err != nil {
		t.Fatalf("WalkWorkspaceFiles(3): %v", err)
	}
	if !truncCapped || len(capped) != 3 {
		t.Fatalf("maxFiles=3: got len=%d truncated=%v, want len=3 truncated=true", len(capped), truncCapped)
	}
	for i := 1; i < len(capped); i++ {
		if capped[i-1].RelPath >= capped[i].RelPath {
			t.Fatalf("truncated WalkWorkspaceFiles entries not strictly sorted: %+v", capped)
		}
	}
}

func TestLoadSimpleGitIgnoreHardening(t *testing.T) {
	t.Run("regular_gitignore_loaded", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, ".gitignore"), []byte("# header\n\n!keep\ndist/\ntmp_cache\n"), 0o600); err != nil {
			t.Fatalf("write .gitignore: %v", err)
		}
		pats := loadSimpleGitIgnore(ws)
		want := []string{"dist", "tmp_cache"}
		if !reflect.DeepEqual(pats, want) {
			t.Fatalf("loadSimpleGitIgnore = %v, want %v", pats, want)
		}
	})

	t.Run("symlink_gitignore_ignored", func(t *testing.T) {
		parent := t.TempDir()
		ws := filepath.Join(parent, "ws")
		if err := os.MkdirAll(filepath.Join(ws, "src"), 0o755); err != nil {
			t.Fatalf("mkdir ws/src: %v", err)
		}
		if err := os.WriteFile(filepath.Join(ws, "src", "main.go"), []byte("package main\n"), 0o600); err != nil {
			t.Fatalf("write src/main.go: %v", err)
		}
		outsideIgnore := filepath.Join(parent, "evil_ignore")
		if err := os.WriteFile(outsideIgnore, []byte("src/\n"), 0o600); err != nil {
			t.Fatalf("write evil_ignore: %v", err)
		}
		if serr := os.Symlink(outsideIgnore, filepath.Join(ws, ".gitignore")); serr != nil {
			t.Skipf("symlink creation unavailable: %v", serr)
		}

		if pats := loadSimpleGitIgnore(ws); len(pats) != 0 {
			t.Fatalf("expected symlinked .gitignore to be ignored, got %v", pats)
		}
		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}
		entries, _, err := sb.WalkWorkspaceFiles(0)
		if err != nil {
			t.Fatalf("WalkWorkspaceFiles: %v", err)
		}
		foundMain := false
		for _, e := range entries {
			if e.RelPath == "src/main.go" {
				foundMain = true
			}
		}
		if !foundMain {
			t.Fatalf("symlinked .gitignore should not exclude src/main.go, walked=%+v", entries)
		}
	})

	t.Run("inroot_symlink_gitignore_ignored", func(t *testing.T) {
		ws := t.TempDir()
		realFile := filepath.Join(ws, "real_ignore.txt")
		if err := os.WriteFile(realFile, []byte("ignored_dir/\n"), 0o600); err != nil {
			t.Fatalf("write real_ignore.txt: %v", err)
		}
		if serr := os.Symlink(realFile, filepath.Join(ws, ".gitignore")); serr != nil {
			t.Skipf("symlink creation unavailable: %v", serr)
		}
		if pats := loadSimpleGitIgnore(ws); len(pats) != 0 {
			t.Fatalf("expected in-root symlinked .gitignore to be ignored, got %v", pats)
		}
	})

	t.Run("directory_gitignore_ignored", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.MkdirAll(filepath.Join(ws, ".gitignore"), 0o755); err != nil {
			t.Fatalf("mkdir .gitignore: %v", err)
		}
		if pats := loadSimpleGitIgnore(ws); len(pats) != 0 {
			t.Fatalf("expected directory .gitignore to be ignored, got %v", pats)
		}
	})

	t.Run("oversized_gitignore_ignored", func(t *testing.T) {
		ws := t.TempDir()
		p := filepath.Join(ws, ".gitignore")
		f, err := os.Create(p)
		if err != nil {
			t.Fatalf("create .gitignore: %v", err)
		}
		if _, err := f.WriteString("dist/\n"); err != nil {
			_ = f.Close()
			t.Fatalf("write .gitignore: %v", err)
		}
		if err := f.Truncate(maxGitIgnoreBytes + 1); err != nil {
			_ = f.Close()
			t.Fatalf("truncate .gitignore: %v", err)
		}
		_ = f.Close()

		if pats := loadSimpleGitIgnore(ws); len(pats) != 0 {
			t.Fatalf("expected >1MiB .gitignore to be ignored, got %v", pats)
		}
	})
}
