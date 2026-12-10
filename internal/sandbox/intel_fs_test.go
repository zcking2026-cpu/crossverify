package sandbox

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestReadWorkspaceBytesAndHashWorkspaceFile(t *testing.T) {
	t.Parallel()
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
			if _, _, _, _, err := sb.ReadWorkspaceBytesLimited(tc, 1024); err == nil {
				t.Fatalf("expected ReadWorkspaceBytesLimited(%q) to reject symlink", tc)
			}
			if _, err := sb.HashWorkspaceFile(tc); err == nil {
				t.Fatalf("expected HashWorkspaceFile(%q) to reject symlink", tc)
			}
		}
	})

	t.Run("limited_reader_bounds_and_confinement", func(t *testing.T) {
		exactPath := filepath.Join(ws, "sub", "exact.txt")
		exactData := bytes.Repeat([]byte("a"), 256)
		if err := os.WriteFile(exactPath, exactData, 0o600); err != nil {
			t.Fatalf("write exact.txt: %v", err)
		}
		overLimitPath := filepath.Join(ws, "sub", "over256.txt")
		overLimitData := bytes.Repeat([]byte("b"), 257)
		if err := os.WriteFile(overLimitPath, overLimitData, 0o600); err != nil {
			t.Fatalf("write over256.txt: %v", err)
		}

		// Exact cap succeeds.
		got, sha, rel, tooLarge, err := sb.ReadWorkspaceBytesLimited("sub/exact.txt", 256)
		if err != nil || tooLarge || !bytes.Equal(got, exactData) || sha != types.SHA256Hex(exactData) || rel != "sub/exact.txt" {
			t.Fatalf("exact cap failed: len=%d tooLarge=%t rel=%q err=%v", len(got), tooLarge, rel, err)
		}

		// Cap+1 returns tooLarge=true, err=nil without returning file content.
		gotOver, shaOver, relOver, tooLargeOver, err := sb.ReadWorkspaceBytesLimited("sub/over256.txt", 256)
		if err != nil || !tooLargeOver || gotOver != nil || shaOver != "" || relOver != "sub/over256.txt" {
			t.Fatalf("expected tooLarge=true, err=nil for over256.txt, got len=%d sha=%q rel=%q tooLarge=%t err=%v",
				len(gotOver), shaOver, relOver, tooLargeOver, err)
		}

		// >MaxReadFileBytes file with small maxBytes returns tooLarge=true, err=nil (checked via f.Stat before read).
		gotHuge, shaHuge, _, tooLargeHuge, err := sb.ReadWorkspaceBytesLimited("oversized.bin", 256)
		if err != nil || !tooLargeHuge || gotHuge != nil || shaHuge != "" {
			t.Fatalf("expected tooLarge=true, err=nil for oversized.bin under 256 limit, got len=%d tooLarge=%t err=%v",
				len(gotHuge), tooLargeHuge, err)
		}

		// Denied paths & traversal rejected even with ReadWorkspaceBytesLimited.
		for _, bad := range []string{".env", "custom_private/report.txt", "../outside.txt", "sub", ""} {
			if _, _, _, _, err := sb.ReadWorkspaceBytesLimited(bad, 1024); err == nil {
				t.Fatalf("expected ReadWorkspaceBytesLimited(%q) to fail", bad)
			}
		}
		if _, _, _, _, err := sb.ReadWorkspaceBytesLimited("sub/exact.txt", -1); err == nil {
			t.Fatalf("expected negative maxBytes to fail")
		}
	})
}

func TestEffectiveDenyGlobsAndDenyPolicyDigest(t *testing.T) {
	t.Parallel()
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

	// Pre-v2 legacy digests hashed EffectiveDenyGlobs directly without a matcher version marker.
	// Confirm DenyPolicyDigest includes the v2 matcher semantics version marker so legacy graphs/sessions
	// are forced onto the refresh/cold-start path while preserving order/casing/whitespace/duplicate invariance.
	legacyRaw, err := json.Marshal(sb1.EffectiveDenyGlobs())
	if err != nil {
		t.Fatalf("marshal legacy EffectiveDenyGlobs: %v", err)
	}
	legacyDigest := types.SHA256Hex(legacyRaw)
	if sb1.DenyPolicyDigest() == legacyDigest {
		t.Fatalf("expected DenyPolicyDigest (%q) to differ from legacy pre-v2 digest (%q)", sb1.DenyPolicyDigest(), legacyDigest)
	}
}

func TestWalkWorkspaceFilesFilteringSortingAndTruncation(t *testing.T) {
	t.Parallel()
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
	t.Parallel()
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

func TestWalkWorkspaceFilesErrorPropagation(t *testing.T) {
	setupWS := func(t *testing.T) (string, *Sandbox) {
		t.Helper()
		ws := t.TempDir()
		files := map[string]string{
			".gitignore":                "build_out/\n",
			".git/HEAD":                 "ref: refs/heads/main\n",
			"build_out/artifact.txt":    "ignored\n",
			"custom_private/secret.txt": "priv\n",
			".env":                      "SECRET=1\n",
			"partial/keep.go":           "package partial\n",
			"partial/cert.pem":          "PEM\n",
			"src/app.go":                "package src\n",
			"src/sub/util.go":           "package sub\n",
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
		sb, err := New(ws, nil, []string{"custom_private/**", "partial/*.pem"})
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}
		return ws, sb
	}

	hookLstat := func(t *testing.T, fn func(string) (os.FileInfo, error)) {
		t.Helper()
		orig := walkLstatFn
		walkLstatFn = fn
		t.Cleanup(func() { walkLstatFn = orig })
	}

	hookWalkDir := func(t *testing.T, fn func(string, fs.WalkDirFunc) error) {
		t.Helper()
		orig := walkDirFn
		walkDirFn = fn
		t.Cleanup(func() { walkDirFn = orig })
	}

	t.Run("file_lstat_permission_denied", func(t *testing.T) {
		_, sb := setupWS(t)
		target := filepath.Join(sb.Root(), "src", "app.go")
		hookLstat(t, func(p string) (os.FileInfo, error) {
			if filepath.Clean(p) == filepath.Clean(target) {
				return nil, os.ErrPermission
			}
			return os.Lstat(p)
		})
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected os.ErrPermission, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
		if entries != nil || truncated {
			t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
		}
	})

	t.Run("file_lstat_not_exist_on_observed_entry", func(t *testing.T) {
		_, sb := setupWS(t)
		target := filepath.Join(sb.Root(), "src", "app.go")
		hookLstat(t, func(p string) (os.FileInfo, error) {
			if filepath.Clean(p) == filepath.Clean(target) {
				return nil, os.ErrNotExist
			}
			return os.Lstat(p)
		})
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
		if entries != nil || truncated {
			t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
		}
	})

	t.Run("dir_lstat_permission_denied", func(t *testing.T) {
		_, sb := setupWS(t)
		target := filepath.Join(sb.Root(), "src", "sub")
		hookLstat(t, func(p string) (os.FileInfo, error) {
			if filepath.Clean(p) == filepath.Clean(target) {
				return nil, os.ErrPermission
			}
			return os.Lstat(p)
		})
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected os.ErrPermission, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
		if entries != nil || truncated {
			t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
		}
	})

	t.Run("dir_lstat_not_exist_on_observed_entry", func(t *testing.T) {
		_, sb := setupWS(t)
		target := filepath.Join(sb.Root(), "src", "sub")
		hookLstat(t, func(p string) (os.FileInfo, error) {
			if filepath.Clean(p) == filepath.Clean(target) {
				return nil, os.ErrNotExist
			}
			return os.Lstat(p)
		})
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
		if entries != nil || truncated {
			t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
		}
	})

	t.Run("real_walkdir_readdir_not_exist_propagates", func(t *testing.T) {
		_, sb := setupWS(t)
		vanishDir := filepath.Join(sb.Root(), "src", "sub")
		removed := false
		hookLstat(t, func(p string) (os.FileInfo, error) {
			info, err := os.Lstat(p)
			if err == nil && !removed && filepath.Clean(p) == filepath.Clean(vanishDir) {
				removed = true
				// Remove the observed directory right before filepath.WalkDir calls os.ReadDir on it.
				if rerr := os.RemoveAll(p); rerr != nil {
					t.Errorf("remove vanishing dir: %v", rerr)
				}
			}
			return info, err
		})
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist from real WalkDir ReadDir failure, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
		if entries != nil || truncated {
			t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
		}
	})

	t.Run("walkdir_error_on_non_skipped_dir_propagates", func(t *testing.T) {
		for _, subRel := range []string{"src/sub", "partial"} {
			t.Run(subRel, func(t *testing.T) {
				_, sb := setupWS(t)
				target := filepath.Join(sb.Root(), filepath.FromSlash(subRel))
				hookWalkDir(t, func(root string, fn fs.WalkDirFunc) error {
					return filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
						if filepath.Clean(p) == filepath.Clean(target) {
							return fn(p, d, os.ErrPermission)
						}
						return fn(p, d, werr)
					})
				})
				entries, truncated, err := sb.WalkWorkspaceFiles(0)
				if !errors.Is(err, os.ErrPermission) {
					t.Fatalf("expected os.ErrPermission for %s, got err=%v entries=%+v trunc=%v", subRel, err, entries, truncated)
				}
				if entries != nil || truncated {
					t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
				}
			})
		}
	})

	t.Run("walkdir_error_on_missing_root_propagates", func(t *testing.T) {
		ws, sb := setupWS(t)
		if err := os.RemoveAll(ws); err != nil {
			t.Fatalf("remove ws root: %v", err)
		}
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("expected os.ErrNotExist for removed root, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
		if entries != nil || truncated {
			t.Fatalf("expected nil entries and truncated=false on error, got entries=%+v trunc=%v", entries, truncated)
		}
	})

	t.Run("skipped_and_denied_paths_do_not_fail_walk", func(t *testing.T) {
		_, sb := setupWS(t)
		skippedPaths := map[string]bool{
			filepath.Clean(filepath.Join(sb.Root(), ".git")):             true,
			filepath.Clean(filepath.Join(sb.Root(), "build_out")):        true,
			filepath.Clean(filepath.Join(sb.Root(), "custom_private")):   true,
			filepath.Clean(filepath.Join(sb.Root(), ".env")):             true,
			filepath.Clean(filepath.Join(sb.Root(), "partial/cert.pem")): true,
		}
		// Even if Lstat would fail on skipped/denied paths, WalkWorkspaceFiles skips them beforehand.
		hookLstat(t, func(p string) (os.FileInfo, error) {
			if skippedPaths[filepath.Clean(p)] {
				return nil, os.ErrPermission
			}
			return os.Lstat(p)
		})
		// Even if WalkDir reports werr on skipped/denied paths, WalkWorkspaceFiles skips them cleanly.
		hookWalkDir(t, func(root string, fn fs.WalkDirFunc) error {
			return filepath.WalkDir(root, func(p string, d fs.DirEntry, werr error) error {
				if skippedPaths[filepath.Clean(p)] {
					return fn(p, d, os.ErrPermission)
				}
				return fn(p, d, werr)
			})
		})

		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if err != nil {
			t.Fatalf("expected skipped/denied errors to be ignored, got err=%v", err)
		}
		if truncated {
			t.Fatalf("expected truncated=false, got true")
		}
		want := []string{".gitignore", "partial/keep.go", "src/app.go", "src/sub/util.go"}
		got := make([]string, 0, len(entries))
		for _, e := range entries {
			got = append(got, e.RelPath)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("walked paths mismatch: got=%v want=%v", got, want)
		}
	})

	t.Run("unix_chmod_unreadable_dir", func(t *testing.T) {
		if runtime.GOOS == "windows" || os.Geteuid() == 0 {
			t.Skip("chmod 000 permission test requires non-root Unix")
		}
		_, sb := setupWS(t)
		gitDir := filepath.Join(sb.Root(), ".git")
		if err := os.Chmod(gitDir, 0o000); err != nil {
			t.Fatalf("chmod .git: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(gitDir, 0o755) })
		if _, _, err := sb.WalkWorkspaceFiles(0); err != nil {
			t.Fatalf("unreadable .git should still skip cleanly, got: %v", err)
		}

		subDir := filepath.Join(sb.Root(), "src", "sub")
		if err := os.Chmod(subDir, 0o000); err != nil {
			t.Fatalf("chmod src/sub: %v", err)
		}
		t.Cleanup(func() { _ = os.Chmod(subDir, 0o755) })
		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if !errors.Is(err, os.ErrPermission) {
			t.Fatalf("expected os.ErrPermission for unreadable src/sub, got err=%v entries=%+v trunc=%v", err, entries, truncated)
		}
	})
}

func TestValidateDenyGlob(t *testing.T) {
	t.Parallel()
	validPatterns := []string{
		"*.pem",
		".env*",
		"**/*.key",
		"secrets/**",
		"a/b/**/*.crt",
		"foo/[a-z].txt",
		"*",
		"**/*",
		"  secrets/**  ",
		"*.env",
		"foo/bar.txt",
		"dir/**/*.key",
		"**",
		"a/**/",
		"[^a-z].txt",
		"[a-z0-9_].log",
	}
	for _, pat := range validPatterns {
		t.Run("valid/"+pat, func(t *testing.T) {
			if err := ValidateDenyGlob(pat); err != nil {
				t.Fatalf("ValidateDenyGlob(%q) unexpected error: %v", pat, err)
			}
		})
	}

	for _, pat := range defaultDenyPatterns {
		t.Run("default/"+pat, func(t *testing.T) {
			if err := ValidateDenyGlob(pat); err != nil {
				t.Fatalf("defaultDenyPatterns entry %q failed ValidateDenyGlob: %v", pat, err)
			}
		})
	}

	invalidPatterns := []string{
		"",
		"   ",
		"[unclosed",
		"secrets/[z-a].key",
		"a/**/b/**/*.go",
		"foo**bar",
		"dir*/**/*.pem",
		"**/*.pem[",
		"trailing\\",
		"dir**",
		"**foo",
		"***",
		"dir/***",
		"dir?/**/*.pem",
		"dir[a]/**/*.pem",
		"dir\\sub/**",
		"**/*.pem\\",
		"**/[z-a].pem",
		"[]",
	}
	for _, pat := range invalidPatterns {
		t.Run("invalid/"+pat, func(t *testing.T) {
			if err := ValidateDenyGlob(pat); err == nil {
				t.Fatalf("ValidateDenyGlob(%q) expected error, got nil", pat)
			}
		})
	}

	// Verify matchGlob backward compatibility for representative valid patterns.
	compatCases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"*.env", "prod.env", true},
		{"*.env", "dir/prod.env", true},
		{".env*", ".env.local", true},
		{"**/*.pem", "certs/prod/server.pem", true},
		{"**/*.pem", "certs/prod/server.txt", false},
		{"secrets/**", "secrets/a/b.txt", true},
		{"secrets/**", "other/secrets/a.txt", false},
		{"dir/**/*.key", "dir/sub/prod.key", true},
		{"dir/**/*.key", "other/sub/prod.key", false},
		{"foo/bar.txt", "foo/bar.txt", true},
		{"foo/bar.txt", "foo/baz.txt", false},
		{"*", "any/path.go", true},
		{"**/*", "any/path.go", true},
	}
	for _, tc := range compatCases {
		if got := matchGlob(tc.pattern, tc.path); got != tc.want {
			t.Fatalf("matchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}

func TestMatchGlobRecursiveMultiSegmentAndWalk(t *testing.T) {
	t.Parallel()
	// Ensure ValidateDenyGlob accepts multi-segment recursive suffixes.
	for _, pat := range []string{"**/config/internal-rates.yaml", "services/**/config/*.yaml"} {
		if err := ValidateDenyGlob(pat); err != nil {
			t.Fatalf("ValidateDenyGlob(%q) unexpected error: %v", pat, err)
		}
	}

	matchCases := []struct {
		pattern string
		path    string
		want    bool
	}{
		// "**/config/internal-rates.yaml": zero, one, and multiple intermediate directories; strict component boundaries.
		{"**/config/internal-rates.yaml", "config/internal-rates.yaml", true},
		{"**/config/internal-rates.yaml", "billing/config/internal-rates.yaml", true},
		{"**/config/internal-rates.yaml", "services/billing/config/internal-rates.yaml", true},
		{"**/config/internal-rates.yaml", "xconfig/internal-rates.yaml", false},
		{"**/config/internal-rates.yaml", "services/myconfig/internal-rates.yaml", false},
		{"**/config/internal-rates.yaml", "services/billing/config/sub/internal-rates.yaml", false},
		{"**/config/internal-rates.yaml", "services/billing/config/public.yaml", false},
		{"**/config/internal-rates.yaml", "internal-rates.yaml", false},

		// "services/**/config/*.yaml": prefix + 0+ dirs + multi-segment glob suffix.
		{"services/**/config/*.yaml", "services/config/a.yaml", true},
		{"services/**/config/*.yaml", "services/billing/config/internal-rates.yaml", true},
		{"services/**/config/*.yaml", "services/a/b/config/rates.yaml", true},
		{"services/**/config/*.yaml", "services", false},
		{"services/**/config/*.yaml", "other/services/config/a.yaml", false},
		{"services/**/config/*.yaml", "other/services/billing/config/a.yaml", false},
		{"services/**/config/*.yaml", "myservices/config/a.yaml", false},
		{"services/**/config/*.yaml", "services/billing/myconfig/a.yaml", false},
		{"services/**/config/*.yaml", "services/billing/config/sub/a.yaml", false},
		{"services/**/config/*.yaml", "services/billing/config/a.json", false},

		// "**/*.pem" and "secrets/**" edge cases.
		{"**/*.pem", "a.pem", true},
		{"**/*.pem", "a/b/c.pem", true},
		{"**/*.pem", "a/b/c.txt", false},
		{"secrets/**", "secrets", true},
		{"secrets/**", "secrets/a.txt", true},
		{"secrets/**", "secrets/a/b.txt", true},
		{"secrets/**", "mysecrets/a.txt", false},
		{"secrets/**", "other/secrets/a.txt", false},

		// Exact prefix equality with non-empty suffix must not match.
		{"dir/**/dir", "dir", false},
		{"dir/**/dir", "dir/dir", true},
		{"dir/**/dir", "dir/sub/dir", true},

		// Multi-"**" recursive directory patterns.
		{"**/secrets/**", "secrets", true},
		{"**/secrets/**", "secrets/a.txt", true},
		{"**/secrets/**", "a/b/secrets/c.txt", true},
		{"**/secrets/**", "a/b/secrets/c/d.txt", true},
		{"**/secrets/**", "a/b/mysecrets/c.txt", false},
		{"**/secrets/**", "a/b/public.txt", false},
	}
	for _, tc := range matchCases {
		if got := matchGlob(tc.pattern, tc.path); got != tc.want {
			t.Fatalf("matchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}

	t.Run("sandbox_sensitive_and_walk_multi_segment_suffixes", func(t *testing.T) {
		ws := t.TempDir()
		files := []string{
			"config/internal-rates.yaml",
			"config/public.yaml",
			"billing/config/internal-rates.yaml",
			"services/config/a.yaml",
			"services/config/readme.md",
			"services/billing/config/internal-rates.yaml",
			"services/billing/config/other.yaml",
			"services/billing/config/public.json",
			"services/billing/config/sub/internal-rates.yaml",
			"xconfig/internal-rates.yaml",
			"services/myconfig/internal-rates.yaml",
			"other/services/config/a.yaml",
			"other/services/billing/config/a.yaml",
		}
		for _, rel := range files {
			full := filepath.Join(ws, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte("data: "+rel+"\n"), 0o600); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}

		sb, err := New(ws, nil, []string{"**/config/internal-rates.yaml", "services/**/config/*.yaml"})
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}

		// Multi-segment file globs must NOT falsely prune enclosing "config" directories.
		for _, dir := range []string{"config", "billing/config", "services/config", "services/billing/config"} {
			if sb.isSensitiveDirSubtree(dir, "config") {
				t.Fatalf("isSensitiveDirSubtree(%q, %q) = true, want false", dir, "config")
			}
		}

		wantDenied := map[string]bool{
			"config/internal-rates.yaml":                  true,
			"billing/config/internal-rates.yaml":          true,
			"services/config/a.yaml":                      true,
			"services/billing/config/internal-rates.yaml": true,
			"services/billing/config/other.yaml":          true,
		}
		for _, rel := range files {
			if got, want := sb.IsSensitivePath(rel), wantDenied[rel]; got != want {
				t.Fatalf("IsSensitivePath(%q) = %v, want %v", rel, got, want)
			}
		}

		if _, _, _, _, err := sb.ReadWorkspaceBytes("services/billing/config/internal-rates.yaml"); err == nil {
			t.Fatalf("expected ReadWorkspaceBytes to deny services/billing/config/internal-rates.yaml")
		}
		if _, _, _, _, err := sb.ReadWorkspaceBytes("config/public.yaml"); err != nil {
			t.Fatalf("expected ReadWorkspaceBytes(config/public.yaml) to succeed, got %v", err)
		}

		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if err != nil || truncated {
			t.Fatalf("WalkWorkspaceFiles: err=%v truncated=%v", err, truncated)
		}
		gotPaths := make([]string, 0, len(entries))
		for _, e := range entries {
			gotPaths = append(gotPaths, e.RelPath)
		}
		wantPaths := []string{
			"config/public.yaml",
			"other/services/billing/config/a.yaml",
			"other/services/config/a.yaml",
			"services/billing/config/public.json",
			"services/billing/config/sub/internal-rates.yaml",
			"services/config/readme.md",
			"services/myconfig/internal-rates.yaml",
			"xconfig/internal-rates.yaml",
		}
		if !reflect.DeepEqual(gotPaths, wantPaths) {
			t.Fatalf("WalkWorkspaceFiles mismatch:\ngot =%v\nwant=%v", gotPaths, wantPaths)
		}
	})

	t.Run("sandbox_recursive_subtree_double_star_guard", func(t *testing.T) {
		ws := t.TempDir()
		files := []string{
			"a/b/private_vault/c.txt",
			"private_vault/root.txt",
			"a/b/my_private_vault/keep.txt",
			"a/b/public.txt",
		}
		for _, rel := range files {
			full := filepath.Join(ws, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte("data\n"), 0o600); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}

		sb, err := New(ws, nil, []string{"**/private_vault/**"})
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}
		if !sb.isSensitiveDirSubtree("a/b/private_vault", "private_vault") {
			t.Fatalf("expected a/b/private_vault to be recognized as sensitive dir subtree")
		}
		if sb.isSensitiveDirSubtree("a/b", "b") || sb.isSensitiveDirSubtree("a/b/my_private_vault", "my_private_vault") {
			t.Fatalf("expected non-matching directories not to be pruned as sensitive")
		}
		if !sb.IsSensitivePath("a/b/private_vault/c.txt") || !sb.IsSensitivePath("private_vault/root.txt") {
			t.Fatalf("expected files under **/private_vault/** to be sensitive")
		}
		if sb.IsSensitivePath("a/b/my_private_vault/keep.txt") || sb.IsSensitivePath("a/b/public.txt") {
			t.Fatalf("expected non-matching sibling files not to be sensitive")
		}

		entries, truncated, err := sb.WalkWorkspaceFiles(0)
		if err != nil || truncated {
			t.Fatalf("WalkWorkspaceFiles: err=%v truncated=%v", err, truncated)
		}
		gotPaths := make([]string, 0, len(entries))
		for _, e := range entries {
			gotPaths = append(gotPaths, e.RelPath)
		}
		wantPaths := []string{
			"a/b/my_private_vault/keep.txt",
			"a/b/public.txt",
		}
		if !reflect.DeepEqual(gotPaths, wantPaths) {
			t.Fatalf("WalkWorkspaceFiles mismatch:\ngot =%v\nwant=%v", gotPaths, wantPaths)
		}
	})
}

func TestEscapedRecursiveDenyGlobValidationWalkAndRead(t *testing.T) {
	t.Parallel()
	escapedPatterns := []string{
		`**/config/\[internal\].yaml`,
		`\[secret\].txt`,
		`**/config/\[INTERNAL\].YAML`,
		`\[locked\].txt`,
	}
	for _, pat := range escapedPatterns {
		if err := ValidateDenyGlob(pat); err != nil {
			t.Fatalf("ValidateDenyGlob(%q) unexpected error: %v", pat, err)
		}
	}

	// Verify matchGlob preserves POSIX backslash escapes on all platforms (including Windows)
	// while normalizing filesystem separators in relSlash.
	matchCases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{`**/config/\[internal\].yaml`, "services/billing/config/[internal].yaml", true},
		{`**/config/\[internal\].yaml`, filepath.Join("services", "billing", "config", "[internal].yaml"), true},
		{`**/config/\[internal\].yaml`, "config/[internal].yaml", true},
		{`**/config/\[internal\].yaml`, "services/billing/config/public.yaml", false},
		{`**/config/\[internal\].yaml`, "services/billing/config/i.yaml", false},
		{`\[secret\].txt`, "[secret].txt", true},
		{`\[secret\].txt`, "nested/[secret].txt", true},
		{`\[secret\].txt`, filepath.Join("nested", "[secret].txt"), true},
		{`\[secret\].txt`, "s.txt", false},
		{`\[locked\].txt`, "[locked].txt", true},
		{`\[locked\].txt`, "l.txt", false},
	}
	for _, tc := range matchCases {
		if got := matchGlob(tc.pattern, tc.path); got != tc.want {
			t.Fatalf("matchGlob(%q, %q) = %v, want %v", tc.pattern, tc.path, got, tc.want)
		}
	}

	ws := t.TempDir()
	files := map[string]string{
		"services/billing/config/[internal].yaml": "rate: 0.42\n",
		"services/billing/config/public.yaml":     "rate: 1.00\n",
		"[secret].txt":                            "top-secret\n",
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

	sb, err := New(ws, nil, []string{`**/config/\[internal\].yaml`, `\[secret\].txt`})
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}

	if !sb.IsSensitivePath("services/billing/config/[internal].yaml") {
		t.Fatalf("expected IsSensitivePath(services/billing/config/[internal].yaml) == true")
	}
	if !sb.IsSensitivePath(filepath.Join("services", "billing", "config", "[internal].yaml")) {
		t.Fatalf("expected IsSensitivePath with native separators for [internal].yaml == true")
	}
	if sb.IsSensitivePath("services/billing/config/public.yaml") {
		t.Fatalf("expected IsSensitivePath(services/billing/config/public.yaml) == false")
	}
	if !sb.IsSensitivePath("[secret].txt") {
		t.Fatalf("expected IsSensitivePath([secret].txt) == true")
	}
	if sb.isSensitiveDirSubtree("services/billing/config", "config") {
		t.Fatalf("expected isSensitiveDirSubtree(services/billing/config, config) == false")
	}

	entries, truncated, err := sb.WalkWorkspaceFiles(0)
	if err != nil || truncated {
		t.Fatalf("WalkWorkspaceFiles: err=%v truncated=%v", err, truncated)
	}
	gotPaths := make([]string, 0, len(entries))
	for _, e := range entries {
		gotPaths = append(gotPaths, e.RelPath)
	}
	wantPaths := []string{"services/billing/config/public.yaml"}
	if !reflect.DeepEqual(gotPaths, wantPaths) {
		t.Fatalf("WalkWorkspaceFiles mismatch:\ngot =%v\nwant=%v", gotPaths, wantPaths)
	}

	if _, _, _, _, err := sb.ReadWorkspaceBytes("services/billing/config/[internal].yaml"); err == nil {
		t.Fatalf("expected ReadWorkspaceBytes(services/billing/config/[internal].yaml) to fail closed")
	}
	if _, _, _, _, err := sb.ReadWorkspaceBytes("[secret].txt"); err == nil {
		t.Fatalf("expected ReadWorkspaceBytes([secret].txt) to fail closed")
	}
	data, _, relSlash, _, err := sb.ReadWorkspaceBytes("services/billing/config/public.yaml")
	if err != nil {
		t.Fatalf("expected ReadWorkspaceBytes(services/billing/config/public.yaml) to succeed, got %v", err)
	}
	if relSlash != "services/billing/config/public.yaml" || string(data) != files["services/billing/config/public.yaml"] {
		t.Fatalf("unexpected ReadWorkspaceBytes result for public.yaml: rel=%q data=%q", relSlash, string(data))
	}

	t.Run("case_insensitive_escaped_and_non_default_single_segment", func(t *testing.T) {
		ws2 := t.TempDir()
		files2 := map[string]string{
			"services/billing/config/[internal].yaml": "rate: 0.42\n",
			"services/billing/config/public.yaml":     "rate: 1.00\n",
			"[locked].txt":                            "locked\n",
			"l.txt":                                   "allowed\n",
		}
		for rel, body := range files2 {
			full := filepath.Join(ws2, filepath.FromSlash(rel))
			if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
				t.Fatalf("mkdir %s: %v", rel, err)
			}
			if err := os.WriteFile(full, []byte(body), 0o600); err != nil {
				t.Fatalf("write %s: %v", rel, err)
			}
		}

		sb2, err := New(ws2, nil, []string{`**/config/\[INTERNAL\].YAML`, `\[LOCKED\].TXT`})
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}
		if !sb2.IsSensitivePath("services/billing/config/[internal].yaml") {
			t.Fatalf("expected lowercased escaped recursive glob to match services/billing/config/[internal].yaml")
		}
		if !sb2.IsSensitivePath("[locked].txt") {
			t.Fatalf("expected lowercased escaped single-segment glob to match [locked].txt")
		}
		if sb2.IsSensitivePath("l.txt") || sb2.IsSensitivePath("services/billing/config/public.yaml") {
			t.Fatalf("expected non-matching files not to be flagged sensitive")
		}
		entries2, trunc2, err := sb2.WalkWorkspaceFiles(0)
		if err != nil || trunc2 {
			t.Fatalf("WalkWorkspaceFiles: err=%v trunc=%v", err, trunc2)
		}
		got2 := make([]string, 0, len(entries2))
		for _, e := range entries2 {
			got2 = append(got2, e.RelPath)
		}
		want2 := []string{"l.txt", "services/billing/config/public.yaml"}
		if !reflect.DeepEqual(got2, want2) {
			t.Fatalf("WalkWorkspaceFiles mismatch:\ngot =%v\nwant=%v", got2, want2)
		}
		for _, denied := range []string{"services/billing/config/[internal].yaml", "[locked].txt"} {
			if _, _, _, _, err := sb2.ReadWorkspaceBytes(denied); err == nil {
				t.Fatalf("expected ReadWorkspaceBytes(%q) to fail closed", denied)
			}
		}
	})
}

func TestWalkWorkspaceFilesSkipsTransientCrossVerifyAtomicTempFiles(t *testing.T) {
	ws := t.TempDir()
	keep := filepath.Join(ws, "app.go")
	if err := os.WriteFile(keep, []byte("package main\n"), 0o644); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	nearMiss := filepath.Join(ws, ".cv-atomic-custom.tmp")
	if err := os.WriteFile(nearMiss, []byte("user file"), 0o644); err != nil {
		t.Fatalf("write near miss: %v", err)
	}
	// Zero-padded PID cannot be generated by os.Getpid() %d formatting; must stay visible and fail closed.
	zeroPaddedPID := filepath.Join(ws, ".cv-atomic-0155780-91661ecc229e2026.tmp")
	if err := os.WriteFile(zeroPaddedPID, []byte("zero padded"), 0o644); err != nil {
		t.Fatalf("write zero padded pid: %v", err)
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New sandbox: %v", err)
	}
	baseHash, err := sb.HashWorkspaceTree()
	if err != nil {
		t.Fatalf("HashWorkspaceTree baseline: %v", err)
	}

	// Create a file matching writeFileAtomic's exact temp filename format.
	atomicTmp := filepath.Join(ws, ".cv-atomic-155780-91661ecc229e2026.tmp")
	if err := os.WriteFile(atomicTmp, []byte("staging"), 0o600); err != nil {
		t.Fatalf("write atomic tmp: %v", err)
	}

	// Simulate the exact Linux CI TOCTOU race: atomicTmp disappears right before Lstat.
	// Use sb.Root() (canonicalized root, e.g. /private/var/... on macOS) so hooks match WalkDir paths on all OSes.
	atomicTmpCanonical := filepath.Join(sb.Root(), ".cv-atomic-155780-91661ecc229e2026.tmp")
	zeroPaddedCanonical := filepath.Join(sb.Root(), ".cv-atomic-0155780-91661ecc229e2026.tmp")

	origLstat := walkLstatFn
	walkLstatFn = func(p string) (os.FileInfo, error) {
		if filepath.Clean(p) == filepath.Clean(atomicTmpCanonical) {
			return nil, os.ErrNotExist
		}
		return os.Lstat(p)
	}
	t.Cleanup(func() { walkLstatFn = origLstat })

	entries, truncated, err := sb.WalkWorkspaceFiles(0)
	if err != nil || truncated {
		t.Fatalf("WalkWorkspaceFiles failed on transient atomic temp file: err=%v truncated=%v", err, truncated)
	}
	got := make([]string, 0, len(entries))
	for _, e := range entries {
		got = append(got, e.RelPath)
	}
	want := []string{".cv-atomic-0155780-91661ecc229e2026.tmp", ".cv-atomic-custom.tmp", "app.go"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("WalkWorkspaceFiles paths mismatch: got=%v want=%v", got, want)
	}

	// Verify Lstat ENOENT on zero-padded PID still propagates fail-closed.
	zeroPaddedHookHit := false
	walkLstatFn = func(p string) (os.FileInfo, error) {
		if filepath.Clean(p) == filepath.Clean(zeroPaddedCanonical) {
			zeroPaddedHookHit = true
			return nil, os.ErrNotExist
		}
		return os.Lstat(p)
	}
	if _, _, lerr := sb.WalkWorkspaceFiles(0); !errors.Is(lerr, os.ErrNotExist) || !zeroPaddedHookHit {
		t.Fatalf("expected ENOENT to propagate for zero-padded PID near-miss (hookHit=%v), got %v", zeroPaddedHookHit, lerr)
	}
	walkLstatFn = origLstat

	// Verify HashWorkspaceTree digest is identical with atomicTmp added, and changes when nearMiss changes.
	hashWithTmp, herr := sb.HashWorkspaceTree()
	if herr != nil {
		t.Fatalf("HashWorkspaceTree with atomic tmp: %v", herr)
	}
	if hashWithTmp != baseHash {
		t.Fatalf("HashWorkspaceTree digest changed after adding staging temp file: base=%s withTmp=%s", baseHash, hashWithTmp)
	}
	if err := os.WriteFile(nearMiss, []byte("user file mutated"), 0o644); err != nil {
		t.Fatalf("mutate near miss: %v", err)
	}
	hashMutated, herr := sb.HashWorkspaceTree()
	if herr != nil {
		t.Fatalf("HashWorkspaceTree after near-miss mutation: %v", herr)
	}
	if hashMutated == baseHash {
		t.Fatalf("expected HashWorkspaceTree digest to change when near-miss file changes")
	}

	// Verify non-Git v2 snapshot excludes atomicTmp and includes nearMiss and zeroPaddedPID.
	snap, serr := sb.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if serr != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 non-git with atomic tmp: %v", serr)
	}
	if _, leaked := snap.FileHashes[".cv-atomic-155780-91661ecc229e2026.tmp"]; leaked {
		t.Fatalf("expected atomic temp file omitted from non-git snapshot FileHashes, got %+v", snap.FileHashes)
	}
	for _, mustHave := range []string{"app.go", ".cv-atomic-custom.tmp", ".cv-atomic-0155780-91661ecc229e2026.tmp"} {
		if _, ok := snap.FileHashes[mustHave]; !ok {
			t.Fatalf("expected %q in non-git snapshot FileHashes, got %+v", mustHave, snap.FileHashes)
		}
	}

	// Verify Git v2 snapshot excludes untracked atomicTmp and includes untracked nearMiss and zeroPaddedPID.
	gitWS := t.TempDir()
	runGitTestCmd(t, gitWS, "init")
	runGitTestCmd(t, gitWS, "config", "user.email", "test@example.com")
	runGitTestCmd(t, gitWS, "config", "user.name", "Test")
	if err := os.WriteFile(filepath.Join(gitWS, "app.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatalf("write git app.go: %v", err)
	}
	runGitTestCmd(t, gitWS, "add", "app.go")
	runGitTestCmd(t, gitWS, "commit", "-m", "init")
	if err := os.WriteFile(filepath.Join(gitWS, ".cv-atomic-155780-91661ecc229e2026.tmp"), []byte("staging"), 0o600); err != nil {
		t.Fatalf("write git atomic tmp: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitWS, ".cv-atomic-custom.tmp"), []byte("user"), 0o644); err != nil {
		t.Fatalf("write git near miss: %v", err)
	}
	if err := os.WriteFile(filepath.Join(gitWS, ".cv-atomic-0155780-91661ecc229e2026.tmp"), []byte("zero"), 0o644); err != nil {
		t.Fatalf("write git zero padded: %v", err)
	}
	gitSB, err := New(gitWS, nil, nil)
	if err != nil {
		t.Fatalf("New git sandbox: %v", err)
	}
	gitSnap, gerr := gitSB.ComputeWorkspaceFileSnapshotV2(WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if gerr != nil {
		t.Fatalf("ComputeWorkspaceFileSnapshotV2 git with atomic tmp: %v", gerr)
	}
	if _, leaked := gitSnap.FileHashes[".cv-atomic-155780-91661ecc229e2026.tmp"]; leaked {
		t.Fatalf("expected atomic temp file omitted from git snapshot FileHashes, got %+v", gitSnap.FileHashes)
	}
	for _, mustHave := range []string{"app.go", ".cv-atomic-custom.tmp", ".cv-atomic-0155780-91661ecc229e2026.tmp"} {
		if _, ok := gitSnap.FileHashes[mustHave]; !ok {
			t.Fatalf("expected %q in git snapshot FileHashes, got %+v", mustHave, gitSnap.FileHashes)
		}
	}
}

func TestWalkWorkspaceFilesWithStats(t *testing.T) {
	t.Parallel()
	t.Run("denied_files_only_without_subtree_prune", func(t *testing.T) {
		ws := t.TempDir()
		files := map[string]string{
			".gitignore":             "build_out/\n",
			".git/HEAD":              "ref: refs/heads/main\n",
			"build_out/artifact.txt": "ignored\n",
			".env":                   "SECRET=1\n",
			"certs/server.pem":       "PEM\n",
			"src/main.go":            "package main\n",
			"src/util.go":            "package main\n",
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

		sb, err := New(ws, nil, nil)
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}

		entries, stats, err := sb.WalkWorkspaceFilesWithStats(0)
		if err != nil {
			t.Fatalf("WalkWorkspaceFilesWithStats: %v", err)
		}
		legacyEntries, legacyTrunc, err := sb.WalkWorkspaceFiles(0)
		if err != nil {
			t.Fatalf("WalkWorkspaceFiles: %v", err)
		}
		if !reflect.DeepEqual(entries, legacyEntries) {
			t.Fatalf("WalkWorkspaceFilesWithStats entries != WalkWorkspaceFiles entries:\n got:  %+v\n want: %+v", entries, legacyEntries)
		}
		if stats.TruncatedByBudget != legacyTrunc || stats.TruncatedByBudget {
			t.Fatalf("TruncatedByBudget = %v (legacy=%v), want false", stats.TruncatedByBudget, legacyTrunc)
		}
		if stats.ObservedDeniedCount != 2 {
			t.Fatalf("ObservedDeniedCount = %d, want 2 (.env and certs/server.pem)", stats.ObservedDeniedCount)
		}
		if stats.DeniedSubtreePruned {
			t.Fatalf("expected DeniedSubtreePruned=false when no denied directory subtree existed")
		}
		gotPaths := make([]string, 0, len(entries))
		for _, e := range entries {
			if strings.Contains(e.RelPath, ".env") || strings.Contains(e.RelPath, ".pem") {
				t.Fatalf("denied path leaked in entries: %q", e.RelPath)
			}
			gotPaths = append(gotPaths, e.RelPath)
		}
		wantPaths := []string{".gitignore", "src/main.go", "src/util.go"}
		if !reflect.DeepEqual(gotPaths, wantPaths) {
			t.Fatalf("walked paths mismatch: got=%v want=%v", gotPaths, wantPaths)
		}
	})

	t.Run("denied_files_and_pruned_subtree_and_budget_truncation", func(t *testing.T) {
		ws := t.TempDir()
		files := map[string]string{
			".env":                    "API_KEY=secret\n",
			"secrets/key.txt":         "private-key\n",
			"secrets/nested/deep.txt": "nested-secret\n",
			"vault/token.txt":         "vault-token\n",
			"node_modules/pkg/a.js":   "module.exports = 1\n",
			"a.go":                    "package a\n",
			"b.go":                    "package b\n",
			"c.go":                    "package c\n",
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

		sb, err := New(ws, nil, []string{"vault/**"})
		if err != nil {
			t.Fatalf("New sandbox: %v", err)
		}

		entries, stats, err := sb.WalkWorkspaceFilesWithStats(0)
		if err != nil {
			t.Fatalf("WalkWorkspaceFilesWithStats: %v", err)
		}
		legacyEntries, legacyTrunc, err := sb.WalkWorkspaceFiles(0)
		if err != nil {
			t.Fatalf("WalkWorkspaceFiles: %v", err)
		}
		if !reflect.DeepEqual(entries, legacyEntries) || stats.TruncatedByBudget != legacyTrunc {
			t.Fatalf("WalkWorkspaceFilesWithStats diverged from WalkWorkspaceFiles")
		}
		if stats.ObservedDeniedCount != 3 {
			t.Fatalf("ObservedDeniedCount = %d, want 3 (.env + secrets/ + vault/)", stats.ObservedDeniedCount)
		}
		if !stats.DeniedSubtreePruned {
			t.Fatalf("expected DeniedSubtreePruned=true when secrets/ and vault/ subtrees were pruned")
		}
		if stats.TruncatedByBudget {
			t.Fatalf("expected TruncatedByBudget=false, got true")
		}
		gotPaths := make([]string, 0, len(entries))
		for _, e := range entries {
			if strings.Contains(e.RelPath, ".env") || strings.Contains(e.RelPath, "secrets") || strings.Contains(e.RelPath, "vault") {
				t.Fatalf("denied path leaked in entries: %q", e.RelPath)
			}
			gotPaths = append(gotPaths, e.RelPath)
		}
		wantPaths := []string{"a.go", "b.go", "c.go"}
		if !reflect.DeepEqual(gotPaths, wantPaths) {
			t.Fatalf("walked paths mismatch: got=%v want=%v", gotPaths, wantPaths)
		}

		// Budget truncation parity with WalkWorkspaceFiles.
		truncEntries, truncStats, err := sb.WalkWorkspaceFilesWithStats(2)
		if err != nil {
			t.Fatalf("WalkWorkspaceFilesWithStats(2): %v", err)
		}
		legacyTruncEntries, legacyTrunc2, err := sb.WalkWorkspaceFiles(2)
		if err != nil {
			t.Fatalf("WalkWorkspaceFiles(2): %v", err)
		}
		if !reflect.DeepEqual(truncEntries, legacyTruncEntries) {
			t.Fatalf("truncated entries diverged:\n got:  %+v\n want: %+v", truncEntries, legacyTruncEntries)
		}
		if !truncStats.TruncatedByBudget || !legacyTrunc2 || len(truncEntries) != 2 {
			t.Fatalf("expected TruncatedByBudget=true with 2 entries, got stats=%+v legacyTrunc=%v len=%d", truncStats, legacyTrunc2, len(truncEntries))
		}
	})

	t.Run("nil_sandbox_fails_closed", func(t *testing.T) {
		var nilSB *Sandbox
		entries, stats, err := nilSB.WalkWorkspaceFilesWithStats(10)
		if err == nil || entries != nil || stats != (WalkFilesStats{}) {
			t.Fatalf("expected error and zero values for nil sandbox, got entries=%v stats=%+v err=%v", entries, stats, err)
		}
	})
}
