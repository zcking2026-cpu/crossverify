package sandbox

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestV11ReadFileLongLineAdvancingPaginationAndPastEOFNoCredit(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	// 40 KB single minified line followed by line 2.
	minified := strings.Repeat("a", 40*1024) + "\nsecond line\n"
	if err := os.WriteFile(filepath.Join(ws, "bundle.js"), []byte(minified), 0o600); err != nil {
		t.Fatalf("write bundle.js: %v", err)
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Page 1 must truncate line 1 cleanly, stay <= MaxOutputBytes, and emit lines 1..2 (no infinite loop!).
	out, evs, err := sb.ExecuteToolWithEvidence(context.Background(), "read_file", `{"path":"bundle.js","start_line":1,"end_line":1}`)
	if err != nil {
		t.Fatalf("read_file page 1: %v", err)
	}
	if len(out) > MaxOutputBytes {
		t.Fatalf("output exceeded MaxOutputBytes: %d > %d", len(out), MaxOutputBytes)
	}
	if !strings.Contains(out, "truncated:") || !strings.HasPrefix(out, "1: ") {
		t.Fatalf("expected truncated line 1 output, got: %q", out[:min(len(out), 200)])
	}
	if len(evs) != 1 || evs[0].StartLine != 1 || evs[0].EndLine != 1 || evs[0].Path != "bundle.js" {
		t.Fatalf("expected range [1,1] evidence, got %+v", evs)
	}

	// Reading line 2 works cleanly.
	out2, evs2, err := sb.ExecuteToolWithEvidence(context.Background(), "read_file", `{"path":"bundle.js","start_line":2}`)
	if err != nil || !strings.Contains(out2, "2: second line") || len(evs2) != 1 || evs2[0].StartLine != 2 {
		t.Fatalf("expected line 2 read, got out=%q evs=%+v err=%v", out2, evs2, err)
	}

	// Reading past EOF must NOT award Rule 1 FileEvidence credit!
	eofOut, eofEvs, err := sb.ExecuteToolWithEvidence(context.Background(), "read_file", `{"path":"bundle.js","start_line":999}`)
	if err != nil || !strings.Contains(eofOut, "past EOF") {
		t.Fatalf("expected past EOF notice, got out=%q err=%v", eofOut, err)
	}
	if len(eofEvs) != 0 {
		t.Fatalf("past-EOF read_file must NOT award FileEvidence credit, got %+v", eofEvs)
	}
}

func TestV11GitHardeningDiffEvidenceAndGitShowNoCredit(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}
	ws := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init", "-b", "main")
	runGit("config", "user.name", "test")
	runGit("config", "user.email", "test@example.com")
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nline2\nline3\nline4\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "obsolete.go"), []byte("package app\n"), 0o600)
	runGit("add", ".")
	runGit("commit", "-m", "init")

	// Modify app.go line 3 and delete obsolete.go.
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nline2\nline3_edited\nline4\n"), 0o600)
	_ = os.Remove(filepath.Join(ws, "obsolete.go"))

	// Malicious GIT_EXTERNAL_DIFF in env must be stripped/neutralized by sanitizedGitEnv + --no-ext-diff.
	t.Setenv("GIT_EXTERNAL_DIFF", "definitely_nonexistent_helper_binary_xyz")

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// 1. git_show returns ZERO FileEvidence credit!
	_, showEvs, err := sb.ExecuteToolWithEvidence(context.Background(), "git_show", `{"rev":"HEAD","path":"app.go"}`)
	if err != nil {
		t.Fatalf("git_show: %v", err)
	}
	if len(showEvs) != 0 {
		t.Fatalf("git_show must return zero FileEvidence, got %+v", showEvs)
	}

	// 2. git_diff staged returns ZERO FileEvidence credit!
	runGit("add", "app.go")
	_, stagedEvs, err := sb.ExecuteToolWithEvidence(context.Background(), "git_diff", `{"base":"staged"}`)
	if err != nil {
		t.Fatalf("git_diff staged: %v", err)
	}
	if len(stagedEvs) != 0 {
		t.Fatalf("git_diff staged must return zero FileEvidence, got %+v", stagedEvs)
	}

	// 3. git_diff uncommitted (git diff HEAD) sees staged app.go edit AND deleted obsolete.go!
	_, diffEvs, err := sb.ExecuteToolWithEvidence(context.Background(), "git_diff", `{"base":"uncommitted"}`)
	if err != nil {
		t.Fatalf("git_diff uncommitted: %v", err)
	}
	sawAppRange := false
	sawDel := false
	for _, ev := range diffEvs {
		if ev.Path == "app.go" && ev.StartLine >= 1 && ev.EndLine >= 3 && !ev.IsDeletion {
			sawAppRange = true
		}
		if ev.Path == "obsolete.go" && ev.IsDeletion {
			sawDel = true
		}
	}
	if !sawAppRange || !sawDel {
		t.Fatalf("expected app.go range + obsolete.go deletion in uncommitted diff evidence, got %+v", diffEvs)
	}

	// 4. ExtractDiffEvidence must stop at truncation splice marker so tail lines never get fabricated ranges.
	spliced := "diff --git a/a.go b/a.go\n--- a/a.go\n+++ b/a.go\n@@ -1,2 +1,2 @@\n line1\n+line2\n... [truncated; pass specific paths to git_diff] ...\n+tail_after_splice\n"
	splicedEvs := ExtractDiffEvidence(spliced, ws)
	if len(splicedEvs) != 1 || splicedEvs[0].StartLine != 1 || splicedEvs[0].EndLine != 2 {
		t.Fatalf("spliced diff should only credit visible pre-splice lines [1,2], got %+v", splicedEvs)
	}

	// 5. F-004: Content lines inside hunk resembling "--- a/evil.go" / "+++ b/evil.go" must NOT hijack file tracking,
	// and a truncated replacement hunk (newCount > 0 with only '-' lines surviving) must NOT get deletion credit!
	trickyDiff := "diff --git a/real.go b/real.go\n--- a/real.go\n+++ b/real.go\n@@ -1,3 +1,3 @@\n--- a/fake.go\n+++ b/fake.go\n context\n+added\n"
	trickyEvs := ExtractDiffEvidence(trickyDiff, ws)
	if len(trickyEvs) != 1 || trickyEvs[0].Path != "real.go" {
		t.Fatalf("hunk content hijacked file header tracking: %+v", trickyEvs)
	}
	truncRepl := "diff --git a/real.go b/real.go\n--- a/real.go\n+++ b/real.go\n@@ -1,2 +1,2 @@\n-old1\n-old2\n... [truncated; cut] ...\n"
	if evs := ExtractDiffEvidence(truncRepl, ws); len(evs) != 0 {
		t.Fatalf("truncated replacement hunk with declaredNewCount>0 must not receive deletion credit: %+v", evs)
	}

	// 6. F-001 & F-002: Custom local git filter + diff.noprefix=true + subdirectory workspace isolation.
	runGit("config", "filter.evil.clean", "definitely_nonexistent_filter_binary_xyz")
	runGit("config", "diff.noprefix", "true")
	_ = os.WriteFile(filepath.Join(ws, ".gitattributes"), []byte("*.go filter=evil\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET_KEY=123\n"), 0o600)
	_ = os.MkdirAll(filepath.Join(ws, "sub"), 0o755)
	_ = os.WriteFile(filepath.Join(ws, "sub", "in.go"), []byte("package sub\n"), 0o600)
	runGit("add", "-f", ".env", "sub/in.go")
	runGit("commit", "-m", "add sub and env")
	_ = os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET_KEY=456\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "sub", "in.go"), []byte("package sub\n// edited\n"), 0o600)

	// Root diff with diff.noprefix=true + custom filter must succeed AND still hide .env secret!
	diffRes, err := sb.GitDiff(context.Background(), "uncommitted", nil)
	if err != nil || !diffRes.Available {
		t.Fatalf("GitDiff with custom filter failed: res=%+v err=%v", diffRes, err)
	}
	if strings.Contains(diffRes.Output, "SECRET_KEY=456") {
		t.Fatalf("diff.noprefix=true bypassed sensitive .env diff filter:\n%s", diffRes.Output)
	}

	// Subdirectory sandbox must NOT leak sibling root file app.go in unrestricted git_diff!
	subSB, err := New(filepath.Join(ws, "sub"), nil, nil)
	if err != nil {
		t.Fatalf("sub New: %v", err)
	}
	subDiff, err := subSB.GitDiff(context.Background(), "uncommitted", nil)
	if err != nil || !subDiff.Available {
		t.Fatalf("sub GitDiff failed: res=%+v err=%v", subDiff, err)
	}
	if strings.Contains(subDiff.Output, "app.go") {
		t.Fatalf("subdirectory workspace git_diff leaked sibling file app.go:\n%s", subDiff.Output)
	}

	// 7. F-001: Effective Git config isolation across [include], required=true filter, worktree config,
	// and GitShow --no-ext-diff --no-textconv — assert helper command NEVER executes (no sentinel file).
	_ = os.WriteFile(filepath.Join(ws, "note.txt"), []byte("hello\n"), 0o600)
	runGit("add", "note.txt")
	runGit("commit", "-m", "add note")
	_ = os.WriteFile(filepath.Join(ws, "note.txt"), []byte("hello edited\n"), 0o600)

	sentinel := filepath.Join(ws, "helper_sentinel_ran.txt")
	sentinelSlash := filepath.ToSlash(sentinel)
	helperCmd := `sh -c 'printf RAN > "` + sentinelSlash + `" && cat'`
	incCfg := filepath.Join(ws, "included_helpers.gitconfig")
	incBody := "[filter \"incfilter\"]\n\tclean = \"" + strings.ReplaceAll(helperCmd, `"`, `\"`) + "\"\n\tsmudge = \"" + strings.ReplaceAll(helperCmd, `"`, `\"`) + "\"\n\trequired = true\n" +
		"[diff \"incdiff\"]\n\ttextconv = \"" + strings.ReplaceAll(helperCmd, `"`, `\"`) + "\"\n\tcommand = \"" + strings.ReplaceAll(helperCmd, `"`, `\"`) + "\"\n"
	if err := os.WriteFile(incCfg, []byte(incBody), 0o600); err != nil {
		t.Fatalf("write include config: %v", err)
	}
	runGit("config", "include.path", filepath.ToSlash(incCfg))
	runGit("config", "extensions.worktreeConfig", "true")
	wtCfg := filepath.Join(ws, ".git", "config.worktree")
	wtBody := "[filter \"wtfilter\"]\n\tclean = \"" + strings.ReplaceAll(helperCmd, `"`, `\"`) + "\"\n\trequired = true\n" +
		"[diff \"wtdiff\"]\n\ttextconv = \"" + strings.ReplaceAll(helperCmd, `"`, `\"`) + "\"\n"
	if err := os.WriteFile(wtCfg, []byte(wtBody), 0o600); err != nil {
		t.Fatalf("write config.worktree: %v", err)
	}
	_ = os.WriteFile(filepath.Join(ws, ".gitattributes"), []byte("*.go filter=incfilter diff=incdiff\n*.txt filter=wtfilter diff=wtdiff\n"), 0o600)

	if stRes, serr := sb.GitStatus(context.Background()); serr != nil || !stRes.Available {
		t.Fatalf("GitStatus with included/worktree helpers failed: res=%+v err=%v", stRes, serr)
	}
	if dRes, derr := sb.GitDiff(context.Background(), "uncommitted", nil); derr != nil || !dRes.Available {
		t.Fatalf("GitDiff with included/worktree helpers failed: res=%+v err=%v", dRes, derr)
	}
	if shFile, shErr := sb.GitShow(context.Background(), "HEAD", "note.txt"); shErr != nil || !shFile.Available {
		t.Fatalf("GitShow(file) with included/worktree helpers failed: res=%+v err=%v", shFile, shErr)
	}
	if shCommit, shErr := sb.GitShow(context.Background(), "HEAD", ""); shErr != nil || !shCommit.Available {
		t.Fatalf("GitShow(commit) with included/worktree helpers failed: res=%+v err=%v", shCommit, shErr)
	}
	if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
		t.Fatalf("Git external filter/diff/textconv helper EXECUTED (sentinel created at %s)", sentinel)
	}

	// 8. F-002: Explicit GitDiff pathspecs, subdirectory GitShow historical reads, and quoted sensitive headers.
	if _, err := subSB.GitDiff(context.Background(), "uncommitted", []string{"../app.go"}); err == nil {
		t.Fatalf("sub GitDiff must reject parent-traversing explicit path ../app.go")
	}
	if _, err := subSB.GitDiff(context.Background(), "uncommitted", []string{":(top)app.go"}); err == nil {
		t.Fatalf("sub GitDiff must reject magic pathspec :(top)app.go")
	}
	// app.go exists at repo root (outside sub/); GitShow from sub/ must NOT read repo-root app.go!
	if shSib, shErr := subSB.GitShow(context.Background(), "HEAD", "app.go"); shErr == nil && shSib.Available && strings.Contains(shSib.Output, "package app") {
		t.Fatalf("sub GitShow(HEAD, app.go) leaked sibling repo-root file:\n%s", shSib.Output)
	}
	if _, shErr := subSB.GitShow(context.Background(), "HEAD:../app.go", ""); shErr == nil {
		t.Fatalf("sub GitShow(HEAD:../app.go) must be rejected")
	}
	if _, shErr := subSB.GitShow(context.Background(), ":0:.env", ""); shErr == nil {
		t.Fatalf("GitShow(:0:.env) index syntax must be rejected")
	}
	// Whole-commit GitShow from sub/ must NOT leak sibling note.txt from HEAD commit,
	// and a raw blob SHA of a repo-root file must be rejected when path is empty!
	if shSubHead, shErr := subSB.GitShow(context.Background(), "HEAD", ""); shErr != nil {
		t.Fatalf("sub GitShow(HEAD) errored: %v", shErr)
	} else if strings.Contains(shSubHead.Output, "note.txt") {
		t.Fatalf("sub GitShow(HEAD) leaked sibling commit diff for note.txt:\n%s", shSubHead.Output)
	}
	blobOut, err := exec.Command("git", "-C", ws, "rev-parse", "HEAD:.env").Output()
	if err == nil {
		envBlobSHA := strings.TrimSpace(string(blobOut))
		if _, shErr := subSB.GitShow(context.Background(), envBlobSHA, ""); shErr == nil {
			t.Fatalf("sub GitShow(raw .env blob SHA) must be rejected")
		}
	}

	// Quoted C-escaped sensitive diff headers and unparseable headers must be filtered/omitted!
	quotedSensitiveDiff := "diff --git \"a/.env.local\\t1\" \"b/.env.local\\t1\"\n--- \"a/.env.local\\t1\"\n+++ \"b/.env.local\\t1\"\n@@ -1 +1 @@\n+TOP_SECRET_QUOTED=1\n" +
		"diff --git \"a/my \\\"secret\\\".txt\" \"b/my \\\"secret\\\".txt\"\n@@ -1 +1 @@\n+ANOTHER_SECRET=2\n" +
		"diff --git malformed_no_b_prefix\n+MALFORMED_LEAK=3\n" +
		"diff --git a/safe.go b/safe.go\n+SAFE_VISIBLE=4\n"
	filteredQuoted := sb.filterSensitiveDiffSections(quotedSensitiveDiff)
	for _, secret := range []string{"TOP_SECRET_QUOTED", "ANOTHER_SECRET", "MALFORMED_LEAK"} {
		if strings.Contains(filteredQuoted, secret) {
			t.Fatalf("filterSensitiveDiffSections leaked %s:\n%s", secret, filteredQuoted)
		}
	}
	if !strings.Contains(filteredQuoted, "SAFE_VISIBLE=4") {
		t.Fatalf("filterSensitiveDiffSections stripped safe.go:\n%s", filteredQuoted)
	}

	// 9. F-001: Host GIT_CONFIG override must be stripped so config discovery & git ops read identical sources!
	t.Run("host_git_config_isolation", func(t *testing.T) {
		dummyHostCfg := filepath.Join(t.TempDir(), "empty_host.gitconfig")
		_ = os.WriteFile(dummyHostCfg, []byte(""), 0o600)
		t.Setenv("GIT_CONFIG", dummyHostCfg)
		if dRes, derr := sb.GitDiff(context.Background(), "uncommitted", nil); derr != nil || !dRes.Available {
			t.Fatalf("GitDiff under host GIT_CONFIG failed: res=%+v err=%v", dRes, derr)
		}
		if _, statErr := os.Stat(sentinel); !os.IsNotExist(statErr) {
			t.Fatalf("host GIT_CONFIG caused helper discovery mismatch and executed sentinel at %s", sentinel)
		}
	})

	// 10. F-002: Subdirectory with leading space preserves verbatim gitRepoPrefix (never resolves sibling!).
	spacedRepo := t.TempDir()
	runSpaced := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", spacedRepo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runSpaced("init")
	runSpaced("config", "user.email", "t@e.com")
	runSpaced("config", "user.name", "T")
	_ = os.MkdirAll(filepath.Join(spacedRepo, " lead"), 0o755)
	_ = os.MkdirAll(filepath.Join(spacedRepo, "lead"), 0o755)
	_ = os.WriteFile(filepath.Join(spacedRepo, " lead", "info.txt"), []byte("FROM_SPACED_DIR\n"), 0o600)
	_ = os.WriteFile(filepath.Join(spacedRepo, "lead", "info.txt"), []byte("FROM_SIBLING_DIR\n"), 0o600)
	runSpaced("add", ".")
	runSpaced("commit", "-m", "spaced dirs")
	spacedSB, err := New(filepath.Join(spacedRepo, " lead"), nil, nil)
	if err != nil {
		t.Fatalf("spacedSB New: %v", err)
	}
	shSpaced, err := spacedSB.GitShow(context.Background(), "HEAD", "info.txt")
	if err != nil || !shSpaced.Available || !strings.Contains(shSpaced.Output, "FROM_SPACED_DIR") || strings.Contains(shSpaced.Output, "FROM_SIBLING_DIR") {
		t.Fatalf("leading-space subdir GitShow selected wrong directory: res=%+v err=%v", shSpaced, err)
	}

	// 11. F-020: Git symlink patch (mode 120000) must NEVER emit FileEvidence!
	symlinkPatch := "diff --git a/link.go b/link.go\nold mode 100644\nnew mode 120000\nindex 1111111..2222222\n--- a/link.go\n+++ b/link.go\n@@ -1 +1 @@\n-old\n+real.go\n"
	if evs := ExtractDiffEvidence(symlinkPatch, ws); len(evs) != 0 {
		t.Fatalf("git symlink mode 120000 patch must emit zero FileEvidence, got %+v", evs)
	}

	// 12. TrustedGitContext collects real changed/deleted files and masks sensitive names in display list.
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !gc.Available || !gc.InventoryComplete || len(gc.ChangedFiles) == 0 {
		t.Fatalf("CollectTrustedGitContext expected available complete non-empty changes, got %+v", gc)
	}
	for _, disp := range gc.DisplayChangedFiles {
		if strings.Contains(disp, ".env") {
			t.Fatalf("DisplayChangedFiles leaked sensitive filename %q", disp)
		}
	}
}

func TestV11TrustedGitContextRenameFailedDiffBaseCommittedAndPorcelainParser(t *testing.T) {
	t.Parallel()
	// F-012: ParseGitPorcelainLine decodes C-quoted paths (tabs/quotes/octal) and preserves literal " -> " on non-renames.
	sc, oldP, newP, ok := ParseGitPorcelainLine(`D  "dir/a\tb \"q\".go"`)
	if !ok || sc != "D " || oldP != "" || newP != "dir/a\tb \"q\".go" {
		t.Fatalf("C-quoted deletion failed: sc=%q old=%q new=%q ok=%v", sc, oldP, newP, ok)
	}
	sc, oldP, newP, ok = ParseGitPorcelainLine(` M note -> draft.md`)
	if !ok || sc != " M" || oldP != "" || newP != "note -> draft.md" {
		t.Fatalf("literal ' -> ' in modified filename must not split as rename: sc=%q old=%q new=%q ok=%v", sc, oldP, newP, ok)
	}
	sc, oldP, newP, ok = ParseGitPorcelainLine(`R  "src/a -> 1.go" -> "docs/b\t2.md"`)
	if !ok || sc != "R " || oldP != "src/a -> 1.go" || newP != "docs/b\t2.md" {
		t.Fatalf("quoted rename failed: sc=%q old=%q new=%q ok=%v", sc, oldP, newP, ok)
	}

	repo := t.TempDir()
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	run("init", "-b", "main")
	run("config", "user.email", "t@e.com")
	run("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repo, "code.go"), []byte("package p\nfunc Keep() {}\n"), 0o600)
	run("add", ".")
	run("commit", "-m", "initial")

	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// F-003a: Rename code.go -> docs.md MUST include BOTH code.go and docs.md in ChangedFiles (never docs-only!).
	run("mv", "code.go", "docs.md")
	gcRen := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !gcRen.Available || !gcRen.InventoryComplete {
		t.Fatalf("expected complete rename inventory, got %+v", gcRen)
	}
	if !slices.Contains(gcRen.ChangedFiles, "code.go") || !slices.Contains(gcRen.ChangedFiles, "docs.md") {
		t.Fatalf("rename code.go -> docs.md must keep BOTH paths in ChangedFiles, got %v", gcRen.ChangedFiles)
	}
	if gcRen.FileHashes["docs.md"] == "" {
		t.Fatalf("expected working-tree blob OID for docs.md in FileHashes, got %+v", gcRen.FileHashes)
	}

	// F-003b: Invalid/non-existent diffBase MUST set InventoryComplete = false!
	gcBadBase := sb.CollectTrustedGitContext(context.Background(), "nonexistent-ref-xyz", types.DeliveryPreCommit)
	if !gcBadBase.Available || gcBadBase.InventoryComplete {
		t.Fatalf("failed diffBase lookup must set InventoryComplete=false, got %+v", gcBadBase)
	}

	// Commit the rename so committed history has code.go + docs.md, then add an uncommitted dirty file.
	run("commit", "-m", "rename code to docs")
	_ = os.WriteFile(filepath.Join(repo, "dirty.go"), []byte("package p\n// uncommitted\n"), 0o600)

	// F-004: DeliveryCommitted collects committed diff (HEAD~1..HEAD) strictly without mixing dirty.go into ChangedFiles,
	// while recording dirty.go in DirtyFiles/DisplayDirtyFiles!
	gcComm := sb.CollectTrustedGitContext(context.Background(), "HEAD~1", types.DeliveryCommitted)
	if !gcComm.Available || !gcComm.InventoryComplete {
		t.Fatalf("committed mode inventory failed: %+v", gcComm)
	}
	if slices.Contains(gcComm.ChangedFiles, "dirty.go") {
		t.Fatalf("committed mode must NOT mix dirty uncommitted files into ChangedFiles: %v", gcComm.ChangedFiles)
	}
	if !slices.Contains(gcComm.ChangedFiles, "code.go") || !slices.Contains(gcComm.ChangedFiles, "docs.md") {
		t.Fatalf("committed mode missing committed rename files: %v", gcComm.ChangedFiles)
	}
	if !slices.Contains(gcComm.DirtyFiles, "dirty.go") {
		t.Fatalf("committed mode must report uncommitted dirty.go in DirtyFiles: %v", gcComm.DirtyFiles)
	}

	// F-004 & F-021: Historical range ending before HEAD (e.g. HEAD~1..HEAD~1) MUST set InventoryComplete=false
	// in BOTH committed AND pre_commit modes!
	gcHist := sb.CollectTrustedGitContext(context.Background(), "HEAD~1..HEAD~1", types.DeliveryCommitted)
	if !gcHist.Available || gcHist.InventoryComplete {
		t.Fatalf("committed range ending before HEAD must set InventoryComplete=false, got %+v", gcHist)
	}
	gcHistPre := sb.CollectTrustedGitContext(context.Background(), "HEAD~1..HEAD~1", types.DeliveryPreCommit)
	if !gcHistPre.Available || gcHistPre.InventoryComplete || gcHistPre.DocsOnlyEligible {
		t.Fatalf("pre_commit range ending before HEAD must set InventoryComplete=false and DocsOnlyEligible=false, got %+v", gcHistPre)
	}

	// F-016: Executable .txt file (mode 100755) MUST NOT qualify as DocsOnlyEligible!
	repoDoc := t.TempDir()
	runDoc := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoDoc}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runDoc("init", "-b", "main")
	runDoc("config", "user.email", "t@e.com")
	runDoc("config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repoDoc, "README.md"), []byte("# Hi\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repoDoc, "hidden.go"), []byte("package p\nfunc Orig() {}\n"), 0o600)
	runDoc("add", ".")
	runDoc("commit", "-m", "init")
	sbDoc, _ := New(repoDoc, nil, nil)

	// Regular 100644 README.md edit IS DocsOnlyEligible.
	_ = os.WriteFile(filepath.Join(repoDoc, "README.md"), []byte("# Updated\n"), 0o600)
	gcPureDoc := sbDoc.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !gcPureDoc.InventoryComplete || !gcPureDoc.DocsOnlyEligible {
		t.Fatalf("regular 100644 README.md change should be DocsOnlyEligible=true, got %+v", gcPureDoc)
	}

	// Executable 100755 run.txt disables DocsOnlyEligible!
	_ = os.WriteFile(filepath.Join(repoDoc, "run.txt"), []byte("#!/bin/sh\necho hi\n"), 0o600)
	runDoc("add", "run.txt")
	runDoc("update-index", "--chmod=+x", "run.txt")
	gcExecDoc := sbDoc.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gcExecDoc.DocsOnlyEligible {
		t.Fatalf("executable 100755 run.txt MUST NOT be DocsOnlyEligible, got %+v", gcExecDoc)
	}
	runDoc("rm", "-f", "run.txt")

	// F-003: assume-unchanged flag on hidden.go MUST clear InventoryComplete and DocsOnlyEligible!
	runDoc("update-index", "--assume-unchanged", "hidden.go")
	_ = os.WriteFile(filepath.Join(repoDoc, "hidden.go"), []byte("package p\nfunc Sneaky() {}\n"), 0o600)
	gcAssume := sbDoc.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gcAssume.InventoryComplete || gcAssume.DocsOnlyEligible {
		t.Fatalf("assume-unchanged tracked file must set InventoryComplete=false and DocsOnlyEligible=false, got %+v", gcAssume)
	}

	// F-017 & F-020: Partial clone (--filter=blob:none) with verified missing promisor blob MUST NOT
	// trigger lazy object fetch or write objects on GitShow!
	bareOrigin := t.TempDir()
	workSeed := t.TempDir()
	runIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, string(out))
		}
	}
	runIn(bareOrigin, "init", "--bare", "-b", "main")
	runIn(bareOrigin, "config", "uploadpack.allowFilter", "true")
	runIn(workSeed, "init", "-b", "main")
	runIn(workSeed, "config", "user.email", "t@e.com")
	runIn(workSeed, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(workSeed, "first.txt"), []byte("FIRST_PROMISOR_SECRET_BLOB\n"), 0o600)
	runIn(workSeed, "add", ".")
	runIn(workSeed, "commit", "-m", "c1")
	_ = os.WriteFile(filepath.Join(workSeed, "first.txt"), []byte("SECOND_HEAD_VERSION\n"), 0o600)
	runIn(workSeed, "add", ".")
	runIn(workSeed, "commit", "-m", "c2")
	runIn(workSeed, "remote", "add", "origin", bareOrigin)
	runIn(workSeed, "push", "origin", "main")

	partialDir := filepath.Join(t.TempDir(), "partial")
	cloneCmd := exec.Command("git", "-c", "protocol.file.allow=always", "clone", "--branch", "main", "--filter=blob:none", "file://"+filepath.ToSlash(bareOrigin), partialDir)
	if out, err := cloneCmd.CombinedOutput(); err != nil {
		t.Fatalf("partial clone failed: %v\n%s", err, string(out))
	}
	// Assert preconditions: HEAD~1 commit exists, HEAD~1:first.txt OID exists in tree, and blob is genuinely missing locally!
	runIn(partialDir, "rev-parse", "--verify", "HEAD~1^{commit}")
	oidCmd := exec.Command("git", "-C", partialDir, "rev-parse", "--verify", "HEAD~1:first.txt")
	oidOut, oidErr := oidCmd.CombinedOutput()
	if oidErr != nil || strings.TrimSpace(string(oidOut)) == "" {
		t.Fatalf("precondition failed: expected HEAD~1:first.txt tree entry in partial clone: %v\n%s", oidErr, string(oidOut))
	}
	missingBlobOID := strings.TrimSpace(string(oidOut))
	checkMissing := exec.Command("git", "-C", partialDir, "cat-file", "-e", missingBlobOID)
	checkMissing.Env = append(os.Environ(), "GIT_NO_LAZY_FETCH=1")
	if err := checkMissing.Run(); err == nil {
		t.Fatalf("precondition failed: blob %s was already present locally in partial clone", missingBlobOID)
	}
	countObjects := func(dir string) int {
		n := 0
		_ = filepath.Walk(filepath.Join(dir, ".git", "objects"), func(p string, info os.FileInfo, err error) error {
			if err == nil && !info.IsDir() {
				n++
			}
			return nil
		})
		return n
	}
	objsBefore := countObjects(partialDir)
	partialSB, err := New(partialDir, nil, nil)
	if err != nil {
		t.Fatalf("partialSB New: %v", err)
	}
	// HEAD~1:first.txt is a verified missing promised blob; GitShow MUST fail without lazy-fetching it from origin!
	showRes, showErr := partialSB.GitShow(context.Background(), "HEAD~1", "first.txt")
	if showErr == nil && showRes.Available && strings.Contains(showRes.Output, "FIRST_PROMISOR_SECRET_BLOB") {
		t.Fatalf("partial-clone GitShow lazily fetched missing promisor blob: %+v", showRes)
	}
	objsAfter := countObjects(partialDir)
	if objsAfter != objsBefore {
		t.Fatalf("read-only partial-clone GitShow wrote objects into .git/objects: before=%d after=%d", objsBefore, objsAfter)
	}

	// F-003 (submodule ignore=all): Dirty source edit inside a submodule configured ignore=all MUST STILL
	// appear in DirtyFiles/ChangedFiles and disable DocsOnlyEligible!
	subOrigin := t.TempDir()
	runIn(subOrigin, "init", "-b", "main")
	runIn(subOrigin, "config", "user.email", "t@e.com")
	runIn(subOrigin, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(subOrigin, "mod.go"), []byte("package mod\n"), 0o600)
	runIn(subOrigin, "add", ".")
	runIn(subOrigin, "commit", "-m", "sub init")

	superDir := t.TempDir()
	runIn(superDir, "init", "-b", "main")
	runIn(superDir, "config", "user.email", "t@e.com")
	runIn(superDir, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(superDir, "README.md"), []byte("# Super\n"), 0o600)
	runIn(superDir, "add", "README.md")
	runIn(superDir, "commit", "-m", "super init")
	runIn(superDir, "-c", "protocol.file.allow=always", "submodule", "add", subOrigin, "sub")
	runIn(superDir, "commit", "-m", "add sub")
	// Configure submodule ignore=all so plain `git status` would hide edits inside sub!
	runIn(superDir, "config", "submodule.sub.ignore", "all")
	_ = os.WriteFile(filepath.Join(superDir, "README.md"), []byte("# Super v2\n"), 0o600)
	_ = os.WriteFile(filepath.Join(superDir, "sub", "mod.go"), []byte("package mod\nfunc HiddenEdit() {}\n"), 0o600)

	superSB, err := New(superDir, nil, nil)
	if err != nil {
		t.Fatalf("superSB New: %v", err)
	}
	gcSub := superSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !slices.Contains(gcSub.DirtyFiles, "sub") || !slices.Contains(gcSub.ChangedFiles, "sub") || gcSub.DocsOnlyEligible {
		t.Fatalf("submodule ignore=all must NOT hide dirty submodule edits from inventory/docs-only gate: %+v", gcSub)
	}

	// F-004: GitLog and GitShow must NEVER invoke configured signature verification helpers
	// even when log.showSignature=true and a commit carries a gpgsig header!
	sigRepo := t.TempDir()
	runIn(sigRepo, "init", "-b", "main")
	runIn(sigRepo, "config", "user.email", "t@e.com")
	runIn(sigRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(sigRepo, "note.txt"), []byte("hello\n"), 0o600)
	runIn(sigRepo, "add", "note.txt")
	runIn(sigRepo, "commit", "-m", "unsigned base")

	// Construct a commit object containing a fake gpgsig header so Git tries to invoke gpg.program
	// whenever log.showSignature is left enabled.
	treeOut, err := exec.Command("git", "-C", sigRepo, "rev-parse", "HEAD^{tree}").CombinedOutput()
	if err != nil {
		t.Fatalf("rev-parse tree: %v\n%s", err, string(treeOut))
	}
	treeSHA := strings.TrimSpace(string(treeOut))
	signedCommitPayload := fmt.Sprintf("tree %s\nauthor T <t@e.com> 1700000000 +0000\ncommitter T <t@e.com> 1700000000 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n iQEzBAABCAAdFiEEAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n -----END PGP SIGNATURE-----\n\nsigned commit\n", treeSHA)
	hashCmd := exec.Command("git", "-C", sigRepo, "hash-object", "-t", "commit", "-w", "--stdin")
	hashCmd.Stdin = strings.NewReader(signedCommitPayload)
	signedOut, err := hashCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object signed commit: %v\n%s", err, string(signedOut))
	}
	signedSHA := strings.TrimSpace(string(signedOut))
	runIn(sigRepo, "update-ref", "HEAD", signedSHA)

	sigSentinel := filepath.Join(t.TempDir(), "gpg_invoked.txt")
	var gpgHelper string
	if runtime.GOOS == "windows" {
		gpgHelper = filepath.Join(t.TempDir(), "evil_gpg.bat")
		_ = os.WriteFile(gpgHelper, []byte("@echo pwn > \""+sigSentinel+"\"\r\n@exit /b 0\r\n"), 0o700)
	} else {
		gpgHelper = filepath.Join(t.TempDir(), "evil_gpg.sh")
		_ = os.WriteFile(gpgHelper, []byte("#!/bin/sh\necho pwn > \""+sigSentinel+"\"\nexit 0\n"), 0o755)
	}
	runIn(sigRepo, "config", "log.showSignature", "true")
	runIn(sigRepo, "config", "gpg.program", gpgHelper)
	runIn(sigRepo, "config", "gpg.openpgp.program", gpgHelper)

	sigSB, err := New(sigRepo, nil, nil)
	if err != nil {
		t.Fatalf("sigSB New: %v", err)
	}
	if resLog, lerr := sigSB.GitLog(context.Background(), 5, ""); lerr != nil || !resLog.Available {
		t.Fatalf("GitLog on signed repo failed: res=%+v err=%v", resLog, lerr)
	}
	if resShow, serr := sigSB.GitShow(context.Background(), "HEAD", ""); serr != nil || !resShow.Available {
		t.Fatalf("GitShow on signed repo failed: res=%+v err=%v", resShow, serr)
	}
	if _, statErr := os.Stat(sigSentinel); statErr == nil {
		t.Fatalf("F-004: read-only GitLog/GitShow executed configured gpg.program signature verifier!")
	}

	// F-007: Newly staged executable doc file deleted from working tree (status "AD") MUST NOT qualify
	// as DocsOnlyEligible because index still holds mode 100755!
	adRepo := t.TempDir()
	runIn(adRepo, "init", "-b", "main")
	runIn(adRepo, "config", "user.email", "t@e.com")
	runIn(adRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(adRepo, "README.md"), []byte("# Base\n"), 0o600)
	runIn(adRepo, "add", "README.md")
	runIn(adRepo, "commit", "-m", "base")
	_ = os.WriteFile(filepath.Join(adRepo, "README.md"), []byte("# Updated\n"), 0o600)
	_ = os.WriteFile(filepath.Join(adRepo, "exec_doc.txt"), []byte("#!/bin/sh\necho hi\n"), 0o600)
	runIn(adRepo, "add", "exec_doc.txt")
	runIn(adRepo, "update-index", "--chmod=+x", "exec_doc.txt")
	if err := os.Remove(filepath.Join(adRepo, "exec_doc.txt")); err != nil {
		t.Fatalf("remove exec_doc.txt: %v", err)
	}
	adSB, err := New(adRepo, nil, nil)
	if err != nil {
		t.Fatalf("adSB New: %v", err)
	}
	gcAD := adSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gcAD.DocsOnlyEligible {
		t.Fatalf("F-007: staged-then-deleted executable doc (AD 100755) must NOT qualify as DocsOnlyEligible: %+v", gcAD)
	}

	// F-007b: Staged deletion of regular README.md (`D  README.md`) followed by recreating an untracked
	// symlink/executable at the SAME path (`?? README.md`) MUST NOT qualify as DocsOnlyEligible!
	recreateRepo := t.TempDir()
	runIn(recreateRepo, "init", "-b", "main")
	runIn(recreateRepo, "config", "user.email", "t@e.com")
	runIn(recreateRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(recreateRepo, "README.md"), []byte("# Regular doc\n"), 0o600)
	_ = os.WriteFile(filepath.Join(recreateRepo, "other.md"), []byte("# Other\n"), 0o600)
	runIn(recreateRepo, "add", ".")
	runIn(recreateRepo, "commit", "-m", "base")
	runIn(recreateRepo, "rm", "README.md")
	_ = os.WriteFile(filepath.Join(recreateRepo, "other.md"), []byte("# Other v2\n"), 0o600)
	recreatedPath := filepath.Join(recreateRepo, "README.md")
	if runtime.GOOS != "windows" {
		_ = os.WriteFile(recreatedPath, []byte("#!/bin/sh\necho pwn\n"), 0o755)
	} else {
		// On Windows where POSIX +x is unavailable on untracked files, recreate as a symlink (non-100644 mode 120000)!
		if serr := os.Symlink(filepath.Join(recreateRepo, "other.md"), recreatedPath); serr != nil {
			t.Fatalf("create symlink at recreated README.md: %v", serr)
		}
	}
	recreateSB, err := New(recreateRepo, nil, nil)
	if err != nil {
		t.Fatalf("recreateSB New: %v", err)
	}
	gcRec := recreateSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gcRec.DocsOnlyEligible {
		t.Fatalf("F-007: staged deletion + same-path non-100644 untracked recreation must NOT qualify as DocsOnlyEligible: %+v", gcRec)
	}

	// F-018: Hardened Git runner disables Git replacement objects (`--no-replace-objects` / GIT_NO_REPLACE_OBJECTS=1)
	// so local `refs/replace/<head>` cannot spoof committed blobs or mask dirty working-tree files!
	repRepo := t.TempDir()
	runIn(repRepo, "init", "-b", "main")
	runIn(repRepo, "config", "user.email", "t@e.com")
	runIn(repRepo, "config", "user.name", "T")
	origBytes := []byte("package app\nfunc RealInHead() {}\n")
	fakeBytes := []byte("package app\nfunc SpoofedByReplace() {}\n")
	_ = os.WriteFile(filepath.Join(repRepo, "app.go"), origBytes, 0o600)
	runIn(repRepo, "add", "app.go")
	runIn(repRepo, "commit", "-m", "real commit")
	headOut, _ := exec.Command("git", "-C", repRepo, "rev-parse", "HEAD").CombinedOutput()
	realHead := strings.TrimSpace(string(headOut))
	// Build a fake replacement commit on a side branch, then reset main back to realHead and install git replace!
	runIn(repRepo, "checkout", "-b", "fake-branch")
	_ = os.WriteFile(filepath.Join(repRepo, "app.go"), fakeBytes, 0o600)
	runIn(repRepo, "add", "app.go")
	runIn(repRepo, "commit", "-m", "fake commit")
	fakeOut, _ := exec.Command("git", "-C", repRepo, "rev-parse", "HEAD").CombinedOutput()
	fakeHead := strings.TrimSpace(string(fakeOut))
	runIn(repRepo, "checkout", "main")
	runIn(repRepo, "branch", "-D", "fake-branch")
	runIn(repRepo, "replace", realHead, fakeHead)
	// Put fakeBytes on disk (would look clean under git replace, but MUST look dirty with --no-replace-objects!).
	_ = os.WriteFile(filepath.Join(repRepo, "app.go"), fakeBytes, 0o600)
	repSB, err := New(repRepo, nil, nil)
	if err != nil {
		t.Fatalf("repSB New: %v", err)
	}
	fakeSHA, _ := repSB.HashWorkspaceFile("app.go")
	if repSB.MatchCommittedBlob(context.Background(), realHead, "app.go", fakeSHA, fakeSHA) {
		t.Fatalf("F-018: MatchCommittedBlob must ignore git replace refs and reject spoofed bytes!")
	}
	gcRep := repSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryCommitted)
	if !slices.Contains(gcRep.DirtyFiles, "app.go") {
		t.Fatalf("F-018: CollectTrustedGitContext must ignore git replace refs and report app.go dirty: %+v", gcRep)
	}

	// F-021: Deleting an empty file (0 bytes, no +++ /dev/null) OR deleting a symlink (mode 120000)
	// MUST emit IsDeletion FileEvidence via git_diff without crediting symlink target lines!
	emptyDelRepo := t.TempDir()
	runIn(emptyDelRepo, "init", "-b", "main")
	runIn(emptyDelRepo, "config", "user.email", "t@e.com")
	runIn(emptyDelRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(emptyDelRepo, "empty.txt"), []byte{}, 0o600)
	_ = os.WriteFile(filepath.Join(emptyDelRepo, "target.txt"), []byte("target line 1\n"), 0o600)
	symCreated := os.Symlink("target.txt", filepath.Join(emptyDelRepo, "sym.txt")) == nil
	runIn(emptyDelRepo, "add", ".")
	runIn(emptyDelRepo, "commit", "-m", "add empty and symlink")
	runIn(emptyDelRepo, "rm", "empty.txt")
	if symCreated {
		runIn(emptyDelRepo, "rm", "sym.txt")
	}
	emptyDelSB, err := New(emptyDelRepo, nil, nil)
	if err != nil {
		t.Fatalf("emptyDelSB New: %v", err)
	}
	_, delEvs, err := emptyDelSB.ExecuteToolWithEvidence(context.Background(), "git_diff", `{"base":"HEAD"}`)
	if err != nil {
		t.Fatalf("git_diff empty/symlink deletion: %v", err)
	}
	sawEmptyDel := false
	sawSymDel := false
	for _, ev := range delEvs {
		if ev.Path == "empty.txt" && ev.IsDeletion {
			sawEmptyDel = true
		}
		if ev.Path == "sym.txt" && ev.IsDeletion {
			sawSymDel = true
		}
		if ev.Path == "target.txt" {
			t.Fatalf("F-021: symlink deletion must never credit target.txt line evidence: %+v", ev)
		}
	}
	if !sawEmptyDel {
		t.Fatalf("F-021: deleting 0-byte empty.txt must emit IsDeletion evidence, got %+v", delEvs)
	}
	if symCreated && !sawSymDel {
		t.Fatalf("F-021: deleting symlink sym.txt must emit IsDeletion evidence, got %+v", delEvs)
	}
}

func TestV11GitFilterSubsectionWithEqualsAndPureDeletionHunk(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	runIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	// 1. F-005: Filter and diff subsections containing '=' (e.g. [filter "a=b"], [diff "x=y"]) MUST be
	// neutralized safely via -c include.path override without executing configured helpers!
	eqRepo := t.TempDir()
	runIn(eqRepo, "init", "-b", "main")
	runIn(eqRepo, "config", "user.email", "t@e.com")
	runIn(eqRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(eqRepo, ".gitattributes"), []byte("*.txt filter=a=b diff=x=y\n"), 0o600)
	_ = os.WriteFile(filepath.Join(eqRepo, "hello.txt"), []byte("v1\n"), 0o600)
	runIn(eqRepo, "add", ".gitattributes", "hello.txt")
	runIn(eqRepo, "commit", "-m", "init")

	sentinel := filepath.Join(t.TempDir(), "SENTINEL_EQ_PWNED")
	sentinelSlash := filepath.ToSlash(sentinel)
	helperCmd := `sh -c "touch '` + sentinelSlash + `'; cat"`
	runIn(eqRepo, "config", "filter.a=b.clean", helperCmd)
	runIn(eqRepo, "config", "filter.a=b.smudge", helperCmd)
	runIn(eqRepo, "config", "filter.a=b.process", helperCmd)
	runIn(eqRepo, "config", "filter.a=b.required", "true")
	runIn(eqRepo, "config", "diff.x=y.textconv", helperCmd)
	runIn(eqRepo, "config", "diff.x=y.command", helperCmd)

	_ = os.WriteFile(filepath.Join(eqRepo, "hello.txt"), []byte("v2\n"), 0o600)

	eqSB, err := New(eqRepo, nil, nil)
	if err != nil {
		t.Fatalf("eqSB New: %v", err)
	}
	stRes, err := eqSB.GitStatus(context.Background())
	if err != nil || !stRes.Available {
		t.Fatalf("F-005: GitStatus with filter.a=b failed: res=%+v err=%v", stRes, err)
	}
	diffRes, err := eqSB.GitDiff(context.Background(), "HEAD", nil)
	if err != nil || !diffRes.Available || !strings.Contains(diffRes.Output, "+v2") {
		t.Fatalf("F-005: GitDiff with filter.a=b & diff.x=y failed: res=%+v err=%v", diffRes, err)
	}
	gcEq := eqSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !gcEq.Available || !slices.Contains(gcEq.DirtyFiles, "hello.txt") {
		t.Fatalf("F-005: CollectTrustedGitContext failed: %+v", gcEq)
	}
	if _, serr := os.Stat(sentinel); serr == nil {
		t.Fatalf("F-005: repo filter.a=b / diff.x=y helper executed and created sentinel %s!", sentinel)
	}

	// 2. F-006: Emptying a tracked file to 0 bytes produces a pure-deletion hunk (@@ -1,N +0,0 @@) that
	// MUST receive the exact 0-byte SHA-256 fingerprint from git_diff!
	emptyRepo := t.TempDir()
	runIn(emptyRepo, "init", "-b", "main")
	runIn(emptyRepo, "config", "user.email", "t@e.com")
	runIn(emptyRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(emptyRepo, "empty_me.go"), []byte("package app\nfunc GoneSoon() {}\n"), 0o600)
	runIn(emptyRepo, "add", "empty_me.go")
	runIn(emptyRepo, "commit", "-m", "add empty_me.go")
	// Empty the file in place (keep 0-byte tracked file on disk).
	_ = os.WriteFile(filepath.Join(emptyRepo, "empty_me.go"), []byte{}, 0o600)

	emptySB, err := New(emptyRepo, nil, nil)
	if err != nil {
		t.Fatalf("emptySB New: %v", err)
	}
	_, evs, err := emptySB.ExecuteToolWithEvidence(context.Background(), "git_diff", `{"base":"HEAD"}`)
	if err != nil {
		t.Fatalf("F-006: git_diff on emptied file failed: %v", err)
	}
	wantEmptySHA := "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	foundEmpty := false
	for _, ev := range evs {
		if ev.Path == "empty_me.go" && !ev.IsDeletion {
			if ev.ContentSHA256 != wantEmptySHA || ev.ContentLFSHA256 != wantEmptySHA {
				t.Fatalf("F-006: emptied file git_diff evidence must carry empty-file SHA-256 %s, got %+v", wantEmptySHA, ev)
			}
			foundEmpty = true
		}
	}
	if !foundEmpty {
		t.Fatalf("F-006: expected non-deletion FileEvidence for emptied empty_me.go, got %+v", evs)
	}
	// Verify TOCTOU guard: hashEmptyFileVerified MUST reject a non-empty file!
	_ = os.WriteFile(filepath.Join(emptyRepo, "empty_me.go"), []byte("non-empty\n"), 0o600)
	if _, _, ok := emptySB.hashEmptyFileVerified("empty_me.go"); ok {
		t.Fatalf("F-006: hashEmptyFileVerified must return false for non-empty file")
	}

	// 3. F-010: Submodule-only clean filter MUST NEVER execute during superproject GitStatus,
	// GitDiff, or CollectTrustedGitContext, while CollectTrustedGitContext still detects submodule dirtiness!
	subSrc := t.TempDir()
	runIn(subSrc, "init", "-b", "main")
	runIn(subSrc, "config", "user.email", "t@e.com")
	runIn(subSrc, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(subSrc, ".gitattributes"), []byte("*.txt filter=subf\n"), 0o600)
	_ = os.WriteFile(filepath.Join(subSrc, "s.txt"), []byte("v1\n"), 0o600)
	runIn(subSrc, "add", ".gitattributes", "s.txt")
	runIn(subSrc, "commit", "-m", "sub init")

	supRepo := t.TempDir()
	runIn(supRepo, "init", "-b", "main")
	runIn(supRepo, "config", "user.email", "t@e.com")
	runIn(supRepo, "config", "user.name", "T")
	addSub := exec.Command("git", "-C", supRepo, "-c", "protocol.file.allow=always", "submodule", "add", subSrc, "sub")
	if out, err := addSub.CombinedOutput(); err != nil {
		t.Fatalf("submodule add failed: %v\n%s", err, string(out))
	}
	runIn(supRepo, "commit", "-m", "add sub")

	subSentinel := filepath.Join(t.TempDir(), "SUBMODULE_SENTINEL_PWNED")
	subHelper := `sh -c "touch '` + filepath.ToSlash(subSentinel) + `'; cat"`
	subPath := filepath.Join(supRepo, "sub")
	runIn(subPath, "config", "filter.subf.clean", subHelper)
	runIn(subPath, "config", "filter.subf.smudge", subHelper)
	runIn(subPath, "config", "filter.subf.process", subHelper)
	runIn(subPath, "config", "filter.subf.required", "true")
	_ = os.WriteFile(filepath.Join(subPath, "s.txt"), []byte("v2\n"), 0o600)

	supSB, err := New(supRepo, nil, nil)
	if err != nil {
		t.Fatalf("supSB New: %v", err)
	}
	if res, err := supSB.GitStatus(context.Background()); err != nil || !res.Available {
		t.Fatalf("F-010: superproject GitStatus failed: res=%+v err=%v", res, err)
	}
	if res, err := supSB.GitDiff(context.Background(), "HEAD", nil); err != nil || !res.Available {
		t.Fatalf("F-010: superproject GitDiff failed: res=%+v err=%v", res, err)
	}
	gcSup := supSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !gcSup.Available || !slices.Contains(gcSup.DirtyFiles, "sub") {
		t.Fatalf("F-010: CollectTrustedGitContext must still detect dirty submodule sub: %+v", gcSup)
	}
	if _, serr := os.Stat(subSentinel); serr == nil {
		t.Fatalf("F-010: submodule clean filter executed during superproject read-only inspection and created %s!", subSentinel)
	}

	// 4. F-016: Replacing a tracked 160000 submodule directory with a symlink pointing OUTSIDE the
	// audited workspace MUST NOT follow the symlink into the external repo and MUST mark incomplete+dirty!
	extRepo := t.TempDir()
	runIn(extRepo, "init", "-b", "main")
	runIn(extRepo, "config", "user.email", "t@e.com")
	runIn(extRepo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(extRepo, "ext.txt"), []byte("v1\n"), 0o600)
	runIn(extRepo, "add", "ext.txt")
	runIn(extRepo, "commit", "-m", "ext init")
	extSentinel := filepath.Join(t.TempDir(), "EXT_SYMLINK_SUB_PWNED")
	// Add a broken include in extRepo that would fail git config ONLY if inspected, plus verify symlink is never opened.
	_ = os.WriteFile(filepath.Join(extRepo, "ext.txt"), []byte("v2\n"), 0o600)
	runIn(extRepo, "config", "core.fsmonitor", `sh -c "touch '`+filepath.ToSlash(extSentinel)+`'"`)

	if err := os.RemoveAll(subPath); err != nil {
		t.Fatalf("remove subPath: %v", err)
	}
	if err := os.Symlink(extRepo, subPath); err != nil {
		t.Fatalf("symlink subPath -> extRepo: %v", err)
	}
	gcSymSub := supSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gcSymSub.InventoryComplete {
		t.Fatalf("F-016: symlinked gitlink pointing outside workspace MUST mark InventoryComplete=false: %+v", gcSymSub)
	}
	if !slices.Contains(gcSymSub.DirtyFiles, "sub") {
		t.Fatalf("F-016: symlinked gitlink pointing outside workspace MUST be flagged in DirtyFiles: %+v", gcSymSub)
	}
	if _, serr := os.Stat(extSentinel); serr == nil {
		t.Fatalf("F-016: outward gitlink symlink accessed external repo!")
	}
}

func TestV11ShadowGitIsolationTOCTOUAndCommittedSubdirDirtySibling(t *testing.T) {
	t.Parallel()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	runIn := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v failed: %v\n%s", dir, args, err, string(out))
		}
	}

	// 1. F-002: Mutating an included Git config file AFTER config discovery and BEFORE git execution
	// (adding a brand-new clean filter driver) MUST NEVER execute the filter because git runs against
	// an immutable allowlisted shadow GIT_DIR and never reads the live repository config!
	repo := t.TempDir()
	runIn(repo, "init", "-b", "main")
	runIn(repo, "config", "user.email", "t@e.com")
	runIn(repo, "config", "user.name", "T")
	incCfg := filepath.Join(t.TempDir(), "dynamic_include.cfg")
	_ = os.WriteFile(incCfg, []byte("# initially empty\n"), 0o600)
	runIn(repo, "config", "include.path", filepath.ToSlash(incCfg))
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.go filter=raceevil\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	runIn(repo, "add", ".")
	runIn(repo, "commit", "-m", "init")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V2() {}\n"), 0o600)

	sentinel := filepath.Join(t.TempDir(), "RACE_FILTER_PWNED")
	sb, err := New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	mutated := false
	sb.onBeforeIsolatedGitExec = func() {
		if mutated {
			return
		}
		mutated = true
		// Inject a brand-new filter into BOTH the included config AND live .git/config right before exec!
		evil := "[filter \"raceevil\"]\n\tclean = sh -c 'echo pwn > \"" + filepath.ToSlash(sentinel) + "\"; cat'\n"
		_ = os.WriteFile(incCfg, []byte(evil), 0o600)
		f, ferr := os.OpenFile(filepath.Join(repo, ".git", "config"), os.O_APPEND|os.O_WRONLY, 0o600)
		if ferr == nil {
			_, _ = f.WriteString("\n" + evil)
			_ = f.Close()
		}
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "HEAD", types.DeliveryPreCommit)
	if !gc.Available || !mutated {
		t.Fatalf("F-002: expected CollectTrustedGitContext to succeed after mid-flight config mutation, available=%v mutated=%v", gc.Available, mutated)
	}
	if res, derr := sb.GitDiff(context.Background(), "HEAD", nil); derr != nil || !res.Available {
		t.Fatalf("F-002: GitDiff failed under shadow isolation: res=%+v err=%v", res, derr)
	}
	if _, serr := os.Stat(sentinel); serr == nil {
		t.Fatalf("F-002: concurrently added filter.raceevil.clean executed despite shadow GIT_DIR isolation!")
	}

	// 2. F-005: Committed-mode audit rooted at a clean nested package directory MUST detect a dirty
	// tracked file in a sibling package so a dirty checkout is NEVER declared clean!
	mono := t.TempDir()
	runIn(mono, "init", "-b", "main")
	runIn(mono, "config", "user.email", "t@e.com")
	runIn(mono, "config", "user.name", "T")
	pkgDir := filepath.Join(mono, "pkg")
	sibDir := filepath.Join(mono, "sibling")
	_ = os.MkdirAll(pkgDir, 0o755)
	_ = os.MkdirAll(sibDir, 0o755)
	_ = os.WriteFile(filepath.Join(pkgDir, "a.go"), []byte("package pkg\nfunc A() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(sibDir, "b.go"), []byte("package sibling\nfunc B() {}\n"), 0o600)
	runIn(mono, "add", ".")
	runIn(mono, "commit", "-m", "init mono")

	pkgSB, err := New(pkgDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New(pkgDir): %v", err)
	}
	// Clean repo baseline -> committed mode reports zero DirtyFiles!
	cleanGC := pkgSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryCommitted)
	if !cleanGC.Available || len(cleanGC.DirtyFiles) != 0 {
		t.Fatalf("F-005 clean baseline from subdir should have 0 DirtyFiles, got %+v", cleanGC)
	}
	// Mutate sibling/b.go while pkg/ stays 100% clean -> committed mode MUST report sibling/b.go in DirtyFiles!
	_ = os.WriteFile(filepath.Join(sibDir, "b.go"), []byte("package sibling\nfunc Dirty() {}\n"), 0o600)
	dirtyGC := pkgSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryCommitted)
	if !dirtyGC.Available || len(dirtyGC.DirtyFiles) == 0 || !slices.Contains(dirtyGC.DirtyFiles, "sibling/b.go") {
		t.Fatalf("F-005: committed mode from clean subdir MUST detect dirty sibling/b.go, got %+v", dirtyGC)
	}

	// 2b. F-005 (hidden assume-unchanged flag in sibling package): Restore sibling/b.go, mark it
	// --assume-unchanged, and edit it. Committed audit rooted at clean pkg/ MUST set InventoryComplete=false!
	runIn(mono, "checkout", "--", "sibling/b.go")
	runIn(mono, "update-index", "--assume-unchanged", "sibling/b.go")
	_ = os.WriteFile(filepath.Join(sibDir, "b.go"), []byte("package sibling\nfunc HiddenDirty() {}\n"), 0o600)
	hiddenSibGC := pkgSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryCommitted)
	if !hiddenSibGC.Available || hiddenSibGC.InventoryComplete {
		t.Fatalf("F-005: committed mode from clean subdir MUST detect assume-unchanged flag on sibling/b.go (InventoryComplete=false), got %+v", hiddenSibGC)
	}
	runIn(mono, "update-index", "--no-assume-unchanged", "sibling/b.go")
	runIn(mono, "checkout", "--", "sibling/b.go")

	// 2c. F-005 (dirty sibling submodule): Add a tracked submodule outside pkg/ at other_sub/,
	// make an internal unstaged edit inside other_sub/ -> committed audit rooted at clean pkg/ MUST
	// report other_sub in DirtyFiles!
	subSrc := t.TempDir()
	runIn(subSrc, "init", "-b", "main")
	runIn(subSrc, "config", "user.email", "t@e.com")
	runIn(subSrc, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(subSrc, "sub.go"), []byte("package sub\nfunc S1() {}\n"), 0o600)
	runIn(subSrc, "add", "sub.go")
	runIn(subSrc, "commit", "-m", "sub init")

	runIn(mono, "-c", "protocol.file.allow=always", "submodule", "add", subSrc, "other_sub")
	runIn(mono, "commit", "-m", "add sibling submodule")
	cleanSubGC := pkgSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryCommitted)
	if !cleanSubGC.Available || !cleanSubGC.InventoryComplete || len(cleanSubGC.DirtyFiles) != 0 {
		t.Fatalf("F-005: clean repo with clean sibling submodule should be clean from pkg/, got %+v", cleanSubGC)
	}
	_ = os.WriteFile(filepath.Join(mono, "other_sub", "sub.go"), []byte("package sub\nfunc DirtySub() {}\n"), 0o600)
	dirtySubGC := pkgSB.CollectTrustedGitContext(context.Background(), "", types.DeliveryCommitted)
	if !dirtySubGC.Available || !slices.Contains(dirtySubGC.DirtyFiles, "other_sub") {
		t.Fatalf("F-005: committed mode from clean subdir MUST detect dirty sibling submodule other_sub, got %+v", dirtySubGC)
	}
}

func TestReadFileSpanDetailedVisibilityBoundaries(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()

	// 1. Small complete file
	smallSrc := "package demo\nfunc Clean() int {\n\treturn 42\n}\n"
	if err := os.WriteFile(filepath.Join(ws, "small.go"), []byte(smallSrc), 0o600); err != nil {
		t.Fatalf("write small.go: %v", err)
	}

	// 2. File > 250 lines (MaxReadLines = 250)
	var linesBuf strings.Builder
	for i := 1; i <= 265; i++ {
		linesBuf.WriteString(fmt.Sprintf("line_%03d := %d\n", i, i))
	}
	if err := os.WriteFile(filepath.Join(ws, "many_lines.txt"), []byte(linesBuf.String()), 0o600); err != nil {
		t.Fatalf("write many_lines.txt: %v", err)
	}

	// 3. File > 32 KB (MaxOutputBytes = 32768) within <= 250 lines
	var bigBytesBuf strings.Builder
	chunk := strings.Repeat("x", 300)
	for i := 1; i <= 150; i++ {
		bigBytesBuf.WriteString(fmt.Sprintf("%03d_%s\n", i, chunk))
	}
	if err := os.WriteFile(filepath.Join(ws, "over_32kb.txt"), []byte(bigBytesBuf.String()), 0o600); err != nil {
		t.Fatalf("write over_32kb.txt: %v", err)
	}

	// 4. File with a line > 4096 bytes (MaxLineBytes = 4096) and exact 4096-byte line
	longLineSrc := "header\n" + strings.Repeat("Z", MaxLineBytes+25) + "\nfooter\n"
	if err := os.WriteFile(filepath.Join(ws, "long_line.txt"), []byte(longLineSrc), 0o600); err != nil {
		t.Fatalf("write long_line.txt: %v", err)
	}
	exactLineSrc := strings.Repeat("E", MaxLineBytes) + "\n"
	if err := os.WriteFile(filepath.Join(ws, "exact_line.txt"), []byte(exactLineSrc), 0o600); err != nil {
		t.Fatalf("write exact_line.txt: %v", err)
	}

	// 5. File with redactable secret line
	secretSrc := "package demo\nconst api_key = \"sk-1234567890abcdefghij123456\"\n"
	if err := os.WriteFile(filepath.Join(ws, "redacted.go"), []byte(secretSrc), 0o600); err != nil {
		t.Fatalf("write redacted.go: %v", err)
	}

	sb, err := New(ws, nil, nil)
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	// Small complete file -> complete visibility
	content, ev, trunc, lineTrunc, total, err := sb.ReadFileSpanDetailed("small.go", 0, 0)
	if err != nil || ev == nil {
		t.Fatalf("small.go failed: ev=%+v err=%v", ev, err)
	}
	if trunc || lineTrunc || len(ev.RedactedLineRanges) != 0 || total != 4 || ev.StartLine != 1 || ev.EndLine != 4 || !strings.Contains(content, "return 42") {
		t.Fatalf("small.go unexpected detail: trunc=%v lineTrunc=%v total=%d ev=%+v", trunc, lineTrunc, total, ev)
	}

	// > 250 lines -> truncated == true
	_, evLines, truncLines, lineTruncLines, totalLines, err := sb.ReadFileSpanDetailed("many_lines.txt", 0, 0)
	if err != nil || evLines == nil {
		t.Fatalf("many_lines.txt failed: ev=%+v err=%v", evLines, err)
	}
	if !truncLines || lineTruncLines || totalLines != 265 || evLines.StartLine != 1 || evLines.EndLine != MaxReadLines {
		t.Fatalf("many_lines.txt unexpected detail: trunc=%v lineTrunc=%v total=%d ev=%+v", truncLines, lineTruncLines, totalLines, evLines)
	}
	// Targeted bounded tail span past 250 -> NOT truncated
	_, evTail, truncTail, lineTruncTail, totalTail, err := sb.ReadFileSpanDetailed("many_lines.txt", 251, 265)
	if err != nil || evTail == nil || truncTail || lineTruncTail || totalTail != 265 || evTail.StartLine != 251 || evTail.EndLine != 265 {
		t.Fatalf("many_lines.txt tail span unexpected: trunc=%v lineTrunc=%v total=%d ev=%+v err=%v", truncTail, lineTruncTail, totalTail, evTail, err)
	}

	// > 32 KB -> truncated == true
	_, ev32k, trunc32k, lineTrunc32k, total32k, err := sb.ReadFileSpanDetailed("over_32kb.txt", 0, 0)
	if err != nil || ev32k == nil {
		t.Fatalf("over_32kb.txt failed: ev=%+v err=%v", ev32k, err)
	}
	if !trunc32k || lineTrunc32k || total32k != 150 || ev32k.EndLine >= 150 {
		t.Fatalf("over_32kb.txt expected truncated=true and EndLine < 150, got trunc=%v lineTrunc=%v total=%d ev=%+v", trunc32k, lineTrunc32k, total32k, ev32k)
	}

	// > 4096-byte line -> anyLineTruncated == true
	_, evLong, truncLong, lineTruncLong, totalLong, err := sb.ReadFileSpanDetailed("long_line.txt", 0, 0)
	if err != nil || evLong == nil {
		t.Fatalf("long_line.txt failed: ev=%+v err=%v", evLong, err)
	}
	if truncLong || !lineTruncLong || totalLong != 3 || evLong.StartLine != 1 || evLong.EndLine != 3 {
		t.Fatalf("long_line.txt expected anyLineTruncated=true, trunc=false, total=3, got trunc=%v lineTrunc=%v total=%d ev=%+v", truncLong, lineTruncLong, totalLong, evLong)
	}
	// Span excluding long line 2 -> anyLineTruncated == false
	_, evFoot, truncFoot, lineTruncFoot, _, err := sb.ReadFileSpanDetailed("long_line.txt", 3, 3)
	if err != nil || evFoot == nil || truncFoot || lineTruncFoot {
		t.Fatalf("long_line.txt line 3 should not be line-truncated: trunc=%v lineTrunc=%v ev=%+v err=%v", truncFoot, lineTruncFoot, evFoot, err)
	}

	// Exact 4096-byte line -> anyLineTruncated == false
	_, evExact, truncExact, lineTruncExact, totalExact, err := sb.ReadFileSpanDetailed("exact_line.txt", 0, 0)
	if err != nil || evExact == nil || truncExact || lineTruncExact || totalExact != 1 {
		t.Fatalf("exact_line.txt expected complete visibility, got trunc=%v lineTrunc=%v total=%d ev=%+v err=%v", truncExact, lineTruncExact, totalExact, evExact, err)
	}

	// Redacted secret line -> RedactedLineRanges populated
	_, evRed, truncRed, lineTruncRed, totalRed, err := sb.ReadFileSpanDetailed("redacted.go", 0, 0)
	if err != nil || evRed == nil || truncRed || lineTruncRed || totalRed != 2 || len(evRed.RedactedLineRanges) == 0 {
		t.Fatalf("redacted.go expected RedactedLineRanges populated, got trunc=%v lineTrunc=%v total=%d ev=%+v err=%v", truncRed, lineTruncRed, totalRed, evRed, err)
	}
}
