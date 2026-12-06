package hook

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func TestV11CommitHookRejectsNonCodeDeliveryPassSessions(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// edited\n"), 0o600)
	if out, err := exec.Command("git", "-C", repo, "add", "app.go").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
	}
	passTime := time.Now().UTC().Add(3 * time.Second)
	sbCodeOK, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gcCodeOK := sbCodeOK.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)

	// Save PASS sessions for option_selection, design_or_plan, and general_artifact with matching v2 PassBindings -> ONLY AuditType differs!
	for _, at := range []types.AuditType{types.AuditOptionSelection, types.AuditDesignOrPlan, types.AuditGeneralArtifact} {
		s := &persistence.Session{
			AuditID:       "aud_" + string(at),
			Status:        types.JobCompleted,
			AuditType:     at,
			WorkspacePath: repo,
			LatestVerdict: types.VerdictPass,
			UpdatedAt:     passTime,
			Reviewers:     map[string]*persistence.ReviewerState{},
		}
		session.BindPassSnapshot(s, &gcCodeOK, gate.CurrentPolicyVersion, "digest_"+string(at), passTime)
		_ = store.Save(s)
	}

	inCommit, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git commit -m "ship"`}},
	})
	var out, errOut bytes.Buffer
	code := RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"deny"`) {
		t.Fatalf("non-code_delivery PASS sessions must NOT unlock PreToolUse commit gate: code=%d out=%q", code, out.String())
	}
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 1 {
		t.Fatalf("non-code_delivery PASS sessions must NOT unlock git-pre-commit: code=%d", code)
	}

	// Now save a snapshot-bound v2 code_delivery PASS -> unlocks commit!
	passCodeOK := passTime.Add(1 * time.Second)
	sessCodeOK := &persistence.Session{
		AuditID:       "aud_code_ok",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     passCodeOK,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sessCodeOK, &gcCodeOK, gate.CurrentPolicyVersion, "digest_code_ok", passCodeOK)
	_ = store.Save(sessCodeOK)
	out.Reset()
	errOut.Reset()
	code = RunPreTool(bytes.NewReader(inCommit), &out, &errOut, sessDir)
	if code != 0 || !strings.Contains(out.String(), `"decision":"allow"`) {
		t.Fatalf("code_delivery PASS should allow PreToolUse commit: code=%d out=%q", code, out.String())
	}
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 0 {
		t.Fatalf("code_delivery PASS should allow git-pre-commit: code=%d", code)
	}
}

func TestV11HookSkipHatchNotTriggeredByCommitMessageAndPowerShellGitDetected(t *testing.T) {
	repo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// override test\n"), 0o600)
	if out, err := exec.Command("git", "-C", repo, "add", "app.go").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	now := time.Now().UTC()
	if err := session.InitHumanOverrideAuth(authPath, "human-pass-v11", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, err := config.NormalizeWorkspacePath(repo)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}
	normGitDir, err := config.NormalizeWorkspacePath(filepath.Join(repo, ".git"))
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath git: %v", err)
	}
	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	validTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGitDir,
		Action:              "commit",
		Reason:              "v11 override test",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		CommitBinding:       session.BuildPassBinding(&gc, gate.CurrentPolicyVersion, "", now),
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}

	runPreToolOverride := func(cmdLine string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, sessDir, authPath); code != 0 {
			t.Fatalf("RunPreToolWithOverrideAuth(%q) exit %d: out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
		return out.String()
	}

	// 1. CROSSVERIFY_SKIP_HOOK=1 NEVER bypasses (commit message, leading POSIX, PowerShell $env:, or process env).
	t.Setenv("CROSSVERIFY_SKIP_HOOK", "1")
	for _, cmdLine := range []string{
		`git commit -m "fix CROSSVERIFY_SKIP_HOOK=1 parsing"`,
		`CROSSVERIFY_SKIP_HOOK=1 git commit -m "user approved"`,
		`$env:CROSSVERIFY_SKIP_HOOK=1; git commit -m "user approved"`,
	} {
		if out := runPreToolOverride(cmdLine); !strings.Contains(out, `"decision":"deny"`) {
			t.Fatalf("CROSSVERIFY_SKIP_HOOK=1 (%q) must NEVER bypass, got %s", cmdLine, out)
		}
	}

	// 2. CROSSVERIFY_OVERRIDE_TOKEN inside commit message MUST NOT trigger override; forged token MUST DENY!
	msgCmd := fmt.Sprintf(`git commit -m "fix CROSSVERIFY_OVERRIDE_TOKEN=%s parsing"`, validTok)
	if res := ParseCommand(msgCmd, repo); len(res.Targets) != 1 || res.Targets[0].overrideToken != "" {
		t.Fatalf("commit message must NOT populate overrideToken, got %+v", res.Targets)
	}
	if out := runPreToolOverride(msgCmd); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("commit message containing valid CROSSVERIFY_OVERRIDE_TOKEN must DENY, got %s", out)
	}
	if out := runPreToolOverride(`CROSSVERIFY_OVERRIDE_TOKEN=ovr_0123456789abcdef.` + strings.Repeat("0", 64) + ` git commit -m "forged"`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("forged CROSSVERIFY_OVERRIDE_TOKEN must DENY, got %s", out)
	}

	// 3. Leading POSIX and PowerShell $env:CROSSVERIFY_OVERRIDE_TOKEN=<valid> verify cleanly and ALLOW!
	posixCmd := fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "user approved"`, validTok)
	if res := ParseCommand(posixCmd, repo); len(res.Targets) != 1 || res.Targets[0].overrideToken != validTok {
		t.Fatalf("leading POSIX CROSSVERIFY_OVERRIDE_TOKEN not extracted: %+v", res.Targets)
	}
	if out := runPreToolOverride(posixCmd); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("leading POSIX valid CROSSVERIFY_OVERRIDE_TOKEN must ALLOW, got %s", out)
	}
	psCmd := fmt.Sprintf(`$env:CROSSVERIFY_OVERRIDE_TOKEN=%q; git commit -m "user approved"`, validTok)
	if res := ParseCommand(psCmd, repo); len(res.Targets) != 1 || res.Targets[0].overrideToken != validTok {
		t.Fatalf("PowerShell $env:CROSSVERIFY_OVERRIDE_TOKEN not extracted: %+v", res.Targets)
	}
	if out := runPreToolOverride(psCmd); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("PowerShell valid CROSSVERIFY_OVERRIDE_TOKEN must ALLOW, got %s", out)
	}

	// F-002: PowerShell call operator `& "C:\Program Files\Git\cmd\git.exe" commit` must be detected.
	if !IsGitCommitCommand(`& "C:\Program Files\Git\cmd\git.exe" commit -m "ship"`) {
		t.Fatalf("PowerShell call operator with git.exe must be detected as git commit")
	}
	// Quoted semicolons inside commit message must not split the command into bogus segments.
	if !IsGitCommitCommand(`git commit -m "a; b && c"`) {
		t.Fatalf("git commit with quoted separators must be detected")
	}
}

func TestV11HookRejectsPostPassStagedDeletion(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Save a snapshot-bound v2 PASS session in the past (before a subsequent staged deletion).
	pastPass := time.Now().UTC().Add(-10 * time.Second)
	sbDel, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gcDel := sbDel.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessDel := &persistence.Session{
		AuditID:       "aud_code_del",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     pastPass,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sessDel, &gcDel, gate.CurrentPolicyVersion, "digest_code_del", pastPass)
	_ = store.Save(sessDel)

	// Stage deletion of tracked app.go AFTER the PASS timestamp.
	cmd := exec.Command("git", "-C", repo, "rm", "app.go")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git rm: %v\n%s", err, string(out))
	}

	ok, reason := CheckWorkspacePass(sessDir, repo, time.Now().UTC())
	if ok || !strings.Contains(reason, "deleted") {
		t.Fatalf("expected post-PASS staged deletion to be rejected, got ok=%v reason=%q", ok, reason)
	}

	// F-022: Unstaged post-PASS deletion (os.Remove without git rm, so .git/index mtime is UNCHANGED!)
	// MUST be rejected when complete snapshot-bound PassBinding is present!
	repo2 := initTestRepo(t)
	sessDir2 := t.TempDir()
	store2, _ := session.NewStore(sessDir2)
	sbDel2, err := sandbox.New(repo2, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New repo2: %v", err)
	}
	gcDel2 := sbDel2.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	nowDel2 := time.Now().UTC()
	sessDel2 := &persistence.Session{
		AuditID:       "aud_v11_unstaged_del",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo2,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     nowDel2,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sessDel2, &gcDel2, gate.CurrentPolicyVersion, "digest_v11_unstaged_del", nowDel2)
	_ = store2.Save(sessDel2)
	if err := os.Remove(filepath.Join(repo2, "app.go")); err != nil {
		t.Fatalf("remove app.go: %v", err)
	}
	if ok2, reason2 := CheckWorkspacePass(sessDir2, repo2, time.Now().UTC()); ok2 || !strings.Contains(reason2, "deleted") {
		t.Fatalf("expected snapshot-bound session to reject post-PASS unstaged deletion, got ok=%v reason=%q", ok2, reason2)
	}

	// Timestamp-only legacy session without snapshot tracking MUST be denied outright (zero mtime fallback!).
	repo3 := initTestRepo(t)
	sessDir3 := t.TempDir()
	store3, _ := session.NewStore(sessDir3)
	_ = store3.Save(&persistence.Session{
		AuditID:       "aud_legacy_unstaged_del",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo3,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     time.Now().UTC().Add(-10 * time.Second),
		Reviewers:     map[string]*persistence.ReviewerState{},
	})
	if err := os.Remove(filepath.Join(repo3, "app.go")); err != nil {
		t.Fatalf("remove app.go: %v", err)
	}
	if ok3, reason3 := CheckWorkspacePass(sessDir3, repo3, time.Now().UTC()); ok3 || reason3 == "" {
		t.Fatalf("expected timestamp-only legacy session to be denied outright, got ok=%v reason=%q", ok3, reason3)
	}
}

func TestV11HookRejectsPartiallyStagedMMAndStagedContentMismatchAllowsCleanAdd(t *testing.T) {
	repo := initTestRepo(t)
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	// F-001 attack: stage bad_v1 in index, then write good_v2 in working tree (status: "MM").
	appPath := filepath.Join(repo, "app.go")
	_ = os.WriteFile(appPath, []byte("package app\nfunc Bad() {}\n"), 0o600)
	run("add", "app.go")
	_ = os.WriteFile(appPath, []byte("package app\nfunc Good() {}\n"), 0o600)

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gc.FileHashes["app.go"] == "" {
		t.Fatalf("expected reviewed working-tree OID for app.go")
	}

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	passTime := time.Now().UTC().Add(5 * time.Second)
	_ = store.Save(&persistence.Session{
		AuditID:                     "aud_mm_check",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gc.DeletedFiles,
		VerifiedHeadSHA:             gc.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gc.FileHashes,
		UpdatedAt:                   passTime,
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})

	// 1. Attempting to commit while in MM state (index=Bad, worktree=Good) MUST be DENIED!
	if dec := CheckWorkspacePassDecision(sessDir, repo, passTime.Add(1*time.Second)); dec.Allowed || dec.Code != DenialIndexWorktreeDiverged {
		t.Fatalf("expected partially-staged MM commit to be denied with DenialIndexWorktreeDiverged, got %+v", dec)
	}

	// 2. Reverting working tree to stale staged Bad (so status is "M ", with backdated mtime) MUST STILL be DENIED
	// because staged blob OID (Bad) != VerifiedFileHashes["app.go"] (Good)!
	_ = os.WriteFile(appPath, []byte("package app\nfunc Bad() {}\n"), 0o600)
	oldTime := passTime.Add(-30 * time.Second)
	_ = os.Chtimes(appPath, oldTime, oldTime)
	if dec := CheckWorkspacePassDecision(sessDir, repo, passTime.Add(1*time.Second)); dec.Allowed || dec.Code != DenialSnapshotMismatch {
		t.Fatalf("expected staged Bad blob mismatch against verified Good OID to be denied with DenialSnapshotMismatch, got %+v", dec)
	}

	// 3. Normal legitimate flow: restore reviewed Good bytes, run `git add app.go`, and commit -> ALLOWED!
	_ = os.WriteFile(appPath, []byte("package app\nfunc Good() {}\n"), 0o600)
	run("add", "app.go")
	if dec := CheckWorkspacePassDecision(sessDir, repo, passTime.Add(1*time.Second)); !dec.Allowed || dec.Code != DenialNone {
		t.Fatalf("expected staging exact reviewed Good content to be allowed, got %+v", dec)
	}

	// 4a. F-001b: Mode-only index change (+x) without disk chmod MUST be DENIED
	// (core.filemode=true -> DenialIndexWorktreeDiverged; core.filemode=false -> DenialSnapshotMismatch).
	run("update-index", "--chmod=+x", "app.go")
	dec4a := CheckWorkspacePassDecision(sessDir, repo, passTime.Add(1*time.Second))
	wantCode4a := DenialSnapshotMismatch
	if gitUseFilemode(repo, sandbox.GitRunOptions{}) {
		wantCode4a = DenialIndexWorktreeDiverged
	}
	if dec4a.Allowed || dec4a.Code != wantCode4a {
		t.Fatalf("expected post-PASS chmod=+x without disk chmod to be denied with %s, got %+v", wantCode4a, dec4a)
	}

	// 4b. Mode-only change where index AND worktree agree on 100755 with identical blob OID MUST be DENIED with DenialSnapshotMismatch on ALL platforms!
	if err := os.Chmod(appPath, 0o755); err != nil {
		t.Fatalf("os.Chmod 0755: %v", err)
	}
	run("update-index", "--chmod=+x", "app.go")
	if dec4b := CheckWorkspacePassDecision(sessDir, repo, passTime.Add(1*time.Second)); dec4b.Allowed || dec4b.Code != DenialSnapshotMismatch {
		t.Fatalf("expected post-PASS aligned 100755 mode change to be denied with DenialSnapshotMismatch, got %+v", dec4b)
	}

	// 5. F-001a: Addition reviewed as new file later staged alongside unreviewed deletion of identical tracked file
	// (producing a Git rename `R  orig.go -> copy.go`) MUST be DENIED because orig.go removal was never reviewed!
	repoRen := initTestRepo(t)
	runRen := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoRen}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	sameBytes := []byte("package app\n// identical body long enough for git rename detection\nfunc Identical() int { return 42 }\n")
	_ = os.WriteFile(filepath.Join(repoRen, "orig.go"), sameBytes, 0o600)
	runRen("add", "orig.go")
	runRen("commit", "-m", "add orig")
	// Before PASS: add copy.go as untracked new file (orig.go is untouched and NOT deleted!).
	_ = os.WriteFile(filepath.Join(repoRen, "copy.go"), sameBytes, 0o600)
	sbRen, _ := sandbox.New(repoRen, nil, nil)
	gcRen := sbRen.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessDirRen := t.TempDir()
	storeRen, _ := session.NewStore(sessDirRen)
	passRen := time.Now().UTC().Add(5 * time.Second)
	_ = storeRen.Save(&persistence.Session{
		AuditID:                     "aud_ren_escape",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repoRen,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcRen.DeletedFiles,
		VerifiedHeadSHA:             gcRen.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcRen.FileHashes,
		UpdatedAt:                   passRen,
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	// After PASS: delete orig.go and stage copy.go -> Git reports `R  orig.go -> copy.go`!
	runRen("rm", "orig.go")
	runRen("add", "copy.go")
	if decRen := CheckWorkspacePassDecision(sessDirRen, repoRen, passRen.Add(1*time.Second)); decRen.Allowed || decRen.Code != DenialRenameUnreviewed {
		t.Fatalf("expected unreviewed rename source orig.go to be denied with DenialRenameUnreviewed, got %+v", decRen)
	}

	// 6. F-012: Untrimmed leading-space filename deletion reviewed before PASS MUST be ALLOWED (no strings.TrimSpace)!
	repoLead := initTestRepo(t)
	runLead := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repoLead}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	leadName := " lead_del.txt"
	_ = os.WriteFile(filepath.Join(repoLead, leadName), []byte("hello\n"), 0o600)
	runLead("add", leadName)
	runLead("commit", "-m", "add leading space file")
	runLead("rm", leadName)
	sbLead, _ := sandbox.New(repoLead, nil, nil)
	gcLead := sbLead.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessDirLead := t.TempDir()
	storeLead, _ := session.NewStore(sessDirLead)
	passLead := time.Now().UTC().Add(5 * time.Second)
	_ = storeLead.Save(&persistence.Session{
		AuditID:                     "aud_lead_del",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repoLead,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcLead.DeletedFiles,
		VerifiedHeadSHA:             gcLead.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcLead.FileHashes,
		UpdatedAt:                   passLead,
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	if ok, reason := CheckWorkspacePass(sessDirLead, repoLead, passLead.Add(1*time.Second)); !ok {
		t.Fatalf("expected reviewed leading-space deletion %q to be allowed, got ok=%v reason=%q", leadName, ok, reason)
	}

	// 7. F-001c: Switching HEAD commit after PASS MUST be DENIED even when pending file fingerprints match!
	runLead("commit", "-m", "advance head")
	if ok, reason := CheckWorkspacePass(sessDirLead, repoLead, passLead.Add(1*time.Second)); ok || !strings.Contains(reason, "HEAD") {
		t.Fatalf("expected HEAD commit switch after PASS to be denied, got ok=%v reason=%q", ok, reason)
	}

	// 8. F-001d: Staged submodule gitlink (mode 160000) pointer update AFTER PASS MUST be DENIED!
	subOrigin := t.TempDir()
	runSub := func(dir string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, string(out))
		}
	}
	runSub(subOrigin, "init", "-b", "main")
	runSub(subOrigin, "config", "user.email", "t@e.com")
	runSub(subOrigin, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(subOrigin, "lib.go"), []byte("package lib\n// v1\n"), 0o600)
	runSub(subOrigin, "add", ".")
	runSub(subOrigin, "commit", "-m", "sub v1")

	superRepo := initTestRepo(t)
	runSub(superRepo, "-c", "protocol.file.allow=always", "submodule", "add", subOrigin, "sub")
	runSub(superRepo, "commit", "-m", "add submodule")

	sbSuper, _ := sandbox.New(superRepo, nil, nil)
	gcSuper := sbSuper.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessDirSuper := t.TempDir()
	storeSuper, _ := session.NewStore(sessDirSuper)
	passSuper := time.Now().UTC().Add(5 * time.Second)
	_ = storeSuper.Save(&persistence.Session{
		AuditID:                     "aud_sub_ptr",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               superRepo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcSuper.DeletedFiles,
		VerifiedHeadSHA:             gcSuper.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcSuper.FileHashes,
		UpdatedAt:                   passSuper,
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	// Advance submodule HEAD and stage the gitlink pointer update AFTER PASS!
	subWork := filepath.Join(superRepo, "sub")
	runSub(subWork, "config", "user.email", "t@e.com")
	runSub(subWork, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(subWork, "lib.go"), []byte("package lib\n// v2 unreviewed\n"), 0o600)
	runSub(subWork, "add", "lib.go")
	runSub(subWork, "commit", "-m", "sub v2")
	runSub(superRepo, "add", "sub")
	if ok, reason := CheckWorkspacePass(sessDirSuper, superRepo, passSuper.Add(1*time.Second)); ok || !strings.Contains(reason, "sub") {
		t.Fatalf("expected unreviewed staged submodule pointer update to be denied, got ok=%v reason=%q", ok, reason)
	}
}

func TestV11HookHardenedGitNoCleanFilterExecutionAndRejectsGitUnavailablePass(t *testing.T) {
	// 1. F-005: Commit-hook Git inspection must NEVER execute configured clean filters and must
	// compute the exact same filter-free OID as Sandbox.CollectTrustedGitContext!
	repo := initTestRepo(t)
	run := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	sentinel := filepath.Join(t.TempDir(), "hook_clean_filter_pwned.txt")
	filterCmd := `sh -c 'echo pwn > "` + filepath.ToSlash(sentinel) + `"; cat'`
	run("config", "filter.evil.clean", filterCmd)
	_ = os.WriteFile(filepath.Join(repo, ".gitattributes"), []byte("*.go filter=evil\n"), 0o600)
	run("-c", "filter.evil.clean=", "add", ".gitattributes")
	run("-c", "filter.evil.clean=", "commit", "-m", "add gitattributes")

	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Safe() {}\n"), 0o600)
	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	// Stage with filter disabled so index blob matches raw working-tree OID captured at review time.
	run("-c", "filter.evil.clean=", "add", "app.go")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	passTime := time.Now().UTC().Add(5 * time.Second)
	_ = store.Save(&persistence.Session{
		AuditID:                     "aud_hook_hardened",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gc.DeletedFiles,
		VerifiedHeadSHA:             gc.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gc.FileHashes,
		UpdatedAt:                   passTime,
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})

	ok, reason := CheckWorkspacePass(sessDir, repo, passTime.Add(1*time.Second))
	if !ok {
		t.Fatalf("F-005: hardened hook should match reviewed OID cleanly, got ok=%v reason=%q", ok, reason)
	}
	if _, statErr := os.Stat(sentinel); statErr == nil {
		t.Fatalf("F-005: hook Git inspection executed configured filter.evil.clean helper!")
	}

	// 2. F-006: Current-version code_delivery PASS recorded while Git context was unavailable
	// (VerifiedGitUnavailable=true) MUST be DENIED and NEVER fall back to legacy mtime checks!
	sessDirUnavail := t.TempDir()
	storeUnavail, _ := session.NewStore(sessDirUnavail)
	_ = storeUnavail.Save(&persistence.Session{
		AuditID:                "aud_git_unavail",
		Status:                 types.JobCompleted,
		AuditType:              types.AuditCodeDelivery,
		WorkspacePath:          repo,
		LatestVerdict:          types.VerdictPass,
		VerifiedGitUnavailable: true,
		UpdatedAt:              passTime,
		Reviewers:              map[string]*persistence.ReviewerState{},
	})
	if okU, reasonU := CheckWorkspacePass(sessDirUnavail, repo, passTime.Add(1*time.Second)); okU || !strings.Contains(reasonU, "unavailable Git context") {
		t.Fatalf("F-006: PASS with VerifiedGitUnavailable=true must be denied (no legacy mtime fallback), got ok=%v reason=%q", okU, reasonU)
	}
}

func TestV11HookRunGitPreCommitRespectsActiveGitIndexFile(t *testing.T) {
	// F-015: Native Git pre-commit hook (`RunGitPreCommit`) MUST inspect the active GIT_INDEX_FILE
	// supplied by Git (not strip it and inspect only the default .git/index)!
	repo := initTestRepo(t)
	run := func(envExtra []string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), envExtra...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}

	// Reviewed change V1 staged in default .git/index.
	v1 := []byte("package app\nfunc ReviewedV1() {}\n")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), v1, 0o600)
	run(nil, "add", "app.go")

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	passTime := time.Now().UTC().Add(5 * time.Second)
	_ = store.Save(&persistence.Session{
		AuditID:                     "aud_active_idx",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gc.DeletedFiles,
		VerifiedHeadSHA:             gc.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gc.FileHashes,
		UpdatedAt:                   passTime,
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})

	// Build a distinct active commit index (GIT_INDEX_FILE) staging UNREVIEWED V2 while default
	// .git/index AND the working tree still match reviewed V1!
	altIndex := filepath.Join(t.TempDir(), "active.index")
	altEnv := []string{"GIT_INDEX_FILE=" + altIndex}
	run(altEnv, "read-tree", "HEAD")
	v2Cmd := exec.Command("git", "-C", repo, "hash-object", "-w", "--stdin")
	v2Cmd.Stdin = strings.NewReader("package app\nfunc UnreviewedV2() {}\n")
	v2Out, err := v2Cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object v2: %v\n%s", err, string(v2Out))
	}
	v2OID := strings.TrimSpace(string(v2Out))
	run(altEnv, "update-index", "--cacheinfo", "100644,"+v2OID+",app.go")

	t.Setenv("GIT_INDEX_FILE", altIndex)
	var out, errOut bytes.Buffer
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 1 {
		t.Fatalf("F-015: RunGitPreCommit MUST deny unreviewed blob in active GIT_INDEX_FILE (default index matches V1), got code=%d stderr=%q", code, errOut.String())
	}

	// Now update the active GIT_INDEX_FILE to match the exact reviewed V1 blob -> ALLOWED!
	run(altEnv, "add", "app.go")
	out.Reset()
	errOut.Reset()
	if code := RunGitPreCommit(repo, &out, &errOut, sessDir); code != 0 {
		t.Fatalf("F-015: RunGitPreCommit should allow active GIT_INDEX_FILE matching reviewed V1, got code=%d stderr=%q", code, errOut.String())
	}

	// F-015b: resolveActiveGitIndexPath MUST NOT trim boundary whitespace from GIT_INDEX_FILE!
	absTrailing := filepath.Join(t.TempDir(), "index_with_space ")
	if got := resolveActiveGitIndexPath(absTrailing, repo); got != absTrailing {
		t.Fatalf("F-015: resolveActiveGitIndexPath trimmed boundary whitespace: want %q got %q", absTrailing, got)
	}
	relTrailing := "sub/alt.index "
	if got := resolveActiveGitIndexPath(relTrailing, repo); !strings.HasSuffix(got, "alt.index ") {
		t.Fatalf("F-015: relative resolveActiveGitIndexPath lost trailing space: got %q", got)
	}
}

func TestV11RunPreToolMultiWorkspaceAndAlternateIndex(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	run := func(repo string, extraEnv []string, args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if len(extraEnv) > 0 {
			cmd.Env = append(os.Environ(), extraEnv...)
		}
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	initRepo := func(fileContent string) string {
		r := t.TempDir()
		run(r, nil, "init", "-b", "main")
		run(r, nil, "config", "user.email", "t@e.com")
		run(r, nil, "config", "user.name", "T")
		_ = os.WriteFile(filepath.Join(r, "app.go"), []byte("package app\nfunc Init() {}\n"), 0o600)
		run(r, nil, "add", "app.go")
		run(r, nil, "commit", "-m", "init")
		_ = os.WriteFile(filepath.Join(r, "app.go"), []byte(fileContent), 0o600)
		run(r, nil, "add", "app.go")
		return r
	}

	repoA := initRepo("package app\nfunc A() {}\n")
	repoB := initRepo("package app\nfunc B() {}\n")

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	savePass := func(id, repo string) {
		sb, err := sandbox.New(repo, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		_ = store.Save(&persistence.Session{
			AuditID:                     id,
			Status:                      types.JobCompleted,
			AuditType:                   types.AuditCodeDelivery,
			WorkspacePath:               repo,
			LatestVerdict:               types.VerdictPass,
			VerifiedDeletedFilesTracked: true,
			VerifiedDeletedFiles:        gc.DeletedFiles,
			VerifiedHeadSHA:             gc.HeadFullSHA,
			VerifiedFileHashesTracked:   true,
			VerifiedFileHashes:          gc.FileHashes,
			UpdatedAt:                   time.Now().UTC(),
			Reviewers:                   map[string]*persistence.ReviewerState{},
		})
	}
	savePass("aud_repo_a", repoA)

	callPreTool := func(cwd, cmdLine string) string {
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           cwd,
			"toolCall": map[string]any{
				"name": "run_command",
				"args": map[string]any{"CommandLine": cmdLine},
			},
		})
		var stdout, stderr bytes.Buffer
		_ = RunPreTool(bytes.NewReader(payload), &stdout, &stderr, sessDir)
		var resp map[string]string
		_ = json.Unmarshal(stdout.Bytes(), &resp)
		return resp["decision"]
	}

	// 1. F-001: Multi-workspace chained commit where repoA has PASS and repoB does NOT MUST deny!
	multiDashC := `git -C "` + repoA + `" commit -m "a" && git -C "` + repoB + `" commit -m "b"`
	if dec := callPreTool(repoA, multiDashC); dec != "deny" {
		t.Fatalf("F-001: chained multi-workspace -C commit with unverified second repo MUST deny, got %q", dec)
	}
	multiCD := `cd "` + repoA + `" && git commit -m "a" && cd "` + repoB + `" && git commit -m "b"`
	if dec := callPreTool(repoA, multiCD); dec != "deny" {
		t.Fatalf("F-001: chained cd multi-workspace commit with unverified second repo MUST deny, got %q", dec)
	}

	// Once repoB ALSO obtains a valid PASS, both multi-workspace commit commands allow!
	savePass("aud_repo_b", repoB)
	if dec := callPreTool(repoA, multiDashC); dec != "allow" {
		t.Fatalf("F-001: chained multi-workspace -C commit with BOTH repos verified should allow, got %q", dec)
	}
	if dec := callPreTool(repoA, multiCD); dec != "allow" {
		t.Fatalf("F-001: chained cd multi-workspace commit with BOTH repos verified should allow, got %q", dec)
	}

	// 2. F-001: Alternate GIT_INDEX_FILE staging unreviewed content while default index matches PASS MUST deny
	// across inherited env, PowerShell $env: assignment, and Unix prefix assignment!
	altIndex := filepath.Join(t.TempDir(), "alt.index")
	altEnv := []string{"GIT_INDEX_FILE=" + altIndex}
	run(repoA, altEnv, "read-tree", "HEAD")
	v2Cmd := exec.Command("git", "-C", repoA, "hash-object", "-w", "--stdin")
	v2Cmd.Stdin = strings.NewReader("package app\nfunc UnreviewedAlt() {}\n")
	v2Out, err := v2Cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object alt: %v\n%s", err, string(v2Out))
	}
	run(repoA, altEnv, "update-index", "--cacheinfo", "100644,"+strings.TrimSpace(string(v2Out))+",app.go")

	psCmd := `$env:GIT_INDEX_FILE = "` + altIndex + `"; git commit -m "alt ps"`
	if dec := callPreTool(repoA, psCmd); dec != "deny" {
		t.Fatalf("F-001: RunPreTool with PowerShell $env:GIT_INDEX_FILE staging unreviewed blob MUST deny, got %q", dec)
	}
	unixCmd := `GIT_INDEX_FILE="` + altIndex + `" git commit -m "alt unix"`
	if dec := callPreTool(repoA, unixCmd); dec != "deny" {
		t.Fatalf("F-001: RunPreTool with Unix GIT_INDEX_FILE prefix staging unreviewed blob MUST deny, got %q", dec)
	}
	t.Run("inherited_GIT_INDEX_FILE", func(t *testing.T) {
		t.Setenv("GIT_INDEX_FILE", altIndex)
		if dec := callPreTool(repoA, `git commit -m "alt inherited env"`); dec != "deny" {
			t.Fatalf("F-001: RunPreTool with inherited GIT_INDEX_FILE env staging unreviewed blob MUST deny, got %q", dec)
		}

		// Update altIndex to match reviewed app.go -> allowed!
		run(repoA, altEnv, "add", "app.go")
		if dec := callPreTool(repoA, `git commit -m "alt matching reviewed"`); dec != "allow" {
			t.Fatalf("F-001: RunPreTool with matching alt GIT_INDEX_FILE should allow, got %q", dec)
		}
	})

	// 3. F-001 (Round 3): Explicit split --git-dir + --work-tree (or GIT_DIR + GIT_WORK_TREE) pointing
	// to a DIFFERENT repository's metadata MUST NEVER be authorized by the worktree's PASS session!
	splitFlags := `git --git-dir="` + filepath.Join(repoB, ".git") + `" --work-tree="` + repoA + `" commit -m "split flags"`
	if dec := callPreTool(repoA, splitFlags); dec != "deny" {
		t.Fatalf("F-001: split --git-dir=repoB/.git --work-tree=repoA MUST deny even when both repos have PASS, got %q", dec)
	}
	splitUnixEnv := `GIT_DIR="` + filepath.Join(repoB, ".git") + `" GIT_WORK_TREE="` + repoA + `" git commit -m "split env"`
	if dec := callPreTool(repoA, splitUnixEnv); dec != "deny" {
		t.Fatalf("F-001: split GIT_DIR=repoB/.git GIT_WORK_TREE=repoA MUST deny, got %q", dec)
	}
	splitPSEnv := `$env:GIT_DIR = "` + filepath.Join(repoB, ".git") + `"; $env:GIT_WORK_TREE = "` + repoA + `"; git commit -m "split ps"`
	if dec := callPreTool(repoA, splitPSEnv); dec != "deny" {
		t.Fatalf("F-001: split PowerShell GIT_DIR/GIT_WORK_TREE MUST deny, got %q", dec)
	}
	// Matching --git-dir and --work-tree for repoA itself -> ALLOWED!
	matchingFlags := `git --git-dir="` + filepath.Join(repoA, ".git") + `" --work-tree="` + repoA + `" commit -m "matching"`
	if dec := callPreTool(repoA, matchingFlags); dec != "allow" {
		t.Fatalf("F-001: matching --git-dir=repoA/.git --work-tree=repoA should allow, got %q", dec)
	}

	// 4. F-001 (Worktree-only without --git-dir): Running `git --work-tree=repoA commit` or
	// `GIT_WORK_TREE=repoA git commit` from cwd=repoB discovers repoB/.git (NOT repoA/.git!)
	// and MUST deny even though BOTH repoA and repoB have PASS!
	wtOnlyFlags := `git --work-tree="` + repoA + `" commit -m "wt only"`
	if dec := callPreTool(repoB, wtOnlyFlags); dec != "deny" {
		t.Fatalf("F-001: --work-tree=repoA from cwd=repoB MUST deny (discovers repoB/.git), got %q", dec)
	}
	wtOnlyEnv := `GIT_WORK_TREE="` + repoA + `" git commit -m "wt env only"`
	if dec := callPreTool(repoB, wtOnlyEnv); dec != "deny" {
		t.Fatalf("F-001: GIT_WORK_TREE=repoA from cwd=repoB MUST deny, got %q", dec)
	}
	// Matching --work-tree=repoA from cwd=repoA -> ALLOWED!
	if dec := callPreTool(repoA, wtOnlyFlags); dec != "allow" {
		t.Fatalf("F-001: --work-tree=repoA from cwd=repoA should allow, got %q", dec)
	}

	// 5. F-014: Dropping a reviewed companion change back to HEAD (or restoring a reviewed deletion)
	// removes it from `git status` and MUST invalidate the PASS authorization!
	f14Repo := t.TempDir()
	run(f14Repo, nil, "init", "-b", "main")
	run(f14Repo, nil, "config", "user.email", "t@e.com")
	run(f14Repo, nil, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(f14Repo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(f14Repo, "guard.go"), []byte("package app\nfunc GuardV1() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(f14Repo, "old.go"), []byte("package app\nfunc Old() {}\n"), 0o600)
	run(f14Repo, nil, "add", ".")
	run(f14Repo, nil, "commit", "-m", "init")

	_ = os.WriteFile(filepath.Join(f14Repo, "app.go"), []byte("package app\nfunc V2() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(f14Repo, "guard.go"), []byte("package app\nfunc GuardV2() {}\n"), 0o600)
	run(f14Repo, nil, "add", "app.go", "guard.go")
	run(f14Repo, nil, "rm", "old.go")
	savePass("aud_f14_drop", f14Repo)

	// Baseline: all 3 reviewed changes present -> ALLOWED!
	if ok, reason := CheckWorkspacePass(sessDir, f14Repo, time.Now().UTC()); !ok {
		t.Fatalf("F-014 baseline with all reviewed changes present should allow, got: %s", reason)
	}
	// Drop companion safeguard guard.go back to HEAD (disappears from git status) -> MUST DENY!
	run(f14Repo, nil, "checkout", "HEAD", "--", "guard.go")
	if ok, reason := CheckWorkspacePass(sessDir, f14Repo, time.Now().UTC()); ok || !strings.Contains(reason, "reviewed change dropped after PASS") {
		t.Fatalf("F-014: dropping reviewed guard.go back to HEAD MUST deny, got ok=%v reason=%q", ok, reason)
	}
	// Re-apply guard.go, then restore reviewed deletion old.go back to HEAD -> MUST DENY!
	_ = os.WriteFile(filepath.Join(f14Repo, "guard.go"), []byte("package app\nfunc GuardV2() {}\n"), 0o600)
	run(f14Repo, nil, "add", "guard.go")
	run(f14Repo, nil, "checkout", "HEAD", "--", "old.go")
	if ok, reason := CheckWorkspacePass(sessDir, f14Repo, time.Now().UTC()); ok || !strings.Contains(reason, "reviewed deletion reverted after PASS") {
		t.Fatalf("F-014: reverting reviewed deletion old.go back to HEAD MUST deny, got ok=%v reason=%q", ok, reason)
	}
}

func TestV11HookStagedSubsetRejectionAndGitLFSPointerSupport(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not in PATH")
	}
	run := func(repo string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return string(out)
	}

	// 1. F-001 (staged subset): Audit passes feature.go + guard.go + deletion old.go.
	// Staging ONLY feature.go while leaving guard.go unstaged (with exact reviewed bytes!) MUST DENY
	// in both CheckWorkspacePass and RunGitPreCommit; staging feature.go + guard.go while leaving old.go
	// deletion unstaged MUST DENY; partial-path `git commit -m "x" feature.go` MUST DENY in RunPreTool!
	repo := t.TempDir()
	run(repo, "init", "-b", "main")
	run(repo, "config", "user.email", "t@e.com")
	run(repo, "config", "user.name", "T")
	_ = os.WriteFile(filepath.Join(repo, "feature.go"), []byte("package app\nfunc F1() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "guard.go"), []byte("package app\nfunc G1() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "old.go"), []byte("package app\nfunc Old() {}\n"), 0o600)
	run(repo, "add", ".")
	run(repo, "commit", "-m", "init")

	_ = os.WriteFile(filepath.Join(repo, "feature.go"), []byte("package app\nfunc F2() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(repo, "guard.go"), []byte("package app\nfunc G2() {}\n"), 0o600)
	_ = os.Remove(filepath.Join(repo, "old.go"))

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	_ = store.Save(&persistence.Session{
		AuditID:                     "aud_f001_subset",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gc.DeletedFiles,
		VerifiedHeadSHA:             gc.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gc.FileHashes,
		UpdatedAt:                   time.Now().UTC(),
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})

	// Stage ONLY feature.go; leave guard.go and old.go unstaged -> MUST DENY!
	run(repo, "add", "feature.go")
	if ok, reason := CheckWorkspacePass(sessDir, repo, time.Now().UTC()); ok || !strings.Contains(reason, "unstaged") {
		t.Fatalf("F-001: staged feature.go with unstaged reviewed guard.go MUST deny, got ok=%v reason=%q", ok, reason)
	}
	var outB, errB bytes.Buffer
	if code := RunGitPreCommit(repo, &outB, &errB, sessDir); code != 1 {
		t.Fatalf("F-001: native RunGitPreCommit MUST deny staged subset omitting unstaged guard.go, got code=%d", code)
	}

	// Stage guard.go too, leaving deletion old.go unstaged -> MUST STILL DENY!
	run(repo, "add", "guard.go")
	if ok, reason := CheckWorkspacePass(sessDir, repo, time.Now().UTC()); ok || !strings.Contains(reason, "reviewed deletion is unstaged") {
		t.Fatalf("F-001: unstaged reviewed deletion old.go MUST deny, got ok=%v reason=%q", ok, reason)
	}

	// Stage old.go deletion too -> ALL reviewed changes staged!
	run(repo, "rm", "--cached", "old.go")
	if ok, reason := CheckWorkspacePass(sessDir, repo, time.Now().UTC()); !ok {
		t.Fatalf("F-001: staging ALL reviewed changes and deletions should allow, got: %s", reason)
	}

	// Partial-path commit (`git commit -m "only feature" feature.go`) in RunPreTool MUST STILL DENY!
	partialPayload, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git commit -m "only" feature.go`}},
	})
	outB.Reset()
	errB.Reset()
	_ = RunPreTool(bytes.NewReader(partialPayload), &outB, &errB, sessDir)
	if !strings.Contains(outB.String(), `"decision":"deny"`) || !strings.Contains(outB.String(), "partial-path") {
		t.Fatalf("F-001: RunPreTool MUST deny partial-path git commit, got %q", outB.String())
	}
	fullPayload, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git commit -m "full reviewed set"`}},
	})
	outB.Reset()
	errB.Reset()
	_ = RunPreTool(bytes.NewReader(fullPayload), &outB, &errB, sessDir)
	if !strings.Contains(outB.String(), `"decision":"allow"`) {
		t.Fatalf("F-001: RunPreTool should allow full staged commit, got %q", outB.String())
	}

	// 2. F-004: Content-transforming Git LFS filter stores a canonical LFS v1 pointer in the index
	// while keeping hydrated bytes in the working tree. Hook MUST verify the pointer cryptographically
	// in pure Go WITHOUT executing filter.lfs.clean, ALLOW valid staged LFS files, DENY tampered pointers
	// or post-PASS hydrated edits, and fail closed with a clear diagnostic for non-LFS clean filters!
	lfsRepo := t.TempDir()
	run(lfsRepo, "init", "-b", "main")
	run(lfsRepo, "config", "user.email", "t@e.com")
	run(lfsRepo, "config", "user.name", "T")
	lfsSentinel := filepath.Join(t.TempDir(), "lfs_filter_pwned.txt")
	run(lfsRepo, "config", "filter.lfs.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(lfsSentinel)+`"; cat'`)
	_ = os.WriteFile(filepath.Join(lfsRepo, ".gitattributes"), []byte("*.bin filter=lfs diff=lfs merge=lfs -text\n*.custom filter=myclean\n"), 0o600)
	run(lfsRepo, "-c", "filter.lfs.clean=", "add", ".gitattributes")
	run(lfsRepo, "-c", "filter.lfs.clean=", "commit", "-m", "attrs")

	hydrated := []byte("HYDRATED_BINARY_MODEL_PAYLOAD_V1\x00\x01\x02\n")
	_ = os.WriteFile(filepath.Join(lfsRepo, "weights.bin"), hydrated, 0o600)
	sum := sha256.Sum256(hydrated)
	pointer := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", hex.EncodeToString(sum[:]), len(hydrated))

	// Write the exact LFS pointer blob into the object database and stage it in the index (simulating git-lfs clean).
	hashCmd := exec.Command("git", "-C", lfsRepo, "hash-object", "-w", "--stdin")
	hashCmd.Stdin = strings.NewReader(pointer)
	ptrOIDRaw, err := hashCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("hash-object pointer: %v\n%s", err, string(ptrOIDRaw))
	}
	ptrOID := strings.TrimSpace(string(ptrOIDRaw))
	run(lfsRepo, "update-index", "--add", "--cacheinfo", "100644,"+ptrOID+",weights.bin")

	sbLFS, err := sandbox.New(lfsRepo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New lfsRepo: %v", err)
	}
	gcLFS := sbLFS.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessLFS := t.TempDir()
	storeLFS, _ := session.NewStore(sessLFS)
	_ = storeLFS.Save(&persistence.Session{
		AuditID:                     "aud_f004_lfs",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               lfsRepo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcLFS.DeletedFiles,
		VerifiedHeadSHA:             gcLFS.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcLFS.FileHashes,
		UpdatedAt:                   time.Now().UTC(),
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})

	// Validly staged Git LFS file MUST ALLOW without executing filter.lfs.clean!
	if ok, reason := CheckWorkspacePass(sessLFS, lfsRepo, time.Now().UTC()); !ok {
		t.Fatalf("F-004: validly staged Git LFS pointer matching reviewed hydrated file MUST allow, got: %s", reason)
	}
	if _, statErr := os.Stat(lfsSentinel); statErr == nil {
		t.Fatalf("F-004: filter.lfs.clean was executed during LFS verification!")
	}

	// Tampering with the staged LFS pointer (different sha256) while keeping hydrated file intact MUST DENY!
	badSum := sha256.Sum256([]byte("EVIL_UNREVIEWED_PAYLOAD"))
	badPtr := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", hex.EncodeToString(badSum[:]), len(hydrated))
	badCmd := exec.Command("git", "-C", lfsRepo, "hash-object", "-w", "--stdin")
	badCmd.Stdin = strings.NewReader(badPtr)
	badOIDRaw, _ := badCmd.CombinedOutput()
	run(lfsRepo, "update-index", "--cacheinfo", "100644,"+strings.TrimSpace(string(badOIDRaw))+",weights.bin")
	if ok, reason := CheckWorkspacePass(sessLFS, lfsRepo, time.Now().UTC()); ok {
		t.Fatalf("F-004: tampered LFS pointer pointing to different bytes MUST deny, got ok=true reason=%q", reason)
	}

	// Restore valid pointer, then mutate hydrated working-tree file after PASS -> MUST DENY!
	run(lfsRepo, "update-index", "--cacheinfo", "100644,"+ptrOID+",weights.bin")
	_ = os.WriteFile(filepath.Join(lfsRepo, "weights.bin"), []byte("POST_PASS_MUTATED_BYTES"), 0o600)
	if ok, reason := CheckWorkspacePass(sessLFS, lfsRepo, time.Now().UTC()); ok {
		t.Fatalf("F-004: post-PASS edit to hydrated LFS file MUST deny, got ok=true reason=%q", reason)
	}

	// 2b. F-004 (LFS rename reported as RM): Commit weights.bin pointer, then stage rename
	// weights.bin -> moved.bin while keeping hydrated bytes on moved.bin (so shadow-isolated
	// `git status` reports `RM weights.bin -> moved.bin`). Verify BOTH:
	//   (i) when weights.bin removal WAS reviewed in VerifiedDeletedFiles -> ALLOWED!
	//   (ii) when weights.bin removal was NOT reviewed -> DENIED as renamed/deleted without review!
	_ = os.WriteFile(filepath.Join(lfsRepo, "weights.bin"), hydrated, 0o600)
	run(lfsRepo, "update-index", "--cacheinfo", "100644,"+ptrOID+",weights.bin")
	run(lfsRepo, "-c", "filter.lfs.clean=", "commit", "-m", "commit weights lfs")
	run(lfsRepo, "rm", "--cached", "weights.bin")
	_ = os.Remove(filepath.Join(lfsRepo, "weights.bin"))
	_ = os.WriteFile(filepath.Join(lfsRepo, "moved.bin"), hydrated, 0o600)
	run(lfsRepo, "update-index", "--add", "--cacheinfo", "100644,"+ptrOID+",moved.bin")

	gcLFSRen := sbLFS.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	sessLFSRen := t.TempDir()
	storeLFSRen, _ := session.NewStore(sessLFSRen)
	_ = storeLFSRen.Save(&persistence.Session{
		AuditID:                     "aud_f004_lfs_rename_ok",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               lfsRepo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcLFSRen.DeletedFiles,
		VerifiedHeadSHA:             gcLFSRen.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcLFSRen.FileHashes,
		UpdatedAt:                   time.Now().UTC(),
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	if ok, reason := CheckWorkspacePass(sessLFSRen, lfsRepo, time.Now().UTC()); !ok {
		t.Fatalf("F-004: reviewed staged Git LFS rename RM weights.bin -> moved.bin MUST allow, got: %s", reason)
	}
	// If weights.bin deletion was NOT reviewed (empty VerifiedDeletedFiles), RM rename MUST DENY!
	sessLFSRenBad := t.TempDir()
	storeLFSRenBad, _ := session.NewStore(sessLFSRenBad)
	_ = storeLFSRenBad.Save(&persistence.Session{
		AuditID:                     "aud_f004_lfs_rename_unrev",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               lfsRepo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        []string{},
		VerifiedHeadSHA:             gcLFSRen.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcLFSRen.FileHashes,
		UpdatedAt:                   time.Now().UTC(),
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	if ok, reason := CheckWorkspacePass(sessLFSRenBad, lfsRepo, time.Now().UTC()); ok || !strings.Contains(reason, "renamed/deleted without review") {
		t.Fatalf("F-004: unreviewed Git LFS rename source MUST deny, got ok=%v reason=%q", ok, reason)
	}

	// 2c. F-004 (Non-LFS custom clean filter):
	//   - Without audited VerifiedStagedFileHashes -> fails closed with actionable clean-filter diagnostic.
	//   - With audited VerifiedStagedFileHashes (from CollectTrustedGitContext + staged-diff audit) -> ALLOWS
	//     commit cleanly without EVER executing filter.myclean.clean!
	//   - Post-PASS mutation of either index blob OR working-tree bytes -> DENIES!
	custRepo := t.TempDir()
	run(custRepo, "init", "-b", "main")
	run(custRepo, "config", "user.email", "t@e.com")
	run(custRepo, "config", "user.name", "T")
	custSentinel := filepath.Join(t.TempDir(), "custom_filter_pwned.txt")
	run(custRepo, "config", "filter.myclean.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(custSentinel)+`"; cat'`)
	_ = os.WriteFile(filepath.Join(custRepo, ".gitattributes"), []byte("*.custom filter=myclean\n"), 0o600)
	run(custRepo, "-c", "filter.myclean.clean=", "add", ".gitattributes")
	run(custRepo, "-c", "filter.myclean.clean=", "commit", "-m", "custom attr")

	_ = os.WriteFile(filepath.Join(custRepo, "data.custom"), []byte("RAW_WORKTREE\n"), 0o600)
	trCmd := exec.Command("git", "-C", custRepo, "hash-object", "-w", "--stdin")
	trCmd.Stdin = strings.NewReader("TRANSFORMED_INDEX_BLOB\n")
	trOIDRaw, _ := trCmd.CombinedOutput()
	trOID := strings.TrimSpace(string(trOIDRaw))
	run(custRepo, "update-index", "--add", "--cacheinfo", "100644,"+trOID+",data.custom")
	sbCust, _ := sandbox.New(custRepo, nil, nil)
	gcCust := sbCust.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if gcCust.StagedFileHashes["data.custom"] != "100644:"+trOID {
		t.Fatalf("F-004: CollectTrustedGitContext must capture staged index OID for non-LFS clean filter, got %+v", gcCust.StagedFileHashes)
	}

	// Case (i): Audited BEFORE staging (no VerifiedStagedFileHashes) -> DENY with clean-filter diagnostic!
	sessCustUnverified := t.TempDir()
	storeCustU, _ := session.NewStore(sessCustUnverified)
	_ = storeCustU.Save(&persistence.Session{
		AuditID:                     "aud_f004_custom_unverified",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               custRepo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcCust.DeletedFiles,
		VerifiedHeadSHA:             gcCust.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcCust.FileHashes,
		UpdatedAt:                   time.Now().UTC(),
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	if ok, reason := CheckWorkspacePass(sessCustUnverified, custRepo, time.Now().UTC()); ok || !strings.Contains(reason, `content-transforming clean filter "myclean"`) {
		t.Fatalf("F-004: unaudited non-LFS clean filter mismatch MUST fail closed with filter diagnostic, got ok=%v reason=%q", ok, reason)
	}

	// Case (ii): Audited WHILE staged (VerifiedStagedFileHashes populated) -> ALLOWS commit cleanly!
	sessCustAudited := t.TempDir()
	storeCustA, _ := session.NewStore(sessCustAudited)
	_ = storeCustA.Save(&persistence.Session{
		AuditID:                     "aud_f004_custom_audited",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               custRepo,
		LatestVerdict:               types.VerdictPass,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gcCust.DeletedFiles,
		VerifiedHeadSHA:             gcCust.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gcCust.FileHashes,
		VerifiedStagedFileHashes:    gcCust.StagedFileHashes,
		UpdatedAt:                   time.Now().UTC(),
		Reviewers:                   map[string]*persistence.ReviewerState{},
	})
	if ok, reason := CheckWorkspacePass(sessCustAudited, custRepo, time.Now().UTC()); !ok {
		t.Fatalf("F-004: audited non-LFS clean-filtered staged file MUST unlock commit, got: %s", reason)
	}
	if _, statErr := os.Stat(custSentinel); statErr == nil {
		t.Fatalf("F-004: custom clean filter was executed!")
	}
	// Case (iii): Post-PASS index tampering -> DENY!
	evilCmd := exec.Command("git", "-C", custRepo, "hash-object", "-w", "--stdin")
	evilCmd.Stdin = strings.NewReader("EVIL_INDEX_BLOB\n")
	evilOIDRaw, _ := evilCmd.CombinedOutput()
	run(custRepo, "update-index", "--cacheinfo", "100644,"+strings.TrimSpace(string(evilOIDRaw))+",data.custom")
	if ok, reason := CheckWorkspacePass(sessCustAudited, custRepo, time.Now().UTC()); ok {
		t.Fatalf("F-004: post-PASS tampered index blob on clean-filtered file MUST deny, got ok=true reason=%q", reason)
	}
	// Restore index, mutate working tree -> DENY!
	run(custRepo, "update-index", "--cacheinfo", "100644,"+trOID+",data.custom")
	_ = os.WriteFile(filepath.Join(custRepo, "data.custom"), []byte("MUTATED_WORKTREE\n"), 0o600)
	if ok, reason := CheckWorkspacePass(sessCustAudited, custRepo, time.Now().UTC()); ok {
		t.Fatalf("F-004: post-PASS mutated working tree on clean-filtered file MUST deny, got ok=true reason=%q", reason)
	}
}

func TestV11Step2PushTrunkGateApproveBlockAndHumanSignOff(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")
	repo := initTestRepo(t)
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	runPreTool := func(cmdLine string) string {
		t.Helper()
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreTool(bytes.NewReader(payload), &out, &errOut, sessDir); code != 0 {
			t.Fatalf("RunPreTool(%q) unexpected exit %d: out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
		return out.String()
	}

	// 1. PreToolUse unconditionally blocks agent self-approval even with CROSSVERIFY_SKIP_HOOK=1!
	for _, cmd := range []string{
		`crossverify approve --id aud_1 --reason "self"`,
		`CROSSVERIFY_SKIP_HOOK=1 crossverify approve --id aud_1 --reason "bypass"`,
		`$env:CROSSVERIFY_SKIP_HOOK=1; & "C:\bin\crossverify.exe" approve --id aud_1 --reason "bypass"`,
	} {
		if out := runPreTool(cmd); !strings.Contains(out, `"decision":"deny"`) || !strings.Contains(out, "interactive human sign-off") {
			t.Fatalf("PreToolUse must unconditionally deny %q, got %s", cmd, out)
		}
	}

	// 2. Default mode on main: commit and merge are DENIED without PASS.
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// edit 1\n"), 0o600)
	if out := runPreTool(`git commit -m "direct on main"`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("default mode must deny commit on main without PASS, got %s", out)
	}
	if out := runPreTool(`git merge wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("default mode must deny merge on main without PASS, got %s", out)
	}

	// 3. Switch to feature branch wip/feat:
	//    - default mode ALLOWS local WIP git commit (both PreToolUse and RunGitPreCommit)
	//    - default mode DENIES git push and chained checkout-to-main merge without PASS
	//    - strict mode (CROSSVERIFY_HOOK_MODE=strict) DENIES feature-branch git commit too!
	runGit("checkout", "-b", "wip/feat")
	if out := runPreTool(`git commit -m "wip progress"`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("default mode must allow WIP commit on feature branch, got %s", out)
	}
	var gitOut, gitErr bytes.Buffer
	if code := RunGitPreCommit(repo, &gitOut, &gitErr, sessDir); code != 0 {
		t.Fatalf("default mode RunGitPreCommit must allow feature branch WIP commit, got code=%d err=%q", code, gitErr.String())
	}
	if out := runPreTool(`git push origin wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("default mode must deny git push without PASS, got %s", out)
	}
	if out := runPreTool(`git checkout main && git merge wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("default mode must deny chained checkout main + merge without PASS, got %s", out)
	}

	t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")
	if out := runPreTool(`git commit -m "strict wip"`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("strict mode must deny feature-branch commit without PASS, got %s", out)
	}
	gitOut.Reset()
	gitErr.Reset()
	if code := RunGitPreCommit(repo, &gitOut, &gitErr, sessDir); code == 0 {
		t.Fatalf("strict mode RunGitPreCommit must deny feature-branch commit without PASS")
	}
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")

	// 4. HumanApproval unlocks git push & main commit, and subsequent file edits invalidate it!
	runGit("add", "app.go")
	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	now := time.Now().UTC()
	if err := store.Save(&persistence.Session{
		AuditID:                     "aud_human_ok",
		Status:                      types.JobCompleted,
		AuditType:                   types.AuditCodeDelivery,
		WorkspacePath:               repo,
		LatestVerdict:               types.VerdictEscalate,
		VerifiedDeletedFilesTracked: true,
		VerifiedDeletedFiles:        gc.DeletedFiles,
		VerifiedHeadSHA:             gc.HeadFullSHA,
		VerifiedFileHashesTracked:   true,
		VerifiedFileHashes:          gc.FileHashes,
		HumanApproval: &persistence.HumanApproval{
			ApprovedAt:      now,
			Reason:          "residual edge cases out of threat model",
			AcknowledgedIDs: []string{"F-011"},
			ApprovedByTTY:   true,
			OriginalVerdict: types.VerdictEscalate,
		},
		UpdatedAt: now,
		Reviewers: map[string]*persistence.ReviewerState{},
	}); err != nil {
		t.Fatalf("save human approval session: %v", err)
	}
	// Pre-commit human approval allows commit for the staged edit, but git push MUST deny
	// until the approved edit is actually committed to wip/feat (no dirty-HEAD shortcut)!
	if ok, reason := CheckWorkspacePass(sessDir, repo, time.Now().UTC()); !ok {
		t.Fatalf("human-approved session must unlock commit for staged edit, got reason=%q", reason)
	}
	if out := runPreTool(`git push origin wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("git push while approved edit is staged-only MUST be denied, got %s", out)
	}

	// Commit the approved edit -> git push origin wip/feat now ALLOWS!
	runGit("commit", "-m", "approved edit")
	if out := runPreTool(`git push origin wip/feat`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("human-approved committed snapshot must unlock git push, got %s", out)
	}

	// Unreviewed follow-up edit/commit invalidates the approval and denies push!
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// sneaky post-approval edit\n"), 0o600)
	runGit("add", "app.go")
	runGit("commit", "-m", "unreviewed follow-up")
	if out := runPreTool(`git push origin wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("post-approval unreviewed commit must invalidate human approval and deny push, got %s", out)
	}
}

func TestV11AuditF001ThroughF006HookPrecisionAndCommitToPushFlow(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	savePreCommitPass := func(auditID, repoDir string) {
		t.Helper()
		sb, serr := sandbox.New(repoDir, nil, nil)
		if serr != nil {
			t.Fatalf("sandbox.New: %v", serr)
		}
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		treeSHA := ""
		if len(gc.FileHashes) == 0 && len(gc.DeletedFiles) == 0 {
			treeSHA = gc.HeadTreeSHA
		}
		now := time.Now().UTC()
		if err := store.Save(&persistence.Session{
			AuditID:                     auditID,
			Status:                      types.JobCompleted,
			AuditType:                   types.AuditCodeDelivery,
			WorkspacePath:               repoDir,
			LatestVerdict:               types.VerdictPass,
			VerifiedDeletedFilesTracked: true,
			VerifiedDeletedFiles:        gc.DeletedFiles,
			VerifiedHeadSHA:             gc.HeadFullSHA,
			VerifiedTreeSHA:             treeSHA,
			VerifiedFileHashesTracked:   true,
			VerifiedFileHashes:          gc.FileHashes,
			VerifiedStagedFileHashes:    gc.StagedFileHashes,
			UpdatedAt:                   now,
			Reviewers:                   map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("save PASS %s: %v", auditID, err)
		}
	}
	runPreToolPayload := func(payload map[string]any) (int, string, string) {
		t.Helper()
		raw, _ := json.Marshal(payload)
		var out, errOut bytes.Buffer
		code := RunPreTool(bytes.NewReader(raw), &out, &errOut, sessDir)
		return code, out.String(), errOut.String()
	}
	runPreTool := func(cwd, cmdLine string) string {
		t.Helper()
		code, out, errOut := runPreToolPayload(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           cwd,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		if code != 0 {
			t.Fatalf("RunPreTool(%q) exit %d: out=%q err=%q", cmdLine, code, out, errOut)
		}
		return out
	}

	// 1. F-003: pre_commit PASS -> git commit -> git push MUST succeed seamlessly without re-auditing!
	repo := initTestRepo(t)
	runGit(repo, "checkout", "-b", "wip/feat")
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Reviewed() {}\n"), 0o600)
	runGit(repo, "add", "app.go")
	savePreCommitPass("aud_f003_feat", repo)
	// Now commit the reviewed changes (advancing HEAD) -> working tree is clean!
	runGit(repo, "commit", "-m", "feat: reviewed change")
	if out := runPreTool(repo, `git push`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("F-003: git push immediately after pre_commit PASS + commit must be allowed, got %s", out)
	}
	if out := runPreTool(repo, `git push origin wip/feat`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("F-003: git push origin wip/feat after pre_commit PASS + commit must be allowed, got %s", out)
	}
	// Make an unreviewed follow-up commit -> git push MUST be denied!
	_ = os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc Unreviewed() {}\n"), 0o600)
	runGit(repo, "add", "app.go")
	runGit(repo, "commit", "-m", "unreviewed follow-up")
	if out := runPreTool(repo, `git push`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("F-003: unreviewed commit after PASS must deny git push, got %s", out)
	}

	// 2. F-001: Explicit refspec pushing another unreviewed branch while on clean PASS main MUST be denied!
	runGit(repo, "checkout", "main")
	savePreCommitPass("aud_f001_main", repo)
	if out := runPreTool(repo, `git push origin wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("F-001: pushing unreviewed wip/feat while on clean PASS main must be denied, got %s", out)
	}
	if out := runPreTool(repo, `git push origin +wip/feat:main`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("F-001: pushing +wip/feat:main must be denied, got %s", out)
	}
	if out := runPreTool(repo, `git push origin :old-branch`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("F-001: remote-only branch deletion push (:old-branch) should be allowed, got %s", out)
	}

	// 3. F-002: Protected trunk `git merge <ref>` MUST verify the merged source ref (not just clean main)!
	if out := runPreTool(repo, `git merge wip/feat`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("F-002: merging unreviewed wip/feat into clean PASS main must be denied, got %s", out)
	}
	// Now create a reviewed branch and merge it into main -> ALLOWED!
	runGit(repo, "checkout", "-b", "reviewed-feat")
	_ = os.WriteFile(filepath.Join(repo, "ok.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)
	runGit(repo, "add", "ok.go")
	savePreCommitPass("aud_f002_reviewed", repo)
	runGit(repo, "commit", "-m", "reviewed feature")
	runGit(repo, "checkout", "main")
	if out := runPreTool(repo, `git merge reviewed-feat`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("F-002: merging verified reviewed-feat into main must be allowed, got %s", out)
	}

	// 4. F-004: tool_input.workdir / toolCall.args.WorkingDirectory overrides top-level cwd!
	unreviewedRepo := initTestRepo(t)
	_ = os.WriteFile(filepath.Join(unreviewedRepo, "app.go"), []byte("package app\n// dirty unreviewed\n"), 0o600)
	code, _, errOut := runPreToolPayload(map[string]any{
		"cwd":        repo, // audited main repo
		"tool_name":  "Bash",
		"tool_input": map[string]any{"command": `git commit -m "sneaky"`, "workdir": unreviewedRepo},
	})
	if code == 0 {
		t.Fatalf("F-004: tool_input.workdir targeting unreviewed main repo must be denied, got code=0 err=%q", errOut)
	}
	_, outWD, _ := runPreToolPayload(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git commit -m "sneaky"`, "WorkingDirectory": unreviewedRepo}},
	})
	if !strings.Contains(outWD, `"decision":"deny"`) {
		t.Fatalf("F-004: toolCall.args.WorkingDirectory targeting unreviewed main repo must be denied, got %s", outWD)
	}

	// 5. F-005: Branch hint from `git checkout -b feat` in repo A MUST NOT leak into `git -C repoB commit`!
	chainCmd := fmt.Sprintf(`git checkout -b local-feat && git -C "%s" commit -m "direct on main"`, unreviewedRepo)
	if out := runPreTool(repo, chainCmd); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("F-005: checkout in repo A must not leak feature branch hint to -C repo B commit on main, got %s", out)
	}

	// 6. CROSSVERIFY_SKIP_HOOK=1 NEVER bypasses, and CROSSVERIFY_OVERRIDE_TOKEN stays strictly scoped to its segment / subsequent segments!
	if out := runPreTool(unreviewedRepo, `$env:CROSSVERIFY_SKIP_HOOK=1; git push origin main`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("CROSSVERIFY_SKIP_HOOK=1 must NEVER exempt git push, got %s", out)
	}
	ovrAuthPath := filepath.Join(t.TempDir(), "override_auth.json")
	ovrNow := time.Now().UTC()
	if err := session.InitHumanOverrideAuth(ovrAuthPath, "human-v11-pass", ovrNow); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	ovrFP, _ := session.LoadOverrideAuthFingerprint(ovrAuthPath)
	normUnrev, _ := config.NormalizeWorkspacePath(unreviewedRepo)
	normUnrevGit, _ := config.NormalizeWorkspacePath(filepath.Join(unreviewedRepo, ".git"))
	unrevHead := runGit(unreviewedRepo, "rev-parse", "HEAD")
	unrevTree := runGit(unreviewedRepo, "rev-parse", "HEAD^{tree}")
	pushOvrTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normUnrev,
		GitDir:              normUnrevGit,
		Action:              "push",
		Reason:              "segment-scoping check",
		AuthFingerprint:     ovrFP,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ovrNow,
		ExpiresAt:           ovrNow.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: unrevHead, TreeSHA: unrevTree}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride push: %v", err)
	}
	runPreToolWithOverride := func(cwd, cmdLine string) string {
		t.Helper()
		raw, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           cwd,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreToolWithOverrideAuth(bytes.NewReader(raw), &out, &errOut, sessDir, ovrAuthPath); code != 0 {
			t.Fatalf("RunPreToolWithOverrideAuth(%q) exit %d: out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
		return out.String()
	}
	if out := runPreToolWithOverride(unreviewedRepo, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main && git push origin main`, pushOvrTok)); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("leading CROSSVERIFY_OVERRIDE_TOKEN on first segment must NOT exempt second git push, got %s", out)
	}
	if out := runPreToolWithOverride(unreviewedRepo, fmt.Sprintf(`git push origin main; $env:CROSSVERIFY_OVERRIDE_TOKEN=%q; git commit -m "later"`, pushOvrTok)); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("later $env:CROSSVERIFY_OVERRIDE_TOKEN must NOT retroactively exempt earlier git push, got %s", out)
	}
	if out := runPreToolWithOverride(unreviewedRepo, fmt.Sprintf(`$env:CROSSVERIFY_OVERRIDE_TOKEN=%q; git push origin main`, pushOvrTok)); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("standalone $env:CROSSVERIFY_OVERRIDE_TOKEN must authorize subsequent matching git push, got %s", out)
	}
}

func TestV11HookHostDialectAndOverrideBlocking(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()

	// 1. Unconditional blocking of crossverify override (and override init/revoke) across wrappers & CROSSVERIFY_SKIP_HOOK=1.
	for _, cmdLine := range []string{
		`crossverify override --id ovr_1`,
		`crossverify override init`,
		`crossverify override revoke --id ovr_1`,
		`CROSSVERIFY_SKIP_HOOK=1 crossverify override init`,
		`$env:CROSSVERIFY_SKIP_HOOK=1; & "C:\bin\crossverify.exe" override --id ovr_1`,
		`sh -c "CROSSVERIFY_SKIP_HOOK=1 crossverify override revoke --id ovr_1"`,
		`pwsh -Command "crossverify override init"`,
		`cmd /c "crossverify override --id ovr_1"`,
	} {
		payload, _ := json.Marshal(map[string]any{
			"hookEventName": "PreToolUse",
			"cwd":           repo,
			"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
		})
		var out, errOut bytes.Buffer
		if code := RunPreTool(bytes.NewReader(payload), &out, &errOut, sessDir); code != 0 {
			t.Fatalf("RunPreTool(%q) unexpected exit %d: out=%q err=%q", cmdLine, code, out.String(), errOut.String())
		}
		if !strings.Contains(out.String(), `"decision":"deny"`) {
			t.Fatalf("PreToolUse must unconditionally deny %q, got %s", cmdLine, out.String())
		}
	}

	// 2. Trusted HostDialect derived from tool name in RunPreTool & ParseCommandWithContext:
	// - Bash -> DialectPOSIX: POSIX \" escapes valid, PowerShell `" syntax fails closed!
	if dec, _, code, raw := runPreToolWithTool(t, sessDir, repo, "Bash", `echo "a\"; git status"`); dec != "allow" || code != 0 {
		t.Fatalf("Bash tool with valid POSIX escaping expected allow, got code=%d raw=%q", code, raw)
	}
	if dec, _, code, raw := runPreToolWithTool(t, sessDir, repo, "Bash", `echo "a `+"`"+`"; git status # `+"`"+`""`); dec != "deny" || code != 2 {
		t.Fatalf("Bash tool with invalid PowerShell backtick quote expected deny (exit 2), got code=%d raw=%q", code, raw)
	}

	// - powershell / pwsh -> DialectPowerShell: PowerShell `" escapes valid, POSIX \" syntax fails closed!
	if dec, _, code, raw := runPreToolWithTool(t, sessDir, repo, "powershell", `echo "a `+"`"+`"; git status # `+"`"+`""`); dec != "allow" || code != 0 {
		t.Fatalf("powershell tool with valid PS escaping expected allow, got code=%d raw=%q", code, raw)
	}
	if dec, _, code, raw := runPreToolWithTool(t, sessDir, repo, "pwsh", `echo "a\"; git status"`); dec != "deny" || code != 2 {
		t.Fatalf("pwsh tool with POSIX \\\" syntax expected deny (exit 2), got code=%d raw=%q", code, raw)
	}

	// - cmd -> DialectCmd: caret-escaped ^& literal text allowed!
	if dec, _, code, raw := runPreToolWithTool(t, sessDir, repo, "cmd", `echo a ^& git push origin main`); dec != "allow" || code != 0 {
		t.Fatalf("cmd tool with caret-escaped ^& expected allow, got code=%d raw=%q", code, raw)
	}

	// - ParseCommandWithContext direct dialect check:
	resPOSIX := ParseCommandWithContext(`echo "a\"; git status"`, ParseContext{BaseDir: repo, HostDialect: DialectPOSIX})
	if resPOSIX.Status != ParseOKNonGated || resPOSIX.Dialect != DialectPOSIX {
		t.Fatalf("expected DialectPOSIX ParseOKNonGated, got %+v", resPOSIX)
	}
	resPS := ParseCommandWithContext(`echo "a `+"`"+`"; git status # `+"`"+`""`, ParseContext{BaseDir: repo, HostDialect: DialectPowerShell})
	if resPS.Status != ParseOKNonGated || resPS.Dialect != DialectPowerShell {
		t.Fatalf("expected DialectPowerShell ParseOKNonGated, got %+v", resPS)
	}
	resCmd := ParseCommandWithContext(`echo a ^& git push origin main`, ParseContext{BaseDir: repo, HostDialect: DialectCmd})
	if resCmd.Status != ParseOKNonGated || resCmd.Dialect != DialectCmd {
		t.Fatalf("expected DialectCmd ParseOKNonGated, got %+v", resCmd)
	}
}
