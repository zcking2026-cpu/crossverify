package integration

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/cli"
	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/hook"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

type parityEnv struct {
	t          *testing.T
	root       string
	bareDir    string
	repoDir    string
	sessDir    string
	authPath   string
	testBin    string
	store      *session.Store
	auth       *hook.Authorizer
	normRepo   string
	normGitDir string
}

var (
	paritySeedOnce      sync.Once
	paritySeedDir       string
	paritySeedBareDir   string
	paritySeedRepoDir   string
	paritySeedErr       error
	parityAuthSeedOnce  sync.Once
	parityAuthSeedBytes []byte
	parityAuthSeedErr   error
)

func ensureParitySeedRepos(t *testing.T) (bareDir, repoDir string) {
	t.Helper()
	paritySeedOnce.Do(func() {
		root, err := os.MkdirTemp("", "crossverify-parity-seed-*")
		if err != nil {
			paritySeedErr = fmt.Errorf("mkdirtemp parity seed: %w", err)
			return
		}
		paritySeedDir = root
		seedBare := filepath.Join(root, "remote.git")
		seedRepo := filepath.Join(root, "repo")
		seedSess := filepath.Join(root, "sessions")
		for _, d := range []string{seedBare, seedRepo, seedSess} {
			if err := os.MkdirAll(d, 0o755); err != nil {
				paritySeedErr = fmt.Errorf("mkdir %s: %w", d, err)
				return
			}
		}
		gitSteps := [][]string{
			{seedBare, "init", "--bare"},
			{seedRepo, "init", "-b", "main"},
			{seedRepo, "config", "user.name", "Parity Tester"},
			{seedRepo, "config", "user.email", "parity@example.com"},
			{seedRepo, "remote", "add", "origin", seedBare},
		}
		for _, step := range gitSteps {
			if out, err := runGitCmd(step[0], seedSess, nil, step[1:]...); err != nil {
				paritySeedErr = fmt.Errorf("seed git %v failed: %w\n%s", step[1:], err, out)
				return
			}
		}
		appPath := filepath.Join(seedRepo, "app.go")
		if err := os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 1 }\n"), 0o600); err != nil {
			paritySeedErr = fmt.Errorf("write seed app.go: %w", err)
			return
		}
		for _, step := range [][]string{
			{seedRepo, "add", "app.go"},
			{seedRepo, "commit", "-m", "base"},
		} {
			if out, err := runGitCmd(step[0], seedSess, nil, step[1:]...); err != nil {
				paritySeedErr = fmt.Errorf("seed git %v failed: %w\n%s", step[1:], err, out)
				return
			}
		}
		// Remove unused git *.sample hook templates from the seed repos so each
		// per-test copy avoids ~26 unnecessary file writes and cleanup ops.
		for _, hooksDir := range []string{filepath.Join(seedBare, "hooks"), filepath.Join(seedRepo, ".git", "hooks")} {
			entries, rerr := os.ReadDir(hooksDir)
			if rerr != nil {
				continue
			}
			for _, ent := range entries {
				if !ent.IsDir() && strings.HasSuffix(ent.Name(), ".sample") {
					_ = os.Remove(filepath.Join(hooksDir, ent.Name()))
				}
			}
		}
		paritySeedBareDir = seedBare
		paritySeedRepoDir = seedRepo
	})
	if paritySeedErr != nil {
		t.Fatalf("%v", paritySeedErr)
	}
	return paritySeedBareDir, paritySeedRepoDir
}

func ensureParitySeedOverrideAuth(t *testing.T) []byte {
	t.Helper()
	parityAuthSeedOnce.Do(func() {
		tmpDir, err := os.MkdirTemp("", "crossverify-parity-auth-*")
		if err != nil {
			parityAuthSeedErr = fmt.Errorf("mkdirtemp parity auth seed: %w", err)
			return
		}
		defer os.RemoveAll(tmpDir)
		seedAuthPath := filepath.Join(tmpDir, "override_auth.json")
		if err := session.InitHumanOverrideAuth(seedAuthPath, "parity-passphrase-1", time.Now().UTC().Truncate(time.Second)); err != nil {
			parityAuthSeedErr = fmt.Errorf("seed InitHumanOverrideAuth: %w", err)
			return
		}
		raw, err := os.ReadFile(seedAuthPath)
		if err != nil {
			parityAuthSeedErr = fmt.Errorf("read seed override_auth.json: %w", err)
			return
		}
		parityAuthSeedBytes = raw
	})
	if parityAuthSeedErr != nil {
		t.Fatalf("%v", parityAuthSeedErr)
	}
	return parityAuthSeedBytes
}

func copyDirRecursive(src, dst string) error {
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := dst
		if rel != "." {
			target = filepath.Join(dst, rel)
		}
		if d.IsDir() {
			return os.MkdirAll(target, 0o755)
		}
		if d.Type()&os.ModeSymlink != 0 {
			linkTarget, err := os.Readlink(p)
			if err != nil {
				return err
			}
			return os.Symlink(linkTarget, target)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		// Ensure owner-writable bit so copied git objects remain removable on all OSes
		// while preserving 0600 on source files and 0755 on executable files.
		perm := info.Mode().Perm() | 0o200
		return os.WriteFile(target, data, perm)
	})
}

func newParityEnv(t *testing.T, withOverrideAuth bool) *parityEnv {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	seedBareDir, seedRepoDir := ensureParitySeedRepos(t)

	root := t.TempDir()
	bareDir := filepath.Join(root, "remote.git")
	repoDir := filepath.Join(root, "repo")
	sessDir := filepath.Join(root, "sessions")
	authPath := filepath.Join(root, "override_auth.json")
	if err := os.MkdirAll(sessDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", sessDir, err)
	}
	if err := copyDirRecursive(seedBareDir, bareDir); err != nil {
		t.Fatalf("copy seed bare repo: %v", err)
	}
	if err := copyDirRecursive(seedRepoDir, repoDir); err != nil {
		t.Fatalf("copy seed work repo: %v", err)
	}
	// Explicitly rebind private origin remote so pushes never touch any shared seed remote.
	mustGit(t, repoDir, sessDir, nil, "remote", "set-url", "origin", bareDir)

	installHelperGitHooks(t, filepath.Join(repoDir, ".git", "hooks"), testBin, authPath)

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	if withOverrideAuth {
		seedAuth := ensureParitySeedOverrideAuth(t)
		if err := os.WriteFile(authPath, seedAuth, 0o600); err != nil {
			t.Fatalf("write private override_auth.json: %v", err)
		}
	}
	normRepo, err := config.NormalizeWorkspacePath(repoDir)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath repo: %v", err)
	}
	normGitDir, err := config.NormalizeWorkspacePath(filepath.Join(repoDir, ".git"))
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath gitdir: %v", err)
	}
	return &parityEnv{
		t:          t,
		root:       root,
		bareDir:    bareDir,
		repoDir:    repoDir,
		sessDir:    sessDir,
		authPath:   authPath,
		testBin:    testBin,
		store:      store,
		auth:       hook.NewAuthorizerWithOverrideAuth(sessDir, authPath),
		normRepo:   normRepo,
		normGitDir: normGitDir,
	}
}

func (e *parityEnv) runPreTool(dir, cmdLine string) (decision, reason string) {
	e.t.Helper()
	if dir == "" {
		dir = e.repoDir
	}
	payload, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           dir,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": cmdLine}},
	})
	var out, errOut bytes.Buffer
	if code := hook.RunPreToolWithOverrideAuth(bytes.NewReader(payload), &out, &errOut, e.sessDir, e.authPath); code != 0 {
		e.t.Fatalf("RunPreToolWithOverrideAuth(%q) exit=%d out=%q err=%q", cmdLine, code, out.String(), errOut.String())
	}
	var resp map[string]string
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		e.t.Fatalf("decode PreToolUse JSON %q: %v", out.String(), err)
	}
	return resp["decision"], resp["reason"]
}

func (e *parityEnv) runPreCommit(dir string, extraEnv ...string) (int, string) {
	e.t.Helper()
	if dir == "" {
		dir = e.repoDir
	}
	for _, kv := range extraEnv {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			e.t.Setenv(k, v)
		}
	}
	var out, errOut bytes.Buffer
	code := hook.RunGitPreCommitWithOverrideAuth(dir, &out, &errOut, e.sessDir, e.authPath)
	return code, errOut.String()
}

func (e *parityEnv) runPrePush(dir, prePushStdin string, extraEnv ...string) (int, string) {
	e.t.Helper()
	if dir == "" {
		dir = e.repoDir
	}
	for _, kv := range extraEnv {
		k, v, ok := strings.Cut(kv, "=")
		if ok {
			e.t.Setenv(k, v)
		}
	}
	var out, errOut bytes.Buffer
	code := hook.RunGitPrePushWithOverrideAuth(dir, strings.NewReader(prePushStdin), &out, &errOut, e.sessDir, e.authPath)
	return code, errOut.String()
}

func (e *parityEnv) saveV2Pass(auditID, workspaceDir string, now time.Time) *persistence.Session {
	e.t.Helper()
	if workspaceDir == "" {
		workspaceDir = e.repoDir
	}
	sb, err := sandbox.New(workspaceDir, nil, nil)
	if err != nil {
		e.t.Fatalf("sandbox.New(%s): %v", workspaceDir, err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	if !gc.Available {
		e.t.Fatalf("CollectTrustedGitContext unavailable for %s", workspaceDir)
	}
	sess := &persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: workspaceDir,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     now,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sess, &gc, gate.CurrentPolicyVersion, "digest_"+auditID, now)
	if err := e.store.Save(sess); err != nil {
		e.t.Fatalf("store.Save(%s): %v", auditID, err)
	}
	return sess
}

func (e *parityEnv) writeRawOverride(rawTok string, rec persistence.HumanOverride) {
	e.t.Helper()
	ovrID, _, ok := strings.Cut(rawTok, ".")
	if !ok {
		e.t.Fatalf("invalid rawTok %q", rawTok)
	}
	sum := sha256.Sum256([]byte(rawTok))
	rec.OverrideID = ovrID
	rec.TokenSHA256 = hex.EncodeToString(sum[:])
	dir := filepath.Join(e.sessDir, "overrides")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		e.t.Fatalf("mkdir overrides: %v", err)
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		e.t.Fatalf("marshal override: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, ovrID+".json"), data, 0o600); err != nil {
		e.t.Fatalf("write override JSON: %v", err)
	}
}

func (e *parityEnv) authFP() string {
	e.t.Helper()
	fp, err := session.LoadOverrideAuthFingerprint(e.authPath)
	if err != nil {
		e.t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	return fp
}

func (e *parityEnv) assertNoSessionsExist() {
	e.t.Helper()
	sessions, err := e.store.ListSessions()
	if err != nil {
		e.t.Fatalf("ListSessions: %v", err)
	}
	if len(sessions) != 0 {
		e.t.Fatalf("clean override-only store MUST have 0 PASS/HumanApproval sessions, found %d", len(sessions))
	}
}

func clearHookEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"CROSSVERIFY_HOOK_MODE",
		"CROSSVERIFY_STRICT_COMMIT_GATE",
		"CROSSVERIFY_OVERRIDE_TOKEN",
		"CROSSVERIFY_SKIP_HOOK",
		"GIT_DIR",
		"GIT_WORK_TREE",
		"GIT_INDEX_FILE",
		"GIT_COMMON_DIR",
		"GIT_OBJECT_DIRECTORY",
		"GIT_ALTERNATE_OBJECT_DIRECTORIES",
		"GIT_CONFIG_GLOBAL",
		"GIT_CONFIG_SYSTEM",
	} {
		t.Setenv(k, "")
	}
}

func TestHookDifferential16ScenarioMatrix(t *testing.T) {
	clearHookEnv(t)
	t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")

	// Scenario 1: No PASS (1a main commit + feature exemption vs Auth, 1b push, 1c main merge).
	t.Run("01_No_PASS", func(t *testing.T) {
		e := newParityEnv(t, false)
		now := time.Now().UTC()
		mainHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")

		// 1a: main commit -> ParseOKGated, DENY(DenialNoValidPass) across PreTool, PreCommit, Auth, real git commit blocked.
		if err := os.WriteFile(filepath.Join(e.repoDir, "app.go"), []byte("package app\nfunc Base() int { return 11 }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
		if res := hook.ParseCommand(`git commit -m "no pass"`, e.repoDir); res.Status != hook.ParseOKGated {
			t.Fatalf("1a Parse expected ParseOKGated, got %+v", res)
		}
		if dec, _ := e.runPreTool(e.repoDir, `git commit -m "no pass"`); dec != "deny" {
			t.Fatalf("1a PreTool expected deny, got %s", dec)
		}
		if code, _ := e.runPreCommit(e.repoDir); code != 1 {
			t.Fatalf("1a PreCommit expected exit 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("1a Auth expected DenialNoValidPass, got %+v", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, nil, "commit", "-m", "no pass"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("1a real git commit expected block, err=%v out=%q", err, out)
		}
		if gotHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD"); gotHead != mainHead {
			t.Fatalf("1a main HEAD changed unexpectedly: %s != %s", gotHead, mainHead)
		}

		// 1b: push -> ParseOKGated, DENY(DenialNoValidPass) across PreTool, PrePush, Auth, bare remote unchanged.
		if res := hook.ParseCommand(`git push origin main`, e.repoDir); res.Status != hook.ParseOKGated {
			t.Fatalf("1b Parse expected ParseOKGated, got %+v", res)
		}
		if dec, _ := e.runPreTool(e.repoDir, `git push origin main`); dec != "deny" {
			t.Fatalf("1b PreTool expected deny, got %s", dec)
		}
		pushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainHead, strings.Repeat("0", 40))
		if code, _ := e.runPrePush(e.repoDir, pushLine); code != 1 {
			t.Fatalf("1b PrePush expected exit 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainHead}}, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("1b Auth expected DenialNoValidPass, got %+v", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("1b real git push expected block, err=%v out=%q", err, out)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")

		// 1c: main merge (no native git-pre-merge hook) -> ParseOKGated, DENY(DenialNoValidPass) across PreTool & Auth.
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "feat")
		// Non-strict feature-branch commit exemption in PreTool & PreCommit vs strict Auth.
		if dec, _ := e.runPreTool(e.repoDir, `git commit -m "wip feat"`); dec != "allow" {
			t.Fatalf("1a feature-branch PreTool expected allow, got %s", dec)
		}
		if code, _ := e.runPreCommit(e.repoDir); code != 0 {
			t.Fatalf("1a feature-branch PreCommit expected allow (0), got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("1a strict Auth on feature branch expected DenialNoValidPass, got %+v", dec)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "wip feat")
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")
		if res := hook.ParseCommand(`git merge feat`, e.repoDir); res.Status != hook.ParseOKGated {
			t.Fatalf("1c Parse expected ParseOKGated, got %+v", res)
		}
		if dec, _ := e.runPreTool(e.repoDir, `git merge feat`); dec != "deny" {
			t.Fatalf("1c PreTool merge expected deny, got %s", dec)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryMerge, WorkDir: e.repoDir, TargetRefs: []string{"feat"}, Now: now}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("1c Auth merge expected DenialNoValidPass, got %+v", dec)
		}
		if gotHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main"); gotHead != mainHead {
			t.Fatalf("1c main HEAD changed unexpectedly: %s != %s", gotHead, mainHead)
		}
	})

	// Scenario 2: Valid v2 PASS (incl. git commit -am "msg", annotated tag push, and main merge).
	t.Run("02_Valid_v2_PASS", func(t *testing.T) {
		e := newParityEnv(t, false)
		now := time.Now().UTC()

		// 2a commit with `git commit -am "msg"`
		if err := os.WriteFile(filepath.Join(e.repoDir, "app.go"), []byte("package app\nfunc Base() int { return 2 }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
		e.saveV2Pass("aud_2a", e.repoDir, now)

		if res := hook.ParseCommand(`git commit -am "reviewed via -am"`, e.repoDir); res.Status != hook.ParseOKGated || len(res.Targets) != 1 {
			t.Fatalf("2a Parse(-am) expected ParseOKGated, got %+v", res)
		}
		if dec, reason := e.runPreTool(e.repoDir, `git commit -am "reviewed via -am"`); dec != "allow" {
			t.Fatalf("2a PreTool(-am) expected allow, got %s (%s)", dec, reason)
		}
		if code, errStr := e.runPreCommit(e.repoDir); code != 0 {
			t.Fatalf("2a PreCommit expected 0, got %d (%s)", code, errStr)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); !dec.Allowed || dec.AuthorizedBy != "pass_binding" {
			t.Fatalf("2a Auth expected allow(pass_binding), got %+v", dec)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-am", "reviewed via -am")
		if msg := mustGit(t, e.repoDir, e.sessDir, nil, "log", "-1", "--pretty=%s"); msg != "reviewed via -am" {
			t.Fatalf("2a commit message = %q, want %q", msg, "reviewed via -am")
		}

		// 2a-parity: prospective auto-stage (`git commit -am`) with real installed .git/hooks/pre-commit.
		t.Run("2a_prospective_autostage_am_parity", func(t *testing.T) {
			ep := newParityEnv(t, true)
			tNow := time.Now().UTC()
			appPath := filepath.Join(ep.repoDir, "app.go")

			// (i) Reviewed unstaged tracked edit (saveV2Pass WITHOUT `git add`) ->
			// plain `git commit` denies, `git commit -am` allows in PreToolUse without touching `.git/index`,
			// and real `git commit -am` succeeds through installed .git/hooks/pre-commit with exact reviewed content.
			reviewedContentV1 := "package app\nfunc Base() int { return 201 }\n"
			if err := os.WriteFile(appPath, []byte(reviewedContentV1), 0o600); err != nil {
				t.Fatalf("write app.go (i): %v", err)
			}
			ep.saveV2Pass("aud_2a_unstaged", ep.repoDir, tNow)

			if dec, _ := ep.runPreTool(ep.repoDir, `git commit -m "unstaged without -a"`); dec != "deny" {
				t.Fatalf("2a-parity(i) PreTool without -a on unstaged edit MUST deny, got %s", dec)
			}
			beforeStage := mustGit(t, ep.repoDir, ep.sessDir, nil, "ls-files", "--stage")
			if dec, reason := ep.runPreTool(ep.repoDir, `git commit -am "unstaged reviewed"`); dec != "allow" {
				t.Fatalf("2a-parity(i) PreTool(-am) on reviewed unstaged edit expected allow, got %s (%s)", dec, reason)
			}
			if cached := mustGit(t, ep.repoDir, ep.sessDir, nil, "diff", "--cached", "--name-only"); cached != "" {
				t.Fatalf("2a-parity(i) live .git/index mutated by PreToolUse; cached=%q", cached)
			}
			if afterStage := mustGit(t, ep.repoDir, ep.sessDir, nil, "ls-files", "--stage"); afterStage != beforeStage {
				t.Fatalf("2a-parity(i) live .git/index stage entries mutated: before=%q after=%q", beforeStage, afterStage)
			}
			rawStatCmd := exec.Command("git", "-C", ep.repoDir, "status", "--porcelain=v1")
			rawStatCmd.Env = sanitizedGitEnv(ep.sessDir)
			rawStatOut, rerr := rawStatCmd.CombinedOutput()
			if rerr != nil || strings.TrimRight(string(rawStatOut), "\r\n") != " M app.go" {
				t.Fatalf("2a-parity(i) expected unstaged ' M app.go' before commit, err=%v out=%q", rerr, string(rawStatOut))
			}
			if dec := ep.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: ep.repoDir, AutoStageAll: true, Now: tNow}); !dec.Allowed || dec.AuthorizedBy != "pass_binding" {
				t.Fatalf("2a-parity(i) Auth(AutoStageAll=true) expected allow(pass_binding), got %+v", dec)
			}
			mustGit(t, ep.repoDir, ep.sessDir, nil, "commit", "-am", "unstaged reviewed")
			if got := mustGit(t, ep.repoDir, ep.sessDir, nil, "show", "HEAD:app.go"); got != strings.TrimSpace(reviewedContentV1) {
				t.Fatalf("2a-parity(i) committed app.go = %q, want %q", got, strings.TrimSpace(reviewedContentV1))
			}

			// (ii) Reviewed unstaged tracked edit authorized via commit HumanOverride (no PASS session).
			epOvr := newParityEnv(t, true)
			epOvr.assertNoSessionsExist()
			ovrAppPath := filepath.Join(epOvr.repoDir, "app.go")
			overrideContent := "package app\nfunc Base() int { return 202 }\n"
			if err := os.WriteFile(ovrAppPath, []byte(overrideContent), 0o600); err != nil {
				t.Fatalf("write app.go (ii): %v", err)
			}
			sbOvr, err := sandbox.New(epOvr.repoDir, nil, nil)
			if err != nil {
				t.Fatalf("sandbox.New (ii): %v", err)
			}
			gcOvr := sbOvr.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
			commitTok, err := epOvr.store.CreateHumanOverride(&persistence.HumanOverride{
				WorkspacePath: epOvr.normRepo, GitDir: epOvr.normGitDir, Action: "commit", Reason: "unstaged commit -am override",
				AuthFingerprint: epOvr.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: tNow, ExpiresAt: tNow.Add(15 * time.Minute),
				CommitBinding: session.BuildPassBinding(&gcOvr, gate.CurrentPolicyVersion, "", tNow),
			})
			if err != nil {
				t.Fatalf("CreateHumanOverride commit (ii): %v", err)
			}
			if dec, reason := epOvr.runPreTool(epOvr.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -am "override unstaged"`, commitTok)); dec != "allow" {
				t.Fatalf("2a-parity(ii) PreTool(-am) with commit HumanOverride expected allow, got %s (%s)", dec, reason)
			}
			if cached := mustGit(t, epOvr.repoDir, epOvr.sessDir, nil, "diff", "--cached", "--name-only"); cached != "" {
				t.Fatalf("2a-parity(ii) live .git/index mutated by PreToolUse; cached=%q", cached)
			}
			mustGit(t, epOvr.repoDir, epOvr.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + commitTok}, "commit", "-am", "override unstaged")
			if got := mustGit(t, epOvr.repoDir, epOvr.sessDir, nil, "show", "HEAD:app.go"); got != strings.TrimSpace(overrideContent) {
				t.Fatalf("2a-parity(ii) committed app.go = %q, want %q", got, strings.TrimSpace(overrideContent))
			}

			// (iii) Mismatched (post-PASS mutated) unstaged tracked edit -> PreToolUse DENIES and real `git commit -am` fails via installed pre-commit.
			if err := os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 203 }\n"), 0o600); err != nil {
				t.Fatalf("write app.go (iii): %v", err)
			}
			ep.saveV2Pass("aud_2a_mutated", ep.repoDir, tNow)
			if err := os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 204 }\n"), 0o600); err != nil {
				t.Fatalf("mutate app.go (iii): %v", err)
			}
			headBeforeMut := mustGit(t, ep.repoDir, ep.sessDir, nil, "rev-parse", "HEAD")
			if dec, _ := ep.runPreTool(ep.repoDir, `git commit -am "mutated"`); dec != "deny" {
				t.Fatalf("2a-parity(iii) PreTool(-am) on mutated edit MUST deny, got %s", dec)
			}
			if out, cerr := runGitCmd(ep.repoDir, ep.sessDir, nil, "commit", "-am", "mutated"); cerr == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("2a-parity(iii) real `git commit -am` expected block via installed pre-commit, err=%v out=%q", cerr, out)
			}
			if headAfterMut := mustGit(t, ep.repoDir, ep.sessDir, nil, "rev-parse", "HEAD"); headAfterMut != headBeforeMut {
				t.Fatalf("2a-parity(iii) HEAD moved unexpectedly: %s != %s", headAfterMut, headBeforeMut)
			}

			// (iv) Reviewed untracked file (`??`) alongside tracked edit -> PreToolUse DENIES (DenialReviewedChangeUnstaged)
			// AND real `git commit -am` fires installed pre-commit and fails because `-a` does not stage untracked files.
			if err := os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 205 }\n"), 0o600); err != nil {
				t.Fatalf("write app.go (iv): %v", err)
			}
			if err := os.WriteFile(filepath.Join(ep.repoDir, "untracked_new.go"), []byte("package app\nfunc Untracked() {}\n"), 0o600); err != nil {
				t.Fatalf("write untracked_new.go (iv): %v", err)
			}
			ep.saveV2Pass("aud_2a_untracked", ep.repoDir, tNow)
			if dec, reason := ep.runPreTool(ep.repoDir, `git commit -am "untracked"`); dec != "deny" || !strings.Contains(reason, "unstaged") {
				t.Fatalf("2a-parity(iv) PreTool(-am) with reviewed untracked file MUST deny citing unstaged, got dec=%s reason=%q", dec, reason)
			}
			if dec := ep.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: ep.repoDir, AutoStageAll: true, Now: tNow}); dec.Allowed || dec.Code != hook.DenialReviewedChangeUnstaged {
				t.Fatalf("2a-parity(iv) Auth(AutoStageAll=true) expected DenialReviewedChangeUnstaged, got %+v", dec)
			}
			if out, cerr := runGitCmd(ep.repoDir, ep.sessDir, nil, "commit", "-am", "untracked"); cerr == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("2a-parity(iv) real `git commit -am` expected block via installed pre-commit, err=%v out=%q", cerr, out)
			}
			if headAfterUntracked := mustGit(t, ep.repoDir, ep.sessDir, nil, "rev-parse", "HEAD"); headAfterUntracked != headBeforeMut {
				t.Fatalf("2a-parity(iv) HEAD moved unexpectedly: %s != %s", headAfterUntracked, headBeforeMut)
			}
		})

		// 2b push branch + annotated tag
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mustGit(t, e.repoDir, e.sessDir, nil, "tag", "-a", "v1.0", "-m", "release v1.0", "main")
		tagObjOID := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/tags/v1.0")
		if tagObjOID == mainSHA {
			t.Fatalf("expected annotated tag OID != commit SHA")
		}
		if dec, reason := e.runPreTool(e.repoDir, `git push origin main v1.0`); dec != "allow" {
			t.Fatalf("2b PreTool push main+v1.0 expected allow, got %s (%s)", dec, reason)
		}
		pushLines := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\nrefs/tags/v1.0 %s refs/tags/v1.0 %s\n",
			mainSHA, strings.Repeat("0", 40), tagObjOID, strings.Repeat("0", 40))
		if code, errStr := e.runPrePush(e.repoDir, pushLines); code != 0 {
			t.Fatalf("2b PrePush main+v1.0 expected 0, got %d (%s)", code, errStr)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{
				{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA},
				{Ref: "refs/tags/v1.0", RemoteRef: "refs/tags/v1.0", CommitSHA: tagObjOID},
			},
			Now: now,
		}); !dec.Allowed || dec.AuthorizedBy != "pass_binding" {
			t.Fatalf("2b Auth expected allow(pass_binding), got %+v", dec)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "push", "origin", "main", "v1.0")
		assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/heads/main", mainSHA)
		assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/tags/v1.0", tagObjOID)

		// 2c merge feat into main when PASS matches feat's tree
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "feat")
		if err := os.WriteFile(filepath.Join(e.repoDir, "feat.go"), []byte("package app\nfunc Feat() int { return 22 }\n"), 0o600); err != nil {
			t.Fatalf("write feat.go: %v", err)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "feat.go")
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "feat c1")
		featSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat")
		e.saveV2Pass("aud_2c", e.repoDir, now)
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")
		if dec, reason := e.runPreTool(e.repoDir, `git merge feat`); dec != "allow" {
			t.Fatalf("2c PreTool merge expected allow, got %s (%s)", dec, reason)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryMerge, WorkDir: e.repoDir, TargetRefs: []string{"feat"}, Now: now}); !dec.Allowed || dec.AuthorizedBy != "pass_binding" {
			t.Fatalf("2c Auth merge expected allow, got %+v", dec)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "merge", "--ff-only", "feat")
		if got := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main"); got != featSHA {
			t.Fatalf("2c main HEAD = %s, want %s", got, featSHA)
		}
	})

	// Scenario 3: Expired PASS (mutate PassBinding.BoundAt AND Session.UpdatedAt to now - 61m).
	t.Run("03_Expired_PASS", func(t *testing.T) {
		e := newParityEnv(t, false)
		oldTime := time.Now().UTC().Add(-61 * time.Minute)
		if err := os.WriteFile(filepath.Join(e.repoDir, "app.go"), []byte("package app\nfunc Base() int { return 3 }\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
		sess := e.saveV2Pass("aud_3_exp", e.repoDir, oldTime)
		sess.PassBinding.BoundAt = oldTime
		sess.UpdatedAt = oldTime
		if err := e.store.Save(sess); err != nil {
			t.Fatalf("save expired pass: %v", err)
		}
		headSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")

		if dec, _ := e.runPreTool(e.repoDir, `git commit -m "expired"`); dec != "deny" {
			t.Fatalf("3 PreTool commit expected deny, got %s", dec)
		}
		if code, _ := e.runPreCommit(e.repoDir); code != 1 {
			t.Fatalf("3 PreCommit expected exit 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: time.Now().UTC()}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("3 Auth commit expected DenialNoValidPass, got %+v", dec)
		}
		if dec, _ := e.runPreTool(e.repoDir, `git push origin main`); dec != "deny" {
			t.Fatalf("3 PreTool push expected deny, got %s", dec)
		}
		pushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, strings.Repeat("0", 40))
		if code, _ := e.runPrePush(e.repoDir, pushLine); code != 1 {
			t.Fatalf("3 PrePush expected exit 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: headSHA}},
			Now:            time.Now().UTC(),
		}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("3 Auth push expected DenialNoValidPass, got %+v", dec)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")
	})

	// Scenario 4: Modified after PASS (4a workspace drift vs 4b outgoing object drift + same-tree amend + LFS drift).
	t.Run("04_Modified_After_PASS", func(t *testing.T) {
		// 4a Commit workspace drift (dirty edit, deletion, index/worktree diverged) + clean PrePush with dirty unrelated file.
		t.Run("4a_commit_workspace_drift", func(t *testing.T) {
			e := newParityEnv(t, false)
			now := time.Now().UTC()
			appPath := filepath.Join(e.repoDir, "app.go")
			extraPath := filepath.Join(e.repoDir, "extra.go")
			_ = os.WriteFile(extraPath, []byte("package app\nfunc Extra() {}\n"), 0o600)
			mustGit(t, e.repoDir, e.sessDir, nil, "add", "extra.go")
			mustGit(t, e.repoDir, e.sessDir, nil, "commit", "--no-verify", "-m", "add extra")

			_ = os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 4 }\n"), 0o600)
			mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
			e.saveV2Pass("aud_4a", e.repoDir, now)

			// Dirty file edit (staged new edit) -> DenialSnapshotMismatch
			_ = os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 401 }\n"), 0o600)
			if dec, _ := e.runPreTool(e.repoDir, `git commit -m "drift"`); dec != "deny" {
				t.Fatalf("4a dirty edit PreTool expected deny, got %s", dec)
			}
			if code, _ := e.runPreCommit(e.repoDir); code != 1 {
				t.Fatalf("4a dirty edit PreCommit expected 1, got %d", code)
			}
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != hook.DenialIndexWorktreeDiverged {
				t.Fatalf("4a unstaged edit over staged app.go expected DenialIndexWorktreeDiverged, got %+v", dec)
			}
			mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != hook.DenialSnapshotMismatch {
				t.Fatalf("4a staged content mismatch expected DenialSnapshotMismatch, got %+v", dec)
			}

			// Tracked deletion -> DenialFileDeleted
			_ = os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 4 }\n"), 0o600)
			mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
			_ = os.Remove(extraPath)
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != hook.DenialFileDeleted {
				t.Fatalf("4a deletion expected DenialFileDeleted, got %+v", dec)
			}
			mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "--", "extra.go")

			// Commit the PASS snapshot cleanly first, then dirty an unrelated file and verify PrePush STILL allows pushing unchanged commit!
			mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "reviewed 4a")
			reviewedHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")
			_ = os.WriteFile(filepath.Join(e.repoDir, "dirty_untracked.txt"), []byte("scratch"), 0o600)
			if dec, reason := e.runPreTool(e.repoDir, `git push origin main`); dec != "allow" {
				t.Fatalf("4a PrePush with dirty untracked file on unchanged reviewed commit expected allow, got %s (%s)", dec, reason)
			}
			mustGit(t, e.repoDir, e.sessDir, nil, "push", "origin", "main")
			assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/heads/main", reviewedHead)
		})

		// 4b Outgoing Git object drift (new commit changing tree vs positive same-tree amend vs LFS worktree drift).
		t.Run("4b_outgoing_object_drift_amend_and_lfs", func(t *testing.T) {
			e := newParityEnv(t, false)
			now := time.Now().UTC()
			appPath := filepath.Join(e.repoDir, "app.go")
			e.saveV2Pass("aud_4b_clean", e.repoDir, now)
			origHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")

			// Positive same-tree amend: identical tree allowed across PreTool, PrePush, Auth, and real git push!
			mustGit(t, e.repoDir, e.sessDir, nil, "commit", "--amend", "-m", "same tree amended")
			amendHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")
			if amendHead == origHead {
				t.Fatalf("expected new amend commit SHA != origHead")
			}
			if dec, reason := e.runPreTool(e.repoDir, `git push origin main`); dec != "allow" {
				t.Fatalf("4b same-tree amend PreTool push expected allow, got %s (%s)", dec, reason)
			}
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
				Action: hook.DeliveryPush, WorkDir: e.repoDir,
				TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: amendHead}}, Now: now,
			}); !dec.Allowed {
				t.Fatalf("4b same-tree amend Auth expected allow, got %+v", dec)
			}
			mustGit(t, e.repoDir, e.sessDir, nil, "push", "origin", "main")
			assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/heads/main", amendHead)

			// Content-changing commit -> DENY(DenialRefMismatch) across PreTool, PrePush, Auth, remote stays at amendHead.
			_ = os.WriteFile(appPath, []byte("package app\nfunc Base() int { return 402 }\n"), 0o600)
			mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
			mustGit(t, e.repoDir, e.sessDir, nil, "commit", "--no-verify", "-m", "drifted tree")
			driftHead := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")
			if dec, _ := e.runPreTool(e.repoDir, `git push origin main`); dec != "deny" {
				t.Fatalf("4b drifted commit PreTool expected deny, got %s", dec)
			}
			pushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", driftHead, amendHead)
			if code, _ := e.runPrePush(e.repoDir, pushLine); code != 1 {
				t.Fatalf("4b drifted commit PrePush expected exit 1, got %d", code)
			}
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
				Action: hook.DeliveryPush, WorkDir: e.repoDir,
				TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: driftHead}}, Now: now,
			}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
				t.Fatalf("4b drifted commit Auth expected DenialRefMismatch, got %+v", dec)
			}
			if out, err := runGitCmd(e.repoDir, e.sessDir, nil, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("4b real git push drifted commit expected block, err=%v out=%q", err, out)
			}
			assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/heads/main", amendHead)

			// LFS worktree object drift pinned to fallback branch (without running filter.lfs.clean).
			el := newParityEnv(t, false)
			sentinel := filepath.Join(el.root, "lfs_clean_pwned.txt")
			mustGit(t, el.repoDir, el.sessDir, nil, "config", "filter.lfs.clean", `sh -c 'echo pwn > "`+filepath.ToSlash(sentinel)+`"; cat'`)
			_ = os.WriteFile(filepath.Join(el.repoDir, ".gitattributes"), []byte("*.bin filter=lfs diff=lfs merge=lfs -text\n"), 0o600)
			mustGit(t, el.repoDir, el.sessDir, nil, "-c", "filter.lfs.clean=", "add", ".gitattributes")
			mustGit(t, el.repoDir, el.sessDir, nil, "-c", "filter.lfs.clean=", "commit", "--no-verify", "-m", "lfs attrs")
			hydrated := []byte("LFS_REVIEWED_WEIGHTS_V1")
			sum := sha256.Sum256(hydrated)
			_ = os.WriteFile(filepath.Join(el.repoDir, "weights.bin"), hydrated, 0o600)
			pointer := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", hex.EncodeToString(sum[:]), len(hydrated))
			hashCmd := exec.Command("git", "-C", el.repoDir, "hash-object", "-w", "--stdin")
			hashCmd.Env = sanitizedGitEnv(el.sessDir)
			hashCmd.Stdin = strings.NewReader(pointer)
			ptrOut, herr := hashCmd.CombinedOutput()
			if herr != nil {
				t.Fatalf("hash-object LFS pointer: %v\n%s", herr, string(ptrOut))
			}
			ptrOID := strings.TrimSpace(string(ptrOut))
			mustGit(t, el.repoDir, el.sessDir, nil, "update-index", "--add", "--cacheinfo", "100644,"+ptrOID+",weights.bin")
			el.saveV2Pass("aud_4b_lfs", el.repoDir, now)
			mustGit(t, el.repoDir, el.sessDir, nil, "-c", "filter.lfs.clean=", "commit", "--no-verify", "-m", "commit lfs ptr")
			lfsHead := mustGit(t, el.repoDir, el.sessDir, nil, "rev-parse", "HEAD")

			// Mutate hydrated worktree weights.bin -> fallback loop in commitMatchesBinding MUST catch LFS drift!
			_ = os.WriteFile(filepath.Join(el.repoDir, "weights.bin"), []byte("TAMPERED_LFS_WORKTREE_BYTES"), 0o600)
			if dec, _ := el.runPreTool(el.repoDir, `git push origin main`); dec != "deny" {
				t.Fatalf("4b LFS worktree drift PreTool expected deny, got %s", dec)
			}
			lfsPushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", lfsHead, strings.Repeat("0", 40))
			if code, _ := el.runPrePush(el.repoDir, lfsPushLine); code != 1 {
				t.Fatalf("4b LFS worktree drift PrePush expected 1, got %d", code)
			}
			if dec := el.auth.AuthorizeDelivery(hook.DeliveryRequest{
				Action: hook.DeliveryPush, WorkDir: el.repoDir,
				TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: lfsHead}}, Now: now,
			}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
				t.Fatalf("4b LFS worktree drift Auth expected DenialRefMismatch, got %+v", dec)
			}
			assertBareRemoteRefMissing(t, el.bareDir, el.sessDir, "refs/heads/main")
			if _, serr := os.Stat(sentinel); serr == nil {
				t.Fatalf("filter.lfs.clean executed during LFS verification!")
			}
		})
	})

	// Scenario 5: Incomplete Evidence (5a missing EvidenceDigest, 5b unsupported PolicyVersion, 5c GitUnavailable).
	t.Run("05_Incomplete_Evidence", func(t *testing.T) {
		for _, tc := range []struct {
			name     string
			mutate   func(*persistence.Session)
			wantCode hook.DenialCode
		}{
			{
				name: "5a_missing_evidence_digest",
				mutate: func(s *persistence.Session) {
					s.PassBinding.EvidenceDigest = ""
				},
				wantCode: hook.DenialNoValidPass,
			},
			{
				name: "5b_unsupported_policy_version",
				mutate: func(s *persistence.Session) {
					s.PassBinding.PolicyVersion = "v99.0"
				},
				wantCode: hook.DenialNoValidPass,
			},
			{
				name: "5c_git_unavailable",
				mutate: func(s *persistence.Session) {
					s.VerifiedGitUnavailable = true
					s.PassBinding.GitUnavailable = true
				},
				wantCode: hook.DenialGitUnavailablePass,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				e := newParityEnv(t, false)
				now := time.Now().UTC()
				sess := e.saveV2Pass("aud_"+tc.name, e.repoDir, now)
				tc.mutate(sess)
				if err := e.store.Save(sess); err != nil {
					t.Fatalf("save mutated session: %v", err)
				}
				headSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")

				if dec, _ := e.runPreTool(e.repoDir, `git commit -m "incomplete"`); dec != "deny" {
					t.Fatalf("%s PreTool commit expected deny", tc.name)
				}
				if code, _ := e.runPreCommit(e.repoDir); code != 1 {
					t.Fatalf("%s PreCommit expected 1", tc.name)
				}
				if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != tc.wantCode {
					t.Fatalf("%s Auth commit expected %s, got %+v", tc.name, tc.wantCode, dec)
				}
				if dec, _ := e.runPreTool(e.repoDir, `git push origin main`); dec != "deny" {
					t.Fatalf("%s PreTool push expected deny", tc.name)
				}
				pushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, strings.Repeat("0", 40))
				if code, _ := e.runPrePush(e.repoDir, pushLine); code != 1 {
					t.Fatalf("%s PrePush expected 1", tc.name)
				}
				if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
					Action: hook.DeliveryPush, WorkDir: e.repoDir,
					TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: headSHA}}, Now: now,
				}); dec.Allowed || dec.Code != tc.wantCode {
					t.Fatalf("%s Auth push expected %s, got %+v", tc.name, tc.wantCode, dec)
				}
				assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")
			})
		}
	})

	// Scenario 6: Wrong Workspace (Session.WorkspacePath points to separate temp repoB).
	t.Run("06_Wrong_Workspace", func(t *testing.T) {
		e := newParityEnv(t, false)
		repoB := t.TempDir()
		mustGit(t, repoB, e.sessDir, nil, "init", "-b", "main")
		mustGit(t, repoB, e.sessDir, nil, "config", "user.name", "B")
		mustGit(t, repoB, e.sessDir, nil, "config", "user.email", "b@e.com")
		_ = os.WriteFile(filepath.Join(repoB, "b.go"), []byte("package b\n"), 0o600)
		mustGit(t, repoB, e.sessDir, nil, "add", "b.go")
		mustGit(t, repoB, e.sessDir, nil, "commit", "-m", "b")

		now := time.Now().UTC()
		e.saveV2Pass("aud_wrong_ws", repoB, now)
		headSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD")

		if dec, _ := e.runPreTool(e.repoDir, `git commit -m "wrong ws"`); dec != "deny" {
			t.Fatalf("6 PreTool commit expected deny")
		}
		if code, _ := e.runPreCommit(e.repoDir); code != 1 {
			t.Fatalf("6 PreCommit expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, Now: now}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("6 Auth commit expected DenialNoValidPass, got %+v", dec)
		}
		if dec, _ := e.runPreTool(e.repoDir, `git push origin main`); dec != "deny" {
			t.Fatalf("6 PreTool push expected deny")
		}
		if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, strings.Repeat("0", 40))); code != 1 {
			t.Fatalf("6 PrePush expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: headSHA}}, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("6 Auth push expected DenialNoValidPass, got %+v", dec)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")
	})

	// Scenario 7: Wrong GitDir (PASS bound to main worktree .git, executed inside linked worktree or alternate --git-dir).
	t.Run("07_Wrong_GitDir", func(t *testing.T) {
		e := newParityEnv(t, false)
		now := time.Now().UTC()
		e.saveV2Pass("aud_main_gitdir", e.repoDir, now)

		wtDir := filepath.Join(e.root, "linked_wt")
		mustGit(t, e.repoDir, e.sessDir, nil, "worktree", "add", "-b", "wt-main-copy", wtDir, "main")
		wtHead := mustGit(t, wtDir, e.sessDir, nil, "rev-parse", "HEAD")

		// Enable strict commit mode to test worktree commit gate as well.
		t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")
		if dec, _ := e.runPreTool(wtDir, `git commit -m "wt"`); dec != "deny" {
			t.Fatalf("7 PreTool commit in worktree expected deny, got %s", dec)
		}
		if code, _ := e.runPreCommit(wtDir); code != 1 {
			t.Fatalf("7 PreCommit in worktree expected 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: wtDir, Now: now}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("7 Auth commit in worktree expected DenialNoValidPass, got %+v", dec)
		}
		t.Setenv("CROSSVERIFY_HOOK_MODE", "legacy")

		if dec, _ := e.runPreTool(wtDir, `git push origin wt-main-copy`); dec != "deny" {
			t.Fatalf("7 PreTool push in worktree expected deny, got %s", dec)
		}
		if code, _ := e.runPrePush(wtDir, fmt.Sprintf("refs/heads/wt-main-copy %s refs/heads/wt-main-copy %s\n", wtHead, strings.Repeat("0", 40))); code != 1 {
			t.Fatalf("7 PrePush in worktree expected 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: wtDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/wt-main-copy", RemoteRef: "refs/heads/wt-main-copy", CommitSHA: wtHead}}, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialNoValidPass {
			t.Fatalf("7 Auth push in worktree expected DenialNoValidPass, got %+v", dec)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/wt-main-copy")
	})

	// Scenario 8: Multi-Ref Push (8a: 1 auth + 1 unauth; 8b: 1 src -> 2 dsts `feat:refs/heads/a feat:refs/heads/b`).
	t.Run("08_Multi_Ref_Push", func(t *testing.T) {
		// 8a: 1 authorized ref + 1 unauthorized ref -> 0 updates on bare remote.
		e := newParityEnv(t, false)
		now := time.Now().UTC()
		e.saveV2Pass("aud_8a_main", e.repoDir, now)
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")

		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "other")
		_ = os.WriteFile(filepath.Join(e.repoDir, "other.go"), []byte("package app\nfunc Other() {}\n"), 0o600)
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "other.go")
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "other unreviewed")
		otherSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/other")

		if res := hook.ParseCommand(`git push origin main other`, e.repoDir); res.Status != hook.ParseOKGated {
			t.Fatalf("8a Parse expected ParseOKGated, got %+v", res)
		}
		if dec, _ := e.runPreTool(e.repoDir, `git push origin main other`); dec != "deny" {
			t.Fatalf("8a PreTool expected deny, got %s", dec)
		}
		lines8a := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\nrefs/heads/other %s refs/heads/other %s\n",
			mainSHA, strings.Repeat("0", 40), otherSHA, strings.Repeat("0", 40))
		if code, _ := e.runPrePush(e.repoDir, lines8a); code != 1 {
			t.Fatalf("8a PrePush expected 1, got %d", code)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{
				{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA},
				{Ref: "refs/heads/other", RemoteRef: "refs/heads/other", CommitSHA: otherSHA},
			}, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
			t.Fatalf("8a Auth expected DenialRefMismatch, got %+v", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, nil, "push", "origin", "main", "other"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("8a real multi-ref push expected block, err=%v out=%q", err, out)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/other")

		// 8b: 1 source pushed to 2 destinations `feat:refs/heads/a feat:refs/heads/b` with ONLY `refs/heads/a` authorized (clean override-only store!).
		eo := newParityEnv(t, true)
		eo.assertNoSessionsExist()
		mustGit(t, eo.repoDir, eo.sessDir, nil, "checkout", "-q", "-b", "feat")
		featSHA := mustGit(t, eo.repoDir, eo.sessDir, nil, "rev-parse", "refs/heads/feat")
		featTree := mustGit(t, eo.repoDir, eo.sessDir, nil, "rev-parse", "refs/heads/feat^{tree}")
		tokA, err := eo.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: eo.normRepo, GitDir: eo.normGitDir, Action: "push", Reason: "only dest a",
			AuthFingerprint: eo.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/a", CommitSHA: featSHA, TreeSHA: featTree}},
		})
		if err != nil {
			t.Fatalf("8b CreateHumanOverride: %v", err)
		}
		if res := hook.ParseCommand(`git push origin feat:refs/heads/a feat:refs/heads/b`, eo.repoDir); res.Status != hook.ParseOKGated {
			t.Fatalf("8b Parse expected ParseOKGated, got %+v", res)
		}
		if dec, _ := eo.runPreTool(eo.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/a feat:refs/heads/b`, tokA)); dec != "deny" {
			t.Fatalf("8b PreTool expected deny when second destination refs/heads/b is unauthorized, got %s", dec)
		}
		lines8b := fmt.Sprintf("refs/heads/feat %s refs/heads/a %s\nrefs/heads/feat %s refs/heads/b %s\n",
			featSHA, strings.Repeat("0", 40), featSHA, strings.Repeat("0", 40))
		if code, _ := eo.runPrePush(eo.repoDir, lines8b, "CROSSVERIFY_OVERRIDE_TOKEN="+tokA); code != 1 {
			t.Fatalf("8b PrePush expected 1, got %d", code)
		}
		if dec := eo.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: eo.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{
				{Ref: "refs/heads/feat", RemoteRef: "refs/heads/a", CommitSHA: featSHA},
				{Ref: "refs/heads/feat", RemoteRef: "refs/heads/b", CommitSHA: featSHA},
			},
			OverrideToken: tokA, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
			t.Fatalf("8b Auth expected DenialRefMismatch, got %+v", dec)
		}
		if out, err := runGitCmd(eo.repoDir, eo.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + tokA}, "push", "origin", "feat:refs/heads/a", "feat:refs/heads/b"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("8b real git push expected block, err=%v out=%q", err, out)
		}
		assertBareRemoteRefMissing(t, eo.bareDir, eo.sessDir, "refs/heads/a")
		assertBareRemoteRefMissing(t, eo.bareDir, eo.sessDir, "refs/heads/b")
	})

	// Scenario 9: Unauthorized / Cross-Ref Push & Tag Parity (clean store, override-only).
	t.Run("09_CrossRef_Push_And_Tag_Parity", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()

		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mainTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "feat")
		_ = os.WriteFile(filepath.Join(e.repoDir, "feat.go"), []byte("package app\nfunc Feat9() {}\n"), 0o600)
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "feat.go")
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "feat 9")
		featSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat")
		featTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat^{tree}")

		featTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "9a feat only",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
		})
		if err != nil {
			t.Fatalf("9a CreateHumanOverride feat: %v", err)
		}

		// 9a(i) & 9a(ii): explicit cross-ref `feat:refs/heads/main` and `HEAD:refs/heads/main` MUST DENY(DenialRefMismatch) across Parse, PreTool, PrePush, Auth.
		for _, spec := range []string{"feat:refs/heads/main", "HEAD:refs/heads/main"} {
			cmdLine := fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin %s`, featTok, spec)
			if res := hook.ParseCommand(cmdLine, e.repoDir); res.Status != hook.ParseOKGated {
				t.Fatalf("9a Parse(%s) expected ParseOKGated", spec)
			}
			if dec, _ := e.runPreTool(e.repoDir, cmdLine); dec != "deny" {
				t.Fatalf("9a PreTool(%s) expected deny, got %s", spec, dec)
			}
			if out, err := runGitCmd(e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + featTok}, "push", "origin", spec); err == nil || !strings.Contains(out, "CrossVerify") {
				t.Fatalf("9a real git push(%s) expected CrossVerify denial, err=%v out=%q", spec, err, out)
			}
		}
		for _, ppLine := range []string{
			fmt.Sprintf("refs/heads/feat %s refs/heads/main %s\n", featSHA, strings.Repeat("0", 40)),
			fmt.Sprintf("HEAD %s refs/heads/main %s\n", featSHA, strings.Repeat("0", 40)),
		} {
			if code, _ := e.runPrePush(e.repoDir, ppLine, "CROSSVERIFY_OVERRIDE_TOKEN="+featTok); code != 1 {
				t.Fatalf("9a PrePush(%q) expected 1, got %d", ppLine, code)
			}
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/main", CommitSHA: featSHA}},
			OverrideToken:  featTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
			t.Fatalf("9a Auth cross-ref expected DenialRefMismatch, got %+v", dec)
		}

		// 9a(iii): branch.feat.merge=refs/heads/main + push.default=upstream -> implicit `git push` DENIED across PreTool, PrePush, Auth!
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "branch.feat.remote", "origin")
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "branch.feat.merge", "refs/heads/main")
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "push.default", "upstream")
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push`, featTok)); dec != "deny" {
			t.Fatalf("9a(iii) PreTool implicit upstream push expected deny, got %s", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + featTok}, "push"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("9a(iii) real `git push` expected CrossVerify denial, err=%v out=%q", err, out)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "--unset", "push.default")
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "--unset", "branch.feat.merge")
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "--unset", "branch.feat.remote")
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")

		// 9b: `git push origin HEAD` on main with `refs/heads/main` override -> ALLOW across BOTH PreTool and RunGitPrePush!
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")
		mainTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "9b main HEAD",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		if err != nil {
			t.Fatalf("9b CreateHumanOverride main: %v", err)
		}
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin HEAD`, mainTok)); dec != "allow" {
			t.Fatalf("9b PreTool `git push origin HEAD` expected allow, got %s (%s)", dec, reason)
		}
		if code, errStr := e.runPrePush(e.repoDir, fmt.Sprintf("HEAD %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+mainTok); code != 0 {
			t.Fatalf("9b PrePush HEAD expected 0, got %d (%s)", code, errStr)
		}
		mustGit(t, e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + mainTok}, "push", "origin", "HEAD")
		assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/heads/main", mainSHA)

		// 9c: Annotated tag parity (`v1.0` positive, `v2.0` at same commit negative; bare remote tag == exact tag object OID).
		mustGit(t, e.repoDir, e.sessDir, nil, "tag", "-a", "v1.0", "-m", "tag v1.0", "feat")
		mustGit(t, e.repoDir, e.sessDir, nil, "tag", "-a", "v2.0", "-m", "tag v2.0", "feat")
		v1ObjOID := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/tags/v1.0")
		v2ObjOID := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/tags/v2.0")
		tagTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "9c tag v1.0",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/tags/v1.0", RemoteRef: "refs/tags/v1.0", CommitSHA: featSHA, TreeSHA: featTree}},
		})
		if err != nil {
			t.Fatalf("9c CreateHumanOverride tag: %v", err)
		}
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin v2.0`, tagTok)); dec != "deny" {
			t.Fatalf("9c PreTool v2.0 expected deny")
		}
		if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/tags/v2.0 %s refs/tags/v2.0 %s\n", v2ObjOID, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+tagTok); code != 1 {
			t.Fatalf("9c PrePush v2.0 expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/tags/v2.0", RemoteRef: "refs/tags/v2.0", CommitSHA: v2ObjOID}},
			OverrideToken:  tagTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
			t.Fatalf("9c Auth v2.0 expected DenialRefMismatch, got %+v", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + tagTok}, "push", "origin", "v2.0"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("9c real push v2.0 expected deny, err=%v out=%q", err, out)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/tags/v2.0")

		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin v1.0`, tagTok)); dec != "allow" {
			t.Fatalf("9c PreTool v1.0 expected allow, got %s (%s)", dec, reason)
		}
		if code, errStr := e.runPrePush(e.repoDir, fmt.Sprintf("refs/tags/v1.0 %s refs/tags/v1.0 %s\n", v1ObjOID, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+tagTok); code != 0 {
			t.Fatalf("9c PrePush v1.0 expected 0, got %d (%s)", code, errStr)
		}
		mustGit(t, e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + tagTok}, "push", "origin", "v1.0")
		assertBareRemoteRefEquals(t, e.bareDir, e.sessDir, "refs/tags/v1.0", v1ObjOID)

		// 9d: detached/raw-SHA minting rejected by Store & CLI + legacy empty-Ref wildcard rejected by Auth.
		if _, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "detached",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		}); err == nil {
			t.Fatalf("9d Store.CreateHumanOverride(Ref==\"\") expected rejection")
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "--detach", "HEAD")
		for _, tc := range []struct {
			name    string
			args    []string
			wantErr string
		}{
			{
				name:    "detached_HEAD",
				args:    []string{"override", "--action", "push", "--reason", "9d", "--workspace", e.repoDir},
				wantErr: "cannot resolve detached HEAD",
			},
			{
				name:    "raw_commit_SHA",
				args:    []string{"override", "--action", "push", "--reason", "9d", "--workspace", e.repoDir, "--ref", mainSHA},
				wantErr: "detached HEAD and raw commit SHAs are not permitted",
			},
		} {
			argsJSON, err := json.Marshal(tc.args)
			if err != nil {
				t.Fatalf("9d marshal args(%s): %v", tc.name, err)
			}
			env := sanitizedGitEnv(
				e.sessDir,
				"CROSSVERIFY_TEST_HELPER_OVERRIDE_TTY=1",
				"CROSSVERIFY_TEST_AUTH_PATH="+e.authPath,
				"CROSSVERIFY_TEST_ARGS_JSON="+string(argsJSON),
			)
			code, termOut, termErr := runInRealTerminal(
				t,
				e.testBin,
				[]string{"-test.run=^TestHelperOverrideCreateRealTerminal$"},
				e.repoDir,
				env,
				[]terminalStep{{WaitFor: "Enter human override passphrase: ", Input: "parity-passphrase-1"}},
			)
			if termErr != nil {
				t.Fatalf("9d real-terminal CLI(%s) harness error: %v\noutput=%q", tc.name, termErr, termOut)
			}
			if code == 0 {
				t.Fatalf("9d CLI(%s) expected nonzero exit, got 0\noutput=%q", tc.name, termOut)
			}
			if !strings.Contains(termOut, tc.wantErr) {
				t.Fatalf("9d CLI(%s) expected output containing %q (after passing TTY + passphrase checks), got:\n%s", tc.name, tc.wantErr, termOut)
			}
			if strings.Contains(termOut, "parity-passphrase-1") {
				t.Fatalf("9d CLI(%s) echoed passphrase in real terminal output: %q", tc.name, termOut)
			}
		}
		legacyEmptyTok := "ovr_9d9d000011112222." + strings.Repeat("f", 64)
		e.writeRawOverride(legacyEmptyTok, persistence.HumanOverride{
			SchemaVersion: 1, WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "legacy empty",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}},
			OverrideToken:  legacyEmptyTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialRefMismatch {
			t.Fatalf("9d legacy empty Ref wildcard expected DenialRefMismatch, got %+v", dec)
		}
	})

	// Scenario 10: Commit Override used for Push (clean store, no PASS).
	t.Run("10_Commit_Override_For_Push", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()
		sb, _ := sandbox.New(e.repoDir, nil, nil)
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		commitTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "commit", Reason: "commit only",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			CommitBinding: session.BuildPassBinding(&gc, gate.CurrentPolicyVersion, "", now),
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride commit: %v", err)
		}
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, commitTok)); dec != "deny" {
			t.Fatalf("10 PreTool expected deny")
		}
		if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+commitTok); code != 1 {
			t.Fatalf("10 PrePush expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}},
			OverrideToken:  commitTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialOverrideActionMismatch {
			t.Fatalf("10 Auth expected DenialOverrideActionMismatch, got %+v", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + commitTok}, "push", "origin", "main"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("10 real push expected deny, err=%v out=%q", err, out)
		}
		assertBareRemoteRefMissing(t, e.bareDir, e.sessDir, "refs/heads/main")
	})

	// Scenario 11: Push Override used for Commit (clean store, no PASS, main/strict).
	t.Run("11_Push_Override_For_Commit", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mainTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		pushTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "push only",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride push: %v", err)
		}
		_ = os.WriteFile(filepath.Join(e.repoDir, "app.go"), []byte("package app\nfunc Base() int { return 11 }\n"), 0o600)
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "app.go")
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "bad"`, pushTok)); dec != "deny" {
			t.Fatalf("11 PreTool expected deny")
		}
		if code, _ := e.runPreCommit(e.repoDir, "CROSSVERIFY_OVERRIDE_TOKEN="+pushTok); code != 1 {
			t.Fatalf("11 PreCommit expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryCommit, WorkDir: e.repoDir, OverrideToken: pushTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialOverrideActionMismatch {
			t.Fatalf("11 Auth expected DenialOverrideActionMismatch, got %+v", dec)
		}
		if out, err := runGitCmd(e.repoDir, e.sessDir, []string{"CROSSVERIFY_OVERRIDE_TOKEN=" + pushTok}, "commit", "-m", "bad"); err == nil || !strings.Contains(out, "CrossVerify") {
			t.Fatalf("11 real commit expected deny, err=%v out=%q", err, out)
		}
		if got := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "HEAD"); got != mainSHA {
			t.Fatalf("11 HEAD moved unexpectedly")
		}
	})

	// Scenario 12: Expired Override (ExpiresAt == now and ExpiresAt < now, clean store, no PASS).
	t.Run("12_Expired_Override", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		created := time.Now().UTC().Add(-20 * time.Minute)
		expires := created.Add(15 * time.Minute) // 5m in the past relative to wall-clock Now
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mainTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		sb, _ := sandbox.New(e.repoDir, nil, nil)
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		expCommitTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "commit", Reason: "expired commit",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: created, ExpiresAt: expires,
			CommitBinding: session.BuildPassBinding(&gc, gate.CurrentPolicyVersion, "", created),
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride expired commit: %v", err)
		}
		expPushTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "expired push",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: created, ExpiresAt: expires,
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride expired push: %v", err)
		}

		// Exact boundary ExpiresAt == now -> DenialOverrideExpired
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryCommit, WorkDir: e.repoDir, OverrideToken: expCommitTok, Now: expires,
		}); dec.Allowed || dec.Code != hook.DenialOverrideExpired {
			t.Fatalf("12 Auth commit at ExpiresAt == now expected DenialOverrideExpired, got %+v", dec)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}},
			OverrideToken:  expPushTok, Now: expires,
		}); dec.Allowed || dec.Code != hook.DenialOverrideExpired {
			t.Fatalf("12 Auth push at ExpiresAt == now expected DenialOverrideExpired, got %+v", dec)
		}

		// Strictly past ExpiresAt < now -> PreTool, PreCommit, PrePush, Auth all deny.
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "exp"`, expCommitTok)); dec != "deny" {
			t.Fatalf("12 PreTool commit expected deny")
		}
		if code, _ := e.runPreCommit(e.repoDir, "CROSSVERIFY_OVERRIDE_TOKEN="+expCommitTok); code != 1 {
			t.Fatalf("12 PreCommit expected 1")
		}
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, expPushTok)); dec != "deny" {
			t.Fatalf("12 PreTool push expected deny")
		}
		if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+expPushTok); code != 1 {
			t.Fatalf("12 PrePush expected 1")
		}
	})

	// Scenario 13: Revoked Override (RevokedAt != nil, clean store, no PASS).
	t.Run("13_Revoked_Override", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mainTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		sb, _ := sandbox.New(e.repoDir, nil, nil)
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		commitTok, _ := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "commit", Reason: "revoked commit",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			CommitBinding: session.BuildPassBinding(&gc, gate.CurrentPolicyVersion, "", now),
		})
		pushTok, _ := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "revoked push",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		cID, _, _ := strings.Cut(commitTok, ".")
		pID, _, _ := strings.Cut(pushTok, ".")
		_ = e.store.RevokeHumanOverride(cID, now.Add(time.Second))
		_ = e.store.RevokeHumanOverride(pID, now.Add(time.Second))

		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "rev"`, commitTok)); dec != "deny" {
			t.Fatalf("13 PreTool commit expected deny")
		}
		if code, _ := e.runPreCommit(e.repoDir, "CROSSVERIFY_OVERRIDE_TOKEN="+commitTok); code != 1 {
			t.Fatalf("13 PreCommit expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{Action: hook.DeliveryCommit, WorkDir: e.repoDir, OverrideToken: commitTok, Now: now.Add(2 * time.Second)}); dec.Allowed || dec.Code != hook.DenialOverrideRevoked {
			t.Fatalf("13 Auth commit expected DenialOverrideRevoked, got %+v", dec)
		}
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, pushTok)); dec != "deny" {
			t.Fatalf("13 PreTool push expected deny")
		}
		if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+pushTok); code != 1 {
			t.Fatalf("13 PrePush expected 1")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}},
			OverrideToken:  pushTok, Now: now.Add(2 * time.Second),
		}); dec.Allowed || dec.Code != hook.DenialOverrideRevoked {
			t.Fatalf("13 Auth push expected DenialOverrideRevoked, got %+v", dec)
		}
	})

	// Scenario 14: Wrong Token (bad secret / tampered ID, clean store, no PASS).
	t.Run("14_Wrong_Token", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mainTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		realTok, _ := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "wrong token test",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		realID, _, _ := strings.Cut(realTok, ".")
		for _, badTok := range []string{
			realID + "." + strings.Repeat("0", 64),
			"ovr_ffffffffffffffff." + strings.Repeat("a", 64),
		} {
			if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "wt"`, badTok)); dec != "deny" {
				t.Fatalf("14 PreTool commit(%s) expected deny", badTok)
			}
			if code, _ := e.runPreCommit(e.repoDir, "CROSSVERIFY_OVERRIDE_TOKEN="+badTok); code != 1 {
				t.Fatalf("14 PreCommit(%s) expected 1", badTok)
			}
			if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40)), "CROSSVERIFY_OVERRIDE_TOKEN="+badTok); code != 1 {
				t.Fatalf("14 PrePush(%s) expected 1", badTok)
			}
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
				Action: hook.DeliveryPush, WorkDir: e.repoDir,
				TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}},
				OverrideToken:  badTok, Now: now,
			}); dec.Allowed || dec.Code != hook.DenialOverrideInvalid {
				t.Fatalf("14 Auth(%s) expected DenialOverrideInvalid, got %+v", badTok, dec)
			}
		}
	})

	// Scenario 15: Incomplete / Unsupported Git Target.
	t.Run("15_Incomplete_Unsupported_Git_Target", func(t *testing.T) {
		e := newParityEnv(t, true)
		now := time.Now().UTC()
		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		e.saveV2Pass("aud_15", e.repoDir, now)

		// 15a: missing remote/ref or ambiguous dst (PreTool & PrePush)
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "push.default", "matching")
		if dec, _ := e.runPreTool(e.repoDir, `git push origin`); dec != "deny" {
			t.Fatalf("15a push.default=matching expected deny")
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "config", "--unset", "push.default")
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`git push origin %s:main`, mainSHA)); dec != "deny" {
			t.Fatalf("15a raw SHA to unqualified dst expected deny")
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "--detach", "HEAD")
		if dec, _ := e.runPreTool(e.repoDir, `git push`); dec != "deny" {
			t.Fatalf("15a detached bare git push expected deny")
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")
		for _, badLine := range []string{
			"bad line\n",
			fmt.Sprintf("refs/heads/main %s main %s\n", mainSHA, strings.Repeat("0", 40)),
			fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", strings.Repeat("0", 40), mainSHA),
		} {
			if code, _ := e.runPrePush(e.repoDir, badLine); code != 1 {
				t.Fatalf("15a PrePush(%q) expected 1, got %d", badLine, code)
			}
		}

		// 15b: shell or inherited GIT_COMMON_DIR / GIT_OBJECT_DIRECTORY / GIT_ALTERNATE_OBJECT_DIRECTORIES
		for _, envVar := range []string{"GIT_COMMON_DIR", "GIT_OBJECT_DIRECTORY", "GIT_ALTERNATE_OBJECT_DIRECTORIES"} {
			badDir := filepath.ToSlash(filepath.Join(e.root, "evil_"+envVar))
			if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`%s="%s" git commit -m "x"`, envVar, badDir)); dec != "deny" {
				t.Fatalf("15b PreTool shell %s expected deny", envVar)
			}
			t.Setenv(envVar, badDir)
			if dec, _ := e.runPreTool(e.repoDir, `git push origin main`); dec != "deny" {
				t.Fatalf("15b PreTool inherited %s expected deny", envVar)
			}
			if code, _ := e.runPreCommit(e.repoDir); code != 1 {
				t.Fatalf("15b PreCommit inherited %s expected 1", envVar)
			}
			if code, _ := e.runPrePush(e.repoDir, fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", mainSHA, strings.Repeat("0", 40))); code != 1 {
				t.Fatalf("15b PrePush inherited %s expected 1", envVar)
			}
			if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
				Action: hook.DeliveryPush, WorkDir: e.repoDir,
				TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}}, Now: now,
			}); dec.Allowed || dec.Code != hook.DenialGitTargetError {
				t.Fatalf("15b Auth inherited %s expected DenialGitTargetError, got %+v", envVar, dec)
			}
			t.Setenv(envVar, "")
		}

		// 15c: direct Auth push override with TargetRefs-only and empty TargetRefSpecs
		eo := newParityEnv(t, true)
		eo.assertNoSessionsExist()
		eoMainSHA := mustGit(t, eo.repoDir, eo.sessDir, nil, "rev-parse", "refs/heads/main")
		eoMainTree := mustGit(t, eo.repoDir, eo.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		pushTok, err := eo.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: eo.normRepo, GitDir: eo.normGitDir, Action: "push", Reason: "15c",
			AuthFingerprint: eo.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: eoMainSHA, TreeSHA: eoMainTree}},
		})
		if err != nil {
			t.Fatalf("15c CreateHumanOverride: %v", err)
		}
		if dec := eo.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: eo.repoDir, TargetRefs: []string{"refs/heads/main"}, OverrideToken: pushTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialGitTargetError {
			t.Fatalf("15c Auth TargetRefs-only push override expected DenialGitTargetError, got %+v", dec)
		}
	})

	// Scenario 16: Shell Evasion & Branch-Transition Semantics (16a ParseUnsupported vs 16b ParseOKGated + merge branch transitions).
	t.Run("16_Shell_Evasion_And_Branch_Transitions", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()

		// 16a: unparseable/dynamic/sourced syntax -> ParseUnsupported -> PreTool DENY
		for _, tc := range []struct {
			cmd      string
			wantCode hook.DenialCode
		}{
			{`. ./s.sh`, hook.DenialSyntaxOpaqueExec},
			{`source ./s.sh`, hook.DenialSyntaxOpaqueExec},
			{`eval "$CMD"`, hook.DenialSyntaxOpaqueExec},
			{`sh -c -- "$CMD"`, hook.DenialSyntaxOpaqueExec},
			{`[scriptblock]::Create("git push").Invoke()`, hook.DenialSyntaxOpaqueExec},
		} {
			res := hook.ParseCommand(tc.cmd, e.repoDir)
			if res.Status != hook.ParseUnsupported || res.UnsupportedCode != tc.wantCode {
				t.Fatalf("16a Parse(%q) expected ParseUnsupported(%s), got %+v", tc.cmd, tc.wantCode, res)
			}
			if dec, _ := e.runPreTool(e.repoDir, tc.cmd); dec != "deny" {
				t.Fatalf("16a PreTool(%q) expected deny, got %s", tc.cmd, dec)
			}
		}

		// 16b: parsed gated wrapper/evasion & branch-switch+merge with main-bound v2 merge override
		for _, tc := range []struct {
			cmd     string
			dialect hook.ShellDialect
		}{
			{`! git push origin main`, hook.DialectAuto},
			{`1 | % { git push origin main }`, hook.DialectPowerShell},
			{`git --attr-source HEAD push origin main`, hook.DialectAuto},
		} {
			if res := hook.ParseCommandWithContext(tc.cmd, hook.ParseContext{BaseDir: e.repoDir, HostDialect: tc.dialect}); res.Status != hook.ParseOKGated {
				t.Fatalf("16b Parse(%q, %s) expected ParseOKGated, got %+v", tc.cmd, tc.dialect, res)
			}
			if dec, _ := e.runPreTool(e.repoDir, tc.cmd); dec != "deny" {
				t.Fatalf("16b PreTool(%q) expected deny, got %s", tc.cmd, dec)
			}
			if tc.dialect == hook.DialectPowerShell {
				psPayload, _ := json.Marshal(map[string]any{
					"tool_name":  "powershell",
					"cwd":        e.repoDir,
					"tool_input": map[string]any{"command": tc.cmd},
				})
				var psOut, psErr bytes.Buffer
				if code := hook.RunPreToolWithOverrideAuthAndFormat(bytes.NewReader(psPayload), &psOut, &psErr, e.sessDir, e.authPath, hook.PreToolFormatClaude); code != 2 {
					t.Fatalf("16b PreTool(powershell, %q) expected deny exit 2, got %d out=%q err=%q", tc.cmd, code, psOut.String(), psErr.String())
				}
			}
		}

		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "master")
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "feat")
		_ = os.WriteFile(filepath.Join(e.repoDir, "feat16.go"), []byte("package app\nfunc F16() {}\n"), 0o600)
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "feat16.go")
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "feat 16")
		featSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat")
		featTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat^{tree}")
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")
		mainBefore := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")

		mergeTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "merge", Reason: "merge feat into main", TargetBranch: "refs/heads/main",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
		})
		if err != nil {
			t.Fatalf("16b CreateHumanOverride merge: %v", err)
		}

		for _, denyMergeCmd := range []string{
			fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout master && git merge feat`, mergeTok),
			fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s; git checkout master; git merge feat`, mergeTok),
			fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout main || git merge feat`, mergeTok),
			fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout -B feat HEAD~1 && git checkout main && git merge feat`, mergeTok),
		} {
			if res := hook.ParseCommand(denyMergeCmd, e.repoDir); res.Status != hook.ParseOKGated {
				t.Fatalf("16b Parse(%q) expected ParseOKGated, got %+v", denyMergeCmd, res)
			}
			if dec, _ := e.runPreTool(e.repoDir, denyMergeCmd); dec != "deny" {
				t.Fatalf("16b PreTool(%q) expected deny, got %s", denyMergeCmd, dec)
			}
		}
		if got := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main"); got != mainBefore {
			t.Fatalf("16b main changed unexpectedly")
		}

		// Positive: `git checkout main && git merge feat` from master -> ALLOW, and real merge succeeds!
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "master")
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`export CROSSVERIFY_OVERRIDE_TOKEN=%s && git checkout main && git merge feat`, mergeTok)); dec != "allow" {
			t.Fatalf("16b positive `git checkout main && git merge feat` expected allow, got %s (%s)", dec, reason)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git merge feat`, mergeTok)); dec != "allow" {
			t.Fatalf("16b positive `git merge feat` on main expected allow, got %s (%s)", dec, reason)
		}
		mustGit(t, e.repoDir, e.sessDir, nil, "merge", "--ff-only", "feat")
		if got := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main"); got != featSHA {
			t.Fatalf("16b main = %s, want %s", got, featSHA)
		}
	})

	// Mixed v1 & v2 override records + --rotate against the same v1 override_auth.json.
	t.Run("17_Mixed_V1_V2_And_Auth_Rotate", func(t *testing.T) {
		e := newParityEnv(t, true)
		e.assertNoSessionsExist()
		now := time.Now().UTC()

		mainSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main")
		mainTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/main^{tree}")
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "-b", "feat")
		_ = os.WriteFile(filepath.Join(e.repoDir, "feat17.go"), []byte("package app\nfunc F17() {}\n"), 0o600)
		mustGit(t, e.repoDir, e.sessDir, nil, "add", "feat17.go")
		mustGit(t, e.repoDir, e.sessDir, nil, "commit", "-m", "feat 17")
		featSHA := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat")
		featTree := mustGit(t, e.repoDir, e.sessDir, nil, "rev-parse", "refs/heads/feat^{tree}")
		mustGit(t, e.repoDir, e.sessDir, nil, "checkout", "-q", "main")

		// Seed v1 commit, v1 push (same-ref feat), v1 merge records alongside v2 push/merge records.
		v1CommitTok := "ovr_1700000000000001." + strings.Repeat("1", 64)
		sb, _ := sandbox.New(e.repoDir, nil, nil)
		gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
		e.writeRawOverride(v1CommitTok, persistence.HumanOverride{
			SchemaVersion: 1, WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "commit", Reason: "v1 commit",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			CommitBinding: session.BuildPassBinding(&gc, gate.CurrentPolicyVersion, "", now),
		})
		v1PushTok := "ovr_1700000000000002." + strings.Repeat("2", 64)
		e.writeRawOverride(v1PushTok, persistence.HumanOverride{
			SchemaVersion: 1, WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "v1 push feat",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
		})
		v1MergeTok := "ovr_1700000000000003." + strings.Repeat("3", 64)
		e.writeRawOverride(v1MergeTok, persistence.HumanOverride{
			SchemaVersion: 1, WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "merge", Reason: "v1 merge",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
		})
		v2PushTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "v2 push main",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now, ExpiresAt: now.Add(15 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride v2 push: %v", err)
		}

		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "v1 ok"`, v1CommitTok)); dec != "allow" {
			t.Fatalf("17 v1 commit expected allow, got %s (%s)", dec, reason)
		}
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat`, v1PushTok)); dec != "allow" {
			t.Fatalf("17 v1 push same-ref feat->feat expected allow, got %s (%s)", dec, reason)
		}
		if dec, _ := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat:refs/heads/main`, v1PushTok)); dec != "deny" {
			t.Fatalf("17 v1 push cross-ref feat->main expected deny")
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryMerge, WorkDir: e.repoDir, TargetRefs: []string{"feat"}, OverrideToken: v1MergeTok, Now: now,
		}); dec.Allowed || dec.Code != hook.DenialOverrideInvalid {
			t.Fatalf("17 v1 merge expected DenialOverrideInvalid, got %+v", dec)
		}
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, v2PushTok)); dec != "allow" {
			t.Fatalf("17 v2 push main expected allow, got %s (%s)", dec, reason)
		}

		// Rotate v1 override_auth.json -> ALL prior v1 & v2 tokens fail when replayed on the exact action & target that succeeded pre-rotation!
		rotNow := now.Add(time.Minute)
		if err := session.RotateHumanOverrideAuth(e.authPath, "parity-passphrase-1", "parity-passphrase-rotated", rotNow); err != nil {
			t.Fatalf("RotateHumanOverrideAuth: %v", err)
		}
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git commit -m "v1 ok"`, v1CommitTok)); dec != "deny" || !strings.Contains(reason, "fingerprint mismatch") {
			t.Fatalf("17 after rotate PreTool(v1CommitTok commit) expected deny citing fingerprint mismatch, got dec=%s reason=%q", dec, reason)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryCommit, WorkDir: e.repoDir, OverrideToken: v1CommitTok, Now: rotNow,
		}); dec.Allowed || dec.Code != hook.DenialOverrideInvalid || !strings.Contains(dec.Reason, "fingerprint mismatch") {
			t.Fatalf("17 after rotate Auth(v1CommitTok commit) expected DenialOverrideInvalid citing fingerprint mismatch, got %+v", dec)
		}

		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat`, v1PushTok)); dec != "deny" || !strings.Contains(reason, "fingerprint mismatch") {
			t.Fatalf("17 after rotate PreTool(v1PushTok push feat) expected deny citing fingerprint mismatch, got dec=%s reason=%q", dec, reason)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA}},
			OverrideToken:  v1PushTok, Now: rotNow,
		}); dec.Allowed || dec.Code != hook.DenialOverrideInvalid || !strings.Contains(dec.Reason, "fingerprint mismatch") {
			t.Fatalf("17 after rotate Auth(v1PushTok push feat) expected DenialOverrideInvalid citing fingerprint mismatch, got %+v", dec)
		}

		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, v2PushTok)); dec != "deny" || !strings.Contains(reason, "fingerprint mismatch") {
			t.Fatalf("17 after rotate PreTool(v2PushTok push main) expected deny citing fingerprint mismatch, got dec=%s reason=%q", dec, reason)
		}
		if dec := e.auth.AuthorizeDelivery(hook.DeliveryRequest{
			Action: hook.DeliveryPush, WorkDir: e.repoDir,
			TargetRefSpecs: []hook.TargetRefSpec{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA}},
			OverrideToken:  v2PushTok, Now: rotNow,
		}); dec.Allowed || dec.Code != hook.DenialOverrideInvalid || !strings.Contains(dec.Reason, "fingerprint mismatch") {
			t.Fatalf("17 after rotate Auth(v2PushTok push main) expected DenialOverrideInvalid citing fingerprint mismatch, got %+v", dec)
		}
		// Fresh v2 override after rotation against same v1 override_auth.json succeeds!
		v2AfterRotTok, err := e.store.CreateHumanOverride(&persistence.HumanOverride{
			WorkspacePath: e.normRepo, GitDir: e.normGitDir, Action: "push", Reason: "v2 after rotate",
			AuthFingerprint: e.authFP(), CreatedByTTY: true, HumanSecretVerified: true, CreatedAt: now.Add(2 * time.Minute), ExpiresAt: now.Add(17 * time.Minute),
			AuthorizedRefs: []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/main", RemoteRef: "refs/heads/main", CommitSHA: mainSHA, TreeSHA: mainTree}},
		})
		if err != nil {
			t.Fatalf("CreateHumanOverride after rotate: %v", err)
		}
		if dec, reason := e.runPreTool(e.repoDir, fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin main`, v2AfterRotTok)); dec != "allow" {
			t.Fatalf("17 v2 push after rotate expected allow, got %s (%s)", dec, reason)
		}
	})
}

// TestHelperOverrideCreateRealTerminal runs cli.RunWithOverrideAuthPathForTest inside a
// real PTY/ConPTY subprocess with an isolated test override_auth.json path.
func TestHelperOverrideCreateRealTerminal(t *testing.T) {
	if os.Getenv("CROSSVERIFY_TEST_HELPER_OVERRIDE_TTY") != "1" {
		return
	}
	authPath := os.Getenv("CROSSVERIFY_TEST_AUTH_PATH")
	rawArgs := os.Getenv("CROSSVERIFY_TEST_ARGS_JSON")
	var args []string
	if err := json.Unmarshal([]byte(rawArgs), &args); err != nil {
		fmt.Fprintf(os.Stderr, "invalid CROSSVERIFY_TEST_ARGS_JSON: %v\n", err)
		os.Exit(2)
	}
	os.Exit(cli.RunWithOverrideAuthPathForTest(context.Background(), args, authPath, os.Stdin, os.Stdout, os.Stderr))
}
