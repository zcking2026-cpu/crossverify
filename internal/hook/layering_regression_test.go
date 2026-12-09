package hook

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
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

func TestNilStderrPreCommitAndPrePushSafety(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")

	// Denied pre-commit on protected trunk `main` with nil stdout & nil stderr must never panic.
	if code := RunGitPreCommit(repo, nil, nil, sessDir); code != 1 {
		t.Fatalf("RunGitPreCommit(nil stderr) = %d, want 1", code)
	}
	if code := RunGitPreCommitWithOverrideAuth(repo, nil, nil, sessDir, authPath); code != 1 {
		t.Fatalf("RunGitPreCommitWithOverrideAuth(nil stderr) = %d, want 1", code)
	}

	// Empty workspace with unresolvable/failing cwd fallback? Test malformed pre-push stdin + denied valid pre-push with nil stderr.
	if code := RunGitPrePush(repo, strings.NewReader("malformed-line\n"), nil, nil, sessDir); code != 1 {
		t.Fatalf("RunGitPrePush(malformed, nil stderr) = %d, want 1", code)
	}
	headSHA := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "HEAD"))
	validPrePushLine := fmt.Sprintf("refs/heads/main %s refs/heads/main %s\n", headSHA, strings.Repeat("0", 40))
	if code := RunGitPrePush(repo, strings.NewReader(validPrePushLine), nil, nil, sessDir); code != 1 {
		t.Fatalf("RunGitPrePush(denied, nil stderr) = %d, want 1", code)
	}
	if code := RunGitPrePushWithOverrideAuth(repo, strings.NewReader(validPrePushLine), nil, nil, sessDir, authPath); code != 1 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(denied, nil stderr) = %d, want 1", code)
	}

	// Oversized pre-push stdin (>2 MiB) with nil stderr must also fail closed without panicking.
	oversized := bytes.Repeat([]byte("a"), maxPrePushBytes+16)
	if code := RunGitPrePushWithOverrideAuth(repo, bytes.NewReader(oversized), nil, nil, sessDir, authPath); code != 1 {
		t.Fatalf("RunGitPrePushWithOverrideAuth(oversized, nil stderr) = %d, want 1", code)
	}
}

func TestChainedMutationDenialCodeConsistency(t *testing.T) {
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(repo, "feat.go"), []byte("package app\nfunc Feat() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat commit")
	runGitTestCmd(t, repo, nil, "checkout", "main")

	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := session.InitHumanOverrideAuth(authPath, "test-secret", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, err := config.NormalizeWorkspacePath(repo)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repo): %v", err)
	}
	rawGD := resolveGitDirWithOptions(repo, sandbox.GitRunOptions{})
	normGD, err := config.NormalizeWorkspacePath(rawGD)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(gd): %v", err)
	}
	featSHA := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "feat^{commit}"))
	featTree := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "feat^{tree}"))
	mergeOvrTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Action:              "merge",
		Reason:              "test merge override",
		TargetBranch:        "refs/heads/main",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}

	// 1. PreToolUse chained branch update + push must emit DenialChainedMutation and retain reason text.
	pushPayload, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git branch -f feat HEAD && git push origin feat`}},
	})
	var pushOut, pushErr bytes.Buffer
	if code := RunPreToolWithOverrideAuth(bytes.NewReader(pushPayload), &pushOut, &pushErr, sessDir, authPath); code != 0 {
		t.Fatalf("PreTool push chain code = %d, want 0", code)
	}
	var pushResp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(pushOut.Bytes(), &pushResp); err != nil {
		t.Fatalf("unmarshal push response %q: %v", pushOut.String(), err)
	}
	if pushResp.Decision != "deny" || !strings.Contains(pushResp.Reason, string(DenialChainedMutation)) || !strings.Contains(pushResp.Reason, "chained ref-changing") {
		t.Fatalf("PreTool push chained mutation want deny with %s and 'chained ref-changing', got %+v", DenialChainedMutation, pushResp)
	}

	// 2. PreToolUse chained mutation + merge on trunk must emit DenialChainedMutation and retain reason text.
	mergePayload, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git branch -f feat HEAD~0 && git merge feat`}},
	})
	var mergeOut, mergeErr bytes.Buffer
	if code := RunPreToolWithOverrideAuth(bytes.NewReader(mergePayload), &mergeOut, &mergeErr, sessDir, authPath); code != 0 {
		t.Fatalf("PreTool merge chain code = %d, want 0", code)
	}
	var mergeResp struct {
		Decision string `json:"decision"`
		Reason   string `json:"reason"`
	}
	if err := json.Unmarshal(mergeOut.Bytes(), &mergeResp); err != nil {
		t.Fatalf("unmarshal merge response %q: %v", mergeOut.String(), err)
	}
	if mergeResp.Decision != "deny" || !strings.Contains(mergeResp.Reason, string(DenialChainedMutation)) || !strings.Contains(mergeResp.Reason, "chained ref-changing") {
		t.Fatalf("PreTool merge chained mutation want deny with %s and 'chained ref-changing', got %+v", DenialChainedMutation, mergeResp)
	}

	// 3. Direct AuthorizeDelivery for MutatedBeforePush & MutatedBeforeMerge (with and without override token) must emit DenialChainedMutation.
	pushOvrTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Action:              "push",
		Reason:              "test push override",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs:      []persistence.AuthorizedRefSnapshot{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree}},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride push: %v", err)
	}
	auth := NewAuthorizerWithOverrideAuth(sessDir, authPath)
	decPush := auth.AuthorizeDelivery(DeliveryRequest{
		Action:            DeliveryPush,
		WorkDir:           repo,
		TargetRefSpecs:    []TargetRefSpec{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA}},
		MutatedBeforePush: true,
		Now:               now,
	})
	if decPush.Allowed || decPush.Code != DenialChainedMutation || !strings.Contains(decPush.Reason, string(DenialChainedMutation)) || !strings.Contains(decPush.Reason, "chained ref-changing") {
		t.Fatalf("AuthorizeDelivery(push, MutatedBeforePush) want %s, got %+v", DenialChainedMutation, decPush)
	}

	decPushOvr := auth.AuthorizeDelivery(DeliveryRequest{
		Action:            DeliveryPush,
		WorkDir:           repo,
		TargetRefSpecs:    []TargetRefSpec{{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA}},
		MutatedBeforePush: true,
		OverrideToken:     pushOvrTok,
		Now:               now,
	})
	if decPushOvr.Allowed || decPushOvr.Code != DenialChainedMutation || !strings.Contains(decPushOvr.Reason, string(DenialChainedMutation)) || !strings.Contains(decPushOvr.Reason, "chained ref-changing") {
		t.Fatalf("AuthorizeDelivery(push, MutatedBeforePush+override) want %s, got %+v", DenialChainedMutation, decPushOvr)
	}

	decMerge := auth.AuthorizeDelivery(DeliveryRequest{
		Action:             DeliveryMerge,
		WorkDir:            repo,
		TargetRefs:         []string{"feat"},
		TargetBranchState:  BranchStateShellKnown,
		TargetBranch:       "refs/heads/main",
		MutatedBeforeMerge: true,
		Now:                now,
	})
	if decMerge.Allowed || decMerge.Code != DenialChainedMutation || !strings.Contains(decMerge.Reason, string(DenialChainedMutation)) || !strings.Contains(decMerge.Reason, "chained ref-changing") {
		t.Fatalf("AuthorizeDelivery(merge, MutatedBeforeMerge) want %s, got %+v", DenialChainedMutation, decMerge)
	}

	decMergeOvr := auth.AuthorizeDelivery(DeliveryRequest{
		Action:             DeliveryMerge,
		WorkDir:            repo,
		TargetRefs:         []string{"feat"},
		TargetBranchState:  BranchStateShellKnown,
		TargetBranch:       "refs/heads/main",
		MutatedBeforeMerge: true,
		OverrideToken:      mergeOvrTok,
		Now:                now,
	})
	if decMergeOvr.Allowed || decMergeOvr.Code != DenialChainedMutation || !strings.Contains(decMergeOvr.Reason, string(DenialChainedMutation)) || !strings.Contains(decMergeOvr.Reason, "chained ref-changing") {
		t.Fatalf("AuthorizeDelivery(merge, MutatedBeforeMerge+override) want %s, got %+v", DenialChainedMutation, decMergeOvr)
	}
}

func TestSingleResolveRepoContextPerHookInvocation(t *testing.T) {
	repo := initTestRepo(t)
	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// Stage a change so PreTool / PreCommit exercises full snapshot matching too.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// staged\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "app.go")

	counts := map[string]int{}
	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		counts[op]++
	}
	t.Cleanup(func() {
		gitExecGuardHook = prevGuard
	})

	assertSingleResolveRepoContext := func(label string, fn func()) {
		t.Helper()
		clear(counts)
		fn()
		if counts["resolveGitRootWithOptions"] != 1 {
			t.Fatalf("%s: resolveGitRootWithOptions count = %d, want 1 (resolveRepoContext ran multiple times?); counts=%v", label, counts["resolveGitRootWithOptions"], counts)
		}
		if counts["currentGitBranchWithOptions"] != 1 {
			t.Fatalf("%s: currentGitBranchWithOptions count = %d, want 1 (resolveRepoContext ran multiple times?); counts=%v", label, counts["currentGitBranchWithOptions"], counts)
		}
	}

	// 1. Denied RunPreTool commit on main -> single resolveRepoContext
	inCommit, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git commit -m "ship"`}},
	})
	assertSingleResolveRepoContext("RunPreTool(commit, deny)", func() {
		var out, errOut bytes.Buffer
		_ = RunPreToolWithOverrideAuth(bytes.NewReader(inCommit), &out, &errOut, sessDir, authPath)
	})

	// 2. Denied RunPreTool push -> single resolveRepoContext
	inPush, _ := json.Marshal(map[string]any{
		"hookEventName": "PreToolUse",
		"cwd":           repo,
		"toolCall":      map[string]any{"name": "run_command", "args": map[string]any{"CommandLine": `git push origin main`}},
	})
	assertSingleResolveRepoContext("RunPreTool(push, deny)", func() {
		var out, errOut bytes.Buffer
		_ = RunPreToolWithOverrideAuth(bytes.NewReader(inPush), &out, &errOut, sessDir, authPath)
	})

	// 3. Denied RunGitPreCommit on main -> single resolveRepoContext
	assertSingleResolveRepoContext("RunGitPreCommit(deny)", func() {
		var out, errOut bytes.Buffer
		if code := RunGitPreCommitWithOverrideAuth(repo, &out, &errOut, sessDir, authPath); code != 1 {
			t.Fatalf("RunGitPreCommit(deny) = %d, want 1", code)
		}
	})

	// 4. Allowed RunPreTool commit and RunGitPreCommit with valid PASS -> single resolveRepoContext
	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	passAt := time.Now().UTC().Add(2 * time.Second)
	sess := &persistence.Session{
		AuditID:       "aud_single_resolve",
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: repo,
		LatestVerdict: types.VerdictPass,
		UpdatedAt:     passAt,
		Reviewers:     map[string]*persistence.ReviewerState{},
	}
	session.BindPassSnapshot(sess, &gc, gate.CurrentPolicyVersion, "digest_single_resolve", passAt)
	if err := store.Save(sess); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	assertSingleResolveRepoContext("RunPreTool(commit, allow)", func() {
		var out, errOut bytes.Buffer
		_ = RunPreToolWithOverrideAuth(bytes.NewReader(inCommit), &out, &errOut, sessDir, authPath)
		if !strings.Contains(out.String(), `"decision":"allow"`) {
			t.Fatalf("expected allow, got %s", out.String())
		}
	})

	assertSingleResolveRepoContext("RunGitPreCommit(allow)", func() {
		var out, errOut bytes.Buffer
		if code := RunGitPreCommitWithOverrideAuth(repo, &out, &errOut, sessDir, authPath); code != 0 {
			t.Fatalf("RunGitPreCommit(allow) = %d, want 0 (%s)", code, errOut.String())
		}
	})
}

func TestSingleResolveRepoContextAcrossMultipleTargets(t *testing.T) {
	repo := initTestRepo(t)
	runGitTestCmd(t, repo, nil, "checkout", "-b", "feat")
	if err := os.WriteFile(filepath.Join(repo, "feat.go"), []byte("package app\nfunc MultiTarget() {}\n"), 0o600); err != nil {
		t.Fatalf("write feat.go: %v", err)
	}
	runGitTestCmd(t, repo, nil, "add", "feat.go")
	runGitTestCmd(t, repo, nil, "commit", "-m", "feat base")

	// Prepare another repo to verify distinct GitTargetOptions still resolve independently.
	otherRepo := initTestRepo(t)

	sessDir := t.TempDir()
	authPath := filepath.Join(t.TempDir(), "override_auth.json")
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	if err := session.InitHumanOverrideAuth(authPath, "test-multi-target-secret", now); err != nil {
		t.Fatalf("InitHumanOverrideAuth: %v", err)
	}
	fp, err := session.LoadOverrideAuthFingerprint(authPath)
	if err != nil {
		t.Fatalf("LoadOverrideAuthFingerprint: %v", err)
	}
	normRepo, err := config.NormalizeWorkspacePath(repo)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(repo): %v", err)
	}
	rawGD := resolveGitDirWithOptions(repo, sandbox.GitRunOptions{})
	normGD, err := config.NormalizeWorkspacePath(rawGD)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath(gd): %v", err)
	}
	featSHA := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "feat^{commit}"))
	featTree := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "feat^{tree}"))
	pushOvrTok, err := store.CreateHumanOverride(&persistence.HumanOverride{
		WorkspacePath:       normRepo,
		GitDir:              normGD,
		Action:              "push",
		Reason:              "multi target push",
		AuthFingerprint:     fp,
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           now,
		ExpiresAt:           now.Add(15 * time.Minute),
		AuthorizedRefs: []persistence.AuthorizedRefSnapshot{
			{Ref: "refs/heads/feat", RemoteRef: "refs/heads/feat", CommitSHA: featSHA, TreeSHA: featTree},
		},
	})
	if err != nil {
		t.Fatalf("CreateHumanOverride: %v", err)
	}

	counts := map[string]int{}
	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		counts[op]++
	}
	t.Cleanup(func() {
		gitExecGuardHook = prevGuard
	})

	runMulti := func(cmdLine string) string {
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

	// 1. Two commits on feature branch (both resolve non-gated in non-strict mode, reaching ResolveGitTarget twice)
	// must execute resolveRepoContext only ONCE.
	t.Setenv("CROSSVERIFY_HOOK_MODE", "")
	clear(counts)
	if out := runMulti(`git commit -m "first" && git commit -m "second"`); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("two feature commits expected allow, got %s", out)
	}
	if counts["resolveGitRootWithOptions"] != 1 || counts["currentGitBranchWithOptions"] != 1 {
		t.Fatalf("F-006 two commits in same repo: expected resolveRepoContext count=1, got counts=%v", counts)
	}

	// 2. Push followed by feature commit in the same repo must execute resolveRepoContext only ONCE,
	// while still populating Push TargetRefSpecs independently and allowing with override token.
	clear(counts)
	if out := runMulti(fmt.Sprintf(`CROSSVERIFY_OVERRIDE_TOKEN=%s git push origin feat && git commit -m "after push"`, pushOvrTok)); !strings.Contains(out, `"decision":"allow"`) {
		t.Fatalf("push + feature commit expected allow, got %s", out)
	}
	if counts["resolveGitRootWithOptions"] != 1 || counts["currentGitBranchWithOptions"] != 1 {
		t.Fatalf("F-006 push + commit in same repo: expected resolveRepoContext count=1, got counts=%v", counts)
	}

	// 3. Branch-hint isolation across identical GitTargetOptions:
	// First target (commit on feat -> allowed) + `git checkout main` + second target (commit on main -> denied).
	// Cached base Branch ("feat") must NOT be overwritten by target 1 or leak across targets!
	clear(counts)
	if out := runMulti(`git commit -m "on feat" && git checkout main && git commit -m "on main"`); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("commit on feat then checkout main then commit on main expected deny, got %s", out)
	}
	if counts["resolveGitRootWithOptions"] != 1 || counts["currentGitBranchWithOptions"] != 1 {
		t.Fatalf("F-006 commit + checkout + commit in same repo: expected resolveRepoContext count=1, got counts=%v", counts)
	}

	// 4. Distinct GitTargetOptions (`-C otherRepo`) must NOT reuse repo's cached context.
	clear(counts)
	if out := runMulti(fmt.Sprintf(`git commit -m "in repo" && git -C "%s" commit -m "in otherRepo"`, filepath.ToSlash(otherRepo))); !strings.Contains(out, `"decision":"deny"`) {
		t.Fatalf("distinct repo -C commit on main expected deny, got %s", out)
	}
	if counts["resolveGitRootWithOptions"] != 2 || counts["currentGitBranchWithOptions"] != 2 {
		t.Fatalf("F-006 distinct GitTargetOptions expected resolveRepoContext count=2, got counts=%v", counts)
	}
}

func TestGuardGitExecCoverage(t *testing.T) {
	repo := initTestRepo(t)
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\n// modified\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if out, err := exec.Command("git", "-C", repo, "add", "app.go").CombinedOutput(); err != nil {
		t.Fatalf("git add: %v\n%s", err, string(out))
	}
	headSHA := strings.TrimSpace(runGitTestCmd(t, repo, nil, "rev-parse", "HEAD^{commit}"))

	calledOps := map[string]int{}
	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		calledOps[op]++
	}
	t.Cleanup(func() {
		gitExecGuardHook = prevGuard
	})

	gitOpts := sandbox.GitRunOptions{}

	if sha := gitResolveCommitSHA(repo, gitOpts, "HEAD"); sha != headSHA {
		t.Fatalf("gitResolveCommitSHA(HEAD) = %q, want %q", sha, headSHA)
	}
	if tree := gitResolveTreeSHA(repo, gitOpts, headSHA); tree == "" {
		t.Fatal("gitResolveTreeSHA(HEAD) returned empty")
	}
	if sig := gitCommitPathModeAndOID(repo, gitOpts, headSHA, "app.go"); sig == "" {
		t.Fatal("gitCommitPathModeAndOID(app.go) returned empty")
	}
	if !gitShowRefExists(repo, gitOpts, "refs/heads/main") {
		t.Fatal("gitShowRefExists(refs/heads/main) = false")
	}
	if sym := gitResolveSymbolicHEAD(repo, gitOpts); sym != "refs/heads/main" {
		t.Fatalf("gitResolveSymbolicHEAD = %q, want refs/heads/main", sym)
	}
	if full := gitResolveSymbolicFullRef(repo, gitOpts, "main"); full != "refs/heads/main" {
		t.Fatalf("gitResolveSymbolicFullRef(main) = %q, want refs/heads/main", full)
	}
	if !gitLocalBranchExists(repo, gitOpts, "main") {
		t.Fatal("gitLocalBranchExists(main) = false")
	}
	if cur := gitCurrentHeadFullSHA(repo, gitOpts); cur != headSHA {
		t.Fatalf("gitCurrentHeadFullSHA = %q, want %q", cur, headSHA)
	}
	if sm, soid := gitStagedModeAndOID(repo, gitOpts, "app.go"); sm == "" || soid == "" {
		t.Fatalf("gitStagedModeAndOID(app.go) = (%q, %q), want non-empty", sm, soid)
	}
	_ = gitUseFilemode(repo, gitOpts)
	_ = checkGitFilterAttrAtCommit(repo, gitOpts, headSHA, "app.go")
	if wtSig := gitWorkingTreeModeAndOID(repo, gitOpts, "app.go", false); wtSig == "" {
		t.Fatal("gitWorkingTreeModeAndOID(app.go) returned empty")
	}
	if top := resolveGitRootWithOptions(repo, gitOpts); top == "" {
		t.Fatal("resolveGitRootWithOptions returned empty")
	}
	if gd, cd := resolveGitDirAndCommonDirWithOptions(repo, gitOpts); gd == "" || cd == "" {
		t.Fatalf("resolveGitDirAndCommonDirWithOptions = (%q, %q)", gd, cd)
	}
	if br, ok := currentGitBranchWithOptions(repo, gitOpts); !ok || br != "main" {
		t.Fatalf("currentGitBranchWithOptions = (%q, %v)", br, ok)
	}
	if idx, err := resolveGitIndexWithOptions(repo, gitOpts); err != nil || idx == "" {
		t.Fatalf("resolveGitIndexWithOptions = (%q, %v)", idx, err)
	}

	// Also exercise push target resolution (--follow-tags / --all) and snapshot matching.
	runGitTestCmd(t, repo, nil, "tag", "-a", "v1.0.0", "-m", "release", headSHA)
	resolvedPush := ResolveGitTarget(GitTargetOptions{WorkDir: repo}, DeliveryPush, pushTargetSpec{
		remote:     "origin",
		refSpecs:   []pushRefSpec{{source: "refs/heads/main", dest: "refs/heads/main", hasColon: true}},
		followTags: 1,
	}, nil, "", false, false)
	if resolvedPush.ResolutionErr != "" || len(resolvedPush.TargetRefSpecs) < 2 {
		t.Fatalf("ResolveGitTarget(--follow-tags) = (%q, %+v)", resolvedPush.ResolutionErr, resolvedPush.TargetRefSpecs)
	}
	resolvedAll := ResolveGitTarget(GitTargetOptions{WorkDir: repo}, DeliveryPush, pushTargetSpec{
		remote: "origin",
		hasAll: true,
	}, nil, "", false, false)
	if resolvedAll.ResolutionErr != "" || len(resolvedAll.TargetRefSpecs) == 0 {
		t.Fatalf("ResolveGitTarget(--all) = (%q, %+v)", resolvedAll.ResolutionErr, resolvedAll.TargetRefSpecs)
	}

	sb, err := sandbox.New(repo, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	tmpSess := &persistence.Session{AuditID: "aud_guard_cov"}
	session.BindPassSnapshot(tmpSess, &gc, gate.CurrentPolicyVersion, "digest_guard_cov", time.Now().UTC())
	stale, _ := workspaceMatchesBindingDetailed(repo, filepath.Join(repo, ".git"), gitOpts, tmpSess.PassBinding)
	if len(stale) > 0 {
		t.Fatalf("workspaceMatchesBindingDetailed unexpected stale: %v", stale)
	}

	requiredOps := []string{
		"gitResolveCommitSHA",
		"gitResolveTreeSHA",
		"gitCommitPathModeAndOID",
		"gitShowRefExists",
		"gitResolveSymbolicHEAD",
		"gitResolveSymbolicFullRef",
		"gitLocalBranchExists",
		"gitCurrentHeadFullSHA",
		"gitStagedModeAndOID",
		"gitUseFilemode",
		"checkGitFilterAttrAtCommit",
		"gitWorkingTreeModeAndOID",
		"resolveGitRootWithOptions",
		"resolveGitDirAndCommonDirWithOptions",
		"currentGitBranchWithOptions",
		"resolveGitIndexWithOptions",
		"appendFollowedAnnotatedTags:for-each-ref",
		"appendFollowedAnnotatedTags:merge-base",
		"forEachPushRef",
		"workspaceMatchesBindingDetailed:status",
	}
	for _, op := range requiredOps {
		if calledOps[op] == 0 {
			t.Errorf("expected guardGitExec(%q) to be called at least once, got 0 (called=%v)", op, calledOps)
		}
	}
}

func TestParseContextRepoKeyResolver(t *testing.T) {
	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		t.Fatalf("ParseCommandWithContext with custom RepoKeyResolver must not spawn git (%s)", op)
	}
	t.Cleanup(func() {
		gitExecGuardHook = prevGuard
	})

	calls := 0
	resolver := func(dir string, opts GitTargetOptions) (string, string) {
		calls++
		key := "custom:" + dir + "|" + opts.GitDir + "|" + opts.WorkTree
		return key, key
	}

	res := ParseCommandWithContext(`git checkout feat && git push origin HEAD`, ParseContext{
		BaseDir:         "/fake/repo",
		HostDialect:     DialectPOSIX,
		RepoKeyResolver: resolver,
	})
	if res.Status != ParseOKGated || len(res.Targets) != 1 || !res.Targets[0].mutatedBeforePush {
		t.Fatalf("expected mutatedBeforePush=true with custom RepoKeyResolver, got %+v", res)
	}
	if calls != 1 {
		t.Fatalf("expected cached RepoKeyResolver to be called once for identical repo context, got %d", calls)
	}
}

func TestParseCommandDefaultZeroGitSubprocess(t *testing.T) {
	repoA := initTestRepo(t)
	repoB := initTestRepo(t)
	dir := t.TempDir()

	prevGuard := gitExecGuardHook
	gitExecGuardHook = func(op string) {
		t.Fatalf("F-003: default ParseCommand/ParseCommandWithContext must not spawn git subprocesses (%s)", op)
	}
	t.Cleanup(func() {
		gitExecGuardHook = prevGuard
	})

	cmd := fmt.Sprintf(`git -C "%s" checkout main && git -C "%s" push origin main`, filepath.ToSlash(repoA), filepath.ToSlash(repoA))
	res := ParseCommand(cmd, dir)
	if res.Status != ParseOKGated || len(res.Targets) != 1 || res.Targets[0].action != "push" {
		t.Fatalf("F-003: default ParseCommand(%q) expected ParseOKGated push, got %+v", cmd, res)
	}
	if !res.Targets[0].mutatedBeforePush {
		t.Fatalf("F-003: expected lexical repo key matching to set mutatedBeforePush=true, got %+v", res.Targets[0])
	}

	// Lexical branch tracking within same repo works without spawning git, and stays isolated across -C repos.
	resSame := ParseCommand(`git checkout feat && git commit -m ok`, repoA)
	if resSame.Status != ParseOKGated || len(resSame.Targets) != 1 || resSame.Targets[0].branchHint != "feat" || resSame.Targets[0].branchHintDetached {
		t.Fatalf("F-003: expected lexical branchHint=feat without git subprocess, got %+v", resSame.Targets)
	}
	resCross := ParseCommand(fmt.Sprintf(`git -C "%s" checkout feat && git -C "%s" commit -m ok`, filepath.ToSlash(repoA), filepath.ToSlash(repoB)), dir)
	if resCross.Status != ParseOKGated || len(resCross.Targets) != 1 || resCross.Targets[0].branchHint != "" {
		t.Fatalf("F-003: expected lexical -C repo isolation (no branchHint leak from repoA to repoB), got %+v", resCross.Targets)
	}
}

func TestHookInternalLayeringAndGuardInvariants(t *testing.T) {
	hookDir, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	entries, err := os.ReadDir(hookDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", hookDir, err)
	}

	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, perr := parser.ParseFile(fset, filepath.Join(hookDir, name), nil, 0)
		if perr != nil {
			t.Fatalf("ParseFile(%s): %v", name, perr)
		}
		files[name] = f
	}

	stdlibOnlyFiles := map[string]bool{
		"hook_types.go":            true,
		"parse_types.go":           true,
		"path_steps.go":            true,
		"shell_tokenize.go":        true,
		"shell_ps_expr.go":         true,
		"shell_posix_groups.go":    true,
		"shell_env.go":             true,
		"shell_wrappers.go":        true,
		"shell_wrappers_posix.go":  true,
		"shell_wrappers_cmd_ps.go": true,
		"git_grammar.go":           true,
		"parser.go":                true,
		"parser_reconcile.go":      true,
		"parser_cmd_flow.go":       true,
		"pretool_protocol.go":      true,
		"lifecycle_protocol.go":    true,
	}

	// 1. Check imports + unguarded sandbox git calls.
	for name, f := range files {
		for _, imp := range f.Imports {
			impPath, uerr := strconv.Unquote(imp.Path.Value)
			if uerr != nil {
				t.Fatalf("%s: unquote %s: %v", name, imp.Path.Value, uerr)
			}
			if impPath == "crossverify/internal/persistence" || impPath == "crossverify/internal/transport" {
				t.Errorf("%s: internal/hook production file must never import %q", name, impPath)
			}
			if stdlibOnlyFiles[name] && strings.HasPrefix(impPath, "crossverify/") {
				t.Errorf("%s: L1/protocol file must stay stdlib-only, found import %q", name, impPath)
			}
		}

		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			sel, ok := call.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			pkgIdent, ok := sel.X.(*ast.Ident)
			if !ok || pkgIdent.Name != "sandbox" {
				return true
			}
			if sel.Sel.Name == "RunHardenedGitWithOptions" && name != "git_plumbing.go" {
				t.Errorf("%s: direct sandbox.RunHardenedGitWithOptions outside git_plumbing.go runHardenedGit", name)
			}
			return true
		})
	}

	// 2. Build top-level decl ownership map and static file-to-file dependency graph.
	owner := map[string]string{}
	for name, f := range files {
		for _, decl := range f.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					owner[d.Name.Name] = name
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch s := spec.(type) {
					case *ast.TypeSpec:
						owner[s.Name.Name] = name
					case *ast.ValueSpec:
						for _, id := range s.Names {
							if id.Name != "_" {
								owner[id.Name] = name
							}
						}
					}
				}
			}
		}
	}

	deps := map[string]map[string]bool{}
	for name, f := range files {
		deps[name] = map[string]bool{}
		// Walk each top-level decl tracking local variable / param scopes minimally by excluding
		// method/struct field selections and declared parameter/receiver names.
		for _, decl := range f.Decls {
			var locals map[string]bool
			addFieldList := func(fl *ast.FieldList) {
				if fl == nil {
					return
				}
				for _, fld := range fl.List {
					for _, n := range fld.Names {
						locals[n.Name] = true
					}
				}
			}
			locals = map[string]bool{}
			if fd, ok := decl.(*ast.FuncDecl); ok {
				addFieldList(fd.Recv)
				if fd.Type != nil {
					addFieldList(fd.Type.Params)
					addFieldList(fd.Type.Results)
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				switch node := n.(type) {
				case *ast.AssignStmt:
					if node.Tok == token.DEFINE {
						for _, lhs := range node.Lhs {
							if id, ok := lhs.(*ast.Ident); ok {
								locals[id.Name] = true
							}
						}
					}
				case *ast.RangeStmt:
					if node.Tok == token.DEFINE {
						if id, ok := node.Key.(*ast.Ident); ok {
							locals[id.Name] = true
						}
						if id, ok := node.Value.(*ast.Ident); ok {
							locals[id.Name] = true
						}
					}
				case *ast.ValueSpec:
					if _, isPkgDecl := decl.(*ast.GenDecl); !isPkgDecl || len(locals) > 0 {
						for _, id := range node.Names {
							locals[id.Name] = true
						}
					}
				case *ast.SelectorExpr:
					// Inspect only X (not Sel, which is a field/method name).
					ast.Inspect(node.X, func(inner ast.Node) bool {
						if id, ok := inner.(*ast.Ident); ok && !locals[id.Name] {
							if targetFile, exists := owner[id.Name]; exists && targetFile != name {
								deps[name][targetFile] = true
							}
						}
						return true
					})
					return false
				case *ast.KeyValueExpr:
					// Only inspect Value (not struct literal field Key).
					ast.Inspect(node.Value, func(inner ast.Node) bool {
						if id, ok := inner.(*ast.Ident); ok && !locals[id.Name] {
							if targetFile, exists := owner[id.Name]; exists && targetFile != name {
								deps[name][targetFile] = true
							}
						}
						return true
					})
					return false
				case *ast.Ident:
					if !locals[node.Name] {
						if targetFile, exists := owner[node.Name]; exists && targetFile != name {
							deps[name][targetFile] = true
						}
					}
				}
				return true
			})
		}
	}

	// Verify strict downward layering across all architectural tiers (zero upward or cross-layer edges).
	layerOf := map[string]int{
		"hook_types.go":             0,
		"parse_types.go":            0,
		"path_steps.go":             0,
		"shell_tokenize.go":         1,
		"shell_ps_expr.go":          1,
		"shell_posix_groups.go":     1,
		"shell_env.go":              1,
		"shell_wrappers.go":         1,
		"shell_wrappers_posix.go":   1,
		"shell_wrappers_cmd_ps.go": 1,
		"git_grammar.go":            1,
		"parser.go":                 1,
		"parser_reconcile.go":       1,
		"parser_cmd_flow.go":        1,
		"git_plumbing.go":           2,
		"git_config_query.go":       3,
		"git_context.go":            4,
		"git_target_merge.go":       5,
		"git_target_push.go":        5,
		"git_target.go":             5,
		"auth_snapshot.go":          6,
		"auth_override.go":          6,
		"auth.go":                   6,
		"pretool_protocol.go":       7,
		"lifecycle_protocol.go":     7,
		"policy.go":                 7,
		"enforce.go":                8,
	}
	for name := range files {
		if _, ok := layerOf[name]; !ok {
			t.Errorf("unclassified production file %s in internal/hook; add it to layerOf", name)
		}
	}
	for src, dsts := range deps {
		srcLayer := layerOf[src]
		for dst := range dsts {
			dstLayer := layerOf[dst]
			if dstLayer > srcLayer {
				t.Errorf("upward cross-layer dependency forbidden: %s (L%d) -> %s (L%d)", src, srcLayer, dst, dstLayer)
			}
		}
	}

	// Verify intra-layer acyclicity for L1-base, L2d, L3(snapshot), L4, and parser-vs-wrappers/grammar.
	forbiddenEdges := [][2]string{
		{"hook_types.go", "parse_types.go"},
		{"hook_types.go", "path_steps.go"},
		{"parse_types.go", "path_steps.go"},
		{"shell_ps_expr.go", "parser.go"},
		{"shell_ps_expr.go", "git_grammar.go"},
		{"shell_ps_expr.go", "git_context.go"},
		{"shell_posix_groups.go", "parser.go"},
		{"shell_posix_groups.go", "git_grammar.go"},
		{"shell_posix_groups.go", "git_context.go"},
		{"shell_wrappers.go", "parser.go"},
		{"shell_wrappers.go", "parser_reconcile.go"},
		{"shell_wrappers.go", "parser_cmd_flow.go"},
		{"shell_wrappers.go", "git_grammar.go"},
		{"shell_wrappers.go", "git_context.go"},
		{"shell_wrappers_posix.go", "parser.go"},
		{"shell_wrappers_posix.go", "parser_reconcile.go"},
		{"shell_wrappers_posix.go", "parser_cmd_flow.go"},
		{"shell_wrappers_posix.go", "git_grammar.go"},
		{"shell_wrappers_posix.go", "git_context.go"},
		{"shell_wrappers_cmd_ps.go", "parser.go"},
		{"shell_wrappers_cmd_ps.go", "parser_reconcile.go"},
		{"shell_wrappers_cmd_ps.go", "parser_cmd_flow.go"},
		{"shell_wrappers_cmd_ps.go", "git_grammar.go"},
		{"shell_wrappers_cmd_ps.go", "git_context.go"},
		{"git_grammar.go", "parser.go"},
		{"git_grammar.go", "parser_reconcile.go"},
		{"git_grammar.go", "parser_cmd_flow.go"},
		{"git_grammar.go", "shell_wrappers.go"},
		{"git_grammar.go", "shell_wrappers_posix.go"},
		{"git_grammar.go", "shell_wrappers_cmd_ps.go"},
		{"parser.go", "git_context.go"},
		{"parser_reconcile.go", "git_context.go"},
		{"parser_cmd_flow.go", "git_context.go"},
		{"git_grammar.go", "git_context.go"},
		{"git_context.go", "git_target.go"},
		{"git_context.go", "git_target_merge.go"},
		{"git_context.go", "git_target_push.go"},
		{"git_target_merge.go", "git_target.go"},
		{"git_target_merge.go", "git_target_push.go"},
		{"git_target_push.go", "git_target.go"},
		{"git_target_push.go", "git_target_merge.go"},
		{"git_config_query.go", "git_grammar.go"},
		{"git_target.go", "auth.go"},
		{"auth_snapshot.go", "auth.go"},
		{"auth_snapshot.go", "auth_override.go"},
		{"auth.go", "enforce.go"},
		{"pretool_protocol.go", "enforce.go"},
		{"lifecycle_protocol.go", "enforce.go"},
		{"policy.go", "enforce.go"},
	}
	for _, edge := range forbiddenEdges {
		if deps[edge[0]][edge[1]] {
			t.Errorf("forbidden upward/cross-layer dependency %s -> %s still exists", edge[0], edge[1])
		}
	}

	// Verify no init() in L2/L3/L4 registers implicit callbacks into L0/L1.
	for name, f := range files {
		layer := layerOf[name]
		if layer < 2 || layer > 4 {
			continue
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv != nil || fd.Name.Name != "init" {
				continue
			}
			t.Errorf("%s (L%d): must not declare func init() registering callbacks into lower layers", name, layer)
		}
	}
}
