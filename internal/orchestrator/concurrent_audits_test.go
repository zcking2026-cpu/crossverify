package orchestrator

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/gate"
	"crossverify/internal/hook"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func initTestGitWorkspace(t *testing.T, dir string, files map[string]string) string {
	t.Helper()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}
	runGit("init", "-b", "main")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test User")
	for rel, content := range files {
		full := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
		runGit("add", rel)
	}
	runGit("commit", "-m", "initial commit")
	return runGit("rev-parse", "HEAD")
}

func waitForSentinelFile(t *testing.T, path string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for sentinel file %s", path)
}

func TestConcurrentDistinctAuditsDoNotBlockEachOther(t *testing.T) {
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "ok " + req.AuditID,
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel: req.Target,
			}, nil
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	wsA := t.TempDir()
	wsB := t.TempDir()
	wsC := t.TempDir()
	initTestGitWorkspace(t, wsA, map[string]string{"app.go": "package app\n"})
	initTestGitWorkspace(t, wsB, map[string]string{"app.go": "package app\n"})
	initTestGitWorkspace(t, wsC, map[string]string{"app.go": "package app\n"})

	aEnteredVal := make(chan struct{})
	releaseA := make(chan struct{})
	var closedEntered atomic.Bool
	var firstID atomic.Value
	firstID.Store("")
	defer func() {
		select {
		case <-releaseA:
		default:
			close(releaseA)
		}
	}()

	svc.setOnPostRoundValidation(func(id string) {
		if firstID.CompareAndSwap("", id) {
			if closedEntered.CompareAndSwap(false, true) {
				close(aEnteredVal)
			}
			<-releaseA
		}
	})

	respA, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      wsA,
		Objective:          "Audit A blocks in post-round validation",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit A: %v", err)
	}

	select {
	case <-aEnteredVal:
	case <-time.After(5 * time.Second):
		t.Fatalf("Audit A never entered onPostRoundValidation")
	}

	// Now Audits B and C must both complete to PASS WHILE Audit A is still blocked in onPostRoundValidation!
	respB, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      wsB,
		Objective:          "Audit B independent",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit B: %v", err)
	}
	respC, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      wsC,
		Objective:          "Audit C independent",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(0),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit C: %v", err)
	}

	waitDoneWithTimeout := func(id string) (*transport.AuditResponse, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		return svc.GetStatus(ctx, id, 3, nil)
	}
	for label, id := range map[string]string{"B": respB.AuditID, "C": respC.AuditID} {
		deadline := time.Now().Add(3 * time.Second)
		var st *transport.AuditResponse
		for time.Now().Before(deadline) {
			var gerr error
			st, gerr = waitDoneWithTimeout(id)
			if gerr == nil && st.Status == types.JobCompleted {
				break
			}
			time.Sleep(15 * time.Millisecond)
		}
		if st == nil || st.Status != types.JobCompleted || st.Verdict != types.VerdictPass {
			t.Fatalf("Audit %s blocked by Audit A (expected completed PASS while A blocked), got %+v", label, st)
		}
	}

	// Release Audit A and confirm it also finishes with PASS.
	close(releaseA)
	deadline := time.Now().Add(3 * time.Second)
	var stA *transport.AuditResponse
	for time.Now().Before(deadline) {
		stA, err = svc.GetStatus(context.Background(), respA.AuditID, 1, nil)
		if err == nil && stA.Status == types.JobCompleted {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if stA == nil || stA.Status != types.JobCompleted || stA.Verdict != types.VerdictPass {
		t.Fatalf("Audit A expected completed PASS after release, got %+v err=%v", stA, err)
	}
}

func TestCrossProcessOrchestratorHelper(t *testing.T) {
	if os.Getenv("CROSSVERIFY_XPROC_ORCH_HELPER") != "1" {
		return
	}
	mode := os.Getenv("XPROC_MODE")
	sessionsDir := os.Getenv("XPROC_SESSIONS_DIR")
	auditID := os.Getenv("XPROC_AUDIT_ID")
	ws := os.Getenv("XPROC_WORKSPACE")
	enteredFile := os.Getenv("XPROC_ENTERED_FILE")
	releaseFile := os.Getenv("XPROC_RELEASE_FILE")
	readyFile := os.Getenv("XPROC_READY_FILE")
	goFile := os.Getenv("XPROC_GO_FILE")
	outFile := os.Getenv("XPROC_OUT_FILE")

	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("helper NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")

	waitFile := func(path string) {
		for {
			if _, err := os.Stat(path); err == nil {
				return
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	switch mode {
	case "cancel":
		svc := New(testConfig(), store, engine.NewRegistry(), pb)
		resp, err := svc.Cancel(auditID)
		if err != nil {
			t.Fatalf("helper Cancel: %v", err)
		}
		if outFile != "" {
			raw, _ := json.Marshal(resp)
			_ = os.WriteFile(outFile, raw, 0o600)
		}

	case "slow_worker_a_pass_cmd", "slow_worker_a_fail_cmd":
		doneEng := make(chan struct{})
		fe := &fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				defer close(doneEng)
				if enteredFile != "" {
					_ = os.WriteFile(enteredFile, []byte("1"), 0o600)
				}
				if releaseFile != "" {
					waitFile(releaseFile)
				}
				var execCmds []types.ExecutedCommandResult
				if mode == "slow_worker_a_fail_cmd" {
					execCmds = []types.ExecutedCommandResult{
						{CommandID: "late_cmd_fail", Command: []string{"false"}, Status: "executed", ExitCode: 1, Output: "failed late"},
					}
				} else {
					execCmds = []types.ExecutedCommandResult{
						{CommandID: "stale_cmd_pass", Command: []string{"echo", "stale"}, Status: "executed", ExitCode: 0, Output: "stale ok"},
					}
				}
				res := &types.RoundResult{Verdict: types.VerdictFail, Summary: "worker A"}
				return engine.RoundOutcome{
					Eval:         gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel:    req.Target,
					ExecutedCmds: execCmds,
					Attempts: []types.AttemptTelemetry{{
						ModelAlias: req.Target.Alias,
						Model:      req.Target.Model,
						Succeeded:  false,
						Usage:      types.TokenUsage{PromptTokens: 150, CompletionTokens: 100, TotalTokens: 250, Calls: 1, ReportedCalls: 1, UsageComplete: true},
					}},
				}, nil
			},
		}
		reg := engine.NewRegistry()
		reg.Register(fe)
		svc := New(testConfig(), store, reg, pb)
		_, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        auditID,
			AuthorResponse: "attempt A",
			WaitSeconds:    intPtr(0),
		}, nil)
		if err != nil {
			t.Fatalf("helper %s Reverify: %v", mode, err)
		}
		<-doneEng
		// Ensure launchRound finishes its terminal UpdateTx cleanly before process exit.
		if _, err := svc.GetStatus(context.Background(), auditID, 10, nil); err != nil {
			t.Fatalf("helper %s GetStatus after done: %v", mode, err)
		}

	case "reverify_fail_cmd":
		cfg := testConfig()
		normWS, _ := config.NormalizeWorkspacePath(ws)
		cfg.Projects[normWS] = config.ProjectConfig{
			VerifyCommands: map[string]types.VerifyCommand{
				"new_cmd_fail": {Cmd: []string{"go", "test", "./..."}},
			},
		}
		fe := &fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				execCmds := []types.ExecutedCommandResult{
					{CommandID: "new_cmd_fail", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1, Output: "boom"},
				}
				res := &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "new cmd failed",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{
						TestIntegrityStatus: "SOLID",
						CommandsRun:         execCmds,
					},
				}
				return engine.RoundOutcome{
					Eval:         gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel:    req.Target,
					ExecutedCmds: execCmds,
				}, nil
			},
		}
		reg := engine.NewRegistry()
		reg.Register(fe)
		svc := New(cfg, store, reg, pb)
		resp, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        auditID,
			AuthorResponse: "attempt B failing cmd",
			WaitSeconds:    intPtr(10),
		}, nil)
		if err != nil {
			t.Fatalf("helper reverify_fail_cmd: %v", err)
		}
		raw, _ := json.Marshal(resp)
		_ = os.WriteFile(outFile, raw, 0o600)

	case "slow_worker_b_pass":
		fe := &fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if enteredFile != "" {
					_ = os.WriteFile(enteredFile, []byte("1"), 0o600)
				}
				if releaseFile != "" {
					waitFile(releaseFile)
				}
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "attempt B tries to pass without re-running late cmd",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			},
		}
		reg := engine.NewRegistry()
		reg.Register(fe)
		svc := New(testConfig(), store, reg, pb)
		resp, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:            auditID,
			AuthorResponse:     "attempt B pass",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(20),
		}, nil)
		if err != nil {
			t.Fatalf("helper slow_worker_b_pass: %v", err)
		}
		raw, _ := json.Marshal(resp)
		_ = os.WriteFile(outFile, raw, 0o600)

	case "race_reverify_claim":
		fe := &fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				time.Sleep(100 * time.Millisecond)
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "winner",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			},
		}
		reg := engine.NewRegistry()
		reg.Register(fe)
		svc := New(testConfig(), store, reg, pb)
		if readyFile != "" {
			_ = os.WriteFile(readyFile, []byte("1"), 0o600)
		}
		if goFile != "" {
			waitFile(goFile)
		}
		resp, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:            auditID,
			AuthorResponse:     "race claim",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(10),
		}, nil)
		if rerr != nil {
			_ = os.WriteFile(outFile, []byte("ERR:"+rerr.Error()), 0o600)
			return
		}
		_ = os.WriteFile(outFile, []byte("OK:"+string(resp.Verdict)), 0o600)

	default:
		t.Fatalf("unknown XPROC_MODE %q", mode)
	}
}

func runHelperSubprocess(t *testing.T, env map[string]string) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestCrossProcessOrchestratorHelper$")
	cmd.Env = append(os.Environ(), "CROSSVERIFY_XPROC_ORCH_HELPER=1")
	for k, v := range env {
		cmd.Env = append(cmd.Env, k+"="+v)
	}
	return cmd
}

func TestCrossProcessCancelNewAttemptAndLateWorkerPreserveNewerFailures(t *testing.T) {
	pb := prompts.NewBuilder("")

	// (a) External Cancel + newer Reverify recording a new failed command + late cancelled worker returning:
	// no deadlock, newer attempt owns terminal state, and newer failure is preserved!
	t.Run("external_cancel_newer_reverify_and_late_worker_preserves_newer_failure", func(t *testing.T) {
		sessionsDir := t.TempDir()
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
		store, _ := session.NewStore(sessionsDir)
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				res := &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "round 1 fail",
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			},
		})
		svc := New(testConfig(), store, reg, pb)
		r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:      ws,
			Objective:          "Cross-process cancel + newer failure ordering (a)",
			AuditType:          types.AuditCodeDelivery,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(5),
		}, "", nil)
		if err != nil || r1.Verdict != types.VerdictFail {
			t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
		}

		tmpFlags := t.TempDir()
		enteredA := filepath.Join(tmpFlags, "entered_a")
		releaseA := filepath.Join(tmpFlags, "release_a")
		cmdA := runHelperSubprocess(t, map[string]string{
			"XPROC_MODE":         "slow_worker_a_pass_cmd",
			"XPROC_SESSIONS_DIR": sessionsDir,
			"XPROC_AUDIT_ID":     r1.AuditID,
			"XPROC_WORKSPACE":    ws,
			"XPROC_ENTERED_FILE": enteredA,
			"XPROC_RELEASE_FILE": releaseA,
		})
		if err := cmdA.Start(); err != nil {
			t.Fatalf("start subprocess A: %v", err)
		}
		defer func() {
			_ = os.WriteFile(releaseA, []byte("1"), 0o600)
			_ = cmdA.Wait()
		}()
		waitForSentinelFile(t, enteredA, 10*time.Second)

		// External Cancel from a separate process!
		cancelOut := filepath.Join(tmpFlags, "cancel_out.json")
		cmdCancel := runHelperSubprocess(t, map[string]string{
			"XPROC_MODE":         "cancel",
			"XPROC_SESSIONS_DIR": sessionsDir,
			"XPROC_AUDIT_ID":     r1.AuditID,
			"XPROC_OUT_FILE":     cancelOut,
		})
		if out, err := cmdCancel.CombinedOutput(); err != nil {
			t.Fatalf("subprocess Cancel failed: %v\n%s", err, string(out))
		}

		// Newer Reverify from a third process recording failed verifier command "new_cmd_fail"!
		revOut := filepath.Join(tmpFlags, "rev_b_out.json")
		cmdB := runHelperSubprocess(t, map[string]string{
			"XPROC_MODE":         "reverify_fail_cmd",
			"XPROC_SESSIONS_DIR": sessionsDir,
			"XPROC_AUDIT_ID":     r1.AuditID,
			"XPROC_WORKSPACE":    ws,
			"XPROC_OUT_FILE":     revOut,
		})
		if out, err := cmdB.CombinedOutput(); err != nil {
			t.Fatalf("subprocess Reverify B failed: %v\n%s", err, string(out))
		}

		// Now release late cancelled worker A and wait for clean exit!
		if err := os.WriteFile(releaseA, []byte("1"), 0o600); err != nil {
			t.Fatalf("write releaseA: %v", err)
		}
		if err := cmdA.Wait(); err != nil {
			t.Fatalf("subprocess A failed after release: %v", err)
		}

		finalSess, err := store.Load(r1.AuditID)
		if err != nil {
			t.Fatalf("Load final session: %v", err)
		}
		if finalSess.Status != types.JobCompleted || finalSess.LatestVerdict != types.VerdictFail {
			t.Fatalf("newer Attempt B must own terminal Completed/FAIL state, got status=%s verdict=%s", finalSess.Status, finalSess.LatestVerdict)
		}
		alias := finalSess.ReviewerOrder[0]
		st := finalSess.Reviewers[alias]
		if st == nil || len(st.FailedVerifyCmds) != 1 || st.FailedVerifyCmds[0].CommandID != "new_cmd_fail" {
			t.Fatalf("late cancelled worker A MUST NOT erase Attempt B's failed command new_cmd_fail, got %+v", st)
		}
	})

	// (b) Reverse-order (F-003): active Attempt B is running while a late cancelled worker from Attempt A
	// backfills a failed verifier command mid-round -> Attempt B completes with PASS candidate without
	// clearing that command -> Attempt B MUST preserve the failure and withhold PASS!
	t.Run("reverse_order_mid_round_backfilled_failure_withholds_pass", func(t *testing.T) {
		sessionsDir := t.TempDir()
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
		store, _ := session.NewStore(sessionsDir)
		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				res := &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "round 1 fail",
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			},
		})
		svc := New(testConfig(), store, reg, pb)
		r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:      ws,
			Objective:          "Cross-process F-003 reverse-order backfill",
			AuditType:          types.AuditCodeDelivery,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(5),
		}, "", nil)
		if err != nil || r1.Verdict != types.VerdictFail {
			t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
		}

		tmpFlags := t.TempDir()
		enteredA := filepath.Join(tmpFlags, "entered_a")
		releaseA := filepath.Join(tmpFlags, "release_a")
		enteredB := filepath.Join(tmpFlags, "entered_b")
		releaseB := filepath.Join(tmpFlags, "release_b")

		// Subprocess A: Attempt A blocks inside engine.
		cmdA := runHelperSubprocess(t, map[string]string{
			"XPROC_MODE":         "slow_worker_a_fail_cmd",
			"XPROC_SESSIONS_DIR": sessionsDir,
			"XPROC_AUDIT_ID":     r1.AuditID,
			"XPROC_WORKSPACE":    ws,
			"XPROC_ENTERED_FILE": enteredA,
			"XPROC_RELEASE_FILE": releaseA,
		})
		if err := cmdA.Start(); err != nil {
			t.Fatalf("start subprocess A: %v", err)
		}
		defer func() {
			_ = os.WriteFile(releaseA, []byte("1"), 0o600)
			_ = cmdA.Wait()
		}()
		waitForSentinelFile(t, enteredA, 10*time.Second)

		// Cancel Attempt A cross-process while Attempt A's worker is still paused.
		cmdCancel := runHelperSubprocess(t, map[string]string{
			"XPROC_MODE":         "cancel",
			"XPROC_SESSIONS_DIR": sessionsDir,
			"XPROC_AUDIT_ID":     r1.AuditID,
		})
		if out, err := cmdCancel.CombinedOutput(); err != nil {
			t.Fatalf("subprocess Cancel failed: %v\n%s", err, string(out))
		}

		// Subprocess B: Start Attempt B (seeing empty FailedVerifyCmds) and pause inside engine.
		revBOut := filepath.Join(tmpFlags, "rev_b_out.json")
		cmdB := runHelperSubprocess(t, map[string]string{
			"XPROC_MODE":         "slow_worker_b_pass",
			"XPROC_SESSIONS_DIR": sessionsDir,
			"XPROC_AUDIT_ID":     r1.AuditID,
			"XPROC_WORKSPACE":    ws,
			"XPROC_ENTERED_FILE": enteredB,
			"XPROC_RELEASE_FILE": releaseB,
			"XPROC_OUT_FILE":     revBOut,
		})
		if err := cmdB.Start(); err != nil {
			t.Fatalf("start subprocess B: %v", err)
		}
		defer func() {
			_ = os.WriteFile(releaseB, []byte("1"), 0o600)
			_ = cmdB.Wait()
		}()
		waitForSentinelFile(t, enteredB, 10*time.Second)

		// Now release late Worker A while Attempt B is STILL in-flight, and wait for A to finish backfilling!
		if err := os.WriteFile(releaseA, []byte("1"), 0o600); err != nil {
			t.Fatalf("write releaseA: %v", err)
		}
		if err := cmdA.Wait(); err != nil {
			t.Fatalf("subprocess A wait: %v", err)
		}
		midSess, err := store.Load(r1.AuditID)
		if err != nil {
			t.Fatalf("Load midSess: %v", err)
		}
		alias := midSess.ReviewerOrder[0]
		if len(midSess.Reviewers[alias].FailedVerifyCmds) != 1 || midSess.Reviewers[alias].FailedVerifyCmds[0].CommandID != "late_cmd_fail" {
			t.Fatalf("expected late_cmd_fail backfilled mid-round before Attempt B commits, got %+v", midSess.Reviewers[alias].FailedVerifyCmds)
		}

		// Now release Attempt B, which tries to PASS without having cleared late_cmd_fail!
		if err := os.WriteFile(releaseB, []byte("1"), 0o600); err != nil {
			t.Fatalf("write releaseB: %v", err)
		}
		if err := cmdB.Wait(); err != nil {
			t.Fatalf("subprocess B wait: %v", err)
		}

		finalSess, err := store.Load(r1.AuditID)
		if err != nil {
			t.Fatalf("Load finalSess: %v", err)
		}
		if finalSess.LatestVerdict == types.VerdictPass {
			t.Fatalf("F-003: Attempt B MUST NOT grant PASS over mid-round backfilled failed command! got verdict=%s", finalSess.LatestVerdict)
		}
		st := finalSess.Reviewers[alias]
		if st == nil || len(st.FailedVerifyCmds) != 1 || st.FailedVerifyCmds[0].CommandID != "late_cmd_fail" {
			t.Fatalf("F-003: FailedVerifyCmds must preserve late_cmd_fail, got %+v", st)
		}
		if finalSess.PassBinding != nil {
			t.Fatalf("F-003: withheld PASS must not create PassBinding, got %+v", finalSess.PassBinding)
		}
		if ok, _ := hook.CheckWorkspacePass(sessionsDir, ws, time.Now().UTC()); ok {
			t.Fatalf("F-003: hook must deny delivery after withheld PASS")
		}
		if finalSess.LatestSingle == nil || !strings.Contains(strings.Join(finalSess.LatestSingle.GateNotes, "\n"), "late_cmd_fail") {
			t.Fatalf("F-003: expected Rule 2 gate note citing late_cmd_fail, got %+v", finalSess.LatestSingle)
		}
	})
}

func TestCrossProcessCompetingReverifyAttemptClaim(t *testing.T) {
	sessionsDir := t.TempDir()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
	store, _ := session.NewStore(sessionsDir)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictFail,
				Summary: "r1 fail",
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
				},
			}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel: req.Target,
			}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "Competing reverify claim race",
		AuditType:          types.AuditCodeDelivery,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit: resp=%+v err=%v", r1, err)
	}

	tmpFlags := t.TempDir()
	ready1 := filepath.Join(tmpFlags, "ready1")
	ready2 := filepath.Join(tmpFlags, "ready2")
	goFile := filepath.Join(tmpFlags, "go")
	out1 := filepath.Join(tmpFlags, "out1")
	out2 := filepath.Join(tmpFlags, "out2")

	cmd1 := runHelperSubprocess(t, map[string]string{
		"XPROC_MODE":         "race_reverify_claim",
		"XPROC_SESSIONS_DIR": sessionsDir,
		"XPROC_AUDIT_ID":     r1.AuditID,
		"XPROC_WORKSPACE":    ws,
		"XPROC_READY_FILE":   ready1,
		"XPROC_GO_FILE":      goFile,
		"XPROC_OUT_FILE":     out1,
	})
	cmd2 := runHelperSubprocess(t, map[string]string{
		"XPROC_MODE":         "race_reverify_claim",
		"XPROC_SESSIONS_DIR": sessionsDir,
		"XPROC_AUDIT_ID":     r1.AuditID,
		"XPROC_WORKSPACE":    ws,
		"XPROC_READY_FILE":   ready2,
		"XPROC_GO_FILE":      goFile,
		"XPROC_OUT_FILE":     out2,
	})
	if err := cmd1.Start(); err != nil {
		t.Fatalf("start racer 1: %v", err)
	}
	if err := cmd2.Start(); err != nil {
		t.Fatalf("start racer 2: %v", err)
	}
	waitForSentinelFile(t, ready1, 10*time.Second)
	waitForSentinelFile(t, ready2, 10*time.Second)
	if err := os.WriteFile(goFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write goFile: %v", err)
	}
	if err := cmd1.Wait(); err != nil {
		t.Fatalf("racer 1 exited unexpectedly: %v", err)
	}
	if err := cmd2.Wait(); err != nil {
		t.Fatalf("racer 2 exited unexpectedly: %v", err)
	}

	res1Bytes, _ := os.ReadFile(out1)
	res2Bytes, _ := os.ReadFile(out2)
	res1 := string(res1Bytes)
	res2 := string(res2Bytes)

	oks := 0
	errs := 0
	for _, r := range []string{res1, res2} {
		if strings.HasPrefix(r, "OK:") {
			oks++
		} else if strings.HasPrefix(r, "ERR:") && strings.Contains(r, "currently running") {
			errs++
		} else {
			t.Fatalf("unexpected racer result %q (r1=%q, r2=%q)", r, res1, res2)
		}
	}
	if oks != 1 || errs != 1 {
		t.Fatalf("expected exactly 1 winner and 1 running-conflict loser, got r1=%q r2=%q", res1, res2)
	}

	finalSess, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load finalSess: %v", err)
	}
	if finalSess.TotalRounds != 2 || len(finalSess.AttemptLog) != 2 {
		t.Fatalf("expected exactly 2 rounds and 2 attempt records, got rounds=%d attempts=%+v", finalSess.TotalRounds, finalSess.AttemptLog)
	}
}

func TestCodeDeliveryPassAndNonGitPassBindingContracts(t *testing.T) {
	pb := prompts.NewBuilder("")

	// 1. Real Git repo StartAudit -> PASS produces v2 PassBinding and unlocks hook.CheckWorkspacePass.
	gitDir := t.TempDir()
	headSHA := initTestGitWorkspace(t, gitDir, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
	sbGit, err := sandbox.New(gitDir, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sbGit.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}
	sessDirGit := t.TempDir()
	storeGit, _ := session.NewStore(sessDirGit)
	regGit := engine.NewRegistry()
	regGit.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "git pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return engine.RoundOutcome{
				Eval: gate.EvalOutput{
					Result:                   res,
					ConsumesSubstantiveRound: true,
					PolicyVersion:            gate.CurrentPolicyVersion,
					VerifiedStage1Citations:  []types.VerifiedStage1Citation{{Path: "app.go", StartLine: 1, EndLine: 2}},
				},
				UsedModel:         req.Target,
				InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA}},
			}, nil
		},
	})
	svcGit := New(testConfig(), storeGit, regGit, pb)
	respGit, err := svcGit.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      gitDir,
		Objective:          "v2 Git PASS binding contract",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || respGit.Verdict != types.VerdictPass {
		t.Fatalf("Git StartAudit PASS failed: resp=%+v err=%v", respGit, err)
	}
	sessGit, err := storeGit.Load(respGit.AuditID)
	if err != nil {
		t.Fatalf("Load Git session: %v", err)
	}
	if sessGit.SchemaVersion != persistence.CurrentSessionSchemaVersion || sessGit.MigratedFromLegacy {
		t.Fatalf("expected native v2 session, got schema=%d migrated=%v", sessGit.SchemaVersion, sessGit.MigratedFromLegacy)
	}
	if sessGit.PassBinding == nil {
		t.Fatalf("expected non-nil PassBinding on Git PASS")
	}
	if sessGit.PassBinding.PolicyVersion != gate.CurrentPolicyVersion {
		t.Fatalf("PassBinding.PolicyVersion = %q, want %q", sessGit.PassBinding.PolicyVersion, gate.CurrentPolicyVersion)
	}
	if sessGit.PassBinding.EvidenceDigest == "" {
		t.Fatalf("PassBinding.EvidenceDigest must be non-empty")
	}
	if sessGit.PassBinding.HeadSHA != headSHA {
		t.Fatalf("PassBinding.HeadSHA = %q, want %q", sessGit.PassBinding.HeadSHA, headSHA)
	}
	if sessGit.PassBinding.GitUnavailable {
		t.Fatalf("PassBinding.GitUnavailable must be false on valid Git repo")
	}
	if ok, reason := hook.CheckWorkspacePass(sessDirGit, gitDir, time.Now().UTC()); !ok {
		t.Fatalf("expected live hook.CheckWorkspacePass to authorize valid Git PASS, got reason=%q", reason)
	}

	// 2. Non-Git directory StartAudit -> PASS preserves VerdictPass, marks GitUnavailable, clears hashes, and hook denies delivery.
	nonGitDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(nonGitDir, "main.go"), []byte("package main\n"), 0o600)
	sessDirNG := t.TempDir()
	storeNG, _ := session.NewStore(sessDirNG)
	regNG := engine.NewRegistry()
	regNG.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{Verdict: types.VerdictPass, Summary: "non-git pass"}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel: req.Target,
			}, nil
		},
	})
	svcNG := New(testConfig(), storeNG, regNG, pb)
	respNG, err := svcNG.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      nonGitDir,
		Objective:          "v2 Non-Git PASS binding contract",
		AuditType:          types.AuditCodeDelivery,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || respNG.Verdict != types.VerdictPass {
		t.Fatalf("Non-Git StartAudit PASS failed: resp=%+v err=%v", respNG, err)
	}
	sessNG, err := storeNG.Load(respNG.AuditID)
	if err != nil {
		t.Fatalf("Load Non-Git session: %v", err)
	}
	if sessNG.SchemaVersion != persistence.CurrentSessionSchemaVersion || !sessNG.VerifiedGitUnavailable {
		t.Fatalf("expected SchemaVersion=2 and VerifiedGitUnavailable=true, got schema=%d unavail=%v", sessNG.SchemaVersion, sessNG.VerifiedGitUnavailable)
	}
	if sessNG.PassBinding == nil || !sessNG.PassBinding.GitUnavailable {
		t.Fatalf("expected PassBinding with GitUnavailable=true, got %+v", sessNG.PassBinding)
	}
	if sessNG.PassBinding.HeadSHA != "" || sessNG.PassBinding.TreeSHA != "" ||
		len(sessNG.PassBinding.FileHashes) != 0 || len(sessNG.PassBinding.StagedFileHashes) != 0 ||
		len(sessNG.PassBinding.DeletedFiles) != 0 || sessNG.PassBinding.FileHashesTracked || sessNG.PassBinding.DeletedFilesTracked {
		t.Fatalf("non-Git PassBinding must have zero inherited snapshot hashes, got %+v", sessNG.PassBinding)
	}
	if ok, _ := hook.CheckWorkspacePass(sessDirNG, nonGitDir, time.Now().UTC()); ok {
		t.Fatalf("hook.CheckWorkspacePass MUST deny delivery for non-Git PASS")
	}
}

func TestMultiModelFailingOnlyReevaluatesLegacyCachedReviewer(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
	normWS, _ := config.NormalizeWorkspacePath(ws)

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	codeRevHash, err := computeCodeRevHash(sb, &gc, types.DeliveryPreCommit, map[string]string{}, map[string]bool{}, nil)
	if err != nil {
		t.Fatalf("computeCodeRevHash: %v", err)
	}

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	cfg := testConfig()

	const auditID = "aud_legacy_cached_mm"
	now := time.Now().UTC().Add(-1 * time.Minute)
	seeded := &persistence.Session{
		SchemaVersion:    1,
		AuditID:          auditID,
		Status:           types.JobCompleted,
		OwnerPID:         os.Getpid(),
		HostFamily:       "google",
		AuditType:        types.AuditCodeDelivery,
		DeliveryMode:     types.DeliveryPreCommit,
		WorkspacePath:    normWS,
		Request:          persistence.PersistedAuditSpec{WorkspacePath: ws, Objective: "F-006 provenance re-eval", AuditType: types.AuditCodeDelivery, ReviewerCount: 2, CallerFamily: "google"},
		TotalRounds:      1,
		SubstantiveRound: 1,
		MaxRounds:        3,
		LatestVerdict:    types.VerdictFail,
		ReviewerOrder:    []string{"claude-opus", "codex-gpt"},
		Reviewers: map[string]*persistence.ReviewerState{
			"claude-opus": {
				Model:                cfg.Models[0],
				LatestVerdict:        types.VerdictPass,
				LatestResult:         &types.RoundResult{Verdict: types.VerdictPass, Summary: "legacy pass"},
				EvaluatedCodeRevHash: codeRevHash,
				// Deliberately missing EvaluatedPolicyVersion and EvaluatedEvidenceDigest!
			},
			"codex-gpt": {
				Model:         cfg.Models[1],
				LatestVerdict: types.VerdictFail,
				LatestResult: &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "fail r1",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				},
				EvaluatedCodeRevHash: codeRevHash,
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := store.Save(seeded); err != nil {
		t.Fatalf("Save seeded session: %v", err)
	}

	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}
	fe := &fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "v2 evaluated pass " + req.Target.Alias,
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return engine.RoundOutcome{
				Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel:         req.Target,
				InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 1, Source: "read_file", ContentSHA256: appSHA}},
			}, nil
		},
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	resp, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            auditID,
		AuthorResponse:     "reverify under v2",
		ReverifyScope:      types.ScopeFailingOnly,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || resp.Verdict != types.VerdictPass {
		t.Fatalf("Reverify failed: resp=%+v err=%v", resp, err)
	}
	if fe.CallCount("claude-opus") != 1 || fe.CallCount("codex-gpt") != 1 {
		t.Fatalf("F-006: legacy cached PASS reviewer lacking v2 provenance MUST be re-evaluated under failing_only, got claude=%d codex=%d",
			fe.CallCount("claude-opus"), fe.CallCount("codex-gpt"))
	}

	finalSess, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("Load finalSess: %v", err)
	}
	if finalSess.SchemaVersion != persistence.CurrentSessionSchemaVersion || finalSess.PassBinding == nil {
		t.Fatalf("expected v2 PassBinding after multi-model PASS, got schema=%d binding=%+v", finalSess.SchemaVersion, finalSess.PassBinding)
	}
	wantAgg := gate.ComputeMultiModelEvidenceDigest(map[string]gate.ReviewerProvenance{
		"claude-opus": {
			Alias:          "claude-opus",
			PolicyVersion:  finalSess.Reviewers["claude-opus"].EvaluatedPolicyVersion,
			EvidenceDigest: finalSess.Reviewers["claude-opus"].EvaluatedEvidenceDigest,
		},
		"codex-gpt": {
			Alias:          "codex-gpt",
			PolicyVersion:  finalSess.Reviewers["codex-gpt"].EvaluatedPolicyVersion,
			EvidenceDigest: finalSess.Reviewers["codex-gpt"].EvaluatedEvidenceDigest,
		},
	})
	if finalSess.PassBinding.EvidenceDigest != wantAgg {
		t.Fatalf("PassBinding.EvidenceDigest = %q, want aggregate multi-model digest %q", finalSess.PassBinding.EvidenceDigest, wantAgg)
	}
}

func TestHumanApprovalIndependentBindingAndSupersession(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	var mode atomic.Value
	mode.Store("fail")
	startedCancel := make(chan struct{})
	releaseCancel := make(chan struct{})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			switch mode.Load().(string) {
			case "fail":
				res := &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "r1 fail",
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
			case "cancel":
				close(startedCancel)
				<-releaseCancel
				return engine.RoundOutcome{}, context.Canceled
			case "error":
				return engine.RoundOutcome{}, fmt.Errorf("upstream 502 error")
			case "triage":
				res := &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "triage alignment",
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: false}, UsedModel: req.Target}, nil
			default:
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "substantive pass",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
			}
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	svc.setCancelWaitTimeout(50 * time.Millisecond)

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "HumanApproval binding and supersession",
		AuditType:          types.AuditCodeDelivery,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	// Bind human approval via UpdateTx + session.BindHumanApproval (same path as crossverify approve).
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	boundAt := time.Now().UTC().Truncate(time.Millisecond)
	boundSess, err := store.UpdateTx(r1.AuditID, func(s *persistence.Session, tx *session.StoreTx) error {
		session.BindHumanApproval(s, &gc, gate.CurrentPolicyVersion, "accepted risk", []string{"F-001"}, boundAt)
		s.UpdatedAt = boundAt
		return nil
	})
	if err != nil {
		t.Fatalf("UpdateTx BindHumanApproval: %v", err)
	}
	if boundSess.HumanApproval == nil || boundSess.HumanApproval.Binding == nil {
		t.Fatalf("expected HumanApproval.Binding populated")
	}
	if !boundSess.HumanApproval.Binding.BoundAt.Equal(boundAt) {
		t.Fatalf("HumanApproval.Binding.BoundAt = %v, want %v", boundSess.HumanApproval.Binding.BoundAt, boundAt)
	}
	wantDigest := session.ComputeHumanApprovalDigest(boundSess.AuditID, boundSess.TotalRounds, boundSess.LatestVerdict, "accepted risk", []string{"F-001"}, boundSess.HumanApproval.Binding)
	if boundSess.HumanApproval.Binding.EvidenceDigest != wantDigest {
		t.Fatalf("HumanApproval.Binding.EvidenceDigest = %q, want %q", boundSess.HumanApproval.Binding.EvidenceDigest, wantDigest)
	}

	// 1. Cancelled retry must NOT clear or refresh HumanApproval.Binding.BoundAt!
	mode.Store("cancel")
	cancelDone := make(chan struct{})
	go func() {
		defer close(cancelDone)
		_, _ = svc.Reverify(context.Background(), transport.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "cancelled try", WaitSeconds: intPtr(5)}, nil)
	}()
	<-startedCancel
	if _, cerr := svc.Cancel(r1.AuditID); cerr != nil {
		t.Fatalf("Cancel retry: %v", cerr)
	}
	close(releaseCancel)
	<-cancelDone

	afterCancel, _ := store.Load(r1.AuditID)
	if afterCancel.HumanApproval == nil || afterCancel.HumanApproval.Binding == nil || !afterCancel.HumanApproval.Binding.BoundAt.Equal(boundAt) {
		t.Fatalf("cancelled retry MUST preserve HumanApproval and unchanged BoundAt=%v, got %+v", boundAt, afterCancel.HumanApproval)
	}

	// 2. Failed (provider error) retry must NOT clear or refresh HumanApproval.Binding.BoundAt!
	mode.Store("error")
	rErr, err := svc.Reverify(context.Background(), transport.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "failed try", WaitSeconds: intPtr(5)}, nil)
	if err != nil || rErr.Status != types.JobFailed {
		t.Fatalf("expected JobFailed, got resp=%+v err=%v", rErr, err)
	}
	afterErr, _ := store.Load(r1.AuditID)
	if afterErr.HumanApproval == nil || afterErr.HumanApproval.Binding == nil || !afterErr.HumanApproval.Binding.BoundAt.Equal(boundAt) {
		t.Fatalf("failed retry MUST preserve HumanApproval and unchanged BoundAt=%v, got %+v", boundAt, afterErr.HumanApproval)
	}

	// 3. Triage-only round must NOT clear HumanApproval!
	mode.Store("triage")
	rTriage, err := svc.Reverify(context.Background(), transport.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "triage", TriageOnly: true, WaitSeconds: intPtr(5)}, nil)
	if err != nil || rTriage.Status != types.JobCompleted {
		t.Fatalf("expected triage completed, got resp=%+v err=%v", rTriage, err)
	}
	afterTriage, _ := store.Load(r1.AuditID)
	if afterTriage.HumanApproval == nil || afterTriage.HumanApproval.Binding == nil || !afterTriage.HumanApproval.Binding.BoundAt.Equal(boundAt) {
		t.Fatalf("triage_only round MUST preserve HumanApproval and unchanged BoundAt=%v, got %+v", boundAt, afterTriage.HumanApproval)
	}

	// 4. Completed substantive round MUST supersede/clear prior HumanApproval!
	mode.Store("pass")
	rPass, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "fixed",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || rPass.Status != types.JobCompleted || rPass.Verdict != types.VerdictPass {
		t.Fatalf("expected substantive completed PASS, got resp=%+v err=%v", rPass, err)
	}
	afterPass, _ := store.Load(r1.AuditID)
	if afterPass.HumanApproval != nil {
		t.Fatalf("completed substantive round MUST supersede/clear prior HumanApproval, got %+v", afterPass.HumanApproval)
	}
	if afterPass.PassBinding == nil || afterPass.PassBinding.PolicyVersion != gate.CurrentPolicyVersion {
		t.Fatalf("expected new v2 PassBinding after substantive PASS, got %+v", afterPass.PassBinding)
	}
}

func TestCancelStaleLocalAttemptDoesNotFinalizeNewerCrossProcessAttempt(t *testing.T) {
	pb := prompts.NewBuilder("")

	// (a) Unclaimed placeholder (attemptID == "") must affect ONLY local prep and never
	// cancel or write a cancel marker against an active attempt on disk.
	t.Run("unclaimed_placeholder_never_touches_disk_attempt", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, _ := session.NewStore(sessionsDir)
		svc := New(testConfig(), store, engine.NewRegistry(), pb)
		svc.setCancelWaitTimeout(20 * time.Millisecond)

		const auditID = "aud_cancel_unclaimed_ph"
		now := time.Now().UTC()
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_disk_newer", StartedAt: now},
			Reviewers:     map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		localCancelled := false
		ph := &activeJob{
			attemptID: "",
			done:      make(chan struct{}),
			cancel: func() {
				localCancelled = true
			},
		}
		defer close(ph.done)
		svc.jobs.Register(auditID, ph)

		resp, err := svc.Cancel(auditID)
		if err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		if !localCancelled {
			t.Fatalf("expected local placeholder cancel callback to be invoked")
		}
		if resp.Status != types.JobRunning {
			t.Fatalf("unclaimed placeholder Cancel must NOT finalize disk attempt, got status=%s", resp.Status)
		}
		after, err := store.Load(auditID)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if after.Status != types.JobRunning || after.ActiveAttempt == nil || after.ActiveAttempt.AttemptID != "att_disk_newer" {
			t.Fatalf("disk attempt att_disk_newer must remain untouched, got status=%s active=%+v", after.Status, after.ActiveAttempt)
		}
		if store.IsCancelRequestedForAttempt(auditID, "att_disk_newer") {
			t.Fatalf("unclaimed placeholder Cancel must NOT write cancel marker for att_disk_newer")
		}
	})

	// (b) Stale local attempt A still in s.active when disk already owns newer Attempt B
	// must NOT finalize Attempt B or write Attempt B's cancel marker.
	t.Run("stale_local_attempt_does_not_clobber_newer_disk_attempt", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, _ := session.NewStore(sessionsDir)
		svc := New(testConfig(), store, engine.NewRegistry(), pb)
		svc.setCancelWaitTimeout(20 * time.Millisecond)

		const auditID = "aud_cancel_stale_local"
		now := time.Now().UTC()
		if err := store.Save(&persistence.Session{
			SchemaVersion: persistence.CurrentSessionSchemaVersion,
			AuditID:       auditID,
			Status:        types.JobRunning,
			OwnerPID:      os.Getpid(),
			AuditType:     types.AuditCodeDelivery,
			WorkspacePath: t.TempDir(),
			ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_newer_b", StartedAt: now},
			Reviewers:     map[string]*persistence.ReviewerState{},
		}); err != nil {
			t.Fatalf("Save: %v", err)
		}

		staleJob := &activeJob{
			attemptID: "att_stale_a",
			done:      make(chan struct{}),
			cancel:    func() {},
		}
		defer close(staleJob.done)
		svc.jobs.Register(auditID, staleJob)

		resp, err := svc.Cancel(auditID)
		if err != nil {
			t.Fatalf("Cancel: %v", err)
		}
		if resp.Status != types.JobRunning {
			t.Fatalf("stale local Cancel(att_stale_a) must NOT finalize newer att_newer_b on disk, got status=%s", resp.Status)
		}
		after, err := store.Load(auditID)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}
		if after.Status != types.JobRunning || after.ActiveAttempt == nil || after.ActiveAttempt.AttemptID != "att_newer_b" {
			t.Fatalf("newer att_newer_b must stay running untouched, got status=%s active=%+v", after.Status, after.ActiveAttempt)
		}
		if store.IsCancelRequestedForAttempt(auditID, "att_newer_b") {
			t.Fatalf("stale Cancel(att_stale_a) must NOT write cancel marker matching att_newer_b")
		}
	})
}

func TestMultiModelFailingOnlyBackfilledReusedReviewerWithholdsPass(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Hello() {}\n"})
	normWS, _ := config.NormalizeWorkspacePath(ws)

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	cfg := testConfig()
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"cmd_r1_late_fail": {Cmd: []string{"go", "vet", "./..."}},
		},
	}

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	r2Started := make(chan struct{})
	releaseR2 := make(chan struct{})
	var round atomic.Int32
	round.Store(1)

	fe := &fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if round.Load() == 1 {
				if req.Target.Alias == "claude-opus" {
					res := &types.RoundResult{
						Verdict: types.VerdictPass,
						Summary: "r1 claude pass",
						DerivedInvariants: []types.DerivedInvariant{
							{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
						},
						Stage1PlanChecks: []types.Stage1Check{
							{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
						},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					}
					return engine.RoundOutcome{
						Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
						UsedModel:         req.Target,
						InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
					}, nil
				}
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "r1 codex fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			}

			// Round 2 (failing_only): only codex-gpt should run. Pause mid-round so late failure can backfill onto claude-opus!
			close(r2Started)
			<-releaseR2
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "r2 codex pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
			}
			return engine.RoundOutcome{
				Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel:         req.Target,
				InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
			}, nil
		},
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-002 failing_only reused reviewer failure backfill",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		ReviewerCount:      2,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	round.Store(2)
	type revRes struct {
		resp *transport.AuditResponse
		err  error
	}
	r2Ch := make(chan revRes, 1)
	go func() {
		resp, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:            r1.AuditID,
			AuthorResponse:     "codex fixed",
			ReverifyScope:      types.ScopeFailingOnly,
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(10),
		}, nil)
		r2Ch <- revRes{resp: resp, err: rerr}
	}()

	<-r2Started
	// Mid-round: backfill an uncleared failed verifier command onto cached/reused claude-opus!
	if _, uerr := store.UpdateTx(r1.AuditID, func(s *persistence.Session, _ *session.StoreTx) error {
		st := s.Reviewers["claude-opus"]
		st.FailedVerifyCmds = []types.ExecutedCommandResult{
			{CommandID: "cmd_r1_late_fail", Command: []string{"go", "vet", "./..."}, Status: "executed", ExitCode: 1, Output: "vet failed"},
		}
		st.FailedVerifyCmdsTracked = true
		return nil
	}); uerr != nil {
		close(releaseR2)
		t.Fatalf("backfill claude-opus failure: %v", uerr)
	}
	close(releaseR2)

	got := <-r2Ch
	if got.err != nil {
		t.Fatalf("Round 2 error: %v", got.err)
	}
	if fe.CallCount("claude-opus") != 1 {
		t.Fatalf("expected claude-opus to be reused (1 call total), got %d", fe.CallCount("claude-opus"))
	}
	if got.resp.Verdict == types.VerdictPass {
		t.Fatalf("F-002: aggregate verdict MUST NOT be PASS when reused reviewer has uncleared backfilled failure, got %+v", got.resp)
	}
	finalSess, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load finalSess: %v", err)
	}
	if finalSess.PassBinding != nil {
		t.Fatalf("F-002: PassBinding MUST be nil when reused reviewer has uncleared failure, got %+v", finalSess.PassBinding)
	}
	r1State := finalSess.Reviewers["claude-opus"]
	if r1State == nil || len(r1State.FailedVerifyCmds) != 1 || r1State.FailedVerifyCmds[0].CommandID != "cmd_r1_late_fail" {
		t.Fatalf("expected claude-opus FailedVerifyCmds to preserve cmd_r1_late_fail, got %+v", r1State)
	}
	if r1State.LatestResult == nil || !strings.Contains(strings.Join(r1State.LatestResult.GateNotes, "\n"), "cmd_r1_late_fail") {
		t.Fatalf("expected Rule 2 GateNote on claude-opus for cmd_r1_late_fail, got %+v", r1State.LatestResult)
	}
}

func TestLegacyUntrackedSessionCurrentRoundFailedCmdNoSpuriousLateGateNote(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
	normWS, _ := config.NormalizeWorkspacePath(ws)

	cfg := testConfig()
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"test": {Cmd: []string{"go", "test", "./..."}},
		},
	}

	store, _ := session.NewStore(t.TempDir())
	const auditID = "aud_legacy_untracked_fail"
	now := time.Now().UTC().Add(-1 * time.Minute)
	if err := store.Save(&persistence.Session{
		SchemaVersion:    1,
		AuditID:          auditID,
		Status:           types.JobCompleted,
		OwnerPID:         os.Getpid(),
		HostFamily:       "google",
		AuditType:        types.AuditCodeDelivery,
		DeliveryMode:     types.DeliveryPreCommit,
		WorkspacePath:    normWS,
		Request:          persistence.PersistedAuditSpec{WorkspacePath: ws, Objective: "legacy untracked cmd fail", AuditType: types.AuditCodeDelivery, CallerFamily: "google"},
		TotalRounds:      1,
		SubstantiveRound: 1,
		MaxRounds:        3,
		LatestVerdict:    types.VerdictFail,
		ReviewerOrder:    []string{"claude-opus"},
		Reviewers: map[string]*persistence.ReviewerState{
			"claude-opus": {
				Model:                   cfg.Models[0],
				LatestVerdict:           types.VerdictFail,
				LatestResult:            &types.RoundResult{Verdict: types.VerdictFail, Summary: "r1 fail"},
				FailedVerifyCmds:        nil,
				FailedVerifyCmdsTracked: false,
			},
		},
		CreatedAt: now,
		UpdatedAt: now,
	}); err != nil {
		t.Fatalf("Save seeded session: %v", err)
	}

	fe := &fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			execCmds := []types.ExecutedCommandResult{
				{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1, Output: "FAIL"},
			}
			res := &types.RoundResult{
				Verdict: types.VerdictFail,
				Summary: "current round failed test",
				Stage2CodeAndTests: types.Stage2Result{
					TestIntegrityStatus: "SOLID",
					CommandsRun:         execCmds,
				},
				GateNotes: []string{`Rule 2: verifier command "test" failed (status=executed exit=1)`},
			}
			return engine.RoundOutcome{
				Eval:         gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel:    req.Target,
				ExecutedCmds: execCmds,
			}, nil
		},
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	resp, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        auditID,
		AuthorResponse: "run test",
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil || resp.Verdict != types.VerdictFail {
		t.Fatalf("Reverify FAIL expected, got resp=%+v err=%v", resp, err)
	}
	loaded, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	st := loaded.Reviewers["claude-opus"]
	if st == nil || !st.FailedVerifyCmdsTracked || len(st.FailedVerifyCmds) != 1 || st.FailedVerifyCmds[0].CommandID != "test" {
		t.Fatalf("expected FailedVerifyCmds=[test] tracked, got %+v", st)
	}
	notes := strings.Join(st.LatestResult.GateNotes, "\n")
	if strings.Contains(notes, "concurrent/late attempt") {
		t.Fatalf("must NOT emit spurious concurrent/late attempt GateNote for current round's own failed command, got notes=%q", notes)
	}
}

func TestLateWorkerFailureAfterTerminalPassInvalidatesPassAuthorization(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Ok() {}\n"})
	normWS, _ := config.NormalizeWorkspacePath(ws)

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	cfg := testConfig()
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"late_post_pass_fail": {Cmd: []string{"false"}},
		},
	}

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	pb := prompts.NewBuilder("")

	var phase atomic.Int32
	phase.Store(1)
	attemptAStarted := make(chan struct{})
	releaseAttemptA := make(chan struct{})
	defer func() {
		select {
		case <-releaseAttemptA:
		default:
			close(releaseAttemptA)
		}
	}()

	fe := &fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			switch phase.Load() {
			case 1:
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "r1 fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			case 2:
				// Attempt A: paused until after Attempt B completes PASS!
				close(attemptAStarted)
				<-releaseAttemptA
				execCmds := []types.ExecutedCommandResult{
					{CommandID: "late_post_pass_fail", Command: []string{"false"}, Status: "executed", ExitCode: 1, Output: "late fail"},
				}
				res := &types.RoundResult{Verdict: types.VerdictFail, Summary: "late worker A failed"}
				return engine.RoundOutcome{
					Eval:         gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel:    req.Target,
					ExecutedCmds: execCmds,
					Attempts: []types.AttemptTelemetry{{
						ModelAlias: req.Target.Alias,
						Model:      req.Target.Model,
						Usage:      types.TokenUsage{PromptTokens: 60, CompletionTokens: 40, TotalTokens: 100, Calls: 1, ReportedCalls: 1, UsageComplete: true},
					}},
				}, nil
			default:
				// Attempt B: completes PASS with 400 tokens.
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "attempt B pass",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{
					Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel:         req.Target,
					InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
					Attempts: []types.AttemptTelemetry{{
						ModelAlias: req.Target.Alias,
						Model:      req.Target.Model,
						Succeeded:  true,
						Usage:      types.TokenUsage{PromptTokens: 250, CompletionTokens: 150, TotalTokens: 400, Calls: 1, ReportedCalls: 1, UsageComplete: true},
					}},
				}, nil
			}
		},
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svcA := New(cfg, store, reg, pb)
	svcA.setCancelWaitTimeout(25 * time.Millisecond)
	svcOther := New(cfg, store, reg, pb)

	r1, err := svcA.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-003 post-terminal late failure invalidates PASS",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	// Start Attempt A asynchronously, then cancel via svcOther (which times out svcA or cancels cross-process).
	phase.Store(2)
	attemptADone := make(chan struct{})
	go func() {
		defer close(attemptADone)
		_, _ = svcA.Reverify(context.Background(), transport.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "attempt A", WaitSeconds: intPtr(0)}, nil)
		_, _ = svcA.GetStatus(context.Background(), r1.AuditID, 10, nil)
	}()
	<-attemptAStarted

	if _, cerr := svcOther.Cancel(r1.AuditID); cerr != nil {
		t.Fatalf("svcOther.Cancel: %v", cerr)
	}

	// Run Attempt B in svcOther to terminal PASS!
	phase.Store(3)
	rB, err := svcOther.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "attempt B pass",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || rB.Status != types.JobCompleted || rB.Verdict != types.VerdictPass {
		t.Fatalf("Attempt B PASS expected, got resp=%+v err=%v", rB, err)
	}
	if ok, reason := hook.CheckWorkspacePass(sessDir, ws, time.Now().UTC()); !ok {
		t.Fatalf("expected Attempt B PASS to authorize workspace before late worker returns, got %q", reason)
	}

	// Release late cancelled Attempt A returning with failed verifier command!
	close(releaseAttemptA)
	<-attemptADone

	finalSess, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load finalSess: %v", err)
	}
	if finalSess.LatestVerdict != types.VerdictFail {
		t.Fatalf("F-003: post-terminal late failure MUST invalidate PASS verdict to FAIL, got %s", finalSess.LatestVerdict)
	}
	if finalSess.PassBinding != nil || finalSess.VerifiedHeadSHA != "" || finalSess.VerifiedTreeSHA != "" ||
		len(finalSess.VerifiedFileHashes) != 0 || len(finalSess.VerifiedStagedFileHashes) != 0 ||
		len(finalSess.VerifiedDeletedFiles) != 0 || finalSess.VerifiedFileHashesTracked || finalSess.VerifiedDeletedFilesTracked {
		t.Fatalf("F-003: PassBinding and legacy Verified* fields MUST be cleared after late failure invalidation, got binding=%+v head=%q files=%v",
			finalSess.PassBinding, finalSess.VerifiedHeadSHA, finalSess.VerifiedFileHashes)
	}
	if finalSess.LatestSingle == nil || finalSess.LatestSingle.Verdict != types.VerdictFail {
		t.Fatalf("expected LatestSingle downgraded to FAIL, got %+v", finalSess.LatestSingle)
	}
	if ok, _ := hook.CheckWorkspacePass(sessDir, ws, time.Now().UTC()); ok {
		t.Fatalf("F-003: hook MUST deny delivery once late failure invalidated PASS")
	}
	st := finalSess.Reviewers[finalSess.ReviewerOrder[0]]
	if st == nil || len(st.FailedVerifyCmds) != 1 || st.FailedVerifyCmds[0].CommandID != "late_post_pass_fail" {
		t.Fatalf("expected late_post_pass_fail retained in FailedVerifyCmds, got %+v", st)
	}
	if len(finalSess.AttemptLog) != 3 || len(finalSess.History) != 2 {
		t.Fatalf("expected 3 AttemptLog records and 2 History entries preserved, got attempts=%d history=%d", len(finalSess.AttemptLog), len(finalSess.History))
	}
	if finalSess.LatestTelemetry == nil || finalSess.LatestTelemetry.TotalUsage.TotalTokens != 400 {
		t.Fatalf("late cancelled worker MUST NOT overwrite Attempt B LatestTelemetry (400 tokens), got %+v", finalSess.LatestTelemetry)
	}
}

func TestMultiModelAllProvidersFailPreservesHumanApproval(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
	store, _ := session.NewStore(t.TempDir())

	var failAll atomic.Bool
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if failAll.Load() {
				return engine.RoundOutcome{}, fmt.Errorf("provider %s 503 unavailable", req.Target.Alias)
			}
			res := &types.RoundResult{
				Verdict:  types.VerdictFail,
				Summary:  "r1 fail",
				Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
			}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-004 preserve HumanApproval when all providers fail",
		AuditType:          types.AuditCodeDelivery,
		ReviewerCount:      2,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	boundAt := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := store.UpdateTx(r1.AuditID, func(s *persistence.Session, _ *session.StoreTx) error {
		session.BindHumanApproval(s, &gc, gate.CurrentPolicyVersion, "accepted risk", []string{"F-001"}, boundAt)
		s.UpdatedAt = boundAt
		return nil
	}); err != nil {
		t.Fatalf("BindHumanApproval: %v", err)
	}

	failAll.Store(true)
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "reverify while all providers down",
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil || r2.Status != types.JobCompleted || r2.Verdict != types.VerdictEscalate {
		t.Fatalf("expected completed ESCALATE when all providers fail in multi-model, got resp=%+v err=%v", r2, err)
	}

	loaded, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.HumanApproval == nil || loaded.HumanApproval.Binding == nil || !loaded.HumanApproval.Binding.BoundAt.Equal(boundAt) {
		t.Fatalf("F-004: all-provider failure MUST preserve HumanApproval and BoundAt=%v intact, got %+v", boundAt, loaded.HumanApproval)
	}
}

func TestReverifyStepBSaveFailureSurfacesErrorAndRecovers(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	var round atomic.Int32
	round.Store(1)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if round.Load() == 1 {
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "r1 fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
			}
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "r2 recovered pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
			}
			return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-005 Step B preLaunchErr recovery",
		AuditType:          types.AuditCodeDelivery,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	// Block Step B commit right after Step A succeeded!
	sessFile := filepath.Join(sessDir, r1.AuditID+".json")
	var unlockStepB func()
	svc.setOnReverifyPrep(func(auditID string) {
		unlockStepB = blockSessionSaveForTest(t, sessDir, sessFile)
	})
	defer func() {
		if unlockStepB != nil {
			unlockStepB()
		}
	}()

	round.Store(2)
	if _, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "fail at step B",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil); rerr == nil {
		t.Fatalf("expected Step B preLaunchErr when session persistence is blocked")
	}
	svc.setOnReverifyPrep(nil)

	// GetStatus MUST surface the Step B persistence error while the failed claim remains active on disk!
	if resp, gerr := svc.GetStatus(context.Background(), r1.AuditID, 0, nil); gerr == nil {
		t.Fatalf("F-005: GetStatus MUST surface Step B save failure, got resp=%+v", resp)
	}

	// Once disk writes recover, subsequent Reverify MUST reclaim/finalize the stranded claim and PASS!
	unlockStepB()
	unlockStepB = nil

	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "retry after disk recovers",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
		t.Fatalf("F-005: subsequent Reverify after Step B recovery must PASS, got resp=%+v err=%v", r2, err)
	}
	finalSess, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load finalSess: %v", err)
	}
	// Initial Round 1 + interrupted Step B claim + recovered Round 2 PASS = 3 AttemptLog records.
	if len(finalSess.AttemptLog) != 3 || finalSess.AttemptLog[1].Status != string(types.JobInterrupted) || finalSess.AttemptLog[2].Status != string(types.JobCompleted) {
		t.Fatalf("expected interrupted Step B claim finalized before recovered PASS, got attempts=%+v", finalSess.AttemptLog)
	}
}

func TestCancelledUnclaimedReverifyDoesNotOverwriteCompletedPass(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Ok() {}\n"})
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "r1 pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return engine.RoundOutcome{
				Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel:         req.Target,
				InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
			}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-001 unclaimed cancelled Reverify preserves completed PASS",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(15),
	}, "", nil)
	if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictPass {
		t.Fatalf("Round 1 PASS expected, got resp=%+v err=%v", r1, err)
	}

	// Invoke Reverify with an already-cancelled context (aborts in Step A before claiming any attempt).
	cancelledCtx, cancel := context.WithCancel(context.Background())
	cancel()
	revResp, err := svc.Reverify(cancelledCtx, transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "cancelled before claim",
		WaitSeconds:    intPtr(15),
	}, nil)
	if err != nil {
		t.Fatalf("cancelled Reverify returned unexpected error: %v", err)
	}
	if revResp == nil || revResp.Status != types.JobCancelled {
		t.Fatalf("expected cancelled response view, got %+v", revResp)
	}

	// Persisted session on disk MUST remain JobCompleted + PASS + PassBinding intact and pass hook!
	persisted, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if persisted.Status != types.JobCompleted || persisted.LatestVerdict != types.VerdictPass || persisted.PassBinding == nil {
		t.Fatalf("F-001: unclaimed cancelled Reverify MUST NOT overwrite completed PASS on disk, got status=%s verdict=%s binding=%+v",
			persisted.Status, persisted.LatestVerdict, persisted.PassBinding)
	}
	if ok, reason := hook.CheckWorkspacePass(sessDir, ws, time.Now().UTC()); !ok {
		t.Fatalf("F-001: hook.CheckWorkspacePass must still authorize preserved PASS, got reason=%q", reason)
	}
}

func TestNeedsHostEvidenceDeferralPreservesHumanApproval(t *testing.T) {
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Ok() {}\n"})
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	store, _ := session.NewStore(t.TempDir())
	var phase atomic.Int32
	phase.Store(1)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if phase.Load() == 1 {
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "r1 fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
			}
			res := &types.RoundResult{
				Verdict: types.VerdictNeedsHostEvidence,
				Summary: "waiting on host command",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{
					TestIntegrityStatus:   "SOLID",
					RequestedHostCommands: []string{"go test -race ./..."},
				},
				Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
			}
			return engine.RoundOutcome{
				Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: false, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel:         req.Target,
				InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
			}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-006 NEEDS_HOST_EVIDENCE preserves HumanApproval",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	boundAt := time.Now().UTC().Truncate(time.Millisecond)
	boundSess, err := store.UpdateTx(r1.AuditID, func(s *persistence.Session, _ *session.StoreTx) error {
		session.BindHumanApproval(s, &gc, gate.CurrentPolicyVersion, "accepted risk", []string{"F-001"}, boundAt)
		s.UpdatedAt = boundAt
		return nil
	})
	if err != nil {
		t.Fatalf("BindHumanApproval: %v", err)
	}
	wantDigest := boundSess.HumanApproval.Binding.EvidenceDigest

	phase.Store(2)
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "check without host command",
		WaitSeconds:    intPtr(5),
	}, nil)
	if err != nil || r2.Status != types.JobCompleted || r2.Verdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("Round 2 NEEDS_HOST_EVIDENCE expected, got resp=%+v err=%v", r2, err)
	}
	if r2.SubstantiveRound != 1 {
		t.Fatalf("expected SubstantiveRound unchanged at 1 on NEEDS_HOST_EVIDENCE, got %d", r2.SubstantiveRound)
	}

	loaded, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.HumanApproval == nil || loaded.HumanApproval.Binding == nil {
		t.Fatalf("F-006: NEEDS_HOST_EVIDENCE deferral MUST preserve HumanApproval and Binding, got %+v", loaded.HumanApproval)
	}
	if !loaded.HumanApproval.Binding.BoundAt.Equal(boundAt) || loaded.HumanApproval.Binding.EvidenceDigest != wantDigest {
		t.Fatalf("F-006: HumanApproval.Binding altered across deferral: got %+v, want boundAt=%v digest=%q",
			loaded.HumanApproval.Binding, boundAt, wantDigest)
	}
}

func TestLateWorkerPassRevocationPreservesHumanApprovalSnapshot(t *testing.T) {
	ws := t.TempDir()
	headSHA := initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Ok() {}\n"})
	normWS, _ := config.NormalizeWorkspacePath(ws)

	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	appSHA, err := sb.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	cfg := testConfig()
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"late_fail_cmd": {Cmd: []string{"false"}},
		},
	}

	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)
	pb := prompts.NewBuilder("")

	var phase atomic.Int32
	phase.Store(1)
	attemptAStarted := make(chan struct{})
	releaseAttemptA := make(chan struct{})
	defer func() {
		select {
		case <-releaseAttemptA:
		default:
			close(releaseAttemptA)
		}
	}()

	fe := &fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			switch phase.Load() {
			case 1:
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "r1 fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
			case 2:
				close(attemptAStarted)
				<-releaseAttemptA
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: &types.RoundResult{Verdict: types.VerdictFail}, ConsumesSubstantiveRound: true},
					UsedModel: req.Target,
					ExecutedCmds: []types.ExecutedCommandResult{
						{CommandID: "late_fail_cmd", Command: []string{"false"}, Status: "executed", ExitCode: 1, Output: "late fail"},
					},
				}, nil
			default:
				res := &types.RoundResult{
					Verdict: types.VerdictPass,
					Summary: "attempt B pass",
					DerivedInvariants: []types.DerivedInvariant{
						{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
					},
					Stage1PlanChecks: []types.Stage1Check{
						{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
					},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{
					Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel:         req.Target,
					InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
				}, nil
			}
		},
	}
	reg := engine.NewRegistry()
	reg.Register(fe)
	svcA := New(cfg, store, reg, pb)
	svcA.setCancelWaitTimeout(25 * time.Millisecond)
	svcOther := New(cfg, store, reg, pb)

	r1, err := svcA.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ws,
		Objective:          "F-007 late PASS revocation preserves HumanApproval legacy snapshot",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	// Start and externally cancel Attempt A.
	phase.Store(2)
	attemptADone := make(chan struct{})
	go func() {
		defer close(attemptADone)
		_, _ = svcA.Reverify(context.Background(), transport.ReverifyRequest{AuditID: r1.AuditID, AuthorResponse: "attempt A", WaitSeconds: intPtr(0)}, nil)
		_, _ = svcA.GetStatus(context.Background(), r1.AuditID, 10, nil)
	}()
	<-attemptAStarted
	if _, cerr := svcOther.Cancel(r1.AuditID); cerr != nil {
		t.Fatalf("svcOther.Cancel: %v", cerr)
	}

	// Attempt B completes with PASS -> then human binds HumanApproval to the clean HEAD snapshot.
	phase.Store(3)
	rB, err := svcOther.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "attempt B pass",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil || rB.Verdict != types.VerdictPass {
		t.Fatalf("Attempt B PASS expected, got resp=%+v err=%v", rB, err)
	}

	gc := sb.CollectTrustedGitContext(context.Background(), "", types.DeliveryPreCommit)
	boundAt := time.Now().UTC().Truncate(time.Millisecond)
	if _, err := store.UpdateTx(r1.AuditID, func(s *persistence.Session, _ *session.StoreTx) error {
		session.BindHumanApproval(s, &gc, gate.CurrentPolicyVersion, "human signed off", nil, boundAt)
		s.UpdatedAt = boundAt
		return nil
	}); err != nil {
		t.Fatalf("BindHumanApproval: %v", err)
	}

	// Release late Attempt A returning with a failed verifier command, revoking automated PASS!
	close(releaseAttemptA)
	<-attemptADone

	finalSess, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load finalSess: %v", err)
	}
	if finalSess.LatestVerdict != types.VerdictFail || finalSess.PassBinding != nil {
		t.Fatalf("expected automated PASS revoked (LatestVerdict=FAIL, PassBinding=nil), got verdict=%s binding=%+v",
			finalSess.LatestVerdict, finalSess.PassBinding)
	}
	if finalSess.HumanApproval == nil || finalSess.HumanApproval.Binding == nil {
		t.Fatalf("expected HumanApproval and its Binding preserved, got %+v", finalSess.HumanApproval)
	}
	if finalSess.VerifiedHeadSHA != headSHA || !finalSess.VerifiedFileHashesTracked || !finalSess.VerifiedDeletedFilesTracked || finalSess.VerifiedTreeSHA != gc.HeadTreeSHA {
		t.Fatalf("F-007: legacy Verified* fields must match HumanApproval.Binding (head=%q tree=%q), got head=%q tree=%q fhTracked=%v delTracked=%v",
			headSHA, gc.HeadTreeSHA, finalSess.VerifiedHeadSHA, finalSess.VerifiedTreeSHA, finalSess.VerifiedFileHashesTracked, finalSess.VerifiedDeletedFilesTracked)
	}

	// Hook must STILL accept the human-approved clean snapshot on both workspace and push HEAD checks!
	if ok, reason := hook.CheckWorkspacePass(sessDir, ws, time.Now().UTC()); !ok {
		t.Fatalf("F-007: CheckWorkspacePass must accept surviving HumanApproval snapshot, got reason=%q", reason)
	}
	if ok, reason := hook.CheckTargetRefsPassWithGitOptions(sessDir, ws, time.Now().UTC(), "", "", "", "push", []string{"HEAD"}); !ok {
		t.Fatalf("F-007: CheckTargetRefsPassWithGitOptions(push HEAD) must accept surviving HumanApproval snapshot, got reason=%q", reason)
	}

	// Modifying the workspace MUST be rejected by CheckWorkspacePass!
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Unreviewed() {}\n"), 0o600); err != nil {
		t.Fatalf("write modified app.go: %v", err)
	}
	if ok, _ := hook.CheckWorkspacePass(sessDir, ws, time.Now().UTC()); ok {
		t.Fatalf("F-007: CheckWorkspacePass MUST reject modified workspace after HumanApproval")
	}

	// Committing a different HEAD MUST be rejected by CheckTargetRefsPassWithGitOptions!
	for _, args := range [][]string{{"add", "app.go"}, {"commit", "-m", "unreviewed commit"}} {
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, gerr := cmd.CombinedOutput(); gerr != nil {
			t.Fatalf("git %v: %v\n%s", args, gerr, string(out))
		}
	}
	if ok, _ := hook.CheckTargetRefsPassWithGitOptions(sessDir, ws, time.Now().UTC(), "", "", "", "push", []string{"HEAD"}); ok {
		t.Fatalf("F-007: CheckTargetRefsPassWithGitOptions(push HEAD) MUST reject a different HEAD commit")
	}
}

func TestReverifyUsesCanonicalWorkspacePath(t *testing.T) {
	repoA := t.TempDir()
	headA := initTestGitWorkspace(t, repoA, map[string]string{"app.go": "package app\nfunc Ok() {}\n"})
	sbA, err := sandbox.New(repoA, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New(repoA): %v", err)
	}
	appSHA, err := sbA.HashWorkspaceFile("app.go")
	if err != nil {
		t.Fatalf("HashWorkspaceFile: %v", err)
	}

	otherDir := t.TempDir()
	initTestGitWorkspace(t, otherDir, map[string]string{"other.go": "package other\n"})

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var phase atomic.Int32
	phase.Store(1)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if phase.Load() == 1 {
				res := &types.RoundResult{
					Verdict:  types.VerdictFail,
					Summary:  "r1 fail",
					Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return engine.RoundOutcome{Eval: gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true}, UsedModel: req.Target}, nil
			}
			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "r2 pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
			}
			return engine.RoundOutcome{
				Eval:              gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel:         req.Target,
				InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: appSHA, ContentLFSHA256: appSHA}},
			}, nil
		},
	})
	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

	t.Chdir(repoA)
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      ".",
		Objective:          "Reverify uses canonical WorkspacePath when invoked from another CWD",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, "", nil)
	if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	sess, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if sess.Request.WorkspacePath != "." || sess.WorkspacePath == "" || sess.WorkspacePath == "." {
		t.Fatalf("expected canonical sess.WorkspacePath and raw Request.WorkspacePath=\".\", got canonical=%q req=%q",
			sess.WorkspacePath, sess.Request.WorkspacePath)
	}

	phase.Store(2)
	t.Chdir(otherDir)
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:            r1.AuditID,
		AuthorResponse:     "fixed",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(5),
	}, nil)
	if err != nil {
		t.Fatalf("Reverify returned unexpected error: %v", err)
	}
	if r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
		t.Fatalf("expected Reverify PASS on repoA from different CWD, got status=%s verdict=%s err=%q", r2.Status, r2.Verdict, r2.Error)
	}
	persisted, err := store.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("Load after Reverify: %v", err)
	}
	if persisted.PassBinding == nil || persisted.PassBinding.HeadSHA != headA {
		t.Fatalf("expected PassBinding.HeadSHA=%q (repoA), got %+v", headA, persisted.PassBinding)
	}
	if ok, reason := hook.CheckWorkspacePass(sessDir, repoA, time.Now().UTC()); !ok {
		t.Fatalf("expected CheckWorkspacePass(repoA) == true, got reason=%q", reason)
	}
}

func TestOrchestratorKeyedLocksEvictedAfterConcurrentAuditsReverifyAndCancel(t *testing.T) {
	zeroSvc := &Service{locks: &session.KeyedMutex{}}
	var zeroWG sync.WaitGroup
	for g := 0; g < 8; g++ {
		zeroWG.Add(1)
		go func() {
			defer zeroWG.Done()
			zeroUnlock := zeroSvc.locks.Lock("aud_zero_value")
			zeroUnlock()
		}()
	}
	zeroWG.Wait()
	if zeroSvc.locks == nil || zeroSvc.locks.Len() != 0 {
		t.Fatalf("expected zero-value KeyedMutex.Lock to lazy-init and evict, got %v", zeroSvc.locks)
	}

	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	const numReverifyAudits = 3
	const numCancelAudits = 2
	totalWorkspaces := numReverifyAudits + numCancelAudits + 1
	workspaces := make([]string, totalWorkspaces)
	for i := range workspaces {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\n"})
		workspaces[i] = ws
	}

	var cancelTargetMu sync.Mutex
	cancelEntered := make(map[string]chan struct{})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if strings.Contains(req.UserPrompt, "cancel-target") {
				cancelTargetMu.Lock()
				ch, ok := cancelEntered[req.AuditID]
				if !ok {
					ch = make(chan struct{})
					cancelEntered[req.AuditID] = ch
					close(ch)
				}
				cancelTargetMu.Unlock()
				<-ctx.Done()
				return engine.RoundOutcome{}, ctx.Err()
			}

			if req.SubstantiveRound == 1 {
				res := &types.RoundResult{
					Verdict: types.VerdictFail,
					Summary: "round 1 fail",
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"},
					},
				}
				return engine.RoundOutcome{
					Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
					UsedModel: req.Target,
				}, nil
			}

			res := &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "round 2 pass",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"},
				},
			}
			return engine.RoundOutcome{
				Eval:      gate.EvalOutput{Result: res, ConsumesSubstantiveRound: true, PolicyVersion: gate.CurrentPolicyVersion},
				UsedModel: req.Target,
			}, nil
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	svc.setCancelWaitTimeout(50 * time.Millisecond)

	if svc.locks == nil || svc.locks.Len() != 0 {
		t.Fatalf("expected initial svc.locks.Len() == 0")
	}

	// 1. Concurrent StartAudit -> FAIL, followed by concurrent Reverify -> PASS.
	var startWG sync.WaitGroup
	errs := make(chan error, numReverifyAudits+numCancelAudits)
	for i := 0; i < numReverifyAudits; i++ {
		startWG.Add(1)
		go func(idx int) {
			defer startWG.Done()
			r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
				WorkspacePath:      workspaces[idx],
				Objective:          fmt.Sprintf("reverify audit %d", idx),
				AuditType:          types.AuditCodeDelivery,
				DeliveryMode:       types.DeliveryPreCommit,
				CallerFamily:       "google",
				HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				WaitSeconds:        intPtr(10),
			}, "", nil)
			if err != nil {
				errs <- fmt.Errorf("StartAudit(%d): %w", idx, err)
				return
			}
			if r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
				errs <- fmt.Errorf("StartAudit(%d) = %s/%s, want completed/FAIL", idx, r1.Status, r1.Verdict)
				return
			}

			r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
				AuditID:            r1.AuditID,
				AuthorResponse:     "fixed",
				HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				WaitSeconds:        intPtr(10),
			}, nil)
			if err != nil {
				errs <- fmt.Errorf("Reverify(%d): %w", idx, err)
				return
			}
			if r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
				errs <- fmt.Errorf("Reverify(%d) = %s/%s err=%q, want completed/PASS", idx, r2.Status, r2.Verdict, r2.Error)
				return
			}
		}(i)
	}

	// 2. Concurrent running audits cancelled via svc.Cancel.
	for i := 0; i < numCancelAudits; i++ {
		startWG.Add(1)
		go func(idx int) {
			defer startWG.Done()
			wsIdx := numReverifyAudits + idx
			r, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
				WorkspacePath:      workspaces[wsIdx],
				Objective:          fmt.Sprintf("cancel-target %d", idx),
				AuditType:          types.AuditCodeDelivery,
				DeliveryMode:       types.DeliveryPreCommit,
				CallerFamily:       "google",
				HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				WaitSeconds:        intPtr(0),
			}, "", nil)
			if err != nil {
				errs <- fmt.Errorf("StartAudit cancel(%d): %w", idx, err)
				return
			}

			deadline := time.Now().Add(5 * time.Second)
			var enteredCh chan struct{}
			for time.Now().Before(deadline) {
				cancelTargetMu.Lock()
				enteredCh = cancelEntered[r.AuditID]
				cancelTargetMu.Unlock()
				if enteredCh != nil {
					break
				}
				time.Sleep(5 * time.Millisecond)
			}
			if enteredCh == nil {
				errs <- fmt.Errorf("cancel target %s never started engine", r.AuditID)
				return
			}
			<-enteredCh

			cResp, err := svc.Cancel(r.AuditID)
			if err != nil {
				errs <- fmt.Errorf("Cancel(%s): %w", r.AuditID, err)
				return
			}
			if cResp.Status != types.JobCancelled {
				errs <- fmt.Errorf("Cancel(%s) status = %s, want cancelled", r.AuditID, cResp.Status)
				return
			}
		}(i)
	}

	startWG.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	// 3. Pre-launch Reverify cancellation (exercises Step A, onReverifyPrep, Step B, abortPreLaunchCancel, and Cancel).
	preLaunchWS := workspaces[numReverifyAudits+numCancelAudits]
	rPre, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:      preLaunchWS,
		Objective:          "prelaunch cancel audit",
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		CallerFamily:       "google",
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WaitSeconds:        intPtr(10),
	}, "", nil)
	if err != nil || rPre.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit prelaunch: resp=%+v err=%v", rPre, err)
	}

	prepEntered := make(chan struct{})
	allowStepB := make(chan struct{})
	svc.setOnReverifyPrep(func(id string) {
		if id == rPre.AuditID {
			close(prepEntered)
			<-allowStepB
		}
	})

	reverifyDone := make(chan error, 1)
	go func() {
		resp, rerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:            rPre.AuditID,
			AuthorResponse:     "prelaunch fix",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(5),
		}, nil)
		if rerr != nil {
			reverifyDone <- rerr
			return
		}
		if resp.Status != types.JobCancelled {
			reverifyDone <- fmt.Errorf("prelaunch cancelled Reverify status = %s, want cancelled", resp.Status)
			return
		}
		reverifyDone <- nil
	}()

	<-prepEntered
	if _, err := svc.Cancel(rPre.AuditID); err != nil {
		close(allowStepB)
		t.Fatalf("Cancel during prelaunch prep: %v", err)
	}
	close(allowStepB)
	if err := <-reverifyDone; err != nil {
		t.Fatal(err)
	}
	svc.setOnReverifyPrep(nil)

	// 4. Interrupted recovery finalization (exercises recovery.go finalizeInterruptedAudit).
	interruptedID := "aud_interrupted_evict"
	now := time.Now().UTC()
	if err := store.Save(&persistence.Session{
		AuditID:       interruptedID,
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		Status:        types.JobInterrupted,
		AuditType:     types.AuditCodeDelivery,
		LastError:     "simulated crash",
		ActiveAttempt: &persistence.ActiveAttempt{AttemptID: "att_dead", StartedAt: now.Add(-time.Minute)},
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     now.Add(-time.Minute),
		UpdatedAt:     now.Add(-time.Minute),
	}); err != nil {
		t.Fatalf("Save interrupted session: %v", err)
	}
	recResp, err := svc.GetStatus(context.Background(), interruptedID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus interrupted: %v", err)
	}
	if recResp.Status != types.JobInterrupted {
		t.Fatalf("GetStatus interrupted status = %s, want interrupted", recResp.Status)
	}

	// 5. Same-key Cancel contention storm across 12 goroutines.
	var cancelStormWG sync.WaitGroup
	cancelStormErrs := make(chan error, 12)
	for i := 0; i < 12; i++ {
		cancelStormWG.Add(1)
		go func() {
			defer cancelStormWG.Done()
			if _, cerr := svc.Cancel(interruptedID); cerr != nil {
				cancelStormErrs <- cerr
			}
		}()
	}
	cancelStormWG.Wait()
	close(cancelStormErrs)
	for cerr := range cancelStormErrs {
		t.Fatalf("concurrent Cancel(%s): %v", interruptedID, cerr)
	}

	// Ensure all background round goroutines have completely exited their deferred cleanup.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		activeCount := svc.jobs.ActiveCount()
		if activeCount == 0 && svc.locks.Len() == 0 && store.ActiveLockCount() == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	if got := svc.locks.Len(); got != 0 {
		t.Fatalf("svc.locks.Len() = %d after concurrent audits/reverify/cancel/recovery, want 0", got)
	}
	if got := store.ActiveLockCount(); got != 0 {
		t.Fatalf("store.ActiveLockCount() = %d after concurrent audits/reverify/cancel/recovery, want 0", got)
	}
}
