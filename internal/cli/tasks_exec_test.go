package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func setupPhase4CLITaskFixture(t *testing.T, autonomyYAML string, affectedFiles []string) (ws, sessDir, cfgPath, auditID string, task types.ImprovementTask) {
	t.Helper()
	base := t.TempDir()
	ws = filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n\nfunc Value() string { return \"v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "other.go"), []byte("package app\n\nfunc Other() string { return \"o1\" }\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}

	sessDir = filepath.Join(base, "sessions")
	cfgPath = filepath.Join(base, "config.yaml")
	cfgYAML := fmt.Sprintf(`magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie"
%smodels:
  - alias: rA
    family: openai
    engine: magpie-api
    model: codex/gpt-5.4
`, autonomyYAML)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	auditID = "aud_phase4_cli_exec"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: ws,
		TotalRounds:   1,
		MaxRounds:     3,
		LatestVerdict: types.VerdictFail,
		ReviewerOrder: []string{"rA"},
		Reviewers: map[string]*persistence.ReviewerState{
			"rA": {Model: types.ModelConfig{Alias: "rA", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"}},
		},
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "Needs update in app.go",
			Findings: []types.Finding{{
				ID:       "F-001",
				Stage:    2,
				Severity: types.SeverityHigh,
				Status:   types.StatusOpen,
				Location: "app.go:3",
				Summary:  "Update Value return value",
				Evidence: "return \"v1\"",
			}},
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}
	ctx := context.Background()
	fResp, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: auditID})
	if err != nil || len(fResp.Findings) != 1 {
		t.Fatalf("svc.Findings(list): resp=%+v err=%v", fResp, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{fResp.Findings[0].FindingID},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix app.go return value",
		Author:     "primary",
	})
	if err != nil || decResp.Decision == nil {
		t.Fatalf("svc.Decide(record): resp=%+v err=%v", decResp, err)
	}
	if len(affectedFiles) == 0 {
		affectedFiles = []string{"app.go"}
	}
	taskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Fix Value in app.go",
		Description:      "Update Value() from v1 to v2",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{fResp.Findings[0].FindingID},
		AffectedFiles:    affectedFiles,
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil || taskResp.Task == nil {
		t.Fatalf("svc.Tasks(create): resp=%+v err=%v", taskResp, err)
	}
	return ws, sessDir, cfgPath, auditID, *taskResp.Task
}

func TestPhase4CLITasksListBackwardCompatAndDoctorAutonomySummary(t *testing.T) {
	ctx := context.Background()
	_, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, "", []string{"app.go"})

	// 1. Usage documents tasks subcommands.
	var helpOut, helpErr bytes.Buffer
	if code := Run(ctx, []string{"--help"}, strings.NewReader(""), &helpOut, &helpErr); code != 0 {
		t.Fatalf("--help failed: code=%d err=%q", code, helpErr.String())
	}
	if !strings.Contains(helpOut.String(), "crossverify tasks [list|approve|confirm|rollback] [flags]") {
		t.Fatalf("--help missing updated tasks usage:\n%s", helpOut.String())
	}

	// 2. Backward-compatible `crossverify tasks --audit <id>`, `crossverify tasks --id <id>`, and `crossverify tasks list --audit <id>`.
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "default_list_with_audit_flag",
			args: []string{"tasks", "--audit", auditID, "--config", cfgPath, "--sessions-dir", sessDir},
		},
		{
			name: "default_list_with_id_flag",
			args: []string{"tasks", "--id", auditID, "--config", cfgPath},
		},
		{
			name: "explicit_list_subcommand_with_audit_flag",
			args: []string{"tasks", "list", "--audit", auditID, "--config", cfgPath, "--sessions-dir", sessDir},
		},
		{
			name: "explicit_list_subcommand_json",
			args: []string{"tasks", "list", "--audit", auditID, "--config", cfgPath, "--json"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(ctx, tc.args, strings.NewReader(""), &out, &errOut)
			if code != 0 {
				t.Fatalf("Run(%v) failed: code=%d stdout=%q stderr=%q", tc.args, code, out.String(), errOut.String())
			}
			if strings.HasSuffix(tc.name, "_json") {
				var parsed transport.TasksResponse
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					t.Fatalf("unmarshal tasks list JSON: %v\nraw:\n%s", err, out.String())
				}
				if parsed.AuditID != auditID || len(parsed.Tasks) != 1 || parsed.Tasks[0].ID != task.ID {
					t.Fatalf("unexpected tasks list JSON: %+v", parsed)
				}
			} else {
				got := out.String()
				for _, want := range []string{"Audit ID: " + auditID, "Tasks (1):", task.ID, "app.go"} {
					if !strings.Contains(got, want) {
						t.Fatalf("output missing %q:\n%s", want, got)
					}
				}
			}
		})
	}

	// Conflicting --audit and --id fail closed with exit 2.
	var conflictOut, conflictErr bytes.Buffer
	if code := Run(ctx, []string{"tasks", "--audit", auditID, "--id", "aud_other"}, strings.NewReader(""), &conflictOut, &conflictErr); code != 2 {
		t.Fatalf("conflicting --audit/--id expected exit 2, got %d stderr=%q", code, conflictErr.String())
	}

	// 3. Doctor prints allow_unconfined_test_subprocesses and exec_sandbox_wrapper status.
	mock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"data":[{"id":"codex/gpt-5.4"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer mock.Close()

	doctorBase := t.TempDir()
	docDefaultCfg := filepath.Join(doctorBase, "default.yaml")
	if err := os.WriteFile(docDefaultCfg, []byte(fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
autonomy:
  mode: collaborative
  allow_writes: false
models:
  - alias: rA
    family: openai
    engine: magpie-api
    model: codex/gpt-5.4
`, mock.URL)), 0o600); err != nil {
		t.Fatalf("write default doctor config: %v", err)
	}
	var docOut, docErr bytes.Buffer
	if code := Run(ctx, []string{"doctor", "--config", docDefaultCfg}, strings.NewReader(""), &docOut, &docErr); code != 0 {
		t.Fatalf("doctor default failed: code=%d out=%q err=%q", code, docOut.String(), docErr.String())
	}
	for _, want := range []string{
		"Autonomy:",
		"mode=collaborative, allow_writes=false",
		"allow_unconfined_test_subprocesses=false",
		"exec_sandbox_wrapper=none",
	} {
		if !strings.Contains(docOut.String(), want) {
			t.Fatalf("doctor default output missing %q:\n%s", want, docOut.String())
		}
	}

	docWrappedCfg := filepath.Join(doctorBase, "wrapped.yaml")
	if err := os.WriteFile(docWrappedCfg, []byte(fmt.Sprintf(`magpie:
  base_url: "%s/v1"
  api_key: magpie
autonomy:
  mode: autonomous
  allow_writes: true
  allow_unconfined_test_subprocesses: true
  exec_sandbox_wrapper:
    - bwrap
    - --unshare-net
models:
  - alias: rA
    family: openai
    engine: magpie-api
    model: codex/gpt-5.4
`, mock.URL)), 0o600); err != nil {
		t.Fatalf("write wrapped doctor config: %v", err)
	}
	docOut.Reset()
	docErr.Reset()
	if code := Run(ctx, []string{"doctor", "--config", docWrappedCfg}, strings.NewReader(""), &docOut, &docErr); code != 0 {
		t.Fatalf("doctor wrapped failed: code=%d out=%q err=%q", code, docOut.String(), docErr.String())
	}
	for _, want := range []string{
		"Autonomy:",
		"mode=autonomous, allow_writes=true",
		"allow_unconfined_test_subprocesses=true",
		"exec_sandbox_wrapper=configured",
	} {
		if !strings.Contains(docOut.String(), want) {
			t.Fatalf("doctor wrapped output missing %q:\n%s", want, docOut.String())
		}
	}
}

func TestPhase4CLITasksApproveAndConfirmFailClosedOnNonTTY(t *testing.T) {
	ctx := context.Background()
	_, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, "", []string{"app.go"})

	// Verify real default isInteractiveTerminal (hook nil) fails closed for non-TTY stdin.
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = nil
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	approvalsDir := filepath.Join(sessDir, "approvals")

	// 1. Non-TTY `crossverify tasks approve` must fail closed and write zero files.
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "approved in unit test",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("non-TTY tasks approve expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY tasks approve expected TTY error, got stderr=%q", errOut.String())
	}
	if _, statErr := os.Stat(approvalsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-TTY tasks approve must not create %s (stat err=%v)", approvalsDir, statErr)
	}

	// 2. Non-TTY `crossverify tasks confirm` must fail closed and write zero files.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "confirm",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", "exec_0123456789ab",
		"--patch-sha", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		"--reason", "confirmed in unit test",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("CONFIRM\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("non-TTY tasks confirm expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY tasks confirm expected TTY error, got stderr=%q", errOut.String())
	}
	if _, statErr := os.Stat(approvalsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("non-TTY tasks confirm must not create %s (stat err=%v)", approvalsDir, statErr)
	}
}

func TestPhase4CLITasksApproveInteractiveTTYPersistsVerifiedRecord(t *testing.T) {
	ctx := context.Background()
	autonomyYAML := `autonomy:
  mode: collaborative
  allow_writes: true
`
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go"})

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	approvalsDir := filepath.Join(sessDir, "approvals")

	// 1. Wrong typed confirmation ("approve" lowercase) cancels and writes zero files.
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "operator reviewed diff",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("approve\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("lowercase approve confirmation expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if _, statErr := os.Stat(approvalsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cancelled tasks approve must not write approval files (stat err=%v)", statErr)
	}

	// 2. Invalid TTL (> 24h) fails with exit 2.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "bad ttl",
		"--ttl", "25h",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 2 {
		t.Fatalf("excessive TTL expected exit 2, got %d (stderr=%q)", code, errOut.String())
	}

	// 2b. Workspace-store overlap (--sessions-dir inside workspace) must fail closed via ValidateNoWorkspaceStoreOverlap
	// without writing approvals inside workspace.
	nestedSessDir := filepath.Join(ws, ".crossverify-nested-sessions")
	if err := os.MkdirAll(nestedSessDir, 0o755); err != nil {
		t.Fatalf("mkdir nestedSessDir: %v", err)
	}
	origSessBytes, err := os.ReadFile(filepath.Join(sessDir, auditID+".json"))
	if err != nil {
		t.Fatalf("read orig session file: %v", err)
	}
	if err := os.WriteFile(filepath.Join(nestedSessDir, auditID+".json"), origSessBytes, 0o600); err != nil {
		t.Fatalf("write nested session file: %v", err)
	}
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "overlap check",
		"--config", cfgPath,
		"--sessions-dir", nestedSessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("overlapping --sessions-dir expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "cannot reside inside target workspace") {
		t.Fatalf("overlapping --sessions-dir expected workspace overlap error, got stderr=%q", errOut.String())
	}
	if _, statErr := os.Stat(filepath.Join(nestedSessDir, "approvals")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("overlapping --sessions-dir must not create approvals inside workspace (stat err=%v)", statErr)
	}
	if err := os.RemoveAll(nestedSessDir); err != nil {
		t.Fatalf("cleanup nestedSessDir: %v", err)
	}

	// 3. Interactive TTY approval with exact "APPROVE" persists verified TaskApprovalRecord.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "operator reviewed collaborative task",
		"--ttl", "45m",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive tasks approve failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	affDigest := session.ComputeAffectedFilesDigest(task.AffectedFiles)

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}
	rec, err := svc.ExecutionLeaseStore().FindValidTaskApproval(wsHash, auditID, task.ID, int(task.Revision), affDigest, time.Now().UTC())
	if err != nil {
		t.Fatalf("FindValidTaskApproval: %v", err)
	}
	if rec == nil {
		t.Fatalf("expected persisted valid TaskApprovalRecord, got nil (stdout:\n%s)", out.String())
	}
	if !session.VerifyTaskApprovalDigest(*rec) {
		t.Fatalf("persisted TaskApprovalRecord failed digest verification: %+v", rec)
	}
	if rec.CanonicalWorkspace != canonWS || rec.Reason != "operator reviewed collaborative task" || rec.ApprovedBy == "" {
		t.Fatalf("unexpected persisted TaskApprovalRecord fields: %+v", rec)
	}

	gotOut := out.String()
	for _, want := range []string{
		"ApprovalID:",
		rec.ApprovalID,
		"TaskID:",
		task.ID,
		fmt.Sprintf("TaskRevision:        %d", task.Revision),
		"AffectedFilesDigest:",
		affDigest,
		"ExpiresAt:",
		rec.ExpiresAt.Format(time.RFC3339),
	} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("tasks approve stdout missing %q:\n%s", want, gotOut)
		}
	}

	// End-to-end check: collaborative task execution now accepts the CLI-issued approval!
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\n\nfunc Value() string { return \"v2\" }\n",
		}},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute) with CLI approval failed: %v", err)
	}
	if execResp.ActiveExecution == nil || execResp.ActiveExecution.ApprovalID != rec.ApprovalID || execResp.ActiveExecution.Status != types.TaskExecPromoted {
		t.Fatalf("expected promoted execution referencing ApprovalID %s, got %+v", rec.ApprovalID, execResp.ActiveExecution)
	}
}

func TestPhase4CLITasksConfirmInteractiveTTYPatchBound(t *testing.T) {
	ctx := context.Background()
	autonomyYAML := `autonomy:
  mode: autonomous
  allow_writes: true
  require_confirmation_for:
    - destructive_ops
`
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go", "other.go"})

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}

	// Trigger AWAITING_CONFIRMATION via a destructive delete edit.
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:   "other.go",
			Action: "delete",
		}},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute destructive): %v", err)
	}
	if !execResp.ConfirmationRequired || execResp.ActiveExecution == nil || execResp.ActiveExecution.Status != types.TaskExecAwaitingConfirmation {
		t.Fatalf("expected AWAITING_CONFIRMATION, got %+v", execResp)
	}
	ae := execResp.ActiveExecution
	if ae.StagedPatchSHA256 == "" || ae.BaseManifestSHA256 == "" {
		t.Fatalf("expected non-empty patch and base SHAs on active execution: %+v", ae)
	}

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	approvalsDir := filepath.Join(sessDir, "approvals")

	// 1. Mismatched --patch-sha MUST fail closed and write zero confirmation records.
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{
		"tasks", "confirm",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", ae.AttemptID,
		"--patch-sha", "0000000000000000000000000000000000000000000000000000000000000000",
		"--reason", "wrong patch hash",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("CONFIRM\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("mismatched --patch-sha expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "--patch-sha mismatch") {
		t.Fatalf("expected --patch-sha mismatch error, got stderr=%q", errOut.String())
	}
	if _, statErr := os.Stat(approvalsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("mismatched --patch-sha must not create %s (stat err=%v)", approvalsDir, statErr)
	}

	// 2. Mismatched --base-sha MUST fail closed.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "confirm",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", ae.AttemptID,
		"--patch-sha", ae.StagedPatchSHA256,
		"--base-sha", "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
		"--reason", "wrong base hash",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("CONFIRM\n"), &out, &errOut)
	if code == 0 || !strings.Contains(errOut.String(), "--base-sha mismatch") {
		t.Fatalf("mismatched --base-sha expected failure, got code=%d stderr=%q", code, errOut.String())
	}

	// 3. Lowercase "confirm" cancels without writing files.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "confirm",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", ae.AttemptID,
		"--patch-sha", ae.StagedPatchSHA256,
		"--reason", "operator reviewed delete",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("confirm\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("lowercase confirm expected non-zero exit, got 0")
	}
	if _, statErr := os.Stat(approvalsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("cancelled tasks confirm must not create %s (stat err=%v)", approvalsDir, statErr)
	}

	// 4. Exact --patch-sha (tested in uppercase hex to verify canonical persistence) + exact "CONFIRM" succeeds.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "confirm",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", ae.AttemptID,
		"--patch-sha", strings.ToUpper(ae.StagedPatchSHA256),
		"--reason", "operator verified safe removal of other.go",
		"--ttl", "30m",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("CONFIRM\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive tasks confirm failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	targetPathsDigest := session.ComputeAffectedFilesDigest(ae.TargetFiles)
	conf, err := svc.ExecutionLeaseStore().FindValidConsequentialConfirmation(
		wsHash,
		auditID,
		task.ID,
		int(task.Revision),
		ae.AttemptID,
		ae.BaseManifestSHA256,
		ae.StagedPatchSHA256,
		targetPathsDigest,
		time.Now().UTC(),
	)
	if err != nil {
		t.Fatalf("FindValidConsequentialConfirmation: %v", err)
	}
	if conf == nil {
		t.Fatalf("expected persisted valid ConsequentialConfirmationRecord, got nil (stdout:\n%s)", out.String())
	}
	if !session.VerifyConsequentialConfirmationDigest(*conf) {
		t.Fatalf("persisted ConsequentialConfirmationRecord failed digest verification: %+v", conf)
	}
	if conf.CanonicalWorkspace != canonWS || conf.OperationKind != "destructive_operations" || conf.ApprovedBy == "" {
		t.Fatalf("unexpected ConsequentialConfirmationRecord fields: %+v", conf)
	}

	gotOut := out.String()
	for _, want := range []string{
		"ConfirmationID:",
		conf.ConfirmationID,
		"ImmutableStagedPatchSHA256:",
		ae.StagedPatchSHA256,
		"PreWriteBaseManifestSHA256:",
		ae.BaseManifestSHA256,
		"ExpiresAt:",
		conf.ExpiresAt.Format(time.RFC3339),
	} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("tasks confirm stdout missing %q:\n%s", want, gotOut)
		}
	}

	// End-to-end check: resuming task execution consumes the CLI confirmation and deletes other.go!
	resumeResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:    "resume",
		AuditID:   auditID,
		TaskID:    task.ID,
		AttemptID: ae.AttemptID,
	})
	if err != nil {
		t.Fatalf("svc.Tasks(resume) after CLI confirmation failed: %v", err)
	}
	if resumeResp.ActiveExecution == nil || resumeResp.ActiveExecution.ConfirmationID != conf.ConfirmationID || resumeResp.ActiveExecution.Status != types.TaskExecPromoted {
		t.Fatalf("expected promoted resume with ConfirmationID %s, got %+v", conf.ConfirmationID, resumeResp.ActiveExecution)
	}
	if _, statErr := os.Stat(filepath.Join(ws, "other.go")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected other.go to be deleted after confirmed resume (stat err=%v)", statErr)
	}
}

func TestPhase4CLITasksRollbackCleanAndReconcile(t *testing.T) {
	ctx := context.Background()
	autonomyYAML := `autonomy:
  mode: autonomous
  allow_writes: true
`
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go", "other.go"})

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}

	origAppBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read orig app.go: %v", err)
	}
	origOtherBytes, err := os.ReadFile(filepath.Join(ws, "other.go"))
	if err != nil {
		t.Fatalf("read orig other.go: %v", err)
	}

	// 1. Clean rollback: promote edits to app.go + other.go, then run `crossverify tasks rollback`.
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{
			{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Value() string { return \"v2\" }\n",
			},
			{
				Path:    "other.go",
				Action:  "modify",
				Content: "package app\n\nfunc Other() string { return \"o2\" }\n",
			},
		},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute 1): %v", err)
	}
	attempt1 := execResp.ActiveExecution.AttemptID

	var out, errOut bytes.Buffer
	code := Run(ctx, []string{
		"tasks", "rollback",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", attempt1,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("yes\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("clean tasks rollback failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	gotHuman := out.String()
	for _, want := range []string{
		"Audit ID: " + auditID,
		"Task: " + task.ID,
		"Attempt: " + attempt1,
		"status=ROLLED_BACK",
		"Recovery Entries (2) [UNCHANGED=0, APPLIED=2, CONFLICTED=0]:",
		"APPLIED",
		"app.go",
		"other.go",
	} {
		if !strings.Contains(gotHuman, want) {
			t.Fatalf("clean rollback human output missing %q:\n%s", want, gotHuman)
		}
	}
	restoredApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
	restoredOther, _ := os.ReadFile(filepath.Join(ws, "other.go"))
	if string(restoredApp) != string(origAppBytes) || string(restoredOther) != string(origOtherBytes) {
		t.Fatalf("clean rollback did not restore files: app=%q other=%q", string(restoredApp), string(restoredOther))
	}

	// 2. Rollback conflict + `--reconcile --json`:
	// Execute attempt 2, quarantine the workspace lease (simulating interrupted promotion),
	// and externally modify app.go while leaving other.go at promoted content.
	listResp, err := svc.Tasks(ctx, transport.TasksRequest{Action: "list", AuditID: auditID})
	if err != nil || len(listResp.Tasks) != 1 {
		t.Fatalf("svc.Tasks(list): resp=%+v err=%v", listResp, err)
	}
	curRev := listResp.Tasks[0].Revision

	execResp2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: curRev,
		Edits: []types.FileEditOp{
			{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Value() string { return \"v3\" }\n",
			},
			{
				Path:    "other.go",
				Action:  "modify",
				Content: "package app\n\nfunc Other() string { return \"o3\" }\n",
			},
		},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute 2): %v", err)
	}
	attempt2 := execResp2.ActiveExecution.AttemptID

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	qLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, attempt2, 300)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	if _, err := svc.ExecutionLeaseStore().QuarantineLease(wsHash, attempt2, qLease.OwnerToken, "simulated interrupted promotion", types.PromotionIntentInterrupted); err != nil {
		t.Fatalf("QuarantineLease: %v", err)
	}

	externalEdit := "package app\n\nfunc Value() string { return \"human_external_edit\" }\n"
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(externalEdit), 0o600); err != nil {
		t.Fatalf("write external edit to app.go: %v", err)
	}

	// First rollback WITHOUT --reconcile: preserves conflicted app.go, restores other.go, keeps quarantine active.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "rollback",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", attempt2,
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("y\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("conflict rollback without --reconcile failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	conflictHuman := out.String()
	for _, want := range []string{
		"status=ROLLBACK_CONFLICT",
		"CONFLICTED",
		"APPLIED",
		"app.go",
		"other.go",
	} {
		if !strings.Contains(conflictHuman, want) {
			t.Fatalf("conflict rollback output missing %q:\n%s", want, conflictHuman)
		}
	}
	// app.go must be preserved untouched; other.go restored; lease still quarantined.
	if gotApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); string(gotApp) != externalEdit {
		t.Fatalf("conflicted app.go must be preserved untouched, got %q", string(gotApp))
	}
	if gotOther, _ := os.ReadFile(filepath.Join(ws, "other.go")); string(gotOther) != string(origOtherBytes) {
		t.Fatalf("non-conflicted other.go should be restored, got %q", string(gotOther))
	}
	lease, err := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
	if err != nil || lease == nil || lease.Status != types.WorkspaceLeaseQuarantined {
		t.Fatalf("expected workspace lease to remain QUARANTINED before --reconcile, got lease=%+v err=%v", lease, err)
	}

	// Second rollback WITH --reconcile --json: clears quarantine while preserving conflicted app.go untouched.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "rollback",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", attempt2,
		"--reconcile",
		"--json",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("yes\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("rollback --reconcile --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var parsed transport.TasksResponse
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal rollback --reconcile --json: %v\nraw:\n%s", err, out.String())
	}
	if parsed.AuditID != auditID || len(parsed.RecoveryEntries) != 2 {
		t.Fatalf("unexpected rollback JSON response: %+v", parsed)
	}
	seenClass := map[string]string{}
	for _, ent := range parsed.RecoveryEntries {
		seenClass[ent.Path] = ent.Classification
	}
	if seenClass["app.go"] != "CONFLICTED" || seenClass["other.go"] != "UNCHANGED" {
		t.Fatalf("unexpected recovery classifications after --reconcile: %+v", seenClass)
	}
	if gotApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); string(gotApp) != externalEdit {
		t.Fatalf("conflicted app.go must remain untouched after --reconcile, got %q", string(gotApp))
	}
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected quarantined workspace lease to be cleared after --reconcile, got err=%v", lerr)
	}

	// 3. Direct non-mutating redaction check for printTasksRollbackResult JSON & text.
	const secretSentinel = "sk-proj-RollbackSecretSentinel1234567890AB"
	secretResp := &transport.TasksResponse{
		AuditID:            auditID,
		CollaborationState: types.CollabImplementationRunning,
		ActiveExecution: &types.TaskExecutionAttempt{
			AttemptID: attempt2,
			TaskID:    task.ID,
			Status:    types.TaskExecRollbackConflict,
			LastError: "failed with " + secretSentinel,
		},
		RecoveryEntries: []types.PromotionRecoveryEntry{{
			Path:           "app.go",
			Classification: "CONFLICTED",
			PreWriteSHA:    "aaa",
			LiveSHA:        "bbb",
		}},
		Warnings: []string{"warn " + secretSentinel},
	}
	for _, asJSON := range []bool{false, true} {
		var buf bytes.Buffer
		printTasksRollbackResult(&buf, secretResp, asJSON)
		if strings.Contains(buf.String(), secretSentinel) {
			t.Fatalf("printTasksRollbackResult (json=%v) leaked secret:\n%s", asJSON, buf.String())
		}
		if !strings.Contains(buf.String(), sandbox.RedactionMarker) {
			t.Fatalf("printTasksRollbackResult (json=%v) expected redaction marker:\n%s", asJSON, buf.String())
		}
	}
	if !strings.Contains(secretResp.ActiveExecution.LastError, secretSentinel) {
		t.Fatal("printTasksRollbackResult mutated caller TasksResponse")
	}
}

func TestCLITasksRollbackInteractiveTTYAndCancel(t *testing.T) {
	ctx := context.Background()
	autonomyYAML := `autonomy:
  mode: autonomous
  allow_writes: true
`
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go", "other.go"})

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}

	origOtherBytes, err := os.ReadFile(filepath.Join(ws, "other.go"))
	if err != nil {
		t.Fatalf("read orig other.go: %v", err)
	}

	promotedApp := "package app\n\nfunc Value() string { return \"v2_promoted\" }\n"
	promotedOther := "package app\n\nfunc Other() string { return \"o2_promoted\" }\n"
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: promotedApp},
			{Path: "other.go", Action: "modify", Content: promotedOther},
		},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute): %v", err)
	}
	attemptID := execResp.ActiveExecution.AttemptID

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	qLease, err := svc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, attemptID, 300)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	if _, err := svc.ExecutionLeaseStore().QuarantineLease(wsHash, attemptID, qLease.OwnerToken, "simulated interrupted promotion", types.PromotionIntentInterrupted); err != nil {
		t.Fatalf("QuarantineLease: %v", err)
	}

	externalAppEdit := "package app\n\nfunc Value() string { return \"human_edit_preserved\" }\n"
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(externalAppEdit), 0o600); err != nil {
		t.Fatalf("write external edit to app.go: %v", err)
	}

	rollbackArgs := []string{
		"tasks", "rollback",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", attemptID,
		"--reconcile",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}

	assertUnmutatedAndQuarantined := func(t *testing.T, label string) {
		t.Helper()
		gotApp, err := os.ReadFile(filepath.Join(ws, "app.go"))
		if err != nil || string(gotApp) != externalAppEdit {
			t.Fatalf("%s: app.go unexpectedly mutated: got=%q err=%v", label, string(gotApp), err)
		}
		gotOther, err := os.ReadFile(filepath.Join(ws, "other.go"))
		if err != nil || string(gotOther) != promotedOther {
			t.Fatalf("%s: other.go unexpectedly mutated: got=%q err=%v", label, string(gotOther), err)
		}
		lease, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || lease == nil || lease.Status != types.WorkspaceLeaseQuarantined {
			t.Fatalf("%s: quarantine must be preserved, got lease=%+v err=%v", label, lease, lerr)
		}
	}

	// 1. Non-TTY stdin (even with "yes\n") MUST fail closed with ZERO file mutations and quarantine preserved.
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = nil
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	var out, errOut bytes.Buffer
	code := Run(ctx, rollbackArgs, strings.NewReader("yes\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("non-TTY tasks rollback expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY tasks rollback expected TTY error, got stderr=%q", errOut.String())
	}
	assertUnmutatedAndQuarantined(t, "non-TTY rollback")

	// 2. Interactive TTY + "no\n", empty input "\n", or EOF "" MUST cancel cleanly with ZERO mutations and quarantine preserved.
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	for _, tc := range []struct {
		name  string
		input string
	}{
		{name: "explicit_no", input: "no\n"},
		{name: "empty_line", input: "\n"},
		{name: "eof", input: ""},
	} {
		t.Run("tty_cancel_"+tc.name, func(t *testing.T) {
			out.Reset()
			errOut.Reset()
			code := Run(ctx, rollbackArgs, strings.NewReader(tc.input), &out, &errOut)
			if code == 0 {
				t.Fatalf("cancelled tasks rollback (%s) expected non-zero exit, got 0 (stdout=%q)", tc.name, out.String())
			}
			if !strings.Contains(strings.ToLower(errOut.String()), "cancelled") {
				t.Fatalf("cancelled tasks rollback (%s) expected cancellation message, got stderr=%q", tc.name, errOut.String())
			}
			summary := out.String()
			for _, want := range []string{
				"Audit ID:",
				auditID,
				"Task ID:",
				task.ID,
				"Attempt:",
				attemptID,
				"Reconcile: true",
			} {
				if !strings.Contains(summary, want) {
					t.Fatalf("rollback prompt summary (%s) missing %q:\n%s", tc.name, want, summary)
				}
			}
			assertUnmutatedAndQuarantined(t, "tty_cancel_"+tc.name)
		})
	}

	// 3. Interactive TTY + explicit "yes\n" restores non-conflicted other.go, preserves conflicted app.go, and clears quarantine cleanly.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, rollbackArgs, strings.NewReader("yes\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive TTY tasks rollback with yes failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if gotOther, _ := os.ReadFile(filepath.Join(ws, "other.go")); string(gotOther) != string(origOtherBytes) {
		t.Fatalf("confirmed rollback did not restore other.go: got=%q want=%q", string(gotOther), string(origOtherBytes))
	}
	if gotApp, _ := os.ReadFile(filepath.Join(ws, "app.go")); string(gotApp) != externalAppEdit {
		t.Fatalf("confirmed rollback --reconcile must preserve conflicted app.go, got=%q", string(gotApp))
	}
	if _, lerr := svc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("confirmed rollback --reconcile expected quarantine to be cleared, got err=%v", lerr)
	}
}

func TestCLITasksRollbackWorksInAdvisoryModeWhenOperatorConfirmsOnTTY(t *testing.T) {
	ctx := context.Background()
	autonomyYAML := `autonomy:
  mode: autonomous
  allow_writes: true
`
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go", "other.go"})

	_, setupSvc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService (setup): %v", err)
	}

	origAppBytes, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read orig app.go: %v", err)
	}
	origOtherBytes, err := os.ReadFile(filepath.Join(ws, "other.go"))
	if err != nil {
		t.Fatalf("read orig other.go: %v", err)
	}

	promotedApp := "package app\n\nfunc Value() string { return \"v2_advisory_rollback\" }\n"
	promotedOther := "package app\n\nfunc Other() string { return \"o2_advisory_rollback\" }\n"
	execResp, err := setupSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{
			{Path: "app.go", Action: "modify", Content: promotedApp},
			{Path: "other.go", Action: "modify", Content: promotedOther},
		},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute): %v", err)
	}
	if execResp.ActiveExecution == nil || execResp.Task == nil {
		t.Fatalf("expected active execution and task after execute, got %+v", execResp)
	}
	attemptID := execResp.ActiveExecution.AttemptID
	promotedRev := execResp.Task.Revision

	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	qLease, err := setupSvc.ExecutionLeaseStore().AcquireLease(wsHash, canonWS, auditID, task.ID, attemptID, 300)
	if err != nil {
		t.Fatalf("AcquireLease: %v", err)
	}
	if _, err := setupSvc.ExecutionLeaseStore().QuarantineLease(wsHash, attemptID, qLease.OwnerToken, "simulated interrupted promotion", types.PromotionIntentInterrupted); err != nil {
		t.Fatalf("QuarantineLease: %v", err)
	}

	// Switch operator config to advisory mode with allow_writes=false (agent writes disabled).
	advisoryCfgYAML := `magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie"
autonomy:
  mode: advisory
  allow_writes: false
models:
  - alias: rA
    family: openai
    engine: magpie-api
    model: codex/gpt-5.4
`
	if err := os.WriteFile(cfgPath, []byte(advisoryCfgYAML), 0o600); err != nil {
		t.Fatalf("write advisory config: %v", err)
	}

	advisoryCfg, advisorySvc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService (advisory): %v", err)
	}
	if advisoryCfg.Autonomy.Mode != config.AutonomyModeAdvisory || advisoryCfg.Autonomy.AllowWrites {
		t.Fatalf("expected advisory mode with allow_writes=false, got %+v", advisoryCfg.Autonomy)
	}

	assertUnmutatedAndQuarantined := func(t *testing.T, label string) {
		t.Helper()
		gotApp, err := os.ReadFile(filepath.Join(ws, "app.go"))
		if err != nil || string(gotApp) != promotedApp {
			t.Fatalf("%s: app.go unexpectedly mutated: got=%q want=%q err=%v", label, string(gotApp), promotedApp, err)
		}
		gotOther, err := os.ReadFile(filepath.Join(ws, "other.go"))
		if err != nil || string(gotOther) != promotedOther {
			t.Fatalf("%s: other.go unexpectedly mutated: got=%q want=%q err=%v", label, string(gotOther), promotedOther, err)
		}
		lease, lerr := advisorySvc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash)
		if lerr != nil || lease == nil || lease.Status != types.WorkspaceLeaseQuarantined {
			t.Fatalf("%s: quarantine must be preserved, got lease=%+v err=%v", label, lease, lerr)
		}
		cs, cerr := session.NewCollabStore(sessDir).LoadArtifactFree(auditID)
		if cerr != nil {
			t.Fatalf("%s: LoadArtifactFree(collab): %v", label, cerr)
		}
		for i := range cs.Tasks {
			if cs.Tasks[i].ID == task.ID {
				if cs.Tasks[i].Revision != promotedRev {
					t.Fatalf("%s: task revision unexpectedly mutated: got=%d want=%d", label, cs.Tasks[i].Revision, promotedRev)
				}
				if cs.Tasks[i].ActiveExecution == nil || cs.Tasks[i].ActiveExecution.Status != types.TaskExecPromoted {
					t.Fatalf("%s: task ActiveExecution unexpectedly mutated: %+v", label, cs.Tasks[i].ActiveExecution)
				}
				return
			}
		}
		t.Fatalf("%s: task %s missing from CollabStore", label, task.ID)
	}

	// 1. MCP-exposed svc.Tasks(action="rollback") MUST fail closed in advisory/allow_writes=false with zero workspace mutations.
	if resp, mcpErr := advisorySvc.Tasks(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           task.ID,
		AttemptID:        attemptID,
		ExpectedRevision: promotedRev,
		Reconcile:        true,
	}); mcpErr == nil {
		t.Fatalf("expected MCP svc.Tasks(rollback) to fail closed in advisory mode, got resp=%+v", resp)
	}
	assertUnmutatedAndQuarantined(t, "mcp rollback in advisory mode")

	rollbackArgs := []string{
		"tasks", "rollback",
		"--audit", auditID,
		"--task", task.ID,
		"--attempt", attemptID,
		"--reconcile",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}

	// 2. Non-TTY `crossverify tasks rollback` MUST fail closed with zero workspace mutations.
	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = nil
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	var out, errOut bytes.Buffer
	code := Run(ctx, rollbackArgs, strings.NewReader("yes\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("non-TTY tasks rollback in advisory mode expected non-zero exit, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "TTY required") {
		t.Fatalf("non-TTY tasks rollback in advisory mode expected TTY error, got stderr=%q", errOut.String())
	}
	assertUnmutatedAndQuarantined(t, "non-TTY rollback in advisory mode")

	// 3. Interactive TTY `crossverify tasks rollback` with explicit "yes\n" confirmation SUCCEEDS cleanly,
	// restoring workspace files and reconciling/clearing workspace quarantine.
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	out.Reset()
	errOut.Reset()
	code = Run(ctx, rollbackArgs, strings.NewReader("yes\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive TTY tasks rollback in advisory mode failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	gotOut := out.String()
	for _, want := range []string{
		"Audit ID: " + auditID,
		"Task: " + task.ID,
		"Attempt: " + attemptID,
		"status=ROLLED_BACK",
		"Recovery Entries (2) [UNCHANGED=0, APPLIED=2, CONFLICTED=0]:",
		"app.go",
		"other.go",
	} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("advisory interactive rollback output missing %q:\n%s", want, gotOut)
		}
	}

	restoredApp, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read restored app.go: %v", err)
	}
	restoredOther, err := os.ReadFile(filepath.Join(ws, "other.go"))
	if err != nil {
		t.Fatalf("read restored other.go: %v", err)
	}
	if string(restoredApp) != string(origAppBytes) {
		t.Fatalf("advisory interactive rollback did not restore app.go: got=%q want=%q", string(restoredApp), string(origAppBytes))
	}
	if string(restoredOther) != string(origOtherBytes) {
		t.Fatalf("advisory interactive rollback did not restore other.go: got=%q want=%q", string(restoredOther), string(origOtherBytes))
	}
	if _, lerr := advisorySvc.ExecutionLeaseStore().LoadLeaseArtifactFree(wsHash); !errors.Is(lerr, os.ErrNotExist) {
		t.Fatalf("expected quarantined workspace lease to be cleared after interactive advisory rollback, got err=%v", lerr)
	}

	cs, err := session.NewCollabStore(sessDir).LoadArtifactFree(auditID)
	if err != nil {
		t.Fatalf("LoadArtifactFree(collab) after advisory rollback: %v", err)
	}
	var updatedTask *types.ImprovementTask
	for i := range cs.Tasks {
		if cs.Tasks[i].ID == task.ID {
			cp := types.CloneImprovementTask(cs.Tasks[i])
			updatedTask = &cp
			break
		}
	}
	if updatedTask == nil || updatedTask.ActiveExecution == nil || updatedTask.ActiveExecution.Status != types.TaskExecRolledBack {
		t.Fatalf("expected task ActiveExecution status ROLLED_BACK after advisory rollback, got %+v", updatedTask)
	}
}

type syncPromptBuffer struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	notify chan struct{}
}

func newSyncPromptBuffer() *syncPromptBuffer {
	return &syncPromptBuffer{notify: make(chan struct{}, 1)}
}

func (b *syncPromptBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	n, err := b.buf.Write(p)
	b.mu.Unlock()
	select {
	case b.notify <- struct{}{}:
	default:
	}
	return n, err
}

func (b *syncPromptBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncPromptBuffer) WaitContains(t *testing.T, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		s := b.String()
		if strings.Contains(s, substr) {
			return s
		}
		select {
		case <-b.notify:
		case <-deadline.C:
			t.Fatalf("timed out waiting for %q in output:\n%s", substr, b.String())
		}
	}
}

func TestCLITasksRollbackPromptBoundToDisplayedAttemptAndRevision(t *testing.T) {
	ctx := context.Background()
	autonomyYAML := `autonomy:
  mode: autonomous
  allow_writes: true
`
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go"})

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}

	v2Content := "package app\n\nfunc Value() string { return \"v2\" }\n"
	execRespA, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: v2Content,
		}},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute A): %v", err)
	}
	if execRespA.ActiveExecution == nil || execRespA.Task == nil {
		t.Fatalf("expected active execution and task after execute A, got %+v", execRespA)
	}
	attemptA := execRespA.ActiveExecution.AttemptID
	revA := execRespA.Task.Revision

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	pr, pw := io.Pipe()
	defer pr.Close()
	defer pw.Close()

	out := newSyncPromptBuffer()
	errOut := newSyncPromptBuffer()
	done := make(chan int, 1)
	go func() {
		done <- Run(ctx, []string{
			"tasks", "rollback",
			"--audit", auditID,
			"--task", task.ID,
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, pr, out, errOut)
	}()

	// Wait until the confirmation prompt displaying attempt A and revA has been rendered.
	promptText := out.WaitContains(t, "Proceed with task rollback?", 5*time.Second)
	for _, want := range []string{
		task.ID,
		fmt.Sprintf("rev %d", revA),
		attemptA,
	} {
		if !strings.Contains(promptText, want) {
			t.Fatalf("rollback prompt missing %q:\n%s", want, promptText)
		}
	}

	// While the prompt is blocked waiting for confirmation, promote a newer attempt B (v2 -> v3).
	v3Content := "package app\n\nfunc Value() string { return \"v3\" }\n"
	execRespB, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: revA,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: v3Content,
		}},
	})
	if err != nil {
		t.Fatalf("svc.Tasks(execute B): %v", err)
	}
	attemptB := execRespB.ActiveExecution.AttemptID
	revB := execRespB.Task.Revision
	if attemptB == attemptA || revB <= revA {
		t.Fatalf("expected newer attempt B (%s != %s) and higher revision (%d > %d)", attemptB, attemptA, revB, revA)
	}

	// Now answer "yes" to the stale prompt.
	if _, err := io.WriteString(pw, "yes\n"); err != nil {
		t.Fatalf("write yes to prompt pipe: %v", err)
	}
	_ = pw.Close()

	var code int
	select {
	case code = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("timed out waiting for tasks rollback to finish (stdout=%q stderr=%q)", out.String(), errOut.String())
	}

	if code == 0 {
		t.Fatalf("expected non-zero exit when task revision/attempt changed while prompt waited, got 0 (stdout=%q stderr=%q)", out.String(), errOut.String())
	}
	lowerErr := strings.ToLower(errOut.String())
	if !strings.Contains(lowerErr, "revision") {
		t.Fatalf("expected revision mismatch diagnostic on stderr, got %q", errOut.String())
	}

	// Attempt B's promoted workspace file (v3) MUST remain 100% untouched.
	gotApp, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil {
		t.Fatalf("read app.go: %v", err)
	}
	if string(gotApp) != v3Content {
		t.Fatalf("attempt B promoted app.go was mutated! got=%q want=%q", string(gotApp), v3Content)
	}

	// Task state in CollabStore MUST still reflect attempt B at revB.
	cs, err := session.NewCollabStore(sessDir).LoadArtifactFree(auditID)
	if err != nil {
		t.Fatalf("LoadArtifactFree(collab): %v", err)
	}
	var persisted *types.ImprovementTask
	for i := range cs.Tasks {
		if cs.Tasks[i].ID == task.ID {
			cp := types.CloneImprovementTask(cs.Tasks[i])
			persisted = &cp
			break
		}
	}
	if persisted == nil {
		t.Fatalf("task %s missing in CollabStore", task.ID)
	}
	if persisted.Revision != revB {
		t.Fatalf("task revision mutated: got %d, want %d", persisted.Revision, revB)
	}
	if persisted.Status != types.TaskImplemented {
		t.Fatalf("task status mutated: got %s, want %s", persisted.Status, types.TaskImplemented)
	}
	if persisted.ActiveExecution == nil || persisted.ActiveExecution.AttemptID != attemptB || persisted.ActiveExecution.Status != types.TaskExecPromoted {
		t.Fatalf("task ActiveExecution mutated: got %+v, want attempt %s PROMOTED", persisted.ActiveExecution, attemptB)
	}

	// Subtest: no eligible rollback attempt fails closed BEFORE prompting on stdin.
	t.Run("no_eligible_attempt_fails_closed_before_prompting", func(t *testing.T) {
		_, freshSessDir, freshCfgPath, freshAuditID, freshTask := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go"})
		pR, pW := io.Pipe()
		defer pR.Close()
		defer pW.Close()

		var stdOutBuf, stdErrBuf bytes.Buffer
		doneCh := make(chan int, 1)
		go func() {
			doneCh <- Run(ctx, []string{
				"tasks", "rollback",
				"--audit", freshAuditID,
				"--task", freshTask.ID,
				"--config", freshCfgPath,
				"--sessions-dir", freshSessDir,
			}, pR, &stdOutBuf, &stdErrBuf)
		}()

		select {
		case exitCode := <-doneCh:
			if exitCode == 0 {
				t.Fatalf("expected non-zero exit when no promotion intent exists, got 0 (stdout=%q)", stdOutBuf.String())
			}
			if strings.Contains(stdOutBuf.String(), "Proceed with task rollback?") {
				t.Fatalf("must fail closed BEFORE displaying confirmation prompt, stdout=%q", stdOutBuf.String())
			}
			if !strings.Contains(stdErrBuf.String(), "no promotion intent found") {
				t.Fatalf("expected no promotion intent error on stderr, got %q", stdErrBuf.String())
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("tasks rollback blocked on stdin prompt instead of failing closed when no promotion intent exists")
		}
	})

	// Subtest: omitted --attempt selects latest ExecutionHistory entry with PromotionIntent
	// when ActiveExecution has no PromotionIntent (e.g. a subsequent planned attempt).
	t.Run("omitted_attempt_falls_back_to_latest_history_promotion", func(t *testing.T) {
		histWS, histSessDir, histCfgPath, histAuditID, histTask := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go"})
		origApp, err := os.ReadFile(filepath.Join(histWS, "app.go"))
		if err != nil {
			t.Fatalf("read orig app.go: %v", err)
		}
		_, histSvc, _, err := buildTasksService(histCfgPath, true, histSessDir, true)
		if err != nil {
			t.Fatalf("buildTasksService: %v", err)
		}
		promResp, err := histSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "execute",
			AuditID:          histAuditID,
			TaskID:           histTask.ID,
			ExpectedRevision: histTask.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Value() string { return \"v2_hist\" }\n",
			}},
		})
		if err != nil {
			t.Fatalf("execute promoted attempt: %v", err)
		}
		promotedAttemptID := promResp.ActiveExecution.AttemptID
		planResp, err := histSvc.Tasks(ctx, transport.TasksRequest{
			Action:           "plan",
			AuditID:          histAuditID,
			TaskID:           histTask.ID,
			ExpectedRevision: promResp.Task.Revision,
			Edits: []types.FileEditOp{{
				Path:    "app.go",
				Action:  "modify",
				Content: "package app\n\nfunc Value() string { return \"v3_planned_only\" }\n",
			}},
		})
		if err != nil {
			t.Fatalf("plan subsequent attempt: %v", err)
		}
		plannedAttemptID := planResp.ActiveExecution.AttemptID
		if plannedAttemptID == promotedAttemptID {
			t.Fatalf("expected distinct planned attempt ID, got %s", plannedAttemptID)
		}

		var histOut, histErr bytes.Buffer
		histCode := Run(ctx, []string{
			"tasks", "rollback",
			"--audit", histAuditID,
			"--task", histTask.ID,
			"--config", histCfgPath,
			"--sessions-dir", histSessDir,
		}, strings.NewReader("yes\n"), &histOut, &histErr)
		if histCode != 0 {
			t.Fatalf("history fallback rollback failed: code=%d stdout=%q stderr=%q", histCode, histOut.String(), histErr.String())
		}
		if !strings.Contains(histOut.String(), promotedAttemptID) {
			t.Fatalf("expected prompt/output to target promoted attempt %s, got:\n%s", promotedAttemptID, histOut.String())
		}
		if strings.Contains(histOut.String(), plannedAttemptID) {
			t.Fatalf("prompt/output must not claim planned attempt %s will be rolled back:\n%s", plannedAttemptID, histOut.String())
		}
		restored, err := os.ReadFile(filepath.Join(histWS, "app.go"))
		if err != nil {
			t.Fatalf("read restored app.go: %v", err)
		}
		if string(restored) != string(origApp) {
			t.Fatalf("expected app.go restored to %q, got %q", string(origApp), string(restored))
		}
	})
}

func obtainDeadPIDForTest(t *testing.T) int {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper process for dead PID: %v", err)
	}
	pid := cmd.Process.Pid
	if err := cmd.Wait(); err != nil {
		t.Fatalf("wait helper process for dead PID: %v", err)
	}
	if pid <= 0 || pid == os.Getpid() {
		t.Fatalf("unexpected dead helper PID %d (self=%d)", pid, os.Getpid())
	}
	return pid
}

func TestCLIRunMCPStartupRecovery(t *testing.T) {
	ctx := context.Background()

	t.Run("dead_promoting_lease_quarantined_and_task_marked_interrupted", func(t *testing.T) {
		autonomyYAML := `autonomy:
  mode: autonomous
  allow_writes: true
`
		ws, sessDir, _, auditID, task := setupPhase4CLITaskFixture(t, autonomyYAML, []string{"app.go"})
		canonWS, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		sb, err := sandbox.New(ws, nil, nil)
		if err != nil {
			t.Fatalf("sandbox.New: %v", err)
		}

		crashEdits := []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\n\nfunc Value() string { return \"v2_crashed\" }\n",
		}}
		normEdits, targetPaths, err := sandbox.ValidateAndNormalizeFileEdits(sb, crashEdits)
		if err != nil {
			t.Fatalf("ValidateAndNormalizeFileEdits: %v", err)
		}
		_, _, _, expectedPostHashes, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
		if err != nil {
			t.Fatalf("ComputeBaseManifestAndStagedPatchSHA: %v", err)
		}
		const crashAttemptID = "exec_mcpcrash001"
		bundlePath := filepath.Join(sessDir, "backups", crashAttemptID+".bundle.json")
		preHashes, bundleSHA, err := sandbox.CreateVerifiedBackupBundle(sb, targetPaths, bundlePath)
		if err != nil {
			t.Fatalf("CreateVerifiedBackupBundle: %v", err)
		}

		// Seed a dead-PID PROMOTING workspace execution lease on disk using a real exited OS PID.
		deadPID := obtainDeadPIDForTest(t)
		setupLeases := session.NewExecutionLeaseStore(sessDir)
		setupLeases.SetCurrentPID(func() int { return deadPID })
		setupLeases.SetPIDAlive(func(int) bool { return false })

		acquired, err := setupLeases.AcquireLease(wsHash, canonWS, auditID, task.ID, crashAttemptID, 300)
		if err != nil {
			t.Fatalf("AcquireLease(dead PID): %v", err)
		}
		now := time.Now().UTC()
		intent := types.PromotionIntent{
			AttemptID:               crashAttemptID,
			WorkspaceHash:           wsHash,
			AuditID:                 auditID,
			TaskID:                  task.ID,
			TaskRevision:            int(task.Revision),
			Status:                  types.PromotionIntentPromoting,
			TargetFiles:             targetPaths,
			PreWriteHashes:          preHashes,
			ExpectedPostWriteHashes: expectedPostHashes,
			BackupBundlePath:        bundlePath,
			BackupBundleSHA256:      bundleSHA,
			StartedAt:               now,
			UpdatedAt:               now,
		}
		leaseWithIntent, err := setupLeases.BeginPromotionIntent(wsHash, crashAttemptID, acquired.OwnerToken, intent)
		if err != nil {
			t.Fatalf("BeginPromotionIntent: %v", err)
		}

		// Seed matching PROMOTING active execution on the task in CollabStore.
		collabStore := session.NewCollabStore(sessDir)
		if _, err := collabStore.UpdateTx(auditID, func(st *persistence.CollabState) error {
			for i := range st.Tasks {
				if st.Tasks[i].ID == task.ID {
					st.Tasks[i].ActiveExecution = &types.TaskExecutionAttempt{
						AttemptID:       crashAttemptID,
						TaskID:          task.ID,
						TaskRevision:    int(task.Revision),
						Status:          types.TaskExecPromoting,
						TargetFiles:     targetPaths,
						Edits:           normEdits,
						PromotionIntent: types.ClonePromotionIntent(leaseWithIntent.PromotionIntent),
						StartedAt:       now,
						UpdatedAt:       now,
					}
					return nil
				}
			}
			return fmt.Errorf("task %s not found", task.ID)
		}); err != nil {
			t.Fatalf("seed PROMOTING task: %v", err)
		}

		// Exercise actual production `crossverify mcp` startup path with EOF stdin.
		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"mcp"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("crossverify mcp startup recovery failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("crossverify mcp startup recovery polluted MCP stdout: %q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "crossverify mcp startup recovery:") ||
			!strings.Contains(stderr.String(), "quarantined_leases=1") ||
			!strings.Contains(stderr.String(), "updated_tasks=1") {
			t.Fatalf("expected startup recovery summary on stderr, got: %q", stderr.String())
		}

		// Assert persisted lease transitioned to QUARANTINED + PROMOTION_INTERRUPTED.
		verifyLeases := session.NewExecutionLeaseStore(sessDir)
		recoveredLease, err := verifyLeases.LoadLeaseArtifactFree(wsHash)
		if err != nil {
			t.Fatalf("LoadLeaseArtifactFree after runMCP: %v", err)
		}
		if recoveredLease.Status != types.WorkspaceLeaseQuarantined {
			t.Fatalf("expected lease status QUARANTINED after runMCP, got %s (%+v)", recoveredLease.Status, recoveredLease)
		}
		if recoveredLease.PromotionIntent == nil || recoveredLease.PromotionIntent.Status != types.PromotionIntentInterrupted {
			t.Fatalf("expected lease promotion intent PROMOTION_INTERRUPTED, got %+v", recoveredLease.PromotionIntent)
		}

		// Assert persisted task ActiveExecution transitioned to PROMOTION_INTERRUPTED.
		cs, err := collabStore.LoadArtifactFree(auditID)
		if err != nil {
			t.Fatalf("LoadArtifactFree(collab) after runMCP: %v", err)
		}
		var recoveredTask *types.ImprovementTask
		for i := range cs.Tasks {
			if cs.Tasks[i].ID == task.ID {
				cp := types.CloneImprovementTask(cs.Tasks[i])
				recoveredTask = &cp
				break
			}
		}
		if recoveredTask == nil || recoveredTask.ActiveExecution == nil {
			t.Fatalf("expected task %s with ActiveExecution after runMCP, got %+v", task.ID, recoveredTask)
		}
		if recoveredTask.ActiveExecution.Status != types.TaskExecPromotionInterrupted {
			t.Fatalf("expected task ActiveExecution status PROMOTION_INTERRUPTED, got %s", recoveredTask.ActiveExecution.Status)
		}
		if recoveredTask.ActiveExecution.PromotionIntent == nil || recoveredTask.ActiveExecution.PromotionIntent.Status != types.PromotionIntentInterrupted {
			t.Fatalf("expected task PromotionIntent PROMOTION_INTERRUPTED, got %+v", recoveredTask.ActiveExecution.PromotionIntent)
		}

		// Verify a second `crossverify mcp` start with an already-quarantined lease serves clean JSON-RPC on stdout.
		stdout.Reset()
		stderr.Reset()
		initReq := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"recovery-test","version":"1.0"}}}` + "\n"
		code = Run(ctx, []string{"mcp"}, strings.NewReader(initReq), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("second crossverify mcp run failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		var rpcOut map[string]any
		if err := json.Unmarshal(bytes.TrimSpace(stdout.Bytes()), &rpcOut); err != nil {
			t.Fatalf("stdout was not clean JSON-RPC when quarantined lease warning logged to stderr: %v\nstdout=%q\nstderr=%q",
				err, stdout.String(), stderr.String())
		}
		if !strings.Contains(stderr.String(), "quarantined") {
			t.Fatalf("expected quarantined lease warning on stderr, got %q", stderr.String())
		}
	})

	t.Run("empty_sessions_dir_creates_zero_artifacts", func(t *testing.T) {
		base := t.TempDir()
		nonexistentSess := filepath.Join(base, "absent_sessions")
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)
		t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(base, "absent_config.yaml"))

		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"mcp"}, strings.NewReader(""), &stdout, &stderr)
		if code != 0 {
			t.Fatalf("crossverify mcp on empty sessions dir failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 || stderr.Len() != 0 {
			t.Fatalf("expected empty stdout/stderr on clean startup, got stdout=%q stderr=%q", stdout.String(), stderr.String())
		}
		if _, err := os.Stat(nonexistentSess); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("runMCP startup recovery must create zero artifacts when sessions dir is absent (stat err=%v)", err)
		}
	})

	t.Run("corrupt_lease_fails_startup_cleanly", func(t *testing.T) {
		base := t.TempDir()
		sessDir := filepath.Join(base, "sessions")
		locksDir := filepath.Join(sessDir, "locks")
		if err := os.MkdirAll(locksDir, 0o700); err != nil {
			t.Fatalf("mkdir locksDir: %v", err)
		}
		if err := os.WriteFile(filepath.Join(locksDir, "exec_0123456789abcdef.json"), []byte("{corrupt"), 0o600); err != nil {
			t.Fatalf("write corrupt lease: %v", err)
		}
		t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
		t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(base, "absent_config.yaml"))

		var stdout, stderr bytes.Buffer
		code := Run(ctx, []string{"mcp"}, strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`+"\n"), &stdout, &stderr)
		if code == 0 {
			t.Fatalf("expected non-zero exit on corrupt lease startup recovery, got 0 (stdout=%q stderr=%q)", stdout.String(), stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("MCP server must not serve requests after fatal startup recovery error, got stdout=%q", stdout.String())
		}
		if !strings.Contains(stderr.String(), "crossverify mcp startup recovery error:") {
			t.Fatalf("expected fatal startup recovery error on stderr, got %q", stderr.String())
		}
	})
}

func TestPhase9TasksApproveLegacyOptionalTaskSharedResolverAndConsume(t *testing.T) {
	ctx := context.Background()
	ws, sessDir, cfgPath, auditID, task := setupPhase4CLITaskFixture(t, "autonomy:\n  mode: autonomous\n  allow_writes: true\n", []string{"app.go"})

	// Mutate the persisted collab sidecar to simulate a pre-Phase-9 legacy task:
	// TaskOriginClass="" and OptionalProductOpportunity=false, linked to an optional product-opportunity finding.
	collabPath := filepath.Join(sessDir, "collab", auditID+".json")
	raw, err := os.ReadFile(collabPath)
	if err != nil {
		t.Fatalf("read collab sidecar: %v", err)
	}
	var cs persistence.CollabState
	if err := json.Unmarshal(raw, &cs); err != nil {
		t.Fatalf("unmarshal collab sidecar: %v", err)
	}
	for fid, enr := range cs.Enrichments {
		enr.Category = types.CategoryProductOpportunity
		enr.RequirementClass = types.ReqOptional
		cs.Enrichments[fid] = enr
	}
	for i := range cs.Tasks {
		if cs.Tasks[i].ID == task.ID {
			cs.Tasks[i].TaskOriginClass = ""
			cs.Tasks[i].OptionalProductOpportunity = false
			cs.Tasks[i].RecommendationBucket = ""
			cs.Tasks[i].OriginScopeFiles = nil
		}
	}
	outBytes, err := json.MarshalIndent(&cs, "", "  ")
	if err != nil {
		t.Fatalf("marshal legacy collab sidecar: %v", err)
	}
	if err := os.WriteFile(collabPath, outBytes, 0o600); err != nil {
		t.Fatalf("write legacy collab sidecar: %v", err)
	}

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}

	// 1. Before approval, autonomous execute MUST block in AWAITING_APPROVAL.
	_, execErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\n\nfunc Value() string { return \"v2\" }\n",
		}},
	})
	if execErr == nil || !strings.Contains(execErr.Error(), "AWAITING_APPROVAL") {
		t.Fatalf("expected AWAITING_APPROVAL for legacy optional task before approval, got err=%v", execErr)
	}

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	approvalsDir := filepath.Join(sessDir, "approvals")

	// 2. CLI `tasks approve` WITHOUT --opt-in-optional MUST fail closed and write zero unusable receipts.
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "missing explicit opt-in",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when approving legacy optional task without --opt-in-optional, got 0 (stdout=%q)", out.String())
	}
	if !strings.Contains(errOut.String(), "--opt-in-optional") {
		t.Fatalf("expected --opt-in-optional guidance on stderr, got %q", errOut.String())
	}
	if _, statErr := os.Stat(approvalsDir); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("failed approve must not persist unusable approval receipt under %s (stat err=%v)", approvalsDir, statErr)
	}

	// 3. CLI `tasks approve --opt-in-optional` mints a receipt sharing the executor's authoritative lineage resolver.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", task.ID,
		"--reason", "operator explicitly opts in to legacy optional task",
		"--opt-in-optional",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive tasks approve --opt-in-optional failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "TaskOriginClass:     optional_product_opportunity") || !strings.Contains(out.String(), "OptInOptional:       true") {
		t.Fatalf("unexpected approve stdout:\n%s", out.String())
	}

	// 4. Executor MUST consume the CLI-minted receipt and promote cleanly to IMPLEMENTED.
	execResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits: []types.FileEditOp{{
			Path:    "app.go",
			Action:  "modify",
			Content: "package app\n\nfunc Value() string { return \"v2\" }\n",
		}},
	})
	if err != nil {
		t.Fatalf("expected executor to consume CLI-minted legacy optional approval receipt, got err=%v", err)
	}
	if execResp.Task == nil || execResp.Task.Status != types.TaskImplemented || !execResp.Task.OptionalOpportunityOptInVerified {
		t.Fatalf("expected IMPLEMENTED task with OptionalOpportunityOptInVerified=true, got %+v", execResp.Task)
	}
	diskApp, err := os.ReadFile(filepath.Join(ws, "app.go"))
	if err != nil || !strings.Contains(string(diskApp), `"v2"`) {
		t.Fatalf("expected promoted app.go content v2, got %q err=%v", string(diskApp), err)
	}
}

// TestPhase9CLIHelperProbeCommandProcess acts as an isolated staged verify command subprocess
// that creates a marker file ONLY when staged command execution actually runs.
func TestPhase9CLIHelperProbeCommandProcess(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE9_CLI_PROBE_HELPER") != "1" {
		return
	}
	if marker := strings.TrimSpace(os.Getenv("PHASE9_CLI_PROBE_MARKER_FILE")); marker != "" {
		_ = os.WriteFile(marker, []byte("executed"), 0o600)
	}
	os.Exit(0)
}

func TestPhase9TasksApproveScopeFilesSiblingAndStep8Confirmation(t *testing.T) {
	ctx := context.Background()
	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	markerDir := t.TempDir()
	markerFile := filepath.Join(markerDir, "cli_f002_probe.txt")
	t.Setenv("GO_WANT_PHASE9_CLI_PROBE_HELPER", "1")
	t.Setenv("PHASE9_CLI_PROBE_MARKER_FILE", markerFile)

	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n\nfunc Value() string { return \"v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	const origSibling = "package app\n\nfunc Sibling() string { return \"sib_v1\" }\n"
	siblingPath := filepath.Join(ws, "sibling.go")
	if err := os.WriteFile(siblingPath, []byte(origSibling), 0o600); err != nil {
		t.Fatalf("write sibling.go: %v", err)
	}

	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("NormalizeWorkspacePath: %v", err)
	}

	sessDir := filepath.Join(base, "sessions")
	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := fmt.Sprintf(`magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie"
autonomy:
  mode: autonomous
  allow_writes: true
  allow_unconfined_test_subprocesses: true
projects:
  %q:
    verify_commands:
      safe_pass:
        cmd: [%q, "-test.run=^TestPhase9CLIHelperProbeCommandProcess$"]
        timeout_seconds: 15
        execution_safe: true
models:
  - alias: rA
    family: openai
    engine: magpie-api
    model: codex/gpt-5.4
`, normWS, exePath)
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_phase9_cli_f002_scope"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: ws,
		TotalRounds:   1,
		MaxRounds:     3,
		LatestVerdict: types.VerdictFail,
		ReviewerOrder: []string{"rA"},
		Reviewers: map[string]*persistence.ReviewerState{
			"rA": {Model: types.ModelConfig{Alias: "rA", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"}},
		},
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "Needs update in app.go",
			Findings: []types.Finding{{
				ID:       "F-001",
				Stage:    2,
				Severity: types.SeverityHigh,
				Status:   types.StatusOpen,
				Location: "app.go:3",
				Summary:  "Update Value return value",
				Evidence: "return \"v1\"",
			}},
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	_, svc, _, err := buildTasksService(cfgPath, true, sessDir, true)
	if err != nil {
		t.Fatalf("buildTasksService: %v", err)
	}
	// Server-validate F-001 so the task has authoritative verified_finding lineage!
	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    auditID,
		FindingIDs: []string{"F-001"},
	})
	if err != nil || len(valResp.Findings) != 1 {
		t.Fatalf("svc.Findings(validate): resp=%+v err=%v", valResp, err)
	}
	taskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Fix Value in app.go",
		FindingIDs:       []string{valResp.Findings[0].FindingID},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"safe_pass"},
	})
	if err != nil || taskResp.Task == nil {
		t.Fatalf("svc.Tasks(create): resp=%+v err=%v", taskResp, err)
	}
	task := *taskResp.Task
	if task.TaskOriginClass != types.TaskOriginVerifiedFinding {
		t.Fatalf("expected TaskOriginVerifiedFinding, got %q", task.TaskOriginClass)
	}

	siblingEdits := []types.FileEditOp{{
		Path:    "sibling.go",
		Action:  "modify",
		Content: "package app\n\nfunc Sibling() string { return \"sib_v2\" }\n",
	}}
	assertMarkerAbsent := func(label string) {
		t.Helper()
		if _, serr := os.Stat(markerFile); !errors.Is(serr, os.ErrNotExist) {
			t.Fatalf("%s: staged safe_pass ran BEFORE pre-execution approval! statErr=%v", label, serr)
		}
	}

	// 1. Direct execute targeting undeclared sibling.go -> AWAITING_APPROVAL BEFORE staged commands!
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "execute",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            siblingEdits,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), `--scope-files "sibling.go"`) {
		t.Fatalf("execute undeclared sibling.go expected AWAITING_APPROVAL with --scope-files hint, got %v", err)
	}
	assertMarkerAbsent("cli_sibling_execute")

	// 2. Plan -> pause -> resume targeting undeclared sibling.go -> AWAITING_APPROVAL BEFORE staged commands!
	planned, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "plan",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Edits:            siblingEdits,
		Reason:           "plan sibling edit",
	})
	if err != nil || planned.ActiveExecution == nil {
		t.Fatalf("plan sibling edit: resp=%+v err=%v", planned, err)
	}
	paused, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "pause",
		AuditID:          auditID,
		TaskID:           planned.Task.ID,
		ExpectedRevision: planned.Task.Revision,
		AttemptID:        planned.ActiveExecution.AttemptID,
		Reason:           "pause sibling edit",
	})
	if err != nil || paused.Task == nil {
		t.Fatalf("pause sibling edit: resp=%+v err=%v", paused, err)
	}
	_, err = svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           paused.Task.ID,
		ExpectedRevision: paused.Task.Revision,
		AttemptID:        planned.ActiveExecution.AttemptID,
	})
	if err == nil || !strings.Contains(err.Error(), "AWAITING_APPROVAL") || !strings.Contains(err.Error(), `--scope-files "sibling.go"`) {
		t.Fatalf("resume undeclared sibling.go expected AWAITING_APPROVAL with --scope-files hint, got %v", err)
	}
	assertMarkerAbsent("cli_sibling_resume")

	prevTTY := isInteractiveTerminalHook
	isInteractiveTerminalHook = func(io.Reader) bool { return true }
	t.Cleanup(func() { isInteractiveTerminalHook = prevTTY })

	// 3. Invalid --scope-files flags fail closed with exit 2 and write zero approvals.
	for _, badScope := range []string{"", " , ", "../escape.go", "/abs/path.go"} {
		var badOut, badErr bytes.Buffer
		code := Run(ctx, []string{
			"tasks", "approve",
			"--audit", auditID,
			"--task", paused.Task.ID,
			"--scope-files", badScope,
			"--reason", "invalid scope test",
			"--config", cfgPath,
			"--sessions-dir", sessDir,
		}, strings.NewReader("APPROVE\n"), &badOut, &badErr)
		if code != 2 {
			t.Fatalf("--scope-files %q expected exit 2, got %d stderr=%q", badScope, code, badErr.String())
		}
	}
	if _, statErr := os.Stat(filepath.Join(sessDir, "approvals")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("invalid --scope-files must not create approvals dir, statErr=%v", statErr)
	}

	// 4. Interactive TTY `crossverify tasks approve --scope-files "sibling.go"` displays both
	//    declared Affected Files and Expanded Scope Files, and binds ScopeFiles: ["app.go", "sibling.go"].
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{
		"tasks", "approve",
		"--audit", auditID,
		"--task", paused.Task.ID,
		"--scope-files", "sibling.go",
		"--reason", "operator approves expanded sibling edit",
		"--config", cfgPath,
		"--sessions-dir", sessDir,
	}, strings.NewReader("APPROVE\n"), &out, &errOut)
	if code != 0 {
		t.Fatalf("interactive tasks approve --scope-files failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	gotOut := out.String()
	for _, want := range []string{
		"Affected Files:        app.go",
		"Expanded Scope Files:  sibling.go",
		"Approved Scope Union:  app.go, sibling.go",
		"ScopeFiles:          app.go, sibling.go",
	} {
		if !strings.Contains(gotOut, want) {
			t.Fatalf("tasks approve --scope-files stdout missing %q:\n%s", want, gotOut)
		}
	}

	_, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		t.Fatalf("WorkspaceIdentity: %v", err)
	}
	affDigest := session.ComputeAffectedFilesDigest(paused.Task.AffectedFiles)
	rec, err := svc.ExecutionLeaseStore().FindValidTaskApproval(wsHash, auditID, paused.Task.ID, int(paused.Task.Revision), affDigest, time.Now().UTC())
	if err != nil || rec == nil {
		t.Fatalf("FindValidTaskApproval: rec=%+v err=%v", rec, err)
	}
	if !session.VerifyTaskApprovalDigest(*rec) {
		t.Fatalf("persisted expanded-scope TaskApprovalRecord failed digest verification: %+v", rec)
	}
	if !slices.Equal(rec.ScopeFiles, []string{"app.go", "sibling.go"}) {
		t.Fatalf("expected persisted ScopeFiles=[app.go sibling.go], got %v", rec.ScopeFiles)
	}

	// 5. Resuming now runs staged safe_pass AND STILL pauses in independent Step 8 patch-bound
	//    AWAITING_CONFIRMATION (scope_expansion_beyond_affected_files) before live promotion!
	resumed, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "resume",
		AuditID:          auditID,
		TaskID:           paused.Task.ID,
		ExpectedRevision: paused.Task.Revision,
		AttemptID:        planned.ActiveExecution.AttemptID,
	})
	if err != nil {
		t.Fatalf("resume after CLI --scope-files approval failed: %v", err)
	}
	if _, serr := os.Stat(markerFile); serr != nil {
		t.Fatalf("expected safe_pass probe marker after CLI --scope-files approval, statErr=%v", serr)
	}
	if !resumed.ConfirmationRequired || resumed.ActiveExecution == nil ||
		resumed.ActiveExecution.Status != types.TaskExecAwaitingConfirmation ||
		!slices.Contains(resumed.ActiveExecution.ConsequentialReasons, "scope_expansion_beyond_affected_files") {
		t.Fatalf("expected independent Step 8 AWAITING_CONFIRMATION (scope_expansion_beyond_affected_files), got %+v", resumed)
	}
	if liveSibling, _ := os.ReadFile(siblingPath); string(liveSibling) != origSibling {
		t.Fatalf("live sibling.go mutated before Step 8 confirmation: %q", string(liveSibling))
	}
}
