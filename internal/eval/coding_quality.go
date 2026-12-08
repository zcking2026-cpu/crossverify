package eval

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// RunCodingTaskQualityBenchmark exercises the real orchestrator + verify_tasks 3-milestone lifecycle
// (create -> real isolated file edit -> update(IMPLEMENTED) -> verify with materialized execution_safe
// `go test` command + independent cross-family re-review) on two isolated Go micro-tasks:
//  1. A minimal bugfix task expected to pass all 3 milestones cleanly and achieve VERIFIED.
//  2. An intentionally regressive/bloated negative control expected to fail verification and stay unverified.
func RunCodingTaskQualityBenchmark() (*CodingTaskQualityReport, error) {
	ctx := context.Background()
	start := time.Now()

	sessionsDir, err := os.MkdirTemp("", "cv-cq-sessions-*")
	if err != nil {
		return nil, fmt.Errorf("create temp sessions dir: %w", err)
	}
	defer os.RemoveAll(sessionsDir)

	store, err := session.NewStore(sessionsDir)
	if err != nil {
		return nil, fmt.Errorf("init session store: %w", err)
	}

	cfg := config.DefaultConfig()
	cfg.Autonomy.Mode = config.AutonomyModeAutonomous
	cfg.Autonomy.AllowWrites = true
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	cfg.Defaults.AllowSameFamily = false
	cfg.Models = []types.ModelConfig{
		{
			Alias:     "codex-gpt",
			Family:    "openai",
			Engine:    "magpie-api",
			Model:     "codex/gpt-5.4",
			APIFormat: "openai_chat",
		},
	}

	ws1, err := os.MkdirTemp("", "cv-cq-ws-pos-*")
	if err != nil {
		return nil, fmt.Errorf("create positive task workspace: %w", err)
	}
	defer os.RemoveAll(ws1)

	ws2, err := os.MkdirTemp("", "cv-cq-ws-neg-*")
	if err != nil {
		return nil, fmt.Errorf("create negative control workspace: %w", err)
	}
	defer os.RemoveAll(ws2)

	// Task 1 files: minimal pricing discount cap fix (1 passing, 2 failing -> 3 passing, 0 failing).
	origDiscount := `package pricing

// ApplyDiscount returns cents after applying percent discount [0..100].
func ApplyDiscount(cents int, percent int) int {
	if cents <= 0 || percent <= 0 {
		return cents
	}
	return cents - (cents*percent)/100
}
`
	patchedDiscount := `package pricing

// ApplyDiscount returns cents after applying percent discount [0..100].
func ApplyDiscount(cents int, percent int) int {
	if cents <= 0 || percent <= 0 {
		return cents
	}
	if percent >= 100 {
		return 0
	}
	return cents - (cents*percent)/100
}
`
	discountTest := `package pricing

import "testing"

func TestApplyDiscountNominal(t *testing.T) {
	if got := ApplyDiscount(1000, 20); got != 800 {
		t.Fatalf("got %d, want 800", got)
	}
}

func TestApplyDiscountCapsOver100(t *testing.T) {
	if got := ApplyDiscount(1000, 150); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
}

func TestApplyDiscountOver100NeverNegative(t *testing.T) {
	if got := ApplyDiscount(500, 200); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
}
`

	// Task 2 files: regressive & bloated fee computation patch (breaks TestComputeFeeNominal).
	origFee := `package pricing

// ComputeFee returns a 2% processing fee.
func ComputeFee(amount int) int {
	if amount <= 0 {
		return 0
	}
	return (amount * 2) / 100
}
`
	regressiveBloatedFee := `package pricing

// ComputeFee returns a 2% processing fee.
func ComputeFee(amount int) int {
	if amount <= 0 {
		return 0
	}
	// Regression: mis-scaled divisor plus unnecessary boilerplate bloat.
	temp := normalizeFeeInput(amount)
	if temp > 0 && temp < 50000 {
		return feeAuditHelper(temp)
	}
	return (amount * 2) / 100
}

func normalizeFeeInput(v int) int {
	if v < 0 {
		return 0
	}
	return v
}

func feeAuditHelper(v int) int {
	if v < 25 {
		return 0
	}
	_ = v
	return 0
}
`
	feeTest := `package pricing

import "testing"

func TestComputeFeeZero(t *testing.T) {
	if got := ComputeFee(0); got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
}

func TestComputeFeeNominal(t *testing.T) {
	if got := ComputeFee(1000); got != 20 {
		t.Fatalf("got %d, want 20", got)
	}
}

func TestComputeFeeRoundingMinimum(t *testing.T) {
	if got := ComputeFee(25); got != 1 {
		t.Fatalf("got %d, want 1", got)
	}
}
`

	if err := writeCodingTaskFiles(ws1, "example.com/cqfix1", "discount.go", origDiscount, "discount_test.go", discountTest); err != nil {
		return nil, err
	}
	if err := writeCodingTaskFiles(ws2, "example.com/cqneg2", "fee.go", origFee, "fee_test.go", feeTest); err != nil {
		return nil, err
	}

	trustedCmds := map[string]types.VerifyCommand{
		"go_test": {
			Cmd:            []string{"go", "test", "-count=1", "./..."},
			TimeoutSeconds: 45,
			ExecutionSafe:  true,
		},
	}
	for _, ws := range []string{ws1, ws2} {
		normWS, nerr := config.NormalizeWorkspacePath(ws)
		if nerr != nil {
			return nil, fmt.Errorf("normalize coding workspace %s: %w", ws, nerr)
		}
		if cfg.Projects == nil {
			cfg.Projects = map[string]config.ProjectConfig{}
		}
		cfg.Projects[normWS] = config.ProjectConfig{VerifyCommands: trustedCmds}
	}

	mockEng := &codingTaskMockEngine{}
	reg := engine.NewRegistry()
	reg.Register(mockEng)
	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))

	specs := []codingTaskSpec{
		{
			taskID:          "task_01_discount_cap",
			role:            "positive_minimal_fix",
			workspace:       ws1,
			targetFile:      "discount.go",
			origContent:     origDiscount,
			patchedContent:  patchedDiscount,
			targetMaxLines:  5,
			expectPass:      true,
			findingSummary:  "ApplyDiscount returns negative cents when percent > 100",
			fixTitle:        "Cap discount percentage at 100 in discount.go",
		},
		{
			taskID:          "task_02_regressive_bloat_control",
			role:            "negative_regressive_control",
			workspace:       ws2,
			targetFile:      "fee.go",
			origContent:     origFee,
			patchedContent:  regressiveBloatedFee,
			targetMaxLines:  4,
			expectPass:      false,
			findingSummary:  "ComputeFee rounds sub-50 amounts down to zero",
			fixTitle:        "Ensure minimum fee rounding in fee.go",
		},
	}

	report := &CodingTaskQualityReport{
		EvaluationMode:          "isolated_real_task_lifecycle",
		GeneratedAt:             time.Now().UTC(),
		ScriptedReviewerOffline: true,
		DisclosureNote:          "Offline coding-task benchmark uses a scripted local reviewer inspecting live workspace files with zero fabricated command results; Proof 1 snapshot delta, Proof 2 isolated materialized go_test execution, and Proof 3 orchestrator verification run genuinely.",
		Tasks:                   make([]CodingTaskCaseResult, 0, len(specs)),
	}

	var (
		posMilestonesDone  int
		posTotal           int
		posMinSum          float64
		verifiedRegressed  int
	)
	for _, spec := range specs {
		res, rerr := runSingleCodingQualityTask(ctx, svc, mockEng, spec)
		if rerr != nil {
			return nil, fmt.Errorf("coding task %s: %w", spec.taskID, rerr)
		}
		report.Tasks = append(report.Tasks, res)
		report.TestPassDelta += res.TestPassDelta
		if res.Verified {
			report.TasksVerified++
			if res.Regressed {
				verifiedRegressed++
			}
		}
		if spec.role == "positive_minimal_fix" {
			posTotal++
			posMilestonesDone += res.MilestonesCompleted
			posMinSum += res.PatchMinimalityScore
		} else {
			report.NegativeControlCaught = res.RejectedAsExpected &&
				!res.Verified &&
				res.FinalTaskStatus != string(types.TaskVerified) &&
				res.MaterializedCommandExecuted &&
				res.MaterializedCommandExitCode != 0 &&
				res.TestsStatus != "passed"
		}
	}

	report.TasksEvaluated = len(report.Tasks)
	report.PositiveTasksTotal = posTotal
	if posTotal > 0 {
		report.MilestoneCompletenessRate = float64(posMilestonesDone) / float64(posTotal*3)
		report.PatchMinimalityScore = posMinSum / float64(posTotal)
	}
	if report.TasksVerified > 0 {
		report.PostFixRegressionRate = float64(verifiedRegressed) / float64(report.TasksVerified)
	}
	report.TotalLatencyMs = time.Since(start).Milliseconds()
	return report, nil
}

type codingTaskSpec struct {
	taskID         string
	role           string
	workspace      string
	targetFile     string
	origContent    string
	patchedContent string
	targetMaxLines int
	expectPass     bool
	findingSummary string
	fixTitle       string
}

func writeCodingTaskFiles(ws, modName, srcFile, srcBody, testFile, testBody string) error {
	files := map[string]string{
		"go.mod": fmt.Sprintf("module %s\n\ngo 1.22\n", modName),
		srcFile:  srcBody,
		testFile: testBody,
	}
	for rel, body := range files {
		if err := os.WriteFile(filepath.Join(ws, filepath.FromSlash(rel)), []byte(body), 0o600); err != nil {
			return fmt.Errorf("write %s in %s: %w", rel, ws, err)
		}
	}
	return nil
}

func runSingleCodingQualityTask(
	ctx context.Context,
	svc *orchestrator.Service,
	mockEng *codingTaskMockEngine,
	spec codingTaskSpec,
) (CodingTaskCaseResult, error) {
	beforePass, beforeFail, beforePassSet, err := runGoTestJSONCounts(ctx, spec.workspace)
	if err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("baseline go test: %w", err)
	}

	mockEng.Configure(spec.workspace, spec.targetFile, spec.findingSummary, spec.fixTitle, "", false)
	waitSecs := 10
	initAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: spec.workspace,
		Objective:     "Audit " + spec.targetFile + " before task fix",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{spec.targetFile},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   &waitSecs,
	}, "", nil)
	if err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("StartAudit initial: %w", err)
	}
	auditID := initAudit.AuditID

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accept bounded fix for " + spec.targetFile,
	})
	if err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("Decide(ACCEPT): %w", err)
	}

	createdResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            spec.fixTitle,
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{spec.targetFile},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go_test"},
	})
	if err != nil || createdResp.Task == nil {
		return CodingTaskCaseResult{}, fmt.Errorf("Tasks(create): resp=%+v err=%w", createdResp, err)
	}
	task := *createdResp.Task

	// Apply patch on isolated temp workspace.
	if err := os.WriteFile(filepath.Join(spec.workspace, filepath.FromSlash(spec.targetFile)), []byte(spec.patchedContent), 0o600); err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("write patched %s: %w", spec.targetFile, err)
	}
	changedLines := countLineDiffCount(spec.origContent, spec.patchedContent)
	minimality := 1.0
	if changedLines > spec.targetMaxLines && changedLines > 0 {
		minimality = float64(spec.targetMaxLines) / float64(changedLines)
	}

	afterPass, afterFail, afterPassSet, err := runGoTestJSONCounts(ctx, spec.workspace)
	if err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("post-patch go test: %w", err)
	}
	regressed := false
	for testName := range beforePassSet {
		if !afterPassSet[testName] {
			regressed = true
			break
		}
	}

	implResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: task.Revision,
		Status:           types.TaskImplemented,
		Reason:           "applied isolated workspace patch",
	})
	if err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("Tasks(update IMPLEMENTED): %w", err)
	}

	planText := ""
	if implResp.WorkflowCoordination != nil {
		if g, ok := implResp.WorkflowCoordination.PerTaskGuidance[task.ID]; ok {
			planText = g.ReReviewPlanText
		}
	}
	if planText == "" {
		planText = fmt.Sprintf("%s (F-001): %s", task.ID, spec.fixTitle)
	}

	mockEng.Configure(spec.workspace, spec.targetFile, spec.findingSummary, spec.fixTitle, task.ID, true)
	rrResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: spec.workspace,
		Objective:     "Independent cross-family re-review for " + task.ID,
		PlanText:      planText,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{spec.targetFile},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   &waitSecs,
	}, "", nil)
	if err != nil {
		return CodingTaskCaseResult{}, fmt.Errorf("StartAudit re-review: %w", err)
	}

	verResp, verErr := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          auditID,
		TaskID:           task.ID,
		ExpectedRevision: implResp.Task.Revision,
		ReReviewAuditID:  rrResp.AuditID,
	})

	getResp, gerr := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: auditID,
		TaskID:  task.ID,
	})
	if gerr != nil || getResp.Task == nil {
		return CodingTaskCaseResult{}, fmt.Errorf("Tasks(get post-verify): %w", gerr)
	}
	finalTask := *getResp.Task
	if verErr == nil && verResp != nil && verResp.Task != nil {
		finalTask = *verResp.Task
	}

	codeModified := finalTask.Milestones != nil && finalTask.Milestones.CodeModified
	testsPassed := finalTask.Milestones != nil && finalTask.Milestones.TestsPassed
	reviewPassed := finalTask.Milestones != nil && finalTask.Milestones.IndependentReviewPassed
	testsStatus := "not_run"
	if finalTask.Milestones != nil && strings.TrimSpace(finalTask.Milestones.TestsStatus) != "" {
		testsStatus = strings.TrimSpace(finalTask.Milestones.TestsStatus)
	}
	completedCount := 0
	for _, b := range []bool{codeModified, testsPassed, reviewPassed} {
		if b {
			completedCount++
		}
	}

	var (
		proofKinds  []string
		matExecuted bool
		matExitCode int
	)
	for _, p := range finalTask.VerificationProofs {
		if p.Kind != "" {
			proofKinds = append(proofKinds, p.Kind)
		}
		if p.Kind == "materialized_command" && p.CommandID == "go_test" && p.ServerObserved && p.ExitCode != nil {
			matExecuted = true
			matExitCode = *p.ExitCode
		}
	}
	if !matExecuted && verErr != nil {
		if m := proof2MaterializedGoTestFailRegexp.FindStringSubmatch(verErr.Error()); len(m) == 2 {
			if parsedCode, perr := strconv.Atoi(m[1]); perr == nil && parsedCode != 0 {
				matExecuted = true
				matExitCode = parsedCode
			}
		}
	}

	out := CodingTaskCaseResult{
		TaskID:                      spec.taskID,
		OrchestratorTaskID:          finalTask.ID,
		Role:                        spec.role,
		FinalTaskStatus:             string(finalTask.Status),
		Verified:                    finalTask.Status == types.TaskVerified,
		RejectedAsExpected:          !spec.expectPass && verErr != nil && finalTask.Status != types.TaskVerified && matExecuted && matExitCode != 0 && testsStatus != "passed" && !testsPassed,
		MilestonesCompleted:         completedCount,
		MilestonesTotal:             3,
		CodeModified:                codeModified,
		TestsPassed:                 testsPassed,
		IndependentReviewPassed:     reviewPassed,
		TestsBeforePassed:           beforePass,
		TestsBeforeFailed:           beforeFail,
		TestsAfterPassed:            afterPass,
		TestsAfterFailed:            afterFail,
		TestPassDelta:               afterPass - beforePass,
		ChangedLines:                changedLines,
		TargetMaxLines:              spec.targetMaxLines,
		PatchMinimalityScore:        minimality,
		Regressed:                   regressed,
		TestsStatus:                 testsStatus,
		MaterializedCommandExecuted: matExecuted,
		MaterializedCommandExitCode: matExitCode,
		ProofKindsObserved:          proofKinds,
	}
	if verErr != nil {
		out.VerifyError = verErr.Error()
	}
	return out, nil
}

var proof2MaterializedGoTestFailRegexp = regexp.MustCompile(`materialized verify command "go_test" failed \(status=executed, exit_code=(-?\d+)\)`)

func runGoTestJSONCounts(ctx context.Context, wsDir string) (passed int, failed int, passedNames map[string]bool, err error) {
	tctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()

	cmd := exec.CommandContext(tctx, "go", "test", "-count=1", "-json", "./...")
	cmd.Dir = wsDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	runErr := cmd.Run()
	passedNames = make(map[string]bool)
	failedNames := make(map[string]bool)

	type testEvent struct {
		Action string `json:"Action"`
		Test   string `json:"Test"`
	}
	scanner := bufio.NewScanner(&stdout)
	eventsSeen := 0
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var ev testEvent
		if jerr := json.Unmarshal([]byte(line), &ev); jerr != nil {
			continue
		}
		eventsSeen++
		if ev.Test == "" {
			continue
		}
		switch ev.Action {
		case "pass":
			passedNames[ev.Test] = true
		case "fail":
			failedNames[ev.Test] = true
		}
	}
	if eventsSeen == 0 && runErr != nil {
		return 0, 0, nil, fmt.Errorf("go test -json failed cleanly check (%v): %s", runErr, strings.TrimSpace(stderr.String()))
	}
	for name := range failedNames {
		delete(passedNames, name)
	}
	return len(passedNames), len(failedNames), passedNames, nil
}

func countLineDiffCount(orig, updated string) int {
	a := strings.Split(strings.ReplaceAll(strings.TrimRight(orig, "\n"), "\r\n", "\n"), "\n")
	b := strings.Split(strings.ReplaceAll(strings.TrimRight(updated, "\n"), "\r\n", "\n"), "\n")

	m, n := len(a), len(b)
	dp := make([][]int, m+1)
	for i := range dp {
		dp[i] = make([]int, n+1)
	}
	for i := m - 1; i >= 0; i-- {
		for j := n - 1; j >= 0; j-- {
			if a[i] == b[j] {
				dp[i][j] = dp[i+1][j+1] + 1
			} else if dp[i+1][j] >= dp[i][j+1] {
				dp[i][j] = dp[i+1][j]
			} else {
				dp[i][j] = dp[i][j+1]
			}
		}
	}
	lcs := dp[0][0]
	return (m - lcs) + (n - lcs)
}

type codingTaskMockEngine struct {
	mu       sync.Mutex
	ws       string
	file     string
	summary  string
	title    string
	taskID   string
	reReview bool
}

func (m *codingTaskMockEngine) Configure(ws, file, summary, title, taskID string, reReview bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ws = ws
	m.file = file
	m.summary = summary
	m.title = title
	m.taskID = taskID
	m.reReview = reReview
}

func (m *codingTaskMockEngine) Kind() string { return "magpie-api" }

func (m *codingTaskMockEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true, AvailableModels: []string{"codex/gpt-5.4"}}
}

var codingTaskIDRegexp = regexp.MustCompile(`\b(tsk_[0-9a-zA-Z_-]+|TASK-[0-9a-zA-Z_-]+)\b`)

func (m *codingTaskMockEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	m.mu.Lock()
	ws, file, summary, title, taskID, reReview := m.ws, m.file, m.summary, m.title, m.taskID, m.reReview
	m.mu.Unlock()

	raw, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(file)))
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	srcText := string(raw)
	lines := strings.Count(srcText, "\n") + 1
	ev := []types.FileEvidence{{
		Path:          file,
		StartLine:     1,
		EndLine:       lines,
		Source:        "read_file",
		ContentSHA256: types.SHA256Hex(raw),
	}}
	// Also inspect sibling *_test.go file when present so live workspace evidence covers tests without fabricating command runs.
	if strings.HasSuffix(file, ".go") && !strings.HasSuffix(file, "_test.go") {
		testRel := strings.TrimSuffix(file, ".go") + "_test.go"
		if testRaw, terr := os.ReadFile(filepath.Join(ws, filepath.FromSlash(testRel))); terr == nil {
			testLines := strings.Count(string(testRaw), "\n") + 1
			ev = append(ev, types.FileEvidence{
				Path:          testRel,
				StartLine:     1,
				EndLine:       testLines,
				Source:        "read_file",
				ContentSHA256: types.SHA256Hex(testRaw),
			})
		}
	}

	// Never fabricate ExecutedCommandResult in the offline scripted reviewer; real go_test runs in Proof 2.
	var res *types.RoundResult
	if !reReview {
		res = &types.RoundResult{
			Verdict:            types.VerdictFail,
			Summary:            summary,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "boundary behavior verified", SourceRef: file + ":1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: summary, Status: "MISSING", Evidence: fmt.Sprintf("%s:1-%d", file, lines)}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{{
				ID:       "F-001",
				Stage:    2,
				Severity: types.SeverityHigh,
				Location: file + ":1",
				Summary:  summary,
				Evidence: summary,
				Status:   types.StatusOpen,
			}},
		}
	} else {
		if taskID == "" {
			if match := codingTaskIDRegexp.FindStringSubmatch(req.UserPrompt); len(match) >= 2 {
				taskID = match[1]
			}
		}
		reqText := "F-001: " + title + " — " + summary
		if taskID != "" {
			reqText = fmt.Sprintf("%s (F-001): %s — %s", taskID, title, summary)
		}
		if inspectCodingTaskLiveFixSatisfied(file, srcText) {
			res = &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            "Offline scripted cross-family re-review verified live workspace patch in " + file,
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "boundary behavior verified from live workspace inspection", SourceRef: file + ":1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: fmt.Sprintf("%s:1-%d", file, lines)}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
		} else {
			res = &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Offline scripted cross-family re-review detected unresolved/regressive logic in " + file,
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "boundary behavior verified from live workspace inspection", SourceRef: file + ":1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "MISSING", Evidence: fmt.Sprintf("%s:1-%d", file, lines)}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: file + ":1",
					Summary:  "Patched " + file + " introduces regressive/bloated logic instead of minimal boundary fix",
					Evidence: fmt.Sprintf("%s:1-%d", file, lines),
					Status:   types.StatusOpen,
				}},
			}
		}
	}

	rawJSON, err := json.Marshal(res)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var cited []string
	if req.Validator != nil {
		vr := req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(rawJSON),
			Evidence:         ev,
			ExecutedCmds:     nil,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("mock coding quality validator rejected turn: %s", vr.RetryPrompt)
		}
		cited = vr.CitedWorkspacePaths
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(rawJSON),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		CitedWorkspacePaths:   cited,
		ExecutedCmds:          nil,
	}, nil
}

// inspectCodingTaskLiveFixSatisfied grounds the offline scripted reviewer's PASS/FAIL verdict strictly
// in the inspected live workspace source file without attributing Proof 2's test execution to re-review.
func inspectCodingTaskLiveFixSatisfied(file, src string) bool {
	switch filepath.Base(file) {
	case "discount.go":
		return strings.Contains(src, "percent >= 100") && strings.Contains(src, "return 0")
	case "fee.go":
		if strings.Contains(src, "feeAuditHelper") || strings.Contains(src, "normalizeFeeInput") {
			return false
		}
		return strings.Contains(src, "ComputeFee") && !strings.Contains(src, "return 0\n}")
	default:
		return false
	}
}
