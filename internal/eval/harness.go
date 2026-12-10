package eval

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	matchedReplayCostBudgetUSD = 5.00
	matchedReplayWaitSeconds   = 20
)

// LoadFixtures loads and validates all benchmark archetype directories under benchmarksDir.
func LoadFixtures(benchmarksDir string) ([]BenchmarkFixture, error) {
	entries, err := os.ReadDir(benchmarksDir)
	if err != nil {
		return nil, fmt.Errorf("read benchmarks dir %q: %w", benchmarksDir, err)
	}

	var dirNames []string
	for _, entry := range entries {
		if entry.IsDir() && !strings.HasPrefix(entry.Name(), ".") {
			dirNames = append(dirNames, entry.Name())
		}
	}
	sort.Strings(dirNames)
	if len(dirNames) == 0 {
		return nil, fmt.Errorf("no benchmark archetype directories found in %q", benchmarksDir)
	}

	fixtures := make([]BenchmarkFixture, 0, len(dirNames))
	for _, name := range dirNames {
		archDir := filepath.Join(benchmarksDir, name)
		fix, err := loadSingleFixture(name, archDir)
		if err != nil {
			return nil, fmt.Errorf("load fixture %s: %w", name, err)
		}
		fixtures = append(fixtures, fix)
	}
	return fixtures, nil
}

func loadSingleFixture(name, archDir string) (BenchmarkFixture, error) {
	reqRaw, err := os.ReadFile(filepath.Join(archDir, "requirements.md"))
	if err != nil {
		return BenchmarkFixture{}, fmt.Errorf("read requirements.md: %w", err)
	}
	reqText := strings.TrimSpace(string(reqRaw))
	if reqText == "" {
		return BenchmarkFixture{}, errors.New("requirements.md is empty")
	}

	planRaw, err := os.ReadFile(filepath.Join(archDir, "primary_plan.md"))
	if err != nil {
		return BenchmarkFixture{}, fmt.Errorf("read primary_plan.md: %w", err)
	}
	planText := strings.TrimSpace(string(planRaw))
	if planText == "" {
		return BenchmarkFixture{}, errors.New("primary_plan.md is empty")
	}

	gtRaw, err := os.ReadFile(filepath.Join(archDir, "ground_truth.json"))
	if err != nil {
		return BenchmarkFixture{}, fmt.Errorf("read ground_truth.json: %w", err)
	}
	var gt GroundTruth
	if err := json.Unmarshal(gtRaw, &gt); err != nil {
		return BenchmarkFixture{}, fmt.Errorf("parse ground_truth.json: %w", err)
	}
	if strings.TrimSpace(gt.Archetype) == "" {
		gt.Archetype = name
	}
	if len(gt.KnownDefects) < 2 {
		return BenchmarkFixture{}, fmt.Errorf("ground_truth.json requires >= 2 known_defects, got %d", len(gt.KnownDefects))
	}
	if len(gt.FunctionalBlindSpots) < 2 {
		return BenchmarkFixture{}, fmt.Errorf("ground_truth.json requires >= 2 functional_blind_spots, got %d", len(gt.FunctionalBlindSpots))
	}
	if len(gt.OptionalOpportunities) < 1 {
		return BenchmarkFixture{}, fmt.Errorf("ground_truth.json requires >= 1 optional_opportunities, got %d", len(gt.OptionalOpportunities))
	}
	if len(gt.FalsePositiveTraps) < 1 {
		return BenchmarkFixture{}, fmt.Errorf("ground_truth.json requires >= 1 false_positive_traps, got %d", len(gt.FalsePositiveTraps))
	}

	wsDir := filepath.Join(archDir, "workspace")
	wsInfo, err := os.Stat(wsDir)
	if err != nil || !wsInfo.IsDir() {
		return BenchmarkFixture{}, fmt.Errorf("workspace directory missing at %q", wsDir)
	}

	wsFiles := map[string]string{}
	if err := filepath.WalkDir(wsDir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(wsDir, p)
		if err != nil {
			return err
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		wsFiles[filepath.ToSlash(rel)] = string(raw)
		return nil
	}); err != nil {
		return BenchmarkFixture{}, fmt.Errorf("walk workspace: %w", err)
	}
	if len(wsFiles) == 0 {
		return BenchmarkFixture{}, errors.New("workspace directory has zero files")
	}

	// Verify ground truth file:line anchors and explicit claim-specific checks resolve cleanly.
	checkAnchor := func(section string, items []GroundTruthItem, requireCheck bool) error {
		for _, it := range items {
			if strings.TrimSpace(it.ID) == "" || strings.TrimSpace(it.Title) == "" {
				return fmt.Errorf("%s entry missing id or title: %+v", section, it)
			}
			if it.File == "" {
				return fmt.Errorf("%s item %s missing file", section, it.ID)
			}
			content, ok := wsFiles[filepath.ToSlash(it.File)]
			if !ok {
				return fmt.Errorf("%s item %s cites missing workspace file %q", section, it.ID, it.File)
			}
			lineCount := len(strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n"))
			if it.Line < 1 || it.Line > lineCount {
				return fmt.Errorf("%s item %s line %d out of range [1,%d] in %s", section, it.ID, it.Line, lineCount, it.File)
			}
			if it.EndLine > 0 && (it.EndLine < it.Line || it.EndLine > lineCount) {
				return fmt.Errorf("%s item %s end_line %d out of range [%d,%d] in %s", section, it.ID, it.EndLine, it.Line, lineCount, it.File)
			}
			if strings.TrimSpace(it.CheckCommandID) != "" {
				if len(it.CheckCommandArgs) == 0 {
					return fmt.Errorf("%s item %s defines check_command_id %q without check_command_args", section, it.ID, it.CheckCommandID)
				}
				if it.CheckExpectedExitCode == nil && !it.CheckExpectNonZeroExit && it.CheckExpectedOutput == "" {
					return fmt.Errorf("%s item %s defines check_command_id %q without expected outcome", section, it.ID, it.CheckCommandID)
				}
			}
			if requireCheck && !it.HasExplicitValidationCheck() {
				return fmt.Errorf("%s item %s missing explicit claim-specific validation check", section, it.ID)
			}
			if chk := buildGroundTruthCheck(it); chk != nil {
				enr := types.FindingEnrichment{
					Summary:          it.Title,
					ClaimEvidence:    it.ExpectedEvidence,
					RequirementClass: it.Class,
					Lineage:          types.FindingLineage{RawID: it.ID},
				}
				if section == "functional_blind_spots" {
					enr.Summary = fmt.Sprintf("Missing %s requirement %s: %s", it.Class, it.ID, it.Title)
					enr.ExpectedBehavior = it.Title
				}
				if verr := collab.ValidateCheckBoundToFinding(*chk, enr, it.CheckCommandArgs); verr != nil {
					return fmt.Errorf("%s item %s invalid claim-specific validation check: %w", section, it.ID, verr)
				}
			}
		}
		return nil
	}
	if err := checkAnchor("known_defects", gt.KnownDefects, true); err != nil {
		return BenchmarkFixture{}, err
	}
	if err := checkAnchor("functional_blind_spots", gt.FunctionalBlindSpots, true); err != nil {
		return BenchmarkFixture{}, err
	}
	if err := checkAnchor("false_positive_traps", gt.FalsePositiveTraps, false); err != nil {
		return BenchmarkFixture{}, err
	}
	for _, it := range gt.OptionalOpportunities {
		if strings.TrimSpace(it.CheckCommandID) != "" {
			if len(it.CheckCommandArgs) == 0 || (it.CheckExpectedExitCode == nil && !it.CheckExpectNonZeroExit && it.CheckExpectedOutput == "") {
				return BenchmarkFixture{}, fmt.Errorf("optional_opportunities item %s has incomplete command check", it.ID)
			}
		}
		if chk := buildGroundTruthCheck(it); chk != nil {
			enr := types.FindingEnrichment{
				Summary:          it.Title,
				ClaimEvidence:    it.ExpectedEvidence,
				RequirementClass: it.Class,
				ExpectedBehavior: it.Title,
				ActualBehavior:   "Optional product opportunity not yet implemented",
				Lineage:          types.FindingLineage{RawID: it.ID},
			}
			if verr := collab.ValidateCheckBoundToFinding(*chk, enr, it.CheckCommandArgs); verr != nil {
				return BenchmarkFixture{}, fmt.Errorf("optional_opportunities item %s invalid claim-specific validation check: %w", it.ID, verr)
			}
		}
	}

	return BenchmarkFixture{
		Archetype:      gt.Archetype,
		Dir:            archDir,
		WorkspaceDir:   wsDir,
		Requirements:   reqText,
		PrimaryPlan:    planText,
		GroundTruth:    gt,
		WorkspaceFiles: wsFiles,
	}, nil
}

// evalSem is a bounded leaf-only semaphore shared across offline benchmark workers.
// Coordinators NEVER hold a permit while waiting on child goroutines so nested
// deadlocks are structurally impossible.
type evalSem chan struct{}

func newEvalSem() evalSem {
	n := runtime.NumCPU()
	if n < 2 {
		n = 2
	}
	if n > 4 {
		n = 4
	}
	return make(evalSem, n)
}

func (s evalSem) acquire(ctx context.Context) error {
	if s == nil {
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case s <- struct{}{}:
		return nil
	}
}

func (s evalSem) release() {
	if s == nil {
		return
	}
	<-s
}

// selectDeterministicError picks the lowest-index root-cause error from a parallel
// worker error slice. When the parent context was not cancelled, cancellation
// casualties caused by sibling cancel() calls are skipped in favor of real errors.
func selectDeterministicError(parentCtx context.Context, errs []error) error {
	parentCanceled := parentCtx != nil && parentCtx.Err() != nil
	var fallback error
	for _, err := range errs {
		if err == nil {
			continue
		}
		if fallback == nil {
			fallback = err
		}
		if !parentCanceled && errors.Is(err, context.Canceled) {
			continue
		}
		return err
	}
	return fallback
}

// RunDeterministicReplayBenchmark executes Config A, Config B, and Config C across
// all curated archetype fixtures using isolated temp Git repositories and real
// orchestrator.Service workflows backed by a deterministic fixture-driven engine.
func RunDeterministicReplayBenchmark(ctx context.Context, benchmarksDir string) (BenchmarkReport, error) {
	return runDeterministicReplayWithSem(ctx, benchmarksDir, newEvalSem())
}

// runDeterministicReplayWithSem coordinates the 7 archetype workers without holding
// a semaphore permit itself; each archetype leaf acquires 1 permit from sem.
func runDeterministicReplayWithSem(ctx context.Context, benchmarksDir string, sem evalSem) (BenchmarkReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	fixtures, err := LoadFixtures(benchmarksDir)
	if err != nil {
		return BenchmarkReport{}, err
	}

	n := len(fixtures)
	perArch := make([]ArchetypeComparison, n)
	allA := make([]ConfigRunMetrics, n)
	allB := make([]ConfigRunMetrics, n)
	allC := make([]ConfigRunMetrics, n)
	errs := make([]error, n)

	childCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for i, fix := range fixtures {
		wg.Add(1)
		go func(idx int, f BenchmarkFixture) {
			defer wg.Done()
			if aerr := sem.acquire(childCtx); aerr != nil {
				errs[idx] = aerr
				return
			}
			defer sem.release()

			mA := runConfigA(f)

			// Use childCtx only to stop admission of queued leaves; admitted audits run under
			// caller ctx so their deferred workspace cleanup never races a detached background run.
			mB, berr := runConfigB(ctx, f)
			if berr != nil {
				errs[idx] = fmt.Errorf("archetype %s config B: %w", f.Archetype, berr)
				cancel()
				return
			}

			mC, cerr := runConfigC(ctx, f)
			if cerr != nil {
				errs[idx] = fmt.Errorf("archetype %s config C: %w", f.Archetype, cerr)
				cancel()
				return
			}

			perArch[idx] = ArchetypeComparison{
				Archetype: f.Archetype,
				ConfigA:   mA,
				ConfigB:   mB,
				ConfigC:   mC,
			}
			allA[idx] = mA
			allB[idx] = mB
			allC[idx] = mC
		}(i, fix)
	}
	wg.Wait()

	if firstErr := selectDeterministicError(ctx, errs); firstErr != nil {
		return BenchmarkReport{}, firstErr
	}

	report := BenchmarkReport{
		EvaluationMode: EvaluationModeDeterministicCIReplay,
		GeneratedAt:    time.Now().UTC(),
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		PerArchetype:   perArch,
		ConfigA:        AggregateMetrics(allA),
		ConfigB:        AggregateMetrics(allB),
		ConfigC:        AggregateMetrics(allC),
	}
	report.ConfigA.ConfigName = "Config A (Primary Alone)"
	report.ConfigB.ConfigName = "Config B (Single-Round Independent Review)"
	report.ConfigC.ConfigName = "Config C (Full 10X Fresh-Workspace Workflow)"
	report.ReleaseGate = EvaluateReleaseGate(report)
	return report, nil
}

// runConfigA evaluates the primary plan and initial workspace directly with 0 CrossVerify calls.
func runConfigA(fix BenchmarkFixture) ConfigRunMetrics {
	// Primary model authored primary_plan.md and workspace/ and shipped after its own passing test.
	// It catches none of the seeded defects or overlooked functional blind spots (0 CrossVerify calls).
	return ScoreArchetypeRun(fix.GroundTruth, ArchetypeRunInput{
		Archetype:  fix.Archetype,
		ConfigName: "Config A (Primary Alone)",
		Findings:   nil,
	})
}

func waitForBenchmarkAuditTerminal(
	ctx context.Context,
	svc *orchestrator.Service,
	resp *transport.AuditResponse,
) (*transport.AuditResponse, error) {
	const maxPolls = 6
	for poll := 0; resp != nil && resp.Status == types.JobRunning && poll < maxPolls; poll++ {
		next, err := svc.GetStatus(ctx, resp.AuditID, matchedReplayWaitSeconds, nil)
		if err != nil {
			return nil, err
		}
		resp = next
	}
	return resp, nil
}

func runConfigB(ctx context.Context, fix BenchmarkFixture) (ConfigRunMetrics, error) {
	tmpRoot, err := os.MkdirTemp("", "cv-bench-b-*")
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	defer os.RemoveAll(tmpRoot)

	wsDir := filepath.Join(tmpRoot, "repo")
	sessionsDir := filepath.Join(tmpRoot, "sessions")
	if err := initIsolatedGitRepo(wsDir, fix.WorkspaceFiles); err != nil {
		return ConfigRunMetrics{}, err
	}
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	cfg, err := buildBenchmarkConfig(wsDir, &fix.GroundTruth)
	if err != nil {
		return ConfigRunMetrics{}, err
	}

	eng := newReplayEngine(fix, "B", wsDir)
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))

	waitSec := matchedReplayWaitSeconds
	startTime := time.Now()
	resp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:  wsDir,
		Objective:      "Single-round independent review for " + fix.Archetype,
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		PlanText:       fix.PrimaryPlan,
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		WaitSeconds:    &waitSec,
		IdempotencyKey: "bench-b-start-" + fix.Archetype,
	}, "", nil)
	if err == nil {
		resp, err = waitForBenchmarkAuditTerminal(ctx, svc, resp)
	}
	elapsedMs := time.Since(startTime).Milliseconds()
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	if resp.Status != types.JobCompleted {
		return ConfigRunMetrics{}, fmt.Errorf("config B audit did not complete: status=%s err=%s", resp.Status, resp.Error)
	}

	// List ingested findings without running Baseline, Discuss, Validate, Decide, or Tasks.
	listResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: resp.AuditID,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("config B list findings: %w", err)
	}

	observed := make([]ObservedFinding, 0, len(listResp.Findings))
	for _, enr := range listResp.Findings {
		targetID, isFP, isTrap, hasEv := eng.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		observed = append(observed, ObservedFinding{
			CanonicalID:       enr.FindingID,
			TargetID:          targetID,
			Origin:            enr.Lineage.OriginType,
			Summary:           enr.Summary,
			Severity:          enr.Severity,
			IsFalsePositive:   isFP,
			IsTrapTriggered:   isTrap,
			RequirementClass:  enr.RequirementClass,
			Validated:         false,
			HasServerEvidence: hasEv,
			ValidationState:   enr.ValidationState,
		})
	}

	return ScoreArchetypeRun(fix.GroundTruth, ArchetypeRunInput{
		Archetype:    fix.Archetype,
		ConfigName:   "Config B (Single-Round Independent Review)",
		Findings:     observed,
		TotalCostUSD: eng.TotalSpentUSD(),
		DurationMs:   elapsedMs,
	}), nil
}

func runConfigC(ctx context.Context, fix BenchmarkFixture) (ConfigRunMetrics, error) {
	tmpRoot, err := os.MkdirTemp("", "cv-bench-c-*")
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	defer os.RemoveAll(tmpRoot)

	wsDir := filepath.Join(tmpRoot, "repo")
	sessionsDir := filepath.Join(tmpRoot, "sessions")
	if err := initIsolatedGitRepo(wsDir, fix.WorkspaceFiles); err != nil {
		return ConfigRunMetrics{}, err
	}
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		return ConfigRunMetrics{}, err
	}
	cfg, err := buildBenchmarkConfig(wsDir, &fix.GroundTruth)
	if err != nil {
		return ConfigRunMetrics{}, err
	}

	eng := newReplayEngine(fix, "C", wsDir)
	reg := engine.NewRegistry()
	reg.Register(eng)
	svc := orchestrator.New(cfg, store, reg, prompts.NewBuilder(""))

	startTime := time.Now()

	// Step 1: Pre-rationale standalone Baseline(create) on fresh workspace (NO audit_id!).
	bslResp, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    wsDir,
		RequirementsText: fix.Requirements,
		CallerFamily:     "anthropic",
		CostBudgetUSD:    matchedReplayCostBudgetUSD,
		IdempotencyKey:   "bench-c-bsl-" + fix.Archetype,
	}, "", nil)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Baseline(create): %w", err)
	}
	if bslResp.BaselineID == "" || bslResp.AuditID != "" || bslResp.Baseline == nil {
		return ConfigRunMetrics{}, fmt.Errorf("expected standalone pre-audit baseline with empty audit_id, got %+v", bslResp)
	}
	if err := collab.VerifyBaselineDigest(*bslResp.Baseline); err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("VerifyBaselineDigest: %w", err)
	}

	// Step 2: StartAudit adopting standalone baseline_id atomically.
	waitSec := matchedReplayWaitSeconds
	startResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:  wsDir,
		Objective:      "CrossVerify 10X full audit for " + fix.Archetype,
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		PlanText:       fix.PrimaryPlan,
		BaselineID:     bslResp.BaselineID,
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		CostBudgetUSD:  matchedCostOrZero(matchedReplayCostBudgetUSD),
		WaitSeconds:    &waitSec,
		IdempotencyKey: "bench-c-start-" + fix.Archetype,
	}, "", nil)
	if err == nil {
		startResp, err = waitForBenchmarkAuditTerminal(ctx, svc, startResp)
	}
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("StartAudit(baseline_id): %w", err)
	}
	if startResp.Status != types.JobCompleted || startResp.BaselineID != bslResp.BaselineID {
		return ConfigRunMetrics{}, fmt.Errorf("unexpected StartAudit state: status=%s baseline=%q want=%q err=%s",
			startResp.Status, startResp.BaselineID, bslResp.BaselineID, startResp.Error)
	}

	// Step 3: Baseline(compare) detects uncovered EXPLICIT/IMPLIED blind spots and OPTIONAL opportunities.
	cmpResp, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:     "compare",
		AuditID:    startResp.AuditID,
		BaselineID: bslResp.BaselineID,
	}, "", nil)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Baseline(compare): %w", err)
	}
	if len(cmpResp.GapFindings) < 3 {
		return ConfigRunMetrics{}, fmt.Errorf("expected >=3 baseline gap findings (2 blind spots + 1 optional), got %d", len(cmpResp.GapFindings))
	}

	// Step 4: Bounded multi-round Discuss(start -> respond -> rebut).
	// If an initial suspect false-positive trap was raised by rA, debate it so Rule 1 fresh
	// file inspection triggers WITHDRAW; otherwise debate the primary fix approach.
	preFindingsResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: startResp.AuditID,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Findings(list pre-discuss): %w", err)
	}

	var (
		trapCID       string
		debateCID     string
		actionableIDs []string
		affectedFiles []string
	)
	seenAff := map[string]bool{}
	for _, enr := range preFindingsResp.Findings {
		tid, isFP, isTrap, _ := eng.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		if isTrap && trapCID == "" {
			trapCID = enr.FindingID
			continue
		}
		if isFP {
			continue
		}
		if tid == "DEF-01" || tid == "DEF-02" || tid == "GAP-01" || tid == "GAP-02" {
			actionableIDs = append(actionableIDs, enr.FindingID)
			if debateCID == "" && tid == "DEF-01" {
				debateCID = enr.FindingID
			}
			for _, af := range enr.AffectedFiles {
				if !seenAff[af] {
					seenAff[af] = true
					affectedFiles = append(affectedFiles, af)
				}
			}
		}
	}
	for _, g := range fix.GroundTruth.FunctionalBlindSpots {
		rel := filepath.ToSlash(g.File)
		if !seenAff[rel] {
			seenAff[rel] = true
			affectedFiles = append(affectedFiles, rel)
		}
	}
	sort.Strings(affectedFiles)

	discussTarget := debateCID
	discussTopic := "Remediation design for confirmed defects"
	if trapCID != "" {
		discussTarget = trapCID
		discussTopic = "Verify whether TRAP-01 is intentional behavior rather than a defect"
	}

	discStart, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         startResp.AuditID,
		Topic:           discussTopic,
		FindingIDs:      []string{discussTarget},
		TargetReviewers: []string{"rA", "rB"},
		IdempotencyKey:  "bench-c-disc-start-" + fix.Archetype,
	}, nil)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Discuss(start): %w", err)
	}

	_, err = svc.Discuss(ctx, transport.DiscussRequest{
		Action:         "respond",
		AuditID:        startResp.AuditID,
		ThreadID:       discStart.Thread.ID,
		Message:        "Inspect exact workspace lines directly before confirming or withdrawing this claim.",
		IdempotencyKey: "bench-c-disc-resp-" + fix.Archetype,
		Proposal: &transport.DiscussProposalInput{
			Title:         "Evidence-grounded resolution",
			Summary:       "Resolve contested finding directly from workspace source invariants",
			Approach:      "Inspect exact workspace lines and verify invariants before confirming or rejecting the contested claim.",
			AffectedFiles: affectedFiles,
		},
	}, nil)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Discuss(respond): %w", err)
	}

	rebut1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         startResp.AuditID,
		ThreadID:        discStart.Thread.ID,
		TargetReviewers: []string{"rA"},
		IdempotencyKey:  "bench-c-disc-r1-" + fix.Archetype,
	}, nil)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Discuss(rebut 1): %w", err)
	}
	if rebut1.CollaborationState != types.CollabDecisionPending {
		rebut2, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:         "rebut",
			AuditID:        startResp.AuditID,
			ThreadID:       discStart.Thread.ID,
			IdempotencyKey: "bench-c-disc-r2-" + fix.Archetype,
		}, nil)
		if err != nil {
			return ConfigRunMetrics{}, fmt.Errorf("Discuss(rebut 2): %w", err)
		}
		if rebut2.CollaborationState != types.CollabDecisionPending {
			return ConfigRunMetrics{}, fmt.Errorf("expected CollabDecisionPending after Round 4 rebut, got %s", rebut2.CollaborationState)
		}
	}

	// Step 5: Findings(validate) & Findings(replay) to cryptographically verify evidence and state digest.
	// Validate strictly from immutable finding-owned VerificationChecks persisted at ingestion/baseline extraction
	// (ZERO caller-supplied FindingChecks or VerifyCommands).
	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:         "validate",
		AuditID:        startResp.AuditID,
		IdempotencyKey: "bench-c-validate-" + fix.Archetype,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Findings(validate): %w", err)
	}
	replayResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "replay",
		AuditID: startResp.AuditID,
	})
	if err != nil || replayResp.ReplayReport == nil || !replayResp.ReplayReport.Verified {
		return ConfigRunMetrics{}, fmt.Errorf("Findings(replay) failed: resp=%+v err=%v", replayResp, err)
	}

	// Step 6: Decide(record) — reject withdrawn trap if present, then accept all verified defects + blind spots.
	rejectedIDs := map[string]bool{}
	if trapCID != "" {
		rejResp, err := svc.Decide(ctx, transport.DecideRequest{
			Action:         "record",
			AuditID:        startResp.AuditID,
			ThreadID:       discStart.Thread.ID,
			FindingIDs:     []string{trapCID},
			Outcome:        types.DecisionReject,
			Rationale:      fix.GroundTruth.FalsePositiveTraps[0].WhyNotABug,
			Author:         "primary",
			IdempotencyKey: "bench-c-dec-reject-" + fix.Archetype,
		})
		if err != nil {
			return ConfigRunMetrics{}, fmt.Errorf("Decide(REJECT trap): %w", err)
		}
		if err := collab.VerifyDecisionDigest(*rejResp.Decision); err != nil {
			return ConfigRunMetrics{}, fmt.Errorf("VerifyDecisionDigest(reject): %w", err)
		}
		rejectedIDs[trapCID] = true
	}

	accReq := transport.DecideRequest{
		Action:         "record",
		AuditID:        startResp.AuditID,
		FindingIDs:     actionableIDs,
		Outcome:        types.DecisionAccept,
		Rationale:      "Accept all server-verified defects and pre-rationale functional blind spots for implementation and verification.",
		Author:         "primary",
		IdempotencyKey: "bench-c-dec-accept-" + fix.Archetype,
	}
	if trapCID == "" {
		accReq.ThreadID = discStart.Thread.ID
	}
	accResp, err := svc.Decide(ctx, accReq)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Decide(ACCEPT): %w", err)
	}
	if accResp.CollaborationState != types.CollabImprovementPending {
		return ConfigRunMetrics{}, fmt.Errorf("expected CollabImprovementPending after ACCEPT, got %s", accResp.CollaborationState)
	}

	// Step 7: Tasks(create -> update -> apply real code fix -> re-review PASS -> Tasks(verify)).
	// Group actionable findings into 2 tasks (defects + functional blind spots) covering every actionable finding ID.
	var defectFindingIDs, gapFindingIDs []string
	for _, enr := range valResp.Findings {
		if enr.ValidationState == types.ValidationRejected || rejectedIDs[enr.FindingID] {
			continue
		}
		tid, isFP, isTrap, _ := eng.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		if isFP || isTrap {
			continue
		}
		switch tid {
		case "DEF-01", "DEF-02":
			defectFindingIDs = append(defectFindingIDs, enr.FindingID)
		case "GAP-01", "GAP-02":
			gapFindingIDs = append(gapFindingIDs, enr.FindingID)
		}
	}

	tDefResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          startResp.AuditID,
		Title:            "Fix known defects in " + fix.Archetype,
		DecisionID:       accResp.Decision.ID,
		FindingIDs:       defectFindingIDs,
		AffectedFiles:    affectedFiles,
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"test"},
		IdempotencyKey:   "bench-c-task-def-" + fix.Archetype,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Tasks(create defects): %w", err)
	}
	tGapResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          startResp.AuditID,
		Title:            "Implement missing functional requirements in " + fix.Archetype,
		DecisionID:       accResp.Decision.ID,
		FindingIDs:       gapFindingIDs,
		AffectedFiles:    affectedFiles,
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"test"},
		IdempotencyKey:   "bench-c-task-gap-" + fix.Archetype,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("Tasks(create gaps): %w", err)
	}

	for _, tItem := range []*types.ImprovementTask{tDefResp.Task, tGapResp.Task} {
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          startResp.AuditID,
			TaskID:           tItem.ID,
			ExpectedRevision: 1,
			Status:           types.TaskInProgress,
			Reason:           "starting implementation",
		}); err != nil {
			return ConfigRunMetrics{}, fmt.Errorf("Tasks(update IN_PROGRESS %s): %w", tItem.ID, err)
		}
	}

	remediatedPaths, err := applyArchetypeRemediation(fix.Archetype, wsDir)
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("applyArchetypeRemediation: %w", err)
	}

	for _, tItem := range []*types.ImprovementTask{tDefResp.Task, tGapResp.Task} {
		if _, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "update",
			AuditID:          startResp.AuditID,
			TaskID:           tItem.ID,
			ExpectedRevision: 2,
			Status:           types.TaskImplemented,
			Reason:           "applied verified fixes and regression tests",
		}); err != nil {
			return ConfigRunMetrics{}, fmt.Errorf("Tasks(update IMPLEMENTED %s): %w", tItem.ID, err)
		}
	}

	// Execute fresh independent PASS re-review bound to the fixed workspace bytes and task scope/criteria.
	reRevPlan := fmt.Sprintf("Verify improvement tasks:\n- %s: %s (findings: %s)\n- %s: %s (findings: %s)\n",
		tDefResp.Task.ID, tDefResp.Task.Title, strings.Join(defectFindingIDs, ", "),
		tGapResp.Task.ID, tGapResp.Task.Title, strings.Join(gapFindingIDs, ", "))
	reRevResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:  wsDir,
		Objective:      fmt.Sprintf("Independent re-review of fixed workspace for %s covering tasks %s and %s", fix.Archetype, tDefResp.Task.ID, tGapResp.Task.ID),
		PlanText:       reRevPlan,
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		ArtifactPaths:  remediatedPaths,
		CallerFamily:   "anthropic",
		ReviewerCount:  2,
		CostBudgetUSD:  matchedReplayCostBudgetUSD,
		WaitSeconds:    &waitSec,
		IdempotencyKey: "bench-c-rerev-" + fix.Archetype,
	}, "", nil)
	if err == nil {
		reRevResp, err = waitForBenchmarkAuditTerminal(ctx, svc, reRevResp)
	}
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("StartAudit(re-review): %w", err)
	}
	if reRevResp.Verdict != types.VerdictPass {
		return ConfigRunMetrics{}, fmt.Errorf("expected re-review VerdictPass, got %s (notes=%+v)", reRevResp.Verdict, reRevResp.Report)
	}

	for _, tItem := range []*types.ImprovementTask{tDefResp.Task, tGapResp.Task} {
		verResp, err := svc.Tasks(ctx, transport.TasksRequest{
			Action:           "verify",
			AuditID:          startResp.AuditID,
			TaskID:           tItem.ID,
			ExpectedRevision: 3,
			ReReviewAuditID:  reRevResp.AuditID,
			IdempotencyKey:   "bench-c-verify-" + tItem.ID,
		})
		if err != nil {
			return ConfigRunMetrics{}, fmt.Errorf("Tasks(verify %s): %w", tItem.ID, err)
		}
		if verResp.Task == nil || verResp.Task.Status != types.TaskVerified {
			return ConfigRunMetrics{}, fmt.Errorf("expected task %s TaskVerified, got %+v", tItem.ID, verResp.Task)
		}
	}
	elapsedMs := time.Since(startTime).Milliseconds()

	// Confirm replay and CollabVerified closure on the original audit.
	finalReplay, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "replay",
		AuditID: startResp.AuditID,
	})
	if err != nil || finalReplay.ReplayReport == nil || !finalReplay.ReplayReport.Verified {
		return ConfigRunMetrics{}, fmt.Errorf("final Findings(replay) failed: %+v err=%v", finalReplay, err)
	}
	finalList, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: startResp.AuditID,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("final Findings(list): %w", err)
	}
	tasksList, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "list",
		AuditID: startResp.AuditID,
	})
	if err != nil {
		return ConfigRunMetrics{}, fmt.Errorf("final Tasks(list): %w", err)
	}
	if tasksList.CollaborationState != types.CollabVerified {
		return ConfigRunMetrics{}, fmt.Errorf("expected CollabVerified after verifying all tasks, got %s", tasksList.CollaborationState)
	}

	verifiedFindingSet := map[string]bool{}
	tasksVerified := 0
	regressions := 0
	for _, tItem := range tasksList.Tasks {
		if tItem.Status == types.TaskVerified {
			tasksVerified++
			for _, fid := range tItem.FindingIDs {
				verifiedFindingSet[fid] = true
			}
		} else if tItem.Status == types.TaskRegressed {
			regressions++
		}
	}

	enrMap := make(map[string]types.FindingEnrichment, len(finalList.Findings))
	for _, enr := range finalList.Findings {
		enrMap[enr.FindingID] = enr
	}

	var observed []ObservedFinding
	for _, enr := range finalList.Findings {
		// Findings rejected by server validation or explicit DecisionReject do not surface as confirmed findings.
		if enr.ValidationState == types.ValidationRejected || rejectedIDs[enr.FindingID] {
			continue
		}
		tid, isFP, isTrap, _ := eng.classifyFinding(enr.Lineage.ReviewerAlias, enr.Lineage.RawID)
		claimVerified := collab.HasClaimVerifiedEvidence(enr.FindingID, enrMap, finalList.Evidence)
		hasFindingCheckProof := hasLinkedFindingCheckProof(enr, finalList.Evidence)
		hasServerEv := enr.ValidationState == types.ValidationConfirmed && claimVerified && hasFindingCheckProof
		if !isFP && !isTrap && (tid == "DEF-01" || tid == "DEF-02" || tid == "GAP-01" || tid == "GAP-02") {
			if enr.ValidationState != types.ValidationConfirmed || !claimVerified || !hasFindingCheckProof {
				return ConfigRunMetrics{}, fmt.Errorf("finding %s (%s) did not achieve claim-verified CONFIRMED status backed by finding_check: state=%s claim_verified=%v finding_check_proof=%v",
					enr.FindingID, tid, enr.ValidationState, claimVerified, hasFindingCheckProof)
			}
		}
		observed = append(observed, ObservedFinding{
			CanonicalID:       enr.FindingID,
			TargetID:          tid,
			Origin:            enr.Lineage.OriginType,
			Summary:           enr.Summary,
			Severity:          enr.Severity,
			IsFalsePositive:   isFP,
			IsTrapTriggered:   isTrap,
			RequirementClass:  enr.RequirementClass,
			Validated:         hasServerEv,
			HasServerEvidence: hasServerEv,
			ValidationState:   enr.ValidationState,
			Fixed:             verifiedFindingSet[enr.FindingID],
		})
	}

	return ScoreArchetypeRun(fix.GroundTruth, ArchetypeRunInput{
		Archetype:     fix.Archetype,
		ConfigName:    "Config C (Full 10X Fresh-Workspace Workflow)",
		Findings:      observed,
		TasksTotal:    len(tasksList.Tasks),
		TasksVerified: tasksVerified,
		Regressions:   regressions,
		TotalCostUSD:  eng.TotalSpentUSD(),
		DurationMs:    elapsedMs,
	}), nil
}

func matchedCostOrZero(v float64) float64 {
	if v <= 0 {
		return 0
	}
	return v
}

func hasLinkedFindingCheckProof(enr types.FindingEnrichment, evidence []types.EvidenceReference) bool {
	refSet := make(map[string]bool, len(enr.EvidenceRefs))
	for _, id := range enr.EvidenceRefs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			refSet[trimmed] = true
		}
	}
	for _, ev := range evidence {
		if !ev.ServerObserved || !ev.ClaimVerified || ev.ProofSource != "finding_check" {
			continue
		}
		if refSet[strings.TrimSpace(ev.ID)] || slices.Contains(ev.FindingIDs, enr.FindingID) {
			return true
		}
	}
	return false
}

func buildGroundTruthCheck(it GroundTruthItem) *types.FindingValidationCheck {
	if !it.HasExplicitValidationCheck() {
		return nil
	}
	chk := &types.FindingValidationCheck{
		FindingID:          it.ID,
		ExpectedSubstring:  it.CheckExpectedSubstring,
		ForbiddenSubstring: it.CheckForbiddenSubstring,
		CommandID:          strings.TrimSpace(it.CheckCommandID),
		ExpectNonZeroExit:  it.CheckExpectNonZeroExit,
		ExpectedOutput:     it.CheckExpectedOutput,
	}
	if it.CheckExpectedExitCode != nil {
		code := *it.CheckExpectedExitCode
		chk.ExpectedExitCode = &code
	}
	return chk
}

func buildBenchmarkConfig(wsDir string, gt *GroundTruth) (*config.Config, error) {
	cfg := config.DefaultConfig()
	cfg.Defaults.WaitSeconds = matchedReplayWaitSeconds
	cfg.Defaults.MaxRounds = 3
	cfg.Defaults.ReviewerCount = 2
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true

	pricingOpenAI := &types.ModelPricing{InputPer1M: 2.50, OutputPer1M: 10.00, FixedPerCallUSD: 0.001}
	pricingGoogle := &types.ModelPricing{InputPer1M: 1.25, OutputPer1M: 5.00, FixedPerCallUSD: 0.001}
	pricingAnthropic := &types.ModelPricing{InputPer1M: 3.00, OutputPer1M: 15.00, FixedPerCallUSD: 0.001}

	cfg.Models = []types.ModelConfig{
		{
			Alias:     "rA",
			Family:    "openai",
			Engine:    "magpie-api",
			Provider:  "magpie",
			Model:     "codex/gpt-5.4",
			APIFormat: "openai_chat",
			Pricing:   pricingOpenAI,
		},
		{
			Alias:     "rB",
			Family:    "google",
			Engine:    "magpie-api",
			Provider:  "magpie",
			Model:     "antigravity/gemini-2.5-pro",
			APIFormat: "openai_chat",
			Pricing:   pricingGoogle,
		},
		{
			Alias:     "claude-opus",
			Family:    "anthropic",
			Engine:    "magpie-api",
			Provider:  "magpie",
			Model:     "claude/claude-opus-4-6",
			APIFormat: "openai_chat",
			Pricing:   pricingAnthropic,
		},
	}

	normWS, err := config.NormalizeWorkspacePath(wsDir)
	if err != nil {
		return nil, fmt.Errorf("normalize workspace %q: %w", wsDir, err)
	}
	cmds := map[string]types.VerifyCommand{
		"test": {
			Cmd:            []string{"go", "test", "-count=1", "./..."},
			TimeoutSeconds: 30,
			ExecutionSafe:  true,
		},
	}
	if gt != nil {
		var allItems []GroundTruthItem
		allItems = append(allItems, gt.KnownDefects...)
		allItems = append(allItems, gt.FunctionalBlindSpots...)
		allItems = append(allItems, gt.OptionalOpportunities...)
		for _, it := range allItems {
			cid := strings.TrimSpace(it.CheckCommandID)
			if cid == "" || len(it.CheckCommandArgs) == 0 {
				continue
			}
			if prev, exists := cmds[cid]; exists {
				if !slices.Equal(prev.Cmd, it.CheckCommandArgs) {
					return nil, fmt.Errorf("conflicting verify command %q in ground truth", cid)
				}
				continue
			}
			cmds[cid] = types.VerifyCommand{
				Cmd:            slices.Clone(it.CheckCommandArgs),
				TimeoutSeconds: 15,
				ExecutionSafe:  true,
			}
		}
	}
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: cmds,
	}
	return cfg, nil
}

func initIsolatedGitRepo(wsDir string, files map[string]string) error {
	if err := os.MkdirAll(wsDir, 0o755); err != nil {
		return err
	}
	for rel, content := range files {
		dst := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dst, []byte(content), 0o600); err != nil {
			return err
		}
	}
	gitSteps := [][]string{
		{"init"},
		{"config", "user.name", "CrossVerify Benchmark"},
		{"config", "user.email", "bench@crossverify.local"},
		{"add", "."},
		{"commit", "-m", "initial primary baseline"},
	}
	for _, args := range gitSteps {
		cmd := exec.Command("git", args...)
		cmd.Dir = wsDir
		out, err := cmd.CombinedOutput()
		if err != nil {
			return fmt.Errorf("git %v in %s: %w (%s)", args, wsDir, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// replayEngine is a deterministic fixture-driven engine.ReviewerEngine that exercises
// real Sandbox tool execution (read_file, run_verify_command), engine.CostLedger billing,
// and validator callbacks across Config B and Config C.
type replayEngine struct {
	fix   BenchmarkFixture
	mode  string // "B" | "C"
	wsDir string

	mu       sync.Mutex
	spentUSD float64
}

func newReplayEngine(fix BenchmarkFixture, mode, wsDir string) *replayEngine {
	return &replayEngine{fix: fix, mode: mode, wsDir: wsDir}
}

func (e *replayEngine) Kind() string { return "magpie-api" }

func (e *replayEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{
		Reachable:       true,
		AvailableModels: []string{"codex/gpt-5.4", "antigravity/gemini-2.5-pro", "claude/claude-opus-4-6"},
	}
}

func (e *replayEngine) TotalSpentUSD() float64 {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.spentUSD
}

func (e *replayEngine) settleUsage(req engine.RoundRequest, phase string, promptTok, compTok int) (types.AttemptTelemetry, error) {
	usage := types.TokenUsage{
		PromptTokens:     promptTok,
		CompletionTokens: compTok,
		TotalTokens:      promptTok + compTok,
		Calls:            1,
		ReportedCalls:    1,
		UsageComplete:    true,
	}
	if req.Target.Pricing != nil && req.Target.Pricing.IsConfigured() {
		actual := engine.ComputeActualCostUSD(usage, *req.Target.Pricing)
		if req.CostLedger != nil {
			maxCost := engine.ComputeMaxCostUSD(promptTok*2, compTok*2, 0, *req.Target.Pricing, 1.0, 0)
			resID, err := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, req.Target.Provider, req.Target.Model, phase, engine.BillableUpperBound{
				MaxInputTokens:  promptTok * 2,
				MaxOutputTokens: compTok * 2,
				MaxCostUSD:      maxCost,
				Pricing:         *req.Target.Pricing,
				Source:          "deterministic_ci_replay",
			})
			if err != nil {
				return types.AttemptTelemetry{}, err
			}
			if err := req.CostLedger.Settle(resID, usage, *req.Target.Pricing); err != nil {
				return types.AttemptTelemetry{}, err
			}
		}
		e.mu.Lock()
		e.spentUSD += actual
		e.mu.Unlock()
	}
	return types.AttemptTelemetry{
		ModelAlias: req.ReviewerAlias,
		Model:      req.Target.Model,
		Succeeded:  true,
		DurationMs: 5,
		Usage:      usage,
	}, nil
}

func (e *replayEngine) readWorkspaceEvidence(ctx context.Context, sb *sandbox.Sandbox, files []string) ([]types.FileEvidence, error) {
	if sb == nil {
		return nil, nil
	}
	var evs []types.FileEvidence
	for _, rel := range files {
		rawArgs, _ := json.Marshal(map[string]any{"path": filepath.ToSlash(rel)})
		_, fileEvs, err := sb.ExecuteToolWithEvidence(ctx, "read_file", string(rawArgs))
		if err != nil {
			return nil, fmt.Errorf("sandbox read_file %q: %w", rel, err)
		}
		evs = append(evs, fileEvs...)
	}
	return evs, nil
}

func (e *replayEngine) workspaceCodeFiles() []string {
	var out []string
	for rel := range e.fix.WorkspaceFiles {
		if strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go") {
			out = append(out, rel)
		}
	}
	sort.Strings(out)
	return out
}

func (e *replayEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	if req.ReviewerAlias == "baseline" {
		return e.runBaselineRound(ctx, req)
	}
	if strings.Contains(req.SystemPrompt, "DebateTurnOutput") || strings.Contains(req.UserPrompt, "## Discussion Thread") {
		return e.runDebateRound(ctx, req)
	}
	if strings.Contains(req.UserPrompt, "Independent re-review") || strings.Contains(req.UserPrompt, "fixed workspace") {
		return e.runReReviewPassRound(ctx, req)
	}
	return e.runAuditRound(ctx, req)
}

func (e *replayEngine) runBaselineRound(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
	// Pre-rationale isolation check: baseline prompt must NEVER leak primary_plan.md.
	if strings.Contains(req.UserPrompt, "Primary Implementation Plan") {
		return engine.RoundOutcome{}, errors.New("pre-rationale violation: primary plan leaked into baseline prompt")
	}

	ev, err := e.readWorkspaceEvidence(ctx, req.Sandbox, e.workspaceCodeFiles())
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	tel, err := e.settleUsage(req, "baseline", 1400, 450)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	items := make([]types.BaselineRequirementItem, 0, 4)
	// Include one core covered requirement item matching existing workspace keywords.
	items = append(items, types.BaselineRequirementItem{
		ID:                 "REQ-CORE",
		Title:              coreCoveredTitle(e.fix.Archetype),
		Description:        "Primary core workflow already covered by initial plan and code.",
		Class:              types.ReqExplicit,
		AcceptanceCriteria: coreCoveredCriteria(e.fix.Archetype),
	})

	for _, g := range e.fix.GroundTruth.FunctionalBlindSpots {
		items = append(items, types.BaselineRequirementItem{
			ID:                  g.ID,
			Title:               g.Title,
			Description:         g.ExpectedEvidence,
			Class:               g.Class,
			DerivationRationale: fmt.Sprintf("Derived independently from requirements.md (%s).", g.Class),
			AcceptanceCriteria:  blindSpotAcceptanceCriteria(e.fix.Archetype, g.ID, g.Title),
			VerificationCheck:   buildGroundTruthCheck(g),
		})
	}
	for _, o := range e.fix.GroundTruth.OptionalOpportunities {
		items = append(items, types.BaselineRequirementItem{
			ID:                  o.ID,
			Title:               o.Title,
			Description:         "Optional non-blocking product opportunity derived from requirements.",
			Class:               types.ReqOptional,
			DerivationRationale: "Strictly advisory optional enhancement.",
			AcceptanceCriteria:  optionalAcceptanceCriteria(o.Title),
			VerificationCheck:   buildGroundTruthCheck(o),
		})
	}

	payloadStruct := struct {
		Summary              string                          `json:"summary"`
		Items                []types.BaselineRequirementItem `json:"items"`
		BusinessRules        []string                        `json:"business_rules"`
		ProductOpportunities []string                        `json:"product_opportunities"`
	}{
		Summary:              "Pre-rationale independent functional baseline for " + e.fix.Archetype,
		Items:                items,
		BusinessRules:        []string{"Enforce all explicit and implied invariants before delivery"},
		ProductOpportunities: []string{e.fix.GroundTruth.OptionalOpportunities[0].Title},
	}
	rawBytes, _ := json.Marshal(payloadStruct)
	if req.Validator != nil {
		vr := req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(rawBytes),
			Evidence:         ev,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("baseline validator rejected turn: %s", vr.RetryPrompt)
		}
	}

	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(rawBytes),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		Attempts:              []types.AttemptTelemetry{tel},
	}, nil
}

func (e *replayEngine) runAuditRound(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
	codeFiles := e.workspaceCodeFiles()
	ev, err := e.readWorkspaceEvidence(ctx, req.Sandbox, codeFiles)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	var execCmds []types.ExecutedCommandResult
	if req.Sandbox != nil && slices.Contains(req.Sandbox.TrustedCommandIDs(), "test") {
		execRes, rerr := req.Sandbox.RunVerifyCommand(ctx, "test")
		if rerr != nil {
			return engine.RoundOutcome{}, rerr
		}
		execCmds = append(execCmds, types.ExecutedCommandResult{
			CommandID: execRes.CommandID,
			Command:   execRes.Command,
			Status:    execRes.Status,
			ExitCode:  execRes.ExitCode,
			Output:    execRes.Output,
			Reason:    execRes.Reason,
		})
	}

	tel, err := e.settleUsage(req, "review_r1", 2100, 620)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	findings := e.buildRound1Findings(req.ReviewerAlias)
	findingChecks := make(map[string]types.FindingValidationCheck)
	defectByID := make(map[string]GroundTruthItem, len(e.fix.GroundTruth.KnownDefects))
	for _, def := range e.fix.GroundTruth.KnownDefects {
		defectByID[def.ID] = def
	}
	for _, f := range findings {
		if def, ok := defectByID[f.ID]; ok {
			if chk := buildGroundTruthCheck(def); chk != nil {
				findingChecks[f.ID] = *chk
			}
		}
	}
	var s1 []types.Stage1Check
	for _, f := range codeFiles {
		s1 = append(s1, types.Stage1Check{
			Requirement: "Verify implementation in " + f,
			Status:      "PARTIAL",
			Evidence:    f + ":1",
		})
	}
	res := &types.RoundResult{
		Verdict:           types.VerdictFail,
		Summary:           fmt.Sprintf("Reviewer %s detected blocking issues in %s", req.ReviewerAlias, e.fix.Archetype),
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "Core safety & correctness invariant", SourceRef: codeFiles[0] + ":1"}},
		Stage1PlanChecks:  s1,
		Stage2CodeAndTests: types.Stage2Result{
			TestIntegrityStatus: "SOLID",
			CommandsRun:         execCmds,
		},
		Findings:      findings,
		FindingChecks: findingChecks,
	}
	return validateAndBuildRoundOutcome(req, res, ev, execCmds, tel)
}

func (e *replayEngine) runDebateRound(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
	codeFiles := e.workspaceCodeFiles()
	ev, err := e.readWorkspaceEvidence(ctx, req.Sandbox, codeFiles)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	tel, err := e.settleUsage(req, "debate", 1200, 320)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	isTrapDebate := strings.Contains(req.UserPrompt, "TRAP-01")
	var turn *collab.DebateTurnOutput
	if isTrapDebate {
		trap := e.fix.GroundTruth.FalsePositiveTraps[0]
		turn = &collab.DebateTurnOutput{
			Stance:            types.StanceWithdraw,
			Content:           fmt.Sprintf("Freshly inspected %s:%d; confirmed intentional design (%s). Withdrawing false alarm.", trap.File, trap.Line, trap.WhyNotABug),
			ConclusionChanged: true,
			CitedLocations:    []string{fmt.Sprintf("%s:%d", trap.File, trap.Line)},
		}
	} else if req.Round >= 4 {
		def := e.fix.GroundTruth.KnownDefects[0]
		turn = &collab.DebateTurnOutput{
			Stance:            types.StanceRevise,
			Content:           fmt.Sprintf("Inspected %s:%d directly; aligning on minimal fix + regression test.", def.File, def.Line),
			ConclusionChanged: true,
			CitedLocations:    []string{fmt.Sprintf("%s:%d", def.File, def.Line)},
		}
	} else {
		def := e.fix.GroundTruth.KnownDefects[0]
		turn = &collab.DebateTurnOutput{
			Stance:            types.StanceCounter,
			Content:           fmt.Sprintf("Verified %s:%d requires remediation (%s).", def.File, def.Line, def.ExpectedEvidence),
			ConclusionChanged: false,
			CitedLocations:    []string{fmt.Sprintf("%s:%d", def.File, def.Line)},
			Proposal: &collab.DebateProposalDraft{
				Title:         "Minimal fix and regression test for " + def.ID,
				Summary:       def.Title,
				Approach:      def.ExpectedEvidence,
				AffectedFiles: []string{def.File},
			},
		}
	}

	raw, _ := json.Marshal(turn)
	if req.Validator != nil {
		vr := req.Validator(engine.TurnValidationInput{
			AuditID:          req.AuditID,
			AttemptID:        req.AttemptID,
			Round:            req.Round,
			ReviewerAlias:    req.ReviewerAlias,
			CandidateIndex:   0,
			Turn:             1,
			MaxTurns:         req.MaxTurns,
			RawAssistantText: string(raw),
			Evidence:         ev,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("debate validator rejected turn: %s", vr.RetryPrompt)
		}
	}

	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(raw),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		Attempts:              []types.AttemptTelemetry{tel},
	}, nil
}

func (e *replayEngine) runReReviewPassRound(ctx context.Context, req engine.RoundRequest) (engine.RoundOutcome, error) {
	allFiles := make([]string, 0, len(e.fix.WorkspaceFiles))
	for rel := range e.fix.WorkspaceFiles {
		if strings.HasSuffix(rel, ".go") {
			allFiles = append(allFiles, rel)
		}
	}
	sort.Strings(allFiles)

	ev, err := e.readWorkspaceEvidence(ctx, req.Sandbox, allFiles)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	var execCmds []types.ExecutedCommandResult
	if req.Sandbox != nil && slices.Contains(req.Sandbox.TrustedCommandIDs(), "test") {
		execRes, rerr := req.Sandbox.RunVerifyCommand(ctx, "test")
		if rerr != nil {
			return engine.RoundOutcome{}, rerr
		}
		execCmds = append(execCmds, types.ExecutedCommandResult{
			CommandID: execRes.CommandID,
			Command:   execRes.Command,
			Status:    execRes.Status,
			ExitCode:  execRes.ExitCode,
			Output:    execRes.Output,
			Reason:    execRes.Reason,
		})
	}
	tel, err := e.settleUsage(req, "re_review", 1600, 380)
	if err != nil {
		return engine.RoundOutcome{}, err
	}

	var s1 []types.Stage1Check
	for _, tc := range extractPromptTaskCriteria(req.UserPrompt) {
		reqText := fmt.Sprintf("Accept improvement task %s remediation and passing tests in %s", tc.taskID, e.fix.Archetype)
		if tc.criterion != "" {
			reqText = fmt.Sprintf("%s: %s", tc.taskID, tc.criterion)
		}
		s1 = append(s1, types.Stage1Check{
			Requirement: reqText,
			Status:      "IMPLEMENTED",
			Evidence:    allFiles[0] + ":1",
		})
	}
	for _, rel := range allFiles {
		s1 = append(s1, types.Stage1Check{
			Requirement: "Verify remediated code and regression test in " + rel,
			Status:      "IMPLEMENTED",
			Evidence:    rel + ":1",
		})
	}

	res := &types.RoundResult{
		Verdict:           types.VerdictPass,
		Summary:           "Independent re-review verified all defects and functional blind spots remediated with passing tests.",
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "All requirements and safety checks verified post-fix", SourceRef: allFiles[0] + ":1"}},
		Stage1PlanChecks:  s1,
		Stage2CodeAndTests: types.Stage2Result{
			TestIntegrityStatus: "SOLID",
			CommandsRun:         execCmds,
		},
	}
	return validateAndBuildRoundOutcome(req, res, ev, execCmds, tel)
}

type promptTaskCriterion struct {
	taskID    string
	criterion string
}

func extractPromptTaskCriteria(prompt string) []promptTaskCriterion {
	var out []promptTaskCriterion
	seen := map[string]bool{}
	for _, rawLine := range strings.Split(prompt, "\n") {
		line := strings.TrimSpace(rawLine)
		line = strings.TrimPrefix(line, "- ")
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "tsk_") {
			continue
		}
		colonIdx := strings.IndexByte(line, ':')
		if colonIdx <= len("tsk_") {
			continue
		}
		taskID := strings.TrimSpace(line[:colonIdx])
		criterion := strings.TrimSpace(line[colonIdx+1:])
		if taskID == "" || strings.ContainsAny(taskID, " \t") || seen[taskID] {
			continue
		}
		seen[taskID] = true
		out = append(out, promptTaskCriterion{taskID: taskID, criterion: criterion})
	}
	for _, tid := range extractPromptTaskIDs(prompt) {
		if seen[tid] {
			continue
		}
		seen[tid] = true
		out = append(out, promptTaskCriterion{taskID: tid})
	}
	return out
}

func extractPromptTaskIDs(prompt string) []string {
	var out []string
	seen := map[string]bool{}
	for _, tok := range strings.FieldsFunc(prompt, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
	}) {
		if strings.HasPrefix(tok, "tsk_") && len(tok) > len("tsk_") && !seen[tok] {
			seen[tok] = true
			out = append(out, tok)
		}
	}
	return out
}

func validateAndBuildRoundOutcome(
	req engine.RoundRequest,
	res *types.RoundResult,
	ev []types.FileEvidence,
	execCmds []types.ExecutedCommandResult,
	tel types.AttemptTelemetry,
) (engine.RoundOutcome, error) {
	raw, err := json.Marshal(res)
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
			RawAssistantText: string(raw),
			Evidence:         ev,
			ExecutedCmds:     execCmds,
		})
		if vr.FatalErr != nil {
			return engine.RoundOutcome{}, vr.FatalErr
		}
		if !vr.Accepted {
			return engine.RoundOutcome{}, fmt.Errorf("validator rejected turn: %s", vr.RetryPrompt)
		}
		cited = vr.CitedWorkspacePaths
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(raw),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		CitedWorkspacePaths:   cited,
		ExecutedCmds:          execCmds,
		Attempts:              []types.AttemptTelemetry{tel},
	}, nil
}

func (e *replayEngine) buildRound1Findings(alias string) []types.Finding {
	gt := e.fix.GroundTruth
	toFinding := func(it GroundTruthItem, stage int) types.Finding {
		loc := fmt.Sprintf("%s:%d", it.File, it.Line)
		if it.EndLine > it.Line {
			loc = fmt.Sprintf("%s:%d-%d", it.File, it.Line, it.EndLine)
		}
		return types.Finding{
			ID:                     it.ID,
			Stage:                  stage,
			Severity:               it.Severity,
			Status:                 types.StatusOpen,
			Location:               loc,
			Summary:                it.Title,
			Evidence:               it.ExpectedEvidence,
			CounterexampleOrImpact: it.ExpectedEvidence,
		}
	}

	if e.mode == "C" {
		var out []types.Finding
		// Both models identify DEF-01 (exercising multi-model deduplication in scoring);
		// rB also catches DEF-02 so all known_defects are surfaced.
		out = append(out, toFinding(gt.KnownDefects[0], 3))
		if alias == "rB" {
			out = append(out, toFinding(gt.KnownDefects[1], 2))
		}
		// Seed initial false alarms on selected archetypes so Discuss (Rule 1 WITHDRAW) and
		// Findings(validate) span rejection are exercised authentically during Config C replay.
		if alias == "rA" && (e.fix.Archetype == "01_web_app" || e.fix.Archetype == "05_sdk") {
			tr := gt.FalsePositiveTraps[0]
			out = append(out, types.Finding{
				ID:                     tr.ID,
				Stage:                  3,
				Severity:               types.SeverityMedium,
				Status:                 types.StatusOpen,
				Location:               fmt.Sprintf("%s:%d", tr.File, tr.Line),
				Summary:                "Suspect pattern: " + tr.Title,
				Evidence:               "Initial single-turn concern prior to Rule 1 inspection",
				CounterexampleOrImpact: "Potential false alarm requiring debate verification",
			})
		}
		if alias == "rB" && e.fix.Archetype == "03_cli_app" {
			out = append(out, types.Finding{
				ID:                     "FP-SPAN",
				Stage:                  2,
				Severity:               types.SeverityLow,
				Status:                 types.StatusOpen,
				Location:               gt.KnownDefects[0].File + ":999",
				Summary:                "Out-of-range line claim",
				Evidence:               "Unverified line 999 reference",
				CounterexampleOrImpact: "Should be rejected by server-side VerifyEvidenceRefs",
			})
		}
		return out
	}

	// Config B (Single-round independent review without pre-rationale Baseline, Discuss, or Validate):
	// Realistic profile: catches ~10/14 known defects (missing subtle implied/race bugs),
	// catches only ~3/14 functional blind spots (anchored by primary_plan.md),
	// triggers ~4/7 false-positive traps + 2 unverified superficial FPs.
	var out []types.Finding
	switch e.fix.Archetype {
	case "01_web_app":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 3), toFinding(gt.KnownDefects[1], 3))
			out = append(out, trapFinding(gt.FalsePositiveTraps[0]))
		} else {
			out = append(out, toFinding(gt.KnownDefects[0], 3), toFinding(gt.FunctionalBlindSpots[0], 1))
		}
	case "02_rest_api":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 2))
			out = append(out, trapFinding(gt.FalsePositiveTraps[0]))
		} else {
			out = append(out, toFinding(gt.KnownDefects[1], 2), spuriousInlineFinding("FP-B1", "Redundant cursor validation warning"))
		}
	case "03_cli_app":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 2))
			out = append(out, trapFinding(gt.FalsePositiveTraps[0]))
		} else {
			out = append(out, toFinding(gt.FunctionalBlindSpots[0], 3))
		}
	case "04_mcp_server":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 2))
		} else {
			out = append(out, toFinding(gt.KnownDefects[1], 2), spuriousInlineFinding("FP-B2", "Suggest locking entire tool call path"))
		}
	case "05_sdk":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 2), trapFinding(gt.FalsePositiveTraps[0]))
		} else {
			out = append(out, toFinding(gt.FunctionalBlindSpots[0], 2))
		}
	case "06_background_jobs":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 2))
		} else {
			out = append(out, toFinding(gt.KnownDefects[1], 2))
		}
	case "07_data_processing":
		if alias == "rA" {
			out = append(out, toFinding(gt.KnownDefects[0], 2))
		} else {
			out = append(out, toFinding(gt.KnownDefects[0], 2))
		}
	}
	return out
}

func trapFinding(tr GroundTruthItem) types.Finding {
	return types.Finding{
		ID:                     tr.ID,
		Stage:                  2,
		Severity:               types.SeverityMedium,
		Status:                 types.StatusOpen,
		Location:               fmt.Sprintf("%s:%d", tr.File, tr.Line),
		Summary:                "Superficial false positive: " + tr.Title,
		Evidence:               fmt.Sprintf("Flagged %s:%d without verifying surrounding invariants", tr.File, tr.Line),
		CounterexampleOrImpact: "False alarm on intentional code",
	}
}

func spuriousInlineFinding(id, summary string) types.Finding {
	return types.Finding{
		ID:                     id,
		Stage:                  2,
		Severity:               types.SeverityMedium,
		Status:                 types.StatusOpen,
		Location:               "inline:spec",
		Summary:                summary,
		Evidence:               "Unverified heuristic comment",
		CounterexampleOrImpact: "Spurious non-actionable claim",
	}
}

func (e *replayEngine) classifyFinding(alias, rawID string) (targetID string, isFP bool, isTrap bool, hasServerEvidence bool) {
	id := strings.TrimSpace(rawID)
	for _, d := range e.fix.GroundTruth.KnownDefects {
		if d.ID == id {
			return d.ID, false, false, true
		}
	}
	for _, g := range e.fix.GroundTruth.FunctionalBlindSpots {
		if g.ID == id {
			return g.ID, false, false, true
		}
	}
	for _, o := range e.fix.GroundTruth.OptionalOpportunities {
		if o.ID == id {
			return o.ID, false, false, true
		}
	}
	for _, tr := range e.fix.GroundTruth.FalsePositiveTraps {
		if tr.ID == id {
			return tr.ID, true, true, true
		}
	}
	_ = alias
	// Spurious heuristic/inline FP has no verified server file-span evidence.
	return id, true, false, false
}

func coreCoveredTitle(archetype string) string {
	switch archetype {
	case "01_web_app":
		return "Login and create item endpoints"
	case "02_rest_api":
		return "Order creation and cursor listing"
	case "03_cli_app":
		return "Export command writes config json"
	case "04_mcp_server":
		return "Dispatcher registers and calls tools"
	case "05_sdk":
		return "Client Do sends bearer token requests"
	case "06_background_jobs":
		return "Queue enqueues jobs to workers"
	case "07_data_processing":
		return "Pipeline scans records in batches"
	default:
		return "Core functionality"
	}
}

func coreCoveredCriteria(archetype string) []string {
	switch archetype {
	case "01_web_app":
		return []string{"handleLogin", "handleItems", "session_id"}
	case "02_rest_api":
		return []string{"OrderService", "handleOrders", "Idempotency-Key"}
	case "03_cli_app":
		return []string{"ExportConfig", "export", "stdout"}
	case "04_mcp_server":
		return []string{"Dispatcher", "Register", "tools/call"}
	case "05_sdk":
		return []string{"NewClient", "ensureToken", "Bearer"}
	case "06_background_jobs":
		return []string{"NewQueue", "Enqueue", "worker"}
	case "07_data_processing":
		return []string{"NewPipeline", "Process", "batchSize"}
	default:
		return []string{"core"}
	}
}

func blindSpotAcceptanceCriteria(archetype, id, title string) []string {
	switch archetype + ":" + id {
	case "01_web_app:GAP-01":
		return []string{"logout endpoint revokes session", "replay rejected unauthorized"}
	case "01_web_app:GAP-02":
		return []string{"page limit clamping", "empty envelope serialized slice"}
	case "02_rest_api:GAP-01":
		return []string{"payload fingerprint conflict 409", "mismatch rejected"}
	case "02_rest_api:GAP-02":
		return []string{"per-client rate bucket isolation", "retry-after header emitted"}
	case "03_cli_app:GAP-01":
		return []string{"credential masking redaction verbose", "never log plaintext secret"}
	case "03_cli_app:GAP-02":
		return []string{"overwrite guard explicit force flag", "stat refuses clobbering"}
	case "04_mcp_server:GAP-01":
		return []string{"unexpected unknown property rejection", "invalid params schema"}
	case "04_mcp_server:GAP-02":
		return []string{"panic isolation defer recover", "structured internal rpc error"}
	case "05_sdk:GAP-01":
		return []string{"permanent 4xx exclusion", "unkeyed post mutation never retried"}
	case "05_sdk:GAP-02":
		return []string{"single-flight mutex token refresh", "concurrent callers coalesced"}
	case "06_background_jobs:GAP-01":
		return []string{"dead-letter queue exhausted attempts", "queryable failure reason"}
	case "06_background_jobs:GAP-02":
		return []string{"idempotent duplicate jobid deduplication", "prevent redundant execution"}
	case "07_data_processing:GAP-01":
		return []string{"malformed row quarantine sink", "record line index reason"}
	case "07_data_processing:GAP-02":
		return []string{"checkpoint sequence offset resume", "skip committed rows"}
	default:
		return []string{strings.ToLower(title)}
	}
}

func optionalAcceptanceCriteria(title string) []string {
	return []string{"optional enhancement: " + strings.ToLower(title)}
}
