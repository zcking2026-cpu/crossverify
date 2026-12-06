package eval

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/intel"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// EvaluationModeIndependentRealWorld identifies the independent multi-language real-world
// engineering intelligence benchmark suite.
const EvaluationModeIndependentRealWorld = "independent_realworld_intelligence_benchmark"

// IndependentTargetSpec declares one labeled ground-truth expectation in an independent project.
type IndependentTargetSpec struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"` // requirement_omission | functional_gap | architecture_insight
	File     string   `json:"file"`
	Keywords []string `json:"keywords"`
}

// IndependentRegressionSpec declares a live source-code regression mutation used to measure
// incremental Knowledge Graph + impact + discovery regression detection.
type IndependentRegressionSpec struct {
	ID                     string   `json:"id"`
	File                   string   `json:"file"`
	OldSnippet             string   `json:"old_snippet"`
	NewSnippet             string   `json:"new_snippet"`
	ExpectedBlastModules   []string `json:"expected_blast_modules"`
	ExpectedSignalKeywords []string `json:"expected_signal_keywords"`
}

// IndependentProjectManifest is loaded from benchmark_manifest.json inside each independent project.
type IndependentProjectManifest struct {
	ProjectID            string                      `json:"project_id"`
	Language             string                      `json:"language"`
	Description          string                      `json:"description"`
	ControlFiles         []string                    `json:"control_files"`
	ImpactTargetFiles    []string                    `json:"impact_target_files"`
	ExpectedBlastModules []string                    `json:"expected_blast_modules"`
	Targets              []IndependentTargetSpec     `json:"targets"`
	Regressions          []IndependentRegressionSpec `json:"regressions"`
}

// IndependentProjectResult records measured metrics for one independent real-world project.
type IndependentProjectResult struct {
	ProjectID                     string   `json:"project_id"`
	Language                      string   `json:"language"`
	IsLiveProductionCode          bool     `json:"is_live_production_code,omitempty"`
	IndexedFiles                  int      `json:"indexed_files"`
	IndexedNodes                  int      `json:"indexed_nodes"`
	RequirementOmissionsTotal     int      `json:"requirement_omissions_total"`
	RequirementOmissionsMatched   int      `json:"requirement_omissions_matched"`
	FunctionalGapsTotal           int      `json:"functional_gaps_total"`
	FunctionalGapsMatched         int      `json:"functional_gaps_matched"`
	ArchitectureInsightsTotal     int      `json:"architecture_insights_total"`
	ArchitectureInsightsMatched   int      `json:"architecture_insights_matched"`
	EmittedRecommendations        int      `json:"emitted_recommendations"`
	UsefulRecommendations         int      `json:"useful_recommendations"`
	AcceptedRecommendations       int      `json:"accepted_recommendations"`
	ControlFilesTotal             int      `json:"control_files_total"`
	ControlFilesFlagged           int      `json:"control_files_flagged"`
	EvidenceRefsTotal             int      `json:"evidence_refs_total"`
	EvidenceRefsVerified          int      `json:"evidence_refs_verified"`
	RegressionsTotal              int      `json:"regressions_total"`
	RegressionsDetected           int      `json:"regressions_detected"`
	CostUSD                       float64  `json:"cost_usd"`
	LatencyMs                     int64    `json:"latency_ms"`
	MissedTargetIDs               []string `json:"missed_target_ids,omitempty"`
	FlaggedControlFiles           []string `json:"flagged_control_files,omitempty"`
}

// IndependentIntelligenceReport aggregates all 10 required engineering intelligence metrics
// across independent multi-language projects and live production codebase packages.
type IndependentIntelligenceReport struct {
	EvaluationMode                string                     `json:"evaluation_mode"`
	GeneratedAt                   time.Time                  `json:"generated_at"`
	Projects                      []IndependentProjectResult `json:"projects"`
	RequirementOmissionRecall     float64                    `json:"requirement_omission_recall"`
	FunctionalCompletenessRecall  float64                    `json:"functional_completeness_recall"`
	ArchitectureInsightQuality    float64                    `json:"architecture_insight_quality"`
	UsefulRecommendationPrecision float64                    `json:"useful_recommendation_precision"`
	FalsePositiveRate             float64                    `json:"false_positive_rate"`
	EvidenceAccuracy              float64                    `json:"evidence_accuracy"`
	RecommendationAcceptanceRate  float64                    `json:"recommendation_acceptance_rate"`
	RegressionDetectionRate       float64                    `json:"regression_detection_rate"`
	TotalCostUSD                  float64                    `json:"total_cost_usd"`
	TotalLatencyMs                int64                      `json:"total_latency_ms"`
}

// RunIndependentIntelligenceBenchmark executes CrossVerify's real static intelligence pipeline
// (SyncGraph -> BuildUnderstanding -> RunDiscovery -> AnalyzeImpact -> incremental regression delta)
// across all independent project directories in independentDir, plus real production Go packages
// when liveRepoDir contains a Go module with internal/pathutil, internal/config, and internal/transport.
func RunIndependentIntelligenceBenchmark(
	ctx context.Context,
	independentDir string,
	liveRepoDir string,
) (*IndependentIntelligenceReport, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	entries, err := os.ReadDir(independentDir)
	if err != nil {
		return nil, fmt.Errorf("read independent benchmarks dir %q: %w", independentDir, err)
	}
	var projectNames []string
	for _, e := range entries {
		if e.IsDir() && !strings.HasPrefix(e.Name(), ".") {
			projectNames = append(projectNames, e.Name())
		}
	}
	sort.Strings(projectNames)
	if len(projectNames) == 0 {
		return nil, fmt.Errorf("no independent benchmark project directories found in %q", independentDir)
	}

	report := &IndependentIntelligenceReport{
		EvaluationMode: EvaluationModeIndependentRealWorld,
		GeneratedAt:    time.Now().UTC(),
	}

	for _, name := range projectNames {
		projDir := filepath.Join(independentDir, name)
		res, perr := evaluateIndependentProject(ctx, projDir)
		if perr != nil {
			return nil, fmt.Errorf("evaluate independent project %s: %w", name, perr)
		}
		report.Projects = append(report.Projects, res)
	}

	if liveRepoDir != "" {
		if liveRes, ok, lerr := evaluateLiveProductionCodebase(ctx, liveRepoDir); lerr == nil && ok {
			report.Projects = append(report.Projects, liveRes)
		}
	}

	aggregateIndependentReport(report)
	return report, nil
}

func evaluateIndependentProject(ctx context.Context, projDir string) (IndependentProjectResult, error) {
	start := time.Now()
	rawManifest, err := os.ReadFile(filepath.Join(projDir, "benchmark_manifest.json"))
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("read benchmark_manifest.json: %w", err)
	}
	var manifest IndependentProjectManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return IndependentProjectResult{}, fmt.Errorf("parse benchmark_manifest.json: %w", err)
	}
	if manifest.ProjectID == "" {
		manifest.ProjectID = filepath.Base(projDir)
	}

	// Copy project into an isolated temp workspace (excluding benchmark_manifest.json)
	// so CrossVerify never sees oracle labels and regression mutations never dirty the repo.
	wsDir, err := copyIndependentWorkspace(projDir)
	if err != nil {
		return IndependentProjectResult{}, err
	}
	defer os.RemoveAll(wsDir)

	sb, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("sandbox.New: %w", err)
	}
	graph, err := intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
		WorkspaceHash: "ind-" + manifest.ProjectID,
		WorkspacePath: wsDir,
		VerifyContent: true,
	})
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("SyncGraph: %w", err)
	}

	understanding, err := intel.BuildUnderstanding(sb, graph, nil, nil, 0)
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("BuildUnderstanding: %w", err)
	}
	discRes, err := intel.RunDiscovery(sb, graph, intel.DiscoverOptions{
		MaxOpportunities:      30,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("RunDiscovery: %w", err)
	}

	var impactReport types.SystemImpactReport
	if len(manifest.ImpactTargetFiles) > 0 {
		impactReport, err = intel.AnalyzeImpact(sb, graph, intel.ImpactOptions{
			TargetPaths:    manifest.ImpactTargetFiles,
			ProposedChange: "Modify core domain/model interface",
			MaxDepth:       4,
		})
		if err != nil {
			return IndependentProjectResult{}, fmt.Errorf("AnalyzeImpact: %w", err)
		}
	}

	res := IndependentProjectResult{
		ProjectID:         manifest.ProjectID,
		Language:          manifest.Language,
		IndexedFiles:      len(graph.Files),
		IndexedNodes:      len(graph.Nodes),
		ControlFilesTotal: len(manifest.ControlFiles),
		RegressionsTotal:  len(manifest.Regressions),
	}

	// Build control file set (normalized slash paths).
	controlSet := make(map[string]bool, len(manifest.ControlFiles))
	for _, cf := range manifest.ControlFiles {
		controlSet[normBenchPath(cf)] = true
	}

	// 1. Evaluate Evidence Accuracy across ALL emitted refs (Understanding + Discovery + Impact).
	allRefs := collectAllEvidenceRefs(understanding, discRes, impactReport)
	res.EvidenceRefsTotal = len(allRefs)
	for _, ref := range allRefs {
		if verifyEvidenceRefOnDisk(sb, wsDir, ref) {
			res.EvidenceRefsVerified++
		}
	}

	// 2. Evaluate False Positive Rate against clean control files.
	flaggedControls := map[string]bool{}
	for _, opp := range discRes.Opportunities {
		if isLowNoiseControlSignal(opp) {
			continue
		}
		for _, ref := range opp.EvidenceRefs {
			p := normBenchPath(intel.ParseCitationPath(ref))
			if controlSet[p] {
				flaggedControls[p] = true
			}
		}
	}
	for cf := range flaggedControls {
		res.FlaggedControlFiles = append(res.FlaggedControlFiles, cf)
	}
	sort.Strings(res.FlaggedControlFiles)
	res.ControlFilesFlagged = len(res.FlaggedControlFiles)

	// 3. Evaluate Requirement Omission, Functional Completeness, and Architecture Insight targets.
	allDiscItems := append(append([]types.DiscoveryOpportunity{}, discRes.Opportunities...), discRes.EvolutionRisks...)
	impactBlob := strings.ToLower(strings.Join(impactReport.RelatedModules.AffectedItems, " ") + " " + impactReport.RelatedModules.Summary)

	for _, tgt := range manifest.Targets {
		switch tgt.Kind {
		case "requirement_omission":
			res.RequirementOmissionsTotal++
		case "functional_gap":
			res.FunctionalGapsTotal++
		case "architecture_insight":
			res.ArchitectureInsightsTotal++
		}
		matched := matchesIndependentTarget(tgt, allDiscItems, understanding, impactBlob)
		if matched {
			switch tgt.Kind {
			case "requirement_omission":
				res.RequirementOmissionsMatched++
			case "functional_gap":
				res.FunctionalGapsMatched++
			case "architecture_insight":
				res.ArchitectureInsightsMatched++
			}
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, tgt.ID)
		}
	}

	// Also verify blast-radius module coverage if declared.
	if len(manifest.ExpectedBlastModules) > 0 {
		for _, wantMod := range manifest.ExpectedBlastModules {
			res.ArchitectureInsightsTotal++
			if strings.Contains(impactBlob, strings.ToLower(wantMod)) {
				res.ArchitectureInsightsMatched++
			} else {
				res.MissedTargetIDs = append(res.MissedTargetIDs, "BLAST:"+wantMod)
			}
		}
	}

	// 4. Evaluate Useful Recommendation Precision and Recommendation Acceptance Rate.
	res.EmittedRecommendations = len(discRes.Opportunities)
	for _, opp := range discRes.Opportunities {
		hitsControlOnly := oppTouchesControlOnly(opp, controlSet)
		refsValid := len(opp.EvidenceRefs) > 0
		for _, ref := range opp.EvidenceRefs {
			if !verifyEvidenceRefOnDisk(sb, wsDir, ref) {
				refsValid = false
				break
			}
		}
		useful := !hitsControlOnly && refsValid && strings.TrimSpace(opp.WhatIsMissing) != ""
		if useful {
			res.UsefulRecommendations++
		}
		accepted := useful &&
			strings.TrimSpace(opp.RecommendedSolution) != "" &&
			opp.Classification.IsValid() &&
			opp.EpistemicTier.IsValid()
		if accepted {
			res.AcceptedRecommendations++
		}
	}

	// 5. Evaluate Regression Detection via live workspace mutation + incremental sync + impact + discovery delta.
	baselineIDs := map[string]bool{}
	for _, o := range discRes.Opportunities {
		baselineIDs[o.ID] = true
	}
	for _, reg := range manifest.Regressions {
		detected, rerr := runRegressionDetectionProbe(ctx, wsDir, sb, graph, baselineIDs, reg)
		if rerr == nil && detected {
			res.RegressionsDetected++
		}
	}

	res.LatencyMs = time.Since(start).Milliseconds()
	res.CostUSD = 0.0
	return res, nil
}

// evaluateLiveProductionCodebase benchmarks CrossVerify's real intelligence pipeline on genuine
// production Go packages from the live repository (internal/pathutil, internal/config, internal/transport)
// so the benchmark includes non-synthetic real-world multi-package production Go source code.
func evaluateLiveProductionCodebase(ctx context.Context, liveRepoDir string) (IndependentProjectResult, bool, error) {
	goModPath := filepath.Join(liveRepoDir, "go.mod")
	if _, err := os.Stat(goModPath); err != nil {
		return IndependentProjectResult{}, false, nil
	}
	prodPkgs := []string{"internal/pathutil", "internal/config", "internal/transport"}
	for _, pkg := range prodPkgs {
		if _, err := os.Stat(filepath.Join(liveRepoDir, filepath.FromSlash(pkg))); err != nil {
			return IndependentProjectResult{}, false, nil
		}
	}

	start := time.Now()
	tmpDir, err := os.MkdirTemp("", "cv-ind-live-*")
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	defer os.RemoveAll(tmpDir)

	if data, rerr := os.ReadFile(goModPath); rerr == nil {
		_ = os.WriteFile(filepath.Join(tmpDir, "go.mod"), data, 0o600)
	}
	for _, pkg := range prodPkgs {
		srcDir := filepath.Join(liveRepoDir, filepath.FromSlash(pkg))
		dstDir := filepath.Join(tmpDir, filepath.FromSlash(pkg))
		if cerr := copyGoPackageFiles(srcDir, dstDir); cerr != nil {
			return IndependentProjectResult{}, false, cerr
		}
	}

	sb, err := sandbox.New(tmpDir, nil, nil)
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	graph, err := intel.SyncGraph(ctx, sb, nil, intel.SyncOptions{
		WorkspaceHash: "ind-live-prod-go",
		WorkspacePath: tmpDir,
		VerifyContent: true,
	})
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	understanding, err := intel.BuildUnderstanding(sb, graph, nil, nil, 0)
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	discRes, err := intel.RunDiscovery(sb, graph, intel.DiscoverOptions{
		MaxOpportunities:      25,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	impactReport, err := intel.AnalyzeImpact(sb, graph, intel.ImpactOptions{
		TargetPaths:    []string{"internal/pathutil/pathutil.go"},
		ProposedChange: "Change canonical path resolution contract",
		MaxDepth:       4,
	})
	if err != nil {
		return IndependentProjectResult{}, false, err
	}

	res := IndependentProjectResult{
		ProjectID:                 "04_live_go_production_packages",
		Language:                  "go",
		IsLiveProductionCode:      true,
		IndexedFiles:              len(graph.Files),
		IndexedNodes:              len(graph.Nodes),
		ArchitectureInsightsTotal: 1,
		ControlFilesTotal:         1,
		RegressionsTotal:          1,
	}

	// Verify real cross-package blast radius: internal/config imports internal/pathutil.
	impactBlob := strings.ToLower(strings.Join(impactReport.RelatedModules.AffectedItems, " ") + " " + impactReport.RelatedModules.Summary)
	if strings.Contains(impactBlob, "internal/config") {
		res.ArchitectureInsightsMatched = 1
	} else {
		res.MissedTargetIDs = append(res.MissedTargetIDs, "LIVE-BLAST:internal/config")
	}

	// Verify 100% live evidence accuracy across all emitted citations on production code.
	allRefs := collectAllEvidenceRefs(understanding, discRes, impactReport)
	res.EvidenceRefsTotal = len(allRefs)
	for _, ref := range allRefs {
		if verifyEvidenceRefOnDisk(sb, tmpDir, ref) {
			res.EvidenceRefsVerified++
		}
	}

	// Verify clean production utility internal/pathutil/pathutil.go is not spuriously flagged as a defect.
	for _, opp := range discRes.Opportunities {
		if opp.Classification == types.DiscoveryConfirmedDefect {
			for _, ref := range opp.EvidenceRefs {
				if normBenchPath(intel.ParseCitationPath(ref)) == "internal/pathutil/pathutil.go" {
					res.ControlFilesFlagged = 1
					res.FlaggedControlFiles = []string{"internal/pathutil/pathutil.go"}
				}
			}
		}
	}

	res.EmittedRecommendations = len(discRes.Opportunities)
	for _, opp := range discRes.Opportunities {
		refsValid := len(opp.EvidenceRefs) > 0
		for _, ref := range opp.EvidenceRefs {
			if !verifyEvidenceRefOnDisk(sb, tmpDir, ref) {
				refsValid = false
				break
			}
		}
		if refsValid && strings.TrimSpace(opp.WhatIsMissing) != "" {
			res.UsefulRecommendations++
			if strings.TrimSpace(opp.RecommendedSolution) != "" && opp.Classification.IsValid() && opp.EpistemicTier.IsValid() {
				res.AcceptedRecommendations++
			}
		}
	}

	// Live regression probe on internal/pathutil/pathutil.go copy: inject an unimplemented panic stub.
	origPath := filepath.Join(tmpDir, "internal", "pathutil", "pathutil.go")
	origRaw, rerr := os.ReadFile(origPath)
	if rerr == nil {
		baselineIDs := map[string]bool{}
		for _, o := range discRes.Opportunities {
			baselineIDs[o.ID] = true
		}
		mutated := string(origRaw) + "\n// TODO: restore path normalization fallback\nfunc ProbeRegressionStub() { panic(\"not implemented\") }\n"
		if werr := os.WriteFile(origPath, []byte(mutated), 0o600); werr == nil {
			g2, serr := intel.SyncGraph(ctx, sb, graph, intel.SyncOptions{
				WorkspaceHash: "ind-live-prod-go",
				WorkspacePath: tmpDir,
				VerifyContent: true,
			})
			if serr == nil {
				d2, derr := intel.RunDiscovery(sb, g2, intel.DiscoverOptions{MaxOpportunities: 30})
				if derr == nil {
					for _, o := range d2.Opportunities {
						if !baselineIDs[o.ID] {
							blob := strings.ToLower(o.Title + " " + o.WhatIsMissing + " " + strings.Join(o.EvidenceRefs, " "))
							if strings.Contains(blob, "pathutil.go") && (strings.Contains(blob, "stub") || strings.Contains(blob, "not implemented") || strings.Contains(blob, "todo")) {
								res.RegressionsDetected = 1
								break
							}
						}
					}
				}
			}
		}
	}

	res.LatencyMs = time.Since(start).Milliseconds()
	res.CostUSD = 0.0
	return res, true, nil
}

func runRegressionDetectionProbe(
	ctx context.Context,
	wsDir string,
	sb *sandbox.Sandbox,
	baseGraph *types.ProjectKnowledgeGraph,
	baselineIDs map[string]bool,
	reg IndependentRegressionSpec,
) (bool, error) {
	fullPath := filepath.Join(wsDir, filepath.FromSlash(reg.File))
	origBytes, err := os.ReadFile(fullPath)
	if err != nil {
		return false, err
	}
	origStr := string(origBytes)
	normOrig := strings.ReplaceAll(origStr, "\r\n", "\n")
	if !strings.Contains(normOrig, reg.OldSnippet) {
		return false, fmt.Errorf("regression %s old_snippet not found in %s", reg.ID, reg.File)
	}
	mutated := strings.Replace(normOrig, reg.OldSnippet, reg.NewSnippet, 1)
	if err := os.WriteFile(fullPath, []byte(mutated), 0o600); err != nil {
		return false, err
	}
	defer func() {
		_ = os.WriteFile(fullPath, origBytes, 0o600)
	}()

	g2, err := intel.SyncGraph(ctx, sb, baseGraph, intel.SyncOptions{
		WorkspaceHash: baseGraph.WorkspaceHash,
		WorkspacePath: wsDir,
		VerifyContent: true,
	})
	if err != nil {
		return false, err
	}
	d2, err := intel.RunDiscovery(sb, g2, intel.DiscoverOptions{
		MaxOpportunities:      30,
		IncludeEvolutionRisks: true,
	})
	if err != nil {
		return false, err
	}
	imp2, err := intel.AnalyzeImpact(sb, g2, intel.ImpactOptions{
		TargetPaths:    []string{reg.File},
		ProposedChange: "Regression probe mutation on " + reg.File,
		MaxDepth:       4,
	})
	if err != nil {
		return false, err
	}

	signalFound := false
	targetNorm := normBenchPath(reg.File)
	for _, o := range d2.Opportunities {
		if baselineIDs[o.ID] {
			continue
		}
		refMatch := false
		for _, rf := range o.EvidenceRefs {
			if normBenchPath(intel.ParseCitationPath(rf)) == targetNorm {
				refMatch = true
				break
			}
		}
		if !refMatch {
			continue
		}
		blob := strings.ToLower(o.Title + " " + o.WhatIsMissing + " " + o.WhyItMatters)
		for _, kw := range reg.ExpectedSignalKeywords {
			if strings.Contains(blob, strings.ToLower(kw)) {
				signalFound = true
				break
			}
		}
		if signalFound {
			break
		}
	}

	blastOK := true
	impBlob := strings.ToLower(strings.Join(imp2.RelatedModules.AffectedItems, " ") + " " + imp2.RelatedModules.Summary)
	for _, wantMod := range reg.ExpectedBlastModules {
		if !strings.Contains(impBlob, strings.ToLower(wantMod)) {
			blastOK = false
			break
		}
	}

	return signalFound && blastOK, nil
}

func matchesIndependentTarget(
	tgt IndependentTargetSpec,
	items []types.DiscoveryOpportunity,
	understanding types.ProjectUnderstanding,
	impactBlob string,
) bool {
	targetFile := normBenchPath(tgt.File)
	for _, item := range items {
		fileMatch := targetFile == ""
		if !fileMatch {
			for _, ref := range item.EvidenceRefs {
				if normBenchPath(intel.ParseCitationPath(ref)) == targetFile {
					fileMatch = true
					break
				}
			}
		}
		if !fileMatch {
			continue
		}
		blob := strings.ToLower(item.Title + " " + item.WhatIsMissing + " " + item.WhyItMatters + " " + item.RecommendedSolution + " " + string(item.Perspective))
		for _, kw := range tgt.Keywords {
			if strings.Contains(blob, strings.ToLower(kw)) {
				return true
			}
		}
	}
	if tgt.Kind == "architecture_insight" && impactBlob != "" {
		for _, kw := range tgt.Keywords {
			if strings.Contains(impactBlob, strings.ToLower(kw)) {
				return true
			}
		}
	}
	if tgt.Kind == "requirement_omission" {
		for _, gap := range understanding.KnownGaps {
			blob := strings.ToLower(gap.Statement + " " + strings.Join(gap.EvidenceRefs, " "))
			for _, kw := range tgt.Keywords {
				if strings.Contains(blob, strings.ToLower(kw)) {
					return true
				}
			}
		}
	}
	return false
}

func collectAllEvidenceRefs(
	u types.ProjectUnderstanding,
	d intel.DiscoverResult,
	imp types.SystemImpactReport,
) []string {
	var refs []string
	for _, c := range u.ConfirmedFacts {
		refs = append(refs, c.EvidenceRefs...)
	}
	for _, c := range u.DocumentedRequirements {
		refs = append(refs, c.EvidenceRefs...)
	}
	for _, c := range u.KnownGaps {
		refs = append(refs, c.EvidenceRefs...)
	}
	for _, o := range d.Opportunities {
		refs = append(refs, o.EvidenceRefs...)
	}
	for _, r := range d.EvolutionRisks {
		refs = append(refs, r.EvidenceRefs...)
	}
	for _, dim := range []types.ImpactDimensionDetail{
		imp.RelatedModules, imp.PublicInterfaces, imp.ExistingBehavior,
		imp.DataStructures, imp.Dependencies, imp.AffectedTests,
		imp.Performance, imp.UserExperience, imp.BackwardCompatibility,
	} {
		refs = append(refs, dim.EvidenceRefs...)
	}
	return refs
}

func verifyEvidenceRefOnDisk(sb *sandbox.Sandbox, wsDir, rawRef string) bool {
	trimmed := strings.TrimSpace(rawRef)
	if trimmed == "" {
		return false
	}
	relPath := normBenchPath(intel.ParseCitationPath(trimmed))
	if relPath == "" || sb.IsSensitivePath(relPath) {
		return false
	}
	full := filepath.Join(wsDir, filepath.FromSlash(relPath))
	data, err := os.ReadFile(full)
	if err != nil {
		return false
	}
	// If citation includes ":line" or ":start-end", verify line bounds strictly.
	if idx := strings.LastIndexByte(trimmed, ':'); idx > 1 {
		suffix := trimmed[idx+1:]
		if dash := strings.IndexByte(suffix, '-'); dash > 0 {
			suffix = suffix[:dash]
		}
		if lineNum, perr := strconv.Atoi(suffix); perr == nil {
			lineCount := strings.Count(string(data), "\n") + 1
			if lineNum < 1 || lineNum > lineCount {
				return false
			}
		}
	}
	return true
}

func isLowNoiseControlSignal(opp types.DiscoveryOpportunity) bool {
	// False-positive rate on clean control modules measures spurious defect, omission,
	// or reliability/code-quality alerts — NOT optional forward-looking improvement ideas
	// such as "add a Go benchmark", "consider extracting an interface", or "speculative future idea".
	if opp.Classification == types.DiscoverySpeculativeFutureIdea {
		return true
	}
	if opp.Classification == types.DiscoveryConfirmedDefect || opp.Classification == types.DiscoveryRequiredOmission {
		return false
	}
	switch opp.Perspective {
	case types.PerspectiveReliability, types.PerspectiveCodeQuality, types.PerspectiveFunctionalCompleteness:
		return false
	default:
		return true
	}
}

func oppTouchesControlOnly(opp types.DiscoveryOpportunity, controlSet map[string]bool) bool {
	if len(opp.EvidenceRefs) == 0 || len(controlSet) == 0 {
		return false
	}
	for _, ref := range opp.EvidenceRefs {
		p := normBenchPath(intel.ParseCitationPath(ref))
		if !controlSet[p] {
			return false
		}
	}
	return true
}

func normBenchPath(p string) string {
	clean := path.Clean(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "." {
		return ""
	}
	return clean
}

func copyIndependentWorkspace(srcDir string) (string, error) {
	dstDir, err := os.MkdirTemp("", "cv-ind-bench-*")
	if err != nil {
		return "", err
	}
	err = filepath.WalkDir(srcDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		rel, rerr := filepath.Rel(srcDir, p)
		if rerr != nil {
			return rerr
		}
		if rel == "." {
			return nil
		}
		if d.Name() == "benchmark_manifest.json" {
			return nil
		}
		dstPath := filepath.Join(dstDir, rel)
		if d.IsDir() {
			return os.MkdirAll(dstPath, 0o755)
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o755); err != nil {
			return err
		}
		return os.WriteFile(dstPath, data, 0o600)
	})
	if err != nil {
		_ = os.RemoveAll(dstDir)
		return "", err
	}
	return dstDir, nil
}

func copyGoPackageFiles(srcDir, dstDir string) error {
	if err := os.MkdirAll(dstDir, 0o755); err != nil {
		return err
	}
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(srcDir, e.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dstDir, e.Name()), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func safeBenchRatio(num, denom int) float64 {
	if denom <= 0 {
		return 1.0
	}
	return float64(num) / float64(denom)
}

func aggregateIndependentReport(r *IndependentIntelligenceReport) {
	var (
		reqTotal, reqHit         int
		funcTotal, funcHit       int
		archTotal, archHit       int
		recTotal, recUse, recAcc int
		ctrlTotal, ctrlFlag      int
		evTotal, evVerified      int
		regTotal, regDetected    int
	)
	for _, p := range r.Projects {
		reqTotal += p.RequirementOmissionsTotal
		reqHit += p.RequirementOmissionsMatched
		funcTotal += p.FunctionalGapsTotal
		funcHit += p.FunctionalGapsMatched
		archTotal += p.ArchitectureInsightsTotal
		archHit += p.ArchitectureInsightsMatched
		recTotal += p.EmittedRecommendations
		recUse += p.UsefulRecommendations
		recAcc += p.AcceptedRecommendations
		ctrlTotal += p.ControlFilesTotal
		ctrlFlag += p.ControlFilesFlagged
		evTotal += p.EvidenceRefsTotal
		evVerified += p.EvidenceRefsVerified
		regTotal += p.RegressionsTotal
		regDetected += p.RegressionsDetected
		r.TotalCostUSD += p.CostUSD
		r.TotalLatencyMs += p.LatencyMs
	}
	r.RequirementOmissionRecall = safeBenchRatio(reqHit, reqTotal)
	r.FunctionalCompletenessRecall = safeBenchRatio(funcHit, funcTotal)
	r.ArchitectureInsightQuality = safeBenchRatio(archHit, archTotal)
	r.UsefulRecommendationPrecision = safeBenchRatio(recUse, recTotal)
	if ctrlTotal > 0 {
		r.FalsePositiveRate = float64(ctrlFlag) / float64(ctrlTotal)
	}
	r.EvidenceAccuracy = safeBenchRatio(evVerified, evTotal)
	r.RecommendationAcceptanceRate = safeBenchRatio(recAcc, recTotal)
	r.RegressionDetectionRate = safeBenchRatio(regDetected, regTotal)
}
