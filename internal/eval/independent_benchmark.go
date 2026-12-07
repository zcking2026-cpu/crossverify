package eval

import (
	"bytes"
	"context"
	"crypto/sha256"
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

const independentProjectMaxOpportunities = 35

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

	oracleDir := filepath.Join(filepath.Dir(independentDir), filepath.Base(independentDir)+"_oracles")

	for _, name := range projectNames {
		projDir := filepath.Join(independentDir, name)
		res, perr := evaluateIndependentProject(ctx, projDir, oracleDir)
		if perr != nil {
			return nil, fmt.Errorf("evaluate independent project %s: %w", name, perr)
		}
		report.Projects = append(report.Projects, res)
	}

	if liveRepoDir != "" {
		liveResults, lerr := evaluateLiveProductionCodebases(ctx, liveRepoDir)
		if lerr != nil {
			return nil, fmt.Errorf("evaluate live production codebase %q: %w", liveRepoDir, lerr)
		}
		report.Projects = append(report.Projects, liveResults...)
	}

	aggregateIndependentReport(report)
	return report, nil
}

func resolveIndependentManifestPath(projDir, oracleDir string) (string, error) {
	if strings.TrimSpace(oracleDir) == "" {
		return "", fmt.Errorf("oracle directory is required for independent project %q", filepath.Base(projDir))
	}
	projName := filepath.Base(projDir)
	return filepath.Join(oracleDir, projName+".json"), nil
}

// verifyNoOracleLeakage walks projDir and fails closed if any file:
//   - matches benchmark_manifest.json or <projectName>.json (case-insensitive),
//   - matches the raw SHA-256 or canonicalized JSON SHA-256 of any .json file in oracleDir, or
//   - is a JSON file matching the IndependentProjectManifest oracle schema.
func verifyNoOracleLeakage(projDir, oracleDir string, projectNames ...string) error {
	forbidden := make([]string, 0, 1+len(projectNames))
	forbidden = append(forbidden, "benchmark_manifest.json")
	for _, name := range projectNames {
		trimmed := strings.TrimSpace(name)
		if trimmed != "" {
			forbidden = append(forbidden, trimmed+".json")
		}
	}

	oracleRawHashes, oracleCanonHashes, err := loadOracleContentHashes(oracleDir)
	if err != nil {
		return err
	}

	return filepath.WalkDir(projDir, func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			return nil
		}
		base := d.Name()
		for _, want := range forbidden {
			if strings.EqualFold(base, want) {
				return fmt.Errorf("oracle leakage: forbidden oracle file %q found inside fixture workspace %q (oracles must reside strictly in the sibling *_oracles directory)", p, projDir)
			}
		}

		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return fmt.Errorf("read fixture file %q during oracle-leakage check: %w", p, rerr)
		}
		rawHash := sha256.Sum256(raw)
		if oracleName, ok := oracleRawHashes[rawHash]; ok {
			return fmt.Errorf("oracle leakage: file %q inside fixture workspace %q matches sibling oracle %q by SHA-256 (oracles must reside strictly in the sibling *_oracles directory)", p, projDir, oracleName)
		}

		isJSONExt := strings.EqualFold(filepath.Ext(base), ".json")
		trimmed := bytes.TrimSpace(raw)
		if isJSONExt || bytes.HasPrefix(trimmed, []byte("{")) {
			if canonHash, ok := canonicalJSONSHA256(raw); ok {
				if oracleName, matched := oracleCanonHashes[canonHash]; matched {
					return fmt.Errorf("oracle leakage: file %q inside fixture workspace %q matches sibling oracle %q by canonicalized JSON SHA-256 (oracles must reside strictly in the sibling *_oracles directory)", p, projDir, oracleName)
				}
			}
			if isJSONExt && looksLikeIndependentOracleJSON(raw) {
				return fmt.Errorf("oracle leakage: JSON file %q inside fixture workspace %q matches IndependentProjectManifest oracle schema (oracles must reside strictly in the sibling *_oracles directory)", p, projDir)
			}
		}
		return nil
	})
}

func loadOracleContentHashes(oracleDir string) (map[[32]byte]string, map[[32]byte]string, error) {
	rawHashes := make(map[[32]byte]string)
	canonHashes := make(map[[32]byte]string)
	if strings.TrimSpace(oracleDir) == "" {
		return rawHashes, canonHashes, nil
	}
	entries, err := os.ReadDir(oracleDir)
	if err != nil {
		if os.IsNotExist(err) {
			return rawHashes, canonHashes, nil
		}
		return nil, nil, fmt.Errorf("read oracle directory %q: %w", oracleDir, err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(filepath.Ext(entry.Name()), ".json") {
			continue
		}
		oraclePath := filepath.Join(oracleDir, entry.Name())
		raw, rerr := os.ReadFile(oraclePath)
		if rerr != nil {
			return nil, nil, fmt.Errorf("read oracle file %q: %w", oraclePath, rerr)
		}
		rawHashes[sha256.Sum256(raw)] = entry.Name()
		if canonHash, ok := canonicalJSONSHA256(raw); ok {
			canonHashes[canonHash] = entry.Name()
		}
	}
	return rawHashes, canonHashes, nil
}

func canonicalJSONSHA256(raw []byte) ([32]byte, bool) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return [32]byte{}, false
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return [32]byte{}, false
	}
	return sha256.Sum256(canon), true
}

func looksLikeIndependentOracleJSON(raw []byte) bool {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(raw, &top); err != nil {
		return false
	}
	var manifest IndependentProjectManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return false
	}
	_, hasTargets := top["targets"]
	_, hasOracle := top["recommendation_oracle"]
	if hasTargets && hasOracle {
		return true
	}
	return len(manifest.Targets) > 0 || len(manifest.RecommendationOracle) > 0
}

func evaluateIndependentProject(ctx context.Context, projDir, oracleDir string) (IndependentProjectResult, error) {
	start := time.Now()
	projName := filepath.Base(projDir)
	if err := verifyNoOracleLeakage(projDir, oracleDir, projName); err != nil {
		return IndependentProjectResult{}, err
	}
	manifestPath, err := resolveIndependentManifestPath(projDir, oracleDir)
	if err != nil {
		return IndependentProjectResult{}, err
	}
	rawManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		return IndependentProjectResult{}, fmt.Errorf("read oracle manifest (%s): %w", manifestPath, err)
	}
	var manifest IndependentProjectManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return IndependentProjectResult{}, fmt.Errorf("parse oracle manifest (%s): %w", manifestPath, err)
	}
	if manifest.ProjectID == "" {
		manifest.ProjectID = projName
	}
	if !strings.EqualFold(manifest.ProjectID, projName) {
		if err := verifyNoOracleLeakage(projDir, oracleDir, manifest.ProjectID); err != nil {
			return IndependentProjectResult{}, err
		}
	}

	// Copy project into an isolated temp workspace so regression mutations never dirty the repo.
	// Oracle separation has already been enforced fail-closed via verifyNoOracleLeakage.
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
		MaxOpportunities:      independentProjectMaxOpportunities,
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

	// 3. Evaluate Requirement Omission, Functional Completeness, and Architecture Insight targets
	// strictly against non-speculative discovery opportunities (symmetrical with precision scoring;
	// speculative EvolutionRisks are excluded from both recall and precision).
	for _, tgt := range manifest.Targets {
		switch tgt.Kind {
		case "requirement_omission":
			res.RequirementOmissionsTotal++
		case "functional_gap":
			res.FunctionalGapsTotal++
		case "architecture_insight":
			res.ArchitectureInsightsTotal++
		}
		matched := matchesIndependentTarget(tgt, discRes.Opportunities, understanding)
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

	// Score blast-radius module coverage separately from architecture discovery insights.
	for _, wantMod := range manifest.ExpectedBlastModules {
		res.BlastRadiusTotal++
		if matchesBlastModule(impactReport.RelatedModules.AffectedItems, wantMod) {
			res.BlastRadiusMatched++
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, "BLAST:"+wantMod)
		}
	}

	// 4. Evaluate Useful Recommendation Precision, Architecture Insight Precision, and
	// Recommendation Acceptance Rate against the independently authored project oracle rubric.
	res.EmittedRecommendations = len(discRes.Opportunities)
	for _, opp := range discRes.Opportunities {
		useful, accepted := scoreRecommendationAgainstOracle(opp, sb, wsDir, controlSet, manifest.RecommendationOracle)
		if useful {
			res.UsefulRecommendations++
		}
		if accepted {
			res.AcceptedRecommendations++
		}
	}
	res.ArchitectureInsightsEmitted, res.ArchitectureInsightsValid = scoreArchitectureInsightPrecision(
		discRes.Opportunities, sb, wsDir, controlSet, manifest.Targets, manifest.RecommendationOracle,
	)
	res.ArchitectureInsightPrecision = safePrecisionRatio(res.ArchitectureInsightsValid, res.ArchitectureInsightsEmitted)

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

type liveGoSliceSpec struct {
	projectID            string
	packages             []string
	impactTarget         string
	impactProposal       string
	expectedBlastModules []string
	controlFile          string
	regressionTargetFile string
	targets              []IndependentTargetSpec
	oracle               []RecommendationOracleRule
}

// evaluateLiveProductionCodebases benchmarks CrossVerify's real intelligence pipeline on two
// non-synthetic multi-package production Go slices from the live repository:
//  1. 06_live_crossverify_core_packages: internal/pathutil, internal/config, internal/transport
//  2. 07_live_crossverify_intel_collab_packages: internal/types, internal/roles, internal/collab, internal/gate, internal/intel
func evaluateLiveProductionCodebases(ctx context.Context, liveRepoDir string) ([]IndependentProjectResult, error) {
	goModPath := filepath.Join(liveRepoDir, "go.mod")
	goModInfo, err := os.Stat(goModPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat go.mod: %w", err)
	}
	if goModInfo.IsDir() {
		return nil, fmt.Errorf("go.mod path %q is a directory", goModPath)
	}

	slices := []liveGoSliceSpec{
		{
			projectID:            "06_live_crossverify_core_packages",
			packages:             []string{"internal/pathutil", "internal/config", "internal/transport"},
			impactTarget:         "internal/pathutil/pathutil.go",
			impactProposal:       "Change canonical path resolution contract",
			expectedBlastModules: []string{"internal/config"},
			controlFile:          "internal/pathutil/pathutil.go",
			regressionTargetFile: "internal/pathutil/pathutil.go",
			targets:              liveGoProductionTargets(),
			oracle:               liveGoProductionRecommendationOracle(),
		},
		{
			projectID:            "07_live_crossverify_intel_collab_packages",
			packages:             []string{"internal/types", "internal/roles", "internal/collab", "internal/gate", "internal/intel"},
			impactTarget:         "internal/types/intel.go",
			impactProposal:       "Change core engineering intelligence DTO and Knowledge Graph types",
			expectedBlastModules: []string{"internal/intel"},
			controlFile:          "internal/roles/router.go",
			regressionTargetFile: "internal/roles/router.go",
			targets:              liveGoIntelCollabTargets(),
			oracle:               liveGoIntelCollabRecommendationOracle(),
		},
	}

	var out []IndependentProjectResult
	for _, spec := range slices {
		res, ok, serr := evaluateSingleLiveGoSlice(ctx, liveRepoDir, goModPath, spec)
		if serr != nil {
			return nil, serr
		}
		if ok {
			out = append(out, res)
		}
	}
	return out, nil
}

func evaluateSingleLiveGoSlice(ctx context.Context, liveRepoDir, goModPath string, spec liveGoSliceSpec) (IndependentProjectResult, bool, error) {
	for _, pkg := range spec.packages {
		pkgPath := filepath.Join(liveRepoDir, filepath.FromSlash(pkg))
		pInfo, serr := os.Stat(pkgPath)
		if serr != nil {
			if os.IsNotExist(serr) {
				return IndependentProjectResult{}, false, nil
			}
			return IndependentProjectResult{}, false, fmt.Errorf("stat live package %s: %w", pkg, serr)
		}
		if !pInfo.IsDir() {
			return IndependentProjectResult{}, false, fmt.Errorf("live package %s is not a directory", pkg)
		}
	}

	start := time.Now()
	tmpDir, err := os.MkdirTemp("", "cv-ind-live-*")
	if err != nil {
		return IndependentProjectResult{}, false, err
	}
	defer os.RemoveAll(tmpDir)

	goModData, err := os.ReadFile(goModPath)
	if err != nil {
		return IndependentProjectResult{}, false, fmt.Errorf("read go.mod: %w", err)
	}
	if err := os.WriteFile(filepath.Join(tmpDir, "go.mod"), goModData, 0o600); err != nil {
		return IndependentProjectResult{}, false, fmt.Errorf("write temp go.mod: %w", err)
	}
	for _, pkg := range spec.packages {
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
		WorkspaceHash: "ind-" + spec.projectID,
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
		TargetPaths:    []string{spec.impactTarget},
		ProposedChange: spec.impactProposal,
		MaxDepth:       4,
	})
	if err != nil {
		return IndependentProjectResult{}, false, err
	}

	res := IndependentProjectResult{
		ProjectID:            spec.projectID,
		Language:             "go",
		IsLiveProductionCode: true,
		IndexedFiles:         len(graph.Files),
		IndexedNodes:         len(graph.Nodes),
		ControlFilesTotal:    1,
		RegressionsTotal:     1,
	}

	for _, wantMod := range spec.expectedBlastModules {
		res.BlastRadiusTotal++
		if matchesBlastModule(impactReport.RelatedModules.AffectedItems, wantMod) {
			res.BlastRadiusMatched++
		} else {
			res.MissedTargetIDs = append(res.MissedTargetIDs, "LIVE-BLAST:"+wantMod)
		}
	}

	for _, tgt := range spec.targets {
		switch tgt.Kind {
		case "requirement_omission":
			res.RequirementOmissionsTotal++
		case "functional_gap":
			res.FunctionalGapsTotal++
		case "architecture_insight":
			res.ArchitectureInsightsTotal++
		}
		if matchesIndependentTarget(tgt, discRes.Opportunities, understanding) {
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

	allRefs := collectAllEvidenceRefs(understanding, discRes, impactReport)
	res.EvidenceRefsTotal = len(allRefs)
	for _, ref := range allRefs {
		if verifyEvidenceRefOnDisk(sb, tmpDir, ref) {
			res.EvidenceRefsVerified++
		}
	}

	ctrlNorm := normBenchPath(spec.controlFile)
	controlSet := map[string]bool{ctrlNorm: true}
	for _, opp := range discRes.Opportunities {
		if opp.Classification == types.DiscoveryConfirmedDefect {
			for _, ref := range opp.EvidenceRefs {
				if normBenchPath(intel.ParseCitationPath(ref)) == ctrlNorm {
					res.ControlFilesFlagged = 1
					res.FlaggedControlFiles = []string{ctrlNorm}
				}
			}
		}
	}

	res.EmittedRecommendations = len(discRes.Opportunities)
	for _, opp := range discRes.Opportunities {
		useful, accepted := scoreRecommendationAgainstOracle(opp, sb, tmpDir, controlSet, spec.oracle)
		if useful {
			res.UsefulRecommendations++
		}
		if accepted {
			res.AcceptedRecommendations++
		}
	}
	res.ArchitectureInsightsEmitted, res.ArchitectureInsightsValid = scoreArchitectureInsightPrecision(
		discRes.Opportunities, sb, tmpDir, controlSet, spec.targets, spec.oracle,
	)
	res.ArchitectureInsightPrecision = safePrecisionRatio(res.ArchitectureInsightsValid, res.ArchitectureInsightsEmitted)

	// Live regression probe on control file copy: inject an unimplemented panic stub.
	origPath := filepath.Join(tmpDir, filepath.FromSlash(spec.regressionTargetFile))
	origBase := strings.ToLower(path.Base(spec.regressionTargetFile))
	origRaw, rerr := os.ReadFile(origPath)
	if rerr != nil {
		return IndependentProjectResult{}, false, fmt.Errorf("read live regression target %s: %w", spec.regressionTargetFile, rerr)
	}
	baselineIDs := map[string]bool{}
	for _, o := range discRes.Opportunities {
		baselineIDs[o.ID] = true
	}
	mutated := string(origRaw) + "\n// TODO: restore production fallback behavior\nfunc ProbeRegressionStub() { panic(\"not implemented\") }\n"
	if werr := os.WriteFile(origPath, []byte(mutated), 0o600); werr == nil {
		g2, serr := intel.SyncGraph(ctx, sb, graph, intel.SyncOptions{
			WorkspaceHash: "ind-" + spec.projectID,
			WorkspacePath: tmpDir,
			VerifyContent: true,
		})
		if serr == nil {
			d2, derr := intel.RunDiscovery(sb, g2, intel.DiscoverOptions{MaxOpportunities: 30})
			if derr == nil {
				for _, o := range d2.Opportunities {
					if !baselineIDs[o.ID] {
						blob := strings.ToLower(o.Title + " " + o.WhatIsMissing + " " + strings.Join(o.EvidenceRefs, " "))
						if strings.Contains(blob, origBase) && (strings.Contains(blob, "stub") || strings.Contains(blob, "not implemented") || strings.Contains(blob, "todo")) {
							res.RegressionsDetected = 1
							break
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
		MaxOpportunities:      independentProjectMaxOpportunities,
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

func liveGoProductionTargets() []IndependentTargetSpec {
	return []IndependentTargetSpec{
		{
			ID:                  "ARCH-LIVE-1",
			Kind:                "architecture_insight",
			File:                "internal/config/config.go",
			AllowedPerspectives: []string{string(types.PerspectiveArchitecture), string(types.PerspectiveMaintainability)},
			Keywords:            []string{"monolithic module", "concentrates high code volume", "high code volume", "maintainability decay"},
		},
	}
}

func liveGoProductionRecommendationOracle() []RecommendationOracleRule {
	return []RecommendationOracleRule{
		{
			ID:                  "ORC-LIVE-01",
			File:                "internal/config/",
			AllowedPerspectives: []string{string(types.PerspectiveCodeQuality)},
			Keywords:            []string{"simplification opportunity", "nesting depth", "parameters"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable complexity reduction in policy validation logic.",
		},
		{
			ID:                  "ORC-LIVE-02",
			File:                "internal/config/",
			AllowedPerspectives: []string{string(types.PerspectiveCodeQuality)},
			Keywords:            []string{"oversized source file", "modular decomposition"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable file decomposition for large multi-responsibility config/policy files.",
		},
		{
			ID:                  "ORC-LIVE-03",
			File:                "internal/config/",
			AllowedPerspectives: []string{string(types.PerspectiveMaintainability)},
			Keywords:            []string{"monolithic module", "concentrates high code volume"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable structural boundary insight on internal/config volume concentration.",
		},
		{
			ID:                  "ORC-LIVE-04",
			File:                "internal/config/",
			AllowedPerspectives: []string{string(types.PerspectiveCompatibility)},
			Keywords:            []string{"compatibility/contract tests", "golden schema"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Useful optional config schema contract hardening, deferred since unit tests already cover config.",
		},
		{
			ID:                  "ORC-LIVE-05",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectivePerformance)},
			Keywords:            []string{"lacks benchmark coverage", "zero benchmark* tests"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Useful optional benchmark observation; config loading and DTO packages are not hot-path bottlenecks.",
		},
		{
			ID:                  "ORC-LIVE-06",
			File:                "internal/config/",
			AllowedPerspectives: []string{string(types.PerspectiveExtensibility)},
			Keywords:            []string{"concrete-only boundary", "lacks interface abstractions"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Optional abstraction suggestion on config structs; useful context but not immediately accepted.",
		},
		{
			ID:                  "ORC-LIVE-07",
			File:                "internal/transport/",
			AllowedPerspectives: []string{string(types.PerspectiveExtensibility)},
			Keywords:            []string{"concrete-only boundary", "lacks interface abstractions"},
			Useful:              false,
			Acceptable:          false,
			Rationale:           "Transport DTO package intentionally exports serializable concrete structs rather than interfaces.",
		},
		{
			ID:                  "ORC-LIVE-08",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectiveProductOpportunities)},
			Keywords:            []string{"expose internal capabilities", "public cli/api surface"},
			Useful:              false,
			Acceptable:          false,
			Rationale:           "Internal utility, config, and DTO packages should not be exposed as direct external surfaces.",
		},
	}
}

func liveGoIntelCollabTargets() []IndependentTargetSpec {
	return []IndependentTargetSpec{
		{
			ID:                  "ARCH-LIVE-IC-1",
			Kind:                "architecture_insight",
			File:                "internal/intel/",
			AllowedPerspectives: []string{string(types.PerspectiveArchitecture), string(types.PerspectiveMaintainability)},
			Keywords:            []string{"monolithic module", "concentrates high code volume", "high code volume", "maintainability decay"},
		},
		{
			ID:                  "ARCH-LIVE-IC-2",
			Kind:                "architecture_insight",
			File:                "internal/types/",
			AllowedPerspectives: []string{string(types.PerspectiveArchitecture), string(types.PerspectiveMaintainability)},
			Keywords:            []string{"hotspot", "fan-in", "safeguard refactoring", "monolithic module", "high code volume"},
		},
	}
}

func liveGoIntelCollabRecommendationOracle() []RecommendationOracleRule {
	return []RecommendationOracleRule{
		{
			ID:                  "ORC-IC-01",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectiveCodeQuality)},
			Keywords:            []string{"simplification opportunity", "nesting depth", "parameters"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable complexity reduction in deep parsing/discovery/gate functions.",
		},
		{
			ID:                  "ORC-IC-02",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectiveCodeQuality)},
			Keywords:            []string{"oversized source file", "modular decomposition"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable decomposition suggestion for large intel/collab/gate files.",
		},
		{
			ID:                  "ORC-IC-03",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectiveMaintainability), string(types.PerspectiveArchitecture)},
			Keywords:            []string{"monolithic module", "concentrates high code volume", "safeguard refactoring", "hotspot", "fan-in"},
			Useful:              true,
			Acceptable:          true,
			Rationale:           "Actionable architectural volume/fan-in structural guidance.",
		},
		{
			ID:                  "ORC-IC-04",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectiveCompatibility)},
			Keywords:            []string{"compatibility/contract tests", "golden schema"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Useful optional schema compatibility reminder; deferred behind existing unit tests.",
		},
		{
			ID:                  "ORC-IC-05",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectivePerformance)},
			Keywords:            []string{"lacks benchmark coverage", "zero benchmark* tests", "performance bottleneck"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Useful optional benchmark observation; not immediately accepted.",
		},
		{
			ID:                  "ORC-IC-06",
			File:                "internal/intel/",
			AllowedPerspectives: []string{string(types.PerspectiveExtensibility)},
			Keywords:            []string{"concrete-only boundary", "lacks interface abstractions"},
			Useful:              true,
			Acceptable:          false,
			Rationale:           "Optional abstraction observation on internal/intel analyzers.",
		},
		{
			ID:                  "ORC-IC-07",
			File:                "internal/types/",
			AllowedPerspectives: []string{string(types.PerspectiveExtensibility)},
			Keywords:            []string{"concrete-only boundary", "lacks interface abstractions"},
			Useful:              false,
			Acceptable:          false,
			Rationale:           "internal/types intentionally exports concrete serializable domain structs rather than interfaces.",
		},
		{
			ID:                  "ORC-IC-08",
			File:                "internal/",
			AllowedPerspectives: []string{string(types.PerspectiveProductOpportunities)},
			Keywords:            []string{"expose internal capabilities", "public cli/api surface"},
			Useful:              false,
			Acceptable:          false,
			Rationale:           "Internal engine packages are already fronted by MCP/CLI and should not be exposed directly.",
		},
	}
}

// architectureInsightPerspectives defines the single canonical perspective set shared by
// BOTH architecture_insight target recall and ArchitectureInsightPrecision scoring.
func architectureInsightPerspectives() []string {
	return []string{
		string(types.PerspectiveArchitecture),
		string(types.PerspectiveMaintainability),
		string(types.PerspectiveExtensibility),
	}
}

func isArchitectureLensOpportunity(opp types.DiscoveryOpportunity) bool {
	return perspectiveAllowed(string(opp.Perspective), architectureInsightPerspectives())
}

// scoreArchitectureInsightPrecision evaluates precision over emitted non-speculative
// architectural/structural opportunities (architecture, maintainability, extensibility)
// against the separately authored oracle.
func scoreArchitectureInsightPrecision(
	opportunities []types.DiscoveryOpportunity,
	sb *sandbox.Sandbox,
	wsDir string,
	controlSet map[string]bool,
	targets []IndependentTargetSpec,
	oracle []RecommendationOracleRule,
) (emitted int, valid int) {
	seen := make(map[string]bool, len(opportunities))
	for _, opp := range opportunities {
		if !isArchitectureLensOpportunity(opp) {
			continue
		}
		key := opp.ID
		if key == "" {
			key = string(opp.Perspective) + "|" + opp.Title
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		emitted++

		useful, _ := scoreRecommendationAgainstOracle(opp, sb, wsDir, controlSet, oracle)
		if useful {
			valid++
			continue
		}
		// Also accept verified architecture_insight target matches when the insight has valid on-disk evidence.
		allRefsOK := len(opp.EvidenceRefs) > 0 && !oppTouchesControlOnly(opp, controlSet)
		for _, ref := range opp.EvidenceRefs {
			if !verifyEvidenceRefOnDisk(sb, wsDir, ref) {
				allRefsOK = false
				break
			}
		}
		if !allRefsOK {
			continue
		}
		for _, tgt := range targets {
			if tgt.Kind == "architecture_insight" && matchesIndependentTarget(tgt, []types.DiscoveryOpportunity{opp}, types.ProjectUnderstanding{}) {
				valid++
				break
			}
		}
	}
	return emitted, valid
}

func scoreRecommendationAgainstOracle(
	opp types.DiscoveryOpportunity,
	sb *sandbox.Sandbox,
	wsDir string,
	controlSet map[string]bool,
	oracle []RecommendationOracleRule,
) (useful bool, accepted bool) {
	if len(opp.EvidenceRefs) == 0 || len(oracle) == 0 {
		return false, false
	}
	if oppTouchesControlOnly(opp, controlSet) {
		return false, false
	}
	for _, ref := range opp.EvidenceRefs {
		if !verifyEvidenceRefOnDisk(sb, wsDir, ref) {
			return false, false
		}
	}
	blob := strings.ToLower(opp.Title + " " + opp.WhatIsMissing + " " + opp.WhyItMatters + " " + opp.RecommendedSolution)

	matchedUseful := false
	matchedAcceptable := false
	for _, rule := range oracle {
		if !recommendationMatchesOracleRule(opp, blob, rule) {
			continue
		}
		if !rule.Useful {
			// Explicit negative judgment vetoes usefulness and acceptance.
			return false, false
		}
		matchedUseful = true
		if rule.Acceptable {
			matchedAcceptable = true
		}
	}
	if !matchedUseful {
		return false, false
	}
	useful = true
	accepted = matchedAcceptable &&
		strings.TrimSpace(opp.WhatIsMissing) != "" &&
		strings.TrimSpace(opp.RecommendedSolution) != "" &&
		opp.Classification.IsValid() &&
		opp.EpistemicTier.IsValid()
	return useful, accepted
}

func recommendationMatchesOracleRule(opp types.DiscoveryOpportunity, blob string, rule RecommendationOracleRule) bool {
	if len(rule.AllowedPerspectives) > 0 && !perspectiveAllowed(string(opp.Perspective), rule.AllowedPerspectives) {
		return false
	}
	if strings.TrimSpace(rule.File) != "" && !evidenceRefsMatchPath(opp.EvidenceRefs, rule.File) {
		return false
	}
	return containsAnyKeyword(blob, rule.Keywords)
}

func defaultAllowedPerspectivesForTargetKind(kind string) []string {
	switch strings.ToLower(strings.TrimSpace(kind)) {
	case "architecture_insight":
		return architectureInsightPerspectives()
	case "requirement_omission":
		return []string{
			"requirement",
			string(types.PerspectiveFunctionalCompleteness),
			string(types.PerspectiveUserExperience),
		}
	case "functional_gap":
		return []string{
			string(types.PerspectiveFunctionalCompleteness),
			string(types.PerspectiveReliability),
			"error_handling",
			string(types.PerspectiveUserExperience),
		}
	default:
		return nil
	}
}

func perspectiveAllowed(persp string, allowed []string) bool {
	if len(allowed) == 0 {
		return true
	}
	p := strings.ToLower(strings.TrimSpace(persp))
	for _, cand := range allowed {
		if p == strings.ToLower(strings.TrimSpace(cand)) {
			return true
		}
	}
	return false
}

func evidenceRefsMatchPath(refs []string, targetPath string) bool {
	trimmed := strings.TrimSpace(targetPath)
	if trimmed == "" {
		return true
	}
	isPrefix := strings.HasSuffix(trimmed, "/") || strings.HasSuffix(trimmed, "\\")
	want := normBenchPath(trimmed)
	if want == "" {
		return true
	}
	for _, ref := range refs {
		p := normBenchPath(intel.ParseCitationPath(ref))
		if p == "" {
			continue
		}
		if p == want {
			return true
		}
		if isPrefix && strings.HasPrefix(p, want+"/") {
			return true
		}
	}
	return false
}

func containsAnyKeyword(blob string, keywords []string) bool {
	for _, kw := range keywords {
		kwLow := strings.ToLower(strings.TrimSpace(kw))
		if kwLow != "" && strings.Contains(blob, kwLow) {
			return true
		}
	}
	return false
}

func matchesBlastModule(affectedItems []string, wantMod string) bool {
	want := normBenchPath(wantMod)
	if want == "" {
		return false
	}
	for _, item := range affectedItems {
		norm := normBenchPath(item)
		if strings.EqualFold(norm, want) {
			return true
		}
	}
	return false
}

func matchesIndependentTarget(
	tgt IndependentTargetSpec,
	items []types.DiscoveryOpportunity,
	understanding types.ProjectUnderstanding,
) bool {
	allowedPersps := tgt.AllowedPerspectives
	if len(allowedPersps) == 0 {
		allowedPersps = defaultAllowedPerspectivesForTargetKind(tgt.Kind)
	}

	isArchTarget := strings.EqualFold(strings.TrimSpace(tgt.Kind), "architecture_insight")
	for _, item := range items {
		if isArchTarget && !isArchitectureLensOpportunity(item) {
			continue
		}
		if !perspectiveAllowed(string(item.Perspective), allowedPersps) {
			continue
		}
		if !evidenceRefsMatchPath(item.EvidenceRefs, tgt.File) {
			continue
		}
		blob := strings.ToLower(item.Title + " " + item.WhatIsMissing + " " + item.WhyItMatters + " " + item.RecommendedSolution)
		if containsAnyKeyword(blob, tgt.Keywords) {
			return true
		}
	}
	if tgt.Kind == "requirement_omission" {
		for _, gap := range understanding.KnownGaps {
			if !evidenceRefsMatchPath(gap.EvidenceRefs, tgt.File) {
				continue
			}
			blob := strings.ToLower(gap.Statement)
			if containsAnyKeyword(blob, tgt.Keywords) {
				return true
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
	if relPath == "" || (sb != nil && sb.IsSensitivePath(relPath)) {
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

// safePrecisionRatio returns 0.0 when denom <= 0 so zero emitted insights can never
// vacuously satisfy a positive precision floor.
func safePrecisionRatio(num, denom int) float64 {
	if denom <= 0 {
		return 0.0
	}
	return float64(num) / float64(denom)
}

func aggregateIndependentReport(r *IndependentIntelligenceReport) {
	var (
		reqTotal, reqHit         int
		funcTotal, funcHit       int
		archTotal, archHit       int
		archEmitted, archValid   int
		blastTotal, blastHit     int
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
		archEmitted += p.ArchitectureInsightsEmitted
		archValid += p.ArchitectureInsightsValid
		blastTotal += p.BlastRadiusTotal
		blastHit += p.BlastRadiusMatched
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
	r.ArchitectureInsightPrecision = safePrecisionRatio(archValid, archEmitted)
	r.BlastRadiusRecall = safeBenchRatio(blastHit, blastTotal)
	r.UsefulRecommendationPrecision = safeBenchRatio(recUse, recTotal)
	if ctrlTotal > 0 {
		r.FalsePositiveRate = float64(ctrlFlag) / float64(ctrlTotal)
	}
	r.EvidenceAccuracy = safeBenchRatio(evVerified, evTotal)
	r.RecommendationAcceptanceRate = safeBenchRatio(recAcc, recTotal)
	r.RegressionDetectionRate = safeBenchRatio(regDetected, regTotal)
}
