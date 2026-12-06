package eval

import (
	"context"
	"path/filepath"
	"testing"
)

func TestIndependentRealWorldIntelligenceBenchmark(t *testing.T) {
	repoRoot, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatalf("resolve repo root: %v", err)
	}
	indDir := filepath.Join(repoRoot, "testdata", "benchmarks_independent")

	report, err := RunIndependentIntelligenceBenchmark(context.Background(), indDir, repoRoot)
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
	}
	if report == nil || len(report.Projects) < 4 {
		t.Fatalf("expected at least 4 independent benchmark projects (3 multi-language + 1 live Go production codebase), got %+v", report)
	}

	for _, p := range report.Projects {
		t.Logf("project=%s lang=%s live=%t files=%d nodes=%d req=%d/%d func=%d/%d arch=%d/%d rec=%d(useful=%d,acc=%d) ctrl_fp=%d/%d ev=%d/%d reg=%d/%d latency=%dms missed=%v flagged_ctrl=%v",
			p.ProjectID, p.Language, p.IsLiveProductionCode, p.IndexedFiles, p.IndexedNodes,
			p.RequirementOmissionsMatched, p.RequirementOmissionsTotal,
			p.FunctionalGapsMatched, p.FunctionalGapsTotal,
			p.ArchitectureInsightsMatched, p.ArchitectureInsightsTotal,
			p.EmittedRecommendations, p.UsefulRecommendations, p.AcceptedRecommendations,
			p.ControlFilesFlagged, p.ControlFilesTotal,
			p.EvidenceRefsVerified, p.EvidenceRefsTotal,
			p.RegressionsDetected, p.RegressionsTotal,
			p.LatencyMs, p.MissedTargetIDs, p.FlaggedControlFiles,
		)
	}
	t.Logf("AGGREGATE: req_omission=%.3f func_complete=%.3f arch_quality=%.3f useful_prec=%.3f fpr=%.3f ev_acc=%.3f accept=%.3f reg_detect=%.3f cost=$%.4f latency=%dms",
		report.RequirementOmissionRecall,
		report.FunctionalCompletenessRecall,
		report.ArchitectureInsightQuality,
		report.UsefulRecommendationPrecision,
		report.FalsePositiveRate,
		report.EvidenceAccuracy,
		report.RecommendationAcceptanceRate,
		report.RegressionDetectionRate,
		report.TotalCostUSD,
		report.TotalLatencyMs,
	)

	if report.EvidenceAccuracy < 0.99 {
		t.Fatalf("expected EvidenceAccuracy >= 0.99, got %.3f", report.EvidenceAccuracy)
	}
	if report.FalsePositiveRate > 0.25 {
		t.Fatalf("expected FalsePositiveRate <= 0.25 on clean control modules, got %.3f", report.FalsePositiveRate)
	}
	if report.RequirementOmissionRecall < 0.66 {
		t.Fatalf("expected RequirementOmissionRecall >= 0.66, got %.3f", report.RequirementOmissionRecall)
	}
	if report.FunctionalCompletenessRecall < 0.70 {
		t.Fatalf("expected FunctionalCompletenessRecall >= 0.70, got %.3f", report.FunctionalCompletenessRecall)
	}
	if report.ArchitectureInsightQuality < 0.70 {
		t.Fatalf("expected ArchitectureInsightQuality >= 0.70, got %.3f", report.ArchitectureInsightQuality)
	}
	if report.UsefulRecommendationPrecision < 0.80 {
		t.Fatalf("expected UsefulRecommendationPrecision >= 0.80, got %.3f", report.UsefulRecommendationPrecision)
	}
	if report.RecommendationAcceptanceRate < 0.80 {
		t.Fatalf("expected RecommendationAcceptanceRate >= 0.80, got %.3f", report.RecommendationAcceptanceRate)
	}
	if report.RegressionDetectionRate < 0.75 {
		t.Fatalf("expected RegressionDetectionRate >= 0.75, got %.3f", report.RegressionDetectionRate)
	}
}
