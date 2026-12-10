package eval

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/config"
)

func boolPtr(v bool) *bool { return &v }

func makePhase9SampleMultiArmReport() *IndependentIntelligenceReport {
	return &IndependentIntelligenceReport{
		EvaluationMode: EvaluationModeIndependentLiveModelAssisted,
		GeneratedAt:    time.Now().UTC(),
		Projects: []IndependentProjectResult{
			{
				ProjectID:          "case_alpha_go",
				Language:           "go",
				IsExternalOSSSlice: true,
				EmittedFindings: []EvaluatedFindingItem{
					{
						ID:             "st-a1",
						Title:          "Missing nil guard on handler",
						Perspective:    "reliability",
						Summary:        "Handler dereferences optional header",
						Recommendation: "Validate header before use",
						EvidenceRefs:   []string{"handler.go:12"},
					},
					{
						ID:             "st-a2",
						Title:          "Spurious style warning",
						Perspective:    "maintainability",
						Summary:        "Minor naming preference",
						Recommendation: "Rename local helper",
						EvidenceRefs:   []string{"handler.go:25"},
					},
				},
			},
			{
				ProjectID: "case_beta_py",
				Language:  "python",
				EmittedFindings: []EvaluatedFindingItem{
					{
						ID:             "st-b1",
						Title:          "Missing timeout in HTTP worker",
						Perspective:    "functional_completeness",
						Summary:        "Client call omits timeout",
						Recommendation: "Set bounded timeout",
						EvidenceRefs:   []string{"worker.py:18"},
					},
				},
			},
		},
		ModelAssisted: &ModelAssistedBenchmarkReport{
			Executed: true,
			SingleModel: &ArmBenchmarkSummary{
				Arm:      "single_model",
				Executed: true,
				Projects: []IndependentProjectResult{
					{
						ProjectID: "case_alpha_go",
						Language:  "go",
						EmittedFindings: []EvaluatedFindingItem{
							{
								ID:             "sm-a1",
								Title:          "Missing context deadline propagation",
								Perspective:    "functional_completeness",
								Summary:        "Context ignored during DB call",
								Recommendation: "Pass ctx to QueryContext",
								EvidenceRefs:   []string{"handler.go:19"},
							},
							{
								ID:             "sm-a2",
								Title:          "Missing idempotency check on retry",
								Perspective:    "reliability",
								Summary:        "Duplicate requests double-charge",
								Recommendation: "Add idempotency key table",
								EvidenceRefs:   []string{"handler.go:33"},
							},
						},
					},
					{
						ProjectID: "case_beta_py",
						Language:  "python",
						EmittedFindings: []EvaluatedFindingItem{
							{
								ID:             "sm-b1",
								Title:          "Backoff lacks jitter",
								Perspective:    "reliability",
								Summary:        "Fixed retry loop causes herd",
								Recommendation: "Add jittered exponential backoff",
								EvidenceRefs:   []string{"worker.py:24"},
							},
						},
					},
				},
			},
		},
	}
}

func makePhase9TrustedConfig(t *testing.T, stateDir string) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Defaults.HumanEvalOperatorStateDir = stateDir
	return cfg
}

func loadPacketFromDisk(t *testing.T, evalDir, fileName string) HumanEvalPacket {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(evalDir, "packets", fileName))
	if err != nil {
		t.Fatalf("read packet %s: %v", fileName, err)
	}
	var pkt HumanEvalPacket
	if err := json.Unmarshal(raw, &pkt); err != nil {
		t.Fatalf("unmarshal packet %s: %v", fileName, err)
	}
	return pkt
}

func loadKeyMapFromDisk(t *testing.T, evalDir string) HumanEvalKeyMap {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(evalDir, "sealed", "arm_key_map.json"))
	if err != nil {
		t.Fatalf("read sealed/arm_key_map.json: %v", err)
	}
	var km HumanEvalKeyMap
	if err := json.Unmarshal(raw, &km); err != nil {
		t.Fatalf("unmarshal sealed/arm_key_map.json: %v", err)
	}
	return km
}

func findBlindArmForTrueArm(t *testing.T, km HumanEvalKeyMap, packetID, trueArm string) string {
	t.Helper()
	for blindID, arm := range km.Packets[packetID] {
		if arm == trueArm {
			return blindID
		}
	}
	t.Fatalf("true arm %q not found in sealed key map for %s: %+v", trueArm, packetID, km.Packets[packetID])
	return ""
}

func findArmPayload(t *testing.T, pkt HumanEvalPacket, blindArmID string) HumanEvalArmPayload {
	t.Helper()
	for _, a := range pkt.Arms {
		if a.BlindArmID == blindArmID {
			return a
		}
	}
	t.Fatalf("blind arm %q not found in packet %s", blindArmID, pkt.PacketID)
	return HumanEvalArmPayload{}
}

func TestPhase9HumanEvalEmptyNotConductedAndNeutralTemplate(t *testing.T) {
	tmpRoot := t.TempDir()
	trustedRoot := filepath.Join(tmpRoot, "operator_state")
	evalDir := filepath.Join(tmpRoot, "bundle")
	opts := HumanEvalTrustOptions{Config: makePhase9TrustedConfig(t, trustedRoot)}

	expSum, err := ExportHumanEvalPackets(makePhase9SampleMultiArmReport(), evalDir, opts)
	if err != nil {
		t.Fatalf("ExportHumanEvalPackets: %v", err)
	}
	if expSum.BundleID == "" || expSum.PacketsExported != 2 {
		t.Fatalf("unexpected export summary: %+v", expSum)
	}
	// Verify authoritative export manifest exists inside trustedRoot.
	manifestPath := filepath.Join(trustedRoot, "human_eval_manifests", expSum.BundleID+".export.json")
	if _, err := os.Stat(manifestPath); err != nil {
		t.Fatalf("expected export manifest at %s: %v", manifestPath, err)
	}

	// Verify neutral blind submission template includes new fields and neutral instructions.
	tmplRaw, err := os.ReadFile(expSum.SubmissionTemplatePath)
	if err != nil {
		t.Fatalf("read submission_template.json: %v", err)
	}
	var tmplMap map[string]any
	if err := json.Unmarshal(tmplRaw, &tmplMap); err != nil {
		t.Fatalf("unmarshal template JSON map: %v", err)
	}
	for _, wantKey := range []string{"instructions", "checked_requirements_total", "missed_requirements_count"} {
		if _, ok := tmplMap[wantKey]; !ok {
			t.Fatalf("submission_template.json missing %q key:\n%s", wantKey, string(tmplRaw))
		}
	}
	if !strings.Contains(string(tmplRaw), `"accepted": null`) {
		t.Fatalf("submission_template.json expected per-item \"accepted\": null:\n%s", string(tmplRaw))
	}

	// Empty submission directory -> Executed=false, Status="not_conducted", ALL 7 applicability booleans false.
	rep, err := ImportAndScoreHumanEvalWithOptions(evalDir, 2, opts)
	if err != nil {
		t.Fatalf("ImportAndScoreHumanEvalWithOptions(empty): %v", err)
	}
	if rep.Executed || rep.Status != "not_conducted" {
		t.Fatalf("expected Executed=false Status=not_conducted, got %+v", rep)
	}
	if rep.UsefulRecommendationPrecisionApplicable ||
		rep.MissedRequirementRateApplicable ||
		rep.ArchitectureInsightQualityApplicable ||
		rep.FunctionalImprovementValueApplicable ||
		rep.FalsePositiveRateApplicable ||
		rep.DeveloperAcceptanceRateApplicable ||
		rep.InterRaterApplicable ||
		rep.InterRaterAgreementApplicable {
		t.Fatalf("expected all 7 applicability booleans false on empty submissions, got %+v", rep)
	}

	// Verify JSON unconditionally emits all 7 *_applicable booleans as false.
	rawRep, err := json.Marshal(rep)
	if err != nil {
		t.Fatalf("marshal empty report: %v", err)
	}
	var decoded map[string]any
	if err := json.Unmarshal(rawRep, &decoded); err != nil {
		t.Fatalf("unmarshal empty report JSON: %v", err)
	}
	for _, key := range []string{
		"useful_recommendation_precision_applicable",
		"missed_requirement_rate_applicable",
		"architecture_insight_quality_applicable",
		"functional_improvement_value_applicable",
		"false_positive_rate_applicable",
		"developer_acceptance_rate_applicable",
		"inter_rater_agreement_applicable",
	} {
		val, exists := decoded[key]
		if !exists || val != false {
			t.Fatalf("expected %s:false unconditionally emitted in JSON, got exists=%t val=%v", key, exists, val)
		}
	}
}

func TestPhase9EvaluationProvenanceThreeWaySeparation(t *testing.T) {
	tmpRoot := t.TempDir()
	indDir := filepath.Join(tmpRoot, "ind")
	orcDir := filepath.Join(tmpRoot, "ind_oracles")
	projDir := filepath.Join(indDir, "p1_prov", "pkg")
	if err := os.MkdirAll(projDir, 0o755); err != nil {
		t.Fatalf("mkdir projDir: %v", err)
	}
	if err := os.MkdirAll(orcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(indDir, "p1_prov", "go.mod"), []byte("module example.com/prov\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatalf("write go.mod: %v", err)
	}
	if err := os.WriteFile(filepath.Join(projDir, "svc.go"), []byte("package pkg\n\n// TODO: check error\nfunc DoWork() error { return nil }\n"), 0o600); err != nil {
		t.Fatalf("write svc.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(orcDir, "p1_prov.json"), []byte(`{"project_id":"p1_prov","language":"go","description":"provenance test"}`), 0o600); err != nil {
		t.Fatalf("write oracle: %v", err)
	}

	report, err := RunIndependentIntelligenceBenchmarkWithOptions(context.Background(), indDir, "", IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
	}
	if report.ProvenanceBreakdown == nil {
		t.Fatalf("expected ProvenanceBreakdown to be populated")
	}
	pb := report.ProvenanceBreakdown
	if pb.Pooled {
		t.Fatalf("ProvenanceBreakdown.Pooled MUST always be false")
	}
	if !pb.SelfGeneratedFixtures.Executed || pb.SelfGeneratedFixtures.CaseCount != 1 || pb.SelfGeneratedFixtures.Status != "completed" {
		t.Fatalf("unexpected SelfGeneratedFixtures provenance: %+v", pb.SelfGeneratedFixtures)
	}
	if pb.LiveModelResults.Executed || pb.LiveModelResults.Status != "not_conducted" || pb.LiveModelResults.CaseCount != 0 {
		t.Fatalf("unexpected LiveModelResults provenance on static run: %+v", pb.LiveModelResults)
	}
	if pb.IndependentHumanEvaluations.Executed || pb.IndependentHumanEvaluations.Status != "not_conducted" || pb.IndependentHumanEvaluations.SubmissionCount != 0 || pb.IndependentHumanEvaluations.TrustedAttestation {
		t.Fatalf("unexpected IndependentHumanEvaluations provenance on static run: %+v", pb.IndependentHumanEvaluations)
	}

	// Verify "pooled": false is emitted unconditionally in JSON.
	rawPB, err := json.Marshal(pb)
	if err != nil {
		t.Fatalf("marshal ProvenanceBreakdown: %v", err)
	}
	var pbMap map[string]any
	if err := json.Unmarshal(rawPB, &pbMap); err != nil {
		t.Fatalf("unmarshal ProvenanceBreakdown: %v", err)
	}
	if pooledVal, exists := pbMap["pooled"]; !exists || pooledVal != false {
		t.Fatalf("expected pooled:false in JSON, got exists=%t val=%v", exists, pooledVal)
	}

	// Record pre-attachment static metrics to assert zero pooling after human eval attachment.
	origUseful := report.UsefulRecommendationPrecision
	origFPR := report.FalsePositiveRate

	// Export, write valid human submission, attest, and attach via shared AttachVerifiedHumanEvaluation.
	trustedRoot := filepath.Join(tmpRoot, "op_state")
	evalDir := filepath.Join(tmpRoot, "human_eval")
	opts := HumanEvalTrustOptions{Config: makePhase9TrustedConfig(t, trustedRoot)}
	if _, err := ExportHumanEvalPackets(report, evalDir, opts); err != nil {
		t.Fatalf("ExportHumanEvalPackets: %v", err)
	}
	pkt := loadPacketFromDisk(t, evalDir, "pkt_p1_prov.json")
	sub := HumanEvalSubmission{
		SchemaVersion:            HumanEvalPacketSchemaVersion,
		PacketID:                 pkt.PacketID,
		PacketSHA256:             pkt.PacketSHA256,
		BlindArmID:               pkt.Arms[0].BlindArmID,
		EvaluatorType:            "human",
		EvaluatorID:              "eng_prov",
		EvaluatedAt:              "2026-12-08T12:00:00Z",
		CheckedRequirementsTotal: 2,
		MissedRequirementsCount:  1,
		Scores: map[string]any{
			"architecture_tradeoff_quality": 5,
		},
		ItemRatings: []HumanEvalItemRating{
			{
				ItemRef:       pkt.Arms[0].Items[0].ItemRef,
				Verdict:       "false_positive",
				FalsePositive: true,
				Accepted:      boolPtr(false),
			},
		},
	}
	subBytes, _ := json.MarshalIndent(sub, "", "  ")
	if err := os.WriteFile(filepath.Join(evalDir, "submissions", "eng_prov.json"), subBytes, 0o600); err != nil {
		t.Fatalf("write submission: %v", err)
	}
	if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops_lead", []string{"eng_prov"}, "ok", opts); err != nil {
		t.Fatalf("AttestHumanEvalSubmissions: %v", err)
	}

	// Simulate live model completion alongside human attachment to verify all 3 cohorts coexist unpooled.
	report.ModelAssisted = &ModelAssistedBenchmarkReport{
		Executed:                  true,
		QualifiedSingleProjectIDs: []string{"p1_prov"},
	}
	if err := AttachVerifiedHumanEvaluation(report, evalDir, 1, opts); err != nil {
		t.Fatalf("AttachVerifiedHumanEvaluation: %v", err)
	}
	pbAfter := report.ProvenanceBreakdown
	if pbAfter.Pooled {
		t.Fatalf("ProvenanceBreakdown.Pooled MUST remain false after attaching live + human results")
	}
	if !pbAfter.SelfGeneratedFixtures.Executed || !pbAfter.LiveModelResults.Executed || pbAfter.LiveModelResults.CaseCount != 1 {
		t.Fatalf("expected SelfGeneratedFixtures and LiveModelResults executed separately, got %+v", pbAfter)
	}
	if !pbAfter.IndependentHumanEvaluations.Executed || !pbAfter.IndependentHumanEvaluations.TrustedAttestation || pbAfter.IndependentHumanEvaluations.SubmissionCount != 1 {
		t.Fatalf("expected IndependentHumanEvaluations executed with TrustedAttestation=true, got %+v", pbAfter.IndependentHumanEvaluations)
	}
	if report.UsefulRecommendationPrecision != origUseful || report.FalsePositiveRate != origFPR {
		t.Fatalf("automated static fixture metrics MUST NOT be polluted by human evaluation scores")
	}
}

func TestPhase9HumanEvalFailClosedVectorsAcrossAllCallers(t *testing.T) {
	// Prepare ONE tiny real 2-project independent benchmark directory once, and export a fresh
	// sealed bundle per subtest so ImportAndScoreHumanEvalWithOptions, AttachVerifiedHumanEvaluation,
	// and RunIndependentIntelligenceSuite all verify every single fail-closed vector rapidly.
	sharedRoot := t.TempDir()
	sharedIndDir := filepath.Join(sharedRoot, "ind")
	sharedOrcDir := filepath.Join(sharedRoot, "ind_oracles")
	if err := os.MkdirAll(sharedOrcDir, 0o755); err != nil {
		t.Fatalf("mkdir orcDir: %v", err)
	}
	for _, id := range []string{"p1_alpha", "p2_beta"} {
		pDir := filepath.Join(sharedIndDir, id, "pkg")
		if err := os.MkdirAll(pDir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", id, err)
		}
		if err := os.WriteFile(filepath.Join(sharedIndDir, id, "go.mod"), []byte("module example.com/"+id+"\n\ngo 1.22\n"), 0o600); err != nil {
			t.Fatalf("write go.mod: %v", err)
		}
		if err := os.WriteFile(filepath.Join(pDir, "svc.go"), []byte("package pkg\n\n// TODO: check\nfunc Run() error { return nil }\n"), 0o600); err != nil {
			t.Fatalf("write svc.go: %v", err)
		}
		if err := os.WriteFile(filepath.Join(sharedOrcDir, id+".json"), []byte(`{"project_id":"`+id+`","language":"go","description":"fail-closed test"}`), 0o600); err != nil {
			t.Fatalf("write oracle: %v", err)
		}
	}
	sharedBaseReport, err := RunIndependentIntelligenceBenchmarkWithOptions(context.Background(), sharedIndDir, "", IndependentBenchmarkOptions{SkipWorkflowAccuracy: true, SkipCodingTaskQuality: true})
	if err != nil {
		t.Fatalf("RunIndependentIntelligenceBenchmark: %v", err)
	}

	setupBenchAndExport := func(t *testing.T) (indDir, evalDir, trustedRoot, bundleID string, pkt1, pkt2 HumanEvalPacket, opts HumanEvalTrustOptions) {
		t.Helper()
		tmpRoot := t.TempDir()
		trustedRoot = filepath.Join(tmpRoot, "trusted_op_state")
		evalDir = filepath.Join(tmpRoot, "human_bundle")
		opts = HumanEvalTrustOptions{Config: makePhase9TrustedConfig(t, trustedRoot)}

		expSum, err := ExportHumanEvalPackets(sharedBaseReport, evalDir, opts)
		if err != nil {
			t.Fatalf("ExportHumanEvalPackets: %v", err)
		}
		pkt1 = loadPacketFromDisk(t, evalDir, "pkt_p1_alpha.json")
		pkt2 = loadPacketFromDisk(t, evalDir, "pkt_p2_beta.json")
		return sharedIndDir, evalDir, trustedRoot, expSum.BundleID, pkt1, pkt2, opts
	}

	writeValidPkt1Sub := func(t *testing.T, evalDir string, pkt1 HumanEvalPacket) {
		t.Helper()
		sub := HumanEvalSubmission{
			SchemaVersion:            HumanEvalPacketSchemaVersion,
			PacketID:                 pkt1.PacketID,
			PacketSHA256:             pkt1.PacketSHA256,
			BlindArmID:               pkt1.Arms[0].BlindArmID,
			EvaluatorType:            "human",
			EvaluatorID:              "eng_sec",
			EvaluatedAt:              "2026-12-08T12:00:00Z",
			CheckedRequirementsTotal: 3,
			MissedRequirementsCount:  1,
			Scores: map[string]any{
				"architecture_tradeoff_quality": 4,
			},
			ItemRatings: []HumanEvalItemRating{
				{
					ItemRef:       pkt1.Arms[0].Items[0].ItemRef,
					Verdict:       "valid_useful",
					Useful:        true,
					Actionable:    true,
					EvidenceValid: true,
					Accepted:      boolPtr(true),
				},
			},
		}
		b, _ := json.MarshalIndent(sub, "", "  ")
		if err := os.WriteFile(filepath.Join(evalDir, "submissions", "eng_sec.json"), b, 0o600); err != nil {
			t.Fatalf("write eng_sec.json: %v", err)
		}
	}

	assertAllCallersFailClosed := func(t *testing.T, indDir, evalDir string, opts HumanEvalTrustOptions, wantSubstr string) {
		t.Helper()
		if _, err := ImportAndScoreHumanEvalWithOptions(evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(wantSubstr)) {
			t.Fatalf("ImportAndScoreHumanEvalWithOptions: expected error containing %q, got %v", wantSubstr, err)
		}
		baseRep := &IndependentIntelligenceReport{}
		if err := AttachVerifiedHumanEvaluation(baseRep, evalDir, 1, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(wantSubstr)) {
			t.Fatalf("AttachVerifiedHumanEvaluation: expected error containing %q, got %v", wantSubstr, err)
		}
		if _, err := RunIndependentIntelligenceSuite(context.Background(), indDir, "", evalDir, opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), strings.ToLower(wantSubstr)) {
			t.Fatalf("RunIndependentIntelligenceSuite: expected error containing %q, got %v", wantSubstr, err)
		}
	}

	t.Run("duplicate_packet_id", func(t *testing.T) {
		indDir, evalDir, _, _, pkt1, _, opts := setupBenchAndExport(t)
		writeValidPkt1Sub(t, evalDir, pkt1)
		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
			t.Fatalf("attest: %v", err)
		}
		// Copy pkt1 to a second filename -> duplicate PacketID.
		origBytes, err := os.ReadFile(filepath.Join(evalDir, "packets", "pkt_p1_alpha.json"))
		if err != nil {
			t.Fatalf("read pkt1: %v", err)
		}
		if err := os.WriteFile(filepath.Join(evalDir, "packets", "pkt_p1_alpha_copy.json"), origBytes, 0o600); err != nil {
			t.Fatalf("write duplicate packet: %v", err)
		}
		assertAllCallersFailClosed(t, indDir, evalDir, opts, "duplicate packet_id")
	})

	t.Run("invalid_schema_version_on_unrated_packet", func(t *testing.T) {
		indDir, evalDir, _, _, pkt1, pkt2, opts := setupBenchAndExport(t)
		writeValidPkt1Sub(t, evalDir, pkt1)
		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
			t.Fatalf("attest: %v", err)
		}
		pkt2.SchemaVersion = "human_eval_v999"
		raw, _ := json.MarshalIndent(pkt2, "", "  ")
		if err := os.WriteFile(filepath.Join(evalDir, "packets", "pkt_p2_beta.json"), raw, 0o600); err != nil {
			t.Fatalf("write bad schema pkt2: %v", err)
		}
		assertAllCallersFailClosed(t, indDir, evalDir, opts, "unsupported schema_version")
	})

	t.Run("tampered_unrated_packet_even_with_recomputed_hash", func(t *testing.T) {
		indDir, evalDir, _, _, pkt1, pkt2, opts := setupBenchAndExport(t)
		writeValidPkt1Sub(t, evalDir, pkt1)
		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
			t.Fatalf("attest: %v", err)
		}
		// First: tamper body without updating hash.
		pkt2Tampered := pkt2
		pkt2Tampered.Language = "rust"
		rawBad, _ := json.MarshalIndent(pkt2Tampered, "", "  ")
		if err := os.WriteFile(filepath.Join(evalDir, "packets", "pkt_p2_beta.json"), rawBad, 0o600); err != nil {
			t.Fatalf("write tampered pkt2: %v", err)
		}
		assertAllCallersFailClosed(t, indDir, evalDir, opts, "tampered packet")

		// Second: also recompute PacketSHA256 AND ArmMapCommitmentSHA256 on unrated pkt2 -> STILL caught by trusted export manifest!
		newDigest, err := computeHumanPacketSHA256(pkt2Tampered)
		if err != nil {
			t.Fatalf("recompute digest: %v", err)
		}
		pkt2Tampered.PacketSHA256 = newDigest
		rawRehashed, _ := json.MarshalIndent(pkt2Tampered, "", "  ")
		if err := os.WriteFile(filepath.Join(evalDir, "packets", "pkt_p2_beta.json"), rawRehashed, 0o600); err != nil {
			t.Fatalf("write rehashed pkt2: %v", err)
		}
		assertAllCallersFailClosed(t, indDir, evalDir, opts, "export manifest")
	})

	t.Run("pre_attestation_removal_of_unrated_packet_and_map_entry", func(t *testing.T) {
		indDir, evalDir, _, _, pkt1, pkt2, opts := setupBenchAndExport(t)
		writeValidPkt1Sub(t, evalDir, pkt1)

		// Attacker deletes unrated pkt2 AND removes its sealed/arm_key_map.json entry BEFORE attestation!
		if err := os.Remove(filepath.Join(evalDir, "packets", "pkt_p2_beta.json")); err != nil {
			t.Fatalf("remove unrated pkt2: %v", err)
		}
		km := loadKeyMapFromDisk(t, evalDir)
		delete(km.Packets, pkt2.PacketID)
		delete(km.CommitmentNonces, pkt2.PacketID)
		rawKM, _ := json.MarshalIndent(km, "", "  ")
		if err := os.WriteFile(filepath.Join(evalDir, "sealed", "arm_key_map.json"), append(rawKM, '\n'), 0o600); err != nil {
			t.Fatalf("rewrite arm_key_map.json: %v", err)
		}

		// Attestation MUST fail closed immediately against the export-time manifest!
		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err == nil || !strings.Contains(strings.ToLower(err.Error()), "export manifest") {
			t.Fatalf("expected AttestHumanEvalSubmissions to fail closed on removed unrated packet + map entry, got %v", err)
		}
		// Import callers MUST ALSO fail closed!
		assertAllCallersFailClosed(t, indDir, evalDir, opts, "export manifest")
	})

	t.Run("untrusted_sibling_and_in_bundle_operator_state_dir_override", func(t *testing.T) {
		indDir, evalDir, trustedRoot, _, pkt1, _, opts := setupBenchAndExport(t)
		writeValidPkt1Sub(t, evalDir, pkt1)
		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
			t.Fatalf("attest: %v", err)
		}

		// Untrusted sibling directory override.
		siblingOpts := opts
		siblingOpts.CandidateOperatorStateDir = filepath.Join(filepath.Dir(trustedRoot), "untrusted_sibling_state")
		assertAllCallersFailClosed(t, indDir, evalDir, siblingOpts, "does not match trusted operator state root")

		// In-bundle candidate directory override.
		inBundleCandOpts := opts
		inBundleCandOpts.CandidateOperatorStateDir = filepath.Join(evalDir, "in_bundle_state")
		assertAllCallersFailClosed(t, indDir, evalDir, inBundleCandOpts, "cannot reside inside human eval bundle directory")

		// Even if config itself pointed inside evalDir, ValidateOperatorStateDir rejects it.
		inBundleRootOpts := HumanEvalTrustOptions{
			Config: makePhase9TrustedConfig(t, filepath.Join(evalDir, "nested_state")),
		}
		assertAllCallersFailClosed(t, indDir, evalDir, inBundleRootOpts, "cannot reside inside untrusted human eval bundle directory")
	})

	t.Run("missing_external_receipt_and_in_bundle_forged_receipt", func(t *testing.T) {
		indDir, evalDir, trustedRoot, bundleID, pkt1, _, opts := setupBenchAndExport(t)
		writeValidPkt1Sub(t, evalDir, pkt1)
		if _, _, _, receiptPath, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
			t.Fatalf("attest: %v", err)
		} else {
			// Move the genuine receipt INTO the untrusted bundle directory and remove it from trustedRoot!
			receiptBytes, rerr := os.ReadFile(receiptPath)
			if rerr != nil {
				t.Fatalf("read receipt: %v", rerr)
			}
			inBundleReceiptDir := filepath.Join(evalDir, "human_eval_receipts")
			if err := os.MkdirAll(inBundleReceiptDir, 0o755); err != nil {
				t.Fatalf("mkdir in-bundle receipts: %v", err)
			}
			if err := os.WriteFile(filepath.Join(inBundleReceiptDir, bundleID+".receipt.json"), receiptBytes, 0o600); err != nil {
				t.Fatalf("write in-bundle receipt: %v", err)
			}
			if err := os.Remove(receiptPath); err != nil {
				t.Fatalf("remove external receipt: %v", err)
			}
			_ = trustedRoot
		}
		// Bundle still has valid attestation.json AND an in-bundle copy of receipt, yet MUST fail closed!
		assertAllCallersFailClosed(t, indDir, evalDir, opts, "missing trusted external operator attestation receipt")
	})

	t.Run("invalid_checked_and_missed_requirement_counts", func(t *testing.T) {
		cases := []struct {
			name    string
			checked int
			missed  int
			wantErr string
		}{
			{name: "negative_checked", checked: -1, missed: 0, wantErr: "checked_requirements_total must be >= 0"},
			{name: "negative_missed", checked: 3, missed: -1, wantErr: "missed_requirements_count must be >= 0"},
			{name: "missed_without_checked", checked: 0, missed: 2, wantErr: "requires checked_requirements_total > 0"},
			{name: "missed_gt_checked", checked: 2, missed: 3, wantErr: "cannot exceed checked_requirements_total"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				indDir, evalDir, _, _, pkt1, _, opts := setupBenchAndExport(t)
				sub := HumanEvalSubmission{
					SchemaVersion:            HumanEvalPacketSchemaVersion,
					PacketID:                 pkt1.PacketID,
					PacketSHA256:             pkt1.PacketSHA256,
					BlindArmID:               pkt1.Arms[0].BlindArmID,
					EvaluatorType:            "human",
					EvaluatorID:              "eng_bad_counts",
					EvaluatedAt:              "2026-12-08T12:00:00Z",
					CheckedRequirementsTotal: tc.checked,
					MissedRequirementsCount:  tc.missed,
					Scores: map[string]any{
						"architecture_tradeoff_quality": 4,
					},
				}
				b, _ := json.MarshalIndent(sub, "", "  ")
				if err := os.WriteFile(filepath.Join(evalDir, "submissions", "bad_counts.json"), b, 0o600); err != nil {
					t.Fatalf("write sub: %v", err)
				}
				if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops", nil, "", opts); err != nil {
					t.Fatalf("attest: %v", err)
				}
				assertAllCallersFailClosed(t, indDir, evalDir, opts, tc.wantErr)
			})
		}
	})
}

func TestPhase9HumanEvalSevenMetricsAndMixedVersionApplicability(t *testing.T) {
	t.Run("legacy_only_dataset_retains_applicable_metrics_and_marks_missing_inapplicable", func(t *testing.T) {
		tmpRoot := t.TempDir()
		trustedRoot := filepath.Join(tmpRoot, "op_state")
		evalDir := filepath.Join(tmpRoot, "legacy_bundle")
		opts := HumanEvalTrustOptions{Config: makePhase9TrustedConfig(t, trustedRoot)}

		if _, err := ExportHumanEvalPackets(makePhase9SampleMultiArmReport(), evalDir, opts); err != nil {
			t.Fatalf("ExportHumanEvalPackets: %v", err)
		}
		pktA := loadPacketFromDisk(t, evalDir, "pkt_case_alpha_go.json")
		km := loadKeyMapFromDisk(t, evalDir)
		staticBlind := findBlindArmForTrueArm(t, km, pktA.PacketID, "static_only")
		staticPayload := findArmPayload(t, pktA, staticBlind)

		// Two overlapping LEGACY submissions (no CheckedRequirementsTotal, no Accepted, PreferredBlindArmID set, blank MissedIssueDescriptions).
		writeLegacy := func(file, evalID string, arch, wf, req int, secondUseful bool) {
			t.Helper()
			verdict2 := "false_positive"
			fp2 := true
			if secondUseful {
				verdict2 = "valid_useful"
				fp2 = false
			}
			sub := HumanEvalSubmission{
				SchemaVersion: HumanEvalPacketSchemaVersion,
				PacketID:      pktA.PacketID,
				PacketSHA256:  pktA.PacketSHA256,
				BlindArmID:    staticBlind,
				EvaluatorType: "human",
				EvaluatorID:   evalID,
				EvaluatedAt:   "2026-12-08T12:00:00Z",
				Scores: map[string]any{
					"requirement_omission_relevance": req,
					"business_workflow_accuracy":     wf,
					"architecture_tradeoff_quality":  arch,
					"recommendation_actionability":   4,
					"false_positive_burden":          3,
				},
				ItemRatings: []HumanEvalItemRating{
					{ItemRef: staticPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, Actionable: true, EvidenceValid: true},
					{ItemRef: staticPayload.Items[1].ItemRef, Verdict: verdict2, Useful: secondUseful, FalsePositive: fp2, EvidenceValid: true},
				},
				MissedIssueDescriptions: []string{""}, // blank free-text MUST NOT fabricate MissedRequirementRate = 0.0!
				PreferredBlindArmID:     staticBlind,  // PreferredArm MUST NOT substitute for per-item Accepted!
			}
			b, _ := json.MarshalIndent(sub, "", "  ")
			if err := os.WriteFile(filepath.Join(evalDir, "submissions", file), b, 0o600); err != nil {
				t.Fatalf("write %s: %v", file, err)
			}
		}
		writeLegacy("alice_legacy.json", "eng_alice", 4, 4, 4, false)
		writeLegacy("bob_legacy.json", "eng_bob", 2, 2, 4, true)

		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops_lead", []string{"eng_alice", "eng_bob"}, "legacy dataset", opts); err != nil {
			t.Fatalf("AttestHumanEvalSubmissions: %v", err)
		}
		rep, err := ImportAndScoreHumanEvalWithOptions(evalDir, 2, opts)
		if err != nil {
			t.Fatalf("ImportAndScoreHumanEvalWithOptions: %v", err)
		}

		// Legacy submissions retain full credit for 5 metrics:
		// Useful: 3 / 4 = 0.75
		if !rep.UsefulRecommendationPrecisionApplicable || math.Abs(rep.UsefulRecommendationPrecision-0.75) > 1e-9 {
			t.Fatalf("UsefulRecommendationPrecision = (%.6f, %t), want (0.75, true)", rep.UsefulRecommendationPrecision, rep.UsefulRecommendationPrecisionApplicable)
		}
		// FP: 1 / 4 = 0.25
		if !rep.FalsePositiveRateApplicable || math.Abs(rep.FalsePositiveRate-0.25) > 1e-9 {
			t.Fatalf("FalsePositiveRate = (%.6f, %t), want (0.25, true)", rep.FalsePositiveRate, rep.FalsePositiveRateApplicable)
		}
		// Arch: mean(4, 2) = 3.0
		if !rep.ArchitectureInsightQualityApplicable || math.Abs(rep.ArchitectureInsightQuality-3.0) > 1e-9 {
			t.Fatalf("ArchitectureInsightQuality = (%.6f, %t), want (3.0, true)", rep.ArchitectureInsightQuality, rep.ArchitectureInsightQualityApplicable)
		}
		// Func: alice mean(4,4)=4.0, bob mean(2,4)=3.0 -> mean = 3.5
		if !rep.FunctionalImprovementValueApplicable || math.Abs(rep.FunctionalImprovementValue-3.5) > 1e-9 {
			t.Fatalf("FunctionalImprovementValue = (%.6f, %t), want (3.5, true)", rep.FunctionalImprovementValue, rep.FunctionalImprovementValueApplicable)
		}
		// Inter-rater: 5 overlapping dims: req (4 vs 4 -> 1.0), wf (4 vs 2 -> 0.5), arch (4 vs 2 -> 0.5), act (4 vs 4 -> 1.0), fp (3 vs 3 -> 1.0) -> mean = 4.0/5 = 0.8
		if !rep.InterRaterAgreementApplicable || !rep.InterRaterApplicable || math.Abs(rep.InterRaterAgreement-0.8) > 1e-9 {
			t.Fatalf("InterRaterAgreement = (%.6f, %t), want (0.8, true)", rep.InterRaterAgreement, rep.InterRaterAgreementApplicable)
		}
		// Missing-evidence metrics MUST be Applicable=false (never fabricated from blank text or PreferredBlindArmID!).
		if rep.MissedRequirementRateApplicable || rep.MissedRequirementRate != 0.0 {
			t.Fatalf("MissedRequirementRate MUST be (0.0, false) on legacy dataset, got (%.6f, %t)", rep.MissedRequirementRate, rep.MissedRequirementRateApplicable)
		}
		if rep.DeveloperAcceptanceRateApplicable || rep.DeveloperAcceptanceRate != 0.0 {
			t.Fatalf("DeveloperAcceptanceRate MUST be (0.0, false) on legacy dataset even when PreferredBlindArmID is set, got (%.6f, %t)", rep.DeveloperAcceptanceRate, rep.DeveloperAcceptanceRateApplicable)
		}
	})

	t.Run("mixed_legacy_and_new_submissions_exact_per_arm_and_top_level_metrics", func(t *testing.T) {
		tmpRoot := t.TempDir()
		trustedRoot := filepath.Join(tmpRoot, "op_state")
		evalDir := filepath.Join(tmpRoot, "mixed_bundle")
		opts := HumanEvalTrustOptions{Config: makePhase9TrustedConfig(t, trustedRoot)}

		if _, err := ExportHumanEvalPackets(makePhase9SampleMultiArmReport(), evalDir, opts); err != nil {
			t.Fatalf("ExportHumanEvalPackets: %v", err)
		}
		pktA := loadPacketFromDisk(t, evalDir, "pkt_case_alpha_go.json")
		pktB := loadPacketFromDisk(t, evalDir, "pkt_case_beta_py.json")
		km := loadKeyMapFromDisk(t, evalDir)

		staticA := findBlindArmForTrueArm(t, km, pktA.PacketID, "static_only")
		singleA := findBlindArmForTrueArm(t, km, pktA.PacketID, "single_model")
		singleB := findBlindArmForTrueArm(t, km, pktB.PacketID, "single_model")

		staticAPayload := findArmPayload(t, pktA, staticA)
		singleAPayload := findArmPayload(t, pktA, singleA)
		singleBPayload := findArmPayload(t, pktB, singleB)

		writeSub := func(name string, sub HumanEvalSubmission) {
			t.Helper()
			b, _ := json.MarshalIndent(sub, "", "  ")
			if err := os.WriteFile(filepath.Join(evalDir, "submissions", name), b, 0o600); err != nil {
				t.Fatalf("write %s: %v", name, err)
			}
		}

		// 1. Legacy submission on static_only (pktA, alice): 2 rated items (1 useful, 1 FP), arch=3, func=3, NO checked/missed, NO Accepted!
		writeSub("01_alice_static_legacy.json", HumanEvalSubmission{
			SchemaVersion: HumanEvalPacketSchemaVersion,
			PacketID:      pktA.PacketID,
			PacketSHA256:  pktA.PacketSHA256,
			BlindArmID:    staticA,
			EvaluatorType: "human",
			EvaluatorID:   "eng_alice",
			EvaluatedAt:   "2026-12-08T12:00:00Z",
			Scores: map[string]any{
				"requirement_omission_relevance": 3,
				"architecture_tradeoff_quality":  3,
			},
			ItemRatings: []HumanEvalItemRating{
				{ItemRef: staticAPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true},
				{ItemRef: staticAPayload.Items[1].ItemRef, Verdict: "false_positive", FalsePositive: true, EvidenceValid: true},
			},
			PreferredBlindArmID: singleA,
		})

		// 2. New submission on static_only (pktA, bob): 2 rated items (1 useful accepted=true, 1 FP accepted=false), arch=5, func=3, checked=4 missed=2!
		writeSub("02_bob_static_new.json", HumanEvalSubmission{
			SchemaVersion:            HumanEvalPacketSchemaVersion,
			PacketID:                 pktA.PacketID,
			PacketSHA256:             pktA.PacketSHA256,
			BlindArmID:               staticA,
			EvaluatorType:            "human",
			EvaluatorID:              "eng_bob",
			EvaluatedAt:              "2026-12-08T12:05:00Z",
			CheckedRequirementsTotal: 4,
			MissedRequirementsCount:  2,
			Scores: map[string]any{
				"requirement_omission_relevance": 3,
				"architecture_tradeoff_quality":  5,
			},
			ItemRatings: []HumanEvalItemRating{
				{ItemRef: staticAPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: boolPtr(true)},
				{ItemRef: staticAPayload.Items[1].ItemRef, Verdict: "false_positive", FalsePositive: true, EvidenceValid: true, Accepted: boolPtr(false)},
			},
		})

		// 3. New submission on single_model (pktA, alice ONLY — single rater on single_model pktA!):
		//    2 rated items (2 useful, 0 FP; 1 accepted=true, 1 accepted=nil), explicit ArchitectureInsightScore=5, FunctionalValueScore=4, checked=6 missed=1!
		writeSub("03_alice_single_pktA_new.json", HumanEvalSubmission{
			SchemaVersion:            HumanEvalPacketSchemaVersion,
			PacketID:                 pktA.PacketID,
			PacketSHA256:             pktA.PacketSHA256,
			BlindArmID:               singleA,
			EvaluatorType:            "human",
			EvaluatorID:              "eng_alice",
			EvaluatedAt:              "2026-12-08T12:10:00Z",
			ArchitectureInsightScore: 5,
			FunctionalValueScore:     4,
			CheckedRequirementsTotal: 6,
			MissedRequirementsCount:  1,
			ItemRatings: []HumanEvalItemRating{
				{ItemRef: singleAPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: boolPtr(true)},
				{ItemRef: singleAPayload.Items[1].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true, Accepted: nil},
			},
		})

		// 4. Legacy submission on single_model (pktB, bob ONLY — non-overlapping packet with alice on single_model!):
		//    1 rated item (1 useful, 0 FP, Accepted=nil), arch=4, func=5, checked=0 missed=0.
		writeSub("04_bob_single_pktB_legacy.json", HumanEvalSubmission{
			SchemaVersion: HumanEvalPacketSchemaVersion,
			PacketID:      pktB.PacketID,
			PacketSHA256:  pktB.PacketSHA256,
			BlindArmID:    singleB,
			EvaluatorType: "human",
			EvaluatorID:   "eng_bob",
			EvaluatedAt:   "2026-12-08T12:15:00Z",
			Scores: map[string]any{
				"business_workflow_accuracy":    5,
				"architecture_tradeoff_quality": 4,
			},
			ItemRatings: []HumanEvalItemRating{
				{ItemRef: singleBPayload.Items[0].ItemRef, Verdict: "valid_useful", Useful: true, EvidenceValid: true},
			},
		})

		if _, _, _, _, err := AttestHumanEvalSubmissions(evalDir, "ops_lead", []string{"eng_alice", "eng_bob"}, "mixed version", opts); err != nil {
			t.Fatalf("AttestHumanEvalSubmissions: %v", err)
		}
		rep, err := ImportAndScoreHumanEvalWithOptions(evalDir, 2, opts)
		if err != nil {
			t.Fatalf("ImportAndScoreHumanEvalWithOptions: %v", err)
		}
		if !rep.Executed || rep.Status != "completed" || rep.UniqueEvaluators != 2 || rep.SubmissionsCount != 4 {
			t.Fatalf("unexpected status/counts: %+v", rep)
		}

		// Verify TOP-LEVEL exact numerators/denominators across mixed legacy + new submissions:
		// 1. UsefulRecommendationPrecision: (1 + 1 + 2 + 1) / (2 + 2 + 2 + 1) = 5 / 7
		if !rep.UsefulRecommendationPrecisionApplicable || math.Abs(rep.UsefulRecommendationPrecision-(5.0/7.0)) > 1e-9 {
			t.Fatalf("top UsefulRecommendationPrecision = (%.6f, %t), want (5/7, true)", rep.UsefulRecommendationPrecision, rep.UsefulRecommendationPrecisionApplicable)
		}
		// 2. MissedRequirementRate (ONLY new submissions with checked>0): (2 + 1) / (4 + 6) = 3 / 10 = 0.30
		if !rep.MissedRequirementRateApplicable || math.Abs(rep.MissedRequirementRate-0.30) > 1e-9 {
			t.Fatalf("top MissedRequirementRate = (%.6f, %t), want (0.30, true)", rep.MissedRequirementRate, rep.MissedRequirementRateApplicable)
		}
		// 3. ArchitectureInsightQuality: (3 + 5 + 5 + 4) / 4 = 17 / 4 = 4.25
		if !rep.ArchitectureInsightQualityApplicable || math.Abs(rep.ArchitectureInsightQuality-4.25) > 1e-9 {
			t.Fatalf("top ArchitectureInsightQuality = (%.6f, %t), want (4.25, true)", rep.ArchitectureInsightQuality, rep.ArchitectureInsightQualityApplicable)
		}
		// 4. FunctionalImprovementValue: (3 + 3 + 4 + 5) / 4 = 15 / 4 = 3.75
		if !rep.FunctionalImprovementValueApplicable || math.Abs(rep.FunctionalImprovementValue-3.75) > 1e-9 {
			t.Fatalf("top FunctionalImprovementValue = (%.6f, %t), want (3.75, true)", rep.FunctionalImprovementValue, rep.FunctionalImprovementValueApplicable)
		}
		// 5. FalsePositiveRate: (1 + 1 + 0 + 0) / 7 = 2 / 7
		if !rep.FalsePositiveRateApplicable || math.Abs(rep.FalsePositiveRate-(2.0/7.0)) > 1e-9 {
			t.Fatalf("top FalsePositiveRate = (%.6f, %t), want (2/7, true)", rep.FalsePositiveRate, rep.FalsePositiveRateApplicable)
		}
		// 6. DeveloperAcceptanceRate (ONLY items with Accepted != nil): (1 + 1) / (2 + 1) = 2 / 3
		if !rep.DeveloperAcceptanceRateApplicable || math.Abs(rep.DeveloperAcceptanceRate-(2.0/3.0)) > 1e-9 {
			t.Fatalf("top DeveloperAcceptanceRate = (%.6f, %t), want (2/3, true)", rep.DeveloperAcceptanceRate, rep.DeveloperAcceptanceRateApplicable)
		}
		// 7. InterRaterAgreement: ONLY staticA pktA overlaps (alice vs bob: req 3 vs 3 -> 1.0, arch 3 vs 5 -> 0.5) -> mean = 0.75!
		if !rep.InterRaterAgreementApplicable || math.Abs(rep.InterRaterAgreement-0.75) > 1e-9 {
			t.Fatalf("top InterRaterAgreement = (%.6f, %t), want (0.75, true)", rep.InterRaterAgreement, rep.InterRaterAgreementApplicable)
		}

		// Verify PER-ARM exact metrics (especially non-overlapping single_model -> InterRaterAgreementApplicable == false!):
		stArm := rep.ByArm["static_only"]
		if !stArm.UsefulRecommendationPrecisionApplicable || math.Abs(stArm.UsefulRecommendationPrecision-0.5) > 1e-9 ||
			!stArm.MissedRequirementRateApplicable || math.Abs(stArm.MissedRequirementRate-0.5) > 1e-9 ||
			!stArm.ArchitectureInsightQualityApplicable || math.Abs(stArm.ArchitectureInsightQuality-4.0) > 1e-9 ||
			!stArm.FunctionalImprovementValueApplicable || math.Abs(stArm.FunctionalImprovementValue-3.0) > 1e-9 ||
			!stArm.FalsePositiveRateApplicable || math.Abs(stArm.FalsePositiveRate-0.5) > 1e-9 ||
			!stArm.DeveloperAcceptanceRateApplicable || math.Abs(stArm.DeveloperAcceptanceRate-0.5) > 1e-9 ||
			!stArm.InterRaterAgreementApplicable || math.Abs(stArm.InterRaterAgreement-0.75) > 1e-9 {
			t.Fatalf("unexpected static_only arm metrics: %+v", stArm)
		}

		smArm := rep.ByArm["single_model"]
		if !smArm.UsefulRecommendationPrecisionApplicable || math.Abs(smArm.UsefulRecommendationPrecision-1.0) > 1e-9 ||
			!smArm.MissedRequirementRateApplicable || math.Abs(smArm.MissedRequirementRate-(1.0/6.0)) > 1e-9 ||
			!smArm.ArchitectureInsightQualityApplicable || math.Abs(smArm.ArchitectureInsightQuality-4.5) > 1e-9 ||
			!smArm.FunctionalImprovementValueApplicable || math.Abs(smArm.FunctionalImprovementValue-4.5) > 1e-9 ||
			!smArm.FalsePositiveRateApplicable || math.Abs(smArm.FalsePositiveRate-0.0) > 1e-9 ||
			!smArm.DeveloperAcceptanceRateApplicable || math.Abs(smArm.DeveloperAcceptanceRate-1.0) > 1e-9 ||
			smArm.InterRaterAgreementApplicable || smArm.InterRaterAgreement != 0.0 {
			t.Fatalf("unexpected single_model arm metrics (must have InterRaterAgreementApplicable=false when raters don't overlap): %+v", smArm)
		}
	})
}
