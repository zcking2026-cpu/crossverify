package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var validHumanEvalVerdicts = map[string]bool{
	"valid_useful":    true,
	"valid_low_value": true,
	"false_positive":  true,
	"duplicate":       true,
	"ungrounded":      true,
	"out_of_scope":    true,
}

var allowedHumanEvalTrueArms = map[string]bool{
	"static_only":  true,
	"single_model": true,
	"multi_model":  true,
}

func defaultRubricDimensions() []string {
	return []string{
		"requirement_omission_relevance",
		"business_workflow_accuracy",
		"architecture_tradeoff_quality",
		"recommendation_actionability",
		"false_positive_burden",
	}
}

// ImportAndScoreHumanEval strictly validates completed human evaluation submissions against exported
// packets, sealed blind-arm commitments, the trusted export-time manifest, and the external operator
// attestation receipt under the default trusted operator state root.
func ImportAndScoreHumanEval(evalDir string, expectedMinRaters int) (*HumanEvaluationReport, error) {
	return ImportAndScoreHumanEvalWithOptions(evalDir, expectedMinRaters, HumanEvalTrustOptions{})
}

// ImportAndScoreHumanEvalWithOptions is the single shared fail-closed validator and scorer used by
// explicit `eval human import` and all `--human-eval-dir` benchmark integrations. It returns
// status="not_conducted" with all 7 applicability booleans false when zero submissions exist, and
// fails closed on any untrusted operator state dir, tampered/missing/duplicate packet, export
// manifest mismatch, missing/forged external operator receipt, non-human submission, or invalid count.
func ImportAndScoreHumanEvalWithOptions(
	evalDir string,
	expectedMinRaters int,
	opts HumanEvalTrustOptions,
) (*HumanEvaluationReport, error) {
	trimmedDir := strings.TrimSpace(evalDir)
	trustedRoot, err := resolveAndValidateOperatorStateDir(opts, trimmedDir)
	if err != nil {
		return nil, err
	}
	if trimmedDir == "" {
		return defaultHumanEvaluationReport(), nil
	}
	info, err := os.Stat(trimmedDir)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("human eval directory %q does not exist or is not a directory", trimmedDir)
	}
	if expectedMinRaters <= 0 {
		expectedMinRaters = 1
	}

	submissionsDir := filepath.Join(trimmedDir, "submissions")
	subFiles, err := collectHumanSubmissionFiles(submissionsDir)
	if err != nil {
		return nil, err
	}
	if len(subFiles) == 0 {
		return defaultHumanEvaluationReport(), nil
	}

	// Read submission files once (rejecting symlinks) so attestation/receipt SHA-256 checks
	// and JSON parsing inspect identical bytes.
	rawByBase := make(map[string][]byte, len(subFiles))
	for _, subPath := range subFiles {
		raw, rerr := readRegularFileNoSymlink(subPath)
		if rerr != nil {
			return nil, fmt.Errorf("read human submission %s: %w", subPath, rerr)
		}
		rawByBase[filepath.Base(subPath)] = raw
	}

	// Verify ALL exported packets (including unrated packets), sealed arm map bijection and
	// commitments, and exact 1-to-1 match against the trusted export-time manifest.
	packetsByID, keyMap, _, manifest, err := verifyExportedBundleAgainstManifest(trimmedDir, trustedRoot)
	if err != nil {
		return nil, err
	}

	// Verify bundle-local attestation.json AND trusted external operator attestation receipt.
	att, enrolledSet, err := loadAndValidateOperatorAttestation(trimmedDir, subFiles, rawByBase)
	if err != nil {
		return nil, err
	}
	receipt, err := loadAndValidateExternalOperatorReceipt(trustedRoot, manifest, att, subFiles, rawByBase)
	if err != nil {
		return nil, err
	}

	validDimsSlice := defaultRubricDimensions()
	validDims := make(map[string]bool, len(validDimsSlice))
	for _, d := range validDimsSlice {
		validDims[d] = true
	}

	type submissionKey struct {
		evalID     string
		packetID   string
		blindArmID string
	}
	seenKeys := make(map[submissionKey]string, len(subFiles))
	submissions := make([]HumanEvalSubmission, 0, len(subFiles))
	canonicalBytesForDigest := make([][]byte, 0, len(subFiles))

	for _, subPath := range subFiles {
		baseName := filepath.Base(subPath)
		raw := rawByBase[baseName]
		var sub HumanEvalSubmission
		if jerr := json.Unmarshal(raw, &sub); jerr != nil {
			return nil, fmt.Errorf("parse human submission %s: %w", subPath, jerr)
		}
		if verr := validateHumanSubmissionStrict(sub, packetsByID, keyMap, validDims); verr != nil {
			return nil, fmt.Errorf("reject human submission %s: %w", baseName, verr)
		}
		if len(enrolledSet) > 0 && !enrolledSet[strings.TrimSpace(sub.EvaluatorID)] {
			return nil, fmt.Errorf("reject human submission %s: evaluator_id %q is not in operator-attested enrolled_evaluators roster", baseName, strings.TrimSpace(sub.EvaluatorID))
		}
		sk := submissionKey{
			evalID:     strings.TrimSpace(sub.EvaluatorID),
			packetID:   strings.TrimSpace(sub.PacketID),
			blindArmID: strings.TrimSpace(sub.BlindArmID),
		}
		if prevFile, dup := seenKeys[sk]; dup {
			return nil, fmt.Errorf("duplicate human evaluation submission for (evaluator_id=%q, packet_id=%q, blind_arm_id=%q) across %s and %s",
				sk.evalID, sk.packetID, sk.blindArmID, prevFile, baseName)
		}
		seenKeys[sk] = baseName
		submissions = append(submissions, sub)
		canon, _ := json.Marshal(sub)
		canonicalBytesForDigest = append(canonicalBytesForDigest, canon)
	}

	// Deterministic SubmissionSetDigest independent of file traversal order.
	sort.Slice(canonicalBytesForDigest, func(i, j int) bool {
		return string(canonicalBytesForDigest[i]) < string(canonicalBytesForDigest[j])
	})
	digestHasher := sha256.New()
	for _, b := range canonicalBytesForDigest {
		_, _ = digestHasher.Write(b)
		_, _ = digestHasher.Write([]byte{'\n'})
	}
	setDigest := hex.EncodeToString(digestHasher.Sum(nil))

	type raterScoreEntry struct {
		evalID string
		score  float64
	}
	type raterPairKey struct {
		packetID   string
		blindArmID string
		dim        string
	}
	type aggBucket struct {
		packets          map[string]bool
		evaluators       map[string]bool
		subCount         int
		dimSums          map[string]float64
		dimCounts        map[string]int
		ratedItems       int
		usefulItems      int
		actionItems      int
		fpItems          int
		acceptedObserved int
		acceptedTrue     int
		checkedReqsSum   int
		missedReqsSum    int
		archScoreSum     float64
		archScoreCount   int
		funcScoreSum     float64
		funcScoreCount   int
		scoresBySlot     map[raterPairKey][]raterScoreEntry
		winCount         int
	}
	newBucket := func() *aggBucket {
		return &aggBucket{
			packets:      make(map[string]bool),
			evaluators:   make(map[string]bool),
			dimSums:      make(map[string]float64),
			dimCounts:    make(map[string]int),
			scoresBySlot: make(map[raterPairKey][]raterScoreEntry),
		}
	}

	topAcc := newBucket()
	byArmAcc := make(map[string]*aggBucket)
	byCohortAcc := make(map[string]*aggBucket)
	projectIDSet := make(map[string]bool)
	evaluatedPacketSet := make(map[string]bool)
	humanLoggedFN := 0
	seenWinnerVote := make(map[string]bool) // evalID|packetID

	for _, sub := range submissions {
		pkt := packetsByID[sub.PacketID]
		trueArm := keyMap.Packets[sub.PacketID][sub.BlindArmID]
		cohort := pkt.Cohort
		if cohort == "" {
			cohort = "unknown"
		}
		evalID := strings.TrimSpace(sub.EvaluatorID)

		projectIDSet[pkt.ProjectID] = true
		evaluatedPacketSet[pkt.PacketID] = true

		armAcc := byArmAcc[trueArm]
		if armAcc == nil {
			armAcc = newBucket()
			byArmAcc[trueArm] = armAcc
		}
		cohortAcc := byCohortAcc[cohort]
		if cohortAcc == nil {
			cohortAcc = newBucket()
			byCohortAcc[cohort] = cohortAcc
		}

		for _, b := range []*aggBucket{topAcc, armAcc, cohortAcc} {
			b.packets[pkt.PacketID] = true
			b.evaluators[evalID] = true
			b.subCount++
		}

		hasArchRubric := false
		hasFuncRubric := false
		for dim, rawVal := range sub.Scores {
			scoreVal, ok := parseValidLikertValue(rawVal)
			if !ok {
				continue // "not_applicable"
			}
			fScore := float64(scoreVal)
			if dim == "architecture_tradeoff_quality" {
				hasArchRubric = true
			}
			if dim == "business_workflow_accuracy" || dim == "requirement_omission_relevance" {
				hasFuncRubric = true
			}
			for _, b := range []*aggBucket{topAcc, armAcc, cohortAcc} {
				b.dimSums[dim] += fScore
				b.dimCounts[dim]++
			}
			slotKey := raterPairKey{packetID: sub.PacketID, blindArmID: sub.BlindArmID, dim: dim}
			entry := raterScoreEntry{evalID: evalID, score: fScore}
			topAcc.scoresBySlot[slotKey] = append(topAcc.scoresBySlot[slotKey], entry)
			armAcc.scoresBySlot[slotKey] = append(armAcc.scoresBySlot[slotKey], entry)
		}
		if sub.ArchitectureInsightScore > 0 && !hasArchRubric {
			slotKey := raterPairKey{packetID: sub.PacketID, blindArmID: sub.BlindArmID, dim: "architecture_tradeoff_quality"}
			entry := raterScoreEntry{evalID: evalID, score: float64(sub.ArchitectureInsightScore)}
			topAcc.scoresBySlot[slotKey] = append(topAcc.scoresBySlot[slotKey], entry)
			armAcc.scoresBySlot[slotKey] = append(armAcc.scoresBySlot[slotKey], entry)
		}
		if sub.FunctionalValueScore > 0 && !hasFuncRubric {
			slotKey := raterPairKey{packetID: sub.PacketID, blindArmID: sub.BlindArmID, dim: "functional_value_score"}
			entry := raterScoreEntry{evalID: evalID, score: float64(sub.FunctionalValueScore)}
			topAcc.scoresBySlot[slotKey] = append(topAcc.scoresBySlot[slotKey], entry)
			armAcc.scoresBySlot[slotKey] = append(armAcc.scoresBySlot[slotKey], entry)
		}

		// Independent per-metric evidence aggregation (F-012 mixed-version applicability):
		// Metric 2: MissedRequirementRate (only from explicit CheckedRequirementsTotal > 0).
		if sub.CheckedRequirementsTotal > 0 {
			topAcc.checkedReqsSum += sub.CheckedRequirementsTotal
			topAcc.missedReqsSum += sub.MissedRequirementsCount
			armAcc.checkedReqsSum += sub.CheckedRequirementsTotal
			armAcc.missedReqsSum += sub.MissedRequirementsCount
		}
		// Metric 3: ArchitectureInsightQuality (explicit field or legacy architecture_tradeoff_quality).
		if archScore, ok := extractArchitectureInsightScore(sub); ok {
			topAcc.archScoreSum += archScore
			topAcc.archScoreCount++
			armAcc.archScoreSum += archScore
			armAcc.archScoreCount++
		}
		// Metric 4: FunctionalImprovementValue (explicit field or legacy functional rubric dimensions).
		if funcScore, ok := extractFunctionalImprovementValueScore(sub); ok {
			topAcc.funcScoreSum += funcScore
			topAcc.funcScoreCount++
			armAcc.funcScoreSum += funcScore
			armAcc.funcScoreCount++
		}

		// Metrics 1, 5, 6: Item-level precision, FP rate, and explicit per-item developer acceptance.
		for _, ir := range sub.ItemRatings {
			for _, b := range []*aggBucket{topAcc, armAcc, cohortAcc} {
				b.ratedItems++
			}
			if ir.Useful || ir.Verdict == "valid_useful" {
				topAcc.usefulItems++
				armAcc.usefulItems++
			}
			if ir.Actionable {
				topAcc.actionItems++
				armAcc.actionItems++
			}
			if ir.FalsePositive || ir.Verdict == "false_positive" {
				topAcc.fpItems++
				armAcc.fpItems++
				cohortAcc.fpItems++
			}
			if ir.Accepted != nil {
				topAcc.acceptedObserved++
				armAcc.acceptedObserved++
				if *ir.Accepted {
					topAcc.acceptedTrue++
					armAcc.acceptedTrue++
				}
			}
		}

		for _, missed := range sub.MissedIssueDescriptions {
			if strings.TrimSpace(missed) != "" {
				humanLoggedFN++
			}
		}

		// PreferredBlindArmID contributes ONLY to WinCount/WinRate, NEVER to DeveloperAcceptanceRate!
		if pref := strings.TrimSpace(sub.PreferredBlindArmID); pref != "" {
			voteKey := evalID + "|" + sub.PacketID
			if !seenWinnerVote[voteKey] {
				seenWinnerVote[voteKey] = true
				prefTrueArm := keyMap.Packets[sub.PacketID][pref]
				if prefTrueArm != "" {
					pBucket := byArmAcc[prefTrueArm]
					if pBucket == nil {
						pBucket = newBucket()
						byArmAcc[prefTrueArm] = pBucket
					}
					pBucket.winCount++
				}
			}
		}
	}

	computeInterRater := func(slots map[raterPairKey][]raterScoreEntry, distinctRaters int) (float64, bool) {
		if distinctRaters < 2 {
			return 0.0, false
		}
		var agrSum float64
		var agrPairs int
		for _, entries := range slots {
			if len(entries) < 2 {
				continue
			}
			for i := 0; i < len(entries); i++ {
				for j := i + 1; j < len(entries); j++ {
					if entries[i].evalID == entries[j].evalID {
						continue
					}
					diff := math.Abs(entries[i].score - entries[j].score)
					agrSum += 1.0 - (diff / 4.0)
					agrPairs++
				}
			}
		}
		if agrPairs <= 0 {
			return 0.0, false
		}
		return agrSum / float64(agrPairs), true
	}

	totalWins := 0
	for _, b := range byArmAcc {
		totalWins += b.winCount
	}

	byArmOut := make(map[string]HumanEvalArmMetrics, len(byArmAcc))
	for armName, b := range byArmAcc {
		meanScores := make(map[string]float64, len(b.dimCounts))
		for dim, cnt := range b.dimCounts {
			if cnt > 0 {
				meanScores[dim] = b.dimSums[dim] / float64(cnt)
			}
		}
		usefulRate, usefulApp := safeApplicableRatio(b.usefulItems, b.ratedItems)
		actionRate, _ := safeApplicableRatio(b.actionItems, b.ratedItems)
		missedRate, missedApp := safeApplicableRatio(b.missedReqsSum, b.checkedReqsSum)
		archQuality, archApp := safeApplicableFloatMean(b.archScoreSum, b.archScoreCount)
		funcValue, funcApp := safeApplicableFloatMean(b.funcScoreSum, b.funcScoreCount)
		fpRate, fpApp := safeApplicableRatio(b.fpItems, b.ratedItems)
		devAccept, devAcceptApp := safeApplicableRatio(b.acceptedTrue, b.acceptedObserved)
		armIRA, armIRAApp := computeInterRater(b.scoresBySlot, len(b.evaluators))
		winRate, _ := safeApplicableRatio(b.winCount, totalWins)
		byArmOut[armName] = HumanEvalArmMetrics{
			TrueArm:                                 armName,
			EvaluatedPackets:                        len(b.packets),
			SubmissionsCount:                        b.subCount,
			MeanScores:                              meanScores,
			UsefulItemRate:                          usefulRate,
			ActionableItemRate:                      actionRate,
			UsefulRecommendationPrecision:           usefulRate,
			UsefulRecommendationPrecisionApplicable: usefulApp,
			MissedRequirementRate:                   missedRate,
			MissedRequirementRateApplicable:         missedApp,
			ArchitectureInsightQuality:              archQuality,
			ArchitectureInsightQualityApplicable:    archApp,
			FunctionalImprovementValue:              funcValue,
			FunctionalImprovementValueApplicable:    funcApp,
			FalsePositiveRate:                       fpRate,
			FalsePositiveRateApplicable:             fpApp,
			DeveloperAcceptanceRate:                 devAccept,
			DeveloperAcceptanceRateApplicable:       devAcceptApp,
			InterRaterAgreement:                     armIRA,
			InterRaterAgreementApplicable:           armIRAApp,
			WinCount:                                b.winCount,
			WinRate:                                 winRate,
		}
	}

	byCohortOut := make(map[string]HumanEvalCohortMetrics, len(byCohortAcc))
	for cohortName, b := range byCohortAcc {
		meanScores := make(map[string]float64, len(b.dimCounts))
		for dim, cnt := range b.dimCounts {
			if cnt > 0 {
				meanScores[dim] = b.dimSums[dim] / float64(cnt)
			}
		}
		fpRate, _ := safeApplicableRatio(b.fpItems, b.ratedItems)
		byCohortOut[cohortName] = HumanEvalCohortMetrics{
			Cohort:            cohortName,
			SubmissionsCount:  b.subCount,
			EvaluatedPackets:  len(b.packets),
			MeanScores:        meanScores,
			FalsePositiveRate: fpRate,
		}
	}

	topUseful, topUsefulApp := safeApplicableRatio(topAcc.usefulItems, topAcc.ratedItems)
	topMissed, topMissedApp := safeApplicableRatio(topAcc.missedReqsSum, topAcc.checkedReqsSum)
	topArch, topArchApp := safeApplicableFloatMean(topAcc.archScoreSum, topAcc.archScoreCount)
	topFunc, topFuncApp := safeApplicableFloatMean(topAcc.funcScoreSum, topAcc.funcScoreCount)
	topFP, topFPApp := safeApplicableRatio(topAcc.fpItems, topAcc.ratedItems)
	topDevAcc, topDevAccApp := safeApplicableRatio(topAcc.acceptedTrue, topAcc.acceptedObserved)
	interRaterAgreement, interRaterApplicable := computeInterRater(topAcc.scoresBySlot, len(topAcc.evaluators))

	projectIDs := make([]string, 0, len(projectIDSet))
	for id := range projectIDSet {
		projectIDs = append(projectIDs, id)
	}
	sort.Strings(projectIDs)

	status := "completed"
	if len(topAcc.evaluators) < expectedMinRaters || len(evaluatedPacketSet) < len(packetsByID) {
		status = "partial"
	}

	return &HumanEvaluationReport{
		Executed:                                true,
		Status:                                  status,
		ProvenanceMode:                          HumanEvalProvenanceModeOperatorAttested,
		BundleID:                                manifest.BundleID,
		ExportManifestSHA256:                    manifest.ManifestSHA256,
		ExternalReceiptSHA256:                   receipt.ReceiptSHA256,
		AttestedBy:                              strings.TrimSpace(receipt.Operator),
		AttestedAt:                              strings.TrimSpace(receipt.AttestedAt),
		EnrolledRosterUsed:                      len(enrolledSet) > 0,
		RubricDimensions:                        validDimsSlice,
		SubmissionSetDigest:                     setDigest,
		UniqueEvaluators:                        len(topAcc.evaluators),
		SubmissionsCount:                        len(submissions),
		EvaluatedProjectIDs:                     projectIDs,
		TotalRatedItems:                         topAcc.ratedItems,
		HumanLoggedFNCount:                      humanLoggedFN,
		UsefulRecommendationPrecision:           topUseful,
		UsefulRecommendationPrecisionApplicable: topUsefulApp,
		MissedRequirementRate:                   topMissed,
		MissedRequirementRateApplicable:         topMissedApp,
		ArchitectureInsightQuality:              topArch,
		ArchitectureInsightQualityApplicable:    topArchApp,
		FunctionalImprovementValue:              topFunc,
		FunctionalImprovementValueApplicable:    topFuncApp,
		FalsePositiveRate:                       topFP,
		FalsePositiveRateApplicable:             topFPApp,
		DeveloperAcceptanceRate:                 topDevAcc,
		DeveloperAcceptanceRateApplicable:       topDevAccApp,
		InterRaterApplicable:                    interRaterApplicable,
		InterRaterAgreement:                     interRaterAgreement,
		InterRaterAgreementApplicable:           interRaterApplicable,
		ByArm:                                   byArmOut,
		ByCohort:                                byCohortOut,
		Disclaimer: fmt.Sprintf(
			"Operator-attested human engineer evaluation (provenance=%s, bundle=%s, attested_by=%s, %d unique evaluator(s), %d submission(s)) verified against trusted export manifest and external operator receipt; kept strictly separate from automated fixture and live model metrics.",
			HumanEvalProvenanceModeOperatorAttested, manifest.BundleID, strings.TrimSpace(receipt.Operator), len(topAcc.evaluators), len(submissions),
		),
	}, nil
}

func extractArchitectureInsightScore(sub HumanEvalSubmission) (float64, bool) {
	if sub.ArchitectureInsightScore > 0 {
		return float64(sub.ArchitectureInsightScore), true
	}
	if v, ok := parseValidLikertValue(sub.Scores["architecture_tradeoff_quality"]); ok {
		return float64(v), true
	}
	return 0.0, false
}

func extractFunctionalImprovementValueScore(sub HumanEvalSubmission) (float64, bool) {
	if sub.FunctionalValueScore > 0 {
		return float64(sub.FunctionalValueScore), true
	}
	var sum float64
	var cnt int
	for _, dim := range []string{"business_workflow_accuracy", "requirement_omission_relevance"} {
		if v, ok := parseValidLikertValue(sub.Scores[dim]); ok {
			sum += float64(v)
			cnt++
		}
	}
	if cnt == 0 {
		return 0.0, false
	}
	return sum / float64(cnt), true
}

func safeApplicableFloatMean(sum float64, count int) (float64, bool) {
	if count <= 0 {
		return 0.0, false
	}
	return sum / float64(count), true
}
