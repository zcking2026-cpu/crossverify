package eval

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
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

// ExportHumanEvalBlindPackets exports integrity-sealed blind review packets (`packets/*.json`),
// unblinding lookup map (`sealed/arm_key_map.json`), and a strict submission template (`submission_template.json`)
// from real evaluated benchmark outputs. Arms that were not executed are never fabricated.
func ExportHumanEvalBlindPackets(report *IndependentIntelligenceReport, outDir string) (*HumanEvalExportSummary, error) {
	if report == nil || len(report.Projects) == 0 {
		return nil, errors.New("human eval export requires a non-empty IndependentIntelligenceReport")
	}
	trimmedOut := strings.TrimSpace(outDir)
	if trimmedOut == "" {
		return nil, errors.New("output directory is required for human eval packet export")
	}

	packetsDir := filepath.Join(trimmedOut, "packets")
	sealedDir := filepath.Join(trimmedOut, "sealed")
	submissionsDir := filepath.Join(trimmedOut, "submissions")
	for _, d := range []string{packetsDir, sealedDir, submissionsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, fmt.Errorf("create export directory %s: %w", d, err)
		}
	}

	// Build per-arm lookup maps strictly from actually executed arms.
	armResults := map[string]map[string]IndependentProjectResult{
		"static_only": make(map[string]IndependentProjectResult, len(report.Projects)),
	}
	for _, p := range report.Projects {
		armResults["static_only"][p.ProjectID] = p
	}
	armsIncludedSet := map[string]bool{"static_only": true}
	if ma := report.ModelAssisted; ma != nil && ma.Executed {
		if ma.SingleModel != nil && ma.SingleModel.Executed && len(ma.SingleModel.Projects) > 0 {
			armResults["single_model"] = make(map[string]IndependentProjectResult, len(ma.SingleModel.Projects))
			for _, p := range ma.SingleModel.Projects {
				armResults["single_model"][p.ProjectID] = p
			}
			armsIncludedSet["single_model"] = true
		}
		if ma.MultiModel != nil && ma.MultiModel.Executed && len(ma.MultiModel.Projects) > 0 {
			armResults["multi_model"] = make(map[string]IndependentProjectResult, len(ma.MultiModel.Projects))
			for _, p := range ma.MultiModel.Projects {
				armResults["multi_model"][p.ProjectID] = p
			}
			armsIncludedSet["multi_model"] = true
		}
		// Backward-compatible fallback if only ModelAssisted.Projects was populated directly.
		if _, hasSingle := armsIncludedSet["single_model"]; !hasSingle {
			if _, hasMulti := armsIncludedSet["multi_model"]; !hasMulti && len(ma.Projects) > 0 {
				armResults["single_model"] = make(map[string]IndependentProjectResult, len(ma.Projects))
				for _, p := range ma.Projects {
					armResults["single_model"][p.ProjectID] = p
				}
				armsIncludedSet["single_model"] = true
			}
		}
	}

	var armsIncluded []string
	for _, armName := range []string{"static_only", "single_model", "multi_model"} {
		if armsIncludedSet[armName] {
			armsIncluded = append(armsIncluded, armName)
		}
	}

	keyMap := HumanEvalKeyMap{
		SchemaVersion:    HumanEvalPacketSchemaVersion,
		GeneratedAt:      time.Now().UTC(),
		Packets:          make(map[string]map[string]string, len(report.Projects)),
		CommitmentNonces: make(map[string]string, len(report.Projects)),
	}

	blindLabels := []string{"arm_a", "arm_b", "arm_c"}
	exportedCount := 0
	var firstPacket HumanEvalPacket

	for _, staticProj := range report.Projects {
		type trueArmData struct {
			trueArm string
			proj    IndependentProjectResult
		}
		var available []trueArmData
		for _, trueArm := range armsIncluded {
			if p, ok := armResults[trueArm][staticProj.ProjectID]; ok {
				available = append(available, trueArmData{trueArm: trueArm, proj: p})
			}
		}
		if len(available) == 0 {
			continue
		}

		// Cryptographically shuffle executed arms so arm_a/arm_b/arm_c never leak arm identity.
		if err := cryptoShuffle(len(available), func(i, j int) {
			available[i], available[j] = available[j], available[i]
		}); err != nil {
			return nil, fmt.Errorf("shuffle blind arms for %s: %w", staticProj.ProjectID, err)
		}

		packetID := sanitizePacketID("pkt_" + staticProj.ProjectID)
		pkt := HumanEvalPacket{
			SchemaVersion: HumanEvalPacketSchemaVersion,
			PacketID:      packetID,
			ProjectID:     staticProj.ProjectID,
			Language:      staticProj.Language,
			Cohort:        cohortLabelForResult(staticProj),
			Arms:          make([]HumanEvalArmPayload, 0, len(available)),
		}
		armMapping := make(map[string]string, len(available))
		for idx, entry := range available {
			blindID := blindLabels[idx]
			armMapping[blindID] = entry.trueArm
			items := anonymizeArmFindings(blindID, entry.proj)
			pkt.Arms = append(pkt.Arms, HumanEvalArmPayload{
				BlindArmID: blindID,
				Items:      items,
			})
		}
		nonce, err := randomHexBytes(16)
		if err != nil {
			return nil, fmt.Errorf("generate commitment nonce for %s: %w", packetID, err)
		}
		pkt.ArmMapCommitmentSHA256 = computeArmMapCommitmentSHA256(packetID, armMapping, nonce)
		digest, err := computeHumanPacketSHA256(pkt)
		if err != nil {
			return nil, fmt.Errorf("hash packet %s: %w", packetID, err)
		}
		pkt.PacketSHA256 = digest
		keyMap.Packets[packetID] = armMapping
		keyMap.CommitmentNonces[packetID] = nonce

		rawPkt, err := json.MarshalIndent(pkt, "", "  ")
		if err != nil {
			return nil, fmt.Errorf("marshal packet %s: %w", packetID, err)
		}
		if err := os.WriteFile(filepath.Join(packetsDir, packetID+".json"), append(rawPkt, '\n'), 0o600); err != nil {
			return nil, fmt.Errorf("write packet %s: %w", packetID, err)
		}
		if exportedCount == 0 {
			firstPacket = pkt
		}
		exportedCount++
	}

	keyMapPath := filepath.Join(sealedDir, "arm_key_map.json")
	rawMap, err := json.MarshalIndent(keyMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal arm_key_map.json: %w", err)
	}
	if err := os.WriteFile(keyMapPath, append(rawMap, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", keyMapPath, err)
	}

	templateSub := buildSubmissionTemplate(firstPacket)
	tmplPath := filepath.Join(trimmedOut, "submission_template.json")
	rawTmpl, err := json.MarshalIndent(templateSub, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal submission_template.json: %w", err)
	}
	if err := os.WriteFile(tmplPath, append(rawTmpl, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", tmplPath, err)
	}

	return &HumanEvalExportSummary{
		SchemaVersion:          HumanEvalPacketSchemaVersion,
		OutDir:                 trimmedOut,
		PacketsExported:        exportedCount,
		ArmsIncluded:           armsIncluded,
		KeyMapPath:             keyMapPath,
		SubmissionTemplatePath: tmplPath,
	}, nil
}

// WriteHumanEvalOperatorAttestation hashes every submission JSON currently in <evalDir>/submissions/
// and writes a schema-pinned operator attestation manifest at <evalDir>/attestation.json.
func WriteHumanEvalOperatorAttestation(evalDir, attestedBy string, enrolledEvaluators []string, notes string) (*HumanEvalOperatorAttestation, string, error) {
	trimmedDir := strings.TrimSpace(evalDir)
	if trimmedDir == "" {
		return nil, "", errors.New("human eval directory is required for operator attestation")
	}
	info, err := os.Stat(trimmedDir)
	if err != nil || !info.IsDir() {
		return nil, "", fmt.Errorf("human eval directory %q does not exist or is not a directory", trimmedDir)
	}
	trimmedBy := strings.TrimSpace(attestedBy)
	if trimmedBy == "" {
		return nil, "", errors.New("attested_by operator identifier is required")
	}
	subFiles, err := collectHumanSubmissionFiles(filepath.Join(trimmedDir, "submissions"))
	if err != nil {
		return nil, "", err
	}
	if len(subFiles) == 0 {
		return nil, "", fmt.Errorf("no submission JSON files found in %s to attest", filepath.Join(trimmedDir, "submissions"))
	}

	hashes := make(map[string]string, len(subFiles))
	for _, p := range subFiles {
		raw, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil, "", fmt.Errorf("read submission %s for attestation: %w", p, rerr)
		}
		hashes[filepath.Base(p)] = sha256HexBytes(raw)
	}

	var normEnrolled []string
	if len(enrolledEvaluators) > 0 {
		seen := make(map[string]bool, len(enrolledEvaluators))
		for _, id := range enrolledEvaluators {
			trimmed := strings.TrimSpace(id)
			if trimmed == "" {
				return nil, "", errors.New("enrolled_evaluators must not contain empty identifiers")
			}
			if !seen[trimmed] {
				seen[trimmed] = true
				normEnrolled = append(normEnrolled, trimmed)
			}
		}
		sort.Strings(normEnrolled)
	}

	att := HumanEvalOperatorAttestation{
		SchemaVersion:         HumanEvalAttestationSchemaVersion,
		AttestedBy:            trimmedBy,
		AttestedAt:            time.Now().UTC().Format(time.RFC3339),
		SubmissionFilesSHA256: hashes,
		EnrolledEvaluators:    normEnrolled,
		Notes:                 strings.TrimSpace(notes),
	}
	attPath := filepath.Join(trimmedDir, "attestation.json")
	rawAtt, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		return nil, "", fmt.Errorf("marshal attestation.json: %w", err)
	}
	if err := os.WriteFile(attPath, append(rawAtt, '\n'), 0o600); err != nil {
		return nil, "", fmt.Errorf("write %s: %w", attPath, err)
	}
	return &att, attPath, nil
}

// ImportAndScoreHumanEval strictly validates completed human evaluation submissions against exported
// packets, sealed blind-arm commitments, and an explicit operator attestation, returning
// status="not_conducted" when zero submissions exist and failing closed on any unattested, forged,
// non-human, unscored, tampered, duplicate, or out-of-range input.
func ImportAndScoreHumanEval(evalDir string, expectedMinRaters int) (*HumanEvaluationReport, error) {
	trimmedDir := strings.TrimSpace(evalDir)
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

	// Read submission files once so operator attestation SHA-256 checks and JSON parsing inspect identical bytes.
	rawByBase := make(map[string][]byte, len(subFiles))
	for _, subPath := range subFiles {
		raw, rerr := os.ReadFile(subPath)
		if rerr != nil {
			return nil, fmt.Errorf("read human submission %s: %w", subPath, rerr)
		}
		rawByBase[filepath.Base(subPath)] = raw
	}

	att, enrolledSet, err := loadAndValidateOperatorAttestation(trimmedDir, subFiles, rawByBase)
	if err != nil {
		return nil, err
	}

	keyMapPath := filepath.Join(trimmedDir, "sealed", "arm_key_map.json")
	rawMap, err := os.ReadFile(keyMapPath)
	if err != nil {
		return nil, fmt.Errorf("human eval import requires sealed/arm_key_map.json (%s): %w", keyMapPath, err)
	}
	var keyMap HumanEvalKeyMap
	if err := json.Unmarshal(rawMap, &keyMap); err != nil {
		return nil, fmt.Errorf("parse sealed/arm_key_map.json: %w", err)
	}
	if keyMap.SchemaVersion != HumanEvalPacketSchemaVersion {
		return nil, fmt.Errorf("unsupported sealed arm_key_map schema_version %q", keyMap.SchemaVersion)
	}

	packetsByID, err := loadHumanEvalPackets(filepath.Join(trimmedDir, "packets"))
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
	verifiedPackets := make(map[string]bool, len(packetsByID))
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
		if !verifiedPackets[sub.PacketID] {
			if berr := verifySealedArmMapBinding(packetsByID[sub.PacketID], keyMap); berr != nil {
				return nil, fmt.Errorf("reject human submission %s: %w", baseName, berr)
			}
			verifiedPackets[sub.PacketID] = true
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

	evaluatorSet := make(map[string]bool)
	projectIDSet := make(map[string]bool)
	evaluatedPacketSet := make(map[string]bool)
	totalRatedItems := 0
	humanLoggedFN := 0

	type aggBucket struct {
		packets       map[string]bool
		subCount      int
		dimSums       map[string]float64
		dimCounts     map[string]int
		ratedItems    int
		usefulItems   int
		actionItems   int
		fpItems       int
		winCount      int
		prefSubmitted int
	}
	newBucket := func() *aggBucket {
		return &aggBucket{
			packets:   make(map[string]bool),
			dimSums:   make(map[string]float64),
			dimCounts: make(map[string]int),
		}
	}
	byArmAcc := make(map[string]*aggBucket)
	byCohortAcc := make(map[string]*aggBucket)

	type raterPairKey struct {
		packetID   string
		blindArmID string
		dim        string
	}
	scoresBySlot := make(map[raterPairKey][]struct {
		evalID string
		score  float64
	})
	seenWinnerVote := make(map[string]bool) // evalID|packetID

	for _, sub := range submissions {
		pkt := packetsByID[sub.PacketID]
		trueArm := keyMap.Packets[sub.PacketID][sub.BlindArmID]
		cohort := pkt.Cohort
		if cohort == "" {
			cohort = "unknown"
		}

		evaluatorSet[strings.TrimSpace(sub.EvaluatorID)] = true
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

		armAcc.packets[pkt.PacketID] = true
		armAcc.subCount++
		cohortAcc.packets[pkt.PacketID] = true
		cohortAcc.subCount++

		for dim, rawVal := range sub.Scores {
			scoreVal, ok := parseValidLikertValue(rawVal)
			if !ok {
				continue // "not_applicable"
			}
			fScore := float64(scoreVal)
			armAcc.dimSums[dim] += fScore
			armAcc.dimCounts[dim]++
			cohortAcc.dimSums[dim] += fScore
			cohortAcc.dimCounts[dim]++

			slotKey := raterPairKey{packetID: sub.PacketID, blindArmID: sub.BlindArmID, dim: dim}
			scoresBySlot[slotKey] = append(scoresBySlot[slotKey], struct {
				evalID string
				score  float64
			}{evalID: strings.TrimSpace(sub.EvaluatorID), score: fScore})
		}

		for _, ir := range sub.ItemRatings {
			totalRatedItems++
			armAcc.ratedItems++
			cohortAcc.ratedItems++
			if ir.Useful || ir.Verdict == "valid_useful" {
				armAcc.usefulItems++
			}
			if ir.Actionable {
				armAcc.actionItems++
			}
			if ir.FalsePositive || ir.Verdict == "false_positive" {
				armAcc.fpItems++
				cohortAcc.fpItems++
			}
		}

		for _, missed := range sub.MissedIssueDescriptions {
			if strings.TrimSpace(missed) != "" {
				humanLoggedFN++
			}
		}

		if pref := strings.TrimSpace(sub.PreferredBlindArmID); pref != "" {
			voteKey := strings.TrimSpace(sub.EvaluatorID) + "|" + sub.PacketID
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
		usefulRate, _ := safeApplicableRatio(b.usefulItems, b.ratedItems)
		actionRate, _ := safeApplicableRatio(b.actionItems, b.ratedItems)
		fpRate, _ := safeApplicableRatio(b.fpItems, b.ratedItems)
		winRate, _ := safeApplicableRatio(b.winCount, totalWins)
		byArmOut[armName] = HumanEvalArmMetrics{
			TrueArm:            armName,
			EvaluatedPackets:   len(b.packets),
			SubmissionsCount:   b.subCount,
			MeanScores:         meanScores,
			UsefulItemRate:     usefulRate,
			ActionableItemRate: actionRate,
			FalsePositiveRate:  fpRate,
			WinCount:           b.winCount,
			WinRate:            winRate,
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

	// Pairwise ordinal Likert agreement (1 - |a-b|/4) strictly over overlapping raters.
	var agrSum float64
	var agrPairs int
	for _, entries := range scoresBySlot {
		if len(entries) < 2 {
			continue
		}
		for i := 0; i < len(entries); i++ {
			for j := i + 1; j < len(entries); j++ {
				if entries[i].evalID == entries[j].evalID {
					continue
				}
				diff := entries[i].score - entries[j].score
				if diff < 0 {
					diff = -diff
				}
				agrSum += 1.0 - (diff / 4.0)
				agrPairs++
			}
		}
	}
	interRaterApplicable := agrPairs > 0
	interRaterAgreement := 0.0
	if interRaterApplicable {
		interRaterAgreement = agrSum / float64(agrPairs)
	}

	projectIDs := make([]string, 0, len(projectIDSet))
	for id := range projectIDSet {
		projectIDs = append(projectIDs, id)
	}
	sort.Strings(projectIDs)

	status := "completed"
	if len(evaluatorSet) < expectedMinRaters || len(evaluatedPacketSet) < len(packetsByID) {
		status = "partial"
	}

	return &HumanEvaluationReport{
		Executed:             true,
		Status:               status,
		ProvenanceMode:       HumanEvalProvenanceModeOperatorAttested,
		AttestedBy:           strings.TrimSpace(att.AttestedBy),
		AttestedAt:           strings.TrimSpace(att.AttestedAt),
		EnrolledRosterUsed:   len(enrolledSet) > 0,
		RubricDimensions:     validDimsSlice,
		SubmissionSetDigest:  setDigest,
		UniqueEvaluators:     len(evaluatorSet),
		SubmissionsCount:     len(submissions),
		EvaluatedProjectIDs:  projectIDs,
		TotalRatedItems:      totalRatedItems,
		HumanLoggedFNCount:   humanLoggedFN,
		InterRaterApplicable: interRaterApplicable,
		InterRaterAgreement:  interRaterAgreement,
		ByArm:                byArmOut,
		ByCohort:             byCohortOut,
		Disclaimer: fmt.Sprintf(
			"Operator-attested human engineer evaluation (provenance=%s, attested_by=%s, %d unique evaluator(s), %d submission(s)) kept strictly separate from automated benchmark ratios.",
			HumanEvalProvenanceModeOperatorAttested, strings.TrimSpace(att.AttestedBy), len(evaluatorSet), len(submissions),
		),
	}, nil
}

func loadAndValidateOperatorAttestation(
	evalDir string,
	subFiles []string,
	rawByBase map[string][]byte,
) (HumanEvalOperatorAttestation, map[string]bool, error) {
	attPath := filepath.Join(evalDir, "attestation.json")
	rawAtt, err := os.ReadFile(attPath)
	if err != nil {
		return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("human eval import requires operator attestation file attestation.json (%s): %w", attPath, err)
	}
	var att HumanEvalOperatorAttestation
	if err := json.Unmarshal(rawAtt, &att); err != nil {
		return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("parse operator attestation %s: %w", attPath, err)
	}
	if att.SchemaVersion != HumanEvalAttestationSchemaVersion {
		return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("unsupported operator attestation schema_version %q (want %q)", att.SchemaVersion, HumanEvalAttestationSchemaVersion)
	}
	if strings.TrimSpace(att.AttestedBy) == "" {
		return HumanEvalOperatorAttestation{}, nil, errors.New("operator attestation requires non-empty attested_by")
	}
	if strings.TrimSpace(att.AttestedAt) == "" {
		return HumanEvalOperatorAttestation{}, nil, errors.New("operator attestation requires RFC3339 attested_at timestamp")
	}
	if _, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(att.AttestedAt)); err != nil {
		return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("invalid operator attestation attested_at RFC3339 timestamp %q: %w", att.AttestedAt, err)
	}
	if len(att.SubmissionFilesSHA256) != len(subFiles) {
		return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("operator attestation submission_files_sha256 count (%d) does not match submissions/ file count (%d)",
			len(att.SubmissionFilesSHA256), len(subFiles))
	}
	for _, subPath := range subFiles {
		base := filepath.Base(subPath)
		expectedHex, ok := att.SubmissionFilesSHA256[base]
		if !ok || strings.TrimSpace(expectedHex) == "" {
			return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("operator attestation missing SHA-256 entry for submission file %q", base)
		}
		gotHex := sha256HexBytes(rawByBase[base])
		if !strings.EqualFold(strings.TrimSpace(expectedHex), gotHex) {
			return HumanEvalOperatorAttestation{}, nil, fmt.Errorf("operator attestation SHA-256 mismatch for submission file %q (attested=%q, actual=%q)", base, strings.TrimSpace(expectedHex), gotHex)
		}
	}
	var enrolledSet map[string]bool
	if len(att.EnrolledEvaluators) > 0 {
		enrolledSet = make(map[string]bool, len(att.EnrolledEvaluators))
		for _, id := range att.EnrolledEvaluators {
			trimmed := strings.TrimSpace(id)
			if trimmed == "" {
				return HumanEvalOperatorAttestation{}, nil, errors.New("operator attestation enrolled_evaluators must not contain empty identifiers")
			}
			enrolledSet[trimmed] = true
		}
	}
	return att, enrolledSet, nil
}

func verifySealedArmMapBinding(pkt HumanEvalPacket, keyMap HumanEvalKeyMap) error {
	armMap, ok := keyMap.Packets[pkt.PacketID]
	if !ok || len(armMap) == 0 {
		return fmt.Errorf("packet_id %q missing from sealed/arm_key_map.json", pkt.PacketID)
	}
	nonce := ""
	if keyMap.CommitmentNonces != nil {
		nonce = strings.TrimSpace(keyMap.CommitmentNonces[pkt.PacketID])
	}
	if nonce == "" {
		return fmt.Errorf("sealed/arm_key_map.json missing commitment nonce for packet %q", pkt.PacketID)
	}
	pktCommitment := strings.TrimSpace(pkt.ArmMapCommitmentSHA256)
	if pktCommitment == "" {
		return fmt.Errorf("packet %q missing arm_map_commitment_sha256", pkt.PacketID)
	}

	pktBlindIDs := make(map[string]bool, len(pkt.Arms))
	for _, arm := range pkt.Arms {
		bid := strings.TrimSpace(arm.BlindArmID)
		if bid == "" {
			return fmt.Errorf("packet %q contains an arm with empty blind_arm_id", pkt.PacketID)
		}
		if pktBlindIDs[bid] {
			return fmt.Errorf("packet %q contains duplicate blind_arm_id %q", pkt.PacketID, bid)
		}
		pktBlindIDs[bid] = true
	}
	if len(pktBlindIDs) == 0 {
		return fmt.Errorf("packet %q has no blinded arms", pkt.PacketID)
	}
	if len(armMap) != len(pktBlindIDs) {
		return fmt.Errorf("sealed/arm_key_map.json arm count (%d) does not match packet %q arm count (%d)",
			len(armMap), pkt.PacketID, len(pktBlindIDs))
	}
	seenTrueArms := make(map[string]bool, len(armMap))
	for blindID, trueArm := range armMap {
		if !pktBlindIDs[blindID] {
			return fmt.Errorf("sealed/arm_key_map.json blind_arm_id %q is not present in packet %q", blindID, pkt.PacketID)
		}
		if !allowedHumanEvalTrueArms[trueArm] {
			return fmt.Errorf("sealed/arm_key_map.json maps %q to unrecognized true arm %q for packet %q", blindID, trueArm, pkt.PacketID)
		}
		if seenTrueArms[trueArm] {
			return fmt.Errorf("sealed/arm_key_map.json maps multiple blind arms to duplicate true arm %q for packet %q (bijection violated)", trueArm, pkt.PacketID)
		}
		seenTrueArms[trueArm] = true
	}

	expectedCommitment := computeArmMapCommitmentSHA256(pkt.PacketID, armMap, nonce)
	if !strings.EqualFold(pktCommitment, expectedCommitment) {
		return fmt.Errorf("sealed arm map commitment mismatch for packet %q (sealed/arm_key_map.json tampered or unbound)", pkt.PacketID)
	}
	return nil
}

func validateHumanSubmissionStrict(
	sub HumanEvalSubmission,
	packetsByID map[string]HumanEvalPacket,
	keyMap HumanEvalKeyMap,
	validDims map[string]bool,
) error {
	if sub.SchemaVersion != HumanEvalPacketSchemaVersion {
		return fmt.Errorf("unsupported schema_version %q (want %q)", sub.SchemaVersion, HumanEvalPacketSchemaVersion)
	}
	if strings.TrimSpace(sub.EvaluatorType) != "human" {
		return fmt.Errorf("evaluator_type must strictly equal \"human\" (got %q; AI/LLM submissions rejected)", sub.EvaluatorType)
	}
	if strings.TrimSpace(sub.EvaluatorID) == "" {
		return errors.New("evaluator_id is required and must identify a human engineer")
	}
	if strings.TrimSpace(sub.EvaluatedAt) == "" {
		return errors.New("evaluated_at RFC3339 timestamp is required")
	}
	if _, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(sub.EvaluatedAt)); err != nil {
		return fmt.Errorf("invalid evaluated_at RFC3339 timestamp %q: %w", sub.EvaluatedAt, err)
	}
	pkt, ok := packetsByID[sub.PacketID]
	if !ok {
		return fmt.Errorf("unknown packet_id %q (missing from exported packets/)", sub.PacketID)
	}
	recomputedSHA, err := computeHumanPacketSHA256(pkt)
	if err != nil {
		return fmt.Errorf("recompute packet hash for %s: %w", sub.PacketID, err)
	}
	if strings.TrimSpace(pkt.PacketSHA256) != recomputedSHA {
		return fmt.Errorf("packet %s on disk failed SHA-256 integrity verification (tampered packet)", sub.PacketID)
	}
	if !strings.EqualFold(strings.TrimSpace(sub.PacketSHA256), recomputedSHA) {
		return fmt.Errorf("submission packet_sha256 %q does not match canonical packet hash %q", sub.PacketSHA256, recomputedSHA)
	}
	armMap, ok := keyMap.Packets[sub.PacketID]
	if !ok {
		return fmt.Errorf("packet_id %q missing from sealed/arm_key_map.json", sub.PacketID)
	}
	if _, exists := armMap[sub.BlindArmID]; !exists {
		return fmt.Errorf("blind_arm_id %q is invalid for packet %q", sub.BlindArmID, sub.PacketID)
	}
	if pref := strings.TrimSpace(sub.PreferredBlindArmID); pref != "" {
		if _, exists := armMap[pref]; !exists {
			return fmt.Errorf("preferred_blind_arm_id %q is invalid for packet %q", pref, sub.PacketID)
		}
	}
	numericLikertCount := 0
	for dim, rawVal := range sub.Scores {
		if !validDims[dim] {
			return fmt.Errorf("unrecognized rubric dimension %q", dim)
		}
		if strVal, isStr := rawVal.(string); isStr {
			if strVal != "not_applicable" {
				return fmt.Errorf("invalid string score %q for dimension %q (must be integer 1..5 or \"not_applicable\")", strVal, dim)
			}
			continue
		}
		if _, validInt := parseValidLikertValue(rawVal); !validInt {
			return fmt.Errorf("invalid score %v for dimension %q (must be integer 1..5 or \"not_applicable\")", rawVal, dim)
		}
		numericLikertCount++
	}
	// Verify item ratings against known packet items and verdicts.
	validItemRefs := make(map[string]bool)
	for _, arm := range pkt.Arms {
		if arm.BlindArmID == sub.BlindArmID {
			for _, it := range arm.Items {
				validItemRefs[it.ItemRef] = true
			}
			break
		}
	}
	ratedItemCount := 0
	for i, ir := range sub.ItemRatings {
		if !validHumanEvalVerdicts[ir.Verdict] {
			return fmt.Errorf("item_ratings[%d] has invalid verdict %q", i, ir.Verdict)
		}
		if !validItemRefs[ir.ItemRef] {
			return fmt.Errorf("item_ratings[%d] references unknown item_ref %q for blind arm %q", i, ir.ItemRef, sub.BlindArmID)
		}
		ratedItemCount++
	}
	if numericLikertCount == 0 && ratedItemCount == 0 {
		return errors.New("submission contains no substantive human ratings (requires at least one integer 1..5 rubric score or at least one item rating with an explicit valid verdict)")
	}
	return nil
}

func parseValidLikertValue(raw any) (int, bool) {
	switch v := raw.(type) {
	case int:
		return v, v >= 1 && v <= 5
	case int64:
		iv := int(v)
		return iv, iv >= 1 && iv <= 5
	case float64:
		iv := int(v)
		if float64(iv) != v {
			return 0, false
		}
		return iv, iv >= 1 && iv <= 5
	default:
		return 0, false
	}
}

func collectHumanSubmissionFiles(submissionsDir string) ([]string, error) {
	entries, err := os.ReadDir(submissionsDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("read submissions directory %s: %w", submissionsDir, err)
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		out = append(out, filepath.Join(submissionsDir, e.Name()))
	}
	sort.Strings(out)
	return out, nil
}

func loadHumanEvalPackets(packetsDir string) (map[string]HumanEvalPacket, error) {
	entries, err := os.ReadDir(packetsDir)
	if err != nil {
		return nil, fmt.Errorf("human eval import requires packets directory %s: %w", packetsDir, err)
	}
	packets := make(map[string]HumanEvalPacket)
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		pPath := filepath.Join(packetsDir, e.Name())
		raw, rerr := os.ReadFile(pPath)
		if rerr != nil {
			return nil, fmt.Errorf("read packet %s: %w", pPath, rerr)
		}
		var pkt HumanEvalPacket
		if jerr := json.Unmarshal(raw, &pkt); jerr != nil {
			return nil, fmt.Errorf("parse packet %s: %w", pPath, jerr)
		}
		if pkt.PacketID == "" {
			return nil, fmt.Errorf("packet %s missing packet_id", pPath)
		}
		packets[pkt.PacketID] = pkt
	}
	if len(packets) == 0 {
		return nil, fmt.Errorf("no blind packets found in %s", packetsDir)
	}
	return packets, nil
}

func computeHumanPacketSHA256(pkt HumanEvalPacket) (string, error) {
	clean := pkt
	clean.PacketSHA256 = ""
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

func computeArmMapCommitmentSHA256(packetID string, armMap map[string]string, nonce string) string {
	keys := make([]string, 0, len(armMap))
	for k := range armMap {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	b.WriteString("human_eval_arm_map_commitment_v1\n")
	b.WriteString("packet_id=")
	b.WriteString(strings.TrimSpace(packetID))
	b.WriteByte('\n')
	for _, k := range keys {
		b.WriteString(k)
		b.WriteByte('=')
		b.WriteString(armMap[k])
		b.WriteByte('\n')
	}
	b.WriteString("nonce=")
	b.WriteString(strings.TrimSpace(nonce))
	b.WriteByte('\n')
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func randomHexBytes(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func sha256HexBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

var packetIDSanitizer = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)

func sanitizePacketID(raw string) string {
	s := packetIDSanitizer.ReplaceAllString(strings.TrimSpace(raw), "_")
	if s == "" {
		return "pkt_unknown"
	}
	return s
}

func anonymizeArmFindings(blindArmID string, proj IndependentProjectResult) []HumanEvalFindingItem {
	if len(proj.EmittedFindings) == 0 {
		return nil
	}
	out := make([]HumanEvalFindingItem, 0, len(proj.EmittedFindings))
	for i, f := range proj.EmittedFindings {
		out = append(out, HumanEvalFindingItem{
			ItemIndex:      i + 1,
			ItemRef:        fmt.Sprintf("%s#%02d", blindArmID, i+1),
			Title:          scrubArmIdentifiers(f.Title),
			Perspective:    f.Perspective,
			Summary:        scrubArmIdentifiers(f.Summary),
			Recommendation: scrubArmIdentifiers(f.Recommendation),
			EvidenceRefs:   slices.Clone(f.EvidenceRefs),
		})
	}
	return out
}

func scrubArmIdentifiers(s string) string {
	if strings.TrimSpace(s) == "" {
		return s
	}
	replacer := strings.NewReplacer(
		"static_only", "[redacted-source]",
		"single_model", "[redacted-source]",
		"multi_model", "[redacted-source]",
		"model_inference", "[redacted-source]",
		"static_analysis", "[redacted-source]",
	)
	return replacer.Replace(s)
}

func cryptoShuffle(n int, swap func(i, j int)) error {
	for i := n - 1; i > 0; i-- {
		var buf [8]byte
		if _, err := rand.Read(buf[:]); err != nil {
			return err
		}
		j := int(binary.LittleEndian.Uint64(buf[:]) % uint64(i+1))
		if i != j {
			swap(i, j)
		}
	}
	return nil
}

func buildSubmissionTemplate(sample HumanEvalPacket) HumanEvalSubmission {
	dims := defaultRubricDimensions()
	scores := make(map[string]any, len(dims))
	for _, d := range dims {
		scores[d] = ""
	}
	var itemRatings []HumanEvalItemRating
	blindArmID := "arm_a"
	if len(sample.Arms) > 0 {
		blindArmID = sample.Arms[0].BlindArmID
		for _, it := range sample.Arms[0].Items {
			itemRatings = append(itemRatings, HumanEvalItemRating{
				ItemRef:       it.ItemRef,
				Verdict:       "",
				Useful:        false,
				Actionable:    false,
				EvidenceValid: false,
				FalsePositive: false,
			})
			if len(itemRatings) >= 2 {
				break
			}
		}
	}
	return HumanEvalSubmission{
		SchemaVersion:       HumanEvalPacketSchemaVersion,
		PacketID:            sample.PacketID,
		PacketSHA256:        sample.PacketSHA256,
		BlindArmID:          blindArmID,
		EvaluatorType:       "human",
		EvaluatorID:         "",
		EvaluatedAt:         "",
		Scores:              scores,
		ItemRatings:         itemRatings,
		PreferredBlindArmID: "",
	}
}
