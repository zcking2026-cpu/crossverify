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

// ExportHumanEvalBlindPackets exports integrity-sealed blind review packets (`packets/*.json`),
// unblinding lookup map (`sealed/arm_key_map.json`), a strict neutral submission template
// (`submission_template.json`), and an authoritative export-time manifest in the default
// trusted operator state root. Arms that were not executed are never fabricated.
func ExportHumanEvalBlindPackets(report *IndependentIntelligenceReport, outDir string) (*HumanEvalExportSummary, error) {
	return ExportHumanEvalBlindPacketsWithOptions(report, outDir, HumanEvalTrustOptions{})
}

// ExportHumanEvalPackets exports blind review packets and writes the authoritative export-time
// manifest under the trusted operator state root resolved from opts.
func ExportHumanEvalPackets(report *IndependentIntelligenceReport, outDir string, opts HumanEvalTrustOptions) (*HumanEvalExportSummary, error) {
	return ExportHumanEvalBlindPacketsWithOptions(report, outDir, opts)
}

// ExportHumanEvalBlindPacketsWithOptions exports integrity-sealed blind review packets, sealed
// arm map, neutral submission template, and an authoritative export-time HumanEvalExportManifest
// under the validated trusted operator state root.
func ExportHumanEvalBlindPacketsWithOptions(report *IndependentIntelligenceReport, outDir string, opts HumanEvalTrustOptions) (*HumanEvalExportSummary, error) {
	if report == nil || len(report.Projects) == 0 {
		return nil, errors.New("human eval export requires a non-empty IndependentIntelligenceReport")
	}
	trimmedOut := strings.TrimSpace(outDir)
	if trimmedOut == "" {
		return nil, errors.New("output directory is required for human eval packet export")
	}
	trustedRoot, err := resolveAndValidateOperatorStateDir(opts, trimmedOut)
	if err != nil {
		return nil, err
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

	exportedAt := time.Now().UTC()
	keyMap := HumanEvalKeyMap{
		SchemaVersion:    HumanEvalPacketSchemaVersion,
		GeneratedAt:      exportedAt,
		Packets:          make(map[string]map[string]string, len(report.Projects)),
		CommitmentNonces: make(map[string]string, len(report.Projects)),
	}

	blindLabels := []string{"arm_a", "arm_b", "arm_c"}
	exportedCount := 0
	var firstPacket HumanEvalPacket
	seenPacketIDs := make(map[string]bool, len(report.Projects))
	manifestPackets := make([]HumanEvalExportPacketRecord, 0, len(report.Projects))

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
		if seenPacketIDs[packetID] {
			return nil, fmt.Errorf("duplicate sanitized packet_id %q during human eval export", packetID)
		}
		seenPacketIDs[packetID] = true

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
		manifestPackets = append(manifestPackets, HumanEvalExportPacketRecord{
			PacketID:     pkt.PacketID,
			CaseID:       pkt.ProjectID,
			PacketSHA256: pkt.PacketSHA256,
		})
		if exportedCount == 0 {
			firstPacket = pkt
		}
		exportedCount++
	}
	if exportedCount == 0 {
		return nil, errors.New("human eval export produced zero blind packets")
	}

	sort.Slice(manifestPackets, func(i, j int) bool {
		return manifestPackets[i].PacketID < manifestPackets[j].PacketID
	})

	// Derive a deterministic, collision-resistant bundle ID from sorted packet digests + per-packet nonces.
	bundleID := computeHumanEvalBundleID(manifestPackets, keyMap.CommitmentNonces)
	keyMap.BundleID = bundleID

	keyMapPath := filepath.Join(sealedDir, "arm_key_map.json")
	rawMap, err := json.MarshalIndent(keyMap, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal arm_key_map.json: %w", err)
	}
	rawMap = append(rawMap, '\n')
	if err := os.WriteFile(keyMapPath, rawMap, 0o600); err != nil {
		return nil, fmt.Errorf("write %s: %w", keyMapPath, err)
	}

	// Persist authoritative export-time manifest into the trusted operator state root.
	manifest := HumanEvalExportManifest{
		SchemaVersion:   HumanEvalExportManifestSchemaVersion,
		BundleID:        bundleID,
		ExportedAt:      exportedAt.Format(time.RFC3339),
		PacketCount:     len(manifestPackets),
		Packets:         manifestPackets,
		SealedMapSHA256: sha256HexBytes(rawMap),
	}
	manifestSHA, err := computeHumanEvalExportManifestSHA256(manifest)
	if err != nil {
		return nil, fmt.Errorf("hash export manifest: %w", err)
	}
	manifest.ManifestSHA256 = manifestSHA

	manifestPath, err := humanEvalExportManifestPath(trustedRoot, bundleID)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(manifestPath), 0o700); err != nil {
		return nil, fmt.Errorf("create trusted export manifest directory: %w", err)
	}
	rawManifest, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal export manifest: %w", err)
	}
	if err := os.WriteFile(manifestPath, append(rawManifest, '\n'), 0o600); err != nil {
		return nil, fmt.Errorf("write trusted export manifest %s: %w", manifestPath, err)
	}

	templateSub := buildSubmissionTemplatePayload(firstPacket)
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
		BundleID:               bundleID,
		OutDir:                 trimmedOut,
		PacketsExported:        exportedCount,
		ArmsIncluded:           armsIncluded,
		KeyMapPath:             keyMapPath,
		SubmissionTemplatePath: tmplPath,
		ExportManifestPath:     manifestPath,
	}, nil
}

func computeHumanEvalBundleID(packets []HumanEvalExportPacketRecord, nonces map[string]string) string {
	var b strings.Builder
	b.WriteString("human_eval_bundle_v1\n")
	for _, rec := range packets {
		b.WriteString(rec.PacketID)
		b.WriteByte('|')
		b.WriteString(rec.CaseID)
		b.WriteByte('|')
		b.WriteString(rec.PacketSHA256)
		b.WriteByte('|')
		b.WriteString(strings.TrimSpace(nonces[rec.PacketID]))
		b.WriteByte('\n')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return "heb_" + hex.EncodeToString(sum[:8])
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

type humanEvalTemplateItemRating struct {
	ItemRef       string `json:"item_ref"`
	Verdict       string `json:"verdict"`
	Useful        bool   `json:"useful"`
	Actionable    bool   `json:"actionable"`
	EvidenceValid bool   `json:"evidence_valid"`
	FalsePositive bool   `json:"false_positive"`
	Accepted      *bool  `json:"accepted"`
	Notes         string `json:"notes,omitempty"`
}

type humanEvalSubmissionTemplate struct {
	Instructions             string                          `json:"instructions"`
	SchemaVersion            string                          `json:"schema_version"`
	PacketID                 string                          `json:"packet_id"`
	PacketSHA256             string                          `json:"packet_sha256"`
	BlindArmID               string                          `json:"blind_arm_id"`
	EvaluatorType            string                          `json:"evaluator_type"`
	EvaluatorID              string                          `json:"evaluator_id"`
	EvaluatedAt              string                          `json:"evaluated_at"`
	Scores                   map[string]any                  `json:"scores"`
	CheckedRequirementsTotal int                             `json:"checked_requirements_total"`
	MissedRequirementsCount  int                             `json:"missed_requirements_count"`
	ItemRatings              []humanEvalTemplateItemRating   `json:"item_ratings,omitempty"`
	MissedIssueDescriptions  []string                        `json:"missed_issue_descriptions,omitempty"`
	PreferredBlindArmID      string                          `json:"preferred_blind_arm_id"`
}

func buildSubmissionTemplatePayload(sample HumanEvalPacket) humanEvalSubmissionTemplate {
	sub := buildSubmissionTemplate(sample)
	items := make([]humanEvalTemplateItemRating, 0, len(sub.ItemRatings))
	for _, it := range sub.ItemRatings {
		items = append(items, humanEvalTemplateItemRating{
			ItemRef:       it.ItemRef,
			Verdict:       it.Verdict,
			Useful:        it.Useful,
			Actionable:    it.Actionable,
			EvidenceValid: it.EvidenceValid,
			FalsePositive: it.FalsePositive,
			Accepted:      nil,
			Notes:         it.Notes,
		})
	}
	return humanEvalSubmissionTemplate{
		Instructions:             "Blind human evaluation form: record evaluator_id, RFC3339 evaluated_at, integer 1..5 or \"not_applicable\" rubric scores, optional checked_requirements_total and missed_requirements_count (leave 0 if requirements were not audited; missed must be <= checked), and per-item verdict plus optional accepted (true, false, or null if not observed). Leave preferred_blind_arm_id empty unless comparing arms directly.",
		SchemaVersion:            sub.SchemaVersion,
		PacketID:                 sub.PacketID,
		PacketSHA256:             sub.PacketSHA256,
		BlindArmID:               sub.BlindArmID,
		EvaluatorType:            sub.EvaluatorType,
		EvaluatorID:              sub.EvaluatorID,
		EvaluatedAt:              sub.EvaluatedAt,
		Scores:                   sub.Scores,
		CheckedRequirementsTotal: 0,
		MissedRequirementsCount:  0,
		ItemRatings:              items,
		PreferredBlindArmID:      "",
	}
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
				Accepted:      nil,
			})
			if len(itemRatings) >= 2 {
				break
			}
		}
	}
	return HumanEvalSubmission{
		SchemaVersion:            HumanEvalPacketSchemaVersion,
		PacketID:                 sample.PacketID,
		PacketSHA256:             sample.PacketSHA256,
		BlindArmID:               blindArmID,
		EvaluatorType:            "human",
		EvaluatorID:              "",
		EvaluatedAt:              "",
		Scores:                   scores,
		CheckedRequirementsTotal: 0,
		MissedRequirementsCount:  0,
		ItemRatings:              itemRatings,
		PreferredBlindArmID:      "",
	}
}
