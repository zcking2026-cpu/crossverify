package eval

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
)

// HumanEvalTrustOptions configures trusted external operator state resolution for human evaluation
// export, attestation, and import. CandidateOperatorStateDir, if supplied, MUST canonically equal
// the trusted operator state root resolved strictly from Config and MUST NOT reside inside the
// untrusted evaluation bundle directory.
type HumanEvalTrustOptions struct {
	Config                    *config.Config
	CandidateOperatorStateDir string
}

var validHumanEvalBundleIDRe = regexp.MustCompile(`^heb_[0-9a-f]{16,32}$`)

func isValidHumanEvalBundleID(bundleID string) bool {
	return validHumanEvalBundleIDRe.MatchString(strings.TrimSpace(bundleID))
}

// ResolveTrustedHumanEvalOperatorStateDir resolves the trusted external operator state root
// EXCLUSIVELY from trusted operator configuration (cfg.Defaults.HumanEvalOperatorStateDir if set,
// otherwise <config.DefaultConfigDir()>/human_eval_state). Untrusted intake flags or bundle-local
// paths never override this root.
func ResolveTrustedHumanEvalOperatorStateDir(cfg *config.Config) (string, error) {
	if cfg != nil {
		if raw := strings.TrimSpace(cfg.Defaults.HumanEvalOperatorStateDir); raw != "" {
			if strings.Contains(raw, "${") {
				return "", fmt.Errorf("trusted human_eval_operator_state_dir contains unresolved placeholder %q", raw)
			}
			if !filepath.IsAbs(raw) {
				return "", fmt.Errorf("trusted human_eval_operator_state_dir %q must be an absolute path", raw)
			}
			return filepath.Clean(raw), nil
		}
	}
	baseDir := strings.TrimSpace(config.DefaultConfigDir())
	if baseDir == "" || !filepath.IsAbs(baseDir) {
		ucd, err := os.UserConfigDir()
		if err != nil || strings.TrimSpace(ucd) == "" || !filepath.IsAbs(ucd) {
			return "", errors.New("unable to resolve absolute operator config directory for human_eval_state")
		}
		baseDir = filepath.Join(ucd, "crossverify")
	}
	return filepath.Clean(filepath.Join(baseDir, "human_eval_state")), nil
}

// ValidateOperatorStateDir verifies that trustedRoot is absolute, does not reside inside
// untrustedBundleDir, and that any caller-supplied candidateDir neither resides inside
// untrustedBundleDir nor diverges from trustedRoot.
func ValidateOperatorStateDir(trustedRoot, candidateDir, untrustedBundleDir string) (string, error) {
	trimmedTrusted := strings.TrimSpace(trustedRoot)
	if trimmedTrusted == "" || !filepath.IsAbs(trimmedTrusted) {
		return "", fmt.Errorf("trusted operator state root %q must be a non-empty absolute path", trustedRoot)
	}
	trustedCanon, err := canonicalizePathBestEffort(trimmedTrusted)
	if err != nil {
		return "", fmt.Errorf("canonicalize trusted operator state root %q: %w", trimmedTrusted, err)
	}

	var bundleCanon string
	if trimmedBundle := strings.TrimSpace(untrustedBundleDir); trimmedBundle != "" {
		bundleCanon, err = canonicalizePathBestEffort(trimmedBundle)
		if err != nil {
			return "", fmt.Errorf("canonicalize human eval bundle directory %q: %w", trimmedBundle, err)
		}
		if isPathWithinOrEqual(trustedCanon, bundleCanon) {
			return "", fmt.Errorf("trusted operator state directory %q cannot reside inside untrusted human eval bundle directory %q", trustedCanon, bundleCanon)
		}
	}

	if trimmedCand := strings.TrimSpace(candidateDir); trimmedCand != "" {
		candCanon, cerr := canonicalizePathBestEffort(trimmedCand)
		if cerr != nil {
			return "", fmt.Errorf("canonicalize candidate operator state directory %q: %w", trimmedCand, cerr)
		}
		if bundleCanon != "" && isPathWithinOrEqual(candCanon, bundleCanon) {
			return "", fmt.Errorf("untrusted operator state directory %q cannot reside inside human eval bundle directory %q", candCanon, bundleCanon)
		}
		if !sameCanonicalPath(candCanon, trustedCanon) {
			return "", fmt.Errorf("untrusted operator state directory %q does not match trusted operator state root %q (overriding trusted operator state root is forbidden)", candCanon, trustedCanon)
		}
	}
	return trustedCanon, nil
}

func resolveAndValidateOperatorStateDir(opts HumanEvalTrustOptions, untrustedBundleDir string) (string, error) {
	trustedRoot, err := ResolveTrustedHumanEvalOperatorStateDir(opts.Config)
	if err != nil {
		return "", err
	}
	return ValidateOperatorStateDir(trustedRoot, opts.CandidateOperatorStateDir, untrustedBundleDir)
}

func canonicalizePathBestEffort(p string) (string, error) {
	abs, err := filepath.Abs(filepath.Clean(p))
	if err != nil {
		return "", err
	}
	if resolved, rerr := filepath.EvalSymlinks(abs); rerr == nil {
		return filepath.Clean(resolved), nil
	}
	// Resolve deepest existing ancestor so symlinks (e.g. /var -> /private/var) normalize even
	// when the target leaf directory has not been created yet.
	cur := abs
	var tail []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		if resolved, rerr := filepath.EvalSymlinks(cur); rerr == nil {
			parts := append([]string{resolved}, tail...)
			return filepath.Clean(filepath.Join(parts...)), nil
		}
		tail = append([]string{filepath.Base(cur)}, tail...)
		cur = parent
	}
	return filepath.Clean(abs), nil
}

func sameCanonicalPath(a, b string) bool {
	ca := filepath.Clean(a)
	cb := filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

func isPathWithinOrEqual(child, parent string) bool {
	c := filepath.Clean(child)
	p := filepath.Clean(parent)
	if runtime.GOOS == "windows" {
		c = strings.ToLower(c)
		p = strings.ToLower(p)
	}
	rel, err := filepath.Rel(p, c)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func humanEvalExportManifestPath(trustedRoot, bundleID string) (string, error) {
	id := strings.TrimSpace(bundleID)
	if !isValidHumanEvalBundleID(id) {
		return "", fmt.Errorf("invalid human eval bundle_id %q", bundleID)
	}
	return filepath.Join(trustedRoot, "human_eval_manifests", id+".export.json"), nil
}

func humanEvalOperatorReceiptPath(trustedRoot, bundleID string) (string, error) {
	id := strings.TrimSpace(bundleID)
	if !isValidHumanEvalBundleID(id) {
		return "", fmt.Errorf("invalid human eval bundle_id %q", bundleID)
	}
	return filepath.Join(trustedRoot, "human_eval_receipts", id+".receipt.json"), nil
}

func computeHumanEvalExportManifestSHA256(m HumanEvalExportManifest) (string, error) {
	clean := m
	clean.ManifestSHA256 = ""
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", err
	}
	return sha256HexBytes(raw), nil
}

func computeHumanEvalOperatorReceiptSHA256(r HumanEvalOperatorReceipt) (string, error) {
	clean := r
	clean.ReceiptSHA256 = ""
	raw, err := json.Marshal(clean)
	if err != nil {
		return "", err
	}
	return sha256HexBytes(raw), nil
}

func readRegularFileNoSymlink(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("symlink file %q is not permitted for human evaluation state", path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("path %q is not a regular file", path)
	}
	return os.ReadFile(path)
}

// WriteHumanEvalOperatorAttestation verifies the exported bundle against the default trusted
// export manifest, hashes every submission JSON in <evalDir>/submissions/, and writes both
// bundle-local <evalDir>/attestation.json and the trusted external operator attestation receipt.
func WriteHumanEvalOperatorAttestation(evalDir, attestedBy string, enrolledEvaluators []string, notes string) (*HumanEvalOperatorAttestation, string, error) {
	att, attPath, _, _, err := AttestHumanEvalSubmissions(evalDir, attestedBy, enrolledEvaluators, notes, HumanEvalTrustOptions{})
	return att, attPath, err
}

// AttestHumanEvalSubmissions verifies the entire exported bundle (all packets, sealed arm map,
// and authoritative export-time manifest in the trusted operator state root), hashes all
// submission files, and writes BOTH bundle-local attestation.json (backward compatibility) AND
// the trusted external HumanEvalOperatorReceipt under <trusted-root>/human_eval_receipts/.
func AttestHumanEvalSubmissions(
	evalDir, attestedBy string,
	enrolledEvaluators []string,
	notes string,
	opts HumanEvalTrustOptions,
) (*HumanEvalOperatorAttestation, string, *HumanEvalOperatorReceipt, string, error) {
	trimmedDir := strings.TrimSpace(evalDir)
	if trimmedDir == "" {
		return nil, "", nil, "", errors.New("human eval directory is required for operator attestation")
	}
	info, err := os.Stat(trimmedDir)
	if err != nil || !info.IsDir() {
		return nil, "", nil, "", fmt.Errorf("human eval directory %q does not exist or is not a directory", trimmedDir)
	}
	trimmedBy := strings.TrimSpace(attestedBy)
	if trimmedBy == "" {
		return nil, "", nil, "", errors.New("attested_by operator identifier is required")
	}
	trustedRoot, err := resolveAndValidateOperatorStateDir(opts, trimmedDir)
	if err != nil {
		return nil, "", nil, "", err
	}

	// Verify ALL exported packets, sealed map bijection/commitments, and 1-to-1 match against
	// the authoritative export-time manifest before attesting submissions.
	_, _, _, manifest, err := verifyExportedBundleAgainstManifest(trimmedDir, trustedRoot)
	if err != nil {
		return nil, "", nil, "", fmt.Errorf("human eval bundle verification failed prior to attestation: %w", err)
	}

	subFiles, err := collectHumanSubmissionFiles(filepath.Join(trimmedDir, "submissions"))
	if err != nil {
		return nil, "", nil, "", err
	}
	if len(subFiles) == 0 {
		return nil, "", nil, "", fmt.Errorf("no submission JSON files found in %s to attest", filepath.Join(trimmedDir, "submissions"))
	}

	hashes := make(map[string]string, len(subFiles))
	digests := make([]HumanEvalSubmissionDigestRecord, 0, len(subFiles))
	for _, p := range subFiles {
		raw, rerr := readRegularFileNoSymlink(p)
		if rerr != nil {
			return nil, "", nil, "", fmt.Errorf("read submission %s for attestation: %w", p, rerr)
		}
		if !json.Valid(raw) {
			return nil, "", nil, "", fmt.Errorf("submission %s is not valid JSON", p)
		}
		base := filepath.Base(p)
		digest := sha256HexBytes(raw)
		hashes[base] = digest
		digests = append(digests, HumanEvalSubmissionDigestRecord{
			File:   base,
			SHA256: digest,
		})
	}
	sort.Slice(digests, func(i, j int) bool {
		return digests[i].File < digests[j].File
	})

	var normEnrolled []string
	if len(enrolledEvaluators) > 0 {
		seen := make(map[string]bool, len(enrolledEvaluators))
		for _, id := range enrolledEvaluators {
			trimmed := strings.TrimSpace(id)
			if trimmed == "" {
				return nil, "", nil, "", errors.New("enrolled_evaluators must not contain empty identifiers")
			}
			if !seen[trimmed] {
				seen[trimmed] = true
				normEnrolled = append(normEnrolled, trimmed)
			}
		}
		sort.Strings(normEnrolled)
	}

	attestedAt := time.Now().UTC().Format(time.RFC3339)
	trimmedNotes := strings.TrimSpace(notes)

	receipt := HumanEvalOperatorReceipt{
		SchemaVersion:      HumanEvalOperatorReceiptSchemaVersion,
		BundleID:           manifest.BundleID,
		ManifestSHA256:     manifest.ManifestSHA256,
		SealedMapSHA256:    manifest.SealedMapSHA256,
		PacketCount:        manifest.PacketCount,
		Packets:            slices.Clone(manifest.Packets),
		SubmissionDigests:  digests,
		EnrolledEvaluators: slices.Clone(normEnrolled),
		Operator:           trimmedBy,
		AttestedAt:         attestedAt,
		Notes:              trimmedNotes,
	}
	receiptSHA, err := computeHumanEvalOperatorReceiptSHA256(receipt)
	if err != nil {
		return nil, "", nil, "", fmt.Errorf("hash operator receipt: %w", err)
	}
	receipt.ReceiptSHA256 = receiptSHA

	receiptPath, err := humanEvalOperatorReceiptPath(trustedRoot, manifest.BundleID)
	if err != nil {
		return nil, "", nil, "", err
	}
	if err := os.MkdirAll(filepath.Dir(receiptPath), 0o700); err != nil {
		return nil, "", nil, "", fmt.Errorf("create trusted operator receipt directory: %w", err)
	}
	rawReceipt, err := json.MarshalIndent(receipt, "", "  ")
	if err != nil {
		return nil, "", nil, "", fmt.Errorf("marshal operator receipt: %w", err)
	}
	if err := os.WriteFile(receiptPath, append(rawReceipt, '\n'), 0o600); err != nil {
		return nil, "", nil, "", fmt.Errorf("write trusted operator receipt %s: %w", receiptPath, err)
	}

	att := HumanEvalOperatorAttestation{
		SchemaVersion:         HumanEvalAttestationSchemaVersion,
		BundleID:              manifest.BundleID,
		ManifestSHA256:        manifest.ManifestSHA256,
		ReceiptSHA256:         receipt.ReceiptSHA256,
		AttestedBy:            trimmedBy,
		AttestedAt:            attestedAt,
		SubmissionFilesSHA256: hashes,
		EnrolledEvaluators:    normEnrolled,
		Notes:                 trimmedNotes,
	}
	attPath := filepath.Join(trimmedDir, "attestation.json")
	rawAtt, err := json.MarshalIndent(att, "", "  ")
	if err != nil {
		return nil, "", nil, "", fmt.Errorf("marshal attestation.json: %w", err)
	}
	if err := os.WriteFile(attPath, append(rawAtt, '\n'), 0o600); err != nil {
		return nil, "", nil, "", fmt.Errorf("write %s: %w", attPath, err)
	}
	return &att, attPath, &receipt, receiptPath, nil
}

func verifyExportedBundleAgainstManifest(evalDir, trustedRoot string) (
	map[string]HumanEvalPacket,
	HumanEvalKeyMap,
	[]byte,
	HumanEvalExportManifest,
	error,
) {
	packetsByID, packetRecords, err := loadHumanEvalPacketsStrict(filepath.Join(evalDir, "packets"))
	if err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, err
	}

	keyMapPath := filepath.Join(evalDir, "sealed", "arm_key_map.json")
	rawMap, err := readRegularFileNoSymlink(keyMapPath)
	if err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("human eval requires sealed/arm_key_map.json (%s): %w", keyMapPath, err)
	}
	var keyMap HumanEvalKeyMap
	if err := json.Unmarshal(rawMap, &keyMap); err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("parse sealed/arm_key_map.json: %w", err)
	}
	if keyMap.SchemaVersion != HumanEvalPacketSchemaVersion {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("unsupported sealed arm_key_map schema_version %q", keyMap.SchemaVersion)
	}

	// Verify bijection and cryptographic arm-map commitment for EVERY packet on disk (including unrated ones).
	for _, rec := range packetRecords {
		if berr := verifySealedArmMapBinding(packetsByID[rec.PacketID], keyMap); berr != nil {
			return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, berr
		}
	}
	if len(keyMap.Packets) != len(packetsByID) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("sealed/arm_key_map.json packet count (%d) does not match exported packets/ count (%d)",
			len(keyMap.Packets), len(packetsByID))
	}
	for pid := range keyMap.Packets {
		if _, ok := packetsByID[pid]; !ok {
			return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("sealed/arm_key_map.json references missing packet %q", pid)
		}
	}
	if len(keyMap.CommitmentNonces) != len(packetsByID) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("sealed/arm_key_map.json commitment_nonces count (%d) does not match exported packets/ count (%d)",
			len(keyMap.CommitmentNonces), len(packetsByID))
	}
	for pid := range keyMap.CommitmentNonces {
		if _, ok := packetsByID[pid]; !ok {
			return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("sealed/arm_key_map.json commitment_nonces references missing packet %q", pid)
		}
	}

	bundleID := strings.TrimSpace(keyMap.BundleID)
	if !isValidHumanEvalBundleID(bundleID) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("sealed/arm_key_map.json missing or invalid bundle_id %q (re-export using trusted operator manifest)", keyMap.BundleID)
	}

	manifestPath, err := humanEvalExportManifestPath(trustedRoot, bundleID)
	if err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, err
	}
	rawManifest, err := readRegularFileNoSymlink(manifestPath)
	if err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("missing trusted export manifest for bundle %q (%s): %w", bundleID, manifestPath, err)
	}
	var manifest HumanEvalExportManifest
	if err := json.Unmarshal(rawManifest, &manifest); err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("parse trusted export manifest %s: %w", manifestPath, err)
	}
	if manifest.SchemaVersion != HumanEvalExportManifestSchemaVersion {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("unsupported trusted export manifest schema_version %q (want %q)", manifest.SchemaVersion, HumanEvalExportManifestSchemaVersion)
	}
	if strings.TrimSpace(manifest.BundleID) != bundleID {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("trusted export manifest bundle_id %q does not match sealed arm map bundle_id %q", manifest.BundleID, bundleID)
	}
	recomputedManifestSHA, err := computeHumanEvalExportManifestSHA256(manifest)
	if err != nil {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("hash trusted export manifest: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(manifest.ManifestSHA256), recomputedManifestSHA) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("trusted export manifest %s failed manifest_sha256 integrity verification", manifestPath)
	}
	if manifest.PacketCount != len(manifest.Packets) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("trusted export manifest packet_count (%d) does not match packets length (%d)", manifest.PacketCount, len(manifest.Packets))
	}
	if manifest.PacketCount != len(packetRecords) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("exported packet count (%d) does not match trusted export manifest packet_count (%d)", len(packetRecords), manifest.PacketCount)
	}
	for i, wantRec := range manifest.Packets {
		gotRec := packetRecords[i]
		if gotRec.PacketID != wantRec.PacketID || gotRec.CaseID != wantRec.CaseID || !strings.EqualFold(gotRec.PacketSHA256, wantRec.PacketSHA256) {
			return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("exported packet %q does not match trusted export manifest record %+v (got %+v)", gotRec.PacketID, wantRec, gotRec)
		}
	}
	gotMapSHA := sha256HexBytes(rawMap)
	if !strings.EqualFold(strings.TrimSpace(manifest.SealedMapSHA256), gotMapSHA) {
		return nil, HumanEvalKeyMap{}, nil, HumanEvalExportManifest{}, fmt.Errorf("sealed/arm_key_map.json SHA-256 (%s) does not match trusted export manifest sealed_map_sha256 (%s)", gotMapSHA, strings.TrimSpace(manifest.SealedMapSHA256))
	}

	return packetsByID, keyMap, rawMap, manifest, nil
}

func loadAndValidateExternalOperatorReceipt(
	trustedRoot string,
	manifest HumanEvalExportManifest,
	att HumanEvalOperatorAttestation,
	subFiles []string,
	rawByBase map[string][]byte,
) (HumanEvalOperatorReceipt, error) {
	receiptPath, err := humanEvalOperatorReceiptPath(trustedRoot, manifest.BundleID)
	if err != nil {
		return HumanEvalOperatorReceipt{}, err
	}
	rawReceipt, err := readRegularFileNoSymlink(receiptPath)
	if err != nil {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("missing trusted external operator attestation receipt for bundle %q (%s): %w", manifest.BundleID, receiptPath, err)
	}
	var receipt HumanEvalOperatorReceipt
	if err := json.Unmarshal(rawReceipt, &receipt); err != nil {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("parse trusted external operator receipt %s: %w", receiptPath, err)
	}
	if receipt.SchemaVersion != HumanEvalOperatorReceiptSchemaVersion {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("unsupported external operator receipt schema_version %q (want %q)", receipt.SchemaVersion, HumanEvalOperatorReceiptSchemaVersion)
	}
	recomputedSHA, err := computeHumanEvalOperatorReceiptSHA256(receipt)
	if err != nil {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("hash external operator receipt: %w", err)
	}
	if !strings.EqualFold(strings.TrimSpace(receipt.ReceiptSHA256), recomputedSHA) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("trusted external operator receipt %s failed receipt_sha256 integrity verification", receiptPath)
	}
	if strings.TrimSpace(receipt.BundleID) != manifest.BundleID {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt bundle_id %q does not match manifest bundle_id %q", receipt.BundleID, manifest.BundleID)
	}
	if !strings.EqualFold(strings.TrimSpace(receipt.ManifestSHA256), manifest.ManifestSHA256) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt manifest_sha256 mismatch")
	}
	if !strings.EqualFold(strings.TrimSpace(receipt.SealedMapSHA256), manifest.SealedMapSHA256) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt sealed_map_sha256 mismatch")
	}
	if receipt.PacketCount != manifest.PacketCount || len(receipt.Packets) != len(manifest.Packets) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt packet count (%d) does not match export manifest (%d)", receipt.PacketCount, manifest.PacketCount)
	}
	for i, wantRec := range manifest.Packets {
		gotRec := receipt.Packets[i]
		if gotRec.PacketID != wantRec.PacketID || gotRec.CaseID != wantRec.CaseID || !strings.EqualFold(gotRec.PacketSHA256, wantRec.PacketSHA256) {
			return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt packet entry %d mismatch against export manifest", i)
		}
	}
	if strings.TrimSpace(receipt.Operator) == "" {
		return HumanEvalOperatorReceipt{}, errors.New("external operator receipt requires non-empty operator")
	}
	if _, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(receipt.AttestedAt)); err != nil {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt invalid attested_at %q: %w", receipt.AttestedAt, err)
	}
	if strings.TrimSpace(receipt.Operator) != strings.TrimSpace(att.AttestedBy) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt operator %q does not match bundle attestation.json attested_by %q", receipt.Operator, att.AttestedBy)
	}
	if strings.TrimSpace(receipt.AttestedAt) != strings.TrimSpace(att.AttestedAt) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt attested_at %q does not match bundle attestation.json attested_at %q", receipt.AttestedAt, att.AttestedAt)
	}
	if strings.TrimSpace(att.BundleID) != "" && strings.TrimSpace(att.BundleID) != receipt.BundleID {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("bundle attestation.json bundle_id %q does not match external operator receipt %q", att.BundleID, receipt.BundleID)
	}
	if strings.TrimSpace(att.ManifestSHA256) != "" && !strings.EqualFold(strings.TrimSpace(att.ManifestSHA256), receipt.ManifestSHA256) {
		return HumanEvalOperatorReceipt{}, errors.New("bundle attestation.json manifest_sha256 does not match external operator receipt")
	}
	if strings.TrimSpace(att.ReceiptSHA256) != "" && !strings.EqualFold(strings.TrimSpace(att.ReceiptSHA256), receipt.ReceiptSHA256) {
		return HumanEvalOperatorReceipt{}, errors.New("bundle attestation.json receipt_sha256 does not match external operator receipt")
	}

	// Verify exact 1-to-1 sorted submission file SHA-256 digests against the external receipt.
	expectedDigests := make([]HumanEvalSubmissionDigestRecord, 0, len(subFiles))
	for _, subPath := range subFiles {
		base := filepath.Base(subPath)
		expectedDigests = append(expectedDigests, HumanEvalSubmissionDigestRecord{
			File:   base,
			SHA256: sha256HexBytes(rawByBase[base]),
		})
	}
	sort.Slice(expectedDigests, func(i, j int) bool {
		return expectedDigests[i].File < expectedDigests[j].File
	})
	if len(receipt.SubmissionDigests) != len(expectedDigests) {
		return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt submission_digests count (%d) does not match submissions/ count (%d)",
			len(receipt.SubmissionDigests), len(expectedDigests))
	}
	for i, wantSub := range expectedDigests {
		gotSub := receipt.SubmissionDigests[i]
		if gotSub.File != wantSub.File || !strings.EqualFold(strings.TrimSpace(gotSub.SHA256), wantSub.SHA256) {
			return HumanEvalOperatorReceipt{}, fmt.Errorf("external operator receipt SHA-256 mismatch for submission file %q", wantSub.File)
		}
	}

	// Verify enrolled roster matches between external receipt and bundle attestation.json.
	attRoster := normalizeSortedRoster(att.EnrolledEvaluators)
	recRoster := normalizeSortedRoster(receipt.EnrolledEvaluators)
	if !slices.Equal(attRoster, recRoster) {
		return HumanEvalOperatorReceipt{}, errors.New("external operator receipt enrolled_evaluators does not match bundle attestation.json")
	}

	return receipt, nil
}

func normalizeSortedRoster(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if t := strings.TrimSpace(s); t != "" {
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return out
}

func loadAndValidateOperatorAttestation(
	evalDir string,
	subFiles []string,
	rawByBase map[string][]byte,
) (HumanEvalOperatorAttestation, map[string]bool, error) {
	attPath := filepath.Join(evalDir, "attestation.json")
	rawAtt, err := readRegularFileNoSymlink(attPath)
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
	if sub.CheckedRequirementsTotal < 0 {
		return fmt.Errorf("checked_requirements_total must be >= 0 (got %d)", sub.CheckedRequirementsTotal)
	}
	if sub.MissedRequirementsCount < 0 {
		return fmt.Errorf("missed_requirements_count must be >= 0 (got %d)", sub.MissedRequirementsCount)
	}
	if sub.MissedRequirementsCount > 0 && sub.CheckedRequirementsTotal == 0 {
		return fmt.Errorf("missed_requirements_count (%d) requires checked_requirements_total > 0", sub.MissedRequirementsCount)
	}
	if sub.MissedRequirementsCount > sub.CheckedRequirementsTotal {
		return fmt.Errorf("missed_requirements_count (%d) cannot exceed checked_requirements_total (%d)", sub.MissedRequirementsCount, sub.CheckedRequirementsTotal)
	}
	if sub.ArchitectureInsightScore < 0 || sub.ArchitectureInsightScore > 5 {
		return fmt.Errorf("invalid architecture_insight_score %d (must be 0 or 1..5)", sub.ArchitectureInsightScore)
	}
	if sub.FunctionalValueScore < 0 || sub.FunctionalValueScore > 5 {
		return fmt.Errorf("invalid functional_value_score %d (must be 0 or 1..5)", sub.FunctionalValueScore)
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
	if sub.ArchitectureInsightScore > 0 {
		numericLikertCount++
	}
	if sub.FunctionalValueScore > 0 {
		numericLikertCount++
	}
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

func loadHumanEvalPacketsStrict(packetsDir string) (map[string]HumanEvalPacket, []HumanEvalExportPacketRecord, error) {
	entries, err := os.ReadDir(packetsDir)
	if err != nil {
		return nil, nil, fmt.Errorf("human eval requires packets directory %s: %w", packetsDir, err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(filepath.Ext(e.Name()), ".json") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)

	packets := make(map[string]HumanEvalPacket, len(names))
	packetFiles := make(map[string]string, len(names))
	records := make([]HumanEvalExportPacketRecord, 0, len(names))
	for _, name := range names {
		pPath := filepath.Join(packetsDir, name)
		raw, rerr := readRegularFileNoSymlink(pPath)
		if rerr != nil {
			return nil, nil, fmt.Errorf("read packet %s: %w", pPath, rerr)
		}
		var pkt HumanEvalPacket
		if jerr := json.Unmarshal(raw, &pkt); jerr != nil {
			return nil, nil, fmt.Errorf("parse packet %s: %w", pPath, jerr)
		}
		if pkt.SchemaVersion != HumanEvalPacketSchemaVersion {
			return nil, nil, fmt.Errorf("packet %s has unsupported schema_version %q (want %q)", pPath, pkt.SchemaVersion, HumanEvalPacketSchemaVersion)
		}
		pid := strings.TrimSpace(pkt.PacketID)
		if pid == "" {
			return nil, nil, fmt.Errorf("packet %s missing packet_id", pPath)
		}
		if prevFile, dup := packetFiles[pid]; dup {
			return nil, nil, fmt.Errorf("duplicate packet_id %q found across %s and %s", pid, prevFile, name)
		}
		if strings.TrimSpace(pkt.ProjectID) == "" {
			return nil, nil, fmt.Errorf("packet %s (%s) missing project_id", pPath, pid)
		}
		recomputedSHA, herr := computeHumanPacketSHA256(pkt)
		if herr != nil {
			return nil, nil, fmt.Errorf("recompute packet hash for %s: %w", pid, herr)
		}
		if !strings.EqualFold(strings.TrimSpace(pkt.PacketSHA256), recomputedSHA) {
			return nil, nil, fmt.Errorf("packet %s (%s) on disk failed SHA-256 integrity verification (tampered packet)", pid, name)
		}
		packetFiles[pid] = name
		packets[pid] = pkt
		records = append(records, HumanEvalExportPacketRecord{
			PacketID:     pid,
			CaseID:       pkt.ProjectID,
			PacketSHA256: recomputedSHA,
		})
	}
	if len(packets) == 0 {
		return nil, nil, fmt.Errorf("no blind packets found in %s", packetsDir)
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].PacketID < records[j].PacketID
	})
	return packets, records, nil
}

func sha256HexBytes(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}
