package session

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/types"
)

const LegacyPolicyVersion = "v1-legacy"

// MigrateSessionRaw decodes a persisted session JSON blob, validates schema_version,
// defaults empty AuditType to code_delivery, and synthesizes in-memory PassBinding /
// HumanApproval.Binding for legacy (schema_version <= LegacyBindingMaxSchemaVersion) records
// without altering their on-disk SchemaVersion. Native sessions
// (schema_version >= NativeBindingMinSchemaVersion, currently 2) preserve native bindings
// and additive v2 receipt maps verbatim.
func MigrateSessionRaw(raw []byte) (sess *persistence.Session, migrated bool, err error) {
	var s persistence.Session
	if err := json.Unmarshal(raw, &s); err != nil {
		return nil, false, err
	}
	if s.SchemaVersion < 0 || s.SchemaVersion > persistence.CurrentSessionSchemaVersion {
		return nil, false, fmt.Errorf("unsupported session schema_version %d (current=%d)", s.SchemaVersion, persistence.CurrentSessionSchemaVersion)
	}
	if s.AuditType == "" {
		s.AuditType = types.AuditCodeDelivery
	}
	if s.Reviewers == nil {
		s.Reviewers = map[string]*persistence.ReviewerState{}
	}

	if s.SchemaVersion >= persistence.NativeBindingMinSchemaVersion {
		s.MigratedFromLegacy = false
		return &s, false, nil
	}
	if s.SchemaVersion > persistence.LegacyBindingMaxSchemaVersion {
		return nil, false, fmt.Errorf("unsupported session schema_version %d (legacy_max=%d, native_min=%d)",
			s.SchemaVersion, persistence.LegacyBindingMaxSchemaVersion, persistence.NativeBindingMinSchemaVersion)
	}

	// Legacy schema_version <= LegacyBindingMaxSchemaVersion (0 or 1): preserve original
	// decoded SchemaVersion, mark transient MigratedFromLegacy = true, and synthesize
	// bindings only from unambiguous, complete legacy snapshots.
	s.MigratedFromLegacy = true
	s.PassBinding = nil
	if s.HumanApproval != nil {
		s.HumanApproval.Binding = nil
	}

	completeSnapshot := !s.VerifiedGitUnavailable &&
		((s.VerifiedFileHashesTracked && s.VerifiedDeletedFilesTracked) || s.VerifiedTreeSHA != "")
	hasTTYApproval := s.HumanApproval != nil &&
		s.HumanApproval.ApprovedByTTY &&
		!s.HumanApproval.ApprovedAt.IsZero()

	if completeSnapshot {
		lastPass, passStatus := latestPassHistory(s.History)
		switch {
		case s.LatestVerdict == types.VerdictPass && hasTTYApproval:
			// Legacy v1.1 shares a single Verified* snapshot between PASS and HumanApproval;
			// only attribute to PassBinding when History unambiguously proves PASS happened after approval.
			// HumanApproval.Binding migration strictly requires LatestVerdict != VerdictPass.
			if passStatus == passHistoryResolved && lastPass.CompletedAt.After(s.HumanApproval.ApprovedAt) {
				s.PassBinding = synthesizeLegacyBinding(&s, lastPass.CompletedAt)
			}
		case s.LatestVerdict == types.VerdictPass:
			switch passStatus {
			case passHistoryResolved:
				s.PassBinding = synthesizeLegacyBinding(&s, lastPass.CompletedAt)
			case passHistoryAbsent:
				// Legacy compatibility fallback when no VerdictPass entries exist in History.
				s.PassBinding = synthesizeLegacyBinding(&s, s.UpdatedAt)
			case passHistoryAmbiguous:
				// Withhold PassBinding so mixed expired + undated PASS history cannot revive
				// an expired authorization via a fresh s.UpdatedAt.
			}
		case hasTTYApproval && !hasPassAfter(s.History, s.HumanApproval.ApprovedAt):
			s.HumanApproval.Binding = synthesizeLegacyBinding(&s, s.HumanApproval.ApprovedAt)
		}
	}

	return &s, true, nil
}

func synthesizeLegacyBinding(s *persistence.Session, boundAt time.Time) *types.PassBinding {
	return &types.PassBinding{
		PolicyVersion:       LegacyPolicyVersion,
		HeadSHA:             s.VerifiedHeadSHA,
		TreeSHA:             s.VerifiedTreeSHA,
		FileHashes:          cloneStringMap(s.VerifiedFileHashes),
		StagedFileHashes:    cloneStringMap(s.VerifiedStagedFileHashes),
		DeletedFiles:        cloneStringSlice(s.VerifiedDeletedFiles),
		DeletedFilesTracked: s.VerifiedDeletedFilesTracked,
		FileHashesTracked:   s.VerifiedFileHashesTracked,
		GitUnavailable:      false,
		BoundAt:             boundAt,
	}
}

type passHistoryStatus uint8

const (
	passHistoryAbsent passHistoryStatus = iota
	passHistoryResolved
	passHistoryAmbiguous
)

func latestPassHistory(history []persistence.RoundHistoryEntry) (persistence.RoundHistoryEntry, passHistoryStatus) {
	var latest persistence.RoundHistoryEntry
	status := passHistoryAbsent
	for _, entry := range history {
		if entry.Verdict != types.VerdictPass {
			continue
		}
		if entry.CompletedAt.IsZero() {
			return persistence.RoundHistoryEntry{}, passHistoryAmbiguous
		}
		if status == passHistoryAbsent || entry.CompletedAt.After(latest.CompletedAt) {
			latest = entry
			status = passHistoryResolved
		}
	}
	return latest, status
}

func hasPassAfter(history []persistence.RoundHistoryEntry, after time.Time) bool {
	for _, entry := range history {
		if entry.Verdict != types.VerdictPass {
			continue
		}
		if entry.CompletedAt.IsZero() || entry.CompletedAt.After(after) {
			return true
		}
	}
	return false
}

// BuildPassBinding constructs an immutable PassBinding snapshot from gc without mutating gc.
func BuildPassBinding(gc *types.TrustedGitContext, policyVersion, evidenceDigest string, boundAt time.Time) *types.PassBinding {
	if gc == nil || !gc.Available {
		return &types.PassBinding{
			PolicyVersion:  policyVersion,
			EvidenceDigest: evidenceDigest,
			GitUnavailable: true,
			BoundAt:        boundAt,
		}
	}

	delCopy := append([]string{}, gc.DeletedFiles...)
	slices.Sort(delCopy)

	treeSHA := ""
	if len(gc.FileHashes) == 0 && len(delCopy) == 0 {
		treeSHA = gc.HeadTreeSHA
	}

	fileHashes := make(map[string]string, len(gc.FileHashes))
	for k, v := range gc.FileHashes {
		fileHashes[k] = v
	}

	var stagedHashes map[string]string
	if len(gc.StagedFileHashes) > 0 {
		stagedHashes = make(map[string]string, len(gc.StagedFileHashes))
		for k, v := range gc.StagedFileHashes {
			stagedHashes[k] = v
		}
	}

	return &types.PassBinding{
		PolicyVersion:       policyVersion,
		EvidenceDigest:      evidenceDigest,
		HeadSHA:             gc.HeadFullSHA,
		TreeSHA:             treeSHA,
		FileHashes:          fileHashes,
		StagedFileHashes:    stagedHashes,
		DeletedFiles:        delCopy,
		DeletedFilesTracked: true,
		FileHashesTracked:   true,
		GitUnavailable:      false,
		BoundAt:             boundAt,
	}
}

// BindPassSnapshot promotes sess to CurrentSessionSchemaVersion, sets PassBinding,
// and dual-writes legacy Verified* fields for intermediate compatibility.
func BindPassSnapshot(sess *persistence.Session, gc *types.TrustedGitContext, policyVersion, evidenceDigest string, boundAt time.Time) {
	if sess == nil {
		return
	}
	binding := BuildPassBinding(gc, policyVersion, evidenceDigest, boundAt)
	sess.SchemaVersion = persistence.CurrentSessionSchemaVersion
	sess.MigratedFromLegacy = false
	sess.PassBinding = binding
	applySnapshotToLegacyFields(sess, binding)
}

type kvPair struct {
	K string `json:"k"`
	V string `json:"v"`
}

type humanApprovalDigestPayload struct {
	AuditID             string   `json:"audit_id"`
	Round               int      `json:"round"`
	OriginalVerdict     string   `json:"original_verdict"`
	Reason              string   `json:"reason"`
	AcknowledgedIDs     []string `json:"acknowledged_ids,omitempty"`
	PolicyVersion       string   `json:"policy_version,omitempty"`
	HeadSHA             string   `json:"head_sha,omitempty"`
	TreeSHA             string   `json:"tree_sha,omitempty"`
	FileHashes          []kvPair `json:"file_hashes,omitempty"`
	StagedFileHashes    []kvPair `json:"staged_file_hashes,omitempty"`
	DeletedFiles        []string `json:"deleted_files,omitempty"`
	FileHashesTracked   bool     `json:"file_hashes_tracked,omitempty"`
	DeletedFilesTracked bool     `json:"deleted_files_tracked,omitempty"`
	GitUnavailable      bool     `json:"git_unavailable,omitempty"`
}

// ComputeHumanApprovalDigest returns a deterministic canonical SHA-256 hex digest
// binding approval metadata to the reviewed workspace snapshot without mutating inputs.
func ComputeHumanApprovalDigest(auditID string, round int, origVerdict types.Verdict, reason string, ackIDs []string, binding *types.PassBinding) string {
	var sortedAck []string
	if len(ackIDs) > 0 {
		sortedAck = append([]string(nil), ackIDs...)
		slices.Sort(sortedAck)
	}

	payload := humanApprovalDigestPayload{
		AuditID:         auditID,
		Round:           round,
		OriginalVerdict: string(origVerdict),
		Reason:          reason,
		AcknowledgedIDs: sortedAck,
	}
	if binding != nil {
		payload.PolicyVersion = binding.PolicyVersion
		payload.HeadSHA = binding.HeadSHA
		payload.TreeSHA = binding.TreeSHA
		payload.FileHashes = sortedMapPairs(binding.FileHashes)
		payload.StagedFileHashes = sortedMapPairs(binding.StagedFileHashes)
		if len(binding.DeletedFiles) > 0 {
			del := append([]string(nil), binding.DeletedFiles...)
			slices.Sort(del)
			payload.DeletedFiles = del
		}
		payload.FileHashesTracked = binding.FileHashesTracked
		payload.DeletedFilesTracked = binding.DeletedFilesTracked
		payload.GitUnavailable = binding.GitUnavailable
	}

	encoded, _ := json.Marshal(payload)
	sum := sha256.Sum256(encoded)
	return hex.EncodeToString(sum[:])
}

// BindHumanApproval promotes sess to CurrentSessionSchemaVersion, attaches a bound
// HumanApproval (keeping sess.PassBinding separate), and dual-writes legacy Verified* fields.
func BindHumanApproval(sess *persistence.Session, gc *types.TrustedGitContext, policyVersion, reason string, ackIDs []string, boundAt time.Time) {
	if sess == nil {
		return
	}
	binding := BuildPassBinding(gc, policyVersion, "", boundAt)
	binding.EvidenceDigest = ComputeHumanApprovalDigest(sess.AuditID, sess.TotalRounds, sess.LatestVerdict, reason, ackIDs, binding)

	var ackCopy []string
	if len(ackIDs) > 0 {
		ackCopy = append([]string(nil), ackIDs...)
	}

	sess.SchemaVersion = persistence.CurrentSessionSchemaVersion
	sess.MigratedFromLegacy = false
	sess.HumanApproval = &persistence.HumanApproval{
		ApprovedAt:      boundAt,
		Reason:          reason,
		AcknowledgedIDs: ackCopy,
		ApprovedByTTY:   true,
		OriginalVerdict: sess.LatestVerdict,
		Binding:         binding,
	}
	applySnapshotToLegacyFields(sess, binding)
}

func applySnapshotToLegacyFields(sess *persistence.Session, b *types.PassBinding) {
	sess.VerifiedDeletedFiles = nil
	sess.VerifiedDeletedFilesTracked = false
	sess.VerifiedHeadSHA = ""
	sess.VerifiedTreeSHA = ""
	sess.VerifiedFileHashes = nil
	sess.VerifiedStagedFileHashes = nil
	sess.VerifiedFileHashesTracked = false
	sess.VerifiedGitUnavailable = false

	if b == nil || b.GitUnavailable {
		sess.VerifiedGitUnavailable = true
		return
	}

	if b.DeletedFiles != nil {
		sess.VerifiedDeletedFiles = append([]string{}, b.DeletedFiles...)
	}
	sess.VerifiedDeletedFilesTracked = b.DeletedFilesTracked
	sess.VerifiedHeadSHA = b.HeadSHA
	sess.VerifiedTreeSHA = b.TreeSHA
	if b.FileHashes != nil {
		sess.VerifiedFileHashes = cloneStringMap(b.FileHashes)
	}
	if len(b.StagedFileHashes) > 0 {
		sess.VerifiedStagedFileHashes = cloneStringMap(b.StagedFileHashes)
	}
	sess.VerifiedFileHashesTracked = b.FileHashesTracked
}

func sortedMapPairs(m map[string]string) []kvPair {
	if len(m) == 0 {
		return nil
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]kvPair, len(keys))
	for i, k := range keys {
		out[i] = kvPair{K: k, V: m[k]}
	}
	return out
}

func cloneStringMap(src map[string]string) map[string]string {
	if src == nil {
		return nil
	}
	dst := make(map[string]string, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneStringSlice(src []string) []string {
	if src == nil {
		return nil
	}
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}
