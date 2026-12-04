package collab

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// VerifyRequest configures server-side read-only and trusted-command verification
// for canonical findings (F-005).
type VerifyRequest struct {
	Sandbox         *sandbox.Sandbox
	SnapshotSHA     string
	FindingIDs      []string
	Enrichments     map[string]types.FindingEnrichment
	TrustedCommands map[string]types.VerifyCommand
	CommandIDs      []string
	CreatedBy       string
	Now             time.Time
}

// VerifyResult contains newly observed EvidenceReferences, updated FindingEnrichments,
// and non-fatal verification warnings.
type VerifyResult struct {
	NewEvidence        []types.EvidenceReference
	UpdatedEnrichments map[string]types.FindingEnrichment
	Warnings           []string
}

type fileCheckOutcome struct {
	evidence *types.EvidenceReference
	verified bool
	rejected bool
	reason   string
	path     string
}

func appendUniqueString(dst []string, items ...string) []string {
	for _, item := range items {
		if item == "" || slices.Contains(dst, item) {
			continue
		}
		dst = append(dst, item)
	}
	return dst
}

func verifyFindingFileSpan(
	ctx context.Context,
	sb *sandbox.Sandbox,
	canonicalID string,
	claimLocation string,
	snapshotSHA string,
	createdBy string,
	now time.Time,
) (fileCheckOutcome, string) {
	parsed := parseFindingLocation(claimLocation)
	if parsed.isInline {
		return fileCheckOutcome{}, ""
	}
	if !parsed.valid {
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           parsed.path,
			SnapshotSHA:    snapshotSHA,
			Summary:        fmt.Sprintf("invalid line span in location %q", claimLocation),
			ServerObserved: true,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence: ev,
			rejected: true,
			reason:   "cited workspace line span is invalid",
		}, ""
	}
	if sb == nil {
		return fileCheckOutcome{}, fmt.Sprintf("finding %s: sandbox is nil; cannot verify workspace path %q", canonicalID, parsed.path)
	}

	readArgs := map[string]any{"path": parsed.path}
	if parsed.startLine > 0 {
		readArgs["start_line"] = parsed.startLine
		if parsed.endLine > 0 {
			readArgs["end_line"] = parsed.endLine
		}
	}
	rawArgs, _ := json.Marshal(readArgs)
	out, evs, err := sb.ExecuteToolWithEvidence(ctx, "read_file", string(rawArgs))
	if err == nil && len(evs) > 0 {
		fe := evs[0]
		sha := fe.SourceContentSHA256
		if sha == "" {
			sha = fe.ContentSHA256
		}
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           fe.Path,
			StartLine:      fe.StartLine,
			EndLine:        fe.EndLine,
			ContentSHA256:  sha,
			SnapshotSHA:    snapshotSHA,
			Summary:        fmt.Sprintf("verified file span %s:%d-%d", fe.Path, fe.StartLine, fe.EndLine),
			ServerObserved: true,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence: ev,
			verified: true,
			path:     fe.Path,
		}, ""
	}

	if err == nil && len(evs) == 0 {
		reason := "cited workspace line span past EOF on snapshot"
		if trimmedOut := strings.TrimSpace(out); trimmedOut != "" {
			reason = trimmedOut
		}
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           parsed.path,
			StartLine:      parsed.startLine,
			EndLine:        parsed.endLine,
			SnapshotSHA:    snapshotSHA,
			Summary:        reason,
			ServerObserved: true,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence: ev,
			rejected: true,
			reason:   "cited workspace path or line span not found on snapshot",
		}, ""
	}

	errMsg := err.Error()
	if strings.Contains(errMsg, "appears to be binary") {
		if sha, herr := sb.HashWorkspaceFile(parsed.path); herr == nil {
			ev := &types.EvidenceReference{
				ID:             NewEvidenceID(),
				Kind:           types.EvidenceFileSpan,
				FindingIDs:     []string{canonicalID},
				Path:           parsed.path,
				ContentSHA256:  sha,
				SnapshotSHA:    snapshotSHA,
				Summary:        fmt.Sprintf("verified binary workspace file %s", parsed.path),
				ServerObserved: true,
				CreatedBy:      createdBy,
				CreatedAt:      now,
			}
			return fileCheckOutcome{
				evidence: ev,
				verified: true,
				path:     parsed.path,
			}, ""
		}
	}

	if strings.Contains(errMsg, "sensitive file denylist") {
		return fileCheckOutcome{}, fmt.Sprintf("finding %s: %s", canonicalID, errMsg)
	}

	if errors.Is(err, os.ErrNotExist) ||
		strings.Contains(errMsg, "escapes workspace root") ||
		strings.Contains(errMsg, "not a regular file") ||
		strings.Contains(errMsg, "is a directory") {
		reason := "cited workspace path not found on snapshot"
		if strings.Contains(errMsg, "escapes workspace root") {
			reason = "cited workspace path escapes workspace root"
		}
		ev := &types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceFileSpan,
			FindingIDs:     []string{canonicalID},
			Path:           parsed.path,
			StartLine:      parsed.startLine,
			EndLine:        parsed.endLine,
			SnapshotSHA:    snapshotSHA,
			Summary:        reason,
			ServerObserved: true,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence: ev,
			rejected: true,
			reason:   reason,
		}, ""
	}

	return fileCheckOutcome{}, fmt.Sprintf("finding %s: read_file %q failed: %v", canonicalID, parsed.path, err)
}

func runTrustedVerifyCommand(
	ctx context.Context,
	sb *sandbox.Sandbox,
	cmdID string,
	cmd types.VerifyCommand,
) (sandbox.VerifyExecResult, error) {
	if slices.Contains(sb.TrustedCommandIDs(), cmdID) {
		return sb.RunVerifyCommand(ctx, cmdID)
	}
	scopedSB, err := sandbox.New(sb.Root(), map[string]types.VerifyCommand{cmdID: cmd}, nil)
	if err != nil {
		return sandbox.VerifyExecResult{}, err
	}
	return scopedSB.RunVerifyCommand(ctx, cmdID)
}

// VerifyEvidenceRefs performs deterministic read-only workspace span inspection and
// trusted-command execution to ground finding claims in server-observed evidence (F-005).
func VerifyEvidenceRefs(ctx context.Context, req VerifyRequest) VerifyResult {
	if ctx == nil {
		ctx = context.Background()
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	createdBy := strings.TrimSpace(req.CreatedBy)
	if createdBy == "" {
		createdBy = "verifier"
	}

	res := VerifyResult{
		UpdatedEnrichments: make(map[string]types.FindingEnrichment, len(req.Enrichments)),
	}
	for k, v := range req.Enrichments {
		res.UpdatedEnrichments[k] = cloneEnrichment(v)
	}

	resolvedTargets := make([]string, 0, len(req.FindingIDs))
	seenTargets := make(map[string]bool, len(req.FindingIDs))
	for _, rawID := range req.FindingIDs {
		cid, err := ResolveFindingID(rawID, res.UpdatedEnrichments)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("finding %q skipped: %v", rawID, err))
			continue
		}
		if seenTargets[cid] {
			continue
		}
		seenTargets[cid] = true
		resolvedTargets = append(resolvedTargets, cid)
	}

	outcomes := make(map[string]fileCheckOutcome, len(resolvedTargets))
	nonRejectedTargets := make([]string, 0, len(resolvedTargets))
	for _, cid := range resolvedTargets {
		enr := res.UpdatedEnrichments[cid]
		outcome, warn := verifyFindingFileSpan(ctx, req.Sandbox, cid, enr.Lineage.ClaimLocation, req.SnapshotSHA, createdBy, now)
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		if outcome.evidence != nil {
			res.NewEvidence = append(res.NewEvidence, *outcome.evidence)
			enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, outcome.evidence.ID)
		}
		if outcome.path != "" && len(enr.AffectedFiles) == 0 {
			enr.AffectedFiles = []string{outcome.path}
		}
		res.UpdatedEnrichments[cid] = enr
		outcomes[cid] = outcome
		if !outcome.rejected {
			nonRejectedTargets = append(nonRejectedTargets, cid)
		}
	}

	anyCmdExecuted := false
	anyCmdErroredOrTimedOut := false
	var cmdEvidenceIDs []string
	seenCmds := map[string]bool{}
	for _, rawCmdID := range req.CommandIDs {
		cmdID := strings.TrimSpace(rawCmdID)
		if cmdID == "" || seenCmds[cmdID] {
			continue
		}
		seenCmds[cmdID] = true

		cmd, ok := req.TrustedCommands[cmdID]
		if !ok || len(cmd.Cmd) == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("command_id %q is untrusted or unknown; execution skipped", cmdID))
			continue
		}
		if req.Sandbox == nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("command_id %q skipped: sandbox is nil", cmdID))
			anyCmdErroredOrTimedOut = true
			continue
		}

		execRes, err := runTrustedVerifyCommand(ctx, req.Sandbox, cmdID, cmd)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("command_id %q failed: %v", cmdID, err))
			anyCmdErroredOrTimedOut = true
			continue
		}
		if execRes.Status == "unavailable" {
			res.Warnings = append(res.Warnings, fmt.Sprintf("command_id %q unavailable: %s", cmdID, execRes.Reason))
			anyCmdErroredOrTimedOut = true
			continue
		}

		exitCode := execRes.ExitCode
		cmdSlice := slices.Clone(execRes.Command)
		if len(cmdSlice) == 0 {
			cmdSlice = slices.Clone(cmd.Cmd)
		}
		summary := fmt.Sprintf("command %s executed (exit_code=%d)", cmdID, exitCode)
		if execRes.Status == "timeout" {
			anyCmdErroredOrTimedOut = true
			res.Warnings = append(res.Warnings, fmt.Sprintf("command_id %q timed out: %s", cmdID, execRes.Reason))
			if execRes.Reason != "" {
				summary = execRes.Reason
			}
		} else {
			anyCmdExecuted = true
		}

		ev := types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceVerifyCommand,
			FindingIDs:     slices.Clone(nonRejectedTargets),
			CommandID:      cmdID,
			Command:        cmdSlice,
			ExitCode:       &exitCode,
			OutputDigest:   types.SHA256Hex([]byte(execRes.Output)),
			SnapshotSHA:    req.SnapshotSHA,
			Summary:        summary,
			ServerObserved: true,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		res.NewEvidence = append(res.NewEvidence, ev)
		cmdEvidenceIDs = append(cmdEvidenceIDs, ev.ID)
	}

	for _, cid := range resolvedTargets {
		enr := res.UpdatedEnrichments[cid]
		outcome := outcomes[cid]

		switch {
		case outcome.rejected:
			enr.ValidationState = types.ValidationRejected
			enr.ValidationReason = outcome.reason
		case outcome.verified:
			enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, cmdEvidenceIDs...)
			if anyCmdErroredOrTimedOut {
				enr.ValidationState = types.ValidationPartiallyConfirmed
				enr.ValidationReason = "cited workspace span verified; verification command unavailable or timed out"
			} else {
				enr.ValidationState = types.ValidationConfirmed
				if anyCmdExecuted {
					enr.ValidationReason = "server-observed file span and verification command confirmed"
				} else {
					enr.ValidationReason = "server-observed file span confirmed"
				}
			}
		default:
			enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, cmdEvidenceIDs...)
			switch {
			case anyCmdExecuted && !anyCmdErroredOrTimedOut:
				enr.ValidationState = types.ValidationConfirmed
				enr.ValidationReason = "server-observed verification command confirmed"
			case len(cmdEvidenceIDs) > 0:
				enr.ValidationState = types.ValidationPartiallyConfirmed
				enr.ValidationReason = "verification command timed out without verified workspace file span"
			default:
				enr.ValidationState = types.ValidationUnknown
				enr.ValidationReason = "no server-observed workspace file span or verification command evidence"
			}
		}

		enr.ValidationSnapshotSHA = req.SnapshotSHA
		enr.ValidationUpdatedAt = now
		res.UpdatedEnrichments[cid] = enr
	}

	return res
}
