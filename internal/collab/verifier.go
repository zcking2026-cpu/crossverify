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
// for canonical findings (F-005, F-004).
type VerifyRequest struct {
	Sandbox         *sandbox.Sandbox
	SnapshotSHA     string
	FindingIDs      []string
	Enrichments     map[string]types.FindingEnrichment
	TrustedCommands map[string]types.VerifyCommand
	CommandIDs      []string
	FindingChecks   []types.FindingValidationCheck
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
	evidence         *types.EvidenceReference
	evidenceIdx      int
	verified         bool
	rejected         bool
	isBinary         bool
	hasRedactedLines bool
	visibleText      string
	reason           string
	path             string
}

type cachedCommandExec struct {
	cmdSlice []string
	execRes  sandbox.VerifyExecResult
	err      error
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

func isASCIIPositiveDigits(s string) bool {
	if s == "" {
		return false
	}
	nonZero := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < '0' || c > '9' {
			return false
		}
		if c != '0' {
			nonZero = true
		}
	}
	return nonZero
}

// extractVisibleSpanText strips sandbox read_file line-number prefixes ("%d: ")
// and truncation footer markers to expose exact visible line contents.
func extractVisibleSpanText(readFileOut string) string {
	if readFileOut == "" {
		return ""
	}
	raw := strings.ReplaceAll(readFileOut, "\r\n", "\n")
	raw = strings.TrimSuffix(raw, "\n")
	if raw == "" {
		return ""
	}
	lines := strings.Split(raw, "\n")
	visible := make([]string, 0, len(lines))
	for _, line := range lines {
		colon := strings.Index(line, ": ")
		if colon <= 0 || !isASCIIPositiveDigits(line[:colon]) {
			continue
		}
		visible = append(visible, line[colon+2:])
	}
	return strings.Join(visible, "\n")
}

func truncateCheckPreview(s string) string {
	const maxLen = 64
	clean := strings.ReplaceAll(s, "\n", `\n`)
	if len(clean) <= maxLen {
		return clean
	}
	return clean[:maxLen] + "..."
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
		return fileCheckOutcome{evidenceIdx: -1}, ""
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
			ClaimVerified:  false,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:    ev,
			evidenceIdx: -1,
			rejected:    true,
			reason:      "cited workspace line span is invalid",
		}, ""
	}
	if sb == nil {
		return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: sandbox is nil; cannot verify workspace path %q", canonicalID, parsed.path)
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
			ClaimVerified:  false,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:         ev,
			evidenceIdx:      -1,
			verified:         true,
			hasRedactedLines: len(fe.RedactedLineRanges) > 0,
			visibleText:      extractVisibleSpanText(out),
			path:             fe.Path,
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
			ClaimVerified:  false,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:    ev,
			evidenceIdx: -1,
			rejected:    true,
			reason:      "cited workspace path or line span not found on snapshot",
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
				ClaimVerified:  false,
				CreatedBy:      createdBy,
				CreatedAt:      now,
			}
			return fileCheckOutcome{
				evidence:    ev,
				evidenceIdx: -1,
				verified:    true,
				isBinary:    true,
				path:        parsed.path,
			}, ""
		}
	}

	if strings.Contains(errMsg, "sensitive file denylist") {
		return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: %s", canonicalID, errMsg)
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
			ClaimVerified:  false,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:    ev,
			evidenceIdx: -1,
			rejected:    true,
			reason:      reason,
		}, ""
	}

	return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: read_file %q failed: %v", canonicalID, parsed.path, err)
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

func getOrRunTrustedVerifyCommand(
	ctx context.Context,
	req VerifyRequest,
	cmdID string,
	cache map[string]cachedCommandExec,
	scopeLabel string,
) (cachedCommandExec, string, bool) {
	cmd, ok := req.TrustedCommands[cmdID]
	if !ok || len(cmd.Cmd) == 0 {
		return cachedCommandExec{}, fmt.Sprintf("%s: command_id %q is untrusted or unknown; execution skipped", scopeLabel, cmdID), false
	}
	if req.Sandbox == nil {
		return cachedCommandExec{}, fmt.Sprintf("%s: command_id %q skipped: sandbox is nil", scopeLabel, cmdID), false
	}

	if cached, hit := cache[cmdID]; hit {
		if cached.err != nil {
			return cached, fmt.Sprintf("%s: command_id %q failed: %v", scopeLabel, cmdID, cached.err), false
		}
		if cached.execRes.Status == "unavailable" {
			return cached, fmt.Sprintf("%s: command_id %q unavailable: %s", scopeLabel, cmdID, cached.execRes.Reason), false
		}
		if cached.execRes.Status == "timeout" {
			return cached, fmt.Sprintf("%s: command_id %q timed out: %s", scopeLabel, cmdID, cached.execRes.Reason), false
		}
		if cached.execRes.Status != "executed" {
			return cached, fmt.Sprintf("%s: command_id %q status=%s", scopeLabel, cmdID, cached.execRes.Status), false
		}
		return cached, "", true
	}

	execRes, err := runTrustedVerifyCommand(ctx, req.Sandbox, cmdID, cmd)
	cmdSlice := slices.Clone(execRes.Command)
	if len(cmdSlice) == 0 {
		cmdSlice = slices.Clone(cmd.Cmd)
	}
	entry := cachedCommandExec{
		cmdSlice: cmdSlice,
		execRes:  execRes,
		err:      err,
	}
	cache[cmdID] = entry

	if err != nil {
		return entry, fmt.Sprintf("%s: command_id %q failed: %v", scopeLabel, cmdID, err), false
	}
	if execRes.Status == "unavailable" {
		return entry, fmt.Sprintf("%s: command_id %q unavailable: %s", scopeLabel, cmdID, execRes.Reason), false
	}
	if execRes.Status == "timeout" {
		return entry, fmt.Sprintf("%s: command_id %q timed out: %s", scopeLabel, cmdID, execRes.Reason), false
	}
	if execRes.Status != "executed" {
		return entry, fmt.Sprintf("%s: command_id %q status=%s", scopeLabel, cmdID, execRes.Status), false
	}
	return entry, "", true
}

// VerifyEvidenceRefs performs deterministic read-only workspace span inspection and
// claim-specific content/command validation to ground finding claims in server-observed
// evidence (F-005, F-004). Only findings satisfying an explicit claim-specific check
// earn ValidationConfirmed with ClaimVerified=true.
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

	checksByFinding := make(map[string][]types.FindingValidationCheck)
	for _, rawChk := range req.FindingChecks {
		rawFID := strings.TrimSpace(rawChk.FindingID)
		if rawFID == "" {
			res.Warnings = append(res.Warnings, "finding check skipped: finding_id is empty")
			continue
		}
		cid, err := ResolveFindingID(rawFID, res.UpdatedEnrichments)
		if err != nil {
			res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %q skipped: %v", rawFID, err))
			continue
		}
		if !seenTargets[cid] {
			res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s skipped: finding not in target list", cid))
			continue
		}
		chk := rawChk
		chk.FindingID = cid
		checksByFinding[cid] = append(checksByFinding[cid], chk)
	}

	outcomes := make(map[string]fileCheckOutcome, len(resolvedTargets))
	for _, cid := range resolvedTargets {
		enr := res.UpdatedEnrichments[cid]
		outcome, warn := verifyFindingFileSpan(ctx, req.Sandbox, cid, enr.Lineage.ClaimLocation, req.SnapshotSHA, createdBy, now)
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		if outcome.evidence != nil {
			outcome.evidenceIdx = len(res.NewEvidence)
			res.NewEvidence = append(res.NewEvidence, *outcome.evidence)
			enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, outcome.evidence.ID)
		}
		if outcome.path != "" && len(enr.AffectedFiles) == 0 {
			enr.AffectedFiles = []string{outcome.path}
		}
		res.UpdatedEnrichments[cid] = enr
		outcomes[cid] = outcome
	}

	cmdCache := make(map[string]cachedCommandExec)
	seenCmds := map[string]bool{}
	for _, rawCmdID := range req.CommandIDs {
		cmdID := strings.TrimSpace(rawCmdID)
		if cmdID == "" || seenCmds[cmdID] {
			continue
		}
		seenCmds[cmdID] = true

		cached, warn, _ := getOrRunTrustedVerifyCommand(ctx, req, cmdID, cmdCache, "global verify_command")
		if warn != "" {
			res.Warnings = append(res.Warnings, warn)
		}
		if cached.err != nil || (cached.execRes.Status != "executed" && cached.execRes.Status != "timeout") {
			continue
		}

		exitCode := cached.execRes.ExitCode
		summary := fmt.Sprintf("command %s executed (exit_code=%d)", cmdID, exitCode)
		if cached.execRes.Status == "timeout" && cached.execRes.Reason != "" {
			summary = cached.execRes.Reason
		}
		ev := types.EvidenceReference{
			ID:             NewEvidenceID(),
			Kind:           types.EvidenceVerifyCommand,
			FindingIDs:     nil,
			CommandID:      cmdID,
			Command:        slices.Clone(cached.cmdSlice),
			ExitCode:       &exitCode,
			OutputDigest:   types.SHA256Hex([]byte(cached.execRes.Output)),
			SnapshotSHA:    req.SnapshotSHA,
			Summary:        summary,
			ServerObserved: true,
			ClaimVerified:  false,
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		res.NewEvidence = append(res.NewEvidence, ev)
	}

	for _, cid := range resolvedTargets {
		enr := res.UpdatedEnrichments[cid]
		outcome := outcomes[cid]

		if outcome.rejected {
			enr.ValidationState = types.ValidationRejected
			enr.ValidationReason = outcome.reason
			enr.ValidationSnapshotSHA = req.SnapshotSHA
			enr.ValidationUpdatedAt = now
			res.UpdatedEnrichments[cid] = enr
			continue
		}

		checks := checksByFinding[cid]
		confirmed := false
		var confirmReasons []string

		for _, chk := range checks {
			hasContentCheck := chk.ExpectedSubstring != "" || chk.ForbiddenSubstring != ""
			cmdID := strings.TrimSpace(chk.CommandID)
			hasCmdCheck := cmdID != ""

			if !hasContentCheck && !hasCmdCheck {
				res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s lacks content predicate or command_id", cid))
				continue
			}
			if hasCmdCheck && chk.ExpectedExitCode == nil && !chk.ExpectNonZeroExit && chk.ExpectedOutput == "" {
				res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s command %q lacks expected outcome", cid, cmdID))
				continue
			}

			contentOK := true
			var contentDetails []string
			if hasContentCheck {
				if !outcome.verified || outcome.isBinary {
					contentOK = false
				} else if chk.ForbiddenSubstring != "" && outcome.hasRedactedLines {
					contentOK = false
					res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s: cannot prove forbidden_substring absence on redacted file span", cid))
				} else {
					if chk.ExpectedSubstring != "" {
						if !strings.Contains(outcome.visibleText, chk.ExpectedSubstring) {
							contentOK = false
						} else {
							contentDetails = append(contentDetails, fmt.Sprintf("matched %q", truncateCheckPreview(chk.ExpectedSubstring)))
						}
					}
					if contentOK && chk.ForbiddenSubstring != "" {
						if strings.Contains(outcome.visibleText, chk.ForbiddenSubstring) {
							contentOK = false
						} else {
							contentDetails = append(contentDetails, fmt.Sprintf("absent %q", truncateCheckPreview(chk.ForbiddenSubstring)))
						}
					}
				}
			}

			if !contentOK {
				continue
			}

			cmdOK := true
			var cmdCached cachedCommandExec
			var cmdDetails []string
			if hasCmdCheck {
				cached, warn, execOK := getOrRunTrustedVerifyCommand(ctx, req, cmdID, cmdCache, fmt.Sprintf("finding check for %s", cid))
				if warn != "" {
					res.Warnings = append(res.Warnings, warn)
				}
				if !execOK {
					cmdOK = false
				} else {
					cmdCached = cached
					if chk.ExpectedExitCode != nil {
						if cached.execRes.ExitCode != *chk.ExpectedExitCode {
							cmdOK = false
						} else {
							cmdDetails = append(cmdDetails, fmt.Sprintf("exit_code=%d", cached.execRes.ExitCode))
						}
					}
					if cmdOK && chk.ExpectNonZeroExit {
						if cached.execRes.ExitCode == 0 {
							cmdOK = false
						} else {
							cmdDetails = append(cmdDetails, fmt.Sprintf("nonzero_exit=%d", cached.execRes.ExitCode))
						}
					}
					if cmdOK && chk.ExpectedOutput != "" {
						if !strings.Contains(cached.execRes.Output, chk.ExpectedOutput) {
							cmdOK = false
						} else {
							cmdDetails = append(cmdDetails, fmt.Sprintf("output matched %q", truncateCheckPreview(chk.ExpectedOutput)))
						}
					}
				}
			}

			if !cmdOK {
				continue
			}

			if hasContentCheck && outcome.evidenceIdx >= 0 {
				contentSummary := strings.Join(contentDetails, "; ")
				res.NewEvidence[outcome.evidenceIdx].ClaimVerified = true
				res.NewEvidence[outcome.evidenceIdx].CheckSummary = contentSummary
				confirmReasons = append(confirmReasons, fmt.Sprintf("file span predicate (%s)", contentSummary))
			}
			if hasCmdCheck {
				exitCode := cmdCached.execRes.ExitCode
				cmdSummary := fmt.Sprintf("command %s (%s)", cmdID, strings.Join(cmdDetails, ", "))
				cmdEv := types.EvidenceReference{
					ID:             NewEvidenceID(),
					Kind:           types.EvidenceVerifyCommand,
					FindingIDs:     []string{cid},
					CommandID:      cmdID,
					Command:        slices.Clone(cmdCached.cmdSlice),
					ExitCode:       &exitCode,
					OutputDigest:   types.SHA256Hex([]byte(cmdCached.execRes.Output)),
					SnapshotSHA:    req.SnapshotSHA,
					Summary:        fmt.Sprintf("finding-bound command %s executed (exit_code=%d)", cmdID, exitCode),
					ServerObserved: true,
					ClaimVerified:  true,
					CheckSummary:   cmdSummary,
					CreatedBy:      createdBy,
					CreatedAt:      now,
				}
				res.NewEvidence = append(res.NewEvidence, cmdEv)
				enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, cmdEv.ID)
				confirmReasons = append(confirmReasons, cmdSummary)
			}
			confirmed = true
			break
		}

		switch {
		case confirmed:
			enr.ValidationState = types.ValidationConfirmed
			enr.ValidationReason = "claim-specific verification confirmed: " + strings.Join(confirmReasons, " and ")
		case outcome.verified && len(checks) > 0:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "cited workspace file span verified, but claim-specific check did not pass"
		case outcome.verified:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "server-observed file span verified; claim-specific proof not yet verified"
		case len(checks) > 0:
			enr.ValidationState = types.ValidationUnknown
			enr.ValidationReason = "claim-specific verification check did not pass without verified file span"
		default:
			enr.ValidationState = types.ValidationUnknown
			enr.ValidationReason = "no server-observed claim-specific evidence"
		}

		enr.ValidationSnapshotSHA = req.SnapshotSHA
		enr.ValidationUpdatedAt = now
		res.UpdatedEnrichments[cid] = enr
	}

	return res
}
