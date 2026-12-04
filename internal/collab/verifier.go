package collab

import (
	"context"
	"errors"
	"fmt"
	"os"
	"regexp"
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
	fullyVisible     bool
	visibilityReason string
	visibleText      string
	reason           string
	path             string
}

var boilerplatePackageRe = regexp.MustCompile(`^package\s+[A-Za-z_][A-Za-z0-9_]*$`)

// ValidateClaimSpecificCheck verifies that chk states a non-trivial, claim-specific
// visible-content predicate or finding-scoped trusted command expectation (F-004).
func ValidateClaimSpecificCheck(chk types.FindingValidationCheck) error {
	hasExpected := chk.ExpectedSubstring != ""
	hasForbidden := chk.ForbiddenSubstring != ""
	cmdID := strings.TrimSpace(chk.CommandID)
	hasCmd := cmdID != ""
	if !hasExpected && !hasForbidden && !hasCmd {
		return errors.New("verification_check must specify expected_substring, forbidden_substring, or command_id")
	}

	if hasExpected {
		trimmed := strings.TrimSpace(chk.ExpectedSubstring)
		if len(trimmed) < 4 {
			return fmt.Errorf("expected_substring %q is blank or too short (minimum 4 non-whitespace chars)", chk.ExpectedSubstring)
		}
		if boilerplatePackageRe.MatchString(trimmed) {
			return fmt.Errorf("expected_substring %q matches only a boilerplate Go package declaration", chk.ExpectedSubstring)
		}
	}

	if hasForbidden {
		trimmed := strings.TrimSpace(chk.ForbiddenSubstring)
		if len(trimmed) < 4 {
			return fmt.Errorf("forbidden_substring %q is blank or too short (minimum 4 non-whitespace chars)", chk.ForbiddenSubstring)
		}
		if boilerplatePackageRe.MatchString(trimmed) {
			return fmt.Errorf("forbidden_substring %q matches only a boilerplate Go package declaration", chk.ForbiddenSubstring)
		}
	}

	if hasCmd {
		trimmedOut := strings.TrimSpace(chk.ExpectedOutput)
		if chk.ExpectedExitCode == nil && !chk.ExpectNonZeroExit && trimmedOut == "" {
			return fmt.Errorf("command %q lacks explicit expected outcome", cmdID)
		}
		if chk.ExpectedExitCode != nil && *chk.ExpectedExitCode == 0 && !chk.ExpectNonZeroExit && trimmedOut == "" {
			return fmt.Errorf("command %q uses generic exit_code=0 without claim-specific expected_output", cmdID)
		}
		if chk.ExpectedExitCode != nil && *chk.ExpectedExitCode == 0 && chk.ExpectNonZeroExit {
			return fmt.Errorf("command %q cannot simultaneously expect exit_code=0 and nonzero exit", cmdID)
		}
		if chk.ExpectedOutput != "" && len(trimmedOut) < 4 {
			return fmt.Errorf("expected_output %q for command %q is blank or too short (minimum 4 non-whitespace chars)", chk.ExpectedOutput, cmdID)
		}
	}

	return nil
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
			ProofSource:    "file_span",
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
	if err := ctx.Err(); err != nil {
		return fileCheckOutcome{evidenceIdx: -1}, fmt.Sprintf("finding %s: read aborted: %v", canonicalID, err)
	}

	out, fe, truncated, anyLineTruncated, totalLines, err := sb.ReadFileSpanDetailed(parsed.path, parsed.startLine, parsed.endLine)
	if err == nil && fe != nil {
		sha := fe.SourceContentSHA256
		if sha == "" {
			sha = fe.ContentSHA256
		}
		var visReasons []string
		if len(fe.RedactedLineRanges) > 0 {
			visReasons = append(visReasons, "redacted lines")
		}
		if truncated {
			visReasons = append(visReasons, "span truncated")
		}
		if anyLineTruncated {
			visReasons = append(visReasons, "line truncated at MaxLineBytes")
		}
		spanComplete := false
		if parsed.startLine > 0 {
			spanComplete = fe.StartLine == parsed.startLine && fe.EndLine == parsed.endLine && totalLines >= parsed.endLine
			if !spanComplete {
				visReasons = append(visReasons, fmt.Sprintf("partial span (%d-%d of %d total lines, requested %d-%d)", fe.StartLine, fe.EndLine, totalLines, parsed.startLine, parsed.endLine))
			}
		} else {
			spanComplete = fe.StartLine == 1 && !truncated && totalLines > 0 && fe.EndLine == totalLines
			if !spanComplete {
				visReasons = append(visReasons, fmt.Sprintf("incomplete file visibility (%d-%d of %d total lines)", fe.StartLine, fe.EndLine, totalLines))
			}
		}
		fullyVisible := len(fe.RedactedLineRanges) == 0 && !truncated && !anyLineTruncated && spanComplete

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
			ProofSource:    "file_span",
			CreatedBy:      createdBy,
			CreatedAt:      now,
		}
		return fileCheckOutcome{
			evidence:         ev,
			evidenceIdx:      -1,
			verified:         true,
			fullyVisible:     fullyVisible,
			visibilityReason: strings.Join(visReasons, "; "),
			visibleText:      extractVisibleSpanText(out),
			path:             fe.Path,
		}, ""
	}

	if err == nil && fe == nil {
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
			ProofSource:    "file_span",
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
				ProofSource:    "file_span",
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
			ProofSource:    "file_span",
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

type checkEvalOutcome struct {
	passed         bool
	hasContent     bool
	hasCmd         bool
	contentDetails []string
	cmdID          string
	cmdCached      cachedCommandExec
	cmdDetails     []string
	warnings       []string
}

func evaluateValidationCheck(
	ctx context.Context,
	req VerifyRequest,
	chk types.FindingValidationCheck,
	outcome fileCheckOutcome,
	cmdCache map[string]cachedCommandExec,
	scopeLabel string,
) checkEvalOutcome {
	res := checkEvalOutcome{
		hasContent: chk.ExpectedSubstring != "" || chk.ForbiddenSubstring != "",
		cmdID:      strings.TrimSpace(chk.CommandID),
	}
	res.hasCmd = res.cmdID != ""

	if res.hasContent {
		if !outcome.verified || outcome.isBinary {
			return res
		}
		if chk.ForbiddenSubstring != "" && !outcome.fullyVisible {
			reason := outcome.visibilityReason
			if reason == "" {
				reason = "incomplete file span"
			}
			res.warnings = append(res.warnings, fmt.Sprintf("%s: cannot prove forbidden_substring absence without complete unredacted/untruncated visibility (%s)", scopeLabel, reason))
			return res
		}
		if chk.ExpectedSubstring != "" {
			if !strings.Contains(outcome.visibleText, chk.ExpectedSubstring) {
				return res
			}
			res.contentDetails = append(res.contentDetails, fmt.Sprintf("matched %q", truncateCheckPreview(chk.ExpectedSubstring)))
		}
		if chk.ForbiddenSubstring != "" {
			if strings.Contains(outcome.visibleText, chk.ForbiddenSubstring) {
				return res
			}
			res.contentDetails = append(res.contentDetails, fmt.Sprintf("absent %q", truncateCheckPreview(chk.ForbiddenSubstring)))
		}
	}

	if res.hasCmd {
		cached, warn, execOK := getOrRunTrustedVerifyCommand(ctx, req, res.cmdID, cmdCache, scopeLabel)
		if warn != "" {
			res.warnings = append(res.warnings, warn)
		}
		if !execOK {
			return res
		}
		res.cmdCached = cached
		if chk.ExpectedExitCode != nil {
			if cached.execRes.ExitCode != *chk.ExpectedExitCode {
				return res
			}
			res.cmdDetails = append(res.cmdDetails, fmt.Sprintf("exit_code=%d", cached.execRes.ExitCode))
		}
		if chk.ExpectNonZeroExit {
			if cached.execRes.ExitCode == 0 {
				return res
			}
			res.cmdDetails = append(res.cmdDetails, fmt.Sprintf("nonzero_exit=%d", cached.execRes.ExitCode))
		}
		if chk.ExpectedOutput != "" {
			if !strings.Contains(cached.execRes.Output, chk.ExpectedOutput) {
				return res
			}
			res.cmdDetails = append(res.cmdDetails, fmt.Sprintf("output matched %q", truncateCheckPreview(chk.ExpectedOutput)))
		}
	}

	res.passed = res.hasContent || res.hasCmd
	return res
}

// VerifyEvidenceRefs performs deterministic read-only workspace span inspection and
// claim-specific content/command validation to ground finding claims in server-observed
// evidence (F-005, F-004). Only findings satisfying their immutable finding-owned
// VerificationCheck (validated by ValidateClaimSpecificCheck) earn ValidationConfirmed
// with ClaimVerified=true and ProofSource="finding_check". Ad-hoc caller-supplied
// FindingChecks never mutate VerificationCheck and only emit ad_hoc_probe observations.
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
			ProofSource:    "global_command",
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

		confirmed := false
		var confirmReasons []string

		// Path A: Immutable finding-owned VerificationCheck only.
		if enr.VerificationCheck != nil {
			ownChk := *enr.VerificationCheck
			ownChk.FindingID = cid
			if verr := ValidateClaimSpecificCheck(ownChk); verr != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("finding %s verification_check rejected: %v", cid, verr))
			} else {
				evalRes := evaluateValidationCheck(ctx, req, ownChk, outcome, cmdCache, fmt.Sprintf("finding %s verification_check", cid))
				res.Warnings = append(res.Warnings, evalRes.warnings...)
				if evalRes.passed {
					if evalRes.hasContent && outcome.evidenceIdx >= 0 {
						contentSummary := strings.Join(evalRes.contentDetails, "; ")
						res.NewEvidence[outcome.evidenceIdx].ClaimVerified = true
						res.NewEvidence[outcome.evidenceIdx].ProofSource = "finding_check"
						res.NewEvidence[outcome.evidenceIdx].CheckSummary = contentSummary
						confirmReasons = append(confirmReasons, fmt.Sprintf("file span predicate (%s)", contentSummary))
					}
					if evalRes.hasCmd {
						exitCode := evalRes.cmdCached.execRes.ExitCode
						cmdSummary := fmt.Sprintf("command %s (%s)", evalRes.cmdID, strings.Join(evalRes.cmdDetails, ", "))
						cmdEv := types.EvidenceReference{
							ID:             NewEvidenceID(),
							Kind:           types.EvidenceVerifyCommand,
							FindingIDs:     []string{cid},
							CommandID:      evalRes.cmdID,
							Command:        slices.Clone(evalRes.cmdCached.cmdSlice),
							ExitCode:       &exitCode,
							OutputDigest:   types.SHA256Hex([]byte(evalRes.cmdCached.execRes.Output)),
							SnapshotSHA:    req.SnapshotSHA,
							Summary:        fmt.Sprintf("finding-bound command %s executed (exit_code=%d)", evalRes.cmdID, exitCode),
							ServerObserved: true,
							ClaimVerified:  true,
							ProofSource:    "finding_check",
							CheckSummary:   cmdSummary,
							CreatedBy:      createdBy,
							CreatedAt:      now,
						}
						res.NewEvidence = append(res.NewEvidence, cmdEv)
						enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, cmdEv.ID)
						confirmReasons = append(confirmReasons, cmdSummary)
					}
					confirmed = true
				}
			}
		}

		// Path B: Ad-hoc caller-supplied req.FindingChecks NEVER mutate enr.VerificationCheck,
		// NEVER set ClaimVerified=true, and NEVER promote to ValidationConfirmed.
		checks := checksByFinding[cid]
		probeObserved := false
		if !confirmed {
			for _, chk := range checks {
				hasContentCheck := chk.ExpectedSubstring != "" || chk.ForbiddenSubstring != ""
				cmdID := strings.TrimSpace(chk.CommandID)
				hasCmdCheck := cmdID != ""

				if !hasContentCheck && !hasCmdCheck {
					res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s lacks content predicate or command_id", cid))
					continue
				}
				if hasCmdCheck && chk.ExpectedExitCode == nil && !chk.ExpectNonZeroExit && strings.TrimSpace(chk.ExpectedOutput) == "" {
					res.Warnings = append(res.Warnings, fmt.Sprintf("finding check for %s command %q lacks expected outcome", cid, cmdID))
					continue
				}

				evalRes := evaluateValidationCheck(ctx, req, chk, outcome, cmdCache, fmt.Sprintf("finding check for %s", cid))
				res.Warnings = append(res.Warnings, evalRes.warnings...)
				if !evalRes.passed {
					continue
				}

				if evalRes.hasContent && outcome.evidence != nil {
					contentSummary := "ad-hoc probe observed: " + strings.Join(evalRes.contentDetails, "; ")
					probeSpanEv := types.EvidenceReference{
						ID:             NewEvidenceID(),
						Kind:           types.EvidenceFileSpan,
						FindingIDs:     []string{cid},
						Path:           outcome.evidence.Path,
						StartLine:      outcome.evidence.StartLine,
						EndLine:        outcome.evidence.EndLine,
						ContentSHA256:  outcome.evidence.ContentSHA256,
						SnapshotSHA:    req.SnapshotSHA,
						Summary:        fmt.Sprintf("ad-hoc file span probe %s:%d-%d", outcome.evidence.Path, outcome.evidence.StartLine, outcome.evidence.EndLine),
						ServerObserved: true,
						ClaimVerified:  false,
						ProofSource:    "ad_hoc_probe",
						CheckSummary:   contentSummary,
						CreatedBy:      createdBy,
						CreatedAt:      now,
					}
					res.NewEvidence = append(res.NewEvidence, probeSpanEv)
					enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, probeSpanEv.ID)
				}
				if evalRes.hasCmd {
					exitCode := evalRes.cmdCached.execRes.ExitCode
					cmdSummary := "ad-hoc probe observed: " + fmt.Sprintf("command %s (%s)", evalRes.cmdID, strings.Join(evalRes.cmdDetails, ", "))
					probeCmdEv := types.EvidenceReference{
						ID:             NewEvidenceID(),
						Kind:           types.EvidenceVerifyCommand,
						FindingIDs:     []string{cid},
						CommandID:      evalRes.cmdID,
						Command:        slices.Clone(evalRes.cmdCached.cmdSlice),
						ExitCode:       &exitCode,
						OutputDigest:   types.SHA256Hex([]byte(evalRes.cmdCached.execRes.Output)),
						SnapshotSHA:    req.SnapshotSHA,
						Summary:        fmt.Sprintf("ad-hoc command probe %s executed (exit_code=%d)", evalRes.cmdID, exitCode),
						ServerObserved: true,
						ClaimVerified:  false,
						ProofSource:    "ad_hoc_probe",
						CheckSummary:   cmdSummary,
						CreatedBy:      createdBy,
						CreatedAt:      now,
					}
					res.NewEvidence = append(res.NewEvidence, probeCmdEv)
					enr.EvidenceRefs = appendUniqueString(enr.EvidenceRefs, probeCmdEv.ID)
				}
				probeObserved = true
				break
			}
		}

		switch {
		case confirmed:
			enr.ValidationState = types.ValidationConfirmed
			enr.ValidationReason = "claim-specific verification confirmed: " + strings.Join(confirmReasons, " and ")
		case probeObserved:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "ad-hoc caller probe observed; claim confirmation requires an immutable finding-owned verification check"
		case outcome.verified && enr.VerificationCheck != nil:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "cited workspace file span verified, but finding-owned verification_check did not pass"
		case outcome.verified && len(checks) > 0:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "cited workspace file span verified, but ad-hoc probe did not pass"
		case outcome.verified:
			enr.ValidationState = types.ValidationPartiallyConfirmed
			enr.ValidationReason = "server-observed file span verified; claim-specific proof not yet verified"
		case enr.VerificationCheck != nil || len(checks) > 0:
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
