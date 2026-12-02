package gate

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"crossverify/internal/pathutil"
	"crossverify/internal/types"
)

// IsReservedOptionID reports whether id is a reserved option_selection sentinel
// that cannot be used as a candidate option ID or recommended for PASS (F-010).
func IsReservedOptionID(id string) bool {
	t := strings.TrimSpace(id)
	return strings.EqualFold(t, "NONE") || strings.EqualFold(t, "ALTERNATIVE")
}

type EvalInput struct {
	AuditType               types.AuditType
	DeliveryMode            types.DeliveryMode
	TriageOnly              bool
	ColdStart               bool
	WorkspaceRoot           string
	SubstantiveRound        int
	MaxRounds               int
	PriorVerdict            types.Verdict
	PriorStage1Checks       []types.Stage1Check
	PriorFindings           []types.Finding
	PriorRequestedCommands  []string
	PriorFailedCommands      []types.ExecutedCommandResult
	PriorUnchangedPaths      []string
	PriorUnchangedKnown      bool                           // true when PriorUnchangedPaths is an authoritative fingerprint check (even if empty)
	PriorVerifiedStage1      []types.VerifiedStage1Citation // authoritative range-verified IMPLEMENTED Stage 1 citations still matching disk fingerprint
	PriorVerifiedStage1Known bool                           // true when PriorVerifiedStage1 is authoritative (even if empty)
	TrustedCommands          map[string]types.VerifyCommand
	HostCommandOutputs      []types.HostCommandOutput
	FilesInspectedThisRound []string             // legacy whole-file fallback for callers/tests
	InspectedEvidence       []types.FileEvidence // preferred range-aware evidence
	RequiredInspectPaths      []string             // disk artifact/plan paths required before PASS
	WorkspaceChangedFiles     []string             // server-observed changed workspace files (for docs-only gate)
	WorkspaceChangedKnown     bool                 // true when WorkspaceChangedFiles came from complete server git inventory
	WorkspaceDocsOnlyEligible bool                 // true only when server verified every changed file is non-executable mode 100644 doc
	WorkspaceNonDocModePaths  []string             // server-observed tracked paths with non-100644 Git mode (100755/120000/160000)
	WorkspaceDirtyFiles       []string             // server-observed uncommitted/untracked files (blocks committed mode PASS)
	FilteredStagedFiles       []string             // server-observed staged non-LFS clean-filtered paths requiring staged-diff inspection (F-004)
	InspectedStagedPaths      []string             // canonical workspace paths whose staged index diff was delivered via git_diff(base="staged")
	CodeRevisionChanged       bool                 // true when HEAD/worktree/tree drifted since prior NEEDS_HOST_EVIDENCE round (F-002)
	SubmittedOptionIDs        []string             // authoritative option_selection roster
	BudgetExhausted         bool
	InlineRev               *types.InlineArtifactRev
	Result                  *types.RoundResult
}

type EvalOutput struct {
	Result                   *types.RoundResult
	NeedsRule1Retry          bool
	UnverifiedFindingIDs     []string
	ConsumesSubstantiveRound bool
	GateNotes                []string
	VerifiedStage1Citations  []types.VerifiedStage1Citation
}

func stage1CiteKey(path string, startLine, endLine int) string {
	return fmt.Sprintf("%s\x00%d\x00%d", path, startLine, endLine)
}

func hasValidHostCommandRecord(hco types.HostCommandOutput) bool {
	if normalizeCmd(hco.Command) != "" {
		return true
	}
	return len(hco.Argv) > 0 && strings.TrimSpace(hco.Argv[0]) != ""
}

type parsedLoc struct {
	file          string
	startLine     int
	endLine       int
	isInline      bool
	missingOnDisk bool
}

var (
	anchorLineRe    = regexp.MustCompile(`(?i)#L(\d+)(?:-L?(\d+))?$`)
	colonLineRe     = regexp.MustCompile(`:(\d+)(?:-(\d+)|:(\d+))?$`)
	stage1LocCiteRe = regexp.MustCompile(`(?:[A-Za-z0-9_.@+-]+[/\\])*[A-Za-z0-9_.@+-]+(?:\.[A-Za-z0-9_+-]+)?(?::\d+(?:-\d+|:\d+)?|#[Ll]\d+(?:-[Ll]?\d+)?)`)
)

// normalizeCmd collapses whitespace outside double quotes while preserving
// exact whitespace inside double-quoted arguments.
func normalizeCmd(cmd string) string {
	s := strings.TrimSpace(cmd)
	var b strings.Builder
	inDouble := false
	pendingSpace := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if ch == '"' {
				inDouble = false
			}
			b.WriteByte(ch)
			continue
		}
		if ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n' {
			if b.Len() > 0 {
				pendingSpace = true
			}
			continue
		}
		if pendingSpace {
			b.WriteByte(' ')
			pendingSpace = false
		}
		if ch == '"' {
			inDouble = true
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// SplitCommandArgsStrict splits a literal shell-free command string into argv tokens ONLY when
// the command has balanced, whitespace-delimited double quotes (no doubled/adjacent quotes such as
// PowerShell "" escapes or mid-token quotes) and contains zero shell metacharacters, single-quote
// ambiguity (which differs between cmd.exe and POSIX/PowerShell), or variable/escape expansions.
// Callers needing shell syntax or special characters should pass structured HostCommandOutput.Argv.
func SplitCommandArgsStrict(cmd string) ([]string, bool) {
	if strings.TrimSpace(cmd) == "" {
		return nil, false
	}
	var args []string
	var cur strings.Builder
	inDouble := false
	hasToken := false
	justClosedQuote := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		// Reject shell metacharacters, expansions, escapes, control chars, and single quotes
		// anywhere so host-shell execution cannot diverge from inferred argv.
		switch ch {
		case '\'', '$', '`', '%', '\\', ';', '|', '&', '<', '>', '(', ')', '{', '}', '*', '?', '[', ']', '~', '^', '!', '#', '\n', '\r', 0:
			return nil, false
		}
		if inDouble {
			if ch == '"' {
				// Reject empty "" or doubled "" (PowerShell escaped quote ambiguity).
				if cur.Len() == 0 {
					return nil, false
				}
				inDouble = false
				justClosedQuote = true
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if justClosedQuote {
			if ch != ' ' && ch != '\t' {
				// Reject adjacent quotes or mid-token quoted concatenation (e.g. "a""b" or "a"b).
				return nil, false
			}
			justClosedQuote = false
		}
		switch ch {
		case ' ', '\t':
			if hasToken {
				args = append(args, cur.String())
				cur.Reset()
				hasToken = false
			}
		case '"':
			if hasToken {
				// Reject quote starting mid-token (e.g. -run="foo" or a"b").
				return nil, false
			}
			inDouble = true
			hasToken = true
		default:
			cur.WriteByte(ch)
			hasToken = true
		}
	}
	if inDouble {
		// Unmatched double quote cannot establish an unambiguous argv.
		return nil, false
	}
	if hasToken {
		args = append(args, cur.String())
	}
	if len(args) == 0 {
		return nil, false
	}
	return args, true
}

// SplitCommandArgs returns unambiguous argv tokens for literal commands, or nil if the command
// contains unmatched quotes, single quotes, or shell metacharacters/expansions.
func SplitCommandArgs(cmd string) []string {
	args, ok := SplitCommandArgsStrict(cmd)
	if !ok {
		return nil
	}
	return args
}

// HostCommandMatchesArgv checks whether a host command output proves execution of exact targetArgv.
// Prefers structured HostCommandOutput.Argv when supplied; falls back to SplitCommandArgsStrict
// ONLY when the command string is shell-unambiguous.
func HostCommandMatchesArgv(hco types.HostCommandOutput, targetArgv []string) bool {
	if len(targetArgv) == 0 {
		return false
	}
	if len(hco.Argv) > 0 {
		return slices.Equal(hco.Argv, targetArgv)
	}
	parsed, ok := SplitCommandArgsStrict(hco.Command)
	return ok && slices.Equal(parsed, targetArgv)
}

// canonicalizeWorkspacePath delegates to the single shared pathutil.ResolveWorkspacePath
// containment and canonical identity implementation used by both sandbox and gate (F-009).
func canonicalizeWorkspacePath(rawPath, workspaceRoot string, stripModelPunct bool) (relSlash string, missingOnDisk bool, ok bool) {
	_, rel, missing, err := pathutil.ResolveWorkspacePath(rawPath, workspaceRoot, stripModelPunct)
	if err != nil {
		return "", false, false
	}
	return rel, missing, true
}

// splitLocationLineSuffix extracts optional #L<start>[-L<end>] or :<start>[-<end>] line bounds.
// F-006: Returns valid=false when a numeric line suffix is present but invalid (line <= 0 or integer overflow),
// preventing malformed citations like app.go:0 or app.go:99999999999999999999 from degrading to file-level matches.
func splitLocationLineSuffix(raw string) (pathPart string, startLine, endLine int, valid bool) {
	pathPart = raw
	parseBounds := func(startRaw, endRaw string, hasEnd bool) (int, int, bool) {
		s, err1 := strconv.Atoi(startRaw)
		if err1 != nil || s < 1 {
			return 0, 0, false
		}
		e := s
		if hasEnd {
			parsedEnd, err2 := strconv.Atoi(endRaw)
			if err2 != nil || parsedEnd < 1 {
				return 0, 0, false
			}
			e = parsedEnd
		}
		if s > e {
			s, e = e, s
		}
		return s, e, true
	}
	if m := anchorLineRe.FindStringSubmatchIndex(pathPart); m != nil {
		hasEnd := m[4] >= 0 && m[5] >= 0
		endRaw := ""
		if hasEnd {
			endRaw = pathPart[m[4]:m[5]]
		}
		s, e, ok := parseBounds(pathPart[m[2]:m[3]], endRaw, hasEnd)
		if !ok {
			return "", 0, 0, false
		}
		return pathPart[:m[0]], s, e, true
	} else if m := colonLineRe.FindStringSubmatchIndex(pathPart); m != nil && m[0] > 1 {
		hasEnd := m[4] >= 0 && m[5] >= 0
		endRaw := ""
		if hasEnd {
			endRaw = pathPart[m[4]:m[5]]
		}
		s, e, ok := parseBounds(pathPart[m[2]:m[3]], endRaw, hasEnd)
		if !ok {
			return "", 0, 0, false
		}
		return pathPart[:m[0]], s, e, true
	}
	return pathPart, 0, 0, true
}

// parseLocation parses file:line, file:start-end, file#L42, file#L42-L50, and inline:<section>,
// returning canonical workspace-relative identity and exact line bounds.
// F-008: Prefers an exact literal match on disk (preserving valid boundary whitespace) before
// falling back to whitespace-trimmed model-prose parsing.
func parseLocation(loc, workspaceRoot string) (parsedLoc, bool) {
	trimmed := strings.TrimSpace(loc)
	trimmedUnq := strings.Trim(trimmed, "`\"'")
	if trimmedUnq == "" {
		return parsedLoc{}, false
	}
	low := strings.ToLower(trimmedUnq)
	if strings.HasPrefix(low, "inline:") || low == "inline" {
		return parsedLoc{file: low, isInline: true}, true
	}

	if workspaceRoot != "" {
		rawCand := loc
		if len(rawCand) >= 2 && ((rawCand[0] == '`' && rawCand[len(rawCand)-1] == '`') ||
			(rawCand[0] == '"' && rawCand[len(rawCand)-1] == '"') ||
			(rawCand[0] == '\'' && rawCand[len(rawCand)-1] == '\'')) {
			rawCand = rawCand[1 : len(rawCand)-1]
		}
		rawPath, rawStart, rawEnd, rawValid := splitLocationLineSuffix(rawCand)
		if !rawValid {
			// Only accept an unsplit literal filename if that exact path literally exists on disk.
			if relSlash, missing, ok := canonicalizeWorkspacePath(rawCand, workspaceRoot, false); ok && !missing {
				return parsedLoc{
					file:          relSlash,
					startLine:     0,
					endLine:       0,
					isInline:      false,
					missingOnDisk: false,
				}, true
			}
			return parsedLoc{}, false
		}
		if rawPath != "" {
			if relSlash, missing, ok := canonicalizeWorkspacePath(rawPath, workspaceRoot, false); ok {
				// F-011: Keep literal workspace identity both when it exists on disk AND when it carries
				// explicit boundary whitespace (even if missing/deleted), so a deleted whitespace-distinct
				// sibling like " app.go" never falls back to and impersonates "app.go"!
				if !missing || rawPath != strings.TrimSpace(rawPath) {
					return parsedLoc{
						file:          relSlash,
						startLine:     rawStart,
						endLine:       rawEnd,
						isInline:      false,
						missingOnDisk: missing,
					}, true
				}
			}
		}
	}

	pathPart, startLine, endLine, valid := splitLocationLineSuffix(trimmedUnq)
	if !valid {
		return parsedLoc{}, false
	}
	relSlash, missing, ok := canonicalizeWorkspacePath(pathPart, workspaceRoot, true)
	if !ok {
		return parsedLoc{}, false
	}
	return parsedLoc{
		file:          relSlash,
		startLine:     startLine,
		endLine:       endLine,
		isInline:      false,
		missingOnDisk: missing,
	}, true
}

func extractLocationFile(loc string) (filePath string, isInline bool) {
	pl, ok := parseLocation(loc, "")
	if !ok {
		return "", false
	}
	return pl.file, pl.isInline
}

// normalizeCanonicalRelPath performs pure lexical normalization on an already tool-canonicalized
// workspace-relative path WITHOUT re-calling filepath.EvalSymlinks or stripping valid boundary whitespace (F-014).
func normalizeCanonicalRelPath(rawPath string) (string, bool) {
	if rawPath == "" {
		return "", false
	}
	native := filepath.FromSlash(rawPath)
	if filepath.IsAbs(native) {
		return "", false
	}
	p := filepath.ToSlash(filepath.Clean(native))
	p = strings.TrimPrefix(p, "./")
	if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
		return "", false
	}
	return p, true
}

func normalizeEvidencePath(evPath, workspaceRoot string) (string, bool) {
	// Sandbox tools already resolve symlinks at read/diff time into canonical workspace-relative paths.
	// Keeping relative evidence paths purely lexical prevents a mid-round regular-file -> symlink swap
	// from transferring earlier line evidence onto a different target file!
	if rel, ok := normalizeCanonicalRelPath(evPath); ok {
		return rel, true
	}
	rel, _, ok := canonicalizeWorkspacePath(evPath, workspaceRoot, false)
	return rel, ok
}

func buildEffectiveEvidence(in EvalInput) []types.FileEvidence {
	var out []types.FileEvidence
	for _, ev := range in.InspectedEvidence {
		cp := ev
		if rel, ok := normalizeEvidencePath(ev.Path, in.WorkspaceRoot); ok {
			cp.Path = rel
			out = append(out, cp)
		}
	}
	if len(out) == 0 && len(in.FilesInspectedThisRound) > 0 {
		for _, p := range in.FilesInspectedThisRound {
			if rel, ok := normalizeEvidencePath(p, in.WorkspaceRoot); ok {
				out = append(out, types.FileEvidence{Path: rel, Source: "read_file"})
			}
		}
	}
	return out
}

// EvidenceCoversPath reports whether the structured FileEvidence slice covers rawPath inside workspaceRoot.
func EvidenceCoversPath(evs []types.FileEvidence, rawPath, workspaceRoot string) bool {
	rel, missing, ok := canonicalizeWorkspacePath(rawPath, workspaceRoot, false)
	if !ok {
		return false
	}
	canonEvs := make([]types.FileEvidence, 0, len(evs))
	for _, ev := range evs {
		cp := ev
		if evRel, okEv := normalizeEvidencePath(ev.Path, workspaceRoot); okEv {
			cp.Path = evRel
			canonEvs = append(canonEvs, cp)
		}
	}
	return evidenceMatchesParsedLoc(canonEvs, parsedLoc{file: rel, missingOnDisk: missing})
}

func looksLikeWorkspacePathToken(pathPart, workspaceRoot string) bool {
	if pathPart == "" {
		return false
	}
	if strings.ContainsAny(pathPart, `/\`) {
		return true
	}
	if dot := strings.LastIndexByte(pathPart, '.'); dot > 0 && dot < len(pathPart)-1 {
		ext := pathPart[dot+1:]
		for i := 0; i < len(ext); i++ {
			c := ext[i]
			if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') {
				return true
			}
		}
	}
	if workspaceRoot != "" {
		if _, missing, ok := canonicalizeWorkspacePath(pathPart, workspaceRoot, false); ok && !missing {
			return true
		}
	}
	return false
}

// extractStage1Locations extracts one or more independent workspace file citations from a
// Stage1Check.Evidence string, supporting both exact single-file paths (including filenames
// containing commas or spaces) and multi-path / natural-language lists (e.g. "a.ts:10 and b.ts:20"
// or "src/index.ts:1. The diff against ...").
func extractStage1Locations(evidence, workspaceRoot string) (locs []parsedLoc, hasInline bool, ok bool) {
	evTrim := strings.TrimSpace(evidence)
	if evTrim == "" {
		return nil, false, true
	}

	// Fast path: exact inline marker, exact existing file on disk (preserving literal spaces/commas),
	// or a single delimiter-free token (including deleted/uninspected single paths).
	if pl, parsed := parseLocation(evidence, workspaceRoot); parsed {
		if pl.isInline {
			return nil, true, true
		}
		existsOnDisk := workspaceRoot != "" && !pl.missingOnDisk
		if existsOnDisk || !strings.ContainsAny(evTrim, " \t,;()[]{}\n\r") {
			return []parsedLoc{pl}, false, true
		}
	}

	// Multi-path or prose evidence: extract independent path:line / path#L... citations.
	seen := map[string]bool{}
	addLoc := func(pl parsedLoc) {
		key := fmt.Sprintf("%s|%d|%d|%v", pl.file, pl.startLine, pl.endLine, pl.missingOnDisk)
		if !seen[key] {
			seen[key] = true
			locs = append(locs, pl)
		}
	}

	matches := stage1LocCiteRe.FindAllStringIndex(evidence, -1)
	for _, m := range matches {
		start, end := m[0], m[1]
		if start >= 3 && evidence[start-3:start] == "://" {
			continue
		}
		tok := evidence[start:end]
		if strings.Contains(tok, "../") || strings.Contains(tok, `..\`) {
			return nil, false, false
		}
		pathPart, _, _, suffixValid := splitLocationLineSuffix(tok)
		if !suffixValid {
			if looksLikeWorkspacePathToken(tok, workspaceRoot) {
				return nil, false, false
			}
			continue
		}
		if !looksLikeWorkspacePathToken(pathPart, workspaceRoot) {
			continue
		}
		pl, parsed := parseLocation(tok, workspaceRoot)
		if !parsed {
			return nil, false, false
		}
		addLoc(pl)
	}
	if len(locs) > 0 {
		return locs, false, true
	}

	// Fallback for comma/whitespace-separated bare file paths without :line suffixes (must resolve to files on disk).
	fields := strings.FieldsFunc(evidence, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ',', ';', '(', ')', '[', ']', '{', '}', '`', '"', '\'':
			return true
		}
		return false
	})
	for _, rawTok := range fields {
		tok := strings.TrimRight(rawTok, ".:")
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "../") || strings.Contains(tok, `..\`) {
			return nil, false, false
		}
		if !looksLikeWorkspacePathToken(tok, workspaceRoot) {
			continue
		}
		if rel, missing, okPath := canonicalizeWorkspacePath(tok, workspaceRoot, false); okPath && !missing {
			addLoc(parsedLoc{file: rel, missingOnDisk: false})
		}
	}
	if len(locs) > 0 {
		return locs, false, true
	}

	low := strings.ToLower(evTrim)
	if strings.HasPrefix(low, "inline:") || low == "inline" || strings.Contains(low, "inline:") {
		return nil, true, true
	}
	return nil, false, false
}

// ExtractCitedWorkspacePaths returns unique canonical workspace-relative file paths
// referenced in Stage1PlanChecks.Evidence.
func ExtractCitedWorkspacePaths(checks []types.Stage1Check, workspaceRoot string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s1 := range checks {
		locs, _, ok := extractStage1Locations(s1.Evidence, workspaceRoot)
		if !ok {
			continue
		}
		for _, pl := range locs {
			if pl.isInline || pl.file == "" || seen[pl.file] {
				continue
			}
			seen[pl.file] = true
			out = append(out, pl.file)
		}
	}
	return out
}

func evidenceMatchesParsedLoc(evs []types.FileEvidence, target parsedLoc) bool {
	return evidenceMatchesParsedLocWithTolerance(evs, target, 5)
}

func evidenceMatchesParsedLocWithTolerance(evs []types.FileEvidence, target parsedLoc, tolerance int) bool {
	if target.isInline || target.file == "" {
		return false
	}
	for _, ev := range evs {
		if ev.Path != target.file {
			continue
		}
		if target.missingOnDisk {
			if ev.IsDeletion {
				return true
			}
			continue
		}
		if ev.IsDeletion {
			continue
		}
		if ev.StartLine == 0 || target.startLine == 0 {
			return true
		}
		evEnd := ev.EndLine
		if evEnd < ev.StartLine {
			evEnd = ev.StartLine
		}
		tEnd := target.endLine
		if tEnd < target.startLine {
			tEnd = target.startLine
		}
		if ev.StartLine-tolerance <= tEnd && target.startLine-tolerance <= evEnd {
			return true
		}
	}
	return false
}

func isDocFileExt(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".md", ".txt", ".rst", ".adoc":
		return true
	default:
		return false
	}
}

func arePathsDocsOnly(paths []string) bool {
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		if !isDocFileExt(p) {
			return false
		}
	}
	return true
}

func isDocsOnlyEvidence(evs []types.FileEvidence, workspaceRoot string, nonDocModePaths []string) bool {
	if len(evs) == 0 {
		return false
	}
	nonDocSet := make(map[string]bool, len(nonDocModePaths))
	for _, p := range nonDocModePaths {
		if p != "" {
			nonDocSet[filepath.ToSlash(p)] = true
		}
	}
	for _, ev := range evs {
		if !isDocFileExt(ev.Path) {
			return false
		}
		if nonDocSet[ev.Path] {
			return false
		}
		if !ev.IsDeletion && workspaceRoot != "" {
			full := filepath.Join(workspaceRoot, filepath.FromSlash(ev.Path))
			if info, err := os.Lstat(full); err == nil {
				if !info.Mode().IsRegular() || (runtime.GOOS != "windows" && info.Mode()&0o111 != 0) {
					return false
				}
			}
		}
	}
	return true
}

func isBlockingSeverity(sev types.Severity) bool {
	return sev == types.SeverityCritical || sev == types.SeverityHigh
}

func isBlockingFindingStatus(st types.FindingStatus) bool {
	return st == types.StatusOpen || st == types.StatusDisputed || st == types.StatusRegressed
}

func EvaluateRound(in EvalInput) EvalOutput {
	res := in.Result
	if res == nil {
		res = &types.RoundResult{Verdict: types.VerdictFail}
	}
	auditType := in.AuditType
	if auditType == "" {
		auditType = types.AuditCodeDelivery
	}
	maxRounds := in.MaxRounds
	if maxRounds <= 0 {
		maxRounds = 3
	}

	var notes []string
	var unverified []string
	evs := buildEffectiveEvidence(in)

	// Rule 1: Evidence & anti-sycophancy verification on re-verification rounds with
	// atomic gate-field rollback for unverified closures, blocking downgrades,
	// location relocations, or option_id ownership changes.
	if len(in.PriorFindings) > 0 {
		curIdxMap := map[string]int{}
		for i, cf := range res.Findings {
			curIdxMap[cf.ID] = i
		}
		unverifiedSet := map[string]bool{}
		markUnverified := func(id string) {
			if !unverifiedSet[id] {
				unverifiedSet[id] = true
				unverified = append(unverified, id)
			}
		}

		allRequiredDiskInspected := func() bool {
			if len(in.RequiredInspectPaths) == 0 {
				return false
			}
			for _, rp := range in.RequiredInspectPaths {
				rel, missing, okPath := canonicalizeWorkspacePath(rp, in.WorkspaceRoot, false)
				if !okPath || !evidenceMatchesParsedLoc(evs, parsedLoc{file: rel, missingOnDisk: missing}) {
					return false
				}
			}
			return true
		}

		checkLocEvidence := func(loc string, requireInlineChange bool, allowDiskFallbackForInline bool) bool {
			pl, ok := parseLocation(loc, in.WorkspaceRoot)
			if !ok {
				return false
			}
			if pl.isInline {
				if in.InlineRev != nil {
					if requireInlineChange {
						return in.InlineRev.Changed
					}
					return true
				}
				if auditType == types.AuditCodeDelivery {
					// In code_delivery without inline text, a finding anchored to `inline:...`
					// (e.g. `inline: Trusted Harness Context`) may close or downgrade when fresh
					// host_command_outputs or workspace inspection evidence is present this round,
					// rather than requiring every RequiredInspectPaths file on disk.
					if allowDiskFallbackForInline {
						hasValidHostEv := false
						for _, hco := range in.HostCommandOutputs {
							if hasValidHostCommandRecord(hco) {
								hasValidHostEv = true
								break
							}
						}
						return hasValidHostEv || len(evs) > 0
					}
					return false
				}
				// In pure-disk non-code audits (design_or_plan / general_artifact / option_selection)
				// with declared RequiredInspectPaths, verify all explicit disk artifacts were inspected.
				if allowDiskFallbackForInline && len(in.RequiredInspectPaths) > 0 {
					return allRequiredDiskInspected()
				}
				if requireInlineChange {
					return false
				}
				return true
			}
			return evidenceMatchesParsedLoc(evs, pl)
		}

		for _, prev := range in.PriorFindings {
			wasOpenish := prev.Status != types.StatusFixed && prev.Status != types.StatusWithdrawn
			if !wasOpenish {
				continue
			}
			idx, present := curIdxMap[prev.ID]
			if !present {
				// Model silently omitted an unresolved prior finding; restore it atomically.
				markUnverified(prev.ID)
				carried := prev
				res.Findings = append(res.Findings, carried)
				curIdxMap[carried.ID] = len(res.Findings) - 1
				continue
			}
			cur := res.Findings[idx]

			isClosure := cur.Status == types.StatusFixed || cur.Status == types.StatusWithdrawn
			isDowngrade := isBlockingSeverity(prev.Severity) && !isBlockingSeverity(cur.Severity)
			isOwnerChange := strings.TrimSpace(cur.OptionID) != strings.TrimSpace(prev.OptionID)

			prevTrim := strings.TrimSpace(prev.Location)
			curTrim := strings.TrimSpace(cur.Location)
			prevLoc, prevLocOK := parseLocation(prev.Location, in.WorkspaceRoot)
			curLoc, curLocOK := parseLocation(cur.Location, in.WorkspaceRoot)
			isLocationErase := prevTrim != "" && curTrim == ""
			isLocationAssign := prevTrim == "" && curTrim != ""
			isRelocation := isLocationAssign || (prevTrim != "" &&
				(isLocationErase || !prevLocOK || !curLocOK ||
					prevLoc.isInline != curLoc.isInline ||
					prevLoc.file != curLoc.file ||
					prevLoc.startLine != curLoc.startLine ||
					prevLoc.endLine != curLoc.endLine))

			if !isClosure && !isDowngrade && !isRelocation && !isOwnerChange {
				continue
			}

			// Inline WITHDRAWN without downgrade/relocation/owner change may pass on rebuttal alone;
			// inline FIXED, blocking downgrade, relocation, or ownership change requires InlineRev.Changed.
			requireInlineChange := cur.Status == types.StatusFixed || isDowngrade || isRelocation || isOwnerChange

			allowDiskFallback := auditType != types.AuditCodeDelivery || (prevLocOK && prevLoc.isInline)
			verified := true
			if isLocationErase {
				// Never allow erasing a populated finding location into an empty string.
				verified = false
			} else if prevTrim == "" {
				// An open finding with an empty prior location cannot be closed/downgraded/reassigned
				// by assigning an unverified inline label; code_delivery requires real working-tree evidence,
				// and non-code inline closures require InlineRev.Changed.
				if curTrim != "" {
					if curLocOK && curLoc.isInline {
						verified = auditType != types.AuditCodeDelivery && ((in.InlineRev != nil && in.InlineRev.Changed) || (in.InlineRev == nil && allRequiredDiskInspected()))
					} else {
						verified = checkLocEvidence(cur.Location, true, allowDiskFallback)
					}
				} else {
					verified = auditType != types.AuditCodeDelivery && in.InlineRev != nil && in.InlineRev.Changed
				}
			} else {
				if !checkLocEvidence(prev.Location, requireInlineChange, allowDiskFallback) {
					verified = false
				}
				if verified && (isRelocation || cur.Location != prev.Location) && !checkLocEvidence(cur.Location, requireInlineChange, allowDiskFallback) {
					verified = false
				}
			}
			if !verified {
				markUnverified(prev.ID)
				// Single atomic rollback of all gate-relevant fields so exhausted retries
				// can never persist a weakened baseline into LatestResult.
				res.Findings[idx].Status = prev.Status
				res.Findings[idx].Severity = prev.Severity
				res.Findings[idx].Location = prev.Location
				res.Findings[idx].OptionID = prev.OptionID
			}
		}
	}

	needsRule1Retry := len(unverified) > 0
	if needsRule1Retry {
		notes = append(notes, fmt.Sprintf("Rule 1: finding(s) %v had unverified closure/downgrade/relocation/ownership change without fresh working-tree evidence or changed inline artifact hash (reverted to prior baseline)", unverified))
	}

	// F-018: Non-code audits default an omitted stage2_code_and_tests.test_integrity_status to "N/A".
	if auditType != types.AuditCodeDelivery && strings.TrimSpace(res.Stage2CodeAndTests.TestIntegrityStatus) == "" {
		res.Stage2CodeAndTests.TestIntegrityStatus = "N/A"
	}

	// Dedicated deterministic gate for blind multi-option selection.
	if auditType == types.AuditOptionSelection {
		return evaluateOptionSelectionRound(in, res, evs, maxRounds, needsRule1Retry, unverified, notes)
	}

	// Rule 2: Hard PASS preconditions & strict host-evidence gate.
	hasBlockingDefect := false
	hasPassOnlyBlocker := false

	// Collect host command outputs early so host-only continuation is evaluated accurately.
	hostCmdRan := map[string]int{} // normalized cmd -> exit code (keep non-zero if duplicate)
	var passingHostOutputs []types.HostCommandOutput
	hostCmdFailed := false
	hasPassingHostCmd := false
	for _, hco := range in.HostCommandOutputs {
		nc := normalizeCmd(hco.Command)
		if nc != "" {
			if prev, exists := hostCmdRan[nc]; !exists || hco.ExitCode != 0 || prev == 0 {
				hostCmdRan[nc] = hco.ExitCode
			}
		}
		if hco.ExitCode != 0 {
			hostCmdFailed = true
			notes = append(notes, fmt.Sprintf("Rule 2: host command %q exited %d", hco.Command, hco.ExitCode))
		} else if hasValidHostCommandRecord(hco) {
			hasPassingHostCmd = true
			passingHostOutputs = append(passingHostOutputs, hco)
		}
	}

	// Host-only continuation applies ONLY when the immediately preceding round was a grounded
	// NEEDS_HOST_EVIDENCE deferral, host supplied passing command outputs, and neither scope paths
	// nor code revision (HEAD/worktree/tree) changed since the deferral (F-002).
	isHostCmdOnlyContinuation := in.PriorVerdict == types.VerdictNeedsHostEvidence &&
		len(in.PriorRequestedCommands) > 0 &&
		hasPassingHostCmd &&
		len(in.RequiredInspectPaths) == 0 &&
		!in.CodeRevisionChanged

	var priorStage1Locs []parsedLoc
	priorImplementedFiles := map[string]bool{}
	for _, ps1 := range in.PriorStage1Checks {
		plocs, _, okP := extractStage1Locations(ps1.Evidence, in.WorkspaceRoot)
		if !okP {
			continue
		}
		if isHostCmdOnlyContinuation {
			for _, ppl := range plocs {
				if !ppl.isInline {
					priorStage1Locs = append(priorStage1Locs, ppl)
				}
			}
		}
		if strings.EqualFold(strings.TrimSpace(ps1.Status), "IMPLEMENTED") {
			for _, ppl := range plocs {
				if !ppl.isInline && ppl.file != "" {
					priorImplementedFiles[ppl.file] = true
				}
			}
		}
	}
	matchesPriorStage1Citation := func(pl parsedLoc) bool {
		for _, p := range priorStage1Locs {
			if p.file == pl.file && p.startLine == pl.startLine && p.endLine == pl.endLine {
				return true
			}
		}
		return false
	}

	verifiedPriorLocs := map[string]bool{}
	for _, vc := range in.PriorVerifiedStage1 {
		if norm, okV := normalizeEvidencePath(vc.Path, in.WorkspaceRoot); okV {
			verifiedPriorLocs[stage1CiteKey(norm, vc.StartLine, vc.EndLine)] = true
		}
	}
	unchangedPriorSet := map[string]bool{}
	for _, up := range in.PriorUnchangedPaths {
		if norm, okU := normalizeEvidencePath(up, in.WorkspaceRoot); okU {
			unchangedPriorSet[norm] = true
		}
	}
	wsChangedSet := map[string]bool{}
	for _, cp := range in.WorkspaceChangedFiles {
		if norm, okC := normalizeEvidencePath(cp, in.WorkspaceRoot); okC {
			wsChangedSet[norm] = true
		}
	}
	isUnchangedPriorImplemented := func(pl parsedLoc) bool {
		if in.ColdStart || in.SubstantiveRound <= 1 || pl.isInline || pl.file == "" {
			return false
		}
		if in.PriorVerifiedStage1Known {
			return verifiedPriorLocs[stage1CiteKey(pl.file, pl.startLine, pl.endLine)]
		}
		if !priorImplementedFiles[pl.file] {
			return false
		}
		if in.PriorUnchangedKnown || len(unchangedPriorSet) > 0 {
			return unchangedPriorSet[pl.file]
		}
		if in.WorkspaceChangedKnown && auditType != types.AuditCodeDelivery {
			return !wsChangedSet[pl.file]
		}
		return false
	}

	var verifiedStage1 []types.VerifiedStage1Citation
	seenVerifiedStage1 := map[string]bool{}
	if len(res.Stage1PlanChecks) == 0 {
		hasBlockingDefect = true
		notes = append(notes, "Rule 2: stage1_plan_checks is empty; cannot verify requirement compliance")
	}
	for _, s1 := range res.Stage1PlanChecks {
		st := strings.ToUpper(strings.TrimSpace(s1.Status))
		if st == "MISSING" || st == "PARTIAL" || st == "DIVERGED" {
			hasBlockingDefect = true
			notes = append(notes, fmt.Sprintf("Rule 2: Stage 1 requirement %q is %s", s1.Requirement, st))
		}
		// Bind repo file citations in Stage 1 Evidence to actual inspected files/ranges.
		// Blocks BOTH PASS and premature NEEDS_HOST_EVIDENCE.
		// Supports multi-path / natural-language evidence strings and exempts unchanged files
		// whose exact IMPLEMENTED citation already passed range grounding in a prior round.
		evTrim := strings.TrimSpace(s1.Evidence)
		locs, hasInline, okLocs := extractStage1Locations(s1.Evidence, in.WorkspaceRoot)
		if !okLocs {
			if evTrim != "" {
				hasBlockingDefect = true
				notes = append(notes, fmt.Sprintf("Rule 2: Stage 1 evidence %q could not be resolved within workspace", s1.Evidence))
			}
		} else if !hasInline {
			var checkGrounded []parsedLoc
			checkAllGrounded := true
			for _, pl := range locs {
				if pl.isInline {
					continue
				}
				if evidenceMatchesParsedLoc(evs, pl) ||
					(isHostCmdOnlyContinuation && len(evs) == 0 && matchesPriorStage1Citation(pl)) ||
					(st == "IMPLEMENTED" && isUnchangedPriorImplemented(pl)) {
					checkGrounded = append(checkGrounded, pl)
					continue
				}
				checkAllGrounded = false
				hasBlockingDefect = true
				notes = append(notes, fmt.Sprintf("Rule 2: Stage 1 evidence %q (%s) was not freshly inspected this round", s1.Evidence, pl.file))
			}
			if st == "IMPLEMENTED" && checkAllGrounded {
				for _, pl := range checkGrounded {
					k := stage1CiteKey(pl.file, pl.startLine, pl.endLine)
					if !seenVerifiedStage1[k] {
						seenVerifiedStage1[k] = true
						verifiedStage1 = append(verifiedStage1, types.VerifiedStage1Citation{
							Path:      pl.file,
							StartLine: pl.startLine,
							EndLine:   pl.endLine,
						})
					}
				}
			}
		}
	}

	for _, f := range res.Findings {
		if isBlockingSeverity(f.Severity) && isBlockingFindingStatus(f.Status) {
			hasBlockingDefect = true
			notes = append(notes, fmt.Sprintf("Rule 2: blocking %s finding %s remains %s", f.Severity, f.ID, f.Status))
		}
	}

	// Required scope disk files must ALWAYS resolve strictly as workspace disk paths (never skipped as inline
	// and never stripping literal punctuation) and be inspected this round.
	for _, reqPath := range in.RequiredInspectPaths {
		rel, missing, ok := canonicalizeWorkspacePath(reqPath, in.WorkspaceRoot, false)
		if !ok {
			hasBlockingDefect = true
			notes = append(notes, fmt.Sprintf("Rule 2: required scope artifact %q could not be resolved inside workspace", reqPath))
			continue
		}
		if !evidenceMatchesParsedLoc(evs, parsedLoc{file: rel, missingOnDisk: missing}) {
			hasBlockingDefect = true
			notes = append(notes, fmt.Sprintf("Rule 2: required scope artifact %q was not inspected this round", reqPath))
		}
	}

	// F-014: DerivedInvariants == 0 and BudgetExhausted are PASS-only preconditions (precedence step 3),
	// enforced after grounded NEEDS_HOST_EVIDENCE deferral so pending host commands do not burn a round.
	if len(res.DerivedInvariants) == 0 {
		hasPassOnlyBlocker = true
		notes = append(notes, "Rule 2: derived_invariants is empty; cannot PASS without deriving project invariants")
	}
	if in.BudgetExhausted {
		hasPassOnlyBlocker = true
		notes = append(notes, "Rule 2: exploration was halted by context/turn hard budget; cannot auto-PASS")
	}

	var missingHostCmds []string
	if auditType == types.AuditCodeDelivery {
		if in.DeliveryMode == types.DeliveryCommitted {
			if !in.WorkspaceChangedKnown {
				hasBlockingDefect = true
				notes = append(notes, "Rule 2: delivery_mode=committed requires available, complete Git history rooted at HEAD")
			}
			if len(in.WorkspaceDirtyFiles) > 0 {
				hasBlockingDefect = true
				notes = append(notes, fmt.Sprintf("Rule 2: delivery_mode=committed requires a clean working tree, but uncommitted files exist: %v", in.WorkspaceDirtyFiles))
			}
		} else if len(in.FilteredStagedFiles) > 0 && !isHostCmdOnlyContinuation {
			// F-004: Staged files transformed by a non-LFS clean filter have index blobs differing from
			// working-tree bytes; require explicit git_diff(base="staged") inspection so transformed index
			// content is audited before PASS can unlock git commit!
			stagedSeen := make(map[string]bool, len(in.InspectedStagedPaths))
			for _, sp := range in.InspectedStagedPaths {
				if norm, ok := normalizeEvidencePath(sp, in.WorkspaceRoot); ok {
					stagedSeen[norm] = true
				}
			}
			for _, fp := range in.FilteredStagedFiles {
				norm, ok := normalizeEvidencePath(fp, in.WorkspaceRoot)
				if !ok || !stagedSeen[norm] {
					hasBlockingDefect = true
					notes = append(notes, fmt.Sprintf("Rule 2: clean-filtered staged file %q has a transformed index blob and was not inspected via git_diff(base=\"staged\")", fp))
				}
			}
		}
		if strings.EqualFold(res.Stage2CodeAndTests.TestIntegrityStatus, "CHEATING") {
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: Stage 2 test_integrity_status is CHEATING")
		}
		if strings.TrimSpace(res.Stage2CodeAndTests.TestIntegrityStatus) == "" {
			// F-018: Explicit test_integrity_status is required for BOTH PASS and NEEDS_HOST_EVIDENCE.
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: code_delivery requires explicit stage2_code_and_tests.test_integrity_status (SOLID|SUSPECT|CHEATING|N/A)")
		}
		hasPassingExecCmd := false
		for _, cr := range res.Stage2CodeAndTests.CommandsRun {
			if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
				hasBlockingDefect = true
				notes = append(notes, fmt.Sprintf("Rule 2: verifier command %q failed (status=%s exit=%d)", cr.CommandID, cr.Status, cr.ExitCode))
			} else if cr.Status == "executed" && cr.ExitCode == 0 {
				hasPassingExecCmd = true
			}
		}
		if hostCmdFailed {
			hasBlockingDefect = true
		}

		// Verify all PriorFailedCommands obligations were cleared by identical (CommandID, Command argv) pass,
		// or (if trust was removed/changed) by a newly trusted replacement command ID passing with identical argv
		// or an unambiguous exact-argv passing host command (F-013).
		for _, pf := range in.PriorFailedCommands {
			stillTrustedIdentical := false
			if tc, ok := in.TrustedCommands[pf.CommandID]; ok && slices.Equal(tc.Cmd, pf.Command) {
				stillTrustedIdentical = true
			}
			cleared := false
			for _, cr := range res.Stage2CodeAndTests.CommandsRun {
				if cr.Status != "executed" || cr.ExitCode != 0 || !slices.Equal(cr.Command, pf.Command) {
					continue
				}
				if cr.CommandID == pf.CommandID {
					cleared = true
					break
				}
				if !stillTrustedIdentical && len(pf.Command) > 0 {
					if repl, ok := in.TrustedCommands[cr.CommandID]; ok && slices.Equal(repl.Cmd, pf.Command) {
						cleared = true
						break
					}
				}
			}
			if !cleared && !stillTrustedIdentical && len(pf.Command) > 0 {
				for _, hco := range passingHostOutputs {
					if HostCommandMatchesArgv(hco, pf.Command) {
						cleared = true
						break
					}
				}
			}
			if !cleared {
				hasBlockingDefect = true
				if !stillTrustedIdentical {
					notes = append(notes, fmt.Sprintf("Rule 2: previously failed verifier command %q (%v) is no longer trusted with identical argv; re-trust or supply explicit host command verification", pf.CommandID, pf.Command))
				} else {
					notes = append(notes, fmt.Sprintf("Rule 2: previously failed verifier command %q (%v) has not been re-run and passed with matching command", pf.CommandID, pf.Command))
				}
			}
		}

		// Check any prior requested commands omitted from HostCommandOutputs, plus newly requested commands not already satisfied.
		missingSeen := map[string]bool{}
		addMissing := func(cmd string) {
			nc := normalizeCmd(cmd)
			if nc == "" || missingSeen[nc] {
				return
			}
			if _, ok := hostCmdRan[nc]; ok {
				return
			}
			missingSeen[nc] = true
			missingHostCmds = append(missingHostCmds, strings.TrimSpace(cmd))
		}
		for _, pc := range in.PriorRequestedCommands {
			addMissing(pc)
		}
		for _, rc := range res.Stage2CodeAndTests.RequestedHostCommands {
			addMissing(rc)
		}
		res.Stage2CodeAndTests.RequestedHostCommands = missingHostCmds

		// Grounded workspace inspection blocks BOTH PASS and premature NEEDS_HOST_EVIDENCE.
		if len(evs) == 0 && !isHostCmdOnlyContinuation {
			hasBlockingDefect = true
			notes = append(notes, "Rule 2: code_delivery requires fresh workspace file/diff inspection before PASS or deferral")
		}
		if !hasPassingExecCmd && !hasPassingHostCmd {
			// F-016: Docs-only execution-evidence exemption requires:
			//   1. Reviewer test_integrity_status == "N/A" and docs-only inspected evidence,
			//   2. Complete server-observed Git change inventory (no failed diff_base or assume-unchanged/skip-worktree), AND
			//   3. Server verification (WorkspaceDocsOnlyEligible) that EVERY changed file is a regular non-executable doc file (mode 100644).
			docsOnly := strings.EqualFold(res.Stage2CodeAndTests.TestIntegrityStatus, "N/A") &&
				isDocsOnlyEvidence(evs, in.WorkspaceRoot, in.WorkspaceNonDocModePaths) &&
				in.WorkspaceChangedKnown &&
				in.WorkspaceDocsOnlyEligible &&
				len(in.WorkspaceChangedFiles) > 0 &&
				arePathsDocsOnly(in.WorkspaceChangedFiles)
			if !docsOnly {
				hasPassOnlyBlocker = true
				notes = append(notes, "Rule 2: code_delivery PASS requires at least one passing executed verifier command or passing host_command_outputs (or requested_host_commands -> NEEDS_HOST_EVIDENCE)")
			}
		}
	}

	// Compute deterministic verdict with strict precedence (F-010):
	// 1. Blocking defects -> FAIL
	// 2. Clean code + missingHostCmds -> NEEDS_HOST_EVIDENCE (non-substantive round)
	// 3. PASS-only preconditions (empty invariants, uninspected scope, missing execution evidence, budget exhausted) -> FAIL
	// For code_delivery, model-requested ESCALATE NEVER overrides blocking defects or missing host commands before max_rounds.
	modelEarlyEscalate := res.Verdict == types.VerdictEscalate &&
		(auditType != types.AuditCodeDelivery || (!hasBlockingDefect && !needsRule1Retry && len(missingHostCmds) == 0))
	verdict := res.Verdict

	if verdict == types.VerdictNeedsHostEvidence && (auditType != types.AuditCodeDelivery || len(missingHostCmds) == 0) {
		verdict = types.VerdictFail
		notes = append(notes, "Rule 2: NEEDS_HOST_EVIDENCE requires audit_type=code_delivery and at least one unfulfilled requested_host_commands entry")
	}
	if (hasBlockingDefect || needsRule1Retry) && !modelEarlyEscalate {
		verdict = types.VerdictFail
	} else if !hasBlockingDefect && !needsRule1Retry && !modelEarlyEscalate && auditType == types.AuditCodeDelivery && len(missingHostCmds) > 0 {
		verdict = types.VerdictNeedsHostEvidence
		notes = append(notes, fmt.Sprintf("Rule 2: waiting on host verification command(s): %v", missingHostCmds))
	} else if verdict == types.VerdictPass && hasPassOnlyBlocker {
		verdict = types.VerdictFail
	}

	// Rule 3: Round cap stalemate escalation (pure NEEDS_HOST_EVIDENCE and triage_only rounds do NOT consume a substantive round).
	consumesRound := verdict != types.VerdictNeedsHostEvidence
	if in.TriageOnly {
		consumesRound = false
		if verdict == types.VerdictPass || verdict == types.VerdictNeedsHostEvidence {
			verdict = types.VerdictFail
			notes = append(notes, "Triage-only alignment round: PASS is forbidden before code implementation; apply agreed minimal fixes, run verification commands, and call formal verify_reverify (triage_only=false).")
		}
	}
	if consumesRound && !modelEarlyEscalate && in.SubstantiveRound >= maxRounds && (hasBlockingDefect || verdict == types.VerdictFail) {
		verdict = types.VerdictEscalate
		notes = append(notes, fmt.Sprintf("Rule 3: reached max_rounds (%d) with unresolved blocking issues; escalating to human", maxRounds))
	}

	res.Verdict = verdict
	if len(notes) > 0 {
		res.GateNotes = append(res.GateNotes, notes...)
	}

	return EvalOutput{
		Result:                   res,
		NeedsRule1Retry:          needsRule1Retry,
		UnverifiedFindingIDs:     unverified,
		ConsumesSubstantiveRound: consumesRound,
		GateNotes:                notes,
		VerifiedStage1Citations:  verifiedStage1,
	}
}

func evaluateOptionSelectionRound(in EvalInput, res *types.RoundResult, evs []types.FileEvidence, maxRounds int, needsRule1Retry bool, unverified []string, notes []string) EvalOutput {
	roster := map[string]bool{}
	for _, id := range in.SubmittedOptionIDs {
		if t := strings.TrimSpace(id); t != "" {
			roster[t] = true
		}
	}

	hasBlocker := false
	allInfeasible := false
	var recAssess *types.OptionAssessment

	// Submitted disk artifacts (e.g. option write-ups on disk) must ALWAYS resolve as workspace disk paths
	// (never skipped as inline and never stripping literal punctuation) and be inspected before PASS.
	for _, reqPath := range in.RequiredInspectPaths {
		rel, missing, ok := canonicalizeWorkspacePath(reqPath, in.WorkspaceRoot, false)
		if !ok {
			hasBlocker = true
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): required artifact %q could not be resolved inside workspace", reqPath))
			continue
		}
		if !evidenceMatchesParsedLoc(evs, parsedLoc{file: rel, missingOnDisk: missing}) {
			hasBlocker = true
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): required artifact %q was not inspected this round", reqPath))
		}
	}

	if res.OptionEvaluation == nil || len(res.OptionEvaluation.Options) == 0 {
		hasBlocker = true
		notes = append(notes, "Rule 2 (option_selection): option_evaluation.options is empty")
	} else {
		oe := res.OptionEvaluation
		assessed := map[string]*types.OptionAssessment{}
		for i := range oe.Options {
			opt := &oe.Options[i]
			assessed[opt.OptionID] = opt
			if IsReservedOptionID(opt.OptionID) {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): option_id %q is reserved and cannot be used as a candidate option", opt.OptionID))
			}
			if len(roster) > 0 && !roster[opt.OptionID] {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): assessed unknown option_id %q not in submitted roster", opt.OptionID))
			}
			// F-010: Require >= 1 inspected codebase_evidence entry per option with exact line-range overlap (tolerance 0).
			evOK := false
			for _, cite := range opt.CodebaseEvidence {
				if pl, ok := parseLocation(cite, in.WorkspaceRoot); ok && !pl.isInline && evidenceMatchesParsedLocWithTolerance(evs, pl, 0) {
					evOK = true
					break
				}
			}
			if !evOK {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): option %q lacks freshly inspected codebase_evidence", opt.OptionID))
			}
		}
		for id := range roster {
			if _, ok := assessed[id]; !ok {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): submitted option %q omitted from option_evaluation.options", id))
			}
		}

		// Check if every assessed option is INFEASIBLE and count genuinely viable tie candidates (F-008, F-009).
		allInfeasible = len(oe.Options) > 0
		for _, opt := range oe.Options {
			if opt.Feasibility != "INFEASIBLE" {
				allInfeasible = false
			}
		}
		if allInfeasible {
			hasBlocker = true
			notes = append(notes, "Rule 2 (option_selection): all submitted options are INFEASIBLE")
		}

		if oe.RecommendedOption != "" {
			recAssess = assessed[oe.RecommendedOption]
		}
	}

	// Count genuinely viable candidates (in roster, non-reserved, non-INFEASIBLE, zero dealbreakers) for F-009.
	viableCount := 0
	if res.OptionEvaluation != nil {
		seenViable := map[string]bool{}
		for _, opt := range res.OptionEvaluation.Options {
			if seenViable[opt.OptionID] || IsReservedOptionID(opt.OptionID) {
				continue
			}
			if len(roster) > 0 && !roster[opt.OptionID] {
				continue
			}
			if opt.Feasibility != "INFEASIBLE" && len(opt.Dealbreakers) == 0 {
				seenViable[opt.OptionID] = true
				viableCount++
			}
		}
	}

	// Validate finding option_id ownership and evaluate shared + recommended-option blockers.
	recID := ""
	if res.OptionEvaluation != nil {
		recID = res.OptionEvaluation.RecommendedOption
	}
	for _, f := range res.Findings {
		oid := strings.TrimSpace(f.OptionID)
		if oid != "" && len(roster) > 0 && !roster[oid] {
			hasBlocker = true
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): finding %s references unknown option_id %q", f.ID, oid))
		}
		if isBlockingSeverity(f.Severity) && isBlockingFindingStatus(f.Status) {
			// Shared findings (OptionID == "") or findings on RecommendedOption block PASS;
			// findings explicitly owned by a rejected option explain why it was rejected.
			if oid == "" || (recID != "" && oid == recID) {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): blocking %s finding %s (option_id=%q) affects recommendation", f.Severity, f.ID, oid))
			}
		}
	}

	// PASS-specific recommendation validation.
	if res.Verdict == types.VerdictPass {
		if in.BudgetExhausted {
			hasBlocker = true
			notes = append(notes, "Rule 2 (option_selection): context/turn hard budget exhausted; cannot auto-PASS")
		}
		if recID == "" || IsReservedOptionID(recID) || recAssess == nil {
			hasBlocker = true
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): recommended_option %q must match a non-reserved submitted option_id", recID))
		} else {
			if recAssess.Feasibility == "INFEASIBLE" {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): recommended_option %q is rated INFEASIBLE", recID))
			}
			if len(recAssess.Dealbreakers) > 0 {
				hasBlocker = true
				notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): recommended_option %q lists non-empty dealbreakers", recID))
			}
		}
	}

	// F-008 & F-009: Early technical-tie ESCALATE requires complete grounded roster coverage
	// (no hasBlocker, no Rule 1 rollback) AND at least 2 viable candidates without dealbreakers!
	modelEarlyEscalate := res.Verdict == types.VerdictEscalate && !hasBlocker && !needsRule1Retry && !allInfeasible && viableCount >= 2
	if res.Verdict == types.VerdictEscalate && !modelEarlyEscalate {
		if allInfeasible {
			notes = append(notes, "Rule 2 (option_selection): early ESCALATE requires viable candidates; forcing FAIL because all submitted options are INFEASIBLE")
		} else if viableCount < 2 {
			notes = append(notes, fmt.Sprintf("Rule 2 (option_selection): early technical-tie ESCALATE requires >=2 viable candidates without dealbreakers (found %d); forcing FAIL", viableCount))
		} else {
			notes = append(notes, "Rule 2 (option_selection): early ESCALATE requires grounded full-roster coverage without unresolved blockers; forcing FAIL")
		}
		hasBlocker = true
	}
	verdict := res.Verdict
	if verdict == types.VerdictNeedsHostEvidence {
		verdict = types.VerdictFail
		notes = append(notes, "Rule 2 (option_selection): NEEDS_HOST_EVIDENCE is not valid for option_selection")
	}
	if (hasBlocker || needsRule1Retry) && !modelEarlyEscalate {
		verdict = types.VerdictFail
	}
	consumesRound := !in.TriageOnly
	if in.TriageOnly && verdict == types.VerdictPass {
		verdict = types.VerdictFail
		notes = append(notes, "Triage-only alignment round: PASS is forbidden in triage_only mode; call formal verify_reverify (triage_only=false) to obtain PASS.")
	}
	if consumesRound && !modelEarlyEscalate && in.SubstantiveRound >= maxRounds && verdict == types.VerdictFail {
		verdict = types.VerdictEscalate
		notes = append(notes, fmt.Sprintf("Rule 3: reached max_rounds (%d); escalating option selection to human", maxRounds))
	}

	res.Verdict = verdict
	if len(notes) > 0 {
		res.GateNotes = append(res.GateNotes, notes...)
	}
	return EvalOutput{
		Result:                   res,
		NeedsRule1Retry:          needsRule1Retry,
		UnverifiedFindingIDs:     unverified,
		ConsumesSubstantiveRound: consumesRound,
		GateNotes:                notes,
	}
}
