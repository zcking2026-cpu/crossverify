package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/types"
)

// EvidenceDigestInput holds all 5 decision-bearing evidence classes hashed into
// EvalOutput.EvidenceDigest.
type EvidenceDigestInput struct {
	InspectedEvidence       []types.FileEvidence
	ExecutedCmds            []types.ExecutedCommandResult
	HostCommandOutputs      []types.HostCommandOutput
	InspectedStagedDigests  []types.StagedEvidenceDigest
	InspectedStagedPaths    []string
	VerifiedStage1Citations []types.VerifiedStage1Citation
}

var (
	anchorLineRe    = regexp.MustCompile(`(?i)#L(\d+)(?:-L?(\d+))?$`)
	colonLineRe     = regexp.MustCompile(`:(\d+)(?:-(\d+)|:(\d+))?$`)
	stage1LocCiteRe = regexp.MustCompile(`(?:[A-Za-z0-9_.@+-]+[/\\])*[A-Za-z0-9_.@+-]+(?:\.[A-Za-z0-9_+-]+)?(?::\d+(?:-\d+|:\d+)?|#[Ll]\d+(?:-[Ll]?\d+)?)`)
)

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func writeLenStr(w io.Writer, s string) {
	_, _ = fmt.Fprintf(w, "%d:%s\n", len(s), s)
}

func writeIntLine(w io.Writer, n int) {
	_, _ = fmt.Fprintf(w, "i:%d\n", n)
}

func normDigestPath(raw string) string {
	if rel, ok := normalizeCanonicalRelPath(raw); ok {
		return rel
	}
	return filepath.ToSlash(raw)
}

func cloneCanonicalLineRanges(in []types.LineRange) []types.LineRange {
	if len(in) == 0 {
		return nil
	}
	cp := slices.Clone(in)
	sort.Slice(cp, func(i, j int) bool {
		if cp[i].StartLine != cp[j].StartLine {
			return cp[i].StartLine < cp[j].StartLine
		}
		return cp[i].EndLine < cp[j].EndLine
	})
	return cp
}

func compareLineRanges(a, b []types.LineRange) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	for i := range a {
		if a[i].StartLine != b[i].StartLine {
			if a[i].StartLine < b[i].StartLine {
				return -1
			}
			return 1
		}
		if a[i].EndLine != b[i].EndLine {
			if a[i].EndLine < b[i].EndLine {
				return -1
			}
			return 1
		}
	}
	return 0
}

func equalFileEvidence(a, b types.FileEvidence) bool {
	return a.Path == b.Path &&
		a.StartLine == b.StartLine &&
		a.EndLine == b.EndLine &&
		a.IsDeletion == b.IsDeletion &&
		a.Source == b.Source &&
		a.ContentSHA256 == b.ContentSHA256 &&
		a.ContentLFSHA256 == b.ContentLFSHA256 &&
		a.SourceContentSHA256 == b.SourceContentSHA256 &&
		a.SourceLFSHA256 == b.SourceLFSHA256 &&
		slices.Equal(a.VisibleLineRanges, b.VisibleLineRanges) &&
		slices.Equal(a.RedactedLineRanges, b.RedactedLineRanges)
}

// ComputeEvidenceDigest returns a deterministic SHA-256 hex digest covering all 5
// decision-bearing evidence classes, canonically sorted so input order does not alter the digest.
func ComputeEvidenceDigest(in EvidenceDigestInput) string {
	h := sha256.New()
	_, _ = io.WriteString(h, "crossverify:evidence_digest:v2\n")

	// Class 1: InspectedEvidence
	evs := make([]types.FileEvidence, 0, len(in.InspectedEvidence))
	for _, ev := range in.InspectedEvidence {
		cp := ev
		cp.Path = normDigestPath(ev.Path)
		cp.VisibleLineRanges = cloneCanonicalLineRanges(ev.VisibleLineRanges)
		cp.RedactedLineRanges = cloneCanonicalLineRanges(ev.RedactedLineRanges)
		evs = append(evs, cp)
	}
	sort.Slice(evs, func(i, j int) bool {
		a, b := evs[i], evs[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.EndLine != b.EndLine {
			return a.EndLine < b.EndLine
		}
		if a.IsDeletion != b.IsDeletion {
			return !a.IsDeletion && b.IsDeletion
		}
		if a.Source != b.Source {
			return a.Source < b.Source
		}
		if a.ContentSHA256 != b.ContentSHA256 {
			return a.ContentSHA256 < b.ContentSHA256
		}
		if a.ContentLFSHA256 != b.ContentLFSHA256 {
			return a.ContentLFSHA256 < b.ContentLFSHA256
		}
		if a.SourceContentSHA256 != b.SourceContentSHA256 {
			return a.SourceContentSHA256 < b.SourceContentSHA256
		}
		if a.SourceLFSHA256 != b.SourceLFSHA256 {
			return a.SourceLFSHA256 < b.SourceLFSHA256
		}
		if cmp := compareLineRanges(a.VisibleLineRanges, b.VisibleLineRanges); cmp != 0 {
			return cmp < 0
		}
		return compareLineRanges(a.RedactedLineRanges, b.RedactedLineRanges) < 0
	})
	dedupEvs := make([]types.FileEvidence, 0, len(evs))
	for _, ev := range evs {
		if len(dedupEvs) > 0 && equalFileEvidence(dedupEvs[len(dedupEvs)-1], ev) {
			continue
		}
		dedupEvs = append(dedupEvs, ev)
	}
	_, _ = io.WriteString(h, "class1:inspected_evidence\n")
	writeIntLine(h, len(dedupEvs))
	for _, ev := range dedupEvs {
		writeLenStr(h, ev.Path)
		writeIntLine(h, ev.StartLine)
		writeIntLine(h, ev.EndLine)
		if ev.IsDeletion {
			writeLenStr(h, "del:1")
		} else {
			writeLenStr(h, "del:0")
		}
		writeLenStr(h, ev.Source)
		writeLenStr(h, ev.ContentSHA256)
		writeLenStr(h, ev.ContentLFSHA256)
		if ev.SourceContentSHA256 != "" || ev.SourceLFSHA256 != "" {
			writeLenStr(h, "src_sha:"+ev.SourceContentSHA256)
			writeLenStr(h, "src_lf:"+ev.SourceLFSHA256)
		}
		if len(ev.VisibleLineRanges) > 0 {
			writeLenStr(h, "vis")
			writeIntLine(h, len(ev.VisibleLineRanges))
			for _, r := range ev.VisibleLineRanges {
				writeIntLine(h, r.StartLine)
				writeIntLine(h, r.EndLine)
			}
		}
		if len(ev.RedactedLineRanges) > 0 {
			writeLenStr(h, "red")
			writeIntLine(h, len(ev.RedactedLineRanges))
			for _, r := range ev.RedactedLineRanges {
				writeIntLine(h, r.StartLine)
				writeIntLine(h, r.EndLine)
			}
		}
	}

	// Class 2: ExecutedCmds
	type canonExecCmd struct {
		id        string
		cmd       []string
		status    string
		exitCode  int
		outputSHA string
	}
	cmds := make([]canonExecCmd, 0, len(in.ExecutedCmds))
	for _, cr := range in.ExecutedCmds {
		cmds = append(cmds, canonExecCmd{
			id:        cr.CommandID,
			cmd:       slices.Clone(cr.Command),
			status:    cr.Status,
			exitCode:  cr.ExitCode,
			outputSHA: sha256Hex(cr.Output),
		})
	}
	sort.Slice(cmds, func(i, j int) bool {
		a, b := cmds[i], cmds[j]
		if a.id != b.id {
			return a.id < b.id
		}
		if a.status != b.status {
			return a.status < b.status
		}
		if a.exitCode != b.exitCode {
			return a.exitCode < b.exitCode
		}
		if a.outputSHA != b.outputSHA {
			return a.outputSHA < b.outputSHA
		}
		return slices.Compare(a.cmd, b.cmd) < 0
	})
	dedupCmds := make([]canonExecCmd, 0, len(cmds))
	for _, c := range cmds {
		if len(dedupCmds) > 0 {
			prev := dedupCmds[len(dedupCmds)-1]
			if prev.id == c.id && prev.status == c.status && prev.exitCode == c.exitCode &&
				prev.outputSHA == c.outputSHA && slices.Equal(prev.cmd, c.cmd) {
				continue
			}
		}
		dedupCmds = append(dedupCmds, c)
	}
	_, _ = io.WriteString(h, "class2:executed_cmds\n")
	writeIntLine(h, len(dedupCmds))
	for _, c := range dedupCmds {
		writeLenStr(h, c.id)
		writeLenStr(h, c.status)
		writeIntLine(h, c.exitCode)
		writeIntLine(h, len(c.cmd))
		for _, arg := range c.cmd {
			writeLenStr(h, arg)
		}
		writeLenStr(h, c.outputSHA)
	}

	// Class 3: HostCommandOutputs
	type canonHostCmd struct {
		command   string
		argv      []string
		exitCode  int
		outputSHA string
	}
	hostCmds := make([]canonHostCmd, 0, len(in.HostCommandOutputs))
	for _, hco := range in.HostCommandOutputs {
		hostCmds = append(hostCmds, canonHostCmd{
			command:   hco.Command,
			argv:      slices.Clone(hco.Argv),
			exitCode:  hco.ExitCode,
			outputSHA: sha256Hex(hco.Output),
		})
	}
	sort.Slice(hostCmds, func(i, j int) bool {
		a, b := hostCmds[i], hostCmds[j]
		if a.command != b.command {
			return a.command < b.command
		}
		if a.exitCode != b.exitCode {
			return a.exitCode < b.exitCode
		}
		if a.outputSHA != b.outputSHA {
			return a.outputSHA < b.outputSHA
		}
		return slices.Compare(a.argv, b.argv) < 0
	})
	dedupHost := make([]canonHostCmd, 0, len(hostCmds))
	for _, hc := range hostCmds {
		if len(dedupHost) > 0 {
			prev := dedupHost[len(dedupHost)-1]
			if prev.command == hc.command && prev.exitCode == hc.exitCode &&
				prev.outputSHA == hc.outputSHA && slices.Equal(prev.argv, hc.argv) {
				continue
			}
		}
		dedupHost = append(dedupHost, hc)
	}
	_, _ = io.WriteString(h, "class3:host_command_outputs\n")
	writeIntLine(h, len(dedupHost))
	for _, hc := range dedupHost {
		writeLenStr(h, hc.command)
		writeIntLine(h, len(hc.argv))
		for _, arg := range hc.argv {
			writeLenStr(h, arg)
		}
		writeIntLine(h, hc.exitCode)
		writeLenStr(h, hc.outputSHA)
	}

	// Class 4: InspectedStagedDigests + any InspectedStagedPaths not covered by InspectedStagedDigests
	_, _ = io.WriteString(h, "class4:staged_evidence\n")
	digests := make([]types.StagedEvidenceDigest, 0, len(in.InspectedStagedDigests))
	coveredByDigest := map[string]bool{}
	for _, sd := range in.InspectedStagedDigests {
		norm := normDigestPath(sd.Path)
		digests = append(digests, types.StagedEvidenceDigest{
			Path:       norm,
			DiffSHA256: sd.DiffSHA256,
		})
		if norm != "" {
			coveredByDigest[norm] = true
		}
	}
	sort.Slice(digests, func(i, j int) bool {
		if digests[i].Path != digests[j].Path {
			return digests[i].Path < digests[j].Path
		}
		return digests[i].DiffSHA256 < digests[j].DiffSHA256
	})
	dedupDigests := make([]types.StagedEvidenceDigest, 0, len(digests))
	for _, sd := range digests {
		if len(dedupDigests) > 0 && dedupDigests[len(dedupDigests)-1] == sd {
			continue
		}
		dedupDigests = append(dedupDigests, sd)
	}
	uncoveredPaths := make([]string, 0, len(in.InspectedStagedPaths))
	for _, p := range in.InspectedStagedPaths {
		norm := normDigestPath(p)
		if !coveredByDigest[norm] {
			uncoveredPaths = append(uncoveredPaths, norm)
		}
	}
	sort.Strings(uncoveredPaths)
	dedupUncovered := make([]string, 0, len(uncoveredPaths))
	for _, p := range uncoveredPaths {
		if len(dedupUncovered) > 0 && dedupUncovered[len(dedupUncovered)-1] == p {
			continue
		}
		dedupUncovered = append(dedupUncovered, p)
	}
	writeIntLine(h, len(dedupDigests))
	for _, sd := range dedupDigests {
		writeLenStr(h, sd.Path)
		writeLenStr(h, sd.DiffSHA256)
	}
	writeIntLine(h, len(dedupUncovered))
	for _, p := range dedupUncovered {
		writeLenStr(h, p)
	}

	// Class 5: VerifiedStage1Citations
	cites := make([]types.VerifiedStage1Citation, 0, len(in.VerifiedStage1Citations))
	for _, vc := range in.VerifiedStage1Citations {
		cp := vc
		cp.Path = normDigestPath(vc.Path)
		cites = append(cites, cp)
	}
	sortVerifiedStage1Citations(cites)
	dedupCites := make([]types.VerifiedStage1Citation, 0, len(cites))
	for _, vc := range cites {
		if len(dedupCites) > 0 && dedupCites[len(dedupCites)-1] == vc {
			continue
		}
		dedupCites = append(dedupCites, vc)
	}
	_, _ = io.WriteString(h, "class5:verified_stage1_citations\n")
	writeIntLine(h, len(dedupCites))
	for _, vc := range dedupCites {
		writeLenStr(h, vc.Path)
		writeIntLine(h, vc.StartLine)
		writeIntLine(h, vc.EndLine)
		writeLenStr(h, vc.ContentSHA256)
	}

	return hex.EncodeToString(h.Sum(nil))
}

func sortVerifiedStage1Citations(cites []types.VerifiedStage1Citation) {
	sort.Slice(cites, func(i, j int) bool {
		a, b := cites[i], cites[j]
		if a.Path != b.Path {
			return a.Path < b.Path
		}
		if a.StartLine != b.StartLine {
			return a.StartLine < b.StartLine
		}
		if a.EndLine != b.EndLine {
			return a.EndLine < b.EndLine
		}
		return a.ContentSHA256 < b.ContentSHA256
	})
}

func stage1CiteKey(path string, startLine, endLine int) string {
	return fmt.Sprintf("%s\x00%d\x00%d", path, startLine, endLine)
}

func rangesOverlap(startA, endA, startB, endB, tolerance int) bool {
	if startA == 0 || startB == 0 {
		return true
	}
	if endA < startA {
		endA = startA
	}
	if endB < startB {
		endB = startB
	}
	return startA-tolerance <= endB && startB-tolerance <= endA
}

func stripMatchingOuterQuotes(s string) string {
	if len(s) >= 2 && ((s[0] == '`' && s[len(s)-1] == '`') ||
		(s[0] == '"' && s[len(s)-1] == '"') ||
		(s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func splitStage1Fields(evidence string) []string {
	return strings.FieldsFunc(evidence, func(r rune) bool {
		switch r {
		case ' ', '\t', '\n', '\r', ',', ';', '(', ')', '[', ']', '{', '}', '`', '"', '\'':
			return true
		}
		return false
	})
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

func normalizeEvidencePathWithFacts(evPath string, facts PathFactsView) (string, bool) {
	// Sandbox tools already resolve symlinks at read/diff time into canonical workspace-relative paths.
	// Keeping relative evidence paths purely lexical prevents a mid-round regular-file -> symlink swap
	// from transferring earlier line evidence onto a different target file!
	if rel, ok := normalizeCanonicalRelPath(evPath); ok {
		return rel, true
	}
	if facts == nil {
		return "", false
	}
	rel, _, ok := facts.ResolveWorkspacePath(evPath, false)
	return rel, ok
}

type parsedLoc struct {
	file          string
	startLine     int
	endLine       int
	isInline      bool
	missingOnDisk bool
}

func parseLocationWithFacts(loc string, facts PathFactsView, hasWorkspaceRoot bool) (parsedLoc, bool) {
	trimmed := strings.TrimSpace(loc)
	trimmedUnq := strings.Trim(trimmed, "`\"'")
	if trimmedUnq == "" {
		return parsedLoc{}, false
	}
	low := strings.ToLower(trimmedUnq)
	if strings.HasPrefix(low, "inline:") || low == "inline" {
		return parsedLoc{file: low, isInline: true}, true
	}

	if hasWorkspaceRoot && facts != nil {
		rawCand := stripMatchingOuterQuotes(loc)
		rawPath, rawStart, rawEnd, rawValid := splitLocationLineSuffix(rawCand)
		if !rawValid {
			// Only accept an unsplit literal filename if that exact path literally exists on disk.
			if relSlash, missing, ok := facts.ResolveWorkspacePath(rawCand, false); ok && !missing {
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
			if relSlash, missing, ok := facts.ResolveWorkspacePath(rawPath, false); ok {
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

	if facts == nil {
		return parsedLoc{}, false
	}
	pathPart, startLine, endLine, valid := splitLocationLineSuffix(trimmedUnq)
	if !valid {
		return parsedLoc{}, false
	}
	relSlash, missing, ok := facts.ResolveWorkspacePath(pathPart, true)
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

func buildEffectiveEvidenceWithFacts(in EvalInput, facts PathFactsView) []types.FileEvidence {
	var out []types.FileEvidence
	for _, ev := range in.InspectedEvidence {
		cp := ev
		if rel, ok := normalizeEvidencePathWithFacts(ev.Path, facts); ok {
			cp.Path = rel
			out = append(out, cp)
		}
	}
	if len(out) == 0 && len(in.FilesInspectedThisRound) > 0 {
		for _, p := range in.FilesInspectedThisRound {
			if rel, ok := normalizeEvidencePathWithFacts(p, facts); ok {
				out = append(out, types.FileEvidence{Path: rel, Source: "read_file"})
			}
		}
	}
	return out
}

func looksLikeWorkspacePathTokenWithFacts(pathPart string, facts PathFactsView, hasWorkspaceRoot bool) bool {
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
	if hasWorkspaceRoot && facts != nil {
		if _, missing, ok := facts.ResolveWorkspacePath(pathPart, false); ok && !missing {
			return true
		}
	}
	return false
}

func extractStage1LocationsWithFacts(evidence string, facts PathFactsView, hasWorkspaceRoot bool) (locs []parsedLoc, hasInline bool, ok bool) {
	evTrim := strings.TrimSpace(evidence)
	if evTrim == "" {
		return nil, false, true
	}

	// Fast path: exact inline marker, exact existing file on disk (preserving literal spaces/commas),
	// or a single delimiter-free token (including deleted/uninspected single paths), unless trailing
	// prose punctuation (e.g. "app.go:10.") prevented line-suffix parsing.
	if pl, parsed := parseLocationWithFacts(evidence, facts, hasWorkspaceRoot); parsed {
		if pl.isInline {
			return nil, true, true
		}
		existsOnDisk := hasWorkspaceRoot && !pl.missingOnDisk
		if existsOnDisk || (!strings.ContainsAny(evTrim, " \t,;()[]{}\n\r") && !(pl.startLine == 0 && stage1LocCiteRe.MatchString(evTrim))) {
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
			if looksLikeWorkspacePathTokenWithFacts(tok, facts, hasWorkspaceRoot) {
				return nil, false, false
			}
			continue
		}
		if !looksLikeWorkspacePathTokenWithFacts(pathPart, facts, hasWorkspaceRoot) {
			continue
		}
		pl, parsed := parseLocationWithFacts(tok, facts, hasWorkspaceRoot)
		if !parsed {
			return nil, false, false
		}
		addLoc(pl)
	}
	if len(locs) > 0 {
		return locs, false, true
	}

	// Fallback for comma/whitespace-separated bare file paths without :line suffixes (must resolve to files on disk).
	for _, rawTok := range splitStage1Fields(evidence) {
		tok := strings.TrimRight(rawTok, ".:")
		if tok == "" {
			continue
		}
		if strings.Contains(tok, "../") || strings.Contains(tok, `..\`) {
			return nil, false, false
		}
		if !looksLikeWorkspacePathTokenWithFacts(tok, facts, hasWorkspaceRoot) {
			continue
		}
		if facts != nil {
			if rel, missing, okPath := facts.ResolveWorkspacePath(tok, false); okPath && !missing {
				addLoc(parsedLoc{file: rel, missingOnDisk: false})
			}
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

// ExtractCitedWorkspacePathsWithFacts returns canonically sorted unique workspace-relative
// file paths referenced in Stage1PlanChecks.Evidence using pre-captured PathFactsView
// (performing zero live filesystem I/O when facts is supplied).
func ExtractCitedWorkspacePathsWithFacts(checks []types.Stage1Check, facts PathFactsView) []string {
	hasWorkspaceRoot := factsHasWorkspaceRoot(facts)
	if facts == nil {
		facts = emptyPathFactsView{hasWorkspaceRoot: false}
	}
	seen := map[string]bool{}
	var out []string
	for _, s1 := range checks {
		locs, _, ok := extractStage1LocationsWithFacts(s1.Evidence, facts, hasWorkspaceRoot)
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
	sort.Strings(out)
	return out
}

func strictRangesOverlap(startA, endA, startB, endB int) bool {
	if startA <= 0 || startB <= 0 {
		return false
	}
	if endA < startA {
		endA = startA
	}
	if endB < startB {
		endB = startB
	}
	return startA <= endB && startB <= endA
}

func evidenceMatchesParsedLoc(evs []types.FileEvidence, target parsedLoc) bool {
	return evidenceMatchesParsedLocWithTolerance(evs, target, 5)
}

func evidenceMatchesParsedLocWithTolerance(evs []types.FileEvidence, target parsedLoc, tolerance int) bool {
	if target.isInline || target.file == "" {
		return false
	}
	// Pass 1: Zero-tolerance denial against ANY RedactedLineRanges on the target file across
	// all matching FileEvidence entries, even if an adjacent visible line lies +-1..5 lines away.
	if !target.missingOnDisk && target.startLine > 0 {
		for _, ev := range evs {
			if ev.Path != target.file || ev.IsDeletion {
				continue
			}
			for _, rr := range ev.RedactedLineRanges {
				if strictRangesOverlap(rr.StartLine, rr.EndLine, target.startLine, target.endLine) {
					return false
				}
			}
		}
	}

	// Pass 2: Match against VisibleLineRanges when populated, refusing all-redacted records,
	// while preserving legacy [StartLine, EndLine] matching when both range slices are empty.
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
		if len(ev.VisibleLineRanges) > 0 {
			if target.startLine == 0 {
				return true
			}
			for _, vr := range ev.VisibleLineRanges {
				if vr.StartLine > 0 && rangesOverlap(vr.StartLine, vr.EndLine, target.startLine, target.endLine, tolerance) {
					return true
				}
			}
			continue
		}
		if len(ev.RedactedLineRanges) > 0 {
			continue
		}
		if rangesOverlap(ev.StartLine, ev.EndLine, target.startLine, target.endLine, tolerance) {
			return true
		}
	}
	return false
}
