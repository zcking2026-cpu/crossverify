package gate

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"

	"crossverify/internal/pathutil"
	"crossverify/internal/types"
)

// PathFactsView provides pure, immutable, pre-captured workspace path resolution
// and regular non-executable doc checks so DecisionEngine.Evaluate performs zero live FS calls.
type PathFactsView interface {
	ResolveWorkspacePath(raw string, stripPunctuation bool) (rel string, missing bool, ok bool)
	IsRegularNonExecDoc(rel string) bool
}

type resolvedPathFact struct {
	rel     string
	missing bool
	ok      bool
}

// CapturedPathFacts is an immutable snapshot of all workspace path resolutions and
// doc-mode file stat checks captured before DecisionEngine.Evaluate executes.
type CapturedPathFacts struct {
	hasWorkspaceRoot   bool
	paths              map[bool]map[string]resolvedPathFact
	regularNonExecDocs map[string]bool
}

func (c *CapturedPathFacts) ResolveWorkspacePath(raw string, stripPunctuation bool) (rel string, missing bool, ok bool) {
	if c == nil || c.paths == nil {
		return "", false, false
	}
	byRaw, exists := c.paths[stripPunctuation]
	if !exists {
		return "", false, false
	}
	hit, okHit := byRaw[raw]
	if !okHit {
		return "", false, false
	}
	return hit.rel, hit.missing, hit.ok
}

func (c *CapturedPathFacts) IsRegularNonExecDoc(rel string) bool {
	if c == nil {
		return false
	}
	if !c.hasWorkspaceRoot {
		return isDocFileExt(rel)
	}
	return c.regularNonExecDocs[filepath.ToSlash(rel)]
}

type emptyPathFactsView struct {
	hasWorkspaceRoot bool
}

func (e emptyPathFactsView) ResolveWorkspacePath(raw string, stripPunctuation bool) (rel string, missing bool, ok bool) {
	if e.hasWorkspaceRoot {
		return "", false, false
	}
	if stripPunctuation {
		raw = strings.TrimSpace(raw)
		raw = strings.Trim(raw, "`\"'")
	}
	if relNorm, okNorm := normalizeCanonicalRelPath(raw); okNorm {
		return relNorm, false, true
	}
	return "", false, false
}

func (e emptyPathFactsView) IsRegularNonExecDoc(rel string) bool {
	if e.hasWorkspaceRoot {
		return false
	}
	return isDocFileExt(rel)
}

type livePathFactsView struct {
	workspaceRoot string
}

func (l livePathFactsView) ResolveWorkspacePath(raw string, stripPunctuation bool) (rel string, missing bool, ok bool) {
	return canonicalizeWorkspacePath(raw, l.workspaceRoot, stripPunctuation)
}

func (l livePathFactsView) IsRegularNonExecDoc(rel string) bool {
	if strings.TrimSpace(l.workspaceRoot) == "" {
		return isDocFileExt(rel)
	}
	if rel == "" {
		return false
	}
	full := filepath.Join(l.workspaceRoot, filepath.FromSlash(rel))
	info, err := os.Lstat(full)
	if err != nil {
		return false
	}
	return info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode()&0o111 == 0)
}

// CapturePathFacts pre-captures all workspace path resolutions (for both stripPunctuation=false
// and stripPunctuation=true) and os.Lstat regular non-exec doc checks from EvalInput before
// DecisionEngine.Evaluate executes.
func CapturePathFacts(in EvalInput) *CapturedPathFacts {
	wsRoot := in.WorkspaceRoot
	hasRoot := strings.TrimSpace(wsRoot) != ""
	facts := &CapturedPathFacts{
		hasWorkspaceRoot: hasRoot,
		paths: map[bool]map[string]resolvedPathFact{
			false: {},
			true:  {},
		},
		regularNonExecDocs: map[string]bool{},
	}

	captureDocStat := func(rel string) {
		if !hasRoot || rel == "" {
			return
		}
		relSlash := filepath.ToSlash(rel)
		if _, seen := facts.regularNonExecDocs[relSlash]; seen {
			return
		}
		full := filepath.Join(wsRoot, filepath.FromSlash(relSlash))
		if info, err := os.Lstat(full); err == nil {
			facts.regularNonExecDocs[relSlash] = info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode()&0o111 == 0)
		} else {
			facts.regularNonExecDocs[relSlash] = false
		}
	}

	captureRaw := func(raw string) {
		for _, strip := range []bool{false, true} {
			if _, seen := facts.paths[strip][raw]; !seen {
				rel, missing, ok := canonicalizeWorkspacePath(raw, wsRoot, strip)
				facts.paths[strip][raw] = resolvedPathFact{rel: rel, missing: missing, ok: ok}
				if ok && !missing && isDocFileExt(rel) {
					captureDocStat(rel)
				}
			}
		}
	}

	captureEvidencePath := func(evPath string) {
		captureRaw(evPath)
		if rel, ok := normalizeCanonicalRelPath(evPath); ok && isDocFileExt(rel) {
			captureDocStat(rel)
		}
	}

	captureLocation := func(loc string) {
		trimmed := strings.TrimSpace(loc)
		trimmedUnq := strings.Trim(trimmed, "`\"'")
		if trimmedUnq == "" {
			return
		}
		low := strings.ToLower(trimmedUnq)
		if strings.HasPrefix(low, "inline:") || low == "inline" {
			return
		}
		captureRaw(loc)
		if trimmed != loc {
			captureRaw(trimmed)
		}
		if hasRoot {
			rawCand := loc
			if len(rawCand) >= 2 && ((rawCand[0] == '`' && rawCand[len(rawCand)-1] == '`') ||
				(rawCand[0] == '"' && rawCand[len(rawCand)-1] == '"') ||
				(rawCand[0] == '\'' && rawCand[len(rawCand)-1] == '\'')) {
				rawCand = rawCand[1 : len(rawCand)-1]
			}
			rawPath, _, _, rawValid := splitLocationLineSuffix(rawCand)
			if !rawValid {
				captureRaw(rawCand)
			} else if rawPath != "" {
				captureRaw(rawPath)
			}
		}
		if pathPart, _, _, valid := splitLocationLineSuffix(trimmedUnq); valid {
			captureRaw(pathPart)
		}
	}

	captureProseEvidence := func(evidence string) {
		if strings.TrimSpace(evidence) == "" {
			return
		}
		captureLocation(evidence)
		matches := stage1LocCiteRe.FindAllStringIndex(evidence, -1)
		for _, m := range matches {
			start, end := m[0], m[1]
			if start >= 3 && evidence[start-3:start] == "://" {
				continue
			}
			tok := evidence[start:end]
			pathPart, _, _, suffixValid := splitLocationLineSuffix(tok)
			if !suffixValid {
				captureRaw(tok)
				continue
			}
			captureRaw(pathPart)
			captureLocation(tok)
		}
		fields := strings.FieldsFunc(evidence, func(r rune) bool {
			switch r {
			case ' ', '\t', '\n', '\r', ',', ';', '(', ')', '[', ']', '{', '}', '`', '"', '\'':
				return true
			}
			return false
		})
		for _, rawTok := range fields {
			tok := strings.TrimRight(rawTok, ".:")
			if tok != "" {
				captureRaw(tok)
			}
		}
	}

	for _, p := range in.FilesInspectedThisRound {
		captureEvidencePath(p)
	}
	for _, ev := range in.InspectedEvidence {
		captureEvidencePath(ev.Path)
	}
	for _, rp := range in.RequiredInspectPaths {
		captureRaw(rp)
	}
	for _, up := range in.PriorUnchangedPaths {
		captureEvidencePath(up)
	}
	for _, vc := range in.PriorVerifiedStage1 {
		captureEvidencePath(vc.Path)
	}
	for _, cp := range in.WorkspaceChangedFiles {
		captureEvidencePath(cp)
	}
	for _, np := range in.WorkspaceNonDocModePaths {
		captureEvidencePath(np)
	}
	for _, fp := range in.FilteredStagedFiles {
		captureEvidencePath(fp)
	}
	for _, sp := range in.InspectedStagedPaths {
		captureEvidencePath(sp)
	}
	for _, sd := range in.InspectedStagedDigests {
		captureEvidencePath(sd.Path)
	}
	for _, f := range in.PriorFindings {
		captureLocation(f.Location)
	}
	for _, s1 := range in.PriorStage1Checks {
		captureProseEvidence(s1.Evidence)
	}
	if in.Result != nil {
		for _, inv := range in.Result.DerivedInvariants {
			captureProseEvidence(inv.SourceRef)
		}
		for _, s1 := range in.Result.Stage1PlanChecks {
			captureProseEvidence(s1.Evidence)
		}
		for _, f := range in.Result.Findings {
			captureLocation(f.Location)
		}
		if in.Result.OptionEvaluation != nil {
			for _, opt := range in.Result.OptionEvaluation.Options {
				for _, cite := range opt.CodebaseEvidence {
					captureLocation(cite)
				}
			}
		}
	}

	return facts
}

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
		return a.ContentLFSHA256 < b.ContentLFSHA256
	})
	dedupEvs := make([]types.FileEvidence, 0, len(evs))
	for _, ev := range evs {
		if len(dedupEvs) > 0 && dedupEvs[len(dedupEvs)-1] == ev {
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
	}

	// Class 2: ExecutedCmds
	type canonExecCmd struct {
		id        string
		cmd       []string
		status    string
		exitCode  int
		outputSHA string
		cmdKey    string
	}
	cmds := make([]canonExecCmd, 0, len(in.ExecutedCmds))
	for _, cr := range in.ExecutedCmds {
		cmds = append(cmds, canonExecCmd{
			id:        cr.CommandID,
			cmd:       slices.Clone(cr.Command),
			status:    cr.Status,
			exitCode:  cr.ExitCode,
			outputSHA: sha256Hex(cr.Output),
			cmdKey:    strings.Join(cr.Command, "\x00"),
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
		return a.cmdKey < b.cmdKey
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
		argvKey   string
	}
	hostCmds := make([]canonHostCmd, 0, len(in.HostCommandOutputs))
	for _, hco := range in.HostCommandOutputs {
		hostCmds = append(hostCmds, canonHostCmd{
			command:   hco.Command,
			argv:      slices.Clone(hco.Argv),
			exitCode:  hco.ExitCode,
			outputSHA: sha256Hex(hco.Output),
			argvKey:   strings.Join(hco.Argv, "\x00"),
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
		return a.argvKey < b.argvKey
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

	// Class 4: InspectedStagedDigests (or legacy InspectedStagedPaths fallback)
	_, _ = io.WriteString(h, "class4:staged_evidence\n")
	if len(in.InspectedStagedDigests) > 0 {
		writeLenStr(h, "digests")
		digests := make([]types.StagedEvidenceDigest, 0, len(in.InspectedStagedDigests))
		for _, sd := range in.InspectedStagedDigests {
			digests = append(digests, types.StagedEvidenceDigest{
				Path:       normDigestPath(sd.Path),
				DiffSHA256: sd.DiffSHA256,
			})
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
		writeIntLine(h, len(dedupDigests))
		for _, sd := range dedupDigests {
			writeLenStr(h, sd.Path)
			writeLenStr(h, sd.DiffSHA256)
		}
	} else if len(in.InspectedStagedPaths) > 0 {
		writeLenStr(h, "legacy_paths")
		paths := make([]string, 0, len(in.InspectedStagedPaths))
		for _, p := range in.InspectedStagedPaths {
			paths = append(paths, normDigestPath(p))
		}
		sort.Strings(paths)
		dedupPaths := make([]string, 0, len(paths))
		for _, p := range paths {
			if len(dedupPaths) > 0 && dedupPaths[len(dedupPaths)-1] == p {
				continue
			}
			dedupPaths = append(dedupPaths, p)
		}
		writeIntLine(h, len(dedupPaths))
		for _, p := range dedupPaths {
			writeLenStr(h, p)
		}
	} else {
		writeLenStr(h, "none")
		writeIntLine(h, 0)
	}

	// Class 5: VerifiedStage1Citations
	cites := make([]types.VerifiedStage1Citation, 0, len(in.VerifiedStage1Citations))
	for _, vc := range in.VerifiedStage1Citations {
		cp := vc
		cp.Path = normDigestPath(vc.Path)
		cites = append(cites, cp)
	}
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
		rawCand := loc
		if len(rawCand) >= 2 && ((rawCand[0] == '`' && rawCand[len(rawCand)-1] == '`') ||
			(rawCand[0] == '"' && rawCand[len(rawCand)-1] == '"') ||
			(rawCand[0] == '\'' && rawCand[len(rawCand)-1] == '\'')) {
			rawCand = rawCand[1 : len(rawCand)-1]
		}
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

// parseLocation parses file:line, file:start-end, file#L42, file#L42-L50, and inline:<section>,
// returning canonical workspace-relative identity and exact line bounds.
// F-008: Prefers an exact literal match on disk (preserving valid boundary whitespace) before
// falling back to whitespace-trimmed model-prose parsing.
func parseLocation(loc, workspaceRoot string) (parsedLoc, bool) {
	return parseLocationWithFacts(loc, livePathFactsView{workspaceRoot: workspaceRoot}, strings.TrimSpace(workspaceRoot) != "")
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

func normalizeEvidencePath(evPath, workspaceRoot string) (string, bool) {
	return normalizeEvidencePathWithFacts(evPath, livePathFactsView{workspaceRoot: workspaceRoot})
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

// extractStage1Locations extracts one or more independent workspace file citations from a
// Stage1Check.Evidence string, supporting both exact single-file paths (including filenames
// containing commas or spaces) and multi-path / natural-language lists (e.g. "a.ts:10 and b.ts:20"
// or "src/index.ts:1. The diff against ...").
func extractStage1Locations(evidence, workspaceRoot string) (locs []parsedLoc, hasInline bool, ok bool) {
	return extractStage1LocationsWithFacts(evidence, livePathFactsView{workspaceRoot: workspaceRoot}, strings.TrimSpace(workspaceRoot) != "")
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

func isDocsOnlyEvidenceWithFacts(evs []types.FileEvidence, facts PathFactsView, nonDocModePaths []string) bool {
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
		if !ev.IsDeletion && facts != nil && !facts.IsRegularNonExecDoc(ev.Path) {
			return false
		}
	}
	return true
}
