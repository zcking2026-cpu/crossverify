package gate

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"

	"crossverify/internal/pathutil"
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

var (
	anchorLineRe    = regexp.MustCompile(`(?i)#L(\d+)(?:-L?(\d+))?$`)
	colonLineRe     = regexp.MustCompile(`:(\d+)(?:-(\d+)|:(\d+))?$`)
	stage1LocCiteRe = regexp.MustCompile(`(?:[A-Za-z0-9_.@+-]+[/\\])*[A-Za-z0-9_.@+-]+(?:\.[A-Za-z0-9_+-]+)?(?::\d+(?:-\d+|:\d+)?|#[Ll]\d+(?:-[Ll]?\d+)?)`)
)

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
