package gate

import (
	"os"
	"path/filepath"
	"runtime"
	"sort"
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

type workspaceRootAwareFacts interface {
	HasWorkspaceRoot() bool
}

func factsHasWorkspaceRoot(facts PathFactsView) bool {
	if facts == nil {
		return false
	}
	if aware, ok := facts.(workspaceRootAwareFacts); ok {
		return aware.HasWorkspaceRoot()
	}
	return true
}

type resolvedPathFact struct {
	rel     string
	missing bool
	ok      bool
}

// CapturedPathFacts is an immutable snapshot of all workspace path resolutions and
// doc-mode file stat checks captured before DecisionEngine.Evaluate executes.
type CapturedPathFacts struct {
	wsRoot             string
	hasWorkspaceRoot   bool
	paths              map[bool]map[string]resolvedPathFact
	regularNonExecDocs map[string]bool
}

func newCapturedPathFacts(wsRoot string) *CapturedPathFacts {
	return &CapturedPathFacts{
		wsRoot:           wsRoot,
		hasWorkspaceRoot: strings.TrimSpace(wsRoot) != "",
		paths: map[bool]map[string]resolvedPathFact{
			false: {},
			true:  {},
		},
		regularNonExecDocs: map[string]bool{},
	}
}

func (c *CapturedPathFacts) HasWorkspaceRoot() bool {
	return c != nil && c.hasWorkspaceRoot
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

func (c *CapturedPathFacts) captureDocStat(rel string) {
	if !c.hasWorkspaceRoot || rel == "" {
		return
	}
	relSlash := filepath.ToSlash(rel)
	if _, seen := c.regularNonExecDocs[relSlash]; seen {
		return
	}
	full := filepath.Join(c.wsRoot, filepath.FromSlash(relSlash))
	if info, err := os.Lstat(full); err == nil {
		c.regularNonExecDocs[relSlash] = info.Mode().IsRegular() && (runtime.GOOS == "windows" || info.Mode()&0o111 == 0)
	} else {
		c.regularNonExecDocs[relSlash] = false
	}
}

func (c *CapturedPathFacts) captureRaw(raw string) {
	for _, strip := range []bool{false, true} {
		if _, seen := c.paths[strip][raw]; !seen {
			rel, missing, ok := canonicalizeWorkspacePath(raw, c.wsRoot, strip)
			c.paths[strip][raw] = resolvedPathFact{rel: rel, missing: missing, ok: ok}
			if ok && !missing && isDocFileExt(rel) {
				c.captureDocStat(rel)
			}
		}
	}
}

func (c *CapturedPathFacts) captureEvidencePath(evPath string) {
	c.captureRaw(evPath)
	if rel, ok := normalizeCanonicalRelPath(evPath); ok && isDocFileExt(rel) {
		c.captureDocStat(rel)
	}
}

func (c *CapturedPathFacts) captureLocation(loc string) {
	trimmed := strings.TrimSpace(loc)
	trimmedUnq := strings.Trim(trimmed, "`\"'")
	if trimmedUnq == "" {
		return
	}
	low := strings.ToLower(trimmedUnq)
	if strings.HasPrefix(low, "inline:") || low == "inline" {
		return
	}
	c.captureRaw(loc)
	if trimmed != loc {
		c.captureRaw(trimmed)
	}
	if c.hasWorkspaceRoot {
		rawCand := stripMatchingOuterQuotes(loc)
		rawPath, _, _, rawValid := splitLocationLineSuffix(rawCand)
		if !rawValid {
			c.captureRaw(rawCand)
		} else if rawPath != "" {
			c.captureRaw(rawPath)
		}
	}
	if pathPart, _, _, valid := splitLocationLineSuffix(trimmedUnq); valid {
		c.captureRaw(pathPart)
	}
}

func (c *CapturedPathFacts) captureProseEvidence(evidence string) {
	if strings.TrimSpace(evidence) == "" {
		return
	}
	c.captureLocation(evidence)
	matches := stage1LocCiteRe.FindAllStringIndex(evidence, -1)
	for _, m := range matches {
		start, end := m[0], m[1]
		if start >= 3 && evidence[start-3:start] == "://" {
			continue
		}
		tok := evidence[start:end]
		pathPart, _, _, suffixValid := splitLocationLineSuffix(tok)
		if !suffixValid {
			c.captureRaw(tok)
			continue
		}
		c.captureRaw(pathPart)
		c.captureLocation(tok)
	}
	for _, rawTok := range splitStage1Fields(evidence) {
		tok := strings.TrimRight(rawTok, ".:")
		if tok != "" {
			c.captureRaw(tok)
		}
	}
}

type emptyPathFactsView struct {
	hasWorkspaceRoot bool
}

func (e emptyPathFactsView) HasWorkspaceRoot() bool {
	return e.hasWorkspaceRoot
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

func (l livePathFactsView) HasWorkspaceRoot() bool {
	return strings.TrimSpace(l.workspaceRoot) != ""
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
	facts := newCapturedPathFacts(in.WorkspaceRoot)

	for _, p := range in.FilesInspectedThisRound {
		facts.captureEvidencePath(p)
	}
	for _, ev := range in.InspectedEvidence {
		facts.captureEvidencePath(ev.Path)
	}
	for _, rp := range in.RequiredInspectPaths {
		facts.captureRaw(rp)
	}
	for _, up := range in.PriorUnchangedPaths {
		facts.captureEvidencePath(up)
	}
	for _, vc := range in.PriorVerifiedStage1 {
		facts.captureEvidencePath(vc.Path)
	}
	for _, cp := range in.WorkspaceChangedFiles {
		facts.captureEvidencePath(cp)
	}
	for _, np := range in.WorkspaceNonDocModePaths {
		facts.captureEvidencePath(np)
	}
	for _, fp := range in.FilteredStagedFiles {
		facts.captureEvidencePath(fp)
	}
	for _, sp := range in.InspectedStagedPaths {
		facts.captureEvidencePath(sp)
	}
	for _, sd := range in.InspectedStagedDigests {
		facts.captureEvidencePath(sd.Path)
	}
	for _, f := range in.PriorFindings {
		facts.captureLocation(f.Location)
	}
	for _, s1 := range in.PriorStage1Checks {
		facts.captureProseEvidence(s1.Evidence)
	}
	if in.Result != nil {
		for _, inv := range in.Result.DerivedInvariants {
			facts.captureProseEvidence(inv.SourceRef)
		}
		for _, s1 := range in.Result.Stage1PlanChecks {
			facts.captureProseEvidence(s1.Evidence)
		}
		for _, f := range in.Result.Findings {
			facts.captureLocation(f.Location)
		}
		if in.Result.OptionEvaluation != nil {
			for _, opt := range in.Result.OptionEvaluation.Options {
				for _, cite := range opt.CodebaseEvidence {
					facts.captureLocation(cite)
				}
			}
		}
	}

	return facts
}

// CaptureSynthPathFacts pre-captures all workspace path resolutions needed by
// SynthesizeMultiModelWithFacts so multi-model synthesis executes zero live FS I/O.
func CaptureSynthPathFacts(workspaceRoot string, results map[string]*types.RoundResult) *CapturedPathFacts {
	facts := newCapturedPathFacts(workspaceRoot)
	if len(results) == 0 {
		return facts
	}
	aliases := make([]string, 0, len(results))
	for k := range results {
		aliases = append(aliases, k)
	}
	sort.Strings(aliases)
	for _, alias := range aliases {
		res := results[alias]
		if res == nil {
			continue
		}
		for _, f := range res.Findings {
			facts.captureLocation(f.Location)
		}
	}
	return facts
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

func normalizeEvidencePath(evPath, workspaceRoot string) (string, bool) {
	return normalizeEvidencePathWithFacts(evPath, livePathFactsView{workspaceRoot: workspaceRoot})
}

// parseLocation parses file:line, file:start-end, file#L42, file#L42-L50, and inline:<section>,
// returning canonical workspace-relative identity and exact line bounds.
// F-008: Prefers an exact literal match on disk (preserving valid boundary whitespace) before
// falling back to whitespace-trimmed model-prose parsing.
func parseLocation(loc, workspaceRoot string) (parsedLoc, bool) {
	return parseLocationWithFacts(loc, livePathFactsView{workspaceRoot: workspaceRoot}, strings.TrimSpace(workspaceRoot) != "")
}

// extractStage1Locations extracts one or more independent workspace file citations from a
// Stage1Check.Evidence string, supporting both exact single-file paths (including filenames
// containing commas or spaces) and multi-path / natural-language lists (e.g. "a.ts:10 and b.ts:20"
// or "src/index.ts:1. The diff against ...").
func extractStage1Locations(evidence, workspaceRoot string) (locs []parsedLoc, hasInline bool, ok bool) {
	return extractStage1LocationsWithFacts(evidence, livePathFactsView{workspaceRoot: workspaceRoot}, strings.TrimSpace(workspaceRoot) != "")
}

// ExtractCitedWorkspacePaths returns canonically sorted unique workspace-relative file paths
// referenced in Stage1PlanChecks.Evidence.
func ExtractCitedWorkspacePaths(checks []types.Stage1Check, workspaceRoot string) []string {
	return ExtractCitedWorkspacePathsWithFacts(checks, livePathFactsView{workspaceRoot: workspaceRoot})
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
