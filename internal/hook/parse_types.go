package hook

import (
	"regexp"
	"strconv"
	"strings"
)

type ShellDialect string

const (
	DialectAuto       ShellDialect = "auto"
	DialectPOSIX      ShellDialect = "posix"
	DialectPowerShell ShellDialect = "powershell"
	DialectCmd        ShellDialect = "cmd"
)

type ParseContext struct {
	BaseDir         string
	HostDialect     ShellDialect
	RepoKeyResolver func(dir string, opts GitTargetOptions) (repoKey string, commonKey string)
}

func encodeRepoKeyPart(s string) string {
	return strconv.Itoa(len(s)) + ":" + s
}

type ParseStatus string

const (
	ParseOKNonGated  ParseStatus = "ok_non_gated"
	ParseOKGated     ParseStatus = "ok_gated"
	ParseUnsupported ParseStatus = "unsupported"
)

type DenialCode string

const (
	DenialNone                   DenialCode = ""
	DenialSelfApprovalForbidden  DenialCode = "SELF_APPROVAL_FORBIDDEN"
	DenialUnsupportedSyntax      DenialCode = "UNSUPPORTED_SYNTAX"
	DenialSyntaxUnclosedQuote    DenialCode = "SYNTAX_UNCLOSED_QUOTE"
	DenialSyntaxWrapperDepth     DenialCode = "SYNTAX_WRAPPER_DEPTH"
	DenialSyntaxOpaqueExec       DenialCode = "SYNTAX_OPAQUE_EXEC"
	DenialSyntaxDynamicExec      DenialCode = "SYNTAX_DYNAMIC_EXEC"
	DenialSyntaxDynamicGitSubcmd DenialCode = "SYNTAX_DYNAMIC_GIT_SUBCMD"
	DenialSyntaxDynamicAlias     DenialCode = "SYNTAX_DYNAMIC_ALIAS"
	DenialSyntaxPipeToShell      DenialCode = "SYNTAX_PIPE_TO_SHELL"
	DenialSyntaxDialectAmbiguity DenialCode = "SYNTAX_DIALECT_AMBIGUITY"
	DenialChainedMutation        DenialCode = "CHAINED_MUTATION"

	// PreToolUse payload validation denial codes
	DenialPayloadUnreadable DenialCode = "PAYLOAD_UNREADABLE"
	DenialPayloadTruncated  DenialCode = "PAYLOAD_TRUNCATED"
	DenialMalformedPayload  DenialCode = "MALFORMED_PAYLOAD"

	// Authorization / verification denial codes (Authorizer)
	DenialUnsupportedAction      DenialCode = "UNSUPPORTED_ACTION"
	DenialGitTargetError         DenialCode = "GIT_TARGET_ERROR"
	DenialNoValidPass            DenialCode = "NO_VALID_PASS"
	DenialGitUnavailablePass     DenialCode = "GIT_UNAVAILABLE_PASS"
	DenialPartialCommit          DenialCode = "PARTIAL_COMMIT"
	DenialIndexWorktreeDiverged  DenialCode = "INDEX_WORKTREE_DIVERGED"
	DenialSnapshotMismatch       DenialCode = "SNAPSHOT_MISMATCH"
	DenialFileDeleted            DenialCode = "FILE_DELETED"
	DenialRenameUnreviewed       DenialCode = "RENAME_UNREVIEWED"
	DenialReviewedChangeUnstaged DenialCode = "REVIEWED_CHANGE_UNSTAGED"
	DenialReviewedChangeDropped  DenialCode = "REVIEWED_CHANGE_DROPPED"
	DenialRefUnresolvable        DenialCode = "REF_UNRESOLVABLE"
	DenialRefMismatch            DenialCode = "REF_MISMATCH"
	DenialOverrideInvalid        DenialCode = "OVERRIDE_INVALID"
	DenialOverrideExpired        DenialCode = "OVERRIDE_EXPIRED"
	DenialOverrideRevoked        DenialCode = "OVERRIDE_REVOKED"
	DenialOverrideActionMismatch DenialCode = "OVERRIDE_ACTION_MISMATCH"
	DenialOverrideRepoMismatch   DenialCode = "OVERRIDE_REPO_MISMATCH"
	DenialOverrideSnapshotStale  DenialCode = "OVERRIDE_SNAPSHOT_STALE"

	// Policy configuration denial codes
	DenialConfigConflict DenialCode = "CONFIG_CONFLICT"
	DenialConfigInvalid  DenialCode = "CONFIG_INVALID"
)

type ParseResult struct {
	Status          ParseStatus
	Dialect         ShellDialect
	ForbiddenCmd    string
	Targets         []commitTarget
	UnsupportedCode DenialCode
	UnsupportedErr  string
}

type TargetBranchState int

const (
	BranchStateDirectOnDisk TargetBranchState = iota // direct AuthorizeDelivery callers with no shell state
	BranchStateShellKnown                            // PreToolUse proved effective branch unconditionally
	BranchStateShellUnknown                          // PreToolUse detected uncertain/conditional/detached/tainted branch state
)

const maxWrapperDepth = 6

type pushRefSpec struct {
	source   string
	dest     string
	hasColon bool
	force    bool
}

type pushTargetSpec struct {
	remote                string
	sourceRefs            []string
	refSpecs              []pushRefSpec
	deletedRefSpecs       []string
	hasAll                bool
	hasTags               bool
	hasMirror             bool
	hasPrune              bool
	hasDelete             bool
	hasForce              bool
	hasExplicitForce      bool
	hasForcedDeleteSpec   bool
	forceWithLeaseEntries []string
	followTags            int // 0 = unset, 1 = --follow-tags, -1 = --no-follow-tags
	deleteOnly            bool
	implicit              bool
	invalidErr            string
}

type commitTarget struct {
	action              string // "commit" | "push" | "merge"
	workDir             string
	gitCSteps           []string
	gitDir              string
	workTree            string
	indexFile           string
	branchHint          string // set if an earlier segment in the same repo checked out a branch
	branchHintCreated   bool   // true when created via -b/-B/-c/-C
	branchHintDetached  bool   // true when an earlier segment detached HEAD via --detach / switch -d / uncertain control flow
	mutatedBeforePush   bool   // true when an earlier ref-mutating or HEAD-moving command touched the repo before push
	mutatedBeforeMerge  bool   // true when an earlier ref-mutating command touched the repo before merge (F-012)
	partialPathspecs    bool
	autoStageAll        bool
	overrideToken       string // CROSSVERIFY_OVERRIDE_TOKEN scoped to this specific command segment
	targetRefs          []string
	pushSpec            pushTargetSpec
	pushDeleteOnly      bool              // F-001: true when push only deletes remote refs (no commit pushed)
	configOverrides     []string          // -c / --config-env overrides passed to git
	configEnvOverrides  map[string]string // shell-local GIT_CONFIG* overrides
	configEnvUnset      map[string]bool   // shell-local GIT_CONFIG* unsets
	configEnvIgnoreProc bool              // env -i cleared inherited GIT_CONFIG* vars
	configEnvErr        string
}

type branchHintState struct {
	branch           string
	created          bool
	detached         bool
	requiresAndChain bool
}

type trackedEnvValue struct {
	val     string
	set     bool // false means explicitly unset
	dynamic bool // true means value came from shell expansion
}

type shellEnvUpdate struct {
	name            string // env var name (prefix stripped)
	val             string
	set             bool
	dynamic         bool
	dynamicUnknown  bool
	caseInsensitive bool
}

type shellSegment struct {
	text    string
	prevSep string // separator immediately preceding this segment ("", "&&", "||", ";", "|", "&")
	nextSep string // separator immediately following this segment ("", "&&", "||", ";", "|", "&")
}

type cmdSubst struct {
	body       string
	isBacktick bool
}

type shellToken struct {
	val           string
	raw           string
	quoted        bool
	hasExpand     bool
	hasPctExpand  bool
	hasCmdSub     bool
	cmdSubs       []cmdSubst
	isBlock       bool
	isParenExpr   bool
	hasInputRedir bool
	commaElems    []shellToken
}

func (t shellToken) leadQuoted() bool {
	if t.raw != "" {
		return t.raw[0] == '"' || t.raw[0] == '\''
	}
	return t.quoted
}

// exeBaseName extracts the lowercased executable base name from raw/un-tokenized text
// across BOTH '/' and '\' separators regardless of runtime.GOOS, stripping surrounding quotes.
func exeBaseName(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.Trim(s, `"'`)
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	return strings.ToLower(s)
}

// exeBaseNameForDialect extracts the lowercased executable base name from an already-tokenized
// shellToken.val. POSIX and PowerShell tokenizers strip syntactic quotes, so remaining quotes
// are literal filename characters; DialectCmd treats only '"' as a quoting delimiter (never single quotes).
func exeBaseNameForDialect(tokVal string, dialect ShellDialect) string {
	s := strings.TrimSpace(tokVal)
	if dialect == DialectCmd {
		s = strings.Trim(s, `"`)
	}
	if s == "" {
		return ""
	}
	if idx := strings.LastIndexAny(s, `/\`); idx >= 0 {
		s = s[idx+1:]
	}
	if dialect == DialectCmd {
		s = strings.Trim(s, `"`)
	}
	return strings.ToLower(s)
}

func isWindowsDriveAbs(p string) bool {
	if len(p) < 3 {
		return false
	}
	c := p[0]
	isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return isAlpha && p[1] == ':' && (p[2] == '\\' || p[2] == '/')
}

func tokenSliceValues(toks []shellToken) []string {
	out := make([]string, len(toks))
	for i, t := range toks {
		out[i] = t.val
	}
	return out
}

func stringInSlice(s string, list []string) bool {
	for _, item := range list {
		if s == item {
			return true
		}
	}
	return false
}

func isWordIdentByte(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
}

func containsWordFolded(haystack, word string, allowDashPrefix bool) bool {
	start := 0
	for {
		idx := strings.Index(haystack[start:], word)
		if idx < 0 {
			return false
		}
		abs := start + idx
		leftOK := abs == 0 || (!isWordIdentByte(haystack[abs-1]) && (allowDashPrefix || haystack[abs-1] != '-'))
		rightIdx := abs + len(word)
		rightOK := rightIdx >= len(haystack) || !isWordIdentByte(haystack[rightIdx])
		if leftOK && rightOK {
			return true
		}
		start = abs + 1
	}
}

func cloneMap[K comparable, V any](src map[K]V) map[K]V {
	dst := make(map[K]V, len(src))
	for k, v := range src {
		dst[k] = v
	}
	return dst
}

func cloneBranchHints(src map[string]branchHintState) map[string]branchHintState {
	return cloneMap(src)
}

func cloneBoolMap(src map[string]bool) map[string]bool {
	return cloneMap(src)
}

type dirStackEntry struct {
	dir     string
	tainted bool
}

// parseChainState carries execution-chain context across recursive shell, wrapper,
// and Git grammar evaluation. Value/map fields like env and dirStack are frame-local
// (cloned on cloneFrame()), whereas branchHints, unknownBranchTainted, mutatedRepos,
// unknownRepoMutated, and repoKeyCache stay shared across sequential segments and
// command substitutions unless isolated explicitly via clone() or cloneBranchIsolated().
type parseChainState struct {
	curDir            string
	indexFile         string
	gitDir            string
	workTree          string
	env               map[string]trackedEnvValue
	ignoreEnv         bool
	dynGitErr         string
	overrideToken     string
	posixPhysicalCD   bool
	unknownDirTainted bool
	dynUnknownEnv     bool
	cmdDelayedExp     bool
	dirStack          []dirStackEntry
	pipedInto         bool
	inputRedir        bool
	prevSep           string
	fromXargs         bool

	dialect    ShellDialect
	autoCompat bool
	inPSBlock  bool
	depth      int
	substDepth int

	branchHints          map[string]branchHintState
	unknownBranchTainted *bool
	mutatedRepos         map[string]bool
	unknownRepoMutated   *bool
	repoKeyCache         map[string]string
	repoKeyResolver      func(dir string, opts GitTargetOptions) (string, string)

	onBranchSwitch func(repoKey string, repoOK bool)
	onRepoMutate   func()
	onEnvMutate    func()
}

func (s *parseChainState) ensureTrackedInit() {
	if s.branchHints == nil {
		s.branchHints = map[string]branchHintState{}
	}
	if s.unknownBranchTainted == nil {
		var tmp bool
		s.unknownBranchTainted = &tmp
	}
	if s.mutatedRepos == nil {
		s.mutatedRepos = map[string]bool{}
	}
	if s.unknownRepoMutated == nil {
		var tmp bool
		s.unknownRepoMutated = &tmp
	}
	if s.repoKeyCache == nil {
		s.repoKeyCache = map[string]string{}
	}
}

// cloneFrame returns a copy with isolated per-frame env and dirStack while keeping
// shared references to chain-wide branchHints, mutatedRepos, and repoKeyCache.
func (s *parseChainState) cloneFrame() *parseChainState {
	if s == nil {
		cp := &parseChainState{}
		cp.ensureTrackedInit()
		return cp
	}
	cp := *s
	cp.env = cloneMap(s.env)
	if len(s.dirStack) > 0 {
		cp.dirStack = append([]dirStackEntry(nil), s.dirStack...)
	} else {
		cp.dirStack = nil
	}
	return &cp
}

// cloneBranchIsolated isolates branch-hint tracking for conditional/scriptblock branches
// while keeping mutatedRepos shared so sequential ref mutations stay observable.
func (s *parseChainState) cloneBranchIsolated() *parseChainState {
	if s == nil {
		cp := &parseChainState{}
		cp.ensureTrackedInit()
		return cp
	}
	cp := s.cloneFrame()
	cp.branchHints = cloneBranchHints(s.branchHints)
	var unkBranch bool
	if s.unknownBranchTainted != nil {
		unkBranch = *s.unknownBranchTainted
	}
	cp.unknownBranchTainted = &unkBranch
	return cp
}

// clone returns a fully isolated branch/subshell/wrapper state copy, cloning
// branchHints, unknownBranchTainted, mutatedRepos, unknownRepoMutated, env, and dirStack.
func (s *parseChainState) clone() *parseChainState {
	if s == nil {
		cp := &parseChainState{}
		cp.ensureTrackedInit()
		return cp
	}
	cp := s.cloneBranchIsolated()
	cp.mutatedRepos = cloneBoolMap(s.mutatedRepos)
	var unkMutated bool
	if s.unknownRepoMutated != nil {
		unkMutated = *s.unknownRepoMutated
	}
	cp.unknownRepoMutated = &unkMutated
	return cp
}

func mapsEqual[K comparable, V comparable](a, b map[K]V) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		if bv, ok := b[k]; !ok || av != bv {
			return false
		}
	}
	return true
}

func branchHintsEqual(a, b map[string]branchHintState) bool {
	return mapsEqual(a, b)
}

func boolMapsEqual(a, b map[string]bool) bool {
	return mapsEqual(a, b)
}

const (
	maxSubstDepth = 16
	maxParenDepth = 64
)

var (
	redactOvrTokenRe = regexp.MustCompile(`ovr_[0-9a-fA-F]+\.[0-9a-fA-F]+`)
	redactEnvTokenRe = regexp.MustCompile(`CROSSVERIFY_OVERRIDE_TOKEN=\S+`)
)

// RedactSensitiveTokens masks override bearer tokens and CROSSVERIFY_OVERRIDE_TOKEN
// assignments in parser, wrapper, and hook diagnostic messages.
func RedactSensitiveTokens(s string) string {
	if s == "" {
		return s
	}
	out := redactOvrTokenRe.ReplaceAllString(s, "ovr_[REDACTED]")
	out = redactEnvTokenRe.ReplaceAllString(out, "CROSSVERIFY_OVERRIDE_TOKEN=[REDACTED]")
	return out
}
