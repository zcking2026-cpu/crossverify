package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type cdResolveMode int

const (
	cdModeDefault cdResolveMode = iota
	cdModeLogical
	cdModePhysical
)

func isPOSIXCDShortFlags(tv string) bool {
	if len(tv) < 2 || tv[0] != '-' {
		return false
	}
	for i := 1; i < len(tv); i++ {
		switch tv[i] {
		case 'L', 'P', 'e':
		default:
			return false
		}
	}
	return true
}

func parsePOSIXSetPhysicalCD(tokens []shellToken, curPhys, curUnknown bool) (bool, bool) {
	phys := curPhys
	unknown := curUnknown
	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		if isTokenDynamic(tok, DialectPOSIX) {
			return phys, true
		}
		tv := tok.val
		if tv == "--" || tv == "-" {
			break
		}
		isMinus := strings.HasPrefix(tv, "-") && len(tv) > 1
		isPlus := strings.HasPrefix(tv, "+") && len(tv) > 1
		if !isMinus && !isPlus {
			break
		}
		for idx := 1; idx < len(tv); idx++ {
			switch tv[idx] {
			case 'P':
				phys = isMinus
				unknown = false
			case 'o':
				var opt string
				var optDyn bool
				if idx+1 < len(tv) {
					opt = tv[idx+1:]
					optDyn = valueHasDynamicExpansion(opt)
					idx = len(tv)
				} else if k+1 < len(tokens) {
					k++
					opt = tokens[k].val
					optDyn = isTokenDynamic(tokens[k], DialectPOSIX)
				}
				if optDyn {
					unknown = true
				} else if opt == "physical" {
					phys = isMinus
					unknown = false
				}
			}
		}
	}
	return phys, unknown
}

func parseCDFlagsAndTarget(tokens []shellToken, dialect ShellDialect, autoCompat bool) (mode cdResolveMode, targetTok *shellToken, tainted bool) {
	afterDashDash := false
	firstLow := ""
	if len(tokens) > 0 {
		firstLow = strings.ToLower(tokens[0].val)
	}
	isPSCmd := firstLow == "set-location" || firstLow == "sl" || firstLow == "push-location"
	isPushd := firstLow == "pushd" || firstLow == "push-location"

	for k := 1; k < len(tokens); k++ {
		tok := tokens[k]
		tv := tok.val
		if !afterDashDash {
			if tv == "--" {
				afterDashDash = true
				continue
			}
			if isTokenDynamic(tok, dialect) {
				return mode, nil, true
			}
			if dialect == DialectCmd && !tok.quoted && strings.EqualFold(tv, "/d") {
				continue
			}
			if tv == "-" {
				return mode, nil, true
			}
			if isPushd && strings.HasPrefix(tv, "+") && len(tv) > 1 {
				return mode, nil, true
			}
			if strings.HasPrefix(tv, "-") && len(tv) > 1 {
				low := strings.ToLower(tv)
				if isPSCmd || dialect == DialectPowerShell {
					if low == "-path" || low == "-literalpath" || low == "-passthru" {
						continue
					}
					if strings.HasPrefix(low, "-path:") || strings.HasPrefix(low, "-literalpath:") {
						colonIdx := strings.IndexByte(tv, ':')
						val := tv[colonIdx+1:]
						if strings.TrimSpace(val) == "" || valueHasDynamicExpansion(val) {
							return mode, nil, true
						}
						t := shellToken{val: val, raw: val, hasExpand: valueHasDynamicExpansion(val)}
						return mode, &t, false
					}
				}
				if !isPSCmd && (dialect == DialectPOSIX || autoCompat) && isPOSIXCDShortFlags(tv) {
					for idx := 1; idx < len(tv); idx++ {
						switch tv[idx] {
						case 'L':
							mode = cdModeLogical
						case 'P':
							mode = cdModePhysical
						case 'e':
						}
					}
					continue
				}
				return mode, nil, true
			}
		}
		if isTokenDynamic(tok, dialect) {
			return mode, nil, true
		}
		if !tok.quoted && (tv == "~" || strings.HasPrefix(tv, "~/") || strings.HasPrefix(tv, `~\`)) {
			return mode, nil, true
		}
		return mode, &tokens[k], false
	}
	if dialect == DialectCmd && !isPushd {
		return mode, nil, false
	}
	return mode, nil, true
}

func parseCommandWithDialectState(cmdLine, baseDir string, dialect ShellDialect, autoCompat bool, repoKeyResolver func(dir string, opts GitTargetOptions) (string, string)) ParseResult {
	unknownBranchTainted := false
	unknownRepoMutated := false
	return parseCommandRecursive(cmdLine, &parseChainState{
		curDir:               baseDir,
		indexFile:            os.Getenv("GIT_INDEX_FILE"),
		gitDir:               os.Getenv("GIT_DIR"),
		workTree:             os.Getenv("GIT_WORK_TREE"),
		branchHints:          map[string]branchHintState{},
		unknownBranchTainted: &unknownBranchTainted,
		mutatedRepos:         map[string]bool{},
		unknownRepoMutated:   &unknownRepoMutated,
		repoKeyCache:         map[string]string{},
		repoKeyResolver:      repoKeyResolver,
		dialect:              dialect,
		autoCompat:           autoCompat,
		overrideToken:        strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
	})
}

func hasOpaquePSStaticCall(s, methodSuffix string, matchType func(typeName string) bool) bool {
	low := strings.ToLower(s)
	start := 0
	for {
		idx := strings.Index(low[start:], methodSuffix)
		if idx < 0 {
			return false
		}
		abs := start + idx
		after := abs + len(methodSuffix)
		for after < len(low) && (low[after] == ' ' || low[after] == '\t') {
			after++
		}
		if after < len(low) && low[after] == '(' {
			rb := abs - 1
			for rb >= 0 && (low[rb] == ' ' || low[rb] == '\t') {
				rb--
			}
			if rb >= 0 && low[rb] == ']' {
				lb := strings.LastIndexByte(low[:rb], '[')
				if lb >= 0 {
					typeName := strings.TrimSpace(low[lb+1 : rb])
					if comma := strings.IndexByte(typeName, ','); comma >= 0 {
						typeName = strings.TrimSpace(typeName[:comma])
					}
					if matchType(typeName) {
						return true
					}
				}
			}
		}
		start = abs + len(methodSuffix)
	}
}

func isPSCreateCallString(s string) bool {
	if hasOpaquePSStaticCall(s, "::create", func(typeName string) bool {
		return typeName == "scriptblock" || typeName == "powershell" ||
			strings.HasSuffix(typeName, ".scriptblock") || strings.HasSuffix(typeName, ".powershell")
	}) {
		return true
	}
	return hasOpaquePSStaticCall(s, "::start", func(typeName string) bool {
		return typeName == "process" || strings.HasSuffix(typeName, ".process")
	})
}

func hasDynamicPSCreateToken(tokens []shellToken) bool {
	for _, t := range tokens {
		if t.quoted {
			continue
		}
		if isPSCreateCallString(t.val) || isPSCreateCallString(t.raw) {
			return true
		}
	}
	return false
}

// stripTrailingNonPOSIXGroupParens scans workSeg once in O(N) time tracking quotes,
// escapes, comments, and inner parenthesis depth to peel at most maxClose unmatched
// trailing ')' group delimiters cleanly without quadratic re-scanning.
func stripTrailingNonPOSIXGroupParens(workSeg string, dialect ShellDialect, maxClose int) (int, string, DenialCode, string) {
	if maxClose <= 0 || !strings.HasSuffix(workSeg, ")") {
		return 0, workSeg, DenialNone, ""
	}
	var quote byte
	innerParenDepth := 0
	var unmatchedTrailing []int

	for i := 0; i < len(workSeg); i++ {
		ch := workSeg[i]
		if quote != 0 {
			unmatchedTrailing = unmatchedTrailing[:0]
			if dialect == DialectCmd {
				if ch == '"' {
					quote = 0
				}
				continue
			}
			if quote == '\'' {
				if dialect == DialectPowerShell && ch == '\'' && i+1 < len(workSeg) && workSeg[i+1] == '\'' {
					i++
					continue
				}
				if ch == '\'' {
					quote = 0
				}
				continue
			}
			if dialect == DialectPowerShell {
				if ch == '`' && i+1 < len(workSeg) {
					i++
					continue
				}
				if ch == '"' && i+1 < len(workSeg) && workSeg[i+1] == '"' {
					i++
					continue
				}
				if ch == '$' && i+1 < len(workSeg) && workSeg[i+1] == '(' {
					endIdx, c, msg := consumeBalancedParen(workSeg, i+1, dialect)
					if c != DenialNone {
						return 0, workSeg, c, msg
					}
					i = endIdx
					continue
				}
			}
			if ch == '"' {
				quote = 0
			}
			continue
		}

		if dialect == DialectCmd {
			if ch == '^' {
				unmatchedTrailing = unmatchedTrailing[:0]
				if i+1 < len(workSeg) {
					i++
				}
				continue
			}
			if ch == '"' {
				unmatchedTrailing = unmatchedTrailing[:0]
				quote = '"'
				continue
			}
		} else {
			if dialect == DialectPowerShell && ch == '`' {
				unmatchedTrailing = unmatchedTrailing[:0]
				if i+1 < len(workSeg) {
					i++
				}
				continue
			}
			if ch == '#' && (i == 0 || workSeg[i-1] == ' ' || workSeg[i-1] == '\t' || workSeg[i-1] == '\n' || workSeg[i-1] == '\r' || workSeg[i-1] == ';' || workSeg[i-1] == '(' || workSeg[i-1] == '{') {
				unmatchedTrailing = unmatchedTrailing[:0]
				for i+1 < len(workSeg) && workSeg[i+1] != '\n' && workSeg[i+1] != '\r' {
					i++
				}
				continue
			}
			if ch == '\'' || ch == '"' {
				unmatchedTrailing = unmatchedTrailing[:0]
				quote = ch
				continue
			}
			if (ch == '$' || ch == '@') && i+1 < len(workSeg) && workSeg[i+1] == '(' {
				unmatchedTrailing = unmatchedTrailing[:0]
				endIdx, c, msg := consumeBalancedParen(workSeg, i+1, dialect)
				if c != DenialNone {
					return 0, workSeg, c, msg
				}
				i = endIdx
				continue
			}
		}

		if ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' {
			continue
		}
		if ch == '(' {
			unmatchedTrailing = unmatchedTrailing[:0]
			innerParenDepth++
			continue
		}
		if ch == ')' {
			if innerParenDepth > 0 {
				innerParenDepth--
				unmatchedTrailing = unmatchedTrailing[:0]
				continue
			}
			unmatchedTrailing = append(unmatchedTrailing, i)
			continue
		}
		unmatchedTrailing = unmatchedTrailing[:0]
	}

	if quote != 0 || len(unmatchedTrailing) == 0 {
		return 0, workSeg, DenialNone, ""
	}
	count := min(len(unmatchedTrailing), maxClose)
	cutIdx := unmatchedTrailing[len(unmatchedTrailing)-count]
	return count, strings.TrimSpace(workSeg[:cutIdx]), DenialNone, ""
}

// taintBranchHintsAgainstBaseline taints any branch hint modified in-place relative to a saved baseline snapshot.
func taintBranchHintsAgainstBaseline(hints map[string]branchHintState, unknown *bool, baselineHints map[string]branchHintState, baselineUnknown bool) {
	for k, v := range hints {
		if prev, ok := baselineHints[k]; !ok || prev != v {
			hints[k] = branchHintState{detached: true}
		}
	}
	if *unknown != baselineUnknown {
		*unknown = true
		clear(hints)
	}
}

// mergeChildBranchHints folds an isolated child branch-hint snapshot back into parent hints by marking diverging entries detached.
func mergeChildBranchHints(parentHints map[string]branchHintState, parentUnknown *bool, childHints map[string]branchHintState, childUnknown bool) {
	if childUnknown != *parentUnknown {
		*parentUnknown = true
		clear(parentHints)
		return
	}
	for hk, hv := range childHints {
		if prev, ok := parentHints[hk]; !ok || prev != hv {
			parentHints[hk] = branchHintState{detached: true}
		}
	}
}

func parseCommandRecursive(cmdLine string, st *parseChainState) ParseResult {
	cur := st.cloneFrame()
	cur.ensureTrackedInit()
	initDynGitErr := cur.dynGitErr
	cur.unknownDirTainted = false
	cur.dynUnknownEnv = false
	cur.dirStack = nil

	posixPhysicalCDUnknown := false
	dirRequiresAndChain := false
	physCDRequiresAndChain := false
	envRequiresAndChain := false

	type shellFrame struct {
		dir                    string
		indexVal               string
		gitDir                 string
		workTree               string
		envOverrides           map[string]trackedEnvValue
		ignoreProcEnv          bool
		overrideToken          string
		dynUnknownEnv          bool
		unknownDirTainted      bool
		posixPhysicalCD        bool
		posixPhysicalCDUnknown bool
		dirStack               []dirStackEntry
		dirRequiresAndChain    bool
		physCDRequiresAndChain bool
		envRequiresAndChain    bool
		touchedBranchRepos     map[string]bool
		touchedUnknownBranch   bool
	}
	type braceFrame struct {
		outerSep           string
		wasInsideCondScope bool
		savedCurDir        string
		savedUnknownDir    bool
		savedPhysCD        bool
		savedPhysCDUnknown bool
		savedIndex         string
		savedGitDir        string
		savedWorkTree      string
		savedEnv           map[string]trackedEnvValue
		savedOverrideTok   string
		savedDynUnknownEnv bool
		savedHints         map[string]branchHintState
		savedUnknownBranch bool
	}
	type funcSnapshot struct {
		hints         map[string]branchHintState
		unknownBranch bool
	}
	var subshellStack []shellFrame
	var asyncStack []shellFrame
	var posixGroupStack []posixGroupFrame
	var braceStack []braceFrame
	var funcStack []funcSnapshot
	var condStack []funcSnapshot
	condCompoundDepth := 0
	finalPipeCompoundDepth := 0
	var targets []commitTarget

	captureBraceFrame := func(outerSep string) braceFrame {
		inCond := condCompoundDepth > 0 || outerSep == "||"
		if !inCond && len(braceStack) > 0 {
			prev := braceStack[len(braceStack)-1]
			inCond = prev.wasInsideCondScope || prev.outerSep == "||"
		}
		return braceFrame{
			outerSep:           outerSep,
			wasInsideCondScope: inCond,
			savedCurDir:        cur.curDir,
			savedUnknownDir:    cur.unknownDirTainted,
			savedPhysCD:        cur.posixPhysicalCD,
			savedPhysCDUnknown: posixPhysicalCDUnknown,
			savedIndex:         cur.indexFile,
			savedGitDir:        cur.gitDir,
			savedWorkTree:      cur.workTree,
			savedEnv:           copyEnvMap(cur.env),
			savedOverrideTok:   cur.overrideToken,
			savedDynUnknownEnv: cur.dynUnknownEnv,
			savedHints:         cloneBranchHints(cur.branchHints),
			savedUnknownBranch: *cur.unknownBranchTainted,
		}
	}
	popBraceFrame := func(bf braceFrame) {
		dirChanged := cur.curDir != bf.savedCurDir || cur.unknownDirTainted != bf.savedUnknownDir
		physChanged := cur.posixPhysicalCD != bf.savedPhysCD || posixPhysicalCDUnknown != bf.savedPhysCDUnknown
		envChanged := cur.indexFile != bf.savedIndex ||
			cur.gitDir != bf.savedGitDir ||
			cur.workTree != bf.savedWorkTree ||
			cur.overrideToken != bf.savedOverrideTok ||
			cur.dynUnknownEnv != bf.savedDynUnknownEnv ||
			!mapsEqual(cur.env, bf.savedEnv)
		hintsChanged := *cur.unknownBranchTainted != bf.savedUnknownBranch || !branchHintsEqual(cur.branchHints, bf.savedHints)

		if bf.outerSep == "||" || bf.wasInsideCondScope {
			if dirChanged {
				cur.unknownDirTainted = true
			}
			if physChanged {
				posixPhysicalCDUnknown = true
			}
			if envChanged {
				cur.dynUnknownEnv = true
				if cur.overrideToken != bf.savedOverrideTok {
					cur.overrideToken = ""
				}
			}
			if hintsChanged {
				taintBranchHintsAgainstBaseline(cur.branchHints, cur.unknownBranchTainted, bf.savedHints, bf.savedUnknownBranch)
			}
			return
		}
		if bf.outerSep == "&&" {
			if dirChanged && !cur.unknownDirTainted {
				dirRequiresAndChain = true
			}
			if physChanged && !posixPhysicalCDUnknown {
				physCDRequiresAndChain = true
			}
			if envChanged && !cur.dynUnknownEnv {
				envRequiresAndChain = true
			}
			if hintsChanged {
				for k, v := range cur.branchHints {
					if prev, ok := bf.savedHints[k]; (!ok || prev != v) && !v.detached {
						v.requiresAndChain = true
						cur.branchHints[k] = v
					}
				}
			}
		}
	}

	captureShellFrame := func() shellFrame {
		return shellFrame{
			dir:                    cur.curDir,
			indexVal:               cur.indexFile,
			gitDir:                 cur.gitDir,
			workTree:               cur.workTree,
			envOverrides:           copyEnvMap(cur.env),
			ignoreProcEnv:          cur.ignoreEnv,
			overrideToken:          cur.overrideToken,
			dynUnknownEnv:          cur.dynUnknownEnv,
			unknownDirTainted:      cur.unknownDirTainted,
			posixPhysicalCD:        cur.posixPhysicalCD,
			posixPhysicalCDUnknown: posixPhysicalCDUnknown,
			dirStack:               append([]dirStackEntry(nil), cur.dirStack...),
			dirRequiresAndChain:    dirRequiresAndChain,
			physCDRequiresAndChain: physCDRequiresAndChain,
			envRequiresAndChain:    envRequiresAndChain,
		}
	}
	restoreShellFrame := func(top shellFrame) {
		cur.curDir = top.dir
		cur.indexFile = top.indexVal
		cur.gitDir = top.gitDir
		cur.workTree = top.workTree
		cur.env = top.envOverrides
		cur.ignoreEnv = top.ignoreProcEnv
		cur.overrideToken = top.overrideToken
		cur.dynUnknownEnv = top.dynUnknownEnv
		cur.unknownDirTainted = top.unknownDirTainted
		cur.posixPhysicalCD = top.posixPhysicalCD
		posixPhysicalCDUnknown = top.posixPhysicalCDUnknown
		cur.dirStack = top.dirStack
		dirRequiresAndChain = top.dirRequiresAndChain
		physCDRequiresAndChain = top.physCDRequiresAndChain
		envRequiresAndChain = top.envRequiresAndChain
	}
	recordBranchSwitch := func(repoKey string, repoOK bool) {
		if cur.onBranchSwitch != nil {
			cur.onBranchSwitch(repoKey, repoOK)
		}
		for idx := range asyncStack {
			if repoOK {
				if asyncStack[idx].touchedBranchRepos == nil {
					asyncStack[idx].touchedBranchRepos = map[string]bool{}
				}
				asyncStack[idx].touchedBranchRepos[repoKey] = true
			} else {
				asyncStack[idx].touchedUnknownBranch = true
			}
		}
	}

	applyEnv := func(idx, gd, wt *string, name, val string) {
		switch name {
		case "GIT_INDEX_FILE":
			*idx = val
		case "GIT_DIR":
			*gd = val
		case "GIT_WORK_TREE":
			*wt = val
		}
	}

	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         cur.dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}

	segments, splitCode, splitErr := splitSegmentsForDialectWithCompat(cmdLine, cur.dialect, cur.autoCompat)
	if splitCode != DenialNone {
		return failUnsupported(splitCode, splitErr)
	}
	type execSegment struct {
		shellSegment
		psBraceClose int
		psForceEmpty bool
	}
	execSegs := make([]execSegment, len(segments))
	for idx, s := range segments {
		execSegs[idx] = execSegment{shellSegment: s}
	}
	braceExpandCount := 0

	// Pass 1: dual-pass lockstep stripPOSIXGroupDelimiters prepass for async (`&`) and final pipeline scopes.
	var asyncListStart, asyncListEnd []int
	var finalPipeStart, finalPipeEnd []int
	if cur.dialect == DialectPOSIX && len(segments) > 0 {
		asyncListStart = make([]int, len(segments))
		asyncListEnd = make([]int, len(segments))
		finalPipeStart = make([]int, len(segments))
		finalPipeEnd = make([]int, len(segments))
		listStart := map[int]int{}
		var groupStack []posixGroupFrame
		for segIdx, seg := range segments {
			workSeg := strings.TrimSpace(seg.text)
			if workSeg == "" {
				continue
			}
			d := len(groupStack)
			isNewList := false
			if _, ok := listStart[d]; !ok {
				isNewList = true
			} else if segIdx > 0 {
				prevNext := segments[segIdx-1].nextSep
				if prevNext == ";" || prevNext == "&" {
					isNewList = true
				}
			}
			if isNewList {
				listStart[d] = segIdx
			}
			_, nextStack, opened, closed, _, depthExceeded := stripPOSIXGroupDelimiters(workSeg, groupStack, segIdx, seg.prevSep == "|")
			if depthExceeded {
				return failUnsupported(DenialUnsupportedSyntax, "POSIX compound group nesting exceeded maximum depth")
			}
			for i := range opened {
				listStart[d+i+1] = segIdx
			}
			groupStack = nextStack
			if seg.nextSep != "&" && seg.nextSep != "|" {
				for _, cf := range closed {
					if cf.openedByPipe && cf.kind != posixGroupParen {
						finalPipeStart[cf.openSegIdx]++
						finalPipeEnd[segIdx]++
					}
				}
			}
			if seg.nextSep == "&" {
				startIdx, ok := listStart[len(groupStack)]
				if !ok {
					startIdx = segIdx
				}
				asyncListStart[startIdx]++
				asyncListEnd[segIdx]++
			} else if seg.nextSep == "|" && len(closed) > 0 {
				outerClosed := closed[len(closed)-1]
				if outerClosed.kind != posixGroupParen {
					asyncListStart[outerClosed.openSegIdx]++
					asyncListEnd[segIdx]++
				}
			}
		}
	}

	isSafePSHeaderCondition := func(toks []shellToken) (handledSafe bool, extraCmdSubs []shellToken) {
		if cur.dialect != DialectPowerShell || len(toks) < 2 || !toks[1].isParenExpr || len(toks[1].cmdSubs) != 1 || toks[0].leadQuoted() {
			return false, nil
		}
		kw := strings.ToLower(toks[0].val)
		condBody := toks[1].cmdSubs[0].body
		condToks, cCode, _ := tokenizeSegmentForDialect(condBody, DialectPowerShell, false)
		if cCode != DenialNone || hasDynamicPSCreateToken(condToks) {
			return false, nil
		}
		switch kw {
		case "if", "elseif", "while", "switch":
			if isSafePowerShellExprRHS(condToks, true) {
				return true, condToks
			}
		case "foreach":
			if len(condToks) >= 3 && strings.HasPrefix(condToks[0].val, "$") && !condToks[0].leadQuoted() &&
				!condToks[1].leadQuoted() && strings.EqualFold(condToks[1].val, "in") {
				rhsToks := condToks[2:]
				if isSafePowerShellExprRHS(rhsToks, true) {
					return true, rhsToks
				}
			}
		}
		return false, nil
	}

	var scanCmdSubs func(toks []shellToken) (forbidden *ParseResult, unsupported *ParseResult)
	scanCmdSubs = func(toks []shellToken) (forbidden *ParseResult, unsupported *ParseResult) {
		skipIdx := -1
		if safeHdr, extraToks := isSafePSHeaderCondition(toks); safeHdr {
			skipIdx = 1
			if forb, unsup := scanCmdSubs(extraToks); forb != nil || unsup != nil {
				return forb, unsup
			}
		}
		for idx, t := range toks {
			if idx == skipIdx {
				continue
			}
			for _, cs := range t.cmdSubs {
				if cur.substDepth >= maxSubstDepth {
					u := failUnsupported(DenialSyntaxWrapperDepth, "command substitution nesting exceeded limit")
					return nil, &u
				}
				subDialect := cur.dialect
				if cs.isBacktick {
					subDialect = DialectPOSIX
				}
				subSt := cur.cloneFrame()
				subSt.dynGitErr = ""
				subSt.dialect = subDialect
				if subDialect == DialectPOSIX ||
					(cur.dialect == DialectPowerShell &&
						!(t.isParenExpr && idx == 1 && !toks[0].quoted && strings.HasSuffix(toks[0].val, "()") && len(toks[0].val) > 2)) {
					subSt.autoCompat = false
				}
				subSt.substDepth = cur.substDepth + 1
				subSt.pipedInto = false
				subSt.inputRedir = false
				subSt.cmdDelayedExp = false
				subSt.posixPhysicalCD = cur.posixPhysicalCD && !posixPhysicalCDUnknown
				subSt.onBranchSwitch = recordBranchSwitch
				subSt.onEnvMutate = nil
				subRes := parseCommandRecursive(cs.body, subSt)
				if subRes.ForbiddenCmd != "" {
					return &subRes, nil
				}
				if subRes.Status == ParseUnsupported {
					return nil, &subRes
				}
				targets = append(targets, subRes.Targets...)
			}
		}
		return nil, nil
	}

	// Pass 2: segment execution and state tracking in exact lockstep with Pass 1.
	for segIdx := 0; segIdx < len(execSegs); segIdx++ {
		seg := execSegs[segIdx]
		if !seg.psForceEmpty && seg.prevSep != "" && seg.prevSep != "&&" {
			for k, h := range cur.branchHints {
				if h.requiresAndChain && !h.detached {
					cur.branchHints[k] = branchHintState{detached: true}
				}
			}
			if dirRequiresAndChain {
				cur.unknownDirTainted = true
				dirRequiresAndChain = false
			}
			if physCDRequiresAndChain {
				posixPhysicalCDUnknown = true
				physCDRequiresAndChain = false
			}
			if envRequiresAndChain {
				cur.dynUnknownEnv = true
				envRequiresAndChain = false
			}
		}
		pipedInto := seg.prevSep == "|" || (segIdx == 0 && cur.pipedInto)
		isPOSIXLeftPipe := cur.dialect == DialectPOSIX && seg.nextSep == "|"
		isPOSIXFinalPipeStage := cur.dialect == DialectPOSIX && pipedInto && !isPOSIXLeftPipe

		workSeg := strings.TrimSpace(seg.text)
		if workSeg == "" {
			continue
		}
		trailingParens := 0
		braceJustOpened := seg.psForceEmpty
		closingBraceCount := seg.psBraceClose
		closingFuncFrames := 0
		closingCondFrames := 0
		if cur.autoCompat && cur.dialect == DialectPowerShell &&
			(workSeg == "{}" || strings.HasPrefix(workSeg, "{ ") || strings.HasPrefix(workSeg, "{\t")) {
			if endIdx, bCode, _ := consumeBalancedBrace(workSeg, 0, DialectPowerShell); bCode == DenialNone && endIdx == len(workSeg)-1 {
				braceExpandCount++
				if braceExpandCount > maxParenDepth {
					return failUnsupported(DenialUnsupportedSyntax, "POSIX compound brace nesting exceeded maximum depth")
				}
				innerBody := strings.TrimSpace(workSeg[1 : len(workSeg)-1])
				braceStack = append(braceStack, captureBraceFrame(seg.prevSep))
				if innerBody == "" {
					for k := 0; k < 1+seg.psBraceClose && len(braceStack) > 0; k++ {
						popBraceFrame(braceStack[len(braceStack)-1])
						braceStack = braceStack[:len(braceStack)-1]
					}
					continue
				}
				innerSegs, inCode, inErr := splitSegmentsForDialectWithCompat(innerBody, DialectPowerShell, true)
				if inCode != DenialNone {
					return failUnsupported(inCode, inErr)
				}
				if len(innerSegs) > 0 {
					expanded := make([]execSegment, len(innerSegs))
					for k, is := range innerSegs {
						expanded[k] = execSegment{shellSegment: is}
					}
					expanded[0].prevSep = seg.prevSep
					expanded[0].psForceEmpty = true
					expanded[len(expanded)-1].psBraceClose += 1 + seg.psBraceClose
					expanded[len(expanded)-1].nextSep = seg.nextSep
					tail := append([]execSegment(nil), execSegs[segIdx+1:]...)
					execSegs = append(execSegs[:segIdx], append(expanded, tail...)...)
					segIdx--
					continue
				}
			}
		}
		if segIdx < len(asyncListStart) {
			for k := 0; k < asyncListStart[segIdx]; k++ {
				asyncStack = append(asyncStack, captureShellFrame())
			}
		}
		if segIdx < len(finalPipeStart) {
			finalPipeCompoundDepth += finalPipeStart[segIdx]
		}
		if cur.dialect == DialectPOSIX {
			var opened []posixGroupFrame
			var closed []posixGroupFrame
			var caseScanPrefixes []string
			var depthExceeded bool
			workSeg, posixGroupStack, opened, closed, caseScanPrefixes, depthExceeded = stripPOSIXGroupDelimiters(workSeg, posixGroupStack, segIdx, seg.prevSep == "|")
			if depthExceeded {
				return failUnsupported(DenialUnsupportedSyntax, "POSIX compound group nesting exceeded maximum depth")
			}
			for okIdx, of := range opened {
				switch of.kind {
				case posixGroupParen:
					subshellStack = append(subshellStack, captureShellFrame())
					if of.isFunc {
						funcStack = append(funcStack, funcSnapshot{
							hints:         cloneBranchHints(cur.branchHints),
							unknownBranch: *cur.unknownBranchTainted,
						})
						condCompoundDepth++
					}
				case posixGroupBrace:
					if of.isFunc {
						funcStack = append(funcStack, funcSnapshot{
							hints:         cloneBranchHints(cur.branchHints),
							unknownBranch: *cur.unknownBranchTainted,
						})
						condCompoundDepth++
					} else {
						outerSep := ""
						if okIdx == 0 {
							outerSep = seg.prevSep
						}
						braceStack = append(braceStack, captureBraceFrame(outerSep))
						braceJustOpened = true
					}
				case posixGroupIf, posixGroupLoop, posixGroupCase:
					condStack = append(condStack, funcSnapshot{
						hints:         cloneBranchHints(cur.branchHints),
						unknownBranch: *cur.unknownBranchTainted,
					})
					condCompoundDepth++
				}
			}
			for _, cf := range closed {
				switch cf.kind {
				case posixGroupParen:
					trailingParens++
					if cf.isFunc {
						closingFuncFrames++
					}
				case posixGroupBrace:
					if cf.isFunc {
						closingFuncFrames++
					} else {
						closingBraceCount++
					}
				case posixGroupIf, posixGroupLoop, posixGroupCase:
					condCompoundDepth--
					closingCondFrames++
				}
			}
			for _, cp := range caseScanPrefixes {
				cpToks, cpCode, cpErr := tokenizeSegmentForDialect(cp, cur.dialect, cur.autoCompat)
				if cpCode != DenialNone {
					return failUnsupported(cpCode, cpErr)
				}
				if forb, unsup := scanCmdSubs(cpToks); forb != nil {
					return *forb
				} else if unsup != nil {
					return *unsup
				}
			}
		} else {
			for {
				if cur.dialect == DialectCmd {
					workSeg = stripCmdEchoPrefix(workSeg)
					if stripped, peeledCmd := stripLeadingUnclosedCmdIfOrFor(workSeg); peeledCmd {
						workSeg = stripped
					}
				}
				if cur.autoCompat && cur.dialect == DialectPowerShell {
					if next, ok := stripLeadingPOSIXNegation(workSeg); ok {
						workSeg = next
						continue
					}
				}
				if strings.HasPrefix(workSeg, "(") && !strings.HasPrefix(workSeg, "$(") && !strings.HasPrefix(workSeg, "@(") {
					if len(subshellStack) >= maxParenDepth {
						return failUnsupported(DenialUnsupportedSyntax, "compound group nesting exceeded maximum depth")
					}
					subshellStack = append(subshellStack, captureShellFrame())
					workSeg = strings.TrimSpace(workSeg[1:])
					continue
				}
				break
			}
			if len(subshellStack) > 0 && strings.HasSuffix(workSeg, ")") {
				strippedCount, nextSeg, code, msg := stripTrailingNonPOSIXGroupParens(workSeg, cur.dialect, len(subshellStack))
				if code != DenialNone {
					return failUnsupported(code, msg)
				}
				trailingParens += strippedCount
				workSeg = nextSeg
			}
		}
		popSubshells := func() {
			for k := 0; k < trailingParens && len(subshellStack) > 0; k++ {
				top := subshellStack[len(subshellStack)-1]
				subshellStack = subshellStack[:len(subshellStack)-1]
				restoreShellFrame(top)
			}
		}
		popClosingBracesAndFuncs := func() {
			for k := 0; k < closingBraceCount && len(braceStack) > 0; k++ {
				top := braceStack[len(braceStack)-1]
				braceStack = braceStack[:len(braceStack)-1]
				popBraceFrame(top)
			}
			for k := 0; k < closingCondFrames && len(condStack) > 0; k++ {
				snap := condStack[len(condStack)-1]
				condStack = condStack[:len(condStack)-1]
				taintBranchHintsAgainstBaseline(cur.branchHints, cur.unknownBranchTainted, snap.hints, snap.unknownBranch)
			}
			for k := 0; k < closingFuncFrames && len(funcStack) > 0; k++ {
				condCompoundDepth--
				snap := funcStack[len(funcStack)-1]
				funcStack = funcStack[:len(funcStack)-1]
				taintBranchHintsAgainstBaseline(cur.branchHints, cur.unknownBranchTainted, snap.hints, snap.unknownBranch)
			}
		}
		popAsyncFrames := func() {
			if segIdx >= len(asyncListEnd) {
				return
			}
			for k := 0; k < asyncListEnd[segIdx] && len(asyncStack) > 0; k++ {
				top := asyncStack[len(asyncStack)-1]
				asyncStack = asyncStack[:len(asyncStack)-1]
				restoreShellFrame(top)
				if top.touchedUnknownBranch {
					*cur.unknownBranchTainted = true
					clear(cur.branchHints)
				} else {
					for repoKey := range top.touchedBranchRepos {
						cur.branchHints[repoKey] = branchHintState{detached: true}
					}
				}
			}
		}
		finishSegment := func() {
			popClosingBracesAndFuncs()
			popSubshells()
			if segIdx < len(finalPipeEnd) {
				finalPipeCompoundDepth -= finalPipeEnd[segIdx]
			}
			popAsyncFrames()
		}
		effectivePrevSep := seg.prevSep
		if braceJustOpened {
			effectivePrevSep = ""
		}
		if cur.dialect == DialectCmd {
			workSeg = stripCmdEchoPrefix(workSeg)
		}
		if workSeg == "" {
			finishSegment()
			continue
		}

		// Tokenize segment cleanly before standalone env checks so command substitutions & unclosed quotes are never missed.
		tokens, tokCode, tokErr := tokenizeSegmentForDialect(workSeg, cur.dialect, cur.autoCompat)
		if tokCode != DenialNone {
			return failUnsupported(tokCode, tokErr)
		}

		inPOSIXCompound := cur.dialect == DialectPOSIX && (len(subshellStack) > 0 || len(braceStack) > 0 || len(condStack) > 0 || len(funcStack) > 0)
		hasPOSIXBacktick := false
		if cur.dialect == DialectPOSIX && cur.autoCompat {
			for _, tok := range tokens {
				for _, cs := range tok.cmdSubs {
					if cs.isBacktick {
						hasPOSIXBacktick = true
						break
					}
				}
				if hasPOSIXBacktick {
					break
				}
			}
		}
		inCmdDynFirstTok := cur.dialect == DialectCmd && len(tokens) > 0 && (tokens[0].hasPctExpand || (cur.cmdDelayedExp && hasBangVarPattern(tokens[0].val)))
		if updates, ok := parseStandaloneEnvUpdatesForDialect(workSeg, cur.dialect, cur.autoCompat && !inPOSIXCompound && !hasPOSIXBacktick && !inCmdDynFirstTok); ok {
			if forb, unsup := scanCmdSubs(tokens); forb != nil {
				return *forb
			} else if unsup != nil {
				return *unsup
			}
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if cur.onEnvMutate != nil {
				cur.onEnvMutate()
			}
			isConditionalScope := condCompoundDepth > 0 || effectivePrevSep == "||"
			isFinalPipe := isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0
			for _, u := range updates {
				if u.dynamicUnknown {
					cur.dynUnknownEnv = true
					cur.overrideToken = ""
					continue
				}
				ci := runtime.GOOS == "windows" || u.caseInsensitive
				key := canonicalTrackedEnvKeyWithCase(u.name, ci)
				isGitOrCfg := canonicalGitEnvKeyWithCase(key, ci) != "" || canonicalGitConfigEnvKeyWithCase(key, ci) != ""
				isOverrideTok := canonicalOverrideTokenEnvKeyWithCase(key, ci) != ""
				if isFinalPipe || isConditionalScope {
					if isGitOrCfg {
						cur.dynUnknownEnv = true
						if key != "" {
							cur.env[key] = trackedEnvValue{set: true, dynamic: true}
						}
					} else if key != "" {
						cur.env[key] = trackedEnvValue{set: true, dynamic: true}
					}
					if isOverrideTok {
						cur.overrideToken = ""
					}
					continue
				}
				if canon := canonicalGitEnvKeyWithCase(key, ci); canon != "" {
					if u.set {
						applyEnv(&cur.indexFile, &cur.gitDir, &cur.workTree, canon, u.val)
					} else {
						applyEnv(&cur.indexFile, &cur.gitDir, &cur.workTree, canon, "")
					}
				}
				if isOverrideTok {
					if u.set && !u.dynamic {
						cur.overrideToken = strings.TrimSpace(u.val)
					} else {
						cur.overrideToken = ""
					}
				}
				if key != "" {
					if u.set {
						cur.env[key] = trackedEnvValue{val: u.val, set: true, dynamic: u.dynamic}
					} else {
						cur.env[key] = trackedEnvValue{set: false}
					}
				}
				if isGitOrCfg {
					if effectivePrevSep == "&&" {
						envRequiresAndChain = true
					} else if !cur.dynUnknownEnv {
						envRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}

		if len(tokens) == 0 {
			finishSegment()
			continue
		}

		if cur.dialect == DialectPowerShell || (cur.autoCompat && !inPOSIXCompound && !hasPOSIXBacktick && !inCmdDynFirstTok) {
			if rhsStr, isSafe, isAssign := isPowerShellScalarAssign(tokens); isAssign &&
				(cur.dialect == DialectPowerShell || isSafe || (rhsStr != "" && strings.ContainsAny(rhsStr[:1], "&.$(@{"))) {
				if cur.dialect != DialectPowerShell {
					if forb, unsup := scanCmdSubs(tokens); forb != nil {
						return *forb
					} else if unsup != nil {
						return *unsup
					}
				}
				if !isSafe && rhsStr != "" {
					if cur.depth >= maxWrapperDepth {
						return failUnsupported(DenialSyntaxWrapperDepth, "wrapper depth exceeded during assignment evaluation")
					}
					rhsEnvMutated := false
					rhsSt := cur.cloneFrame()
					rhsSt.dynGitErr = ""
					rhsSt.dialect = DialectPowerShell
					rhsSt.autoCompat = false
					rhsSt.inPSBlock = false
					rhsSt.depth = cur.depth + 1
					rhsSt.pipedInto = false
					rhsSt.inputRedir = false
					rhsSt.cmdDelayedExp = false
					rhsSt.posixPhysicalCD = false
					rhsSt.onBranchSwitch = recordBranchSwitch
					rhsSt.onEnvMutate = func() { rhsEnvMutated = true }
					subRes := parseCommandRecursive(rhsStr, rhsSt)
					if rhsEnvMutated {
						cur.dynUnknownEnv = true
						cur.overrideToken = ""
					}
					if subRes.ForbiddenCmd != "" || subRes.Status == ParseUnsupported {
						return subRes
					}
					targets = append(targets, subRes.Targets...)
					finishSegment()
					continue
				}
				if cur.dialect == DialectPowerShell {
					if forb, unsup := scanCmdSubs(tokens); forb != nil {
						return *forb
					} else if unsup != nil {
						return *unsup
					}
				}
				finishSegment()
				continue
			}
		}

		// Scan all active command substitutions $(...), @(...), `...` in this segment.
		if forb, unsup := scanCmdSubs(tokens); forb != nil {
			return *forb
		} else if unsup != nil {
			return *unsup
		}

		if cur.dialect == DialectPowerShell && cur.inPSBlock && isSafePSPipelinePredicateExpr(tokens) {
			finishSegment()
			continue
		}

		firstLow := strings.ToLower(tokens[0].val)
		if cur.dialect == DialectPOSIX && firstLow == "set" {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			p1, u1 := parsePOSIXSetPhysicalCD(tokens, false, false)
			p2, u2 := parsePOSIXSetPhysicalCD(tokens, true, false)
			touchedPhys := p1 || !p2 || u1 || u2
			if touchedPhys {
				nextPhys, nextUnk := parsePOSIXSetPhysicalCD(tokens, cur.posixPhysicalCD, posixPhysicalCDUnknown)
				if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 {
					if nextPhys != cur.posixPhysicalCD || nextUnk {
						posixPhysicalCDUnknown = true
					}
				} else if condCompoundDepth > 0 || effectivePrevSep == "||" {
					posixPhysicalCDUnknown = true
				} else {
					cur.posixPhysicalCD, posixPhysicalCDUnknown = nextPhys, nextUnk
					if effectivePrevSep == "&&" {
						physCDRequiresAndChain = true
					} else if !posixPhysicalCDUnknown {
						physCDRequiresAndChain = false
					}
				}
			}
			finishSegment()
			continue
		}
		isCDCmd := (cur.dialect == DialectPOSIX || !tokens[0].quoted) && (firstLow == "cd" || firstLow == "set-location" || firstLow == "sl" || firstLow == "chdir")
		isPushdCmd := (cur.dialect == DialectPOSIX || !tokens[0].quoted) && (firstLow == "pushd" || firstLow == "push-location")
		if isCDCmd || isPushdCmd {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 || condCompoundDepth > 0 || effectivePrevSep == "||" {
				cur.unknownDirTainted = true
				finishSegment()
				continue
			}
			if isPushdCmd {
				cur.dirStack = append(cur.dirStack, dirStackEntry{dir: cur.curDir, tainted: cur.unknownDirTainted})
			}
			mode, targetTok, tainted := parseCDFlagsAndTarget(tokens, cur.dialect, cur.autoCompat)
			isPSDirBuiltin := firstLow == "set-location" || firstLow == "sl" || firstLow == "push-location" ||
				cur.dialect == DialectPowerShell || cur.dialect == DialectCmd
			if !isPSDirBuiltin && mode == cdModeDefault && posixPhysicalCDUnknown {
				cur.unknownDirTainted = true
			} else if tainted {
				cur.unknownDirTainted = true
			} else if targetTok != nil {
				if cur.unknownDirTainted && !filepath.IsAbs(targetTok.val) && !isWindowsDriveAbs(targetTok.val) {
					// Relative cd from an unknown working directory stays unknown.
					cur.unknownDirTainted = true
				} else {
					usePhysical := isPSDirBuiltin || mode == cdModePhysical || (mode == cdModeDefault && cur.posixPhysicalCD)
					if usePhysical {
						cur.curDir = resolvePhysicalDirStep(cur.curDir, targetTok.val)
					} else {
						cur.curDir = resolveLogicalDirStep(cur.curDir, targetTok.val)
					}
					cur.unknownDirTainted = false
					dirRequiresAndChain = effectivePrevSep == "&&"
				}
			}
			finishSegment()
			continue
		}
		if (cur.dialect == DialectPOSIX || !tokens[0].quoted) && (firstLow == "popd" || firstLow == "pop-location") {
			if isPOSIXLeftPipe {
				finishSegment()
				continue
			}
			if isPOSIXFinalPipeStage || finalPipeCompoundDepth > 0 || condCompoundDepth > 0 || effectivePrevSep == "||" {
				cur.unknownDirTainted = true
				finishSegment()
				continue
			}
			if cur.unknownDirTainted {
				finishSegment()
				continue
			}
			if len(cur.dirStack) > 0 {
				top := cur.dirStack[len(cur.dirStack)-1]
				cur.dirStack = cur.dirStack[:len(cur.dirStack)-1]
				cur.curDir = top.dir
				cur.unknownDirTainted = top.tainted
			}
			if effectivePrevSep == "&&" {
				dirRequiresAndChain = true
			} else if !cur.unknownDirTainted {
				dirRequiresAndChain = false
			}
			finishSegment()
			continue
		}

		segSt := cur.cloneFrame()
		segSt.dynGitErr = ""
		if segIdx == 0 {
			segSt.dynGitErr = initDynGitErr
		}
		segSt.pipedInto = pipedInto
		segSt.inputRedir = segIdx == 0 && cur.inputRedir
		segSt.prevSep = effectivePrevSep
		segSt.fromXargs = false
		segSt.onBranchSwitch = recordBranchSwitch

		evRes := evaluateCommandTokens(tokens, segSt)
		if evRes.ForbiddenCmd != "" || evRes.Status == ParseUnsupported {
			return evRes
		}
		targets = append(targets, evRes.Targets...)
		finishSegment()
	}
	if len(subshellStack) > 0 || len(posixGroupStack) > 0 {
		return failUnsupported(DenialSyntaxUnclosedQuote, "unclosed '(' subshell or compound block in command")
	}
	if len(targets) > 0 {
		return ParseResult{
			Status:  ParseOKGated,
			Dialect: cur.dialect,
			Targets: targets,
		}
	}
	return ParseResult{
		Status:  ParseOKNonGated,
		Dialect: cur.dialect,
	}
}

func appendMergedVariantTargets(dst []commitTarget, add []commitTarget) []commitTarget {
	for _, at := range add {
		merged := false
		for idx := range dst {
			ct := &dst[idx]
			if sameTargetCore(*ct, at) {
				merged = true
				break
			}
			if ct.action == "commit" && at.action == "commit" {
				tmp := at
				tmp.partialPathspecs = ct.partialPathspecs
				if sameTargetCore(*ct, tmp) {
					ct.partialPathspecs = ct.partialPathspecs || at.partialPathspecs
					merged = true
					break
				}
			}
		}
		if !merged {
			dst = append(dst, at)
		}
	}
	return dst
}

// mergeWrapperVariantStates folds an individual wrapper script-variant state (e.g. raw vs quoted
// PowerShell -Command reconstruction) into the merged state across all variants without leaking
// variant-specific branch confidence across divergent branches.
func mergeWrapperVariantStates(
	singleVariant bool,
	baseHints map[string]branchHintState,
	baseUnknownBranch bool,
	vHints map[string]branchHintState,
	vUnknownBranch bool,
	vMutated map[string]bool,
	vUnknownMutated bool,
	mergedHints map[string]branchHintState,
	mergedUnknownBranch *bool,
	mergedMutated map[string]bool,
	mergedUnknownMutated *bool,
	deletedFromBase map[string]bool,
	anyVariantBecameUnknown *bool,
) (map[string]branchHintState, map[string]bool) {
	if singleVariant {
		*mergedUnknownBranch = vUnknownBranch
		*mergedUnknownMutated = vUnknownMutated
		return vHints, vMutated
	}
	variantBecameUnknown := !baseUnknownBranch && vUnknownBranch
	if variantBecameUnknown {
		*anyVariantBecameUnknown = true
	}
	*mergedUnknownBranch = *mergedUnknownBranch || vUnknownBranch
	*mergedUnknownMutated = *mergedUnknownMutated || vUnknownMutated
	for k, v := range vMutated {
		if v {
			mergedMutated[k] = true
		}
	}
	for k := range baseHints {
		if _, ok := vHints[k]; !ok {
			deletedFromBase[k] = true
			if prev, exists := mergedHints[k]; exists && prev == baseHints[k] {
				delete(mergedHints, k)
			} else if exists {
				mergedHints[k] = branchHintState{detached: true}
			}
		}
	}
	if variantBecameUnknown {
		for k, prev := range mergedHints {
			if _, ok := vHints[k]; !ok {
				if baseVal, hadBase := baseHints[k]; hadBase && prev == baseVal {
					delete(mergedHints, k)
				} else {
					mergedHints[k] = branchHintState{detached: true}
				}
			}
		}
	}
	for k, v := range vHints {
		baseVal, hadBase := baseHints[k]
		if hadBase && v == baseVal {
			continue
		}
		if hadBase && deletedFromBase[k] {
			mergedHints[k] = branchHintState{detached: true}
			continue
		}
		if !hadBase && *anyVariantBecameUnknown {
			mergedHints[k] = branchHintState{detached: true}
			continue
		}
		if prev, exists := mergedHints[k]; exists && (!hadBase || prev != baseVal) && prev != v {
			mergedHints[k] = branchHintState{detached: true}
		} else {
			mergedHints[k] = v
		}
	}
	return mergedHints, mergedMutated
}

func taintIfOpaqueWrapperStateChanged(
	segSt *parseChainState,
	touchedBranchOrMutated bool,
	resUnknownBranch, prevUnknownBranch bool,
	resUnknownMutated, prevUnknownMutated bool,
	resHints, prevHints map[string]branchHintState,
	resMutated, prevMutated map[string]bool,
) {
	if touchedBranchOrMutated ||
		resUnknownBranch != prevUnknownBranch ||
		resUnknownMutated != prevUnknownMutated ||
		!branchHintsEqual(resHints, prevHints) ||
		!boolMapsEqual(resMutated, prevMutated) {
		*segSt.unknownBranchTainted = true
		clear(segSt.branchHints)
		*segSt.unknownRepoMutated = true
		if segSt.onBranchSwitch != nil {
			segSt.onBranchSwitch("", false)
		}
		if segSt.onRepoMutate != nil {
			segSt.onRepoMutate()
		}
	}
}

func evaluateCommandTokens(tokens []shellToken, st *parseChainState) ParseResult {
	segSt := st.cloneFrame()
	segSt.ensureTrackedInit()

	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         segSt.dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}

	segHasInputRedir := segSt.inputRedir
	for _, t := range tokens {
		if t.hasInputRedir {
			segHasInputRedir = true
			break
		}
	}

	i, segIndex, segGitDir, segWorkTree, segOverrideToken, segEnv, segIgnoreEnv, segDynGitErr, sawDotCall := scanLeadingEnvAndCallWithTokens(
		tokens, segSt.dialect, segSt.autoCompat, segSt.indexFile, segSt.gitDir, segSt.workTree, segSt.overrideToken, segSt.env, segSt.ignoreEnv,
	)
	segSt.indexFile = segIndex
	segSt.gitDir = segGitDir
	segSt.workTree = segWorkTree
	segSt.overrideToken = segOverrideToken
	segSt.env = segEnv
	segSt.ignoreEnv = segIgnoreEnv
	if segDynGitErr != "" {
		segSt.dynGitErr = segDynGitErr
	}

	if i >= len(tokens) {
		// Bare call operator '&' or '.' with no command (including after leading '!' / env prefix)
		if len(tokens) > 0 {
			lastTok := tokens[len(tokens)-1]
			if !lastTok.quoted && !lastTok.isBlock && !lastTok.isParenExpr && (lastTok.val == "&" || lastTok.val == ".") {
				return failUnsupported(DenialUnsupportedSyntax, fmt.Sprintf("missing target after call operator %q", lastTok.val))
			}
		}
		if sawDotCall {
			return failUnsupported(DenialSyntaxOpaqueExec, "opaque script sourcing via \".\" is not supported; failing closed")
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
	}

	cmdTok := tokens[i]
	exe := exeBaseNameForDialect(cmdTok.val, segSt.dialect)

	if (segSt.dialect == DialectPowerShell || segSt.autoCompat) && hasDynamicPSCreateToken(tokens[i:]) {
		return failUnsupported(DenialSyntaxOpaqueExec, "PowerShell dynamic scriptblock/PowerShell creation is opaque; failing closed")
	}

	if segSt.dialect == DialectCmd {
		if childScripts, failOpaque, handled := unwrapCmdControlFlow(tokens[i:]); handled {
			if failOpaque {
				return failUnsupported(DenialSyntaxOpaqueExec, "cmd control-flow statement is opaque; failing closed")
			}
			subDynErr := segSt.dynGitErr
			if subDynErr == "" && segSt.dynUnknownEnv {
				subDynErr = "CrossVerify gate: dynamic environment mutation cannot be resolved statically; failing closed."
			}
			if subDynErr == "" && segSt.unknownDirTainted {
				subDynErr = "CrossVerify gate: working directory changed dynamically; failing closed."
			}
			var combinedTargets []commitTarget
			for _, script := range childScripts {
				if segSt.depth >= maxWrapperDepth {
					return failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("cmd control-flow nesting exceeded maximum depth (%d)", maxWrapperDepth))
				}
				subSt := segSt.cloneBranchIsolated()
				subSt.dynGitErr = subDynErr
				subSt.dialect = DialectCmd
				subSt.depth = segSt.depth + 1
				subSt.pipedInto = false
				subSt.inputRedir = false
				subSt.posixPhysicalCD = false
				subRes := parseCommandRecursive(script, subSt)
				if subRes.ForbiddenCmd != "" || subRes.Status == ParseUnsupported {
					return subRes
				}
				if subRes.Status == ParseOKGated {
					combinedTargets = append(combinedTargets, subRes.Targets...)
				}
				mergeChildBranchHints(segSt.branchHints, segSt.unknownBranchTainted, subSt.branchHints, *subSt.unknownBranchTainted)
			}
			if len(combinedTargets) > 0 {
				return ParseResult{
					Status:  ParseOKGated,
					Dialect: segSt.dialect,
					Targets: combinedTargets,
				}
			}
			return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
		}
	}

	// Detect piped or input-redirected shell execution (e.g. `... | sh`, `bash < script`, `sh <<EOF`)
	if !cmdTok.isBlock && !isTokenDynamic(cmdTok, segSt.dialect) && isShellExeName(exe) && (segSt.pipedInto || segHasInputRedir) {
		return failUnsupported(DenialSyntaxPipeToShell, fmt.Sprintf("piped or redirected shell execution via %q is not supported; failing closed", exe))
	}

	w := unwrapWrapperOrSubshell(
		tokens[i:],
		segSt.dialect,
		segSt.autoCompat,
		segSt.curDir,
		segSt.env,
		segSt.indexFile,
		segSt.gitDir,
		segSt.workTree,
		segSt.overrideToken,
		segSt.ignoreEnv,
		segSt.dynGitErr,
	)
	if w.isWrapper {
		if segSt.depth >= maxWrapperDepth {
			return failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("shell wrapper nesting exceeded maximum depth (%d)", maxWrapperDepth))
		}
		passPipe := segSt.pipedInto && !isShellExeName(exe) && exe != "start-process" && exe != "saps" && exe != "start" && exe != "xargs"
		passInputRedir := segHasInputRedir && !isShellExeName(exe) && exe != "start-process" && exe != "saps" && exe != "start" && exe != "xargs"
		passFromXargs := segSt.fromXargs || w.childFromXargs

		evalSingleWrapper := func(ws wrapperSpec, branchSt *parseChainState) ParseResult {
			if ws.failCode != DenialNone {
				if segSt.fromXargs {
					return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking %q cannot be verified statically; failing closed", exe))
				}
				return failUnsupported(ws.failCode, ws.failErr)
			}
			if ws.noCommand {
				return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
			}
			childAutoCompat := segSt.autoCompat && ws.childDialect == segSt.dialect && !cmdTok.isBlock

			if len(ws.childTokens) > 0 {
				var childSt *parseChainState
				opaqueTouchedBranch := false
				opaqueMutated := false
				if ws.childOpaqueGitContext {
					childSt = branchSt.clone()
					childSt.onBranchSwitch = func(repoKey string, repoOK bool) {
						opaqueTouchedBranch = true
					}
					childSt.onRepoMutate = func() {
						opaqueMutated = true
					}
				} else {
					childSt = branchSt.cloneFrame()
				}
				childSt.curDir = ws.childDir
				childSt.indexFile = ws.childIndex
				childSt.gitDir = ws.childGitDir
				childSt.workTree = ws.childWorkTree
				childSt.env = ws.childEnv
				childSt.ignoreEnv = ws.childIgnoreEnv
				childSt.dynGitErr = ws.childDynEnvErr
				childSt.dialect = ws.childDialect
				childSt.autoCompat = childAutoCompat
				childSt.inPSBlock = false
				childSt.overrideToken = ws.childOverrideToken
				childSt.depth = segSt.depth + 1
				childSt.pipedInto = passPipe
				childSt.inputRedir = passInputRedir
				childSt.cmdDelayedExp = ws.childCmdDelayed
				childSt.dynUnknownEnv = segSt.dynUnknownEnv && !ws.childIgnoreEnv
				childSt.unknownDirTainted = segSt.unknownDirTainted && ws.childDir == segSt.curDir
				childSt.prevSep = ""
				childSt.fromXargs = passFromXargs

				childRes := evaluateCommandTokens(ws.childTokens, childSt)
				if childRes.ForbiddenCmd != "" || childRes.Status == ParseUnsupported {
					return childRes
				}
				if segSt.fromXargs && isShellExeName(exe) {
					return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking shell %q cannot be verified statically; failing closed", exe))
				}
				if ws.childOpaqueGitContext {
					if childRes.Status == ParseOKGated {
						return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("%s alters account/home Git configuration context; failing closed on gated Git command", exe))
					}
					taintIfOpaqueWrapperStateChanged(
						branchSt,
						opaqueTouchedBranch || opaqueMutated,
						*childSt.unknownBranchTainted, *branchSt.unknownBranchTainted,
						*childSt.unknownRepoMutated, *branchSt.unknownRepoMutated,
						childSt.branchHints, branchSt.branchHints,
						childSt.mutatedRepos, branchSt.mutatedRepos,
					)
				}
				return childRes
			}

			variants := make([]string, 0, 1+len(ws.altChildScripts))
			variants = append(variants, ws.childScript)
			variants = append(variants, ws.altChildScripts...)

			baseHints := cloneBranchHints(branchSt.branchHints)
			baseUnknownBranch := *branchSt.unknownBranchTainted
			baseMutated := cloneBoolMap(branchSt.mutatedRepos)
			baseUnknownMutated := *branchSt.unknownRepoMutated

			mergedHints := cloneBranchHints(baseHints)
			mergedUnknownBranch := baseUnknownBranch
			mergedMutated := cloneBoolMap(baseMutated)
			mergedUnknownMutated := baseUnknownMutated
			deletedFromBase := make(map[string]bool)
			anyVariantBecameUnknown := false
			opaqueTouchedBranch := false
			opaqueMutated := false
			vOnBranchSwitch := branchSt.onBranchSwitch
			vOnRepoMutate := branchSt.onRepoMutate
			if ws.childOpaqueGitContext {
				vOnBranchSwitch = func(repoKey string, repoOK bool) {
					opaqueTouchedBranch = true
				}
				vOnRepoMutate = func() {
					opaqueMutated = true
				}
			}

			var combinedTargets []commitTarget
			var firstUnsupported *ParseResult

			for _, script := range variants {
				vSt := branchSt.clone()
				vSt.curDir = ws.childDir
				vSt.indexFile = ws.childIndex
				vSt.gitDir = ws.childGitDir
				vSt.workTree = ws.childWorkTree
				vSt.env = ws.childEnv
				vSt.ignoreEnv = ws.childIgnoreEnv
				vSt.dynGitErr = ws.childDynEnvErr
				vSt.dialect = ws.childDialect
				vSt.autoCompat = childAutoCompat
				vSt.inPSBlock = false
				vSt.overrideToken = ws.childOverrideToken
				vSt.depth = segSt.depth + 1
				vSt.pipedInto = passPipe
				vSt.inputRedir = passInputRedir
				vSt.cmdDelayedExp = ws.childCmdDelayed
				vSt.posixPhysicalCD = false
				vSt.onBranchSwitch = vOnBranchSwitch
				vSt.onRepoMutate = vOnRepoMutate
				vSt.onEnvMutate = nil

				vRes := parseCommandRecursive(script, vSt)
				if vRes.ForbiddenCmd != "" {
					return vRes
				}
				if vRes.Status == ParseUnsupported {
					if firstUnsupported == nil {
						u := vRes
						firstUnsupported = &u
					}
					continue
				}
				if vRes.Status == ParseOKGated {
					combinedTargets = appendMergedVariantTargets(combinedTargets, vRes.Targets)
				}
				mergedHints, mergedMutated = mergeWrapperVariantStates(
					len(variants) == 1,
					baseHints, baseUnknownBranch,
					vSt.branchHints, *vSt.unknownBranchTainted,
					vSt.mutatedRepos, *vSt.unknownRepoMutated,
					mergedHints, &mergedUnknownBranch,
					mergedMutated, &mergedUnknownMutated,
					deletedFromBase, &anyVariantBecameUnknown,
				)
			}

			if segSt.fromXargs && (isShellExeName(exe) || len(combinedTargets) > 0) {
				return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking %q cannot be verified statically; failing closed", exe))
			}
			if ws.childOpaqueGitContext {
				if firstUnsupported != nil {
					return *firstUnsupported
				}
				if len(combinedTargets) > 0 {
					return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("%s alters account/home Git configuration context; failing closed on gated Git command", exe))
				}
				taintIfOpaqueWrapperStateChanged(
					branchSt,
					opaqueTouchedBranch || opaqueMutated,
					mergedUnknownBranch, baseUnknownBranch,
					mergedUnknownMutated, baseUnknownMutated,
					mergedHints, baseHints,
					mergedMutated, baseMutated,
				)
				return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
			}

			clear(branchSt.branchHints)
			for k, v := range mergedHints {
				branchSt.branchHints[k] = v
			}
			*branchSt.unknownBranchTainted = mergedUnknownBranch
			clear(branchSt.mutatedRepos)
			for k, v := range mergedMutated {
				branchSt.mutatedRepos[k] = v
			}
			*branchSt.unknownRepoMutated = mergedUnknownMutated

			if firstUnsupported != nil {
				return *firstUnsupported
			}
			if len(combinedTargets) > 0 {
				return ParseResult{
					Status:  ParseOKGated,
					Dialect: segSt.dialect,
					Targets: combinedTargets,
				}
			}
			return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
		}

		if w.altChild == nil {
			wRes := evalSingleWrapper(w, segSt)
			if sawDotCall && wRes.Status == ParseOKNonGated && (segSt.autoCompat || !cmdTok.isBlock) {
				return failUnsupported(DenialSyntaxOpaqueExec, "opaque script sourcing via \".\" is not supported; failing closed")
			}
			return wRes
		}

		type altBranchState struct {
			hints          map[string]branchHintState
			unknownBranch  bool
			mutated        map[string]bool
			unknownMutated bool
		}
		var combinedTargets []commitTarget
		var firstUnsupported *ParseResult
		var branchStates []altBranchState

		for cur := &w; cur != nil; cur = cur.altChild {
			ws := *cur
			ws.altChild = nil
			bSt := segSt.clone()
			bRes := evalSingleWrapper(ws, bSt)
			if bRes.ForbiddenCmd != "" {
				return bRes
			}
			if bRes.Status == ParseUnsupported {
				if firstUnsupported == nil {
					u := bRes
					firstUnsupported = &u
				}
				continue
			}
			if bRes.Status == ParseOKGated {
				combinedTargets = appendMergedVariantTargets(combinedTargets, bRes.Targets)
			}
			branchStates = append(branchStates, altBranchState{
				hints:          bSt.branchHints,
				unknownBranch:  *bSt.unknownBranchTainted,
				mutated:        bSt.mutatedRepos,
				unknownMutated: *bSt.unknownRepoMutated,
			})
		}

		if firstUnsupported != nil {
			return *firstUnsupported
		}
		if len(branchStates) > 0 {
			mergedHints := cloneBranchHints(branchStates[0].hints)
			mergedUnknownBranch := branchStates[0].unknownBranch
			mergedMutated := cloneBoolMap(branchStates[0].mutated)
			mergedUnknownMutated := branchStates[0].unknownMutated

			for _, bs := range branchStates[1:] {
				mergedUnknownMutated = mergedUnknownMutated || bs.unknownMutated
				for k, v := range bs.mutated {
					if v {
						mergedMutated[k] = true
					}
				}
				if bs.unknownBranch != mergedUnknownBranch {
					mergedUnknownBranch = true
					clear(mergedHints)
				} else {
					for k := range mergedHints {
						if _, ok := bs.hints[k]; !ok {
							mergedHints[k] = branchHintState{detached: true}
						}
					}
					mergeChildBranchHints(mergedHints, &mergedUnknownBranch, bs.hints, bs.unknownBranch)
				}
			}

			clear(segSt.branchHints)
			for k, v := range mergedHints {
				segSt.branchHints[k] = v
			}
			*segSt.unknownBranchTainted = mergedUnknownBranch
			clear(segSt.mutatedRepos)
			for k, v := range mergedMutated {
				segSt.mutatedRepos[k] = v
			}
			*segSt.unknownRepoMutated = mergedUnknownMutated
		}

		if segSt.fromXargs && (isShellExeName(exe) || len(combinedTargets) > 0) {
			return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs invoking %q cannot be verified statically; failing closed", exe))
		}
		if len(combinedTargets) > 0 {
			return ParseResult{
				Status:  ParseOKGated,
				Dialect: segSt.dialect,
				Targets: combinedTargets,
			}
		}
		if sawDotCall && (segSt.autoCompat || !cmdTok.isBlock) {
			return failUnsupported(DenialSyntaxOpaqueExec, "opaque script sourcing via \".\" is not supported; failing closed")
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
	}

	// Opaque execution commands and shell sourcing builtins (never path-qualified binaries).
	hasPathSep := strings.ContainsAny(cmdTok.val, `/\`)
	if !hasPathSep && (exe == "eval" || exe == "invoke-expression" || exe == "iex" || exe == "invoke-command" || exe == "icm") {
		return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("opaque dynamic execution command %q is not supported; failing closed", exe))
	}

	// POSIX `source` / `.` script sourcing fails closed as opaque execution.
	if !cmdTok.isBlock && !hasPathSep && (((segSt.dialect == DialectPOSIX || segSt.autoCompat) && exe == "source") || exe == ".") {
		return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("opaque script sourcing via %q is not supported; failing closed", exe))
	}

	var blockTargets []commitTarget
	if segSt.dialect == DialectPowerShell {
		blkDynErr := segSt.dynGitErr
		if blkDynErr == "" && segSt.dynUnknownEnv {
			blkDynErr = "CrossVerify gate: dynamic environment mutation cannot be resolved statically; failing closed."
		}
		if blkDynErr == "" && segSt.unknownDirTainted {
			blkDynErr = "CrossVerify gate: working directory changed dynamically; failing closed."
		}
		isPOSIXFuncHdr := i == 0 && !cmdTok.quoted && strings.HasSuffix(cmdTok.val, "()") && len(cmdTok.val) > 2 &&
			len(cmdTok.cmdSubs) == 1 && cmdTok.cmdSubs[0].body == ""
		inspectBlockBody := func(body string) (*ParseResult, *ParseResult) {
			if strings.TrimSpace(body) == "" {
				return nil, nil
			}
			if segSt.depth >= maxWrapperDepth {
				u := failUnsupported(DenialSyntaxWrapperDepth, fmt.Sprintf("scriptblock nesting exceeded maximum depth (%d)", maxWrapperDepth))
				return nil, &u
			}
			blkSt := segSt.cloneBranchIsolated()
			blkSt.dynGitErr = blkDynErr
			blkSt.dialect = DialectPowerShell
			blkSt.inPSBlock = true
			if !isPOSIXFuncHdr {
				blkSt.autoCompat = false
			}
			blkSt.depth = segSt.depth + 1
			blkSt.pipedInto = false
			blkSt.inputRedir = false
			blkSt.posixPhysicalCD = false
			blkSt.onEnvMutate = nil
			blkRes := parseCommandRecursive(body, blkSt)
			if blkRes.ForbiddenCmd != "" {
				return &blkRes, nil
			}
			if blkRes.Status == ParseUnsupported {
				return nil, &blkRes
			}
			blockTargets = append(blockTargets, blkRes.Targets...)
			mergeChildBranchHints(segSt.branchHints, segSt.unknownBranchTainted, blkSt.branchHints, *blkSt.unknownBranchTainted)
			return nil, nil
		}
		var inspectTokBlocks func(toks []shellToken) (*ParseResult, *ParseResult)
		inspectTokBlocks = func(toks []shellToken) (*ParseResult, *ParseResult) {
			for _, bt := range toks {
				if bt.isBlock {
					if forb, unsup := inspectBlockBody(bt.val); forb != nil || unsup != nil {
						return forb, unsup
					}
				}
				if len(bt.commaElems) > 0 {
					if forb, unsup := inspectTokBlocks(bt.commaElems); forb != nil || unsup != nil {
						return forb, unsup
					}
				}
			}
			return nil, nil
		}
		if forb, unsup := inspectTokBlocks(tokens[i:]); forb != nil {
			return *forb
		} else if unsup != nil {
			return *unsup
		}

		// Under DialectAuto compat, recognize POSIX function header `f() { ... }` / `f() (...)`
		// so `f()` does not trigger a false dynamic executable mismatch before block recursion.
		// Only applies at command start (i == 0), never after PowerShell `&`/`.` call operators or env prefixes.
		if segSt.autoCompat && i == 0 && !cmdTok.quoted && strings.HasSuffix(cmdTok.val, "()") && len(cmdTok.val) > 2 &&
			len(cmdTok.cmdSubs) == 1 && cmdTok.cmdSubs[0].body == "" &&
			i+2 == len(tokens) && (tokens[i+1].isBlock || tokens[i+1].isParenExpr) {
			fnName := cmdTok.val[:len(cmdTok.val)-2]
			validFnName := isIdentStartByte(fnName[0])
			for k := 1; k < len(fnName) && validFnName; k++ {
				if !isIdentContByte(fnName[k]) && fnName[k] != '-' {
					validFnName = false
				}
			}
			if validFnName {
				if len(blockTargets) > 0 {
					return ParseResult{
						Status:  ParseOKGated,
						Dialect: segSt.dialect,
						Targets: blockTargets,
					}
				}
				if sawDotCall && segSt.autoCompat {
					return failUnsupported(DenialSyntaxOpaqueExec, "opaque script sourcing via \".\" is not supported; failing closed")
				}
				return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
			}
		}
	}

	// Dynamic executable check
	if isTokenDynamic(cmdTok, segSt.dialect) || (segSt.cmdDelayedExp && hasBangVarPattern(cmdTok.val)) {
		if segSt.fromXargs {
			return failUnsupported(DenialSyntaxOpaqueExec, fmt.Sprintf("xargs dynamic executable %q cannot be statically verified; failing closed", RedactSensitiveTokens(cmdTok.val)))
		}
		return failUnsupported(DenialSyntaxDynamicExec, fmt.Sprintf("dynamic executable %q cannot be statically verified; failing closed", RedactSensitiveTokens(cmdTok.val)))
	}

	if cvRes, handled := evaluateCrossVerifyCommand(tokens, i, segSt.dialect, segSt.autoCompat); handled {
		if cvRes.ForbiddenCmd == "" && segSt.fromXargs {
			return failUnsupported(DenialSyntaxOpaqueExec, "xargs invoking crossverify cannot be statically verified; failing closed")
		}
		if sawDotCall && cvRes.Status == ParseOKNonGated && segSt.autoCompat {
			return failUnsupported(DenialSyntaxOpaqueExec, "opaque script sourcing via \".\" is not supported; failing closed")
		}
		return cvRes
	}
	if exe != "git" && exe != "git.exe" {
		if len(blockTargets) > 0 {
			return ParseResult{
				Status:  ParseOKGated,
				Dialect: segSt.dialect,
				Targets: blockTargets,
			}
		}
		if sawDotCall {
			return failUnsupported(DenialSyntaxOpaqueExec, "PowerShell dot-sourced script execution is opaque; failing closed")
		}
		return ParseResult{Status: ParseOKNonGated, Dialect: segSt.dialect}
	}
	if segSt.fromXargs {
		return failUnsupported(DenialSyntaxOpaqueExec, "xargs invoking git cannot be verified statically; failing closed")
	}
	gitRes := evaluateGitInvocation(tokens, i+1, segSt)
	if len(blockTargets) > 0 && gitRes.Status == ParseOKGated {
		gitRes.Targets = append(blockTargets, gitRes.Targets...)
	} else if len(blockTargets) > 0 && gitRes.Status == ParseOKNonGated {
		return ParseResult{
			Status:  ParseOKGated,
			Dialect: segSt.dialect,
			Targets: blockTargets,
		}
	}
	if sawDotCall && gitRes.Status == ParseOKNonGated && segSt.autoCompat {
		return failUnsupported(DenialSyntaxOpaqueExec, "opaque script sourcing via \".\" is not supported; failing closed")
	}
	return gitRes
}
