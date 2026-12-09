package hook

import (
	"fmt"
	"strconv"
	"strings"
)

type wrapperSpec struct {
	isWrapper             bool
	childTokens           []shellToken
	childScript           string
	altChildScripts       []string
	altChild              *wrapperSpec
	childDialect          ShellDialect
	childDir              string
	childEnv              map[string]trackedEnvValue
	childIndex            string
	childGitDir           string
	childWorkTree         string
	childOverrideToken    string
	childIgnoreEnv        bool
	childDynEnvErr        string
	childCmdDelayed       bool
	childOpaqueGitContext bool
	childFromXargs        bool
	failCode              DenialCode
	failErr               string
	noCommand             bool
}

func (res *wrapperSpec) clearChildEnv() {
	res.childIndex = ""
	res.childGitDir = ""
	res.childWorkTree = ""
	res.childOverrideToken = ""
	res.childEnv = map[string]trackedEnvValue{}
	res.childIgnoreEnv = true
}

func (res *wrapperSpec) applyChildEnv(rawName, val string, dyn, set, ci bool) {
	key := canonicalTrackedEnvKeyWithCase(rawName, ci)
	if canon := canonicalGitEnvKeyWithCase(key, ci); canon != "" {
		if dyn && res.childDynEnvErr == "" {
			res.childDynEnvErr = fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", canon)
		}
		newVal := ""
		if set {
			newVal = val
		}
		switch canon {
		case "GIT_INDEX_FILE":
			res.childIndex = newVal
		case "GIT_DIR":
			res.childGitDir = newVal
		case "GIT_WORK_TREE":
			res.childWorkTree = newVal
		}
	}
	if canon := canonicalDisallowedGitEnvKeyWithCase(key, ci); canon != "" {
		if dyn && res.childDynEnvErr == "" {
			res.childDynEnvErr = fmt.Sprintf("CrossVerify gate: dynamically expanded environment variable %s cannot be resolved statically; failing closed.", canon)
		}
	}
	if canon := canonicalOverrideTokenEnvKeyWithCase(key, ci); canon != "" {
		if set && !dyn {
			res.childOverrideToken = strings.TrimSpace(val)
		} else {
			res.childOverrideToken = ""
		}
	}
	if key != "" {
		if set {
			res.childEnv[key] = trackedEnvValue{val: val, set: true, dynamic: dyn}
		} else {
			res.childEnv[key] = trackedEnvValue{set: false}
		}
	}
}

func (res *wrapperSpec) applyEnvAssignToken(tok shellToken, ci bool) bool {
	eq := strings.IndexByte(tok.val, '=')
	if eq <= 0 || !isEnvAssignKey(tok.val[:eq]) {
		return false
	}
	rawName := tok.val[:eq]
	rawVal := tok.val[eq+1:]
	val := unwrapEnvAssignmentValue(rawVal)
	dyn := tok.hasExpand || valueHasDynamicExpansion(rawVal)
	res.applyChildEnv(rawName, val, dyn, true, ci)
	return true
}

func isShellExeName(exe string) bool {
	switch exe {
	case "sh", "sh.exe", "bash", "bash.exe", "zsh", "zsh.exe", "dash", "dash.exe",
		"pwsh", "pwsh.exe", "powershell", "powershell.exe", "cmd", "cmd.exe":
		return true
	}
	return false
}

type prefixWrapperSpec struct {
	name                string
	defaultPOSIXDialect bool
	opaqueGitContext    bool
	fromXargs           bool
	allowClearEnv       bool
	allowNegNum         bool
	singleDashIsPos     bool

	noCmdFlags       []string
	boolFlags        []string
	valueFlags       []string
	valuePrefixes    []string
	eqValuePrefixes  []string
	pidFlags         []string
	pidEqPrefixes    []string
	shellTriggerFlag string

	hasShortClusters  bool
	shortBoolChars    string
	shortNoCmdChars   string
	shortValChars     string
	shortPIDBoolChars string
	shortPIDValChars  string

	missingValNoun     string
	postFlagSkipCount  int
	postFlagMissingErr string
	shellOpaqueErr     string
}

var setsidPrefixSpec = prefixWrapperSpec{
	name:             "setsid",
	singleDashIsPos:  true,
	noCmdFlags:       []string{"-h", "--help", "-V", "--version"},
	boolFlags:        []string{"--ctty", "--wait", "--fork"},
	hasShortClusters: true,
	shortBoolChars:   "cwf",
	shortNoCmdChars:  "hV",
}

var prefixWrapperSpecs = map[string]prefixWrapperSpec{
	"command": {
		name:       "command",
		boolFlags:  []string{"-p"},
		noCmdFlags: []string{"-v", "-V"},
	},
	"exec": {
		name:          "exec",
		boolFlags:     []string{"-l"},
		valueFlags:    []string{"-a"},
		allowClearEnv: true,
	},
	"nohup": {
		name:       "nohup",
		noCmdFlags: []string{"--help", "--version"},
	},
	"time": {
		name:          "time",
		boolFlags:     []string{"-p", "-a", "--append", "-v", "--verbose", "-q", "--quiet"},
		valueFlags:    []string{"-o", "--output", "-f", "--format"},
		valuePrefixes: []string{"--output=", "--format="},
	},
	"timeout": {
		name:               "timeout",
		boolFlags:          []string{"--preserve-status", "--foreground", "-v", "--verbose"},
		valueFlags:         []string{"-k", "--kill-after", "-s", "--signal"},
		valuePrefixes:      []string{"--kill-after=", "--signal=", "-k", "-s"},
		postFlagSkipCount:  1,
		postFlagMissingErr: "timeout missing duration",
	},
	"nice": {
		name:          "nice",
		valueFlags:    []string{"-n", "--adjustment"},
		valuePrefixes: []string{"--adjustment="},
		allowNegNum:   true,
	},
	"stdbuf": {
		name:          "stdbuf",
		valueFlags:    []string{"-i", "--input", "-o", "--output", "-e", "--error"},
		valuePrefixes: []string{"--input=", "--output=", "--error=", "-i", "-o", "-e"},
	},
	"setsid":     setsidPrefixSpec,
	"setsid.exe": setsidPrefixSpec,
	"ionice": {
		name:             "ionice",
		noCmdFlags:       []string{"-h", "--help", "-V", "--version"},
		boolFlags:        []string{"-t", "--ignore"},
		valueFlags:       []string{"-c", "--class", "-n", "--classdata", "-p", "--pid", "-P", "--pgid", "-u", "--uid"},
		eqValuePrefixes:  []string{"--class=", "--classdata="},
		pidFlags:         []string{"-p", "--pid", "-P", "--pgid", "-u", "--uid"},
		pidEqPrefixes:    []string{"--pid=", "--pgid=", "--uid="},
		hasShortClusters: true,
		shortBoolChars:   "t",
		shortValChars:    "cn",
		shortPIDValChars: "pPu",
	},
	"taskset": {
		name:              "taskset",
		noCmdFlags:        []string{"-h", "--help", "-V", "--version"},
		boolFlags:         []string{"-a", "--all-tasks", "-c", "--cpu-list"},
		pidFlags:          []string{"-p", "--pid"},
		hasShortClusters:  true,
		shortBoolChars:    "ac",
		shortPIDBoolChars: "p",
		postFlagSkipCount: 1,
	},
	"chrt": {
		name:              "chrt",
		noCmdFlags:        []string{"-h", "--help", "-V", "--version", "-m", "--max"},
		boolFlags:         []string{"-a", "--all-tasks", "-b", "--batch", "-d", "--deadline", "-f", "--fifo", "-i", "--idle", "-o", "--other", "-r", "--rr", "-R", "--reset-on-fork", "-v", "--verbose"},
		valueFlags:        []string{"--sched-runtime", "--sched-period", "--sched-deadline", "-T", "-P", "-D"},
		eqValuePrefixes:   []string{"--sched-runtime=", "--sched-period=", "--sched-deadline="},
		pidFlags:          []string{"-p", "--pid"},
		postFlagSkipCount: 1,
	},
	"caffeinate": {
		name:             "caffeinate",
		valueFlags:       []string{"-t", "-w"},
		hasShortClusters: true,
		shortBoolChars:   "dimsu",
		shortValChars:    "tw",
	},
	"fakeroot": {
		name:            "fakeroot",
		noCmdFlags:      []string{"-h", "--help", "-v", "--version"},
		boolFlags:       []string{"-u", "--unknown-is-real"},
		valueFlags:      []string{"-l", "--lib", "-f", "--faked", "-s", "-i", "-b", "--fd-base"},
		eqValuePrefixes: []string{"--lib=", "--faked=", "--fd-base="},
	},
	"doas": {
		name:             "doas",
		opaqueGitContext: true,
		noCmdFlags:       []string{"-L"},
		boolFlags:        []string{"-n"},
		valueFlags:       []string{"-C", "-u", "-a"},
		shellTriggerFlag: "-s",
		missingValNoun:   "argument",
		shellOpaqueErr:   "doas -s interactive shell is opaque; failing closed",
	},
	"xargs": {
		name:                "xargs",
		defaultPOSIXDialect: true,
		fromXargs:           true,
		noCmdFlags:          []string{"--help", "--version", "--show-limits"},
		boolFlags: []string{
			"-0", "--null", "-p", "--interactive", "-r", "--no-run-if-empty",
			"-t", "--verbose", "-x", "--exit", "-o", "--open-tty", "-i", "--replace", "-e", "--eof",
		},
		valueFlags: []string{
			"-a", "--arg-file", "-d", "--delimiter", "-E", "-I", "-L", "--max-lines",
			"-l", "-n", "--max-args", "-P", "--max-procs", "-s", "--max-chars",
		},
		eqValuePrefixes: []string{
			"--arg-file=", "--delimiter=", "--eof=", "--replace=",
			"--max-lines=", "--max-args=", "--max-procs=", "--max-chars=",
		},
		hasShortClusters: true,
		shortBoolChars:   "0prtxoei",
		shortValChars:    "adEILlnPs",
		missingValNoun:   "argument",
	},
}

func unwrapPrefixWrapper(spec prefixWrapperSpec, tokens []shellToken, dialect ShellDialect, res wrapperSpec) wrapperSpec {
	res.isWrapper = true
	res.childDialect = dialect
	if spec.defaultPOSIXDialect && (res.childDialect == "" || res.childDialect == DialectAuto) {
		res.childDialect = DialectPOSIX
	}
	if spec.opaqueGitContext {
		res.childOpaqueGitContext = true
	}
	if spec.fromXargs {
		res.childFromXargs = true
	}
	noun := spec.missingValNoun
	if noun == "" {
		noun = "value"
	}
	sawPID := false
	sawShell := false
	j := 1
	for ; j < len(tokens); j++ {
		tok := tokens[j]
		if tok.val == "--" {
			j++
			break
		}
		if stringInSlice(tok.val, spec.noCmdFlags) {
			res.noCommand = true
			return res
		}
		if spec.allowClearEnv && tok.val == "-c" {
			res.clearChildEnv()
			continue
		}
		if spec.shellTriggerFlag != "" && tok.val == spec.shellTriggerFlag {
			sawShell = true
			continue
		}
		if stringInSlice(tok.val, spec.boolFlags) {
			continue
		}
		isPID := stringInSlice(tok.val, spec.pidFlags)
		if isPID {
			sawPID = true
		}
		if stringInSlice(tok.val, spec.valueFlags) {
			if j+1 >= len(tokens) {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = fmt.Sprintf("%s %s missing %s", spec.name, tok.val, noun)
				return res
			}
			j++
			continue
		}
		if isPID {
			continue
		}
		matchedPrefix := false
		for _, p := range spec.valuePrefixes {
			if strings.HasPrefix(tok.val, p) && len(tok.val) > len(p) {
				matchedPrefix = true
				break
			}
		}
		if !matchedPrefix {
			for _, p := range spec.eqValuePrefixes {
				if strings.HasPrefix(tok.val, p) {
					matchedPrefix = true
					break
				}
			}
		}
		if !matchedPrefix {
			for _, p := range spec.pidEqPrefixes {
				if strings.HasPrefix(tok.val, p) {
					sawPID = true
					matchedPrefix = true
					break
				}
			}
		}
		if matchedPrefix {
			continue
		}
		if spec.allowNegNum && strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
			rest := strings.TrimPrefix(tok.val[1:], "n")
			allDigits := rest != ""
			for k := 0; k < len(rest); k++ {
				if rest[k] < '0' || rest[k] > '9' {
					allDigits = false
					break
				}
			}
			if allDigits {
				continue
			}
		}
		if spec.hasShortClusters && strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 && !strings.HasPrefix(tok.val, "--") {
			handled := true
			needArg := false
			for k := 1; k < len(tok.val); k++ {
				ch := tok.val[k]
				switch {
				case strings.IndexByte(spec.shortNoCmdChars, ch) >= 0:
					res.noCommand = true
					return res
				case strings.IndexByte(spec.shortBoolChars, ch) >= 0:
				case strings.IndexByte(spec.shortPIDBoolChars, ch) >= 0:
					sawPID = true
				case strings.IndexByte(spec.shortValChars, ch) >= 0 || strings.IndexByte(spec.shortPIDValChars, ch) >= 0:
					if strings.IndexByte(spec.shortPIDValChars, ch) >= 0 {
						sawPID = true
					}
					if k < len(tok.val)-1 {
						k = len(tok.val)
					} else {
						needArg = true
					}
				default:
					handled = false
				}
				if !handled {
					break
				}
			}
			if handled {
				if needArg {
					if j+1 >= len(tokens) {
						res.failCode = DenialUnsupportedSyntax
						res.failErr = fmt.Sprintf("%s %q missing %s", spec.name, RedactSensitiveTokens(tok.val), noun)
						return res
					}
					j++
				}
				continue
			}
		}
		if strings.HasPrefix(tok.val, "-") && (!spec.singleDashIsPos || len(tok.val) > 1) {
			res.failCode = DenialUnsupportedSyntax
			res.failErr = fmt.Sprintf("unsupported %s option %q", spec.name, RedactSensitiveTokens(tok.val))
			return res
		}
		break
	}
	if sawPID {
		res.noCommand = true
		return res
	}
	for step := 0; step < spec.postFlagSkipCount; step++ {
		if j >= len(tokens) {
			if spec.postFlagMissingErr != "" {
				res.failCode = DenialUnsupportedSyntax
				res.failErr = spec.postFlagMissingErr
				return res
			}
			res.noCommand = true
			return res
		}
		j++
	}
	if j >= len(tokens) {
		if sawShell && spec.shellOpaqueErr != "" {
			res.failCode = DenialSyntaxOpaqueExec
			res.failErr = spec.shellOpaqueErr
			return res
		}
		res.noCommand = true
		return res
	}
	res.childTokens = tokens[j:]
	return res
}

func unwrapWrapperOrSubshell(
	tokens []shellToken,
	dialect ShellDialect,
	autoCompat bool,
	curDir string,
	segEnv map[string]trackedEnvValue,
	segIndex, segGitDir, segWorkTree string,
	segOverrideToken string,
	segIgnoreEnv bool,
	segDynErr string,
) wrapperSpec {
	res := wrapperSpec{
		childDir:           curDir,
		childEnv:           copyEnvMap(segEnv),
		childIndex:         segIndex,
		childGitDir:        segGitDir,
		childWorkTree:      segWorkTree,
		childOverrideToken: segOverrideToken,
		childIgnoreEnv:     segIgnoreEnv,
		childDynEnvErr:     segDynErr,
	}
	if len(tokens) == 0 {
		return res
	}
	first := tokens[0]
	if isTokenDynamic(first, dialect) {
		return res
	}
	exe := exeBaseNameForDialect(first.val, dialect)

	// PowerShell literal scriptblock: { ... } (when preceded by '&' or '.')
	if first.isBlock && (dialect == DialectPowerShell || autoCompat) {
		res.isWrapper = true
		res.childDialect = DialectPowerShell
		res.childScript = first.val
		return res
	}

	if spec, ok := prefixWrapperSpecs[exe]; ok {
		return unwrapPrefixWrapper(spec, tokens, dialect, res)
	}
	if out, handled := unwrapPOSIXWrapper(exe, tokens, dialect, res); handled {
		return out
	}
	if out, handled := unwrapWindowsWrapper(exe, tokens, dialect, autoCompat, res); handled {
		return out
	}
	return res
}

func isCrossVerifyGoRunTarget(raw string) bool {
	norm := strings.TrimRight(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(raw)), "\\", "/"), "/")
	for strings.HasPrefix(norm, "./") {
		norm = norm[2:]
	}
	if norm == "" {
		return false
	}
	return norm == "cmd/crossverify" ||
		strings.HasSuffix(norm, "/cmd/crossverify") ||
		strings.HasPrefix(norm, "cmd/crossverify/") ||
		strings.Contains(norm, "/cmd/crossverify/")
}

func isGoRunValueFlag(flagName string) bool {
	switch strings.ToLower(flagName) {
	case "c", "p", "covermode", "coverpkg", "asmflags", "buildmode", "compiler",
		"gccgoflags", "gcflags", "installsuffix", "ldflags", "mod", "modfile",
		"overlay", "pgo", "pkgdir", "tags", "toolexec", "exec":
		return true
	default:
		return false
	}
}

func findCrossVerifyArgStart(tokens []shellToken, cmdIdx int, dialect ShellDialect) (int, bool) {
	exe := exeBaseNameForDialect(tokens[cmdIdx].val, dialect)
	if exe == "crossverify" || exe == "crossverify.exe" {
		return cmdIdx + 1, true
	}
	if exe != "go" && exe != "go.exe" {
		return 0, false
	}
	if cmdIdx+1 >= len(tokens) || isTokenDynamic(tokens[cmdIdx+1], dialect) || !strings.EqualFold(tokens[cmdIdx+1].val, "run") {
		return 0, false
	}
	for k := cmdIdx + 2; k < len(tokens); k++ {
		tok := tokens[k]
		if tok.val == "--" {
			k++
			if k < len(tokens) && isCrossVerifyGoRunTarget(tokens[k].val) {
				next := k + 1
				for next < len(tokens) && strings.HasSuffix(strings.ToLower(tokens[next].val), ".go") && isCrossVerifyGoRunTarget(tokens[next].val) {
					next++
				}
				return next, true
			}
			return 0, false
		}
		if strings.HasPrefix(tok.val, "-") && len(tok.val) > 1 {
			flagName := strings.TrimLeft(tok.val, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			if !hasEq && isGoRunValueFlag(flagName) && k+1 < len(tokens) {
				k++
			}
			continue
		}
		if !isCrossVerifyGoRunTarget(tok.val) {
			return 0, false
		}
		next := k + 1
		for next < len(tokens) && strings.HasSuffix(strings.ToLower(tokens[next].val), ".go") && isCrossVerifyGoRunTarget(tokens[next].val) {
			next++
		}
		return next, true
	}
	return 0, false
}

func normSubcmd(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}

// Block `crossverify approve`, `crossverify override`, non-read-only `crossverify authorize`
// (allowing only unambiguous effective `crossverify authorize --status`),
// `crossverify tasks approve|confirm|rollback`, `crossverify eval human attest`,
// `crossverify hook user-prompt|pre-invocation`, and human-only / write-granting `crossverify init` flags
// (`--allow-writes`, `--allow-unconfined-tests`, `--workspace`, `--interactive`)
// (including via `go run ./cmd/crossverify ...`, wrapped shells, dynamic subcommands, or unknown leading flags).
func evaluateCrossVerifyCommand(tokens []shellToken, cmdIdx int, dialect ShellDialect, autoCompat bool) (ParseResult, bool) {
	argStart, ok := findCrossVerifyArgStart(tokens, cmdIdx, dialect)
	if !ok {
		return ParseResult{}, false
	}
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	sawUnknownFlag := false
	foundSub := false
	for j := argStart; j < len(tokens); j++ {
		argTok := tokens[j]
		if strings.HasPrefix(argTok.val, "-") {
			if argTok.val == "-h" || argTok.val == "--help" || argTok.val == "-v" || argTok.val == "--version" {
				continue
			}
			sawUnknownFlag = true
			continue
		}
		if isTokenDynamic(argTok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(argTok.val, "@") && !argTok.quoted) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(argTok.val))), true
		}
		sub := normSubcmd(argTok.val)
		if sub == "approve" {
			return ParseResult{
				Status:          ParseOKGated,
				Dialect:         dialect,
				ForbiddenCmd:    "crossverify approve",
				UnsupportedCode: DenialSelfApprovalForbidden,
			}, true
		}
		if sub == "override" {
			return ParseResult{
				Status:          ParseOKGated,
				Dialect:         dialect,
				ForbiddenCmd:    "crossverify override",
				UnsupportedCode: DenialSelfApprovalForbidden,
			}, true
		}
		if sawUnknownFlag {
			// Keep scanning remainder in case a forbidden subcommand or write-granting init flag
			// followed a value-bearing unknown flag like `--unknown val approve` or `--config cfg.yaml authorize`.
			for k := j; k < len(tokens); k++ {
				kSub := normSubcmd(tokens[k].val)
				if k > j && kSub == "approve" {
					return ParseResult{
						Status:          ParseOKGated,
						Dialect:         dialect,
						ForbiddenCmd:    "crossverify approve",
						UnsupportedCode: DenialSelfApprovalForbidden,
					}, true
				}
				if k > j && kSub == "override" {
					return ParseResult{
						Status:          ParseOKGated,
						Dialect:         dialect,
						ForbiddenCmd:    "crossverify override",
						UnsupportedCode: DenialSelfApprovalForbidden,
					}, true
				}
				if kSub == "authorize" {
					if res := evaluateCrossVerifyAuthorizeArgs(tokens, k+1, dialect, autoCompat); res.ForbiddenCmd != "" {
						return res, true
					}
				}
				if kSub == "tasks" {
					if res := evaluateCrossVerifyTasksArgs(tokens, k+1, dialect, autoCompat); res.ForbiddenCmd != "" {
						return res, true
					}
				}
				if kSub == "eval" {
					if res := evaluateCrossVerifyEvalArgs(tokens, k+1, dialect, autoCompat); res.ForbiddenCmd != "" {
						return res, true
					}
				}
				if kSub == "hook" {
					if res := evaluateCrossVerifyHookArgs(tokens, k+1, dialect, autoCompat); res.ForbiddenCmd != "" {
						return res, true
					}
				}
				if kSub == "init" {
					if res := evaluateCrossVerifyInitArgs(tokens, k+1, dialect, autoCompat); res.ForbiddenCmd != "" {
						return res, true
					}
				}
			}
			return failUnsupported(DenialUnsupportedSyntax, "crossverify invocation with unknown flags before subcommand; failing closed"), true
		}
		if sub == "authorize" {
			return evaluateCrossVerifyAuthorizeArgs(tokens, j+1, dialect, autoCompat), true
		}
		if sub == "tasks" {
			return evaluateCrossVerifyTasksArgs(tokens, j+1, dialect, autoCompat), true
		}
		if sub == "eval" {
			return evaluateCrossVerifyEvalArgs(tokens, j+1, dialect, autoCompat), true
		}
		if sub == "hook" {
			return evaluateCrossVerifyHookArgs(tokens, j+1, dialect, autoCompat), true
		}
		if sub == "init" {
			return evaluateCrossVerifyInitArgs(tokens, j+1, dialect, autoCompat), true
		}
		foundSub = true
		break
	}
	if sawUnknownFlag && !foundSub {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify invocation with unknown flags; failing closed"), true
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}, true
}

// evaluateCrossVerifyEvalArgs inspects `crossverify eval ...` invocations, unconditionally blocking
// `crossverify eval human attest` (including after flags, `--`, `coding-live`, or unknown flags) and
// failing closed on dynamic subcommands, while keeping documented `eval`, `eval --live-coding`,
// `eval coding-live`, `eval human export`, and `eval human import` invocations allowed.
func evaluateCrossVerifyEvalArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}

	sawUnknownFlag := false
	foundSub := false
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		if tok.val == "--" {
			for m := k + 1; m < len(tokens); m++ {
				next := tokens[m]
				if isDynamic(next) {
					return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(next.val)))
				}
				if normSubcmd(next.val) == "human" {
					return evaluateCrossVerifyEvalHumanArgs(tokens, m+1, dialect, autoCompat)
				}
			}
			break
		}
		if strings.HasPrefix(tok.val, "-") {
			if isDynamic(tok) {
				return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval flag %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
			}
			flagName := strings.TrimLeft(tok.val, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			switch strings.ToLower(flagName) {
			case "h", "help", "json", "phase5", "live", "live-coding",
				"authorize-live-coding", "enable-live-runner",
				"external-host-command-mode", "allow-unmetered-host-command",
				"allow-unconfined-eval-subprocesses":
				continue
			case "benchmarks-dir", "budget-usd", "config", "human-eval-dir", "operator-state-dir",
				"host-model", "reviewer-model", "external-host-command", "external-host-family",
				"external-host-timeout", "max-repair-iterations":
				if !hasEq && k+1 < len(tokens) {
					if normSubcmd(tokens[k+1].val) != "human" {
						k++
					}
				}
				continue
			default:
				sawUnknownFlag = true
				continue
			}
		}
		if isDynamic(tok) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
		}
		sub := normSubcmd(tok.val)
		if sub == "human" {
			return evaluateCrossVerifyEvalHumanArgs(tokens, k+1, dialect, autoCompat)
		}
		if sub == "coding-live" {
			if sawUnknownFlag {
				for m := k + 1; m < len(tokens); m++ {
					if normSubcmd(tokens[m].val) == "human" {
						if res := evaluateCrossVerifyEvalHumanArgs(tokens, m+1, dialect, autoCompat); res.ForbiddenCmd != "" {
							return res
						}
					}
				}
				return failUnsupported(DenialUnsupportedSyntax, "crossverify eval invocation with unknown flags before subcommand; failing closed")
			}
			return evaluateCrossVerifyEvalCodingLiveArgs(tokens, k+1, dialect, autoCompat)
		}
		for m := k + 1; m < len(tokens); m++ {
			if normSubcmd(tokens[m].val) == "human" {
				if res := evaluateCrossVerifyEvalHumanArgs(tokens, m+1, dialect, autoCompat); res.ForbiddenCmd != "" {
					return res
				}
			}
		}
		if sawUnknownFlag {
			return failUnsupported(DenialUnsupportedSyntax, "crossverify eval invocation with unknown flags before subcommand; failing closed")
		}
		foundSub = true
		break
	}
	if sawUnknownFlag && !foundSub {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify eval invocation with unknown flags; failing closed")
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}

func evaluateCrossVerifyEvalCodingLiveArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}

	sawUnknownFlag := false
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		if tok.val == "--" {
			for m := k + 1; m < len(tokens); m++ {
				next := tokens[m]
				if isDynamic(next) {
					return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval coding-live arg %q cannot be verified; failing closed", RedactSensitiveTokens(next.val)))
				}
				if normSubcmd(next.val) == "human" {
					if res := evaluateCrossVerifyEvalHumanArgs(tokens, m+1, dialect, autoCompat); res.ForbiddenCmd != "" || res.Status == ParseUnsupported {
						return res
					}
				}
			}
			break
		}
		if strings.HasPrefix(tok.val, "-") {
			if isDynamic(tok) {
				return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval coding-live flag %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
			}
			flagName := strings.TrimLeft(tok.val, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			switch strings.ToLower(flagName) {
			case "h", "help", "json", "authorize-live-coding", "enable-live-runner",
				"external-host-command-mode", "allow-unmetered-host-command",
				"allow-unconfined-eval-subprocesses":
				continue
			case "budget-usd", "config", "host-model", "reviewer-model",
				"external-host-command", "external-host-family",
				"external-host-timeout", "max-repair-iterations":
				if !hasEq && k+1 < len(tokens) {
					if normSubcmd(tokens[k+1].val) != "human" {
						k++
					}
				}
				continue
			default:
				sawUnknownFlag = true
				continue
			}
		}
		if isDynamic(tok) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval coding-live arg %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
		}
		if normSubcmd(tok.val) == "human" {
			if res := evaluateCrossVerifyEvalHumanArgs(tokens, k+1, dialect, autoCompat); res.ForbiddenCmd != "" || res.Status == ParseUnsupported {
				return res
			}
		}
	}
	if sawUnknownFlag {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify eval coding-live invocation with unknown flags; failing closed")
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}

func evaluateCrossVerifyEvalHumanArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}
	forbiddenAttest := func() ParseResult {
		return ParseResult{
			Status:          ParseOKGated,
			Dialect:         dialect,
			ForbiddenCmd:    "crossverify eval human attest",
			UnsupportedCode: DenialSelfApprovalForbidden,
		}
	}

	sawUnknownFlag := false
	foundSub := false
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		if tok.val == "--" {
			if k+1 < len(tokens) {
				next := tokens[k+1]
				if isDynamic(next) {
					return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval human subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(next.val)))
				}
				if normSubcmd(next.val) == "attest" {
					return forbiddenAttest()
				}
			}
			break
		}
		if strings.HasPrefix(tok.val, "-") {
			if isDynamic(tok) {
				return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval human flag %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
			}
			flagName := strings.TrimLeft(tok.val, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			switch strings.ToLower(flagName) {
			case "h", "help", "json", "live", "enable-live-runner":
				continue
			case "out", "dir", "by", "evaluators", "notes", "min-raters", "benchmarks-dir", "budget-usd", "config", "operator-state-dir":
				if !hasEq && k+1 < len(tokens) {
					if normSubcmd(tokens[k+1].val) != "attest" {
						k++
					}
				}
				continue
			default:
				sawUnknownFlag = true
				continue
			}
		}
		if isDynamic(tok) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify eval human subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
		}
		if normSubcmd(tok.val) == "attest" {
			return forbiddenAttest()
		}
		if sawUnknownFlag {
			for m := k + 1; m < len(tokens); m++ {
				if normSubcmd(tokens[m].val) == "attest" {
					return forbiddenAttest()
				}
			}
			return failUnsupported(DenialUnsupportedSyntax, "crossverify eval human invocation with unknown flags before subcommand; failing closed")
		}
		foundSub = true
		break
	}
	if sawUnknownFlag && !foundSub {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify eval human invocation with unknown flags; failing closed")
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}

// evaluateCrossVerifyTasksArgs blocks `crossverify tasks approve`, `crossverify tasks confirm`,
// and `crossverify tasks rollback` unconditionally (including after flags, `--`, or unknown flags)
// and fails closed on dynamic subcommands/flags, while keeping read-only `crossverify tasks list`
// / `crossverify tasks --audit ...` allowed.
func evaluateCrossVerifyTasksArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}
	forbidden := func(cmd string) ParseResult {
		return ParseResult{
			Status:          ParseOKGated,
			Dialect:         dialect,
			ForbiddenCmd:    cmd,
			UnsupportedCode: DenialSelfApprovalForbidden,
		}
	}
	forbiddenSubcmd := func(val string) (string, bool) {
		switch normSubcmd(val) {
		case "approve":
			return "crossverify tasks approve", true
		case "confirm":
			return "crossverify tasks confirm", true
		case "rollback":
			return "crossverify tasks rollback", true
		default:
			return "", false
		}
	}

	sawUnknownFlag := false
	foundSub := false
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		if tok.val == "--" {
			if k+1 < len(tokens) {
				next := tokens[k+1]
				if isDynamic(next) {
					return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify tasks subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(next.val)))
				}
				if cmd, ok := forbiddenSubcmd(next.val); ok {
					return forbidden(cmd)
				}
			}
			break
		}
		if strings.HasPrefix(tok.val, "-") {
			if isDynamic(tok) {
				return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify tasks flag %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
			}
			flagName := strings.TrimLeft(tok.val, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			switch strings.ToLower(flagName) {
			case "h", "help", "json":
				continue
			case "id", "audit", "config", "status", "detail", "workspace", "sessions-dir":
				if !hasEq && k+1 < len(tokens) {
					if _, ok := forbiddenSubcmd(tokens[k+1].val); !ok {
						k++
					}
				}
				continue
			default:
				sawUnknownFlag = true
				continue
			}
		}
		if isDynamic(tok) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify tasks subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
		}
		if cmd, ok := forbiddenSubcmd(tok.val); ok {
			return forbidden(cmd)
		}
		if sawUnknownFlag {
			for m := k + 1; m < len(tokens); m++ {
				if cmd, ok := forbiddenSubcmd(tokens[m].val); ok {
					return forbidden(cmd)
				}
			}
			return failUnsupported(DenialUnsupportedSyntax, "crossverify tasks invocation with unknown flags before subcommand; failing closed")
		}
		foundSub = true
		break
	}
	if sawUnknownFlag && !foundSub {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify tasks invocation with unknown flags; failing closed")
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}

// evaluateCrossVerifyHookArgs unconditionally blocks `crossverify hook user-prompt` and
// `crossverify hook pre-invocation` (including after flags, `--`, or unknown flags) and
// fails closed on dynamic subcommands/flags, while keeping `post-tool`, `stop`, `install`,
// `pre-tool`, `git-pre-commit`, `git-pre-push`, and `auto-review-worker` allowed.
func evaluateCrossVerifyHookArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}
	forbidden := func(cmd string) ParseResult {
		return ParseResult{
			Status:          ParseOKGated,
			Dialect:         dialect,
			ForbiddenCmd:    cmd,
			UnsupportedCode: DenialSelfApprovalForbidden,
		}
	}
	forbiddenSubcmd := func(val string) (string, bool) {
		switch normSubcmd(val) {
		case "user-prompt", "user_prompt", "userprompt", "userpromptsubmit":
			return "crossverify hook user-prompt", true
		case "pre-invocation", "pre_invocation", "preinvocation":
			return "crossverify hook pre-invocation", true
		default:
			return "", false
		}
	}

	sawUnknownFlag := false
	foundSub := false
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		trimmed := strings.TrimSpace(tok.val)
		if trimmed == "--" {
			if k+1 < len(tokens) {
				next := tokens[k+1]
				if isDynamic(next) {
					return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify hook subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(next.val)))
				}
				if cmd, ok := forbiddenSubcmd(next.val); ok {
					return forbidden(cmd)
				}
			}
			break
		}
		if strings.HasPrefix(trimmed, "-") && len(trimmed) > 1 {
			if isDynamic(tok) {
				return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify hook flag %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
			}
			flagName := strings.TrimLeft(trimmed, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			switch strings.ToLower(strings.TrimSpace(flagName)) {
			case "h", "help":
				continue
			case "config", "format", "sessions-dir":
				if !hasEq && k+1 < len(tokens) {
					if _, ok := forbiddenSubcmd(tokens[k+1].val); !ok {
						k++
					}
				}
				continue
			default:
				sawUnknownFlag = true
				continue
			}
		}
		if isDynamic(tok) {
			return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify hook subcommand %q cannot be verified; failing closed", RedactSensitiveTokens(tok.val)))
		}
		if cmd, ok := forbiddenSubcmd(tok.val); ok {
			return forbidden(cmd)
		}
		if sawUnknownFlag {
			for m := k + 1; m < len(tokens); m++ {
				if cmd, ok := forbiddenSubcmd(tokens[m].val); ok {
					return forbidden(cmd)
				}
			}
			return failUnsupported(DenialUnsupportedSyntax, "crossverify hook invocation with unknown flags before subcommand; failing closed")
		}
		foundSub = true
		break
	}
	if sawUnknownFlag && !foundSub {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify hook invocation with unknown flags; failing closed")
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}

func isExplicitBoolFalse(val string) bool {
	switch strings.ToLower(strings.TrimSpace(val)) {
	case "false", "0", "f":
		return true
	default:
		return false
	}
}

// evaluateCrossVerifyAuthorizeArgs allows ONLY an unambiguous effective read-only
// `crossverify authorize --status` invocation (effective `--status=true` / `--status` / `-status`
// with ONLY optional read-only flags `--workspace`, `--json`, `--config`, `--sessions-dir` and
// their literal values, with NO positional args, NO mutation/grant/revoke flags, NO `--status=false`,
// NO unknown/ambiguous flags, and NO `--` trailing args). All other `crossverify authorize`
// invocations are unconditionally blocked as human-only (or fail closed on dynamic arguments).
func evaluateCrossVerifyAuthorizeArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}
	forbidden := func() ParseResult {
		return ParseResult{
			Status:          ParseOKGated,
			Dialect:         dialect,
			ForbiddenCmd:    "crossverify authorize",
			UnsupportedCode: DenialSelfApprovalForbidden,
		}
	}

	if startIdx >= len(tokens) {
		return forbidden()
	}

	statusTrue := false
	var firstDynTok string
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		if isDynamic(tok) {
			if firstDynTok == "" {
				firstDynTok = tok.val
			}
			continue
		}
		raw := tok.val
		if raw == "--" || !strings.HasPrefix(raw, "-") || len(raw) < 2 {
			return forbidden()
		}
		name := raw[1:]
		if strings.HasPrefix(name, "-") {
			name = name[1:]
		}
		if name == "" || strings.HasPrefix(name, "-") || strings.HasPrefix(name, "=") {
			return forbidden()
		}
		hasEq := false
		eqVal := ""
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			eqVal = name[eq+1:]
			name = name[:eq]
			hasEq = true
		}
		switch name {
		case "status":
			if !hasEq {
				statusTrue = true
				continue
			}
			b, err := strconv.ParseBool(eqVal)
			if err != nil || !b {
				return forbidden()
			}
			statusTrue = true
		case "json":
			if hasEq {
				if _, err := strconv.ParseBool(eqVal); err != nil {
					return forbidden()
				}
			}
		case "workspace", "config", "sessions-dir":
			if hasEq {
				if strings.TrimSpace(eqVal) == "" {
					return forbidden()
				}
				continue
			}
			if k+1 >= len(tokens) {
				return forbidden()
			}
			next := tokens[k+1]
			if isDynamic(next) {
				if firstDynTok == "" {
					firstDynTok = next.val
				}
				k++
				continue
			}
			if strings.TrimSpace(next.val) == "" || strings.HasPrefix(strings.TrimSpace(next.val), "-") {
				return forbidden()
			}
			k++
		default:
			return forbidden()
		}
	}
	if firstDynTok != "" {
		return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify authorize argument %q cannot be verified; failing closed", RedactSensitiveTokens(firstDynTok)))
	}
	if !statusTrue {
		return forbidden()
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}

// evaluateCrossVerifyInitArgs unconditionally blocks human-only / write-granting `crossverify init` flags
// (`--allow-writes`, `--allow-unconfined-tests`, `--workspace`, `--interactive`, including single-dash and `=...` forms)
// and fails closed on dynamic or unknown flags, while keeping read-only / help invocations allowed.
func evaluateCrossVerifyInitArgs(tokens []shellToken, startIdx int, dialect ShellDialect, autoCompat bool) ParseResult {
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	isDynamic := func(tok shellToken) bool {
		return isTokenDynamic(tok, dialect) || ((dialect == DialectPowerShell || autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted)
	}
	forbidden := func(cmd string) ParseResult {
		return ParseResult{
			Status:          ParseOKGated,
			Dialect:         dialect,
			ForbiddenCmd:    cmd,
			UnsupportedCode: DenialSelfApprovalForbidden,
		}
	}
	forbiddenInitFlag := func(raw string) (string, bool) {
		trimmed := strings.TrimSpace(raw)
		if !strings.HasPrefix(trimmed, "-") || len(trimmed) <= 1 || trimmed == "--" {
			return "", false
		}
		name := strings.TrimLeft(trimmed, "-")
		hasEq := false
		eqVal := ""
		if eq := strings.IndexByte(name, '='); eq >= 0 {
			eqVal = name[eq+1:]
			name = name[:eq]
			hasEq = true
		}
		switch strings.ToLower(strings.TrimSpace(name)) {
		case "allow-writes":
			if !hasEq || !isExplicitBoolFalse(eqVal) {
				return "crossverify init --allow-writes", true
			}
			return "", false
		case "allow-unconfined-tests":
			if !hasEq || !isExplicitBoolFalse(eqVal) {
				return "crossverify init --allow-unconfined-tests", true
			}
			return "", false
		case "workspace":
			return "crossverify init --workspace", true
		case "interactive":
			if !hasEq || !isExplicitBoolFalse(eqVal) {
				return "crossverify init --interactive", true
			}
			return "", false
		default:
			return "", false
		}
	}

	sawUnknownFlag := false
	var firstDynTok string
	for k := startIdx; k < len(tokens); k++ {
		tok := tokens[k]
		trimmed := strings.TrimSpace(tok.val)
		if trimmed == "--" {
			break
		}
		if cmd, ok := forbiddenInitFlag(trimmed); ok {
			return forbidden(cmd)
		}
		if strings.HasPrefix(trimmed, "-") && len(trimmed) > 1 {
			if isDynamic(tok) {
				if firstDynTok == "" {
					firstDynTok = tok.val
				}
				continue
			}
			flagName := strings.TrimLeft(trimmed, "-")
			hasEq := false
			if eq := strings.IndexByte(flagName, '='); eq >= 0 {
				flagName = flagName[:eq]
				hasEq = true
			}
			switch strings.ToLower(strings.TrimSpace(flagName)) {
			case "h", "help", "allow-writes", "allow-unconfined-tests",
				"adaptive-reasoning", "force", "enable-auto-review", "interactive":
				continue
			case "config", "mode", "working-mode", "autonomy",
				"restricted-paths", "project-budget-usd", "scope-paths", "sandbox-wrapper":
				if !hasEq && k+1 < len(tokens) {
					if _, forb := forbiddenInitFlag(tokens[k+1].val); !forb && !isDynamic(tokens[k+1]) {
						k++
					}
				}
				continue
			default:
				sawUnknownFlag = true
				continue
			}
		}
		if isDynamic(tok) {
			if firstDynTok == "" {
				firstDynTok = tok.val
			}
			continue
		}
	}
	if firstDynTok != "" {
		return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic crossverify init argument %q cannot be verified; failing closed", RedactSensitiveTokens(firstDynTok)))
	}
	if sawUnknownFlag {
		return failUnsupported(DenialUnsupportedSyntax, "crossverify init invocation with unknown flags; failing closed")
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: dialect}
}
