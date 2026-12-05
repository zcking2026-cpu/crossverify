package hook

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

var gitPushLongOptions = []string{
	"--all", "--no-all",
	"--atomic", "--no-atomic",
	"--branches", "--no-branches",
	"--delete", "--no-delete",
	"--dry-run", "--no-dry-run",
	"--exec", "--no-exec",
	"--follow-tags", "--no-follow-tags",
	"--force", "--no-force",
	"--force-if-includes", "--no-force-if-includes",
	"--force-with-lease", "--no-force-with-lease",
	"--ipv4",
	"--ipv6",
	"--mirror", "--no-mirror",
	"--porcelain", "--no-porcelain",
	"--progress", "--no-progress",
	"--prune", "--no-prune",
	"--push-option",
	"--quiet", "--no-quiet",
	"--receive-pack",
	"--recurse-submodules", "--no-recurse-submodules",
	"--repo",
	"--set-upstream", "--no-set-upstream",
	"--signed", "--no-signed",
	"--tags", "--no-tags",
	"--thin", "--no-thin",
	"--verbose", "--no-verbose",
	"--verify", "--no-verify",
}

func resolvePushLongOption(base string) (canonical string, ambiguous bool, matched bool) {
	for _, opt := range gitPushLongOptions {
		if base == opt {
			return opt, false, true
		}
	}
	if len(strings.TrimPrefix(base, "--")) < 2 {
		return "", true, false
	}
	var matches []string
	for _, opt := range gitPushLongOptions {
		if strings.HasPrefix(opt, base) {
			matches = append(matches, opt)
		}
	}
	if len(matches) > 1 {
		return "", true, false
	}
	if len(matches) == 1 {
		return matches[0], false, true
	}
	return "", false, false
}

// parsePushSourceRefs extracts remote, explicit source refspecs, and push flags
// (--all/--branches, --tags, --mirror, --delete/-d, --follow-tags and --no-* negations/abbreviations) from `git push` arguments.
func parsePushSourceRefs(args []string) pushTargetSpec {
	takesNext := func(canonical string) bool {
		switch canonical {
		case "-o", "--push-option", "--repo", "--receive-pack", "--exec":
			return true
		}
		return false
	}
	acceptsEq := func(canonical string) bool {
		if takesNext(canonical) {
			return true
		}
		switch canonical {
		case "--force-with-lease", "--signed", "--recurse-submodules":
			return true
		}
		return false
	}
	var spec pushTargetSpec
	var forceFlag, forceWithLease, forceIfIncludes bool
	repoFlagRemote := ""
	var pos []string
	afterDash := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if afterDash {
			pos = append(pos, tok)
			continue
		}
		if tok == "--" {
			afterDash = true
			continue
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			base := tok
			eqVal := ""
			hasEq := false
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				base = tok[:eq]
				eqVal = tok[eq+1:]
				hasEq = true
			}
			canonical, ambiguous, matched := resolvePushLongOption(base)
			if ambiguous {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: ambiguous git push long option %q; failing closed.", tok)
				return spec
			}
			if !matched {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: unrecognized git push long option %q; failing closed.", tok)
				return spec
			}
			if hasEq && !acceptsEq(canonical) {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: unexpected value on git push option %q; failing closed.", tok)
				return spec
			}
			if takesNext(canonical) {
				if hasEq {
					if canonical == "--repo" {
						repoFlagRemote = eqVal
					}
					continue
				}
				if canonical == "--repo" && i+1 < len(args) {
					repoFlagRemote = strings.Trim(args[i+1], `"'`)
				}
				i++
				continue
			}
			switch canonical {
			case "--all", "--branches":
				spec.hasAll = true
			case "--no-all", "--no-branches":
				spec.hasAll = false
			case "--tags":
				spec.hasTags = true
			case "--no-tags":
				spec.hasTags = false
			case "--mirror":
				spec.hasMirror = true
			case "--no-mirror":
				spec.hasMirror = false
			case "--prune":
				spec.hasPrune = true
			case "--no-prune":
				spec.hasPrune = false
			case "--delete":
				spec.hasDelete = true
			case "--no-delete":
				spec.hasDelete = false
			case "--follow-tags":
				spec.followTags = 1
			case "--no-follow-tags":
				spec.followTags = -1
			case "--force":
				forceFlag = true
			case "--no-force":
				forceFlag = false
			case "--force-with-lease":
				forceWithLease = true
				if hasEq {
					spec.forceWithLeaseEntries = append(spec.forceWithLeaseEntries, eqVal)
				} else {
					spec.forceWithLeaseEntries = append(spec.forceWithLeaseEntries, "")
				}
			case "--no-force-with-lease":
				forceWithLease = false
				spec.forceWithLeaseEntries = nil
			case "--force-if-includes":
				forceIfIncludes = true
			case "--no-force-if-includes":
				forceIfIncludes = false
			}
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if tok == "-d" {
			spec.hasDelete = true
			continue
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 1 {
			flags := tok[1:]
			takesFollowingArg := false
			for idx, r := range flags {
				if r == 'o' {
					if idx == len(flags)-1 {
						takesFollowingArg = true
					}
					break
				}
				if r == 'd' {
					spec.hasDelete = true
				}
				if r == 'f' {
					forceFlag = true
				}
			}
			if takesFollowingArg && i+1 < len(args) {
				i++
			}
			continue
		}
		pos = append(pos, tok)
	}
	spec.hasForce = forceFlag || forceWithLease || forceIfIncludes
	spec.hasExplicitForce = forceFlag

	if len(pos) >= 1 {
		spec.remote = pos[0]
	} else if repoFlagRemote != "" {
		spec.remote = repoFlagRemote
	}

	if spec.hasDelete && (spec.hasAll || spec.hasMirror || spec.hasTags) {
		spec.invalidErr = "CrossVerify push gate: invalid git push option combination (--delete with --all/--mirror/--tags); failing closed."
		return spec
	}
	if (spec.hasAll || spec.hasMirror) && len(pos) >= 2 {
		spec.invalidErr = "CrossVerify push gate: ambiguous git push combining --all/--mirror with explicit refspecs; failing closed."
		return spec
	}
	if spec.hasDelete {
		if len(pos) < 2 {
			spec.invalidErr = "CrossVerify push gate: ambiguous git push --delete without explicit remote and refspec; failing closed."
			return spec
		}
		for _, rawRef := range pos[1:] {
			if strings.TrimSpace(rawRef) == "" || strings.Contains(rawRef, ":") || strings.HasPrefix(rawRef, "^") {
				spec.invalidErr = fmt.Sprintf("CrossVerify push gate: malformed git push --delete refspec %q; failing closed.", rawRef)
				return spec
			}
			spec.deletedRefSpecs = append(spec.deletedRefSpecs, rawRef)
		}
		spec.deleteOnly = true
		return spec
	}

	if len(pos) >= 2 {
		sawDeleteSpec := false
		for _, rawSpec := range pos[1:] {
			if strings.HasPrefix(rawSpec, "^") {
				spec.invalidErr = "CrossVerify push gate: negative push refspecs are not supported; failing closed."
				return spec
			}
			if strings.Count(rawSpec, ":") > 1 {
				spec.invalidErr = "CrossVerify push gate: malformed push refspec; failing closed."
				return spec
			}
			trimmed := strings.TrimPrefix(rawSpec, "+")
			force := len(trimmed) < len(rawSpec)
			colon := strings.IndexByte(trimmed, ':')
			hasColon := colon >= 0
			src := trimmed
			dst := ""
			if hasColon {
				src = trimmed[:colon]
				dst = trimmed[colon+1:]
			}
			if src == "" {
				if hasColon && dst == "" {
					spec.invalidErr = "CrossVerify push gate: matching push refspec ':' pushes all matching branches; failing closed."
					return spec
				}
				if hasColon && dst != "" {
					sawDeleteSpec = true
					if force {
						spec.hasForcedDeleteSpec = true
					}
					spec.deletedRefSpecs = append(spec.deletedRefSpecs, dst)
					continue
				}
				spec.invalidErr = "CrossVerify push gate: malformed empty push refspec; failing closed."
				return spec
			}
			spec.sourceRefs = append(spec.sourceRefs, src)
			spec.refSpecs = append(spec.refSpecs, pushRefSpec{
				source:   src,
				dest:     dst,
				hasColon: hasColon,
				force:    force,
			})
		}
		if len(spec.sourceRefs) == 0 && sawDeleteSpec && !spec.hasAll && !spec.hasTags && !spec.hasMirror {
			spec.deleteOnly = true
		}
		return spec
	}

	if !spec.hasAll && !spec.hasTags && !spec.hasMirror {
		spec.implicit = true
	}
	return spec
}

// parseMergeSourceRefs extracts source branch/commit refs from `git merge` arguments (F-002).
func parseMergeSourceRefs(args []string) []string {
	takesNext := func(f string) bool {
		switch f {
		case "-s", "--strategy", "-X", "--strategy-option", "-m", "-F", "--file", "--cleanup", "--into-name":
			return true
		}
		return false
	}
	var refs []string
	afterDash := false
	for i := 0; i < len(args); i++ {
		tok := strings.Trim(args[i], `"'`)
		if afterDash {
			refs = append(refs, tok)
			continue
		}
		if tok == "--" {
			afterDash = true
			continue
		}
		if takesNext(tok) {
			i++
			continue
		}
		if tok == "-" {
			refs = append(refs, "@{-1}")
			continue
		}
		if strings.HasPrefix(tok, "-") {
			continue
		}
		refs = append(refs, tok)
	}
	return refs
}

// parseCommitArgs parses `git commit` arguments for partial-path narrowing
// (explicit pathspecs, --only/-o, --include/-i, or --pathspec-from-file)
// and tracked auto-staging (-a / --all) (F-001).
func parseCommitArgs(args []string) (partial bool, autoStageAll bool) {
	takesNextLong := func(flag string) bool {
		switch flag {
		case "--message", "--file", "--reuse-message", "--reedit-message",
			"--template", "--author", "--date", "--cleanup",
			"--fixup", "--squash", "--trailer", "--unified", "--inter-hunk-context",
			"--pathspec-from-file":
			return true
		}
		return false
	}
	for i := 0; i < len(args); i++ {
		tok := args[i]
		if tok == "--" {
			if i+1 < len(args) {
				partial = true
			}
			break
		}
		if strings.HasPrefix(tok, "--") && len(tok) > 2 {
			base := tok
			hasEq := false
			if eq := strings.IndexByte(tok, '='); eq >= 0 {
				base = tok[:eq]
				hasEq = true
			}
			if base == "--only" || base == "--include" || strings.HasPrefix(base, "--pathspec-from") {
				partial = true
			} else if !hasEq && base == "--all" {
				autoStageAll = true
			} else if !hasEq && base == "--no-all" {
				autoStageAll = false
			}
			if !hasEq && takesNextLong(base) {
				i++
			}
			continue
		}
		if strings.HasPrefix(tok, "-") && !strings.HasPrefix(tok, "--") && len(tok) > 1 {
			flags := tok[1:]
			for k := 0; k < len(flags); k++ {
				ch := flags[k]
				switch ch {
				case 'o', 'i':
					partial = true
				case 'a':
					autoStageAll = true
				case 'm', 'F', 'C', 'c', 't', 'U':
					if k == len(flags)-1 {
						i++
					}
					k = len(flags)
				case 'S', 'u':
					k = len(flags)
				}
			}
			continue
		}
		partial = true
	}
	return partial, autoStageAll
}

// hasPartialCommitArgs reports whether arguments following `git commit` narrow the commit
// to a subset of paths (explicit pathspecs, --only/-o, --include/-i, or --pathspec-from-file) (F-001).
func hasPartialCommitArgs(args []string) bool {
	partial, _ := parseCommitArgs(args)
	return partial
}

func normalizePushConfigOverride(raw string) (kv string, allowed bool, errMsg string) {
	if eq := strings.IndexByte(raw, '='); eq >= 0 {
		if eq == 0 {
			return "", false, ""
		}
		if isTrackedGitConfigOverride(raw) {
			return raw, true, ""
		}
		return "", false, ""
	}
	trimmed := strings.TrimSpace(raw)
	lowKey := strings.ToLower(trimmed)
	if lowKey == "push.followtags" || (strings.HasPrefix(lowKey, "remote.") && strings.HasSuffix(lowKey, ".mirror")) || isBooleanContextGitConfigKey(lowKey) {
		return trimmed + "=true", true, ""
	}
	if lowKey == "push.default" || lowKey == "remote.pushdefault" ||
		isIncludePathConfigKey(lowKey) ||
		isContextAffectingGitConfigKey(lowKey) ||
		(strings.HasPrefix(lowKey, "remote.") && (strings.HasSuffix(lowKey, ".push") || strings.HasSuffix(lowKey, ".pushurl"))) ||
		(strings.HasPrefix(lowKey, "branch.") && (strings.HasSuffix(lowKey, ".remote") || strings.HasSuffix(lowKey, ".pushremote"))) {
		return "", false, fmt.Sprintf("CrossVerify gate: valueless `-c %s` override cannot be resolved unambiguously; failing closed.", trimmed)
	}
	return "", false, ""
}

func isMutatingGitSubcommand(subcmd string, args []string) bool {
	switch strings.ToLower(subcmd) {
	case "commit", "merge", "rebase", "reset", "cherry-pick", "revert", "am", "pull", "fetch", "update-ref":
		return true
	case "tag":
		readOnly := false
		mutating := false
		pos := 0
		takesVal := func(f string) bool {
			switch f {
			case "-m", "--message", "-F", "--file", "-u", "--local-user", "--cleanup",
				"--sort", "--format", "--color", "--contains", "--no-contains",
				"--merged", "--no-merged", "--points-at", "-n":
				return true
			}
			return false
		}
		afterDash := false
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if afterDash {
				pos++
				continue
			}
			if tok == "--" {
				afterDash = true
				continue
			}
			switch tok {
			case "-a", "--annotate", "-s", "--sign", "-f", "--force", "-d", "--delete",
				"-m", "--message", "-F", "--file", "-u", "--local-user", "--create-reflog", "-e", "--edit":
				mutating = true
			case "-l", "--list", "-v", "--verify", "--contains", "--no-contains",
				"--merged", "--no-merged", "--points-at":
				readOnly = true
			}
			if takesVal(tok) {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		if mutating {
			return true
		}
		if readOnly {
			return false
		}
		return pos > 0
	case "branch":
		readOnly := false
		mutating := false
		pos := 0
		takesVal := func(f string) bool {
			switch f {
			case "--contains", "--no-contains", "--merged", "--no-merged", "--points-at",
				"--sort", "--format", "--color", "--abbrev", "-u", "--set-upstream-to":
				return true
			}
			return false
		}
		afterDash := false
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if afterDash {
				pos++
				continue
			}
			if tok == "--" {
				afterDash = true
				continue
			}
			switch tok {
			case "-d", "-D", "--delete", "-m", "-M", "--move", "-c", "-C", "--copy",
				"-f", "--force", "-u", "--set-upstream-to", "--unset-upstream", "--edit-description",
				"--create-reflog", "-t", "--track":
				mutating = true
			case "-l", "--list", "-a", "--all", "-r", "--remotes", "--show-current",
				"--contains", "--no-contains", "--merged", "--no-merged", "--points-at":
				readOnly = true
			}
			if takesVal(tok) {
				i++
				continue
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		if mutating {
			return true
		}
		if readOnly {
			return false
		}
		return pos > 0
	case "symbolic-ref":
		mutating := false
		pos := 0
		for i := 0; i < len(args); i++ {
			tok := strings.Trim(args[i], `"'`)
			if tok == "--" {
				pos += len(args) - (i + 1)
				break
			}
			if tok == "-d" || tok == "--delete" {
				mutating = true
			}
			if strings.HasPrefix(tok, "-") {
				continue
			}
			pos++
		}
		return mutating || pos >= 2
	default:
		return false
	}
}

const headMovedRepoKeyPrefix = "head\x00"

func hasAnyRefMutation(mutatedRepos map[string]bool) bool {
	for k, v := range mutatedRepos {
		if v && !strings.HasPrefix(k, headMovedRepoKeyPrefix) {
			return true
		}
	}
	return false
}

func mergeUsesMovedHeadRef(refs []string) bool {
	for _, r := range refs {
		u := strings.ToUpper(strings.TrimSpace(r))
		if u == "HEAD" || strings.HasPrefix(u, "HEAD~") || strings.HasPrefix(u, "HEAD^") ||
			strings.HasPrefix(u, "HEAD@{") || u == "@{-1}" || u == "@" || strings.HasPrefix(u, "@~") || strings.HasPrefix(u, "@^") {
			return true
		}
	}
	return false
}

func checkAliasConfigOverride(kv string) bool {
	eq := strings.IndexByte(kv, '=')
	key := kv
	if eq >= 0 {
		key = kv[:eq]
	}
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(key)), "alias.")
}

func checkDynamicConfigOverrideToken(tok shellToken, kv string, dialect ShellDialect) string {
	if !isTokenDynamic(tok, dialect) {
		return ""
	}
	if eq := strings.IndexByte(kv, '='); eq >= 0 {
		keyPart := kv[:eq]
		lowKey := strings.ToLower(strings.TrimSpace(keyPart))
		if valueHasDynamicExpansion(keyPart) ||
			isContextAffectingGitConfigKey(lowKey) ||
			isIncludePathConfigKey(lowKey) ||
			strings.HasPrefix(lowKey, "push.") ||
			strings.HasPrefix(lowKey, "remote.") ||
			strings.HasPrefix(lowKey, "branch.") {
			return fmt.Sprintf("CrossVerify gate: dynamic git -c override %q cannot be resolved statically; failing closed.", kv)
		}
		return ""
	}
	return fmt.Sprintf("CrossVerify gate: dynamic git -c override %q cannot be resolved statically; failing closed.", kv)
}

func hasContextConfigOverride(overrides []string) bool {
	for _, ov := range overrides {
		eq := strings.IndexByte(ov, '=')
		if eq <= 0 {
			continue
		}
		lowKey := strings.ToLower(strings.TrimSpace(ov[:eq]))
		if isContextAffectingGitConfigKey(lowKey) || isIncludePathConfigKey(lowKey) {
			return true
		}
	}
	return false
}

func normalizeLexicalRepoKeyPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return ""
	}
	cleaned := filepath.Clean(p)
	if !filepath.IsAbs(cleaned) && !isWindowsDriveAbs(cleaned) {
		if abs, err := filepath.Abs(cleaned); err == nil && abs != "" {
			cleaned = filepath.Clean(abs)
		}
	}
	if runtime.GOOS == "windows" {
		cleaned = strings.ToLower(cleaned)
	}
	return cleaned
}

func resolveRepoKeysForParse(
	resolver func(dir string, opts GitTargetOptions) (repoKey string, commonKey string),
	segDir string,
	gitCSteps []string,
	rawGitDir, rawWorkTree string,
	cache map[string]string,
) (repoKey string, repoOK bool, mutKey string, mutOK bool) {
	discoveryDir := segDir
	if strings.TrimSpace(discoveryDir) == "" {
		discoveryDir = rawWorkTree
	}
	if strings.TrimSpace(discoveryDir) == "" {
		if wd, err := os.Getwd(); err == nil {
			discoveryDir = wd
		}
	}
	if strings.TrimSpace(discoveryDir) == "" {
		return "", false, "", false
	}
	var cKeyB strings.Builder
	for _, step := range gitCSteps {
		cKeyB.WriteString(encodeRepoKeyPart(step))
	}
	baseKey := encodeRepoKeyPart(discoveryDir) + cKeyB.String() + encodeRepoKeyPart(rawGitDir) + encodeRepoKeyPart(rawWorkTree)
	gdCacheKey := "gitdir\x00" + baseKey
	cdCacheKey := "commondir\x00" + baseKey
	if cache != nil {
		gdCached, gdOK := cache[gdCacheKey]
		cdCached, cdOK := cache[cdCacheKey]
		if gdOK && cdOK {
			return gdCached, true, cdCached, true
		}
	}
	if resolver == nil {
		// Pure stdlib-only lexical fallback (never spawns git subprocesses).
		effDir := discoveryDir
		for _, step := range gitCSteps {
			effDir = resolveLogicalDirStep(effDir, step)
		}
		var lexicalKey string
		if strings.TrimSpace(rawGitDir) != "" {
			if gd := normalizeLexicalRepoKeyPath(resolveLogicalDirStep(effDir, rawGitDir)); gd != "" {
				lexicalKey = "gitdir:" + gd
			}
		} else if normDir := normalizeLexicalRepoKeyPath(effDir); normDir != "" {
			lexicalKey = "dir:" + normDir
		}
		if lexicalKey == "" {
			return "", false, "", false
		}
		if cache != nil {
			cache[gdCacheKey] = lexicalKey
			cache[cdCacheKey] = lexicalKey
		}
		return lexicalKey, true, lexicalKey, true
	}
	repoKey, mutKey = resolver(discoveryDir, GitTargetOptions{
		WorkDir:   discoveryDir,
		GitCSteps: append([]string(nil), gitCSteps...),
		GitDir:    rawGitDir,
		WorkTree:  rawWorkTree,
	})
	repoOK = repoKey != ""
	mutOK = mutKey != ""
	if cache != nil {
		if repoOK {
			cache[gdCacheKey] = repoKey
		}
		if mutOK {
			cache[cdCacheKey] = mutKey
		}
	}
	return repoKey, repoOK, mutKey, mutOK
}

func evaluateGitInvocation(tokens []shellToken, i int, st *parseChainState) ParseResult {
	st = st.cloneFrame()
	st.ensureTrackedInit()
	caseInsensitive := runtime.GOOS == "windows" || st.dialect == DialectPowerShell || st.dialect == DialectCmd
	failUnsupported := func(code DenialCode, msg string) ParseResult {
		return ParseResult{
			Status:          ParseUnsupported,
			Dialect:         st.dialect,
			UnsupportedCode: code,
			UnsupportedErr:  RedactSensitiveTokens(msg),
		}
	}
	disallowedEnvErr := segEnvHasDisallowedGitEnv(st.env, st.ignoreEnv, caseInsensitive)
	explicitWorkTree := st.workTree
	explicitGitDir := st.gitDir
	var gitCSteps []string
	var cfgOverrides []string
	configEnvErr := st.dynGitErr
	if configEnvErr == "" {
		configEnvErr = segEnvHasDynamicGitEnv(st.env, caseInsensitive)
	}
	if configEnvErr == "" && st.dynUnknownEnv {
		configEnvErr = "CrossVerify gate: dynamic environment mutation cannot be resolved statically; failing closed."
	}
	if configEnvErr == "" && st.unknownDirTainted {
		configEnvErr = "CrossVerify gate: working directory changed dynamically; failing closed."
	}

	i, gitCSteps, explicitWorkTree, explicitGitDir, cfgOverrides, configEnvErr, aliasErr := parseGitGlobalOptions(
		tokens, i, st, explicitWorkTree, explicitGitDir, configEnvErr, caseInsensitive, failUnsupported,
	)
	if aliasErr != nil {
		return *aliasErr
	}
	if i >= len(tokens) {
		return ParseResult{Status: ParseOKNonGated, Dialect: st.dialect}
	}

	tok := tokens[i]
	// First positional token is the Git subcommand!
	if isTokenDynamic(tok, st.dialect) ||
		(st.cmdDelayedExp && hasBangVarPattern(tok.val)) ||
		((st.dialect == DialectPowerShell || st.autoCompat) && strings.HasPrefix(tok.val, "@") && !tok.quoted) {
		return failUnsupported(DenialSyntaxDynamicGitSubcmd, fmt.Sprintf("dynamic git subcommand %q cannot be statically verified; failing closed", tok.val))
	}
	if segEnvHasAliasConfig(st.env) {
		return failUnsupported(DenialSyntaxDynamicAlias, "git alias override via GIT_CONFIG_* environment variable; failing closed")
	}

	getKeys := func() (string, bool, string, bool) {
		return resolveRepoKeysForParse(st.repoKeyResolver, st.curDir, gitCSteps, explicitGitDir, explicitWorkTree, st.repoKeyCache)
	}
	subArgVals := tokenSliceValues(tokens[i+1:])

	if strings.EqualFold(tok.val, "checkout") || strings.EqualFold(tok.val, "switch") {
		evaluateCheckoutOrSwitch(tok, tokens, i, st, getKeys, cfgOverrides, configEnvErr, disallowedEnvErr)
		return ParseResult{Status: ParseOKNonGated, Dialect: st.dialect}
	}
	if strings.EqualFold(tok.val, "commit") || strings.EqualFold(tok.val, "push") || strings.EqualFold(tok.val, "merge") {
		return evaluateGatedGitSubcommand(
			tok.val, subArgVals, st, getKeys, gitCSteps, explicitGitDir, explicitWorkTree, cfgOverrides, configEnvErr, disallowedEnvErr, failUnsupported,
		)
	}
	if isMutatingGitSubcommand(tok.val, subArgVals) {
		repoKey, repoOK, mutKey, mutOK := getKeys()
		if mutOK {
			st.mutatedRepos[mutKey] = true
		} else {
			*st.unknownRepoMutated = true
		}
		if strings.EqualFold(tok.val, "symbolic-ref") {
			if repoOK {
				st.branchHints[repoKey] = branchHintState{detached: true}
			} else {
				*st.unknownBranchTainted = true
				clear(st.branchHints)
			}
			if st.onBranchSwitch != nil {
				st.onBranchSwitch(repoKey, repoOK)
			}
		}
		if st.onRepoMutate != nil {
			st.onRepoMutate()
		}
	}
	return ParseResult{Status: ParseOKNonGated, Dialect: st.dialect}
}

func parseGitGlobalOptions(
	tokens []shellToken,
	i int,
	st *parseChainState,
	explicitWorkTree string,
	explicitGitDir string,
	configEnvErr string,
	caseInsensitive bool,
	failUnsupported func(DenialCode, string) ParseResult,
) (nextIdx int, gitCSteps []string, outWorkTree, outGitDir string, cfgOverrides []string, outCfgEnvErr string, aliasErr *ParseResult) {
	for i < len(tokens) {
		tok := tokens[i]
		if tok.val == "-C" && i+1 < len(tokens) {
			if isTokenDynamic(tokens[i+1], st.dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic git -C path cannot be verified statically; failing closed."
				}
			} else {
				gitCSteps = append(gitCSteps, tokens[i+1].val)
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "-C") && len(tok.val) > 2 {
			val := tok.val[2:]
			if isTokenDynamic(tok, st.dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic git -C path cannot be verified statically; failing closed."
				}
			} else {
				gitCSteps = append(gitCSteps, val)
			}
			i++
			continue
		}
		if tok.val == "--work-tree" && i+1 < len(tokens) {
			if isTokenDynamic(tokens[i+1], st.dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --work-tree cannot be verified statically; failing closed."
				}
			} else {
				explicitWorkTree = tokens[i+1].val
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "--work-tree=") {
			if isTokenDynamic(tok, st.dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --work-tree= cannot be verified statically; failing closed."
				}
			} else {
				explicitWorkTree = tok.val[len("--work-tree="):]
			}
			i++
			continue
		}
		if tok.val == "--git-dir" && i+1 < len(tokens) {
			if isTokenDynamic(tokens[i+1], st.dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --git-dir cannot be verified statically; failing closed."
				}
			} else {
				explicitGitDir = tokens[i+1].val
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "--git-dir=") {
			if isTokenDynamic(tok, st.dialect) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: dynamic --git-dir= cannot be verified statically; failing closed."
				}
			} else {
				explicitGitDir = tok.val[len("--git-dir="):]
			}
			i++
			continue
		}
		if tok.val == "-c" && i+1 < len(tokens) {
			kvTok := tokens[i+1]
			kv := kvTok.val
			if checkAliasConfigOverride(kv) {
				res := failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git -c %q defines dynamic alias; failing closed", kv))
				return i, nil, "", "", nil, "", &res
			}
			if dynErr := checkDynamicConfigOverrideToken(kvTok, kv, st.dialect); dynErr != "" {
				if configEnvErr == "" {
					configEnvErr = dynErr
				}
			} else {
				ov, ok, cerr := normalizePushConfigOverride(kv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, ov)
				}
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "-c") && len(tok.val) > 2 {
			kv := tok.val[2:]
			if checkAliasConfigOverride(kv) {
				res := failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git -c %q defines dynamic alias; failing closed", kv))
				return i, nil, "", "", nil, "", &res
			}
			if dynErr := checkDynamicConfigOverrideToken(tok, kv, st.dialect); dynErr != "" {
				if configEnvErr == "" {
					configEnvErr = dynErr
				}
			} else {
				ov, ok, cerr := normalizePushConfigOverride(kv)
				if cerr != "" && configEnvErr == "" {
					configEnvErr = cerr
				} else if ok {
					cfgOverrides = append(cfgOverrides, ov)
				}
			}
			i++
			continue
		}
		if tok.val == "--config-env" {
			if i+1 >= len(tokens) {
				if configEnvErr == "" {
					configEnvErr = "CrossVerify gate: malformed --config-env option; failing closed."
				}
				i++
				continue
			}
			spec := tokens[i+1].val
			if checkAliasConfigOverride(spec) {
				res := failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git --config-env %q defines dynamic alias; failing closed", spec))
				return i, nil, "", "", nil, "", &res
			}
			ov, ok, cerr := resolveConfigEnvSpec(spec, st.env, st.ignoreEnv, caseInsensitive)
			if cerr != "" && configEnvErr == "" {
				configEnvErr = cerr
			} else if ok {
				cfgOverrides = append(cfgOverrides, ov)
			}
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "--config-env=") {
			spec := tok.val[len("--config-env="):]
			if checkAliasConfigOverride(spec) {
				res := failUnsupported(DenialSyntaxDynamicAlias, fmt.Sprintf("git --config-env=%q defines dynamic alias; failing closed", spec))
				return i, nil, "", "", nil, "", &res
			}
			ov, ok, cerr := resolveConfigEnvSpec(spec, st.env, st.ignoreEnv, caseInsensitive)
			if cerr != "" && configEnvErr == "" {
				configEnvErr = cerr
			} else if ok {
				cfgOverrides = append(cfgOverrides, ov)
			}
			i++
			continue
		}
		if (tok.val == "--namespace" || tok.val == "--super-prefix" || tok.val == "--attr-source") && i+1 < len(tokens) {
			i += 2
			continue
		}
		if strings.HasPrefix(tok.val, "-") {
			i++
			continue
		}
		break
	}
	return i, gitCSteps, explicitWorkTree, explicitGitDir, cfgOverrides, configEnvErr, nil
}

func evaluateCheckoutOrSwitch(
	tok shellToken,
	tokens []shellToken,
	i int,
	st *parseChainState,
	getKeys func() (string, bool, string, bool),
	cfgOverrides []string,
	configEnvErr string,
	disallowedEnvErr string,
) {
	if configEnvErr != "" || disallowedEnvErr != "" || hasContextConfigOverride(cfgOverrides) {
		*st.unknownBranchTainted = true
		*st.unknownRepoMutated = true
		clear(st.branchHints)
		if st.onBranchSwitch != nil {
			st.onBranchSwitch("", false)
		}
		if st.onRepoMutate != nil {
			st.onRepoMutate()
		}
		return
	}
	repoKey, repoOK, mutKey, mutOK := getKeys()
	isSwitch := strings.EqualFold(tok.val, "switch")
	isCheckout := !isSwitch
	sawDetach := false
	sawCreate := false
	sawDashDash := false
	sawPathspecAfterDashDash := false
	sawPathOnlyFlag := false
	sawMergeFlag := false
	sawPrevBranchRef := false
	createBranch := ""
	var positional []string
	for j := i + 1; j < len(tokens); j++ {
		arg := tokens[j].val
		if arg == "--" {
			sawDashDash = true
			if j+1 < len(tokens) {
				sawPathspecAfterDashDash = true
			}
			break
		}
		if arg == "-" {
			sawPrevBranchRef = true
			positional = append(positional, arg)
			continue
		}
		if isCheckout && (arg == "-p" || arg == "--patch" || arg == "--ours" || arg == "--theirs" ||
			arg == "--pathspec-from-file" || strings.HasPrefix(arg, "--pathspec-from-file=")) {
			sawPathOnlyFlag = true
			if arg == "--pathspec-from-file" && j+1 < len(tokens) {
				j++
			}
			continue
		}
		if arg == "--merge" {
			sawMergeFlag = true
			continue
		}
		if arg == "--conflict" {
			sawMergeFlag = true
			if j+1 < len(tokens) {
				j++
			}
			continue
		}
		if strings.HasPrefix(arg, "--conflict=") {
			sawMergeFlag = true
			continue
		}
		if isSwitch && arg == "--pathspec-from-file" {
			sawPathOnlyFlag = true
			if j+1 < len(tokens) {
				j++
			}
			continue
		}
		if isSwitch && strings.HasPrefix(arg, "--pathspec-from-file=") {
			sawPathOnlyFlag = true
			continue
		}
		if arg == "--detach" {
			sawDetach = true
			continue
		}
		if arg == "--orphan" || (isSwitch && (arg == "--create" || arg == "--force-create")) {
			sawCreate = true
			if j+1 < len(tokens) {
				createBranch = tokens[j+1].val
				j++
			}
			continue
		}
		if strings.HasPrefix(arg, "--orphan=") {
			sawCreate = true
			createBranch = arg[len("--orphan="):]
			continue
		}
		if isSwitch && strings.HasPrefix(arg, "--create=") {
			sawCreate = true
			createBranch = arg[len("--create="):]
			continue
		}
		if isSwitch && strings.HasPrefix(arg, "--force-create=") {
			sawCreate = true
			createBranch = arg[len("--force-create="):]
			continue
		}
		if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && len(arg) > 1 {
			flags := arg[1:]
			for k := 0; k < len(flags); k++ {
				ch := flags[k]
				if ch == 'm' {
					sawMergeFlag = true
					continue
				}
				if isCheckout {
					if ch == 'p' {
						sawPathOnlyFlag = true
						continue
					}
					if ch == 'b' || ch == 'B' {
						sawCreate = true
						if rest := flags[k+1:]; rest != "" {
							createBranch = rest
						} else if j+1 < len(tokens) {
							createBranch = tokens[j+1].val
							j++
						}
						break
					}
				} else {
					if ch == 'd' {
						sawDetach = true
						continue
					}
					if ch == 'c' || ch == 'C' {
						sawCreate = true
						if rest := flags[k+1:]; rest != "" {
							createBranch = rest
						} else if j+1 < len(tokens) {
							createBranch = tokens[j+1].val
							j++
						}
						break
					}
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "-") {
			continue
		}
		positional = append(positional, arg)
	}

	isPurePathCheckout := isCheckout && !sawCreate && !sawDetach && (sawPathspecAfterDashDash || sawPathOnlyFlag || len(positional) >= 2)
	canChangeHead := isSwitch || (isCheckout && !isPurePathCheckout)
	if canChangeHead {
		if mutOK {
			if sawCreate {
				st.mutatedRepos[mutKey] = true
			} else {
				st.mutatedRepos[headMovedRepoKeyPrefix+mutKey] = true
			}
		} else {
			*st.unknownRepoMutated = true
		}
		if st.onRepoMutate != nil {
			st.onRepoMutate()
		}
	}
	if !repoOK {
		*st.unknownBranchTainted = true
		clear(st.branchHints)
		if st.onBranchSwitch != nil {
			st.onBranchSwitch("", false)
		}
		return
	}
	if st.onBranchSwitch != nil && canChangeHead {
		st.onBranchSwitch(repoKey, true)
	}
	if sawDetach {
		st.branchHints[repoKey] = branchHintState{detached: true}
		return
	}

	isBranchSwitch := false
	candBranch := ""
	if sawCreate {
		candBranch = createBranch
		isBranchSwitch = candBranch != "" && !sawDashDash && !sawPathOnlyFlag && len(positional) <= 1
	} else if !sawDashDash && !sawPathOnlyFlag && len(positional) == 1 {
		candBranch = positional[0]
		isBranchSwitch = candBranch != ""
	}

	if candBranch == "-" || (isSwitch && sawPrevBranchRef && !sawCreate) || (sawMergeFlag && !isPurePathCheckout) || (sawDashDash && !sawPathspecAfterDashDash && !isPurePathCheckout) {
		st.branchHints[repoKey] = branchHintState{detached: true}
		return
	}
	if isBranchSwitch {
		if st.prevSep == "||" {
			prev, hasPrev := st.branchHints[repoKey]
			if !hasPrev || prev.detached || prev.branch != candBranch {
				st.branchHints[repoKey] = branchHintState{detached: true}
				return
			}
		}
		st.branchHints[repoKey] = branchHintState{
			branch:           candBranch,
			created:          sawCreate,
			requiresAndChain: true,
		}
	} else if sawCreate {
		st.branchHints[repoKey] = branchHintState{detached: true}
	}
}

func evaluateGatedGitSubcommand(
	rawSubcmd string,
	subArgVals []string,
	st *parseChainState,
	getKeys func() (string, bool, string, bool),
	gitCSteps []string,
	explicitGitDir string,
	explicitWorkTree string,
	cfgOverrides []string,
	configEnvErr string,
	disallowedEnvErr string,
	failUnsupported func(DenialCode, string) ParseResult,
) ParseResult {
	action := strings.ToLower(rawSubcmd)
	if action == "merge" {
		for _, a := range subArgVals {
			if a == "--abort" || a == "--quit" {
				return ParseResult{Status: ParseOKNonGated, Dialect: st.dialect}
			}
		}
	}
	if disallowedEnvErr != "" {
		return failUnsupported(DenialGitTargetError, disallowedEnvErr)
	}
	repoKey, repoOK, mutKey, mutOK := getKeys()
	gitCfgEnvOverrides, gitCfgEnvUnset, gitCfgEnvErr := extractGitConfigEnvState(st.env, runtime.GOOS == "windows")
	effectiveCfgErr := configEnvErr
	if effectiveCfgErr == "" {
		effectiveCfgErr = gitCfgEnvErr
	}
	var pSpec pushTargetSpec
	var targetRefs []string
	mutatedBeforePush := false
	mutatedBeforeMerge := false
	if action == "push" {
		pSpec = parsePushSourceRefs(subArgVals)
		if effectiveCfgErr != "" && pSpec.invalidErr == "" {
			pSpec.invalidErr = effectiveCfgErr
		}
		targetRefs = pSpec.sourceRefs
		repoTainted := *st.unknownRepoMutated ||
			(mutOK && (st.mutatedRepos[mutKey] || st.mutatedRepos[headMovedRepoKeyPrefix+mutKey])) ||
			(!mutOK && len(st.mutatedRepos) > 0)
		if repoTainted && !pSpec.deleteOnly {
			mutatedBeforePush = true
		}
	} else if action == "merge" {
		targetRefs = parseMergeSourceRefs(subArgVals)
		refMutated := *st.unknownRepoMutated ||
			(mutOK && st.mutatedRepos[mutKey]) ||
			(!mutOK && hasAnyRefMutation(st.mutatedRepos))
		headMoved := (mutOK && st.mutatedRepos[headMovedRepoKeyPrefix+mutKey]) || (!mutOK && len(st.mutatedRepos) > 0)
		if refMutated || (headMoved && mergeUsesMovedHeadRef(targetRefs)) {
			mutatedBeforeMerge = true
		}
	}
	var hintState branchHintState
	if repoOK {
		var hasHint bool
		hintState, hasHint = st.branchHints[repoKey]
		if !hasHint && *st.unknownBranchTainted {
			hintState.detached = true
		}
	} else if *st.unknownBranchTainted {
		hintState.detached = true
	}
	partialCommit := false
	autoStageAll := false
	if action == "commit" {
		partialCommit, autoStageAll = parseCommitArgs(subArgVals)
	}
	tgt := commitTarget{
		action:              action,
		workDir:             st.curDir,
		gitCSteps:           append([]string(nil), gitCSteps...),
		gitDir:              explicitGitDir,
		workTree:            explicitWorkTree,
		indexFile:           st.indexFile,
		branchHint:          hintState.branch,
		branchHintCreated:   hintState.created,
		branchHintDetached:  hintState.detached,
		mutatedBeforePush:   mutatedBeforePush,
		mutatedBeforeMerge:  mutatedBeforeMerge,
		partialPathspecs:    partialCommit,
		autoStageAll:        autoStageAll,
		overrideToken:       st.overrideToken,
		targetRefs:          targetRefs,
		pushSpec:            pSpec,
		pushDeleteOnly:      pSpec.deleteOnly,
		configOverrides:     cfgOverrides,
		configEnvOverrides:  gitCfgEnvOverrides,
		configEnvUnset:      gitCfgEnvUnset,
		configEnvIgnoreProc: st.ignoreEnv,
		configEnvErr:        effectiveCfgErr,
	}
	if action == "commit" || action == "merge" {
		if mutOK {
			st.mutatedRepos[mutKey] = true
		} else {
			*st.unknownRepoMutated = true
		}
		if st.onRepoMutate != nil {
			st.onRepoMutate()
		}
	}
	return ParseResult{
		Status:  ParseOKGated,
		Dialect: st.dialect,
		Targets: []commitTarget{tgt},
	}
}
