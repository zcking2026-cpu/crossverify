package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"crossverify/internal/sandbox"
)

type configQueryOptions struct {
	Overrides     []string
	EnvOverrides  map[string]string
	EnvUnset      map[string]bool
	EnvIgnoreProc bool
}

type configQueryContext struct {
	BaseDir     string
	CSteps      []string
	RawGitDir   string
	RawWorkTree string
}

func normalizeEnvVarName(name string) string {
	if runtime.GOOS == "windows" {
		return strings.ToUpper(name)
	}
	return name
}

var blockedConfigQueryEnv = map[string]bool{
	"GIT_CONFIG":                       true,
	"GIT_EXTERNAL_DIFF":                true,
	"GIT_PAGER":                        true,
	"GIT_SSH_COMMAND":                  true,
	"GIT_SSH":                          true,
	"GIT_ASKPASS":                      true,
	"SSH_ASKPASS":                      true,
	"GIT_PROXY_COMMAND":                true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_COMMON_DIR":                   true,
	"GIT_INDEX_FILE":                   true,
	"GIT_DIR":                          true,
	"GIT_WORK_TREE":                    true,
}

func isDevNullConfigPath(p string) bool {
	t := strings.TrimSpace(p)
	if t == "" {
		return false
	}
	if t == os.DevNull || t == "/dev/null" {
		return true
	}
	return runtime.GOOS == "windows" && strings.EqualFold(t, "NUL")
}

func needsInvocationConfigContextCheck(opts GitTargetOptions) bool {
	if len(opts.ConfigOverrides) > 0 || len(opts.ConfigEnvOverrides) > 0 || len(opts.ConfigEnvUnset) > 0 || opts.ConfigEnvIgnoreProc {
		return true
	}
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		up := strings.ToUpper(kv[:eq])
		val := kv[eq+1:]
		switch {
		case up == "GIT_CONFIG_GLOBAL", up == "GIT_CONFIG_SYSTEM":
			if !isDevNullConfigPath(val) {
				return true
			}
		case up == "GIT_CONFIG_NOSYSTEM", up == "GIT_CONFIG_PARAMETERS", up == "GIT_CONFIG_COUNT":
			if strings.TrimSpace(val) != "" {
				return true
			}
		case strings.HasPrefix(up, "GIT_CONFIG_KEY_"):
			return true
		}
	}
	return false
}

func normalizeGitConfigContextValue(lowKey, rawVal string, hasVal bool) string {
	normBool := func(s string) string {
		switch strings.ToLower(strings.TrimSpace(s)) {
		case "true", "yes", "on", "1":
			return "true"
		case "false", "no", "off", "0", "":
			return "false"
		default:
			return strings.TrimSpace(s)
		}
	}
	if isBooleanContextGitConfigKey(lowKey) {
		if !hasVal {
			return "true"
		}
		return normBool(rawVal)
	}
	if lowKey == "core.autocrlf" {
		if !hasVal {
			return "true"
		}
		trimmed := strings.ToLower(strings.TrimSpace(rawVal))
		if trimmed == "input" {
			return "input"
		}
		return normBool(rawVal)
	}
	if !hasVal {
		return ""
	}
	return rawVal
}

func extractContextConfigMap(out string) map[string]string {
	m := make(map[string]string)
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		key := rec
		val := ""
		hasVal := false
		if nl := strings.IndexByte(rec, '\n'); nl >= 0 {
			key = rec[:nl]
			val = rec[nl+1:]
			hasVal = true
		}
		lowKey := strings.ToLower(strings.TrimSpace(key))
		if isContextAffectingGitConfigKey(lowKey) {
			m[lowKey] = normalizeGitConfigContextValue(lowKey, val, hasVal)
		}
	}
	for _, defFalse := range []string{"core.bare", "core.untrackedcache", "core.splitindex", "core.fsmonitor"} {
		if _, ok := m[defFalse]; !ok {
			m[defFalse] = "false"
		}
	}
	if _, ok := m["core.quotepath"]; !ok {
		m["core.quotepath"] = "true"
	}
	return m
}

func checkInvocationConfigContext(qctx configQueryContext, opts GitTargetOptions, actionLabel string) string {
	if !needsInvocationConfigContextCheck(opts) {
		return ""
	}
	invCfg := configQueryOptions{
		Overrides:     opts.ConfigOverrides,
		EnvOverrides:  opts.ConfigEnvOverrides,
		EnvUnset:      opts.ConfigEnvUnset,
		EnvIgnoreProc: opts.ConfigEnvIgnoreProc,
	}

	baseOut, baseCode, baseErr := runSandboxBaselineConfigListQuery(qctx)
	if baseErr != nil || (baseCode != 0 && baseCode != 1) {
		return fmt.Sprintf("CrossVerify %s gate: failed validating baseline Git configuration (code=%d err=%v); failing closed.", actionLabel, baseCode, baseErr)
	}
	invOut, invCode, invErr := runGitConfigListQuery(qctx, invCfg)
	if invErr != nil || (invCode != 0 && invCode != 1) {
		return fmt.Sprintf("CrossVerify %s gate: failed validating Git invocation configuration (code=%d err=%v); failing closed.", actionLabel, invCode, invErr)
	}

	baseMap := extractContextConfigMap(baseOut)
	invMap := extractContextConfigMap(invOut)
	for k, iv := range invMap {
		bv, ok := baseMap[k]
		if !ok || bv != iv {
			return fmt.Sprintf("CrossVerify %s gate: Git invocation configuration overrides context-affecting setting %q; failing closed.", actionLabel, k)
		}
	}
	for k, bv := range baseMap {
		iv, ok := invMap[k]
		if !ok || bv != iv {
			return fmt.Sprintf("CrossVerify %s gate: Git invocation configuration overrides context-affecting setting %q; failing closed.", actionLabel, k)
		}
	}
	return ""
}

func runSandboxBaselineConfigListQuery(qctx configQueryContext) (string, int, error) {
	guardGitExec("runSandboxBaselineConfigListQuery")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	args := []string{
		"--no-optional-locks",
		"--no-replace-objects",
	}
	for _, step := range qctx.CSteps {
		args = append(args, "-C", step)
	}
	args = append(args, "config", "--includes", "--list", "-z")

	cmd := exec.CommandContext(ctx, "git", args...)
	if strings.TrimSpace(qctx.BaseDir) != "" {
		cmd.Dir = qctx.BaseDir
	}
	cmd.Env = sandbox.SnapshotConfigBaselineEnv(qctx.RawGitDir)
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return outB.String(), exitErr.ExitCode(), nil
		}
		return outB.String(), -1, err
	}
	return outB.String(), 0, nil
}

func buildConfigQueryEnv(qctx configQueryContext, cfgOpts configQueryOptions) []string {
	overrideKeys := make(map[string]string, len(cfgOpts.EnvOverrides))
	for k, v := range cfgOpts.EnvOverrides {
		nk := normalizeEnvVarName(k)
		if blockedConfigQueryEnv[nk] {
			continue
		}
		overrideKeys[nk] = v
	}
	unsetKeys := make(map[string]bool, len(cfgOpts.EnvUnset))
	for k, v := range cfgOpts.EnvUnset {
		if v {
			unsetKeys[normalizeEnvVarName(k)] = true
		}
	}

	var env []string
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		rawKey := kv[:eq]
		nk := normalizeEnvVarName(rawKey)
		if blockedConfigQueryEnv[nk] {
			continue
		}
		if cfgOpts.EnvIgnoreProc && isGitConfigEnvKey(rawKey) {
			continue
		}
		if unsetKeys[nk] {
			continue
		}
		if _, replaced := overrideKeys[nk]; replaced {
			continue
		}
		env = append(env, kv)
	}
	for k, v := range overrideKeys {
		env = append(env, k+"="+v)
	}
	env = append(env,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_PAGER=cat",
	)
	if qctx.RawGitDir != "" {
		env = append(env, "GIT_DIR="+qctx.RawGitDir)
	}
	if qctx.RawWorkTree != "" {
		env = append(env, "GIT_WORK_TREE="+qctx.RawWorkTree)
	}
	return env
}

func execGitConfigArgs(qctx configQueryContext, cfgOpts configQueryOptions, forceHardenedDefaults bool, cfgArgs ...string) (string, int, error) {
	guardGitExec("execGitConfigArgs")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	args := []string{
		"--no-optional-locks",
		"--no-replace-objects",
	}
	if forceHardenedDefaults {
		args = append(args,
			"-c", "core.fsmonitor=false",
			"-c", "core.pager=cat",
			"-c", "core.hooksPath=",
		)
	}
	for _, step := range qctx.CSteps {
		args = append(args, "-C", step)
	}
	for _, kv := range cfgOpts.Overrides {
		if isTrackedGitConfigOverride(kv) {
			args = append(args, "-c", kv)
		}
	}
	args = append(args, "config", "--includes")
	args = append(args, cfgArgs...)

	cmd := exec.CommandContext(ctx, "git", args...)
	if strings.TrimSpace(qctx.BaseDir) != "" {
		cmd.Dir = qctx.BaseDir
	}
	cmd.Env = buildConfigQueryEnv(qctx, cfgOpts)
	var outB, errB bytes.Buffer
	cmd.Stdout = &outB
	cmd.Stderr = &errB
	if err := cmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return outB.String(), exitErr.ExitCode(), nil
		}
		return outB.String(), -1, err
	}
	return outB.String(), 0, nil
}

func runGitConfigListQuery(qctx configQueryContext, cfgOpts configQueryOptions) (string, int, error) {
	return execGitConfigArgs(qctx, cfgOpts, false, "--list", "-z")
}

// runGitConfigQuery executes read-only `git config --includes` respecting full Git config
// precedence (command -c, worktree/local, global/XDG/GIT_CONFIG_GLOBAL, system) in the exact
// original invocation context (cmd.Dir = BaseDir, ordered -C steps, verbatim GIT_DIR/GIT_WORK_TREE)
// while keeping hooks/filters/fsmonitor/helpers disabled.
func runGitConfigQuery(qctx configQueryContext, cfgOpts configQueryOptions, cfgArgs ...string) (string, int, error) {
	return execGitConfigArgs(qctx, cfgOpts, true, cfgArgs...)
}

func queryGitConfigGet(qctx configQueryContext, cfgOpts configQueryOptions, key string) (string, bool, error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "--get", key)
	if err != nil {
		return "", false, err
	}
	if code == 1 {
		return "", false, nil
	}
	if code != 0 {
		return "", false, fmt.Errorf("git config --get %s exited %d", key, code)
	}
	return strings.TrimSpace(out), true, nil
}

func queryGitConfigGetAll(qctx configQueryContext, cfgOpts configQueryOptions, key string) ([]string, error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "-z", "--get-all", key)
	if err != nil {
		return nil, err
	}
	if code == 1 {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("git config --get-all %s exited %d", key, code)
	}
	parts := strings.Split(out, "\x00")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		parts = parts[:len(parts)-1]
	}
	vals := make([]string, 0, len(parts))
	for _, p := range parts {
		vals = append(vals, strings.TrimSpace(p))
	}
	return vals, nil
}

func queryGitConfigBoolGet(qctx configQueryContext, cfgOpts configQueryOptions, key string) (val bool, ok bool, err error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "--bool", "--get", key)
	if err != nil {
		return false, false, err
	}
	if code == 1 {
		return false, false, nil
	}
	if code != 0 {
		return false, false, fmt.Errorf("git config --bool --get %s exited %d", key, code)
	}
	switch strings.ToLower(strings.TrimSpace(out)) {
	case "true":
		return true, true, nil
	case "false":
		return false, true, nil
	default:
		return false, false, fmt.Errorf("git config --bool --get %s returned unexpected value %q", key, strings.TrimSpace(out))
	}
}

func queryConfiguredRemotes(qctx configQueryContext, cfgOpts configQueryOptions) ([]string, error) {
	out, code, err := runGitConfigQuery(qctx, cfgOpts, "-z", "--get-regexp", `^remote\..+\.(url|pushurl|push|mirror)$`)
	if err != nil {
		return nil, err
	}
	if code == 1 {
		return nil, nil
	}
	if code != 0 {
		return nil, fmt.Errorf("git config --get-regexp remote.* exited %d", code)
	}
	seen := map[string]bool{}
	var remotes []string
	for _, rec := range strings.Split(out, "\x00") {
		if rec == "" {
			continue
		}
		key := rec
		if nl := strings.IndexByte(rec, '\n'); nl >= 0 {
			key = rec[:nl]
		}
		dotFirst := strings.IndexByte(key, '.')
		dotLast := strings.LastIndexByte(key, '.')
		if dotFirst <= 0 || dotLast <= dotFirst+1 {
			continue
		}
		name := key[dotFirst+1 : dotLast]
		if !seen[name] {
			seen[name] = true
			remotes = append(remotes, name)
		}
	}
	return remotes, nil
}
