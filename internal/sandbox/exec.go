package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	// ErrCommandNotExecutionSafe is returned when RequireExecutionSafe is enabled and a command
	// lacks execution_safe: true in operator configuration.
	ErrCommandNotExecutionSafe = errors.New("verify command is not marked execution_safe in operator config")

	// ErrUnconfinedSubprocessDenied is returned when confined execution is requested without an
	// OS sandbox wrapper and AllowUnconfined is false.
	ErrUnconfinedSubprocessDenied = errors.New("unconfined test subprocess execution is denied by default; configure autonomy.exec_sandbox_wrapper or explicitly set autonomy.allow_unconfined_test_subprocesses=true in operator global config")
)

// ConfinedExecOptions configures isolated verification command execution inside a staged directory.
type ConfinedExecOptions struct {
	StagingDir           string
	StagingTmpDir        string
	Wrapper              []string
	AllowUnconfined      bool
	RequireExecutionSafe bool
	// RawOutputObserver, if non-nil, receives the complete secret-redacted command
	// output before VerifyExecResult.Output is capped to MaxOutputBytes.
	RawOutputObserver func(rawOutput string)
}

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (lb *lockedBuffer) Write(p []byte) (int, error) {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.Write(p)
}

func (lb *lockedBuffer) String() string {
	lb.mu.Lock()
	defer lb.mu.Unlock()
	return lb.buf.String()
}

type VerifyExecResult struct {
	CommandID string   `json:"command_id"`
	Status    string   `json:"status"` // executed | unavailable | timeout
	Command   []string `json:"command,omitempty"`
	ExitCode  int      `json:"exit_code"`
	Output    string   `json:"output,omitempty"`
	Reason    string   `json:"reason,omitempty"`
}

func isSecretEnvVar(key string) bool {
	k := strings.ToUpper(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	switch k {
	case "GOOGLE_API_KEY", "GITHUB_TOKEN", "GH_TOKEN", "CROSSVERIFY_OVERRIDE_TOKEN",
		"CROSSVERIFY_CALLER_SESSION_ID", "API_KEY", "APIKEY", "SECRET", "TOKEN":
		return true
	}
	if strings.HasPrefix(k, "AWS_") ||
		strings.HasPrefix(k, "OPENAI_") ||
		strings.HasPrefix(k, "ANTHROPIC_") ||
		strings.HasPrefix(k, "GEMINI_") ||
		strings.HasPrefix(k, "MAGPIE_") ||
		strings.HasPrefix(k, "PRIVATE_KEY") ||
		strings.HasPrefix(k, "SECRET_") {
		return true
	}
	if strings.HasSuffix(k, "_API_KEY") ||
		strings.HasSuffix(k, "_APIKEY") ||
		strings.HasSuffix(k, "_TOKEN") ||
		strings.Contains(k, "_SECRET") ||
		strings.Contains(k, "_PRIVATE_KEY") {
		return true
	}
	return false
}

// SanitizeVerifyEnv returns a filtered copy of environ with secret, provider credential,
// and launcher caller-session environment variables removed before launching child verify commands.
func SanitizeVerifyEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		eq := strings.IndexByte(kv, '=')
		if eq > 0 && isSecretEnvVar(kv[:eq]) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func buildConfinedVerifyEnv(environ []string, stagingTmpDir string) []string {
	base := SanitizeVerifyEnv(environ)
	env := make([]string, 0, len(base)+4)
	for _, kv := range base {
		eq := strings.IndexByte(kv, '=')
		if eq > 0 {
			switch strings.ToUpper(strings.TrimSpace(kv[:eq])) {
			case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "FTP_PROXY", "NO_PROXY",
				"TMPDIR", "TEMP", "TMP":
				continue
			}
		}
		env = append(env, kv)
	}
	return append(env,
		"TMPDIR="+stagingTmpDir,
		"TEMP="+stagingTmpDir,
		"TMP="+stagingTmpDir,
		"NO_PROXY=*",
	)
}

func validateRealDirectory(rawDir, label string) (string, error) {
	if strings.TrimSpace(rawDir) == "" {
		return "", fmt.Errorf("%s is required", label)
	}
	if strings.ContainsRune(rawDir, 0) {
		return "", fmt.Errorf("%s contains invalid NUL byte", label)
	}
	abs, err := filepath.Abs(filepath.FromSlash(rawDir))
	if err != nil {
		return "", fmt.Errorf("resolve %s %q: %w", label, rawDir, err)
	}
	abs = filepath.Clean(abs)

	info, err := os.Lstat(abs)
	if err != nil {
		return "", fmt.Errorf("%s %q is not an accessible directory: %w", label, rawDir, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if !isDarwinSystemRootAlias(runtime.GOOS, abs) {
			return "", fmt.Errorf("access denied: %s %q must be a real directory, not a symlink", label, rawDir)
		}
		targetInfo, serr := os.Stat(abs)
		if serr != nil || targetInfo.Mode().Type() != fs.ModeDir {
			return "", fmt.Errorf("access denied: %s %q must be a real directory, not a symlink", label, rawDir)
		}
	} else if info.Mode().Type() != fs.ModeDir {
		return "", fmt.Errorf("access denied: %s %q must be a real directory, not a symlink", label, rawDir)
	}

	if err := verifyAbsoluteDirSegmentsNoSymlink(abs, label, rawDir); err != nil {
		return "", err
	}

	eval, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("resolve %s %q: %w", label, rawDir, err)
	}
	evalClean := filepath.Clean(eval)
	evalInfo, err := os.Lstat(evalClean)
	if err != nil {
		return "", fmt.Errorf("%s %q is not accessible: %w", label, rawDir, err)
	}
	if evalInfo.Mode()&os.ModeSymlink != 0 || evalInfo.Mode().Type() != fs.ModeDir {
		return "", fmt.Errorf("access denied: %s %q must resolve to a real directory", label, rawDir)
	}
	return evalClean, nil
}

func isDarwinSystemRootAlias(goos, path string) bool {
	return goos == "darwin" && (path == "/var" || path == "/tmp" || path == "/etc")
}

func isDarwinSystemRootSymlink(path string) bool {
	return isDarwinSystemRootAlias(runtime.GOOS, path)
}

func verifyAbsoluteDirSegmentsNoSymlink(abs, label, rawDir string) error {
	vol := filepath.VolumeName(abs)
	rest := strings.TrimPrefix(abs, vol)
	sep := string(os.PathSeparator)
	var cur string
	if vol != "" {
		cur = vol + sep
	} else if strings.HasPrefix(rest, sep) {
		cur = sep
	}
	for _, seg := range strings.Split(rest, sep) {
		if seg == "" || seg == "." {
			continue
		}
		cur = filepath.Join(cur, seg)
		if isDarwinSystemRootSymlink(cur) {
			continue
		}
		si, err := os.Lstat(cur)
		if err != nil {
			return fmt.Errorf("%s %q segment %q is not accessible: %w", label, rawDir, cur, err)
		}
		if si.Mode()&os.ModeSymlink != 0 || si.Mode().Type() != fs.ModeDir {
			return fmt.Errorf("access denied: %s %q traverses a symlink or non-directory at %q", label, rawDir, cur)
		}
	}
	return nil
}

func (s *Sandbox) RunVerifyCommand(ctx context.Context, commandID string) (VerifyExecResult, error) {
	if s == nil {
		return VerifyExecResult{}, errors.New("sandbox is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	commandID = strings.TrimSpace(commandID)
	spec, ok := s.trustedCmds[commandID]
	if !ok || len(spec.Cmd) == 0 {
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "unavailable",
			Reason:    fmt.Sprintf("command_id %q is not in this workspace's trusted allowlist (available: %v)", commandID, s.TrustedCommandIDs()),
		}, nil
	}
	return executeVerifyArgv(ctx, commandID, spec.Cmd, s.root, SanitizeVerifyEnv(os.Environ()), spec.TimeoutSeconds, nil)
}

// RunVerifyCommandConfined executes a trusted command inside an isolated staging directory with
// stripped secrets/proxy/temp environment variables, enforcing execution_safe and OS sandbox
// wrapper / explicit allow_unconfined policy.
func (s *Sandbox) RunVerifyCommandConfined(ctx context.Context, commandID string, opts ConfinedExecOptions) (VerifyExecResult, []string, error) {
	if s == nil {
		return VerifyExecResult{}, nil, errors.New("sandbox is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	commandID = strings.TrimSpace(commandID)
	spec, ok := s.trustedCmds[commandID]
	if !ok || len(spec.Cmd) == 0 {
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "unavailable",
			Reason:    fmt.Sprintf("command_id %q is not in this workspace's trusted allowlist (available: %v)", commandID, s.TrustedCommandIDs()),
		}, nil, nil
	}
	if opts.RequireExecutionSafe && !spec.ExecutionSafe {
		return VerifyExecResult{}, nil, fmt.Errorf("%w: %s", ErrCommandNotExecutionSafe, commandID)
	}

	stagingDir, err := validateRealDirectory(opts.StagingDir, "staging_dir")
	if err != nil {
		return VerifyExecResult{}, nil, err
	}
	stagingTmpDir, err := validateRealDirectory(opts.StagingTmpDir, "staging_tmp_dir")
	if err != nil {
		return VerifyExecResult{}, nil, err
	}

	env := buildConfinedVerifyEnv(os.Environ(), stagingTmpDir)

	var argv []string
	var warnings []string
	if len(opts.Wrapper) > 0 {
		argv = make([]string, 0, len(opts.Wrapper)+len(spec.Cmd))
		for i, part := range opts.Wrapper {
			if strings.TrimSpace(part) == "" {
				return VerifyExecResult{}, nil, fmt.Errorf("sandbox wrapper[%d] must not be empty", i)
			}
			replaced := strings.ReplaceAll(part, "{staging_dir}", stagingDir)
			replaced = strings.ReplaceAll(replaced, "{staging_tmp}", stagingTmpDir)
			argv = append(argv, replaced)
		}
		argv = append(argv, spec.Cmd...)
	} else {
		if !opts.AllowUnconfined {
			return VerifyExecResult{}, nil, ErrUnconfinedSubprocessDenied
		}
		argv = slices.Clone(spec.Cmd)
	}

	res, execErr := executeVerifyArgv(ctx, commandID, argv, stagingDir, env, spec.TimeoutSeconds, opts.RawOutputObserver)
	if execErr != nil {
		return VerifyExecResult{}, nil, execErr
	}
	if len(opts.Wrapper) == 0 && res.Status != "unavailable" {
		warnings = append(warnings, fmt.Sprintf("unconfined_test_subprocess: executed command %q without OS sandbox wrapper (autonomy.allow_unconfined_test_subprocesses=true)", commandID))
	}
	return res, warnings, nil
}

func executeVerifyArgv(ctx context.Context, commandID string, argv []string, workDir string, env []string, timeoutSeconds int, rawObserver func(string)) (VerifyExecResult, error) {
	if len(argv) == 0 || strings.TrimSpace(argv[0]) == "" {
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "unavailable",
			Reason:    fmt.Sprintf("command_id %q has empty argv", commandID),
		}, nil
	}
	if _, err := exec.LookPath(argv[0]); err != nil {
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "unavailable",
			Command:   slices.Clone(argv),
			Reason:    fmt.Sprintf("executable %q not found in PATH: %v", argv[0], err),
		}, nil
	}

	if timeoutSeconds <= 0 {
		timeoutSeconds = 120
	}
	tctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSeconds)*time.Second)
	defer cancel()

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Dir = workDir
	cmd.Env = env
	var outBuf lockedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	cleanup, err := startProcessIsolated(cmd)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return VerifyExecResult{
				CommandID: commandID,
				Status:    "unavailable",
				Command:   slices.Clone(argv),
				Reason:    fmt.Sprintf("failed to launch %q: %v", argv[0], err),
			}, nil
		}
		return VerifyExecResult{}, fmt.Errorf("start command %q: %w", commandID, err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	timedOut := false
	select {
	case waitErr = <-done:
		cleanup(false)
	case <-tctx.Done():
		timedOut = true
		cleanup(true)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	}

	redactedOut, _ := RedactSecrets(outBuf.String())
	if rawObserver != nil {
		rawObserver(redactedOut)
	}
	capped, _ := capText(redactedOut, MaxOutputBytes, "output truncated to 32KB head+tail")
	if timedOut {
		reason := fmt.Sprintf("command %q timed out after %ds", commandID, timeoutSeconds)
		if ctx.Err() != nil {
			reason = fmt.Sprintf("command %q cancelled", commandID)
		}
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "timeout",
			Command:   slices.Clone(argv),
			ExitCode:  -1,
			Output:    capped,
			Reason:    reason,
		}, nil
	}

	exitCode := 0
	if waitErr != nil {
		if exitErr, ok := waitErr.(*exec.ExitError); ok {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
		}
	}

	return VerifyExecResult{
		CommandID: commandID,
		Status:    "executed",
		Command:   slices.Clone(argv),
		ExitCode:  exitCode,
		Output:    capped,
	}, nil
}
