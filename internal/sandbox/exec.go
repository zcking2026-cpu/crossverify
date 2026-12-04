package sandbox

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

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
		"API_KEY", "APIKEY", "SECRET", "TOKEN":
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

// SanitizeVerifyEnv returns a filtered copy of environ with secret and provider credential
// environment variables removed before launching child verify commands.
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

func (s *Sandbox) RunVerifyCommand(ctx context.Context, commandID string) (VerifyExecResult, error) {
	commandID = strings.TrimSpace(commandID)
	spec, ok := s.trustedCmds[commandID]
	if !ok || len(spec.Cmd) == 0 {
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "unavailable",
			Reason:    fmt.Sprintf("command_id %q is not in this workspace's trusted allowlist (available: %v)", commandID, s.TrustedCommandIDs()),
		}, nil
	}

	if _, err := exec.LookPath(spec.Cmd[0]); err != nil {
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "unavailable",
			Command:   spec.Cmd,
			Reason:    fmt.Sprintf("executable %q not found in PATH: %v", spec.Cmd[0], err),
		}, nil
	}

	timeoutSec := spec.TimeoutSeconds
	if timeoutSec <= 0 {
		timeoutSec = 120
	}
	tctx, cancel := context.WithTimeout(ctx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	cmd := exec.Command(spec.Cmd[0], spec.Cmd[1:]...)
	cmd.Dir = s.root
	cmd.Env = SanitizeVerifyEnv(os.Environ())
	var outBuf lockedBuffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &outBuf

	cleanup, err := startProcessIsolated(cmd)
	if err != nil {
		if errors.Is(err, exec.ErrNotFound) || errors.Is(err, os.ErrNotExist) {
			return VerifyExecResult{
				CommandID: commandID,
				Status:    "unavailable",
				Command:   spec.Cmd,
				Reason:    fmt.Sprintf("failed to launch %q: %v", spec.Cmd[0], err),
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
	capped, _ := capText(redactedOut, MaxOutputBytes, "output truncated to 32KB head+tail")
	if timedOut {
		reason := fmt.Sprintf("command %q timed out after %ds", commandID, timeoutSec)
		if ctx.Err() != nil {
			reason = fmt.Sprintf("command %q cancelled", commandID)
		}
		return VerifyExecResult{
			CommandID: commandID,
			Status:    "timeout",
			Command:   spec.Cmd,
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
		Command:   spec.Cmd,
		ExitCode:  exitCode,
		Output:    capped,
	}, nil
}
