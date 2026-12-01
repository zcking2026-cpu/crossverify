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

	capped, _ := capText(outBuf.String(), MaxOutputBytes, "output truncated to 32KB head+tail")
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
