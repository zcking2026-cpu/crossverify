package sandbox

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"time"
)

type GitResult struct {
	Available bool   `json:"available"`
	Output    string `json:"output,omitempty"`
	Message   string `json:"message,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

func (s *Sandbox) runGit(ctx context.Context, args ...string) (string, string, int, error) {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	fullArgs := append([]string{"-C", s.root}, args...)
	cmd := exec.CommandContext(tctx, "git", fullArgs...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			return "", stderr.String(), -1, err
		}
	}
	return stdout.String(), stderr.String(), code, nil
}

func isNonGitOrUnborn(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "not a git repository") ||
		strings.Contains(low, "does not have any commits") ||
		strings.Contains(low, "ambiguous argument 'head'") ||
		strings.Contains(low, "unknown revision or path not in the working tree") ||
		strings.Contains(low, "bad revision 'head'")
}

func capText(s string, maxBytes int, hint string) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	half := maxBytes / 2
	return s[:half] + "\n... [truncated; " + hint + "] ...\n" + s[len(s)-half:], true
}

func (s *Sandbox) GitStatus(ctx context.Context) (GitResult, error) {
	out, errOut, code, err := s.runGit(ctx, "status", "--porcelain=v1")
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git status exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	capped, trunc := capText(out, MaxOutputBytes, "narrow with path filters")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

func (s *Sandbox) GitDiff(ctx context.Context, base string, paths []string) (GitResult, error) {
	base = strings.TrimSpace(base)
	args := []string{"diff"}
	switch strings.ToLower(base) {
	case "", "uncommitted":
		// Unstaged + staged relative to HEAD if HEAD exists; check HEAD first.
		if _, errOut, code, err := s.runGit(ctx, "rev-parse", "--verify", "HEAD"); err != nil {
			return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
		} else if code != 0 {
			if isNonGitOrUnborn(errOut) {
				// Still allow plain working-tree diff if inside git repo without HEAD? Wait: return structured unborn status!
				return GitResult{Available: false, Message: "git repository has no commits yet (unborn HEAD) or is not a git repository"}, nil
			}
		}
		args = append(args, "HEAD")
	case "staged":
		args = append(args, "--cached")
	default:
		if strings.HasPrefix(base, "-") {
			return GitResult{}, fmt.Errorf("invalid diff base %q", base)
		}
		args = append(args, base)
	}

	var safePaths []string
	for _, p := range paths {
		p = strings.TrimSpace(p)
		if p == "" || strings.HasPrefix(p, "-") {
			continue
		}
		if s.isSensitive(p) {
			continue
		}
		safePaths = append(safePaths, p)
	}
	if len(safePaths) > 0 {
		args = append(args, "--")
		args = append(args, safePaths...)
	}

	out, errOut, code, err := s.runGit(ctx, args...)
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git diff exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	capped, trunc := capText(out, MaxOutputBytes, "pass specific paths to git_diff")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

func (s *Sandbox) GitLog(ctx context.Context, limit int, path string) (GitResult, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	args := []string{"log", "-n", strconv.Itoa(limit), "--oneline"}
	path = strings.TrimSpace(path)
	if path != "" && !strings.HasPrefix(path, "-") {
		args = append(args, "--", path)
	}
	out, errOut, code, err := s.runGit(ctx, args...)
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git log exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	capped, trunc := capText(out, MaxOutputBytes, "reduce limit")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

func (s *Sandbox) GitShow(ctx context.Context, rev, path string) (GitResult, error) {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		rev = "HEAD"
	}
	if strings.HasPrefix(rev, "-") {
		return GitResult{}, fmt.Errorf("invalid revision %q", rev)
	}
	path = strings.TrimSpace(path)
	if path != "" && s.isSensitive(path) {
		return GitResult{}, fmt.Errorf("access denied: %q matches sensitive file denylist", path)
	}
	spec := rev
	if path != "" {
		spec = rev + ":" + path
	}
	out, errOut, code, err := s.runGit(ctx, "show", spec)
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git show exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	capped, trunc := capText(out, MaxOutputBytes, "inspect specific file via read_file")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}
