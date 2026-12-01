package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

const defaultMaxAgeMinutes = 60

var (
	segmentSplitRe = regexp.MustCompile(`(?:\r?\n|&&|\|\||;|\|)`)
	skipPatternRe  = regexp.MustCompile(`CROSSVERIFY_SKIP_HOOK\s*=\s*['"]?1['"]?`)
)

// IsGitCommitCommand reports whether any command segment executes `git commit`.
func IsGitCommitCommand(cmdLine string) bool {
	found, _ := parseGitCommitTarget(cmdLine)
	return found
}

// parseGitCommitTarget detects `git [global opts] commit` across chained shell segments
// and returns (true, optionalDirFromDashC).
func parseGitCommitTarget(cmdLine string) (bool, string) {
	segments := segmentSplitRe.Split(cmdLine, -1)
	for _, seg := range segments {
		tokens := tokenizeSegment(seg)
		if len(tokens) == 0 {
			continue
		}
		i := 0
		// Skip leading KEY=VAL env assignments (Unix) or $env:KEY=VAL (PowerShell).
		for i < len(tokens) {
			tok := tokens[i]
			if strings.Contains(tok, "=") && !strings.HasPrefix(tok, "-") && !strings.HasPrefix(strings.ToLower(tok), "git") {
				i++
				continue
			}
			break
		}
		if i >= len(tokens) {
			continue
		}
		exe := strings.ToLower(filepath.Base(strings.Trim(tokens[i], `"'`)))
		if exe != "git" && exe != "git.exe" {
			continue
		}
		i++
		dashC := ""
		for i < len(tokens) {
			tok := tokens[i]
			if tok == "-C" && i+1 < len(tokens) {
				dashC = strings.Trim(tokens[i+1], `"'`)
				i += 2
				continue
			}
			if (tok == "-c" || tok == "--git-dir" || tok == "--work-tree" || tok == "--namespace") && i+1 < len(tokens) {
				i += 2
				continue
			}
			if strings.HasPrefix(tok, "-") {
				i++
				continue
			}
			if strings.EqualFold(tok, "commit") {
				return true, dashC
			}
			break
		}
	}
	return false, ""
}

func tokenizeSegment(seg string) []string {
	var tokens []string
	var cur strings.Builder
	var quote byte
	for i := 0; i < len(seg); i++ {
		ch := seg[i]
		if quote != 0 {
			if ch == quote {
				quote = 0
			} else {
				cur.WriteByte(ch)
			}
			continue
		}
		if ch == '"' || ch == '\'' {
			quote = ch
			continue
		}
		if ch == ' ' || ch == '\t' {
			if cur.Len() > 0 {
				tokens = append(tokens, cur.String())
				cur.Reset()
			}
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		tokens = append(tokens, cur.String())
	}
	return tokens
}

func hasSkipHatch(cmdLine string) bool {
	if strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1" {
		return true
	}
	return skipPatternRe.MatchString(cmdLine)
}

type preToolPayload struct {
	HookEventName  string   `json:"hookEventName"`
	Cwd            string   `json:"cwd"`
	WorkspacePaths []string `json:"workspacePaths"`

	// Antigravity format
	ToolCall *struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"toolCall"`

	// Claude Code / Codex format
	ToolName  string         `json:"tool_name"`
	ToolInput map[string]any `json:"tool_input"`
	Arguments any            `json:"arguments"`
}

func extractCommandFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"CommandLine", "command", "cmd"} {
		v, ok := m[key]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) != "" {
				return x
			}
		case []any:
			parts := make([]string, 0, len(x))
			for _, item := range x {
				if s, ok := item.(string); ok {
					if strings.ContainsAny(s, " \t") {
						parts = append(parts, `"`+s+`"`)
					} else {
						parts = append(parts, s)
					}
				}
			}
			if len(parts) > 0 {
				return strings.Join(parts, " ")
			}
		}
	}
	return ""
}

func extractCommandLine(p *preToolPayload) (cmdLine string, isAntigravity bool) {
	isAntigravity = p.HookEventName != "" || p.ToolCall != nil
	if p.ToolCall != nil {
		cmdLine = extractCommandFromMap(p.ToolCall.Args)
	}
	if cmdLine == "" && p.ToolInput != nil {
		cmdLine = extractCommandFromMap(p.ToolInput)
	}
	if cmdLine == "" && p.Arguments != nil {
		switch a := p.Arguments.(type) {
		case map[string]any:
			cmdLine = extractCommandFromMap(a)
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(a), &m) == nil {
				cmdLine = extractCommandFromMap(m)
			}
		}
	}
	return cmdLine, isAntigravity
}

// RunPreTool handles PreToolUse hook payloads from Antigravity, Codex, and Claude Code.
func RunPreTool(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	raw, err := io.ReadAll(io.LimitReader(stdin, 2*1024*1024))
	if err != nil {
		return 0
	}
	var payload preToolPayload
	if len(bytes.TrimSpace(raw)) > 0 {
		_ = json.Unmarshal(raw, &payload)
	}

	cmdLine, isAntigravity := extractCommandLine(&payload)
	reply := func(allow bool, reason string) int {
		if isAntigravity {
			resp := map[string]string{"decision": "allow"}
			if !allow {
				resp["decision"] = "deny"
				resp["reason"] = reason
			}
			b, _ := json.Marshal(resp)
			_, _ = stdout.Write(append(b, '\n'))
			return 0
		}
		if !allow {
			fmt.Fprintln(stderr, reason)
			return 2
		}
		return 0
	}

	isCommit, dashC := parseGitCommitTarget(cmdLine)
	if !isCommit || hasSkipHatch(cmdLine) {
		return reply(true, "")
	}

	wsDir := strings.TrimSpace(payload.Cwd)
	if wsDir == "" && len(payload.WorkspacePaths) > 0 {
		wsDir = strings.TrimSpace(payload.WorkspacePaths[0])
	}
	if wsDir == "" {
		wsDir, _ = os.Getwd()
	}
	if dashC != "" {
		if filepath.IsAbs(dashC) {
			wsDir = dashC
		} else if wsDir != "" {
			wsDir = filepath.Join(wsDir, dashC)
		} else {
			wsDir = dashC
		}
	}

	ok, reason := CheckWorkspacePass(sessionsDir, wsDir, time.Now().UTC())
	return reply(ok, reason)
}

// RunGitPreCommit implements a universal Git pre-commit hook check (exit 0 allow, exit 1 block).
func RunGitPreCommit(workspaceDir string, stdout, stderr io.Writer, sessionsDir string) int {
	if strings.TrimSpace(os.Getenv("CROSSVERIFY_SKIP_HOOK")) == "1" {
		return 0
	}
	if strings.TrimSpace(workspaceDir) == "" {
		workspaceDir, _ = os.Getwd()
	}
	ok, reason := CheckWorkspacePass(sessionsDir, workspaceDir, time.Now().UTC())
	if !ok {
		fmt.Fprintln(stderr, reason)
		return 1
	}
	return 0
}

func resolveGitRoot(dir string) string {
	if strings.TrimSpace(dir) == "" {
		return ""
	}
	cmd := exec.Command("git", "-C", dir, "rev-parse", "--show-toplevel")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return dir
	}
	top := strings.TrimSpace(string(out))
	if top == "" {
		return dir
	}
	return filepath.FromSlash(top)
}

func maxAgeDuration() time.Duration {
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return defaultMaxAgeMinutes * time.Minute
}

func sameWorkspace(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

// CheckWorkspacePass verifies that a recent CrossVerify PASS audit exists for workspaceDir
// and that no dirty/staged file in the repo was modified after that PASS completed.
func CheckWorkspacePass(sessionsDir, workspaceDir string, now time.Time) (bool, string) {
	repoRoot := resolveGitRoot(workspaceDir)
	normRepo, err := config.NormalizeWorkspacePath(repoRoot)
	if err != nil {
		return true, ""
	}

	entries, err := os.ReadDir(sessionsDir)
	if err != nil {
		return false, fmt.Sprintf("CrossVerify commit gate: no PASS audit found for %s. Run crossverify (verify_start) before git commit, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", normRepo)
	}

	maxAge := maxAgeDuration()
	var best *types.Session
	for _, ent := range entries {
		if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(sessionsDir, ent.Name()))
		if err != nil {
			continue
		}
		var sess types.Session
		if json.Unmarshal(raw, &sess) != nil {
			continue
		}
		if sess.Status != types.JobCompleted || sess.LatestVerdict != types.VerdictPass {
			continue
		}
		sessNorm, err := config.NormalizeWorkspacePath(sess.WorkspacePath)
		if err != nil || !sameWorkspace(sessNorm, normRepo) {
			continue
		}
		if now.Sub(sess.UpdatedAt) > maxAge {
			continue
		}
		if best == nil || sess.UpdatedAt.After(best.UpdatedAt) {
			cp := sess
			best = &cp
		}
	}

	if best == nil {
		return false, fmt.Sprintf("CrossVerify commit gate: no recent PASS audit (within %dm) found for %s. Run crossverify (verify_start) and obtain a PASS verdict before git commit, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", int(maxAge.Minutes()), normRepo)
	}

	// Ensure no dirty/staged workspace file was modified after the latest PASS audit finished.
	stale := findFilesModifiedAfter(repoRoot, best.UpdatedAt.Add(2*time.Second))
	if len(stale) > 0 {
		return false, fmt.Sprintf("CrossVerify commit gate: files were modified after the last PASS audit (%s): %s. Re-run crossverify (verify_reverify or verify_start) before committing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.",
			best.AuditID, strings.Join(stale, ", "))
	}

	return true, ""
}

func findFilesModifiedAfter(repoRoot string, cutoff time.Time) []string {
	cmd := exec.Command("git", "-c", "core.quotepath=false", "-C", repoRoot, "status", "--porcelain=v1")
	cmd.Env = append(os.Environ(), "LC_ALL=C", "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.Output()
	if err != nil {
		return nil
	}
	var stale []string
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n") {
		if len(line) < 4 {
			continue
		}
		statusCode := line[:2]
		if strings.Contains(statusCode, "D") {
			continue
		}
		rel := strings.TrimSpace(line[3:])
		if idx := strings.Index(rel, " -> "); idx >= 0 {
			rel = rel[idx+4:]
		}
		rel = strings.Trim(rel, `"`)
		if rel == "" {
			continue
		}
		full := filepath.Join(repoRoot, filepath.FromSlash(rel))
		info, err := os.Stat(full)
		if err != nil || info.IsDir() {
			continue
		}
		if info.ModTime().After(cutoff) {
			stale = append(stale, rel)
			if len(stale) >= 5 {
				break
			}
		}
	}
	return stale
}
