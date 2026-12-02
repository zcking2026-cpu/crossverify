package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

// isStrictCommitGateMode reports whether every-commit gating (on all branches, including feature/WIP
// branches) is explicitly enabled via CROSSVERIFY_HOOK_MODE=strict or CROSSVERIFY_STRICT_COMMIT_GATE=1.
func isStrictCommitGateMode() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE")), "strict") {
		return true
	}
	return strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"
}

func isProtectedTrunkBranch(branch string) bool {
	b := strings.TrimSpace(branch)
	return strings.EqualFold(b, "main") || strings.EqualFold(b, "master")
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

func extractWorkDirFromMap(m map[string]any) string {
	if m == nil {
		return ""
	}
	for _, key := range []string{"workdir", "WorkingDirectory", "working_directory", "cwd", "Cwd"} {
		if v, ok := m[key]; ok {
			if s, okStr := v.(string); okStr && strings.TrimSpace(s) != "" {
				return strings.TrimSpace(s)
			}
		}
	}
	return ""
}

func extractWorkDir(p *preToolPayload) string {
	topDir := strings.TrimSpace(p.Cwd)
	if topDir == "" && len(p.WorkspacePaths) > 0 {
		topDir = strings.TrimSpace(p.WorkspacePaths[0])
	}
	if topDir == "" {
		topDir, _ = os.Getwd()
	}

	toolDir := ""
	if p.ToolCall != nil {
		toolDir = extractWorkDirFromMap(p.ToolCall.Args)
	}
	if toolDir == "" && p.ToolInput != nil {
		toolDir = extractWorkDirFromMap(p.ToolInput)
	}
	if toolDir == "" && p.Arguments != nil {
		switch a := p.Arguments.(type) {
		case map[string]any:
			toolDir = extractWorkDirFromMap(a)
		case string:
			var m map[string]any
			if json.Unmarshal([]byte(a), &m) == nil {
				toolDir = extractWorkDirFromMap(m)
			}
		}
	}
	if toolDir != "" {
		return resolveDirStep(topDir, toolDir)
	}
	return topDir
}

func extractToolName(p *preToolPayload) string {
	if p == nil {
		return ""
	}
	if p.ToolCall != nil && strings.TrimSpace(p.ToolCall.Name) != "" {
		return strings.TrimSpace(p.ToolCall.Name)
	}
	return strings.TrimSpace(p.ToolName)
}

func hostDialectFromToolName(toolName string) ShellDialect {
	switch exeBaseName(toolName) {
	case "bash", "sh", "zsh", "dash":
		return DialectPOSIX
	case "powershell", "powershell.exe", "pwsh", "pwsh.exe":
		return DialectPowerShell
	case "cmd", "cmd.exe":
		return DialectCmd
	default:
		return DialectAuto
	}
}

// RunPreTool handles PreToolUse hook payloads from Antigravity, Codex, and Claude Code.
func RunPreTool(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	return RunPreToolWithOverrideAuth(stdin, stdout, stderr, sessionsDir, "")
}

// RunPreToolWithOverrideAuth handles PreToolUse hook payloads using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
func RunPreToolWithOverrideAuth(stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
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

	baseDir := extractWorkDir(&payload)
	hostDialect := hostDialectFromToolName(extractToolName(&payload))
	parseRes := ParseCommandWithContext(cmdLine, ParseContext{
		BaseDir:     baseDir,
		HostDialect: hostDialect,
	})

	// Unconditionally block agents from self-approving or self-overriding via `crossverify approve` / `crossverify override`
	// (even through shell wrappers).
	if parseRes.ForbiddenCmd != "" {
		if strings.Contains(strings.ToLower(parseRes.ForbiddenCmd), "override") {
			return reply(false, "CrossVerify policy: 'crossverify override' is restricted to interactive human sign-off in a local terminal. Agents must not self-approve or self-override audits.")
		}
		return reply(false, "CrossVerify policy: 'crossverify approve' is restricted to interactive human sign-off in a local terminal. Agents must not self-approve audits.")
	}

	if parseRes.Status == ParseUnsupported {
		code := parseRes.UnsupportedCode
		if code == DenialNone {
			code = DenialUnsupportedSyntax
		}
		msg := strings.TrimSpace(parseRes.UnsupportedErr)
		if msg == "" {
			msg = "unsupported or ambiguous shell syntax; failing closed"
		}
		return reply(false, fmt.Sprintf("CrossVerify gate [%s]: %s", code, msg))
	}

	if parseRes.Status == ParseOKNonGated || len(parseRes.Targets) == 0 {
		return reply(true, "")
	}

	strictMode := isStrictCommitGateMode()
	now := time.Now().UTC()
	auth := NewAuthorizerWithOverrideAuth(sessionsDir, overrideAuthPath)

	for _, tgt := range parseRes.Targets {
		action := DeliveryAction(tgt.action)
		if action == DeliveryPush && tgt.mutatedBeforePush {
			return reply(false, "CrossVerify push gate: chained ref-changing Git commands cannot be verified before execution because they modify target commits mid-chain. Run git push in a separate command after the ref changes complete and are audited.")
		}
		if action == DeliveryCommit && tgt.configEnvErr != "" {
			return reply(false, tgt.configEnvErr)
		}
		resolved := ResolveGitTarget(GitTargetOptions{
			WorkDir:             tgt.workDir,
			GitCSteps:           tgt.gitCSteps,
			GitDir:              tgt.gitDir,
			WorkTree:            tgt.workTree,
			IndexFile:           tgt.indexFile,
			ConfigOverrides:     tgt.configOverrides,
			ConfigEnvOverrides:  tgt.configEnvOverrides,
			ConfigEnvUnset:      tgt.configEnvUnset,
			ConfigEnvIgnoreProc: tgt.configEnvIgnoreProc,
			ConfigEnvErr:        tgt.configEnvErr,
		}, action, tgt.pushSpec, tgt.targetRefs, tgt.branchHint, tgt.branchHintCreated, tgt.branchHintDetached)

		gated := false
		switch action {
		case DeliveryPush:
			gated = resolved.ResolutionErr != "" || !resolved.DeleteOnly
		case DeliveryCommit:
			gated = resolved.ResolutionErr != "" || strictMode || !resolved.BranchKnown || isProtectedTrunkBranch(resolved.Branch)
		case DeliveryMerge:
			gated = resolved.ResolutionErr != "" || !resolved.BranchKnown || isProtectedTrunkBranch(resolved.Branch)
		}
		if !gated {
			continue
		}
		if resolved.ResolutionErr != "" {
			return reply(false, resolved.ResolutionErr)
		}

		dec := auth.AuthorizeDelivery(DeliveryRequest{
			Action:         action,
			WorkDir:        tgt.workDir,
			GitCSteps:      tgt.gitCSteps,
			GitDir:         tgt.gitDir,
			WorkTree:       tgt.workTree,
			IndexFile:      tgt.indexFile,
			TargetRefs:     resolved.TargetRefs,
			TargetRefSpecs: resolved.TargetRefSpecs,
			DeleteOnly:     resolved.DeleteOnly,
			PartialCommit:  tgt.partialPathspecs,
			OverrideToken:  tgt.overrideToken,
			Now:            now,
		})
		if !dec.Allowed {
			return reply(false, dec.Reason)
		}
	}
	return reply(true, "")
}

// RunGitPreCommit implements a universal Git pre-commit hook check (exit 0 allow, exit 1 block).
// Preserves verbatim active GIT_INDEX_FILE, GIT_DIR, and GIT_WORK_TREE passed by Git.
func RunGitPreCommit(workspaceDir string, stdout, stderr io.Writer, sessionsDir string) int {
	return RunGitPreCommitWithOverrideAuth(workspaceDir, stdout, stderr, sessionsDir, "")
}

// RunGitPreCommitWithOverrideAuth enforces the commit gate using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
func RunGitPreCommitWithOverrideAuth(workspaceDir string, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
	_ = stdout
	if strings.TrimSpace(workspaceDir) == "" {
		wd, err := os.Getwd()
		if err != nil || strings.TrimSpace(wd) == "" {
			fmt.Fprintln(stderr, "CrossVerify commit gate: could not determine workspace directory; failing closed.")
			return 1
		}
		workspaceDir = wd
	}
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)

	resolved := ResolveGitTarget(GitTargetOptions{
		WorkDir:   workspaceDir,
		GitDir:    activeGitDir,
		WorkTree:  activeWorkTree,
		IndexFile: activeIndex,
	}, DeliveryCommit, pushTargetSpec{}, nil, "", false, false)

	if !isStrictCommitGateMode() && resolved.ResolutionErr == "" && resolved.BranchKnown && !isProtectedTrunkBranch(resolved.Branch) {
		return 0
	}
	if resolved.ResolutionErr != "" {
		fmt.Fprintln(stderr, resolved.ResolutionErr)
		return 1
	}

	dec := NewAuthorizerWithOverrideAuth(sessionsDir, overrideAuthPath).AuthorizeDelivery(DeliveryRequest{
		Action:        DeliveryCommit,
		WorkDir:       workspaceDir,
		GitDir:        activeGitDir,
		WorkTree:      activeWorkTree,
		IndexFile:     activeIndex,
		OverrideToken: strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
		Now:           time.Now().UTC(),
	})
	if !dec.Allowed {
		fmt.Fprintln(stderr, dec.Reason)
		return 1
	}
	return 0
}

func isValidHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isAllZeroOID(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

const maxPrePushBytes = 2 * 1024 * 1024

func isValidPrePushRemoteRef(ref string) bool {
	if ref == "(delete)" || !strings.HasPrefix(ref, "refs/") || len(ref) <= len("refs/") {
		return false
	}
	if strings.HasSuffix(ref, "/") || strings.HasSuffix(ref, ".") || strings.HasSuffix(ref, ".lock") {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") ||
		strings.Contains(ref, "/.") || strings.Contains(ref, ".lock/") {
		return false
	}
	for _, r := range ref {
		if r <= ' ' || r == 0x7f {
			return false
		}
		switch r {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	return true
}

func parseGitPrePushLines(lines []string) (specs []TargetRefSpec, deleteOnly bool, errMsg string) {
	sawDelete := false
	expectedOIDLen := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 4 {
			return nil, false, "CrossVerify push gate: malformed git pre-push stdin line (expected '<local_ref> <local_sha> <remote_ref> <remote_sha>'); failing closed."
		}
		localRef, localSHA, remoteRef, remoteSHA := fields[0], fields[1], fields[2], fields[3]
		if !isValidHexOID(localSHA) || !isValidHexOID(remoteSHA) || len(localSHA) != len(remoteSHA) {
			return nil, false, "CrossVerify push gate: invalid or mismatched object SHA in git pre-push stdin; failing closed."
		}
		if expectedOIDLen == 0 {
			expectedOIDLen = len(localSHA)
		} else if len(localSHA) != expectedOIDLen {
			return nil, false, "CrossVerify push gate: inconsistent object SHA width in git pre-push stdin; failing closed."
		}
		if !isValidPrePushRemoteRef(remoteRef) {
			return nil, false, fmt.Sprintf("CrossVerify push gate: invalid remote ref %q in git pre-push stdin; failing closed.", remoteRef)
		}
		localZero := isAllZeroOID(localSHA)
		if localRef == "(delete)" {
			if !localZero {
				return nil, false, "CrossVerify push gate: malformed delete entry with non-zero local SHA in git pre-push stdin; failing closed."
			}
			sawDelete = true
			continue
		}
		if localZero {
			return nil, false, fmt.Sprintf("CrossVerify push gate: zero local SHA with non-delete local ref %q in git pre-push stdin; failing closed.", localRef)
		}
		canonicalRef := ""
		if strings.HasPrefix(localRef, "refs/") {
			canonicalRef = localRef
		}
		specs = append(specs, TargetRefSpec{
			Ref:       canonicalRef,
			CommitSHA: localSHA,
		})
	}
	if len(specs) == 0 && sawDelete {
		return nil, true, ""
	}
	return specs, false, ""
}

// RunGitPrePush implements a universal Git pre-push hook check (exit 0 allow, exit 1 block).
// Reads `<local_ref> <local_sha> <remote_ref> <remote_sha>` lines from stdin and enforces the
// authoritative v2 Authorizer on every non-delete outgoing commit SHA.
func RunGitPrePush(workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	return RunGitPrePushWithOverrideAuth(workspaceDir, stdin, stdout, stderr, sessionsDir, "")
}

// RunGitPrePushWithOverrideAuth enforces the push gate using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
func RunGitPrePushWithOverrideAuth(workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
	_ = stdout
	var raw []byte
	if stdin != nil {
		var err error
		raw, err = io.ReadAll(io.LimitReader(stdin, maxPrePushBytes+1))
		if err != nil {
			fmt.Fprintf(stderr, "CrossVerify push gate: failed reading git pre-push stdin: %v\n", err)
			return 1
		}
		if len(raw) > maxPrePushBytes {
			fmt.Fprintln(stderr, "CrossVerify push gate: git pre-push stdin exceeds maximum size limit; failing closed.")
			return 1
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	specs, deleteOnly, parseErr := parseGitPrePushLines(lines)
	if parseErr != "" {
		fmt.Fprintln(stderr, parseErr)
		return 1
	}
	// Git passes empty stdin to pre-push when 0 refs need updating (already up-to-date).
	if len(specs) == 0 && !deleteOnly {
		return 0
	}

	if strings.TrimSpace(workspaceDir) == "" {
		wd, err := os.Getwd()
		if err != nil || strings.TrimSpace(wd) == "" {
			fmt.Fprintln(stderr, "CrossVerify push gate: could not determine workspace directory; failing closed.")
			return 1
		}
		workspaceDir = wd
	}
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)

	dec := NewAuthorizerWithOverrideAuth(sessionsDir, overrideAuthPath).AuthorizeDelivery(DeliveryRequest{
		Action:         DeliveryPush,
		WorkDir:        workspaceDir,
		GitDir:         activeGitDir,
		WorkTree:       activeWorkTree,
		IndexFile:      activeIndex,
		TargetRefSpecs: specs,
		DeleteOnly:     deleteOnly,
		OverrideToken:  strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
		Now:            time.Now().UTC(),
	})
	if !dec.Allowed {
		fmt.Fprintln(stderr, dec.Reason)
		return 1
	}
	return 0
}
