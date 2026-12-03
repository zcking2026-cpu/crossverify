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

const maxPreToolBytes = 2 * 1024 * 1024

// PreToolFormat selects the trusted host wire protocol for PreToolUse hook replies
// BEFORE reading stdin (F-006).
type PreToolFormat string

const (
	PreToolFormatAuto        PreToolFormat = "auto"
	PreToolFormatAntigravity PreToolFormat = "antigravity"
	PreToolFormatClaude      PreToolFormat = "claude"
	PreToolFormatCodex       PreToolFormat = "codex"
)

// ParsePreToolFormat validates and normalizes a PreToolUse wire protocol format name.
func ParsePreToolFormat(raw string) (PreToolFormat, error) {
	trimmed := strings.TrimSpace(raw)
	switch strings.ToLower(trimmed) {
	case "", string(PreToolFormatAuto):
		return PreToolFormatAuto, nil
	case string(PreToolFormatAntigravity):
		return PreToolFormatAntigravity, nil
	case string(PreToolFormatClaude):
		return PreToolFormatClaude, nil
	case string(PreToolFormatCodex):
		return PreToolFormatCodex, nil
	default:
		return "", fmt.Errorf("invalid PreToolUse format %q (expected auto, antigravity, claude, or codex)", trimmed)
	}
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

var knownCaseFoldedJSONKeys = map[string]bool{
	"hookeventname":     true,
	"cwd":               true,
	"workspacepaths":    true,
	"toolcall":          true,
	"name":              true,
	"args":              true,
	"tool_name":         true,
	"tool_input":        true,
	"arguments":         true,
	"commandline":       true,
	"command":           true,
	"cmd":               true,
	"workdir":           true,
	"workingdirectory":  true,
	"working_directory": true,
}

func validateJSONValue(dec *json.Decoder, depth int) error {
	if depth > 1024 {
		return fmt.Errorf("JSON nesting depth exceeds limit")
	}
	tok, err := dec.Token()
	if err != nil {
		return err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return nil
	}
	switch delim {
	case '{':
		seen := make(map[string]bool)
		seenKnownFold := make(map[string]string)
		for dec.More() {
			ktok, kerr := dec.Token()
			if kerr != nil {
				return kerr
			}
			key, ok := ktok.(string)
			if !ok {
				return fmt.Errorf("expected string JSON object key, got %T", ktok)
			}
			if seen[key] {
				return fmt.Errorf("duplicate JSON object key %q", key)
			}
			seen[key] = true
			low := strings.ToLower(key)
			if knownCaseFoldedJSONKeys[low] {
				if prev, dup := seenKnownFold[low]; dup {
					return fmt.Errorf("conflicting case-variant JSON key %q (collides with %q)", key, prev)
				}
				seenKnownFold[low] = key
			}
			if verr := validateJSONValue(dec, depth+1); verr != nil {
				return verr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil {
			return endErr
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != '}' {
			return fmt.Errorf("expected closing '}', got %v", endTok)
		}
		return nil
	case '[':
		for dec.More() {
			if verr := validateJSONValue(dec, depth+1); verr != nil {
				return verr
			}
		}
		endTok, endErr := dec.Token()
		if endErr != nil {
			return endErr
		}
		if endDelim, ok := endTok.(json.Delim); !ok || endDelim != ']' {
			return fmt.Errorf("expected closing ']', got %v", endTok)
		}
		return nil
	default:
		return fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func validateNoDuplicateJSONKeys(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if err := validateJSONValue(dec, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON value after object")
		}
		return fmt.Errorf("unexpected trailing tokens after JSON object: %w", err)
	}
	return nil
}

func decodeStrictJSONObject(raw []byte, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return fmt.Errorf("empty JSON payload")
	}
	if trimmed[0] != '{' {
		return fmt.Errorf("top-level JSON value must be an object")
	}
	if err := validateNoDuplicateJSONKeys(trimmed); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return fmt.Errorf("unexpected trailing JSON value after object")
		}
		return fmt.Errorf("unexpected trailing tokens after JSON object: %w", err)
	}
	return nil
}

func quoteJoinPreToolArgs(args []string, dialect ShellDialect) string {
	switch dialect {
	case DialectPOSIX, DialectPowerShell, DialectCmd:
		return quoteJoinArgsForDialect(args, dialect)
	default:
		parts := make([]string, 0, len(args))
		for _, a := range args {
			switch {
			case a == "":
				parts = append(parts, `""`)
			case !strings.ContainsAny(a, " \t\n\r\"'`$&|;<>(){}*?~#\\^%!"):
				parts = append(parts, a)
			case !strings.ContainsAny(a, "\"\\$`^%!"):
				parts = append(parts, `"`+a+`"`)
			case !strings.ContainsRune(a, '\''):
				parts = append(parts, `'`+a+`'`)
			default:
				parts = append(parts, quoteJoinArgs([]string{a}))
			}
		}
		return strings.Join(parts, " ")
	}
}

func extractCommandFromMapStrict(m map[string]any) (cmd string, foundKey bool, errMsg string) {
	cmd, foundKey, _, errMsg = extractCommandFromMapStrictForDialect(m, DialectAuto, true)
	return cmd, foundKey, errMsg
}

func extractCommandFromMapStrictForDialect(m map[string]any, dialect ShellDialect, rejectEmpty bool) (cmd string, foundKey bool, foundEmpty bool, errMsg string) {
	if m == nil {
		return "", false, false, ""
	}
	for _, key := range []string{"CommandLine", "command", "cmd"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		foundKey = true
		if v == nil {
			return "", true, false, fmt.Sprintf("command field %q must not be null", key)
		}
		var candidate string
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) == "" {
				foundEmpty = true
				if rejectEmpty {
					return "", true, true, fmt.Sprintf("command field %q must not be empty", key)
				}
				continue
			}
			candidate = x
		case []any:
			if len(x) == 0 {
				return "", true, false, fmt.Sprintf("command field %q must not be an empty array", key)
			}
			elems := make([]string, 0, len(x))
			for idx, item := range x {
				s, okStr := item.(string)
				if !okStr {
					return "", true, false, fmt.Sprintf("command field %q element %d has unsupported type %T (expected string)", key, idx, item)
				}
				elems = append(elems, s)
			}
			if strings.TrimSpace(elems[0]) == "" {
				return "", true, false, fmt.Sprintf("command field %q array has empty executable", key)
			}
			candidate = quoteJoinPreToolArgs(elems, dialect)
		default:
			return "", true, false, fmt.Sprintf("command field %q has unsupported type %T (expected string or []string)", key, v)
		}
		if candidate != "" {
			if cmd != "" && strings.TrimSpace(cmd) != strings.TrimSpace(candidate) {
				return "", true, foundEmpty, fmt.Sprintf("conflicting command fields in hook payload (including %q)", key)
			}
			if cmd == "" {
				cmd = candidate
			}
		}
	}
	if foundEmpty && cmd != "" {
		return "", true, true, "conflicting empty and populated command fields in hook payload"
	}
	return cmd, foundKey, foundEmpty, ""
}

func hasAntigravityRawMarker(raw []byte) bool {
	return bytes.Contains(raw, []byte(`"hookEventName"`)) || bytes.Contains(raw, []byte(`"toolCall"`))
}

func isShellExecutionTool(toolName string) bool {
	switch exeBaseName(toolName) {
	case "run_command",
		"bash", "bash.exe",
		"sh", "sh.exe",
		"zsh", "zsh.exe",
		"dash", "dash.exe",
		"shell",
		"exec_command",
		"execute_command",
		"run_shell_command",
		"terminal",
		"powershell", "powershell.exe",
		"pwsh", "pwsh.exe",
		"cmd", "cmd.exe":
		return true
	default:
		return false
	}
}

func parsePreToolInput(stdin io.Reader, format PreToolFormat) (payload preToolPayload, cmdLine string, isAntigravity bool, denialCode DenialCode, denialReason string) {
	// Resolve trusted reply wire protocol BEFORE reading a single byte of stdin (F-006).
	switch format {
	case PreToolFormatAntigravity:
		isAntigravity = true
	case PreToolFormatClaude, PreToolFormatCodex:
		isAntigravity = false
	default:
		isAntigravity = false
	}

	if stdin == nil {
		return preToolPayload{}, "", isAntigravity, DenialPayloadUnreadable,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: failed reading hook payload from stdin (nil reader); failing closed.", DenialPayloadUnreadable)
	}

	raw, err := io.ReadAll(io.LimitReader(stdin, maxPreToolBytes+1))
	if err != nil {
		if format == PreToolFormatAuto {
			isAntigravity = hasAntigravityRawMarker(raw)
		}
		return preToolPayload{}, "", isAntigravity, DenialPayloadUnreadable,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: failed reading hook payload from stdin (%v); failing closed.", DenialPayloadUnreadable, err)
	}
	if len(raw) > maxPreToolBytes {
		if format == PreToolFormatAuto {
			isAntigravity = hasAntigravityRawMarker(raw)
		}
		return preToolPayload{}, "", isAntigravity, DenialPayloadTruncated,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: hook payload exceeds maximum size limit (2 MiB); failing closed.", DenialPayloadTruncated)
	}

	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: empty hook payload; failing closed.", DenialMalformedPayload)
	}

	if err := decodeStrictJSONObject(trimmed, &payload); err != nil {
		if format == PreToolFormatAuto {
			isAntigravity = hasAntigravityRawMarker(raw)
		}
		return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: invalid hook payload JSON (%v); failing closed.", DenialMalformedPayload, err)
	}

	if format == PreToolFormatAuto {
		isAntigravity = payload.HookEventName != "" || payload.ToolCall != nil
	}

	hasToolFields := payload.ToolCall != nil || strings.TrimSpace(payload.ToolName) != "" || payload.ToolInput != nil || payload.Arguments != nil
	if strings.TrimSpace(payload.HookEventName) == "" && !hasToolFields {
		return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: unrecognized hook payload (missing host/tool fields); failing closed.", DenialMalformedPayload)
	}
	if strings.EqualFold(strings.TrimSpace(payload.HookEventName), "PreToolUse") && !hasToolFields {
		return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: PreToolUse payload missing tool call fields; failing closed.", DenialMalformedPayload)
	}

	toolName := extractToolName(&payload)
	hostDialect := hostDialectFromToolName(toolName)
	rejectEmpty := isShellExecutionTool(toolName) || toolName == ""

	var foundCmdKey bool
	var foundEmptyKey bool
	mergeCmd := func(c string, found bool, empty bool, errMsg string) bool {
		if errMsg != "" {
			denialCode = DenialMalformedPayload
			denialReason = fmt.Sprintf("CrossVerify PreToolUse gate [%s]: %s; failing closed.", DenialMalformedPayload, errMsg)
			return false
		}
		if found {
			foundCmdKey = true
		}
		if empty {
			foundEmptyKey = true
		}
		if c != "" {
			if cmdLine != "" && strings.TrimSpace(cmdLine) != strings.TrimSpace(c) {
				denialCode = DenialMalformedPayload
				denialReason = fmt.Sprintf("CrossVerify PreToolUse gate [%s]: conflicting command fields across hook payload sections; failing closed.", DenialMalformedPayload)
				return false
			}
			if cmdLine == "" {
				cmdLine = c
			}
		}
		if foundEmptyKey && cmdLine != "" {
			denialCode = DenialMalformedPayload
			denialReason = fmt.Sprintf("CrossVerify PreToolUse gate [%s]: conflicting empty and populated command fields in hook payload; failing closed.", DenialMalformedPayload)
			return false
		}
		return true
	}

	if payload.ToolCall != nil {
		c, found, empty, errMsg := extractCommandFromMapStrictForDialect(payload.ToolCall.Args, hostDialect, rejectEmpty)
		if !mergeCmd(c, found, empty, errMsg) {
			return preToolPayload{}, "", isAntigravity, denialCode, denialReason
		}
	}
	if payload.ToolInput != nil {
		c, found, empty, errMsg := extractCommandFromMapStrictForDialect(payload.ToolInput, hostDialect, rejectEmpty)
		if !mergeCmd(c, found, empty, errMsg) {
			return preToolPayload{}, "", isAntigravity, denialCode, denialReason
		}
	}
	if payload.Arguments != nil {
		switch a := payload.Arguments.(type) {
		case map[string]any:
			c, found, empty, errMsg := extractCommandFromMapStrictForDialect(a, hostDialect, rejectEmpty)
			if !mergeCmd(c, found, empty, errMsg) {
				return preToolPayload{}, "", isAntigravity, denialCode, denialReason
			}
		case string:
			trimmedArgs := strings.TrimSpace(a)
			if trimmedArgs != "" {
				var argMap map[string]any
				if err := decodeStrictJSONObject([]byte(trimmedArgs), &argMap); err != nil {
					return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
						fmt.Sprintf("CrossVerify PreToolUse gate [%s]: invalid JSON in hook arguments field (%v); failing closed.", DenialMalformedPayload, err)
				}
				c, found, empty, errMsg := extractCommandFromMapStrictForDialect(argMap, hostDialect, rejectEmpty)
				if !mergeCmd(c, found, empty, errMsg) {
					return preToolPayload{}, "", isAntigravity, denialCode, denialReason
				}
			}
		default:
			return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
				fmt.Sprintf("CrossVerify PreToolUse gate [%s]: hook arguments field has unsupported type %T (expected object or JSON object string); failing closed.", DenialMalformedPayload, payload.Arguments)
		}
	}

	if isShellExecutionTool(toolName) && strings.TrimSpace(cmdLine) == "" {
		return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: shell tool payload missing executable command; failing closed.", DenialMalformedPayload)
	}
	if foundCmdKey && strings.TrimSpace(cmdLine) == "" && toolName == "" {
		return preToolPayload{}, "", isAntigravity, DenialMalformedPayload,
			fmt.Sprintf("CrossVerify PreToolUse gate [%s]: hook payload command field is empty; failing closed.", DenialMalformedPayload)
	}

	return payload, cmdLine, isAntigravity, DenialNone, ""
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
// Resolves optional CROSSVERIFY_PRETOOL_FORMAT (defaulting to PreToolFormatAuto when unset),
// failing closed if CROSSVERIFY_PRETOOL_FORMAT is set to an invalid value.
func RunPreTool(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	return RunPreToolWithOverrideAuth(stdin, stdout, stderr, sessionsDir, "")
}

// RunPreToolWithFormat handles PreToolUse hook payloads using an explicit launcher-configured
// PreToolFormat wire protocol.
func RunPreToolWithFormat(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string, format PreToolFormat) int {
	return RunPreToolWithOverrideAuthAndFormat(stdin, stdout, stderr, sessionsDir, "", format)
}

// RunPreToolWithOverrideAuth handles PreToolUse hook payloads using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
// Resolves optional CROSSVERIFY_PRETOOL_FORMAT (defaulting to PreToolFormatAuto when unset),
// failing closed if CROSSVERIFY_PRETOOL_FORMAT is set to an invalid value.
func RunPreToolWithOverrideAuth(stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
	format, err := ParsePreToolFormat(os.Getenv("CROSSVERIFY_PRETOOL_FORMAT"))
	if err != nil {
		if stderr != nil {
			fmt.Fprintf(stderr, "CrossVerify PreToolUse gate: %v; failing closed.\n", err)
		}
		return 2
	}
	return RunPreToolWithOverrideAuthAndFormat(stdin, stdout, stderr, sessionsDir, overrideAuthPath, format)
}

// RunPreToolWithOverrideAuthAndFormat handles PreToolUse hook payloads using an explicit
// overrideAuthPath and launcher-configured PreToolFormat wire protocol.
func RunPreToolWithOverrideAuthAndFormat(stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string, format PreToolFormat) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	normalizedFormat, err := ParsePreToolFormat(string(format))
	if err != nil {
		fmt.Fprintf(stderr, "CrossVerify PreToolUse gate: %v; failing closed.\n", err)
		return 2
	}

	payload, cmdLine, isAntigravity, denialCode, denialReason := parsePreToolInput(stdin, normalizedFormat)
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

	if denialCode != DenialNone {
		reason := strings.TrimSpace(denialReason)
		if reason == "" {
			reason = fmt.Sprintf("CrossVerify PreToolUse gate [%s]: invalid hook payload; failing closed.", denialCode)
		}
		return reply(false, reason)
	}

	if strings.TrimSpace(cmdLine) == "" {
		return reply(true, "")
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
			Action:              action,
			WorkDir:             tgt.workDir,
			GitCSteps:           tgt.gitCSteps,
			GitDir:              tgt.gitDir,
			WorkTree:            tgt.workTree,
			IndexFile:           tgt.indexFile,
			TargetRefs:          resolved.TargetRefs,
			TargetRefSpecs:      resolved.TargetRefSpecs,
			DeleteOnly:          resolved.DeleteOnly,
			PartialCommit:       tgt.partialPathspecs,
			OverrideToken:       tgt.overrideToken,
			ConfigOverrides:     tgt.configOverrides,
			ConfigEnvOverrides:  tgt.configEnvOverrides,
			ConfigEnvUnset:      tgt.configEnvUnset,
			ConfigEnvIgnoreProc: tgt.configEnvIgnoreProc,
			ConfigEnvErr:        tgt.configEnvErr,
			Now:                 now,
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
