package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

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

func extractCommandFromMapStrictForDialect(m map[string]any, dialect ShellDialect) (cmd string, foundKey bool, errMsg string) {
	if m == nil {
		return "", false, ""
	}
	for _, key := range []string{"CommandLine", "command", "cmd"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		foundKey = true
		if v == nil {
			return "", true, fmt.Sprintf("command field %q must not be null", key)
		}
		var candidate string
		switch x := v.(type) {
		case string:
			if strings.TrimSpace(x) == "" {
				return "", true, fmt.Sprintf("command field %q must not be empty", key)
			}
			candidate = x
		case []any:
			if len(x) == 0 {
				return "", true, fmt.Sprintf("command field %q must not be an empty array", key)
			}
			elems := make([]string, 0, len(x))
			for idx, item := range x {
				s, okStr := item.(string)
				if !okStr {
					return "", true, fmt.Sprintf("command field %q element %d has unsupported type %T (expected string)", key, idx, item)
				}
				elems = append(elems, s)
			}
			if strings.TrimSpace(elems[0]) == "" {
				return "", true, fmt.Sprintf("command field %q array has empty executable", key)
			}
			candidate = quoteJoinPreToolArgs(elems, dialect)
		default:
			return "", true, fmt.Sprintf("command field %q has unsupported type %T (expected string or []string)", key, v)
		}
		if candidate != "" {
			if cmd != "" && strings.TrimSpace(cmd) != strings.TrimSpace(candidate) {
				return "", true, fmt.Sprintf("conflicting command fields in hook payload (including %q)", key)
			}
			if cmd == "" {
				cmd = candidate
			}
		}
	}
	return cmd, foundKey, ""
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

	var foundCmdKey bool
	mergeCmd := func(c string, found bool, errMsg string) bool {
		if errMsg != "" {
			denialCode = DenialMalformedPayload
			denialReason = fmt.Sprintf("CrossVerify PreToolUse gate [%s]: %s; failing closed.", DenialMalformedPayload, errMsg)
			return false
		}
		if found {
			foundCmdKey = true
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
		return true
	}

	if payload.ToolCall != nil {
		c, found, errMsg := extractCommandFromMapStrictForDialect(payload.ToolCall.Args, hostDialect)
		if !mergeCmd(c, found, errMsg) {
			return preToolPayload{}, "", isAntigravity, denialCode, denialReason
		}
	}
	if payload.ToolInput != nil {
		c, found, errMsg := extractCommandFromMapStrictForDialect(payload.ToolInput, hostDialect)
		if !mergeCmd(c, found, errMsg) {
			return preToolPayload{}, "", isAntigravity, denialCode, denialReason
		}
	}
	if payload.Arguments != nil {
		switch a := payload.Arguments.(type) {
		case map[string]any:
			c, found, errMsg := extractCommandFromMapStrictForDialect(a, hostDialect)
			if !mergeCmd(c, found, errMsg) {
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
				c, found, errMsg := extractCommandFromMapStrictForDialect(argMap, hostDialect)
				if !mergeCmd(c, found, errMsg) {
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
	if foundCmdKey && strings.TrimSpace(cmdLine) == "" {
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
