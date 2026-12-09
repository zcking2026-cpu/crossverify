package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// LifecycleEventType names canonical host lifecycle hook events supported by CrossVerify.
type LifecycleEventType = string

const (
	LifecycleEventUserPromptSubmit LifecycleEventType = "UserPromptSubmit"
	LifecycleEventPreInvocation    LifecycleEventType = "PreInvocation"
	LifecycleEventPostToolUse      LifecycleEventType = "PostToolUse"
	LifecycleEventStop             LifecycleEventType = "Stop"
	LifecycleEventUnknown          LifecycleEventType = "Unknown"
)

// LifecycleEvent is the host-normalized view of an incoming Antigravity, Claude Code,
// or Codex lifecycle hook payload.
type LifecycleEvent struct {
	Format             PreToolFormat `json:"format"`
	EventType          string        `json:"event_type"`
	RawEventName       string        `json:"raw_event_name,omitempty"`
	CWD                string        `json:"cwd,omitempty"`
	WorkspacePaths     []string      `json:"workspace_paths,omitempty"`
	SessionID          string        `json:"session_id,omitempty"`
	UserPrompt         string        `json:"user_prompt,omitempty"`
	InvocationNum      int           `json:"invocation_num"`
	HasInvocationNum   bool          `json:"has_invocation_num"`
	ContinuationActive bool          `json:"continuation_active,omitempty"`
	TerminationReason  string        `json:"termination_reason,omitempty"`
	ToolName           string        `json:"tool_name,omitempty"`
	EditedPaths        []string      `json:"edited_paths,omitempty"`
	ToolCommand        string        `json:"tool_command,omitempty"`
	ToolError          string        `json:"tool_error,omitempty"`
	IsFileMutationTool bool          `json:"is_file_mutation_tool,omitempty"`
}

// HostEventCapability describes how a single hook event is registered and wired for a host.
type HostEventCapability struct {
	EventName       string `json:"event_name"`
	HookSubcommand  string `json:"hook_subcommand"`
	Verified        bool   `json:"verified"`
	Experimental    bool   `json:"experimental,omitempty"`
	Layout          string `json:"layout"` // "grouped" | "flat"
	Matcher         string `json:"matcher,omitempty"`
	GroupKey        string `json:"group_key,omitempty"`
	SupportsContext bool   `json:"supports_context,omitempty"`
	WireContract    string `json:"wire_contract"`
}

// HostCapabilitySpec describes the verified hook configuration layout and event support matrix
// for a supported desktop coding host.
type HostCapabilitySpec struct {
	Host                  PreToolFormat         `json:"host"`
	DisplayName           string                `json:"display_name"`
	DefaultConfigPath     string                `json:"default_config_path"`
	ConfigRootLayout      string                `json:"config_root_layout"` // "named_groups" | "hooks_map"
	PreservedGroupKey     string                `json:"preserved_group_key,omitempty"`
	WorkflowGroupKey      string                `json:"workflow_group_key,omitempty"`
	VerifiedDefaultEvents []string              `json:"verified_default_events"`
	ExperimentalEvents    []string              `json:"experimental_events,omitempty"`
	Events                []HostEventCapability `json:"events"`
	WireOutputContract    string                `json:"wire_output_contract"`
	UnsupportedFallback   string                `json:"unsupported_fallback"`
	Notes                 string                `json:"notes,omitempty"`
}

// SupportedHostCapabilities returns the verified capability matrix for Antigravity,
// Claude Code, and Codex hook integrations.
func SupportedHostCapabilities() []HostCapabilitySpec {
	return []HostCapabilitySpec{
		{
			Host:              PreToolFormatAntigravity,
			DisplayName:       "Antigravity",
			DefaultConfigPath: "~/.gemini/config/plugins/crossverify/hooks.json",
			ConfigRootLayout:  "named_groups",
			PreservedGroupKey: "crossverify-commit-gate",
			WorkflowGroupKey:  "crossverify-workflow",
			VerifiedDefaultEvents: []string{
				"PreToolUse",
				LifecycleEventPreInvocation,
				LifecycleEventPostToolUse,
				LifecycleEventStop,
			},
			Events: []HostEventCapability{
				{
					EventName:       "PreToolUse",
					HookSubcommand:  "pre-tool",
					Verified:        true,
					Layout:          "grouped",
					Matcher:         "run_command",
					GroupKey:        "crossverify-commit-gate",
					SupportsContext: false,
					WireContract:    `exit 0 stdout JSON {"decision":"allow"|"deny","reason":"..."}`,
				},
				{
					EventName:       LifecycleEventPreInvocation,
					HookSubcommand:  "pre-invocation",
					Verified:        true,
					Layout:          "flat",
					GroupKey:        "crossverify-workflow",
					SupportsContext: true,
					WireContract:    `strict protojson exit 0: {"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]} or {}`,
				},
				{
					EventName:       LifecycleEventPostToolUse,
					HookSubcommand:  "post-tool",
					Verified:        true,
					Layout:          "grouped",
					Matcher:         "edit_file|write_file|run_command",
					GroupKey:        "crossverify-workflow",
					SupportsContext: false,
					WireContract:    `strict protojson exit 0: always {} (never overwriteResult or unknown keys)`,
				},
				{
					EventName:       LifecycleEventStop,
					HookSubcommand:  "stop",
					Verified:        true,
					Layout:          "flat",
					GroupKey:        "crossverify-workflow",
					SupportsContext: true,
					WireContract:    `strict protojson exit 0: {} or once-per-snapshot {"decision":"continue","reason":"..."} when !continuationActive`,
				},
			},
			WireOutputContract:  `strict protojson (exit 0): PostToolUse->{}; PreInvocation->injectSteps.systemMessage or {}; Stop->{} or {"decision":"continue","reason":"..."}`,
			UnsupportedFallback: "crossverify authorize + crossverify review",
			Notes:               "UserPromptSubmit does not exist in Antigravity; PreInvocation with invocationNum==0 and lastUserInput is used.",
		},
		{
			Host:              PreToolFormatClaude,
			DisplayName:       "Claude Code",
			DefaultConfigPath: "~/.claude/settings.json",
			ConfigRootLayout:  "hooks_map",
			VerifiedDefaultEvents: []string{
				"PreToolUse",
				LifecycleEventUserPromptSubmit,
				LifecycleEventPostToolUse,
				LifecycleEventStop,
			},
			Events: []HostEventCapability{
				{
					EventName:       "PreToolUse",
					HookSubcommand:  "pre-tool",
					Verified:        true,
					Layout:          "grouped",
					Matcher:         "Bash",
					SupportsContext: false,
					WireContract:    `exit 0 allow, exit 2 deny with stderr reason`,
				},
				{
					EventName:       LifecycleEventUserPromptSubmit,
					HookSubcommand:  "user-prompt",
					Verified:        true,
					Layout:          "grouped",
					SupportsContext: true,
					WireContract:    `exit 0 stdout JSON {"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"..."}} or empty`,
				},
				{
					EventName:       LifecycleEventPostToolUse,
					HookSubcommand:  "post-tool",
					Verified:        true,
					Layout:          "grouped",
					Matcher:         "Edit|Write|MultiEdit|NotebookEdit|Bash",
					SupportsContext: true,
					WireContract:    `exit 0 stdout JSON {"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"..."}} or empty`,
				},
				{
					EventName:       LifecycleEventStop,
					HookSubcommand:  "stop",
					Verified:        true,
					Layout:          "grouped",
					SupportsContext: true,
					WireContract:    `exit 0 stdout JSON {"hookSpecificOutput":{"hookEventName":"Stop","additionalContext":"..."}} or empty`,
				},
			},
			WireOutputContract:  `PreToolUse exit 0/2; lifecycle events stdout JSON {"hookSpecificOutput":{"hookEventName":"...","additionalContext":"..."}} exit 0 (empty stdout when idle)`,
			UnsupportedFallback: "crossverify authorize + crossverify review",
		},
		{
			Host:              PreToolFormatCodex,
			DisplayName:       "Codex",
			DefaultConfigPath: "~/.codex/hooks.json",
			ConfigRootLayout:  "hooks_map",
			VerifiedDefaultEvents: []string{
				"PreToolUse",
			},
			ExperimentalEvents: []string{
				LifecycleEventUserPromptSubmit,
				LifecycleEventPostToolUse,
				LifecycleEventStop,
			},
			Events: []HostEventCapability{
				{
					EventName:       "PreToolUse",
					HookSubcommand:  "pre-tool",
					Verified:        true,
					Experimental:    false,
					Layout:          "grouped",
					Matcher:         "shell|exec_command",
					SupportsContext: false,
					WireContract:    `exit 0 allow, exit 2 deny with stderr reason`,
				},
				{
					EventName:       LifecycleEventUserPromptSubmit,
					HookSubcommand:  "user-prompt",
					Verified:        false,
					Experimental:    true,
					Layout:          "grouped",
					SupportsContext: true,
					WireContract:    `experimental opt-in only (--include-experimental); stdout JSON {"hookSpecificOutput":{"hookEventName":"UserPromptSubmit","additionalContext":"..."}} exit 0`,
				},
				{
					EventName:       LifecycleEventPostToolUse,
					HookSubcommand:  "post-tool",
					Verified:        false,
					Experimental:    true,
					Layout:          "grouped",
					Matcher:         "shell|exec_command|apply_patch",
					SupportsContext: true,
					WireContract:    `experimental opt-in only (--include-experimental); stdout JSON {"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"..."}} exit 0`,
				},
				{
					EventName:       LifecycleEventStop,
					HookSubcommand:  "stop",
					Verified:        false,
					Experimental:    true,
					Layout:          "grouped",
					SupportsContext: true,
					WireContract:    `experimental opt-in only (--include-experimental); stdout JSON {"hookSpecificOutput":{"hookEventName":"Stop","additionalContext":"..."}} exit 0`,
				},
			},
			WireOutputContract:  `PreToolUse exit 0/2; experimental lifecycle events emit hookSpecificOutput.additionalContext exit 0`,
			UnsupportedFallback: "crossverify authorize + crossverify review",
			Notes:               "Only PreToolUse is verified and installed by default; lifecycle events require --include-experimental.",
		},
	}
}

// LookupHostCapability returns the capability specification for a specific host format.
func LookupHostCapability(host PreToolFormat) (HostCapabilitySpec, bool) {
	norm, err := ParsePreToolFormat(string(host))
	if err != nil {
		return HostCapabilitySpec{}, false
	}
	for _, spec := range SupportedHostCapabilities() {
		if spec.Host == norm {
			return spec, true
		}
	}
	return HostCapabilitySpec{}, false
}

func normalizeLifecycleEventType(raw string) string {
	cleaned := strings.ToLower(strings.TrimSpace(raw))
	cleaned = strings.NewReplacer("_", "", "-", "", " ", "").Replace(cleaned)
	switch cleaned {
	case "userpromptsubmit", "userprompt":
		return LifecycleEventUserPromptSubmit
	case "preinvocation":
		return LifecycleEventPreInvocation
	case "posttooluse", "posttool":
		return LifecycleEventPostToolUse
	case "stop":
		return LifecycleEventStop
	default:
		return LifecycleEventUnknown
	}
}

func decodeLifecycleJSONObject(raw []byte) (map[string]any, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("empty lifecycle hook payload")
	}
	if trimmed[0] != '{' {
		return nil, fmt.Errorf("lifecycle hook payload top-level JSON value must be an object")
	}
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var obj map[string]any
	if err := dec.Decode(&obj); err != nil {
		return nil, fmt.Errorf("invalid lifecycle hook JSON: %w", err)
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("unexpected trailing JSON value after lifecycle hook object")
		}
		return nil, fmt.Errorf("unexpected trailing tokens after lifecycle hook object: %w", err)
	}
	if obj == nil {
		return nil, fmt.Errorf("lifecycle hook payload decoded to nil object")
	}
	return obj, nil
}

func firstNonEmptyStringField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if s, okStr := v.(string); okStr {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					return trimmed
				}
			}
		}
	}
	return ""
}

func firstStringSliceField(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		arr, okArr := v.([]any)
		if !okArr {
			continue
		}
		var out []string
		for _, item := range arr {
			if s, okStr := item.(string); okStr {
				if trimmed := strings.TrimSpace(s); trimmed != "" {
					out = append(out, trimmed)
				}
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	return nil
}

func parseOptionalIntField(m map[string]any, keys ...string) (val int, present bool, err error) {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case json.Number:
			s := strings.TrimSpace(x.String())
			if i, ierr := strconv.Atoi(s); ierr == nil {
				return i, true, nil
			}
			return -1, false, fmt.Errorf("field %q must be an integer, got %q", k, s)
		case float64:
			if x != float64(int(x)) {
				return -1, false, fmt.Errorf("field %q must be an integer, got %v", k, x)
			}
			return int(x), true, nil
		default:
			return -1, false, fmt.Errorf("field %q must be an integer, got %T", k, v)
		}
	}
	return -1, false, nil
}

func parseOptionalBoolField(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		v, ok := m[k]
		if !ok || v == nil {
			continue
		}
		if b, okBool := v.(bool); okBool {
			return b
		}
	}
	return false
}

func extractLifecycleToolArgs(raw map[string]any) (toolName string, argsMap map[string]any, err error) {
	if tcRaw, ok := raw["toolCall"]; ok && tcRaw != nil {
		tc, okMap := tcRaw.(map[string]any)
		if !okMap {
			return "", nil, fmt.Errorf("toolCall field must be a JSON object")
		}
		toolName = firstNonEmptyStringField(tc, "name")
		if aRaw, hasArgs := tc["args"]; hasArgs && aRaw != nil {
			if aMap, okArgs := aRaw.(map[string]any); okArgs {
				argsMap = aMap
			} else if aStr, okStr := aRaw.(string); okStr && strings.TrimSpace(aStr) != "" {
				parsed, perr := decodeLifecycleJSONObject([]byte(aStr))
				if perr != nil {
					return "", nil, fmt.Errorf("invalid toolCall.args JSON string: %w", perr)
				}
				argsMap = parsed
			}
		}
	}
	if toolName == "" {
		toolName = firstNonEmptyStringField(raw, "tool_name", "toolName")
	}
	if argsMap == nil {
		if tiRaw, ok := raw["tool_input"]; ok && tiRaw != nil {
			if tiMap, okMap := tiRaw.(map[string]any); okMap {
				argsMap = tiMap
			}
		}
	}
	if argsMap == nil {
		if argRaw, ok := raw["arguments"]; ok && argRaw != nil {
			switch a := argRaw.(type) {
			case map[string]any:
				argsMap = a
			case string:
				if strings.TrimSpace(a) != "" {
					parsed, perr := decodeLifecycleJSONObject([]byte(a))
					if perr != nil {
						return "", nil, fmt.Errorf("invalid arguments JSON string: %w", perr)
					}
					argsMap = parsed
				}
			}
		}
	}
	return toolName, argsMap, nil
}

func extractLifecycleToolCommand(args map[string]any) string {
	if len(args) == 0 {
		return ""
	}
	for _, key := range []string{"CommandLine", "command", "cmd", "command_line"} {
		v, ok := args[key]
		if !ok || v == nil {
			continue
		}
		switch x := v.(type) {
		case string:
			if trimmed := strings.TrimSpace(x); trimmed != "" {
				return trimmed
			}
		case []any:
			var parts []string
			for _, item := range x {
				if s, okStr := item.(string); okStr {
					parts = append(parts, s)
				}
			}
			if len(parts) > 0 && strings.TrimSpace(parts[0]) != "" {
				return strings.TrimSpace(quoteJoinPreToolArgs(parts, DialectAuto))
			}
		}
	}
	return ""
}

func extractPatchEditedPaths(patchText string) []string {
	var paths []string
	for _, line := range strings.Split(strings.ReplaceAll(patchText, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(line)
		for _, prefix := range []string{
			"*** Update File: ",
			"*** Add File: ",
			"*** Delete File: ",
			"*** Move to: ",
			"+++ b/",
		} {
			if strings.HasPrefix(trimmed, prefix) {
				p := strings.TrimSpace(strings.TrimPrefix(trimmed, prefix))
				if p != "" && p != "/dev/null" {
					paths = append(paths, p)
				}
				break
			}
		}
	}
	return paths
}

func extractLifecycleEditedPaths(args map[string]any) []string {
	if len(args) == 0 {
		return nil
	}
	seen := make(map[string]bool)
	var out []string
	addPath := func(raw string) {
		p := strings.TrimSpace(raw)
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		out = append(out, p)
	}

	singleKeys := []string{
		"Path", "path",
		"file_path", "filePath", "FilePath",
		"TargetFile", "target_file", "targetFile",
		"notebook_path", "notebookPath",
		"filename", "file",
	}
	for _, k := range singleKeys {
		if v, ok := args[k]; ok {
			if s, okStr := v.(string); okStr {
				addPath(s)
			}
		}
	}

	listKeys := []string{"files", "Files", "paths", "Paths", "file_paths", "target_files", "edits"}
	for _, k := range listKeys {
		v, ok := args[k]
		if !ok || v == nil {
			continue
		}
		arr, okArr := v.([]any)
		if !okArr {
			continue
		}
		for _, item := range arr {
			switch x := item.(type) {
			case string:
				addPath(x)
			case map[string]any:
				for _, sk := range singleKeys {
					if sv, has := x[sk]; has {
						if s, okStr := sv.(string); okStr {
							addPath(s)
						}
					}
				}
			}
		}
	}

	if len(out) == 0 {
		for _, k := range []string{"patch", "input", "diff"} {
			if v, ok := args[k]; ok {
				if s, okStr := v.(string); okStr && strings.TrimSpace(s) != "" {
					for _, p := range extractPatchEditedPaths(s) {
						addPath(p)
					}
				}
			}
		}
	}
	return out
}

func isDirectFileMutationToolName(toolName string) bool {
	switch strings.ToLower(strings.TrimSpace(toolName)) {
	case "edit_file",
		"write_file",
		"replace_file_content",
		"multi_replace_file_content",
		"write_to_file",
		"edit",
		"write",
		"multiedit",
		"multi_edit",
		"notebookedit",
		"notebook_edit",
		"apply_patch",
		"patch_file",
		"create_file",
		"delete_file",
		"rename_file",
		"move_file":
		return true
	default:
		return false
	}
}

func isObviouslyReadOnlyShellCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	// Any shell chaining, redirection, piping, subshell, or multiline script is conservatively treated as mutating.
	if strings.ContainsAny(trimmed, "><|&;\n\r`") || strings.Contains(trimmed, "$(") {
		return false
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	exe := exeBaseName(fields[0])
	switch exe {
	case "pwd", "ls", "dir", "cat", "head", "tail", "wc", "stat", "file",
		"which", "where", "whoami", "id", "uname", "date", "rg", "grep",
		"select-string", "get-content", "get-childitem", "get-location":
		return true
	case "git", "git.exe":
		if len(fields) < 2 {
			return true
		}
		sub := strings.ToLower(strings.TrimSpace(fields[1]))
		switch sub {
		case "status", "diff", "log", "show", "rev-parse", "ls-files", "describe", "shortlog", "blame":
			return true
		default:
			return false
		}
	default:
		return false
	}
}

func isLifecycleFileMutationTool(toolName, toolCommand string) bool {
	if isDirectFileMutationToolName(toolName) {
		return true
	}
	if isShellExecutionTool(toolName) {
		// Conservative true for shell tools unless the command is strictly read-only inspection,
		// so downstream local snapshot diffing decides definitively.
		return !isObviouslyReadOnlyShellCommand(toolCommand)
	}
	return false
}

func detectLifecycleFormat(raw map[string]any, rawEventName string) PreToolFormat {
	for _, key := range []string{
		"conversationId",
		"lastUserInput",
		"invocationNum",
		"toolCall",
		"continuationActive",
		"terminationReason",
	} {
		if _, ok := raw[key]; ok {
			return PreToolFormatAntigravity
		}
	}
	if normalizeLifecycleEventType(rawEventName) == LifecycleEventPreInvocation {
		return PreToolFormatAntigravity
	}
	if _, hasArgs := raw["arguments"]; hasArgs {
		if _, hasToolInput := raw["tool_input"]; !hasToolInput {
			return PreToolFormatCodex
		}
	}
	toolName := strings.ToLower(strings.TrimSpace(firstNonEmptyStringField(raw, "tool_name", "toolName")))
	if toolName == "exec_command" || toolName == "shell" {
		return PreToolFormatCodex
	}
	return PreToolFormatClaude
}

// DecodeLifecycleEvent reads and normalizes an Antigravity, Claude Code, or Codex
// lifecycle hook JSON payload from stdin (bounded to 2 MiB).
func DecodeLifecycleEvent(stdin io.Reader, formatHint PreToolFormat, expectedEvent string) (LifecycleEvent, error) {
	normFormat, err := ParsePreToolFormat(string(formatHint))
	if err != nil {
		return LifecycleEvent{}, err
	}
	if stdin == nil {
		return LifecycleEvent{}, fmt.Errorf("nil lifecycle hook stdin reader")
	}
	rawBytes, err := io.ReadAll(io.LimitReader(stdin, maxPreToolBytes+1))
	if err != nil {
		return LifecycleEvent{}, fmt.Errorf("read lifecycle hook stdin: %w", err)
	}
	if len(rawBytes) > maxPreToolBytes {
		return LifecycleEvent{}, fmt.Errorf("lifecycle hook payload exceeds maximum size limit (2 MiB)")
	}
	raw, err := decodeLifecycleJSONObject(rawBytes)
	if err != nil {
		return LifecycleEvent{}, err
	}

	rawEventName := firstNonEmptyStringField(raw, "hookEventName", "hook_event_name")
	resolvedFormat := normFormat
	if resolvedFormat == PreToolFormatAuto {
		resolvedFormat = detectLifecycleFormat(raw, rawEventName)
	}

	eventType := LifecycleEventUnknown
	rawNorm := normalizeLifecycleEventType(rawEventName)
	expectedNorm := normalizeLifecycleEventType(expectedEvent)
	if rawEventName != "" {
		if expectedNorm != LifecycleEventUnknown && rawNorm != expectedNorm {
			return LifecycleEvent{}, fmt.Errorf("lifecycle event mismatch: got %q (%s), expected %s", rawEventName, rawNorm, expectedNorm)
		}
		eventType = rawNorm
	} else if expectedNorm != LifecycleEventUnknown {
		eventType = expectedNorm
	}

	invNum, hasInvNum, err := parseOptionalIntField(raw, "invocationNum", "invocation_num")
	if err != nil {
		return LifecycleEvent{}, err
	}

	toolName, toolArgs, err := extractLifecycleToolArgs(raw)
	if err != nil {
		return LifecycleEvent{}, err
	}
	toolCommand := extractLifecycleToolCommand(toolArgs)
	editedPaths := extractLifecycleEditedPaths(toolArgs)

	wsPaths := firstStringSliceField(raw, "workspacePaths", "workspace_paths")
	cwd := firstNonEmptyStringField(raw, "cwd", "Cwd")
	if cwd == "" && len(toolArgs) > 0 {
		cwd = firstNonEmptyStringField(toolArgs, "workdir", "WorkingDirectory", "working_directory", "cwd", "Cwd")
	}
	if cwd == "" && len(wsPaths) > 0 {
		cwd = wsPaths[0]
	}

	ev := LifecycleEvent{
		Format:             resolvedFormat,
		EventType:          eventType,
		RawEventName:       rawEventName,
		CWD:                cwd,
		WorkspacePaths:     wsPaths,
		SessionID:          firstNonEmptyStringField(raw, "conversationId", "session_id", "sessionId"),
		UserPrompt:         firstNonEmptyStringField(raw, "lastUserInput", "prompt", "user_prompt", "userPrompt"),
		InvocationNum:      invNum,
		HasInvocationNum:   hasInvNum,
		ContinuationActive: parseOptionalBoolField(raw, "continuationActive", "stop_hook_active", "continuation_active"),
		TerminationReason:  firstNonEmptyStringField(raw, "terminationReason", "termination_reason"),
		ToolName:           toolName,
		EditedPaths:        editedPaths,
		ToolCommand:        toolCommand,
		ToolError:          firstNonEmptyStringField(raw, "error", "tool_error"),
		IsFileMutationTool: isLifecycleFileMutationTool(toolName, toolCommand),
	}
	return ev, nil
}

type antigravitySystemMessagePayload struct {
	SystemMessage string `json:"systemMessage"`
}

type antigravityInjectStep struct {
	SystemMessage *antigravitySystemMessagePayload `json:"systemMessage,omitempty"`
}

type antigravityPreInvocationResponse struct {
	InjectSteps []antigravityInjectStep `json:"injectSteps,omitempty"`
}

type antigravityStopResponse struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason,omitempty"`
}

type claudeCodexHookSpecificOutput struct {
	HookEventName     string `json:"hookEventName"`
	AdditionalContext string `json:"additionalContext"`
}

type claudeCodexLifecycleResponse struct {
	HookSpecificOutput claudeCodexHookSpecificOutput `json:"hookSpecificOutput"`
}

// FormatLifecycleAdvisoryOutput formats a strictly host-compliant stdout payload for
// lifecycle hooks (Antigravity strict protojson; Claude Code / Codex hookSpecificOutput JSON).
func FormatLifecycleAdvisoryOutput(format PreToolFormat, eventType string, advisoryText string, forceContinue bool) ([]byte, error) {
	normFormat, err := ParsePreToolFormat(string(format))
	if err != nil {
		return nil, err
	}
	normEvent := normalizeLifecycleEventType(eventType)
	if normFormat == PreToolFormatAuto {
		if normEvent == LifecycleEventPreInvocation {
			normFormat = PreToolFormatAntigravity
		} else {
			normFormat = PreToolFormatClaude
		}
	}

	trimmedAdvisory := strings.TrimSpace(advisoryText)

	if normFormat == PreToolFormatAntigravity {
		switch normEvent {
		case LifecycleEventPostToolUse:
			// Strict protojson: PostToolUse never overwrites tool output or emits unknown keys.
			return []byte("{}"), nil
		case LifecycleEventPreInvocation:
			if trimmedAdvisory == "" {
				return []byte("{}"), nil
			}
			return json.Marshal(antigravityPreInvocationResponse{
				InjectSteps: []antigravityInjectStep{
					{
						SystemMessage: &antigravitySystemMessagePayload{
							SystemMessage: trimmedAdvisory,
						},
					},
				},
			})
		case LifecycleEventStop:
			if forceContinue && trimmedAdvisory != "" {
				return json.Marshal(antigravityStopResponse{
					Decision: "continue",
					Reason:   trimmedAdvisory,
				})
			}
			return []byte("{}"), nil
		default:
			return []byte("{}"), nil
		}
	}

	// Claude Code / Codex wire contract: silent empty output when idle; hookSpecificOutput when non-empty.
	if trimmedAdvisory == "" {
		return nil, nil
	}
	wireEventName := normEvent
	if wireEventName == LifecycleEventUnknown {
		wireEventName = strings.TrimSpace(eventType)
	}
	if wireEventName == "" {
		return nil, fmt.Errorf("eventType is required for non-empty %s lifecycle advisory output", normFormat)
	}
	return json.Marshal(claudeCodexLifecycleResponse{
		HookSpecificOutput: claudeCodexHookSpecificOutput{
			HookEventName:     wireEventName,
			AdditionalContext: trimmedAdvisory,
		},
	})
}
