package hook

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestLifecycleProtocolDecodeAntigravity(t *testing.T) {
	t.Parallel()
	t.Run("pre_invocation_turn_start_auto_detect", func(t *testing.T) {
		payload := `{
			"conversationId": "conv-ag-123",
			"workspacePaths": ["/repo/main", "/repo/extra"],
			"cwd": "/repo/main",
			"lastUserInput": "Refactor the auth middleware and add tests",
			"hookEventName": "PreInvocation",
			"invocationNum": 0,
			"initialNumSteps": 1,
			"modelName": "auto"
		}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(payload), PreToolFormatAuto, LifecycleEventPreInvocation)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent: %v", err)
		}
		if ev.Format != PreToolFormatAntigravity {
			t.Fatalf("Format = %q, want %q", ev.Format, PreToolFormatAntigravity)
		}
		if ev.EventType != LifecycleEventPreInvocation || ev.RawEventName != "PreInvocation" {
			t.Fatalf("EventType/RawEventName = (%q, %q), want (%q, %q)", ev.EventType, ev.RawEventName, LifecycleEventPreInvocation, "PreInvocation")
		}
		if ev.SessionID != "conv-ag-123" {
			t.Fatalf("SessionID = %q, want conv-ag-123", ev.SessionID)
		}
		if ev.UserPrompt != "Refactor the auth middleware and add tests" {
			t.Fatalf("UserPrompt = %q", ev.UserPrompt)
		}
		if !ev.HasInvocationNum || ev.InvocationNum != 0 {
			t.Fatalf("InvocationNum/HasInvocationNum = (%d, %v), want (0, true)", ev.InvocationNum, ev.HasInvocationNum)
		}
		if ev.CWD != "/repo/main" || !slices.Equal(ev.WorkspacePaths, []string{"/repo/main", "/repo/extra"}) {
			t.Fatalf("CWD/WorkspacePaths = (%q, %v)", ev.CWD, ev.WorkspacePaths)
		}
		if ev.IsFileMutationTool {
			t.Fatalf("PreInvocation must not mark IsFileMutationTool=true")
		}
	})

	t.Run("pre_invocation_followup_call", func(t *testing.T) {
		payload := `{"conversationId":"conv-ag-123","hookEventName":"PreInvocation","invocationNum":4,"lastUserInput":"same"}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(payload), PreToolFormatAntigravity, LifecycleEventPreInvocation)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent: %v", err)
		}
		if !ev.HasInvocationNum || ev.InvocationNum != 4 {
			t.Fatalf("InvocationNum/HasInvocationNum = (%d, %v), want (4, true)", ev.InvocationNum, ev.HasInvocationNum)
		}
	})

	t.Run("post_tool_use_file_mutation_and_readonly", func(t *testing.T) {
		editPayload := `{
			"conversationId": "conv-ag-1",
			"workspacePaths": ["/repo"],
			"hookEventName": "PostToolUse",
			"toolCall": {
				"id": "toolu_1",
				"name": "edit_file",
				"args": {
					"Path": "/repo/internal/app.go",
					"Target": "old",
					"Replacement": "new"
				}
			},
			"error": ""
		}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(editPayload), PreToolFormatAuto, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(edit_file): %v", err)
		}
		if ev.Format != PreToolFormatAntigravity || ev.EventType != LifecycleEventPostToolUse {
			t.Fatalf("unexpected format/event: %+v", ev)
		}
		if ev.HasInvocationNum || ev.InvocationNum != -1 {
			t.Fatalf("absent invocationNum expected (-1, false), got (%d, %v)", ev.InvocationNum, ev.HasInvocationNum)
		}
		if ev.ToolName != "edit_file" || !ev.IsFileMutationTool {
			t.Fatalf("edit_file expected IsFileMutationTool=true, got %+v", ev)
		}
		if !slices.Equal(ev.EditedPaths, []string{"/repo/internal/app.go"}) {
			t.Fatalf("EditedPaths = %v, want [/repo/internal/app.go]", ev.EditedPaths)
		}
		if ev.CWD != "/repo" {
			t.Fatalf("CWD fallback from workspacePaths = %q, want /repo", ev.CWD)
		}

		readPayload := `{
			"conversationId": "conv-ag-1",
			"hookEventName": "PostToolUse",
			"toolCall": {"name": "read_file", "args": {"Path": "/repo/internal/app.go"}}
		}`
		evRead, err := DecodeLifecycleEvent(strings.NewReader(readPayload), PreToolFormatAntigravity, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(read_file): %v", err)
		}
		if evRead.IsFileMutationTool {
			t.Fatalf("read_file must have IsFileMutationTool=false")
		}

		shellMutPayload := `{
			"conversationId": "conv-ag-1",
			"hookEventName": "PostToolUse",
			"toolCall": {"name": "run_command", "args": {"CommandLine": "gofmt -w internal/app.go"}},
			"error": "exit status 1"
		}`
		evShellMut, err := DecodeLifecycleEvent(strings.NewReader(shellMutPayload), PreToolFormatAntigravity, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(run_command): %v", err)
		}
		if !evShellMut.IsFileMutationTool || evShellMut.ToolCommand != "gofmt -w internal/app.go" || evShellMut.ToolError != "exit status 1" {
			t.Fatalf("shell mutation mismatch: %+v", evShellMut)
		}

		shellROPayload := `{
			"conversationId": "conv-ag-1",
			"hookEventName": "PostToolUse",
			"toolCall": {"name": "run_command", "args": {"CommandLine": "git status"}}
		}`
		evShellRO, err := DecodeLifecycleEvent(strings.NewReader(shellROPayload), PreToolFormatAntigravity, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(run_command git status): %v", err)
		}
		if evShellRO.IsFileMutationTool {
			t.Fatalf("strictly read-only 'git status' expected IsFileMutationTool=false")
		}

		shellRedirPayload := `{
			"conversationId": "conv-ag-1",
			"hookEventName": "PostToolUse",
			"toolCall": {"name": "run_command", "args": {"CommandLine": "git status > out.txt"}}
		}`
		evShellRedir, err := DecodeLifecycleEvent(strings.NewReader(shellRedirPayload), PreToolFormatAntigravity, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(run_command redirect): %v", err)
		}
		if !evShellRedir.IsFileMutationTool {
			t.Fatalf("redirected shell command must conservatively set IsFileMutationTool=true")
		}
	})

	t.Run("stop_with_continuation_and_reason", func(t *testing.T) {
		payload := `{
			"conversationId": "conv-ag-9",
			"cwd": "/repo",
			"hookEventName": "Stop",
			"continuationActive": true,
			"terminationReason": "NO_TOOL_CALL",
			"error": ""
		}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(payload), PreToolFormatAuto, LifecycleEventStop)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(Stop): %v", err)
		}
		if ev.Format != PreToolFormatAntigravity || ev.EventType != LifecycleEventStop {
			t.Fatalf("unexpected format/event: %+v", ev)
		}
		if !ev.ContinuationActive || ev.TerminationReason != "NO_TOOL_CALL" {
			t.Fatalf("Stop fields mismatch: %+v", ev)
		}
		if ev.HasInvocationNum || ev.InvocationNum != -1 {
			t.Fatalf("Stop invocationNum expected (-1, false), got (%d, %v)", ev.InvocationNum, ev.HasInvocationNum)
		}
	})
}

func TestLifecycleProtocolDecodeClaudeAndCodex(t *testing.T) {
	t.Parallel()
	t.Run("claude_user_prompt_submit", func(t *testing.T) {
		payload := `{
			"hook_event_name": "UserPromptSubmit",
			"session_id": "sess-claude-1",
			"cwd": "/work/app",
			"workspace_paths": ["/work/app"],
			"prompt": "Fix the nil pointer bug in router.go"
		}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(payload), PreToolFormatAuto, LifecycleEventUserPromptSubmit)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(Claude UserPromptSubmit): %v", err)
		}
		if ev.Format != PreToolFormatClaude || ev.EventType != LifecycleEventUserPromptSubmit {
			t.Fatalf("Format/EventType = (%q, %q), want (claude, UserPromptSubmit)", ev.Format, ev.EventType)
		}
		if ev.SessionID != "sess-claude-1" || ev.UserPrompt != "Fix the nil pointer bug in router.go" || ev.CWD != "/work/app" {
			t.Fatalf("decoded Claude fields mismatch: %+v", ev)
		}
		if ev.HasInvocationNum || ev.InvocationNum != -1 {
			t.Fatalf("Claude invocationNum expected (-1, false), got (%d, %v)", ev.InvocationNum, ev.HasInvocationNum)
		}
	})

	t.Run("claude_post_tool_use_variants_and_edited_paths", func(t *testing.T) {
		for _, toolName := range []string{
			"edit_file", "write_file", "replace_file_content", "multi_replace_file_content",
			"write_to_file", "Edit", "Write", "MultiEdit", "NotebookEdit", "apply_patch", "patch_file",
		} {
			raw, _ := json.Marshal(map[string]any{
				"hook_event_name": "PostToolUse",
				"session_id":      "sess-claude-2",
				"cwd":             "/work/app",
				"tool_name":       toolName,
				"tool_input": map[string]any{
					"file_path":   "pkg/a.go",
					"TargetFile":  "pkg/b.go",
					"target_file": "pkg/a.go",
					"files":       []string{"pkg/c.go", "pkg/b.go"},
				},
			})
			ev, err := DecodeLifecycleEvent(bytes.NewReader(raw), PreToolFormatClaude, LifecycleEventPostToolUse)
			if err != nil {
				t.Fatalf("tool %s decode err: %v", toolName, err)
			}
			if !ev.IsFileMutationTool {
				t.Fatalf("tool %s expected IsFileMutationTool=true", toolName)
			}
			wantPaths := []string{"pkg/a.go", "pkg/b.go", "pkg/c.go"}
			if !slices.Equal(ev.EditedPaths, wantPaths) {
				t.Fatalf("tool %s EditedPaths = %v, want %v", toolName, ev.EditedPaths, wantPaths)
			}
		}
	})

	t.Run("codex_post_tool_json_string_arguments_and_apply_patch", func(t *testing.T) {
		execPayload := `{
			"hookEventName": "PostToolUse",
			"session_id": "sess-codex-1",
			"cwd": "/work/codex",
			"tool_name": "exec_command",
			"arguments": "{\"cmd\":[\"go\",\"test\",\"./...\"]}"
		}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(execPayload), PreToolFormatAuto, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(Codex exec_command): %v", err)
		}
		if ev.Format != PreToolFormatCodex {
			t.Fatalf("auto-detected Format = %q, want codex", ev.Format)
		}
		if !ev.IsFileMutationTool || ev.ToolCommand != "go test ./..." {
			t.Fatalf("Codex exec_command mismatch: %+v", ev)
		}

		patchPayload := `{
			"session_id": "sess-codex-2",
			"cwd": "/work/codex",
			"tool_name": "apply_patch",
			"arguments": {"input": "*** Begin Patch\n*** Update File: internal/foo.go\n*** Add File: internal/bar.go\n*** End Patch"}
		}`
		evPatch, err := DecodeLifecycleEvent(strings.NewReader(patchPayload), PreToolFormatCodex, LifecycleEventPostToolUse)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(Codex apply_patch): %v", err)
		}
		if evPatch.EventType != LifecycleEventPostToolUse || !evPatch.IsFileMutationTool {
			t.Fatalf("expected expectedEvent fallback + mutation tool, got %+v", evPatch)
		}
		if !slices.Equal(evPatch.EditedPaths, []string{"internal/foo.go", "internal/bar.go"}) {
			t.Fatalf("apply_patch EditedPaths = %v", evPatch.EditedPaths)
		}
	})

	t.Run("claude_stop_hook_active_maps_to_continuation_active", func(t *testing.T) {
		payload := `{"hook_event_name":"Stop","session_id":"s1","cwd":"/repo","stop_hook_active":true}`
		ev, err := DecodeLifecycleEvent(strings.NewReader(payload), PreToolFormatClaude, LifecycleEventStop)
		if err != nil {
			t.Fatalf("DecodeLifecycleEvent(Claude Stop): %v", err)
		}
		if !ev.ContinuationActive {
			t.Fatalf("expected stop_hook_active=true to set ContinuationActive=true")
		}
	})

	t.Run("validation_errors_and_size_limit", func(t *testing.T) {
		if _, err := DecodeLifecycleEvent(nil, PreToolFormatAuto, ""); err == nil {
			t.Fatal("expected error for nil stdin")
		}
		if _, err := DecodeLifecycleEvent(strings.NewReader("{}"), PreToolFormat("bogus"), ""); err == nil {
			t.Fatal("expected error for invalid formatHint")
		}
		if _, err := DecodeLifecycleEvent(strings.NewReader(""), PreToolFormatAuto, ""); err == nil {
			t.Fatal("expected error for empty payload")
		}
		if _, err := DecodeLifecycleEvent(strings.NewReader("[]"), PreToolFormatAuto, ""); err == nil {
			t.Fatal("expected error for non-object JSON payload")
		}
		if _, err := DecodeLifecycleEvent(strings.NewReader(`{"hook_event_name":"PostToolUse"}{}`), PreToolFormatAuto, ""); err == nil {
			t.Fatal("expected error for trailing JSON object")
		}
		if _, err := DecodeLifecycleEvent(strings.NewReader(`{"hook_event_name":"PostToolUse"}`), PreToolFormatClaude, LifecycleEventUserPromptSubmit); err == nil {
			t.Fatal("expected mismatch error when PostToolUse is sent to UserPromptSubmit")
		}
		if _, err := DecodeLifecycleEvent(strings.NewReader(`{"hookEventName":"PreInvocation","invocationNum":"zero"}`), PreToolFormatAntigravity, LifecycleEventPreInvocation); err == nil {
			t.Fatal("expected error for non-integer invocationNum")
		}
		oversized := append([]byte(`{"prompt":"`), bytes.Repeat([]byte("a"), maxPreToolBytes)...)
		oversized = append(oversized, []byte(`"}`)...)
		if _, err := DecodeLifecycleEvent(bytes.NewReader(oversized), PreToolFormatClaude, LifecycleEventUserPromptSubmit); err == nil {
			t.Fatal("expected size limit error for >2 MiB lifecycle payload")
		}
	})
}

func TestLifecycleProtocolFormatAdvisoryOutput(t *testing.T) {
	t.Parallel()
	t.Run("antigravity_strict_protojson_contract", func(t *testing.T) {
		// PostToolUse MUST ALWAYS return {} (never overwriteResult or unknown keys).
		for _, tc := range []struct {
			advisory      string
			forceContinue bool
		}{
			{"", false},
			{"Found 2 issues in app.go", false},
			{"Found 2 issues in app.go", true},
		} {
			out, err := FormatLifecycleAdvisoryOutput(PreToolFormatAntigravity, LifecycleEventPostToolUse, tc.advisory, tc.forceContinue)
			if err != nil {
				t.Fatalf("Antigravity PostToolUse err: %v", err)
			}
			if string(out) != "{}" {
				t.Fatalf("Antigravity PostToolUse output = %q, want {}", string(out))
			}
			if strings.Contains(string(out), "overwriteResult") || strings.Contains(string(out), "additionalContext") {
				t.Fatalf("Antigravity PostToolUse must never emit overwriteResult/additionalContext: %s", string(out))
			}
		}

		// PreInvocation: empty -> {}, non-empty -> exact injectSteps.systemMessage protojson.
		idleOut, err := FormatLifecycleAdvisoryOutput(PreToolFormatAntigravity, LifecycleEventPreInvocation, "   \n\t ", false)
		if err != nil || string(idleOut) != "{}" {
			t.Fatalf("Antigravity idle PreInvocation = (%q, %v), want ({}, nil)", string(idleOut), err)
		}
		preOut, err := FormatLifecycleAdvisoryOutput(PreToolFormatAntigravity, LifecycleEventPreInvocation, "Review found nil check bug", false)
		if err != nil {
			t.Fatalf("Antigravity PreInvocation err: %v", err)
		}
		var preObj map[string]any
		if err := json.Unmarshal(preOut, &preObj); err != nil {
			t.Fatalf("unmarshal PreInvocation output %q: %v", string(preOut), err)
		}
		if len(preObj) != 1 {
			t.Fatalf("Antigravity PreInvocation must only have injectSteps key, got %v", preObj)
		}
		wantPre := `{"injectSteps":[{"systemMessage":{"systemMessage":"Review found nil check bug"}}]}`
		if string(preOut) != wantPre {
			t.Fatalf("Antigravity PreInvocation = %s, want %s", string(preOut), wantPre)
		}

		// Stop: !forceContinue or empty -> {}; forceContinue && non-empty -> {"decision":"continue","reason":...}.
		stopNoForce, err := FormatLifecycleAdvisoryOutput(PreToolFormatAntigravity, LifecycleEventStop, "Advisory note", false)
		if err != nil || string(stopNoForce) != "{}" {
			t.Fatalf("Antigravity Stop(forceContinue=false) = (%q, %v), want ({}, nil)", string(stopNoForce), err)
		}
		stopEmpty, err := FormatLifecycleAdvisoryOutput(PreToolFormatAntigravity, LifecycleEventStop, "  ", true)
		if err != nil || string(stopEmpty) != "{}" {
			t.Fatalf("Antigravity Stop(empty) = (%q, %v), want ({}, nil)", string(stopEmpty), err)
		}
		stopContinue, err := FormatLifecycleAdvisoryOutput(PreToolFormatAntigravity, LifecycleEventStop, "1 confirmed issue remains", true)
		if err != nil {
			t.Fatalf("Antigravity Stop(continue) err: %v", err)
		}
		wantStop := `{"decision":"continue","reason":"1 confirmed issue remains"}`
		if string(stopContinue) != wantStop {
			t.Fatalf("Antigravity Stop(continue) = %s, want %s", string(stopContinue), wantStop)
		}
	})

	t.Run("claude_and_codex_contract", func(t *testing.T) {
		for _, host := range []PreToolFormat{PreToolFormatClaude, PreToolFormatCodex} {
			// Empty advisory returns nil slice (silent exit 0).
			emptyOut, err := FormatLifecycleAdvisoryOutput(host, LifecycleEventPostToolUse, "   ", false)
			if err != nil || emptyOut != nil {
				t.Fatalf("%s idle output = (%v, %v), want (nil, nil)", host, emptyOut, err)
			}

			for _, evName := range []string{LifecycleEventUserPromptSubmit, LifecycleEventPostToolUse, LifecycleEventStop} {
				out, err := FormatLifecycleAdvisoryOutput(host, evName, "Local multi-model review clean", false)
				if err != nil {
					t.Fatalf("%s %s err: %v", host, evName, err)
				}
				var parsed struct {
					HookSpecificOutput struct {
						HookEventName     string `json:"hookEventName"`
						AdditionalContext string `json:"additionalContext"`
					} `json:"hookSpecificOutput"`
				}
				if err := json.Unmarshal(out, &parsed); err != nil {
					t.Fatalf("unmarshal %s %s output %q: %v", host, evName, string(out), err)
				}
				if parsed.HookSpecificOutput.HookEventName != evName || parsed.HookSpecificOutput.AdditionalContext != "Local multi-model review clean" {
					t.Fatalf("%s %s parsed = %+v", host, evName, parsed)
				}
			}
		}
	})

	t.Run("invalid_format_rejected", func(t *testing.T) {
		if _, err := FormatLifecycleAdvisoryOutput(PreToolFormat("unknown"), LifecycleEventStop, "msg", false); err == nil {
			t.Fatal("expected error for invalid format")
		}
	})
}

func TestLifecycleProtocolSupportedHostCapabilities(t *testing.T) {
	t.Parallel()
	caps := SupportedHostCapabilities()
	if len(caps) != 3 {
		t.Fatalf("len(SupportedHostCapabilities) = %d, want 3", len(caps))
	}

	ag, ok := LookupHostCapability(PreToolFormatAntigravity)
	if !ok {
		t.Fatal("missing antigravity capability spec")
	}
	if ag.ConfigRootLayout != "named_groups" || ag.PreservedGroupKey != "crossverify-commit-gate" || ag.WorkflowGroupKey != "crossverify-workflow" {
		t.Fatalf("Antigravity layout metadata mismatch: %+v", ag)
	}
	wantAGDefault := []string{"PreToolUse", LifecycleEventPreInvocation, LifecycleEventPostToolUse, LifecycleEventStop}
	if !slices.Equal(ag.VerifiedDefaultEvents, wantAGDefault) || len(ag.ExperimentalEvents) != 0 {
		t.Fatalf("Antigravity events mismatch: default=%v exp=%v", ag.VerifiedDefaultEvents, ag.ExperimentalEvents)
	}
	agLayouts := map[string]string{}
	for _, ev := range ag.Events {
		agLayouts[ev.EventName] = ev.Layout
	}
	if agLayouts["PreToolUse"] != "grouped" || agLayouts[LifecycleEventPreInvocation] != "flat" || agLayouts[LifecycleEventPostToolUse] != "grouped" || agLayouts[LifecycleEventStop] != "flat" {
		t.Fatalf("Antigravity event layouts mismatch: %v", agLayouts)
	}

	cl, ok := LookupHostCapability(PreToolFormatClaude)
	if !ok {
		t.Fatal("missing claude capability spec")
	}
	if cl.DefaultConfigPath != "~/.claude/settings.json" || cl.ConfigRootLayout != "hooks_map" {
		t.Fatalf("Claude metadata mismatch: %+v", cl)
	}
	wantClaudeDefault := []string{"PreToolUse", LifecycleEventUserPromptSubmit, LifecycleEventPostToolUse, LifecycleEventStop}
	if !slices.Equal(cl.VerifiedDefaultEvents, wantClaudeDefault) || len(cl.ExperimentalEvents) != 0 {
		t.Fatalf("Claude events mismatch: default=%v exp=%v", cl.VerifiedDefaultEvents, cl.ExperimentalEvents)
	}

	cx, ok := LookupHostCapability(PreToolFormatCodex)
	if !ok {
		t.Fatal("missing codex capability spec")
	}
	if cx.DefaultConfigPath != "~/.codex/hooks.json" || cx.ConfigRootLayout != "hooks_map" {
		t.Fatalf("Codex metadata mismatch: %+v", cx)
	}
	if !slices.Equal(cx.VerifiedDefaultEvents, []string{"PreToolUse"}) {
		t.Fatalf("Codex VerifiedDefaultEvents = %v, want [PreToolUse]", cx.VerifiedDefaultEvents)
	}
	wantCodexExp := []string{LifecycleEventUserPromptSubmit, LifecycleEventPostToolUse, LifecycleEventStop}
	if !slices.Equal(cx.ExperimentalEvents, wantCodexExp) {
		t.Fatalf("Codex ExperimentalEvents = %v, want %v", cx.ExperimentalEvents, wantCodexExp)
	}

	if _, ok := LookupHostCapability(PreToolFormatAuto); ok {
		t.Fatal("LookupHostCapability(auto) should return false")
	}
	if _, ok := LookupHostCapability(PreToolFormat("bogus")); ok {
		t.Fatal("LookupHostCapability(bogus) should return false")
	}
}
