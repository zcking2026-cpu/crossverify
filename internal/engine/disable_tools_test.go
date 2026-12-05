package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestDisableToolsOmitsWireToolsAndBlocksHallucinatedCalls(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	markerPath := filepath.Join(ws, "tool_executed.marker")

	// Configure a real Sandbox WITH a trusted command that would create a marker file if executed.
	// Even with a populated sandbox, DisableTools=true MUST never expose or execute any tool.
	sb, err := sandbox.New(ws, map[string]types.VerifyCommand{
		"canary": {
			Cmd:            []string{"go", "env"},
			TimeoutSeconds: 10,
		},
	}, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	var (
		mu             sync.Mutex
		capturedBodies []map[string]any
		callNum        atomic.Int32
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err != nil {
			t.Errorf("unmarshal request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		mu.Lock()
		capturedBodies = append(capturedBodies, body)
		mu.Unlock()

		n := callNum.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Turn 1: provider hallucinates BOTH read_file and run_verify_command tool calls.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{{
					"finish_reason": "tool_calls",
					"message": map[string]any{
						"role":    "assistant",
						"content": "",
						"tool_calls": []map[string]any{
							{
								"id":   "call_fake_read",
								"type": "function",
								"function": map[string]any{
									"name":      "read_file",
									"arguments": `{"path":"app.go"}`,
								},
							},
							{
								"id":   "call_fake_cmd",
								"type": "function",
								"function": map[string]any{
									"name":      "run_verify_command",
									"arguments": `{"command_id":"canary"}`,
								},
							},
						},
					},
				}},
				"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
			})
			return
		}
		// Turn 2: responds with plain JSON after corrective tool-disabled user message.
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "stop",
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"ok":true,"note":"plain json"}`,
				},
			}},
			"usage": map[string]any{"prompt_tokens": 70, "completion_tokens": 15, "total_tokens": 85},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"testprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
		},
	}
	model := types.ModelConfig{
		Alias:     "toolfree-test",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "testprov",
		Model:     "gpt-test",
		APIFormat: config.APIFormatOpenAIChat,
	}
	cfg.Models = []types.ModelConfig{model}

	pb := prompts.NewBuilder("")
	eng := NewMultiProviderEngine(cfg, pb)
	eng.retryBackoffBase = 10 * time.Millisecond

	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:       "project:test",
		AttemptID:     "att_1",
		Round:         1,
		ReviewerAlias: "project-understand",
		Target:        model,
		Sandbox:       sb,
		SystemPrompt:  "Return strict JSON only.",
		UserPrompt:    "Analyze the project snapshot.",
		ColdStart:     true,
		DisableTools:  true,
		MaxTurns:      2,
		Validator: func(in TurnValidationInput) TurnValidationResult {
			var parsed map[string]any
			if err := json.Unmarshal([]byte(in.RawAssistantText), &parsed); err != nil {
				return TurnValidationResult{Accepted: false, RetryPrompt: "Emit valid JSON."}
			}
			return TurnValidationResult{Accepted: true}
		},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound with DisableTools failed: %v", err)
	}
	if out.TurnsUsed != 2 {
		t.Fatalf("TurnsUsed = %d, want 2", out.TurnsUsed)
	}
	if len(out.ToolCalls) != 0 {
		t.Fatalf("expected 0 executed ToolCalls under DisableTools, got %+v", out.ToolCalls)
	}
	if len(out.ExecutedCmds) != 0 {
		t.Fatalf("expected 0 ExecutedCmds under DisableTools, got %+v", out.ExecutedCmds)
	}
	if len(out.InspectedEvidence) != 0 {
		t.Fatalf("expected 0 InspectedEvidence under DisableTools, got %+v", out.InspectedEvidence)
	}
	if _, statErr := os.Stat(markerPath); !os.IsNotExist(statErr) {
		t.Fatalf("canary marker file should not exist")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(capturedBodies) != 2 {
		t.Fatalf("captured %d HTTP requests, want 2", len(capturedBodies))
	}
	finalWrapSnippet := pb.FinalTurnWrapUpPrompt()
	for i, body := range capturedBodies {
		if _, hasTools := body["tools"]; hasTools {
			t.Fatalf("turn %d wire payload unexpectedly contained tools field: %v", i+1, body["tools"])
		}
		rawWire, _ := json.Marshal(body)
		if finalWrapSnippet != "" && strings.Contains(string(rawWire), finalWrapSnippet) {
			t.Fatalf("turn %d wire payload unexpectedly injected FinalTurnWrapUpPrompt", i+1)
		}
	}

	// Verify turn 2 included the corrective tools-disabled user prompt and NO orphaned tool_calls.
	turn2Raw, _ := json.Marshal(capturedBodies[1])
	if !strings.Contains(strings.ToLower(string(turn2Raw)), "tools are disabled") {
		t.Fatalf("turn 2 payload missing corrective tools-disabled message: %s", string(turn2Raw))
	}
	if strings.Contains(string(turn2Raw), "call_fake_read") || strings.Contains(string(turn2Raw), "call_fake_cmd") {
		t.Fatalf("turn 2 payload leaked orphaned hallucinated tool_calls: %s", string(turn2Raw))
	}
}

func TestDisableToolsFailsClosedWhenFinalTurnAttemptsToolCall(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	sb, err := sandbox.New(ws, map[string]types.VerifyCommand{
		"canary": {Cmd: []string{"go", "env"}, TimeoutSeconds: 10},
	}, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		var body map[string]any
		if err := json.Unmarshal(raw, &body); err == nil {
			if _, hasTools := body["tools"]; hasTools {
				t.Errorf("wire payload unexpectedly had tools field")
			}
		}
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{{
				"finish_reason": "tool_calls",
				"message": map[string]any{
					"role":    "assistant",
					"content": "",
					"tool_calls": []map[string]any{{
						"id":   "call_persistent_tool",
						"type": "function",
						"function": map[string]any{
							"name":      "read_file",
							"arguments": `{"path":"app.go"}`,
						},
					}},
				},
			}},
			"usage": map[string]any{"prompt_tokens": 40, "completion_tokens": 10, "total_tokens": 50},
		})
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"testprov": {
			Type:                  config.ProviderTypeOpenAICompat,
			BaseURL:               srv.URL,
			APIKey:                "test-key",
			APIFormat:             config.APIFormatOpenAIChat,
			RequestTimeoutSeconds: 10,
		},
	}
	model := types.ModelConfig{
		Alias:     "toolfree-fail",
		Family:    "openai",
		Engine:    "multi-provider",
		Provider:  "testprov",
		Model:     "gpt-test",
		APIFormat: config.APIFormatOpenAIChat,
	}
	cfg.Models = []types.ModelConfig{model}

	eng := NewMultiProviderEngine(cfg, prompts.NewBuilder(""))
	eng.retryBackoffBase = 10 * time.Millisecond

	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:       "project:test-fail",
		AttemptID:     "att_2",
		Round:         1,
		ReviewerAlias: "project-impact",
		Target:        model,
		Sandbox:       sb,
		SystemPrompt:  "Return strict JSON only.",
		UserPrompt:    "Analyze impact.",
		ColdStart:     true,
		DisableTools:  true,
		MaxTurns:      2,
	}, nil)
	if err == nil {
		t.Fatalf("expected fail-closed error when final turn attempts tool call, got nil")
	}
	if !strings.Contains(err.Error(), "model attempted tool call while DisableTools is enabled") {
		t.Fatalf("unexpected error: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("HTTP calls = %d, want 2", calls.Load())
	}
	if len(out.ToolCalls) != 0 || len(out.ExecutedCmds) != 0 || len(out.InspectedEvidence) != 0 {
		t.Fatalf("expected zero tool executions, got tools=%d cmds=%d ev=%d", len(out.ToolCalls), len(out.ExecutedCmds), len(out.InspectedEvidence))
	}
}
