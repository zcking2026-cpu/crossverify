package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/types"
)

func TestProviderAdaptersContractAllFiveProviders(t *testing.T) {
	t.Run("magpie_openai_and_anthropic_plus_gateway_bound", func(t *testing.T) {
		var sawPath atomic.Value
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawPath.Store(r.URL.Path)
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/models":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": []any{map[string]any{"id": "gpt-5"}, map[string]any{"id": "claude-opus"}},
				})
			case "/v1/chat/completions":
				if r.Header.Get("Authorization") != "Bearer mag-key" {
					t.Fatalf("missing magpie bearer header: %q", r.Header.Get("Authorization"))
				}
				body, _ := io.ReadAll(r.Body)
				var req map[string]any
				_ = json.Unmarshal(body, &req)
				if req["max_tokens"] == nil {
					t.Fatalf("expected explicit max_tokens on budgeted magpie openai_chat request")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "stop",
						"message":       map[string]any{"role": "assistant", "content": "oai ok"},
					}},
					"usage": map[string]any{
						"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120,
						"prompt_tokens_details":     map[string]any{"cached_tokens": 30},
						"completion_tokens_details": map[string]any{"reasoning_tokens": 5},
					},
				})
			case "/v1/messages":
				if r.Header.Get("x-api-key") != "mag-key" || r.Header.Get("anthropic-version") != "2023-06-01" {
					t.Fatalf("missing magpie anthropic headers: %v", r.Header)
				}
				body, _ := io.ReadAll(r.Body)
				var req map[string]any
				_ = json.Unmarshal(body, &req)
				if !strings.Contains(string(body), `"cache_control":{"type":"ephemeral"}`) {
					t.Fatalf("expected ephemeral cache_control on magpie anthropic_messages: %s", string(body))
				}
				if req["thinking"] == nil {
					t.Fatalf("expected thinking block when MaxReasoningTokens > 0")
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"stop_reason": "end_turn",
					"content":     []any{map[string]any{"type": "text", "text": "anth ok"}},
					"usage": map[string]any{
						"input_tokens": 80, "output_tokens": 15,
						"cache_read_input_tokens": 40, "cache_creation_input_tokens": 10,
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		pricing := &types.ModelPricing{InputPer1M: 2.0, OutputPer1M: 8.0}
		unbounded := NewMagpieProvider("magpie", config.ProviderConfig{
			Type:    config.ProviderTypeMagpie,
			BaseURL: srv.URL + "/v1",
			APIKey:  "mag-key",
		})
		if _, err := unbounded.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gpt-5"},
			Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
			BudgetEnforced: true,
			Pricing:        pricing,
		}); !errors.Is(err, ErrUnboundedGatewayBilling) {
			t.Fatalf("expected ErrUnboundedGatewayBilling when multiplier=0 and SupportsPreflightCount=false, got %v", err)
		}

		// SupportsPreflightCount=true MUST NOT bypass billing_overhead_multiplier >= 1.0 (F-007).
		preflightCapable := NewMagpieProvider("magpie_pf", config.ProviderConfig{
			Type:                   config.ProviderTypeMagpie,
			BaseURL:                srv.URL + "/v1",
			APIKey:                 "mag-key",
			SupportsPreflightCount: true,
		})
		if _, err := preflightCapable.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gpt-5"},
			Messages:       []CanonicalMessage{{Role: "user", Content: "hi"}},
			BudgetEnforced: true,
			Pricing:        pricing,
		}); !errors.Is(err, ErrUnboundedGatewayBilling) {
			t.Fatalf("expected ErrUnboundedGatewayBilling when multiplier=0 even with SupportsPreflightCount=true, got %v", err)
		}

		// Multiplier >= 1.0 works for both dialects.
		bounded := NewMagpieProvider("magpie", config.ProviderConfig{
			Type:                      config.ProviderTypeMagpie,
			BaseURL:                   srv.URL + "/v1",
			APIKey:                    "mag-key",
			BillingOverheadMultiplier: 1.2,
		})
		h := bounded.Health(context.Background())
		if !h.Reachable || len(h.AvailableModels) != 2 {
			t.Fatalf("magpie health failed: %+v", h)
		}

		respOAI, err := bounded.Chat(context.Background(), ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gpt-5", APIFormat: config.APIFormatOpenAIChat},
			Dialect:        config.APIFormatOpenAIChat,
			SystemPrompt:   "sys",
			Messages:       []CanonicalMessage{{Role: "user", Content: "check", CacheHint: true}},
			BudgetEnforced: true,
			Pricing:        pricing,
		})
		if err != nil || respOAI.AssistantText != "oai ok" || respOAI.Usage.CacheReadTokens != 30 || respOAI.Usage.ReasoningTokens != 5 {
			t.Fatalf("magpie openai_chat mismatch: resp=%+v err=%v", respOAI, err)
		}

		respAnth, err := bounded.Chat(context.Background(), ProviderChatRequest{
			Model:              types.ModelConfig{Model: "claude-opus", APIFormat: config.APIFormatAnthropicMessages},
			Dialect:            config.APIFormatAnthropicMessages,
			SystemPrompt:       "sys",
			Messages:           []CanonicalMessage{{Role: "user", Content: "check", CacheHint: true}},
			MaxReasoningTokens: 1024,
			BudgetEnforced:     true,
			Pricing:            pricing,
		})
		if err != nil || respAnth.AssistantText != "anth ok" || respAnth.Usage.CacheWriteTokens != 10 {
			t.Fatalf("magpie anthropic_messages mismatch: resp=%+v err=%v", respAnth, err)
		}
	})

	t.Run("openai_compat_chat_and_responses", func(t *testing.T) {
		var sawResponsesBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer sk-oai-test" {
				t.Fatalf("missing bearer token: %q", r.Header.Get("Authorization"))
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/models":
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "gpt-5.4"}}})
			case "/v1/chat/completions":
				body, _ := io.ReadAll(r.Body)
				var req map[string]any
				_ = json.Unmarshal(body, &req)
				if req["max_completion_tokens"] == nil {
					t.Fatalf("expected max_completion_tokens when reasoning_effort is set: %s", string(body))
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"finish_reason": "tool_calls",
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":       "tc_1",
								"type":     "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":"a.go"}`},
							}},
						},
					}},
					"usage": map[string]any{"prompt_tokens": 50, "completion_tokens": 12},
				})
			case "/v1/responses":
				sawResponsesBody, _ = io.ReadAll(r.Body)
				var req map[string]any
				_ = json.Unmarshal(sawResponsesBody, &req)
				if req["instructions"] != "sys inst" || req["max_output_tokens"] == nil {
					t.Fatalf("missing /responses instructions or max_output_tokens: %s", string(sawResponsesBody))
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"status":      "completed",
					"output_text": "fallback ignored when output has message",
					"output": []any{
						map[string]any{
							"type": "message",
							"role": "assistant",
							"content": []any{
								map[string]any{"type": "output_text", "text": "responses ok"},
							},
						},
						map[string]any{
							"type":      "function_call",
							"call_id":   "fc_99",
							"name":      "read_file",
							"arguments": `{"path":"b.go"}`,
						},
					},
					"usage": map[string]any{
						"input_tokens":  210,
						"output_tokens": 45,
						"total_tokens":  255,
						"input_tokens_details": map[string]any{
							"cached_tokens": 60,
						},
						"output_tokens_details": map[string]any{
							"reasoning_tokens": 18,
						},
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := NewOpenAICompatProvider("openai_direct", config.ProviderConfig{
			Type:            config.ProviderTypeOpenAICompat,
			BaseURL:         srv.URL + "/v1",
			APIKey:          "sk-oai-test",
			APIFormat:       config.APIFormatOpenAIResponses,
			RoutingIdentity: "org-123",
		})
		if p.RecipientIdentity(types.ModelConfig{Model: "gpt-5.4"}).RoutingIdentity != "org-123" {
			t.Fatalf("expected routing identity propagated")
		}
		h := p.Health(context.Background())
		if !h.Reachable || len(h.AvailableModels) != 1 || h.AvailableModels[0] != "gpt-5.4" {
			t.Fatalf("openai health failed: %+v", h)
		}

		chatResp, err := p.Chat(context.Background(), ProviderChatRequest{
			Model:           types.ModelConfig{Model: "gpt-5.4", ReasoningEffort: "high", APIFormat: config.APIFormatOpenAIChat},
			Dialect:         config.APIFormatOpenAIChat,
			Messages:        []CanonicalMessage{{Role: "user", Content: "go"}},
			Tools:           reviewerTools(false),
			MaxOutputTokens: 1024,
		})
		if err != nil || len(chatResp.ToolCalls) != 1 || chatResp.ToolCalls[0].ID != "tc_1" {
			t.Fatalf("openai_chat failed: resp=%+v err=%v", chatResp, err)
		}

		respResp, err := p.Chat(context.Background(), ProviderChatRequest{
			Model:        types.ModelConfig{Model: "gpt-5.4", ReasoningEffort: "medium", APIFormat: config.APIFormatOpenAIResponses},
			Dialect:      config.APIFormatOpenAIResponses,
			SystemPrompt: "sys inst",
			Messages: []CanonicalMessage{
				{Role: "user", Content: "hello"},
				{Role: "assistant", ToolCalls: []CanonicalToolCall{{ID: "c1", Name: "read_file", Arguments: `{"path":"a.go"}`}}},
				{Role: "tool", ToolCallID: "c1", ToolName: "read_file", Content: "1: pkg"},
			},
			Tools:           reviewerTools(false),
			MaxOutputTokens: 2048,
		})
		if err != nil {
			t.Fatalf("openai_responses failed: %v", err)
		}
		if respResp.AssistantText != "responses ok" || len(respResp.ToolCalls) != 1 || respResp.ToolCalls[0].ID != "fc_99" {
			t.Fatalf("unexpected responses output: %+v", respResp)
		}
		if respResp.Usage.PromptTokens != 210 || respResp.Usage.CompletionTokens != 45 ||
			respResp.Usage.CacheReadTokens != 60 || respResp.Usage.ReasoningTokens != 18 {
			t.Fatalf("unexpected responses usage: %+v", respResp.Usage)
		}
		if !strings.Contains(string(sawResponsesBody), `"type":"function_call"`) ||
			!strings.Contains(string(sawResponsesBody), `"type":"function_call_output"`) {
			t.Fatalf("expected function_call and function_call_output in /responses body: %s", string(sawResponsesBody))
		}
	})

	t.Run("native_anthropic", func(t *testing.T) {
		var sawReq []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("x-api-key") != "ant-key" || r.Header.Get("anthropic-version") != "2023-06-01" {
				t.Fatalf("bad anthropic headers: %v", r.Header)
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1/models":
				_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "claude-opus-4-6"}}})
			case "/v1/messages":
				sawReq, _ = io.ReadAll(r.Body)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"stop_reason": "tool_use",
					"content": []any{
						map[string]any{"type": "thinking", "thinking": "internal chain"},
						map[string]any{"type": "text", "text": "visible text"},
						map[string]any{"type": "tool_use", "id": "tu_native", "name": "read_file", "input": map[string]any{"path": "main.go"}},
					},
					"usage": map[string]any{
						"input_tokens": 90, "output_tokens": 40,
						"cache_read_input_tokens": 500, "cache_creation_input_tokens": 120,
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := NewAnthropicProvider("anthropic", config.ProviderConfig{
			Type:    config.ProviderTypeAnthropic,
			BaseURL: srv.URL,
			APIKey:  "ant-key",
		})
		h := p.Health(context.Background())
		if !h.Reachable || len(h.AvailableModels) != 1 || h.AvailableModels[0] != "claude-opus-4-6" {
			t.Fatalf("anthropic health failed: %+v", h)
		}
		resp, err := p.Chat(context.Background(), ProviderChatRequest{
			Model:        types.ModelConfig{Model: "claude-opus-4-6", ReasoningEffort: "high"},
			SystemPrompt: "anth sys",
			Messages: []CanonicalMessage{
				{Role: "user", Content: "start", CacheHint: true},
				{Role: "assistant", ToolCalls: []CanonicalToolCall{{ID: "t1", Name: "list_dir", Arguments: "{}"}}},
				{Role: "tool", ToolCallID: "t1", Content: "dir list"},
				{Role: "user", Content: "wrap up"},
			},
			Tools:           reviewerTools(false),
			MaxOutputTokens: 2048,
		})
		if err != nil {
			t.Fatalf("anthropic Chat failed: %v", err)
		}
		if resp.AssistantText != "visible text" || len(resp.ToolCalls) != 1 || resp.ToolCalls[0].ID != "tu_native" {
			t.Fatalf("unexpected anthropic response: %+v", resp)
		}
		if resp.Usage.CacheReadTokens != 500 || resp.Usage.CacheWriteTokens != 120 {
			t.Fatalf("unexpected anthropic usage: %+v", resp.Usage)
		}
		var reqMap map[string]any
		_ = json.Unmarshal(sawReq, &reqMap)
		if int(reqMap["max_tokens"].(float64)) <= 8192 {
			t.Fatalf("expected max_tokens > thinking.budget_tokens (8192), got %v", reqMap["max_tokens"])
		}
		if !strings.Contains(string(sawReq), `"cache_control":{"type":"ephemeral"}`) {
			t.Fatalf("expected cache_control on native anthropic request: %s", string(sawReq))
		}
	})

	t.Run("native_google_gemini", func(t *testing.T) {
		var sawPath, sawQuery string
		var sawBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("x-goog-api-key") != "gem-secret-header-key" {
				t.Fatalf("missing x-goog-api-key header: %q", r.Header.Get("x-goog-api-key"))
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1beta/models":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"models": []any{map[string]any{
						"name":                       "models/gemini-2.5-pro",
						"supportedGenerationMethods": []string{"generateContent"},
					}},
				})
			case "/v1beta/models/gemini-2.5-pro:generateContent":
				sawPath = r.URL.Path
				sawQuery = r.URL.RawQuery
				sawBody, _ = io.ReadAll(r.Body)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"candidates": []any{map[string]any{
						"finishReason": "STOP",
						"content": map[string]any{
							"role": "model",
							"parts": []any{
								map[string]any{"text": "hidden thought", "thought": true},
								map[string]any{"text": "gemini answer"},
								map[string]any{"functionCall": map[string]any{"name": "read_file", "args": map[string]any{"path": "x.go"}}},
							},
						},
					}},
					"usageMetadata": map[string]any{
						"promptTokenCount":        150,
						"candidatesTokenCount":    35,
						"cachedContentTokenCount": 70,
						"thoughtsTokenCount":      25,
						"totalTokenCount":         210,
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-secret-header-key",
		})
		h := p.Health(context.Background())
		if !h.Reachable || len(h.AvailableModels) != 1 || h.AvailableModels[0] != "gemini-2.5-pro" {
			t.Fatalf("gemini health failed: %+v", h)
		}
		resp, err := p.Chat(context.Background(), ProviderChatRequest{
			Model:        types.ModelConfig{Model: "gemini-2.5-pro", ReasoningEffort: "medium"},
			SystemPrompt: "gem sys",
			Messages: []CanonicalMessage{
				{Role: "user", Content: "check"},
				{Role: "assistant", ToolCalls: []CanonicalToolCall{{ID: "gc_1", Name: "list_dir", Arguments: "{}"}}},
				{Role: "tool", ToolCallID: "gc_1", Content: "[]"},
			},
			Tools:           reviewerTools(false),
			MaxOutputTokens: 1500,
		})
		if err != nil {
			t.Fatalf("gemini Chat failed: %v", err)
		}
		if sawPath != "/v1beta/models/gemini-2.5-pro:generateContent" || sawQuery != "" {
			t.Fatalf("unexpected gemini path/query: path=%q query=%q", sawPath, sawQuery)
		}
		if resp.AssistantText != "gemini answer" || len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "read_file" {
			t.Fatalf("unexpected gemini response: %+v", resp)
		}
		if resp.Usage.PromptTokens != 150 || resp.Usage.CompletionTokens != 35 || resp.Usage.CacheReadTokens != 70 || resp.Usage.ReasoningTokens != 25 {
			t.Fatalf("unexpected gemini usage: %+v", resp.Usage)
		}
		bodyStr := string(sawBody)
		if !strings.Contains(bodyStr, `"systemInstruction"`) ||
			!strings.Contains(bodyStr, `"functionDeclarations"`) ||
			!strings.Contains(bodyStr, `"functionResponse"`) ||
			!strings.Contains(bodyStr, `"thinkingBudget":4096`) {
			t.Fatalf("gemini payload missing expected sections: %s", bodyStr)
		}
	})

	t.Run("local_ollama", func(t *testing.T) {
		var sawAuthHeader string
		var sawBody []byte
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sawAuthHeader = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/tags":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"models": []any{map[string]any{"name": "qwen2.5-coder:32b"}},
				})
			case "/api/chat":
				sawBody, _ = io.ReadAll(r.Body)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"done":              true,
					"done_reason":       "stop",
					"prompt_eval_count": 64,
					"eval_count":        16,
					"message": map[string]any{
						"role":    "assistant",
						"content": "ollama ok",
						"tool_calls": []any{map[string]any{
							"function": map[string]any{
								"name":      "read_file",
								"arguments": map[string]any{"path": "go.mod"},
							},
						}},
					},
				})
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := NewOllamaProvider("ollama", config.ProviderConfig{
			Type:    config.ProviderTypeOllama,
			BaseURL: srv.URL,
		})
		if p.IsExternal() {
			t.Fatalf("loopback ollama server must report IsExternal() == false")
		}
		remoteOllama := NewOllamaProvider("remote_ollama", config.ProviderConfig{
			Type:    config.ProviderTypeOllama,
			BaseURL: "https://gpu.internal.example:11434",
		})
		if !remoteOllama.IsExternal() {
			t.Fatalf("non-loopback ollama server must report IsExternal() == true")
		}

		h := p.Health(context.Background())
		if !h.Reachable || len(h.AvailableModels) != 1 || h.AvailableModels[0] != "qwen2.5-coder:32b" {
			t.Fatalf("ollama health failed: %+v", h)
		}
		resp, err := p.Chat(context.Background(), ProviderChatRequest{
			Model:           types.ModelConfig{Model: "qwen2.5-coder:32b"},
			SystemPrompt:    "local sys",
			Messages:        []CanonicalMessage{{Role: "user", Content: "check"}},
			Tools:           reviewerTools(false),
			MaxOutputTokens: 1024,
			BudgetEnforced:  true,
		})
		if err != nil {
			t.Fatalf("ollama Chat failed: %v", err)
		}
		if sawAuthHeader != "" {
			t.Fatalf("expected no Authorization header for zero-key ollama, got %q", sawAuthHeader)
		}
		if resp.AssistantText != "ollama ok" || len(resp.ToolCalls) != 1 || resp.ToolCalls[0].Name != "read_file" {
			t.Fatalf("unexpected ollama response: %+v", resp)
		}
		if resp.Usage.PromptTokens != 64 || resp.Usage.CompletionTokens != 16 || !resp.Usage.UsageComplete {
			t.Fatalf("unexpected ollama usage: %+v", resp.Usage)
		}
		if !strings.Contains(string(sawBody), `"num_predict":1024`) || !strings.Contains(string(sawBody), `"stream":false`) {
			t.Fatalf("ollama body missing num_predict or stream=false: %s", string(sawBody))
		}
	})
}

func TestProviderErrorRedactsSecretsAndCaps4KiBAndRegistryHealthAll(t *testing.T) {
	rawErrBody := `{"error":"bad key sk-live-secret999888777666555444333 and AIzaSyAbCdEfGhIjKlMnOpQrStUvWxYz12345","pad":"` + strings.Repeat("Z", 8192) + `"}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": "m1"}}})
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(rawErrBody))
	}))
	defer srv.Close()

	reg := NewRegistry()
	oai := NewOpenAICompatProvider("p_oai", config.ProviderConfig{
		Type:    config.ProviderTypeOpenAICompat,
		BaseURL: srv.URL + "/v1",
		APIKey:  "sk-live-secret999888777666555444333",
	})
	reg.RegisterProvider(oai)
	reg.RegisterProvider(NewOllamaProvider("p_oll", config.ProviderConfig{
		Type:    config.ProviderTypeOllama,
		BaseURL: "http://127.0.0.1:1",
	}))

	_, err := oai.Chat(context.Background(), ProviderChatRequest{
		Model:    types.ModelConfig{Model: "m1"},
		Messages: []CanonicalMessage{{Role: "user", Content: "hi"}},
	})
	var pe *ProviderError
	if !errors.As(err, &pe) {
		t.Fatalf("expected *ProviderError, got %T: %v", err, err)
	}
	if len(pe.BodySnippet) > 4096 {
		t.Fatalf("BodySnippet exceeded 4096 bytes: %d", len(pe.BodySnippet))
	}
	if strings.Contains(pe.BodySnippet, "sk-live-secret") || strings.Contains(pe.BodySnippet, "AIzaSyAbCdEf") ||
		strings.Contains(pe.Error(), "sk-live-secret") {
		t.Fatalf("raw secret leaked in ProviderError: %q", pe.Error())
	}

	statuses := reg.HealthAll(context.Background())
	if len(statuses) != 2 || statuses[0].Name != "p_oai" || !statuses[0].Reachable || statuses[1].Name != "p_oll" || statuses[1].Reachable {
		t.Fatalf("unexpected HealthAll statuses: %+v", statuses)
	}
}

func TestGeminiDiscoverModelsPaginationFilteringAndFailClosedBillingBounds(t *testing.T) {
	t.Run("multi_page_filtering_dedup_sort_and_fail_closed_billing", func(t *testing.T) {
		var listRequests atomic.Int32
		var chatHits atomic.Int32
		var mu sync.Mutex
		var sawTokens []string

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("x-goog-api-key") != "gem-key" {
				t.Errorf("missing x-goog-api-key header: %q", r.Header.Get("x-goog-api-key"))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/v1beta/models":
				listRequests.Add(1)
				if got := r.URL.Query().Get("pageSize"); got != "100" {
					t.Errorf("expected pageSize=100, got %q (raw=%q)", got, r.URL.RawQuery)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				tok := r.URL.Query().Get("pageToken")
				mu.Lock()
				sawTokens = append(sawTokens, tok)
				mu.Unlock()
				switch tok {
				case "":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"models": []any{
							map[string]any{
								"name":                       "models/gemini-2.5-pro",
								"supportedGenerationMethods": []string{"generateContent", "countTokens"},
							},
							map[string]any{
								"name":                       "models/text-embedding-004",
								"supportedGenerationMethods": []string{"embedContent"},
							},
							map[string]any{
								"name":                       "models/gemini-3-pro",
								"supportedGenerationMethods": []string{"generateContent"},
							},
							map[string]any{
								"name":                       "models/aqa",
								"supportedGenerationMethods": []string{"generateAnswer"},
							},
							map[string]any{
								"name":                       "models/",
								"supportedGenerationMethods": []string{"generateContent"},
							},
							map[string]any{
								"name":                       "models/gemini-2.5-flash",
								"supportedGenerationMethods": []string{"generateContent"},
							},
						},
						"nextPageToken": "tok2",
					})
				case "tok2":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"models": []any{
							map[string]any{
								"name":                       "models/gemini-2.5-pro",
								"supportedGenerationMethods": []string{"generateContent"},
							},
							map[string]any{
								"name":                       "models/embedding-001",
								"supportedGenerationMethods": []string{"embedContent", "batchEmbedContents"},
							},
							map[string]any{
								"name":                       "models/gemini-2.5-flash-lite",
								"supportedGenerationMethods": []string{"generateContent", "countTokens"},
							},
						},
						"nextPageToken": "",
					})
				default:
					t.Errorf("unexpected pageToken %q", tok)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			default:
				if strings.HasSuffix(r.URL.Path, ":generateContent") {
					chatHits.Add(1)
				}
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()

		p := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})

		models, err := p.DiscoverModels(context.Background())
		if err != nil {
			t.Fatalf("DiscoverModels failed: %v", err)
		}
		if listRequests.Load() != 2 {
			t.Fatalf("expected 2 paginated /v1beta/models requests, got %d", listRequests.Load())
		}
		mu.Lock()
		gotTokens := slices.Clone(sawTokens)
		mu.Unlock()
		wantTokens := []string{"", "tok2"}
		if !slices.Equal(gotTokens, wantTokens) {
			t.Fatalf("pageToken sequence = %v, want %v", gotTokens, wantTokens)
		}
		wantModels := []string{"gemini-2.5-flash", "gemini-2.5-flash-lite", "gemini-2.5-pro", "gemini-3-pro"}
		if !slices.Equal(models, wantModels) {
			t.Fatalf("DiscoverModels() = %v, want %v", models, wantModels)
		}

		// F-002 invariant: discovering an undocumented model supporting generateContent
		// MUST NOT bypass fail-closed BudgetEnforced billing bounds.
		pricing := &types.ModelPricing{InputPer1M: 1.25, OutputPer1M: 10.0}
		if _, err := p.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gemini-3-pro"},
			Messages:       []CanonicalMessage{{Role: "user", Content: "check"}},
			BudgetEnforced: true,
			Pricing:        pricing,
		}); !errors.Is(err, ErrUnboundedBillableRequest) {
			t.Fatalf("expected ErrUnboundedBillableRequest from EstimateMaxBillableUnits for discovered undocumented gemini-3-pro, got %v", err)
		}
		if _, err := p.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:              types.ModelConfig{Model: "gemini-3-pro"},
			Messages:           []CanonicalMessage{{Role: "user", Content: "check"}},
			MaxReasoningTokens: 1024,
			BudgetEnforced:     true,
			Pricing:            pricing,
		}); !errors.Is(err, ErrUnboundedBillableRequest) {
			t.Fatalf("expected ErrUnboundedBillableRequest with explicit MaxReasoningTokens for undocumented gemini-3-pro, got %v", err)
		}
		if _, err := p.Chat(context.Background(), ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gemini-3-pro"},
			Messages:       []CanonicalMessage{{Role: "user", Content: "check"}},
			BudgetEnforced: true,
			Pricing:        pricing,
		}); !errors.Is(err, ErrUnboundedBillableRequest) {
			t.Fatalf("expected ErrUnboundedBillableRequest from Chat for discovered undocumented gemini-3-pro, got %v", err)
		}
		if chatHits.Load() != 0 {
			t.Fatalf("expected zero :generateContent HTTP requests when BudgetEnforced fails closed, got %d", chatHits.Load())
		}

		// Sanity check: a documented allowlisted model from the same discovery remains bounded.
		bound, err := p.EstimateMaxBillableUnits(ProviderChatRequest{
			Model:          types.ModelConfig{Model: "gemini-2.5-pro"},
			Messages:       []CanonicalMessage{{Role: "user", Content: "check"}},
			BudgetEnforced: true,
			Pricing:        pricing,
		})
		if err != nil || bound.MaxCostUSD <= 0 {
			t.Fatalf("expected documented gemini-2.5-pro to remain bounded under BudgetEnforced, got bound=%+v err=%v", bound, err)
		}
	})

	t.Run("repeated_page_token_cycle_stops_cleanly", func(t *testing.T) {
		var reqCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1beta/models" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			n := reqCount.Add(1)
			if n > maxGeminiModelPages {
				t.Errorf("pagination exceeded maxGeminiModelPages=%d on token cycle", maxGeminiModelPages)
				w.WriteHeader(http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Query().Get("pageToken") {
			case "":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"models": []any{
						map[string]any{
							"name":                       "models/gemini-2.5-flash",
							"supportedGenerationMethods": []string{"generateContent"},
						},
					},
					"nextPageToken": "tok-a",
				})
			case "tok-a":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"models": []any{
						map[string]any{
							"name":                       "models/gemini-2.5-pro",
							"supportedGenerationMethods": []string{"generateContent"},
						},
					},
					"nextPageToken": "tok-b",
				})
			case "tok-b":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"models": []any{
						map[string]any{
							"name":                       "models/gemini-2.5-flash",
							"supportedGenerationMethods": []string{"generateContent"},
						},
					},
					"nextPageToken": "tok-a", // cycle back to previously seen token
				})
			default:
				t.Errorf("unexpected pageToken %q", r.URL.Query().Get("pageToken"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
		}))
		defer srv.Close()

		p := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})
		models, err := p.DiscoverModels(context.Background())
		if err != nil {
			t.Fatalf("DiscoverModels failed on token cycle: %v", err)
		}
		if reqCount.Load() != 3 {
			t.Fatalf("expected cycle detection to stop after 3 requests, got %d", reqCount.Load())
		}
		want := []string{"gemini-2.5-flash", "gemini-2.5-pro"}
		if !slices.Equal(models, want) {
			t.Fatalf("DiscoverModels() = %v, want %v", models, want)
		}
	})

	t.Run("max_pages_cap_bounds_unique_tokens", func(t *testing.T) {
		var reqCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1beta/models" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			n := reqCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"models": []any{
					map[string]any{
						"name":                       fmt.Sprintf("models/gemini-page-%02d", n),
						"supportedGenerationMethods": []string{"generateContent"},
					},
				},
				"nextPageToken": fmt.Sprintf("tok-%d", n),
			})
		}))
		defer srv.Close()

		p := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})
		models, err := p.DiscoverModels(context.Background())
		if err != nil {
			t.Fatalf("DiscoverModels failed under max page cap: %v", err)
		}
		if reqCount.Load() != maxGeminiModelPages {
			t.Fatalf("expected exactly %d requests at maxGeminiModelPages cap, got %d", maxGeminiModelPages, reqCount.Load())
		}
		if len(models) != maxGeminiModelPages {
			t.Fatalf("expected %d models collected across %d pages, got %d", maxGeminiModelPages, maxGeminiModelPages, len(models))
		}
	})

	t.Run("excludes_omitted_null_and_empty_supported_generation_methods", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1beta/models" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{
				"models": [
					{"name": "models/omitted-methods"},
					{"name": "models/null-methods", "supportedGenerationMethods": null},
					{"name": "models/empty-methods", "supportedGenerationMethods": []},
					{"name": "models/embed-only", "supportedGenerationMethods": ["embedContent"]},
					{"name": "models/gemini-2.5-pro", "supportedGenerationMethods": ["generateContent"]},
					{"name": "models/gemini-2.5-flash", "supportedGenerationMethods": ["countTokens", "generateContent"]}
				]
			}`)
		}))
		defer srv.Close()

		p := NewGeminiProvider("gemini", config.ProviderConfig{
			Type:    config.ProviderTypeGoogleGemini,
			BaseURL: srv.URL,
			APIKey:  "gem-key",
		})
		models, err := p.DiscoverModels(context.Background())
		if err != nil {
			t.Fatalf("DiscoverModels failed: %v", err)
		}
		want := []string{"gemini-2.5-flash", "gemini-2.5-pro"}
		if !slices.Equal(models, want) {
			t.Fatalf("DiscoverModels() = %v, want %v (must exclude omitted, null, empty, and non-generateContent methods)", models, want)
		}
	})
}
