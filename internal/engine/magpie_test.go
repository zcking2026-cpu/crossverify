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
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func makeTempWorkspace(t *testing.T) *sandbox.Sandbox {
	t.Helper()
	ws := t.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "internal"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "internal", "auth.go"), []byte("package internal\nfunc Verify() bool { return true }\n"), 0o600); err != nil {
		t.Fatalf("write auth.go: %v", err)
	}
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}
	return sb
}

func TestMagpieOpenAIChatToolLoopAndEmptyArgsTolerance(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			t.Fatalf("unexpected path %s", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		var req map[string]any
		_ = json.Unmarshal(body, &req)
		if stream, ok := req["stream"].(bool); ok && stream {
			t.Fatalf("expected non-streaming request (stream=false)")
		}
		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Magpie quirk: empty string "" arguments for no-arg tool git_status
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{
							map[string]any{
								"id":   "call_1",
								"type": "function",
								"function": map[string]any{
									"name":      "git_status",
									"arguments": "",
								},
							},
							map[string]any{
								"id":   "call_2",
								"type": "function",
								"function": map[string]any{
									"name":      "read_file",
									"arguments": `{"path":"internal/auth.go"}`,
								},
							},
						},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": "Done.\n```json\n{\"verdict\":\"PASS\",\"summary\":\"Verified\",\"derived_invariants\":[{\"id\":\"INV-1\",\"description\":\"Verify returns bool\",\"source_ref\":\"internal/auth.go:2\"}],\"stage1_plan_checks\":[{\"requirement\":\"Verify auth\",\"status\":\"IMPLEMENTED\",\"evidence\":\"internal/auth.go:2\"}],\"stage2_code_and_tests\":{\"test_integrity_status\":\"SOLID\",\"commands_run\":[],\"requested_host_commands\":[]},\"stage3_security_invariants\":{},\"findings\":[]}\n```",
				},
			}},
		})
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_1",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "user",
		MaxTurns:           10,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	if out.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("verdict = %q, want PASS", out.Eval.Result.Verdict)
	}
	if len(out.ToolCalls) != 2 {
		t.Fatalf("expected 2 tool calls recorded, got %+v", out.ToolCalls)
	}
}

func TestMagpieMalformedToolJSONRetryAndRule1CorrectiveTurn(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Malformed JSON tool arguments
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "bad_1",
							"type":     "function",
							"function": map[string]any{"name": "read_file", "arguments": "{bad"},
						}},
					},
				}},
			})
		case 2:
			// Premature PASS closing F-001 as FIXED without reading internal/auth.go -> triggers Rule 1 retry!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"auth ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"fix auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"author says fixed","counterexample_or_impact":""}]}`,
					},
				}},
			})
		case 3:
			// Forced by Rule 1 rejection prompt to read internal/auth.go
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "read_ok",
							"type":     "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"internal/auth.go"}`},
						}},
					},
				}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"auth ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"fix auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"verified directly","counterexample_or_impact":""}]}`,
					},
				}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_r1",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "reverify",
		MaxTurns:           10,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:2"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	if out.Eval.Result.Verdict != types.VerdictPass || out.TurnsUsed != 4 {
		t.Fatalf("expected PASS after malformed retry + Rule1 corrective read (4 turns), got verdict=%q turns=%d", out.Eval.Result.Verdict, out.TurnsUsed)
	}
}

func TestMagpieWrapUpNudgeAtMaxTurnsMinus2(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32
	var sawWrapUp atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "Turn budget notice") {
			sawWrapUp.Store(true)
		}
		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n <= 2 {
			toolName := "read_file"
			toolArgs := `{"path":"internal/auth.go"}`
			if n == 2 {
				toolName = "list_dir"
				toolArgs = `{}`
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "c",
							"type":     "function",
							"function": map[string]any{"name": toolName, "arguments": toolArgs},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"verified","source_ref":"inline:scope"}],"stage1_plan_checks":[{"requirement":"check workspace","status":"IMPLEMENTED","evidence":"inline:scope"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_wrap",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "user",
		MaxTurns:           4,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	if !sawWrapUp.Load() {
		t.Fatalf("expected wrap-up nudge injected at MaxTurns-2")
	}
	if out.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("verdict = %q, want PASS", out.Eval.Result.Verdict)
	}
}

func TestMagpieAnthropicMessagesDialect(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/messages" {
			t.Fatalf("expected /v1/messages, got %s", r.URL.Path)
		}
		if r.Header.Get("x-api-key") != "magpie" || r.Header.Get("anthropic-version") == "" {
			t.Fatalf("missing anthropic headers")
		}
		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{
					map[string]any{
						"type":  "tool_use",
						"id":    "tu_1",
						"name":  "read_file",
						"input": map[string]any{"path": "internal/auth.go"},
					},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []any{
				map[string]any{
					"type": "text",
					"text": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"auth ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"verify auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			},
			"usage": map[string]any{"input_tokens": 120, "output_tokens": 30},
		})
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_anth",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "anthropic_messages"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "user",
		MaxTurns:           10,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("anthropic RunRound failed: %v", err)
	}
	if out.Eval.Result.Verdict != types.VerdictPass || out.Dialect != "anthropic_messages" {
		t.Fatalf("unexpected outcome: %+v", out)
	}
}

func TestMagpieFailoverAutoVsExplicitAndColdRestart(t *testing.T) {
	sb := makeTempWorkspace(t)
	var fallbackCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), "codex/gpt-5.4") {
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"rate limited"}`))
			return
		}
		fallbackCalled.Store(true)
		if strings.Contains(string(body), "STALE_PRIOR_MARKER") {
			t.Fatalf("expected cold restart on failover without prior dialect transcript")
		}
		w.Header().Set("Content-Type", "application/json")
		if !strings.Contains(string(body), `"role":"tool"`) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role": "assistant",
						"tool_calls": []any{map[string]any{
							"id":       "fb_r",
							"type":     "function",
							"function": map[string]any{"name": "read_file", "arguments": `{"path":"internal/auth.go"}`},
						}},
					},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{
				"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"verified","source_ref":"internal/auth.go:1"}],"stage1_plan_checks":[{"requirement":"verify","status":"IMPLEMENTED","evidence":"internal/auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				},
			}},
		})
	}))
	defer srv.Close()

	primary := types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"}
	fallback := types.ModelConfig{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"}
	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))

	// 1. Explicit pinned model (AllowFailover=false) -> errors without calling fallback.
	_, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_pin",
		AuditType:       types.AuditCodeDelivery,
		Target:          primary,
		FallbackTargets: []types.ModelConfig{fallback},
		AllowFailover:   false,
		Sandbox:         sb,
		SystemPrompt:    "sys",
		UserPrompt:      "user",
		MaxTurns:        5,
	}, nil)
	if err == nil || fallbackCalled.Load() {
		t.Fatalf("AllowFailover=false should fail without calling fallback; err=%v fallbackCalled=%v", err, fallbackCalled.Load())
	}

	// 2. Auto-routing (AllowFailover=true) -> fails over to fallback with cold restart (drops prior transcript).
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_auto",
		AuditType:          types.AuditCodeDelivery,
		Target:             primary,
		FallbackTargets:    []types.ModelConfig{fallback},
		AllowFailover:      true,
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "user",
		PriorTranscript:    []byte(`[{"role":"user","content":"STALE_PRIOR_MARKER"}]`),
		PriorDialect:       "openai_chat",
		MaxTurns:           5,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("AllowFailover=true failed: %v", err)
	}
	if out.UsedModel.Alias != "claude-opus" || out.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("unexpected failover outcome: %+v", out)
	}
}

func TestMagpieHealthProbeModelsEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/models" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []any{
				map[string]any{"id": "claude/claude-opus-4-6"},
				map[string]any{"id": "codex/gpt-5.4"},
			},
		})
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 10}, prompts.NewBuilder(""))
	h := eng.Health(context.Background())
	if !h.Reachable || len(h.AvailableModels) != 2 {
		t.Fatalf("unexpected health: %+v", h)
	}
}

func TestMagpieAnthropicWrapUpMergesConsecutiveUserMessages(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var payload struct {
			Messages []struct {
				Role string `json:"role"`
			} `json:"messages"`
		}
		if err := json.Unmarshal(body, &payload); err != nil {
			t.Fatalf("unmarshal anthropic req: %v", err)
		}
		for i := 1; i < len(payload.Messages); i++ {
			if payload.Messages[i].Role == payload.Messages[i-1].Role {
				t.Fatalf("consecutive %q messages sent to Anthropic API at turn %d: %s", payload.Messages[i].Role, turn.Load()+1, string(body))
			}
		}

		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n <= 2 {
			toolName := "read_file"
			toolInput := map[string]any{"path": "internal/auth.go"}
			if n == 2 {
				toolName = "list_dir"
				toolInput = map[string]any{}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{map[string]any{
					"type":  "tool_use",
					"id":    "tu_x",
					"name":  toolName,
					"input": toolInput,
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []any{map[string]any{
				"type": "text",
				"text": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"verified","source_ref":"inline:scope"}],"stage1_plan_checks":[{"requirement":"verify","status":"IMPLEMENTED","evidence":"inline:scope"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}},
		})
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_anth_wrap",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "anthropic_messages"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "user",
		MaxTurns:           4,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil || out.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("anthropic wrap-up failed: out=%+v err=%v", out, err)
	}
}

func TestMagpieOpenAIEmptyToolCallIDAndUnguardedCommandsRun(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			// Upstream emits empty tool_call id ""
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id":       "",
						"type":     "function",
						"function": map[string]any{"name": "list_dir", "arguments": `{}`},
					}},
				}}},
			})
			return
		}
		// Verify role="tool" message includes non-empty tool_call_id
		if !strings.Contains(string(body), `"tool_call_id":"call_`) {
			t.Fatalf("expected synthetic non-empty tool_call_id on wire, got:\n%s", string(body))
		}
		// Model hallucinates commands_run despite never calling run_verify_command
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[{"command_id":"fake","status":"executed","exit_code":0}],"requested_host_commands":[],"findings":[]},"stage3_security_invariants":{"findings":[]},"findings":[]}`,
			}}},
		})
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_id_cmd",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "user",
		MaxTurns:         5,
		SubstantiveRound: 1,
		MaxRounds:        3,
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	if len(out.Eval.Result.Stage2CodeAndTests.CommandsRun) != 0 {
		t.Fatalf("model-hallucinated commands_run should have been wiped, got %+v", out.Eval.Result.Stage2CodeAndTests.CommandsRun)
	}
}

func TestMagpieEndToEndDuplicateFindingsAndOptionAssessments(t *testing.T) {
	sb := makeTempWorkspace(t)

	runOneShot := func(t *testing.T, auditType types.AuditType, round int, prior []types.Finding, submittedOpts []string, payload string) (RoundOutcome, int32, error) {
		t.Helper()
		var reqCount atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			n := reqCount.Add(1)
			w.Header().Set("Content-Type", "application/json")
			if n == 1 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"choices": []any{map[string]any{
						"message": map[string]any{
							"role": "assistant",
							"tool_calls": []any{map[string]any{
								"id":       "r1",
								"type":     "function",
								"function": map[string]any{"name": "read_file", "arguments": `{"path":"internal/auth.go"}`},
							}},
						},
					}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{
					"message": map[string]any{
						"role":    "assistant",
						"content": payload,
					},
				}},
			})
		}))
		defer srv.Close()

		eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
		out, err := eng.RunRound(context.Background(), RoundRequest{
			AuditID:            "aud_dup_" + string(auditType),
			AuditType:          auditType,
			Target:             types.ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
			Sandbox:            sb,
			SystemPrompt:       "sys",
			UserPrompt:         "user",
			MaxTurns:           5,
			SubstantiveRound:   round,
			MaxRounds:          3,
			PriorFindings:      prior,
			SubmittedOptionIDs: submittedOpts,
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		}, nil)
		return out, reqCount.Load(), err
	}

	// 1. Exact duplicate Finding records collapse idempotently and allow PASS when resolved.
	t.Run("exact_duplicate_findings_pass", func(t *testing.T) {
		payload := `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"verified","counterexample_or_impact":""},{"id":"F-001","stage":2,"severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"verified","counterexample_or_impact":""}]}`
		prior := []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:2"}}
		out, reqs, err := runOneShot(t, types.AuditCodeDelivery, 2, prior, nil, payload)
		if err != nil {
			t.Fatalf("expected clean Gate evaluation without parse retry error, got err=%v", err)
		}
		if reqs != 2 {
			t.Fatalf("expected exactly 2 HTTP calls (0 parse retries), got %d", reqs)
		}
		if out.Eval.Result.Verdict != types.VerdictPass || len(out.Eval.Result.Findings) != 1 {
			t.Fatalf("expected collapsed PASS with 1 finding, got verdict=%q findings=%+v notes=%v", out.Eval.Result.Verdict, out.Eval.Result.Findings, out.Eval.GateNotes)
		}
	})

	// 2. Conflicting duplicate Finding.ID records reach Gate -> FAIL with deterministic GateNote & preserved ledger (no parse-retry error!).
	t.Run("conflicting_duplicate_findings_gate_fail", func(t *testing.T) {
		payload := `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":2,"severity":"HIGH","status":"OPEN","location":"internal/auth.go:2","evidence":"still broken","counterexample_or_impact":"bypass"},{"id":"F-001","stage":2,"severity":"LOW","status":"FIXED","location":"internal/auth.go:2","evidence":"fixed","counterexample_or_impact":""}]}`
		prior := []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:2"}}
		out, reqs, err := runOneShot(t, types.AuditCodeDelivery, 2, prior, nil, payload)
		if err != nil {
			t.Fatalf("conflicting duplicate Finding.ID must reach Gate rather than failing with parse error, got err=%v", err)
		}
		if reqs != 2 {
			t.Fatalf("expected 0 parse retries (2 HTTP calls), got %d", reqs)
		}
		if out.Eval.Result.Verdict != types.VerdictFail {
			t.Fatalf("expected Gate FAIL on conflicting duplicate Finding.ID, got %q", out.Eval.Result.Verdict)
		}
		if len(out.Eval.Result.Findings) != 1 || out.Eval.Result.Findings[0].Status != types.StatusOpen || out.Eval.Result.Findings[0].Severity != types.SeverityHigh {
			t.Fatalf("expected preserved OPEN/HIGH baseline finding, got %+v", out.Eval.Result.Findings)
		}
		if !strings.Contains(strings.Join(out.Eval.GateNotes, "\n"), "conflicting duplicate finding ID") {
			t.Fatalf("expected deterministic conflict GateNote, got %v", out.Eval.GateNotes)
		}
	})

	// 2b. Two identical top-level findings omitting stage (0) + matching legacy nested stage2.findings entry
	//     must apply stage inference consistently to BOTH copies -> collapses cleanly to 1 finding with Stage=2 and PASS!
	t.Run("exact_duplicate_omitted_stage_legacy_nested_pass", func(t *testing.T) {
		payload := `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[],"findings":[{"id":"F-001","severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"verified","counterexample_or_impact":""}]},"stage3_security_invariants":{},"findings":[{"id":"F-001","severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"verified","counterexample_or_impact":""},{"id":"F-001","severity":"HIGH","status":"FIXED","location":"internal/auth.go:2","evidence":"verified","counterexample_or_impact":""}]}`
		prior := []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:2"}}
		out, reqs, err := runOneShot(t, types.AuditCodeDelivery, 2, prior, nil, payload)
		if err != nil {
			t.Fatalf("expected clean Gate evaluation without parse retry error, got err=%v", err)
		}
		if reqs != 2 {
			t.Fatalf("expected 0 parse retries (2 HTTP calls), got %d", reqs)
		}
		if out.Eval.Result.Verdict != types.VerdictPass || len(out.Eval.Result.Findings) != 1 || out.Eval.Result.Findings[0].Stage != 2 || len(out.Eval.GateNotes) != 0 {
			t.Fatalf("expected collapsed PASS with 1 finding at Stage=2 and 0 notes, got verdict=%q findings=%+v notes=%v",
				out.Eval.Result.Verdict, out.Eval.Result.Findings, out.Eval.GateNotes)
		}
	})

	// 2c. Genuinely conflicting omitted-stage top-level findings + nested stage2.findings entry -> STILL caught as Gate conflict!
	t.Run("conflicting_omitted_stage_with_legacy_nested_gate_fail", func(t *testing.T) {
		payload := `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[{"requirement":"auth","status":"IMPLEMENTED","evidence":"internal/auth.go:2"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[],"findings":[{"id":"F-001","severity":"HIGH","status":"OPEN","location":"internal/auth.go:2","summary":"claim A","evidence":"still broken","counterexample_or_impact":"bypass"}]},"stage3_security_invariants":{},"findings":[{"id":"F-001","severity":"HIGH","status":"OPEN","location":"internal/auth.go:2","summary":"claim A","evidence":"still broken","counterexample_or_impact":"bypass"},{"id":"F-001","severity":"HIGH","status":"OPEN","location":"internal/auth.go:2","summary":"claim B","evidence":"still broken","counterexample_or_impact":"bypass"}]}`
		prior := []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:2"}}
		out, reqs, err := runOneShot(t, types.AuditCodeDelivery, 2, prior, nil, payload)
		if err != nil {
			t.Fatalf("conflicting omitted-stage Finding.ID must reach Gate rather than failing with parse error, got err=%v", err)
		}
		if reqs != 2 {
			t.Fatalf("expected 0 parse retries (2 HTTP calls), got %d", reqs)
		}
		if out.Eval.Result.Verdict != types.VerdictFail {
			t.Fatalf("expected Gate FAIL on conflicting omitted-stage top-level findings, got %q", out.Eval.Result.Verdict)
		}
		if !strings.Contains(strings.Join(out.Eval.GateNotes, "\n"), "conflicting duplicate finding ID") {
			t.Fatalf("expected deterministic conflict GateNote, got %v", out.Eval.GateNotes)
		}
	})

	// 3. Exact duplicate OptionAssessment records collapse cleanly -> PASS.
	t.Run("exact_duplicate_option_assessments_pass", func(t *testing.T) {
		payload := `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"A works","options":[{"option_id":"A","title":"Opt A","feasibility":"VIABLE","pros":["clean"],"cons":[],"dealbreakers":[],"codebase_evidence":["internal/auth.go:1"]},{"option_id":"A","title":"Opt A","feasibility":"VIABLE","pros":["clean"],"cons":[],"dealbreakers":[],"codebase_evidence":["internal/auth.go:1"]},{"option_id":"B","title":"Opt B","feasibility":"RISKY","pros":[],"cons":["slow"],"dealbreakers":[],"codebase_evidence":["internal/auth.go:2"]}]},"findings":[]}`
		out, reqs, err := runOneShot(t, types.AuditOptionSelection, 1, nil, []string{"A", "B"}, payload)
		if err != nil {
			t.Fatalf("expected clean OptionSelection PASS without parse error, got err=%v", err)
		}
		if reqs != 2 {
			t.Fatalf("expected 0 parse retries (2 HTTP calls), got %d", reqs)
		}
		if out.Eval.Result.Verdict != types.VerdictPass || len(out.Eval.Result.OptionEvaluation.Options) != 2 {
			t.Fatalf("expected collapsed PASS with 2 options, got verdict=%q opts=%+v notes=%v", out.Eval.Result.Verdict, out.Eval.Result.OptionEvaluation, out.Eval.GateNotes)
		}
	})

	// 4. Conflicting duplicate OptionAssessment.OptionID records reach Gate -> FAIL with deterministic GateNote (no parse-retry error!).
	t.Run("conflicting_duplicate_option_assessments_gate_fail", func(t *testing.T) {
		payload := `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:2"}],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"option_evaluation":{"recommended_option":"A","rationale":"A works","options":[{"option_id":"A","title":"Opt A","feasibility":"VIABLE","pros":["clean"],"cons":[],"dealbreakers":[],"codebase_evidence":["internal/auth.go:1"]},{"option_id":"A","title":"Opt A","feasibility":"INFEASIBLE","pros":[],"cons":[],"dealbreakers":["deadlock"],"codebase_evidence":["internal/auth.go:1"]},{"option_id":"B","title":"Opt B","feasibility":"RISKY","pros":[],"cons":["slow"],"dealbreakers":[],"codebase_evidence":["internal/auth.go:2"]}]},"findings":[]}`
		out, reqs, err := runOneShot(t, types.AuditOptionSelection, 1, nil, []string{"A", "B"}, payload)
		if err != nil {
			t.Fatalf("conflicting duplicate OptionID must reach Gate rather than failing with parse error, got err=%v", err)
		}
		if reqs != 2 {
			t.Fatalf("expected 0 parse retries (2 HTTP calls), got %d", reqs)
		}
		if out.Eval.Result.Verdict != types.VerdictFail {
			t.Fatalf("expected Gate FAIL on conflicting duplicate OptionID, got %q", out.Eval.Result.Verdict)
		}
		if !strings.Contains(strings.Join(out.Eval.GateNotes, "\n"), "conflicting duplicate assessments for option_id") {
			t.Fatalf("expected deterministic conflict GateNote, got %v", out.Eval.GateNotes)
		}
	})
}
