package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestV11CompactionRefreshTelemetryAndZeroParseRetry(t *testing.T) {
	ws := t.TempDir()
	var bigCode strings.Builder
	bigCode.WriteString("package big\n")
	for i := 1; i <= 180; i++ {
		bigCode.WriteString(fmt.Sprintf("func Handler%03d() string { return %q }\n", i, strings.Repeat("payload_text_", 4)))
	}
	if err := os.WriteFile(filepath.Join(ws, "big.go"), []byte(bigCode.String()), 0o600); err != nil {
		t.Fatalf("write big.go: %v", err)
	}
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	for _, dialect := range []string{"openai_chat", "anthropic_messages"} {
		t.Run(dialect, func(t *testing.T) {
			const (
				r1AssistantJSON = `{"verdict":"FAIL","summary":"Found F-001","derived_invariants":[{"id":"INV-1","description":"safe","source_ref":"big.go:1"}],"stage1_plan_checks":[{"requirement":"check big","status":"PARTIAL","evidence":"big.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[],"findings":["F-001"]},"stage3_security_invariants":{"findings":["F-001"]},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"OPEN","location":"big.go:10","summary":"bug","evidence":"line 10","counterexample_or_impact":"impact"}]}`
				r2AssistantJSON = `{"verdict":"FAIL","summary":"still open","derived_invariants":[{"id":"INV-1","description":"safe","source_ref":"big.go:1"}],"stage1_plan_checks":[{"requirement":"check big","status":"PARTIAL","evidence":"big.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"OPEN","location":"big.go:10","summary":"bug","evidence":"line 10","counterexample_or_impact":"impact"}]}`
				r3AssistantJSON = `{"verdict":"PASS","summary":"fixed","derived_invariants":[{"id":"INV-1","description":"safe","source_ref":"big.go:1"}],"stage1_plan_checks":[{"requirement":"check big","status":"IMPLEMENTED","evidence":"big.go:10"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-001","stage":3,"severity":"HIGH","status":"FIXED","location":"big.go:10","summary":"bug","evidence":"verified","counterexample_or_impact":""}]}`
			)
			var compactedR2WireLen, uncompactedR2WireLen int
			var sawRefreshedSystem atomic.Bool
			var reqIdx atomic.Int32

			runMockSeq := func(disableCompaction bool) (RoundOutcome, RoundOutcome, RoundOutcome) {
				reqIdx.Store(0)
				if !disableCompaction {
					sawRefreshedSystem.Store(false)
				}
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, _ := io.ReadAll(r.Body)
					bodyStr := string(body)
					idx := reqIdx.Add(1)
					w.Header().Set("Content-Type", "application/json")

					emitTool := func(id, name string, args map[string]any) {
						if dialect == "anthropic_messages" {
							_ = json.NewEncoder(w).Encode(map[string]any{
								"content": []any{map[string]any{"type": "tool_use", "id": id, "name": name, "input": args}},
								"usage":   map[string]any{"input_tokens": 500, "output_tokens": 50, "cache_read_input_tokens": 100},
							})
						} else {
							ab, _ := json.Marshal(args)
							_ = json.NewEncoder(w).Encode(map[string]any{
								"choices": []any{map[string]any{"message": map[string]any{
									"role": "assistant",
									"tool_calls": []any{map[string]any{
										"id": id, "type": "function",
										"function": map[string]any{"name": name, "arguments": string(ab)},
									}},
								}}},
								"usage": map[string]any{
									"prompt_tokens": 500, "completion_tokens": 50, "total_tokens": 550,
									"completion_tokens_details": map[string]any{"reasoning_tokens": 20},
								},
							})
						}
					}
					emitText := func(txt string) {
						if dialect == "anthropic_messages" {
							_ = json.NewEncoder(w).Encode(map[string]any{
								"content": []any{map[string]any{"type": "text", "text": txt}},
								"usage":   map[string]any{"input_tokens": 600, "output_tokens": 120},
							})
						} else {
							_ = json.NewEncoder(w).Encode(map[string]any{
								"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": txt}}},
								"usage": map[string]any{
									"prompt_tokens": 600, "completion_tokens": 120, "total_tokens": 720,
									"completion_tokens_details": map[string]any{"reasoning_tokens": 30},
								},
							})
						}
					}

					switch idx {
					case 1:
						emitTool("t1", "read_file", map[string]any{"path": "big.go"})
					case 2:
						emitText(r1AssistantJSON)
					case 3:
						if disableCompaction {
							uncompactedR2WireLen = len(body)
							if !strings.Contains(bodyStr, "payload_text_payload_text") {
								t.Fatalf("%s: uncompacted warm-resume control lost raw Round 1 tool output!", dialect)
							}
						} else {
							compactedR2WireLen = len(body)
							if strings.Contains(bodyStr, "NEW_SYSTEM_V11") {
								sawRefreshedSystem.Store(true)
							}
							if strings.Contains(bodyStr, "payload_text_payload_text") {
								t.Fatalf("%s: uncompacted prior big.go content leaked into Round 2!", dialect)
							}
						}
						if !strings.Contains(bodyStr, "initial prompt") || !strings.Contains(bodyStr, "NEW_SYSTEM_V11") || !strings.Contains(bodyStr, "F-001") {
							emitText(`{"verdict":"ESCALATE","summary":"lost history","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`)
							return
						}
						emitTool("t2", "read_file", map[string]any{"path": "big.go", "start_line": 1, "end_line": 20})
					case 4:
						if !strings.Contains(bodyStr, "initial prompt") || !strings.Contains(bodyStr, "F-001") || !strings.Contains(bodyStr, "Handler001") {
							emitText(`{"verdict":"ESCALATE","summary":"lost context in R2","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`)
							return
						}
						emitText(r2AssistantJSON)
					case 5:
						if !strings.Contains(bodyStr, "initial prompt") || !strings.Contains(bodyStr, "F-001") || !strings.Contains(bodyStr, "big.go:10") {
							emitText(`{"verdict":"ESCALATE","summary":"lost context in R3","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`)
							return
						}
						emitTool("t3", "read_file", map[string]any{"path": "big.go", "start_line": 1, "end_line": 20})
					default:
						if !strings.Contains(bodyStr, "initial prompt") || !strings.Contains(bodyStr, "F-001") || !strings.Contains(bodyStr, "Handler001") {
							emitText(`{"verdict":"ESCALATE","summary":"lost context in R3 final","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`)
							return
						}
						emitText(r3AssistantJSON)
					}
				}))
				defer srv.Close()

				eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
				eng.disablePriorCompactionForTest = disableCompaction
				target := types.ModelConfig{Alias: "rev", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-6.2-sol", ReasoningEffort: "high", APIFormat: dialect}

				softCap := 32 * 1024
				hardCap := 64 * 1024
				if disableCompaction {
					softCap = 256 * 1024
					hardCap = 512 * 1024
				}

				o1, err := eng.RunRound(context.Background(), RoundRequest{
					AuditID:          "aud_cmp",
					AuditType:        types.AuditCodeDelivery,
					Target:           target,
					Sandbox:          sb,
					SystemPrompt:     "OLD_SYSTEM_V10",
					UserPrompt:       "initial prompt",
					Round:            1,
					ColdStart:        false,
					MaxTurns:         10,
					SoftContextBytes: softCap,
					HardContextBytes: hardCap,
				}, nil)
				if err != nil {
					t.Fatalf("Round 1 (disableCompaction=%v) failed: %v", disableCompaction, err)
				}
				o2, err := eng.RunRound(context.Background(), RoundRequest{
					AuditID:         "aud_cmp",
					AuditType:       types.AuditCodeDelivery,
					Target:          target,
					Sandbox:         sb,
					SystemPrompt:    "NEW_SYSTEM_V11",
					UserPrompt:      "reverify round 2",
					Round:           2,
					PriorTranscript: o1.Transcript,
					PriorDialect:    o1.Dialect,
					PriorRecipientBinding: &types.TranscriptRecipientBinding{
						Identity:             o1.RecipientIdentity,
						TranscriptSHA256:     o1.TranscriptSHA256,
						TranscriptGeneration: 1,
					},
					ColdStart:        false,
					MaxTurns:         10,
					SoftContextBytes: softCap,
					HardContextBytes: hardCap,
				}, nil)
				if err != nil {
					t.Fatalf("Round 2 (disableCompaction=%v) failed: %v", disableCompaction, err)
				}
				o3, err := eng.RunRound(context.Background(), RoundRequest{
					AuditID:         "aud_cmp",
					AuditType:       types.AuditCodeDelivery,
					Target:          target,
					Sandbox:         sb,
					SystemPrompt:    "NEW_SYSTEM_V11",
					UserPrompt:      "reverify round 3",
					Round:           3,
					PriorTranscript: o2.Transcript,
					PriorDialect:    o2.Dialect,
					PriorRecipientBinding: &types.TranscriptRecipientBinding{
						Identity:             o2.RecipientIdentity,
						TranscriptSHA256:     o2.TranscriptSHA256,
						TranscriptGeneration: 2,
					},
					ColdStart:        false,
					MaxTurns:         10,
					SoftContextBytes: softCap,
					HardContextBytes: hardCap,
				}, nil)
				if err != nil {
					t.Fatalf("Round 3 (disableCompaction=%v) failed: %v", disableCompaction, err)
				}
				return o1, o2, o3
			}

			out1, out2, out3 := runMockSeq(false)
			base1, base2, base3 := runMockSeq(true)

			p1, err := prompts.ParseRoundResultForAuditType(out1.RawAssistantText, types.AuditCodeDelivery)
			if err != nil || out1.TurnsUsed != 2 || p1.Verdict != types.VerdictFail {
				t.Fatalf("Round 1 unexpected (must have 0 parse retries -> 2 turns): out=%+v p1=%+v err=%v", out1, p1, err)
			}
			if len(out1.Attempts) != 1 || !out1.Attempts[0].Usage.UsageComplete || out1.Attempts[0].Usage.PromptTokens != 1100 {
				t.Fatalf("Round 1 telemetry mismatch: %+v", out1.Attempts)
			}
			if dialect == "anthropic_messages" && len(out1.Warnings) == 0 {
				t.Fatalf("expected non-fatal reasoning_effort warning for anthropic_messages")
			}
			if !sawRefreshedSystem.Load() {
				t.Fatalf("%s: Round 2 missed refreshed system prompt", dialect)
			}

			if uncompactedR2WireLen == 0 || compactedR2WireLen*2 > uncompactedR2WireLen {
				t.Fatalf("%s: compacted Round 2 wire payload (%d) exceeded 50%% of uncompacted warm-resume control (%d)", dialect, compactedR2WireLen, uncompactedR2WireLen)
			}

			for roundIdx, tr := range [][]byte{out1.Transcript, out2.Transcript, out3.Transcript} {
				if len(tr) > 32*1024 {
					t.Fatalf("%s: Round %d transcript (%d) exceeded SoftContextBytes (%d)", dialect, roundIdx+1, len(tr), 32*1024)
				}
			}
			p3, err := prompts.ParseRoundResultForAuditType(out3.RawAssistantText, types.AuditCodeDelivery)
			if err != nil || p3.Verdict != types.VerdictPass {
				t.Fatalf("Round 3 want PASS, got %+v err=%v", p3, err)
			}

			for idx, pair := range [][2]RoundOutcome{{out1, base1}, {out2, base2}, {out3, base3}} {
				rA, _ := prompts.ParseRoundResultForAuditType(pair[0].RawAssistantText, types.AuditCodeDelivery)
				rB, _ := prompts.ParseRoundResultForAuditType(pair[1].RawAssistantText, types.AuditCodeDelivery)
				if rA.Verdict != rB.Verdict || len(rA.Findings) != len(rB.Findings) || rA.Findings[0].Status != rB.Findings[0].Status {
					t.Fatalf("%s: Round %d parity mismatch compacted=%+v uncompacted=%+v", dialect, idx+1, rA, rB)
				}
			}
		})
	}
}

func TestV11WireBudgetHardCapGraceCapAndOptionSelectionReadOnly(t *testing.T) {
	sb := makeTempWorkspace(t)
	var turn atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := turn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "c1", "type": "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"internal/auth.go"}`},
					}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "c2", "type": "function",
						"function": map[string]any{"name": "list_dir", "arguments": `{}`},
					}},
				}}},
			})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "c3", "type": "function",
						"function": map[string]any{"name": "list_dir", "arguments": `{}`},
					}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:1"}],"stage1_plan_checks":[{"requirement":"req","status":"IMPLEMENTED","evidence":"internal/auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))

	// 1. Oversized Turn 1 > HardContextBytes fails cleanly BEFORE calling provider.
	_, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_hard",
		AuditType:        types.AuditDesignOrPlan,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("x", 5000),
		Round:            1,
		MaxTurns:         5,
		SoftContextBytes: 1000,
		HardContextBytes: 2000,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "hard_context_bytes") {
		t.Fatalf("expected hard_context_bytes error before provider call, got: %v", err)
	}

	// 2. Byte-budget exhaustion sets BudgetExhausted=true and notifies validator!
	var validatorSawExhausted bool
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_bud",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "user",
		Round:            1,
		MaxTurns:         10,
		SoftContextBytes: 1500,
		HardContextBytes: 64 * 1024,
		Validator: func(in TurnValidationInput) TurnValidationResult {
			validatorSawExhausted = in.BudgetExhausted
			return TurnValidationResult{Accepted: true}
		},
	}, nil)
	if err != nil {
		t.Fatalf("budget run failed: %v", err)
	}
	if !out.BudgetExhausted || !validatorSawExhausted {
		t.Fatalf("expected BudgetExhausted=true on outcome and validator input, got out=%v val=%v", out.BudgetExhausted, validatorSawExhausted)
	}

	// 3. Canonical transcript validator rejects duplicate tool IDs, non-user start, orphan tool, and intervening system message.
	if ValidateCanonicalTranscript([]CanonicalMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u"},
		{Role: "assistant", ToolCalls: []CanonicalToolCall{{ID: "dup", Name: "read_file"}, {ID: "dup", Name: "read_file"}}},
		{Role: "tool", ToolCallID: "dup", Content: "ok"},
	}) {
		t.Fatalf("ValidateCanonicalTranscript must reject duplicate tool_call IDs")
	}
	if ValidateCanonicalTranscript([]CanonicalMessage{
		{Role: "user", Content: "u"},
		{Role: "tool", ToolCallID: "orphan", Content: "x"},
	}) {
		t.Fatalf("ValidateCanonicalTranscript must reject orphan tool_result")
	}
	if ValidateCanonicalTranscript([]CanonicalMessage{{Role: "assistant", Content: "hi"}}) {
		t.Fatalf("ValidateCanonicalTranscript must require initial user message")
	}
	if ValidateCanonicalTranscript([]CanonicalMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u"},
		{Role: "assistant", ToolCalls: []CanonicalToolCall{{ID: "c1", Name: "read_file"}}},
		{Role: "system", Content: "injected"},
		{Role: "tool", ToolCallID: "c1", Content: "ok"},
	}) {
		t.Fatalf("ValidateCanonicalTranscript must reject intervening system message while tool calls are pending")
	}
	if ValidateCanonicalTranscript([]CanonicalMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u", ToolCalls: []CanonicalToolCall{{ID: "bad", Name: "read_file"}}},
	}) {
		t.Fatalf("ValidateCanonicalTranscript must reject ToolCalls on user message")
	}

	// 4. First round with large initial prompt still persists Transcript <= SoftContextBytes.
	var r1Big atomic.Int32
	srvCap := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := r1Big.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "t1", "type": "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"internal/auth.go"}`},
					}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"` + strings.Repeat("S", 3000) + `","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"internal/auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer srvCap.Close()
	engCap := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvCap.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outCap, err := engCap.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_softcap",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("U", 4000),
		Round:            1,
		MaxTurns:         6,
		SoftContextBytes: 3500,
		HardContextBytes: 64 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("softcap round failed: %v", err)
	}
	if len(outCap.Transcript) > 3500 {
		t.Fatalf("saved Round 1 transcript (%d) exceeded SoftContextBytes (3500)", len(outCap.Transcript))
	}

	// 5. Oversized OpenAI system prompt + huge tool args and oversized Anthropic tool_use.input
	// MUST NEVER persist Transcript > SoftContextBytes (compacts or clears to nil cleanly).
	var oaiBigSysCalls atomic.Int32
	srvBigSys := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := oaiBigSysCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "bigarg", "type": "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"internal/auth.go","pad":"` + strings.Repeat("A", 3000) + `"}`},
					}},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"internal/auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer srvBigSys.Close()
	engBigSys := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvBigSys.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outBigSys, err := engBigSys.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_bigsys",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     strings.Repeat("SYS", 2000),
		UserPrompt:       "review",
		Round:            1,
		MaxTurns:         6,
		SoftContextBytes: 2500,
		HardContextBytes: 64 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("bigsys run failed: %v", err)
	}
	if len(outBigSys.Transcript) > 2500 {
		t.Fatalf("saved OpenAI transcript (%d) exceeded SoftContextBytes (2500)", len(outBigSys.Transcript))
	}

	var anthBigCalls atomic.Int32
	srvAnthBig := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := anthBigCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{map[string]any{
					"type":  "tool_use",
					"id":    "atu_big",
					"name":  "read_file",
					"input": map[string]any{"path": "internal/auth.go", "pad": strings.Repeat("Z", 3500)},
				}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []any{map[string]any{
				"type": "text",
				"text": `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"internal/auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"internal/auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}},
		})
	}))
	defer srvAnthBig.Close()
	engAnthBig := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvAnthBig.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outAnthBig, err := engAnthBig.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_anthbig",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "c", Model: "claude/opus", APIFormat: "anthropic_messages"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "review",
		Round:            1,
		MaxTurns:         6,
		SoftContextBytes: 2000,
		HardContextBytes: 64 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("anthbig run failed: %v", err)
	}
	if len(outAnthBig.Transcript) > 2000 {
		t.Fatalf("saved Anthropic transcript (%d) exceeded SoftContextBytes (2000)", len(outAnthBig.Transcript))
	}

	// 6. Grace-turn git_diff truncation cuts strictly at complete line boundary and never credits a partial added line.
	gitWS := t.TempDir()
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", gitWS}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")
	var baseBig strings.Builder
	baseBig.WriteString("package big\n")
	for i := 2; i <= 25; i++ {
		baseBig.WriteString(fmt.Sprintf("// line %d\n", i))
	}
	_ = os.WriteFile(filepath.Join(gitWS, "big.go"), []byte(baseBig.String()), 0o600)
	runGit("add", "big.go")
	runGit("commit", "-m", "init")
	var padBuf strings.Builder
	for i := 1; i <= 200; i++ {
		padBuf.WriteString(strings.Repeat("P", 180) + "\n")
	}
	_ = os.WriteFile(filepath.Join(gitWS, "pad.txt"), []byte(padBuf.String()), 0o600)
	editedBig := strings.Replace(baseBig.String(), "// line 20\n", "// PARTIAL_ADDED_LINE_"+strings.Repeat("X", 4000)+"\n", 1)
	_ = os.WriteFile(filepath.Join(gitWS, "big.go"), []byte(editedBig), 0o600)
	gitSB, err := sandbox.New(gitWS, nil, nil)
	if err != nil {
		t.Fatalf("gitSB New: %v", err)
	}
	var graceCalls atomic.Int32
	var deliveredDiffToolMsg string
	srvGrace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := graceCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "g0", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}},
					},
				}}},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "g1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"pad.txt","start_line":1,"end_line":200}`}},
						map[string]any{"id": "g2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"pad.txt","start_line":1,"end_line":200}`}},
						map[string]any{"id": "g3", "type": "function", "function": map[string]any{"name": "git_diff", "arguments": `{"base":"uncommitted","paths":["big.go"]}`}},
					},
				}}},
			})
			return
		}
		deliveredDiffToolMsg = string(body)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"big.go:20"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"big.go:20"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"big.go:20","evidence":"saw diff","counterexample_or_impact":""}]}`,
			}}},
		})
	}))
	defer srvGrace.Close()
	engGrace := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvGrace.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	_, err = engGrace.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_grace_diff",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("Q", 1200),
		Round:            2,
		MaxTurns:         4,
		SoftContextBytes: 500,
		HardContextBytes: 256 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("grace diff run failed: %v", err)
	}
	if strings.Contains(deliveredDiffToolMsg, "PARTIAL_ADDED_LINE_") {
		t.Fatalf("grace-capped git_diff leaked partial truncated added line into tool output")
	}
	if !strings.Contains(deliveredDiffToolMsg, "grace-turn") {
		t.Fatalf("expected grace-turn truncation notice in delivered diff tool message")
	}

	_ = os.WriteFile(filepath.Join(gitWS, "one.go"), []byte("a\n"), 0o600)
	runGit("add", "one.go")
	runGit("commit", "-m", "add one")
	_ = os.WriteFile(filepath.Join(gitWS, "one.go"), []byte("// "+strings.Repeat("Y", 4000)+"\n"), 0o600)
	var graceOneCalls atomic.Int32
	srvGraceOne := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := graceOneCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "o0", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}},
					},
				}}},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "o1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"pad.txt","start_line":1,"end_line":200}`}},
						map[string]any{"id": "o2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"pad.txt","start_line":1,"end_line":200}`}},
						map[string]any{"id": "o3", "type": "function", "function": map[string]any{"name": "git_diff", "arguments": `{"base":"uncommitted","paths":["one.go"]}`}},
					},
				}}},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"one.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"one.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"one.go:1","evidence":"saw partial","counterexample_or_impact":""}]}`,
			}}},
		})
	}))
	defer srvGraceOne.Close()
	engGraceOne := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvGraceOne.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outGraceOne, err := engGraceOne.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_grace_one",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("Q", 1200),
		Round:            2,
		MaxTurns:         4,
		SoftContextBytes: 500,
		HardContextBytes: 256 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("grace one run failed: %v", err)
	}
	for _, ev := range outGraceOne.InspectedEvidence {
		if ev.Path == "one.go" && ev.EndLine >= 1 {
			t.Fatalf("grace-capped 1-line diff truncated mid-added-line must NOT credit one.go:1, got %+v", outGraceOne.InspectedEvidence)
		}
	}

	// 7. Escape-heavy grace batch keeps JSON-serialized wire contribution strictly <= 64 KiB!
	escLine := strings.Repeat(`\"<>`, 50) + "\n"
	var escBuf strings.Builder
	for i := 0; i < 200; i++ {
		escBuf.WriteString(escLine)
	}
	_ = os.WriteFile(filepath.Join(gitWS, "esc.txt"), []byte(escBuf.String()), 0o600)
	var escCalls atomic.Int32
	var escSecondReq []byte
	srvEsc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := escCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "e0", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}}},
				}}},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "e1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"esc.txt","start_line":1,"end_line":200}`}},
						map[string]any{"id": "e2", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"esc.txt","start_line":1,"end_line":200}`}},
						map[string]any{"id": "e3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"esc.txt","start_line":1,"end_line":200}`}},
					},
				}}},
			})
			return
		}
		escSecondReq = body
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"FAIL","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"esc.txt:1"}],"stage1_plan_checks":[{"requirement":"r","status":"PARTIAL","evidence":"esc.txt:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer srvEsc.Close()
	engEsc := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvEsc.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	_, err = engEsc.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_esc_grace",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("Q", 1200),
		Round:            1,
		MaxTurns:         5,
		SoftContextBytes: 500,
		HardContextBytes: 256 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("escape-heavy grace run failed: %v", err)
	}
	var sentPayload struct {
		Messages []struct {
			Role       string `json:"role"`
			ToolCallID string `json:"tool_call_id"`
			Content    string `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(escSecondReq, &sentPayload); err != nil {
		t.Fatalf("unmarshal sent payload: %v", err)
	}
	wireSum := 0
	for _, m := range sentPayload.Messages {
		if m.Role == "tool" && (m.ToolCallID == "e1" || m.ToolCallID == "e2" || m.ToolCallID == "e3") {
			wireSum += jsonStringWireLen(m.Content)
		}
	}
	if wireSum > graceBatchOutputCapBytes {
		t.Fatalf("escape-heavy grace batch serialized wire contribution %d exceeded %d bytes", wireSum, graceBatchOutputCapBytes)
	}

	// 8. Anthropic multi-tool grace batch pre-reserves 2 wire bytes per remaining pending tool.
	var anthGraceCalls atomic.Int32
	var anthThirdReq []byte
	srvAnthGrace := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := anthGraceCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{map[string]any{"type": "tool_use", "id": "ag0", "name": "list_dir", "input": map[string]any{}}},
			})
			return
		}
		if n == 2 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"content": []any{
					map[string]any{"type": "tool_use", "id": "ag1", "name": "read_file", "input": map[string]any{"path": "esc.txt", "start_line": 1, "end_line": 200}},
					map[string]any{"type": "tool_use", "id": "ag2", "name": "read_file", "input": map[string]any{"path": "esc.txt", "start_line": 1, "end_line": 200}},
					map[string]any{"type": "tool_use", "id": "ag3", "name": "read_file", "input": map[string]any{"path": "esc.txt", "start_line": 1, "end_line": 200}},
					map[string]any{"type": "tool_use", "id": "ag4", "name": "read_file", "input": map[string]any{"path": "esc.txt", "start_line": 1, "end_line": 200}},
				},
			})
			return
		}
		anthThirdReq = body
		_ = json.NewEncoder(w).Encode(map[string]any{
			"content": []any{map[string]any{
				"type": "text",
				"text": `{"verdict":"FAIL","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"esc.txt:1"}],"stage1_plan_checks":[{"requirement":"r","status":"PARTIAL","evidence":"esc.txt:1"}],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}},
		})
	}))
	defer srvAnthGrace.Close()
	engAnthGrace := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvAnthGrace.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	_, err = engAnthGrace.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_anth_grace",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "c", Model: "claude/sonnet", APIFormat: "anthropic_messages"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("Q", 1200),
		Round:            1,
		MaxTurns:         5,
		SoftContextBytes: 500,
		HardContextBytes: 256 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("anthropic multi-tool grace run failed: %v", err)
	}
	var anthSent struct {
		Messages []struct {
			Role    string `json:"role"`
			Content any    `json:"content"`
		} `json:"messages"`
	}
	if err := json.Unmarshal(anthThirdReq, &anthSent); err != nil {
		t.Fatalf("unmarshal anthropic payload: %v", err)
	}
	anthWireSum := 0
	anthToolCount := 0
	for _, m := range anthSent.Messages {
		if m.Role != "user" {
			continue
		}
		if blocks, ok := m.Content.([]any); ok {
			for _, rawBlk := range blocks {
				if blk, ok := rawBlk.(map[string]any); ok && blk["type"] == "tool_result" {
					id, _ := blk["tool_use_id"].(string)
					if id == "ag1" || id == "ag2" || id == "ag3" || id == "ag4" {
						s, _ := blk["content"].(string)
						anthWireSum += jsonStringWireLen(s)
						anthToolCount++
					}
				}
			}
		}
	}
	if anthToolCount != 4 || anthWireSum > graceBatchOutputCapBytes {
		t.Fatalf("anthropic 4-tool grace batch expected 4 tool_results and wire sum <= %d, got count=%d wireSum=%d",
			graceBatchOutputCapBytes, anthToolCount, anthWireSum)
	}

	// 9. Explicit HardContextBytes below default SoftContextBytes is honored.
	_, hardErr := engAnthGrace.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_hard_only_cap",
		AuditType:        types.AuditDesignOrPlan,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("X", 150000),
		Round:            1,
		MaxTurns:         4,
		SoftContextBytes: 0,
		HardContextBytes: 120000,
	}, nil)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "120000") {
		t.Fatalf("expected explicit HardContextBytes=120000 to reject 150KB payload, got err=%v", hardErr)
	}

	// 10. Provider response with > maxToolCallsPerTurn (65 tool calls) fails BEFORE executing any tool!
	srvTooMany := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		blocks := make([]any, 0, 65)
		for i := 0; i < 65; i++ {
			blocks = append(blocks, map[string]any{
				"type":  "tool_use",
				"id":    fmt.Sprintf("tm_%d", i),
				"name":  "list_dir",
				"input": map[string]any{},
			})
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"content": blocks})
	}))
	defer srvTooMany.Close()
	engTooMany := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvTooMany.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outTooMany, errTooMany := engTooMany.RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_too_many_tools",
		AuditType:    types.AuditCodeDelivery,
		Target:       types.ModelConfig{Alias: "c", Model: "claude/sonnet", APIFormat: "anthropic_messages"},
		Sandbox:      gitSB,
		SystemPrompt: "sys",
		UserPrompt:   "check",
		Round:        1,
		MaxTurns:     4,
	}, nil)
	if errTooMany == nil || !strings.Contains(errTooMany.Error(), "max allowed") || len(outTooMany.ToolCalls) != 0 {
		t.Fatalf("expected >64 tool calls to fail before execution with 0 tool calls, got err=%v calls=%d", errTooMany, len(outTooMany.ToolCalls))
	}
}

func TestV11Rule1CorrectionAfterByteNudgeIsSingleTurnBounded(t *testing.T) {
	ws := t.TempDir()
	var buf strings.Builder
	buf.WriteString("package auth\n")
	for i := 2; i <= 220; i++ {
		buf.WriteString(fmt.Sprintf("// line %d\n", i))
	}
	_ = os.WriteFile(filepath.Join(ws, "auth.go"), []byte(buf.String()), 0o600)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	pb := prompts.NewBuilder("")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "r1_1", "type": "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"auth.go","start_line":1,"end_line":10}`},
					}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "r1_2", "type": "function",
						"function": map[string]any{"name": "list_dir", "arguments": `{}`},
					}},
				}}},
			})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":3,"severity":"HIGH","status":"FIXED","location":"auth.go:200","evidence":"unverified"}]}`,
				}}},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "r1_4", "type": "function",
						"function": map[string]any{"name": "read_file", "arguments": `{"path":"auth.go","start_line":195,"end_line":205}`},
					}},
				}}},
			})
		case 5:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "r1_5", "type": "function",
						"function": map[string]any{"name": "list_dir", "arguments": `{}`},
					}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":3,"severity":"HIGH","status":"FIXED","location":"auth.go:200","evidence":"verified"}]}`,
				}}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, pb)
	var validatorSawBudgetExhausted bool
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_r1_bounded",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "review",
		Round:            2,
		MaxTurns:         10,
		SoftContextBytes: 1000,
		HardContextBytes: 64 * 1024,
		Validator: func(in TurnValidationInput) TurnValidationResult {
			hasLine200 := false
			for _, ev := range in.Evidence {
				if ev.Path == "auth.go" && ev.StartLine <= 200 && ev.EndLine >= 200 {
					hasLine200 = true
					break
				}
			}
			if !hasLine200 {
				return TurnValidationResult{
					Accepted:            false,
					AllowRule1ReadTools: true,
					RetryPrompt:         pb.Rule1RejectionPrompt([]string{"F-1"}),
				}
			}
			validatorSawBudgetExhausted = in.BudgetExhausted
			return TurnValidationResult{Accepted: true}
		},
	}, nil)
	if err != nil {
		t.Fatalf("Rule 1 bounded correction run failed: %v", err)
	}
	if !out.BudgetExhausted || !validatorSawBudgetExhausted {
		t.Fatalf("extra tool turn after single Rule 1 correction turn must set BudgetExhausted=true, got out=%v val=%v", out.BudgetExhausted, validatorSawBudgetExhausted)
	}
	sawTurn4OK := false
	sawTurn5Denied := false
	for _, tc := range out.ToolCalls {
		if tc.Turn == 4 && tc.Tool == "read_file" && tc.Error == "" {
			sawTurn4OK = true
		}
		if tc.Turn == 5 && strings.Contains(tc.Error, "context budget exhausted") {
			sawTurn5Denied = true
		}
	}
	if !sawTurn4OK || !sawTurn5Denied {
		t.Fatalf("expected Turn 4 corrective read allowed and Turn 5 denied, got tool calls: %+v", out.ToolCalls)
	}
}

func TestV11CodeDeliveryMissingTestIntegrityTriggersParserCorrection(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	omittedJSON := `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`
	if _, err := prompts.ParseRoundResultForAuditType(omittedJSON, types.AuditCodeDelivery); err == nil {
		t.Fatalf("ParseRoundResultForAuditType(code_delivery) must reject omitted test_integrity_status")
	}
	parsedDesign, err := prompts.ParseRoundResultForAuditType(omittedJSON, types.AuditDesignOrPlan)
	if err != nil || parsedDesign.Stage2CodeAndTests.TestIntegrityStatus != "N/A" {
		t.Fatalf("ParseRoundResultForAuditType(design_or_plan) should default empty test_integrity_status to N/A, got res=%+v err=%v", parsedDesign, err)
	}

	var calls atomic.Int32
	var turn3Prompt string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": omittedJSON,
				}}},
			})
		default:
			turn3Prompt = string(body)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","summary":"fixed status","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_f017",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "review",
		Round:            1,
		MaxTurns:         6,
		SoftContextBytes: 64 * 1024,
		HardContextBytes: 128 * 1024,
	}, nil)
	if err != nil {
		t.Fatalf("F-017 RunRound failed: %v", err)
	}
	if calls.Load() != 3 || !strings.Contains(turn3Prompt, "test_integrity_status") {
		t.Fatalf("F-017: expected parser correction turn mentioning test_integrity_status, calls=%d", calls.Load())
	}
	parsed, perr := prompts.ParseRoundResultForAuditType(out.RawAssistantText, types.AuditCodeDelivery)
	if perr != nil || parsed.Verdict != types.VerdictPass {
		t.Fatalf("F-017: after parser correction turn, round should PASS cleanly, got %+v err=%v", parsed, perr)
	}

	// Unified CompactCanonicalMessages MUST compact >4KB historical assistant text even when
	// accompanying ToolCalls while keeping ToolCalls and tool_result pairing intact!
	hugePreamble := strings.Repeat("PREAMBLE_TEXT_", 500)
	mixed := []CanonicalMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u1"},
		{
			Role:    "assistant",
			Content: hugePreamble,
			ToolCalls: []CanonicalToolCall{{
				ID:        "tc_1",
				Name:      "read_file",
				Arguments: `{"path":"app.go"}`,
			}},
		},
		{Role: "tool", ToolCallID: "tc_1", ToolName: "read_file", Content: "ok"},
		{Role: "assistant", Content: `{"verdict":"FAIL"}`},
	}
	compacted, didCompact := CompactCanonicalMessages(mixed, 256*1024, 512*1024)
	if !didCompact || !ValidateCanonicalTranscript(compacted) {
		t.Fatalf("CompactCanonicalMessages failed validation or did not compact")
	}
	if len(compacted[2].Content) >= len(hugePreamble) || !strings.Contains(compacted[2].Content, "compacted") || len(compacted[2].ToolCalls) != 1 {
		t.Fatalf("assistant text accompanying ToolCalls MUST be compacted while keeping ToolCalls, got len=%d toolCalls=%d", len(compacted[2].Content), len(compacted[2].ToolCalls))
	}
}

func TestV11MagpieTransientHTTPRetryAndTimeoutDefault(t *testing.T) {
	defaultEng := NewMagpieAPIEngine(config.MagpieConfig{}, nil)
	if defaultEng.client.Timeout != 360*time.Second {
		t.Fatalf("expected default timeout 360s, got %v", defaultEng.client.Timeout)
	}

	var attempts503 atomic.Int32
	srv503 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts503.Add(1)
		if n <= 2 {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"upstream 503"}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv503.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv503.URL}, nil)
	eng.retryBackoffBase = 5 * time.Millisecond
	body, err := eng.doPostJSONWithRetry(context.Background(), srv503.URL, []byte(`{}`), map[string]string{"Content-Type": "application/json"})
	if err != nil || string(body) != `{"ok":true}` || attempts503.Load() != 3 {
		t.Fatalf("503 retry failed: body=%q err=%v attempts=%d", string(body), err, attempts503.Load())
	}

	var attemptsTimeout atomic.Int32
	srvTimeout := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attemptsTimeout.Add(1)
		if n == 1 {
			time.Sleep(120 * time.Millisecond)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"recovered":true}`))
	}))
	defer srvTimeout.Close()

	engTO := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvTimeout.URL}, nil)
	engTO.client.Timeout = 40 * time.Millisecond
	engTO.retryBackoffBase = 5 * time.Millisecond
	body, err = engTO.doPostJSONWithRetry(context.Background(), srvTimeout.URL, []byte(`{}`), map[string]string{"Content-Type": "application/json"})
	if err != nil || string(body) != `{"recovered":true}` || attemptsTimeout.Load() != 2 {
		t.Fatalf("timeout retry failed: body=%q err=%v attempts=%d", string(body), err, attemptsTimeout.Load())
	}

	var attempts400 atomic.Int32
	srv400 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts400.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"bad request"}`))
	}))
	defer srv400.Close()

	eng400 := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv400.URL}, nil)
	eng400.retryBackoffBase = 5 * time.Millisecond
	if _, err := eng400.doPostJSONWithRetry(context.Background(), srv400.URL, []byte(`{}`), nil); err == nil || attempts400.Load() != 1 {
		t.Fatalf("expected 400 to fail on 1st attempt without retry, got err=%v attempts=%d", err, attempts400.Load())
	}

	cancelCtx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := eng400.doPostJSONWithRetry(cancelCtx, srv400.URL, []byte(`{}`), nil); !errors.Is(err, context.Canceled) || attempts400.Load() != 1 {
		t.Fatalf("expected cancelled context to abort without HTTP call, got err=%v attempts=%d", err, attempts400.Load())
	}
}

func TestV11Rule1CorrectionAllowsMultipleReadCallsAfterByteBudget(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "a.go"), []byte("package app\n// a line 2\n// a line 3\n"), 0o600)
	_ = os.WriteFile(filepath.Join(ws, "b.go"), []byte("package app\n// b line 2\n// b line 3\n"), 0o600)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	pb := prompts.NewBuilder("")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}}},
				}}},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c2", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}}},
				}}},
			})
		case 3:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"a.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"a.go:1 and b.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"a.go:2","evidence":"ok"},{"id":"F-2","stage":2,"severity":"HIGH","status":"FIXED","location":"b.go:2","evidence":"ok"}]}`,
				}}},
			})
		case 4:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c4", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"a.go"}`}}},
				}}},
			})
		case 5:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c5", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"b.go"}`}}},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"a.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"a.go:1 and b.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"a.go:2","evidence":"verified"},{"id":"F-2","stage":2,"severity":"HIGH","status":"FIXED","location":"b.go:2","evidence":"verified"}]}`,
				}}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, pb)
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_r1_multi_read",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "review",
		Round:            2,
		MaxTurns:         10,
		SoftContextBytes: 500,
		HardContextBytes: 128 * 1024,
		Validator: func(in TurnValidationInput) TurnValidationResult {
			hasA, hasB := false, false
			for _, ev := range in.Evidence {
				if ev.Path == "a.go" && ev.StartLine <= 2 && ev.EndLine >= 2 {
					hasA = true
				}
				if ev.Path == "b.go" && ev.StartLine <= 2 && ev.EndLine >= 2 {
					hasB = true
				}
			}
			if !hasA || !hasB {
				return TurnValidationResult{
					Accepted:            false,
					AllowRule1ReadTools: true,
					RetryPrompt:         pb.Rule1RejectionPrompt([]string{"F-1", "F-2"}),
				}
			}
			return TurnValidationResult{Accepted: true}
		},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	parsed, perr := prompts.ParseRoundResultForAuditType(out.RawAssistantText, types.AuditCodeDelivery)
	if perr != nil || parsed.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS after serial Rule 1 read_file calls, got %+v err=%v", parsed, perr)
	}
	for _, tc := range out.ToolCalls {
		if tc.Tool == "read_file" && tc.Error != "" {
			t.Fatalf("Rule 1 corrective read_file should never be blocked by byte budget: %+v", tc)
		}
	}
}

func TestV11FinalTurnOmitsToolsForOpenAIAndAnthropicAndPreservesFailedTranscript(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc OK() {}\n"), 0o600)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	const passJSON = `{"verdict":"PASS","summary":"wrapped up cleanly","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"check app","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`

	for _, dialect := range []string{"openai_chat", "anthropic_messages"} {
		t.Run(dialect, func(t *testing.T) {
			var reqCount atomic.Int32
			var finalTurnHadTools atomic.Bool
			var finalTurnSawNotice atomic.Bool

			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				raw, _ := io.ReadAll(r.Body)
				var payload map[string]any
				_ = json.Unmarshal(raw, &payload)
				n := reqCount.Add(1)
				w.Header().Set("Content-Type", "application/json")

				if n < 4 {
					if _, hasTools := payload["tools"]; !hasTools {
						t.Errorf("%s turn %d: expected tools present before final turn", dialect, n)
					}
					if dialect == "anthropic_messages" {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"content": []any{map[string]any{"type": "tool_use", "id": fmt.Sprintf("tu_%d", n), "name": "read_file", "input": map[string]any{"path": "app.go"}}},
						})
					} else {
						_ = json.NewEncoder(w).Encode(map[string]any{
							"choices": []any{map[string]any{"message": map[string]any{
								"role": "assistant",
								"tool_calls": []any{map[string]any{
									"id": fmt.Sprintf("tc_%d", n), "type": "function",
									"function": map[string]any{"name": "read_file", "arguments": `{"path":"app.go"}`},
								}},
							}}},
						})
					}
					return
				}

				if _, hasTools := payload["tools"]; hasTools {
					finalTurnHadTools.Store(true)
				}
				if strings.Contains(string(raw), "FINAL TURN NOTICE") {
					finalTurnSawNotice.Store(true)
				}
				if dialect == "anthropic_messages" {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"content": []any{map[string]any{"type": "text", "text": passJSON}},
					})
				} else {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": passJSON}}},
					})
				}
			}))
			defer srv.Close()

			eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
			out, err := eng.RunRound(context.Background(), RoundRequest{
				AuditID:      "aud_final_turn_" + dialect,
				AuditType:    types.AuditCodeDelivery,
				Target:       types.ModelConfig{Alias: "gem", Model: "agy-cli/gemini-4-neon", APIFormat: dialect},
				Sandbox:      sb,
				SystemPrompt: "sys",
				UserPrompt:   "review",
				Round:        1,
				MaxTurns:     4,
			}, nil)
			if err != nil {
				t.Fatalf("%s: expected final-turn no-tools wrap-up to succeed, got err=%v", dialect, err)
			}
			if finalTurnHadTools.Load() {
				t.Fatalf("%s: final turn request MUST omit 'tools' field", dialect)
			}
			if !finalTurnSawNotice.Load() {
				t.Fatalf("%s: final turn request missing FINAL TURN NOTICE", dialect)
			}
			parsed, perr := prompts.ParseRoundResultForAuditType(out.RawAssistantText, types.AuditCodeDelivery)
			if perr != nil || parsed.Verdict != types.VerdictPass || out.TurnsUsed != 4 {
				t.Fatalf("%s: expected PASS on turn 4, got parsed=%+v err=%v turns=%d", dialect, parsed, perr, out.TurnsUsed)
			}
		})
	}

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "not valid json"}}},
		})
	}))
	defer failSrv.Close()

	engFail := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: failSrv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outFail, errFail := engFail.RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_fail_transcript",
		AuditType:    types.AuditCodeDelivery,
		Target:       types.ModelConfig{Alias: "gem", Model: "agy-cli/gemini-4-neon", APIFormat: "openai_chat"},
		Sandbox:      sb,
		SystemPrompt: "sys",
		UserPrompt:   "review",
		Round:        1,
		MaxTurns:     2,
	}, nil)
	if errFail == nil {
		t.Fatalf("expected parse failure error")
	}
	if len(outFail.Transcript) == 0 || !strings.Contains(string(outFail.Transcript), "not valid json") {
		t.Fatalf("failed round must preserve accumulated transcript for debugging, got %q", string(outFail.Transcript))
	}
}
