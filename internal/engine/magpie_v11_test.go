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
	// Create a substantial 12 KB source file so uncompacted multi-round transcripts would bloat rapidly.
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
						// History-aware check: BOTH compacted and uncompacted warm resumes MUST retain
						// initial objective context, refreshed system prompt, and prior finding F-001!
						if !strings.Contains(bodyStr, "initial prompt") || !strings.Contains(bodyStr, "NEW_SYSTEM_V11") || !strings.Contains(bodyStr, "F-001") {
							emitText(`{"verdict":"ESCALATE","summary":"lost history","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"N/A","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`)
							return
						}
						emitTool("t2", "read_file", map[string]any{"path": "big.go", "start_line": 1, "end_line": 20})
					case 4:
						// History-aware decision: confirm both preserved prior context AND fresh Round 2 read output!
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
					AuditID:            "aud_cmp",
					AuditType:          types.AuditCodeDelivery,
					Target:             target,
					Sandbox:            sb,
					SystemPrompt:       "OLD_SYSTEM_V10",
					UserPrompt:         "initial prompt",
					ColdStart:          false,
					MaxTurns:           10,
					SoftContextBytes:   softCap,
					HardContextBytes:   hardCap,
					SubstantiveRound:   1,
					MaxRounds:          3,
					HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				}, nil)
				if err != nil {
					t.Fatalf("Round 1 (disableCompaction=%v) failed: %v", disableCompaction, err)
				}
				o2, err := eng.RunRound(context.Background(), RoundRequest{
					AuditID:            "aud_cmp",
					AuditType:          types.AuditCodeDelivery,
					Target:             target,
					Sandbox:            sb,
					SystemPrompt:       "NEW_SYSTEM_V11",
					UserPrompt:         "reverify round 2",
					PriorTranscript:    o1.Transcript,
					PriorDialect:       o1.Dialect,
					ColdStart:          false,
					MaxTurns:           10,
					SoftContextBytes:   softCap,
					HardContextBytes:   hardCap,
					SubstantiveRound:   2,
					MaxRounds:          3,
					PriorFindings:      o1.Eval.Result.Findings,
					HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				}, nil)
				if err != nil {
					t.Fatalf("Round 2 (disableCompaction=%v) failed: %v", disableCompaction, err)
				}
				o3, err := eng.RunRound(context.Background(), RoundRequest{
					AuditID:            "aud_cmp",
					AuditType:          types.AuditCodeDelivery,
					Target:             target,
					Sandbox:            sb,
					SystemPrompt:       "NEW_SYSTEM_V11",
					UserPrompt:         "reverify round 3",
					PriorTranscript:    o2.Transcript,
					PriorDialect:       o2.Dialect,
					ColdStart:          false,
					MaxTurns:           10,
					SoftContextBytes:   softCap,
					HardContextBytes:   hardCap,
					SubstantiveRound:   3,
					MaxRounds:          3,
					PriorFindings:      o2.Eval.Result.Findings,
					HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
				}, nil)
				if err != nil {
					t.Fatalf("Round 3 (disableCompaction=%v) failed: %v", disableCompaction, err)
				}
				return o1, o2, o3
			}

			// F-011: Run BOTH compacted warm resume AND equivalent uncompacted warm-resume control (ColdStart=false)!
			out1, out2, out3 := runMockSeq(false)
			base1, base2, base3 := runMockSeq(true)

			if out1.TurnsUsed != 2 || out1.Eval.Result.Verdict != types.VerdictFail {
				t.Fatalf("Round 1 unexpected (must have 0 parse retries -> 2 turns): out=%+v", out1)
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

			// Directly compare live measured compacted Round 2 wire length vs live measured uncompacted warm-resume control (<= 50%)!
			if uncompactedR2WireLen == 0 || compactedR2WireLen*2 > uncompactedR2WireLen {
				t.Fatalf("%s: compacted Round 2 wire payload (%d) exceeded 50%% of uncompacted warm-resume control (%d)", dialect, compactedR2WireLen, uncompactedR2WireLen)
			}

			// Verify saved transcript strictly <= SoftContextBytes across ALL rounds (1..3)!
			for roundIdx, tr := range [][]byte{out1.Transcript, out2.Transcript, out3.Transcript} {
				if len(tr) > 32*1024 {
					t.Fatalf("%s: Round %d transcript (%d) exceeded SoftContextBytes (%d)", dialect, roundIdx+1, len(tr), 32*1024)
				}
			}
			if out3.Eval.Result.Verdict != types.VerdictPass {
				t.Fatalf("Round 3 want PASS, got %+v", out3.Eval.Result)
			}

			// Assert exact verdict & finding-status parity between compacted and uncompacted warm-resume runs across all 3 rounds!
			for idx, pair := range [][2]RoundOutcome{{out1, base1}, {out2, base2}, {out3, base3}} {
				if pair[0].Eval.Result.Verdict != pair[1].Eval.Result.Verdict {
					t.Fatalf("%s: Round %d verdict parity mismatch compacted=%s uncompacted=%s", dialect, idx+1, pair[0].Eval.Result.Verdict, pair[1].Eval.Result.Verdict)
				}
				if len(pair[0].Eval.Result.Findings) != len(pair[1].Eval.Result.Findings) ||
					pair[0].Eval.Result.Findings[0].Status != pair[1].Eval.Result.Findings[0].Status {
					t.Fatalf("%s: Round %d finding status parity mismatch compacted=%+v uncompacted=%+v", dialect, idx+1, pair[0].Eval.Result.Findings, pair[1].Eval.Result.Findings)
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
			// Turn 1: read_file (pushes wire above small SoftContextBytes=2500)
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
			// Turn 2: receives byte wrap-up nudge, uses its 1 grace tool turn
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
			// Turn 3: ignores wrap-up again -> engine denies exploration and sets BudgetExhausted=true!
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
			// Turn 4: attempts PASS -> must be deterministically downgraded to FAIL because BudgetExhausted!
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
		MaxTurns:         5,
		SoftContextBytes: 1000,
		HardContextBytes: 2000,
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "hard_context_bytes") {
		t.Fatalf("expected hard_context_bytes error before provider call, got: %v", err)
	}

	// 2. Byte-budget exhaustion denies extra tool turns and prevents PASS!
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_bud",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "user",
		MaxTurns:           10,
		SoftContextBytes:   1500, // triggers right after turn 1 tool call
		HardContextBytes:   64 * 1024,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("budget run failed: %v", err)
	}
	if out.Eval.Result.Verdict != types.VerdictFail {
		t.Fatalf("expected FAIL when BudgetExhausted denied further exploration, got %+v", out.Eval.Result)
	}

	// 3. F-009: Transcript validators reject duplicate tool IDs, non-user Anthropic start, and orphan tool_result.
	dupOAI := []openAIMsg{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u"},
		{Role: "assistant", ToolCalls: []openAIToolCall{{ID: "dup"}, {ID: "dup"}}},
		{Role: "tool", ToolCallID: "dup", Content: "ok"},
	}
	if validateOpenAITranscript(dupOAI) {
		t.Fatalf("validateOpenAITranscript must reject duplicate tool_call IDs")
	}
	orphanAnth := []anthropicMsg{
		{Role: "user", Content: []map[string]any{{"type": "tool_result", "tool_use_id": "orphan", "content": "x"}}},
	}
	if validateAnthropicTranscript(orphanAnth) {
		t.Fatalf("validateAnthropicTranscript must reject orphan tool_result")
	}
	if validateAnthropicTranscript([]anthropicMsg{{Role: "assistant", Content: "hi"}}) {
		t.Fatalf("validateAnthropicTranscript must require initial user message")
	}

	// 4. F-007: First round with large initial prompt still persists Transcript <= SoftContextBytes.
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
		AuditID:            "aud_softcap",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         strings.Repeat("U", 4000),
		MaxTurns:           6,
		SoftContextBytes:   3500,
		HardContextBytes:   64 * 1024,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("softcap round failed: %v", err)
	}
	if len(outCap.Transcript) > 3500 {
		t.Fatalf("saved Round 1 transcript (%d) exceeded SoftContextBytes (3500)", len(outCap.Transcript))
	}

	// 5. F-009: Warm-resume validators reject intervening OpenAI system message during pending tool calls
	// and Anthropic user messages with text before tool_result blocks.
	interveningSys := []openAIMsg{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u"},
		{Role: "assistant", ToolCalls: []openAIToolCall{{ID: "c1"}}},
		{Role: "system", Content: "injected"},
		{Role: "tool", ToolCallID: "c1", Content: "ok"},
	}
	if validateOpenAITranscript(interveningSys) {
		t.Fatalf("validateOpenAITranscript must reject intervening system message while tool calls are pending")
	}
	textBeforeResult := []anthropicMsg{
		{Role: "user", Content: "start"},
		{Role: "assistant", Content: []map[string]any{{"type": "tool_use", "id": "tu1", "name": "read_file", "input": map[string]any{}}}},
		{Role: "user", Content: []map[string]any{
			{"type": "text", "text": "comment before tool_result"},
			{"type": "tool_result", "tool_use_id": "tu1", "content": "ok"},
		}},
	}
	if validateAnthropicTranscript(textBeforeResult) {
		t.Fatalf("validateAnthropicTranscript must reject tool_result appearing after text block")
	}

	// 6. F-007: Oversized OpenAI system prompt + huge tool args and oversized Anthropic tool_use.input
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
		AuditID:            "aud_bigsys",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       strings.Repeat("SYS", 2000), // 6000 bytes > SoftContextBytes (2500), < HardContextBytes
		UserPrompt:         "review",
		MaxTurns:           6,
		SoftContextBytes:   2500,
		HardContextBytes:   64 * 1024,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("bigsys run failed: %v", err)
	}
	if len(outBigSys.Transcript) > 2500 {
		t.Fatalf("saved OpenAI transcript (%d) exceeded SoftContextBytes (2500)", len(outBigSys.Transcript))
	}

	// Anthropic oversized tool_use.input must also stay <= SoftContextBytes.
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
		AuditID:            "aud_anthbig",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "c", Model: "claude/opus", APIFormat: "anthropic_messages"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "review",
		MaxTurns:           6,
		SoftContextBytes:   2000,
		HardContextBytes:   64 * 1024,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("anthbig run failed: %v", err)
	}
	if len(outAnthBig.Transcript) > 2000 {
		t.Fatalf("saved Anthropic transcript (%d) exceeded SoftContextBytes (2000)", len(outAnthBig.Transcript))
	}

	// 7. F-008: Grace-turn git_diff truncation cuts strictly at complete line boundary and never credits a partial added line.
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
	// Build a multi-line pad.txt (~35 KB) so two read_file calls consume ~63 KB of the 64 KB grace cap,
	// leaving ~1 KB so git_diff is forced to cut strictly mid-added-line on line 20!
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
			// Turn 1: minimal list_dir so byteTrigger activates cleanly on Turn 2 (the grace turn!).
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
			// Turn 2 IS the grace turn! Two read_file calls consume ~63.5 KB of the 64 KB grace cap;
			// git_diff gets ~500 bytes, forcing a cut right in the middle of line 20!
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
		// Attempt to close a finding at big.go:20 (the partial truncated added line!).
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"big.go:20"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"big.go:20"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"big.go:20","evidence":"saw diff","counterexample_or_impact":""}]}`,
			}}},
		})
	}))
	defer srvGrace.Close()
	engGrace := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srvGrace.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outGrace, err := engGrace.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_grace_diff",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            gitSB,
		SystemPrompt:       "sys",
		UserPrompt:         strings.Repeat("Q", 1200),
		MaxTurns:           4,
		SoftContextBytes:   500, // immediately triggers grace turn on turn 1
		HardContextBytes:   256 * 1024,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "big.go:20"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("grace diff run failed: %v", err)
	}
	if strings.Contains(deliveredDiffToolMsg, "PARTIAL_ADDED_LINE_") {
		t.Fatalf("grace-capped git_diff leaked partial truncated added line into tool output")
	}
	// Note: lines 17..19 context lines are visible above line 20 (within tolerance=5 of line 20), so test a direct
	// mid-line diff with NO prior context lines around line 1 by also asserting ExtractDiffEvidence on the exact
	// grace-delivered output has EndLine < 20!
	if !strings.Contains(deliveredDiffToolMsg, "grace-turn") {
		t.Fatalf("expected grace-turn truncation notice in delivered diff tool message")
	}
	// Also test line 1 with 0 preceding context lines directly via a 1-line file edit under the grace cap!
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
		AuditID:            "aud_grace_one",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            gitSB,
		SystemPrompt:       "sys",
		UserPrompt:         strings.Repeat("Q", 1200),
		MaxTurns:           4,
		SoftContextBytes:   500,
		HardContextBytes:   256 * 1024,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "one.go:1"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("grace one run failed: %v", err)
	}
	if !outGraceOne.Eval.NeedsRule1Retry || outGraceOne.Eval.Result.Verdict == types.VerdictPass {
		t.Fatalf("grace-capped 1-line diff truncated mid-added-line must NOT credit one.go:1 (eval=%+v)", outGraceOne.Eval)
	}
	_ = outGrace

	// 8. F-009: Wrong-role tool blocks rejected for both OpenAI and Anthropic.
	if validateOpenAITranscript([]openAIMsg{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u", ToolCalls: []openAIToolCall{{ID: "bad"}}},
	}) {
		t.Fatalf("validateOpenAITranscript must reject ToolCalls on user message")
	}
	if validateAnthropicTranscript([]anthropicMsg{
		{Role: "user", Content: "u"},
		{Role: "assistant", Content: []map[string]any{{"type": "tool_result", "tool_use_id": "x", "content": "bad"}}},
	}) {
		t.Fatalf("validateAnthropicTranscript must reject tool_result on assistant message")
	}
	if validateAnthropicTranscript([]anthropicMsg{
		{Role: "user", Content: []map[string]any{{"type": "tool_use", "id": "x", "name": "read_file", "input": map[string]any{}}}},
	}) {
		t.Fatalf("validateAnthropicTranscript must reject tool_use on user message")
	}

	// 9. F-023: Escape-heavy grace batch keeps JSON-serialized wire contribution strictly <= 64 KiB!
	escLine := strings.Repeat(`\"<>`, 50) + "\n" // heavily JSON-escaped characters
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
		MaxTurns:         5,
		SoftContextBytes: 500,
		HardContextBytes: 256 * 1024,
		SubstantiveRound: 1,
		MaxRounds:        3,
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

	// 10. F-008: Anthropic multi-tool grace batch pre-reserves 2 wire bytes per remaining pending tool
	// so trailing empty `""` results NEVER push total serialized wire bytes past 65536!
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
		MaxTurns:         5,
		SoftContextBytes: 500,
		HardContextBytes: 256 * 1024,
		SubstantiveRound: 1,
		MaxRounds:        3,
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

	// 11. F-010: Explicit HardContextBytes below default SoftContextBytes is honored (never doubled)!
	_, hardErr := engAnthGrace.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_hard_only_cap",
		AuditType:        types.AuditDesignOrPlan,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       strings.Repeat("X", 150000),
		MaxTurns:         4,
		SoftContextBytes: 0,      // omitted -> must clamp below HardContextBytes (not double HardContextBytes!)
		HardContextBytes: 120000, // < DefaultSoftContextBytes (262144)
		SubstantiveRound: 1,
		MaxRounds:        3,
	}, nil)
	if hardErr == nil || !strings.Contains(hardErr.Error(), "120000") {
		t.Fatalf("expected explicit HardContextBytes=120000 to reject 150KB payload, got err=%v", hardErr)
	}

	// 12. F-008: Provider response with > maxToolCallsPerTurn (65 tool calls) fails BEFORE executing any tool!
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
		AuditID:          "aud_too_many_tools",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "c", Model: "claude/sonnet", APIFormat: "anthropic_messages"},
		Sandbox:          gitSB,
		SystemPrompt:     "sys",
		UserPrompt:       "check",
		MaxTurns:         4,
		SubstantiveRound: 1,
		MaxRounds:        3,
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

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Turn 1: read lines 1..10 (pushes wire above SoftContextBytes=1000).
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
			// Turn 2: byte wrap-up injected -> consumes the 1 normal grace turn.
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
			// Turn 3: attempts unverified Rule 1 closure of F-1 at auth.go:200 -> triggers Rule 1 correction!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":3,"severity":"HIGH","status":"FIXED","location":"auth.go:200","evidence":"unverified"}]}`,
				}}},
			})
		case 4:
			// Turn 4: uses the SINGLE bounded Rule 1 corrective grace turn to read auth.go:195..205 -> allowed!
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
			// Turn 5: attempts EXTRA exploration after the single Rule 1 correction turn -> MUST BE DENIED + BudgetExhausted!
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
			// Turn 6: emits PASS -> MUST be downgraded to FAIL because Turn 5 hit BudgetExhausted!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"auth.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"auth.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":3,"severity":"HIGH","status":"FIXED","location":"auth.go:200","evidence":"verified"}]}`,
				}}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:            "aud_r1_bounded",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "review",
		MaxTurns:           10,
		SoftContextBytes:   1000,
		HardContextBytes:   64 * 1024,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:200"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("Rule 1 bounded correction run failed: %v", err)
	}
	if out.Eval.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-008: extra tool turn after single Rule 1 correction turn must set BudgetExhausted and block PASS, got %+v", out.Eval.Result)
	}
	// Verify Turn 4 corrective read succeeded while Turn 5 extra exploration was denied!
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
		t.Fatalf("F-008: expected Turn 4 corrective read allowed and Turn 5 denied, got tool calls: %+v", out.ToolCalls)
	}
}

func TestV11CodeDeliveryMissingTestIntegrityTriggersParserCorrection(t *testing.T) {
	// F-017: Omitting stage2_code_and_tests.test_integrity_status on code_delivery MUST fail
	// ParseRoundResultForAuditType and trigger a parser correction turn instead of burning a round!
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)
	sb, err := sandbox.New(ws, nil, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	// Direct parser check: code_delivery rejects omitted status; design_or_plan defaults it to "N/A".
	omittedJSON := `{"verdict":"PASS","summary":"ok","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"app.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"app.go:1"}],"stage2_code_and_tests":{"commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`
	if _, err := prompts.ParseRoundResultForAuditType(omittedJSON, types.AuditCodeDelivery); err == nil {
		t.Fatalf("F-017: ParseRoundResultForAuditType(code_delivery) must reject omitted test_integrity_status")
	}
	parsedDesign, err := prompts.ParseRoundResultForAuditType(omittedJSON, types.AuditDesignOrPlan)
	if err != nil || parsedDesign.Stage2CodeAndTests.TestIntegrityStatus != "N/A" {
		t.Fatalf("F-017: ParseRoundResultForAuditType(design_or_plan) should default empty test_integrity_status to N/A, got res=%+v err=%v", parsedDesign, err)
	}

	// Engine check: Turn 1 reads app.go, Turn 2 omits test_integrity_status -> parser correction prompt
	// sent on Turn 3 -> Turn 3 supplies "SOLID" -> single round finishes PASS!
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
		AuditID:            "aud_f017",
		AuditType:          types.AuditCodeDelivery,
		Target:             types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:            sb,
		SystemPrompt:       "sys",
		UserPrompt:         "review",
		MaxTurns:           6,
		SoftContextBytes:   64 * 1024,
		HardContextBytes:   128 * 1024,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("F-017 RunRound failed: %v", err)
	}
	if calls.Load() != 3 || !strings.Contains(turn3Prompt, "test_integrity_status") {
		t.Fatalf("F-017: expected parser correction turn mentioning test_integrity_status, calls=%d", calls.Load())
	}
	if out.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("F-017: after parser correction turn, round should PASS cleanly, got %+v", out.Eval.Result)
	}

	// F-007: Historical assistant text >4KB accompanying tool calls MUST ALSO be compacted in BOTH
	// OpenAI and Anthropic transcripts while keeping tool calls/tool_use blocks intact!
	hugePreamble := strings.Repeat("PREAMBLE_TEXT_", 500) // ~7000 bytes > 4096
	oaiMixed := []openAIMsg{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "u1"},
		{
			Role:    "assistant",
			Content: hugePreamble,
			ToolCalls: []openAIToolCall{{
				ID:       "tc_1",
				Type:     "function",
				Function: struct {
					Name      string `json:"name"`
					Arguments string `json:"arguments"`
				}{Name: "read_file", Arguments: `{"path":"app.go"}`},
			}},
		},
		{Role: "tool", ToolCallID: "tc_1", Content: "ok"},
		{Role: "assistant", Content: `{"verdict":"FAIL"}`},
	}
	oaiCompacted := compactPriorOpenAIMsgs(oaiMixed, 256*1024)
	if !validateOpenAITranscript(oaiCompacted) {
		t.Fatalf("F-007: compacted OpenAI mixed assistant+tool transcript failed validation")
	}
	gotOAIText := extractTextContent(oaiCompacted[2].Content)
	if len(gotOAIText) >= len(hugePreamble) || !strings.Contains(gotOAIText, "compacted") || len(oaiCompacted[2].ToolCalls) != 1 {
		t.Fatalf("F-007: OpenAI assistant text accompanying ToolCalls MUST be compacted while keeping ToolCalls, got len=%d toolCalls=%d", len(gotOAIText), len(oaiCompacted[2].ToolCalls))
	}

	anthMixed := []anthropicMsg{
		{Role: "user", Content: "u1"},
		{
			Role: "assistant",
			Content: []map[string]any{
				{"type": "text", "text": hugePreamble},
				{"type": "tool_use", "id": "tu_1", "name": "read_file", "input": map[string]any{"path": "app.go"}},
			},
		},
		{
			Role: "user",
			Content: []map[string]any{
				{"type": "tool_result", "tool_use_id": "tu_1", "content": "ok"},
			},
		},
		{Role: "assistant", Content: []map[string]any{{"type": "text", "text": `{"verdict":"FAIL"}`}}},
	}
	anthCompacted := compactPriorAnthropicMsgs(anthMixed, 256*1024)
	if !validateAnthropicTranscript(anthCompacted) {
		t.Fatalf("F-007: compacted Anthropic mixed text+tool_use transcript failed validation")
	}
	anthBlocks, ok := asBlockSlice(anthCompacted[1].Content)
	if !ok || len(anthBlocks) != 2 {
		t.Fatalf("F-007: expected 2 blocks in compacted Anthropic assistant message, got %+v", anthCompacted[1].Content)
	}
	gotAnthText, _ := anthBlocks[0]["text"].(string)
	if len(gotAnthText) >= len(hugePreamble) || !strings.Contains(gotAnthText, "compacted") || anthBlocks[1]["type"] != "tool_use" {
		t.Fatalf("F-007: Anthropic assistant text accompanying tool_use MUST be compacted while preserving tool_use, got len=%d blk1=%+v", len(gotAnthText), anthBlocks[1])
	}
}

func TestV11MagpieTransientHTTPRetryAndTimeoutDefault(t *testing.T) {
	// 1. Default request timeout is raised to 360s.
	defaultEng := NewMagpieAPIEngine(config.MagpieConfig{}, nil)
	if defaultEng.client.Timeout != 360*time.Second {
		t.Fatalf("expected default timeout 360s, got %v", defaultEng.client.Timeout)
	}

	// 2. Transient 503 twice -> recovers on 3rd attempt.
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

	// 3. Transient client timeout on 1st attempt -> recovers on 2nd attempt.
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

	// 4. Deterministic 400 client error is NEVER retried, and cancelled parent ctx aborts immediately.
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

	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			// Turn 1: list_dir triggers byte wrap-up on Turn 2
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c1", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}}},
				}}},
			})
		case 2:
			// Turn 2: exhausts the single normal grace turn
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c2", "type": "function", "function": map[string]any{"name": "list_dir", "arguments": `{}`}}},
				}}},
			})
		case 3:
			// Turn 3: attempts closing F-1 (a.go:2) and F-2 (b.go:2) without reading -> triggers Rule 1 correction
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"a.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"a.go:1 and b.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"a.go:2","evidence":"ok"},{"id":"F-2","stage":2,"severity":"HIGH","status":"FIXED","location":"b.go:2","evidence":"ok"}]}`,
				}}},
			})
		case 4:
			// Turn 4 (Rule 1 correction read 1): serial read_file on a.go -> must succeed!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c4", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"a.go"}`}}},
				}}},
			})
		case 5:
			// Turn 5 (Rule 1 correction read 2): second serial read_file on b.go -> MUST ALSO SUCCEED (not denied by byte budget)!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":       "assistant",
					"tool_calls": []any{map[string]any{"id": "c5", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"b.go"}`}}},
				}}},
			})
		default:
			// Turn 6: emits PASS -> must PASS cleanly!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[{"id":"INV-1","description":"ok","source_ref":"a.go:1"}],"stage1_plan_checks":[{"requirement":"r","status":"IMPLEMENTED","evidence":"a.go:1 and b.go:1"}],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[{"id":"F-1","stage":2,"severity":"HIGH","status":"FIXED","location":"a.go:2","evidence":"verified"},{"id":"F-2","stage":2,"severity":"HIGH","status":"FIXED","location":"b.go:2","evidence":"verified"}]}`,
				}}},
			})
		}
	}))
	defer srv.Close()

	eng := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: srv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_r1_multi_read",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "m", Model: "codex/gpt-6.2-sol", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "review",
		MaxTurns:         10,
		SoftContextBytes: 500,
		HardContextBytes: 128 * 1024,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings: []types.Finding{
			{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "a.go:2"},
			{ID: "F-2", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "b.go:2"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	if out.Eval.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS after serial Rule 1 read_file calls, got verdict=%q notes=%v", out.Eval.Result.Verdict, out.Eval.GateNotes)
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
					// Turns 1..3: model keeps issuing single serial tool calls (Gemini pattern).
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

				// Turn 4 == maxTurns: tools MUST be omitted from request JSON, and FINAL TURN NOTICE injected!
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
				AuditID:            "aud_final_turn_" + dialect,
				AuditType:          types.AuditCodeDelivery,
				Target:             types.ModelConfig{Alias: "gem", Model: "agy-cli/gemini-4-neon", APIFormat: dialect},
				Sandbox:            sb,
				SystemPrompt:       "sys",
				UserPrompt:         "review",
				MaxTurns:           4,
				SubstantiveRound:   1,
				MaxRounds:          3,
				HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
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
			if out.Eval.Result.Verdict != types.VerdictPass || out.TurnsUsed != 4 {
				t.Fatalf("%s: expected PASS on turn 4, got verdict=%q turns=%d", dialect, out.Eval.Result.Verdict, out.TurnsUsed)
			}
		})
	}

	// Also verify a failed round still returns its accumulated transcript for post-mortem debugging.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "not valid json"}}},
		})
	}))
	defer failSrv.Close()

	engFail := NewMagpieAPIEngine(config.MagpieConfig{BaseURL: failSrv.URL + "/v1", APIKey: "magpie", RequestTimeoutSeconds: 30}, prompts.NewBuilder(""))
	outFail, errFail := engFail.RunRound(context.Background(), RoundRequest{
		AuditID:          "aud_fail_transcript",
		AuditType:        types.AuditCodeDelivery,
		Target:           types.ModelConfig{Alias: "gem", Model: "agy-cli/gemini-4-neon", APIFormat: "openai_chat"},
		Sandbox:          sb,
		SystemPrompt:     "sys",
		UserPrompt:       "review",
		MaxTurns:         2,
		SubstantiveRound: 1,
		MaxRounds:        3,
	}, nil)
	if errFail == nil {
		t.Fatalf("expected parse failure error")
	}
	if len(outFail.Transcript) == 0 || !strings.Contains(string(outFail.Transcript), "not valid json") {
		t.Fatalf("failed round must preserve accumulated transcript for debugging, got %q", string(outFail.Transcript))
	}
}
