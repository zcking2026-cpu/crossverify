package engine

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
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
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestRetryAfterParsingFullJitterAndCircuitBreakerStateMachine(t *testing.T) {
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

	if d, ok := ParseRetryAfter("5", now); !ok || d != 5*time.Second {
		t.Fatalf("ParseRetryAfter(\"5\") = (%v, %v), want (5s, true)", d, ok)
	}
	if d, ok := ParseRetryAfter("0", now); !ok || d != 1*time.Second {
		t.Fatalf("ParseRetryAfter(\"0\") = (%v, %v), want clamped (1s, true)", d, ok)
	}
	if d, ok := ParseRetryAfter("120", now); !ok || d != 60*time.Second {
		t.Fatalf("ParseRetryAfter(\"120\") = (%v, %v), want clamped (60s, true)", d, ok)
	}
	httpDate := now.Add(15 * time.Second).Format(http.TimeFormat)
	if d, ok := ParseRetryAfter(httpDate, now); !ok || d != 15*time.Second {
		t.Fatalf("ParseRetryAfter(httpDate) = (%v, %v), want (15s, true)", d, ok)
	}
	if _, ok := ParseRetryAfter("garbage", now); ok {
		t.Fatalf("expected invalid Retry-After to return ok=false")
	}

	if d := FullJitterBackoff(2, 100*time.Millisecond, 1*time.Second, func() float64 { return 0.5 }); d != 200*time.Millisecond {
		t.Fatalf("FullJitterBackoff = %v, want 200ms", d)
	}
	if d := FullJitterBackoff(100, 100*time.Millisecond, 2*time.Second, func() float64 { return 1.0 }); d != 2*time.Second {
		t.Fatalf("FullJitterBackoff overflow clamp = %v, want 2s", d)
	}

	// CircuitBreaker: CLOSED -> OPEN -> HALF_OPEN -> OPEN (probe fail) -> HALF_OPEN -> CLOSED (probe success)
	curNow := now
	cb := NewCircuitBreaker(3, 30*time.Second, func() time.Time { return curNow })
	if cb.State() != CircuitClosed {
		t.Fatalf("initial state = %s, want CLOSED", cb.State())
	}
	cb.RecordFailure()
	cb.RecordFailure()
	if cb.State() != CircuitClosed {
		t.Fatalf("expected CLOSED after 2 failures (<3), got %s", cb.State())
	}
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Fatalf("expected OPEN after 3 consecutive failures, got %s", cb.State())
	}
	if err := cb.Allow(); !errors.Is(err, ErrCircuitOpen) || !IsFailoverEligible(err) {
		t.Fatalf("expected ErrCircuitOpen failover-eligible while open, got %v", err)
	}

	curNow = curNow.Add(31 * time.Second)
	if cb.State() != CircuitHalfOpen {
		t.Fatalf("expected HALF_OPEN after cooldown, got %s", cb.State())
	}
	if err := cb.Allow(); err != nil {
		t.Fatalf("expected single HALF_OPEN probe allowed, got %v", err)
	}
	if err := cb.Allow(); !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("expected concurrent second probe rejected while HALF_OPEN probe in flight, got %v", err)
	}
	// Probe fails -> re-opens immediately
	cb.RecordFailure()
	if cb.State() != CircuitOpen {
		t.Fatalf("expected failed HALF_OPEN probe to re-open circuit, got %s", cb.State())
	}

	curNow = curNow.Add(31 * time.Second)
	if err := cb.Allow(); err != nil {
		t.Fatalf("expected 2nd HALF_OPEN probe allowed, got %v", err)
	}
	cb.RecordSuccess()
	if cb.State() != CircuitClosed {
		t.Fatalf("expected successful probe to close circuit, got %s", cb.State())
	}

	// Verify IsFailoverEligible matrix
	for _, elig := range []error{
		&ProviderError{HTTPStatus: 429},
		&ProviderError{HTTPStatus: 403},
		&ProviderError{HTTPStatus: 502},
		ErrCircuitOpen,
		io.ErrUnexpectedEOF,
		&net.DNSError{Err: "lookup failed"},
		context.DeadlineExceeded,
	} {
		if !IsFailoverEligible(elig) {
			t.Fatalf("expected IsFailoverEligible(%v) = true", elig)
		}
	}
	for _, nonElig := range []error{
		context.Canceled,
		ErrEgressPolicyDenied,
		ErrRedirectBlocked,
		ErrCostBudgetExceeded,
		ErrProviderBillingBoundViolated,
		ErrUnboundedGatewayBilling,
		ErrUnknownModelPricing,
		&ProviderError{HTTPStatus: 400},
	} {
		if IsFailoverEligible(nonElig) {
			t.Fatalf("expected IsFailoverEligible(%v) = false", nonElig)
		}
	}
}

func TestRateLimit429RetryAfterAndHeterogeneousTransportFailover(t *testing.T) {
	sb := makeTempWorkspace(t)
	var p1Calls atomic.Int32
	srvPrimary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := p1Calls.Add(1)
		if n == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = w.Write([]byte(`{"error":"slow down"}`))
			return
		}
		// 2nd call hits EOF after 429 retry -> triggers transport failover to heterogeneous Ollama/Anthropic fallback
		if hj, ok := w.(http.Hijacker); ok {
			if conn, _, err := hj.Hijack(); err == nil {
				_ = conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srvPrimary.Close()

	var fbCalls atomic.Int32
	srvFallback := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fbCalls.Add(1)
		if r.URL.Path != "/api/chat" {
			t.Fatalf("expected heterogeneous fallback to hit Ollama /api/chat, got %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"done":              true,
			"prompt_eval_count": 40,
			"eval_count":        15,
			"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","summary":"fallback ok","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			},
		})
	}))
	defer srvFallback.Close()

	cfg := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"oai_resp": {
				Type:      config.ProviderTypeOpenAICompat,
				BaseURL:   srvPrimary.URL + "/v1",
				APIKey:    "k",
				APIFormat: config.APIFormatOpenAIResponses,
			},
			"oll_fb": {
				Type:    config.ProviderTypeOllama,
				BaseURL: srvFallback.URL,
			},
		},
	}
	eng := NewMultiProviderEngine(cfg, nil)
	eng.maxHTTPRetries = 1
	eng.retryBackoffBase = 5 * time.Millisecond

	start := time.Now()
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_het_fb",
		AuditType:       types.AuditCodeDelivery,
		Target:          types.ModelConfig{Alias: "oai", Provider: "oai_resp", Model: "gpt-5", APIFormat: config.APIFormatOpenAIResponses},
		FallbackTargets: []types.ModelConfig{{Alias: "oll", Provider: "oll_fb", Model: "qwen2.5"}},
		AllowFailover:   true,
		Sandbox:         sb,
		SystemPrompt:    "sys",
		UserPrompt:      "check",
		Round:           1,
		MaxTurns:        4,
	}, nil)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected heterogeneous failover to succeed, got %v", err)
	}
	if p1Calls.Load() != 2 || fbCalls.Load() != 1 || out.WinningCandidateIndex != 1 || out.UsedModel.Alias != "oll" {
		t.Fatalf("unexpected failover counts/outcome: p1=%d fb=%d out=%+v", p1Calls.Load(), fbCalls.Load(), out)
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("expected 429 Retry-After=1s to be honored before retry, elapsed=%v", elapsed)
	}
}

func TestDigestBoundWarmResumeAndColdStartOnMismatch(t *testing.T) {
	sb := makeTempWorkspace(t)
	var sawR1Marker atomic.Bool

	makeServer := func() *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			sawR1Marker.Store(strings.Contains(string(body), "ROUND1_UNIQUE_PROMPT_TOKEN"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}))
	}

	srv1 := makeServer()
	defer srv1.Close()
	srv2 := makeServer()
	defer srv2.Close()

	cfg1 := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"oai": {
				Type:            config.ProviderTypeOpenAICompat,
				BaseURL:         srv1.URL + "/v1",
				APIKey:          "k",
				RoutingIdentity: "route-A",
			},
		},
	}
	eng1 := NewMultiProviderEngine(cfg1, nil)
	model := types.ModelConfig{Alias: "m", Provider: "oai", Model: "gpt-5", APIFormat: config.APIFormatOpenAIChat}
	r1Out, err := eng1.RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_bind",
		AuditType:    types.AuditCodeDelivery,
		Target:       model,
		Sandbox:      sb,
		SystemPrompt: "sys",
		UserPrompt:   "ROUND1_UNIQUE_PROMPT_TOKEN",
		Round:        1,
		MaxTurns:     3,
	}, nil)
	if err != nil {
		t.Fatalf("Round 1 failed: %v", err)
	}
	validBinding := &types.TranscriptRecipientBinding{
		Identity:             r1Out.RecipientIdentity,
		TranscriptSHA256:     r1Out.TranscriptSHA256,
		TranscriptGeneration: 1,
	}

	// 1. Exact match -> warm resume succeeds (ROUND1_UNIQUE_PROMPT_TOKEN present on wire!)
	sawR1Marker.Store(false)
	_, err = eng1.RunRound(context.Background(), RoundRequest{
		AuditID:               "aud_bind",
		AuditType:             types.AuditCodeDelivery,
		Target:                model,
		Sandbox:               sb,
		SystemPrompt:          "sys",
		UserPrompt:            "round 2",
		Round:                 2,
		PriorTranscript:       r1Out.Transcript,
		PriorDialect:          r1Out.Dialect,
		PriorRecipientBinding: validBinding,
		MaxTurns:              3,
	}, nil)
	if err != nil || !sawR1Marker.Load() {
		t.Fatalf("expected warm resume when all 5 fields + SHA-256 + generation match; err=%v sawR1=%v", err, sawR1Marker.Load())
	}

	// 2. Endpoint change -> forces ColdStart!
	cfgEndpointChanged := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"oai": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv2.URL + "/v1", APIKey: "k", RoutingIdentity: "route-A"},
		},
	}
	sawR1Marker.Store(false)
	outEP, err := NewMultiProviderEngine(cfgEndpointChanged, nil).RunRound(context.Background(), RoundRequest{
		AuditID: "aud_bind", AuditType: types.AuditCodeDelivery, Target: model, Sandbox: sb,
		SystemPrompt: "sys", UserPrompt: "round 2", Round: 2,
		PriorTranscript: r1Out.Transcript, PriorRecipientBinding: validBinding, MaxTurns: 3,
	}, nil)
	if err != nil || sawR1Marker.Load() || len(outEP.Warnings) == 0 {
		t.Fatalf("endpoint change must force ColdStart with warning; err=%v sawR1=%v warnings=%v", err, sawR1Marker.Load(), outEP.Warnings)
	}

	// 3. RoutingIdentity change -> forces ColdStart!
	cfgRouteChanged := &config.Config{
		Providers: map[string]config.ProviderConfig{
			"oai": {Type: config.ProviderTypeOpenAICompat, BaseURL: srv1.URL + "/v1", APIKey: "k", RoutingIdentity: "route-B"},
		},
	}
	sawR1Marker.Store(false)
	if _, err := NewMultiProviderEngine(cfgRouteChanged, nil).RunRound(context.Background(), RoundRequest{
		AuditID: "aud_bind", AuditType: types.AuditCodeDelivery, Target: model, Sandbox: sb,
		SystemPrompt: "sys", UserPrompt: "round 2", Round: 2,
		PriorTranscript: r1Out.Transcript, PriorRecipientBinding: validBinding, MaxTurns: 3,
	}, nil); err != nil || sawR1Marker.Load() {
		t.Fatalf("routing_identity change must force ColdStart; err=%v sawR1=%v", err, sawR1Marker.Load())
	}

	// 4. Tampered / split-file transcript SHA-256 mismatch -> forces ColdStart!
	tamperedTranscript := append([]byte(nil), r1Out.Transcript...)
	tamperedTranscript = []byte(strings.Replace(string(tamperedTranscript), "ROUND1_UNIQUE_PROMPT_TOKEN", "TAMPERED_PROMPT_TOKEN", 1))
	sawR1Marker.Store(false)
	if _, err := eng1.RunRound(context.Background(), RoundRequest{
		AuditID: "aud_bind", AuditType: types.AuditCodeDelivery, Target: model, Sandbox: sb,
		SystemPrompt: "sys", UserPrompt: "round 2", Round: 2,
		PriorTranscript: tamperedTranscript, PriorRecipientBinding: validBinding, MaxTurns: 3,
	}, nil); err != nil || sawR1Marker.Load() || strings.Contains(string(tamperedTranscript), "ROUND1_UNIQUE_PROMPT_TOKEN") {
		t.Fatalf("tampered transcript digest mismatch must force ColdStart; err=%v", err)
	}

	// 5. Missing binding -> forces ColdStart!
	sawR1Marker.Store(false)
	if _, err := eng1.RunRound(context.Background(), RoundRequest{
		AuditID: "aud_bind", AuditType: types.AuditCodeDelivery, Target: model, Sandbox: sb,
		SystemPrompt: "sys", UserPrompt: "round 2", Round: 2,
		PriorTranscript: r1Out.Transcript, PriorRecipientBinding: nil, MaxTurns: 3,
	}, nil); err != nil || sawR1Marker.Load() {
		t.Fatalf("nil PriorRecipientBinding must force ColdStart; err=%v sawR1=%v", err, sawR1Marker.Load())
	}
}

func TestReadOnlyToolMemoizationAndVerifyNoMemoAndFailoverCarriedCmdsAndSecretScrub(t *testing.T) {
	ws := t.TempDir()
	counterFile := filepath.Join(ws, "verify_count.txt")
	targetFile := filepath.Join(ws, "code.go")
	_ = os.WriteFile(targetFile, []byte("package app\n// version_one\n// sk-live-secretfile999999999999999\n"), 0o600)

	// Init git repo so git_status works cleanly for memoization check.
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", ws}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, string(out))
		}
	}
	runGit("init")
	runGit("config", "user.email", "t@e.com")
	runGit("config", "user.name", "T")
	runGit("add", "code.go")
	runGit("commit", "-m", "init")

	// Trusted verify script that increments counterFile on each invocation and fails (exit 1).
	trustedCmds := map[string]types.VerifyCommand{
		"count_fail": {
			Cmd: []string{"go", "version"},
		},
	}
	// Use a real script via sh or python/go? On Windows + Unix, write a tiny go tool or use `git status`?
	// Even better: write a counter script using `go test` or a small helper? Wait: `go run` works everywhere Go is installed!
	helperGo := filepath.Join(ws, "cmd_helper.go")
	_ = os.WriteFile(helperGo, []byte(`package main
import (
	"fmt"
	"os"
)
func main() {
	b, _ := os.ReadFile("verify_count.txt")
	next := len(b) + 1
	_ = os.WriteFile("verify_count.txt", append(b, 'x'), 0o600)
	fmt.Printf("RUN_%d sk-live-cmdsecret123456789012345\n", next)
	os.Exit(1)
}
`), 0o600)
	trustedCmds["count_fail"] = types.VerifyCommand{
		Cmd:            []string{"go", "run", "cmd_helper.go"},
		TimeoutSeconds: 30,
	}

	sb, err := sandbox.New(ws, trustedCmds, nil)
	if err != nil {
		t.Fatalf("sandbox.New: %v", err)
	}

	// Part A: Read-only tool memoization + file invalidation + run_verify_command NEVER memoized
	var memoTurn atomic.Int32
	var sawWireBytes strings.Builder
	srvMemo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		sawWireBytes.Write(body)
		n := memoTurn.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch n {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "m1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"code.go","start_line":1}`}},
						map[string]any{"id": "m2", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"count_fail"}`}},
					},
				}}},
			})
		case 2:
			// Equivalent JSON key ordering {"start_line":1,"path":"code.go"} hits memo cache (before file edit),
			// while second run_verify_command MUST execute again!
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "m3", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"start_line":1,"path":"code.go"}`}},
						map[string]any{"id": "m4", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"count_fail"}`}},
					},
				}}},
			})
		case 3:
			// Mutate code.go on disk -> snapshotKey invalidates and reads version_two!
			_ = os.WriteFile(targetFile, []byte("package app\n// version_two_updated_content\n"), 0o600)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{
						map[string]any{"id": "m5", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"code.go","start_line":1}`}},
					},
				}}},
			})
		default:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role":    "assistant",
					"content": `{"verdict":"FAIL","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
				}}},
			})
		}
	}))
	defer srvMemo.Close()

	var memoHits atomic.Int32
	eng := NewMultiProviderEngine(&config.Config{
		Providers: map[string]config.ProviderConfig{
			"oai": {Type: config.ProviderTypeOpenAICompat, BaseURL: srvMemo.URL + "/v1", APIKey: "k"},
		},
	}, nil)
	eng.onToolMemoHitForTest = func(tool string) {
		if tool == "read_file" {
			memoHits.Add(1)
		}
	}
	out, err := eng.RunRound(context.Background(), RoundRequest{
		AuditID:      "aud_memo",
		AuditType:    types.AuditCodeDelivery,
		Target:       types.ModelConfig{Alias: "oai", Provider: "oai", Model: "gpt-5"},
		Sandbox:      sb,
		SystemPrompt: "sys sk-live-syssecret12345678901234",
		UserPrompt:   "user ghp_userSecretToken12345678901234",
		Round:        1,
		MaxTurns:     8,
	}, nil)
	if err != nil {
		t.Fatalf("RunRound failed: %v", err)
	}
	if memoHits.Load() != 1 {
		t.Fatalf("expected exactly 1 read_file memoization hit (Turn 2 hit, Turn 3 invalidated by edit), got %d", memoHits.Load())
	}
	countBytes, _ := os.ReadFile(counterFile)
	if len(countBytes) != 2 {
		t.Fatalf("run_verify_command must NEVER be memoized: expected 2 executions, got %d", len(countBytes))
	}
	wireAll := sawWireBytes.String()
	if !strings.Contains(wireAll, "version_two_updated_content") {
		t.Fatalf("expected modified file to invalidate read_file memoization and deliver version_two_updated_content")
	}
	// Outbound secret redaction sentinel check across UserPrompt, SystemPrompt, file read, cmd output, and persisted transcript!
	for _, secret := range []string{
		"sk-live-secretfile999999999999999",
		"sk-live-cmdsecret123456789012345",
		"sk-live-syssecret12345678901234",
		"ghp_userSecretToken12345678901234",
	} {
		if strings.Contains(wireAll, secret) {
			t.Fatalf("raw secret %q leaked onto HTTP wire!", secret)
		}
		if strings.Contains(string(out.Transcript), secret) {
			t.Fatalf("raw secret %q persisted in Transcript!", secret)
		}
	}

	// Part B: Cross-candidate CarriedFailedCmds propagation on failover
	var pTurns atomic.Int32
	srvFailCand := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := pTurns.Add(1)
		if n == 1 {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []any{map[string]any{"message": map[string]any{
					"role": "assistant",
					"tool_calls": []any{map[string]any{
						"id": "vc_1", "type": "function", "function": map[string]any{"name": "run_verify_command", "arguments": `{"command_id":"count_fail"}`},
					}},
				}}},
			})
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"primary died after running verify command"}`))
	}))
	defer srvFailCand.Close()

	srvBackup := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []any{map[string]any{"message": map[string]any{
				"role":    "assistant",
				"content": `{"verdict":"PASS","derived_invariants":[],"stage1_plan_checks":[],"stage2_code_and_tests":{"test_integrity_status":"SOLID","commands_run":[],"requested_host_commands":[]},"stage3_security_invariants":{},"findings":[]}`,
			}}},
		})
	}))
	defer srvBackup.Close()

	engFB := NewMultiProviderEngine(&config.Config{
		Providers: map[string]config.ProviderConfig{
			"p_fail": {Type: config.ProviderTypeOpenAICompat, BaseURL: srvFailCand.URL + "/v1", APIKey: "k"},
			"p_ok":   {Type: config.ProviderTypeOpenAICompat, BaseURL: srvBackup.URL + "/v1", APIKey: "k"},
		},
	}, nil)
	engFB.maxHTTPRetries = 0
	var validatorCarried []types.ExecutedCommandResult
	outFB, err := engFB.RunRound(context.Background(), RoundRequest{
		AuditID:         "aud_carried_fb",
		AuditType:       types.AuditCodeDelivery,
		Target:          types.ModelConfig{Alias: "m_fail", Provider: "p_fail", Model: "gpt-5"},
		FallbackTargets: []types.ModelConfig{{Alias: "m_ok", Provider: "p_ok", Model: "gpt-5"}},
		AllowFailover:   true,
		Sandbox:         sb,
		SystemPrompt:    "sys",
		UserPrompt:      "check",
		Round:           1,
		MaxTurns:        5,
		Validator: func(in TurnValidationInput) TurnValidationResult {
			validatorCarried = in.CarriedFailedCmds
			return TurnValidationResult{Accepted: true}
		},
	}, nil)
	if err != nil {
		t.Fatalf("failover RunRound failed: %v", err)
	}
	if len(validatorCarried) != 1 || validatorCarried[0].CommandID != "count_fail" || validatorCarried[0].ExitCode != 1 {
		t.Fatalf("expected backup candidate validator to see CarriedFailedCmds from failed candidate 0, got %+v", validatorCarried)
	}
	if len(outFB.CarriedFailedCmds) != 1 || outFB.CarriedFailedCmds[0].CommandID != "count_fail" {
		t.Fatalf("expected RoundOutcome.CarriedFailedCmds to preserve failed command across failover, got %+v", outFB.CarriedFailedCmds)
	}
}
