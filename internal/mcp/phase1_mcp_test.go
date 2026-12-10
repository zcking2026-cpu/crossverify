package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

type phase1FakeEngine struct {
	kind      string
	available []string
	handler   func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error)
}

func (f *phase1FakeEngine) Kind() string {
	if f.kind != "" {
		return f.kind
	}
	return "magpie-api"
}

func (f *phase1FakeEngine) Health(ctx context.Context) engine.EngineHealth {
	avail := f.available
	if len(avail) == 0 {
		avail = []string{"claude/claude-opus-4-6", "codex/gpt-5.4", "antigravity/gemini-2.5-pro"}
	}
	return engine.EngineHealth{
		Reachable:       true,
		AvailableModels: slices.Clone(avail),
	}
}

func (f *phase1FakeEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	return f.handler(ctx, req, onProgress)
}

func mcpTestFileEvidence(t testing.TB, ws, relPath string, startLine, endLine int) types.FileEvidence {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(ws, filepath.FromSlash(relPath)))
	if err != nil {
		t.Fatalf("read %s: %v", relPath, err)
	}
	return types.FileEvidence{
		Path:          relPath,
		StartLine:     startLine,
		EndLine:       endLine,
		Source:        "read_file",
		ContentSHA256: types.SHA256Hex(raw),
	}
}

func mcpValidatedRoundOutcome(
	req engine.RoundRequest,
	res *types.RoundResult,
	ev []types.FileEvidence,
	cmds []types.ExecutedCommandResult,
	warnings []string,
) (engine.RoundOutcome, error) {
	raw, err := json.Marshal(res)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	if req.Validator == nil {
		return engine.RoundOutcome{}, fmt.Errorf("missing req.Validator")
	}
	vr := req.Validator(engine.TurnValidationInput{
		AuditID:          req.AuditID,
		AttemptID:        req.AttemptID,
		Round:            req.Round,
		ReviewerAlias:    req.ReviewerAlias,
		CandidateIndex:   0,
		Turn:             1,
		MaxTurns:         req.MaxTurns,
		RawAssistantText: string(raw),
		Evidence:         ev,
		ExecutedCmds:     cmds,
	})
	if vr.FatalErr != nil {
		return engine.RoundOutcome{}, vr.FatalErr
	}
	if !vr.Accepted {
		return engine.RoundOutcome{}, fmt.Errorf("validator rejected turn: %s", vr.RetryPrompt)
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(raw),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		CitedWorkspacePaths:   vr.CitedWorkspacePaths,
		ExecutedCmds:          cmds,
		Warnings:              warnings,
	}, nil
}

func makePhase1MCPService(t *testing.T, sessDir string, eng engine.ReviewerEngine) (*orchestrator.Service, *session.Store) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "antigravity/gemini-2.5-pro", APIFormat: "openai_chat"},
	}
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	pb := prompts.NewBuilder("")
	reg := engine.NewRegistry()
	reg.Register(eng)
	return orchestrator.New(cfg, store, reg, pb), store
}

func TestCanonicalRPCIDNormalization(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		{name: "int", raw: `1`, want: `1`},
		{name: "int_with_whitespace", raw: `  1  `, want: `1`},
		{name: "float_whole", raw: `1.0`, want: `1`},
		{name: "scientific_whole", raw: `1e2`, want: `100`},
		{name: "negative_zero", raw: `-0.0`, want: `0`},
		{name: "large_int64", raw: `9007199254740993`, want: `9007199254740993`},
		{name: "fraction", raw: `1.50`, want: `1.5`},
		{name: "string_one", raw: `"1"`, want: `"1"`},
		{name: "string_one_whitespace", raw: `  "1"  `, want: `"1"`},
		{name: "string_req_id", raw: `"req-1"`, want: `"req-1"`},
		{name: "string_escaped_unicode", raw: `"req\u002d1"`, want: `"req-1"`},
		{name: "empty_json_string", raw: `""`, want: `""`},
		{name: "null", raw: `null`, want: ``},
		{name: "null_whitespace", raw: ` null `, want: ``},
		{name: "empty_raw", raw: ``, want: ``},
		{name: "whitespace_raw", raw: `   `, want: ``},
		{name: "invalid_json", raw: `{bad`, want: ``},
		{name: "trailing_tokens", raw: `1 2`, want: ``},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := canonicalRPCID(json.RawMessage(tc.raw))
			if got != tc.want {
				t.Fatalf("canonicalRPCID(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}

	if canonicalRPCID(json.RawMessage(`1`)) == canonicalRPCID(json.RawMessage(`"1"`)) {
		t.Fatalf("numeric ID 1 and string ID \"1\" must never collide")
	}
	if canonicalRPCID(json.RawMessage(`"req-1"`)) != canonicalRPCID(json.RawMessage(`"req\u002d1"`)) {
		t.Fatalf("canonically equal escaped string IDs must match")
	}
}

func TestMCPNotificationsCancelledPreClaimAndPostClaim(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	t.Run("pre_claim_aborts_without_creating_durable_audit", func(t *testing.T) {
		ws := t.TempDir()
		// Write a sizeable artifact so even if the goroutine were scheduled early,
		// pre-claim disk hashing cannot beat the synchronous read-loop cancel.
		bigSpec := "# Spec\n" + strings.Repeat("line of specification content\n", 40000)
		if err := os.WriteFile(filepath.Join(ws, "spec.md"), []byte(bigSpec), 0o600); err != nil {
			t.Fatalf("write spec.md: %v", err)
		}

		var engineCalls atomic.Int32
		eng := &phase1FakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				engineCalls.Add(1)
				ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "spec.md", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "should never run",
					DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "spec.md:1"}},
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "spec.md:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
				}
				return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
			},
		}

		sessDir := t.TempDir()
		svc, _ := makePhase1MCPService(t, sessDir, eng)
		srv := NewServer(svc, "2.0.0-phase1")

		// Deterministically synchronize pre-claim cancellation instead of racing disk hashing
		// against the Serve read loop: wait inside the spawned tools/call goroutine until
		// notifications/cancelled cancels its context, then proceed to verify zero durable
		// artifacts or store directories are created.
		var canceledByNotif atomic.Bool
		srv.onBeforeToolCall = func(callCtx context.Context, idKey string) {
			if idKey != `"pre-claim-1"` {
				return
			}
			select {
			case <-callCtx.Done():
				canceledByNotif.Store(true)
			case <-time.After(5 * time.Second):
			}
		}

		startReq, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      "pre-claim-1",
			"method":  "tools/call",
			"params": map[string]any{
				"name": "verify_start",
				"arguments": map[string]any{
					"workspace_path":  ws,
					"objective":       "Pre-claim cancel should not create audit",
					"audit_type":      "design_or_plan",
					"artifact_paths":  []string{"spec.md"},
					"caller_family":   "google",
					"idempotency_key": "mcp-pre-claim-key",
					"wait_seconds":    20,
				},
			},
		})
		if err != nil {
			t.Fatalf("marshal startReq: %v", err)
		}
		cancelNotif, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/cancelled",
			"params": map[string]any{
				"requestId": "pre-claim-1",
				"reason":    "client aborted before claim",
			},
		})
		if err != nil {
			t.Fatalf("marshal cancelNotif: %v", err)
		}

		// Both lines are delivered in a single in-memory reader so Serve synchronously
		// registers inFlight["\"pre-claim-1\""] before spawning the goroutine and immediately
		// cancels it on the very next read-loop iteration.
		in := strings.NewReader(string(startReq) + "\n" + string(cancelNotif) + "\n")
		var out bytes.Buffer
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Serve(ctx, in, &out); err != nil {
			t.Fatalf("Serve: %v", err)
		}
		if !canceledByNotif.Load() {
			t.Fatalf("notifications/cancelled did not cancel in-flight pre-claim request context")
		}

		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if len(lines) != 1 {
			t.Fatalf("expected exactly 1 response frame, got %d: %q", len(lines), out.String())
		}
		var resp map[string]any
		if err := json.Unmarshal([]byte(lines[0]), &resp); err != nil {
			t.Fatalf("unmarshal response: %v (%q)", err, lines[0])
		}
		if resp["id"] != "pre-claim-1" {
			t.Fatalf("expected id='pre-claim-1', got %+v", resp)
		}
		assertMCPToolErrorContains(t, resp, "pre_claim_cancelled", "context canceled")

		entries, err := os.ReadDir(sessDir)
		if err != nil {
			t.Fatalf("ReadDir(%s): %v", sessDir, err)
		}
		if len(entries) != 0 {
			names := make([]string, 0, len(entries))
			for _, ent := range entries {
				names = append(names, ent.Name())
			}
			t.Fatalf("pre-claim notifications/cancelled created durable files in sessions dir: %v", names)
		}
		if engineCalls.Load() != 0 {
			t.Fatalf("expected 0 engine invocations on pre-claim cancel, got %d", engineCalls.Load())
		}

		srv.inFlightMu.Lock()
		remaining := len(srv.inFlight)
		srv.inFlightMu.Unlock()
		if remaining != 0 {
			t.Fatalf("expected empty inFlight map after Serve completion, got %d", remaining)
		}
	})

	t.Run("post_claim_exits_waiter_without_killing_durable_job", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}

		engineEntered := make(chan struct{})
		var enteredOnce sync.Once
		releaseEngine := make(chan struct{})
		t.Cleanup(func() {
			select {
			case <-releaseEngine:
			default:
				close(releaseEngine)
			}
		})
		var engineCalls atomic.Int32
		var jobKilled atomic.Bool

		eng := &phase1FakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				engineCalls.Add(1)
				enteredOnce.Do(func() { close(engineEntered) })
				select {
				case <-releaseEngine:
				case <-ctx.Done():
					jobKilled.Store(true)
					return engine.RoundOutcome{}, ctx.Err()
				}
				ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "durable background job finished cleanly",
					DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Verify post-claim detachment", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
			},
		}

		sessDir := t.TempDir()
		svc, _ := makePhase1MCPService(t, sessDir, eng)
		srv := NewServer(svc, "2.0.0-phase1")
		h := startRawMCPHarness(t, srv)

		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0", "id": 1, "method": "initialize",
			"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
		})
		_, _ = h.readFrame(t)

		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      77,
			"method":  "tools/call",
			"params": map[string]any{
				"name":  "verify_start",
				"_meta": map[string]any{"progressToken": "tok-post-77"},
				"arguments": map[string]any{
					"workspace_path":       ws,
					"objective":            "Verify post-claim detachment",
					"audit_type":           "code_delivery",
					"idempotency_key":      "mcp-post-claim-77",
					"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
					"wait_seconds":         30,
				},
			},
		})

		select {
		case <-engineEntered:
		case <-time.After(5 * time.Second):
			t.Fatalf("engine never entered post-claim round")
		}

		cancelSentAt := time.Now()
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/cancelled",
			"params": map[string]any{
				"requestId": 77,
				"reason":    "waiter cancelled after claim",
			},
		})

		var cancelFrame rpcFrame
		for {
			f, ok := h.readFrame(t)
			if !ok {
				t.Fatalf("unexpected EOF waiting for cancelled id=77")
			}
			if method, _ := f.Raw["method"].(string); method == "notifications/progress" {
				continue
			}
			cancelFrame = f
			break
		}
		if elapsed := time.Since(cancelSentAt); elapsed > 5*time.Second {
			t.Fatalf("cancelled RPC waiter took too long to exit: %v", elapsed)
		}
		if cancelFrame.RawID != "77" {
			t.Fatalf("expected cancelled response for id=77, got %+v", cancelFrame)
		}
		assertMCPToolErrorContains(t, cancelFrame.Raw, "post_claim_waiter_cancelled", "context canceled")

		if jobKilled.Load() {
			t.Fatalf("notifications/cancelled killed the detached durable background job")
		}

		// Release the background engine and verify the durable audit completes PASS on replay.
		close(releaseEngine)

		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      78,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "verify_start",
				"arguments": map[string]any{
					"workspace_path":       ws,
					"objective":            "Verify post-claim detachment",
					"audit_type":           "code_delivery",
					"idempotency_key":      "mcp-post-claim-77",
					"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
					"wait_seconds":         10,
				},
			},
		})
		replayFrame, ok := h.readFrame(t)
		if !ok || replayFrame.RawID != "78" {
			t.Fatalf("expected replay response id=78, got ok=%v frame=%+v", ok, replayFrame)
		}
		replayResp := parseAuditResp(t, replayFrame.Raw)
		if replayResp.Status != types.JobCompleted || replayResp.Verdict != types.VerdictPass {
			t.Fatalf("expected detached durable audit to finish completed PASS, got %+v", replayResp)
		}
		if engineCalls.Load() != 1 {
			t.Fatalf("expected exactly 1 engine call across cancel + replay, got %d", engineCalls.Load())
		}

		// Confirm verify_status on the persisted audit_id also reports completed PASS.
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      79,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "verify_status",
				"arguments": map[string]any{"audit_id": replayResp.AuditID, "detail": "full"},
			},
		})
		statusFrame, ok := h.readFrame(t)
		if !ok || statusFrame.RawID != "79" {
			t.Fatalf("expected status response id=79, got ok=%v frame=%+v", ok, statusFrame)
		}
		statusResp := parseAuditResp(t, statusFrame.Raw)
		if statusResp.Status != types.JobCompleted || statusResp.Verdict != types.VerdictPass {
			t.Fatalf("expected verify_status completed PASS, got %+v", statusResp)
		}
	})

	t.Run("numeric_and_string_ids_do_not_collide_on_cancel", func(t *testing.T) {
		ws := t.TempDir()
		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc IDTest() {}\n"), 0o600); err != nil {
			t.Fatalf("write app.go: %v", err)
		}

		engineEntered := make(chan struct{})
		var enteredOnce sync.Once
		releaseEngine := make(chan struct{})
		t.Cleanup(func() {
			select {
			case <-releaseEngine:
			default:
				close(releaseEngine)
			}
		})

		eng := &phase1FakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				enteredOnce.Do(func() { close(engineEntered) })
				select {
				case <-releaseEngine:
				case <-ctx.Done():
					return engine.RoundOutcome{}, ctx.Err()
				}
				ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "numeric id survived string cancel",
					DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "ID isolation", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
			},
		}

		svc, _ := makePhase1MCPService(t, t.TempDir(), eng)
		srv := NewServer(svc, "2.0.0-phase1")
		h := startRawMCPHarness(t, srv)

		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0", "id": 100, "method": "initialize",
			"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
		})
		_, _ = h.readFrame(t)

		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      101,
			"method":  "tools/call",
			"params": map[string]any{
				"name": "verify_start",
				"arguments": map[string]any{
					"workspace_path":       ws,
					"objective":            "ID isolation",
					"audit_type":           "code_delivery",
					"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
					"wait_seconds":         0,
				},
			},
		})
		startFrame, _ := h.readFrame(t)
		startResp := parseAuditResp(t, startFrame.Raw)
		if startResp.Status != types.JobRunning {
			t.Fatalf("expected running audit, got %+v", startResp)
		}
		<-engineEntered

		// Launch two concurrent verify_status waiters: numeric id=1 and string id="1".
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "verify_status",
				"arguments": map[string]any{"audit_id": startResp.AuditID, "wait_seconds": 30},
			},
		})
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      "1",
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "verify_status",
				"arguments": map[string]any{"audit_id": startResp.AuditID, "wait_seconds": 30},
			},
		})

		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			srv.inFlightMu.Lock()
			_, hasNum := srv.inFlight["1"]
			_, hasStr := srv.inFlight[`"1"`]
			srv.inFlightMu.Unlock()
			if hasNum && hasStr {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}

		// Cancel ONLY string ID "1" — numeric ID 1 must remain active!
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"method":  "notifications/cancelled",
			"params":  map[string]any{"requestId": "1"},
		})

		strFrame, ok := h.readFrame(t)
		if !ok {
			t.Fatalf("unexpected EOF waiting for cancelled string id \"1\"")
		}
		if strFrame.RawID != `"1"` {
			t.Fatalf("expected string id \"1\" cancelled first, got %+v", strFrame)
		}
		assertMCPToolErrorContains(t, strFrame.Raw, "string_id_cancelled", "context canceled")

		srv.inFlightMu.Lock()
		_, numStillInFlight := srv.inFlight["1"]
		srv.inFlightMu.Unlock()
		if !numStillInFlight {
			t.Fatalf("numeric ID 1 was wrongly cancelled by string requestId \"1\"")
		}

		close(releaseEngine)
		numFrame, ok := h.readFrame(t)
		if !ok || numFrame.RawID != "1" {
			t.Fatalf("expected numeric id 1 to complete cleanly, got ok=%v frame=%+v", ok, numFrame)
		}
		numResp := parseAuditResp(t, numFrame.Raw)
		if numResp.Status != types.JobCompleted || numResp.Verdict != types.VerdictPass {
			t.Fatalf("expected numeric id 1 completed PASS, got %+v", numResp)
		}
	})
}

func TestMCPSecretRedactionAcrossResultErrorAndProgress(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	const (
		openAISecret = "sk-proj-1234567890abcdefghijklmnop"
		githubSecret = "ghp_1234567890abcdef123456"
		awsSecret    = "AKIAIOSFODNN7EXAMPLE"
		ovrSecret    = "ovr_1234567890abcdef.sig987654321"
		pemBody      = "MIIEowIBAAKCAQEASecretPrivateKeyBody123456"
		rawPassword  = "SuperSecretPass999"
	)
	sentinels := []string{openAISecret, githubSecret, awsSecret, ovrSecret, pemBody, rawPassword}
	assertNoLeaks := func(t *testing.T, surface, payload string) {
		t.Helper()
		if !strings.Contains(payload, sandbox.RedactionMarker) {
			t.Fatalf("%s: expected redaction marker %q in scrubbed output:\n%s", surface, sandbox.RedactionMarker, payload)
		}
		for _, secret := range sentinels {
			if strings.Contains(payload, secret) {
				t.Fatalf("%s: leaked sentinel secret %q in output:\n%s", surface, secret, payload)
			}
		}
	}

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Auth() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if onProgress != nil {
				onProgress(types.ProgressSnapshot{
					AuditID:  req.AuditID,
					Status:   types.JobRunning,
					Round:    req.Round,
					Turn:     1,
					MaxTurns: 10,
					Activity: fmt.Sprintf("inspecting tokens %s %s %s %s", openAISecret, githubSecret, awsSecret, ovrSecret),
				})
			}
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 2)}
			pemBlock := "-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----"
			res := &types.RoundResult{
				Verdict: types.VerdictFail,
				Summary: fmt.Sprintf("leaked %s and %s", openAISecret, githubSecret),
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "redact secrets", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "No secret leaks", Status: "PARTIAL", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:                     "F-001",
						Stage:                  3,
						Severity:               types.SeverityHigh,
						Status:                 types.StatusOpen,
						Location:               "app.go:1",
						Summary:                fmt.Sprintf("hardcoded %s and %s", awsSecret, ovrSecret),
						Evidence:               fmt.Sprintf(`password="%s" %s`, rawPassword, pemBlock),
						CounterexampleOrImpact: "credential disclosure",
						MinimalFix:             fmt.Sprintf("rotate %s and %s", openAISecret, ovrSecret),
					},
				},
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, []string{"warning leaked " + githubSecret})
		},
	}

	svc, _ := makePhase1MCPService(t, t.TempDir(), eng)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-phase1"))

	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_, _ = h.readFrame(t)

	// 1. Progress notification + verify_start result JSON scrubbing.
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/call",
		"params": map[string]any{
			"name":  "verify_start",
			"_meta": map[string]any{"progressToken": "secret-progress-tok"},
			"arguments": map[string]any{
				"workspace_path":       ws,
				"objective":            "Verify end-to-end secret redaction",
				"audit_type":           "code_delivery",
				"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
				"wait_seconds":         10,
			},
		},
	})

	sawSecretProgress := false
	var startFrame rpcFrame
	for {
		f, ok := h.readFrame(t)
		if !ok {
			t.Fatalf("unexpected EOF reading verify_start response")
		}
		if method, _ := f.Raw["method"].(string); method == "notifications/progress" {
			params, _ := f.Raw["params"].(map[string]any)
			msg, _ := params["message"].(string)
			if strings.Contains(msg, "inspecting tokens") {
				sawSecretProgress = true
				assertNoLeaks(t, "notifications/progress", msg)
			}
			continue
		}
		startFrame = f
		break
	}
	if !sawSecretProgress {
		t.Fatalf("expected notifications/progress carrying scrubbed engine activity")
	}
	if startFrame.RawID != "2" {
		t.Fatalf("expected verify_start frame id=2, got %+v", startFrame)
	}
	startText := extractMCPText(t, startFrame.Raw)
	assertNoLeaks(t, "verify_start result", startText)
	startResp := parseAuditResp(t, startFrame.Raw)
	if startResp.Status != types.JobCompleted || startResp.Verdict != types.VerdictFail {
		t.Fatalf("expected valid parsed FAIL AuditResponse after redaction, got %+v", startResp)
	}

	// 2. verify_status (compact + full) result JSON scrubbing.
	for i, detail := range []string{"compact", "full"} {
		callID := 3 + i
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      callID,
			"method":  "tools/call",
			"params": map[string]any{
				"name":      "verify_status",
				"arguments": map[string]any{"audit_id": startResp.AuditID, "detail": detail},
			},
		})
		f, ok := h.readFrame(t)
		if !ok {
			t.Fatalf("unexpected EOF reading verify_status(%s)", detail)
		}
		txt := extractMCPText(t, f.Raw)
		assertNoLeaks(t, "verify_status("+detail+") result", txt)
		_ = parseAuditResp(t, f.Raw)
	}

	// 3. MCP isError=true payload scrubbing across all four sentinel token types.
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      5,
		"method":  "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "trigger isError redaction",
				"audit_type":     fmt.Sprintf("bad %s %s %s %s", openAISecret, githubSecret, awsSecret, ovrSecret),
			},
		},
	})
	errFrame, ok := h.readFrame(t)
	if !ok || errFrame.RawID != "5" {
		t.Fatalf("expected isError response id=5, got ok=%v frame=%+v", ok, errFrame)
	}
	assertMCPToolErrorContains(t, errFrame.Raw, "isError_secret_redaction", "invalid audit_type")
	assertNoLeaks(t, "tools/call isError", extractMCPText(t, errFrame.Raw))

	// 4. Top-level JSON-RPC error scrubbing.
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      6,
		"method":  fmt.Sprintf("unknown/%s/%s/%s/%s", openAISecret, githubSecret, awsSecret, ovrSecret),
	})
	rpcErrFrame, ok := h.readFrame(t)
	if !ok || rpcErrFrame.RawID != "6" {
		t.Fatalf("expected RPC error response id=6, got ok=%v frame=%+v", ok, rpcErrFrame)
	}
	rpcErrObj, _ := rpcErrFrame.Raw["error"].(map[string]any)
	rpcErrMsg, _ := rpcErrObj["message"].(string)
	assertNoLeaks(t, "rpc error", rpcErrMsg)
}

func TestMCPPhase1AdditiveParamsWiring(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Wire() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	var calls atomic.Int32
	slowEntered := make(chan struct{})
	var slowOnce sync.Once

	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.ReviewerAlias == "baseline" {
				payload := `{"summary":"phase1 baseline","items":[{"id":"REQ-001","title":"Wire","description":"Wire additive params","class":"EXPLICIT"}]}`
				if req.Validator != nil {
					vr := req.Validator(engine.TurnValidationInput{
						Round:            req.Round,
						CandidateIndex:   0,
						Turn:             1,
						MaxTurns:         req.MaxTurns,
						RawAssistantText: payload,
					})
					if !vr.Accepted || vr.FatalErr != nil {
						return engine.RoundOutcome{}, fmt.Errorf("baseline validator rejected: %+v", vr)
					}
				}
				return engine.RoundOutcome{
					WinningCandidateIndex: 0,
					FinalTurn:             1,
					RawAssistantText:      payload,
					UsedModel:             req.Target,
					TurnsUsed:             1,
				}, nil
			}
			if strings.Contains(req.UserPrompt, "SLOW_ATTEMPT_CANCEL_MCP") {
				slowOnce.Do(func() { close(slowEntered) })
				<-ctx.Done()
				return engine.RoundOutcome{}, ctx.Err()
			}
			n := calls.Add(1)
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 2)}
			if n == 1 {
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "round 1 finding for reverify wiring",
					DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Wire additive params", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1", Summary: "needs fix", MinimalFix: "fix it"},
					},
				}
				return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            "round 2 fixed",
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Wire additive params", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"},
				},
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
		},
	}

	svc, store := makePhase1MCPService(t, t.TempDir(), eng)
	send, recv, shutdown := startTestServer(t, svc)
	t.Cleanup(shutdown)

	send(map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_ = recv()

	// 1. verify_models: include_providers=false (omitted) vs include_providers=true, plus explicit-null rejection.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 2, "method": "tools/call",
		"params": map[string]any{"name": "verify_models", "arguments": map[string]any{}},
	})
	var modelsDefault transport.ModelsResponse
	if err := json.Unmarshal([]byte(extractMCPText(t, recv())), &modelsDefault); err != nil {
		t.Fatalf("unmarshal default verify_models: %v", err)
	}
	if len(modelsDefault.Providers) != 0 {
		t.Fatalf("expected Providers omitted by default, got %+v", modelsDefault.Providers)
	}

	send(map[string]any{
		"jsonrpc": "2.0", "id": 3, "method": "tools/call",
		"params": map[string]any{
			"name":      "verify_models",
			"arguments": map[string]any{"include_providers": true, "include_profiles": true},
		},
	})
	var modelsWithProv transport.ModelsResponse
	if err := json.Unmarshal([]byte(extractMCPText(t, recv())), &modelsWithProv); err != nil {
		t.Fatalf("unmarshal include_providers verify_models: %v", err)
	}
	if len(modelsWithProv.Providers) == 0 || !modelsWithProv.Providers[0].Reachable {
		t.Fatalf("expected reachable Providers when include_providers=true, got %+v", modelsWithProv.Providers)
	}

	send(map[string]any{
		"jsonrpc": "2.0", "id": 4, "method": "tools/call",
		"params": map[string]any{"name": "verify_models", "arguments": map[string]any{"include_providers": nil}},
	})
	assertMCPToolErrorContains(t, recv(), "verify_models_null_include_providers", "include_providers must be a boolean")

	send(map[string]any{
		"jsonrpc": "2.0", "id": 5, "method": "tools/call",
		"params": map[string]any{"name": "verify_models", "arguments": map[string]any{"include_profiles": nil}},
	})
	assertMCPToolErrorContains(t, recv(), "verify_models_null_include_profiles", "include_profiles must be a boolean")

	// Seed a real standalone baseline for ws so fail-closed Phase 4 baseline adoption succeeds cleanly.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 50, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_baseline",
			"arguments": map[string]any{
				"action":            "create",
				"workspace_path":    ws,
				"requirements_text": "Wire additive params",
			},
		},
	})
	bslResp, _ := parseBaselineResp(t, recv())
	if bslResp.BaselineID == "" {
		t.Fatalf("expected non-empty baseline_id from verify_baseline(create), got %+v", bslResp)
	}

	// 2. verify_start with Phase 1 additive params: detail="compact", roles, baseline_id, cost_budget_usd, idempotency_key.
	startArgs := map[string]any{
		"workspace_path":       ws,
		"objective":            "Wire additive params",
		"audit_type":           "code_delivery",
		"detail":               "compact",
		"roles":                []string{"security_reviewer"},
		"baseline_id":          bslResp.BaselineID,
		"cost_budget_usd":      1.5,
		"idempotency_key":      "mcp-start-p1",
		"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
		"wait_seconds":         10,
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 6, "method": "tools/call",
		"params": map[string]any{"name": "verify_start", "arguments": startArgs},
	})
	r1 := parseAuditResp(t, recv())
	if r1.Status != types.JobCompleted || r1.Verdict != types.VerdictFail {
		t.Fatalf("expected round 1 FAIL, got %+v", r1)
	}
	if r1.BaselineID != bslResp.BaselineID {
		t.Fatalf("expected r1.BaselineID=%q, got %q", bslResp.BaselineID, r1.BaselineID)
	}
	if r1.CompactSummary == nil || r1.Report != nil {
		t.Fatalf("expected compact verify_start response (CompactSummary != nil, Report == nil), got %+v", r1)
	}
	if !slices.Equal(r1.Roles, []string{"security_reviewer"}) {
		t.Fatalf("expected roles=[security_reviewer], got %v", r1.Roles)
	}

	// Idempotent replay of verify_start returns same AuditID without calling engine again.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 7, "method": "tools/call",
		"params": map[string]any{"name": "verify_start", "arguments": startArgs},
	})
	r1Replay := parseAuditResp(t, recv())
	if r1Replay.AuditID != r1.AuditID || calls.Load() != 1 {
		t.Fatalf("expected verify_start idempotency replay of %s with 1 call, got id=%s calls=%d", r1.AuditID, r1Replay.AuditID, calls.Load())
	}

	// 3. verify_reverify with Phase 1 additive params: detail="compact", cost_budget_usd, idempotency_key.
	revArgs := map[string]any{
		"audit_id":             r1.AuditID,
		"author_response":      "fixed F-001",
		"detail":               "compact",
		"cost_budget_usd":      2.0,
		"idempotency_key":      "mcp-rev-p1",
		"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
		"wait_seconds":         10,
	}
	send(map[string]any{
		"jsonrpc": "2.0", "id": 8, "method": "tools/call",
		"params": map[string]any{"name": "verify_reverify", "arguments": revArgs},
	})
	r2 := parseAuditResp(t, recv())
	if r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass || r2.Round != 2 {
		t.Fatalf("expected round 2 PASS, got %+v", r2)
	}
	if r2.CompactSummary == nil || r2.Report != nil {
		t.Fatalf("expected compact verify_reverify response, got %+v", r2)
	}

	// Replay verify_reverify with same idempotency_key does not invoke engine again.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 9, "method": "tools/call",
		"params": map[string]any{"name": "verify_reverify", "arguments": revArgs},
	})
	r2Replay := parseAuditResp(t, recv())
	if r2Replay.Round != 2 || calls.Load() != 2 {
		t.Fatalf("expected verify_reverify replay at round 2 with 2 calls, got round=%d calls=%d", r2Replay.Round, calls.Load())
	}

	// 4. verify_cancel with attempt_id & idempotency_key routed through CancelWithRequest.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 10, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_start",
			"arguments": map[string]any{
				"workspace_path": ws,
				"objective":      "SLOW_ATTEMPT_CANCEL_MCP",
				"audit_type":     "code_delivery",
				"wait_seconds":   0,
			},
		},
	})
	slowResp := parseAuditResp(t, recv())
	if slowResp.Status != types.JobRunning {
		t.Fatalf("expected slow audit running, got %+v", slowResp)
	}
	select {
	case <-slowEntered:
	case <-time.After(5 * time.Second):
		t.Fatalf("slow audit never entered engine")
	}

	diskSess, err := store.Load(slowResp.AuditID)
	if err != nil || diskSess.ActiveAttempt == nil || diskSess.ActiveAttempt.AttemptID == "" {
		t.Fatalf("expected active attempt on disk for %s, got sess=%+v err=%v", slowResp.AuditID, diskSess, err)
	}
	realAttemptID := diskSess.ActiveAttempt.AttemptID

	// Stale/wrong attempt_id must NOT cancel the live attempt!
	send(map[string]any{
		"jsonrpc": "2.0", "id": 11, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_cancel",
			"arguments": map[string]any{
				"audit_id":        slowResp.AuditID,
				"attempt_id":      "att_stale_mismatch",
				"idempotency_key": "mcp-cancel-stale",
			},
		},
	})
	staleCancelResp := parseAuditResp(t, recv())
	if staleCancelResp.Status != types.JobRunning {
		t.Fatalf("stale attempt_id verify_cancel must leave job running, got %+v", staleCancelResp)
	}

	// Matching attempt_id + idempotency_key cancels cleanly.
	send(map[string]any{
		"jsonrpc": "2.0", "id": 12, "method": "tools/call",
		"params": map[string]any{
			"name": "verify_cancel",
			"arguments": map[string]any{
				"audit_id":        slowResp.AuditID,
				"attempt_id":      realAttemptID,
				"idempotency_key": "mcp-cancel-real",
			},
		},
	})
	realCancelResp := parseAuditResp(t, recv())
	if realCancelResp.Status != types.JobCancelled {
		t.Fatalf("matching attempt_id verify_cancel expected cancelled, got %+v", realCancelResp)
	}
}

func TestMCPFastEngineProgressSubscribedBeforeLaunch(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Fast() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if onProgress != nil {
				onProgress(types.ProgressSnapshot{
					AuditID:  req.AuditID,
					Status:   types.JobRunning,
					Round:    req.Round,
					Turn:     1,
					MaxTurns: 4,
					Activity: fmt.Sprintf("instant-round-%d sk-proj-1234567890abcdefghijklmnop", req.Round),
				})
			}
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 2)}
			verdict := types.VerdictFail
			var findings []types.Finding
			if req.Round >= 2 {
				verdict = types.VerdictPass
				findings = []types.Finding{{
					ID:                     "F-001",
					Stage:                  3,
					Severity:               types.SeverityMedium,
					Status:                 types.StatusFixed,
					Location:               "app.go:1",
					Summary:                "fast fail fixed",
					Evidence:               "app.go:1",
					CounterexampleOrImpact: "resolved",
					MinimalFix:             "applied",
				}}
			} else {
				findings = []types.Finding{{
					ID:                     "F-001",
					Stage:                  3,
					Severity:               types.SeverityMedium,
					Status:                 types.StatusOpen,
					Location:               "app.go:1",
					Summary:                "fast fail",
					Evidence:               "app.go:1",
					CounterexampleOrImpact: "needs round 2",
					MinimalFix:             "fix",
				}}
			}
			res := &types.RoundResult{
				Verdict: verdict,
				Summary: "instant round",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "fast progress", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           findings,
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
		},
	}

	svc, _ := makePhase1MCPService(t, t.TempDir(), eng)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-phase1"))
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_, _ = h.readFrame(t)

	nextID := 2
	for iter := 0; iter < 5; iter++ {
		startID := nextID
		nextID++
		tokStart := fmt.Sprintf("fast-start-%d", iter)
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0", "id": startID, "method": "tools/call",
			"params": map[string]any{
				"name":  "verify_start",
				"_meta": map[string]any{"progressToken": tokStart},
				"arguments": map[string]any{
					"workspace_path":       ws,
					"objective":            fmt.Sprintf("fast progress iter %d", iter),
					"audit_type":           "code_delivery",
					"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
					"wait_seconds":         10,
				},
			},
		})
		sawStartProg := false
		var startResp transport.AuditResponse
		for {
			f, ok := h.readFrame(t)
			if !ok {
				t.Fatalf("iter %d: EOF waiting for verify_start", iter)
			}
			if method, _ := f.Raw["method"].(string); method == "notifications/progress" {
				params, _ := f.Raw["params"].(map[string]any)
				msg, _ := params["message"].(string)
				if params["progressToken"] == tokStart && strings.Contains(msg, "instant-round-1") && strings.Contains(msg, sandbox.RedactionMarker) && !strings.Contains(msg, "sk-proj-") {
					sawStartProg = true
				}
				continue
			}
			startResp = parseAuditResp(t, f.Raw)
			break
		}
		if !sawStartProg {
			t.Fatalf("iter %d: verify_start dropped instant engine progress notification", iter)
		}

		if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(fmt.Sprintf("package app\nfunc Fast() int { return %d }\n", iter+1)), 0o600); err != nil {
			t.Fatalf("iter %d: update app.go: %v", iter, err)
		}

		revID := nextID
		nextID++
		tokRev := fmt.Sprintf("fast-rev-%d", iter)
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0", "id": revID, "method": "tools/call",
			"params": map[string]any{
				"name":  "verify_reverify",
				"_meta": map[string]any{"progressToken": tokRev},
				"arguments": map[string]any{
					"audit_id":             startResp.AuditID,
					"author_response":      "fixed",
					"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
					"wait_seconds":         10,
				},
			},
		})
		sawRevProg := false
		for {
			f, ok := h.readFrame(t)
			if !ok {
				t.Fatalf("iter %d: EOF waiting for verify_reverify", iter)
			}
			if method, _ := f.Raw["method"].(string); method == "notifications/progress" {
				params, _ := f.Raw["params"].(map[string]any)
				msg, _ := params["message"].(string)
				if params["progressToken"] == tokRev && strings.Contains(msg, "instant-round-2") && strings.Contains(msg, sandbox.RedactionMarker) && !strings.Contains(msg, "sk-proj-") {
					sawRevProg = true
				}
				continue
			}
			revResp := parseAuditResp(t, f.Raw)
			if revResp.Verdict != types.VerdictPass {
				t.Fatalf("iter %d: verify_reverify expected PASS, got %+v", iter, revResp)
			}
			break
		}
		if !sawRevProg {
			t.Fatalf("iter %d: verify_reverify dropped instant engine progress notification", iter)
		}
	}
}
