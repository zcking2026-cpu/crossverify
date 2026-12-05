package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/collab"
	"crossverify/internal/engine"
	"crossverify/internal/sandbox"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func mcpValidatedDebateOutcome(
	req engine.RoundRequest,
	turn *collab.DebateTurnOutput,
	ev []types.FileEvidence,
	cmds []types.ExecutedCommandResult,
) (engine.RoundOutcome, error) {
	raw, err := json.Marshal(turn)
	if err != nil {
		return engine.RoundOutcome{}, err
	}
	if req.Validator == nil {
		return engine.RoundOutcome{}, fmt.Errorf("missing req.Validator for debate turn")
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
		return engine.RoundOutcome{}, fmt.Errorf("debate validator rejected turn: %s", vr.RetryPrompt)
	}
	return engine.RoundOutcome{
		WinningCandidateIndex: 0,
		FinalTurn:             1,
		RawAssistantText:      string(raw),
		UsedModel:             req.Target,
		TurnsUsed:             1,
		InspectedEvidence:     ev,
		ExecutedCmds:          cmds,
	}, nil
}

func parseDiscussResp(t *testing.T, msg map[string]any) (transport.DiscussResponse, string) {
	t.Helper()
	if res, _ := msg["result"].(map[string]any); res != nil && res["isError"] == true {
		t.Fatalf("unexpected verify_discuss isError=true: %+v", msg)
	}
	txt := extractMCPText(t, msg)
	var dr transport.DiscussResponse
	if err := json.Unmarshal([]byte(txt), &dr); err != nil {
		t.Fatalf("unmarshal DiscussResponse from %q: %v", txt, err)
	}
	return dr, txt
}

func TestPhase2MCPVerifyDiscussOverStdio(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	const (
		openAISecret = "sk-proj-1234567890abcdefghijklmnop"
		githubSecret = "ghp_1234567890abcdef123456"
		awsSecret    = "AKIAIOSFODNN7EXAMPLE"
		ovrSecret    = "ovr_1234567890abcdef.sig987654321"
	)
	allSentinels := []string{openAISecret, githubSecret, awsSecret, ovrSecret}
	assertRedacted := func(t *testing.T, label, payload string) {
		t.Helper()
		if !strings.Contains(payload, sandbox.RedactionMarker) {
			t.Fatalf("%s: expected redaction marker %q in scrubbed payload:\n%s", label, sandbox.RedactionMarker, payload)
		}
		for _, sec := range allSentinels {
			if strings.Contains(payload, sec) {
				t.Fatalf("%s: leaked sentinel secret %q in payload:\n%s", label, sec, payload)
			}
		}
	}

	ws := t.TempDir()
	appSrc := "package app\nfunc Handle(tok *string) string {\n\treturn *tok\n}\n"
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(appSrc), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	var phase atomic.Int32
	phase.Store(1)
	var rebutCalls atomic.Int32

	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 4)}
			if phase.Load() == 1 {
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Nil pointer dereference in Handle",
					DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "guard nil pointer", SourceRef: "app.go:2"}},
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Nil-safe Handle", Status: "PARTIAL", Evidence: "app.go:2-3"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{
							ID:                     "F-001",
							Stage:                  2,
							Severity:               types.SeverityHigh,
							Status:                 types.StatusOpen,
							Location:               "app.go:2-3",
							Summary:                "Handle dereferences tok without nil check",
							Evidence:               "app.go:2-3",
							CounterexampleOrImpact: "Panics when tok is nil",
							MinimalFix:             "Return error or empty string when tok == nil",
						},
					},
				}
				return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
			}

			rebutCalls.Add(1)
			if onProgress != nil {
				onProgress(types.ProgressSnapshot{
					AuditID:  req.AuditID,
					Status:   types.JobRunning,
					Round:    req.Round,
					Turn:     1,
					MaxTurns: req.MaxTurns,
					Activity: "evaluating counterproposal with leaked " + awsSecret,
				})
			}
			turn := &collab.DebateTurnOutput{
				Stance:            types.StanceCounter,
				Content:           fmt.Sprintf("Prefer explicit error return rather than silent empty string (audit key %s)", awsSecret),
				ConclusionChanged: false,
				CitedLocations:    []string{"app.go:2-3"},
				Proposal: &collab.DebateProposalDraft{
					Title:          "Return explicit error on nil tok",
					Summary:        "Change Handle to return (string, error) with ref " + ovrSecret,
					Approach:       "Check tok == nil and return ErrNilToken",
					Tradeoffs:      "Requires updating direct callers",
					Risks:          "Minor signature churn",
					EffortEstimate: "S",
					AffectedFiles:  []string{"app.go"},
				},
			}
			return mcpValidatedDebateOutcome(req, turn, ev, nil)
		},
	}

	svc, _ := makePhase1MCPService(t, t.TempDir(), eng)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-phase2"))

	callTool := func(id int, name string, args map[string]any, progressToken string) (rpcFrame, []rpcFrame) {
		t.Helper()
		params := map[string]any{
			"name":      name,
			"arguments": args,
		}
		if progressToken != "" {
			params["_meta"] = map[string]any{"progressToken": progressToken}
		}
		h.writeJSON(t, map[string]any{
			"jsonrpc": "2.0",
			"id":      id,
			"method":  "tools/call",
			"params":  params,
		})
		var progressFrames []rpcFrame
		wantID := fmt.Sprintf("%d", id)
		for {
			f, ok := h.readFrame(t)
			if !ok {
				t.Fatalf("unexpected EOF waiting for %s response id=%d", name, id)
			}
			if method, _ := f.Raw["method"].(string); method == "notifications/progress" {
				progressFrames = append(progressFrames, f)
				continue
			}
			if f.RawID != wantID {
				t.Fatalf("expected response id=%s for %s, got frame=%+v", wantID, name, f)
			}
			return f, progressFrames
		}
	}

	// 1. initialize
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "2.0"},
		},
	})
	initFrame, ok := h.readFrame(t)
	if !ok || initFrame.RawID != "1" || initFrame.Raw["error"] != nil {
		t.Fatalf("initialize failed: ok=%v frame=%+v", ok, initFrame)
	}

	// 2. tools/list -> verify exact 5-tool prefix order + 5 additive collaboration tools (with verify_discuss at index 7)
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      2,
		"method":  "tools/list",
	})
	listFrame, ok := h.readFrame(t)
	if !ok || listFrame.RawID != "2" || listFrame.Raw["error"] != nil {
		t.Fatalf("tools/list failed: ok=%v frame=%+v", ok, listFrame)
	}
	resMap, _ := listFrame.Raw["result"].(map[string]any)
	rawTools, _ := resMap["tools"].([]any)
	gotToolNames := make([]string, 0, len(rawTools))
	for _, rt := range rawTools {
		tm, _ := rt.(map[string]any)
		name, _ := tm["name"].(string)
		gotToolNames = append(gotToolNames, name)
	}
	wantCorePrefix := []string{"verify_start", "verify_status", "verify_reverify", "verify_cancel", "verify_models"}
	wantAllTools := []string{
		"verify_start",
		"verify_status",
		"verify_reverify",
		"verify_cancel",
		"verify_models",
		"verify_baseline",
		"verify_findings",
		"verify_discuss",
		"verify_decide",
		"verify_tasks",
		"verify_project",
	}
	if len(gotToolNames) < len(wantCorePrefix) || !slices.Equal(gotToolNames[:len(wantCorePrefix)], wantCorePrefix) || !slices.Equal(gotToolNames, wantAllTools) {
		t.Fatalf("tools/list order mismatch: got %v, want %v", gotToolNames, wantAllTools)
	}

	// 3. verify_start -> FAIL with F-001 ingested as FINDINGS_AVAILABLE
	startFrame, _ := callTool(3, "verify_start", map[string]any{
		"workspace_path":       ws,
		"objective":            "Verify Handle nil safety",
		"audit_type":           "code_delivery",
		"models":               []string{"claude-opus"},
		"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
		"wait_seconds":         20,
	}, "")
	startResp := parseAuditResp(t, startFrame.Raw)
	if startResp.Status != types.JobCompleted || startResp.Verdict != types.VerdictFail {
		t.Fatalf("verify_start expected completed FAIL, got %+v", startResp)
	}
	if startResp.CollaborationState != types.CollabFindingsAvailable {
		t.Fatalf("verify_start CollaborationState = %q, want FINDINGS_AVAILABLE", startResp.CollaborationState)
	}
	canonicalFindingID := fmt.Sprintf("fnd:r1:%s:F-001#1", startResp.Reviewers[0])
	phase.Store(2)

	// 4. verify_discuss(start) + redaction + idempotency replay + idempotency conflict
	startDiscussArgs := map[string]any{
		"action":          "start",
		"audit_id":        startResp.AuditID,
		"topic":           "Nil guard debate ref " + openAISecret,
		"finding_ids":     []string{canonicalFindingID},
		"idempotency_key": "mcp-discuss-start-1",
	}
	discStartFrame, _ := callTool(4, "verify_discuss", startDiscussArgs, "")
	discStartResp, discStartTxt := parseDiscussResp(t, discStartFrame.Raw)
	assertRedacted(t, "verify_discuss(start)", discStartTxt)
	if discStartResp.CollaborationState != types.CollabDiscussionPending || discStartResp.Thread == nil ||
		discStartResp.Thread.Status != types.ThreadOpen || discStartResp.Thread.CurrentRound != 1 || discStartResp.Replayed {
		t.Fatalf("unexpected verify_discuss(start) response: %+v", discStartResp)
	}
	threadID := discStartResp.Thread.ID

	// Replay start with identical idempotency_key -> replayed=true, same thread_id
	discStartReplayFrame, _ := callTool(5, "verify_discuss", startDiscussArgs, "")
	discStartReplay, discStartReplayTxt := parseDiscussResp(t, discStartReplayFrame.Raw)
	assertRedacted(t, "verify_discuss(start replay)", discStartReplayTxt)
	if !discStartReplay.Replayed || discStartReplay.Thread == nil || discStartReplay.Thread.ID != threadID {
		t.Fatalf("expected idempotent replay of thread %s, got %+v", threadID, discStartReplay)
	}

	// Conflicting parameters with same idempotency_key -> IDEMPOTENCY_CONFLICT
	discStartConflictFrame, _ := callTool(6, "verify_discuss", map[string]any{
		"action":          "start",
		"audit_id":        startResp.AuditID,
		"topic":           "Different topic causing conflict",
		"finding_ids":     []string{canonicalFindingID},
		"idempotency_key": "mcp-discuss-start-1",
	}, "")
	assertMCPToolErrorContains(t, discStartConflictFrame.Raw, "verify_discuss_idempotency_conflict", "IDEMPOTENCY_CONFLICT")

	// 5. verify_discuss(respond) with full proposal + secret sentinel + idempotency replay
	respondArgs := map[string]any{
		"action":    "respond",
		"audit_id":  startResp.AuditID,
		"thread_id": threadID,
		"stance":    "PROPOSE",
		"message":   "Propose safe default return instead of signature change (token " + githubSecret + ")",
		"proposal": map[string]any{
			"title":           "Nil-safe default empty string",
			"summary":         "Return empty string when tok == nil",
			"approach":        "Add early nil guard in Handle",
			"tradeoffs":       "Zero caller churn",
			"risks":           "Callers cannot distinguish nil from empty string",
			"effort_estimate": "XS",
			"affected_files":  []string{"app.go"},
		},
		"idempotency_key": "mcp-discuss-respond-1",
	}
	respondFrame, _ := callTool(7, "verify_discuss", respondArgs, "")
	respondResp, respondTxt := parseDiscussResp(t, respondFrame.Raw)
	assertRedacted(t, "verify_discuss(respond)", respondTxt)
	if respondResp.CollaborationState != types.CollabDiscussionActive || respondResp.Thread == nil ||
		respondResp.Thread.CurrentRound != 2 || len(respondResp.Proposals) != 1 || respondResp.Replayed {
		t.Fatalf("unexpected verify_discuss(respond) response: %+v", respondResp)
	}

	respondReplayFrame, _ := callTool(8, "verify_discuss", respondArgs, "")
	respondReplay, respondReplayTxt := parseDiscussResp(t, respondReplayFrame.Raw)
	assertRedacted(t, "verify_discuss(respond replay)", respondReplayTxt)
	if !respondReplay.Replayed || respondReplay.Thread == nil || respondReplay.Thread.CurrentRound != 2 || len(respondReplay.Proposals) != 1 {
		t.Fatalf("expected idempotent replay for respond, got %+v", respondReplay)
	}

	// 6. verify_discuss(rebut) with progressToken + secret redaction in progress & result + idempotency replay
	rebutArgs := map[string]any{
		"action":           "rebut",
		"audit_id":         startResp.AuditID,
		"thread_id":        threadID,
		"target_reviewers": []string{startResp.Reviewers[0]},
		"idempotency_key":  "mcp-discuss-rebut-1",
	}
	rebutFrame, rebutProgress := callTool(9, "verify_discuss", rebutArgs, "discuss-rebut-tok")
	rebutResp, rebutTxt := parseDiscussResp(t, rebutFrame.Raw)
	assertRedacted(t, "verify_discuss(rebut)", rebutTxt)
	if rebutResp.CollaborationState != types.CollabDiscussionActive || rebutResp.Thread == nil ||
		rebutResp.Thread.CurrentRound != 3 || len(rebutResp.Proposals) != 2 || rebutResp.Replayed {
		t.Fatalf("unexpected verify_discuss(rebut) response: %+v", rebutResp)
	}
	if rebutCalls.Load() != 1 {
		t.Fatalf("expected 1 rebut engine call, got %d", rebutCalls.Load())
	}
	sawRebutProgress := false
	for _, pf := range rebutProgress {
		params, _ := pf.Raw["params"].(map[string]any)
		tok, _ := params["progressToken"].(string)
		msg, _ := params["message"].(string)
		if tok != "discuss-rebut-tok" {
			t.Fatalf("unexpected progressToken %q during verify_discuss(rebut)", tok)
		}
		if strings.Contains(msg, "evaluating counterproposal") {
			sawRebutProgress = true
			assertRedacted(t, "verify_discuss(rebut) progress", msg)
		}
	}
	if !sawRebutProgress {
		t.Fatalf("expected redacted notifications/progress during verify_discuss(rebut), got %+v", rebutProgress)
	}

	// Replay rebut -> replayed=true without invoking engine a second time!
	rebutReplayFrame, _ := callTool(10, "verify_discuss", rebutArgs, "")
	rebutReplay, rebutReplayTxt := parseDiscussResp(t, rebutReplayFrame.Raw)
	assertRedacted(t, "verify_discuss(rebut replay)", rebutReplayTxt)
	if !rebutReplay.Replayed || rebutCalls.Load() != 1 || rebutReplay.Thread == nil ||
		rebutReplay.Thread.CurrentRound != 3 || len(rebutReplay.Proposals) != 2 {
		t.Fatalf("expected idempotent replay for rebut with 1 engine call, got calls=%d resp=%+v", rebutCalls.Load(), rebutReplay)
	}

	// 7. verify_discuss(history): compact vs full + redaction
	histCompactFrame, _ := callTool(11, "verify_discuss", map[string]any{
		"action":    "history",
		"audit_id":  startResp.AuditID,
		"thread_id": threadID,
		"detail":    "compact",
	}, "")
	histCompactResp, histCompactTxt := parseDiscussResp(t, histCompactFrame.Raw)
	assertRedacted(t, "verify_discuss(history compact)", histCompactTxt)
	if histCompactResp.Thread == nil || len(histCompactResp.Thread.Messages) != 0 ||
		histCompactResp.Summary == nil || !strings.Contains(histCompactResp.NextAction, "compact view:") {
		t.Fatalf("unexpected compact history response: %+v", histCompactResp)
	}

	histFullFrame, _ := callTool(12, "verify_discuss", map[string]any{
		"action":    "history",
		"audit_id":  startResp.AuditID,
		"thread_id": threadID,
		"detail":    "full",
	}, "")
	histFullResp, histFullTxt := parseDiscussResp(t, histFullFrame.Raw)
	assertRedacted(t, "verify_discuss(history full)", histFullTxt)
	if histFullResp.Thread == nil || len(histFullResp.Thread.Messages) < 3 || len(histFullResp.Proposals) != 2 {
		t.Fatalf("unexpected full history response: %+v", histFullResp)
	}

	// 8. verify_discuss(summarize) + redaction + idempotency replay
	sumArgs := map[string]any{
		"action":          "summarize",
		"audit_id":        startResp.AuditID,
		"thread_id":       threadID,
		"idempotency_key": "mcp-discuss-sum-1",
	}
	sumFrame, _ := callTool(13, "verify_discuss", sumArgs, "")
	sumResp, sumTxt := parseDiscussResp(t, sumFrame.Raw)
	assertRedacted(t, "verify_discuss(summarize)", sumTxt)
	if sumResp.Summary == nil || strings.TrimSpace(sumResp.Summary.OriginalClaim) == "" ||
		len(sumResp.Summary.CompetingProposals) < 2 || sumResp.Replayed {
		t.Fatalf("unexpected verify_discuss(summarize) response: %+v", sumResp)
	}

	sumReplayFrame, _ := callTool(14, "verify_discuss", sumArgs, "")
	sumReplay, sumReplayTxt := parseDiscussResp(t, sumReplayFrame.Raw)
	assertRedacted(t, "verify_discuss(summarize replay)", sumReplayTxt)
	if !sumReplay.Replayed || sumReplay.Summary == nil || len(sumReplay.Summary.CompetingProposals) < 2 {
		t.Fatalf("expected idempotent replay for summarize, got %+v", sumReplay)
	}

	// 9. verify_discuss(park) + secret redaction + idempotency replay
	parkArgs := map[string]any{
		"action":          "park",
		"audit_id":        startResp.AuditID,
		"thread_id":       threadID,
		"reason":          "Defer API break to v3 (override ref " + ovrSecret + ")",
		"idempotency_key": "mcp-discuss-park-1",
	}
	parkFrame, _ := callTool(15, "verify_discuss", parkArgs, "")
	parkResp, parkTxt := parseDiscussResp(t, parkFrame.Raw)
	assertRedacted(t, "verify_discuss(park)", parkTxt)
	if parkResp.CollaborationState != types.CollabUnresolved || parkResp.Thread == nil ||
		parkResp.Thread.Status != types.ThreadUnresolved || parkResp.Replayed {
		t.Fatalf("unexpected verify_discuss(park) response: %+v", parkResp)
	}

	parkReplayFrame, _ := callTool(16, "verify_discuss", parkArgs, "")
	parkReplay, parkReplayTxt := parseDiscussResp(t, parkReplayFrame.Raw)
	assertRedacted(t, "verify_discuss(park replay)", parkReplayTxt)
	if !parkReplay.Replayed || parkReplay.CollaborationState != types.CollabUnresolved ||
		parkReplay.Thread == nil || parkReplay.Thread.Status != types.ThreadUnresolved {
		t.Fatalf("expected idempotent replay for park, got %+v", parkReplay)
	}

	// 10. verify_discuss isError secret redaction check
	errFrame, _ := callTool(17, "verify_discuss", map[string]any{
		"action":   fmt.Sprintf("bogus %s %s %s %s", openAISecret, githubSecret, awsSecret, ovrSecret),
		"audit_id": startResp.AuditID,
	}, "")
	assertMCPToolErrorContains(t, errFrame.Raw, "verify_discuss_error_redaction", "invalid discuss action")
	assertRedacted(t, "verify_discuss(isError)", extractMCPText(t, errFrame.Raw))

	// Confirm history listing without thread_id returns exactly 1 thread (no duplicate from replays).
	allHistFrame, _ := callTool(18, "verify_discuss", map[string]any{
		"action":   "history",
		"audit_id": startResp.AuditID,
	}, "")
	allHistResp, allHistTxt := parseDiscussResp(t, allHistFrame.Raw)
	assertRedacted(t, "verify_discuss(history all)", allHistTxt)
	if len(allHistResp.Threads) != 1 || allHistResp.Threads[0].ID != threadID {
		t.Fatalf("expected exactly 1 thread %s after idempotent replays, got %+v", threadID, allHistResp.Threads)
	}
}
