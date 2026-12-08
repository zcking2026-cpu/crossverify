package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestMCPPhases3456HelperUnitCmd(t *testing.T) {
	if os.Getenv("GO_WANT_MCP_PHASES3456_UNIT") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if _, err := os.ReadFile(filepath.Join(cwd, "auth.go")); err != nil {
		fmt.Fprintf(os.Stderr, "read auth.go error: %v\n", err)
		os.Exit(3)
	}
	fmt.Fprintln(os.Stdout, "mcp phases3456 unit_check ok")
	os.Exit(0)
}

func TestMCPPhases3456HelperTaskMatCmd(t *testing.T) {
	if os.Getenv("GO_WANT_MCP_PHASES3456_TASK_MAT") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("MCP_PHASES3456_ORIG_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected isolated materialized dir, got original workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	raw, err := os.ReadFile(filepath.Join(cwd, "auth.go"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read materialized auth.go error: %v\n", err)
		os.Exit(4)
	}
	if !strings.Contains(string(raw), "RotateRefreshToken") {
		fmt.Fprintf(os.Stderr, "materialized auth.go missing RotateRefreshToken: %q\n", string(raw))
		os.Exit(5)
	}
	fmt.Fprintln(os.Stdout, "mcp phases3456 materialized task_check verified RotateRefreshToken")
	os.Exit(0)
}

func parseBaselineResp(t *testing.T, msg map[string]any) (transport.BaselineResponse, string) {
	t.Helper()
	if res, _ := msg["result"].(map[string]any); res != nil && res["isError"] == true {
		t.Fatalf("unexpected verify_baseline isError=true: %+v", msg)
	}
	txt := extractMCPText(t, msg)
	var out transport.BaselineResponse
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("unmarshal BaselineResponse from %q: %v", txt, err)
	}
	return out, txt
}

func parseFindingsResp(t *testing.T, msg map[string]any) (transport.FindingsResponse, string) {
	t.Helper()
	if res, _ := msg["result"].(map[string]any); res != nil && res["isError"] == true {
		t.Fatalf("unexpected verify_findings isError=true: %+v", msg)
	}
	txt := extractMCPText(t, msg)
	var out transport.FindingsResponse
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("unmarshal FindingsResponse from %q: %v", txt, err)
	}
	return out, txt
}

func parseDecideResp(t *testing.T, msg map[string]any) (transport.DecideResponse, string) {
	t.Helper()
	if res, _ := msg["result"].(map[string]any); res != nil && res["isError"] == true {
		t.Fatalf("unexpected verify_decide isError=true: %+v", msg)
	}
	txt := extractMCPText(t, msg)
	var out transport.DecideResponse
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("unmarshal DecideResponse from %q: %v", txt, err)
	}
	return out, txt
}

func parseTasksResp(t *testing.T, msg map[string]any) (transport.TasksResponse, string) {
	t.Helper()
	if res, _ := msg["result"].(map[string]any); res != nil && res["isError"] == true {
		t.Fatalf("unexpected verify_tasks isError=true: %+v", msg)
	}
	txt := extractMCPText(t, msg)
	var out transport.TasksResponse
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("unmarshal TasksResponse from %q: %v", txt, err)
	}
	return out, txt
}

func makePhases3456MCPService(
	t *testing.T,
	sessDir string,
	ws string,
	verifyCmds map[string]types.VerifyCommand,
	eng engine.ReviewerEngine,
) (*orchestrator.Service, *session.Store) {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "claude-opus", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		{Alias: "agy-gemini", Family: "google", Engine: "magpie-api", Model: "antigravity/gemini-2.5-pro", APIFormat: "openai_chat"},
	}
	if len(verifyCmds) > 0 {
		normWS, err := config.NormalizeWorkspacePath(ws)
		if err != nil {
			t.Fatalf("NormalizeWorkspacePath(%s): %v", ws, err)
		}
		cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
		cfg.Projects = map[string]config.ProjectConfig{
			normWS: {VerifyCommands: verifyCmds},
		}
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

func TestMCPPhases3456EndToEndConfigCWorkflow(t *testing.T) {
	t.Setenv("CROSSVERIFY_HOST_FAMILY", "")

	ws := t.TempDir()
	reqDoc := `# Auth Requirements
1. Login endpoint authenticating credentials and issuing JWT tokens.
2. Refresh token rotation invalidating used refresh tokens.
3. Optional: dark mode user preference setting.
`
	if err := os.WriteFile(filepath.Join(ws, "requirements.md"), []byte(reqDoc), 0o600); err != nil {
		t.Fatalf("write requirements.md: %v", err)
	}
	authV1 := "package app\n\nfunc LoginEndpoint(user string) string {\n\tauthenticating := user != \"\"; jwt := authenticating; tokens := jwt; _ = tokens\n\treturn user\n}\n"
	if err := os.WriteFile(filepath.Join(ws, "auth.go"), []byte(authV1), 0o600); err != nil {
		t.Fatalf("write auth.go v1: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_MCP_PHASES3456_UNIT", "1")
	t.Setenv("GO_WANT_MCP_PHASES3456_TASK_MAT", "1")
	t.Setenv("MCP_PHASES3456_ORIG_WS", ws)

	var baselineCalls atomic.Int32
	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.ReviewerAlias == "baseline" {
				baselineCalls.Add(1)
				if onProgress != nil {
					onProgress(types.ProgressSnapshot{
						AuditID:  req.AuditID,
						Status:   types.JobRunning,
						Round:    req.Round,
						Turn:     1,
						MaxTurns: req.MaxTurns,
						Activity: "extracting pre-rationale functional baseline",
					})
				}
				payload := `{
  "summary": "Independent pre-rationale auth specification baseline",
  "items": [
    {"id": "REQ-001", "title": "Login endpoint", "description": "Authenticate credentials and issue JWT tokens", "class": "EXPLICIT", "acceptance_criteria": ["LoginEndpoint", "authenticating", "JWT tokens"]},
    {"id": "REQ-002", "title": "Refresh rotation", "description": "Rotate refresh tokens and invalidate used tokens", "class": "IMPLIED", "acceptance_criteria": ["RotateRefreshToken", "invalidate used refresh tokens"]},
    {"id": "REQ-003", "title": "Dark mode toggle", "description": "Optional dark mode UI setting", "class": "OPTIONAL", "acceptance_criteria": ["dark mode toggle"]}
  ],
  "business_rules": ["Used refresh tokens must be invalidated on rotation"],
  "product_opportunities": ["Dark mode preference"]
}`
				if req.Validator != nil {
					vr := req.Validator(engine.TurnValidationInput{
						Round:            req.Round,
						CandidateIndex:   0,
						Turn:             1,
						MaxTurns:         req.MaxTurns,
						RawAssistantText: payload,
					})
					if !vr.Accepted || vr.FatalErr != nil {
						return engine.RoundOutcome{}, fmt.Errorf("baseline validator rejected: accepted=%v fatal=%v retry=%s", vr.Accepted, vr.FatalErr, vr.RetryPrompt)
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

			rawAuth, rerr := os.ReadFile(filepath.Join(ws, "auth.go"))
			if rerr != nil {
				return engine.RoundOutcome{}, rerr
			}
			lineCount := strings.Count(string(rawAuth), "\n")
			if lineCount < 1 {
				lineCount = 1
			}
			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "auth.go", 1, lineCount)}

			// Independent re-review after auth.go implements RotateRefreshToken -> PASS.
			if strings.Contains(string(rawAuth), "RotateRefreshToken") {
				reqText := "F-001: Implement RotateRefreshToken refresh token rotation"
				for _, tok := range strings.FieldsFunc(req.UserPrompt, func(r rune) bool {
					return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
				}) {
					if strings.HasPrefix(tok, "tsk_") && len(tok) > len("tsk_") {
						reqText = fmt.Sprintf("%s (F-001): Implement RotateRefreshToken refresh token rotation", tok)
						break
					}
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent re-review verified RotateRefreshToken cleanly",
					DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "refresh token rotation implemented", SourceRef: "auth.go:1"}},
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "auth.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
			}

			// Initial review before fix -> FAIL with F-001 (HIGH, immutable VerificationCheck)
			// and F-002 (MEDIUM, no ingested VerificationCheck).
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Missing refresh token rotation in auth.go",
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "invalidate used refresh tokens", SourceRef: "auth.go:3"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Implement refresh token rotation", Status: "MISSING", Evidence: "auth.go:3-5"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:                     "F-001",
						Stage:                  2,
						Severity:               types.SeverityHigh,
						Status:                 types.StatusOpen,
						Location:               "auth.go:3-5",
						Summary:                "LoginEndpoint returns raw user without RotateRefreshToken implementation",
						Evidence:               "auth.go:3-5 returns raw user without calling RotateRefreshToken",
						CounterexampleOrImpact: "Stolen refresh tokens can be replayed indefinitely",
						MinimalFix:             "Implement RotateRefreshToken invalidating prior tokens",
					},
					{
						ID:                     "F-002",
						Stage:                  2,
						Severity:               types.SeverityMedium,
						Status:                 types.StatusOpen,
						Location:               "auth.go:4-5",
						Summary:                "LoginEndpoint returns raw user without input normalization",
						Evidence:               "auth.go:4-5",
						CounterexampleOrImpact: "Untrimmed user identifiers bypass normalized account lookup",
						MinimalFix:             "Trim and validate user before issuing token",
					},
				},
				FindingChecks: map[string]types.FindingValidationCheck{
					"F-001": {
						ExpectedSubstring:  "return user",
						ForbiddenSubstring: "RotateRefreshToken",
					},
				},
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
		},
	}

	svc, _ := makePhases3456MCPService(t, t.TempDir(), ws, map[string]types.VerifyCommand{
		"unit_check": {
			Cmd:            []string{exePath, "-test.run=^TestMCPPhases3456HelperUnitCmd$"},
			TimeoutSeconds: 15,
		},
		"task_check": {
			Cmd:            []string{exePath, "-test.run=^TestMCPPhases3456HelperTaskMatCmd$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	}, eng)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-10x"))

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

	// 0. initialize + tools/list -> exact 10-tool surface
	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-03-26",
			"clientInfo":      map[string]any{"name": "antigravity", "version": "2.0"},
		},
	})
	if initFrame, ok := h.readFrame(t); !ok || initFrame.RawID != "1" || initFrame.Raw["error"] != nil {
		t.Fatalf("initialize failed: ok=%v frame=%+v", ok, initFrame)
	}

	h.writeJSON(t, map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	listFrame, ok := h.readFrame(t)
	if !ok || listFrame.RawID != "2" || listFrame.Raw["error"] != nil {
		t.Fatalf("tools/list failed: ok=%v frame=%+v", ok, listFrame)
	}
	rawTools, _ := listFrame.Raw["result"].(map[string]any)["tools"].([]any)
	gotTools := make([]string, 0, len(rawTools))
	for _, rt := range rawTools {
		gotTools = append(gotTools, rt.(map[string]any)["name"].(string))
	}
	wantTools := []string{
		"verify_start", "verify_status", "verify_reverify", "verify_cancel", "verify_models",
		"verify_baseline", "verify_findings", "verify_discuss", "verify_decide", "verify_tasks",
		"verify_project",
	}
	if !slices.Equal(gotTools, wantTools) {
		t.Fatalf("tools/list = %v, want %v", gotTools, wantTools)
	}

	// 1. verify_baseline(create) on fresh workspace (no audit_id) + progressToken + verify_baseline(get)
	bslCreateFrame, bslProgress := callTool(3, "verify_baseline", map[string]any{
		"action":            "create",
		"workspace_path":    ws,
		"requirements_path": "requirements.md",
		"models":            []string{"claude-opus"},
		"idempotency_key":   "mcp-configc-bsl-1",
	}, "bsl-progress-tok")
	bslCreateResp, _ := parseBaselineResp(t, bslCreateFrame.Raw)
	if bslCreateResp.BaselineID == "" || bslCreateResp.AuditID != "" || bslCreateResp.Baseline == nil ||
		len(bslCreateResp.Baseline.Items) != 3 || bslCreateResp.Replayed {
		t.Fatalf("unexpected standalone verify_baseline(create) response: %+v", bslCreateResp)
	}
	if len(bslProgress) < 1 {
		t.Fatalf("expected >=1 notifications/progress during verify_baseline(create), got 0")
	}
	if baselineCalls.Load() != 1 {
		t.Fatalf("expected 1 baseline engine call, got %d", baselineCalls.Load())
	}
	bslID := bslCreateResp.BaselineID

	bslGetFrame, _ := callTool(4, "verify_baseline", map[string]any{
		"action":      "get",
		"baseline_id": bslID,
	}, "")
	bslGetResp, _ := parseBaselineResp(t, bslGetFrame.Raw)
	if bslGetResp.Baseline == nil || bslGetResp.Baseline.ID != bslID {
		t.Fatalf("verify_baseline(get) mismatch: %+v", bslGetResp)
	}

	// 2. verify_start(baseline_id=...) adopting standalone baseline cleanly
	startFrame, _ := callTool(5, "verify_start", map[string]any{
		"workspace_path":       ws,
		"objective":            "Verify auth module against pre-audit baseline",
		"audit_type":           "code_delivery",
		"baseline_id":          bslID,
		"models":               []string{"claude-opus"},
		"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
		"wait_seconds":         20,
	}, "")
	startResp := parseAuditResp(t, startFrame.Raw)
	if startResp.Status != types.JobCompleted || startResp.Verdict != types.VerdictFail {
		t.Fatalf("verify_start expected completed FAIL, got %+v", startResp)
	}
	if startResp.BaselineID != bslID {
		t.Fatalf("verify_start BaselineID = %q, want %q", startResp.BaselineID, bslID)
	}
	if startResp.CollaborationState != types.CollabFindingsAvailable {
		t.Fatalf("verify_start CollaborationState = %q, want FINDINGS_AVAILABLE", startResp.CollaborationState)
	}
	origAuditID := startResp.AuditID

	// 3. verify_baseline(compare) -> uncovers missing REQ-002 (IMPLIED) & REQ-003 (OPTIONAL -> LOW)
	bslCmpFrame, _ := callTool(6, "verify_baseline", map[string]any{
		"action":   "compare",
		"audit_id": origAuditID,
	}, "")
	bslCmpResp, _ := parseBaselineResp(t, bslCmpFrame.Raw)
	if len(bslCmpResp.GapFindings) < 2 {
		t.Fatalf("expected >=2 gap findings from verify_baseline(compare), got %+v", bslCmpResp.GapFindings)
	}
	sawOptionalLow := false
	for _, g := range bslCmpResp.GapFindings {
		if !strings.HasPrefix(g.FindingID, "fnd:baseline:"+bslID+":") {
			t.Fatalf("unexpected baseline gap finding ID %q", g.FindingID)
		}
		if g.RequirementClass == types.ReqOptional && g.Severity == types.SeverityLow && g.Category == types.CategoryProductOpportunity {
			sawOptionalLow = true
		}
	}
	if !sawOptionalLow {
		t.Fatalf("expected OPTIONAL gap finding with Severity=LOW and Category=PRODUCT_OPPORTUNITY, got %+v", bslCmpResp.GapFindings)
	}

	// 4. verify_findings(list | get | validate | replay)
	fListFrame, _ := callTool(7, "verify_findings", map[string]any{
		"action":   "list",
		"audit_id": origAuditID,
		"severity": "HIGH",
	}, "")
	fListResp, _ := parseFindingsResp(t, fListFrame.Raw)
	if len(fListResp.Findings) != 1 {
		t.Fatalf("expected 1 HIGH finding from verify_findings(list), got %+v", fListResp.Findings)
	}
	canonicalF001 := fListResp.Findings[0].FindingID
	if !strings.HasPrefix(canonicalF001, "fnd:r1:claude-opus:F-001#") {
		t.Fatalf("unexpected canonical finding ID %q", canonicalF001)
	}

	fGetFrame, _ := callTool(8, "verify_findings", map[string]any{
		"action":     "get",
		"audit_id":   origAuditID,
		"finding_id": canonicalF001,
	}, "")
	fGetResp, _ := parseFindingsResp(t, fGetFrame.Raw)
	if fGetResp.Finding == nil || fGetResp.Finding.FindingID != canonicalF001 || fGetResp.Finding.VerificationCheck == nil {
		t.Fatalf("verify_findings(get) mismatch or missing ingested VerificationCheck: %+v", fGetResp)
	}

	fGet2Frame, _ := callTool(9, "verify_findings", map[string]any{
		"action":     "get",
		"audit_id":   origAuditID,
		"finding_id": "F-002",
	}, "")
	fGet2Resp, _ := parseFindingsResp(t, fGet2Frame.Raw)
	if fGet2Resp.Finding == nil || !strings.HasPrefix(fGet2Resp.Finding.FindingID, "fnd:r1:claude-opus:F-002#") || fGet2Resp.Finding.VerificationCheck != nil {
		t.Fatalf("verify_findings(get F-002) expected canonical finding without ingested VerificationCheck, got %+v", fGet2Resp)
	}
	canonicalF002 := fGet2Resp.Finding.FindingID

	// 4a. verify_findings(validate) on F-002 (no ingested VerificationCheck) with an ad-hoc caller
	// finding_checks probe -> PARTIALLY_CONFIRMED (claim_verified=false, proof_source="ad_hoc_probe"; NEVER CONFIRMED).
	fProbeFrame, _ := callTool(10, "verify_findings", map[string]any{
		"action":      "validate",
		"audit_id":    origAuditID,
		"finding_ids": []string{canonicalF002},
		"finding_checks": []map[string]any{
			{
				"finding_id":         canonicalF002,
				"expected_substring": "return user",
			},
		},
		"idempotency_key": "mcp-configc-val-adhoc-probe",
	}, "")
	fProbeResp, _ := parseFindingsResp(t, fProbeFrame.Raw)
	if len(fProbeResp.Findings) != 1 || fProbeResp.Findings[0].ValidationState != types.ValidationPartiallyConfirmed {
		t.Fatalf("verify_findings(validate) with ad-hoc finding_checks probe expected PARTIALLY_CONFIRMED for %s, got %+v", canonicalF002, fProbeResp)
	}
	if fProbeResp.Findings[0].VerificationCheck != nil {
		t.Fatalf("ad-hoc finding_checks probe must not mutate VerificationCheck on %s: %+v", canonicalF002, fProbeResp.Findings[0].VerificationCheck)
	}
	if len(fProbeResp.Evidence) == 0 {
		t.Fatalf("expected server-observed evidence from ad-hoc verify_findings(validate), got 0")
	}
	sawAdHocProbe := false
	for _, ev := range fProbeResp.Evidence {
		if !ev.ServerObserved {
			t.Fatalf("expected ServerObserved=true on ad-hoc probe evidence ref: %+v", ev)
		}
		if ev.ClaimVerified {
			t.Fatalf("expected ClaimVerified=false for ad-hoc probe evidence ref: %+v", ev)
		}
		if ev.ProofSource == "ad_hoc_probe" && slices.Contains(ev.FindingIDs, canonicalF002) {
			sawAdHocProbe = true
		}
	}
	if !sawAdHocProbe {
		t.Fatalf("expected evidence ref with ProofSource=%q and ClaimVerified=false for %s, got %+v", "ad_hoc_probe", canonicalF002, fProbeResp.Evidence)
	}

	// 4b. verify_findings(validate) on F-001 (with NO caller-supplied finding_checks) verifies F-001's
	// immutable ingested VerificationCheck -> CONFIRMED (claim_verified=true, proof_source="finding_check").
	fValFrame, _ := callTool(11, "verify_findings", map[string]any{
		"action":          "validate",
		"audit_id":        origAuditID,
		"finding_ids":     []string{canonicalF001},
		"verify_commands": []string{"unit_check"},
		"idempotency_key": "mcp-configc-val-1",
	}, "")
	fValResp, _ := parseFindingsResp(t, fValFrame.Raw)
	if len(fValResp.Findings) != 1 || fValResp.Findings[0].ValidationState != types.ValidationConfirmed {
		t.Fatalf("verify_findings(validate) with immutable VerificationCheck expected CONFIRMED for %s, got %+v", canonicalF001, fValResp)
	}
	if len(fValResp.Evidence) == 0 {
		t.Fatalf("expected server-observed evidence from verify_findings(validate), got 0")
	}
	sawClaimVerified := false
	for _, ev := range fValResp.Evidence {
		if !ev.ServerObserved {
			t.Fatalf("expected ServerObserved=true on evidence ref: %+v", ev)
		}
		if ev.ClaimVerified && ev.ProofSource == "finding_check" && slices.Contains(ev.FindingIDs, canonicalF001) {
			sawClaimVerified = true
		}
		if ev.ProofSource == "global_command" && ev.ClaimVerified {
			t.Fatalf("global verify_command evidence must not set ClaimVerified=true: %+v", ev)
		}
	}
	if !sawClaimVerified {
		t.Fatalf("expected server-observed evidence with ClaimVerified=true and ProofSource=%q for %s, got %+v", "finding_check", canonicalF001, fValResp.Evidence)
	}

	// 4c. verify_findings(replay) confirms all persisted provenance and digests verify cleanly.
	fRepFrame, _ := callTool(12, "verify_findings", map[string]any{
		"action":   "replay",
		"audit_id": origAuditID,
	}, "")
	fRepResp, _ := parseFindingsResp(t, fRepFrame.Raw)
	if fRepResp.ReplayReport == nil || !fRepResp.ReplayReport.Verified || fRepResp.ReplayReport.RecomputedStateDigest == "" {
		t.Fatalf("verify_findings(replay) expected verified replay report, got %+v", fRepResp)
	}

	// 5. verify_discuss(start | respond | summarize)
	discStartFrame, _ := callTool(13, "verify_discuss", map[string]any{
		"action":          "start",
		"audit_id":        origAuditID,
		"topic":           "Refresh token rotation design",
		"finding_ids":     []string{canonicalF001},
		"idempotency_key": "mcp-configc-disc-start",
	}, "")
	discStartResp, _ := parseDiscussResp(t, discStartFrame.Raw)
	if discStartResp.Thread == nil || discStartResp.Thread.ID == "" {
		t.Fatalf("verify_discuss(start) missing thread: %+v", discStartResp)
	}
	threadID := discStartResp.Thread.ID

	discRespFrame, _ := callTool(14, "verify_discuss", map[string]any{
		"action":    "respond",
		"audit_id":  origAuditID,
		"thread_id": threadID,
		"stance":    "PROPOSE",
		"message":   "Add RotateRefreshToken to invalidate used refresh tokens atomically",
		"proposal": map[string]any{
			"title":           "Atomic refresh token rotation",
			"summary":         "Implement RotateRefreshToken in auth.go",
			"approach":        "Mark old token revoked and issue rotated token",
			"tradeoffs":       "Adds one token state lookup per refresh",
			"risks":           "Clock skew handled via short grace window",
			"effort_estimate": "S",
			"affected_files":  []string{"auth.go"},
		},
		"idempotency_key": "mcp-configc-disc-resp",
	}, "")
	discRespOut, _ := parseDiscussResp(t, discRespFrame.Raw)
	if len(discRespOut.Proposals) != 1 {
		t.Fatalf("verify_discuss(respond) expected 1 proposal, got %+v", discRespOut)
	}
	proposalID := discRespOut.Proposals[0].ID

	discSumFrame, _ := callTool(15, "verify_discuss", map[string]any{
		"action":          "summarize",
		"audit_id":        origAuditID,
		"thread_id":       threadID,
		"idempotency_key": "mcp-configc-disc-sum",
	}, "")
	discSumResp, _ := parseDiscussResp(t, discSumFrame.Raw)
	if discSumResp.Summary == nil || strings.TrimSpace(discSumResp.Summary.OriginalClaim) == "" || len(discSumResp.Summary.CompetingProposals) < 1 {
		t.Fatalf("verify_discuss(summarize) missing structured summary: %+v", discSumResp)
	}

	// 6. verify_decide(record | list | get)
	decRecFrame, _ := callTool(16, "verify_decide", map[string]any{
		"action":                "record",
		"audit_id":              origAuditID,
		"thread_id":             threadID,
		"finding_ids":           []string{canonicalF001},
		"proposal_ids":          []string{proposalID},
		"outcome":               "ACCEPT",
		"rationale":             "Adopt atomic refresh token rotation in auth.go",
		"accepted_risks":        []string{"Short revocation lookup latency"},
		"rejected_alternatives": []string{"Static non-rotating refresh tokens"},
		"author":                "primary",
		"idempotency_key":       "mcp-configc-dec-1",
	}, "")
	decRecResp, _ := parseDecideResp(t, decRecFrame.Raw)
	if decRecResp.Decision == nil || decRecResp.Decision.Outcome != types.DecisionAccept ||
		decRecResp.Decision.RecordDigest == "" || decRecResp.CollaborationState != types.CollabImprovementPending {
		t.Fatalf("unexpected verify_decide(record) response: %+v", decRecResp)
	}
	decisionID := decRecResp.Decision.ID

	decListFrame, _ := callTool(17, "verify_decide", map[string]any{
		"action":   "list",
		"audit_id": origAuditID,
	}, "")
	decListResp, _ := parseDecideResp(t, decListFrame.Raw)
	if len(decListResp.Decisions) != 1 || decListResp.Decisions[0].ID != decisionID {
		t.Fatalf("verify_decide(list) mismatch: %+v", decListResp)
	}

	decGetFrame, _ := callTool(18, "verify_decide", map[string]any{
		"action":      "get",
		"audit_id":    origAuditID,
		"decision_id": decisionID,
	}, "")
	decGetResp, _ := parseDecideResp(t, decGetFrame.Raw)
	if decGetResp.Decision == nil || decGetResp.Decision.ID != decisionID {
		t.Fatalf("verify_decide(get) mismatch: %+v", decGetResp)
	}

	// 7. verify_tasks(create | list | update | verify | get)
	taskCreateFrame, _ := callTool(19, "verify_tasks", map[string]any{
		"action":             "create",
		"audit_id":           origAuditID,
		"title":              "Implement RotateRefreshToken in auth.go",
		"description":        "Add refresh token rotation and revoke used tokens",
		"decision_id":        decisionID,
		"finding_ids":        []string{canonicalF001},
		"affected_files":     []string{"auth.go"},
		"verification_mode":  "server_command_and_review",
		"verify_command_ids": []string{"task_check"},
		"idempotency_key":    "mcp-configc-task-create",
	}, "")
	taskCreateResp, _ := parseTasksResp(t, taskCreateFrame.Raw)
	if taskCreateResp.Task == nil || taskCreateResp.Task.Status != types.TaskOpen || taskCreateResp.Task.Revision != 1 {
		t.Fatalf("unexpected verify_tasks(create) response: %+v", taskCreateResp)
	}
	taskID := taskCreateResp.Task.ID

	taskListFrame, _ := callTool(20, "verify_tasks", map[string]any{
		"action":   "list",
		"audit_id": origAuditID,
	}, "")
	taskListResp, _ := parseTasksResp(t, taskListFrame.Raw)
	if len(taskListResp.Tasks) != 1 || taskListResp.Tasks[0].ID != taskID {
		t.Fatalf("verify_tasks(list) mismatch: %+v", taskListResp)
	}

	taskInProgFrame, _ := callTool(21, "verify_tasks", map[string]any{
		"action":            "update",
		"audit_id":          origAuditID,
		"task_id":           taskID,
		"expected_revision": 1,
		"status":            "IN_PROGRESS",
		"reason":            "Implementing RotateRefreshToken",
	}, "")
	taskInProgResp, _ := parseTasksResp(t, taskInProgFrame.Raw)
	if taskInProgResp.Task == nil || taskInProgResp.Task.Status != types.TaskInProgress || taskInProgResp.Task.Revision != 2 {
		t.Fatalf("verify_tasks(update IN_PROGRESS) mismatch: %+v", taskInProgResp)
	}

	// Apply actual code fix to auth.go before marking IMPLEMENTED.
	authV2 := "package app\n\nfunc LoginEndpoint(user string) string {\n\t// authenticating credentials and issuing JWT tokens\n\treturn user\n}\n\nfunc RotateRefreshToken(oldToken string) string {\n\t// invalidate used refresh tokens and return rotated token\n\treturn oldToken + \"-rotated\"\n}\n"
	if err := os.WriteFile(filepath.Join(ws, "auth.go"), []byte(authV2), 0o600); err != nil {
		t.Fatalf("write auth.go v2: %v", err)
	}

	taskImplFrame, _ := callTool(22, "verify_tasks", map[string]any{
		"action":            "update",
		"audit_id":          origAuditID,
		"task_id":           taskID,
		"expected_revision": 2,
		"status":            "IMPLEMENTED",
		"reason":            "Implemented RotateRefreshToken in auth.go",
	}, "")
	taskImplResp, _ := parseTasksResp(t, taskImplFrame.Raw)
	if taskImplResp.Task == nil || taskImplResp.Task.Status != types.TaskImplemented || taskImplResp.Task.Revision != 3 {
		t.Fatalf("verify_tasks(update IMPLEMENTED) mismatch: %+v", taskImplResp)
	}

	// Independent cross-family re-review audit bound to live fixed auth.go and task scope -> PASS.
	reReviewFrame, _ := callTool(23, "verify_start", map[string]any{
		"workspace_path": ws,
		"objective":      fmt.Sprintf("Independent re-review verifying task %s (%s) RotateRefreshToken fix", taskID, canonicalF001),
		"plan_text":      fmt.Sprintf("Verify task %s acceptance criteria: add RotateRefreshToken and invalidate used refresh tokens in auth.go", taskID),
		"audit_type":     "general_artifact",
		"artifact_paths": []string{"auth.go"},
		"models":         []string{"codex-gpt"},
		"wait_seconds":   20,
	}, "")
	reReviewResp := parseAuditResp(t, reReviewFrame.Raw)
	if reReviewResp.Status != types.JobCompleted || reReviewResp.Verdict != types.VerdictPass {
		t.Fatalf("independent re-review expected completed PASS, got %+v", reReviewResp)
	}

	taskVerFrame, _ := callTool(24, "verify_tasks", map[string]any{
		"action":             "verify",
		"audit_id":           origAuditID,
		"task_id":            taskID,
		"expected_revision":  3,
		"re_review_audit_id": reReviewResp.AuditID,
		"idempotency_key":    "mcp-configc-task-verify",
	}, "")
	taskVerResp, _ := parseTasksResp(t, taskVerFrame.Raw)
	if taskVerResp.Task == nil || taskVerResp.Task.Status != types.TaskVerified || taskVerResp.Task.Revision != 4 {
		t.Fatalf("verify_tasks(verify) expected VERIFIED at rev 4, got %+v", taskVerResp)
	}
	if taskVerResp.CollaborationState != types.CollabVerified {
		t.Fatalf("verify_tasks(verify) CollaborationState = %q, want VERIFIED", taskVerResp.CollaborationState)
	}
	proofKinds := map[string]bool{}
	for _, p := range taskVerResp.Task.VerificationProofs {
		if !p.ServerObserved {
			t.Fatalf("expected ServerObserved=true on proof: %+v", p)
		}
		proofKinds[p.Kind] = true
	}
	for _, wantKind := range []string{"snapshot_delta", "materialized_command", "independent_rereview", "commit_live_recheck"} {
		if !proofKinds[wantKind] {
			t.Fatalf("missing required verification proof kind %q in %+v", wantKind, taskVerResp.Task.VerificationProofs)
		}
	}

	taskGetFrame, _ := callTool(25, "verify_tasks", map[string]any{
		"action":   "get",
		"audit_id": origAuditID,
		"task_id":  taskID,
	}, "")
	taskGetResp, _ := parseTasksResp(t, taskGetFrame.Raw)
	if taskGetResp.Task == nil || taskGetResp.Task.Status != types.TaskVerified {
		t.Fatalf("verify_tasks(get) expected VERIFIED task, got %+v", taskGetResp)
	}

	// Final verify_status projection confirms baseline_id, open_tasks=0, collaboration_state=VERIFIED.
	statusFrame, _ := callTool(26, "verify_status", map[string]any{
		"audit_id": origAuditID,
		"detail":   "compact",
	}, "")
	statusResp := parseAuditResp(t, statusFrame.Raw)
	if statusResp.BaselineID != bslID || statusResp.OpenTasks != 0 || statusResp.CollaborationState != types.CollabVerified {
		t.Fatalf("final verify_status projection mismatch: baseline=%q open_tasks=%d state=%q",
			statusResp.BaselineID, statusResp.OpenTasks, statusResp.CollaborationState)
	}
}

func TestMCPPhases3456SecretRedactionAndInvalidArgErrors(t *testing.T) {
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
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Handle() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	eng := &phase1FakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.ReviewerAlias == "baseline" {
				if onProgress != nil {
					onProgress(types.ProgressSnapshot{
						AuditID:  req.AuditID,
						Status:   types.JobRunning,
						Round:    req.Round,
						Turn:     1,
						MaxTurns: req.MaxTurns,
						Activity: "baseline scanning secret " + openAISecret,
					})
				}
				payload := fmt.Sprintf(`{
  "summary": "Baseline containing %s and %s",
  "items": [
    {"id": "REQ-001", "title": "Handle auth", "description": "Must never leak %s", "class": "EXPLICIT", "acceptance_criteria": ["Handle"]}
  ],
  "business_rules": ["Rotate %s"]
}`, openAISecret, githubSecret, awsSecret, ovrSecret)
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

			ev := []types.FileEvidence{mcpTestFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Hardcoded credential found",
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "no secrets", SourceRef: "app.go:1"}},
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Scrub secrets", Status: "PARTIAL", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:                     "F-001",
						Stage:                  3,
						Severity:               types.SeverityHigh,
						Status:                 types.StatusOpen,
						Location:               "app.go:2",
						Summary:                fmt.Sprintf("Leaked token %s and %s", githubSecret, awsSecret),
						Evidence:               "app.go:2 ref " + ovrSecret,
						CounterexampleOrImpact: "credential exposure " + openAISecret,
						MinimalFix:             "remove hardcoded credential",
					},
				},
			}
			return mcpValidatedRoundOutcome(req, res, ev, nil, nil)
		},
	}

	sessDir := t.TempDir()
	svc, _ := makePhases3456MCPService(t, sessDir, ws, nil, eng)
	h := startRawMCPHarness(t, NewServer(svc, "2.0.0-10x"))

	callToolRaw := func(id int, name string, rawArgs any, progressToken string) (rpcFrame, []rpcFrame) {
		t.Helper()
		params := map[string]any{
			"name":      name,
			"arguments": rawArgs,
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

	h.writeJSON(t, map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{"clientInfo": map[string]any{"name": "antigravity"}},
	})
	_, _ = h.readFrame(t)

	// 1. Secret redaction in verify_baseline(create) progress + JSON result
	bslFrame, bslProg := callToolRaw(2, "verify_baseline", map[string]any{
		"action":            "create",
		"workspace_path":    ws,
		"requirements_text": "Must authenticate safely without exposing " + openAISecret,
		"models":            []string{"claude-opus"},
	}, "bsl-secret-tok")
	_, bslTxt := parseBaselineResp(t, bslFrame.Raw)
	assertRedacted(t, "verify_baseline(create) result", bslTxt)
	sawBslSecretProg := false
	for _, pf := range bslProg {
		params, _ := pf.Raw["params"].(map[string]any)
		msg, _ := params["message"].(string)
		if strings.Contains(msg, "baseline scanning secret") {
			sawBslSecretProg = true
			assertRedacted(t, "verify_baseline(create) progress", msg)
		}
	}
	if !sawBslSecretProg {
		t.Fatalf("expected scrubbed notifications/progress for verify_baseline(create), got %+v", bslProg)
	}

	// Seed a FAIL audit for findings/decide/tasks secret redaction & invalid-arg tests
	startFrame, _ := callToolRaw(3, "verify_start", map[string]any{
		"workspace_path":       ws,
		"objective":            "Seed audit for phases 3-6 redaction & error matrix",
		"audit_type":           "code_delivery",
		"models":               []string{"claude-opus"},
		"host_command_outputs": []map[string]any{{"command": "go test ./...", "exit_code": 0, "output": "ok"}},
		"wait_seconds":         20,
	}, "")
	startResp := parseAuditResp(t, startFrame.Raw)
	auditID := startResp.AuditID

	// 2. Secret redaction in verify_findings(list & get)
	fListFrame, _ := callToolRaw(4, "verify_findings", map[string]any{
		"action":   "list",
		"audit_id": auditID,
	}, "")
	fListResp, fListTxt := parseFindingsResp(t, fListFrame.Raw)
	assertRedacted(t, "verify_findings(list) result", fListTxt)
	if len(fListResp.Findings) == 0 {
		t.Fatalf("expected >=1 finding from verify_findings(list)")
	}
	fID := fListResp.Findings[0].FindingID

	fGetFrame, _ := callToolRaw(5, "verify_findings", map[string]any{
		"action":     "get",
		"audit_id":   auditID,
		"finding_id": fID,
	}, "")
	_, fGetTxt := parseFindingsResp(t, fGetFrame.Raw)
	assertRedacted(t, "verify_findings(get) result", fGetTxt)

	// 3. Secret redaction in verify_decide(record & list)
	decFrame, _ := callToolRaw(6, "verify_decide", map[string]any{
		"action":                "record",
		"audit_id":              auditID,
		"finding_ids":           []string{fID},
		"outcome":               "ACCEPT",
		"rationale":             fmt.Sprintf("Rotate leaked %s and %s immediately", openAISecret, githubSecret),
		"accepted_risks":        []string{"Temporary rotation window for " + awsSecret},
		"rejected_alternatives": []string{"Keep static override " + ovrSecret},
	}, "")
	decResp, decTxt := parseDecideResp(t, decFrame.Raw)
	assertRedacted(t, "verify_decide(record) result", decTxt)

	decListFrame, _ := callToolRaw(7, "verify_decide", map[string]any{
		"action":   "list",
		"audit_id": auditID,
	}, "")
	_, decListTxt := parseDecideResp(t, decListFrame.Raw)
	assertRedacted(t, "verify_decide(list) result", decListTxt)

	// 4. Secret redaction in verify_tasks(create, update, get)
	taskFrame, _ := callToolRaw(8, "verify_tasks", map[string]any{
		"action":         "create",
		"audit_id":       auditID,
		"title":          "Purge " + openAISecret,
		"description":    fmt.Sprintf("Scrub %s and %s from app.go", githubSecret, awsSecret),
		"decision_id":    decResp.Decision.ID,
		"finding_ids":    []string{fID},
		"affected_files": []string{"app.go"},
	}, "")
	taskResp, taskTxt := parseTasksResp(t, taskFrame.Raw)
	assertRedacted(t, "verify_tasks(create) result", taskTxt)

	taskUpdFrame, _ := callToolRaw(9, "verify_tasks", map[string]any{
		"action":            "update",
		"audit_id":          auditID,
		"task_id":           taskResp.Task.ID,
		"expected_revision": taskResp.Task.Revision,
		"status":            "IN_PROGRESS",
		"reason":            "Rotating override token " + ovrSecret,
	}, "")
	_, taskUpdTxt := parseTasksResp(t, taskUpdFrame.Raw)
	assertRedacted(t, "verify_tasks(update) result", taskUpdTxt)

	// 5. Secret redaction in isError=true payloads across all 4 new tools
	secretAction := fmt.Sprintf("bogus %s %s %s %s", openAISecret, githubSecret, awsSecret, ovrSecret)
	redactionErrCases := []struct {
		tool   string
		args   map[string]any
		substr string
	}{
		{tool: "verify_baseline", args: map[string]any{"action": secretAction, "workspace_path": ws}, substr: "unsupported verify_baseline action"},
		{tool: "verify_findings", args: map[string]any{"action": secretAction, "audit_id": auditID}, substr: "unsupported verify_findings action"},
		{tool: "verify_decide", args: map[string]any{"action": secretAction, "audit_id": auditID}, substr: "unsupported verify_decide action"},
		{tool: "verify_tasks", args: map[string]any{"action": secretAction, "audit_id": auditID}, substr: "unsupported verify_tasks action"},
	}
	nextID := 20
	for _, tc := range redactionErrCases {
		nextID++
		f, _ := callToolRaw(nextID, tc.tool, tc.args, "")
		assertMCPToolErrorContains(t, f.Raw, tc.tool+"_error_redaction", tc.substr)
		assertRedacted(t, tc.tool+"(isError)", extractMCPText(t, f.Raw))
	}

	// 6. Comprehensive invalid-arg error shape verification across all 4 new tools
	invalidCases := []struct {
		name    string
		tool    string
		rawArgs any
		substr  string
	}{
		// verify_baseline
		{name: "baseline_non_object_string", tool: "verify_baseline", rawArgs: "bad", substr: "invalid verify_baseline arguments"},
		{name: "baseline_non_object_array", tool: "verify_baseline", rawArgs: []int{1, 2}, substr: "invalid verify_baseline arguments"},
		{name: "baseline_wrong_field_type", tool: "verify_baseline", rawArgs: map[string]any{"allow_same_family": "yes"}, substr: "invalid verify_baseline arguments"},
		{name: "baseline_missing_action", tool: "verify_baseline", rawArgs: map[string]any{"workspace_path": ws}, substr: "action is required"},
		{name: "baseline_create_missing_requirements", tool: "verify_baseline", rawArgs: map[string]any{"action": "create", "workspace_path": ws}, substr: "requirements_text or requirements_path is required"},
		{name: "baseline_invalid_detail", tool: "verify_baseline", rawArgs: map[string]any{"action": "get", "baseline_id": "bsl_x", "detail": "verbose"}, substr: "invalid detail"},
		{name: "baseline_unknown_audit", tool: "verify_baseline", rawArgs: map[string]any{"action": "compare", "audit_id": "aud_missing_bsl_p4"}, substr: "aud_missing_bsl_p4"},
		// verify_findings
		{name: "findings_non_object_string", tool: "verify_findings", rawArgs: "bad", substr: "invalid verify_findings arguments"},
		{name: "findings_non_object_number", tool: "verify_findings", rawArgs: 123, substr: "invalid verify_findings arguments"},
		{name: "findings_wrong_field_type", tool: "verify_findings", rawArgs: map[string]any{"finding_ids": "not-an-array"}, substr: "invalid verify_findings arguments"},
		{name: "findings_wrong_finding_checks_type", tool: "verify_findings", rawArgs: map[string]any{"finding_checks": "not-an-array"}, substr: "invalid verify_findings arguments"},
		{name: "findings_missing_action", tool: "verify_findings", rawArgs: map[string]any{"audit_id": auditID}, substr: "action is required"},
		{name: "findings_missing_audit_id", tool: "verify_findings", rawArgs: map[string]any{"action": "list"}, substr: "audit_id is required"},
		{name: "findings_get_missing_finding_id", tool: "verify_findings", rawArgs: map[string]any{"action": "get", "audit_id": auditID}, substr: "finding_id is required"},
		{name: "findings_invalid_detail", tool: "verify_findings", rawArgs: map[string]any{"action": "list", "audit_id": auditID, "detail": "verbose"}, substr: "invalid detail"},
		{name: "findings_unknown_audit", tool: "verify_findings", rawArgs: map[string]any{"action": "list", "audit_id": "aud_missing_fnd_p5"}, substr: "aud_missing_fnd_p5"},
		// verify_decide
		{name: "decide_non_object_string", tool: "verify_decide", rawArgs: "bad", substr: "invalid verify_decide arguments"},
		{name: "decide_non_object_array", tool: "verify_decide", rawArgs: []string{"x"}, substr: "invalid verify_decide arguments"},
		{name: "decide_wrong_field_type", tool: "verify_decide", rawArgs: map[string]any{"accepted_risks": 42}, substr: "invalid verify_decide arguments"},
		{name: "decide_missing_action", tool: "verify_decide", rawArgs: map[string]any{"audit_id": auditID}, substr: "action is required"},
		{name: "decide_missing_audit_id", tool: "verify_decide", rawArgs: map[string]any{"action": "list"}, substr: "audit_id is required"},
		{name: "decide_get_missing_decision_id", tool: "verify_decide", rawArgs: map[string]any{"action": "get", "audit_id": auditID}, substr: "decision_id is required"},
		{name: "decide_invalid_detail", tool: "verify_decide", rawArgs: map[string]any{"action": "list", "audit_id": auditID, "detail": "verbose"}, substr: "invalid detail"},
		{name: "decide_unknown_audit", tool: "verify_decide", rawArgs: map[string]any{"action": "list", "audit_id": "aud_missing_dec_p3"}, substr: "aud_missing_dec_p3"},
		// verify_tasks
		{name: "tasks_non_object_string", tool: "verify_tasks", rawArgs: "bad", substr: "invalid verify_tasks arguments"},
		{name: "tasks_non_object_number", tool: "verify_tasks", rawArgs: 99, substr: "invalid verify_tasks arguments"},
		{name: "tasks_wrong_field_type", tool: "verify_tasks", rawArgs: map[string]any{"re_review_round": "three"}, substr: "invalid verify_tasks arguments"},
		{name: "tasks_missing_action", tool: "verify_tasks", rawArgs: map[string]any{"audit_id": auditID}, substr: "action is required"},
		{name: "tasks_missing_audit_id", tool: "verify_tasks", rawArgs: map[string]any{"action": "list"}, substr: "audit_id is required"},
		{name: "tasks_get_missing_task_id", tool: "verify_tasks", rawArgs: map[string]any{"action": "get", "audit_id": auditID}, substr: "task_id is required"},
		{name: "tasks_invalid_detail", tool: "verify_tasks", rawArgs: map[string]any{"action": "list", "audit_id": auditID, "detail": "verbose"}, substr: "invalid detail"},
		{name: "tasks_unknown_audit", tool: "verify_tasks", rawArgs: map[string]any{"action": "list", "audit_id": "aud_missing_tsk_p6"}, substr: "aud_missing_tsk_p6"},
	}

	for _, tc := range invalidCases {
		nextID++
		f, _ := callToolRaw(nextID, tc.tool, tc.rawArgs, "")
		assertMCPToolErrorContains(t, f.Raw, tc.name, tc.substr)
	}

	// Confirm unknown audit IDs across all 4 tools created zero orphan session/collab files.
	for _, missingID := range []string{"aud_missing_bsl_p4", "aud_missing_fnd_p5", "aud_missing_dec_p3", "aud_missing_tsk_p6"} {
		for _, p := range []string{
			filepath.Join(sessDir, missingID+".json"),
			filepath.Join(sessDir, missingID+".lock"),
			filepath.Join(sessDir, "collab", missingID+".json"),
			filepath.Join(sessDir, "collab", missingID+".lock"),
		} {
			if _, statErr := os.Stat(p); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("unknown audit %s created orphan file %s (stat err=%v)", missingID, p, statErr)
			}
		}
	}
}

func TestMCPCompactBusinessWorkflowsTruncationAndNonMutation(t *testing.T) {
	entities := make([]types.BusinessEntitySummary, 12)
	for i := range entities {
		entities[i] = types.BusinessEntitySummary{
			ID:            fmt.Sprintf("ent_%02d", i),
			Name:          fmt.Sprintf("OrderEntity%02d", i),
			Module:        "internal/orders",
			Fields:        []string{"ID", "Status"},
			States:        []string{"PENDING", "PAID"},
			EpistemicTier: types.EpistemicStronglySupported,
		}
	}
	globalTransitions := make([]types.BusinessStateTransition, 18)
	for i := range globalTransitions {
		globalTransitions[i] = types.BusinessStateTransition{
			Entity:        "Order",
			FromState:     fmt.Sprintf("S%02d", i),
			ToState:       fmt.Sprintf("S%02d", i+1),
			TriggerSymbol: fmt.Sprintf("Advance%02d", i),
			EpistemicTier: types.EpistemicStronglySupported,
		}
	}
	workflows := make([]types.BusinessWorkflow, 10)
	for i := range workflows {
		steps := make([]types.BusinessWorkflowStep, 9)
		for s := range steps {
			steps[s] = types.BusinessWorkflowStep{
				Symbol:      fmt.Sprintf("WF%02dStep%02d", i, s),
				Module:      "internal/orders",
				Kind:        "business_logic",
				EvidenceRef: fmt.Sprintf("internal/orders/wf.go:%d", s+1),
			}
		}
		localTrans := make([]types.BusinessStateTransition, 8)
		for tr := range localTrans {
			localTrans[tr] = types.BusinessStateTransition{
				Entity:        "Order",
				FromState:     fmt.Sprintf("L%02d", tr),
				ToState:       fmt.Sprintf("L%02d", tr+1),
				TriggerSymbol: fmt.Sprintf("LocalStep%02d", tr),
				EpistemicTier: types.EpistemicInferred,
			}
		}
		workflows[i] = types.BusinessWorkflow{
			ID:               fmt.Sprintf("wf_%02d", i),
			Name:             fmt.Sprintf("CheckoutWorkflow%02d", i),
			Entrypoint:       fmt.Sprintf("POST /orders/%d", i),
			Entities:         []string{"Order"},
			Steps:            steps,
			StateTransitions: localTrans,
			EpistemicTier:    types.EpistemicStronglySupported,
		}
	}
	gaps := make([]types.BusinessWorkflowGap, 12)
	for i := range gaps {
		gaps[i] = types.BusinessWorkflowGap{
			ID:             fmt.Sprintf("gap_%02d", i),
			Kind:           types.WorkflowGapMissingIdempotency,
			WorkflowID:     "wf_00",
			Entity:         "Order",
			Title:          fmt.Sprintf("Missing idempotency check %02d", i),
			Severity:       "high",
			EpistemicTier:  types.EpistemicInferred,
			RecommendedFix: fmt.Sprintf("Add idempotency key %02d", i),
		}
	}

	fullResp := &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_bw_compact_test",
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_bw_compact_test",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				Entities:           entities,
				StateTransitions:   globalTransitions,
				Workflows:          workflows,
				Gaps:               gaps,
				CoverageIncomplete: true,
				ScannedFileCount:   77,
				AbstainedDetectors: []string{"distributed_tx", "race_detector"},
				Warnings:           []string{"partial graph coverage"},
			},
		},
	}

	// 1. Compact mode truncates via the shared orchestrator.CompactProjectResponse path
	// while preserving coverage/abstention metadata.
	compactResp := orchestrator.CompactProjectResponse(fullResp)
	if compactResp == nil || compactResp.Understanding == nil || compactResp.Understanding.BusinessWorkflows == nil {
		t.Fatalf("expected non-nil compacted BusinessWorkflows")
	}
	if compactResp.Understanding == fullResp.Understanding {
		t.Fatalf("expected distinct ProjectUnderstanding pointer in compact response")
	}
	cbw := compactResp.Understanding.BusinessWorkflows
	fbw := fullResp.Understanding.BusinessWorkflows
	if cbw == fbw {
		t.Fatalf("expected distinct BusinessWorkflowMap pointer in compact response")
	}
	if len(cbw.Entities) != 5 {
		t.Fatalf("compact Entities = %d, want 5", len(cbw.Entities))
	}
	if len(cbw.StateTransitions) != 5 {
		t.Fatalf("compact StateTransitions = %d, want 5", len(cbw.StateTransitions))
	}
	if len(cbw.Workflows) != 4 {
		t.Fatalf("compact Workflows = %d, want 4", len(cbw.Workflows))
	}
	for i, wf := range cbw.Workflows {
		if len(wf.Steps) != 6 {
			t.Fatalf("compact Workflows[%d].Steps = %d, want 6", i, len(wf.Steps))
		}
		if len(wf.StateTransitions) != 3 {
			t.Fatalf("compact Workflows[%d].StateTransitions = %d, want 3", i, len(wf.StateTransitions))
		}
	}
	if len(cbw.Gaps) != 5 {
		t.Fatalf("compact Gaps = %d, want 5", len(cbw.Gaps))
	}
	if !cbw.CoverageIncomplete || cbw.ScannedFileCount != 77 {
		t.Fatalf("compact coverage metadata lost: incomplete=%v scanned=%d", cbw.CoverageIncomplete, cbw.ScannedFileCount)
	}
	if len(cbw.AbstainedDetectors) != 2 || cbw.AbstainedDetectors[0] != "distributed_tx" || cbw.AbstainedDetectors[1] != "race_detector" {
		t.Fatalf("compact AbstainedDetectors mismatch: %+v", cbw.AbstainedDetectors)
	}
	if len(cbw.Warnings) != 2 || cbw.Warnings[0] != "partial graph coverage" ||
		!strings.Contains(cbw.Warnings[1], `detail="full"`) ||
		!strings.Contains(cbw.Warnings[1], "truncated") {
		t.Fatalf("compact Warnings expected original warning + detail=\"full\" truncation notice, got: %+v", cbw.Warnings)
	}

	// 2. Full response remains completely untruncated and unmutated (even if compact copy is mutated afterwards).
	cbw.Entities[0].Name = "MUTATED_ENTITY"
	cbw.Workflows[0].Steps[0].Symbol = "MUTATED_STEP"
	cbw.Workflows[0].StateTransitions[0].ToState = "MUTATED_STATE"
	cbw.Gaps[0].Title = "MUTATED_GAP"
	cbw.AbstainedDetectors[0] = "MUTATED_DETECTOR"
	cbw.Warnings[0] = "MUTATED_WARNING"

	if len(fbw.Entities) != 12 || fbw.Entities[0].Name != "OrderEntity00" {
		t.Fatalf("fullResp Entities mutated or truncated: len=%d first=%+v", len(fbw.Entities), fbw.Entities[0])
	}
	if len(fbw.StateTransitions) != 18 {
		t.Fatalf("fullResp StateTransitions truncated: len=%d", len(fbw.StateTransitions))
	}
	if len(fbw.Workflows) != 10 || len(fbw.Workflows[0].Steps) != 9 || fbw.Workflows[0].Steps[0].Symbol != "WF00Step00" {
		t.Fatalf("fullResp Workflows/Steps mutated or truncated: wfLen=%d stepsLen=%d firstStep=%+v",
			len(fbw.Workflows), len(fbw.Workflows[0].Steps), fbw.Workflows[0].Steps[0])
	}
	if len(fbw.Workflows[0].StateTransitions) != 8 || fbw.Workflows[0].StateTransitions[0].ToState != "L01" {
		t.Fatalf("fullResp local StateTransitions mutated or truncated: len=%d first=%+v",
			len(fbw.Workflows[0].StateTransitions), fbw.Workflows[0].StateTransitions[0])
	}
	if len(fbw.Gaps) != 12 || fbw.Gaps[0].Title != "Missing idempotency check 00" {
		t.Fatalf("fullResp Gaps mutated or truncated: len=%d first=%+v", len(fbw.Gaps), fbw.Gaps[0])
	}
	if len(fbw.Warnings) != 1 || fbw.AbstainedDetectors[0] != "distributed_tx" || fbw.Warnings[0] != "partial graph coverage" {
		t.Fatalf("fullResp metadata mutated or unexpectedly got truncation warning: abstained=%+v warnings=%+v", fbw.AbstainedDetectors, fbw.Warnings)
	}

	// 3. Full serialization retains all 9 steps without truncation warning while compact serialization caps to 6 steps and includes truncation warning.
	fullJSON, err := marshalAndRedactResult(fullResp)
	if err != nil {
		t.Fatalf("marshal fullResp: %v", err)
	}
	compactJSON, err := marshalAndRedactResult(orchestrator.CompactProjectResponse(fullResp))
	if err != nil {
		t.Fatalf("marshal compactResp: %v", err)
	}
	var parsedFull, parsedCompact transport.ProjectResponse
	if err := json.Unmarshal([]byte(fullJSON), &parsedFull); err != nil {
		t.Fatalf("unmarshal fullJSON: %v", err)
	}
	if err := json.Unmarshal([]byte(compactJSON), &parsedCompact); err != nil {
		t.Fatalf("unmarshal compactJSON: %v", err)
	}
	if len(parsedFull.Understanding.BusinessWorkflows.Workflows[0].Steps) != 9 {
		t.Fatalf("full JSON truncated steps: got %d, want 9", len(parsedFull.Understanding.BusinessWorkflows.Workflows[0].Steps))
	}
	if len(parsedFull.Understanding.BusinessWorkflows.Warnings) != 1 {
		t.Fatalf("full JSON must not include compact truncation warning: %+v", parsedFull.Understanding.BusinessWorkflows.Warnings)
	}
	if len(parsedCompact.Understanding.BusinessWorkflows.Workflows[0].Steps) != 6 {
		t.Fatalf("compact JSON step cap mismatch: got %d, want 6", len(parsedCompact.Understanding.BusinessWorkflows.Workflows[0].Steps))
	}
	if len(parsedCompact.Understanding.BusinessWorkflows.Warnings) != 2 ||
		!strings.Contains(parsedCompact.Understanding.BusinessWorkflows.Warnings[1], `detail="full"`) {
		t.Fatalf("compact JSON missing detail=\"full\" truncation warning: %+v", parsedCompact.Understanding.BusinessWorkflows.Warnings)
	}

	// 4. Untruncated small BusinessWorkflowMap must NOT emit a truncation warning, while truncating only nested steps/local transitions DOES emit it.
	smallResp := &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_bw_small",
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_bw_small",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				Entities: entities[:2],
				Workflows: []types.BusinessWorkflow{{
					ID:    "wf_small",
					Name:  "SmallWF",
					Steps: workflows[0].Steps[:3],
				}},
				Warnings: []string{"existing note"},
			},
		},
	}
	compactSmall := orchestrator.CompactProjectResponse(smallResp)
	if len(compactSmall.Understanding.BusinessWorkflows.Warnings) != 1 || compactSmall.Understanding.BusinessWorkflows.Warnings[0] != "existing note" {
		t.Fatalf("untruncated compact BusinessWorkflowMap must not add truncation warning, got: %+v", compactSmall.Understanding.BusinessWorkflows.Warnings)
	}

	nestedTruncResp := &transport.ProjectResponse{
		Action:        transport.ProjectActionUnderstand,
		WorkspaceHash: "ws_bw_nested",
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash: "ws_bw_nested",
			BusinessWorkflows: &types.BusinessWorkflowMap{
				Workflows: []types.BusinessWorkflow{{
					ID:               "wf_nested",
					Name:             "NestedOnlyWF",
					Steps:            workflows[0].Steps[:2],
					StateTransitions: workflows[0].StateTransitions, // 8 > 3 local cap
				}},
			},
		},
	}
	compactNested := orchestrator.CompactProjectResponse(nestedTruncResp)
	if len(compactNested.Understanding.BusinessWorkflows.Workflows[0].StateTransitions) != 3 {
		t.Fatalf("nested local transitions not capped to 3: %d", len(compactNested.Understanding.BusinessWorkflows.Workflows[0].StateTransitions))
	}
	if len(compactNested.Understanding.BusinessWorkflows.Warnings) != 1 ||
		!strings.Contains(compactNested.Understanding.BusinessWorkflows.Warnings[0], `detail="full"`) {
		t.Fatalf("nested local transition truncation must emit detail=\"full\" warning, got: %+v", compactNested.Understanding.BusinessWorkflows.Warnings)
	}
	if len(nestedTruncResp.Understanding.BusinessWorkflows.Warnings) != 0 {
		t.Fatalf("nestedTruncResp original Warnings mutated: %+v", nestedTruncResp.Understanding.BusinessWorkflows.Warnings)
	}
}
