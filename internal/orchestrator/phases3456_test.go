package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase6HelperMatPass(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE6_MAT_PASS") != "1" {
		return
	}
	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintf(os.Stderr, "getwd error: %v\n", err)
		os.Exit(2)
	}
	if orig := os.Getenv("PHASE6_ORIG_WS"); orig != "" {
		normOrig, _ := filepath.EvalSymlinks(orig)
		normCWD, _ := filepath.EvalSymlinks(cwd)
		if strings.EqualFold(normOrig, normCWD) {
			fmt.Fprintf(os.Stderr, "expected isolated materialized dir, got original workspace %s\n", cwd)
			os.Exit(3)
		}
	}
	raw, err := os.ReadFile(filepath.Join(cwd, "app.go"))
	if err != nil {
		fmt.Fprintf(os.Stderr, "read materialized app.go error: %v\n", err)
		os.Exit(4)
	}
	if !strings.Contains(string(raw), "fixed_v2") {
		fmt.Fprintf(os.Stderr, "materialized app.go did not contain fixed_v2: %q\n", string(raw))
		os.Exit(5)
	}
	fmt.Fprintln(os.Stdout, "materialized command verified fixed_v2 cleanly")
	os.Exit(0)
}

func TestPhase6HelperMatFail(t *testing.T) {
	if os.Getenv("GO_WANT_PHASE6_MAT_FAIL") != "1" {
		return
	}
	fmt.Fprintln(os.Stderr, "materialized verify command simulated failure")
	os.Exit(1)
}

func addTrustedVerifyCmdsForWS(t *testing.T, cfg *config.Config, ws string, cmds map[string]types.VerifyCommand) {
	t.Helper()
	normWS, err := config.NormalizeWorkspacePath(ws)
	if err != nil {
		t.Fatalf("normalize workspace %s: %v", ws, err)
	}
	if cfg.Projects == nil {
		cfg.Projects = map[string]config.ProjectConfig{}
	}
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: cmds,
	}
}

func TestPhase3DecisionLedgerAndZeroGateBypass(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "handler.go"), []byte("package app\nfunc Handle() { _ = 1 }\n"), 0o600); err != nil {
		t.Fatalf("write handler.go: %v", err)
	}

	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "handler.go", 1, 2)}
			finding := types.Finding{
				ID:       "F-001",
				Stage:    2,
				Severity: types.SeverityHigh,
				Location: "handler.go:2",
				Summary:  fmt.Sprintf("Bug detected by %s", req.ReviewerAlias),
				Evidence: "Missing boundary check",
				Status:   types.StatusOpen,
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Blocking issue found",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "handle edge case", Status: "MISSING", Evidence: "handler.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{finding},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	st, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Phase 3 decision ledger test",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if st.Verdict != types.VerdictFail && st.Verdict != types.VerdictEscalate {
		t.Fatalf("expected FAIL/ESCALATE verdict, got %q", st.Verdict)
	}

	// Open a stalled discussion thread in DECISION_PENDING / DISCUSSION_PENDING state using Discuss(start).
	discResp, err := svc.Discuss(context.Background(), transport.DiscussRequest{
		Action:     "start",
		AuditID:    st.AuditID,
		Topic:      "Edge case fix strategy",
		FindingIDs: []string{"fnd:r1:rA:F-001#1"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start): %v", err)
	}

	// 1. Ambiguous raw finding ID ("F-001" present on both rA and rB) MUST fail closed.
	if _, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "record",
		AuditID:    st.AuditID,
		ThreadID:   discResp.Thread.ID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix edge case",
	}); !errors.Is(err, collab.ErrAmbiguousFindingID) {
		t.Fatalf("expected ErrAmbiguousFindingID for ambiguous raw ID, got %v", err)
	}

	// 2. Empty REJECT rationale MUST fail closed.
	if _, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:    "record",
		AuditID:   st.AuditID,
		Outcome:   types.DecisionReject,
		Rationale: "   ",
	}); err == nil {
		t.Fatal("expected error for empty REJECT rationale")
	}

	// 3. Record valid ACCEPT decision with ThreadID & canonical FindingID + IdempotencyKey.
	dec1, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:         "record",
		AuditID:        st.AuditID,
		ThreadID:       discResp.Thread.ID,
		FindingIDs:     []string{"fnd:r1:rA:F-001#1"},
		Outcome:        types.DecisionAccept,
		Rationale:      "Will validate edge case and add regression test",
		Author:         "primary",
		IdempotencyKey: "dec-k1",
	})
	if err != nil {
		t.Fatalf("Decide(ACCEPT): %v", err)
	}
	if dec1.Decision == nil || dec1.Replayed || dec1.CollaborationState != types.CollabImprovementPending {
		t.Fatalf("unexpected ACCEPT response: %+v", dec1)
	}
	if err := collab.VerifyDecisionDigest(*dec1.Decision); err != nil {
		t.Fatalf("VerifyDecisionDigest: %v", err)
	}

	// Idempotent replay with identical key/fingerprint returns Replayed=true cleanly.
	dec1Replay, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:         "record",
		AuditID:        st.AuditID,
		ThreadID:       discResp.Thread.ID,
		FindingIDs:     []string{"fnd:r1:rA:F-001#1"},
		Outcome:        types.DecisionAccept,
		Rationale:      "Will validate edge case and add regression test",
		Author:         "primary",
		IdempotencyKey: "dec-k1",
	})
	if err != nil {
		t.Fatalf("Decide(ACCEPT replay): %v", err)
	}
	if !dec1Replay.Replayed || dec1Replay.Decision == nil || dec1Replay.Decision.ID != dec1.Decision.ID {
		t.Fatalf("expected idempotent replay of %s, got %+v", dec1.Decision.ID, dec1Replay)
	}

	// Same idempotency key with different rationale MUST fail with IDEMPOTENCY_CONFLICT.
	if _, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:         "record",
		AuditID:        st.AuditID,
		ThreadID:       discResp.Thread.ID,
		FindingIDs:     []string{"fnd:r1:rA:F-001#1"},
		Outcome:        types.DecisionAccept,
		Rationale:      "Different rationale",
		IdempotencyKey: "dec-k1",
	}); !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on conflicting key reuse, got %v", err)
	}

	// 4. Supersede ACCEPT with REJECT when 0 open threads/tasks remain -> CollabVerified.
	dec2, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:               "record",
		AuditID:              st.AuditID,
		FindingIDs:           []string{"fnd:r1:rA:F-001#1"},
		Outcome:              types.DecisionReject,
		Rationale:            "False positive per domain invariant; handler only reachable after upstream validation",
		AcceptedRisks:        []string{"Internal invariant documented"},
		RejectedAlternatives: []string{"Redundant runtime nil branch"},
		SupersedesDecisionID: dec1.Decision.ID,
	})
	if err != nil {
		t.Fatalf("Decide(REJECT supersede): %v", err)
	}
	if dec2.CollaborationState != types.CollabVerified {
		t.Fatalf("expected CollabVerified after REJECT with 0 open threads/tasks, got %q", dec2.CollaborationState)
	}

	// 5. CRITICAL INV-1 GUARANTEE: Session PassBinding, HumanApproval, and Verdict MUST remain UNTOUCHED!
	reloadedSess, err := store.Load(st.AuditID)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	if reloadedSess.LatestVerdict != types.VerdictFail || reloadedSess.PassBinding != nil || reloadedSess.HumanApproval != nil {
		t.Fatalf("INV-1 violation: Decide mutated core session gate fields! verdict=%q pass_binding=%v human_approval=%v",
			reloadedSess.LatestVerdict, reloadedSess.PassBinding, reloadedSess.HumanApproval)
	}

	// 6. list & get return immutable ledger cleanly.
	listResp, err := svc.Decide(context.Background(), transport.DecideRequest{Action: "list", AuditID: st.AuditID})
	if err != nil || len(listResp.Decisions) != 2 {
		t.Fatalf("Decide(list): len=%d err=%v", len(listResp.Decisions), err)
	}
	getResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "get",
		AuditID:    st.AuditID,
		DecisionID: dec1.Decision.ID,
	})
	if err != nil || getResp.Decision == nil || getResp.Decision.ID != dec1.Decision.ID {
		t.Fatalf("Decide(get): resp=%+v err=%v", getResp, err)
	}
}

func TestPhase4StandalonePreAuditBaselineAndAdoption(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	wsOther := t.TempDir()

	// Create workspace requirements file + partial implementation (only REQ-001 covered!).
	if err := os.WriteFile(filepath.Join(ws, "requirements.md"), []byte(`# Auth Requirements
1. Login endpoint authenticating credentials and issuing JWT tokens.
2. Refresh token rotation invalidating used refresh tokens.
3. Optional: dark mode user preference setting.
4. Timeout threshold needs clarification.
`), 0o600); err != nil {
		t.Fatalf("write requirements.md: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "auth.go"), []byte("package app\nfunc LoginEndpoint() { // issuing tokens\n}\n"), 0o600); err != nil {
		t.Fatalf("write auth.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, ".env"), []byte("SECRET_VALUE=topsecret\n"), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	cfg := testConfig()
	reg := engine.NewRegistry()
	var baselineEngineCalls int
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.ReviewerAlias == "baseline" {
				baselineEngineCalls++
				// Confirm pre-rationale prompt isolation (no primary rationale injected).
				if strings.Contains(req.UserPrompt, "F-001") {
					return engine.RoundOutcome{}, fmt.Errorf("pre-rationale violation: primary audit findings leaked into baseline prompt")
				}
				payload := `{
  "summary": "Independent pre-rationale auth specification baseline",
  "items": [
    {"id": "REQ-001", "title": "Login endpoint", "description": "Authenticate credentials and issue tokens", "class": "EXPLICIT", "acceptance_criteria": ["Login endpoint", "authenticating", "tokens"]},
    {"id": "REQ-002", "title": "Refresh rotation", "description": "Rotate refresh tokens on exchange", "class": "IMPLIED", "acceptance_criteria": ["rotate refresh tokens"]},
    {"id": "REQ-003", "title": "Dark mode toggle", "description": "Optional dark mode UI setting", "class": "OPTIONAL", "acceptance_criteria": ["dark mode toggle"]},
    {"id": "REQ-004", "title": "Timeout threshold", "description": "Clarify token TTL vs idle timeout", "class": "NEEDS_CLARIFICATION", "acceptance_criteria": ["clarify timeout threshold"]}
  ],
  "business_rules": ["Used refresh tokens cannot be replayed"],
  "product_opportunities": ["Dark mode preference"]
}`
				if req.Validator != nil {
					vr := req.Validator(engine.TurnValidationInput{
						Round:            req.Round,
						Turn:             1,
						MaxTurns:         req.MaxTurns,
						RawAssistantText: payload,
					})
					if !vr.Accepted || vr.FatalErr != nil {
						return engine.RoundOutcome{}, fmt.Errorf("baseline validator rejected: accepted=%v fatal=%v retry=%s", vr.Accepted, vr.FatalErr, vr.RetryPrompt)
					}
				}
				return engine.RoundOutcome{
					FinalTurn:        1,
					RawAssistantText: payload,
					UsedModel:        req.Target,
					TurnsUsed:        1,
				}, nil
			}
			// Round 1 audit execution on StartAudit(baseline_id=...)
			ev := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 3)}
			return fakeValidatedOutcome(req, testPassResult("baseline adopted audit ok"), ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// Sensitive .env as requirements_path MUST fail closed via sandbox.
	if _, err := svc.Baseline(context.Background(), transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    ws,
		RequirementsPath: ".env",
		CallerFamily:     "anthropic",
	}, "", nil); err == nil {
		t.Fatal("expected sandbox to block reading .env as requirements_path")
	}

	// 1. Create standalone baseline on fresh workspace with ZERO audit_id (F-016).
	cr, err := svc.Baseline(context.Background(), transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    ws,
		RequirementsPath: "requirements.md",
		CallerFamily:     "anthropic",
		IdempotencyKey:   "bsl-standalone-1",
	}, "", nil)
	if err != nil {
		t.Fatalf("Baseline(create standalone): %v", err)
	}
	if cr.BaselineID == "" || cr.AuditID != "" || cr.Baseline == nil || cr.Replayed {
		t.Fatalf("unexpected standalone baseline response: %+v", cr)
	}
	if err := collab.VerifyBaselineDigest(*cr.Baseline); err != nil {
		t.Fatalf("VerifyBaselineDigest: %v", err)
	}

	// Idempotent replay with same key executes ZERO extra model calls.
	crReplay, err := svc.Baseline(context.Background(), transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    ws,
		RequirementsPath: "requirements.md",
		CallerFamily:     "anthropic",
		IdempotencyKey:   "bsl-standalone-1",
	}, "", nil)
	if err != nil || !crReplay.Replayed || crReplay.BaselineID != cr.BaselineID || baselineEngineCalls != 1 {
		t.Fatalf("expected idempotent replay with 1 model call total, got replay=%v id=%s calls=%d err=%v",
			crReplay, crReplay.BaselineID, baselineEngineCalls, err)
	}

	// Conflict when same key reused with different requirements.
	if _, err := svc.Baseline(context.Background(), transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    ws,
		RequirementsText: "Completely different spec",
		CallerFamily:     "anthropic",
		IdempotencyKey:   "bsl-standalone-1",
	}, "", nil); !errors.Is(err, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict on conflicting baseline key, got %v", err)
	}

	// 2. Reject adopting baseline across mismatched workspaces (fail-closed F-016).
	if _, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: wsOther,
		Objective:     "Cross workspace baseline adoption should fail",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"." + string(filepath.Separator)},
		BaselineID:    cr.BaselineID,
		CallerFamily:  "anthropic",
		WaitSeconds:   intPtr(5),
	}, "", nil); err == nil {
		t.Fatal("expected StartAudit to reject cross-workspace baseline adoption")
	}

	// 3. Adopt standalone baseline into StartAudit(baseline_id=...) cleanly.
	started, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "Verify auth module against pre-audit baseline",
		AuditType:      types.AuditGeneralArtifact,
		ArtifactPaths:  []string{"auth.go"},
		BaselineID:     cr.BaselineID,
		CallerFamily:   "anthropic",
		WaitSeconds:    intPtr(10),
		IdempotencyKey: "start-with-bsl",
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(baseline_id): %v", err)
	}
	if started.BaselineID != cr.BaselineID {
		t.Fatalf("expected StartAudit/GetStatus to project BaselineID=%s, got %q", cr.BaselineID, started.BaselineID)
	}

	// Verify immutable copy embedded inside collab/<auditID>.json (and passes VerifyBaselineDigest).
	getRes, err := svc.Baseline(context.Background(), transport.BaselineRequest{
		Action:  "get",
		AuditID: started.AuditID,
	}, "", nil)
	if err != nil || getRes.Baseline == nil || getRes.Baseline.ID != cr.BaselineID {
		t.Fatalf("Baseline(get by audit_id) failed: %+v err=%v", getRes, err)
	}
	if err := collab.VerifyBaselineDigest(*getRes.Baseline); err != nil {
		t.Fatalf("embedded baseline digest failed: %v", err)
	}

	// 4. Compare baseline against workspace -> detects uncovered IMPLIED/OPTIONAL/NEEDS_CLARIFICATION,
	// persists canonical `fnd:baseline:<baselineID>:<itemID>#1` enrichments atomically, OPTIONAL = SeverityLow!
	cmpRes, err := svc.Baseline(context.Background(), transport.BaselineRequest{
		Action:  "compare",
		AuditID: started.AuditID,
	}, "", nil)
	if err != nil {
		t.Fatalf("Baseline(compare): %v", err)
	}
	if len(cmpRes.GapFindings) < 3 {
		t.Fatalf("expected >= 3 uncovered baseline gap findings (REQ-002..004), got %d: %+v", len(cmpRes.GapFindings), cmpRes.GapFindings)
	}
	var sawOptionalLow bool
	for _, g := range cmpRes.GapFindings {
		wantPrefix := "fnd:baseline:" + cr.BaselineID + ":"
		if !strings.HasPrefix(g.FindingID, wantPrefix) {
			t.Fatalf("unexpected canonical baseline finding ID %q (want prefix %q)", g.FindingID, wantPrefix)
		}
		if g.RequirementClass == types.ReqOptional {
			if g.Severity != types.SeverityLow || g.Category != types.CategoryProductOpportunity {
				t.Fatalf("F-001 violation: OPTIONAL gap finding must be Severity=LOW / CategoryProductOpportunity, got sev=%s cat=%s", g.Severity, g.Category)
			}
			sawOptionalLow = true
		}
	}
	if !sawOptionalLow {
		t.Fatalf("expected OPTIONAL gap finding in compare output: %+v", cmpRes.GapFindings)
	}
}

func TestPhase5FindingsListFilterValidateAndAuditReplay(t *testing.T) {
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "a.go"), []byte("package app\nfunc One() {\n\tunusedToken := 1\n\t_ = unusedToken\n}\n"), 0o600); err != nil {
		t.Fatalf("write a.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "b.go"), []byte("package app\nfunc Two() string {\n\treturn rawHeader\n}\n"), 0o600); err != nil {
		t.Fatalf("write b.go: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_ORCH_PHASE2_HELPER", "1")

	cfg := phase2TwoReviewerConfig()
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"unit_ok": {
			Cmd:            []string{exePath, "-test.run=^TestPhase2HelperVerifyCommandProcess$"},
			TimeoutSeconds: 15,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{
				testFileEvidence(t, ws, "a.go", 1, 5),
				testFileEvidence(t, ws, "b.go", 1, 4),
			}
			var findings []types.Finding
			var findingChecks map[string]types.FindingValidationCheck
			if req.ReviewerAlias == "rA" {
				findings = []types.Finding{
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "a.go:3",
						Summary:  "Valid span issue for unusedToken assignment verified by phase2 trusted command",
						Evidence: "line 3 unusedToken := 1 assignment; unit_ok reports orch phase2 trusted verify command ok",
						Status:   types.StatusOpen,
					},
					{
						ID:       "F-002",
						Stage:    2,
						Severity: types.SeverityLow,
						Location: "b.go:2-4",
						Summary:  "Minor rawHeader style note",
						Evidence: "b.go:3 returns rawHeader directly",
						Status:   types.StatusOpen,
					},
				}
				findingChecks = map[string]types.FindingValidationCheck{
					"F-001": {
						ExpectedSubstring: "unusedToken := 1",
						CommandID:         "unit_ok",
						ExpectedExitCode:  intPtr(0),
						ExpectedOutput:    "orch phase2 trusted verify command ok",
					},
				}
			} else {
				// Conflicting raw ID "F-001" citing out-of-range line -> VerifyEvidenceRefs marks REJECTED!
				findings = []types.Finding{
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityMedium,
						Location: "b.go:999",
						Summary:  "Bogus line claim",
						Evidence: "line 999 missing",
						Status:   types.StatusOpen,
					},
				}
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Findings available",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "IMPLEMENTED", Evidence: "a.go:1-5"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           findings,
				FindingChecks:      findingChecks,
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	st, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Phase 5 findings & replay test",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	// 1. List with severity filter.
	highOnly, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:   "list",
		AuditID:  st.AuditID,
		Severity: "HIGH",
	})
	if err != nil || len(highOnly.Findings) != 1 || highOnly.Findings[0].FindingID != "fnd:r1:rA:F-001#1" {
		t.Fatalf("Findings(list severity=HIGH): resp=%+v err=%v", highOnly, err)
	}

	// 2. Get ambiguous raw ID "F-001" MUST reject with ErrAmbiguousFindingID.
	if _, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:    "get",
		AuditID:   st.AuditID,
		FindingID: "F-001",
	}); !errors.Is(err, collab.ErrAmbiguousFindingID) {
		t.Fatalf("expected ErrAmbiguousFindingID on ambiguous get, got %v", err)
	}

	// Canonical get succeeds.
	gotOne, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:    "get",
		AuditID:   st.AuditID,
		FindingID: "fnd:r1:rA:F-001#1",
	})
	if err != nil || gotOne.Finding == nil || gotOne.Finding.FindingID != "fnd:r1:rA:F-001#1" {
		t.Fatalf("Findings(get canonical): resp=%+v err=%v", gotOne, err)
	}

	// 3a. Span-only validation (on findings without an ingested VerificationCheck) -> PARTIALLY_CONFIRMED / REJECTED (F-004).
	valSpanResp, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:         "validate",
		AuditID:        st.AuditID,
		FindingIDs:     []string{"fnd:r1:rA:F-002#1", "fnd:r1:rB:F-001#1"},
		VerifyCommands: []string{"unit_ok"},
		IdempotencyKey: "val-all-1",
	})
	if err != nil {
		t.Fatalf("Findings(validate span-only): %v", err)
	}
	if len(valSpanResp.Evidence) == 0 || len(valSpanResp.Findings) != 2 {
		t.Fatalf("expected server-observed evidence & 2 validated findings, got ev=%d findings=%d", len(valSpanResp.Evidence), len(valSpanResp.Findings))
	}
	spanStateByID := map[string]types.ValidationState{}
	for _, f := range valSpanResp.Findings {
		spanStateByID[f.FindingID] = f.ValidationState
	}
	if spanStateByID["fnd:r1:rA:F-002#1"] != types.ValidationPartiallyConfirmed {
		t.Fatalf("F-004: expected span-only validation to mark fnd:r1:rA:F-002#1 PARTIALLY_CONFIRMED, got %q", spanStateByID["fnd:r1:rA:F-002#1"])
	}
	if spanStateByID["fnd:r1:rB:F-001#1"] != types.ValidationRejected {
		t.Fatalf("expected out-of-range b.go:999 to be marked REJECTED, got %q", spanStateByID["fnd:r1:rB:F-001#1"])
	}
	for _, ev := range valSpanResp.Evidence {
		if !ev.ServerObserved {
			t.Fatalf("expected ServerObserved=true on every validation evidence ref: %+v", ev)
		}
		if ev.ClaimVerified {
			t.Fatalf("F-004: expected ClaimVerified=false on span-only evidence ref: %+v", ev)
		}
	}

	// 3b. Immutable reviewer-ingested VerificationCheck promotes fnd:r1:rA:F-001#1 to CONFIRMED
	// (ClaimVerified=true, ProofSource="finding_check"), while ad-hoc caller FindingChecks on
	// fnd:r1:rA:F-002#1 ONLY yield PARTIALLY_CONFIRMED (ClaimVerified=false, ProofSource="ad_hoc_probe").
	valResp, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:         "validate",
		AuditID:        st.AuditID,
		VerifyCommands: []string{"unit_ok"},
		FindingChecks: []types.FindingValidationCheck{
			{
				FindingID:         "fnd:r1:rA:F-002#1",
				ExpectedSubstring: "return rawHeader",
				CommandID:         "unit_ok",
				ExpectedExitCode:  intPtr(0),
				ExpectedOutput:    "orch phase2 trusted verify command ok",
			},
		},
		IdempotencyKey: "val-checks-1",
	})
	if err != nil {
		t.Fatalf("Findings(validate with FindingChecks): %v", err)
	}
	stateByID := map[string]types.ValidationState{}
	enrByID := map[string]types.FindingEnrichment{}
	for _, f := range valResp.Findings {
		stateByID[f.FindingID] = f.ValidationState
		enrByID[f.FindingID] = f
	}
	if stateByID["fnd:r1:rA:F-001#1"] != types.ValidationConfirmed {
		t.Fatalf("expected immutable VerificationCheck to mark fnd:r1:rA:F-001#1 CONFIRMED, got %q", stateByID["fnd:r1:rA:F-001#1"])
	}
	if stateByID["fnd:r1:rA:F-002#1"] != types.ValidationPartiallyConfirmed {
		t.Fatalf("F-004: expected ad-hoc caller FindingChecks on fnd:r1:rA:F-002#1 to remain PARTIALLY_CONFIRMED, got %q", stateByID["fnd:r1:rA:F-002#1"])
	}
	if enrByID["fnd:r1:rA:F-002#1"].VerificationCheck != nil {
		t.Fatalf("F-004: ad-hoc caller FindingChecks must never mutate VerificationCheck, got %+v", enrByID["fnd:r1:rA:F-002#1"].VerificationCheck)
	}
	if stateByID["fnd:r1:rB:F-001#1"] != types.ValidationRejected {
		t.Fatalf("expected out-of-range b.go:999 to remain REJECTED, got %q", stateByID["fnd:r1:rB:F-001#1"])
	}
	var sawClaimVerified, sawAdHocProbe bool
	for _, ev := range valResp.Evidence {
		if !ev.ServerObserved {
			t.Fatalf("expected ServerObserved=true on every validation evidence ref: %+v", ev)
		}
		if ev.ClaimVerified && ev.ProofSource == "finding_check" {
			sawClaimVerified = true
		}
		if !ev.ClaimVerified && ev.ProofSource == "ad_hoc_probe" {
			sawAdHocProbe = true
		}
	}
	if !sawClaimVerified || !sawAdHocProbe {
		t.Fatalf("expected both finding_check (ClaimVerified=true) and ad_hoc_probe (ClaimVerified=false) evidence, got claim=%v adhoc=%v", sawClaimVerified, sawAdHocProbe)
	}

	// Replay validate idempotency without duplicating evidence (FindingChecks included in fingerprint).
	valReplay, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:         "validate",
		AuditID:        st.AuditID,
		VerifyCommands: []string{"unit_ok"},
		FindingChecks: []types.FindingValidationCheck{
			{
				FindingID:         "fnd:r1:rA:F-002#1",
				ExpectedSubstring: "return rawHeader",
				CommandID:         "unit_ok",
				ExpectedExitCode:  intPtr(0),
				ExpectedOutput:    "orch phase2 trusted verify command ok",
			},
		},
		IdempotencyKey: "val-checks-1",
	})
	if err != nil || !valReplay.Replayed {
		t.Fatalf("expected Replayed=true on duplicate validate key, got %+v err=%v", valReplay, err)
	}
	if _, cerr := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:         "validate",
		AuditID:        st.AuditID,
		VerifyCommands: []string{"unit_ok"},
		FindingChecks: []types.FindingValidationCheck{
			{
				FindingID:         "fnd:r1:rA:F-002#1",
				ExpectedSubstring: "DIFFERENT",
			},
		},
		IdempotencyKey: "val-checks-1",
	}); !errors.Is(cerr, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict when FindingChecks differ for same key, got %v", cerr)
	}

	// 4. Audit Replay verification succeeds cleanly on untampered collab artifacts.
	repResp, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:  "replay",
		AuditID: st.AuditID,
	})
	if err != nil || repResp.ReplayReport == nil || !repResp.ReplayReport.Verified || repResp.ReplayReport.RecomputedStateDigest == "" {
		t.Fatalf("Findings(replay) expected verified report, got %+v err=%v", repResp, err)
	}

	// 5. Tampering evidence ServerObserved=false in collab file causes Replay to detect mismatch!
	collabStore := session.NewCollabStore(sessionsDir)
	if _, uerr := collabStore.UpdateTx(st.AuditID, func(cs *persistence.CollabState) error {
		if len(cs.Evidence) == 0 {
			return fmt.Errorf("missing evidence")
		}
		for i := range cs.Evidence {
			cs.Evidence[i].ServerObserved = false
		}
		return nil
	}); uerr != nil {
		t.Fatalf("tamper collab evidence: %v", uerr)
	}
	tamperReplay, err := svc.Findings(context.Background(), transport.FindingsRequest{
		Action:  "replay",
		AuditID: st.AuditID,
	})
	if err != nil || tamperReplay.ReplayReport == nil || tamperReplay.ReplayReport.Verified || len(tamperReplay.ReplayReport.Mismatches) == 0 {
		t.Fatalf("expected tamper replay to flag Verified=false with mismatches, got %+v err=%v", tamperReplay, err)
	}
}

func TestPhase6ImprovementTaskServerVerifiedClosureAndDrift(t *testing.T) {
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"bug_v1\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v1: %v", err)
	}

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	t.Setenv("GO_WANT_PHASE6_MAT_PASS", "1")
	t.Setenv("GO_WANT_PHASE6_MAT_FAIL", "1")
	t.Setenv("PHASE6_ORIG_WS", ws)

	cfg := testConfig()
	cfg.Autonomy.AllowUnconfinedTestSubprocesses = true
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"check_mat": {
			Cmd:            []string{exePath, "-test.run=^TestPhase6HelperMatPass$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
		"fail_cmd": {
			Cmd:            []string{exePath, "-test.run=^TestPhase6HelperMatFail$"},
			TimeoutSeconds: 15,
			ExecutionSafe:  true,
		},
	})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			if strings.Contains(req.AuditID, "rerev") || strings.Contains(req.UserPrompt, "re-review pass") || strings.HasPrefix(req.AuditID, "aud_") && req.Round == 1 {
				// Let Objective differentiate initial FAIL audit vs re-review PASS audits cleanly!
			}
			// Read current app.go to drive deterministic verdict when fixed_v2 + PASS objective.
			rawApp, _ := os.ReadFile(filepath.Join(ws, "app.go"))
			if strings.Contains(string(rawApp), "fixed_v2") && !strings.Contains(req.UserPrompt, "force_fail_rerev") {
				reqText := "F-001: fix bug_v1 return value in app.go"
				if tid := extractTestPromptTaskID(req.UserPrompt); tid != "" {
					reqText = fmt.Sprintf("%s (F-001): fix bug_v1 return value in app.go", tid)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictPass,
					Summary:            "Independent re-review verified app.go fixed_v2 cleanly",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: reqText, Status: "IMPLEMENTED", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "bug_v1 present in app.go",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "fix bug_v1", Status: "MISSING", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2",
					Summary:  "Returns buggy bug_v1",
					Evidence: "return \"bug_v1\"",
					Status:   types.StatusOpen,
				}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Run failing initial audit + record ACCEPT decision.
	origAudit, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Initial failing review of app.go",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Status != types.JobCompleted {
		t.Fatalf("StartAudit(initial): status=%s err=%v (%s)", origAudit.Status, err, origAudit.Error)
	}
	decResp, err := svc.Decide(context.Background(), transport.DecideRequest{
		Action:     "record",
		AuditID:    origAudit.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix app.go to return fixed_v2",
	})
	if err != nil || decResp.CollaborationState != types.CollabImprovementPending {
		t.Fatalf("Decide(ACCEPT): resp=%+v err=%v", decResp, err)
	}

	// Capture an early pre-edit PASS re-review session bound to OLD v1 file hash (for negative test!).
	// Wait: we mutate app.go? Let's write a helper audit or test stale snapshot binding via direct session after edit.

	// 2. Create Task A (with trusted check_mat) & verify DAG unknown dependency / cycle check.
	taskAResp, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Fix Return Value in app.go",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"check_mat"},
		IdempotencyKey:   "create-task-a",
	})
	if err != nil || taskAResp.Task == nil {
		t.Fatalf("Tasks(create A): resp=%+v err=%v", taskAResp, err)
	}
	taskA := taskAResp.Task
	if taskA.Status != types.TaskOpen || taskA.Revision != 1 || taskA.BaselineSnapshotSHA == "" {
		t.Fatalf("unexpected initial taskA state: %+v", taskA)
	}

	// Unknown dependency rejects cleanly.
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Bad dep task",
		DependsOnTaskIDs: []string{"tsk_nonexistent"},
	}); err == nil {
		t.Fatal("expected create with unknown dependency to fail")
	}

	// Direct cycle in ValidateTaskDAG also rejects with ErrTaskCycle (verified on unit level + create self-check).
	if stStatus, gerr := svc.GetStatus(context.Background(), origAudit.AuditID, 0, nil); gerr != nil || stStatus.OpenTasks != 1 {
		t.Fatalf("expected GetStatus.OpenTasks=1, got %+v err=%v", stStatus, gerr)
	}

	// 3. Enforce caller restrictions (F-010): caller CANNOT self-mark VERIFIED or REGRESSED, and stale revision rejects.
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision,
		Status:           types.TaskVerified,
	}); !errors.Is(err, collab.ErrCallerCannotVerifyTask) {
		t.Fatalf("expected ErrCallerCannotVerifyTask for VERIFIED, got %v", err)
	}
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: taskA.Revision,
		Status:           types.TaskRegressed,
	}); !errors.Is(err, collab.ErrCallerCannotVerifyTask) {
		t.Fatalf("expected ErrCallerCannotVerifyTask for REGRESSED, got %v", err)
	}
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 99,
		Status:           types.TaskInProgress,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("expected ErrTaskRevisionMismatch on wrong ExpectedRevision, got %v", err)
	}

	// 4. Advance task A to IN_PROGRESS -> IMPLEMENTED BEFORE editing app.go -> Proof 1 rejects ErrSnapshotUnchanged!
	upInProg, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 1,
		Status:           types.TaskInProgress,
		Reason:           "starting implementation",
	})
	if err != nil || upInProg.Task.Revision != 2 {
		t.Fatalf("update IN_PROGRESS failed: %+v err=%v", upInProg, err)
	}
	upNoChangeImpl, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 2,
		Status:           types.TaskImplemented,
		Reason:           "premature implemented",
	})
	if err != nil || upNoChangeImpl.Task.Revision != 3 {
		t.Fatalf("update IMPLEMENTED (unchanged) failed: %+v err=%v", upNoChangeImpl, err)
	}
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 3,
		ReReviewAuditID:  origAudit.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotUnchanged) {
		t.Fatalf("expected Proof 1 ErrSnapshotUnchanged when workspace unmodified, got %v", err)
	}

	// 5. Actually edit app.go -> fixed_v2 and update task status cleanly.
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	upImplV2, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 3,
		Status:           types.TaskImplemented,
		Reason:           "implemented fixed_v2 in app.go",
	})
	if err != nil || upImplV2.Task.Revision != 4 {
		t.Fatalf("update IMPLEMENTED v2 failed: %+v err=%v", upImplV2, err)
	}

	// 6. Negative Proof 2 & Proof 3 checks before happy closure:
	// (a) Failing command fails Proof 2.
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 4,
		VerifyCommandIDs: []string{"fail_cmd"},
		ReReviewAuditID:  origAudit.AuditID,
	}); err == nil {
		t.Fatal("expected failing verify command to fail Proof 2")
	}

	// (b) Same-family PASS audit fails Proof 3 (ErrNotIndependentReviewer)!
	sameFamAudit, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:   ws,
		Objective:       "Same-family re-review for task " + taskA.ID,
		AuditType:       types.AuditGeneralArtifact,
		ArtifactPaths:   []string{"app.go"},
		CallerFamily:    "anthropic",
		AllowSameFamily: true,
		Models:          []string{"claude-opus"},
		WaitSeconds:     intPtr(10),
	}, "", nil)
	if err != nil || sameFamAudit.Verdict != types.VerdictPass {
		t.Fatalf("expected sameFamAudit PASS setup, got %+v err=%v", sameFamAudit, err)
	}
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 4,
		ReReviewAuditID:  sameFamAudit.AuditID,
	}); !errors.Is(err, collab.ErrNotIndependentReviewer) {
		t.Fatalf("expected Proof 3 ErrNotIndependentReviewer on same-family reviewer, got %v", err)
	}

	// (c) F-006 + Proof 3 stale snapshot binding:
	// Capture staleAudit on v2, then mutate app.go to v2_extra and run freshPassAudit on v2_extra.
	staleAudit, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review bound to v2 before v2_extra edit for task " + taskA.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || staleAudit.Verdict != types.VerdictPass {
		t.Fatalf("staleAudit setup failed: %+v err=%v", staleAudit, err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"fixed_v2_extra\" }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2_extra: %v", err)
	}

	// Run fresh independent PASS re-review bound to current live workspace bytes (`fixed_v2_extra`).
	freshPassAudit, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Fresh independent re-review bound to current app.go for task " + taskA.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || freshPassAudit.Verdict != types.VerdictPass {
		t.Fatalf("freshPassAudit failed: %+v err=%v", freshPassAudit, err)
	}

	// F-006: Even though freshPassAudit matches fixed_v2_extra, verify MUST reject because
	// ImplementedSnapshotSHA recorded at rev 4 was fixed_v2!
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 4,
		ReReviewAuditID:  freshPassAudit.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("F-006: expected ErrSnapshotMaterializationMismatch when files changed after IMPLEMENTED without revisioned update, got %v", err)
	}

	// Explicitly record the replacement implementation snapshot via revisioned IMPLEMENTED -> IMPLEMENTED update.
	upImplV2Extra, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 4,
		Status:           types.TaskImplemented,
		Reason:           "record replacement fixed_v2_extra snapshot",
	})
	if err != nil || upImplV2Extra.Task.Revision != 5 {
		t.Fatalf("update IMPLEMENTED v2_extra failed: %+v err=%v", upImplV2Extra, err)
	}

	// Proof 3: staleAudit (bound to v2) MUST still be rejected against recorded v2_extra snapshot!
	if _, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 5,
		ReReviewAuditID:  staleAudit.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("expected Proof 3 ErrSnapshotMaterializationMismatch on stale re-review audit, got %v", err)
	}

	// 7. Call verify with ExpectedRevision=5 & freshPassAudit -> ALL 4 proofs pass & TaskA promoted to server-owned VERIFIED!
	verResp, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 5,
		ReReviewAuditID:  freshPassAudit.AuditID,
		IdempotencyKey:   "verify-task-a-1",
	})
	if err != nil {
		t.Fatalf("Tasks(verify) failed: %v", err)
	}
	if verResp.Task == nil || verResp.Task.Status != types.TaskVerified || verResp.Task.Revision != 6 {
		t.Fatalf("expected VERIFIED task at revision 6, got %+v", verResp.Task)
	}
	if verResp.Task.ImplementedSnapshotSHA != upImplV2Extra.Task.ImplementedSnapshotSHA {
		t.Fatalf("F-006: verify must preserve recorded ImplementedSnapshotSHA=%s, got %s",
			upImplV2Extra.Task.ImplementedSnapshotSHA, verResp.Task.ImplementedSnapshotSHA)
	}
	if verResp.CollaborationState != types.CollabVerified {
		t.Fatalf("expected CollabVerified after closing only open task, got %q", verResp.CollaborationState)
	}
	proofKinds := map[string]bool{}
	for _, p := range verResp.Task.VerificationProofs {
		if !p.ServerObserved {
			t.Fatalf("expected ServerObserved=true on verification proof %+v", p)
		}
		proofKinds[p.Kind] = true
	}
	for _, wantKind := range []string{"snapshot_delta", "materialized_command", "independent_rereview", "commit_live_recheck"} {
		if !proofKinds[wantKind] {
			t.Fatalf("missing required proof kind %q in %+v", wantKind, verResp.Task.VerificationProofs)
		}
	}

	// Idempotent replay of verify does not re-execute or bump revision.
	verReplay, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           taskA.ID,
		ExpectedRevision: 5,
		ReReviewAuditID:  freshPassAudit.AuditID,
		IdempotencyKey:   "verify-task-a-1",
	})
	if err != nil || !verReplay.Replayed || verReplay.Task.Revision != 6 {
		t.Fatalf("expected verify idempotent replay at rev 6, got %+v err=%v", verReplay, err)
	}

	// Check GetStatus projects OpenTasks == 0 cleanly.
	afterVerStatus, err := svc.GetStatus(context.Background(), origAudit.AuditID, 0, nil)
	if err != nil || afterVerStatus.OpenTasks != 0 || afterVerStatus.CollaborationState != types.CollabVerified {
		t.Fatalf("expected GetStatus OpenTasks=0 CollabVerified, got %+v err=%v", afterVerStatus, err)
	}

	// 8. LIVE WORKSPACE DRIFT DETECTION: edit app.go after verification -> GetStatus & Tasks(get) auto-reopen!
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() string { return \"drifted_v3\" }\n"), 0o600); err != nil {
		t.Fatalf("write drifted_v3: %v", err)
	}
	driftedStatus, err := svc.GetStatus(context.Background(), origAudit.AuditID, 0, nil)
	if err != nil {
		t.Fatalf("GetStatus after drift: %v", err)
	}
	if driftedStatus.OpenTasks != 1 || driftedStatus.CollaborationState != types.CollabReReviewPending {
		t.Fatalf("expected live drift detection to reopen task & report OpenTasks=1 CollabReReviewPending, got OpenTasks=%d state=%q",
			driftedStatus.OpenTasks, driftedStatus.CollaborationState)
	}
	driftedTaskResp, err := svc.Tasks(context.Background(), transport.TasksRequest{
		Action:  "get",
		AuditID: origAudit.AuditID,
		TaskID:  taskA.ID,
	})
	if err != nil || !driftedTaskResp.Task.DriftDetected || driftedTaskResp.Task.Status != types.TaskReReviewPending {
		t.Fatalf("expected TaskReReviewPending with DriftDetected=true, got %+v err=%v", driftedTaskResp, err)
	}
	if !strings.Contains(driftedTaskResp.Task.DriftReason, "app.go") {
		t.Fatalf("expected DriftReason to mention app.go, got %q", driftedTaskResp.Task.DriftReason)
	}
	// Suppress unused import error if json is not used directly in this file.
	_ = json.Marshal
	_ = time.Now
}

func TestPhase6F005F006ReReviewScopeSnapshotAndRevisionHardening(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Auth() bool { return false }\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "extra.go"), []byte("package app\nfunc Helper() int { return 1 }\n"), 0o600); err != nil {
		t.Fatalf("write extra.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "obsolete.go"), []byte("package app\nfunc Old() {}\n"), 0o600); err != nil {
		t.Fatalf("write obsolete.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "README.md"), []byte("# Docs\nInitial docs.\n"), 0o600); err != nil {
		t.Fatalf("write README.md: %v", err)
	}

	var (
		nextEvFiles   []string
		nextChecks    []types.Stage1Check
		nextPass      bool
		nextSummary   string
		initialFailed bool
	)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if !initialFailed {
				initialFailed = true
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Auth bypass in app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Enforce token verification", Status: "MISSING", Evidence: "app.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    3,
						Severity: types.SeverityHigh,
						Location: "app.go:2",
						Summary:  "Auth unconditionally returns false without signature validation",
						Evidence: "app.go:2",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			}
			var ev []types.FileEvidence
			for _, f := range nextEvFiles {
				ev = append(ev, testFileEvidence(t, ws, f, 1, 2))
			}
			verdict := types.VerdictFail
			if nextPass {
				verdict = types.VerdictPass
			}
			res := &types.RoundResult{
				Verdict:            verdict,
				Summary:            nextSummary,
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   nextChecks,
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Initial audit for F-005/F-006 hardening",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(initial): resp=%+v err=%v", origAudit, err)
	}
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    origAudit.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Implement signature verification",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Task 1: explicit AffectedFiles (independent_review_only).
	t1Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Enforce JWT signature validation",
		Description:      "Verify HMAC signature before allowing access",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create t1): %v", err)
	}
	t1 := t1Resp.Task

	// Task 2: unspecified AffectedFiles (independent_review_only) — captures BaselineFileHashes.
	t2Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Harden helper and auth routines",
		Description:      "Update signature validation and helper bounds",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{"F-001"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create t2): %v", err)
	}
	t2 := t2Resp.Task
	if len(t2.BaselineFileHashes) != 4 {
		t.Fatalf("expected 4 BaselineFileHashes captured at create, got %+v", t2.BaselineFileHashes)
	}

	// F-006 negative (1): update & verify with omitted/zero ExpectedRevision MUST be rejected.
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:  "update",
		AuditID: origAudit.AuditID,
		TaskID:  t1.ID,
		Status:  types.TaskInProgress,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("F-006: expected ErrTaskRevisionMismatch on update with ExpectedRevision=0, got %v", err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:          "verify",
		AuditID:         origAudit.AuditID,
		TaskID:          t1.ID,
		ReReviewAuditID: origAudit.AuditID,
	}); !errors.Is(err, collab.ErrTaskRevisionMismatch) {
		t.Fatalf("F-006: expected ErrTaskRevisionMismatch on verify with ExpectedRevision=0, got %v", err)
	}

	// Modify app.go only and mark t1 & t2 IMPLEMENTED.
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Auth() bool { return verifyHMAC() }\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	t1Impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           t1.ID,
		ExpectedRevision: t1.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update t1 IMPLEMENTED: %v", err)
	}
	t2Impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           t2.ID,
		ExpectedRevision: t2.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update t2 IMPLEMENTED: %v", err)
	}

	// F-005 negative (1): Unrelated passing audit of unchanged README.md is REJECTED for both t1 (with AffectedFiles) and t2 (without AffectedFiles).
	nextPass = true
	nextEvFiles = []string{"README.md"}
	nextSummary = "README formatting looks clean"
	nextChecks = []types.Stage1Check{{Requirement: "Verify README markdown formatting", Status: "IMPLEMENTED", Evidence: "README.md:1-2"}}
	unrelatedDocAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Audit README.md formatting",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"README.md"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || unrelatedDocAudit.Verdict != types.VerdictPass {
		t.Fatalf("unrelatedDocAudit failed: resp=%+v err=%v", unrelatedDocAudit, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           t1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  unrelatedDocAudit.AuditID,
	}); err == nil {
		t.Fatal("F-005: unrelated passing audit of unchanged README.md MUST be rejected for task with AffectedFiles")
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           t2.ID,
		ExpectedRevision: t2Impl.Task.Revision,
		ReReviewAuditID:  unrelatedDocAudit.AuditID,
	}); err == nil {
		t.Fatal("F-005: unrelated passing audit of unchanged README.md MUST be rejected for task without AffectedFiles")
	}

	// F-005 negative (2): Passing audit that mentions task.ID ONLY in Objective with an unrelated Stage1PlanChecks is REJECTED.
	nextPass = true
	nextEvFiles = []string{"app.go"}
	nextSummary = "Reviewed formatting cleanly"
	nextChecks = []types.Stage1Check{{Requirement: "Verify markdown heading style in README", Status: "IMPLEMENTED", Evidence: "app.go:1-2"}}
	objectiveOnlyAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Independent re-review referencing " + t1.ID + " only in objective",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || objectiveOnlyAudit.Verdict != types.VerdictPass {
		t.Fatalf("objectiveOnlyAudit failed: resp=%+v err=%v", objectiveOnlyAudit, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           t1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  objectiveOnlyAudit.AuditID,
	}); err == nil {
		t.Fatal("F-005: passing audit mentioning task.ID only in Objective with unrelated Stage1PlanChecks MUST be rejected")
	}

	// F-005 negative (3a): Unspecified AffectedFiles where a second file (extra.go) was modified outside re-review's evaluated files is REJECTED.
	if err := os.WriteFile(filepath.Join(ws, "extra.go"), []byte("package app\nfunc Helper() int { return 2 }\n"), 0o600); err != nil {
		t.Fatalf("write extra.go v2: %v", err)
	}
	t2ImplBoth, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           t2.ID,
		ExpectedRevision: t2Impl.Task.Revision,
		Status:           types.TaskImplemented,
		Reason:           "record snapshot with both app.go and extra.go modified",
	})
	if err != nil {
		t.Fatalf("update t2 IMPLEMENTED (app+extra): %v", err)
	}
	nextPass = true
	nextEvFiles = []string{"app.go"} // Deliberately omits modified extra.go!
	nextSummary = "Verified " + t2.ID + " on app.go"
	nextChecks = []types.Stage1Check{{Requirement: fmt.Sprintf("%s: %s (signature validation)", t2.ID, t2.Title), Status: "IMPLEMENTED", Evidence: "app.go:1-2"}}
	partialFileAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review for " + t2.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || partialFileAudit.Verdict != types.VerdictPass {
		t.Fatalf("partialFileAudit failed: resp=%+v err=%v", partialFileAudit, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           t2.ID,
		ExpectedRevision: t2ImplBoth.Task.Revision,
		ReReviewAuditID:  partialFileAudit.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("F-005: expected ErrSnapshotMaterializationMismatch when modified extra.go is uncovered by re-review, got %v", err)
	}

	// F-005 positive: Re-review covering BOTH modified files (app.go + extra.go) + task acceptance SUCCEEDS!
	nextPass = true
	nextEvFiles = []string{"app.go", "extra.go"}
	nextSummary = "Verified " + t2.ID + " across all modified files"
	nextChecks = []types.Stage1Check{{Requirement: fmt.Sprintf("%s: %s (signature validation and helper bounds)", t2.ID, t2.Title), Status: "IMPLEMENTED", Evidence: "app.go:1-2"}}
	fullChangedAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review for " + t2.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go", "extra.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || fullChangedAudit.Verdict != types.VerdictPass {
		t.Fatalf("fullChangedAudit failed: resp=%+v err=%v", fullChangedAudit, err)
	}
	t2Ver, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           t2.ID,
		ExpectedRevision: t2ImplBoth.Task.Revision,
		ReReviewAuditID:  fullChangedAudit.AuditID,
	})
	if err != nil || t2Ver.Task == nil || t2Ver.Task.Status != types.TaskVerified {
		t.Fatalf("F-005: expected fullChangedAudit to verify t2 cleanly, got resp=%+v err=%v", t2Ver, err)
	}

	// F-005 negative (3b): Unspecified AffectedFiles where a baseline file (obsolete.go) was deleted outside Git PassBinding is REJECTED.
	t3Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Remove obsolete legacy module",
		Description:      "Delete obsolete.go cleanly",
		DecisionID:       decResp.Decision.ID,
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create t3): %v", err)
	}
	if err := os.Remove(filepath.Join(ws, "obsolete.go")); err != nil {
		t.Fatalf("remove obsolete.go: %v", err)
	}
	t3Impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           t3Resp.Task.ID,
		ExpectedRevision: t3Resp.Task.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update t3 IMPLEMENTED: %v", err)
	}
	nextPass = true
	nextEvFiles = []string{"app.go"}
	nextSummary = "Verified " + t3Resp.Task.ID + " deletion"
	nextChecks = []types.Stage1Check{{Requirement: fmt.Sprintf("%s: %s", t3Resp.Task.ID, t3Resp.Task.Title), Status: "IMPLEMENTED", Evidence: "app.go:1-2"}}
	nonGitDeleteAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Re-review for " + t3Resp.Task.ID,
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || nonGitDeleteAudit.Verdict != types.VerdictPass {
		t.Fatalf("nonGitDeleteAudit failed: resp=%+v err=%v", nonGitDeleteAudit, err)
	}
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           t3Resp.Task.ID,
		ExpectedRevision: t3Impl.Task.Revision,
		ReReviewAuditID:  nonGitDeleteAudit.AuditID,
	}); !errors.Is(err, collab.ErrSnapshotMaterializationMismatch) {
		t.Fatalf("F-005: expected ErrSnapshotMaterializationMismatch when baseline file was deleted without Git PassBinding, got %v", err)
	}

	// F-006 negative (3): Snapshot capture failure on update(IMPLEMENTED) MUST fail the update rather than persisting empty ImplementedSnapshotSHA.
	goneWS := t.TempDir()
	if err := os.WriteFile(filepath.Join(goneWS, "a.go"), []byte("package a\nfunc A() {}\n"), 0o600); err != nil {
		t.Fatalf("write goneWS/a.go: %v", err)
	}
	goneReg := engine.NewRegistry()
	goneReg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, goneWS, "a.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "fail",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "MISSING", Evidence: "a.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Location: "a.go:2", Summary: "bug", Status: types.StatusOpen}},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})
	goneSvc := New(testConfig(), store, goneReg, prompts.NewBuilder(""))
	goneAudit, err := goneSvc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: goneWS,
		Objective:     "Snapshot capture failure test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"a.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(goneWS): %v", err)
	}
	if _, err := goneSvc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    goneAudit.AuditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix a.go",
	}); err != nil {
		t.Fatalf("Decide(goneWS): %v", err)
	}
	goneTaskResp, err := goneSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          goneAudit.AuditID,
		Title:            "Fix a.go",
		AffectedFiles:    []string{"a.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create goneWS): %v", err)
	}
	if err := os.RemoveAll(goneWS); err != nil {
		t.Fatalf("remove goneWS: %v", err)
	}
	if _, err := goneSvc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          goneAudit.AuditID,
		TaskID:           goneTaskResp.Task.ID,
		ExpectedRevision: goneTaskResp.Task.Revision,
		Status:           types.TaskImplemented,
	}); err == nil {
		t.Fatal("F-006: expected update(IMPLEMENTED) to fail when workspace snapshot capture fails")
	}
	afterGoneGet, err := goneSvc.Tasks(ctx, transport.TasksRequest{
		Action:  "get",
		AuditID: goneAudit.AuditID,
		TaskID:  goneTaskResp.Task.ID,
	})
	if err != nil {
		t.Fatalf("Tasks(get goneWS): %v", err)
	}
	if afterGoneGet.Task.Status != types.TaskOpen || afterGoneGet.Task.ImplementedSnapshotSHA != "" || afterGoneGet.Task.Revision != 1 {
		t.Fatalf("F-006: failed snapshot capture must leave task untouched (OPEN, empty ImplementedSnapshotSHA, rev 1), got %+v", afterGoneGet.Task)
	}
}

func extractTestPromptTaskID(prompt string) string {
	for _, tok := range strings.FieldsFunc(prompt, func(r rune) bool {
		return !((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-')
	}) {
		if strings.HasPrefix(tok, "tsk_") && len(tok) > len("tsk_") {
			return tok
		}
	}
	return ""
}

func TestPhase5F004LiveSnapshotHashFailureFailsClosed(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	appPath := filepath.Join(ws, "app.go")
	if err := os.WriteFile(appPath, []byte("package app\nfunc Check() {\n\tunusedToken := 1\n\t_ = unusedToken\n}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 5)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "Unused token issue",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check unusedToken", Status: "MISSING", Evidence: "app.go:3"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:3",
					Summary:  "Found unusedToken := 1 assignment",
					Evidence: "app.go:3 unusedToken := 1",
					Status:   types.StatusOpen,
				}},
				FindingChecks: map[string]types.FindingValidationCheck{
					"F-001": {
						ExpectedSubstring: "unusedToken := 1",
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()
	st, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-004 live snapshot fail-closed validation test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	// Simulate a persisted prior VerifiedHeadSHA on the session while live workspace has uncommitted changes
	// AND exceeds the sandbox workspace tree hashing byte limit (50 MiB).
	const stalePriorHead = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	if _, uerr := store.Update(st.AuditID, func(s *persistence.Session) error {
		s.VerifiedHeadSHA = stalePriorHead
		return nil
	}); uerr != nil {
		t.Fatalf("seed VerifiedHeadSHA: %v", uerr)
	}
	if err := os.WriteFile(appPath, []byte("package app\nfunc Check() {\n\tunusedToken := 1 // uncommitted edit\n\t_ = unusedToken\n}\n"), 0o600); err != nil {
		t.Fatalf("mutate app.go: %v", err)
	}
	oversized, err := os.Create(filepath.Join(ws, "oversized.bin"))
	if err != nil {
		t.Fatalf("create oversized.bin: %v", err)
	}
	if err := oversized.Truncate(50*1024*1024 + 1); err != nil {
		_ = oversized.Close()
		t.Fatalf("truncate oversized.bin: %v", err)
	}
	if err := oversized.Close(); err != nil {
		t.Fatalf("close oversized.bin: %v", err)
	}

	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: st.AuditID,
	})
	if err != nil {
		t.Fatalf("Findings(validate): %v", err)
	}
	if len(valResp.Findings) != 1 {
		t.Fatalf("expected 1 finding, got %d", len(valResp.Findings))
	}
	enr := valResp.Findings[0]
	if enr.ValidationState == types.ValidationConfirmed {
		t.Fatalf("F-004: live snapshot hash failure MUST fail closed (not CONFIRMED), got %s (reason=%q)", enr.ValidationState, enr.ValidationReason)
	}
	if enr.ValidationSnapshotSHA != "" {
		t.Fatalf("F-004: finding ValidationSnapshotSHA must remain empty (never fall back to VerifiedHeadSHA=%q), got %q", stalePriorHead, enr.ValidationSnapshotSHA)
	}
	for _, ev := range valResp.Evidence {
		if ev.SnapshotSHA == stalePriorHead || ev.SnapshotSHA != "" {
			t.Fatalf("F-004: evidence SnapshotSHA must be empty when live tree hash fails (never stale HEAD %q), got %+v", stalePriorHead, ev)
		}
		if ev.ClaimVerified {
			t.Fatalf("F-004: ClaimVerified must remain false when live snapshot hash fails, got %+v", ev)
		}
	}
	sawHashWarn := false
	for _, w := range valResp.Warnings {
		if strings.Contains(strings.ToLower(w), "snapshot hash failed") {
			sawHashWarn = true
			break
		}
	}
	if !sawHashWarn {
		t.Fatalf("F-004: expected warning mentioning live snapshot hash failure, got %v", valResp.Warnings)
	}
}

func TestPhase6F005StrictReviewerAcceptanceBindingCounterexample(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	workerPath := filepath.Join(ws, "worker.go")
	if err := os.WriteFile(workerPath, []byte("package worker\nfunc Process() int { return 0 }\n"), 0o600); err != nil {
		t.Fatalf("write worker.go: %v", err)
	}

	var (
		reReviewMode bool
		nextChecks   []types.Stage1Check
		nextSummary  string
	)
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "worker.go", 1, 2)}
			if !reReviewMode {
				// Two reviewers both emit raw ID "F-001" so bare "F-001" is ambiguous across the audit.
				summary := "Missing retry limit in worker.go"
				if req.ReviewerAlias == "rB" {
					summary = "Missing structured logging in worker.go"
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            summary,
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Enforce retry limit in worker", Status: "MISSING", Evidence: "worker.go:1-2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "worker.go:2",
						Summary:  summary,
						Evidence: "worker.go:2",
						Status:   types.StatusOpen,
					}},
				}
				return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				Summary:            nextSummary,
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   nextChecks,
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(phase2TwoReviewerConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	origAudit, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Initial audit of worker.go",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"worker.go"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || origAudit.Verdict != types.VerdictFail {
		t.Fatalf("StartAudit(initial): resp=%+v err=%v", origAudit, err)
	}
	const canonicalF001 = "fnd:r1:rA:F-001#1"
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    origAudit.AuditID,
		FindingIDs: []string{canonicalF001},
		Outcome:    types.DecisionAccept,
		Rationale:  "Enforce retry limit in worker.go",
	})
	if err != nil {
		t.Fatalf("Decide: %v", err)
	}

	// Create two tasks with the reviewer's exact counterexample title and affected file.
	task1Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Enforce retry limit in worker",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{canonicalF001},
		AffectedFiles:    []string{"worker.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create task1): %v", err)
	}
	task1 := task1Resp.Task

	task2Resp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          origAudit.AuditID,
		Title:            "Enforce retry limit in worker",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{canonicalF001},
		AffectedFiles:    []string{"worker.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("Tasks(create task2): %v", err)
	}
	task2 := task2Resp.Task

	// Apply workspace change and mark both tasks IMPLEMENTED.
	if err := os.WriteFile(workerPath, []byte("package worker\nfunc Process(retries int) int { if retries > 3 { return -1 }; return retries }\n"), 0o600); err != nil {
		t.Fatalf("write worker.go v2: %v", err)
	}
	t1Impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: task1.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update task1 IMPLEMENTED: %v", err)
	}
	t2Impl, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "update",
		AuditID:          origAudit.AuditID,
		TaskID:           task2.ID,
		ExpectedRevision: task2.Revision,
		Status:           types.TaskImplemented,
	})
	if err != nil {
		t.Fatalf("update task2 IMPLEMENTED: %v", err)
	}

	reReviewMode = true
	runPassAudit := func(objective string, checks []types.Stage1Check) string {
		t.Helper()
		nextSummary = "Independent pass audit"
		nextChecks = checks
		resp, serr := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     objective,
			AuditType:     types.AuditGeneralArtifact,
			ArtifactPaths: []string{"worker.go"},
			CallerFamily:  "google",
			Models:        []string{"rA"},
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if serr != nil || resp.Verdict != types.VerdictPass {
			t.Fatalf("StartAudit(%q) failed: resp=%+v err=%v", objective, resp, serr)
		}
		return resp.AuditID
	}

	// Negative 1: Objective names task.ID, Stage 1 check evaluates retry metrics without task ID or "limit" -> REJECTED.
	auditNeg1 := runPassAudit("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: "Implement retry metrics in worker.go", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditNeg1,
	}); err == nil {
		t.Fatal("F-005: Stage 1 check without stable task/finding ID and evaluating retry metrics MUST be rejected")
	}

	// Negative 2: Objective names task.ID, Stage 1 check matches criterion wording ONLY without naming task/finding ID -> REJECTED.
	auditNeg2 := runPassAudit("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: "Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditNeg2,
	}); err == nil {
		t.Fatal("F-005: Stage 1 check without direct stable task/finding identifier (relying on Objective alone) MUST be rejected")
	}

	// Negative 3: Exact counterexample — Stage 1 check names task.ID, shares "retry" + filename "worker", but evaluates "retry metrics" instead of "retry limit" -> REJECTED.
	auditNeg3 := runPassAudit("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: task1.ID + ": Implement retry metrics in worker.go", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditNeg3,
	}); err == nil {
		t.Fatal("F-005: Stage 1 check naming task.ID for retry metrics (missing 'limit') MUST be rejected")
	}

	// Negative 4: Same counterexample with verb "Enforce" — "Enforce retry metrics in worker.go" MUST still be rejected because "limit" is unevaluated!
	auditNeg4 := runPassAudit("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: task1.ID + ": Enforce retry metrics in worker.go", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditNeg4,
	}); err == nil {
		t.Fatal("F-005: Stage 1 check naming task.ID for 'Enforce retry metrics' (missing 'limit') MUST be rejected")
	}

	// Negative 4b: Different action sharing "retry" + "limit" — "Report retry limit in worker metrics" MUST be rejected because "enforce" is missing!
	auditNeg4b := runPassAudit("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: task1.ID + ": Report retry limit in worker metrics", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditNeg4b,
	}); err == nil {
		t.Fatal("F-005: Stage 1 check naming task.ID for 'Report retry limit in worker metrics' (missing 'enforce') MUST be rejected")
	}

	// Negative 5: Ambiguous raw finding ID "F-001" (shared by rA:F-001 and rB:F-001 in origAudit) MUST be rejected even with audit/task context!
	auditNeg5 := runPassAudit("Re-review for "+task1.ID+" from "+origAudit.AuditID, []types.Stage1Check{
		{Requirement: "F-001: Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditNeg5,
	}); err == nil {
		t.Fatal("F-005: ambiguous bare raw finding ID F-001 MUST be rejected when multiple findings share F-001")
	}

	// Negative 6: Direct scope-binding verification for non-passing Stage 1 checks and raw finding ID context scoping.
	singleFindingEnr := map[string]types.FindingEnrichment{
		canonicalF001: {
			FindingID: canonicalF001,
			Lineage:   types.FindingLineage{CanonicalID: canonicalF001, RawID: "F-001"},
		},
	}
	mkSyntheticPass := func(objective string, checks []types.Stage1Check) (*persistence.Session, *persistence.RoundHistoryEntry) {
		res := &types.RoundResult{
			Verdict:          types.VerdictPass,
			Summary:          "Synthetic pass",
			Stage1PlanChecks: checks,
		}
		rr := &persistence.Session{
			AuditID: "aud_synthetic_pass",
			Request: persistence.PersistedAuditSpec{Objective: objective},
		}
		entry := &persistence.RoundHistoryEntry{
			RoundNumber:  1,
			Verdict:      types.VerdictPass,
			SingleResult: res,
		}
		return rr, entry
	}
	// (6a) Passing check PLUS a non-passing check matching the task criterion MUST be rejected.
	rrPartial, entryPartial := mkSyntheticPass("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: task1.ID + ": Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
		{Requirement: "Retry limit upper bound edge case", Status: "PARTIAL", Evidence: "worker.go:2"},
	})
	if err := verifyReReviewTaskScopeBinding(rrPartial, entryPartial, 1, []string{"rA"}, *task1, singleFindingEnr); err == nil {
		t.Fatal("F-005: passing round containing a non-passing Stage 1 check for the task criterion MUST be rejected")
	}
	// (6b) Raw finding ID "F-001" WITHOUT task.ID or task.AuditID context anywhere in audit MUST be rejected.
	rrRawNoCtx, entryRawNoCtx := mkSyntheticPass("Unrelated audit in same workspace", []types.Stage1Check{
		{Requirement: "F-001: Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if err := verifyReReviewTaskScopeBinding(rrRawNoCtx, entryRawNoCtx, 1, []string{"rA"}, *task1, singleFindingEnr); err == nil {
		t.Fatal("F-005: raw finding ID F-001 without origin audit_id or task_id context MUST be rejected")
	}
	// (6c) Unambiguous raw finding ID "F-001" WITH origin audit_id context AND matching criterion -> ACCEPTED.
	rrRawWithCtx, entryRawWithCtx := mkSyntheticPass("Re-review of "+origAudit.AuditID, []types.Stage1Check{
		{Requirement: "F-001: Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	if err := verifyReReviewTaskScopeBinding(rrRawWithCtx, entryRawWithCtx, 1, []string{"rA"}, *task1, singleFindingEnr); err != nil {
		t.Fatalf("F-005: expected unambiguous raw F-001 with origin audit_id context + matching criterion to pass, got %v", err)
	}

	// Positive 1: Stage 1 check explicitly naming task1.ID AND evaluating "Enforce retry limit in worker" -> ACCEPTED!
	auditPos1 := runPassAudit("Re-review for "+task1.ID, []types.Stage1Check{
		{Requirement: task1.ID + ": Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	ver1, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task1.ID,
		ExpectedRevision: t1Impl.Task.Revision,
		ReReviewAuditID:  auditPos1,
	})
	if err != nil || ver1.Task == nil || ver1.Task.Status != types.TaskVerified {
		t.Fatalf("F-005: expected task1 verified with explicit task.ID + criterion Stage 1 check, got resp=%+v err=%v", ver1, err)
	}

	// Positive 2: Stage 1 check explicitly naming unambiguous canonical finding ID AND evaluating "Enforce retry limit in worker" -> ACCEPTED!
	auditPos2 := runPassAudit("Re-review for "+canonicalF001, []types.Stage1Check{
		{Requirement: canonicalF001 + ": Enforce retry limit in worker", Status: "IMPLEMENTED", Evidence: "worker.go:1-2"},
	})
	ver2, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "verify",
		AuditID:          origAudit.AuditID,
		TaskID:           task2.ID,
		ExpectedRevision: t2Impl.Task.Revision,
		ReReviewAuditID:  auditPos2,
	})
	if err != nil || ver2.Task == nil || ver2.Task.Status != types.TaskVerified {
		t.Fatalf("F-005: expected task2 verified with canonical finding ID + criterion Stage 1 check, got resp=%+v err=%v", ver2, err)
	}
}
