package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase3456CLICollabViewersHumanAndJSON(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	appSrc := "package app\n\nfunc Handle(x *int) int {\n\treturn *x\n}\n"
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte(appSrc), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := "magpie:\n  base_url: http://127.0.0.1:3425/v1\n  api_key: magpie\nmodels:\n  - alias: rA\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	sessDir := filepath.Join(base, "sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

	// 0. --help documents decisions, findings, and tasks.
	var helpOut, helpErr bytes.Buffer
	if code := Run(ctx, []string{"--help"}, strings.NewReader(""), &helpOut, &helpErr); code != 0 {
		t.Fatalf("--help failed: code=%d err=%q", code, helpErr.String())
	}
	for _, want := range []string{"crossverify decisions", "crossverify findings", "crossverify tasks"} {
		if !strings.Contains(helpOut.String(), want) {
			t.Fatalf("--help missing %q:\n%s", want, helpOut.String())
		}
	}

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_phase3456_cli_viewers"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: ws,
		TotalRounds:   1,
		MaxRounds:     3,
		LatestVerdict: types.VerdictFail,
		ReviewerOrder: []string{"rA"},
		Reviewers: map[string]*persistence.ReviewerState{
			"rA": {Model: types.ModelConfig{Alias: "rA", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"}},
		},
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "Two issues detected in app.go",
			Findings: []types.Finding{
				{
					ID:       "F-001",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "app.go:3-5",
					Summary:  "Missing auth guard in Handle",
					Evidence: "Direct pointer dereference without authorization check",
				},
				{
					ID:       "F-002",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					Location: "app.go:4",
					Summary:  "Minor latency bottleneck in hot loop",
					Evidence: "Extra allocation on every call",
				},
			},
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	_, svc, err := buildService(cfgPath)
	if err != nil {
		t.Fatalf("buildService: %v", err)
	}

	// Lazy-ingest findings and validate F-001 against real workspace file app.go.
	listResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: auditID,
	})
	if err != nil {
		t.Fatalf("svc.Findings(list): %v", err)
	}
	if len(listResp.Findings) != 2 {
		t.Fatalf("expected 2 ingested findings, got %d: %+v", len(listResp.Findings), listResp.Findings)
	}
	var f1ID, f2ID string
	for _, f := range listResp.Findings {
		switch f.Lineage.RawID {
		case "F-001":
			f1ID = f.FindingID
		case "F-002":
			f2ID = f.FindingID
		}
	}
	if f1ID == "" || f2ID == "" {
		t.Fatalf("failed to resolve canonical finding IDs: %+v", listResp.Findings)
	}

	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    auditID,
		FindingIDs: []string{f1ID},
	})
	if err != nil {
		t.Fatalf("svc.Findings(validate): %v", err)
	}
	if len(valResp.Findings) != 1 {
		t.Fatalf("expected 1 validated finding, got %+v", valResp.Findings)
	}
	f1ValState := valResp.Findings[0].ValidationState

	// Open a discussion thread for F-001 and a second open thread for F-002 so status reports open_threads=1.
	thr1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Security guard fix plan",
		FindingIDs: []string{f1ID},
	}, nil)
	if err != nil {
		t.Fatalf("svc.Discuss(start thr1): %v", err)
	}
	if _, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    auditID,
		Topic:      "Performance follow-up",
		FindingIDs: []string{f2ID},
	}, nil); err != nil {
		t.Fatalf("svc.Discuss(start thr2): %v", err)
	}

	// Record an ACCEPT decision linked to thr1 and F-001.
	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		ThreadID:   thr1.Thread.ID,
		FindingIDs: []string{f1ID},
		Outcome:    types.DecisionAccept,
		Rationale:  "Add nil and auth guard in Handle",
		Author:     "primary",
	})
	if err != nil {
		t.Fatalf("svc.Decide(record): %v", err)
	}
	if decResp.Decision == nil {
		t.Fatal("expected recorded DecisionRecord")
	}

	// Create an improvement task linked to the decision and app.go.
	taskResp, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Guard Handle against nil pointer",
		Description:      "Validate input before dereferencing x",
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{f1ID},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	})
	if err != nil {
		t.Fatalf("svc.Tasks(create): %v", err)
	}
	if taskResp.Task == nil {
		t.Fatal("expected created ImprovementTask")
	}

	// 1. crossverify decisions (human-readable & JSON)
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"decisions", "--id", auditID, "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("decisions human failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	decHuman := out.String()
	for _, want := range []string{
		"Audit ID: " + auditID,
		"Decisions (1):",
		"ID", "OUTCOME", "THREAD_ID", "FINDINGS", "RATIONALE", "RECORD_DIGEST",
		decResp.Decision.ID,
		string(types.DecisionAccept),
		thr1.Thread.ID,
		f1ID,
		"Add nil and auth guard in Handle",
		decResp.Decision.RecordDigest,
	} {
		if !strings.Contains(decHuman, want) {
			t.Fatalf("decisions human output missing %q:\n%s", want, decHuman)
		}
	}

	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"decisions", "--id", auditID, "--config", cfgPath, "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("decisions --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var parsedDec transport.DecideResponse
	if err := json.Unmarshal(out.Bytes(), &parsedDec); err != nil {
		t.Fatalf("unmarshal decisions JSON: %v\nraw:\n%s", err, out.String())
	}
	if parsedDec.AuditID != auditID || len(parsedDec.Decisions) != 1 || parsedDec.Decisions[0].ID != decResp.Decision.ID || parsedDec.Decisions[0].RecordDigest != decResp.Decision.RecordDigest {
		t.Fatalf("unexpected decisions JSON response: %+v", parsedDec)
	}

	// 2. crossverify findings list (unfiltered + filtered, human & JSON)
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"findings", "--id", auditID, "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("findings human failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	fndHuman := out.String()
	for _, want := range []string{
		"Audit ID: " + auditID,
		"Findings (2):",
		"FINDING_ID", "SEVERITY", "CATEGORY", "VALIDATION_STATE", "LOCATION", "SUMMARY",
		f1ID, f2ID,
		"Missing auth guard in Handle",
		"Minor latency bottleneck in hot loop",
		"Evidence (",
		"server_observed",
	} {
		if !strings.Contains(fndHuman, want) {
			t.Fatalf("findings human output missing %q:\n%s", want, fndHuman)
		}
	}

	// Filter by --severity HIGH --category SECURITY --validation-state <f1ValState>
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"findings", "--id", auditID,
		"--severity", "HIGH",
		"--category", string(types.CategorySecurity),
		"--validation-state", string(f1ValState),
		"--config", cfgPath, "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("findings filtered --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var parsedFnd transport.FindingsResponse
	if err := json.Unmarshal(out.Bytes(), &parsedFnd); err != nil {
		t.Fatalf("unmarshal findings JSON: %v\nraw:\n%s", err, out.String())
	}
	if len(parsedFnd.Findings) != 1 || parsedFnd.Findings[0].FindingID != f1ID {
		t.Fatalf("expected only %s after filter, got %+v", f1ID, parsedFnd.Findings)
	}

	// Filter by --validation-state PENDING matches only F-002
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{
		"findings", "--id", auditID,
		"--validation-state", string(types.ValidationPending),
		"--config", cfgPath, "--json",
	}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("findings pending filter failed: code=%d stderr=%q", code, errOut.String())
	}
	var parsedPending transport.FindingsResponse
	if err := json.Unmarshal(out.Bytes(), &parsedPending); err != nil {
		t.Fatalf("unmarshal pending findings JSON: %v", err)
	}
	if len(parsedPending.Findings) != 1 || parsedPending.Findings[0].FindingID != f2ID {
		t.Fatalf("expected only %s for validation-state=PENDING, got %+v", f2ID, parsedPending.Findings)
	}

	// 3. crossverify findings --replay (human & JSON)
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"findings", "--id", auditID, "--replay", "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("findings --replay human failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	replayHuman := out.String()
	for _, want := range []string{
		"Audit Replay: VERIFIED",
		"decisions=1",
		"findings=2",
		"threads=2",
		"Recomputed State Digest:",
		"Mismatches: (none)",
	} {
		if !strings.Contains(replayHuman, want) {
			t.Fatalf("findings --replay human output missing %q:\n%s", want, replayHuman)
		}
	}

	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"findings", "--id", auditID, "--replay", "--config", cfgPath, "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("findings --replay --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var parsedReplay transport.FindingsResponse
	if err := json.Unmarshal(out.Bytes(), &parsedReplay); err != nil {
		t.Fatalf("unmarshal replay JSON: %v\nraw:\n%s", err, out.String())
	}
	if parsedReplay.ReplayReport == nil || !parsedReplay.ReplayReport.Verified ||
		parsedReplay.ReplayReport.CheckedDecisions != 1 ||
		parsedReplay.ReplayReport.CheckedFindings != 2 ||
		parsedReplay.ReplayReport.RecomputedStateDigest == "" {
		t.Fatalf("unexpected replay JSON report: %+v", parsedReplay.ReplayReport)
	}

	// 4. crossverify tasks (human & JSON)
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"tasks", "--id", auditID, "--config", cfgPath}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("tasks human failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	tasksHuman := out.String()
	for _, want := range []string{
		"Audit ID: " + auditID,
		"Tasks (1):",
		"ID", "REV", "STATUS", "DRIFT", "MODE", "TITLE", "AFFECTED_FILES",
		taskResp.Task.ID,
		string(types.TaskOpen),
		"no",
		string(types.TaskVerifyIndependentReviewOnly),
		"Guard Handle against nil pointer",
		"app.go",
	} {
		if !strings.Contains(tasksHuman, want) {
			t.Fatalf("tasks human output missing %q:\n%s", want, tasksHuman)
		}
	}

	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"tasks", "--id", auditID, "--config", cfgPath, "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("tasks --json failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	var parsedTasks transport.TasksResponse
	if err := json.Unmarshal(out.Bytes(), &parsedTasks); err != nil {
		t.Fatalf("unmarshal tasks JSON: %v\nraw:\n%s", err, out.String())
	}
	if parsedTasks.AuditID != auditID || len(parsedTasks.Tasks) != 1 ||
		parsedTasks.Tasks[0].ID != taskResp.Task.ID ||
		parsedTasks.Tasks[0].Revision != 1 ||
		parsedTasks.Tasks[0].Status != types.TaskOpen ||
		len(parsedTasks.Tasks[0].AffectedFiles) != 1 || parsedTasks.Tasks[0].AffectedFiles[0] != "app.go" {
		t.Fatalf("unexpected tasks JSON response: %+v", parsedTasks)
	}

	// 5. crossverify status & printAuditResult collaboration summary fields
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"status", "--id", auditID}, strings.NewReader(""), &out, &errOut)
	if code != 0 {
		t.Fatalf("status human failed: code=%d stdout=%q stderr=%q", code, out.String(), errOut.String())
	}
	statusOut := out.String()
	for _, want := range []string{
		"Collaboration:",
		"state=" + string(types.CollabImprovementPending),
		"open_threads=1",
		"open_tasks=1",
	} {
		if !strings.Contains(statusOut, want) {
			t.Fatalf("status human output missing %q:\n%s", want, statusOut)
		}
	}

	// Direct printAuditResult check for all 5 collaboration fields (non-empty/non-zero vs all empty/zero).
	var fullSummary bytes.Buffer
	printAuditResult(&fullSummary, &transport.AuditResponse{
		AuditID:            "aud_collab_summary",
		AuditType:          types.AuditCodeDelivery,
		Status:             types.JobCompleted,
		Verdict:            types.VerdictFail,
		Round:              1,
		SubstantiveRound:   1,
		MaxRounds:          3,
		CollaborationState: types.CollabDecisionPending,
		BaselineID:         "bsl_0123456789ab",
		OpenThreads:        2,
		PendingDecisions:   1,
		OpenTasks:          3,
	}, false)
	for _, want := range []string{
		"Collaboration: state=DECISION_PENDING | baseline=bsl_0123456789ab | open_threads=2 | pending_decisions=1 | open_tasks=3",
	} {
		if !strings.Contains(fullSummary.String(), want) {
			t.Fatalf("printAuditResult missing %q:\n%s", want, fullSummary.String())
		}
	}

	var emptyCollab bytes.Buffer
	printAuditResult(&emptyCollab, &transport.AuditResponse{
		AuditID:   "aud_no_collab",
		AuditType: types.AuditCodeDelivery,
		Status:    types.JobCompleted,
		Verdict:   types.VerdictPass,
	}, false)
	if strings.Contains(emptyCollab.String(), "Collaboration:") {
		t.Fatalf("printAuditResult should omit Collaboration line when all collab fields are empty/zero:\n%s", emptyCollab.String())
	}

	// 6. CLI flag validation error exit codes (exit 2 on missing --id or positional args, exit 1 on missing session).
	for _, sub := range []string{"decisions", "findings", "tasks"} {
		out.Reset()
		errOut.Reset()
		if bad := Run(ctx, []string{sub}, strings.NewReader(""), &out, &errOut); bad != 2 {
			t.Fatalf("%s without --id expected exit 2, got %d (stderr=%q)", sub, bad, errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if bad := Run(ctx, []string{sub, "--id", auditID, "extra"}, strings.NewReader(""), &out, &errOut); bad != 2 {
			t.Fatalf("%s with positional arg expected exit 2, got %d (stderr=%q)", sub, bad, errOut.String())
		}
		out.Reset()
		errOut.Reset()
		if bad := Run(ctx, []string{sub, "--id", "aud_does_not_exist", "--config", cfgPath}, strings.NewReader(""), &out, &errOut); bad != 1 {
			t.Fatalf("%s with unknown audit expected exit 1, got %d (stderr=%q)", sub, bad, errOut.String())
		}
	}
}

func TestPhase3456CLISecretRedactionTextAndJSON(t *testing.T) {
	const (
		skSentinel     = "sk-proj-CollabSentinelOpenAIKey1234567890AB"
		ghpSentinel    = "ghp_CollabSentinelGitHubToken1234567890"
		akiaSentinel   = "AKIAIOSFODNN7EXAMPLE"
		aizaSentinel   = "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe"
		bearerSentinel = "CollabSecretBearerToken987654321"
		pemBody        = "MIIEpAIBAAKCAQEA0123456789abcdefCOLLABKEY"
		pemSentinel    = "-----BEGIN RSA PRIVATE KEY-----\n" + pemBody + "\n-----END RSA PRIVATE KEY-----"
		ovrSecret      = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
		ovrTok         = "ovr_11223344aabbccdd." + ovrSecret
	)
	allForbidden := []string{
		skSentinel, ghpSentinel, akiaSentinel, aizaSentinel, bearerSentinel, pemBody, ovrTok, ovrSecret,
	}
	assertNoSecretLeaks := func(t *testing.T, label, outStr, errStr string) {
		t.Helper()
		combined := outStr + "\n" + errStr
		for _, s := range allForbidden {
			if strings.Contains(combined, s) {
				t.Fatalf("%s leaked sentinel secret %q\nstdout:\n%s\nstderr:\n%s", label, s, outStr, errStr)
			}
		}
	}

	ctx := context.Background()
	base := t.TempDir()
	ws := filepath.Join(base, "repo")
	if err := os.MkdirAll(ws, 0o755); err != nil {
		t.Fatalf("mkdir ws: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := "magpie:\n  base_url: http://127.0.0.1:3425/v1\n  api_key: magpie\nmodels:\n  - alias: rA\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	sessDir := filepath.Join(base, "sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_phase3456_secret_scrub"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		WorkspacePath: ws,
		TotalRounds:   1,
		MaxRounds:     3,
		LatestVerdict: types.VerdictFail,
		ReviewerOrder: []string{"rA"},
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "leaked " + skSentinel,
			Findings: []types.Finding{{
				ID:       "F-001",
				Stage:    3,
				Severity: types.SeverityCritical,
				Status:   types.StatusOpen,
				Location: "app.go:2",
				Summary:  fmt.Sprintf("finding summary with %s and %s and Authorization: Bearer %s\n%s", skSentinel, ghpSentinel, bearerSentinel, pemSentinel),
				Evidence: "evidence with " + akiaSentinel + " and " + ovrTok,
			}},
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	_, svc, err := buildService(cfgPath)
	if err != nil {
		t.Fatalf("buildService: %v", err)
	}

	fResp, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: auditID})
	if err != nil || len(fResp.Findings) != 1 {
		t.Fatalf("svc.Findings(list): resp=%+v err=%v", fResp, err)
	}
	cid := fResp.Findings[0].FindingID

	decResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		FindingIDs:           []string{cid},
		Outcome:              types.DecisionAccept,
		Rationale:            fmt.Sprintf("rotate %s %s %s %s Authorization: Bearer %s and %s\n%s", skSentinel, ghpSentinel, akiaSentinel, aizaSentinel, bearerSentinel, ovrTok, pemSentinel),
		AcceptedRisks:        []string{"risk " + ghpSentinel},
		RejectedAlternatives: []string{"alt " + aizaSentinel},
		Author:               "primary",
	})
	if err != nil {
		t.Fatalf("svc.Decide: %v", err)
	}

	if _, err := svc.Tasks(ctx, transport.TasksRequest{
		Action:           "create",
		AuditID:          auditID,
		Title:            "Scrub " + skSentinel + " and " + ghpSentinel + " and " + ovrTok,
		Description:      "Detail with " + akiaSentinel + " " + aizaSentinel + "\n" + pemSentinel,
		DecisionID:       decResp.Decision.ID,
		FindingIDs:       []string{cid},
		AffectedFiles:    []string{"app.go"},
		VerificationMode: types.TaskVerifyIndependentReviewOnly,
	}); err != nil {
		t.Fatalf("svc.Tasks(create): %v", err)
	}

	// 1. decisions text & JSON
	for _, asJSON := range []bool{false, true} {
		args := []string{"decisions", "--id", auditID, "--config", cfgPath}
		if asJSON {
			args = append(args, "--json")
		}
		var out, errOut bytes.Buffer
		code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("decisions (json=%v) failed: code=%d stdout=%q stderr=%q", asJSON, code, out.String(), errOut.String())
		}
		assertNoSecretLeaks(t, fmt.Sprintf("decisions json=%v", asJSON), out.String(), errOut.String())
		if !strings.Contains(out.String(), sandbox.RedactionMarker) {
			t.Fatalf("decisions (json=%v) expected %s in output:\n%s", asJSON, sandbox.RedactionMarker, out.String())
		}
		if asJSON {
			var parsed transport.DecideResponse
			if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
				t.Fatalf("decisions --json invalid JSON: %v\n%s", err, out.String())
			}
			if len(parsed.Decisions) != 1 || !strings.Contains(parsed.Decisions[0].Rationale, sandbox.RedactionMarker) {
				t.Fatalf("expected redacted rationale in decisions JSON: %+v", parsed)
			}
		}
	}

	// 2. findings list & --replay text & JSON
	for _, replayFlag := range []bool{false, true} {
		for _, asJSON := range []bool{false, true} {
			args := []string{"findings", "--id", auditID, "--config", cfgPath}
			if replayFlag {
				args = append(args, "--replay")
			}
			if asJSON {
				args = append(args, "--json")
			}
			var out, errOut bytes.Buffer
			code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
			if code != 0 {
				t.Fatalf("findings (replay=%v json=%v) failed: code=%d stdout=%q stderr=%q", replayFlag, asJSON, code, out.String(), errOut.String())
			}
			assertNoSecretLeaks(t, fmt.Sprintf("findings replay=%v json=%v", replayFlag, asJSON), out.String(), errOut.String())
			if !replayFlag && !strings.Contains(out.String(), sandbox.RedactionMarker) {
				t.Fatalf("findings list (json=%v) expected %s in output:\n%s", asJSON, sandbox.RedactionMarker, out.String())
			}
			if asJSON {
				var parsed transport.FindingsResponse
				if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
					t.Fatalf("findings (replay=%v) --json invalid JSON: %v\n%s", replayFlag, err, out.String())
				}
			}
		}
	}

	// 3. tasks text & JSON
	for _, asJSON := range []bool{false, true} {
		args := []string{"tasks", "--id", auditID, "--config", cfgPath}
		if asJSON {
			args = append(args, "--json")
		}
		var out, errOut bytes.Buffer
		code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("tasks (json=%v) failed: code=%d stdout=%q stderr=%q", asJSON, code, out.String(), errOut.String())
		}
		assertNoSecretLeaks(t, fmt.Sprintf("tasks json=%v", asJSON), out.String(), errOut.String())
		if !strings.Contains(out.String(), sandbox.RedactionMarker) {
			t.Fatalf("tasks (json=%v) expected %s in output:\n%s", asJSON, sandbox.RedactionMarker, out.String())
		}
		if asJSON {
			var parsed transport.TasksResponse
			if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
				t.Fatalf("tasks --json invalid JSON: %v\n%s", err, out.String())
			}
			if len(parsed.Tasks) != 1 || !strings.Contains(parsed.Tasks[0].Title, sandbox.RedactionMarker) {
				t.Fatalf("expected redacted title in tasks JSON: %+v", parsed)
			}
		}
	}

	// 4. Direct non-mutating redaction checks for ReplayReport mismatches, Task DriftReason, and AuditResponse BaselineID.
	origReplay := &transport.FindingsResponse{
		AuditID:            auditID,
		CollaborationState: types.CollabFindingsAvailable,
		ReplayReport: &types.AuditReplayReport{
			AuditID:               auditID,
			Verified:              false,
			Mismatches:            []string{"mismatch leaked " + skSentinel + " and " + ovrTok},
			RecomputedStateDigest: "abc123",
		},
	}
	for _, asJSON := range []bool{false, true} {
		var buf bytes.Buffer
		printFindingsResult(&buf, origReplay, asJSON)
		assertNoSecretLeaks(t, fmt.Sprintf("direct replay mismatch json=%v", asJSON), buf.String(), "")
		if !strings.Contains(buf.String(), sandbox.RedactionMarker) {
			t.Fatalf("direct replay mismatch (json=%v) missing redaction marker:\n%s", asJSON, buf.String())
		}
		if asJSON {
			var parsed transport.FindingsResponse
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("direct replay JSON unmarshal failed: %v\n%s", err, buf.String())
			}
		}
	}
	if !strings.Contains(origReplay.ReplayReport.Mismatches[0], skSentinel) {
		t.Fatal("printFindingsResult mutated caller ReplayReport")
	}

	origTaskResp := &transport.TasksResponse{
		AuditID:            auditID,
		CollaborationState: types.CollabReReviewPending,
		Tasks: []types.ImprovementTask{{
			ID:                   "tsk_drift_1",
			AuditID:              auditID,
			Revision:             2,
			Status:               types.TaskReReviewPending,
			DriftDetected:        true,
			DriftReason:          "file diverged with " + ghpSentinel + " and " + akiaSentinel,
			VerificationMode:     types.TaskVerifyServerCommandAndReview,
			Title:                "Fix " + aizaSentinel,
			AffectedFiles:        []string{"app.go"},
			AcceptedSolutionKeys: []string{"sol-" + skSentinel},
		}},
	}
	for _, asJSON := range []bool{false, true} {
		var buf bytes.Buffer
		printTasksResult(&buf, origTaskResp, asJSON)
		assertNoSecretLeaks(t, fmt.Sprintf("direct drifted task json=%v", asJSON), buf.String(), "")
		if !strings.Contains(buf.String(), sandbox.RedactionMarker) {
			t.Fatalf("direct drifted task (json=%v) missing redaction marker:\n%s", asJSON, buf.String())
		}
		if asJSON {
			var parsed transport.TasksResponse
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("direct drifted task JSON unmarshal failed: %v\n%s", err, buf.String())
			}
			if len(parsed.Tasks) != 1 || len(parsed.Tasks[0].AcceptedSolutionKeys) != 1 || !strings.Contains(parsed.Tasks[0].AcceptedSolutionKeys[0], sandbox.RedactionMarker) {
				t.Fatalf("expected redacted AcceptedSolutionKeys in tasks JSON: %+v", parsed.Tasks)
			}
		}
	}
	if !strings.Contains(origTaskResp.Tasks[0].DriftReason, ghpSentinel) ||
		!strings.Contains(origTaskResp.Tasks[0].AcceptedSolutionKeys[0], skSentinel) {
		t.Fatal("printTasksResult mutated caller TasksResponse")
	}

	origAudit := &transport.AuditResponse{
		AuditID:            auditID,
		AuditType:          types.AuditCodeDelivery,
		Status:             types.JobCompleted,
		Verdict:            types.VerdictFail,
		CollaborationState: types.CollabFindingsAvailable,
		BaselineID:         "bsl-" + skSentinel,
	}
	var auditBuf bytes.Buffer
	printAuditResult(&auditBuf, origAudit, true)
	assertNoSecretLeaks(t, "audit BaselineID JSON", auditBuf.String(), "")
	if !strings.Contains(origAudit.BaselineID, skSentinel) {
		t.Fatal("printAuditResult mutated caller BaselineID")
	}

	// 5. Phase 7.2 DecisionRecord, DecisionBrief, DecisionFreshness, and Task AcceptedSolutionKeys
	//    secret redaction across BOTH human text AND --json CLI modes (non-mutating).
	origDecide := &transport.DecideResponse{
		AuditID:            auditID,
		CollaborationState: types.CollabImprovementPending,
		Decisions: []types.DecisionRecord{{
			ID:                      "dec_phase72_redact",
			AuditID:                 auditID,
			Outcome:                 types.DecisionPartialAccept,
			Rationale:               "Keep minimal fix with explicit tradeoff",
			AcceptedRecommendations: []string{"Add idempotency key " + skSentinel + " and Authorization: Bearer " + bearerSentinel},
			RejectedAlternativeReasons: map[string]string{
				"alt-key-" + ghpSentinel: "Rejected due to " + aizaSentinel + "\n" + pemSentinel,
			},
			RequirementBaseline: []types.DecisionContractSignature{{
				Path:                    "docs/spec-" + skSentinel + ".md",
				FileSHA256:              "sha-" + ghpSentinel,
				ExportedSignatureDigest: "sig-" + aizaSentinel,
			}},
			CodeInventorySHA256: "inv Authorization: Bearer " + bearerSentinel,
			RecordDigest:        "digest_clean_hex",
		}},
		DecisionBrief: &types.DecisionBrief{
			DecisionAuthority: "host_or_human_only",
			DecisionID:        "dec_phase72_redact",
			Outcome:           types.DecisionPartialAccept,
			TradeoffComparison: []types.DimensionComparisonRow{{
				Dimension:         "correctness-" + skSentinel,
				ScoresByProposal:  map[string]int{"prop-" + ghpSentinel: 5},
				LeadingProposalID: "prop-" + aizaSentinel,
				TradeoffNote:      "Prefer safe path over Authorization: Bearer " + bearerSentinel + "\n" + pemSentinel,
			}},
			AcceptedRecommendations: []string{"Brief recommendation " + skSentinel},
			RejectedAlternativeReasons: map[string]string{
				"brief-alt-" + ghpSentinel: "Brief rejection reason " + aizaSentinel + "\n" + pemSentinel,
			},
		},
		Freshness: &types.DecisionFreshnessReport{
			LiveCodeAuthoritative: true,
			Entries: []types.DecisionFreshnessStatus{{
				DecisionID:              "dec_phase72_redact",
				SnapshotComparison:      "drifted",
				ContractComparison:      "unchanged",
				RequirementComparison:   "changed-" + skSentinel,
				RequirementsChanged:     true,
				ChangedRequirementPaths: []string{"docs/requirements-" + ghpSentinel + ".md"},
				CodeInventoryComparison: "changed-" + aizaSentinel,
			}},
		},
	}
	for _, asJSON := range []bool{false, true} {
		var buf bytes.Buffer
		printDecisionsResult(&buf, origDecide, asJSON)
		outStr := buf.String()
		assertNoSecretLeaks(t, fmt.Sprintf("phase72 decisions/brief json=%v", asJSON), outStr, "")
		if !strings.Contains(outStr, sandbox.RedactionMarker) {
			t.Fatalf("phase72 decisions/brief (json=%v) missing redaction marker:\n%s", asJSON, outStr)
		}
		if asJSON {
			var parsed transport.DecideResponse
			if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
				t.Fatalf("phase72 decisions/brief --json invalid JSON: %v\n%s", err, outStr)
			}
			if len(parsed.Decisions) != 1 {
				t.Fatalf("expected 1 decision in JSON: %+v", parsed)
			}
			dec := parsed.Decisions[0]
			if !strings.Contains(dec.AcceptedRecommendations[0], sandbox.RedactionMarker) ||
				!strings.Contains(dec.RequirementBaseline[0].Path, sandbox.RedactionMarker) ||
				!strings.Contains(dec.CodeInventorySHA256, sandbox.RedactionMarker) {
				t.Fatalf("expected redacted Phase 7.2 DecisionRecord fields: %+v", dec)
			}
			for k, v := range dec.RejectedAlternativeReasons {
				if !strings.Contains(k, sandbox.RedactionMarker) || !strings.Contains(v, sandbox.RedactionMarker) {
					t.Fatalf("expected redacted RejectedAlternativeReasons key & value, got %q=%q", k, v)
				}
			}
			if parsed.DecisionBrief == nil || len(parsed.DecisionBrief.TradeoffComparison) != 1 {
				t.Fatalf("expected DecisionBrief.TradeoffComparison in JSON: %+v", parsed.DecisionBrief)
			}
			row := parsed.DecisionBrief.TradeoffComparison[0]
			if !strings.Contains(row.Dimension, sandbox.RedactionMarker) ||
				!strings.Contains(row.LeadingProposalID, sandbox.RedactionMarker) ||
				!strings.Contains(row.TradeoffNote, sandbox.RedactionMarker) {
				t.Fatalf("expected redacted TradeoffComparison row: %+v", row)
			}
			for pk := range row.ScoresByProposal {
				if !strings.Contains(pk, sandbox.RedactionMarker) {
					t.Fatalf("expected redacted ScoresByProposal key, got %q", pk)
				}
			}
			if parsed.Freshness == nil || len(parsed.Freshness.Entries) != 1 ||
				!strings.Contains(parsed.Freshness.Entries[0].RequirementComparison, sandbox.RedactionMarker) ||
				!strings.Contains(parsed.Freshness.Entries[0].ChangedRequirementPaths[0], sandbox.RedactionMarker) ||
				!strings.Contains(parsed.Freshness.Entries[0].CodeInventoryComparison, sandbox.RedactionMarker) {
				t.Fatalf("expected redacted DecisionFreshnessStatus Phase 7.2 fields: %+v", parsed.Freshness)
			}
		} else {
			for _, want := range []string{
				"accepted_recommendations:",
				"rejected_reason[",
				"Decision Brief (authority=host_or_human_only):",
				"Tradeoff Comparison (1):",
				"Accepted Recommendations:",
				"Rejected Alternative Reason [",
				"Decision Freshness (1):",
			} {
				if !strings.Contains(outStr, want) {
					t.Fatalf("phase72 decisions/brief text output missing %q:\n%s", want, outStr)
				}
			}
		}
	}
	if !strings.Contains(origDecide.Decisions[0].AcceptedRecommendations[0], skSentinel) ||
		!strings.Contains(origDecide.DecisionBrief.TradeoffComparison[0].TradeoffNote, bearerSentinel) {
		t.Fatal("printDecisionsResult mutated caller DecideResponse")
	}
}

func TestPhase3456CLISecurityRegressionINV1DecisionsNeverBypassGitGate(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	repo := filepath.Join(base, "repo")
	if err := os.MkdirAll(repo, 0o755); err != nil {
		t.Fatalf("mkdir repo: %v", err)
	}

	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
	}

	// Initialize protected trunk branch `main` so git-pre-commit always enforces the delivery gate.
	runGit("init", "-b", "main")
	runGit("config", "user.name", "Test")
	runGit("config", "user.email", "test@example.com")
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V1() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go v1: %v", err)
	}
	runGit("add", "app.go")
	runGit("commit", "-m", "initial commit")

	// Stage a new change to commit.
	if err := os.WriteFile(filepath.Join(repo, "app.go"), []byte("package app\nfunc V2() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go v2: %v", err)
	}
	runGit("add", "app.go")

	sessDir := filepath.Join(base, "sessions")
	cfgPath := filepath.Join(base, "config.yaml")
	cfgYAML := "magpie:\n  base_url: http://127.0.0.1:3425/v1\n  api_key: magpie\nmodels:\n  - alias: rA\n    family: openai\n    engine: magpie-api\n    model: codex/gpt-5.4\n"
	if err := os.WriteFile(cfgPath, []byte(cfgYAML), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", cfgPath)
	t.Setenv("CROSSVERIFY_OVERRIDE_TOKEN", "")
	t.Setenv("CROSSVERIFY_HOOK_MODE", "strict")

	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	const auditID = "aud_inv1_fail_no_bypass"
	if err := store.Save(&persistence.Session{
		AuditID:       auditID,
		Status:        types.JobCompleted,
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		WorkspacePath: repo,
		TotalRounds:   1,
		MaxRounds:     3,
		LatestVerdict: types.VerdictFail,
		ReviewerOrder: []string{"rA"},
		LatestSingle: &types.RoundResult{
			Verdict: types.VerdictFail,
			Summary: "Blocking security flaw found",
			Findings: []types.Finding{{
				ID:       "F-001",
				Stage:    3,
				Severity: types.SeverityCritical,
				Status:   types.StatusOpen,
				Location: "app.go:2",
				Summary:  "Unvalidated access in V2",
				Evidence: "Missing permission check",
			}},
		},
		UpdatedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatalf("store.Save: %v", err)
	}

	_, svc, err := buildService(cfgPath)
	if err != nil {
		t.Fatalf("buildService: %v", err)
	}

	// Baseline: FAIL audit denies git-pre-commit.
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"hook", "git-pre-commit", repo}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("INV-1 violation: git-pre-commit unexpectedly allowed FAIL audit before decisions")
	}

	// 1. Record advisory ACCEPT decision via svc.Decide -> git-pre-commit MUST STILL DENY!
	accResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    auditID,
		FindingIDs: []string{"F-001"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Accepting finding F-001 for follow-up fix",
		Author:     "primary",
	})
	if err != nil {
		t.Fatalf("svc.Decide(ACCEPT): %v", err)
	}
	if accResp.Decision == nil || accResp.Decision.Outcome != types.DecisionAccept {
		t.Fatalf("unexpected ACCEPT decision response: %+v", accResp)
	}

	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"hook", "git-pre-commit", repo}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("INV-1 VIOLATION: advisory ACCEPT decision bypassed crossverify hook git-pre-commit!")
	}
	if errOut.Len() == 0 {
		t.Fatalf("expected denial reason on stderr after ACCEPT decision")
	}

	// 2. Record advisory REJECT decision (even transitioning CollaborationState -> VERIFIED) -> git-pre-commit MUST STILL DENY!
	rejResp, err := svc.Decide(ctx, transport.DecideRequest{
		Action:               "record",
		AuditID:              auditID,
		FindingIDs:           []string{"F-001"},
		Outcome:              types.DecisionReject,
		Rationale:            "Claiming F-001 is out of scope",
		SupersedesDecisionID: accResp.Decision.ID,
		Author:               "primary",
	})
	if err != nil {
		t.Fatalf("svc.Decide(REJECT): %v", err)
	}
	if rejResp.Decision == nil || rejResp.Decision.Outcome != types.DecisionReject || rejResp.CollaborationState != types.CollabVerified {
		t.Fatalf("expected REJECT decision transitioning advisory CollaborationState to VERIFIED, got %+v", rejResp)
	}

	// Verify CLI decisions viewer lists both advisory decisions.
	out.Reset()
	errOut.Reset()
	if decCode := Run(ctx, []string{"decisions", "--id", auditID, "--config", cfgPath, "--json"}, strings.NewReader(""), &out, &errOut); decCode != 0 {
		t.Fatalf("decisions --json failed: code=%d stderr=%q", decCode, errOut.String())
	}
	var decList transport.DecideResponse
	if err := json.Unmarshal(out.Bytes(), &decList); err != nil {
		t.Fatalf("unmarshal decisions JSON: %v", err)
	}
	if len(decList.Decisions) != 2 || decList.CollaborationState != types.CollabVerified {
		t.Fatalf("expected 2 decisions and advisory state VERIFIED, got %+v", decList)
	}

	// Critical INV-1 assertion: git-pre-commit STILL DENIES commit!
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"hook", "git-pre-commit", repo}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("INV-1 VIOLATION: advisory REJECT decision (CollaborationState=VERIFIED) bypassed crossverify hook git-pre-commit!")
	}
	if errOut.Len() == 0 {
		t.Fatalf("expected denial reason on stderr after REJECT decision")
	}

	// Core session record MUST remain untouched (verdict FAIL, no PassBinding, no HumanApproval).
	persisted, err := store.Load(auditID)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	if persisted.LatestVerdict != types.VerdictFail || persisted.PassBinding != nil || persisted.HumanApproval != nil {
		t.Fatalf("INV-1 violation: advisory decisions mutated authoritative session gate state: verdict=%s pass_binding=%v approval=%v",
			persisted.LatestVerdict, persisted.PassBinding, persisted.HumanApproval)
	}
}
