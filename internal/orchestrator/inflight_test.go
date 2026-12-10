package orchestrator

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestCloneAdoptBaselineVerificationCheckDeepClone(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	collabStore := session.NewCollabStore(sessionsDir)

	origExit := 2
	src := types.AnalysisBaseline{
		ID:                      "bsl_deepclone01",
		NormalizedWorkspacePath: "/tmp/ws",
		Summary:                 "Baseline with verification check",
		Items: []types.BaselineRequirementItem{
			{
				ID:                 "REQ-001",
				Title:              "Check exit code",
				Description:        "Verify command exits with expected code",
				Class:              types.ReqExplicit,
				AcceptanceCriteria: []string{"criterion-a"},
				VerificationCheck: &types.FindingValidationCheck{
					FindingID:         "REQ-001",
					CommandID:         "cmd-orig",
					ExpectedExitCode:  &origExit,
					ExpectedSubstring: "ok",
				},
			},
		},
	}

	if err := adoptBaselineIntoCollab(collabStore, "audit_clone_01", &src, types.CollabFindingsAvailable); err != nil {
		t.Fatalf("adoptBaselineIntoCollab: %v", err)
	}

	// Mutate every nested pointer/slice in the source baseline after adoption.
	*src.Items[0].VerificationCheck.ExpectedExitCode = 99
	src.Items[0].VerificationCheck.CommandID = "cmd-mutated"
	src.Items[0].VerificationCheck.ExpectedSubstring = "mutated"
	src.Items[0].AcceptanceCriteria[0] = "criterion-mutated"

	cs, err := collabStore.Load("audit_clone_01")
	if err != nil {
		t.Fatalf("collabStore.Load: %v", err)
	}
	if len(cs.Baselines) != 1 || len(cs.Baselines[0].Items) != 1 {
		t.Fatalf("unexpected persisted baselines: %+v", cs.Baselines)
	}
	gotItem := cs.Baselines[0].Items[0]
	if gotItem.AcceptanceCriteria[0] != "criterion-a" {
		t.Fatalf("AcceptanceCriteria mutated through shallow copy: got %q", gotItem.AcceptanceCriteria[0])
	}
	if gotItem.VerificationCheck == nil {
		t.Fatal("expected persisted VerificationCheck to be non-nil")
	}
	if gotItem.VerificationCheck.CommandID != "cmd-orig" || gotItem.VerificationCheck.ExpectedSubstring != "ok" {
		t.Fatalf("VerificationCheck mutated through shallow copy: %+v", gotItem.VerificationCheck)
	}
	if gotItem.VerificationCheck.ExpectedExitCode == nil || *gotItem.VerificationCheck.ExpectedExitCode != 2 {
		t.Fatalf("ExpectedExitCode mutated through shallow copy: %v", gotItem.VerificationCheck.ExpectedExitCode)
	}

	// Also verify in-memory cloning directly via ensureBaselineInSlice.
	memCheck := types.FindingValidationCheck{
		FindingID:        "REQ-002",
		CommandID:        "cmd-mem",
		ExpectedExitCode: intPtr(3),
	}
	memSrc := types.AnalysisBaseline{
		ID: "bsl_mem02",
		Items: []types.BaselineRequirementItem{
			{
				ID:                "REQ-002",
				Title:             "Mem",
				Description:       "Mem desc",
				Class:             types.ReqExplicit,
				VerificationCheck: &memCheck,
			},
		},
	}
	memState := &persistence.CollabState{}
	ensureBaselineInSlice(memState, memSrc)
	*memSrc.Items[0].VerificationCheck.ExpectedExitCode = 77
	memSrc.Items[0].VerificationCheck.CommandID = "cmd-mem-mutated"
	if len(memState.Baselines) != 1 || len(memState.Baselines[0].Items) != 1 {
		t.Fatalf("unexpected in-memory baselines: %+v", memState.Baselines)
	}
	gotMem := memState.Baselines[0].Items[0].VerificationCheck
	if gotMem == nil || gotMem.CommandID != "cmd-mem" {
		t.Fatalf("expected cloned CommandID=cmd-mem, got %+v", gotMem)
	}
	if gotMem.ExpectedExitCode == nil || *gotMem.ExpectedExitCode != 3 {
		t.Fatalf("expected cloned ExpectedExitCode=3, got %v", gotMem.ExpectedExitCode)
	}
}

func TestInFlightTrackerConcurrentWaitAndConflict(t *testing.T) {
	t.Parallel()
	// Verify zero-value tracker works without explicit constructor.
	var tracker inFlightTracker[string]

	// Empty scopeKey is an immediate no-op owner.
	noopEntry, noopOwner, noopErr := tracker.acquire("", "fp")
	if noopErr != nil || !noopOwner || noopEntry != nil {
		t.Fatalf("empty scopeKey acquire: entry=%v owner=%v err=%v", noopEntry, noopOwner, noopErr)
	}
	tracker.release("", noopEntry, "ignored", nil)

	scopeKey := "/tmp/ws\x00verify_baseline\x00k1"
	leaderEntry, owner, err := tracker.acquire(scopeKey, "fp-1")
	if err != nil || !owner || leaderEntry == nil {
		t.Fatalf("leader acquire failed: entry=%v owner=%v err=%v", leaderEntry, owner, err)
	}

	// Conflicting fingerprint while in-flight fails immediately and strips \x00 prefix.
	_, conflictOwner, conflictErr := tracker.acquire(scopeKey, "fp-2")
	if conflictOwner {
		t.Fatal("expected conflict acquire not to be owner")
	}
	if conflictErr == nil || !errors.Is(conflictErr, session.ErrIdempotencyConflict) {
		t.Fatalf("expected ErrIdempotencyConflict, got %v", conflictErr)
	}
	if !strings.Contains(conflictErr.Error(), "IDEMPOTENCY_CONFLICT") || !strings.Contains(conflictErr.Error(), `key "k1" already in flight with different parameters`) {
		t.Fatalf("unexpected conflict error format: %v", conflictErr)
	}

	// Matching fingerprint joins the leader and waits until release.
	waiterEntry, waiterOwner, waiterErr := tracker.acquire(scopeKey, "fp-1")
	if waiterErr != nil || waiterOwner || waiterEntry != leaderEntry {
		t.Fatalf("matching waiter acquire failed: entry=%v owner=%v err=%v", waiterEntry, waiterOwner, waiterErr)
	}

	waiterDone := make(chan string, 1)
	go func() {
		<-waiterEntry.done
		waiterDone <- waiterEntry.resp
	}()

	select {
	case got := <-waiterDone:
		t.Fatalf("waiter unblocked before release with %q", got)
	case <-time.After(30 * time.Millisecond):
	}

	tracker.release(scopeKey, leaderEntry, "result-ok", nil)

	select {
	case got := <-waiterDone:
		if got != "result-ok" {
			t.Fatalf("waiter got %q, want result-ok", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter timed out waiting for release")
	}

	// After release, the same scopeKey can be acquired again with a different fingerprint.
	nextEntry, nextOwner, nextErr := tracker.acquire(scopeKey, "fp-2")
	if nextErr != nil || !nextOwner || nextEntry == nil {
		t.Fatalf("post-release acquire failed: entry=%v owner=%v err=%v", nextEntry, nextOwner, nextErr)
	}
	tracker.release(scopeKey, nextEntry, "result-2", nil)
}

func TestCloneEvidenceHelpersDeepClone(t *testing.T) {
	t.Parallel()
	src := []types.EvidenceReference{
		{
			ID:         "ev-1",
			FindingIDs: []string{"F-001"},
			Command:    []string{"go", "test", "./..."},
			ExitCode:   intPtr(2),
		},
	}
	enr := types.FindingEnrichment{
		EvidenceRefs: []string{"ev-1"},
	}

	collected := collectFindingEvidence("F-001", enr, src)
	if len(collected) != 1 {
		t.Fatalf("collectFindingEvidence len = %d, want 1", len(collected))
	}
	*collected[0].ExitCode = 99
	collected[0].FindingIDs[0] = "F-MUTATED"
	collected[0].Command[0] = "rm"

	if src[0].ExitCode == nil || *src[0].ExitCode != 2 {
		t.Fatalf("collectFindingEvidence mutated original ExitCode: got %v, want 2", src[0].ExitCode)
	}
	if src[0].FindingIDs[0] != "F-001" {
		t.Fatalf("collectFindingEvidence mutated original FindingIDs: got %v", src[0].FindingIDs)
	}
	if src[0].Command[0] != "go" {
		t.Fatalf("collectFindingEvidence mutated original Command: got %v", src[0].Command)
	}

	cloned := cloneEvidenceSlice(src)
	if len(cloned) != 1 {
		t.Fatalf("cloneEvidenceSlice len = %d, want 1", len(cloned))
	}
	*cloned[0].ExitCode = 77
	cloned[0].FindingIDs[0] = "F-CLONE-MUTATED"
	cloned[0].Command[1] = "vet"

	if src[0].ExitCode == nil || *src[0].ExitCode != 2 {
		t.Fatalf("cloneEvidenceSlice mutated original ExitCode: got %v, want 2", src[0].ExitCode)
	}
	if src[0].FindingIDs[0] != "F-001" {
		t.Fatalf("cloneEvidenceSlice mutated original FindingIDs: got %v", src[0].FindingIDs)
	}
	if src[0].Command[1] != "test" {
		t.Fatalf("cloneEvidenceSlice mutated original Command: got %v", src[0].Command)
	}
}

func TestInFlightHelperFindingsCmd(t *testing.T) {
	if os.Getenv("GO_WANT_INFLIGHT_FINDINGS_CMD") != "1" {
		return
	}
	startedPath := os.Getenv("INFLIGHT_FINDINGS_STARTED_FILE")
	releasePath := os.Getenv("INFLIGHT_FINDINGS_RELEASE_FILE")
	if startedPath != "" {
		_ = os.WriteFile(startedPath, []byte("started"), 0o600)
	}
	if releasePath != "" {
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			if _, err := os.Stat(releasePath); err == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	fmt.Fprintln(os.Stdout, "verified-finding-output")
	os.Exit(0)
}

func TestInFlightFindingsMatchingWaiterDeepCloneIsolation(t *testing.T) {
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

	exePath, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	barrierDir := t.TempDir()
	startedFile := filepath.Join(barrierDir, "started")
	releaseFile := filepath.Join(barrierDir, "release")
	t.Setenv("GO_WANT_INFLIGHT_FINDINGS_CMD", "1")
	t.Setenv("INFLIGHT_FINDINGS_STARTED_FILE", startedFile)
	t.Setenv("INFLIGHT_FINDINGS_RELEASE_FILE", releaseFile)

	cfg := testConfig()
	addTrustedVerifyCmdsForWS(t, cfg, ws, map[string]types.VerifyCommand{
		"cmd_check": {
			Cmd:            []string{exePath, "-test.run=^TestInFlightHelperFindingsCmd$"},
			TimeoutSeconds: 20,
		},
	})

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
						CommandID:        "cmd_check",
						ExpectedExitCode: intPtr(0),
						ExpectedOutput:   "verified-finding-output",
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, nil, nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()
	st, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-001 concurrent findings waiter isolation test",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactPaths: []string{"app.go"},
		CallerFamily:  "anthropic",
		Models:        []string{"codex-gpt"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	req := transport.FindingsRequest{
		Action:  "validate",
		AuditID: st.AuditID,
		// Invoke cmd_check as a finding-bound check (populating ExitCode, Command, and FindingIDs),
		// plus an empty-finding_id check so VerifyEvidenceRefs deterministically populates Warnings[0].
		FindingChecks: []types.FindingValidationCheck{
			{
				FindingID:        "F-001",
				CommandID:        "cmd_check",
				ExpectedExitCode: intPtr(0),
				ExpectedOutput:   "verified-finding-output",
			},
			{FindingID: ""},
		},
		Detail:         "full",
		IdempotencyKey: "k-findings-iso-1",
	}

	type callResult struct {
		resp *transport.FindingsResponse
		err  error
	}

	ownerCh := make(chan callResult, 1)
	go func() {
		r, rerr := svc.Findings(ctx, req)
		// Immediately mutate owner's response concurrently with waiters waking up (tests -race + snapshot isolation).
		if rerr == nil && r != nil {
			for i := range r.Evidence {
				if r.Evidence[i].ExitCode != nil {
					*r.Evidence[i].ExitCode = 99
				}
				if len(r.Evidence[i].Command) > 0 {
					r.Evidence[i].Command[0] = "owner-mutated-cmd"
				}
				if len(r.Evidence[i].FindingIDs) > 0 {
					r.Evidence[i].FindingIDs[0] = "owner-mutated-fid"
				}
			}
			if len(r.Findings) > 0 {
				if len(r.Findings[0].EvidenceRefs) > 0 {
					r.Findings[0].EvidenceRefs[0] = "owner-mutated-evref"
				}
				if len(r.Findings[0].AffectedFiles) > 0 {
					r.Findings[0].AffectedFiles[0] = "owner-mutated-file"
				}
				if r.Findings[0].VerificationCheck != nil && r.Findings[0].VerificationCheck.ExpectedExitCode != nil {
					*r.Findings[0].VerificationCheck.ExpectedExitCode = 88
				}
			}
			if len(r.Warnings) > 0 {
				r.Warnings[0] = "owner-mutated-warning"
			}
		}
		ownerCh <- callResult{resp: r, err: rerr}
	}()

	// Wait until the real owner is inside VerifyEvidenceRefs running cmd_check.
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, statErr := os.Stat(startedFile); statErr == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for findings owner command to start")
		}
		time.Sleep(10 * time.Millisecond)
	}

	waiter1Ch := make(chan callResult, 1)
	waiter2Ch := make(chan callResult, 1)
	go func() {
		r, rerr := svc.Findings(ctx, req)
		// Mutate waiter 1's response immediately to verify waiter-vs-waiter isolation under -race.
		if rerr == nil && r != nil {
			for i := range r.Evidence {
				if r.Evidence[i].ExitCode != nil {
					*r.Evidence[i].ExitCode = 77
				}
				if len(r.Evidence[i].Command) > 0 {
					r.Evidence[i].Command[0] = "waiter1-mutated-cmd"
				}
				if len(r.Evidence[i].FindingIDs) > 0 {
					r.Evidence[i].FindingIDs[0] = "waiter1-mutated-fid"
				}
			}
			if len(r.Findings) > 0 {
				if len(r.Findings[0].EvidenceRefs) > 0 {
					r.Findings[0].EvidenceRefs[0] = "waiter1-mutated-evref"
				}
				if len(r.Findings[0].AffectedFiles) > 0 {
					r.Findings[0].AffectedFiles[0] = "waiter1-mutated-file"
				}
				if r.Findings[0].VerificationCheck != nil && r.Findings[0].VerificationCheck.ExpectedExitCode != nil {
					*r.Findings[0].VerificationCheck.ExpectedExitCode = 66
				}
			}
			if len(r.Warnings) > 0 {
				r.Warnings[0] = "waiter1-mutated-warning"
			}
		}
		waiter1Ch <- callResult{resp: r, err: rerr}
	}()
	go func() {
		r, rerr := svc.Findings(ctx, req)
		waiter2Ch <- callResult{resp: r, err: rerr}
	}()

	// Give waiters time to load session and block on entry.done before releasing the owner command.
	time.Sleep(120 * time.Millisecond)
	if err := os.WriteFile(releaseFile, []byte("go"), 0o600); err != nil {
		t.Fatalf("write releaseFile: %v", err)
	}

	ownerRes := <-ownerCh
	waiter1Res := <-waiter1Ch
	waiter2Res := <-waiter2Ch

	if ownerRes.err != nil {
		t.Fatalf("owner Findings(validate) failed: %v", ownerRes.err)
	}
	if waiter1Res.err != nil {
		t.Fatalf("waiter1 Findings(validate) failed: %v", waiter1Res.err)
	}
	if waiter2Res.err != nil {
		t.Fatalf("waiter2 Findings(validate) failed: %v", waiter2Res.err)
	}
	if ownerRes.resp.Replayed {
		t.Fatal("expected owner response Replayed=false")
	}
	if !waiter1Res.resp.Replayed || !waiter2Res.resp.Replayed {
		t.Fatalf("expected waiters Replayed=true, got w1=%v w2=%v", waiter1Res.resp.Replayed, waiter2Res.resp.Replayed)
	}

	w2 := waiter2Res.resp
	if len(w2.Findings) != 1 {
		t.Fatalf("waiter2 Findings len = %d, want 1", len(w2.Findings))
	}
	f0 := w2.Findings[0]
	if len(f0.EvidenceRefs) == 0 || strings.Contains(f0.EvidenceRefs[0], "mutated") {
		t.Fatalf("waiter2 Findings[0].EvidenceRefs corrupted: %v", f0.EvidenceRefs)
	}
	if len(f0.AffectedFiles) == 0 || f0.AffectedFiles[0] != "app.go" {
		t.Fatalf("waiter2 Findings[0].AffectedFiles corrupted: %v", f0.AffectedFiles)
	}
	if f0.VerificationCheck == nil || f0.VerificationCheck.ExpectedExitCode == nil || *f0.VerificationCheck.ExpectedExitCode != 0 {
		t.Fatalf("waiter2 Findings[0].VerificationCheck corrupted: %+v", f0.VerificationCheck)
	}

	var cmdEv *types.EvidenceReference
	for i := range w2.Evidence {
		if w2.Evidence[i].Kind == types.EvidenceVerifyCommand && w2.Evidence[i].CommandID == "cmd_check" {
			cmdEv = &w2.Evidence[i]
			break
		}
	}
	if cmdEv == nil {
		t.Fatalf("waiter2 missing verify_command evidence: %+v", w2.Evidence)
	}
	if cmdEv.ExitCode == nil || *cmdEv.ExitCode != 0 {
		t.Fatalf("waiter2 Evidence.ExitCode corrupted: got %v, want 0", cmdEv.ExitCode)
	}
	if len(cmdEv.Command) == 0 || cmdEv.Command[0] != exePath {
		t.Fatalf("waiter2 Evidence.Command[0] corrupted: got %v, want %q", cmdEv.Command, exePath)
	}
	if len(cmdEv.FindingIDs) == 0 || cmdEv.FindingIDs[0] != f0.FindingID {
		t.Fatalf("waiter2 Evidence.FindingIDs corrupted: got %v, want [%s]", cmdEv.FindingIDs, f0.FindingID)
	}
	if len(w2.Warnings) == 0 || !strings.Contains(w2.Warnings[0], "finding_id is empty") {
		t.Fatalf("waiter2 Warnings corrupted: %v", w2.Warnings)
	}
}

func TestInFlightCloneIsolationFindingsBaselineTasks(t *testing.T) {
	t.Parallel()
	t.Run("findings_clone_all_fields", func(t *testing.T) {
		var tracker inFlightTracker[*transport.FindingsResponse]
		scopeKey := "aud-1\x00findings:k1"
		leader, owner, err := tracker.acquire(scopeKey, "fp-1")
		if err != nil || !owner {
			t.Fatalf("leader acquire: owner=%v err=%v", owner, err)
		}
		w1Entry, w1Owner, err := tracker.acquire(scopeKey, "fp-1")
		if err != nil || w1Owner {
			t.Fatalf("waiter1 acquire: owner=%v err=%v", w1Owner, err)
		}
		w2Entry, w2Owner, err := tracker.acquire(scopeKey, "fp-1")
		if err != nil || w2Owner {
			t.Fatalf("waiter2 acquire: owner=%v err=%v", w2Owner, err)
		}

		origFinding := types.FindingEnrichment{
			FindingID:         "fnd:r1:rA:F-001#1",
			EvidenceRefs:      []string{"ev-1"},
			AffectedFiles:     []string{"a.go"},
			ReproductionSteps: []string{"step-1"},
			VerificationCheck: &types.FindingValidationCheck{
				FindingID:        "F-001",
				CommandID:        "cmd-1",
				ExpectedExitCode: intPtr(2),
			},
		}
		ownerResp := &transport.FindingsResponse{
			AuditID:            "aud-1",
			CollaborationState: types.CollabFindingsAvailable,
			Finding:            &origFinding,
			Findings:           []types.FindingEnrichment{types.CloneFindingEnrichment(origFinding)},
			Evidence: []types.EvidenceReference{
				{
					ID:         "ev-1",
					Kind:       types.EvidenceVerifyCommand,
					FindingIDs: []string{"fnd:r1:rA:F-001#1"},
					Command:    []string{"go", "test", "./..."},
					ExitCode:   intPtr(3),
				},
			},
			ReplayReport: &types.AuditReplayReport{
				AuditID:    "aud-1",
				Verified:   false,
				Mismatches: []string{"mismatch-orig"},
			},
			Warnings: []string{"warn-orig"},
		}

		var wg sync.WaitGroup
		wg.Add(2)
		var w1Resp, w2Resp *transport.FindingsResponse
		go func() {
			defer wg.Done()
			<-w1Entry.done
			cp := cloneFindingsResponse(w1Entry.resp)
			cp.Replayed = true
			// Mutate every mutable slice/pointer concurrently under -race.
			*cp.Finding.VerificationCheck.ExpectedExitCode = 91
			cp.Finding.EvidenceRefs[0] = "w1-ev"
			*cp.Findings[0].VerificationCheck.ExpectedExitCode = 92
			cp.Findings[0].AffectedFiles[0] = "w1.go"
			cp.Findings[0].ReproductionSteps[0] = "w1-step"
			*cp.Evidence[0].ExitCode = 93
			cp.Evidence[0].Command[0] = "w1-cmd"
			cp.Evidence[0].FindingIDs[0] = "w1-fid"
			cp.ReplayReport.Mismatches[0] = "w1-mismatch"
			cp.Warnings[0] = "w1-warn"
			w1Resp = cp
		}()
		go func() {
			defer wg.Done()
			<-w2Entry.done
			cp := cloneFindingsResponse(w2Entry.resp)
			cp.Replayed = true
			w2Resp = cp
		}()

		tracker.release(scopeKey, leader, cloneFindingsResponse(ownerResp), nil)
		// Immediately mutate ownerResp after release.
		*ownerResp.Finding.VerificationCheck.ExpectedExitCode = 81
		ownerResp.Finding.EvidenceRefs[0] = "owner-ev"
		*ownerResp.Findings[0].VerificationCheck.ExpectedExitCode = 82
		ownerResp.Findings[0].AffectedFiles[0] = "owner.go"
		ownerResp.Findings[0].ReproductionSteps[0] = "owner-step"
		*ownerResp.Evidence[0].ExitCode = 83
		ownerResp.Evidence[0].Command[0] = "owner-cmd"
		ownerResp.Evidence[0].FindingIDs[0] = "owner-fid"
		ownerResp.ReplayReport.Mismatches[0] = "owner-mismatch"
		ownerResp.Warnings[0] = "owner-warn"

		wg.Wait()
		if w1Resp == nil || w2Resp == nil {
			t.Fatal("expected both waiter responses")
		}
		if *w2Resp.Finding.VerificationCheck.ExpectedExitCode != 2 || w2Resp.Finding.EvidenceRefs[0] != "ev-1" {
			t.Fatalf("waiter2 Finding corrupted: %+v", w2Resp.Finding)
		}
		if *w2Resp.Findings[0].VerificationCheck.ExpectedExitCode != 2 ||
			w2Resp.Findings[0].AffectedFiles[0] != "a.go" ||
			w2Resp.Findings[0].ReproductionSteps[0] != "step-1" {
			t.Fatalf("waiter2 Findings[0] corrupted: %+v", w2Resp.Findings[0])
		}
		if *w2Resp.Evidence[0].ExitCode != 3 || w2Resp.Evidence[0].Command[0] != "go" || w2Resp.Evidence[0].FindingIDs[0] != "fnd:r1:rA:F-001#1" {
			t.Fatalf("waiter2 Evidence[0] corrupted: %+v", w2Resp.Evidence[0])
		}
		if w2Resp.ReplayReport.Mismatches[0] != "mismatch-orig" {
			t.Fatalf("waiter2 ReplayReport.Mismatches corrupted: %v", w2Resp.ReplayReport.Mismatches)
		}
		if w2Resp.Warnings[0] != "warn-orig" {
			t.Fatalf("waiter2 Warnings corrupted: %v", w2Resp.Warnings)
		}
	})

	t.Run("baseline_coordinator_concurrent_waiters", func(t *testing.T) {
		sessionsDir := t.TempDir()
		store, err := session.NewStore(sessionsDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}
		ws := t.TempDir()
		started := make(chan struct{})
		release := make(chan struct{})
		var calls atomic.Int32

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				if calls.Add(1) == 1 {
					close(started)
				}
				<-release
				payload := `{
  "summary": "Concurrent baseline isolation spec",
  "items": [
    {
      "id": "REQ-001",
      "title": "Token check",
      "description": "Verify token",
      "class": "EXPLICIT",
      "acceptance_criteria": ["crit-orig"],
      "verification_check": {
        "finding_id": "REQ-001",
        "command_id": "cmd-orig",
        "expected_exit_code": 4
      }
    }
  ],
  "business_rules": ["rule-orig"]
}`
				if req.Validator != nil {
					vr := req.Validator(engine.TurnValidationInput{
						Round:            req.Round,
						Turn:             1,
						MaxTurns:         req.MaxTurns,
						RawAssistantText: payload,
					})
					if !vr.Accepted || vr.FatalErr != nil {
						return engine.RoundOutcome{}, fmt.Errorf("validator failed: %+v", vr)
					}
				}
				return engine.RoundOutcome{
					FinalTurn:        1,
					RawAssistantText: payload,
					UsedModel:        req.Target,
					TurnsUsed:        1,
					Warnings:         []string{"bsl-warn-orig"},
				}, nil
			},
		})

		bc := newBaselineCoordinator(testConfig(), store, nil, nil, reg)
		req := transport.BaselineRequest{
			Action:           "create",
			WorkspacePath:    ws,
			RequirementsText: "REQ-001: Verify token",
			CallerFamily:     "anthropic",
			Models:           []string{"codex-gpt"},
			Detail:           "compact",
			IdempotencyKey:   "k-bsl-iso-1",
		}

		type bslRes struct {
			resp *transport.BaselineResponse
			err  error
		}
		ownerCh := make(chan bslRes, 1)
		w1Ch := make(chan bslRes, 1)
		w2Ch := make(chan bslRes, 1)

		go func() {
			r, rerr := bc.Baseline(context.Background(), req, "", nil)
			if rerr == nil && r != nil && r.Baseline != nil {
				*r.Baseline.Items[0].VerificationCheck.ExpectedExitCode = 99
				r.Baseline.Items[0].AcceptanceCriteria[0] = "owner-mutated-crit"
				r.Baseline.BusinessRules[0] = "owner-mutated-rule"
				if len(r.Warnings) > 0 {
					r.Warnings[0] = "owner-mutated-warn"
				}
			}
			ownerCh <- bslRes{resp: r, err: rerr}
		}()

		<-started
		go func() {
			r, rerr := bc.Baseline(context.Background(), req, "", nil)
			if rerr == nil && r != nil && r.Baseline != nil {
				*r.Baseline.Items[0].VerificationCheck.ExpectedExitCode = 77
				r.Baseline.Items[0].AcceptanceCriteria[0] = "w1-mutated-crit"
				r.Baseline.BusinessRules[0] = "w1-mutated-rule"
				if len(r.Warnings) > 0 {
					r.Warnings[0] = "w1-mutated-warn"
				}
			}
			w1Ch <- bslRes{resp: r, err: rerr}
		}()
		go func() {
			r, rerr := bc.Baseline(context.Background(), req, "", nil)
			w2Ch <- bslRes{resp: r, err: rerr}
		}()

		time.Sleep(80 * time.Millisecond)
		close(release)

		oRes := <-ownerCh
		w1Res := <-w1Ch
		w2Res := <-w2Ch
		if oRes.err != nil || w1Res.err != nil || w2Res.err != nil {
			t.Fatalf("baseline concurrent errors: owner=%v w1=%v w2=%v", oRes.err, w1Res.err, w2Res.err)
		}
		if calls.Load() != 1 {
			t.Fatalf("expected 1 engine call, got %d", calls.Load())
		}
		if oRes.resp.Replayed || !w1Res.resp.Replayed || !w2Res.resp.Replayed {
			t.Fatalf("unexpected Replayed flags: owner=%v w1=%v w2=%v", oRes.resp.Replayed, w1Res.resp.Replayed, w2Res.resp.Replayed)
		}
		got := w2Res.resp
		if got.Baseline == nil || len(got.Baseline.Items) != 1 {
			t.Fatalf("waiter2 unexpected baseline: %+v", got.Baseline)
		}
		if got.Baseline.Items[0].VerificationCheck == nil || *got.Baseline.Items[0].VerificationCheck.ExpectedExitCode != 4 {
			t.Fatalf("waiter2 Baseline.VerificationCheck corrupted: %+v", got.Baseline.Items[0].VerificationCheck)
		}
		if got.Baseline.Items[0].AcceptanceCriteria[0] != "crit-orig" {
			t.Fatalf("waiter2 AcceptanceCriteria corrupted: %v", got.Baseline.Items[0].AcceptanceCriteria)
		}
		if got.Baseline.BusinessRules[0] != "rule-orig" {
			t.Fatalf("waiter2 BusinessRules corrupted: %v", got.Baseline.BusinessRules)
		}
		if len(got.Warnings) == 0 || got.Warnings[0] != "bsl-warn-orig" {
			t.Fatalf("waiter2 Warnings corrupted: %v", got.Warnings)
		}
	})

	t.Run("tasks_coordinator_concurrent_waiters", func(t *testing.T) {
		tc := newTasksCoordinator(testConfig(), nil, nil)
		req := transport.TasksRequest{
			Action:         "create",
			AuditID:        "aud-task-iso",
			Title:          "Fix race",
			IdempotencyKey: "k-task-iso-1",
		}
		started := make(chan struct{})
		release := make(chan struct{})

		makeTask := func() types.ImprovementTask {
			return types.ImprovementTask{
				ID:                 "tsk-1",
				AuditID:            "aud-task-iso",
				Title:              "Fix race",
				AffectedFiles:      []string{"a.go"},
				BaselineFileHashes: map[string]string{"a.go": "sha-orig"},
				VerificationProofs: []types.TaskVerificationProof{
					{
						Kind:     "materialized_command",
						Command:  []string{"go", "test"},
						ExitCode: intPtr(0),
					},
				},
			}
		}

		type tskRes struct {
			resp *transport.TasksResponse
			err  error
		}
		ownerCh := make(chan tskRes, 1)
		w1Ch := make(chan tskRes, 1)
		w2Ch := make(chan tskRes, 1)

		fn := func(opKey, idempFP string) (*transport.TasksResponse, error) {
			close(started)
			<-release
			tk := makeTask()
			return &transport.TasksResponse{
				AuditID:            "aud-task-iso",
				CollaborationState: types.CollabImprovementPending,
				Task:               &tk,
				Tasks:              []types.ImprovementTask{makeTask()},
				Warnings:           []string{"task-warn-orig"},
			}, nil
		}

		go func() {
			r, rerr := tc.withIdempotencyInFlight(context.Background(), req.AuditID, req, fn)
			if rerr == nil && r != nil {
				r.Task.AffectedFiles[0] = "owner.go"
				r.Task.BaselineFileHashes["a.go"] = "owner-sha"
				*r.Task.VerificationProofs[0].ExitCode = 99
				r.Task.VerificationProofs[0].Command[0] = "owner-cmd"
				r.Tasks[0].AffectedFiles[0] = "owner-list.go"
				r.Warnings[0] = "owner-warn"
			}
			ownerCh <- tskRes{resp: r, err: rerr}
		}()

		<-started
		go func() {
			r, rerr := tc.withIdempotencyInFlight(context.Background(), req.AuditID, req, fn)
			if rerr == nil && r != nil {
				r.Task.AffectedFiles[0] = "w1.go"
				r.Task.BaselineFileHashes["a.go"] = "w1-sha"
				*r.Task.VerificationProofs[0].ExitCode = 77
				r.Task.VerificationProofs[0].Command[0] = "w1-cmd"
				r.Tasks[0].AffectedFiles[0] = "w1-list.go"
				r.Warnings[0] = "w1-warn"
			}
			w1Ch <- tskRes{resp: r, err: rerr}
		}()
		go func() {
			r, rerr := tc.withIdempotencyInFlight(context.Background(), req.AuditID, req, fn)
			w2Ch <- tskRes{resp: r, err: rerr}
		}()

		time.Sleep(60 * time.Millisecond)
		close(release)

		oRes := <-ownerCh
		w1Res := <-w1Ch
		w2Res := <-w2Ch
		if oRes.err != nil || w1Res.err != nil || w2Res.err != nil {
			t.Fatalf("tasks concurrent errors: owner=%v w1=%v w2=%v", oRes.err, w1Res.err, w2Res.err)
		}
		if oRes.resp.Replayed || !w1Res.resp.Replayed || !w2Res.resp.Replayed {
			t.Fatalf("unexpected Replayed flags: owner=%v w1=%v w2=%v", oRes.resp.Replayed, w1Res.resp.Replayed, w2Res.resp.Replayed)
		}
		got := w2Res.resp
		if got.Task.AffectedFiles[0] != "a.go" || got.Task.BaselineFileHashes["a.go"] != "sha-orig" {
			t.Fatalf("waiter2 Task fields corrupted: %+v", got.Task)
		}
		if *got.Task.VerificationProofs[0].ExitCode != 0 || got.Task.VerificationProofs[0].Command[0] != "go" {
			t.Fatalf("waiter2 Task.VerificationProofs corrupted: %+v", got.Task.VerificationProofs)
		}
		if got.Tasks[0].AffectedFiles[0] != "a.go" {
			t.Fatalf("waiter2 Tasks[0] corrupted: %+v", got.Tasks[0])
		}
		if got.Warnings[0] != "task-warn-orig" {
			t.Fatalf("waiter2 Warnings corrupted: %v", got.Warnings)
		}
	})
}

func TestBaselineCompactResponseMutationIsolation(t *testing.T) {
	t.Parallel()
	src := types.AnalysisBaseline{
		ID:                      "bsl_compact_iso",
		NormalizedWorkspacePath: "/tmp/ws",
		Summary:                 "Compact isolation baseline",
		Items: []types.BaselineRequirementItem{
			{
				ID:                 "REQ-001",
				Title:              "Check exit code",
				Description:        "Desc",
				Class:              types.ReqExplicit,
				AcceptanceCriteria: []string{"crit-orig"},
				VerificationCheck: &types.FindingValidationCheck{
					FindingID:         "REQ-001",
					CommandID:         "cmd-orig",
					ExpectedExitCode:  intPtr(2),
					ExpectedSubstring: "ok",
				},
			},
		},
		BusinessRules:        []string{"rule-orig"},
		UserJourneys:         []string{"journey-orig"},
		EdgeCases:            []string{"edge-orig"},
		FailureScenarios:     []string{"fail-orig"},
		ProductOpportunities: []string{"opp-orig"},
	}
	warnings := []string{"warn-orig"}

	resp := buildBaselineCreateResponse("aud-bsl-compact", nil, nil, &src, "compact", false, warnings)
	if resp == nil || resp.Baseline == nil || len(resp.Baseline.Items) != 1 {
		t.Fatalf("unexpected compact baseline response: %+v", resp)
	}

	// Mutate every nested slice and pointer on the compact response.
	*resp.Baseline.Items[0].VerificationCheck.ExpectedExitCode = 99
	resp.Baseline.Items[0].VerificationCheck.CommandID = "cmd-mutated"
	resp.Baseline.Items[0].AcceptanceCriteria[0] = "crit-mutated"
	resp.Baseline.BusinessRules[0] = "rule-mutated"
	resp.Baseline.UserJourneys[0] = "journey-mutated"
	resp.Baseline.EdgeCases[0] = "edge-mutated"
	resp.Baseline.FailureScenarios[0] = "fail-mutated"
	resp.Baseline.ProductOpportunities[0] = "opp-mutated"
	resp.Warnings[0] = "warn-mutated"

	if *src.Items[0].VerificationCheck.ExpectedExitCode != 2 {
		t.Fatalf("source ExpectedExitCode mutated: got %d, want 2", *src.Items[0].VerificationCheck.ExpectedExitCode)
	}
	if src.Items[0].VerificationCheck.CommandID != "cmd-orig" {
		t.Fatalf("source CommandID mutated: got %q, want cmd-orig", src.Items[0].VerificationCheck.CommandID)
	}
	if src.Items[0].AcceptanceCriteria[0] != "crit-orig" {
		t.Fatalf("source AcceptanceCriteria mutated: got %q", src.Items[0].AcceptanceCriteria[0])
	}
	if src.BusinessRules[0] != "rule-orig" ||
		src.UserJourneys[0] != "journey-orig" ||
		src.EdgeCases[0] != "edge-orig" ||
		src.FailureScenarios[0] != "fail-orig" ||
		src.ProductOpportunities[0] != "opp-orig" {
		t.Fatalf("source baseline slices mutated: %+v", src)
	}
	if warnings[0] != "warn-orig" {
		t.Fatalf("source warnings mutated: %v", warnings)
	}
}

func TestDiscussResponseAndFilterEvidenceMutationIsolation(t *testing.T) {
	t.Parallel()
	cs := &persistence.CollabState{
		AuditID:                  "aud-disc-iso",
		CollaborationState:       types.CollabDiscussionActive,
		PendingDecisionThreadIDs: []string{"thr_1"},
		Threads: []types.DiscussionThread{
			{
				ID:           "thr_1",
				AuditID:      "aud-disc-iso",
				Topic:        "Evidence isolation",
				FindingIDs:   []string{"fnd:r1:rA:F-001#1"},
				Participants: []string{"rA"},
				Status:       types.ThreadOpen,
				Messages: []types.DiscussionMessage{
					{
						ID:           "msg_1",
						ThreadID:     "thr_1",
						Sequence:     1,
						Round:        1,
						Author:       "primary",
						Stance:       types.StanceChallenge,
						Content:      "Check evidence",
						EvidenceRefs: []string{"ev_ref"},
						ProposalIDs:  []string{"prop_1"},
					},
				},
				Summary: &types.ThreadSummary{
					OriginalClaim:        "claim-orig",
					CompetingProposals:   []string{"prop-orig"},
					KeyCounterarguments:  []string{"counter-orig"},
					VerifiedEvidenceRefs: []string{"ev_ref"},
					UnresolvedQuestions:  []string{"q-orig"},
				},
			},
		},
		Proposals: []types.TechnicalProposal{
			{
				ID:            "prop_1",
				ThreadID:      "thr_1",
				Author:        "primary",
				Title:         "Minimal fix",
				Summary:       "Summary",
				AffectedFiles: []string{"a.go"},
				EvidenceRefs:  []string{"ev_ref"},
				Status:        "PROPOSED",
			},
		},
		Evidence: []types.EvidenceReference{
			{
				ID:         "ev_ref",
				Kind:       types.EvidenceVerifyCommand,
				FindingIDs: []string{"fnd:r1:rA:F-001#1"},
				Command:    []string{"go", "test", "./..."},
				ExitCode:   intPtr(2),
			},
			{
				ID:         "ev_by_fid",
				Kind:       types.EvidenceVerifyCommand,
				FindingIDs: []string{"fnd:r1:rA:F-001#1"},
				Command:    []string{"go", "vet", "./..."},
				ExitCode:   intPtr(3),
			},
		},
	}

	// 1. filterEvidenceForThread with nil thread (clones all) and non-nil thread (matches by refIDs and FindingIDs).
	allFiltered := filterEvidenceForThread(nil, cs.Proposals, cs.Evidence)
	if len(allFiltered) != 2 {
		t.Fatalf("filterEvidenceForThread(nil) len = %d, want 2", len(allFiltered))
	}
	*allFiltered[0].ExitCode = 90
	allFiltered[0].Command[0] = "mutated-nil-cmd"
	allFiltered[0].FindingIDs[0] = "mutated-nil-fid"

	thFiltered := filterEvidenceForThread(&cs.Threads[0], cs.Proposals, cs.Evidence)
	if len(thFiltered) != 2 {
		t.Fatalf("filterEvidenceForThread(thread) len = %d, want 2", len(thFiltered))
	}
	*thFiltered[0].ExitCode = 91
	thFiltered[0].Command[0] = "mutated-ref-cmd"
	thFiltered[0].FindingIDs[0] = "mutated-ref-fid"
	*thFiltered[1].ExitCode = 92
	thFiltered[1].Command[0] = "mutated-fid-cmd"
	thFiltered[1].FindingIDs[0] = "mutated-fid-fid"

	// 2. buildDiscussResponse for a specific threadID.
	warnings := []string{"disc-warn-orig"}
	singleResp := buildDiscussResponse(cs, "thr_1", "full", false, warnings)
	singleResp.PendingDecisionThreadIDs[0] = "thr-mut"
	singleResp.Warnings[0] = "warn-mut"
	singleResp.Thread.FindingIDs[0] = "fid-mut"
	singleResp.Thread.Participants[0] = "part-mut"
	singleResp.Thread.Messages[0].EvidenceRefs[0] = "msg-ev-mut"
	singleResp.Thread.Messages[0].ProposalIDs[0] = "msg-prop-mut"
	singleResp.Thread.Summary.CompetingProposals[0] = "th-sum-mut"
	singleResp.Summary.KeyCounterarguments[0] = "resp-sum-mut"
	singleResp.Proposals[0].AffectedFiles[0] = "prop-file-mut"
	singleResp.Proposals[0].EvidenceRefs[0] = "prop-ev-mut"
	*singleResp.Evidence[0].ExitCode = 93
	singleResp.Evidence[0].Command[0] = "single-cmd-mut"
	singleResp.Evidence[0].FindingIDs[0] = "single-fid-mut"
	if singleResp.Thread.Summary.KeyCounterarguments[0] != "counter-orig" {
		t.Fatalf("mutating resp.Summary aliased resp.Thread.Summary: got %v", singleResp.Thread.Summary.KeyCounterarguments)
	}

	// 3. buildDiscussResponse for all threads (threadID == "").
	allResp := buildDiscussResponse(cs, "", "full", false, warnings)
	allResp.Threads[0].FindingIDs[0] = "all-fid-mut"
	allResp.Threads[0].Messages[0].EvidenceRefs[0] = "all-msg-ev-mut"
	allResp.Threads[0].Summary.UnresolvedQuestions[0] = "all-q-mut"
	allResp.Summary.VerifiedEvidenceRefs[0] = "all-sum-ev-mut"
	allResp.Proposals[0].AffectedFiles[0] = "all-prop-file-mut"
	allResp.Proposals[0].EvidenceRefs[0] = "all-prop-ev-mut"
	*allResp.Evidence[0].ExitCode = 94
	allResp.Evidence[0].Command[0] = "all-cmd-mut"
	allResp.Evidence[0].FindingIDs[0] = "all-ev-fid-mut"
	*allResp.Evidence[1].ExitCode = 95
	allResp.Evidence[1].Command[0] = "all-cmd2-mut"
	allResp.Evidence[1].FindingIDs[0] = "all-ev2-fid-mut"
	if allResp.Threads[0].Summary.VerifiedEvidenceRefs[0] != "ev_ref" {
		t.Fatalf("mutating allResp.Summary aliased allResp.Threads[0].Summary: got %v", allResp.Threads[0].Summary.VerifiedEvidenceRefs)
	}

	// Assert source CollabState and warnings are 100% intact.
	if warnings[0] != "disc-warn-orig" {
		t.Fatalf("source warnings mutated: %v", warnings)
	}
	if cs.PendingDecisionThreadIDs[0] != "thr_1" {
		t.Fatalf("source PendingDecisionThreadIDs mutated: %v", cs.PendingDecisionThreadIDs)
	}
	th := cs.Threads[0]
	if th.FindingIDs[0] != "fnd:r1:rA:F-001#1" || th.Participants[0] != "rA" {
		t.Fatalf("source Thread slices mutated: %+v", th)
	}
	if th.Messages[0].EvidenceRefs[0] != "ev_ref" || th.Messages[0].ProposalIDs[0] != "prop_1" {
		t.Fatalf("source Thread.Messages[0] mutated: %+v", th.Messages[0])
	}
	if th.Summary.CompetingProposals[0] != "prop-orig" ||
		th.Summary.KeyCounterarguments[0] != "counter-orig" ||
		th.Summary.VerifiedEvidenceRefs[0] != "ev_ref" ||
		th.Summary.UnresolvedQuestions[0] != "q-orig" {
		t.Fatalf("source Thread.Summary mutated: %+v", th.Summary)
	}
	if cs.Proposals[0].AffectedFiles[0] != "a.go" || cs.Proposals[0].EvidenceRefs[0] != "ev_ref" {
		t.Fatalf("source Proposals[0] mutated: %+v", cs.Proposals[0])
	}
	if *cs.Evidence[0].ExitCode != 2 || cs.Evidence[0].Command[0] != "go" || cs.Evidence[0].FindingIDs[0] != "fnd:r1:rA:F-001#1" {
		t.Fatalf("source Evidence[0] mutated: %+v", cs.Evidence[0])
	}
	if *cs.Evidence[1].ExitCode != 3 || cs.Evidence[1].Command[0] != "go" || cs.Evidence[1].FindingIDs[0] != "fnd:r1:rA:F-001#1" {
		t.Fatalf("source Evidence[1] mutated: %+v", cs.Evidence[1])
	}
}
