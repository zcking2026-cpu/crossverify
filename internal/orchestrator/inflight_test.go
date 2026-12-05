package orchestrator

import (
	"errors"
	"strings"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

func TestCloneAdoptBaselineVerificationCheckDeepClone(t *testing.T) {
	sessionsDir := t.TempDir()
	collabStore := session.NewCollabStore(sessionsDir)

	origExit := 2
	src := types.AnalysisBaseline{
		ID:                      "bsl_deepclone01",
		NormalizedWorkspacePath: "/tmp/ws",
		Summary:                 "Baseline with verification check",
		Items: []types.BaselineRequirementItem{
			{
				ID:                  "REQ-001",
				Title:               "Check exit code",
				Description:         "Verify command exits with expected code",
				Class:               types.ReqExplicit,
				AcceptanceCriteria:  []string{"criterion-a"},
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
