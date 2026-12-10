package orchestrator

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"crossverify/internal/engine"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

// TestPhase6Audit2F002LateCancelAndBaselineAdoptionDoNotRecreateRetiredCollabSidecar
// verifies that when Session GC retires an audit (in BOTH Archive:true and Archive:false modes):
//  1. A late Cancel's idle-collab UpdateTx aborts inside collab.lock via ensureLiveSessionInStore
//     without recreating an orphaned collab/<auditID>.json sidecar and returns cleanly.
//  2. A late Cancel's active-collab ReleaseCollabAttempt aborts cleanly without recreating a sidecar.
//  3. adoptBaselineIntoCollabIfLive aborts inside collab.lock without recreating a sidecar.
func TestPhase6Audit2F002LateCancelAndBaselineAdoptionDoNotRecreateRetiredCollabSidecar(t *testing.T) {
	t.Parallel()
	for _, archiveMode := range []bool{true, false} {
		name := "gc_delete_no_archive"
		if archiveMode {
			name = "gc_archive"
		}
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			initTestGitWorkspace(t, ws, map[string]string{
				"go.mod": "module example.com/f002_gc_cancel\n\ngo 1.24\n",
				"app.go": "package app\nfunc Run() {}\n",
			})
			sessionsDir := t.TempDir()
			store, err := session.NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			reg := engine.NewRegistry()
			svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
			oldTime := time.Now().UTC().Add(-48 * time.Hour)

			// 1. Late Cancel idle-collab UpdateTx interleaved right after GC retires the audit.
			const cancelAuditID = "aud_f002_late_cancel_idle"
			if err := store.Save(&persistence.Session{
				SchemaVersion: persistence.CurrentSessionSchemaVersion,
				AuditID:       cancelAuditID,
				Status:        types.JobCancelled,
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				WorkspacePath: ws,
				TotalRounds:   1,
				MaxRounds:     3,
				LatestVerdict: types.VerdictFail,
				ReviewerOrder: []string{"claude-opus"},
				Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: testConfig().Models[0]}},
				CreatedAt:     oldTime,
				UpdatedAt:     oldTime,
			}); err != nil {
				t.Fatalf("store.Save(%s): %v", cancelAuditID, err)
			}
			if _, err := svc.collabStore.UpdateTx(cancelAuditID, func(st *persistence.CollabState) error {
				st.CollaborationState = types.CollabReviewRunning
				return nil
			}); err != nil {
				t.Fatalf("seed collab(%s): %v", cancelAuditID, err)
			}

			gcNow := time.Now().UTC().Add(2 * time.Hour)
			gcFired := false
			var gcHookErr error
			svc.setOnCancelBeforeCollabUpdate(func(aid string) {
				if aid != cancelAuditID || gcFired {
					return
				}
				gcFired = true
				rep, gerr := session.RunSessionGC(sessionsDir, session.GCOptions{
					MaxAge:  time.Hour,
					Archive: archiveMode,
					Now:     gcNow,
				})
				if gerr != nil {
					gcHookErr = gerr
					return
				}
				if archiveMode && !slices.Contains(rep.Archived, cancelAuditID) {
					gcHookErr = errors.New("expected RunSessionGC to archive " + cancelAuditID)
				}
				if !archiveMode && !slices.Contains(rep.Deleted, cancelAuditID) {
					gcHookErr = errors.New("expected RunSessionGC to delete " + cancelAuditID)
				}
			})
			defer svc.setOnCancelBeforeCollabUpdate(nil)

			resp, cerr := svc.Cancel(cancelAuditID)
			if cerr != nil {
				t.Fatalf("Cancel(%s) after GC retirement should return cleanly, got err=%v", cancelAuditID, cerr)
			}
			if !gcFired {
				t.Fatalf("expected onCancelBeforeCollabUpdate hook to fire")
			}
			if gcHookErr != nil {
				t.Fatalf("GC hook error: %v", gcHookErr)
			}
			if resp == nil || resp.Status != types.JobCancelled {
				t.Fatalf("expected JobCancelled response, got %+v", resp)
			}
			if _, lerr := svc.collabStore.LoadArtifactFree(cancelAuditID); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("late Cancel recreated orphaned collab sidecar for %s (archive=%v): err=%v", cancelAuditID, archiveMode, lerr)
			}
			if _, serr := store.LoadArtifactFree(cancelAuditID); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("expected live session %s to remain absent after GC, err=%v", cancelAuditID, serr)
			}
			if archiveMode {
				if _, berr := session.LoadArchivedAuditBundle(sessionsDir, cancelAuditID); berr != nil {
					t.Fatalf("expected verified archive bundle for %s, got %v", cancelAuditID, berr)
				}
			}

			// 2. Late Cancel active-collab ReleaseCollabAttempt interleaved right after GC retires the audit.
			const activeAuditID = "aud_f002_late_cancel_active"
			if err := store.Save(&persistence.Session{
				SchemaVersion: persistence.CurrentSessionSchemaVersion,
				AuditID:       activeAuditID,
				Status:        types.JobCancelled,
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				WorkspacePath: ws,
				TotalRounds:   1,
				MaxRounds:     3,
				LatestVerdict: types.VerdictFail,
				ReviewerOrder: []string{"claude-opus"},
				Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: testConfig().Models[0]}},
				CreatedAt:     oldTime,
				UpdatedAt:     oldTime,
			}); err != nil {
				t.Fatalf("store.Save(%s): %v", activeAuditID, err)
			}
			if _, err := svc.collabStore.UpdateTx(activeAuditID, func(st *persistence.CollabState) error {
				st.CollaborationState = types.CollabDiscussionActive
				st.ActiveAttempt = &types.CollabActiveAttempt{
					AttemptID: "att_dead_active",
					OwnerPID:  99999999, // dead PID so GC does not pin it as live in-flight
					Kind:      types.CollabAttemptDiscuss,
					ThreadID:  "thr_1",
					StartedAt: oldTime,
				}
				return nil
			}); err != nil {
				t.Fatalf("seed active collab(%s): %v", activeAuditID, err)
			}

			activeGCFired := false
			var activeGCErr error
			svc.setOnCancelBeforeCollabUpdate(func(aid string) {
				if aid != activeAuditID || activeGCFired {
					return
				}
				activeGCFired = true
				// Simulate concurrent recovery of the dead-PID collab attempt immediately
				// followed by Session GC retiring the expired audit before ReleaseCollabAttempt.
				if _, _, rerr := svc.collabStore.FinalizeInterruptedCollab(activeAuditID, false); rerr != nil {
					activeGCErr = rerr
					return
				}
				rep, gerr := session.RunSessionGC(sessionsDir, session.GCOptions{
					MaxAge:  time.Hour,
					Archive: archiveMode,
					Now:     time.Now().UTC().Add(2 * time.Hour),
				})
				if gerr != nil {
					activeGCErr = gerr
					return
				}
				if archiveMode && !slices.Contains(rep.Archived, activeAuditID) {
					activeGCErr = errors.New("expected RunSessionGC to archive " + activeAuditID)
				}
				if !archiveMode && !slices.Contains(rep.Deleted, activeAuditID) {
					activeGCErr = errors.New("expected RunSessionGC to delete " + activeAuditID)
				}
			})

			activeResp, aerr := svc.Cancel(activeAuditID)
			if aerr != nil {
				t.Fatalf("Cancel(%s active collab) after GC retirement should return cleanly, got err=%v", activeAuditID, aerr)
			}
			if !activeGCFired || activeGCErr != nil {
				t.Fatalf("active GC hook failed: fired=%v err=%v", activeGCFired, activeGCErr)
			}
			if activeResp == nil || activeResp.Status != types.JobCancelled {
				t.Fatalf("expected JobCancelled response for %s, got %+v", activeAuditID, activeResp)
			}
			if _, lerr := svc.collabStore.LoadArtifactFree(activeAuditID); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("late Cancel(active collab) recreated orphaned collab sidecar for %s (archive=%v): err=%v", activeAuditID, archiveMode, lerr)
			}

			// 3. adoptBaselineIntoCollabIfLive after GC retirement must fail closed without creating a sidecar.
			const adoptAuditID = "aud_f002_late_adopt"
			if err := store.Save(&persistence.Session{
				SchemaVersion: persistence.CurrentSessionSchemaVersion,
				AuditID:       adoptAuditID,
				Status:        types.JobCompleted,
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				WorkspacePath: ws,
				TotalRounds:   1,
				MaxRounds:     3,
				LatestVerdict: types.VerdictFail,
				ReviewerOrder: []string{"claude-opus"},
				Reviewers:     map[string]*persistence.ReviewerState{"claude-opus": {Model: testConfig().Models[0]}},
				CreatedAt:     oldTime,
				UpdatedAt:     oldTime,
			}); err != nil {
				t.Fatalf("store.Save(%s): %v", adoptAuditID, err)
			}
			repAdopt, gerr := session.RunSessionGC(sessionsDir, session.GCOptions{
				MaxAge:  time.Hour,
				Archive: archiveMode,
				Now:     time.Now().UTC(),
			})
			if gerr != nil {
				t.Fatalf("RunSessionGC(%s): %v", adoptAuditID, gerr)
			}
			if archiveMode && !slices.Contains(repAdopt.Archived, adoptAuditID) {
				t.Fatalf("expected archive of %s, got %+v", adoptAuditID, repAdopt)
			}
			if !archiveMode && !slices.Contains(repAdopt.Deleted, adoptAuditID) {
				t.Fatalf("expected delete of %s, got %+v", adoptAuditID, repAdopt)
			}

			adoptErr := adoptBaselineIntoCollabIfLive(store, svc.collabStore, adoptAuditID, &types.AnalysisBaseline{
				ID:                      "bsl_retired",
				NormalizedWorkspacePath: ws,
				Summary:                 "late baseline adoption",
			}, types.CollabReviewRunning)
			if adoptErr == nil || !errors.Is(adoptErr, os.ErrNotExist) || !strings.Contains(adoptErr.Error(), "no longer active in live store") {
				t.Fatalf("expected adoptBaselineIntoCollabIfLive to fail closed on retired audit, got %v", adoptErr)
			}
			if _, lerr := svc.collabStore.LoadArtifactFree(adoptAuditID); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("adoptBaselineIntoCollabIfLive recreated orphaned collab sidecar for %s (archive=%v): err=%v", adoptAuditID, archiveMode, lerr)
			}
		})
	}
}

// TestPhase6Audit2F002PostRoundCollabWritesDoNotRecreateRetiredSidecar verifies that when
// Session GC retires an audit (in BOTH Archive:true and Archive:false modes) right after
// Store.UpdateTx commits round completion and before post-round collaboration writes run:
//  1. syncCollabAfterRound aborts inside collab.lock via ensureLiveSessionInStore without
//     recreating an orphaned collab/<auditID>.json sidecar.
//  2. upsertRecipientBindingIfLive aborts inside collab.lock via ensureLiveSessionInStore
//     without recreating an orphaned collab/<auditID>.json sidecar.
func TestPhase6Audit2F002PostRoundCollabWritesDoNotRecreateRetiredSidecar(t *testing.T) {
	t.Parallel()
	for _, archiveMode := range []bool{true, false} {
		name := "gc_delete_no_archive"
		if archiveMode {
			name = "gc_archive"
		}
		t.Run(name, func(t *testing.T) {
			ws := t.TempDir()
			initTestGitWorkspace(t, ws, map[string]string{
				"go.mod": "module example.com/f002_gc_postround\n\ngo 1.24\n",
				"app.go": "package app\nfunc Run() {}\n",
			})
			sessionsDir := t.TempDir()
			store, err := session.NewStore(sessionsDir)
			if err != nil {
				t.Fatalf("NewStore: %v", err)
			}

			reg := engine.NewRegistry()
			reg.Register(&fakeEngine{
				handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
					ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "issue in app.go",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "app.go:1"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:2", Summary: "Empty body"},
						},
					}
					return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
				},
			})

			svc := New(testConfig(), store, reg, prompts.NewBuilder(""))

			// 1. End-to-end StartAudit where GC retires the audit right after Store.UpdateTx
			// releases audit.lock and before syncCollabAfterRound acquires collab.lock.
			var retiredAuditID string
			var gcHookErr error
			svc.setOnBeforePostRoundCollabSync(func(aid string) {
				if retiredAuditID != "" {
					return
				}
				retiredAuditID = aid
				rep, gerr := session.RunSessionGC(sessionsDir, session.GCOptions{
					MaxAge:  time.Hour,
					Archive: archiveMode,
					Now:     time.Now().UTC().Add(2 * time.Hour),
				})
				if gerr != nil {
					gcHookErr = gerr
					return
				}
				if archiveMode && !slices.Contains(rep.Archived, aid) {
					gcHookErr = errors.New("expected RunSessionGC to archive " + aid)
				}
				if !archiveMode && !slices.Contains(rep.Deleted, aid) {
					gcHookErr = errors.New("expected RunSessionGC to delete " + aid)
				}
			})
			defer svc.setOnBeforePostRoundCollabSync(nil)

			stResp, startErr := svc.StartAudit(context.Background(), transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     "Post-round GC race verification",
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				Models:        []string{"claude-opus"},
				CallerFamily:  "google",
				WaitSeconds:   intPtr(10),
			}, "", nil)
			if retiredAuditID == "" {
				t.Fatalf("expected onBeforePostRoundCollabSync hook to fire (startErr=%v)", startErr)
			}
			if gcHookErr != nil {
				t.Fatalf("GC hook error: %v", gcHookErr)
			}
			if archiveMode {
				if startErr != nil {
					t.Fatalf("StartAudit(archive=true) expected archive-fallback status response, got err=%v", startErr)
				}
				if stResp == nil || stResp.AuditID != retiredAuditID {
					t.Fatalf("unexpected StartAudit response: %+v", stResp)
				}
				if _, berr := session.LoadArchivedAuditBundle(sessionsDir, retiredAuditID); berr != nil {
					t.Fatalf("expected verified archive bundle for %s, got %v", retiredAuditID, berr)
				}
			} else {
				if startErr == nil || !errors.Is(startErr, os.ErrNotExist) {
					t.Fatalf("StartAudit(archive=false) expected os.ErrNotExist on GetStatus after GC delete, got resp=%+v err=%v", stResp, startErr)
				}
			}
			if _, lerr := svc.collabStore.LoadArtifactFree(retiredAuditID); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("syncCollabAfterRound recreated orphaned collab sidecar for %s (archive=%v): err=%v", retiredAuditID, archiveMode, lerr)
			}
			if _, serr := store.LoadArtifactFree(retiredAuditID); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("expected live session %s to remain absent after GC, err=%v", retiredAuditID, serr)
			}

			// 2. Late recipient binding write after GC retirement must abort without recreating a sidecar.
			bindErr := svc.dispatcher.upsertRecipientBindingIfLive(retiredAuditID, "claude-opus", types.TranscriptRecipientBinding{
				Identity: types.RecipientIdentity{
					ProviderName:       "mockprov",
					NormalizedEndpoint: "https://example.test:443/v1",
					CanonicalModelID:   "claude-opus",
					Dialect:            "openai_chat",
				},
				TranscriptSHA256:     "abc123",
				TranscriptGeneration: 1,
				BoundAt:              time.Now().UTC(),
			})
			if bindErr == nil || !errors.Is(bindErr, os.ErrNotExist) || !strings.Contains(bindErr.Error(), "no longer active in live store") {
				t.Fatalf("expected upsertRecipientBindingIfLive to fail closed on retired audit %s, got %v", retiredAuditID, bindErr)
			}
			if _, lerr := svc.collabStore.LoadArtifactFree(retiredAuditID); !errors.Is(lerr, os.ErrNotExist) {
				t.Fatalf("upsertRecipientBindingIfLive recreated orphaned collab sidecar for %s (archive=%v): err=%v", retiredAuditID, archiveMode, lerr)
			}
		})
	}
}
