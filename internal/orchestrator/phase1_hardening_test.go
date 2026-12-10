package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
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
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/roles"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase1FabricatedCommandsRunOverwrittenAndRejected(t *testing.T) {
	t.Parallel()
	t.Run("failed_server_executed_cmd_overwrites_fabricated_pass_claim", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
		store, err := session.NewStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				// Model lies in JSON claiming test passed with exit_code=0 and verdict=PASS.
				fabricated := &types.RoundResult{
					Verdict:           types.VerdictPass,
					Summary:           "fabricated passing test claim",
					DerivedInvariants: testPassInvariants(),
					Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{
						TestIntegrityStatus: "SOLID",
						CommandsRun: []types.ExecutedCommandResult{
							{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "FAKE PASS"},
						},
					},
				}
				raw, _ := json.Marshal(fabricated)
				serverFailed := []types.ExecutedCommandResult{
					{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1, Output: "REAL FAIL"},
				}
				ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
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
					ExecutedCmds:     serverFailed,
				})
				if vr.FatalErr != nil || !vr.Accepted {
					return engine.RoundOutcome{}, fmt.Errorf("unexpected validator rejection: accepted=%v err=%v", vr.Accepted, vr.FatalErr)
				}
				return engine.RoundOutcome{
					WinningCandidateIndex: 0,
					FinalTurn:             1,
					RawAssistantText:      string(raw),
					UsedModel:             req.Target,
					TurnsUsed:             1,
					InspectedEvidence:     ev,
					CitedWorkspacePaths:   vr.CitedWorkspacePaths,
					ExecutedCmds:          serverFailed,
				}, nil
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Reject fabricated commands_run",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		if resp.Status != types.JobCompleted || resp.Verdict != types.VerdictFail {
			t.Fatalf("F-003: fabricated commands_run must be overwritten -> FAIL, got status=%s verdict=%s report=%+v", resp.Status, resp.Verdict, resp.Report)
		}
		if resp.Report == nil || len(resp.Report.Stage2CodeAndTests.CommandsRun) != 1 || resp.Report.Stage2CodeAndTests.CommandsRun[0].ExitCode != 1 {
			t.Fatalf("expected server-observed ExitCode=1 replacing fabricated ExitCode=0, got %+v", resp.Report)
		}
		disk, derr := store.Load(resp.AuditID)
		if derr != nil {
			t.Fatalf("Load: %v", derr)
		}
		if disk.PassBinding != nil {
			t.Fatalf("F-003: PassBinding must remain nil when fabricated commands_run overwritten with failure")
		}
		st := disk.Reviewers[disk.ReviewerOrder[0]]
		if st == nil || len(st.FailedVerifyCmds) != 1 || st.FailedVerifyCmds[0].CommandID != "test" {
			t.Fatalf("expected FailedVerifyCmds to record server failure, got %+v", st)
		}
	})

	t.Run("empty_server_executed_cmds_wipes_fabricated_pass_claims", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
		store, _ := session.NewStore(t.TempDir())

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				fabricated := &types.RoundResult{
					Verdict:           types.VerdictPass,
					DerivedInvariants: testPassInvariants(),
					Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{
						TestIntegrityStatus: "SOLID",
						CommandsRun: []types.ExecutedCommandResult{
							{CommandID: "fake", Command: []string{"true"}, Status: "executed", ExitCode: 0},
						},
					},
				}
				return fakeValidatedOutcome(req, fabricated, []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}, nil, nil, nil)
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Reject fabricated commands_run when none ran",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		if resp.Verdict == types.VerdictPass {
			t.Fatalf("F-003: fabricated passing command with empty server ExecutedCmds must NOT PASS: %+v", resp)
		}
		if resp.Report == nil || resp.Report.Stage2CodeAndTests.CommandsRun == nil || len(resp.Report.Stage2CodeAndTests.CommandsRun) != 0 {
			t.Fatalf("expected non-nil empty CommandsRun after unconditional overwrite, got %+v", resp.Report)
		}
	})
}

func TestPhase1CrossCandidateFailedCommandCarryOverBlocksFailoverPass(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
	store, err := session.NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if len(req.FallbackTargets) == 0 {
				return engine.RoundOutcome{}, errors.New("expected failover target configured")
			}
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			failedCmd := types.ExecutedCommandResult{
				CommandID: "test",
				Command:   []string{"go", "test", "./..."},
				Status:    "executed",
				ExitCode:  1,
				Output:    "candidate 0 failure",
			}
			// Failover CandidateIndex=1 ignores failed candidate 0 cmd and attempts PASS with no re-run.
			res := testPassResult("failover candidate claims PASS without re-running test")
			res.Stage1PlanChecks = []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}}
			raw, _ := json.Marshal(res)

			vr := req.Validator(engine.TurnValidationInput{
				AuditID:           req.AuditID,
				AttemptID:         req.AttemptID,
				Round:             req.Round,
				ReviewerAlias:     req.ReviewerAlias,
				CandidateIndex:    1,
				Turn:              1,
				MaxTurns:          req.MaxTurns,
				RawAssistantText:  string(raw),
				Evidence:          ev,
				ExecutedCmds:      nil,
				CarriedFailedCmds: []types.ExecutedCommandResult{failedCmd},
			})
			if vr.FatalErr != nil || !vr.Accepted {
				return engine.RoundOutcome{}, fmt.Errorf("unexpected validator failure: %v", vr.FatalErr)
			}
			return engine.RoundOutcome{
				WinningCandidateIndex: 1,
				FinalTurn:             1,
				RawAssistantText:      string(raw),
				UsedModel:             req.FallbackTargets[0],
				TurnsUsed:             1,
				InspectedEvidence:     ev,
				CitedWorkspacePaths:   vr.CitedWorkspacePaths,
				CarriedFailedCmds:     []types.ExecutedCommandResult{failedCmd},
			}, nil
		},
	})

	cfg := testConfig()
	normWS, _ := config.NormalizeWorkspacePath(ws)
	cfg.Projects[normWS] = config.ProjectConfig{
		VerifyCommands: map[string]types.VerifyCommand{
			"test": {Cmd: []string{"go", "test", "./..."}},
		},
	}

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Cross-candidate CarriedFailedCmds check",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if resp.Status != types.JobCompleted || resp.Verdict != types.VerdictFail {
		t.Fatalf("F-003: failover candidate must NOT PASS over CarriedFailedCmds, got status=%s verdict=%s", resp.Status, resp.Verdict)
	}
	disk, _ := store.Load(resp.AuditID)
	if disk.PassBinding != nil {
		t.Fatalf("PassBinding must be nil when CarriedFailedCmds blocked PASS")
	}
	if resp.Report == nil || !strings.Contains(strings.Join(resp.Report.GateNotes, "\n"), "test") {
		t.Fatalf("expected GateNotes explaining uncleared failed command 'test', got %+v", resp.Report)
	}
}

func TestPhase1RogueEngineBypassingOrMismatchedValidatorFailsClosed(t *testing.T) {
	t.Parallel()
	t.Run("no_validator_invocation_fails_closed", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
		store, _ := session.NewStore(t.TempDir())

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				// Rogue engine bypasses req.Validator completely!
				return engine.RoundOutcome{
					WinningCandidateIndex: 0,
					FinalTurn:             1,
					UsedModel:             req.Target,
					InspectedEvidence:     []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)},
				}, nil
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:      ws,
			Objective:          "Rogue engine skipping Validator",
			AuditType:          types.AuditCodeDelivery,
			DeliveryMode:       types.DeliveryPreCommit,
			CallerFamily:       "google",
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			WaitSeconds:        intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		if resp.Status != types.JobFailed || resp.Verdict == types.VerdictPass || !strings.Contains(resp.Error, "authoritative gate evaluation") {
			t.Fatalf("F-003: rogue engine skipping Validator must fail closed, got status=%s verdict=%s err=%q", resp.Status, resp.Verdict, resp.Error)
		}
		disk, _ := store.Load(resp.AuditID)
		if disk.PassBinding != nil {
			t.Fatalf("PassBinding must never be written on missing authoritative gate evaluation")
		}
	})

	t.Run("mismatched_candidate_or_turn_fails_closed", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
		store, _ := session.NewStore(t.TempDir())

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				res := testPassResult("validated turn 1")
				res.Stage1PlanChecks = []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}}
				out, verr := fakeValidatedOutcome(req, res, []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}, testPassCmds(), nil, nil)
				if verr != nil {
					return out, verr
				}
				// Rogue engine reports Turn 2 (or CandidateIndex 1) without validating that exact key!
				out.FinalTurn = 2
				return out, nil
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		resp, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Rogue engine mismatched turn",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		if resp.Status != types.JobFailed || resp.Verdict == types.VerdictPass || !strings.Contains(resp.Error, "authoritative gate evaluation") {
			t.Fatalf("F-003: mismatched FinalTurn must fail closed, got status=%s verdict=%s err=%q", resp.Status, resp.Verdict, resp.Error)
		}
		disk, _ := store.Load(resp.AuditID)
		if disk.PassBinding != nil {
			t.Fatalf("PassBinding must remain nil when authoritative eval key mismatched")
		}
	})
}

func TestPhase1VerifyStartIdempotencyAndPostClaimCtxDetachment(t *testing.T) {
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var calls atomic.Int32
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			calls.Add(1)
			if req.EgressPolicy == nil || !slices.Equal(req.EgressPolicy.AllowedProviders, []string{"anthropic"}) {
				return engine.RoundOutcome{}, fmt.Errorf("expected EgressPolicy forwarded in RoundRequest, got %+v", req.EgressPolicy)
			}
			if req.CostLedger != nil {
				resID, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "anthropic", req.Target.Model, "turn", engine.BillableUpperBound{MaxCostUSD: 0.25})
				if rerr != nil {
					return engine.RoundOutcome{}, rerr
				}
				_ = req.CostLedger.Settle(resID, types.TokenUsage{PromptTokens: 1000, CompletionTokens: 500, UsageComplete: true}, types.ModelPricing{InputPer1M: 3.0, OutputPer1M: 15.0})
			}
			return fakeValidatedOutcome(req, testPassResult("ok"), []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}, testPassCmds(), nil, nil)
		},
	})

	cfg := testConfig()
	normWS, _ := config.NormalizeWorkspacePath(ws)
	cfg.Projects[normWS] = config.ProjectConfig{
		EgressPolicy: &config.EgressPolicy{
			AllowedProviders: []string{"anthropic"},
			AllowedHosts:     []string{"api.anthropic.com"},
		},
	}
	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. Pre-claim RPC cancellation with idempotency_key leaves zero sessions and does not poison the key.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	if _, perr := svc.StartAudit(preCtx, transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "Idempotent start",
		AuditType:      types.AuditGeneralArtifact,
		ArtifactText:   "# Artifact\n",
		CallerFamily:   "google",
		CostBudgetUSD:  1.50,
		IdempotencyKey: "start-key-1",
		WaitSeconds:    intPtr(10),
	}, "", nil); !errors.Is(perr, context.Canceled) {
		t.Fatalf("expected context.Canceled on pre-claim cancel, got %v", perr)
	}
	if list, _ := store.ListSessions(); len(list) != 0 || calls.Load() != 0 {
		t.Fatalf("pre-claim cancel must create 0 sessions & 0 calls, got sessions=%d calls=%d", len(list), calls.Load())
	}

	// 2. First real start with idempotency_key + CostBudgetUSD succeeds; replay ignoring WaitSeconds & Detail succeeds with 0 extra engine calls.
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "Idempotent start",
		AuditType:      types.AuditGeneralArtifact,
		ArtifactText:   "# Artifact\n",
		CallerFamily:   "google",
		CostBudgetUSD:  1.50,
		IdempotencyKey: "start-key-1",
		WaitSeconds:    intPtr(10),
		Detail:         "full",
	}, "", nil)
	if err != nil || r1.Status != types.JobCompleted || r1.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit 1 failed: resp=%+v err=%v", r1, err)
	}
	if r1.Report == nil || r1.CompactSummary != nil {
		t.Fatalf("detail=full expected Report populated and CompactSummary nil")
	}
	if r1.CostLedger == nil || r1.CostLedger.BudgetUSD != 1.50 || r1.EstimatedCostUSD == nil || *r1.EstimatedCostUSD <= 0 {
		t.Fatalf("expected CostBudgetUSD=1.50 & non-zero EstimatedCostUSD projected, got ledger=%+v est=%v", r1.CostLedger, r1.EstimatedCostUSD)
	}

	rReplay, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "Idempotent start",
		AuditType:      types.AuditGeneralArtifact,
		ArtifactText:   "# Artifact\n",
		CallerFamily:   "google",
		CostBudgetUSD:  1.50,
		IdempotencyKey: "start-key-1",
		WaitSeconds:    intPtr(0),
		Detail:         "compact",
	}, "", nil)
	if err != nil || rReplay.AuditID != r1.AuditID {
		t.Fatalf("expected idempotent replay of %s, got resp=%+v err=%v", r1.AuditID, rReplay, err)
	}
	if calls.Load() != 1 {
		t.Fatalf("idempotent replay must not re-invoke engine, got calls=%d", calls.Load())
	}
	if rReplay.CompactSummary == nil || rReplay.Report != nil {
		t.Fatalf("detail=compact on StartAudit must project CompactSummary and omit Report, got %+v", rReplay)
	}

	// 3. Same key with changed parameters -> IDEMPOTENCY_CONFLICT.
	if _, cerr := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "DIFFERENT objective",
		AuditType:      types.AuditGeneralArtifact,
		ArtifactText:   "# Artifact\n",
		CallerFamily:   "google",
		CostBudgetUSD:  1.50,
		IdempotencyKey: "start-key-1",
		WaitSeconds:    intPtr(10),
	}, "", nil); cerr == nil || !strings.Contains(cerr.Error(), "IDEMPOTENCY_CONFLICT") {
		t.Fatalf("expected IDEMPOTENCY_CONFLICT on fingerprint mismatch, got %v", cerr)
	}
	if calls.Load() != 1 {
		t.Fatalf("conflict must not invoke engine, got calls=%d", calls.Load())
	}

	// 4. Crash recovery around PENDING ledger entry whose session already exists on disk converges cleanly to that AuditID.
	idemp := session.NewIdempotencyStore(sessDir)
	healReq := transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "Heal crashed PENDING start",
		AuditType:      types.AuditGeneralArtifact,
		ArtifactText:   "# Heal\n",
		CallerFamily:   "google",
		IdempotencyKey: "start-heal-pending",
		WaitSeconds:    intPtr(10),
	}
	healScope := normWS + "\x00verify_start\x00start-heal-pending"
	healFP := computeStartRequestFingerprint(normWS, healReq)
	claimOut, cerr := idemp.ClaimOrReplayStart(healScope, healFP, time.Minute, func() (string, string, error) {
		return "aud_crashed_heal_01", "att_crashed_heal_01", nil
	}, store.SessionExists)
	if cerr != nil || claimOut.AuditID != "aud_crashed_heal_01" {
		t.Fatalf("ClaimOrReplayStart setup failed: out=%+v err=%v", claimOut, cerr)
	}
	// Simulate crash AFTER SaveNew succeeded before CommitStart ran:
	if serr := store.SaveNew(&persistence.Session{
		SchemaVersion: persistence.CurrentSessionSchemaVersion,
		AuditID:       "aud_crashed_heal_01",
		Status:        types.JobCompleted,
		AuditType:     types.AuditGeneralArtifact,
		WorkspacePath: normWS,
		LatestVerdict: types.VerdictPass,
		Reviewers:     map[string]*persistence.ReviewerState{},
		CreatedAt:     time.Now().UTC(),
		UpdatedAt:     time.Now().UTC(),
	}); serr != nil {
		t.Fatalf("SaveNew crash simulation: %v", serr)
	}
	rHealed, err := svc.StartAudit(context.Background(), healReq, "", nil)
	if err != nil || rHealed.AuditID != "aud_crashed_heal_01" || calls.Load() != 1 {
		t.Fatalf("expected healed PENDING start replay of aud_crashed_heal_01 with no new call, got resp=%+v err=%v calls=%d", rHealed, err, calls.Load())
	}

	// 5. Post-claim RPC ctx cancellation during slow Git prep stops ONLY the RPC waiter while durable audit completes!
	shimDir := buildBlockingGitShimDir(t)
	startedMarker := filepath.Join(t.TempDir(), "git_started")
	t.Setenv("CROSSVERIFY_GIT_SHIM_STARTED", startedMarker)
	t.Setenv("CROSSVERIFY_GIT_SHIM_SLEEP_MS", "90")
	t.Setenv("CROSSVERIFY_GIT_SHIM_EXIT128", "1")
	t.Setenv("PATH", shimDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	rpcCtx, rpcCancel := context.WithCancel(context.Background())
	defer rpcCancel()
	type outPair struct {
		resp *transport.AuditResponse
		err  error
	}
	outCh := make(chan outPair, 1)
	go func() {
		r, e := svc.StartAudit(rpcCtx, transport.StartAuditRequest{
			WorkspacePath:  ws,
			Objective:      "Post-claim RPC cancel survives slow Git",
			AuditType:      types.AuditCodeDelivery,
			DeliveryMode:   types.DeliveryPreCommit,
			CallerFamily:   "google",
			IdempotencyKey: "start-detach-git",
			WaitSeconds:    intPtr(10),
		}, "", nil)
		outCh <- outPair{resp: r, err: e}
	}()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if _, stErr := os.Stat(startedMarker); stErr == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	rpcCancel()

	waitRes := <-outCh
	if !errors.Is(waitRes.err, context.Canceled) {
		t.Fatalf("expected RPC waiter cancelled with context.Canceled, got resp=%+v err=%v", waitRes.resp, waitRes.err)
	}
	// Replay via idempotency_key using fresh background ctx waits/loads the single durable audit to PASS!
	detachedDone, derr := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath:  ws,
		Objective:      "Post-claim RPC cancel survives slow Git",
		AuditType:      types.AuditCodeDelivery,
		DeliveryMode:   types.DeliveryPreCommit,
		CallerFamily:   "google",
		IdempotencyKey: "start-detach-git",
		WaitSeconds:    intPtr(10),
	}, "", nil)
	if derr != nil || detachedDone.Status != types.JobCompleted || detachedDone.Verdict != types.VerdictPass {
		t.Fatalf("detached StartAudit must complete PASS, got resp=%+v err=%v", detachedDone, derr)
	}
	if calls.Load() != 2 {
		t.Fatalf("expected total 2 engine invocations (start-key-1 + start-detach-git), got %d", calls.Load())
	}
}

func TestPhase1VerifyReverifyIdempotencyReceiptsAndPostClaimCtxDetachment(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
	store, _ := session.NewStore(t.TempDir())

	var calls atomic.Int32
	holdRound3 := make(chan struct{})
	round3Entered := make(chan struct{}, 1)

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			n := calls.Add(1)
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			if n == 1 {
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
			if req.Round == 3 && n == 3 {
				round3Entered <- struct{}{}
				<-holdRound3
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictPass,
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Reverify receipts & detachment",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	// 1. Pre-claim cancelled ctx does NOT claim attempt or record ReverifyReceipts.
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	preRev, perr := svc.Reverify(preCtx, transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "pre-claim cancel",
		IdempotencyKey: "rev-pre-cancel",
		WaitSeconds:    intPtr(10),
	}, nil)
	if perr != nil || preRev == nil || preRev.Status != types.JobCancelled {
		t.Fatalf("expected unclaimed pre-cancel view, got resp=%+v err=%v", preRev, perr)
	}
	diskPre, _ := store.Load(r1.AuditID)
	if len(diskPre.ReverifyReceipts) != 0 || calls.Load() != 1 {
		t.Fatalf("pre-claim cancelled Reverify leaked receipt=%+v or calls=%d", diskPre.ReverifyReceipts, calls.Load())
	}

	// 2. Round 2 claimed & completed with IdempotencyKey="rev-1" -> replay & conflict checks.
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed F-001",
		IdempotencyKey: "rev-1",
		WaitSeconds:    intPtr(10),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass || r2.Round != 2 {
		t.Fatalf("Round 2 PASS expected, got resp=%+v err=%v", r2, err)
	}
	r2Replay, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed F-001",
		IdempotencyKey: "rev-1",
		WaitSeconds:    intPtr(0),
		Detail:         "compact",
	}, nil)
	if err != nil || r2Replay.Round != 2 || calls.Load() != 2 || r2Replay.CompactSummary == nil || r2Replay.Report != nil {
		t.Fatalf("Reverify replay failed: resp=%+v err=%v calls=%d", r2Replay, err, calls.Load())
	}
	if _, cerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "different rebuttal",
		IdempotencyKey: "rev-1",
		WaitSeconds:    intPtr(10),
	}, nil); cerr == nil || !strings.Contains(cerr.Error(), "IDEMPOTENCY_CONFLICT") {
		t.Fatalf("expected IDEMPOTENCY_CONFLICT on Reverify mismatch, got %v", cerr)
	}

	// 3. In-flight Reverify idempotency replay attaches cleanly without duplicate round.
	type revOut struct {
		resp *transport.AuditResponse
		err  error
	}
	inflightCh1 := make(chan revOut, 1)
	go func() {
		r, e := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        r1.AuditID,
			AuthorResponse: "inflight check",
			IdempotencyKey: "rev-inflight",
			WaitSeconds:    intPtr(10),
		}, nil)
		inflightCh1 <- revOut{resp: r, err: e}
	}()
	<-round3Entered

	// Different fingerprint while rev-inflight is active -> IDEMPOTENCY_CONFLICT!
	if _, cerr := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "different inflight check",
		IdempotencyKey: "rev-inflight",
		WaitSeconds:    intPtr(0),
	}, nil); cerr == nil || !strings.Contains(cerr.Error(), "IDEMPOTENCY_CONFLICT") {
		t.Fatalf("expected in-flight IDEMPOTENCY_CONFLICT, got %v", cerr)
	}

	// Same key while rev-inflight is active -> attaches cleanly!
	inflightCh2 := make(chan revOut, 1)
	go func() {
		r, e := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        r1.AuditID,
			AuthorResponse: "inflight check",
			IdempotencyKey: "rev-inflight",
			WaitSeconds:    intPtr(10),
		}, nil)
		inflightCh2 <- revOut{resp: r, err: e}
	}()
	time.Sleep(30 * time.Millisecond)
	close(holdRound3)
	o1 := <-inflightCh1
	o2 := <-inflightCh2
	if o1.err != nil || o2.err != nil || o1.resp.Round != 3 || o2.resp.Round != 3 || calls.Load() != 3 {
		t.Fatalf("in-flight replay mismatch: o1=%+v/%v o2=%+v/%v calls=%d", o1.resp, o1.err, o2.resp, o2.err, calls.Load())
	}

	// 4. Post-claim RPC ctx cancellation during Reverify preparation (onReverifyPrep runs AFTER Step A commits!)
	// must cancel ONLY the RPC waiter while durable Round 4 completes to PASS!
	rpcCtx, rpcCancel := context.WithCancel(context.Background())
	svc.setOnReverifyPrep(func(id string) {
		rpcCancel()
	})
	defer svc.setOnReverifyPrep(nil)

	r4Resp, r4Err := svc.Reverify(rpcCtx, transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "post-claim cancel during prep",
		IdempotencyKey: "rev-post-claim-detach",
		WaitSeconds:    intPtr(10),
	}, nil)
	if !errors.Is(r4Err, context.Canceled) {
		t.Fatalf("expected context.Canceled for RPC waiter after Step A claim commit, got resp=%+v err=%v", r4Resp, r4Err)
	}
	done4, gerr := svc.GetStatusWithDetail(context.Background(), r1.AuditID, 10, "full", nil)
	if gerr != nil || done4.Status != types.JobCompleted || done4.Round != 4 || done4.Verdict != types.VerdictPass {
		t.Fatalf("detached Reverify Round 4 must complete PASS, got resp=%+v err=%v", done4, gerr)
	}
	if calls.Load() != 4 {
		t.Fatalf("expected 4 total engine calls, got %d", calls.Load())
	}
}

func TestPhase1VerifyCancelAttemptScopedReceiptsNeverKillNewerAttempt(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
	store, _ := session.NewStore(t.TempDir())

	var phase atomic.Int32
	phase.Store(1)
	attAStarted := make(chan struct{})
	attBStarted := make(chan struct{})
	releaseAttB := make(chan struct{})

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			switch phase.Load() {
			case 1:
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			case 2:
				close(attAStarted)
				<-ctx.Done()
				return engine.RoundOutcome{}, ctx.Err()
			default:
				close(attBStarted)
				<-releaseAttB
				res := testPassResult("attempt B survived stale cancel replay")
				res.Stage1PlanChecks = []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}}
				res.Findings = []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Attempt-scoped CancelReceipts safety",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}

	// Start Attempt A and pause it inside engine.
	phase.Store(2)
	if _, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "attempt A",
		WaitSeconds:    intPtr(0),
	}, nil); err != nil {
		t.Fatalf("Reverify A: %v", err)
	}
	<-attAStarted
	sessA, _ := store.Load(r1.AuditID)
	attAID := sessA.ActiveAttempt.AttemptID

	// Cancel Attempt A with attempt-scoped IdempotencyKey="cancel-att-a".
	cancelAResp, err := svc.CancelWithRequest(transport.CancelRequest{
		AuditID:        r1.AuditID,
		AttemptID:      attAID,
		IdempotencyKey: "cancel-att-a",
	})
	if err != nil || cancelAResp.Status != types.JobCancelled {
		t.Fatalf("CancelWithRequest A failed: resp=%+v err=%v", cancelAResp, err)
	}
	diskAfterA, _ := store.Load(r1.AuditID)
	if rec, ok := diskAfterA.CancelReceipts["cancel-att-a"]; !ok || rec.AttemptID != attAID {
		t.Fatalf("expected CancelReceipts[cancel-att-a] targeting %s, got %+v", attAID, diskAfterA.CancelReceipts)
	}

	// Launch Attempt B and pause it while running.
	phase.Store(3)
	type revResult struct {
		resp *transport.AuditResponse
		err  error
	}
	attBCh := make(chan revResult, 1)
	go func() {
		r, e := svc.Reverify(context.Background(), transport.ReverifyRequest{
			AuditID:        r1.AuditID,
			AuthorResponse: "attempt B",
			WaitSeconds:    intPtr(10),
		}, nil)
		attBCh <- revResult{resp: r, err: e}
	}()
	<-attBStarted
	sessB, _ := store.Load(r1.AuditID)
	attBID := sessB.ActiveAttempt.AttemptID
	if attBID == "" || attBID == attAID {
		t.Fatalf("expected distinct active Attempt B ID, got %q vs %q", attBID, attAID)
	}

	// 1. Replay CancelWithRequest("cancel-att-a") while Attempt B is running -> MUST NOT cancel Attempt B!
	replayCancel, err := svc.CancelWithRequest(transport.CancelRequest{
		AuditID:        r1.AuditID,
		AttemptID:      attAID,
		IdempotencyKey: "cancel-att-a",
	})
	if err != nil || replayCancel.Status != types.JobRunning {
		t.Fatalf("replay of stale cancel receipt must NOT cancel Attempt B: resp=%+v err=%v", replayCancel, err)
	}

	// 2. Direct stale AttemptID cancel without idempotency_key -> ALSO MUST NOT cancel Attempt B!
	staleNoKeyCancel, err := svc.CancelWithRequest(transport.CancelRequest{
		AuditID:   r1.AuditID,
		AttemptID: attAID,
	})
	if err != nil || staleNoKeyCancel.Status != types.JobRunning {
		t.Fatalf("stale AttemptID cancel must NOT cancel Attempt B: resp=%+v err=%v", staleNoKeyCancel, err)
	}

	// 3. Reusing "cancel-att-a" key with Attempt B's ID -> IDEMPOTENCY_CONFLICT AND Attempt B stays running!
	if _, cerr := svc.CancelWithRequest(transport.CancelRequest{
		AuditID:        r1.AuditID,
		AttemptID:      attBID,
		IdempotencyKey: "cancel-att-a",
	}); cerr == nil || !strings.Contains(cerr.Error(), "IDEMPOTENCY_CONFLICT") {
		t.Fatalf("expected IDEMPOTENCY_CONFLICT reusing cancel key on Attempt B, got %v", cerr)
	}

	// Release Attempt B and confirm it completes cleanly as PASS!
	close(releaseAttB)
	attBRes := <-attBCh
	if attBRes.err != nil || attBRes.resp.Status != types.JobCompleted || attBRes.resp.Verdict != types.VerdictPass {
		t.Fatalf("Attempt B should survive stale cancel replays and PASS, got resp=%+v err=%v", attBRes.resp, attBRes.err)
	}
}

func TestPhase1RolesMultiProviderResolutionRecipientBindingAndListModels(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
	sessDir := t.TempDir()
	store, _ := session.NewStore(sessDir)

	anthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"claude-sonnet-4-5"}]}`))
	}))
	defer anthSrv.Close()

	openaiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"data":[{"id":"gpt-5.4"}]}`))
	}))
	defer openaiSrv.Close()

	cfg := config.DefaultConfig()
	cfg.Providers = map[string]config.ProviderConfig{
		"anthropic": {
			Type:      config.ProviderTypeAnthropic,
			BaseURL:   anthSrv.URL,
			APIKey:    "sk-anth",
			APIFormat: config.APIFormatAnthropicMessages,
		},
		"openai-compat": {
			Type:      config.ProviderTypeOpenAICompat,
			BaseURL:   openaiSrv.URL,
			APIKey:    "sk-openai",
			APIFormat: config.APIFormatOpenAIChat,
		},
	}
	cfg.Models = []types.ModelConfig{
		{Alias: "rev-anth", Family: "anthropic", Engine: "anthropic", Provider: "anthropic", Model: "claude-sonnet-4-5", APIFormat: "anthropic_messages"},
		{Alias: "rev-openai", Family: "openai", Engine: "openai-compat", Provider: "openai-compat", Model: "gpt-5.4", APIFormat: "openai_chat"},
	}

	var mu sync.Mutex
	sysPrompts := map[string]string{}
	priorBindings := map[string]*types.TranscriptRecipientBinding{}

	// Register ONLY "multi-provider" (NOT "magpie-api"!) to verify multi-provider resolution in RoundDispatcher.
	reg := engine.NewRegistry()
	for provName, pcfg := range cfg.Providers {
		adapter, err := engine.NewProviderAdapter(provName, pcfg)
		if err != nil {
			t.Fatalf("NewProviderAdapter(%s): %v", provName, err)
		}
		reg.RegisterProvider(adapter)
	}
	multiEng := &struct {
		mu sync.Mutex
	}{}
	_ = multiEng

	reg.Register(&phase1MultiEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			mu.Lock()
			sysPrompts[req.ReviewerAlias] = req.SystemPrompt
			if req.PriorRecipientBinding != nil {
				cp := *req.PriorRecipientBinding
				priorBindings[req.ReviewerAlias] = &cp
			}
			mu.Unlock()

			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			var res *types.RoundResult
			if req.Round == 1 && req.ReviewerAlias == "rev-openai" {
				res = &types.RoundResult{
					Verdict:            types.VerdictFail,
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
			} else {
				res = testPassResult("multi-provider verified")
				res.Stage1PlanChecks = []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}}
				if req.Round == 2 && req.ReviewerAlias == "rev-openai" {
					res.Findings = []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}}
				}
			}
			out, err := fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			if err != nil {
				return out, err
			}
			transcript := []byte(fmt.Sprintf(`[{"role":"user","content":"round-%d-%s"}]`, req.Round, req.ReviewerAlias))
			out.Transcript = transcript
			out.TranscriptSHA256 = types.SHA256Hex(transcript)
			out.Dialect = req.Target.APIFormat
			out.RecipientIdentity = types.RecipientIdentity{
				ProviderName:       req.Target.Provider,
				NormalizedEndpoint: types.NormalizeEndpointURL("https://example.invalid/v1"),
				CanonicalModelID:   req.Target.Model,
				Dialect:            req.Target.APIFormat,
			}
			return out, nil
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))

	// 1. ListModels vs ListModelsWithRequest(IncludeProviders: true).
	legacyList, err := svc.ListModels(context.Background(), "google", "")
	if err != nil {
		t.Fatalf("ListModels: %v", err)
	}
	if legacyList.Providers != nil {
		t.Fatalf("legacy ListModels must omit Providers, got %+v", legacyList.Providers)
	}
	withProv, err := svc.ListModelsWithRequest(context.Background(), transport.ModelsRequest{
		CallerFamily:     "google",
		IncludeProviders: true,
	}, "")
	if err != nil {
		t.Fatalf("ListModelsWithRequest: %v", err)
	}
	if len(withProv.Providers) != 2 {
		t.Fatalf("expected 2 provider statuses, got %+v", withProv.Providers)
	}
	for _, m := range withProv.Models {
		if m.Provider == "" || !m.PresentInMagpie {
			t.Fatalf("expected ModelStatusInfo.Provider and discovery populated, got %+v", m)
		}
	}

	// 2. Role selection & per-reviewer role prompt injection + TranscriptRecipientBinding persistence.
	explicitRoles := []string{string(roles.RoleSecurity), string(roles.RoleReliability)}
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Verify roles, multi-provider, and transcript binding",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		ReviewerCount: 2,
		Roles:         explicitRoles,
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}
	if !slices.Equal(r1.Roles, explicitRoles) {
		t.Fatalf("resp.Roles = %v, want %v", r1.Roles, explicitRoles)
	}
	mu.Lock()
	anthPrompt := sysPrompts["rev-anth"]
	openaiPrompt := sysPrompts["rev-openai"]
	mu.Unlock()
	if !strings.Contains(anthPrompt, string(roles.RoleSecurity)) {
		t.Fatalf("rev-anth SystemPrompt missing assigned role %s:\n%s", roles.RoleSecurity, anthPrompt)
	}
	if !strings.Contains(openaiPrompt, string(roles.RoleReliability)) {
		t.Fatalf("rev-openai SystemPrompt missing assigned role %s:\n%s", roles.RoleReliability, openaiPrompt)
	}

	collabStore := session.NewCollabStore(sessDir)
	cs, err := collabStore.Load(r1.AuditID)
	if err != nil {
		t.Fatalf("collabStore.Load: %v", err)
	}
	if cs.RecipientBindings["rev-openai"].TranscriptGeneration != 1 || cs.RecipientBindings["rev-openai"].Identity.ProviderName != "openai-compat" {
		t.Fatalf("expected persisted RecipientBinding for rev-openai generation 1, got %+v", cs.RecipientBindings)
	}

	// 3. Round 2 Reverify receives PriorRecipientBinding from CollabStore!
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed F-001",
		WaitSeconds:    intPtr(10),
	}, nil)
	if err != nil || r2.Verdict != types.VerdictPass {
		t.Fatalf("Round 2 PASS expected, got resp=%+v err=%v", r2, err)
	}
	mu.Lock()
	pbOpenAI := priorBindings["rev-openai"]
	mu.Unlock()
	if pbOpenAI == nil || pbOpenAI.TranscriptGeneration != 1 || pbOpenAI.TranscriptSHA256 == "" || pbOpenAI.Identity.ProviderName != "openai-compat" {
		t.Fatalf("expected PriorRecipientBinding passed to Round 2 rev-openai, got %+v", pbOpenAI)
	}
}

type phase1MultiEngine struct {
	handler func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error)
}

func (p *phase1MultiEngine) Kind() string { return "multi-provider" }
func (p *phase1MultiEngine) Health(ctx context.Context) engine.EngineHealth {
	return engine.EngineHealth{Reachable: true}
}
func (p *phase1MultiEngine) RunRound(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
	return p.handler(ctx, req, onProgress)
}

func TestPhase1ValidatorRetriesParseAndRule1(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{"app.go": "package app\nfunc Run() {}\n"})
	store, _ := session.NewStore(t.TempDir())

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			if req.Round == 1 {
				// Turn 1 emits invalid JSON -> Validator triggers 1 parse retry!
				vr1 := req.Validator(engine.TurnValidationInput{
					AuditID:          req.AuditID,
					AttemptID:        req.AttemptID,
					Round:            req.Round,
					ReviewerAlias:    req.ReviewerAlias,
					CandidateIndex:   0,
					Turn:             1,
					MaxTurns:         req.MaxTurns,
					RawAssistantText: "not valid json {{{",
				})
				if vr1.Accepted || vr1.FatalErr != nil || !strings.Contains(vr1.RetryPrompt, "valid RoundResult JSON") {
					return engine.RoundOutcome{}, fmt.Errorf("expected parse retry on turn 1, got %+v", vr1)
				}
				// Turn 2 emits FAIL with F-001 OPEN -> accepted!
				res1 := &types.RoundResult{
					Verdict:            types.VerdictFail,
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings:           []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
				}
				raw1, _ := json.Marshal(res1)
				vr2 := req.Validator(engine.TurnValidationInput{
					AuditID:          req.AuditID,
					AttemptID:        req.AttemptID,
					Round:            req.Round,
					ReviewerAlias:    req.ReviewerAlias,
					CandidateIndex:   0,
					Turn:             2,
					MaxTurns:         req.MaxTurns,
					RawAssistantText: string(raw1),
					Evidence:         ev,
					ExecutedCmds:     testPassCmds(),
				})
				if !vr2.Accepted || vr2.FatalErr != nil {
					return engine.RoundOutcome{}, fmt.Errorf("expected turn 2 accepted, got %+v", vr2)
				}
				return engine.RoundOutcome{
					WinningCandidateIndex: 0,
					FinalTurn:             2,
					RawAssistantText:      string(raw1),
					UsedModel:             req.Target,
					TurnsUsed:             2,
					InspectedEvidence:     ev,
					CitedWorkspacePaths:   vr2.CitedWorkspacePaths,
					ExecutedCmds:          testPassCmds(),
				}, nil
			}

			// Round 2: Turn 1 tries premature closure F-001 FIXED without inspecting app.go -> Rule 1 retry!
			res2 := testPassResult("fixed F-001")
			res2.Stage1PlanChecks = []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}}
			res2.Findings = []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:1"}}
			raw2, _ := json.Marshal(res2)

			vr1 := req.Validator(engine.TurnValidationInput{
				AuditID:          req.AuditID,
				AttemptID:        req.AttemptID,
				Round:            req.Round,
				ReviewerAlias:    req.ReviewerAlias,
				CandidateIndex:   0,
				Turn:             1,
				MaxTurns:         req.MaxTurns,
				RawAssistantText: string(raw2),
				Evidence:         nil,
				ExecutedCmds:     testPassCmds(),
			})
			if vr1.Accepted || vr1.FatalErr != nil || !vr1.AllowRule1ReadTools {
				return engine.RoundOutcome{}, fmt.Errorf("expected Rule 1 retry with AllowRule1ReadTools=true, got %+v", vr1)
			}

			// Turn 2 inspects app.go -> Validator accepts Turn 2!
			vr2 := req.Validator(engine.TurnValidationInput{
				AuditID:          req.AuditID,
				AttemptID:        req.AttemptID,
				Round:            req.Round,
				ReviewerAlias:    req.ReviewerAlias,
				CandidateIndex:   0,
				Turn:             2,
				MaxTurns:         req.MaxTurns,
				RawAssistantText: string(raw2),
				Evidence:         ev,
				ExecutedCmds:     testPassCmds(),
			})
			if !vr2.Accepted || vr2.FatalErr != nil {
				return engine.RoundOutcome{}, fmt.Errorf("expected Round 2 Turn 2 accepted after reading app.go, got %+v", vr2)
			}
			return engine.RoundOutcome{
				WinningCandidateIndex: 0,
				FinalTurn:             2,
				RawAssistantText:      string(raw2),
				UsedModel:             req.Target,
				TurnsUsed:             2,
				InspectedEvidence:     ev,
				CitedWorkspacePaths:   vr2.CitedWorkspacePaths,
				ExecutedCmds:          testPassCmds(),
			}, nil
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	r1, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Verify parse retry + Rule 1 retry in Validator",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || r1.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 FAIL expected, got resp=%+v err=%v", r1, err)
	}
	r2, err := svc.Reverify(context.Background(), transport.ReverifyRequest{
		AuditID:        r1.AuditID,
		AuthorResponse: "fixed",
		WaitSeconds:    intPtr(10),
	}, nil)
	if err != nil || r2.Status != types.JobCompleted || r2.Verdict != types.VerdictPass {
		t.Fatalf("Round 2 PASS expected after Rule 1 retry, got resp=%+v err=%v", r2, err)
	}
}
