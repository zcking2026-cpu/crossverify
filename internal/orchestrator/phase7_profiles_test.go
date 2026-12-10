package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"crossverify/internal/engine"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase7EndToEndReviewAndFindingsValidationProfiles(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Handle() int {\n\treturn magicTimeout42\n}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	cfg := phase2TwoReviewerConfig()
	for i := range cfg.Models {
		cfg.Models[i].Pricing = &types.ModelPricing{
			InputPer1M:  2.0,
			OutputPer1M: 8.0,
		}
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 4)}
			var findings []types.Finding
			var findingChecks map[string]types.FindingValidationCheck
			var durMs int64
			if req.ReviewerAlias == "rA" {
				durMs = 420
				findings = []types.Finding{
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2-4",
						Summary:  "Real issue in Handle returning magicTimeout42",
						Evidence: "app.go:3 returns hardcoded magicTimeout42",
						Status:   types.StatusOpen,
					},
					{
						ID:       "F-002",
						Stage:    2,
						Severity: types.SeverityMedium,
						Location: "nonexistent.go:10",
						Summary:  "Hallucinated file citation",
						Evidence: "nonexistent.go:10",
						Status:   types.StatusOpen,
					},
				}
				findingChecks = map[string]types.FindingValidationCheck{
					"F-001": {ExpectedSubstring: "return magicTimeout42"},
				}
			} else {
				durMs = 280
				findings = []types.Finding{
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Location: "app.go:2-4",
						Summary:  "Confirmed Handle returns hardcoded magicTimeout42",
						Evidence: "app.go:3 return magicTimeout42",
						Status:   types.StatusOpen,
					},
				}
				findingChecks = map[string]types.FindingValidationCheck{
					"F-001": {ExpectedSubstring: "return magicTimeout42"},
				}
			}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "issues found",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings:           findings,
				FindingChecks:      findingChecks,
			}
			out, verr := fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			if verr != nil {
				return engine.RoundOutcome{}, verr
			}
			out.DurationMs = durMs
			out.Attempts = []types.AttemptTelemetry{{
				ModelAlias: req.ReviewerAlias,
				Model:      req.Target.Model,
				Succeeded:  true,
				DurationMs: durMs,
				Usage: types.TokenUsage{
					PromptTokens:     5000,
					CompletionTokens: 1000,
					TotalTokens:      6000,
					Calls:            1,
					ReportedCalls:    1,
					UsageComplete:    true,
				},
			}}
			return out, nil
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	st, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Phase 7 profile tracking test",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if st.Status != types.JobCompleted {
		t.Fatalf("StartAudit status = %s, want completed", st.Status)
	}

	// Profiles file must exist after a round with findings, with review/finding/duration/cost recorded.
	preValLedger, err := svc.profileStore.Load()
	if err != nil {
		t.Fatalf("profileStore.Load() after review: %v", err)
	}
	if preValLedger.ProfileSchemaVersion != 1 || len(preValLedger.Profiles) != 2 {
		t.Fatalf("unexpected pre-validation ledger: %+v", preValLedger)
	}
	if pA := preValLedger.Profiles["rA"]; pA.TotalReviews != 1 || pA.TotalFindings != 2 || pA.AvgDurationMs != 420 || pA.TotalCostUSD <= 0 {
		t.Fatalf("unexpected pre-validation rA profile: %+v", pA)
	}
	if pB := preValLedger.Profiles["rB"]; pB.TotalReviews != 1 || pB.TotalFindings != 1 || pB.AvgDurationMs != 280 || pB.TotalCostUSD <= 0 {
		t.Fatalf("unexpected pre-validation rB profile: %+v", pB)
	}

	// F-004: Without reviewer-ingested VerificationCheck, neither span-only nor ad-hoc caller
	// FindingChecks may increment ConfirmedFindings in profiles.
	adHocDir := t.TempDir()
	adHocStore, err := session.NewStore(adHocDir)
	if err != nil {
		t.Fatalf("NewStore(adHocDir): %v", err)
	}
	adHocReg := engine.NewRegistry()
	adHocReg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 2)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "issues without finding_checks",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "app.go:1-2"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Location: "app.go:2", Summary: "Issue", Status: types.StatusOpen},
					{ID: "F-002", Stage: 2, Severity: types.SeverityMedium, Location: "nonexistent.go:10", Summary: "Bogus", Status: types.StatusOpen},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})
	adHocSvc := New(cfg, adHocStore, adHocReg, prompts.NewBuilder(""))
	adHocSt, err := adHocSvc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-004 span-only and ad-hoc profile guard",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		Models:        []string{"rA"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("adHocSvc.StartAudit: %v", err)
	}
	if _, err := adHocSvc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: adHocSt.AuditID,
	}); err != nil {
		t.Fatalf("adHocSvc span-only validate: %v", err)
	}
	if _, err := adHocSvc.Findings(ctx, transport.FindingsRequest{
		Action:        "validate",
		AuditID:       adHocSt.AuditID,
		FindingChecks: []types.FindingValidationCheck{{FindingID: "fnd:r1:rA:F-001#1", ExpectedSubstring: "return magicTimeout42"}},
	}); err != nil {
		t.Fatalf("adHocSvc ad-hoc validate: %v", err)
	}
	adHocProfs, err := adHocSvc.ListModelsWithRequest(ctx, transport.ModelsRequest{CallerFamily: "google", IncludeProfiles: true}, "")
	if err != nil {
		t.Fatalf("adHocSvc ListModelsWithRequest: %v", err)
	}
	if len(adHocProfs.Profiles) != 1 || adHocProfs.Profiles[0].ConfirmedFindings != 0 || adHocProfs.Profiles[0].FalsePositives != 1 {
		t.Fatalf("F-004: span-only and ad-hoc caller FindingChecks must not increment ConfirmedFindings, got %+v", adHocProfs.Profiles)
	}

	// Validate all findings backed by immutable reviewer-ingested VerificationChecks -> CONFIRMED updates profiles.
	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: st.AuditID,
	})
	if err != nil {
		t.Fatalf("Findings(validate): %v", err)
	}
	if len(valResp.Findings) != 3 {
		t.Fatalf("validated findings count = %d, want 3", len(valResp.Findings))
	}

	// Re-validating unchanged findings must NOT double-count confirmed/false-positive deltas.
	if _, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "validate",
		AuditID: st.AuditID,
	}); err != nil {
		t.Fatalf("second Findings(validate): %v", err)
	}

	// ListModelsWithRequest(IncludeProfiles: true) returns populated sorted profiles with WilsonLowerBound & ConfirmedRate.
	withProfiles, err := svc.ListModelsWithRequest(ctx, transport.ModelsRequest{
		CallerFamily:    "google",
		IncludeProfiles: true,
	}, "")
	if err != nil {
		t.Fatalf("ListModelsWithRequest(IncludeProfiles: true): %v", err)
	}
	if len(withProfiles.Profiles) != 2 {
		t.Fatalf("len(withProfiles.Profiles) = %d, want 2", len(withProfiles.Profiles))
	}
	profA := withProfiles.Profiles[0]
	profB := withProfiles.Profiles[1]
	if profA.ModelAlias != "rA" || profB.ModelAlias != "rB" {
		t.Fatalf("profiles not sorted by alias: %+v", withProfiles.Profiles)
	}

	wantWilsonA := types.WilsonScoreLowerBound(1, 2, 1.96)
	if profA.ConfirmedFindings != 1 || profA.FalsePositives != 1 ||
		math.Abs(profA.ConfirmedRate-0.5) > 1e-12 ||
		math.Abs(profA.FalsePositiveRate-0.5) > 1e-12 ||
		math.Abs(profA.WilsonLowerBound-wantWilsonA) > 1e-12 ||
		!profA.ColdStartExploration {
		t.Fatalf("unexpected rA profile after validation: %+v", profA)
	}

	wantWilsonB := types.WilsonScoreLowerBound(1, 1, 1.96)
	if profB.ConfirmedFindings != 1 || profB.FalsePositives != 0 ||
		math.Abs(profB.ConfirmedRate-1.0) > 1e-12 ||
		math.Abs(profB.FalsePositiveRate-0.0) > 1e-12 ||
		math.Abs(profB.WilsonLowerBound-wantWilsonB) > 1e-12 ||
		!profB.ColdStartExploration {
		t.Fatalf("unexpected rB profile after validation: %+v", profB)
	}

	rawWith, err := json.Marshal(withProfiles)
	if err != nil {
		t.Fatalf("marshal withProfiles: %v", err)
	}
	var withMap map[string]any
	if err := json.Unmarshal(rawWith, &withMap); err != nil {
		t.Fatalf("unmarshal withProfiles: %v", err)
	}
	if _, ok := withMap["profiles"]; !ok {
		t.Fatalf("expected 'profiles' key in ModelsResponse JSON when IncludeProfiles=true, got %s", string(rawWith))
	}

	// ListModelsWithRequest(IncludeProfiles: false) omits 'profiles' completely.
	withoutProfiles, err := svc.ListModelsWithRequest(ctx, transport.ModelsRequest{
		CallerFamily:    "google",
		IncludeProfiles: false,
	}, "")
	if err != nil {
		t.Fatalf("ListModelsWithRequest(IncludeProfiles: false): %v", err)
	}
	if withoutProfiles.Profiles != nil {
		t.Fatalf("expected nil Profiles when IncludeProfiles=false, got %+v", withoutProfiles.Profiles)
	}
	rawWithout, err := json.Marshal(withoutProfiles)
	if err != nil {
		t.Fatalf("marshal withoutProfiles: %v", err)
	}
	var withoutMap map[string]any
	if err := json.Unmarshal(rawWithout, &withoutMap); err != nil {
		t.Fatalf("unmarshal withoutProfiles: %v", err)
	}
	if _, exists := withoutMap["profiles"]; exists {
		t.Fatalf("legacy ModelsResponse JSON must omit 'profiles' when IncludeProfiles=false, got %s", string(rawWithout))
	}

	if svc.profileStore.ActiveLockCount() != 0 || svc.locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("leaked locks: profile=%d svc=%d store=%d", svc.profileStore.ActiveLockCount(), svc.locks.Len(), store.ActiveLockCount())
	}
}

func TestPhase7ZeroFindingHotPathSkipsProfileWriteUnlessRealProvider(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()

	// 1. Fake-engine zero-finding audit without RecipientIdentity must NOT write profiles/reviewers.json.
	regFake := engine.NewRegistry()
	regFake.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			return fakeValidatedOutcome(req, testPassResult("clean pass"), nil, nil, nil, nil)
		},
	})
	svcFake := New(testConfig(), store, regFake, prompts.NewBuilder(""))
	respFake, err := svcFake.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Zero-finding fake engine hot path",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactText:  "# Clean\nAll good.\n",
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || respFake.Status != types.JobCompleted || respFake.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit fake zero-finding: resp=%+v err=%v", respFake, err)
	}
	if _, statErr := os.Stat(filepath.Join(sessionsDir, "profiles")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("zero-finding fake-engine audit must not create profiles dir/file, stat err=%v", statErr)
	}
	// ListModelsWithRequest(IncludeProfiles: true) when absent must stay zero-orphan too.
	emptyResp, err := svcFake.ListModelsWithRequest(context.Background(), transport.ModelsRequest{
		CallerFamily:    "google",
		IncludeProfiles: true,
	}, "")
	if err != nil {
		t.Fatalf("ListModelsWithRequest(IncludeProfiles: true) absent: %v", err)
	}
	if len(emptyResp.Profiles) != 0 {
		t.Fatalf("expected 0 profiles when absent, got %+v", emptyResp.Profiles)
	}
	if _, statErr := os.Stat(filepath.Join(sessionsDir, "profiles")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("ListModelsWithRequest absent must not create profiles dir, stat err=%v", statErr)
	}

	// 2. Real provider run (RecipientIdentity.IsComplete() == true) with zero findings DOES record profile & cost.
	regReal := engine.NewRegistry()
	regReal.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.CostLedger != nil {
				resID, rerr := req.CostLedger.Reserve(req.AuditID, req.AttemptID, req.ReviewerAlias, "anthropic", "claude-opus-4-6", "round", engine.BillableUpperBound{MaxCostUSD: 0.50})
				if rerr != nil {
					return engine.RoundOutcome{}, rerr
				}
				if serr := req.CostLedger.Settle(resID, types.TokenUsage{
					PromptTokens:     10000,
					CompletionTokens: 2000,
					TotalTokens:      12000,
					Calls:            1,
					ReportedCalls:    1,
					UsageComplete:    true,
				}, types.ModelPricing{InputPer1M: 15.0, OutputPer1M: 75.0}); serr != nil {
					return engine.RoundOutcome{}, serr
				}
			}
			out, verr := fakeValidatedOutcome(req, testPassResult("real provider clean pass"), nil, nil, nil, nil)
			if verr != nil {
				return engine.RoundOutcome{}, verr
			}
			out.DurationMs = 640
			out.RecipientIdentity = types.RecipientIdentity{
				ProviderName:       "anthropic-direct",
				NormalizedEndpoint: "https://api.anthropic.com:443/v1",
				CanonicalModelID:   "claude-opus-4-6-20260101",
				Dialect:            "anthropic-messages",
			}
			return out, nil
		},
	})
	svcReal := New(testConfig(), store, regReal, prompts.NewBuilder(""))
	respReal, err := svcReal.StartAudit(context.Background(), transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Real provider zero-finding profile capture",
		AuditType:     types.AuditGeneralArtifact,
		ArtifactText:  "# Clean\nAll good.\n",
		CallerFamily:  "google",
		CostBudgetUSD: 2.0,
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || respReal.Status != types.JobCompleted || respReal.Verdict != types.VerdictPass {
		t.Fatalf("StartAudit real provider zero-finding: resp=%+v err=%v", respReal, err)
	}

	listed, err := svcReal.ListModelsWithRequest(context.Background(), transport.ModelsRequest{
		CallerFamily:    "google",
		IncludeProfiles: true,
	}, "")
	if err != nil {
		t.Fatalf("ListModelsWithRequest after real provider: %v", err)
	}
	if len(listed.Profiles) != 1 {
		t.Fatalf("expected 1 real-provider profile, got %+v", listed.Profiles)
	}
	p := listed.Profiles[0]
	// Cost = 10000*15/1e6 + 2000*75/1e6 = 0.15 + 0.15 = 0.30 USD.
	if p.ModelAlias != "claude-opus" || p.Provider != "anthropic-direct" || p.CanonicalModelID != "claude-opus-4-6-20260101" {
		t.Fatalf("unexpected real-provider identity: %+v", p)
	}
	if p.TotalReviews != 1 || p.TotalFindings != 0 || p.AvgDurationMs != 640 || math.Abs(p.TotalCostUSD-0.30) > 1e-9 {
		t.Fatalf("unexpected real-provider metrics: %+v", p)
	}
}

func TestPhase7ConcurrentReviewsAndValidationProfilesRace(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	if err := os.WriteFile(filepath.Join(ws, "main.go"), []byte("package main\nfunc main() {\n\tdisableAuthChecks()\n}\n"), 0o600); err != nil {
		t.Fatalf("write main.go: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "main.go", 1, 4)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "issue",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "main.go:1-4"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Location: "main.go:2-4", Summary: "confirmed disableAuthChecks call", Evidence: "main.go:3 invokes disableAuthChecks()", Status: types.StatusOpen},
					{ID: "F-002", Stage: 2, Severity: types.SeverityLow, Location: "ghost.go:5", Summary: "false positive", Status: types.StatusOpen},
				},
				FindingChecks: map[string]types.FindingValidationCheck{
					"F-001": {ExpectedSubstring: "disableAuthChecks()"},
				},
			}
			out, verr := fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			if verr != nil {
				return engine.RoundOutcome{}, verr
			}
			out.DurationMs = 150
			return out, nil
		},
	})

	svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
	const nAudits = 8
	var wg sync.WaitGroup
	errCh := make(chan error, nAudits)
	for i := 0; i < nAudits; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			st, serr := svc.StartAudit(context.Background(), transport.StartAuditRequest{
				WorkspacePath: ws,
				Objective:     fmt.Sprintf("concurrent profile audit %d", idx),
				AuditType:     types.AuditCodeDelivery,
				DeliveryMode:  types.DeliveryPreCommit,
				CallerFamily:  "google",
				WaitSeconds:   intPtr(15),
			}, "", nil)
			if serr != nil {
				errCh <- fmt.Errorf("audit %d StartAudit: %w", idx, serr)
				return
			}
			if st.Status != types.JobCompleted {
				errCh <- fmt.Errorf("audit %d StartAudit status=%s verdict=%s err=%q", idx, st.Status, st.Verdict, st.Error)
				return
			}
			if _, verr := svc.Findings(context.Background(), transport.FindingsRequest{
				Action:  "validate",
				AuditID: st.AuditID,
			}); verr != nil {
				errCh <- fmt.Errorf("audit %d Findings(validate) [auditID=%s status=%s verdict=%s report=%+v]: %w", idx, st.AuditID, st.Status, st.Verdict, st.Report, verr)
				return
			}
			if _, merr := svc.ListModelsWithRequest(context.Background(), transport.ModelsRequest{
				CallerFamily:    "google",
				IncludeProfiles: true,
			}, ""); merr != nil {
				errCh <- fmt.Errorf("audit %d ListModelsWithRequest: %w", idx, merr)
				return
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for e := range errCh {
		t.Fatal(e)
	}

	finalResp, err := svc.ListModelsWithRequest(context.Background(), transport.ModelsRequest{
		CallerFamily:    "google",
		IncludeProfiles: true,
	}, "")
	if err != nil {
		t.Fatalf("final ListModelsWithRequest: %v", err)
	}
	if len(finalResp.Profiles) != 1 {
		t.Fatalf("expected 1 reviewer profile, got %+v", finalResp.Profiles)
	}
	p := finalResp.Profiles[0]
	if p.ModelAlias != "claude-opus" || p.TotalReviews != nAudits || p.TotalFindings != nAudits*2 ||
		p.ConfirmedFindings != nAudits || p.FalsePositives != nAudits || p.AvgDurationMs != 150 ||
		p.ColdStartExploration {
		t.Fatalf("unexpected aggregated concurrent profile: %+v", p)
	}
	wantWilson := types.WilsonScoreLowerBound(nAudits, nAudits*2, 1.96)
	if math.Abs(p.WilsonLowerBound-wantWilson) > 1e-12 || math.Abs(p.ConfirmedRate-0.5) > 1e-12 {
		t.Fatalf("unexpected Wilson/ConfirmedRate: %+v (want wilson=%.6f)", p, wantWilson)
	}
	if svc.profileStore.ActiveLockCount() != 0 || svc.locks.Len() != 0 || store.ActiveLockCount() != 0 {
		t.Fatalf("leaked locks after concurrent test: profile=%d svc=%d store=%d",
			svc.profileStore.ActiveLockCount(), svc.locks.Len(), store.ActiveLockCount())
	}
}

func TestPhase7F007ValidationCycleDoesNotDoubleCountProfiles(t *testing.T) {
	t.Parallel()
	sessionsDir := t.TempDir()
	store, err := session.NewStore(sessionsDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	ws := t.TempDir()
	appPath := filepath.Join(ws, "app.go")
	origSrc := []byte("package app\nfunc Handle() int {\n\treturn magicTimeout42\n}\n")
	editedSrc := []byte("package app\nfunc Handle() int {\n\treturn safeTimeout0\n}\n")
	if err := os.WriteFile(appPath, origSrc, 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			ev := []types.FileEvidence{testFileEvidence(t, ws, "app.go", 1, 4)}
			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "issue found",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "app.go:1-4"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Location: "app.go:2-4",
					Summary:  "Handle returns hardcoded magicTimeout42",
					Evidence: "app.go:3 returns magicTimeout42",
					Status:   types.StatusOpen,
				}},
				FindingChecks: map[string]types.FindingValidationCheck{
					"F-001": {ExpectedSubstring: "return magicTimeout42"},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(phase2TwoReviewerConfig(), store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	st, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-007 validation cycle profile counter test",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		CallerFamily:  "google",
		Models:        []string{"rA"},
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil || st.Status != types.JobCompleted {
		t.Fatalf("StartAudit: resp=%+v err=%v", st, err)
	}

	assertConfirmed := func(step string, wantState types.ValidationState, wantConfirmed int) {
		t.Helper()
		valResp, verr := svc.Findings(ctx, transport.FindingsRequest{
			Action:  "validate",
			AuditID: st.AuditID,
		})
		if verr != nil {
			t.Fatalf("%s Findings(validate): %v", step, verr)
		}
		if len(valResp.Findings) != 1 || valResp.Findings[0].ValidationState != wantState {
			t.Fatalf("%s: expected 1 finding with state %s, got %+v", step, wantState, valResp.Findings)
		}
		profs, perr := svc.ListModelsWithRequest(ctx, transport.ModelsRequest{
			CallerFamily:    "google",
			IncludeProfiles: true,
		}, "")
		if perr != nil {
			t.Fatalf("%s ListModelsWithRequest: %v", step, perr)
		}
		if len(profs.Profiles) != 1 {
			t.Fatalf("%s: expected 1 profile, got %+v", step, profs.Profiles)
		}
		p := profs.Profiles[0]
		if p.ConfirmedFindings != wantConfirmed || p.FalsePositives != 0 {
			t.Fatalf("%s: expected ConfirmedFindings=%d FalsePositives=0, got %+v", step, wantConfirmed, p)
		}
	}

	// Cycle 1: PENDING -> CONFIRMED (ConfirmedFindings: 0 -> 1).
	assertConfirmed("step1_confirmed", types.ValidationConfirmed, 1)

	// Cycle 2: Edit workspace so VerificationCheck fails while file span stays valid -> PARTIALLY_CONFIRMED (ConfirmedFindings: 1 -> 0).
	if err := os.WriteFile(appPath, editedSrc, 0o600); err != nil {
		t.Fatalf("edit app.go: %v", err)
	}
	assertConfirmed("step2_partially_confirmed", types.ValidationPartiallyConfirmed, 0)

	// Cycle 3: Restore workspace so VerificationCheck passes again -> CONFIRMED (ConfirmedFindings: 0 -> 1, NEVER 2!).
	if err := os.WriteFile(appPath, origSrc, 0o600); err != nil {
		t.Fatalf("restore app.go: %v", err)
	}
	assertConfirmed("step3_reconfirmed", types.ValidationConfirmed, 1)
}
