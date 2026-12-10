package orchestrator

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"crossverify/internal/collab"
	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/intel"
	"crossverify/internal/persistence"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestPhase3MultiModelAdvisoryLinksEpistemicNonInheritanceAndReplay(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	authSrc := strings.Join([]string{
		"package auth",
		"",
		"func HandleLogin(csrfHeader string, token string) error {",
		"	if csrfHeader == \"\" {",
		"		return nil",
		"	}",
		"	_ = token",
		"	return nil",
		"}",
		"",
		"// PostAuth handles authenticated request step.",
		"func PostAuth(hdr string) error {",
		"	rawCSRF := hdr",
		"	_ = rawCSRF",
		"	return nil",
		"}",
		"",
		"// Padding lines for distinct finding ranges.",
		"func helperOne() {}",
		"func helperTwo() {}",
		"func helperThree() {}",
		"func helperFour() {}",
		"func helperFive() {}",
		"func helperSix() {}",
		"func helperSeven() {}",
		"func helperEight() {}",
		"func helperNine() {}",
		"",
		"func VerifySignature(sig string) bool {",
		"	// token signature check",
		"	return sig != \"\"",
		"}",
	}, "\n") + "\n"
	initTestGitWorkspace(t, ws, map[string]string{
		"auth.go": authSrc,
		"requirements.md": "# Requirements\n" +
			"1. Verify CSRF header on POST.\n" +
			"2. Optional: dark mode user preference.\n",
	})

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	collabStore := session.NewCollabStore(sessDir)

	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			if req.ReviewerAlias == "baseline" {
				payload := `{
  "summary": "Pre-rationale baseline",
  "items": [
    {"id": "REQ-001", "title": "Verify CSRF", "description": "Check CSRF on POST", "class": "EXPLICIT", "acceptance_criteria": ["PostAuth"]},
    {"id": "REQ-OPT", "title": "Dark mode", "description": "Optional UI theme preference", "class": "OPTIONAL", "acceptance_criteria": ["DarkModePreference"]}
  ]
}`
				if req.Validator != nil {
					vr := req.Validator(engine.TurnValidationInput{
						Round:            req.Round,
						Turn:             1,
						MaxTurns:         req.MaxTurns,
						RawAssistantText: payload,
					})
					if !vr.Accepted || vr.FatalErr != nil {
						return engine.RoundOutcome{}, fmt.Errorf("baseline validator rejected: accepted=%v fatal=%v", vr.Accepted, vr.FatalErr)
					}
				}
				return engine.RoundOutcome{
					FinalTurn:        1,
					RawAssistantText: payload,
					UsedModel:        req.Target,
					TurnsUsed:        1,
				}, nil
			}

			ev := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 32)}
			if req.ReviewerAlias == "rA" {
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "rA detected missing CSRF verification and broken signature check",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Verify CSRF", Status: "PARTIAL", Evidence: "auth.go:12-16"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{
							ID:                     "F-001",
							Stage:                  2,
							Severity:               types.SeverityHigh,
							Status:                 types.StatusOpen,
							Location:               "auth.go:12-16",
							Summary:                "PostAuth handles POST without calling verifyCSRF(",
							Evidence:               "auth.go:12-16 sets rawCSRF without verifyCSRF(",
							CounterexampleOrImpact: "Unverified CSRF header bypasses check",
						},
						{
							ID:                     "F-002",
							Stage:                  2,
							Severity:               types.SeverityHigh,
							Status:                 types.StatusOpen,
							Location:               "auth.go:29-32",
							Summary:                "Must-fix: token signature validation is broken and vulnerable to bypass",
							Evidence:               "auth.go:29-32 only checks non-empty sig",
							CounterexampleOrImpact: "Forged token signature bypasses verification",
						},
					},
					FindingChecks: map[string]types.FindingValidationCheck{
						"F-001": {
							ExpectedSubstring:  "rawCSRF := hdr",
							ForbiddenSubstring: "verifyCSRF(",
						},
					},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			}

			res := &types.RoundResult{
				Verdict:            types.VerdictFail,
				Summary:            "rB corroborated CSRF bug and disputed signature bypass",
				DerivedInvariants:  testPassInvariants(),
				Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Verify CSRF", Status: "PARTIAL", Evidence: "auth.go:12-16"}},
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
				Findings: []types.Finding{
					{
						ID:                     "F-001",
						Stage:                  2,
						Severity:               types.SeverityMedium,
						Status:                 types.StatusOpen,
						Location:               "auth.go:12-16",
						Summary:                "PostAuth handles POST without calling verifyCSRF(",
						Evidence:               "auth.go:12-16 sets rawCSRF without verifyCSRF(",
						CounterexampleOrImpact: "Unverified CSRF header bypasses check",
					},
					{
						ID:                     "F-002",
						Stage:                  2,
						Severity:               types.SeverityLow,
						Status:                 types.StatusWithdrawn,
						Location:               "auth.go:29-32",
						Summary:                "False positive: token signature validation is valid and safe",
						Evidence:               "auth.go:29-32 is non-critical in internal test stub",
						CounterexampleOrImpact: "No bypass in stub",
					},
				},
			}
			return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	// Create standalone baseline with OPTIONAL item so we also cover EpistemicSpeculative non-promotion.
	bslResp, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    ws,
		RequirementsPath: "requirements.md",
		Models:           []string{"rA"},
	}, "", nil)
	if err != nil {
		t.Fatalf("Baseline(create): %v", err)
	}

	stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Verify multi-model advisory links and epistemic tiers",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		BaselineID:    bslResp.BaselineID,
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}
	if stResp.Verdict != types.VerdictFail {
		t.Fatalf("expected FAIL verdict, got %s", stResp.Verdict)
	}

	// Populate OPTIONAL baseline finding (EpistemicSpeculative).
	if _, err := svc.Baseline(ctx, transport.BaselineRequest{
		Action:  "compare",
		AuditID: stResp.AuditID,
	}, "", nil); err != nil {
		t.Fatalf("Baseline(compare): %v", err)
	}

	listResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: stResp.AuditID,
	})
	if err != nil {
		t.Fatalf("Findings(list): %v", err)
	}
	byID := map[string]types.FindingEnrichment{}
	for _, f := range listResp.Findings {
		byID[f.FindingID] = f
	}

	idA := "fnd:r1:rA:F-001#1"
	idB := "fnd:r1:rB:F-001#1"
	idConfA := "fnd:r1:rA:F-002#1"
	idConfB := "fnd:r1:rB:F-002#1"
	idSpec := "fnd:baseline:" + bslResp.BaselineID + ":REQ-OPT#1"

	for _, id := range []string{idA, idB, idConfA, idConfB, idSpec} {
		if _, ok := byID[id]; !ok {
			t.Fatalf("missing finding enrichment %q in %+v", id, byID)
		}
	}

	// Verify duplicate cluster advisory links and conflict links populated automatically.
	if byID[idA].ClusterID == "" || byID[idA].RelationKind != types.RelationDuplicate || !slices.Equal(byID[idA].RelatedFindingIDs, []string{idB}) {
		t.Fatalf("unexpected duplicate cluster links on A: %+v", byID[idA])
	}
	if byID[idB].ClusterID != byID[idA].ClusterID || byID[idB].RelationKind != types.RelationDuplicate || !slices.Equal(byID[idB].RelatedFindingIDs, []string{idA}) {
		t.Fatalf("unexpected duplicate cluster links on B: %+v", byID[idB])
	}
	if byID[idConfA].ClusterID == "" || byID[idConfA].RelationKind != types.RelationConflict || !slices.Equal(byID[idConfA].ConflictWithFindingIDs, []string{idConfB}) {
		t.Fatalf("unexpected conflict links on confA: %+v", byID[idConfA])
	}
	if byID[idConfB].RelationKind != types.RelationConflict || !slices.Equal(byID[idConfB].ConflictWithFindingIDs, []string{idConfA}) {
		t.Fatalf("unexpected conflict links on confB: %+v", byID[idConfB])
	}
	if byID[idConfA].EpistemicTier != types.EpistemicInferred || byID[idConfB].EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected conflicting siblings initial EpistemicInferred, got A=%s B=%s", byID[idConfA].EpistemicTier, byID[idConfB].EpistemicTier)
	}

	// Validate ONLY Finding A (immutable finding_check) -> promotes ONLY A to EpistemicConfirmed;
	// cluster sibling B does NOT inherit CONFIRMED (stays STRONGLY_SUPPORTED), conflicts stay INFERRED,
	// and speculative item stays SPECULATIVE!
	valResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    stResp.AuditID,
		FindingIDs: []string{idA},
	})
	if err != nil {
		t.Fatalf("Findings(validate idA): %v", err)
	}
	if len(valResp.Findings) != 1 || valResp.Findings[0].ValidationState != types.ValidationConfirmed || valResp.Findings[0].EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected Finding A CONFIRMED + EpistemicConfirmed, got %+v", valResp.Findings)
	}

	postList, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: stResp.AuditID,
	})
	if err != nil {
		t.Fatalf("Findings(list post-validate): %v", err)
	}
	postByID := map[string]types.FindingEnrichment{}
	for _, f := range postList.Findings {
		postByID[f.FindingID] = f
	}
	if postByID[idA].EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("postList Finding A tier = %s, want CONFIRMED", postByID[idA].EpistemicTier)
	}
	if postByID[idB].ValidationState != types.ValidationPending || postByID[idB].EpistemicTier != types.EpistemicStronglySupported {
		t.Fatalf("sibling B must stay PENDING + STRONGLY_SUPPORTED without CONFIRMED inheritance, got state=%s tier=%s",
			postByID[idB].ValidationState, postByID[idB].EpistemicTier)
	}
	if postByID[idConfA].EpistemicTier != types.EpistemicInferred || postByID[idConfB].EpistemicTier != types.EpistemicInferred {
		t.Fatalf("conflicting siblings must stay INFERRED, got confA=%s confB=%s",
			postByID[idConfA].EpistemicTier, postByID[idConfB].EpistemicTier)
	}
	if postByID[idSpec].EpistemicTier != types.EpistemicSpeculative {
		t.Fatalf("speculative item must stay SPECULATIVE, got %s", postByID[idSpec].EpistemicTier)
	}

	// Validating sibling B directly (without finding_check) STILL keeps it STRONGLY_SUPPORTED (never CONFIRMED).
	valBResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:     "validate",
		AuditID:    stResp.AuditID,
		FindingIDs: []string{idB},
	})
	if err != nil {
		t.Fatalf("Findings(validate idB): %v", err)
	}
	if len(valBResp.Findings) != 1 || valBResp.Findings[0].ValidationState != types.ValidationPartiallyConfirmed || valBResp.Findings[0].EpistemicTier != types.EpistemicStronglySupported {
		t.Fatalf("sibling B span-only validation must stay PARTIALLY_CONFIRMED + STRONGLY_SUPPORTED, got %+v", valBResp.Findings)
	}

	// Verify ReplayAuditState succeeds cleanly after validation & tier refresh.
	replayResp, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "replay",
		AuditID: stResp.AuditID,
	})
	if err != nil {
		t.Fatalf("Findings(replay): %v", err)
	}
	if replayResp.ReplayReport == nil || !replayResp.ReplayReport.Verified || len(replayResp.ReplayReport.Mismatches) != 0 {
		t.Fatalf("expected verified replay report, got %+v", replayResp.ReplayReport)
	}

	// Verify persisted collab state matches and INV-1 holds on core Session.
	csDisk, err := collabStore.Load(stResp.AuditID)
	if err != nil || csDisk.Enrichments[idA].EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("unexpected persisted collab state: err=%v tierA=%v", err, csDisk)
	}
	sessDisk, err := store.Load(stResp.AuditID)
	if err != nil {
		t.Fatalf("store.Load: %v", err)
	}
	if sessDisk.LatestVerdict != types.VerdictFail || sessDisk.PassBinding != nil || sessDisk.HumanApproval != nil {
		t.Fatalf("INV-1 violated by Findings: verdict=%s passBinding=%v humanApproval=%v",
			sessDisk.LatestVerdict, sessDisk.PassBinding, sessDisk.HumanApproval)
	}

	// Verify lazy ingestion (no pre-existing collab sidecar) passes LatestReport into IngestRoundFindings
	// so AdvisoryLinks & initial EpistemicTier populate cleanly on Findings(list).
	lazySess := *sessDisk
	lazySess.AuditID = "aud_p3_lazy_findings"
	if err := store.SaveNew(&lazySess); err != nil {
		t.Fatalf("store.SaveNew(lazy): %v", err)
	}
	lazyList, err := svc.Findings(ctx, transport.FindingsRequest{
		Action:  "list",
		AuditID: lazySess.AuditID,
	})
	if err != nil {
		t.Fatalf("Findings(list lazy): %v", err)
	}
	lazyByID := map[string]types.FindingEnrichment{}
	for _, f := range lazyList.Findings {
		lazyByID[f.FindingID] = f
	}
	if lazyByID[idA].RelationKind != types.RelationDuplicate ||
		lazyByID[idA].ClusterID == "" ||
		!slices.Equal(lazyByID[idA].RelatedFindingIDs, []string{idB}) ||
		lazyByID[idB].EpistemicTier != types.EpistemicStronglySupported {
		t.Fatalf("lazy ingestion missing duplicate advisory links/tier: %+v / %+v", lazyByID[idA], lazyByID[idB])
	}
	if lazyByID[idConfA].RelationKind != types.RelationConflict ||
		!slices.Equal(lazyByID[idConfA].ConflictWithFindingIDs, []string{idConfB}) ||
		lazyByID[idConfA].EpistemicTier != types.EpistemicInferred {
		t.Fatalf("lazy ingestion missing conflict links/tier: %+v", lazyByID[idConfA])
	}
}

func TestPhase3DebateNoveltyStoppingConvergedVsStalledWithConflicts(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	authLines := []string{
		"package auth",
		"func CheckCSRF(hdr string) bool { return hdr != \"\" }",
		"// padding", "// padding", "// padding", "// padding", "// padding", "// padding", "// padding", "// padding",
		"// padding", "// padding", "// padding", "// padding", "// padding", "// padding", "// padding", "// padding",
		"// padding", "// padding", "// padding", "// padding", "// padding", "// padding", "// padding", "// padding",
		"// padding", "// padding", "// padding",
		"func ValidateSig(sig string) bool { return sig != \"\" }",
	}
	initTestGitWorkspace(t, ws, map[string]string{
		".crossverify.yaml": "deny_globs:\n  - \"secret/**\"\n",
		"auth.go":           strings.Join(authLines, "\n") + "\n",
		"helper.go":         "package auth\nfunc Helper() string { return \"ok\" }\n",
		"extra.go":          "package auth\nfunc Extra() string { return \"extra\" }\n",
		"secret/key.go":     "package secret\nconst Key = \"SECRET\"\n",
	})

	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mode atomic.Value
	mode.Store("audit_init")

	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			curMode := mode.Load().(string)
			evAuth := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 30)}
			evHelper := []types.FileEvidence{testFileEvidence(t, ws, "helper.go", 1, 2)}
			evExtra := []types.FileEvidence{testFileEvidence(t, ws, "extra.go", 1, 2)}

			switch curMode {
			case "audit_prior":
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "prior issues on auth and secret",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "auth.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-SAFE", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Prior CSRF header issue"},
						{ID: "F-SECRET", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "secret/key.go:2", Summary: "Prior secret issue"},
					},
				}
				return fakeValidatedOutcome(req, res, evAuth, testPassCmds(), nil, nil)

			case "audit_init":
				if req.ReviewerAlias == "rA" {
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rA issues",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "auth.go:2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Missing verifyCSRF header check on POST"},
							{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:30", Summary: "Must-fix: token signature validation is broken and vulnerable to bypass"},
						},
					}
					return fakeValidatedOutcome(req, res, evAuth, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "rB issues",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "auth.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Missing verifyCSRF header check on POST"},
						{ID: "F-002", Stage: 2, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "auth.go:30", Summary: "False positive: token signature validation is valid and safe"},
					},
				}
				return fakeValidatedOutcome(req, res, evAuth, testPassCmds(), nil, nil)

			case "rebut_novel_prop":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:  types.StanceCounter,
					Content: "Propose constant-time compare + helper inspection.",
					Proposal: &collab.DebateProposalDraft{
						Title:         "Constant-time token check",
						Summary:       "Use subtle.ConstantTimeCompare",
						Approach:      "Add HMAC subtle compare helper",
						AffectedFiles: []string{"auth.go"},
					},
				}, evHelper, nil)

			case "rebut_repeat_same_prop":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:  types.StanceCounter,
					Content: "Repeating the exact same constant-time compare proposal without changes.",
					Proposal: &collab.DebateProposalDraft{
						Title:         "Constant-time token check",
						Summary:       "Use subtle.ConstantTimeCompare",
						Approach:      "Add HMAC subtle compare helper",
						AffectedFiles: []string{"auth.go"},
					},
				}, evHelper, nil)

			case "rebut_novel_ev_conflict":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:         types.StanceChallenge,
					Content:        "Inspected extra.go while preserving signature conflict.",
					CitedLocations: []string{"extra.go:1-2"},
				}, evExtra, nil)

			case "rebut_zero_novel_conflict":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceDefend,
					Content:           "Signature conflict remains unchanged without any new facts.",
					ConclusionChanged: false,
				}, nil, nil)

			case "rebut_resolve_conflict_withdraw":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "Verified auth.go:30 directly; withdrawing conflicting defect claim.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:30"},
				}, evAuth, nil)

			default:
				return engine.RoundOutcome{}, fmt.Errorf("unexpected test mode %q", curMode)
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	// Seed prior audit with one safe decision (auth.go) and one denied decision (secret/key.go).
	mode.Store("audit_prior")
	priorResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Prior audit for cross-session decision refs",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(prior): %v", err)
	}
	decSafe, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    priorResp.AuditID,
		FindingIDs: []string{"fnd:r1:rA:F-SAFE#1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix auth token check",
	})
	if err != nil {
		t.Fatalf("Decide(safe): %v", err)
	}
	// Manually seed denied-path decision in prior audit (F-SECRET on secret/key.go was scrubbed/filtered or directly recorded).
	if _, err := svc.Decide(ctx, transport.DecideRequest{
		Action:     "record",
		AuditID:    priorResp.AuditID,
		FindingIDs: []string{"fnd:r1:rA:F-SECRET#1"},
		Outcome:    types.DecisionAccept,
		Rationale:  "Fix secret key",
	}); err != nil {
		t.Fatalf("Decide(secret): %v", err)
	}

	// Start primary test audit with duplicate cluster + conflict on auth.go.
	mode.Store("audit_init")
	aud1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Debate novelty stopping with 0 conflicts",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(aud1): %v", err)
	}

	// Remove existing .lock files before Discuss(start) so we verify artifact-free cross-session scan
	// creates ZERO locks on prior audit sessions.
	removeAllLockFiles := func() {
		for _, dir := range []string{sessDir, filepath.Join(sessDir, "collab"), filepath.Join(sessDir, "knowledge")} {
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".lock") {
					_ = os.Remove(filepath.Join(dir, e.Name()))
				}
			}
		}
	}
	removeAllLockFiles()

	// (a) + (b): Start Thread 1 on duplicate non-conflicting finding F-001 -> ReferencedDecisionIDs populated artifact-free!
	st1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud1.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-001#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start Thread 1): %v", err)
	}
	wantRefID := priorResp.AuditID + ":" + decSafe.Decision.ID
	if !slices.Equal(st1.Thread.ReferencedDecisionIDs, []string{wantRefID}) {
		t.Fatalf("ReferencedDecisionIDs = %v, want [%s]", st1.Thread.ReferencedDecisionIDs, wantRefID)
	}
	if len(st1.Thread.OpenConflictIDs) != 0 {
		t.Fatalf("expected 0 OpenConflictIDs for non-conflicting F-001, got %v", st1.Thread.OpenConflictIDs)
	}
	for _, lockPath := range []string{
		filepath.Join(sessDir, priorResp.AuditID+".lock"),
		filepath.Join(sessDir, "collab", priorResp.AuditID+".lock"),
	} {
		if _, err := os.Stat(lockPath); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("artifact-free cross-session lookup created unexpected lock file %s", lockPath)
		}
	}

	// Round 2 (rebut #1): novel proposal + fresh evidence -> continues OPEN, ZeroNoveltyRounds==0, NoveltyKeys stored on message.
	mode.Store("rebut_novel_prop")
	reb1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud1.AuditID,
		ThreadID:        st1.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut #1 novel): %v", err)
	}
	if reb1.Thread.Status != types.ThreadOpen || reb1.Thread.ZeroNoveltyRounds != 0 || reb1.CollaborationState != types.CollabDiscussionActive {
		t.Fatalf("novel round unexpectedly stopped: state=%s status=%s zeroRounds=%d",
			reb1.CollaborationState, reb1.Thread.Status, reb1.Thread.ZeroNoveltyRounds)
	}
	lastMsg1 := reb1.Thread.Messages[len(reb1.Thread.Messages)-1]
	if len(lastMsg1.NoveltyKeys) < 2 {
		t.Fatalf("expected NoveltyKeys (ev + prop) stored on finalized message, got %v", lastMsg1.NoveltyKeys)
	}

	// Round 3 (rebut #2): repeats identical proposal/evidence -> 1 zero-novelty round with 0 conflicts -> CONVERGED immediately!
	mode.Store("rebut_repeat_same_prop")
	reb2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud1.AuditID,
		ThreadID:        st1.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut #2 zero-novelty): %v", err)
	}
	if reb2.Thread.Status != types.ThreadConverged ||
		reb2.Thread.StopReason != "zero_novelty_converged" ||
		reb2.Thread.ZeroNoveltyRounds != 1 ||
		reb2.CollaborationState != types.CollabDecisionPending {
		t.Fatalf("expected immediate ThreadConverged (zero_novelty_converged), got state=%s status=%s stopReason=%q zero=%d",
			reb2.CollaborationState, reb2.Thread.Status, reb2.Thread.StopReason, reb2.Thread.ZeroNoveltyRounds)
	}

	// (c) Fresh conflict audit: zero-novelty round with open conflicts stops immediately as STALLED!
	mode.Store("audit_init")
	aud2, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Debate novelty stopping with open conflicts",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(aud2): %v", err)
	}

	conflictTarget := "fnd:r1:rA:F-002#1"
	conflictPeer := "fnd:r1:rB:F-002#1"

	st2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud2.AuditID,
		FindingIDs:      []string{conflictTarget},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start Thread 2 conflict): %v", err)
	}
	if !slices.Equal(st2.Thread.OpenConflictIDs, []string{conflictPeer}) {
		t.Fatalf("expected OpenConflictIDs=[%s], got %v", conflictPeer, st2.Thread.OpenConflictIDs)
	}

	// Novel evidence round continues despite open conflict.
	mode.Store("rebut_novel_ev_conflict")
	creb1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud2.AuditID,
		ThreadID:        st2.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut conflict novel): %v", err)
	}
	if creb1.Thread.Status != types.ThreadOpen || creb1.Thread.ZeroNoveltyRounds != 0 || !slices.Equal(creb1.Thread.OpenConflictIDs, []string{conflictPeer}) {
		t.Fatalf("expected conflict thread to stay OPEN on novel evidence, got %+v", creb1.Thread)
	}

	// Zero-novelty round with open conflict -> STALLED immediately with explicit StopReason, UnresolvedReason, and UnresolvedQuestions!
	mode.Store("rebut_zero_novel_conflict")
	creb2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud2.AuditID,
		ThreadID:        st2.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut conflict zero-novelty): %v", err)
	}
	if creb2.Thread.Status != types.ThreadStalled ||
		creb2.Thread.ZeroNoveltyRounds != 1 ||
		creb2.Thread.StopReason != "zero_novelty_open_conflicts:"+conflictPeer ||
		!strings.Contains(creb2.Thread.UnresolvedReason, conflictPeer) ||
		creb2.CollaborationState != types.CollabUnresolved {
		t.Fatalf("expected ThreadStalled with zero_novelty_open_conflicts, got state=%s status=%s stopReason=%q unresolved=%q",
			creb2.CollaborationState, creb2.Thread.Status, creb2.Thread.StopReason, creb2.Thread.UnresolvedReason)
	}
	if creb2.Thread.Summary == nil || !strings.Contains(strings.Join(creb2.Thread.Summary.UnresolvedQuestions, "\n"), conflictPeer) {
		t.Fatalf("expected Summary.UnresolvedQuestions to include %s, got %+v", conflictPeer, creb2.Thread.Summary)
	}

	// Verify conflict resolution via verified WITHDRAW records ResolvedConflictIDs + "resolved:..." novelty key cleanly.
	mode.Store("audit_init")
	aud3, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Debate conflict resolution tracking",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(aud3): %v", err)
	}
	st3, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud3.AuditID,
		FindingIDs:      []string{conflictTarget},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start Thread 3): %v", err)
	}
	mode.Store("rebut_resolve_conflict_withdraw")
	rres, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud3.AuditID,
		ThreadID:        st3.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut resolve conflict): %v", err)
	}
	resMsg := rres.Thread.Messages[len(rres.Thread.Messages)-1]
	if !slices.Equal(resMsg.ResolvedConflictIDs, []string{conflictPeer}) {
		t.Fatalf("expected ResolvedConflictIDs=[%s], got %v", conflictPeer, resMsg.ResolvedConflictIDs)
	}
	if !slices.Contains(resMsg.NoveltyKeys, "resolved:"+conflictPeer) {
		t.Fatalf("expected resolved:%s in message NoveltyKeys, got %v", conflictPeer, resMsg.NoveltyKeys)
	}
	if len(rres.Thread.OpenConflictIDs) != 0 || rres.Thread.Status != types.ThreadConverged {
		t.Fatalf("expected resolved conflict thread to clear OpenConflictIDs and converge, got open=%v status=%s",
			rres.Thread.OpenConflictIDs, rres.Thread.Status)
	}

	// Check INV-1 on aud2 & aud3 sessions.
	for _, aid := range []string{aud1.AuditID, aud2.AuditID, aud3.AuditID} {
		s, lerr := store.Load(aid)
		if lerr != nil {
			t.Fatalf("store.Load(%s): %v", aid, lerr)
		}
		if s.LatestVerdict != types.VerdictFail || s.PassBinding != nil || s.HumanApproval != nil {
			t.Fatalf("INV-1 violated on %s after Discuss: verdict=%s passBinding=%v humanApproval=%v",
				aid, s.LatestVerdict, s.PassBinding, s.HumanApproval)
		}
	}
}

func TestPhase3DecideIndexesKnowledgeGraphAndRespectsINV1AndDenyPolicy(t *testing.T) {
	t.Parallel()
	t.Run("synced_workspace_indexes_safe_decision_and_blocks_denied_and_respects_INV1", func(t *testing.T) {
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			".crossverify.yaml": "deny_globs:\n  - \"secret/**\"\n",
			"pkg/app.go":        "package pkg\nfunc Handle() string { return \"v1\" }\n",
			"pkg/extra.go":      "package pkg\nfunc Extra() {}\n",
			"secret/vault.go":   "package secret\nfunc Vault() string { return \"TOP_SECRET_VALUE\" }\n",
		})

		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "pkg/app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Issues in pkg/app.go and secret/vault.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-SAFE", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:2", Summary: "Handle returns static string"},
						{ID: "F-DENIED", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "secret/vault.go:2", Summary: "Secret vault check"},
					},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		ctx := context.Background()

		// 1. Sync workspace knowledge graph.
		syncResp, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, nil)
		if err != nil {
			t.Fatalf("Project(sync): %v", err)
		}
		wsHash := syncResp.WorkspaceHash

		// 2. Run audit producing findings on both safe and denied files.
		stResp, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Decision graph indexing verification",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			Models:        []string{"claude-opus"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}

		// 3. Create a discussion proposal touching pkg/extra.go BEFORE accepting findings (CollabFindingsAvailable -> CollabDiscussionActive).
		thrProp, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:     "start",
			AuditID:    stResp.AuditID,
			FindingIDs: []string{"fnd:r1:claude-opus:F-SAFE#1"},
		}, nil)
		if err != nil {
			t.Fatalf("Discuss(start for proposal decision): %v", err)
		}
		respProp, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:   "respond",
			AuditID:  stResp.AuditID,
			ThreadID: thrProp.Thread.ID,
			Message:  "Adopt pkg/extra.go helper proposal",
			Proposal: &transport.DiscussProposalInput{
				Title:         "Move validation to pkg/extra.go",
				Summary:       "Extract helper in pkg/extra.go",
				Approach:      "Add helper in pkg/extra.go",
				AffectedFiles: []string{"pkg/extra.go"},
			},
		}, nil)
		if err != nil || len(respProp.Proposals) == 0 {
			t.Fatalf("Discuss(respond with proposal): resp=%+v err=%v", respProp, err)
		}

		// 4. Record ACCEPT decision on safe finding -> must index NodeDecision + EdgeDecidedFor cleanly.
		const rationaleCanary = "FREE_TEXT_RATIONALE_MUST_NEVER_BE_IN_GRAPH pkg/app.go"
		decSafe, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    stResp.AuditID,
			FindingIDs: []string{"fnd:r1:claude-opus:F-SAFE#1"},
			Outcome:    types.DecisionAccept,
			Rationale:  rationaleCanary,
		})
		if err != nil || decSafe.Decision == nil {
			t.Fatalf("Decide(safe): resp=%+v err=%v", decSafe, err)
		}

		recAfterSafe, err := svc.KnowledgeStore().Load(wsHash)
		if err != nil || recAfterSafe == nil || recAfterSafe.Graph == nil {
			t.Fatalf("KnowledgeStore.Load after Decide(safe): err=%v rec=%+v", err, recAfterSafe)
		}
		wantNodeID := fmt.Sprintf("decision:%s:%s", stResp.AuditID, decSafe.Decision.ID)
		node, ok := recAfterSafe.Graph.Nodes[wantNodeID]
		if !ok || node.Kind != types.NodeDecision {
			t.Fatalf("expected NodeDecision %q in persisted KnowledgeGraph, got ok=%v node=%+v", wantNodeID, ok, node)
		}
		if node.Metadata["source_audit_id"] != stResp.AuditID ||
			node.Metadata["decision_id"] != decSafe.Decision.ID ||
			node.Metadata["record_digest"] != decSafe.Decision.RecordDigest ||
			node.Metadata["digest_kind"] != intel.DigestKindStoredRecord {
			t.Fatalf("unexpected NodeDecision metadata: %+v", node.Metadata)
		}
		rawGraph, _ := json.Marshal(recAfterSafe.Graph)
		if strings.Contains(string(rawGraph), "FREE_TEXT_RATIONALE_MUST_NEVER_BE_IN_GRAPH") {
			t.Fatalf("KnowledgeGraph leaked free-text Rationale")
		}
		sawEdge := false
		for _, e := range recAfterSafe.Graph.Edges {
			if e.Kind == types.EdgeDecidedFor && e.FromID == wantNodeID && e.ToID == "file:pkg/app.go" &&
				e.Metadata["source_audit_id"] == stResp.AuditID &&
				e.Metadata["decision_id"] == decSafe.Decision.ID &&
				e.Metadata["record_digest"] == decSafe.Decision.RecordDigest {
				sawEdge = true
				break
			}
		}
		if !sawEdge {
			t.Fatalf("expected EdgeDecidedFor from %s to file:pkg/app.go, got %+v", wantNodeID, recAfterSafe.Graph.Edges)
		}

		// Immediately queryable via Service.Project(query: decisions_for_scope).
		qSafe, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionQuery,
			WorkspacePath: ws,
			QueryKind:     types.QueryDecisionsForScope,
			TargetPaths:   []string{"pkg/app.go"},
		}, nil)
		if err != nil {
			t.Fatalf("Project(query decisions_for_scope): %v", err)
		}
		if qSafe.QueryResult == nil || len(qSafe.QueryResult.Nodes) != 1 || qSafe.QueryResult.Nodes[0].ID != wantNodeID || len(qSafe.QueryResult.Edges) != 1 {
			t.Fatalf("expected queried NodeDecision %s and EdgeDecidedFor, got %+v", wantNodeID, qSafe.QueryResult)
		}

		// 4b. Decision referencing ProposalIDs (even with empty FindingIDs) indexes Proposal.AffectedFiles cleanly.
		decProp, err := svc.Decide(ctx, transport.DecideRequest{
			Action:      "record",
			AuditID:     stResp.AuditID,
			ThreadID:    thrProp.Thread.ID,
			ProposalIDs: []string{respProp.Proposals[0].ID},
			Outcome:     types.DecisionPartialAccept,
			Rationale:   "Accept proposal structure",
		})
		if err != nil || decProp.Decision == nil {
			t.Fatalf("Decide(proposal): resp=%+v err=%v", decProp, err)
		}
		qProp, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionQuery,
			WorkspacePath: ws,
			QueryKind:     types.QueryDecisionsForScope,
			TargetPaths:   []string{"pkg/extra.go"},
		}, nil)
		if err != nil {
			t.Fatalf("Project(query pkg/extra.go): %v", err)
		}
		wantPropNodeID := fmt.Sprintf("decision:%s:%s", stResp.AuditID, decProp.Decision.ID)
		if qProp.QueryResult == nil || len(qProp.QueryResult.Nodes) != 1 || qProp.QueryResult.Nodes[0].ID != wantPropNodeID {
			t.Fatalf("expected Proposal-linked NodeDecision %s on pkg/extra.go, got %+v", wantPropNodeID, qProp.QueryResult)
		}
		recBeforeDenied, err := svc.KnowledgeStore().Load(wsHash)
		if err != nil || recBeforeDenied == nil {
			t.Fatalf("KnowledgeStore.Load before Decide(denied): %v", err)
		}

		// 5. Record decision referencing denied path (secret/vault.go) -> Decide succeeds cleanly,
		//    but decision MUST NOT be indexed into KnowledgeGraph (generation stays unchanged)!
		decDenied, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    stResp.AuditID,
			FindingIDs: []string{"fnd:r1:claude-opus:F-DENIED#1"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Fix vault check",
		})
		if err != nil || decDenied.Decision == nil {
			t.Fatalf("Decide(denied): resp=%+v err=%v", decDenied, err)
		}

		recAfterDenied, err := svc.KnowledgeStore().Load(wsHash)
		if err != nil || recAfterDenied == nil || recAfterDenied.Graph == nil {
			t.Fatalf("KnowledgeStore.Load after Decide(denied): err=%v", err)
		}
		if recAfterDenied.Generation != recBeforeDenied.Generation {
			t.Fatalf("denied decision unexpectedly modified KnowledgeGraph Generation (%d -> %d)",
				recBeforeDenied.Generation, recAfterDenied.Generation)
		}
		deniedNodeID := fmt.Sprintf("decision:%s:%s", stResp.AuditID, decDenied.Decision.ID)
		if _, exists := recAfterDenied.Graph.Nodes[deniedNodeID]; exists {
			t.Fatalf("denied decision %q was unexpectedly indexed into KnowledgeGraph", deniedNodeID)
		}
		qDenied, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionQuery,
			WorkspacePath: ws,
			QueryKind:     types.QueryDecisionsForScope,
			TargetPaths:   []string{"secret/vault.go"},
		}, nil)
		if err != nil {
			t.Fatalf("Project(query denied): %v", err)
		}
		if qDenied.QueryResult != nil && (len(qDenied.QueryResult.Nodes) > 0 || len(qDenied.QueryResult.CrossSessionRefs) > 0) {
			t.Fatalf("denied scope returned decision refs/nodes: %+v", qDenied.QueryResult)
		}

		// 5. INV-1: core Session Verdict, PassBinding, HumanApproval MUST remain UNTOUCHED!
		sessDisk, err := store.Load(stResp.AuditID)
		if err != nil {
			t.Fatalf("store.Load: %v", err)
		}
		if sessDisk.LatestVerdict != types.VerdictFail || sessDisk.PassBinding != nil || sessDisk.HumanApproval != nil {
			t.Fatalf("INV-1 violation after Decide: verdict=%s passBinding=%v humanApproval=%v",
				sessDisk.LatestVerdict, sessDisk.PassBinding, sessDisk.HumanApproval)
		}
	})

	t.Run("unsynced_workspace_decide_succeeds_and_creates_zero_knowledge_files", func(t *testing.T) {
		ws2 := t.TempDir()
		initTestGitWorkspace(t, ws2, map[string]string{
			"app.go": "package app\nfunc Run() {}\n",
		})
		sessDir2 := t.TempDir()
		store2, err := session.NewStore(sessDir2)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		reg2 := engine.NewRegistry()
		reg2.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws2, "app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "issue in app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "run", Status: "PARTIAL", Evidence: "app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:2", Summary: "Empty Run body"},
					},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			},
		})

		svc2 := New(testConfig(), store2, reg2, prompts.NewBuilder(""))
		ctx := context.Background()
		st2, err := svc2.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws2,
			Objective:     "Unsynced decide test",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			Models:        []string{"claude-opus"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}

		dec2, err := svc2.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    st2.AuditID,
			FindingIDs: []string{"fnd:r1:claude-opus:F-1#1"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Implement Run body",
		})
		if err != nil || dec2.Decision == nil {
			t.Fatalf("Decide on unsynced workspace failed: resp=%+v err=%v", dec2, err)
		}

		knowledgeDir := filepath.Join(sessDir2, "knowledge")
		entries, rerr := os.ReadDir(knowledgeDir)
		if rerr != nil {
			if !errors.Is(rerr, os.ErrNotExist) {
				t.Fatalf("ReadDir(knowledge): %v", rerr)
			}
		} else if len(entries) > 0 {
			t.Fatalf("expected ZERO files inside knowledge/ on unsynced workspace, got %v", entries)
		}
	})
}

func TestPhase3Batch1F002NoveltyStopRespondAndMaxRounds(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	initTestGitWorkspace(t, ws, map[string]string{
		"auth.go": strings.Join([]string{
			"package auth",
			"func CheckA() bool { return true }",
			"// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
			"func CheckB() bool { return false }",
		}, "\n") + "\n",
	})
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mode atomic.Value
	mode.Store("init")
	var debateCalls atomic.Int32

	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			evAuth := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 9)}
			switch mode.Load().(string) {
			case "init":
				if req.ReviewerAlias == "rA" {
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rA issues",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "auth.go:2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Missing verifyCSRF check"},
							{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:9", Summary: "Must-fix: signature validation is broken"},
						},
					}
					return fakeValidatedOutcome(req, res, evAuth, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "rB issues",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "auth.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Missing verifyCSRF check"},
						{ID: "F-002", Stage: 2, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "auth.go:9", Summary: "False positive: signature check safe"},
					},
				}
				return fakeValidatedOutcome(req, res, evAuth, testPassCmds(), nil, nil)

			case "rebut_defend_zero":
				debateCalls.Add(1)
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceDefend,
					Content:           "Nothing new to add.",
					ConclusionChanged: false,
				}, nil, nil)

			case "rebut_verify_seed":
				debateCalls.Add(1)
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceVerify,
					Content:           "Verified auth.go:1-9 baseline state.",
					ConclusionChanged: false,
					CitedLocations:    []string{"auth.go:1-9"},
				}, evAuth, nil)

			case "rebut_revise_no_novel_ev":
				debateCalls.Add(1)
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceRevise,
					Content:           "Aligning without adding novel evidence or proposals.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:1-9"},
				}, evAuth, nil)

			case "rebut_novel_step":
				debateCalls.Add(1)
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:  types.StanceCounter,
					Content: fmt.Sprintf("Novel step at round %d", req.Round),
					Proposal: &collab.DebateProposalDraft{
						Title:         fmt.Sprintf("Reviewer alt R%d", req.Round),
						Summary:       "Novel reviewer approach",
						Approach:      fmt.Sprintf("Novel approach round %d", req.Round),
						AffectedFiles: []string{"auth.go"},
					},
				}, nil, nil)

			case "rebut_repeat_initial_at_max":
				debateCalls.Add(1)
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:  types.StanceCounter,
					Content: "Repeating round-2 primary approach verbatim at MaxRounds.",
					Proposal: &collab.DebateProposalDraft{
						Title:         "Repeated approach",
						Summary:       "Same exact approach key",
						Approach:      "Primary novel approach R2",
						AffectedFiles: []string{"auth.go"},
					},
				}, nil, nil)

			default:
				debateCalls.Add(1)
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:  types.StanceDefend,
					Content: "Generic defense",
				}, nil, nil)
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	// (a1) Primary-only respond with NO proposal/targets on non-conflict thread -> CONVERGED immediately!
	aud1, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-002 respond zero novelty no conflict",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(aud1): %v", err)
	}
	st1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    aud1.AuditID,
		FindingIDs: []string{"fnd:r1:rA:F-001#1"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start st1): %v", err)
	}
	r1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:   "respond",
		AuditID:  aud1.AuditID,
		ThreadID: st1.Thread.ID,
		Message:  "No proposal provided",
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond zero novelty): %v", err)
	}
	if r1.Thread.Status != types.ThreadConverged ||
		r1.Thread.StopReason != "zero_novelty_converged" ||
		r1.Thread.ZeroNoveltyRounds != 1 ||
		r1.CollaborationState != types.CollabDecisionPending ||
		!slices.Contains(r1.PendingDecisionThreadIDs, st1.Thread.ID) {
		t.Fatalf("expected immediate ThreadConverged (zero_novelty_converged) on primary-only zero-novelty respond, got state=%s status=%s stopReason=%q zero=%d",
			r1.CollaborationState, r1.Thread.Status, r1.Thread.StopReason, r1.Thread.ZeroNoveltyRounds)
	}

	// (a2) Primary-only respond with NO proposal/targets on conflict thread -> STALLED immediately!
	st2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:     "start",
		AuditID:    aud1.AuditID,
		FindingIDs: []string{"fnd:r1:rA:F-002#1"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start st2): %v", err)
	}
	conflictPeer := "fnd:r1:rB:F-002#1"
	r2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:   "respond",
		AuditID:  aud1.AuditID,
		ThreadID: st2.Thread.ID,
		Message:  "Still disputing without proposal",
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond conflict zero novelty): %v", err)
	}
	if r2.Thread.Status != types.ThreadStalled ||
		r2.Thread.StopReason != "zero_novelty_open_conflicts:"+conflictPeer ||
		r2.Thread.ZeroNoveltyRounds != 1 ||
		r2.CollaborationState != types.CollabUnresolved {
		t.Fatalf("expected immediate ThreadStalled on primary-only zero-novelty conflict respond, got state=%s status=%s stopReason=%q",
			r2.CollaborationState, r2.Thread.Status, r2.Thread.StopReason)
	}

	// (a3) respond WITH TargetReviewers and round budget remaining MUST invoke targeted reviewer BEFORE novelty stopping!
	// 1. Text-only respond with TargetReviewers=["rA"] on non-conflict thread when rA adds 0 novelty -> invokes rA (calls==1) and converges!
	debateCalls.Store(0)
	mode.Store("rebut_defend_zero")
	stTargetTextZero, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud1.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-001#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stTargetTextZero): %v", err)
	}
	rTextZero, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "respond",
		AuditID:         aud1.AuditID,
		ThreadID:        stTargetTextZero.Thread.ID,
		TargetReviewers: []string{"rA"},
		Message:         "Please re-check auth.go without new proposal",
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond text-only zero novelty with targets): %v", err)
	}
	if debateCalls.Load() != 1 ||
		rTextZero.Thread.Status != types.ThreadConverged ||
		rTextZero.Thread.StopReason != "zero_novelty_converged" ||
		rTextZero.Thread.ZeroNoveltyRounds != 1 {
		t.Fatalf("expected rA invoked (calls==1) then CONVERGED via zero_novelty_converged, got calls=%d status=%s stopReason=%q zero=%d",
			debateCalls.Load(), rTextZero.Thread.Status, rTextZero.Thread.StopReason, rTextZero.Thread.ZeroNoveltyRounds)
	}

	// 2. Text-only respond with TargetReviewers=["rA"] on conflict thread when rA adds 0 novelty -> invokes rA (calls==1) then STALLED!
	debateCalls.Store(0)
	mode.Store("rebut_defend_zero")
	stTargetConflictZero, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud1.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-002#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stTargetConflictZero): %v", err)
	}
	rConflictZero, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "respond",
		AuditID:         aud1.AuditID,
		ThreadID:        stTargetConflictZero.Thread.ID,
		TargetReviewers: []string{"rA"},
		Message:         "Re-check F-002 conflict without proposal",
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond text-only conflict zero novelty with targets): %v", err)
	}
	if debateCalls.Load() != 1 ||
		rConflictZero.Thread.Status != types.ThreadStalled ||
		rConflictZero.Thread.StopReason != "zero_novelty_open_conflicts:"+conflictPeer ||
		rConflictZero.Thread.ZeroNoveltyRounds != 1 {
		t.Fatalf("expected rA invoked (calls==1) then STALLED on open conflict, got calls=%d status=%s stopReason=%q zero=%d",
			debateCalls.Load(), rConflictZero.Thread.Status, rConflictZero.Thread.StopReason, rConflictZero.Thread.ZeroNoveltyRounds)
	}

	// 3. Text-only respond with TargetReviewers=["rA"] where rA DOES bring a novel proposal -> invokes rA (calls==1) and stays OPEN!
	debateCalls.Store(0)
	mode.Store("rebut_novel_step")
	stTargetNovel, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud1.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-001#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stTargetNovel): %v", err)
	}
	rTargetNovel, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "respond",
		AuditID:         aud1.AuditID,
		ThreadID:        stTargetNovel.Thread.ID,
		TargetReviewers: []string{"rA"},
		Message:         "What alternative approach do you suggest?",
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond text-only with novel reviewer): %v", err)
	}
	if debateCalls.Load() != 1 ||
		rTargetNovel.Thread.Status != types.ThreadOpen ||
		rTargetNovel.Thread.ZeroNoveltyRounds != 0 ||
		rTargetNovel.CollaborationState != types.CollabDiscussionActive {
		t.Fatalf("expected rA invoked (calls==1) and thread OPEN with novel reviewer turn, got calls=%d state=%s status=%s zero=%d",
			debateCalls.Load(), rTargetNovel.CollaborationState, rTargetNovel.Thread.Status, rTargetNovel.Thread.ZeroNoveltyRounds)
	}

	// 4. Empty Approach proposal respond with TargetReviewers=["rA"] STILL invokes rA (calls==1) before converging!
	debateCalls.Store(0)
	mode.Store("rebut_defend_zero")
	stTargetEmpty, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud1.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-001#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stTargetEmpty): %v", err)
	}
	rEmptyTargets, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "respond",
		AuditID:         aud1.AuditID,
		ThreadID:        stTargetEmpty.Thread.ID,
		TargetReviewers: []string{"rA"},
		Message:         "Approachless proposal with targets",
		Proposal: &transport.DiscussProposalInput{
			Title:         "No approach",
			Summary:       "Missing approach",
			Approach:      "",
			AffectedFiles: []string{"auth.go"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond empty approach with targets): %v", err)
	}
	if debateCalls.Load() != 1 ||
		rEmptyTargets.Thread.Status != types.ThreadConverged ||
		rEmptyTargets.Thread.StopReason != "zero_novelty_converged" {
		t.Fatalf("expected rA invoked (calls==1) then zero-novelty CONVERGED, got status=%s stopReason=%q calls=%d",
			rEmptyTargets.Thread.Status, rEmptyTargets.Thread.StopReason, debateCalls.Load())
	}

	// (a4) Conflict-free rebuttal where ALL reviewers emit REVISE without adding novel keys
	// runs EvaluateDebateNoveltyStop BEFORE allConverged -> ZeroNoveltyRounds==1 and StopReason=="zero_novelty_converged"!
	stReviseZero, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud1.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-001#1"},
		TargetReviewers: []string{"rA", "rB"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stReviseZero): %v", err)
	}
	// Seed auth.go:1-9 evidence into thread & SeenNoveltyKeys via StanceVerify.
	mode.Store("rebut_verify_seed")
	rSeed, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud1.AuditID,
		ThreadID:        stReviseZero.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil || rSeed.Thread.Status != types.ThreadOpen {
		t.Fatalf("Discuss(rebut seed evidence): resp=%+v err=%v", rSeed, err)
	}
	// Now ALL reviewers emit REVISE inspecting the already-seen auth.go:1-9 without adding novel keys!
	mode.Store("rebut_revise_no_novel_ev")
	rAllReviseZero, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud1.AuditID,
		ThreadID:        stReviseZero.Thread.ID,
		TargetReviewers: []string{"rA", "rB"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut all REVISE zero novelty): %v", err)
	}
	if rAllReviseZero.Thread.Status != types.ThreadConverged ||
		rAllReviseZero.Thread.ZeroNoveltyRounds != 1 ||
		rAllReviseZero.Thread.StopReason != "zero_novelty_converged" ||
		rAllReviseZero.CollaborationState != types.CollabDecisionPending {
		t.Fatalf("expected all-REVISE zero-novelty rebuttal to set ZeroNoveltyRounds=1 and zero_novelty_converged, got state=%s status=%s stop=%q zero=%d",
			rAllReviseZero.CollaborationState, rAllReviseZero.Thread.Status, rAllReviseZero.Thread.StopReason, rAllReviseZero.Thread.ZeroNoveltyRounds)
	}

	// (b) Repeated proposal keys at MaxRounds return CONVERGED (0 conflicts) / STALLED (with conflicts) instead of UNRESOLVED!
	mode.Store("init")
	audMax, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-002 repeated keys at MaxRounds",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit(audMax): %v", err)
	}

	// Helper to advance a thread with novel steps to Round 4, leaving Round 5 (MaxRounds=5) to repeat Round 2's key!
	advanceToRound4 := func(findingID string) string {
		st, serr := svc.Discuss(ctx, transport.DiscussRequest{
			Action:          "start",
			AuditID:         audMax.AuditID,
			FindingIDs:      []string{findingID},
			TargetReviewers: []string{"rA"},
		}, nil)
		if serr != nil {
			t.Fatalf("Discuss(start %s): %v", findingID, serr)
		}
		if _, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:   "respond",
			AuditID:  audMax.AuditID,
			ThreadID: st.Thread.ID,
			Message:  "Novel primary proposal R2",
			Proposal: &transport.DiscussProposalInput{
				Title:         "Primary R2",
				Summary:       "Approach R2",
				Approach:      "Primary novel approach R2",
				AffectedFiles: []string{"auth.go"},
			},
		}, nil); err != nil {
			t.Fatalf("Discuss(respond R2): %v", err)
		}
		mode.Store("rebut_novel_step")
		if _, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:          "rebut",
			AuditID:         audMax.AuditID,
			ThreadID:        st.Thread.ID,
			TargetReviewers: []string{"rA"},
		}, nil); err != nil {
			t.Fatalf("Discuss(rebut R3): %v", err)
		}
		r4, err := svc.Discuss(ctx, transport.DiscussRequest{
			Action:   "respond",
			AuditID:  audMax.AuditID,
			ThreadID: st.Thread.ID,
			Message:  "Novel primary proposal R4",
			Proposal: &transport.DiscussProposalInput{
				Title:         "Primary R4",
				Summary:       "Approach R4",
				Approach:      "Primary novel approach R4",
				AffectedFiles: []string{"auth.go"},
			},
		}, nil)
		if err != nil || r4.Thread.CurrentRound != 4 {
			t.Fatalf("expected CurrentRound=4, got resp=%+v err=%v", r4, err)
		}
		return st.Thread.ID
	}

	// b1: rebut at MaxRounds=5 repeating Round 2's proposal -> ThreadConverged (0 conflicts)
	thrMaxNoConf := advanceToRound4("fnd:r1:rA:F-001#1")
	mode.Store("rebut_repeat_initial_at_max")
	rMaxRebutConv, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         audMax.AuditID,
		ThreadID:        thrMaxNoConf,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut repeated at MaxRounds): %v", err)
	}
	if rMaxRebutConv.Thread.CurrentRound != 5 ||
		rMaxRebutConv.Thread.Status != types.ThreadConverged ||
		rMaxRebutConv.Thread.StopReason != "zero_novelty_converged" ||
		rMaxRebutConv.CollaborationState != types.CollabDecisionPending {
		t.Fatalf("expected zero_novelty_converged at MaxRounds=5 (not UNRESOLVED), got state=%s status=%s stop=%q round=%d",
			rMaxRebutConv.CollaborationState, rMaxRebutConv.Thread.Status, rMaxRebutConv.Thread.StopReason, rMaxRebutConv.Thread.CurrentRound)
	}

	// b2: primary respond (even with TargetReviewers) at MaxRounds=5 repeating Round 2's proposal on conflict thread -> ThreadStalled (STALLED, not UNRESOLVED verifier!)
	thrMaxConf := advanceToRound4("fnd:r1:rA:F-002#1")
	rMaxRespStall, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "respond",
		AuditID:         audMax.AuditID,
		ThreadID:        thrMaxConf,
		TargetReviewers: []string{"rA"},
		Message:         "Repeating Round 2 proposal at MaxRounds",
		Proposal: &transport.DiscussProposalInput{
			Title:         "Repeated approach",
			Summary:       "Same exact approach key",
			Approach:      "Primary novel approach R2",
			AffectedFiles: []string{"auth.go"},
		},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(respond repeated at MaxRounds): %v", err)
	}
	if rMaxRespStall.Thread.CurrentRound != 5 ||
		rMaxRespStall.Thread.Status != types.ThreadStalled ||
		rMaxRespStall.Thread.StopReason != "zero_novelty_open_conflicts:"+conflictPeer ||
		rMaxRespStall.CollaborationState != types.CollabUnresolved {
		t.Fatalf("expected ThreadStalled zero_novelty_open_conflicts at MaxRounds=5, got state=%s status=%s stop=%q round=%d",
			rMaxRespStall.CollaborationState, rMaxRespStall.Thread.Status, rMaxRespStall.Thread.StopReason, rMaxRespStall.Thread.CurrentRound)
	}
}

func TestPhase3Batch1F003PreserveOpenConflictsOnReviseAndMultiClaimWithdraw(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	authLines := []string{
		"package auth",
		"func CheckCSRF(hdr string) bool { return hdr != \"\" }",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad",
		"func ValidateSig(sig string) bool { return sig != \"\" }",
	}
	initTestGitWorkspace(t, ws, map[string]string{
		"auth.go": strings.Join(authLines, "\n") + "\n",
	})
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mode atomic.Value
	mode.Store("init")
	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			evAll := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 29)}
			evClaim2Only := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 25, 29)}
			switch mode.Load().(string) {
			case "init":
				if req.ReviewerAlias == "rA" {
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rA two severe defects",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Must-fix: CSRF check in CheckCSRF is broken and vulnerable to bypass"},
							{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:29", Summary: "Must-fix: token signature validation is broken and vulnerable to bypass"},
						},
					}
					return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "rB considers both safe",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "auth.go:2", Summary: "False positive: CSRF check is valid and safe"},
						{ID: "F-002", Stage: 2, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "auth.go:29", Summary: "False positive: token signature validation is valid and safe"},
					},
				}
				return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)

			case "rebut_revise":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceRevise,
					Content:           "Revising wording with updated proposal while keeping dispute.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:29"},
					Proposal: &collab.DebateProposalDraft{
						Title:         "Clarified sig check",
						Summary:       "Refine ValidateSig",
						Approach:      "Clarify signature helper docs and tests",
						AffectedFiles: []string{"auth.go"},
					},
				}, evClaim2Only, nil)

			case "rebut_withdraw_ambiguous":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "I withdraw F-002 and keep F-001 open after inspecting both locations.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:2", "auth.go:29"},
				}, evAll, nil)

			case "rebut_withdraw_target_f002":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "I withdraw F-002 and keep F-001 open after inspecting both locations.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:2", "auth.go:29"},
					TargetFindingIDs:  []string{"F-002"},
				}, evAll, nil)

			case "rebut_resolve_c1_explicit":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:              types.StanceWithdraw,
					Content:             "Now withdrawing remaining claim.",
					ConclusionChanged:   true,
					CitedLocations:      []string{"auth.go:2"},
					ResolvedConflictIDs: []string{"fnd:r1:rB:F-001#1"},
				}, evAll, nil)

			default:
				return engine.RoundOutcome{}, fmt.Errorf("unexpected mode %q", mode.Load())
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	aud, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "F-003 conflict preservation on REVISE and multi-claim withdraw",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	c1Peer := "fnd:r1:rB:F-001#1"
	c2Peer := "fnd:r1:rB:F-002#1"

	// (a) Generic REVISE MUST preserve open conflicts and MUST NOT converge!
	stRev, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-002#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stRev): %v", err)
	}
	if !slices.Equal(stRev.Thread.OpenConflictIDs, []string{c2Peer}) {
		t.Fatalf("expected OpenConflictIDs=[%s], got %v", c2Peer, stRev.Thread.OpenConflictIDs)
	}
	mode.Store("rebut_revise")
	rebRev, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        stRev.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut REVISE): %v", err)
	}
	if rebRev.Thread.Status == types.ThreadConverged {
		t.Fatalf("generic REVISE unexpectedly converged conflict thread: %+v", rebRev.Thread)
	}
	if !slices.Equal(rebRev.Thread.OpenConflictIDs, []string{c2Peer}) {
		t.Fatalf("generic REVISE cleared open conflict IDs! got=%v want=[%s]", rebRev.Thread.OpenConflictIDs, c2Peer)
	}
	lastRevMsg := rebRev.Thread.Messages[len(rebRev.Thread.Messages)-1]
	if len(lastRevMsg.ResolvedConflictIDs) != 0 {
		t.Fatalf("REVISE must not record ResolvedConflictIDs, got %v", lastRevMsg.ResolvedConflictIDs)
	}

	// (b) Same reviewer owns 2 open conflicts:
	stMulti, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud.AuditID,
		FindingIDs:      []string{"fnd:r1:rA:F-001#1", "fnd:r1:rA:F-002#1"},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start stMulti): %v", err)
	}
	if !slices.Equal(stMulti.Thread.OpenConflictIDs, []string{c1Peer, c2Peer}) {
		t.Fatalf("expected both open conflicts [%s %s], got %v", c1Peer, c2Peer, stMulti.Thread.OpenConflictIDs)
	}

	// (b1) Ambiguous withdrawal: mentions both in prose, freshly inspects and cites BOTH,
	// and omits target_finding_ids / resolved_conflict_ids -> BOTH conflicts MUST stay OPEN!
	mode.Store("rebut_withdraw_ambiguous")
	rebAmb, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        stMulti.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut ambiguous withdraw): %v", err)
	}
	if rebAmb.Thread.Status != types.ThreadOpen {
		t.Fatalf("ambiguous withdraw must keep thread OPEN, got %s", rebAmb.Thread.Status)
	}
	if !slices.Equal(rebAmb.Thread.OpenConflictIDs, []string{c1Peer, c2Peer}) {
		t.Fatalf("ambiguous withdraw without structured targets resolved conflicts unexpectedly! got=%v want=[%s %s]",
			rebAmb.Thread.OpenConflictIDs, c1Peer, c2Peer)
	}
	lastAmbMsg := rebAmb.Thread.Messages[len(rebAmb.Thread.Messages)-1]
	if len(lastAmbMsg.ResolvedConflictIDs) != 0 {
		t.Fatalf("ambiguous withdraw must record 0 ResolvedConflictIDs, got %v", lastAmbMsg.ResolvedConflictIDs)
	}

	// (b2) Partial withdrawal with explicit target_finding_ids=["F-002"] while prose mentions both
	// and fresh evidence + citations cover BOTH -> resolves ONLY c2Peer and preserves c1Peer!
	mode.Store("rebut_withdraw_target_f002")
	rebMulti, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        stMulti.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut withdraw F-002 via target_finding_ids): %v", err)
	}
	if rebMulti.Thread.Status != types.ThreadOpen {
		t.Fatalf("withdrawing 1 of 2 conflicts must keep thread OPEN, got %s", rebMulti.Thread.Status)
	}
	if !slices.Equal(rebMulti.Thread.OpenConflictIDs, []string{c1Peer}) {
		t.Fatalf("expected 1st conflict %s preserved open while %s resolved; got OpenConflictIDs=%v",
			c1Peer, c2Peer, rebMulti.Thread.OpenConflictIDs)
	}
	lastMultiMsg := rebMulti.Thread.Messages[len(rebMulti.Thread.Messages)-1]
	if !slices.Equal(lastMultiMsg.ResolvedConflictIDs, []string{c2Peer}) {
		t.Fatalf("expected ResolvedConflictIDs=[%s], got %v", c2Peer, lastMultiMsg.ResolvedConflictIDs)
	}

	// (b3) Resolving remaining c1Peer via explicit resolved_conflict_ids resolves it cleanly!
	mode.Store("rebut_resolve_c1_explicit")
	rebFinal, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        stMulti.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut resolve c1 via resolved_conflict_ids): %v", err)
	}
	if len(rebFinal.Thread.OpenConflictIDs) != 0 {
		t.Fatalf("expected all conflicts resolved after explicit resolved_conflict_ids, got %v", rebFinal.Thread.OpenConflictIDs)
	}
	lastFinalMsg := rebFinal.Thread.Messages[len(rebFinal.Thread.Messages)-1]
	if !slices.Equal(lastFinalMsg.ResolvedConflictIDs, []string{c1Peer}) {
		t.Fatalf("expected ResolvedConflictIDs=[%s], got %v", c1Peer, lastFinalMsg.ResolvedConflictIDs)
	}
}

func TestPhase3Batch1F004BackfillDecisionsOnProjectSyncAndAuditStaticSync(t *testing.T) {
	t.Parallel()
	setupUnsyncedDecidedWorkspace := func(t *testing.T) (*Service, string, string, string, string) {
		t.Helper()
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			".crossverify.yaml": "deny_globs:\n  - \"secret/**\"\n",
			"pkg/app.go":        "package pkg\nfunc Handle() string { return \"v1\" }\n",
			"secret/vault.go":   "package secret\nfunc Vault() string { return \"SECRET\" }\n",
		})
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "pkg/app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Issues in pkg/app.go and secret/vault.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-SAFE", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:2", Summary: "Handle returns static string"},
						{ID: "F-DENIED", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "secret/vault.go:2", Summary: "Vault issue"},
					},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		ctx := context.Background()

		aud, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Prior unsynced audit",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			Models:        []string{"claude-opus"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}

		decSafe, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    aud.AuditID,
			FindingIDs: []string{"fnd:r1:claude-opus:F-SAFE#1"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Fix pkg/app.go handler",
		})
		if err != nil || decSafe.Decision == nil {
			t.Fatalf("Decide(safe): resp=%+v err=%v", decSafe, err)
		}
		decDenied, err := svc.Decide(ctx, transport.DecideRequest{
			Action:     "record",
			AuditID:    aud.AuditID,
			FindingIDs: []string{"fnd:r1:claude-opus:F-DENIED#1"},
			Outcome:    types.DecisionAccept,
			Rationale:  "Denied path decision",
		})
		if err != nil || decDenied.Decision == nil {
			t.Fatalf("Decide(denied): resp=%+v err=%v", decDenied, err)
		}

		// Confirm unsynced Decide leaves ZERO files in knowledge/.
		knowledgeDir := filepath.Join(sessDir, "knowledge")
		if entries, rerr := os.ReadDir(knowledgeDir); rerr == nil && len(entries) > 0 {
			t.Fatalf("expected zero files in knowledge/ after unsynced Decide, got %v", entries)
		} else if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
			t.Fatalf("ReadDir(knowledge): %v", rerr)
		}

		// Remove prior lock files so we also assert artifact-free backfill touches zero session locks.
		for _, dir := range []string{sessDir, filepath.Join(sessDir, "collab")} {
			entries, _ := os.ReadDir(dir)
			for _, e := range entries {
				if strings.HasSuffix(e.Name(), ".lock") {
					_ = os.Remove(filepath.Join(dir, e.Name()))
				}
			}
		}

		return svc, ws, sessDir, aud.AuditID, fmt.Sprintf("decision:%s:%s", aud.AuditID, decSafe.Decision.ID) + "|" + fmt.Sprintf("decision:%s:%s", aud.AuditID, decDenied.Decision.ID)
	}

	assertBackfilledGraph := func(t *testing.T, svc *Service, ws, sessDir, priorAuditID, safeNodeID, deniedNodeID string) {
		t.Helper()
		_, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		rec, err := svc.KnowledgeStore().Load(wsHash)
		if err != nil || rec == nil || rec.Graph == nil {
			t.Fatalf("KnowledgeStore.Load: err=%v rec=%+v", err, rec)
		}
		node, ok := rec.Graph.Nodes[safeNodeID]
		if !ok || node.Kind != types.NodeDecision {
			t.Fatalf("expected backfilled NodeDecision %q in graph, got ok=%v node=%+v", safeNodeID, ok, node)
		}
		var sawEdge bool
		for _, e := range rec.Graph.Edges {
			if e.Kind == types.EdgeDecidedFor && e.FromID == safeNodeID && e.ToID == "file:pkg/app.go" {
				sawEdge = true
				break
			}
		}
		if !sawEdge {
			t.Fatalf("expected backfilled EdgeDecidedFor from %s to file:pkg/app.go, got %+v", safeNodeID, rec.Graph.Edges)
		}
		if _, leaked := rec.Graph.Nodes[deniedNodeID]; leaked {
			t.Fatalf("denied decision %q was unexpectedly backfilled into graph", deniedNodeID)
		}
		for _, lockPath := range []string{
			filepath.Join(sessDir, priorAuditID+".lock"),
			filepath.Join(sessDir, "collab", priorAuditID+".lock"),
		} {
			if _, serr := os.Stat(lockPath); !errors.Is(serr, os.ErrNotExist) {
				t.Fatalf("backfill unexpectedly created lock file %s", lockPath)
			}
		}
	}

	t.Run("project_sync_backfills_prior_decisions_without_locks", func(t *testing.T) {
		svc, ws, sessDir, priorAuditID, pair := setupUnsyncedDecidedWorkspace(t)
		parts := strings.SplitN(pair, "|", 2)
		safeNodeID, deniedNodeID := parts[0], parts[1]

		if _, err := svc.Project(context.Background(), transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, nil); err != nil {
			t.Fatalf("Project(sync): %v", err)
		}
		assertBackfilledGraph(t, svc, ws, sessDir, priorAuditID, safeNodeID, deniedNodeID)
	})

	t.Run("audit_static_sync_backfills_prior_decisions_without_locks", func(t *testing.T) {
		svc, ws, sessDir, priorAuditID, pair := setupUnsyncedDecidedWorkspace(t)
		parts := strings.SplitN(pair, "|", 2)
		safeNodeID, deniedNodeID := parts[0], parts[1]

		if _, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath:     ws,
			Objective:         "Audit static sync backfill",
			AuditType:         types.AuditCodeDelivery,
			DeliveryMode:      types.DeliveryPreCommit,
			Models:            []string{"claude-opus"},
			UseKnowledgeGraph: boolPtr(true),
			CallerFamily:      "google",
			WaitSeconds:       intPtr(10),
		}, "", nil); err != nil {
			t.Fatalf("StartAudit(UseKnowledgeGraph=true): %v", err)
		}
		assertBackfilledGraph(t, svc, ws, sessDir, priorAuditID, safeNodeID, deniedNodeID)
	})
}

func TestPhase3Batch1F003SharedPeerConflictPreservedOnSingleClaimWithdraw(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	authLines := []string{
		"package auth",
		"func CheckCSRF(hdr string) bool { return hdr != \"\" }",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad",
		"func ValidateSig(sig string) bool { return sig != \"\" }",
	}
	initTestGitWorkspace(t, ws, map[string]string{
		"auth.go": strings.Join(authLines, "\n") + "\n",
	})
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mode atomic.Value
	mode.Store("init")
	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			evAll := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 29)}
			evClaim2 := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 25, 29)}
			evClaim1 := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 5)}
			switch mode.Load().(string) {
			case "init":
				if req.ReviewerAlias == "rA" {
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rA two severe defects sharing peer dispute",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Must-fix: CSRF check in CheckCSRF is broken"},
							{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:29", Summary: "Must-fix: token signature validation is broken"},
						},
					}
					return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "rB asserts auth.go checks are safe",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "auth.go:2", Summary: "False positive: CheckCSRF and ValidateSig are safe"},
					},
				}
				return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)

			case "rebut_withdraw_claim2":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "Withdrawing claim-2 after inspecting auth.go:29; claim-1 remains open.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:29"},
					TargetFindingIDs:  []string{"fnd:r1:rA:F-002#1"},
				}, evClaim2, nil)

			case "rebut_withdraw_claim1":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "Now withdrawing claim-1 after inspecting auth.go:2.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:2"},
					TargetFindingIDs:  []string{"fnd:r1:rA:F-001#1"},
				}, evClaim1, nil)

			default:
				return engine.RoundOutcome{}, fmt.Errorf("unexpected mode %q", mode.Load())
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	aud, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Batch 1 F-003 shared peer conflict preservation",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	claim1 := "fnd:r1:rA:F-001#1"
	claim2 := "fnd:r1:rA:F-002#1"
	peerX := "fnd:r1:rB:F-001#1"

	// Ensure CollabState is ingested and wire both claim1 and claim2 to share the SAME peerX conflict.
	if _, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: aud.AuditID}); err != nil {
		t.Fatalf("Findings(list): %v", err)
	}
	if _, err := svc.collabStore.UpdateTx(aud.AuditID, func(st *persistence.CollabState) error {
		e1 := st.Enrichments[claim1]
		e1.ConflictWithFindingIDs = []string{peerX}
		st.Enrichments[claim1] = e1

		e2 := st.Enrichments[claim2]
		e2.ConflictWithFindingIDs = []string{peerX}
		st.Enrichments[claim2] = e2

		ep := st.Enrichments[peerX]
		ep.ConflictWithFindingIDs = []string{claim1, claim2}
		st.Enrichments[peerX] = ep
		return nil
	}); err != nil {
		t.Fatalf("seed shared peer conflict edges: %v", err)
	}

	st, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud.AuditID,
		FindingIDs:      []string{claim1, claim2, peerX},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start): %v", err)
	}
	wantInitOpen := []string{claim1, claim2, peerX}
	slices.Sort(wantInitOpen)
	if !slices.Equal(st.Thread.OpenConflictIDs, wantInitOpen) {
		t.Fatalf("expected initial OpenConflictIDs=%v, got %v", wantInitOpen, st.Thread.OpenConflictIDs)
	}

	// Withdraw ONLY claim2 explicitly via TargetFindingIDs -> claim2 removed, BOTH claim1 and peerX MUST remain!
	mode.Store("rebut_withdraw_claim2")
	reb1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        st.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut withdraw claim2): %v", err)
	}
	if reb1.Thread.Status != types.ThreadOpen {
		t.Fatalf("expected thread to remain OPEN while claim1<->peerX is unresolved, got %s", reb1.Thread.Status)
	}
	wantAfterClaim2 := []string{claim1, peerX}
	slices.Sort(wantAfterClaim2)
	if !slices.Equal(reb1.Thread.OpenConflictIDs, wantAfterClaim2) {
		t.Fatalf("expected OpenConflictIDs=%v (claim1 & peerX preserved), got %v", wantAfterClaim2, reb1.Thread.OpenConflictIDs)
	}
	lastMsg1 := reb1.Thread.Messages[len(reb1.Thread.Messages)-1]
	if !slices.Equal(lastMsg1.ResolvedConflictIDs, []string{claim2}) {
		t.Fatalf("expected ResolvedConflictIDs=[%s], got %v", claim2, lastMsg1.ResolvedConflictIDs)
	}

	// Withdrawing remaining claim1 finally resolves BOTH claim1 and peerX, converging cleanly.
	mode.Store("rebut_withdraw_claim1")
	reb2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        st.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut withdraw claim1): %v", err)
	}
	if len(reb2.Thread.OpenConflictIDs) != 0 || reb2.Thread.Status != types.ThreadConverged {
		t.Fatalf("expected OpenConflictIDs empty and ThreadConverged after withdrawing remaining claim1, got open=%v status=%s",
			reb2.Thread.OpenConflictIDs, reb2.Thread.Status)
	}
}

func TestPhase3Batch1F004WithdrawnFindingsPersistedAcrossTurnsWhenPeerOmitted(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	authLines := []string{
		"package auth",
		"func CheckCSRF(hdr string) bool { return hdr != \"\" }",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad",
		"func ValidateSig(sig string) bool { return sig != \"\" }",
	}
	initTestGitWorkspace(t, ws, map[string]string{
		"auth.go": strings.Join(authLines, "\n") + "\n",
	})
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mode atomic.Value
	mode.Store("init")
	cfg := phase2TwoReviewerConfig()
	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			evAll := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 29)}
			evClaim2 := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 25, 29)}
			switch mode.Load().(string) {
			case "init":
				if req.ReviewerAlias == "rA" {
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rA two claims sharing peer C",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Must-fix: CSRF check in CheckCSRF is broken"},
							{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:29", Summary: "Must-fix: token signature validation is broken"},
						},
					}
					return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)
				}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "rB asserts auth.go checks are safe",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "auth.go:2", Summary: "False positive: CheckCSRF and ValidateSig are safe"},
					},
				}
				return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)

			case "rebut_withdraw_claimA":
				// Reuse evAll (already recorded in Round 1) so Turn 1 proves withdrawn novelty prevents zero-novelty stall!
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "Withdrawing claim A after verifying auth.go:2; claim B remains open.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:2"},
					TargetFindingIDs:  []string{"fnd:r1:rA:F-001#1"},
				}, evAll, nil)

			case "rebut_withdraw_claimB":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "Now withdrawing claim B after verifying auth.go:29; peer conflict C resolved.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:29"},
					TargetFindingIDs:  []string{"fnd:r1:rA:F-002#1"},
				}, evClaim2, nil)

			default:
				return engine.RoundOutcome{}, fmt.Errorf("unexpected mode %q", mode.Load())
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	aud, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath: ws,
		Objective:     "Batch 1 F-004 withdrawn findings persisted when peer C omitted",
		AuditType:     types.AuditCodeDelivery,
		DeliveryMode:  types.DeliveryPreCommit,
		Models:        []string{"rA", "rB"},
		CallerFamily:  "google",
		WaitSeconds:   intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	claimA := "fnd:r1:rA:F-001#1"
	claimB := "fnd:r1:rA:F-002#1"
	peerC := "fnd:r1:rB:F-001#1"

	if _, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: aud.AuditID}); err != nil {
		t.Fatalf("Findings(list): %v", err)
	}
	if _, err := svc.collabStore.UpdateTx(aud.AuditID, func(st *persistence.CollabState) error {
		eA := st.Enrichments[claimA]
		eA.ConflictWithFindingIDs = []string{peerC}
		st.Enrichments[claimA] = eA

		eB := st.Enrichments[claimB]
		eB.ConflictWithFindingIDs = []string{peerC}
		st.Enrichments[claimB] = eB

		eC := st.Enrichments[peerC]
		eC.ConflictWithFindingIDs = []string{claimA, claimB}
		st.Enrichments[peerC] = eC
		return nil
	}); err != nil {
		t.Fatalf("seed shared peer conflict edges: %v", err)
	}

	// Start thread selecting ONLY [A, B] (peer C omitted from FindingIDs!).
	st, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud.AuditID,
		FindingIDs:      []string{claimA, claimB},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start): %v", err)
	}
	if !slices.Equal(st.Thread.OpenConflictIDs, []string{peerC}) {
		t.Fatalf("expected initial OpenConflictIDs=[%s], got %v", peerC, st.Thread.OpenConflictIDs)
	}

	// Turn 1: withdraw A -> A persisted in WithdrawnFindingIDs, C stays in OpenConflictIDs, thread remains OPEN (did NOT stall!).
	mode.Store("rebut_withdraw_claimA")
	reb1, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        st.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut withdraw A): %v", err)
	}
	if reb1.Thread.Status != types.ThreadOpen {
		t.Fatalf("expected thread to remain OPEN after partial withdrawal of A, got status=%s reason=%q", reb1.Thread.Status, reb1.Thread.StopReason)
	}
	if !slices.Equal(reb1.Thread.WithdrawnFindingIDs, []string{claimA}) {
		t.Fatalf("expected WithdrawnFindingIDs=[%s], got %v", claimA, reb1.Thread.WithdrawnFindingIDs)
	}
	if !slices.Equal(reb1.Thread.OpenConflictIDs, []string{peerC}) {
		t.Fatalf("expected OpenConflictIDs=[%s] after Turn 1, got %v", peerC, reb1.Thread.OpenConflictIDs)
	}

	// Turn 2: withdraw B -> B added to WithdrawnFindingIDs, C cleared from OpenConflictIDs, thread converges cleanly!
	mode.Store("rebut_withdraw_claimB")
	reb2, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        st.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut withdraw B): %v", err)
	}
	wantWithdrawn := []string{claimA, claimB}
	slices.Sort(wantWithdrawn)
	if !slices.Equal(reb2.Thread.WithdrawnFindingIDs, wantWithdrawn) {
		t.Fatalf("expected WithdrawnFindingIDs=%v, got %v", wantWithdrawn, reb2.Thread.WithdrawnFindingIDs)
	}
	if len(reb2.Thread.OpenConflictIDs) != 0 || reb2.Thread.Status != types.ThreadConverged {
		t.Fatalf("expected OpenConflictIDs cleared and ThreadConverged after Turn 2, got open=%v status=%s",
			reb2.Thread.OpenConflictIDs, reb2.Thread.Status)
	}
}

func TestPhase3Batch1F005ReconcileConcurrentDecisionsOnFirstGraphPublish(t *testing.T) {
	t.Parallel()
	setupUnsyncedAudit := func(t *testing.T) (*Service, string, string, string) {
		t.Helper()
		ws := t.TempDir()
		initTestGitWorkspace(t, ws, map[string]string{
			"pkg/app.go": "package pkg\nfunc Handle() string { return \"v1\" }\n",
		})
		sessDir := t.TempDir()
		store, err := session.NewStore(sessDir)
		if err != nil {
			t.Fatalf("NewStore: %v", err)
		}

		reg := engine.NewRegistry()
		reg.Register(&fakeEngine{
			handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
				ev := []types.FileEvidence{testFileEvidence(t, ws, "pkg/app.go", 1, 2)}
				res := &types.RoundResult{
					Verdict:            types.VerdictFail,
					Summary:            "Issue in pkg/app.go",
					DerivedInvariants:  testPassInvariants(),
					Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "PARTIAL", Evidence: "pkg/app.go:1"}},
					Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
					Findings: []types.Finding{
						{ID: "F-CONC", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "pkg/app.go:2", Summary: "Handle returns static string"},
					},
				}
				return fakeValidatedOutcome(req, res, ev, testPassCmds(), nil, nil)
			},
		})

		svc := New(testConfig(), store, reg, prompts.NewBuilder(""))
		aud, err := svc.StartAudit(context.Background(), transport.StartAuditRequest{
			WorkspacePath: ws,
			Objective:     "Unsynced workspace prior audit",
			AuditType:     types.AuditCodeDelivery,
			DeliveryMode:  types.DeliveryPreCommit,
			Models:        []string{"claude-opus"},
			CallerFamily:  "google",
			WaitSeconds:   intPtr(10),
		}, "", nil)
		if err != nil {
			t.Fatalf("StartAudit: %v", err)
		}
		return svc, ws, sessDir, aud.AuditID
	}

	assertDecisionIndexed := func(t *testing.T, svc *Service, ws, priorAuditID, decID string) {
		t.Helper()
		_, wsHash, err := config.WorkspaceIdentity(ws)
		if err != nil {
			t.Fatalf("WorkspaceIdentity: %v", err)
		}
		rec, err := svc.KnowledgeStore().Load(wsHash)
		if err != nil || rec == nil || rec.Graph == nil {
			t.Fatalf("KnowledgeStore.Load: err=%v rec=%+v", err, rec)
		}
		wantNodeID := fmt.Sprintf("decision:%s:%s", priorAuditID, decID)
		node, ok := rec.Graph.Nodes[wantNodeID]
		if !ok || node.Kind != types.NodeDecision {
			t.Fatalf("expected reconciled NodeDecision %q in graph, got ok=%v node=%+v", wantNodeID, ok, node)
		}
		var sawEdge bool
		for _, e := range rec.Graph.Edges {
			if e.Kind == types.EdgeDecidedFor && e.FromID == wantNodeID && e.ToID == "file:pkg/app.go" {
				sawEdge = true
				break
			}
		}
		if !sawEdge {
			t.Fatalf("expected reconciled EdgeDecidedFor from %s to file:pkg/app.go, got %+v", wantNodeID, rec.Graph.Edges)
		}
	}

	t.Run("project_sync_reconciles_concurrent_decision_on_first_publish", func(t *testing.T) {
		svc, ws, sessDir, priorAuditID := setupUnsyncedAudit(t)
		ctx := context.Background()

		var (
			once          sync.Once
			concurrentDec *types.DecisionRecord
			decideErr     error
		)
		svc.intel.setOnAfterInitialBackfillCollect(func() {
			once.Do(func() {
				resp, derr := svc.Decide(ctx, transport.DecideRequest{
					Action:     "record",
					AuditID:    priorAuditID,
					FindingIDs: []string{"fnd:r1:claude-opus:F-CONC#1"},
					Outcome:    types.DecisionAccept,
					Rationale:  "Concurrent decision during initial sync",
				})
				if derr != nil || resp == nil || resp.Decision == nil {
					decideErr = fmt.Errorf("Decide failed: resp=%+v err=%v", resp, derr)
					return
				}
				concurrentDec = resp.Decision
				knowledgeDir := filepath.Join(sessDir, "knowledge")
				if entries, rerr := os.ReadDir(knowledgeDir); rerr == nil && len(entries) > 0 {
					decideErr = fmt.Errorf("expected zero files in knowledge/ after unsynced Decide, got %v", entries)
				} else if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					decideErr = fmt.Errorf("ReadDir(knowledge): %w", rerr)
				}
			})
		})
		defer svc.intel.setOnAfterInitialBackfillCollect(nil)

		if _, err := svc.Project(ctx, transport.ProjectRequest{
			Action:        transport.ProjectActionSync,
			WorkspacePath: ws,
		}, nil); err != nil {
			t.Fatalf("Project(sync): %v", err)
		}
		if decideErr != nil {
			t.Fatalf("concurrent Decide check failed: %v", decideErr)
		}
		if concurrentDec == nil {
			t.Fatal("hook did not commit concurrent decision")
		}
		assertDecisionIndexed(t, svc, ws, priorAuditID, concurrentDec.ID)
	})

	t.Run("audit_static_sync_reconciles_concurrent_decision_on_first_publish", func(t *testing.T) {
		svc, ws, sessDir, priorAuditID := setupUnsyncedAudit(t)
		ctx := context.Background()

		var (
			once          sync.Once
			concurrentDec *types.DecisionRecord
			decideErr     error
		)
		svc.intel.setOnAfterInitialBackfillCollect(func() {
			once.Do(func() {
				resp, derr := svc.Decide(ctx, transport.DecideRequest{
					Action:     "record",
					AuditID:    priorAuditID,
					FindingIDs: []string{"fnd:r1:claude-opus:F-CONC#1"},
					Outcome:    types.DecisionAccept,
					Rationale:  "Concurrent decision during audit static sync",
				})
				if derr != nil || resp == nil || resp.Decision == nil {
					decideErr = fmt.Errorf("Decide failed: resp=%+v err=%v", resp, derr)
					return
				}
				concurrentDec = resp.Decision
				knowledgeDir := filepath.Join(sessDir, "knowledge")
				if entries, rerr := os.ReadDir(knowledgeDir); rerr == nil && len(entries) > 0 {
					decideErr = fmt.Errorf("expected zero files in knowledge/ after unsynced Decide, got %v", entries)
				} else if rerr != nil && !errors.Is(rerr, os.ErrNotExist) {
					decideErr = fmt.Errorf("ReadDir(knowledge): %w", rerr)
				}
			})
		})
		defer svc.intel.setOnAfterInitialBackfillCollect(nil)

		if _, err := svc.StartAudit(ctx, transport.StartAuditRequest{
			WorkspacePath:     ws,
			Objective:         "Audit static sync concurrent decision reconciliation",
			AuditType:         types.AuditCodeDelivery,
			DeliveryMode:      types.DeliveryPreCommit,
			Models:            []string{"claude-opus"},
			UseKnowledgeGraph: boolPtr(true),
			CallerFamily:      "google",
			WaitSeconds:       intPtr(10),
		}, "", nil); err != nil {
			t.Fatalf("StartAudit(UseKnowledgeGraph=true): %v", err)
		}
		if decideErr != nil {
			t.Fatalf("concurrent Decide check failed: %v", decideErr)
		}
		if concurrentDec == nil {
			t.Fatal("hook did not commit concurrent decision")
		}
		assertDecisionIndexed(t, svc, ws, priorAuditID, concurrentDec.ID)
	})
}

func TestPhase3Batch1F004WithdrawalPreservesActivePeerToPeerConflict(t *testing.T) {
	t.Parallel()
	ws := t.TempDir()
	authLines := []string{
		"package auth",
		"func CheckCSRF(hdr string) bool { return hdr != \"\" }",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad",
		"func CheckOrigin(origin string) bool { return origin != \"\" }",
		"// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad", "// pad",
		"// pad", "// pad", "// pad", "// pad", "// pad",
		"func ValidateSig(sig string) bool { return sig != \"\" }",
	}
	initTestGitWorkspace(t, ws, map[string]string{
		"auth.go": strings.Join(authLines, "\n") + "\n",
	})
	sessDir := t.TempDir()
	store, err := session.NewStore(sessDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	var mode atomic.Value
	mode.Store("init")
	cfg := config.DefaultConfig()
	cfg.Models = []types.ModelConfig{
		{Alias: "rA", Family: "anthropic", Engine: "magpie-api", Model: "claude/claude-opus-4-6", APIFormat: "openai_chat"},
		{Alias: "rB", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4", APIFormat: "openai_chat"},
		{Alias: "rC", Family: "google", Engine: "magpie-api", Model: "google/gemini-2.5-pro", APIFormat: "openai_chat"},
	}
	cfg.Defaults.ReviewerCount = 3

	reg := engine.NewRegistry()
	reg.Register(&fakeEngine{
		handler: func(ctx context.Context, req engine.RoundRequest, onProgress engine.ProgressCallback) (engine.RoundOutcome, error) {
			evAll := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 29)}
			evClaimA := []types.FileEvidence{testFileEvidence(t, ws, "auth.go", 1, 5)}
			switch mode.Load().(string) {
			case "init":
				switch req.ReviewerAlias {
				case "rA":
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rA flags CSRF defect",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:2"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:2", Summary: "Must-fix: CheckCSRF allows spoofed header"},
						},
					}
					return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)
				case "rB":
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rB asserts auth checks are safe",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:15"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "auth.go:15", Summary: "False positive: CheckOrigin handles validation safely"},
						},
					}
					return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)
				default:
					res := &types.RoundResult{
						Verdict:            types.VerdictFail,
						Summary:            "rC flags ValidateSig defect",
						DerivedInvariants:  testPassInvariants(),
						Stage1PlanChecks:   []types.Stage1Check{{Requirement: "auth", Status: "PARTIAL", Evidence: "auth.go:29"}},
						Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
						Findings: []types.Finding{
							{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "auth.go:29", Summary: "Must-fix: ValidateSig lacks HMAC verification"},
						},
					}
					return fakeValidatedOutcome(req, res, evAll, testPassCmds(), nil, nil)
				}

			case "rebut_withdraw_claimA":
				return fakeValidatedDebateOutcome(req, &collab.DebateTurnOutput{
					Stance:            types.StanceWithdraw,
					Content:           "Withdrawing claim A after verifying auth.go:2 directly; peer conflict B<->C remains active.",
					ConclusionChanged: true,
					CitedLocations:    []string{"auth.go:2"},
					TargetFindingIDs:  []string{"fnd:r1:rA:F-001#1"},
				}, evClaimA, nil)

			default:
				return engine.RoundOutcome{}, fmt.Errorf("unexpected mode %q", mode.Load())
			}
		},
	})

	svc := New(cfg, store, reg, prompts.NewBuilder(""))
	ctx := context.Background()

	aud, err := svc.StartAudit(ctx, transport.StartAuditRequest{
		WorkspacePath:   ws,
		Objective:       "Batch 1 F-004 withdrawal preserves active peer-to-peer conflict",
		AuditType:       types.AuditCodeDelivery,
		DeliveryMode:    types.DeliveryPreCommit,
		Models:          []string{"rA", "rB", "rC"},
		CallerFamily:    "anthropic",
		AllowSameFamily: true,
		WaitSeconds:     intPtr(10),
	}, "", nil)
	if err != nil {
		t.Fatalf("StartAudit: %v", err)
	}

	claimA := "fnd:r1:rA:F-001#1"
	peerB := "fnd:r1:rB:F-001#1"
	peerC := "fnd:r1:rC:F-001#1"

	if _, err := svc.Findings(ctx, transport.FindingsRequest{Action: "list", AuditID: aud.AuditID}); err != nil {
		t.Fatalf("Findings(list): %v", err)
	}
	if _, err := svc.collabStore.UpdateTx(aud.AuditID, func(st *persistence.CollabState) error {
		eA := st.Enrichments[claimA]
		eA.ConflictWithFindingIDs = []string{peerB, peerC}
		st.Enrichments[claimA] = eA

		eB := st.Enrichments[peerB]
		eB.ConflictWithFindingIDs = []string{claimA, peerC}
		st.Enrichments[peerB] = eB

		eC := st.Enrichments[peerC]
		eC.ConflictWithFindingIDs = []string{claimA, peerB}
		st.Enrichments[peerC] = eC
		return nil
	}); err != nil {
		t.Fatalf("seed triangle conflict edges A<->B<->C: %v", err)
	}

	// Start thread selecting ONLY [A] where A conflicts with [B, C] and B conflicts with C.
	st, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "start",
		AuditID:         aud.AuditID,
		FindingIDs:      []string{claimA},
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(start): %v", err)
	}
	wantPeers := []string{peerB, peerC}
	slices.Sort(wantPeers)
	if !slices.Equal(st.Thread.OpenConflictIDs, wantPeers) {
		t.Fatalf("expected initial OpenConflictIDs=%v, got %v", wantPeers, st.Thread.OpenConflictIDs)
	}

	// Reviewer rA withdraws A with fresh evidence + citation + TargetFindingIDs=[A].
	// Both B and C MUST remain in OpenConflictIDs and thread MUST NOT converge!
	mode.Store("rebut_withdraw_claimA")
	reb, err := svc.Discuss(ctx, transport.DiscussRequest{
		Action:          "rebut",
		AuditID:         aud.AuditID,
		ThreadID:        st.Thread.ID,
		TargetReviewers: []string{"rA"},
	}, nil)
	if err != nil {
		t.Fatalf("Discuss(rebut withdraw A): %v", err)
	}
	if !slices.Equal(reb.Thread.WithdrawnFindingIDs, []string{claimA}) {
		t.Fatalf("expected WithdrawnFindingIDs=[%s], got %v", claimA, reb.Thread.WithdrawnFindingIDs)
	}
	if !slices.Equal(reb.Thread.OpenConflictIDs, wantPeers) {
		t.Fatalf("expected BOTH peer conflicts %v to remain in OpenConflictIDs after withdrawing A, got %v", wantPeers, reb.Thread.OpenConflictIDs)
	}
	if reb.Thread.Status == types.ThreadConverged {
		t.Fatalf("thread MUST NOT converge while peer-to-peer conflict B<->C remains open, got status=%s", reb.Thread.Status)
	}

	// Verifier finalization path (resolveVerifiedConflicts) MUST also preserve B and C.
	csAfter, err := svc.collabStore.Load(aud.AuditID)
	if err != nil {
		t.Fatalf("Load collab state: %v", err)
	}
	resolvedV, remainingV := resolveVerifiedConflicts(reb.Thread.OpenConflictIDs, reb.Thread.FindingIDs, collectPriorResolvedConflictIDs(*reb.Thread), csAfter.Enrichments)
	if len(resolvedV) != 0 || !slices.Equal(remainingV, wantPeers) {
		t.Fatalf("expected resolveVerifiedConflicts to keep %v open, got resolved=%v remaining=%v", wantPeers, resolvedV, remainingV)
	}
}
