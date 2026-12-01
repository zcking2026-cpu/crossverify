package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/types"
)

func groundedPassResult(evLoc string) *types.RoundResult {
	return &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "inv", SourceRef: evLoc}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "req", Status: "IMPLEMENTED", Evidence: evLoc}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
}

func TestV11Rule1AtomicRollbackClosureDowngradeRelocationOwnership(t *testing.T) {
	prior := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "", Location: "internal/auth.go:200"},
	}

	// 1. Combined OPEN/HIGH -> FIXED/LOW without reading line 200 (only read lines 1..10!) MUST revert BOTH status AND severity!
	res1 := groundedPassResult("internal/auth.go:5")
	res1.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "internal/auth.go:200"}}
	out1 := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      prior,
		InspectedEvidence:  []types.FileEvidence{{Path: "internal/auth.go", StartLine: 1, EndLine: 10, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             res1,
	})
	if !out1.NeedsRule1Retry || out1.Result.Verdict != types.VerdictFail {
		t.Fatalf("expected Rule 1 retry + FAIL for out-of-range read, got %+v", out1)
	}
	if out1.Result.Findings[0].Status != types.StatusOpen || out1.Result.Findings[0].Severity != types.SeverityHigh {
		t.Fatalf("expected atomic rollback to OPEN/HIGH, got %+v", out1.Result.Findings[0])
	}

	// 2. Unverified location relocation at unchanged status/severity reverts Location.
	res2 := groundedPassResult("internal/other.go:1")
	res2.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/other.go:1"}}
	out2 := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      prior,
		InspectedEvidence:  []types.FileEvidence{{Path: "internal/other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             res2,
	})
	if !out2.NeedsRule1Retry || out2.Result.Findings[0].Location != "internal/auth.go:200" {
		t.Fatalf("expected location relocation rollback to internal/auth.go:200, got %+v", out2.Result.Findings[0])
	}

	// 3. Unverified OptionID reassignment ("" -> "A") reverts OptionID = "".
	res3 := groundedPassResult("internal/auth.go:200")
	res3.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "internal/auth.go:200"}}
	out3 := EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result:           res3,
	})
	if !out3.NeedsRule1Retry || out3.Result.Findings[0].OptionID != "" {
		t.Fatalf("expected OptionID rollback to empty string, got %+v", out3.Result.Findings[0])
	}

	// 4. Reading lines 195..210 verifies internal/auth.go:200 and clears Rule 1!
	res4 := groundedPassResult("internal/auth.go:200")
	res4.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "internal/auth.go:200"}}
	out4 := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      prior,
		InspectedEvidence:  []types.FileEvidence{{Path: "internal/auth.go", StartLine: 195, EndLine: 210, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             res4,
	})
	if out4.NeedsRule1Retry || out4.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS with overlapping range evidence, got %+v", out4)
	}
}

func TestV11AnchorNormalizationWorkspacePathsAndPriorFailedCommands(t *testing.T) {
	ws := t.TempDir()
	srcDir := filepath.Join(ws, "internal")
	_ = os.MkdirAll(srcDir, 0o755)
	authAbs := filepath.Join(srcDir, "auth.go")
	_ = os.WriteFile(authAbs, []byte("package internal\n"), 0o600)

	// 1. Anchor #L42-L50 and workspace-absolute path both resolve canonically in Rule 1.
	res := groundedPassResult("internal/auth.go#L42-L50")
	res.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: authAbs + "#L42-L50"}}
	out := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      ws,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go#L42-L50"}},
		InspectedEvidence:  []types.FileEvidence{{Path: "internal/auth.go", StartLine: 40, EndLine: 60, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             res,
	})
	if out.NeedsRule1Retry || out.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected #L anchor + workspace absolute path PASS, got %+v", out)
	}

	// 2. Distant #L10 vs #L200 in same file must NOT falsely correlate as multi-model consensus!
	syn := SynthesizeMultiModelForWorkspace(map[string]*types.RoundResult{
		"m1": {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go#L10"}}},
		"m2": {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go#L200"}}},
	}, []string{"m1", "m2"}, nil, ws, nil)
	if len(syn.ConsensusIssues) != 0 || len(syn.SingleModelCatches) != 2 {
		t.Fatalf("distant #L anchors should not correlate as consensus: %+v", syn)
	}

	// 3. PriorFailedCommands requires identical CommandID AND argv; mismatched argv stays FAIL!
	resCmd := groundedPassResult("internal/auth.go:1")
	resCmd.Stage2CodeAndTests.CommandsRun = []types.ExecutedCommandResult{
		{CommandID: "test", Command: []string{"echo", "ok"}, Status: "executed", ExitCode: 0},
	}
	outCmdFail := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		WorkspaceRoot:       ws,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: []types.ExecutedCommandResult{{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1}},
		TrustedCommands:     map[string]types.VerifyCommand{"test": {Cmd: []string{"go", "test", "./..."}}},
		InspectedEvidence:   []types.FileEvidence{{Path: "internal/auth.go", StartLine: 1, EndLine: 10, Source: "read_file"}},
		Result:              resCmd,
	})
	if outCmdFail.Result.Verdict != types.VerdictFail {
		t.Fatalf("different argv under same command_id must NOT clear PriorFailedCommands: %+v", outCmdFail)
	}

	// 4. BudgetExhausted downgrades PASS -> FAIL; self-asserted SOLID with 0 commands blocks PASS.
	resBud := groundedPassResult("internal/auth.go:1")
	outBud := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: "internal/auth.go", StartLine: 1, EndLine: 10, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		BudgetExhausted:    true,
		Result:             resBud,
	})
	if outBud.Result.Verdict != types.VerdictFail {
		t.Fatalf("BudgetExhausted=true must block PASS, got %+v", outBud)
	}
}

func TestV11OptionSelectionGateAndMultiModelDisagreement(t *testing.T) {
	evs := []types.FileEvidence{
		{Path: "internal/router.go", StartLine: 1, EndLine: 50, Source: "read_file"},
		{Path: "internal/store.go", StartLine: 1, EndLine: 50, Source: "read_file"},
	}

	// 1. Valid PASS: complete roster, range-verified evidence, viable recommended B, blocking finding strictly on rejected A!
	resPass := &types.RoundResult{
		Verdict: types.VerdictPass,
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "B",
			Rationale:         "Option B avoids lock contention",
			Options: []types.OptionAssessment{
				{OptionID: "A", Title: "Opt A", Feasibility: "INFEASIBLE", Dealbreakers: []string{"breaks router"}, CodebaseEvidence: []string{"internal/router.go:10"}},
				{OptionID: "B", Title: "Opt B", Feasibility: "VIABLE", Pros: []string{"clean"}, CodebaseEvidence: []string{"internal/store.go:20"}},
			},
		},
		Findings: []types.Finding{
			{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "internal/router.go:10"},
		},
	}
	outPass := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  evs,
		Result:             resPass,
	})
	if outPass.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected option_selection PASS when blocker belongs strictly to rejected option A, got %+v", outPass)
	}

	// 2. Shared HIGH finding (OptionID == "") MUST block PASS!
	resShared := *resPass
	resShared.Findings = []types.Finding{
		{ID: "F-002", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "", Location: "internal/store.go:20"},
	}
	outShared := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  evs,
		Result:             &resShared,
	})
	if outShared.Result.Verdict != types.VerdictFail {
		t.Fatalf("shared HIGH finding must block option_selection PASS, got %+v", outShared)
	}

	// 3. Recommended option with non-empty Dealbreakers MUST NOT PASS!
	resDeal := &types.RoundResult{
		Verdict: types.VerdictPass,
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "B",
			Options: []types.OptionAssessment{
				{OptionID: "A", Feasibility: "RISKY", CodebaseEvidence: []string{"internal/router.go:10"}},
				{OptionID: "B", Feasibility: "RISKY", Dealbreakers: []string{"data loss risk"}, CodebaseEvidence: []string{"internal/store.go:20"}},
			},
		},
	}
	outDeal := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  evs,
		Result:             resDeal,
	})
	if outDeal.Result.Verdict != types.VerdictFail {
		t.Fatalf("recommended option with Dealbreakers must fail PASS, got %+v", outDeal)
	}

	// 4. Multi-model recommendation split (m1 picks A, m2 picks B, both PASS) -> ESCALATE + Disagreement!
	synSplit := SynthesizeMultiModelForWorkspace(map[string]*types.RoundResult{
		"m1": {Verdict: types.VerdictPass, OptionEvaluation: &types.OptionEvaluation{RecommendedOption: "A"}},
		"m2": {Verdict: types.VerdictPass, OptionEvaluation: &types.OptionEvaluation{RecommendedOption: "B"}},
	}, []string{"m1", "m2"}, nil, "", map[string]string{"m1": "codex/gpt-6.2-sol", "m2": "agy-cli/gemini-4-neon"})
	if synSplit.AggregateVerdict != types.VerdictEscalate || len(synSplit.DirectDisagreements) == 0 || synSplit.DirectDisagreements[0].Area != "recommended_option" {
		t.Fatalf("expected recommended_option disagreement + ESCALATE, got %+v", synSplit)
	}

	// 5. Duplicate effective failover model across two slots -> ESCALATE + duplicate_effective_model!
	synDup := SynthesizeMultiModelForWorkspace(map[string]*types.RoundResult{
		"m1": {Verdict: types.VerdictPass},
		"m2": {Verdict: types.VerdictPass},
	}, []string{"m1", "m2"}, nil, "", map[string]string{"m1": "codex/gpt-6.2-sol", "m2": "codex/gpt-6.2-sol"})
	if synDup.AggregateVerdict != types.VerdictEscalate || len(synDup.DirectDisagreements) == 0 || synDup.DirectDisagreements[0].Area != "duplicate_effective_model" {
		t.Fatalf("duplicate effective failover model must not count as consensus: %+v", synDup)
	}

	// 6. F-003: Same-file range relocation (auth.go:10 -> auth.go:200) without reading BOTH ranges rolls back!
	sameFileReloc := groundedPassResult("internal/auth.go:200")
	sameFileReloc.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:200"}}
	outSameReloc := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:10"}},
		InspectedEvidence:  []types.FileEvidence{{Path: "internal/auth.go", StartLine: 195, EndLine: 210, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             sameFileReloc,
	})
	if !outSameReloc.NeedsRule1Retry || outSameReloc.Result.Findings[0].Location != "internal/auth.go:10" {
		t.Fatalf("same-file range relocation without reading original range must roll back, got %+v", outSameReloc.Result.Findings[0])
	}

	// 7. F-005 & F-006: Out-of-workspace RequiredInspectPaths, unread option_selection artifact,
	// empty code_delivery TestIntegrityStatus, and revoked-trust spaced argv check (F-010).
	outUnresolvedReq := EvaluateRound(EvalInput{
		AuditType:            types.AuditCodeDelivery,
		WorkspaceRoot:        t.TempDir(),
		SubstantiveRound:     1,
		MaxRounds:            3,
		RequiredInspectPaths: []string{"../outside-plan.md"},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "d", SourceRef: "inline:x"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "inline:x"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./..."}},
		},
	})
	if outUnresolvedReq.Result.Verdict != types.VerdictFail {
		t.Fatalf("out-of-workspace RequiredInspectPaths must FAIL (not defer to NEEDS_HOST_EVIDENCE): %+v", outUnresolvedReq)
	}

	outOptUnread := EvaluateRound(EvalInput{
		AuditType:            types.AuditOptionSelection,
		SubstantiveRound:     1,
		MaxRounds:            3,
		SubmittedOptionIDs:   []string{"A", "B"},
		RequiredInspectPaths: []string{"design.md"},
		InspectedEvidence:    evs, // does NOT include design.md
		Result:               resPass,
	})
	if outOptUnread.Result.Verdict != types.VerdictFail {
		t.Fatalf("option_selection with unread RequiredInspectPaths design.md must FAIL, got %+v", outOptUnread)
	}

	// F-010: Revoked-trust command with space inside one argument must NOT clear on unquoted separate args!
	pfSpaced := []types.ExecutedCommandResult{{CommandID: "test", Command: []string{"go", "test", "-run", "Test A B"}, Status: "executed", ExitCode: 1}}
	resSpaced := groundedPassResult("internal/router.go:1")
	outUnquoted := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: pfSpaced,
		InspectedEvidence:   evs,
		HostCommandOutputs:  []types.HostCommandOutput{{Command: `go test -run Test A B`, ExitCode: 0}},
		Result:              resSpaced,
	})
	if outUnquoted.Result.Verdict != types.VerdictFail {
		t.Fatalf("unquoted host command with split args must NOT clear spaced-arg PriorFailedCommands: %+v", outUnquoted)
	}
	resSpacedOK := groundedPassResult("internal/router.go:1")
	outQuoted := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: pfSpaced,
		InspectedEvidence:   evs,
		HostCommandOutputs:  []types.HostCommandOutput{{Command: `go test -run "Test A B"`, ExitCode: 0}},
		Result:              resSpacedOK,
	})
	if outQuoted.Result.Verdict != types.VerdictPass {
		t.Fatalf("exact quoted host argv should clear revoked-trust PriorFailedCommands: %+v", outQuoted)
	}

	// 8. F-010 strict argv: unmatched quotes, single quotes, shell expansions, and command chaining MUST be rejected;
	// structured HostCommandOutput.Argv DOES match unambiguously even for arguments with $ or special chars.
	for _, badCmd := range []string{
		`go test -run "Test A B`,
		`go test -run 'Test A B'`,
		`go test -run "$TEST_NAME"`,
		`go test -run "Test A B" || true`,
		`go test -run "Test A B" ; echo ok`,
		`go test -run "a\"b"`,
	} {
		if _, ok := SplitCommandArgsStrict(badCmd); ok {
			t.Fatalf("SplitCommandArgsStrict must reject shell-ambiguous/unmatched command %q", badCmd)
		}
	}
	pfSpecial := []types.ExecutedCommandResult{{CommandID: "test", Command: []string{"go", "test", "-run", "^Test$Foo"}, Status: "executed", ExitCode: 1}}
	outBadShell := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: pfSpecial,
		InspectedEvidence:   evs,
		HostCommandOutputs:  []types.HostCommandOutput{{Command: `go test -run "^Test$Foo"`, ExitCode: 0}},
		Result:              groundedPassResult("internal/router.go:1"),
	})
	if outBadShell.Result.Verdict != types.VerdictFail {
		t.Fatalf("shell-ambiguous command with $ must NOT clear PriorFailedCommands without explicit Argv: %+v", outBadShell)
	}
	outExplicitArgv := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: pfSpecial,
		InspectedEvidence:   evs,
		HostCommandOutputs:  []types.HostCommandOutput{{Command: `go test -run "^Test$Foo"`, Argv: []string{"go", "test", "-run", "^Test$Foo"}, ExitCode: 0}},
		Result:              groundedPassResult("internal/router.go:1"),
	})
	if outExplicitArgv.Result.Verdict != types.VerdictPass {
		t.Fatalf("explicit structured HostCommandOutput.Argv must clear matching PriorFailedCommands: %+v", outExplicitArgv)
	}

	// 9. F-005: Ungrounded review (zero inspection OR unread Stage 1 citation) with requested_host_commands MUST FAIL
	// (NOT emit NEEDS_HOST_EVIDENCE), and a prior FAIL cannot trigger host-only continuation bypass!
	outUngroundedDefer := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "d", SourceRef: "inline:x"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "internal/router.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./..."}},
		},
	})
	if outUngroundedDefer.Result.Verdict != types.VerdictFail || !outUngroundedDefer.ConsumesSubstantiveRound {
		t.Fatalf("ungrounded code_delivery with requested_host_commands must FAIL (not NEEDS_HOST_EVIDENCE): %+v", outUngroundedDefer)
	}
	outNoHostBypassAfterFail := EvaluateRound(EvalInput{
		AuditType:              types.AuditCodeDelivery,
		SubstantiveRound:       2,
		MaxRounds:              3,
		PriorVerdict:           types.VerdictFail,
		PriorRequestedCommands: []string{"go test ./..."},
		HostCommandOutputs:     []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:                 groundedPassResult("inline:x"),
	})
	if outNoHostBypassAfterFail.Result.Verdict != types.VerdictFail {
		t.Fatalf("prior FAIL must NOT enable host-only zero-inspection continuation PASS: %+v", outNoHostBypassAfterFail)
	}
	// Disk artifact path named "inline:spec.md" in RequiredInspectPaths MUST NOT be skipped as inline!
	outInlineNamedDisk := EvaluateRound(EvalInput{
		AuditType:            types.AuditOptionSelection,
		WorkspaceRoot:        t.TempDir(),
		SubstantiveRound:     1,
		MaxRounds:            3,
		SubmittedOptionIDs:   []string{"A", "B"},
		RequiredInspectPaths: []string{"inline:spec.md"},
		InspectedEvidence:    evs,
		Result:               resPass,
	})
	if outInlineNamedDisk.Result.Verdict != types.VerdictFail {
		t.Fatalf("RequiredInspectPaths entry prefixed with inline: must NOT be skipped as inline: %+v", outInlineNamedDisk)
	}

	// 10. F-017: Erasing an open finding's populated location (even after reading original range) MUST roll back!
	// And closing a finding whose prior location was empty MUST NOT skip evidence check!
	resErase := groundedPassResult("internal/router.go:10")
	resErase.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: ""}}
	outErase := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/router.go:10"}},
		InspectedEvidence:  evs,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resErase,
	})
	if !outErase.NeedsRule1Retry || outErase.Result.Findings[0].Location != "internal/router.go:10" {
		t.Fatalf("erasing populated location must trigger Rule 1 rollback, got %+v", outErase.Result.Findings[0])
	}
	resEmptyClose := groundedPassResult("internal/router.go:10")
	resEmptyClose.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: ""}}
	outEmptyClose := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: ""}},
		InspectedEvidence:  evs,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resEmptyClose,
	})
	if !outEmptyClose.NeedsRule1Retry || outEmptyClose.Result.Findings[0].Status != types.StatusOpen {
		t.Fatalf("closing an open finding with empty location in code_delivery must fail Rule 1, got %+v", outEmptyClose.Result.Findings[0])
	}

	// 11. F-017: Unanchored code_delivery finding cannot be withdrawn by inventing a new inline: label!
	resEmptyInlineW := groundedPassResult("internal/router.go:10")
	resEmptyInlineW.Findings = []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusWithdrawn, Location: "inline:excuse"}}
	outEmptyInlineW := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: ""}},
		InspectedEvidence:  evs,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resEmptyInlineW,
	})
	if !outEmptyInlineW.NeedsRule1Retry || outEmptyInlineW.Result.Findings[0].Status != types.StatusOpen {
		t.Fatalf("withdrawing unanchored code_delivery finding via new inline label must fail Rule 1, got %+v", outEmptyInlineW.Result.Findings[0])
	}

	// 12. F-010: Doubled double quotes (PowerShell escape), mid-token quotes rejected; normalizeCmd preserves spaces inside quotes.
	for _, bad := range []string{`go test -run "a""b"`, `go test -run "a"b`, `go test -run="a b"`, `go test -run ""`} {
		if _, ok := SplitCommandArgsStrict(bad); ok {
			t.Fatalf("SplitCommandArgsStrict must reject ambiguous quote syntax %q", bad)
		}
	}
	if normalizeCmd(`go test -run "Test  A"`) == normalizeCmd(`go test -run "Test A"`) {
		t.Fatalf("normalizeCmd must preserve significant spaces inside double quotes")
	}

	// 13. F-016: Backtick-wrapped structured FileEvidence.Path must NOT match unquoted filename.
	if EvidenceCoversPath([]types.FileEvidence{{Path: "`app.go`", StartLine: 1, EndLine: 5, Source: "read_file"}}, "app.go", "") {
		t.Fatalf("structured FileEvidence with literal backticks must not match unquoted app.go")
	}

	// 14. F-005: Zero-read host-only continuation MUST reject new Stage 1 citation not present in PriorStage1Checks!
	outNewCiteCont := EvaluateRound(EvalInput{
		AuditType:              types.AuditCodeDelivery,
		SubstantiveRound:       2,
		MaxRounds:              3,
		PriorVerdict:           types.VerdictNeedsHostEvidence,
		PriorRequestedCommands: []string{"go test ./..."},
		PriorStage1Checks:      []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "internal/router.go:1"}},
		HostCommandOutputs:     []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:                 groundedPassResult("internal/uninspected_new.go:99"),
	})
	if outNewCiteCont.Result.Verdict != types.VerdictFail {
		t.Fatalf("host-only continuation introducing ungrounded new Stage 1 citation must FAIL: %+v", outNewCiteCont)
	}

	// 15. F-019: Mixed docs+code workspace changes MUST NOT qualify for docs-only no-test exemption!
	resDocsNA := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "README.md:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "README.md:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
	}
	outMixed := EvaluateRound(EvalInput{
		AuditType:             types.AuditCodeDelivery,
		SubstantiveRound:      1,
		MaxRounds:             3,
		InspectedEvidence:     []types.FileEvidence{{Path: "README.md", StartLine: 1, EndLine: 10, Source: "read_file"}},
		WorkspaceChangedFiles: []string{"README.md", "internal/app.go"},
		WorkspaceChangedKnown: true,
		Result:                resDocsNA,
	})
	if outMixed.Result.Verdict != types.VerdictFail {
		t.Fatalf("mixed docs+code change inspecting only README.md must NOT pass without execution evidence: %+v", outMixed)
	}
	resDocsOnly := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "README.md:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "README.md:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
	}
	outPureDocs := EvaluateRound(EvalInput{
		AuditType:                 types.AuditCodeDelivery,
		SubstantiveRound:          1,
		MaxRounds:                 3,
		InspectedEvidence:         []types.FileEvidence{{Path: "README.md", StartLine: 1, EndLine: 10, Source: "read_file"}},
		WorkspaceChangedFiles:     []string{"README.md"},
		WorkspaceChangedKnown:     true,
		WorkspaceDocsOnlyEligible: true,
		Result:                    resDocsOnly,
	})
	if outPureDocs.Result.Verdict != types.VerdictPass {
		t.Fatalf("genuine docs-only workspace change should PASS with N/A: %+v", outPureDocs)
	}
}

func TestV11GateCommittedDirtyTreeEmptyNeedsHostRule1PrecedenceAndDeletionMismatch(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Ok() {}\n"), 0o600)

	// 1. F-004 & F-020: delivery_mode=committed with complete Git inventory (WorkspaceChangedKnown=true)
	// AND dirty working-tree files specifically triggers the dirty-tree guard and blocks PASS!
	resDirtyComm := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	outDirtyComm := EvaluateRound(EvalInput{
		AuditType:             types.AuditCodeDelivery,
		DeliveryMode:          types.DeliveryCommitted,
		WorkspaceRoot:         ws,
		SubstantiveRound:      1,
		MaxRounds:             3,
		InspectedEvidence:     []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
		HostCommandOutputs:    []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WorkspaceChangedKnown: true,
		WorkspaceDirtyFiles:   []string{"dirty.go"},
		Result:                resDirtyComm,
	})
	if outDirtyComm.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outDirtyComm.GateNotes, "\n"), "uncommitted files exist") {
		t.Fatalf("committed mode with dirty files must FAIL via dirty-tree guard, got %+v", outDirtyComm)
	}

	// 2. F-006a: Model-authored NEEDS_HOST_EVIDENCE with empty requested_host_commands is downgraded to FAIL and consumes a round!
	resEmptyNeeds := &types.RoundResult{
		Verdict:            types.VerdictNeedsHostEvidence,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{}},
	}
	outEmptyNeeds := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resEmptyNeeds,
	})
	if outEmptyNeeds.Result.Verdict != types.VerdictFail || !outEmptyNeeds.ConsumesSubstantiveRound {
		t.Fatalf("empty NEEDS_HOST_EVIDENCE must downgrade to FAIL and consume a round, got %+v", outEmptyNeeds)
	}

	// 3. F-006b: NEEDS_HOST_EVIDENCE on design_or_plan or option_selection is downgraded to FAIL!
	resDesignNeeds := &types.RoundResult{
		Verdict:           types.VerdictNeedsHostEvidence,
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "inline:top"}},
		Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "inline:top"}},
	}
	outDesignNeeds := EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		WorkspaceRoot:    ws,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result:           resDesignNeeds,
	})
	if outDesignNeeds.Result.Verdict != types.VerdictFail || !outDesignNeeds.ConsumesSubstantiveRound {
		t.Fatalf("design_or_plan NEEDS_HOST_EVIDENCE must downgrade to FAIL, got %+v", outDesignNeeds)
	}

	// 4. F-006c: Low-severity Rule 1 unverified closure MUST force FAIL (not NEEDS_HOST_EVIDENCE) even when host commands are requested!
	resRule1Low := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./..."}},
		Findings:           []types.Finding{{ID: "F-LOW", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "other.go:10"}},
	}
	outRule1Low := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  2,
		MaxRounds:         3,
		PriorFindings:     []types.Finding{{ID: "F-LOW", Stage: 2, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "other.go:10"}},
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
		Result:            resRule1Low,
	})
	if !outRule1Low.NeedsRule1Retry || outRule1Low.Result.Verdict != types.VerdictFail || !outRule1Low.ConsumesSubstantiveRound {
		t.Fatalf("unverified Rule 1 closure must block NEEDS_HOST_EVIDENCE and return FAIL consuming round, got %+v", outRule1Low)
	}

	// 5. F-011: IsDeletion evidence MUST NOT satisfy an existing (non-missing) file on disk!
	resRestored := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	outRestored := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", IsDeletion: true, Source: "git_diff"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resRestored,
	})
	if outRestored.Result.Verdict != types.VerdictFail {
		t.Fatalf("IsDeletion evidence must NOT satisfy existing file app.go on disk, got %+v", outRestored)
	}

	// 6. F-004: delivery_mode=committed with unavailable/incomplete Git (WorkspaceChangedKnown=false) blocks PASS!
	resCommNoGit := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	outCommNoGit := EvaluateRound(EvalInput{
		AuditType:             types.AuditCodeDelivery,
		DeliveryMode:          types.DeliveryCommitted,
		WorkspaceRoot:         ws,
		SubstantiveRound:      1,
		MaxRounds:             3,
		InspectedEvidence:     []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
		HostCommandOutputs:    []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		WorkspaceChangedKnown: false,
		Result:                resCommNoGit,
	})
	if outCommNoGit.Result.Verdict != types.VerdictFail {
		t.Fatalf("committed mode with unavailable/incomplete Git must FAIL, got %+v", outCommNoGit)
	}

	// 7. F-016: Executable .txt file (WorkspaceDocsOnlyEligible=false) MUST NOT waive execution evidence!
	_ = os.WriteFile(filepath.Join(ws, "run.txt"), []byte("#!/bin/sh\necho hi\n"), 0o600)
	resExecTxt := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "run.txt:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "run.txt:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
	}
	outExecTxt := EvaluateRound(EvalInput{
		AuditType:                 types.AuditCodeDelivery,
		WorkspaceRoot:             ws,
		SubstantiveRound:          1,
		MaxRounds:                 3,
		InspectedEvidence:         []types.FileEvidence{{Path: "run.txt", StartLine: 1, EndLine: 2, Source: "read_file"}},
		WorkspaceChangedFiles:     []string{"run.txt"},
		WorkspaceChangedKnown:     true,
		WorkspaceDocsOnlyEligible: false,
		Result:                    resExecTxt,
	})
	if outExecTxt.Result.Verdict != types.VerdictFail {
		t.Fatalf("executable .txt with WorkspaceDocsOnlyEligible=false must FAIL without execution evidence, got %+v", outExecTxt)
	}

	// 8. F-018: code_delivery omitting test_integrity_status blocks NEEDS_HOST_EVIDENCE; non-code defaults to "N/A".
	resOmitTI := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./..."}},
	}
	outOmitTI := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  1,
		MaxRounds:         3,
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
		Result:            resOmitTI,
	})
	if outOmitTI.Result.Verdict != types.VerdictFail || !outOmitTI.ConsumesSubstantiveRound {
		t.Fatalf("code_delivery omitting test_integrity_status must FAIL (never NEEDS_HOST_EVIDENCE), got %+v", outOmitTI)
	}
	resNonCodeDefault := &types.RoundResult{
		Verdict:           types.VerdictPass,
		DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "inline:top"}},
		Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "inline:top"}},
	}
	outNonCode := EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		WorkspaceRoot:    ws,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result:           resNonCodeDefault,
	})
	if outNonCode.Result.Verdict != types.VerdictPass || outNonCode.Result.Stage2CodeAndTests.TestIntegrityStatus != "N/A" {
		t.Fatalf("non-code audit should default empty test_integrity_status to N/A, got %+v", outNonCode.Result)
	}

	// 9. F-014 & F-020: Mid-round regular-file -> symlink swap MUST NOT transfer evidence; report explicit Skip if symlinks unavailable.
	t.Run("mid_round_symlink_swap", func(t *testing.T) {
		symWS := t.TempDir()
		aPath := filepath.Join(symWS, "a.go")
		bPath := filepath.Join(symWS, "b.go")
		_ = os.WriteFile(aPath, []byte("package p\nfunc A() {}\n"), 0o600)
		_ = os.WriteFile(bPath, []byte("package p\nfunc B() {}\n"), 0o600)
		_ = os.Remove(aPath)
		if serr := os.Symlink(bPath, aPath); serr != nil {
			t.Skipf("symlink unavailable on this OS/privilege level: %v", serr)
		}
		resSwap := &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "b.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "b.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		}
		outSwap := EvaluateRound(EvalInput{
			AuditType:          types.AuditCodeDelivery,
			WorkspaceRoot:      symWS,
			SubstantiveRound:   1,
			MaxRounds:          3,
			InspectedEvidence:  []types.FileEvidence{{Path: "a.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			Result:             resSwap,
		})
		if outSwap.Result.Verdict != types.VerdictFail {
			t.Fatalf("mid-round regular-file -> symlink swap must NOT transfer a.go evidence to b.go, got %+v", outSwap)
		}
	})

	// 10. F-014b: Boundary whitespace in tool-canonical path (" app.go") MUST NOT merge with distinct file "app.go"!
	wsSpace := t.TempDir()
	_ = os.WriteFile(filepath.Join(wsSpace, " app.go"), []byte("package p\nfunc Space() {}\n"), 0o600)
	_ = os.WriteFile(filepath.Join(wsSpace, "app.go"), []byte("package p\nfunc Real() {}\n"), 0o600)
	resSpaceMerge := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	outSpaceMerge := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      wsSpace,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: " app.go", StartLine: 1, EndLine: 2, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resSpaceMerge,
	})
	if outSpaceMerge.Result.Verdict != types.VerdictFail {
		t.Fatalf("evidence for ' app.go' must NOT merge into distinct path 'app.go', got %+v", outSpaceMerge)
	}

	// 11. F-016b: Pure README.md change that also inspects an unchanged executable run.txt (listed in WorkspaceNonDocModePaths)
	// MUST NOT waive execution evidence!
	_ = os.WriteFile(filepath.Join(ws, "README.md"), []byte("# Docs\n"), 0o600)
	resUnchangedExec := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "README.md:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "README.md:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
	}
	outUnchangedExec := EvaluateRound(EvalInput{
		AuditType:                 types.AuditCodeDelivery,
		WorkspaceRoot:             ws,
		SubstantiveRound:          1,
		MaxRounds:                 3,
		InspectedEvidence:         []types.FileEvidence{{Path: "README.md", StartLine: 1, EndLine: 1, Source: "read_file"}, {Path: "run.txt", StartLine: 1, EndLine: 2, Source: "read_file"}},
		WorkspaceChangedFiles:     []string{"README.md"},
		WorkspaceChangedKnown:     true,
		WorkspaceDocsOnlyEligible: true,
		WorkspaceNonDocModePaths:  []string{"run.txt"},
		Result:                    resUnchangedExec,
	})
	if outUnchangedExec.Result.Verdict != types.VerdictFail {
		t.Fatalf("inspecting unchanged executable run.txt must disable docs-only waiver, got %+v", outUnchangedExec)
	}
}

func TestV11OptionSelectionExactOverlapReservedIDsAndPassOnlyDeferralPrecedence(t *testing.T) {
	ws := t.TempDir()
	_ = os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc A() {}\nfunc B() {}\nfunc C() {}\nfunc D() {}\nfunc E() {}\n"), 0o600)

	// 1. F-010: Option selection codebase_evidence requires exact line overlap (tolerance=0).
	// Reading line 1..1 MUST NOT validate citation app.go:5 (4 lines away).
	resDisjoint := &types.RoundResult{
		Verdict: types.VerdictPass,
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "A",
			Options: []types.OptionAssessment{
				{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:5"}},
				{OptionID: "B", Feasibility: "RISKY", CodebaseEvidence: []string{"app.go:1"}},
			},
		},
	}
	outDisjoint := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 1, Source: "read_file"}},
		Result:             resDisjoint,
	})
	if outDisjoint.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-010: disjoint option citation 4 lines away must FAIL, got %+v", outDisjoint)
	}

	// Exact overlap (reading 1..5 covers app.go:5) MUST PASS.
	resOverlap := &types.RoundResult{
		Verdict: types.VerdictPass,
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "A",
			Options: []types.OptionAssessment{
				{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:5"}},
				{OptionID: "B", Feasibility: "RISKY", CodebaseEvidence: []string{"app.go:1"}},
			},
		},
	}
	outOverlap := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result:             resOverlap,
	})
	if outOverlap.Result.Verdict != types.VerdictPass {
		t.Fatalf("F-010: exact overlapping option citation must PASS, got %+v", outOverlap)
	}

	// 2. F-010: Reserved option IDs NONE and ALTERNATIVE MUST NOT PASS even if present in SubmittedOptionIDs!
	for _, reserved := range []string{"NONE", "ALTERNATIVE", "none", "Alternative"} {
		resResv := &types.RoundResult{
			Verdict: types.VerdictPass,
			OptionEvaluation: &types.OptionEvaluation{
				RecommendedOption: reserved,
				Options: []types.OptionAssessment{
					{OptionID: reserved, Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:1"}},
					{OptionID: "B", Feasibility: "RISKY", CodebaseEvidence: []string{"app.go:1"}},
				},
			},
		}
		outResv := EvaluateRound(EvalInput{
			AuditType:          types.AuditOptionSelection,
			WorkspaceRoot:      ws,
			SubstantiveRound:   1,
			MaxRounds:          3,
			SubmittedOptionIDs: []string{reserved, "B"},
			InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
			Result:             resResv,
		})
		if outResv.Result.Verdict != types.VerdictFail {
			t.Fatalf("F-010: reserved option ID %q must NOT PASS, got %+v", reserved, outResv)
		}
	}

	// 3. F-014: Empty DerivedInvariants and BudgetExhausted are PASS-only blockers:
	// when grounded code_delivery has pending requested_host_commands, they defer to NEEDS_HOST_EVIDENCE
	// without consuming a substantive round; when no host commands are pending, they still block PASS -> FAIL!
	resEmptyInvDefer := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  nil,
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./..."}},
	}
	outEmptyInvDefer := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  1,
		MaxRounds:         3,
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result:            resEmptyInvDefer,
	})
	if outEmptyInvDefer.Result.Verdict != types.VerdictNeedsHostEvidence || outEmptyInvDefer.ConsumesSubstantiveRound {
		t.Fatalf("F-014: empty DerivedInvariants with pending host command must defer to NEEDS_HOST_EVIDENCE without consuming a round, got %+v", outEmptyInvDefer)
	}

	resBudgetDefer := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./..."}},
	}
	outBudgetDefer := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  1,
		MaxRounds:         3,
		BudgetExhausted:   true,
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result:            resBudgetDefer,
	})
	if outBudgetDefer.Result.Verdict != types.VerdictNeedsHostEvidence || outBudgetDefer.ConsumesSubstantiveRound {
		t.Fatalf("F-014: BudgetExhausted with pending host command must defer to NEEDS_HOST_EVIDENCE without consuming a round, got %+v", outBudgetDefer)
	}

	// With host commands already supplied (len(missingHostCmds) == 0), both still block PASS -> FAIL!
	resEmptyInvNoDefer := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  nil,
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	outEmptyInvFail := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:             resEmptyInvNoDefer,
	})
	if outEmptyInvFail.Result.Verdict != types.VerdictFail || !outEmptyInvFail.ConsumesSubstantiveRound {
		t.Fatalf("F-014: empty DerivedInvariants without pending host command must block PASS -> FAIL, got %+v", outEmptyInvFail)
	}

	// 4. F-009: Assigning an unread location to an unresolved prior finding whose Location was ""
	// MUST trigger Rule 1 rollback even when Status, Severity, and OptionID remain unchanged!
	_ = os.WriteFile(filepath.Join(ws, "other.go"), []byte("package app\n"), 0o600)
	resAssignUnread := &types.RoundResult{
		Verdict:            types.VerdictFail,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityHigh,
			Status:   types.StatusOpen,
			Location: "other.go:42",
		}},
	}
	outAssignUnread := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  2,
		MaxRounds:         3,
		PriorFindings:     []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: ""}},
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result:            resAssignUnread,
	})
	if !outAssignUnread.NeedsRule1Retry || outAssignUnread.Result.Findings[0].Location != "" {
		t.Fatalf("F-009: assigning unread location to prior Location=\"\" finding must roll back under Rule 1, got retry=%v finding=%+v",
			outAssignUnread.NeedsRule1Retry, outAssignUnread.Result.Findings[0])
	}
	// When other.go:40-50 IS inspected in the current round, assigning other.go:42 succeeds cleanly!
	resAssignRead := &types.RoundResult{
		Verdict:            types.VerdictFail,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityHigh,
			Status:   types.StatusOpen,
			Location: "other.go:42",
		}},
	}
	outAssignRead := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    ws,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: ""}},
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"},
			{Path: "other.go", StartLine: 40, EndLine: 50, Source: "read_file"},
		},
		Result: resAssignRead,
	})
	if outAssignRead.NeedsRule1Retry || outAssignRead.Result.Findings[0].Location != "other.go:42" {
		t.Fatalf("F-009: assigning inspected location to prior Location=\"\" finding should succeed, got retry=%v finding=%+v",
			outAssignRead.NeedsRule1Retry, outAssignRead.Result.Findings[0])
	}

	// 5. F-011: Whitespace-distinct Rule 1 relocation ("app.go:42" -> " app.go:42") MUST check destination
	// evidence even though strings.TrimSpace(prev.Location) == strings.TrimSpace(cur.Location)!
	_ = os.WriteFile(filepath.Join(ws, " app.go"), []byte("package app\n"), 0o600)
	resWsRelocUnread := &types.RoundResult{
		Verdict:            types.VerdictFail,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityHigh,
			Status:   types.StatusOpen,
			Location: " app.go:42",
		}},
	}
	outWsRelocUnread := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    ws,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:42"}},
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 50, Source: "read_file"},
		},
		Result: resWsRelocUnread,
	})
	if !outWsRelocUnread.NeedsRule1Retry || outWsRelocUnread.Result.Findings[0].Location != "app.go:42" {
		t.Fatalf("F-011: relocating app.go:42 -> \" app.go:42\" without reading \" app.go\" MUST roll back under Rule 1, got retry=%v finding=%+v",
			outWsRelocUnread.NeedsRule1Retry, outWsRelocUnread.Result.Findings[0])
	}
	resWsRelocRead := &types.RoundResult{
		Verdict:            types.VerdictFail,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityHigh,
			Status:   types.StatusOpen,
			Location: " app.go:42",
		}},
	}
	outWsRelocRead := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    ws,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:42"}},
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 50, Source: "read_file"},
			{Path: " app.go", StartLine: 40, EndLine: 45, Source: "read_file"},
		},
		Result: resWsRelocRead,
	})
	if outWsRelocRead.NeedsRule1Retry || outWsRelocRead.Result.Findings[0].Location != " app.go:42" {
		t.Fatalf("F-011: relocating app.go:42 -> \" app.go:42\" after reading both files should succeed, got retry=%v finding=%+v",
			outWsRelocRead.NeedsRule1Retry, outWsRelocRead.Result.Findings[0])
	}
	// F-011b: When " app.go" has been deleted (missing on disk) while "app.go" STILL exists,
	// relocating app.go:42 -> " app.go:42" MUST NOT resolve " app.go" to "app.go" and MUST roll back!
	_ = os.Remove(filepath.Join(ws, " app.go"))
	resWsRelocMissing := &types.RoundResult{
		Verdict:            types.VerdictFail,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityHigh,
			Status:   types.StatusOpen,
			Location: " app.go:42",
		}},
	}
	outWsRelocMissing := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    ws,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:42"}},
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 50, Source: "read_file"},
		},
		Result: resWsRelocMissing,
	})
	if !outWsRelocMissing.NeedsRule1Retry || outWsRelocMissing.Result.Findings[0].Location != "app.go:42" {
		t.Fatalf("F-011: relocating app.go:42 -> deleted \" app.go:42\" without deletion evidence MUST roll back, got retry=%v finding=%+v",
			outWsRelocMissing.NeedsRule1Retry, outWsRelocMissing.Result.Findings[0])
	}

	// 6. F-013: Revoked-trust failed command emits explicit revoked-trust diagnostic when uncleared,
	// and is cleared when a newly trusted replacement command ID passes with identical argv!
	pfRevoked := []types.ExecutedCommandResult{{
		CommandID: "test_old",
		Command:   []string{"go", "test", "./..."},
		Status:    "executed",
		ExitCode:  1,
	}}
	trustedRepl := map[string]types.VerifyCommand{
		"test_new": {Cmd: []string{"go", "test", "./..."}},
	}
	outRevokedDiag := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		WorkspaceRoot:       ws,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: pfRevoked,
		TrustedCommands:     trustedRepl,
		InspectedEvidence:   []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outRevokedDiag.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-013: uncleared revoked-trust obligation must FAIL, got %+v", outRevokedDiag)
	}
	sawRevokedNote := false
	for _, n := range outRevokedDiag.Result.GateNotes {
		if strings.Contains(n, "is no longer trusted with identical argv") {
			sawRevokedNote = true
		}
	}
	if !sawRevokedNote {
		t.Fatalf("F-013: expected explicit revoked-trust diagnostic note, got %+v", outRevokedDiag.Result.GateNotes)
	}
	outReplClear := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		WorkspaceRoot:       ws,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorFailedCommands: pfRevoked,
		TrustedCommands:     trustedRepl,
		InspectedEvidence:   []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{
				TestIntegrityStatus: "SOLID",
				CommandsRun: []types.ExecutedCommandResult{{
					CommandID: "test_new",
					Command:   []string{"go", "test", "./..."},
					Status:    "executed",
					ExitCode:  0,
				}},
			},
		},
	})
	if outReplClear.Result.Verdict != types.VerdictPass {
		t.Fatalf("F-013: newly trusted replacement command ID passing with identical argv must clear revoked obligation and PASS, got %+v", outReplClear)
	}

	// 7. F-006: Invalid line citations (:0, #L0, :1-0, integer overflow) MUST NOT degrade to file-level
	// matches in option_selection codebase_evidence or Rule 1 freshness checks!
	invalidCites := []string{
		"app.go:0",
		"app.go#L0",
		"app.go:0-5",
		"app.go:1-0",
		"app.go:999999999999999999999999999",
		"app.go#L999999999999999999999999999",
		"app.go:1-999999999999999999999999999",
	}
	for _, badCite := range invalidCites {
		if _, ok := parseLocation(badCite, ws); ok {
			t.Fatalf("F-006: parseLocation(%q) must reject invalid line citation, got ok=true", badCite)
		}
		outBadOpt := EvaluateRound(EvalInput{
			AuditType:          types.AuditOptionSelection,
			WorkspaceRoot:      ws,
			SubstantiveRound:   1,
			MaxRounds:          3,
			SubmittedOptionIDs: []string{"A", "B"},
			InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 10, Source: "read_file"}},
			Result: &types.RoundResult{
				Verdict: types.VerdictPass,
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption: "A",
					Options: []types.OptionAssessment{
						{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{badCite}},
						{OptionID: "B", Feasibility: "RISKY", CodebaseEvidence: []string{"app.go:1"}},
					},
				},
			},
		})
		if outBadOpt.Result.Verdict != types.VerdictFail {
			t.Fatalf("F-006: option_selection with invalid citation %q MUST FAIL, got %+v", badCite, outBadOpt)
		}
	}

	// 8. F-008: An entirely INFEASIBLE option_selection roster paired with model-provided ESCALATE on
	// Round 1 MUST be forced to FAIL (not misclassified as a viable technical-tie ESCALATE)!
	outAllInfeasEsc := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			OptionEvaluation: &types.OptionEvaluation{
				Options: []types.OptionAssessment{
					{OptionID: "A", Feasibility: "INFEASIBLE", Dealbreakers: []string{"broken"}, CodebaseEvidence: []string{"app.go:1"}},
					{OptionID: "B", Feasibility: "INFEASIBLE", Dealbreakers: []string{"broken"}, CodebaseEvidence: []string{"app.go:2"}},
				},
			},
		},
	})
	if outAllInfeasEsc.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-008: all-INFEASIBLE roster with model ESCALATE on Round 1 MUST FAIL, got %+v", outAllInfeasEsc)
	}
	// Contrasting viable technical tie on Round 1 SHOULD still allow early ESCALATE!
	outViableTie := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			OptionEvaluation: &types.OptionEvaluation{
				Options: []types.OptionAssessment{
					{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:1"}},
					{OptionID: "B", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:2"}},
				},
			},
		},
	})
	if outViableTie.Result.Verdict != types.VerdictEscalate {
		t.Fatalf("F-008: genuine viable technical tie should still allow early ESCALATE, got %+v", outViableTie)
	}

	// 9. F-009: Early option_selection ESCALATE MUST enforce complete roster, freshly inspected
	// grounding, and >= 2 viable candidates without dealbreakers (forcing FAIL otherwise)!
	outOmitEsc := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			OptionEvaluation: &types.OptionEvaluation{
				Options: []types.OptionAssessment{
					{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:1"}},
				},
			},
		},
	})
	if outOmitEsc.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-009: early ESCALATE omitting candidate B MUST FAIL, got %+v", outOmitEsc)
	}
	outUngroundedEsc := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 1, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			OptionEvaluation: &types.OptionEvaluation{
				Options: []types.OptionAssessment{
					{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:1"}},
					{OptionID: "B", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:5"}},
				},
			},
		},
	})
	if outUngroundedEsc.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-009: early ESCALATE with ungrounded candidate B MUST FAIL, got %+v", outUngroundedEsc)
	}
	outSingleViableEsc := EvaluateRound(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      ws,
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			OptionEvaluation: &types.OptionEvaluation{
				Options: []types.OptionAssessment{
					{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:1"}},
					{OptionID: "B", Feasibility: "INFEASIBLE", Dealbreakers: []string{"impossible"}, CodebaseEvidence: []string{"app.go:2"}},
				},
			},
		},
	})
	if outSingleViableEsc.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-009: early ESCALATE with only 1 viable candidate MUST FAIL, got %+v", outSingleViableEsc)
	}

	// 10. F-010: For code_delivery, model-requested ESCALATE on Round 1 MUST NOT override blocking
	// defects (MUST return FAIL) OR grounded missing host commands (MUST return NEEDS_HOST_EVIDENCE
	// without consuming a substantive round)!
	outCodeBlockerEsc := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  1,
		MaxRounds:         3,
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictEscalate,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings:           []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:1"}},
		},
	})
	if outCodeBlockerEsc.Result.Verdict != types.VerdictFail {
		t.Fatalf("F-010: code_delivery model ESCALATE with open HIGH finding on Round 1 MUST FAIL, got %+v", outCodeBlockerEsc)
	}
	outCodeHostEsc := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     ws,
		SubstantiveRound:  1,
		MaxRounds:         3,
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 5, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictEscalate,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks:  []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{
				TestIntegrityStatus:   "SOLID",
				RequestedHostCommands: []string{"go test ./..."},
			},
		},
	})
	if outCodeHostEsc.Result.Verdict != types.VerdictNeedsHostEvidence || outCodeHostEsc.ConsumesSubstantiveRound {
		t.Fatalf("F-010: grounded code_delivery model ESCALATE with missing host cmd MUST defer as non-substantive NEEDS_HOST_EVIDENCE, got %+v", outCodeHostEsc)
	}
}
