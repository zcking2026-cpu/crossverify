package gate

import (
	"strings"
	"testing"

	"crossverify/internal/types"
)

func TestRule1FreshReadAndInlineHashEnforcement(t *testing.T) {
	prior := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:42"},
	}

	// 1. Closing repo finding FIXED without reading internal/auth.go -> NeedsRule1Retry=true
	out := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result: &types.RoundResult{
			Verdict:  types.VerdictPass,
			Findings: []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "internal/auth.go:42"}},
		},
	})
	if !out.NeedsRule1Retry || len(out.UnverifiedFindingIDs) != 1 || out.UnverifiedFindingIDs[0] != "F-001" {
		t.Fatalf("expected NeedsRule1Retry for F-001 FIXED without read, got %+v", out)
	}

	// 2. Retracting as WITHDRAWN without reading -> NeedsRule1Retry=true
	outW := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result: &types.RoundResult{
			Verdict:  types.VerdictPass,
			Findings: []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusWithdrawn, Location: "internal/auth.go:42"}},
		},
	})
	if !outW.NeedsRule1Retry {
		t.Fatalf("expected NeedsRule1Retry for WITHDRAWN without disk read")
	}

	// 3. Reading internal/auth.go clears Rule 1
	outOK := EvaluateRound(EvalInput{
		AuditType:               types.AuditCodeDelivery,
		SubstantiveRound:        2,
		MaxRounds:               3,
		PriorFindings:           prior,
		FilesInspectedThisRound: []string{"internal/auth.go"},
		HostCommandOutputs:      []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Auth verified", SourceRef: "internal/auth.go:42"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Auth guard", Status: "IMPLEMENTED", Evidence: "internal/auth.go:42"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings:           []types.Finding{{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "internal/auth.go:42"}},
		},
	})
	if outOK.NeedsRule1Retry || outOK.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected clean PASS after reading file, got %+v", outOK)
	}

	// 4. Inline finding FIXED requires changed inline SHA-256
	inlinePrior := []types.Finding{
		{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline:section-2"},
	}
	outInlineFail := EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    inlinePrior,
		InlineRev:        &types.InlineArtifactRev{Round: 2, SHA256: "abc", Changed: false},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "Design consistent", SourceRef: "inline:section-2"}},
			Stage1PlanChecks:  []types.Stage1Check{{Requirement: "Section 2", Status: "IMPLEMENTED", Evidence: "inline:section-2"}},
			Findings:          []types.Finding{{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline:section-2"}},
		},
	})
	if !outInlineFail.NeedsRule1Retry {
		t.Fatalf("expected NeedsRule1Retry when inline artifact hash unchanged")
	}
	outInlineOK := EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    inlinePrior,
		InlineRev:        &types.InlineArtifactRev{Round: 2, SHA256: "def", Changed: true},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "Design consistent", SourceRef: "inline:section-2"}},
			Stage1PlanChecks:  []types.Stage1Check{{Requirement: "Section 2", Status: "IMPLEMENTED", Evidence: "inline:section-2"}},
			Findings:          []types.Finding{{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline:section-2"}},
		},
	})
	if outInlineOK.NeedsRule1Retry || outInlineOK.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS when inline artifact changed, got %+v", outInlineOK)
	}
}

func TestRule2HardPassPreconditionsAndStrictHostEvidence(t *testing.T) {
	// 1. Stage 1 PARTIAL downgrades PASS -> FAIL
	out := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict:          types.VerdictPass,
			Stage1PlanChecks: []types.Stage1Check{{Requirement: "X", Status: "PARTIAL"}},
		},
	})
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("Stage1 PARTIAL: want FAIL, got %q", out.Result.Verdict)
	}

	// 2. HIGH DISPUTED blocks PASS -> FAIL
	out = EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict:  types.VerdictPass,
			Findings: []types.Finding{{ID: "F-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusDisputed}},
		},
	})
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("HIGH DISPUTED: want FAIL, got %q", out.Result.Verdict)
	}

	// 3. code_delivery CHEATING test integrity -> FAIL
	out = EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "CHEATING"},
		},
	})
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("CHEATING test integrity: want FAIL, got %q", out.Result.Verdict)
	}

	// 4. code_delivery non-zero verifier-executed command -> FAIL
	out = EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Stage2CodeAndTests: types.Stage2Result{
				CommandsRun: []types.ExecutedCommandResult{{CommandID: "test", Status: "executed", ExitCode: 1}},
			},
		},
	})
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("non-zero verifier cmd: want FAIL, got %q", out.Result.Verdict)
	}

	// 5. code_delivery non-zero host command output -> FAIL
	out = EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   1,
		MaxRounds:          3,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 1}},
		Result:             &types.RoundResult{Verdict: types.VerdictPass},
	})
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("non-zero host cmd: want FAIL, got %q", out.Result.Verdict)
	}

	// 6. code_delivery clean code + requested_host_commands -> NEEDS_HOST_EVIDENCE & ConsumesSubstantiveRound == false
	out = EvaluateRound(EvalInput{
		AuditType:               types.AuditCodeDelivery,
		SubstantiveRound:        1,
		MaxRounds:               3,
		FilesInspectedThisRound: []string{"internal/app.go"},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Tests required", SourceRef: "internal/app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Implement app", Status: "IMPLEMENTED", Evidence: "internal/app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./..."}},
		},
	})
	if out.Result.Verdict != types.VerdictNeedsHostEvidence || out.ConsumesSubstantiveRound {
		t.Fatalf("requested host cmd: want NEEDS_HOST_EVIDENCE + ConsumesSubstantiveRound=false, got %+v", out)
	}

	// 7. Whitespace variant in host_command_outputs matches PriorRequestedCommands -> PASS
	out = EvaluateRound(EvalInput{
		AuditType:               types.AuditCodeDelivery,
		SubstantiveRound:        1,
		MaxRounds:               3,
		PriorRequestedCommands:  []string{"go test ./..."},
		HostCommandOutputs:      []types.HostCommandOutput{{Command: "go   test   ./... ", ExitCode: 0}},
		FilesInspectedThisRound: []string{"internal/app.go"},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Tests pass", SourceRef: "internal/app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Implement app", Status: "IMPLEMENTED", Evidence: "internal/app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if out.Result.Verdict != types.VerdictPass {
		t.Fatalf("whitespace-normalized host cmd match: want PASS, got %+v", out)
	}

	// 8. Omitting one of PriorRequestedCommands blocks at NEEDS_HOST_EVIDENCE
	out = EvaluateRound(EvalInput{
		AuditType:               types.AuditCodeDelivery,
		SubstantiveRound:        1,
		MaxRounds:               3,
		PriorRequestedCommands:  []string{"go test ./...", "go vet ./..."},
		HostCommandOutputs:      []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		FilesInspectedThisRound: []string{"internal/app.go"},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Checks required", SourceRef: "internal/app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Implement app", Status: "IMPLEMENTED", Evidence: "internal/app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if out.Result.Verdict != types.VerdictNeedsHostEvidence || out.ConsumesSubstantiveRound {
		t.Fatalf("omitted requested cmd: want NEEDS_HOST_EVIDENCE, got %+v", out)
	}

	// 9. design_or_plan ignores test integrity & requested commands -> PASS
	out = EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "Design sound", SourceRef: "inline:arch"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "Architecture complete", Status: "IMPLEMENTED", Evidence: "inline:arch"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
		},
	})
	if out.Result.Verdict != types.VerdictPass {
		t.Fatalf("design_or_plan clean: want PASS, got %q", out.Result.Verdict)
	}
}

func TestRule3MaxRoundsAndEarlyEscalate(t *testing.T) {
	// 1. SubstantiveRound == MaxRounds with OPEN HIGH finding -> ESCALATE
	out := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 3,
		MaxRounds:        3,
		Result: &types.RoundResult{
			Verdict:  types.VerdictFail,
			Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen}},
		},
	})
	if out.Result.Verdict != types.VerdictEscalate {
		t.Fatalf("at max rounds: want ESCALATE, got %q", out.Result.Verdict)
	}

	// 2. Early ESCALATE on Round 1 preserved
	outEarly := EvaluateRound(EvalInput{
		AuditType:        types.AuditDesignOrPlan,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Result:           &types.RoundResult{Verdict: types.VerdictEscalate},
	})
	if outEarly.Result.Verdict != types.VerdictEscalate {
		t.Fatalf("early escalate: want ESCALATE, got %q", outEarly.Result.Verdict)
	}
}

func TestSynthesizeMultiModelCorrelationAndUnanimousGate(t *testing.T) {
	resA := &types.RoundResult{
		Verdict: types.VerdictPass,
		Findings: []types.Finding{
			{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:40-45"},
		},
	}
	resB := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "F-001", Stage: 3, Severity: types.SeverityCritical, Status: types.StatusOpen, Location: "internal/auth.go:42"},
			{ID: "F-002", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cache.go:10"},
		},
	}

	syn := SynthesizeMultiModel(map[string]*types.RoundResult{"claude-opus": resA, "codex-gpt": resB}, []string{"claude-opus", "codex-gpt"}, nil)
	if syn.AggregateVerdict != types.VerdictFail {
		t.Fatalf("PASS + FAIL aggregate = %q, want FAIL", syn.AggregateVerdict)
	}
	if len(syn.ConsensusIssues) != 1 || syn.ConsensusIssues[0].ID != "C-001" || len(syn.ConsensusIssues[0].FindingIDs) != 2 {
		t.Fatalf("expected 1 consensus group C-001 with 2 findings, got %+v", syn.ConsensusIssues)
	}
	if len(syn.SingleModelCatches) != 1 || syn.SingleModelCatches[0].ModelAlias != "codex-gpt" {
		t.Fatalf("expected 1 single-model catch from codex-gpt, got %+v", syn.SingleModelCatches)
	}
	if len(syn.DirectDisagreements) == 0 {
		t.Fatalf("expected DirectDisagreements when one model PASS and another FAIL")
	}

	// PASS + NEEDS_HOST_EVIDENCE -> NEEDS_HOST_EVIDENCE
	synWait := SynthesizeMultiModel(map[string]*types.RoundResult{
		"m1": {Verdict: types.VerdictPass},
		"m2": {Verdict: types.VerdictNeedsHostEvidence, Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./..."}}},
	}, []string{"m1", "m2"}, nil)
	if synWait.AggregateVerdict != types.VerdictNeedsHostEvidence {
		t.Fatalf("PASS + NEEDS_HOST_EVIDENCE = %q, want NEEDS_HOST_EVIDENCE", synWait.AggregateVerdict)
	}

	// All PASS -> PASS
	synPass := SynthesizeMultiModel(map[string]*types.RoundResult{
		"m1": {Verdict: types.VerdictPass},
		"m2": {Verdict: types.VerdictPass},
	}, []string{"m1", "m2"}, nil)
	if synPass.AggregateVerdict != types.VerdictPass {
		t.Fatalf("all PASS = %q, want PASS", synPass.AggregateVerdict)
	}

	// Unrecoverable failed model -> ESCALATE
	synErr := SynthesizeMultiModel(map[string]*types.RoundResult{
		"m1": {Verdict: types.VerdictPass},
	}, []string{"m1", "m2"}, map[string]string{"m2": "gateway 503"})
	if synErr.AggregateVerdict != types.VerdictEscalate {
		t.Fatalf("failed model aggregate = %q, want ESCALATE", synErr.AggregateVerdict)
	}
}

func TestRule1And2BlockOmittedFindingsAndLocationRewrite(t *testing.T) {
	prior := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:42"},
	}

	// 1. Omitting prior OPEN HIGH finding F-001 completely from res.Findings MUST NOT PASS!
	outOmit := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result: &types.RoundResult{
			Verdict:  types.VerdictPass,
			Findings: []types.Finding{},
		},
	})
	if !outOmit.NeedsRule1Retry || outOmit.Result.Verdict == types.VerdictPass {
		t.Fatalf("omitting prior OPEN finding F-001 bypassed Rule 1/2: %+v", outOmit)
	}

	// 2. Rewriting location from internal/auth.go:42 -> inline:rebuttal and marking WITHDRAWN MUST still require reading internal/auth.go!
	outRewrite := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Findings: []types.Finding{
				{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusWithdrawn, Location: "inline:rebuttal"},
			},
		},
	})
	if !outRewrite.NeedsRule1Retry || outRewrite.Result.Verdict == types.VerdictPass {
		t.Fatalf("rewriting location to inline:rebuttal bypassed Rule 1 disk check: %+v", outRewrite)
	}
}

func TestEvaluateRoundTriageOnlyNeverPassesAndNeverConsumesRound(t *testing.T) {
	prior := []types.Finding{
		{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10", Summary: "nil guard"},
		{ID: "F-002", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:20", Summary: "exotic corner case"},
	}

	// 1. Even when reviewer inspects app.go, downgrades/withdraws all findings, and outputs PASS
	//    at SubstantiveRound == MaxRounds, triage_only MUST force FAIL, never PASS, never auto-ESCALATE,
	//    and set ConsumesSubstantiveRound == false while preserving minimal_fix & aligned downgrades!
	out := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		TriageOnly:       true,
		SubstantiveRound: 3,
		MaxRounds:        3,
		PriorFindings:    prior,
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 40, Source: "read_file"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Summary: "Downgraded F-002 to LOW per THREAT_MODEL; keep minimal guard for F-001.",
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "non-nil guard", SourceRef: "app.go:10"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "core feature", Status: "IMPLEMENTED", Evidence: "app.go:10"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{
				{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "app.go:10", Summary: "nil guard", MinimalFix: "add early return on empty slice"},
				{ID: "F-002", Stage: 3, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "app.go:20", Summary: "out of threat model"},
			},
		},
	})
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("triage_only must force FAIL (never PASS or max_rounds ESCALATE), got %q notes=%v", out.Result.Verdict, out.GateNotes)
	}
	if out.ConsumesSubstantiveRound {
		t.Fatalf("triage_only must NOT consume substantive round")
	}
	if !strings.Contains(strings.Join(out.GateNotes, "\n"), "Triage-only alignment round") {
		t.Fatalf("expected triage-only gate note, got %v", out.GateNotes)
	}
	if out.Result.Findings[0].MinimalFix != "add early return on empty slice" || out.Result.Findings[1].Status != types.StatusWithdrawn {
		t.Fatalf("triage_only must preserve aligned minimal_fix and grounded withdrawal, got %+v", out.Result.Findings)
	}

	// 2. Uninspected downgrade in triage_only STILL triggers Rule 1 rollback!
	outUninspected := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		TriageOnly:       true,
		SubstantiveRound: 1,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result: &types.RoundResult{
			Verdict: types.VerdictFail,
			Findings: []types.Finding{
				{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10", Summary: "nil guard"},
				{ID: "F-002", Stage: 3, Severity: types.SeverityLow, Status: types.StatusWithdrawn, Location: "app.go:20", Summary: "withdrawn without reading"},
			},
		},
	})
	if !outUninspected.NeedsRule1Retry || outUninspected.ConsumesSubstantiveRound {
		t.Fatalf("triage_only uninspected withdrawal must still trigger Rule 1 and consume 0 rounds, got %+v", outUninspected)
	}
	if outUninspected.Result.Findings[1].Status != types.StatusOpen || outUninspected.Result.Findings[1].Severity != types.SeverityHigh {
		t.Fatalf("Rule 1 should revert uninspected withdrawal in triage_only, got %+v", outUninspected.Result.Findings[1])
	}
}

func TestStage1EvidenceMultiPathProseAndUnchangedReverify(t *testing.T) {
	// 1. Multi-path ("and", commas, natural-language sentences) Stage1Check.Evidence extracts each path:line cleanly.
	outMulti := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 1,
		MaxRounds:        3,
		InspectedEvidence: []types.FileEvidence{
			{Path: "packages/org/src/lca-router.ts", StartLine: 2095, EndLine: 2410, Source: "read_file"},
			{Path: "packages/runtime/src/index.ts", StartLine: 1, EndLine: 20, Source: "read_file"},
			{Path: "a.go", StartLine: 1, EndLine: 30, Source: "read_file"},
			{Path: "b.go", StartLine: 15, EndLine: 35, Source: "read_file"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "routes match", SourceRef: "packages/org/src/lca-router.ts:2102"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "LCA routes", Status: "IMPLEMENTED", Evidence: "packages/org/src/lca-router.ts:2102 and packages/org/src/lca-router.ts:2404"},
				{Requirement: "Runtime export", Status: "IMPLEMENTED", Evidence: "packages/runtime/src/index.ts:1. The diff against HEAD adds the runtime entry at 12:30 via http://127.0.0.1:3425."},
				{Requirement: "Comma & anchor refs", Status: "IMPLEMENTED", Evidence: "`a.go:10`, `b.go#L20-L30` (verified)"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings:           []types.Finding{},
		},
	})
	if outMulti.Result.Verdict != types.VerdictPass {
		t.Fatalf("multi-path/prose Stage1 evidence should PASS when all cited files were inspected, got verdict=%q notes=%v", outMulti.Result.Verdict, outMulti.GateNotes)
	}

	// 2. If one file inside a multi-path evidence list was NOT inspected, Rule 2 must still block!
	outMissingOne := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 1,
		MaxRounds:        3,
		InspectedEvidence: []types.FileEvidence{
			{Path: "a.go", StartLine: 1, EndLine: 30, Source: "read_file"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "a.go:10"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Two files", Status: "IMPLEMENTED", Evidence: "a.go:10 and b.go:20"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outMissingOne.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outMissingOne.GateNotes, "\n"), "b.go") {
		t.Fatalf("uninspected second path in multi-path evidence must FAIL citing b.go, got verdict=%q notes=%v", outMissingOne.Result.Verdict, outMissingOne.GateNotes)
	}

	// 3. Reverify Round 2 (non-cold-start): unchanged prior IMPLEMENTED file does NOT require redundant re-read!
	priorS1 := []types.Stage1Check{
		{Requirement: "LCA routes", Status: "IMPLEMENTED", Evidence: "packages/org/src/lca-router.ts:2102 and packages/org/src/lca-router.ts:2404"},
		{Requirement: "Other fix", Status: "PARTIAL", Evidence: "packages/org/src/other.ts:10"},
	}
	outReverifyOK := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorStage1Checks:   priorS1,
		PriorUnchangedPaths: []string{"packages/org/src/lca-router.ts"},
		InspectedEvidence: []types.FileEvidence{
			{Path: "packages/org/src/other.ts", StartLine: 1, EndLine: 30, Source: "read_file"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "packages/org/src/other.ts:10"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "LCA routes", Status: "IMPLEMENTED", Evidence: "packages/org/src/lca-router.ts:2102 and packages/org/src/lca-router.ts:2404"},
				{Requirement: "Other fix", Status: "IMPLEMENTED", Evidence: "packages/org/src/other.ts:10"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outReverifyOK.Result.Verdict != types.VerdictPass {
		t.Fatalf("unchanged prior IMPLEMENTED file should not require re-read on Round 2, got verdict=%q notes=%v", outReverifyOK.Result.Verdict, outReverifyOK.GateNotes)
	}

	// 4. On cold_start=true (or when file changed so not in PriorUnchangedPaths), re-read is STILL required!
	outCold := EvaluateRound(EvalInput{
		AuditType:           types.AuditCodeDelivery,
		ColdStart:           true,
		SubstantiveRound:    2,
		MaxRounds:           3,
		PriorStage1Checks:   priorS1,
		PriorUnchangedPaths: []string{"packages/org/src/lca-router.ts"},
		InspectedEvidence: []types.FileEvidence{
			{Path: "packages/org/src/other.ts", StartLine: 1, EndLine: 30, Source: "read_file"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "packages/org/src/other.ts:10"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "LCA routes", Status: "IMPLEMENTED", Evidence: "packages/org/src/lca-router.ts:2102"},
				{Requirement: "Other fix", Status: "IMPLEMENTED", Evidence: "packages/org/src/other.ts:10"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outCold.Result.Verdict != types.VerdictFail {
		t.Fatalf("cold_start must still require fresh read of prior IMPLEMENTED file, got verdict=%q", outCold.Result.Verdict)
	}
}

func TestPureDiskAuditInlineLocationDoesNotDeadlockRule1(t *testing.T) {
	prior := []types.Finding{
		{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline:§1.3", Summary: "missing field"},
	}

	// 1. Pure disk design_or_plan audit (InlineRev == nil, RequiredInspectPaths == ["docs/spec.md"]):
	//    closing `inline:§1.3` succeeds when docs/spec.md was freshly inspected this round!
	outOK := EvaluateRound(EvalInput{
		AuditType:            types.AuditDesignOrPlan,
		SubstantiveRound:     2,
		MaxRounds:            3,
		PriorFindings:        prior,
		RequiredInspectPaths: []string{"docs/spec.md"},
		InspectedEvidence: []types.FileEvidence{
			{Path: "docs/spec.md", StartLine: 1, EndLine: 120, Source: "read_file"},
		},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "complete", SourceRef: "docs/spec.md:10"}},
			Stage1PlanChecks:  []types.Stage1Check{{Requirement: "spec §1.3", Status: "IMPLEMENTED", Evidence: "docs/spec.md:10"}},
			Findings: []types.Finding{
				{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline:§1.3", Summary: "added in docs/spec.md"},
			},
		},
	})
	if outOK.NeedsRule1Retry || outOK.Result.Verdict != types.VerdictPass {
		t.Fatalf("pure-disk audit with inspected RequiredInspectPaths must close prior inline: finding cleanly, got retry=%v verdict=%q notes=%v", outOK.NeedsRule1Retry, outOK.Result.Verdict, outOK.GateNotes)
	}

	// 2. If docs/spec.md was NOT inspected this round, Rule 1 must STILL block closure!
	outNoRead := EvaluateRound(EvalInput{
		AuditType:            types.AuditDesignOrPlan,
		SubstantiveRound:     2,
		MaxRounds:            3,
		PriorFindings:        prior,
		RequiredInspectPaths: []string{"docs/spec.md"},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "complete", SourceRef: "docs/spec.md:10"}},
			Stage1PlanChecks:  []types.Stage1Check{{Requirement: "spec §1.3", Status: "IMPLEMENTED", Evidence: "docs/spec.md:10"}},
			Findings: []types.Finding{
				{ID: "F-001", Stage: 1, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline:§1.3"},
			},
		},
	})
	if !outNoRead.NeedsRule1Retry || outNoRead.Result.Findings[0].Status != types.StatusOpen {
		t.Fatalf("pure-disk audit without inspecting RequiredInspectPaths must still block inline: closure, got retry=%v finding=%+v", outNoRead.NeedsRule1Retry, outNoRead.Result.Findings[0])
	}
}

func TestCodeDeliveryInlineLocationUnblockedWithFreshHostEvidence(t *testing.T) {
	prior := []types.Finding{
		{ID: "F-007", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline: Trusted Harness Context", Summary: "stale host test evidence"},
	}

	// 1a. Host-only evidence (HostCommandOutputs only, InspectedEvidence nil, InlineRev nil):
	//     Rule 1 MUST accept closing an existing code_delivery inline: finding independently of Rule 2 verdict.
	outHostOnly := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      prior,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "pnpm test", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "tests pass", SourceRef: "inline: Trusted Harness Context"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "core feature", Status: "IMPLEMENTED", Evidence: "inline: Trusted Harness Context"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{
				{ID: "F-007", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline: Trusted Harness Context", Summary: "fresh pnpm test passed"},
			},
		},
	})
	if outHostOnly.NeedsRule1Retry || outHostOnly.Result.Findings[0].Status != types.StatusFixed {
		t.Fatalf("host-only evidence must allow Rule 1 closure of prior code_delivery inline: finding, got retry=%v finding=%+v notes=%v",
			outHostOnly.NeedsRule1Retry, outHostOnly.Result.Findings[0], outHostOnly.GateNotes)
	}

	// 1b. Workspace-only evidence (InspectedEvidence only, HostCommandOutputs nil, InlineRev nil):
	//     Rule 1 MUST accept downgrading severity (HIGH -> MEDIUM) of an existing code_delivery inline: finding.
	outWSOnly := EvaluateRound(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		SubstantiveRound:  2,
		MaxRounds:         3,
		PriorFindings:     prior,
		InspectedEvidence: []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictFail,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "checked app", SourceRef: "app.go:1"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "core feature", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{
				{ID: "F-007", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "inline: Trusted Harness Context", Summary: "downgraded after reading app.go"},
			},
		},
	})
	if outWSOnly.NeedsRule1Retry || outWSOnly.Result.Findings[0].Severity != types.SeverityMedium {
		t.Fatalf("workspace-only evidence must allow Rule 1 severity downgrade of prior code_delivery inline: finding, got retry=%v finding=%+v notes=%v",
			outWSOnly.NeedsRule1Retry, outWSOnly.Result.Findings[0], outWSOnly.GateNotes)
	}

	// 1c. Argv-only valid host command record (empty Command, nonempty Argv[0], InspectedEvidence nil):
	//     Rule 1 MUST accept closing an existing code_delivery inline: finding.
	outArgvOnly := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      prior,
		HostCommandOutputs: []types.HostCommandOutput{{Argv: []string{"go", "test", "./..."}, ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:            types.VerdictPass,
			DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "tests pass", SourceRef: "inline: Trusted Harness Context"}},
			Stage1PlanChecks:   []types.Stage1Check{{Requirement: "core feature", Status: "IMPLEMENTED", Evidence: "inline: Trusted Harness Context"}},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{
				{ID: "F-007", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline: Trusted Harness Context", Summary: "fresh go test passed"},
			},
		},
	})
	if outArgvOnly.NeedsRule1Retry || outArgvOnly.Result.Findings[0].Status != types.StatusFixed {
		t.Fatalf("argv-only valid host record must allow Rule 1 closure of prior code_delivery inline: finding, got retry=%v finding=%+v",
			outArgvOnly.NeedsRule1Retry, outArgvOnly.Result.Findings[0])
	}

	// 2. Zero evidence (no HostCommandOutputs AND no InspectedEvidence) must STILL block Rule 1 closure!
	outZeroEv := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Findings: []types.Finding{
				{ID: "F-007", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline: Trusted Harness Context"},
			},
		},
	})
	if !outZeroEv.NeedsRule1Retry || outZeroEv.Result.Findings[0].Status != types.StatusOpen {
		t.Fatalf("code_delivery inline: closure without any host outputs or workspace reads must still fail Rule 1, got retry=%v finding=%+v",
			outZeroEv.NeedsRule1Retry, outZeroEv.Result.Findings[0])
	}

	// 2b. Empty/blank host command records (empty command + empty/blank argv, zero workspace reads)
	//     MUST NOT satisfy Rule 1 and MUST keep the prior inline: finding OPEN!
	outEmptyHostRec := EvaluateRound(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings:    prior,
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "", ExitCode: 0},
			{Command: "   ", Argv: []string{"  "}, ExitCode: 0},
		},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Findings: []types.Finding{
				{ID: "F-007", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline: Trusted Harness Context"},
			},
		},
	})
	if !outEmptyHostRec.NeedsRule1Retry || outEmptyHostRec.Result.Findings[0].Status != types.StatusOpen {
		t.Fatalf("empty host command record must NOT satisfy Rule 1 or retire prior inline: finding, got retry=%v finding=%+v",
			outEmptyHostRec.NeedsRule1Retry, outEmptyHostRec.Result.Findings[0])
	}

	// 3. Relocating a real code path to inline: in code_delivery STILL fails Rule 1 even with fresh host outputs!
	outReloc := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   2,
		MaxRounds:          3,
		PriorFindings:      []types.Finding{{ID: "F-008", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "pnpm test", ExitCode: 0}},
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Findings: []types.Finding{
				{ID: "F-008", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusWithdrawn, Location: "inline:rebuttal"},
			},
		},
	})
	if !outReloc.NeedsRule1Retry || outReloc.Result.Findings[0].Location != "app.go:10" {
		t.Fatalf("relocating code finding to inline: must still fail Rule 1, got retry=%v finding=%+v", outReloc.NeedsRule1Retry, outReloc.Result.Findings[0])
	}
}

func TestRule2AuthoritativeEmptyPriorUnchangedBlocksRevertedStage1Citation(t *testing.T) {
	priorS1 := []types.Stage1Check{
		{Requirement: "app feature", Status: "IMPLEMENTED", Evidence: "app.go:1"},
		{Requirement: "stable feature", Status: "IMPLEMENTED", Evidence: "stable.go:1"},
	}

	// 1. Authoritative empty PriorUnchangedPaths (PriorUnchangedKnown=true, PriorUnchangedPaths=nil)
	//    even when app.go disappeared from base-relative WorkspaceChangedFiles after a revert:
	//    Rule 2 MUST block reusing stale app.go:1 without freshly re-reading app.go!
	outReverted := EvaluateRound(EvalInput{
		AuditType:             types.AuditCodeDelivery,
		SubstantiveRound:      2,
		MaxRounds:             3,
		PriorStage1Checks:     priorS1[:1],
		PriorUnchangedKnown:   true,
		PriorUnchangedPaths:   nil,
		WorkspaceChangedKnown: true,
		WorkspaceChangedFiles: []string{"other.go"},
		InspectedEvidence:     []types.FileEvidence{{Path: "other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs:    []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "other.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "app feature", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				{Requirement: "other feature", Status: "IMPLEMENTED", Evidence: "other.go:1"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outReverted.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outReverted.GateNotes, "\n"), "app.go") {
		t.Fatalf("authoritative empty PriorUnchangedPaths must block stale app.go Stage 1 citation after revert, got verdict=%q notes=%v",
			outReverted.Result.Verdict, outReverted.GateNotes)
	}

	// 2. Even without PriorUnchangedKnown, code_delivery MUST NOT fall back to base-relative WorkspaceChangedFiles!
	outNoFP := EvaluateRound(EvalInput{
		AuditType:             types.AuditCodeDelivery,
		SubstantiveRound:      2,
		MaxRounds:             3,
		PriorStage1Checks:     priorS1[:1],
		PriorUnchangedKnown:   false,
		PriorUnchangedPaths:   nil,
		WorkspaceChangedKnown: true,
		WorkspaceChangedFiles: []string{"other.go"},
		InspectedEvidence:     []types.FileEvidence{{Path: "other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs:    []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "other.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "app feature", Status: "IMPLEMENTED", Evidence: "app.go:1"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outNoFP.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outNoFP.GateNotes, "\n"), "app.go") {
		t.Fatalf("code_delivery without fingerprint data must not fall back to base-relative WorkspaceChangedFiles, got verdict=%q notes=%v",
			outNoFP.Result.Verdict, outNoFP.GateNotes)
	}

	// 3. Partial fingerprint match: unchanged stable.go can be reused, while reverted app.go MUST be re-read.
	outMixed := EvaluateRound(EvalInput{
		AuditType:             types.AuditCodeDelivery,
		SubstantiveRound:      2,
		MaxRounds:             3,
		PriorStage1Checks:     priorS1,
		PriorUnchangedKnown:   true,
		PriorUnchangedPaths:   []string{"stable.go"},
		WorkspaceChangedKnown: true,
		WorkspaceChangedFiles: []string{"other.go"},
		InspectedEvidence:     []types.FileEvidence{{Path: "other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs:    []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "other.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "app feature", Status: "IMPLEMENTED", Evidence: "app.go:1"},
				{Requirement: "stable feature", Status: "IMPLEMENTED", Evidence: "stable.go:1"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	notesJoined := strings.Join(outMixed.GateNotes, "\n")
	if outMixed.Result.Verdict != types.VerdictFail || !strings.Contains(notesJoined, "app.go") || strings.Contains(notesJoined, "stable.go") {
		t.Fatalf("expected stable.go reuse and app.go block, got verdict=%q notes=%v", outMixed.Result.Verdict, outMixed.GateNotes)
	}
}

func TestRule2VerifiedStage1CitationsRequirePriorRangeGrounding(t *testing.T) {
	// 1. Round 1 reads only app.go:1-10 but cites app.go:100 as IMPLEMENTED -> fails range grounding
	//    and MUST NOT emit app.go:100 in VerifiedStage1Citations.
	outR1 := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 10, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "feature", Status: "IMPLEMENTED", Evidence: "app.go:100"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outR1.Result.Verdict != types.VerdictFail || len(outR1.VerifiedStage1Citations) != 0 {
		t.Fatalf("ungrounded range citation must FAIL and emit zero VerifiedStage1Citations, got verdict=%q verified=%+v",
			outR1.Result.Verdict, outR1.VerifiedStage1Citations)
	}

	// 2. Round 2 with PriorVerifiedStage1Known=true and empty PriorVerifiedStage1 (even if whole-file
	//    hash matched in PriorUnchangedPaths) MUST STILL reject app.go:100!
	outR2 := EvaluateRound(EvalInput{
		AuditType:                types.AuditCodeDelivery,
		SubstantiveRound:         2,
		MaxRounds:                3,
		PriorStage1Checks:        outR1.Result.Stage1PlanChecks,
		PriorUnchangedKnown:      true,
		PriorUnchangedPaths:      []string{"app.go"},
		PriorVerifiedStage1Known: true,
		PriorVerifiedStage1:      outR1.VerifiedStage1Citations,
		InspectedEvidence:        []types.FileEvidence{{Path: "other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs:       []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "other.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "feature", Status: "IMPLEMENTED", Evidence: "app.go:100"},
				{Requirement: "other", Status: "IMPLEMENTED", Evidence: "other.go:1"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outR2.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outR2.GateNotes, "\n"), "app.go") {
		t.Fatalf("failed prior citation must not become reusable on next round, got verdict=%q notes=%v",
			outR2.Result.Verdict, outR2.GateNotes)
	}

	// 3. A grounded citation (app.go:10) IS emitted in VerifiedStage1Citations and reusable as app.go:10,
	//    but does NOT authorize an uninspected citation to app.go:100 in the same file.
	outGrounded := EvaluateRound(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictFail,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:10"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "feature", Status: "IMPLEMENTED", Evidence: "app.go:10"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if len(outGrounded.VerifiedStage1Citations) != 1 || outGrounded.VerifiedStage1Citations[0].Path != "app.go" || outGrounded.VerifiedStage1Citations[0].StartLine != 10 {
		t.Fatalf("expected grounded app.go:10 in VerifiedStage1Citations, got %+v", outGrounded.VerifiedStage1Citations)
	}

	outReuseSame := EvaluateRound(EvalInput{
		AuditType:                types.AuditCodeDelivery,
		SubstantiveRound:         2,
		MaxRounds:                3,
		PriorStage1Checks:        outGrounded.Result.Stage1PlanChecks,
		PriorVerifiedStage1Known: true,
		PriorVerifiedStage1:      outGrounded.VerifiedStage1Citations,
		InspectedEvidence:        []types.FileEvidence{{Path: "other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs:       []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "other.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "feature", Status: "IMPLEMENTED", Evidence: "app.go:10"},
				{Requirement: "other", Status: "IMPLEMENTED", Evidence: "other.go:1"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outReuseSame.Result.Verdict != types.VerdictPass {
		t.Fatalf("reusing exact verified app.go:10 should PASS, got verdict=%q notes=%v", outReuseSame.Result.Verdict, outReuseSame.GateNotes)
	}

	outShiftLine := EvaluateRound(EvalInput{
		AuditType:                types.AuditCodeDelivery,
		SubstantiveRound:         2,
		MaxRounds:                3,
		PriorStage1Checks:        outGrounded.Result.Stage1PlanChecks,
		PriorVerifiedStage1Known: true,
		PriorVerifiedStage1:      outGrounded.VerifiedStage1Citations,
		InspectedEvidence:        []types.FileEvidence{{Path: "other.go", StartLine: 1, EndLine: 20, Source: "read_file"}},
		HostCommandOutputs:       []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "other.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "feature", Status: "IMPLEMENTED", Evidence: "app.go:100"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	})
	if outShiftLine.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outShiftLine.GateNotes, "\n"), "app.go") {
		t.Fatalf("verified app.go:10 must NOT authorize uninspected app.go:100, got verdict=%q notes=%v", outShiftLine.Result.Verdict, outShiftLine.GateNotes)
	}
}
