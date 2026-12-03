package gate

import (
	"os"
	"path/filepath"
	"testing"

	"crossverify/internal/types"
)

var (
	benchGateEvalSink  EvalOutput
	benchGateSynthSink types.SynthesizedReport
)

func BenchmarkGateEvaluate(b *testing.B) {
	ws := b.TempDir()
	if err := os.MkdirAll(filepath.Join(ws, "internal"), 0o755); err != nil {
		b.Fatalf("mkdir internal: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(ws, "docs"), 0o755); err != nil {
		b.Fatalf("mkdir docs: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "app.go"), []byte("package app\nfunc Run() int {\n\treturn 42\n}\n"), 0o600); err != nil {
		b.Fatalf("write app.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "internal", "auth.go"), []byte("package internal\nfunc Check(ok bool) bool {\n\treturn ok\n}\n"), 0o600); err != nil {
		b.Fatalf("write internal/auth.go: %v", err)
	}
	if err := os.WriteFile(filepath.Join(ws, "docs", "plan.md"), []byte("# Plan\n\n- Requirement 1\n- Requirement 2\n"), 0o600); err != nil {
		b.Fatalf("write docs/plan.md: %v", err)
	}

	b.Run("EvaluateRound", func(b *testing.B) {
		in := EvalInput{
			AuditType:        types.AuditCodeDelivery,
			DeliveryMode:     types.DeliveryPreCommit,
			WorkspaceRoot:    ws,
			SubstantiveRound: 2,
			MaxRounds:        3,
			PriorVerdict:     types.VerdictFail,
			PriorFindings: []types.Finding{
				{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:1-4", Summary: "Missing guard"},
				{ID: "F-002", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "app.go:1-4", Summary: "Return check"},
			},
			PriorVerifiedStage1: []types.VerifiedStage1Citation{
				{Path: "app.go", StartLine: 1, EndLine: 4, ContentSHA256: "sha-app-r1"},
			},
			PriorVerifiedStage1Known: true,
			RequiredInspectPaths:     []string{"docs/plan.md"},
			InspectedEvidence: []types.FileEvidence{
				{Path: "app.go", StartLine: 1, EndLine: 4, Source: "read_file", ContentSHA256: "sha-app-r2"},
				{Path: "internal/auth.go", StartLine: 1, EndLine: 4, Source: "read_file", ContentSHA256: "sha-auth-r2"},
				{Path: "docs/plan.md", StartLine: 1, EndLine: 4, Source: "read_file", ContentSHA256: "sha-plan-r2"},
			},
			HostCommandOutputs: []types.HostCommandOutput{
				{Command: "go vet ./...", ExitCode: 0, Output: "ok"},
				{Command: "go test ./...", ExitCode: 0, Output: "ok"},
			},
			Result: &types.RoundResult{
				Verdict: types.VerdictPass,
				Summary: "All prior findings fixed and Stage 1 citations verified",
				DerivedInvariants: []types.DerivedInvariant{
					{ID: "INV-1", Description: "Auth checks enforced", SourceRef: "internal/auth.go:2"},
					{ID: "INV-2", Description: "App returns invariant value", SourceRef: "app.go:2"},
				},
				Stage1PlanChecks: []types.Stage1Check{
					{Requirement: "Requirement 1", Status: "IMPLEMENTED", Evidence: "app.go:1-4"},
					{Requirement: "Requirement 2", Status: "IMPLEMENTED", Evidence: "internal/auth.go:1-4"},
				},
				Stage2CodeAndTests: types.Stage2Result{
					TestIntegrityStatus: "SOLID",
					CommandsRun: []types.ExecutedCommandResult{
						{CommandID: "unit", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "pass"},
					},
				},
				Findings: []types.Finding{
					{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "internal/auth.go:1-4", Summary: "Missing guard"},
					{ID: "F-002", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusFixed, Location: "app.go:1-4", Summary: "Return check"},
					{ID: "F-003", Stage: 2, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "app.go:3", Summary: "Minor style note"},
				},
			},
		}

		// Sanity check before timing: Stage 1 citations + EvidenceDigest + VerdictPass.
		probe := EvaluateRound(in)
		if probe.Result.Verdict != types.VerdictPass || len(probe.VerifiedStage1Citations) == 0 || probe.EvidenceDigest == "" {
			b.Fatalf("unexpected probe EvalOutput: verdict=%s cites=%d digest=%q notes=%v",
				probe.Result.Verdict, len(probe.VerifiedStage1Citations), probe.EvidenceDigest, probe.GateNotes)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchGateEvalSink = EvaluateRound(in)
		}
	})

	b.Run("SynthesizeMultiModelWithFacts", func(b *testing.B) {
		perModel := map[string]*types.RoundResult{
			"claude-opus": {
				Verdict: types.VerdictFail,
				Summary: "Claude review",
				Findings: []types.Finding{
					{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:2", Summary: "Auth bypass"},
					{ID: "F-002", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "app.go:3", Summary: "Error swallowed"},
				},
				Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test -race ./..."}},
			},
			"codex-gpt": {
				Verdict: types.VerdictFail,
				Summary: "Codex review",
				Findings: []types.Finding{
					{ID: "C-001", Stage: 3, Severity: types.SeverityCritical, Status: types.StatusOpen, Location: "internal/auth.go:1-4", Summary: "Auth check missing"},
					{ID: "C-002", Stage: 1, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "docs/plan.md:3", Summary: "Doc clarification"},
				},
				Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go vet ./..."}},
			},
			"agy-gemini": {
				Verdict: types.VerdictPass,
				Summary: "Gemini review",
				Findings: []types.Finding{
					{ID: "G-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "app.go:2", Summary: "Fixed"},
				},
			},
		}
		modelOrder := []string{"claude-opus", "codex-gpt", "agy-gemini"}
		usedModels := map[string]string{
			"claude-opus": "claude/claude-opus-4-6",
			"codex-gpt":   "codex/gpt-5.4",
			"agy-gemini":  "antigravity/gemini-2.5-pro",
		}
		facts := CaptureSynthPathFacts(ws, perModel)

		probe := SynthesizeMultiModelWithFacts(perModel, modelOrder, nil, usedModels, facts)
		if len(probe.ConsensusIssues) == 0 || len(probe.SingleModelCatches) == 0 {
			b.Fatalf("expected consensus + single-model catches in synthesis probe, got %+v", probe)
		}

		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			benchGateSynthSink = SynthesizeMultiModelWithFacts(perModel, modelOrder, nil, usedModels, facts)
		}
	})
}
