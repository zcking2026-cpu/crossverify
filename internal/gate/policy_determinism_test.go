package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"crossverify/internal/types"
)

type memPathFactsView struct {
	resolved map[bool]map[string]struct {
		rel     string
		missing bool
		ok      bool
	}
	docs map[string]bool
}

func (m *memPathFactsView) ResolveWorkspacePath(raw string, stripPunctuation bool) (string, bool, bool) {
	if m.resolved != nil {
		if byRaw, ok := m.resolved[stripPunctuation]; ok {
			if hit, exists := byRaw[raw]; exists {
				return hit.rel, hit.missing, hit.ok
			}
		}
	}
	return "", false, false
}

func (m *memPathFactsView) IsRegularNonExecDoc(rel string) bool {
	if m.docs == nil {
		return false
	}
	return m.docs[rel]
}

func TestDecisionEnginePureNonMutatingAndOrderIndependent(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"app.go":         {rel: "app.go", missing: false, ok: true},
				"other.go":       {rel: "other.go", missing: false, ok: true},
				"docs/plan.md":   {rel: "docs/plan.md", missing: false, ok: true},
				"docs/missing.md": {rel: "docs/missing.md", missing: true, ok: true},
				"staged_a.go":    {rel: "staged_a.go", missing: false, ok: true},
				"staged_b.go":    {rel: "staged_b.go", missing: false, ok: true},
			},
			true: {
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"other.go": {rel: "other.go", missing: false, ok: true},
			},
		},
		docs: map[string]bool{
			"docs/plan.md": true,
		},
	}

	callerResult := &types.RoundResult{
		Verdict: types.VerdictPass,
		Summary: "Initial model result",
		DerivedInvariants: []types.DerivedInvariant{
			{ID: "INV-1", Description: "Safe bounds", SourceRef: "app.go:1"},
		},
		Stage1PlanChecks: []types.Stage1Check{
			{Requirement: "Req A", Status: "IMPLEMENTED", Evidence: "app.go:10"},
			{Requirement: "Req B", Status: "IMPLEMENTED", Evidence: "other.go:20"},
		},
		Stage2CodeAndTests: types.Stage2Result{
			TestIntegrityStatus:   "SOLID",
			RequestedHostCommands: []string{"go vet ./...", "go test ./..."},
			CommandsRun: []types.ExecutedCommandResult{
				{CommandID: "unit", Command: []string{"go", "test", "./internal/gate"}, Status: "executed", ExitCode: 0, Output: "ok"},
			},
		},
		Findings: []types.Finding{
			{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "A", Location: "other.go:20"},
		},
		GateNotes: []string{"caller-existing-note"},
	}

	beforeJSON, err := json.Marshal(callerResult)
	if err != nil {
		t.Fatalf("marshal before: %v", err)
	}

	eng := NewDecisionEngine()

	in1 := EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    "/virtual/repo",
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings: []types.Finding{
			{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "", Location: "app.go:100"},
		},
		RequiredInspectPaths: []string{"docs/plan.md", "docs/missing.md"},
		FilteredStagedFiles:  []string{"staged_a.go", "staged_b.go"},
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 25, Source: "read_file", ContentSHA256: "sha-app"},
			{Path: "docs/plan.md", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "sha-plan"},
		},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "lint", ExitCode: 2, Output: "lint fail"},
			{Command: "fmt", ExitCode: 1, Output: "fmt fail"},
			{Command: "go test ./...", ExitCode: 0, Output: "pass"},
		},
		Result: callerResult,
	}

	in1.HostCommandOutputs = []types.HostCommandOutput{
		{Command: "lint", ExitCode: 2, Output: "lint fail"},
		{Command: "fmt", ExitCode: 1, Output: "fmt fail"},
		{Command: "go test ./...", ExitCode: 0, Output: "pass"},
	}
	in1.Result = callerResult

	// Also test equivalent pending command spellings in RequestedHostCommands (F-002):
	// reversing ["go test ./...", "go  test ./..."] must pick the same canonical representative.
	callerResult.Stage2CodeAndTests.RequestedHostCommands = []string{"go vet ./...", "go test ./...", "go  test ./..."}
	beforeJSON, err = json.Marshal(callerResult)
	if err != nil {
		t.Fatalf("marshal before (with equiv cmds): %v", err)
	}

	resReversedCmds := &types.RoundResult{}
	*resReversedCmds = *callerResult
	resReversedCmds.Stage2CodeAndTests.RequestedHostCommands = []string{"go  test ./...", "go test ./...", "go vet ./..."}

	in2 := in1
	in2.RequiredInspectPaths = []string{"docs/missing.md", "docs/plan.md"}
	in2.FilteredStagedFiles = []string{"staged_b.go", "staged_a.go"}
	in2.InspectedEvidence = []types.FileEvidence{
		{Path: "docs/plan.md", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "sha-plan"},
		{Path: "app.go", StartLine: 1, EndLine: 25, Source: "read_file", ContentSHA256: "sha-app"},
	}
	in2.HostCommandOutputs = []types.HostCommandOutput{
		{Command: "go test ./...", ExitCode: 0, Output: "pass"},
		{Command: "fmt", ExitCode: 1, Output: "fmt fail"},
		{Command: "lint", ExitCode: 2, Output: "lint fail"},
	}
	in2.Result = resReversedCmds

	out1 := eng.Evaluate(in1, facts)
	out2 := eng.Evaluate(in2, facts)

	afterJSON, err := json.Marshal(callerResult)
	if err != nil {
		t.Fatalf("marshal after: %v", err)
	}
	if string(beforeJSON) != string(afterJSON) {
		t.Fatalf("DecisionEngine.Evaluate mutated caller in.Result in-place!\nbefore: %s\nafter:  %s", beforeJSON, afterJSON)
	}

	if out1.PolicyVersion != CurrentPolicyVersion || out2.PolicyVersion != CurrentPolicyVersion {
		t.Fatalf("PolicyVersion = (%q, %q), want %q", out1.PolicyVersion, out2.PolicyVersion, CurrentPolicyVersion)
	}
	if out1.EvidenceDigest == "" || out1.EvidenceDigest != out2.EvidenceDigest {
		t.Fatalf("EvidenceDigest mismatch on shuffled inputs: %q vs %q", out1.EvidenceDigest, out2.EvidenceDigest)
	}
	if out1.Result.Verdict != out2.Result.Verdict {
		t.Fatalf("Verdict mismatch on shuffled inputs: %q vs %q", out1.Result.Verdict, out2.Result.Verdict)
	}
	if !slices.Equal(out1.GateNotes, out2.GateNotes) {
		t.Fatalf("GateNotes not byte-identical across shuffled inputs:\nout1: %#v\nout2: %#v", out1.GateNotes, out2.GateNotes)
	}
	if !slices.Equal(out1.Result.GateNotes, out2.Result.GateNotes) {
		t.Fatalf("Result.GateNotes not byte-identical across shuffled inputs:\nout1: %#v\nout2: %#v", out1.Result.GateNotes, out2.Result.GateNotes)
	}

	// Verify equivalent pending command spellings in RequestedHostCommands deduplicate deterministically
	// AND PriorRequestedCommands retains precedence over new RequestedHostCommands spellings.
	equivA := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "A", Status: "IMPLEMENTED", Evidence: "app.go:10"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go test ./...", "go  test ./..."}},
	}
	equivB := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "A", Status: "IMPLEMENTED", Evidence: "app.go:10"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID", RequestedHostCommands: []string{"go  test ./...", "go test ./..."}},
	}
	equivBaseIn := EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    "/virtual/repo",
		SubstantiveRound: 1,
		MaxRounds:        3,
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 25, Source: "read_file", ContentSHA256: "sha-app"},
		},
		Result: equivA,
	}
	outEquivA := eng.Evaluate(equivBaseIn, facts)
	equivBaseIn.Result = equivB
	outEquivB := eng.Evaluate(equivBaseIn, facts)
	if !slices.Equal(outEquivA.Result.Stage2CodeAndTests.RequestedHostCommands, outEquivB.Result.Stage2CodeAndTests.RequestedHostCommands) ||
		!slices.Equal(outEquivA.GateNotes, outEquivB.GateNotes) {
		t.Fatalf("equivalent RequestedHostCommands spellings were order-dependent:\nA cmds=%v notes=%v\nB cmds=%v notes=%v",
			outEquivA.Result.Stage2CodeAndTests.RequestedHostCommands, outEquivA.GateNotes,
			outEquivB.Result.Stage2CodeAndTests.RequestedHostCommands, outEquivB.GateNotes)
	}
	// PriorRequestedCommands retains precedence over newer spelling in RequestedHostCommands.
	equivBaseIn.PriorRequestedCommands = []string{"go   test   ./..."}
	equivBaseIn.Result = equivA
	outPriorPrec := eng.Evaluate(equivBaseIn, facts)
	if !slices.Equal(outPriorPrec.Result.Stage2CodeAndTests.RequestedHostCommands, []string{"go   test   ./..."}) {
		t.Fatalf("expected PriorRequestedCommands spelling precedence, got %v", outPriorPrec.Result.Stage2CodeAndTests.RequestedHostCommands)
	}

	// Verify option_selection determinism as well (including PolicyVersion, EvidenceDigest, and non-mutation).
	optRes := &types.RoundResult{
		Verdict: types.VerdictPass,
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "A",
			Options: []types.OptionAssessment{
				{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:5"}},
			},
		},
	}
	optBefore, _ := json.Marshal(optRes)
	var firstNotes []string
	var firstDigest string
	for iter := 0; iter < 5; iter++ {
		optOut := eng.Evaluate(EvalInput{
			AuditType:            types.AuditOptionSelection,
			WorkspaceRoot:        "/virtual/repo",
			SubstantiveRound:     1,
			MaxRounds:            3,
			SubmittedOptionIDs:   []string{"B", "C", "A"},
			RequiredInspectPaths: []string{"docs/missing.md", "docs/plan.md"},
			InspectedEvidence: []types.FileEvidence{
				{Path: "app.go", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "sha-app"},
			},
			Result: optRes,
		}, facts)
		if optOut.PolicyVersion != CurrentPolicyVersion || optOut.EvidenceDigest == "" {
			t.Fatalf("option_selection missing PolicyVersion or EvidenceDigest: %+v", optOut)
		}
		if iter == 0 {
			firstNotes = optOut.GateNotes
			firstDigest = optOut.EvidenceDigest
		} else if !slices.Equal(optOut.GateNotes, firstNotes) || optOut.EvidenceDigest != firstDigest {
			t.Fatalf("option_selection non-deterministic across iterations (iter=%d):\nfirst: %#v (%s)\ncur:   %#v (%s)",
				iter, firstNotes, firstDigest, optOut.GateNotes, optOut.EvidenceDigest)
		}
		optOutAgain := eng.Evaluate(EvalInput{
			AuditType:            types.AuditOptionSelection,
			WorkspaceRoot:        "/virtual/repo",
			SubstantiveRound:     1,
			MaxRounds:            3,
			SubmittedOptionIDs:   []string{"A", "C", "B"},
			RequiredInspectPaths: []string{"docs/plan.md", "docs/missing.md"},
			InspectedEvidence: []types.FileEvidence{
				{Path: "app.go", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "sha-app"},
			},
			Result: optRes,
		}, facts)
		if !slices.Equal(optOut.GateNotes, optOutAgain.GateNotes) || optOut.EvidenceDigest != optOutAgain.EvidenceDigest {
			t.Fatalf("option_selection non-deterministic:\nrun1: %#v\nrun2: %#v", optOut.GateNotes, optOutAgain.GateNotes)
		}
	}
	optAfter, _ := json.Marshal(optRes)
	if string(optBefore) != string(optAfter) {
		t.Fatalf("option_selection mutated caller optRes in-place!")
	}
}

func TestCapturePathFactsIsolatesEvaluationFromLiveFSChanges(t *testing.T) {
	// 1. Docs-only isolation: README.md captured as regular non-exec doc; deleting it on disk
	// after CapturePathFacts MUST NOT alter Evaluate outputs.
	wsDocs := t.TempDir()
	readmePath := filepath.Join(wsDocs, "README.md")
	if err := os.WriteFile(readmePath, []byte("# Docs\n"), 0o600); err != nil {
		t.Fatalf("write README.md: %v", err)
	}
	inDocs := EvalInput{
		AuditType:                 types.AuditCodeDelivery,
		WorkspaceRoot:             wsDocs,
		SubstantiveRound:          1,
		MaxRounds:                 3,
		RequiredInspectPaths:      []string{"README.md"},
		WorkspaceChangedFiles:     []string{"README.md"},
		WorkspaceChangedKnown:     true,
		WorkspaceDocsOnlyEligible: true,
		InspectedEvidence: []types.FileEvidence{
			{Path: "README.md", StartLine: 1, EndLine: 1, Source: "read_file", ContentSHA256: "sha-readme"},
		},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "Docs match", SourceRef: "README.md:1"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Docs", Status: "IMPLEMENTED", Evidence: "README.md:1"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "N/A"},
		},
	}

	factsDocs := CapturePathFacts(inDocs)
	if !factsDocs.IsRegularNonExecDoc("README.md") {
		t.Fatalf("expected README.md to be captured as regular non-exec doc")
	}

	eng := NewDecisionEngine()
	outDocsBefore := eng.Evaluate(inDocs, factsDocs)
	if outDocsBefore.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS before deletion, got verdict=%q notes=%v", outDocsBefore.Result.Verdict, outDocsBefore.GateNotes)
	}

	if err := os.Remove(readmePath); err != nil {
		t.Fatalf("remove README.md: %v", err)
	}

	outDocsAfter := eng.Evaluate(inDocs, factsDocs)
	if outDocsBefore.Result.Verdict != outDocsAfter.Result.Verdict ||
		!slices.Equal(outDocsBefore.GateNotes, outDocsAfter.GateNotes) ||
		outDocsBefore.EvidenceDigest != outDocsAfter.EvidenceDigest {
		t.Fatalf("Evaluate diverged after README.md deletion despite pre-captured facts!\nbefore: %+v\nafter:  %+v", outDocsBefore, outDocsAfter)
	}

	// 2. Boundary whitespace preservation (stripPunctuation=false on " app.go") vs model punctuation
	// trimming (stripPunctuation=true on "`app.go`" and Stage 1 "app.go:10.").
	wsCode := t.TempDir()
	spaceAppPath := filepath.Join(wsCode, " app.go")
	appPath := filepath.Join(wsCode, "app.go")
	if err := os.WriteFile(spaceAppPath, []byte("package app\nfunc Space() {}\n"), 0o600); err != nil {
		t.Fatalf("write ' app.go': %v", err)
	}
	if err := os.WriteFile(appPath, []byte("package app\nfunc Real() {}\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}

	inCode := EvalInput{
		AuditType:            types.AuditCodeDelivery,
		WorkspaceRoot:        wsCode,
		SubstantiveRound:     1,
		MaxRounds:            3,
		RequiredInspectPaths: []string{" app.go"},
		InspectedEvidence: []types.FileEvidence{
			{Path: " app.go", StartLine: 1, EndLine: 2, Source: "read_file", ContentSHA256: "sha-space"},
			{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file", ContentSHA256: "sha-app"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "Code checked", SourceRef: "`app.go`"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Space file", Status: "IMPLEMENTED", Evidence: " app.go:1"},
				{Requirement: "Code ref with trailing punct", Status: "IMPLEMENTED", Evidence: "app.go:10."},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	}

	factsCode := CapturePathFacts(inCode)
	relSpace, missingSpace, okSpace := factsCode.ResolveWorkspacePath(" app.go", false)
	if !okSpace || missingSpace || relSpace != " app.go" {
		t.Fatalf("stripPunctuation=false must preserve ' app.go', got rel=%q missing=%v ok=%v", relSpace, missingSpace, okSpace)
	}
	relTrim, missingTrim, okTrim := factsCode.ResolveWorkspacePath("`app.go`", true)
	if !okTrim || missingTrim || relTrim != "app.go" {
		t.Fatalf("stripPunctuation=true must trim backticks to 'app.go', got rel=%q missing=%v ok=%v", relTrim, missingTrim, okTrim)
	}

	outCodeBefore := eng.Evaluate(inCode, factsCode)
	if outCodeBefore.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS for ' app.go' and 'app.go:10.', got verdict=%q notes=%v", outCodeBefore.Result.Verdict, outCodeBefore.GateNotes)
	}

	if err := os.Remove(spaceAppPath); err != nil {
		t.Fatalf("remove ' app.go': %v", err)
	}
	if err := os.Remove(appPath); err != nil {
		t.Fatalf("remove app.go: %v", err)
	}

	outCodeAfter := eng.Evaluate(inCode, factsCode)
	if outCodeBefore.Result.Verdict != outCodeAfter.Result.Verdict ||
		!slices.Equal(outCodeBefore.GateNotes, outCodeAfter.GateNotes) ||
		outCodeBefore.EvidenceDigest != outCodeAfter.EvidenceDigest {
		t.Fatalf("Evaluate diverged after code deletion despite pre-captured facts!\nbefore: %+v\nafter:  %+v", outCodeBefore, outCodeAfter)
	}
}

func TestEvidenceDigestSensitiveToAllFiveEvidenceClasses(t *testing.T) {
	base := EvidenceDigestInput{
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file", ContentSHA256: "wt-sha-1", ContentLFSHA256: "wt-lf-1"},
			{Path: "util.go", StartLine: 5, EndLine: 15, Source: "git_diff", ContentSHA256: "wt-sha-2", ContentLFSHA256: "wt-lf-2"},
		},
		ExecutedCmds: []types.ExecutedCommandResult{
			{CommandID: "test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "PASS"},
			{CommandID: "vet", Command: []string{"go", "vet", "./..."}, Status: "executed", ExitCode: 0, Output: ""},
		},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "npm test", Argv: []string{"npm", "test"}, ExitCode: 0, Output: "all green"},
			{Command: "npm lint", Argv: []string{"npm", "lint"}, ExitCode: 0, Output: "0 errors"},
		},
		InspectedStagedDigests: []types.StagedEvidenceDigest{
			{Path: "app.go", DiffSHA256: "staged-diff-sha-1"},
			{Path: "util.go", DiffSHA256: "staged-diff-sha-2"},
		},
		VerifiedStage1Citations: []types.VerifiedStage1Citation{
			{Path: "app.go", StartLine: 10, EndLine: 12, ContentSHA256: "s1-sha-1"},
			{Path: "util.go", StartLine: 6, EndLine: 6, ContentSHA256: "s1-sha-2"},
		},
	}

	baseDigest := ComputeEvidenceDigest(base)
	if len(baseDigest) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex digest, got %q", baseDigest)
	}

	// Shuffling every slice MUST produce the exact same digest.
	shuffled := EvidenceDigestInput{
		InspectedEvidence:       []types.FileEvidence{base.InspectedEvidence[1], base.InspectedEvidence[0]},
		ExecutedCmds:            []types.ExecutedCommandResult{base.ExecutedCmds[1], base.ExecutedCmds[0]},
		HostCommandOutputs:      []types.HostCommandOutput{base.HostCommandOutputs[1], base.HostCommandOutputs[0]},
		InspectedStagedDigests:  []types.StagedEvidenceDigest{base.InspectedStagedDigests[1], base.InspectedStagedDigests[0]},
		VerifiedStage1Citations: []types.VerifiedStage1Citation{base.VerifiedStage1Citations[1], base.VerifiedStage1Citations[0]},
	}
	if got := ComputeEvidenceDigest(shuffled); got != baseDigest {
		t.Fatalf("shuffled EvidenceDigestInput produced different digest: %q vs %q", got, baseDigest)
	}

	// 1. Mutate Class 1 (InspectedEvidence)
	m1 := base
	m1.InspectedEvidence = append([]types.FileEvidence{}, base.InspectedEvidence...)
	m1.InspectedEvidence[0].ContentSHA256 = "wt-sha-1-mutated"
	if got := ComputeEvidenceDigest(m1); got == baseDigest {
		t.Fatalf("Class 1 mutation did not change EvidenceDigest")
	}

	// 2. Mutate Class 2 (ExecutedCmds)
	m2 := base
	m2.ExecutedCmds = append([]types.ExecutedCommandResult{}, base.ExecutedCmds...)
	m2.ExecutedCmds[0].Output = "PASS (cached?)"
	if got := ComputeEvidenceDigest(m2); got == baseDigest {
		t.Fatalf("Class 2 mutation did not change EvidenceDigest")
	}

	// 3. Mutate Class 3 (HostCommandOutputs)
	m3 := base
	m3.HostCommandOutputs = append([]types.HostCommandOutput{}, base.HostCommandOutputs...)
	m3.HostCommandOutputs[0].Output = "different stdout"
	if got := ComputeEvidenceDigest(m3); got == baseDigest {
		t.Fatalf("Class 3 mutation did not change EvidenceDigest")
	}

	// 4. Mutate Class 4 (InspectedStagedDigests) — identical path "app.go", different DiffSHA256, working-tree hashes held constant!
	m4 := base
	m4.InspectedStagedDigests = append([]types.StagedEvidenceDigest{}, base.InspectedStagedDigests...)
	m4.InspectedStagedDigests[0].DiffSHA256 = "staged-diff-sha-1-CHANGED"
	if got := ComputeEvidenceDigest(m4); got == baseDigest {
		t.Fatalf("Class 4 staged DiffSHA256 mutation with identical path and worktree hash did not change EvidenceDigest")
	}

	// Legacy InspectedStagedPaths fallback (when InspectedStagedDigests is empty) AND mixed
	// uncovered InspectedStagedPaths alongside InspectedStagedDigests must each be distinct.
	legacyA := base
	legacyA.InspectedStagedDigests = nil
	legacyA.InspectedStagedPaths = []string{"app.go"}
	legacyB := base
	legacyB.InspectedStagedDigests = nil
	legacyB.InspectedStagedPaths = []string{"other.go"}
	legacyEmpty := base
	legacyEmpty.InspectedStagedDigests = nil
	legacyEmpty.InspectedStagedPaths = nil
	dLegA, dLegB, dLegEmpty := ComputeEvidenceDigest(legacyA), ComputeEvidenceDigest(legacyB), ComputeEvidenceDigest(legacyEmpty)
	if dLegA == dLegB || dLegA == dLegEmpty || dLegA == baseDigest {
		t.Fatalf("legacy InspectedStagedPaths fallback failed distinctness: A=%s B=%s empty=%s base=%s", dLegA, dLegB, dLegEmpty, baseDigest)
	}
	mixedCovered := base
	mixedCovered.InspectedStagedPaths = []string{"app.go", "util.go"}
	mixedUncovered := base
	mixedUncovered.InspectedStagedPaths = []string{"app.go", "extra_staged.go"}
	if gotCov, gotUncov := ComputeEvidenceDigest(mixedCovered), ComputeEvidenceDigest(mixedUncovered); gotCov != baseDigest || gotUncov == baseDigest {
		t.Fatalf("mixed InspectedStagedDigests + InspectedStagedPaths handling failed: covered=%s uncovered=%s base=%s", gotCov, gotUncov, baseDigest)
	}

	// 5. Mutate Class 5 (VerifiedStage1Citations)
	m5 := base
	m5.VerifiedStage1Citations = append([]types.VerifiedStage1Citation{}, base.VerifiedStage1Citations...)
	m5.VerifiedStage1Citations[0].ContentSHA256 = "s1-sha-1-mutated"
	if got := ComputeEvidenceDigest(m5); got == baseDigest {
		t.Fatalf("Class 5 VerifiedStage1Citations mutation did not change EvidenceDigest")
	}

	// Verify DecisionEngine.Evaluate itself propagates staged digest (Class 4) and relied-on
	// PriorVerifiedStage1 (Class 5) changes into EvalOutput.EvidenceDigest.
	eng := NewDecisionEngine()
	evalBase := EvalInput{
		AuditType:                types.AuditCodeDelivery,
		WorkspaceRoot:            "/virtual/repo",
		SubstantiveRound:         2,
		MaxRounds:                3,
		PriorVerifiedStage1Known: true,
		PriorVerifiedStage1: []types.VerifiedStage1Citation{
			{Path: "prior.go", StartLine: 10, EndLine: 10, ContentSHA256: "prior-sha-1"},
		},
		InspectedEvidence: []types.FileEvidence{
			{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file", ContentSHA256: "wt-sha-1"},
		},
		InspectedStagedDigests: []types.StagedEvidenceDigest{
			{Path: "app.go", DiffSHA256: "staged-sha-1"},
		},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict:           types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "prior", Status: "IMPLEMENTED", Evidence: "prior.go:10"},
				{Requirement: "new", Status: "IMPLEMENTED", Evidence: "app.go:10"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	}
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"prior.go": {rel: "prior.go", missing: false, ok: true},
			},
			true: {
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"prior.go": {rel: "prior.go", missing: false, ok: true},
			},
		},
	}
	outBase := eng.Evaluate(evalBase, facts)

	evalMutStaged := evalBase
	evalMutStaged.InspectedStagedDigests = []types.StagedEvidenceDigest{{Path: "app.go", DiffSHA256: "staged-sha-2"}}
	outMutStaged := eng.Evaluate(evalMutStaged, facts)
	if outMutStaged.EvidenceDigest == outBase.EvidenceDigest {
		t.Fatalf("DecisionEngine.Evaluate did not propagate StagedEvidenceDigest.DiffSHA256 change")
	}

	evalMutPrior := evalBase
	evalMutPrior.PriorVerifiedStage1 = []types.VerifiedStage1Citation{{Path: "prior.go", StartLine: 10, EndLine: 10, ContentSHA256: "prior-sha-2"}}
	outMutPrior := eng.Evaluate(evalMutPrior, facts)
	if outMutPrior.EvidenceDigest == outBase.EvidenceDigest {
		t.Fatalf("DecisionEngine.Evaluate did not propagate PriorVerifiedStage1 ContentSHA256 change")
	}
}

func TestComputeMultiModelEvidenceDigestDeterministic(t *testing.T) {
	p1 := map[string]ReviewerProvenance{
		"claude": {Alias: "claude", PolicyVersion: "v2.0", EvidenceDigest: "aaa"},
		"codex":  {Alias: "codex", PolicyVersion: "v2.0", EvidenceDigest: "bbb"},
	}
	p2 := map[string]ReviewerProvenance{
		"codex":  {Alias: "codex", PolicyVersion: "v2.0", EvidenceDigest: "bbb"},
		"claude": {Alias: "claude", PolicyVersion: "v2.0", EvidenceDigest: "aaa"},
	}
	d1 := ComputeMultiModelEvidenceDigest(p1)
	d2 := ComputeMultiModelEvidenceDigest(p2)
	if len(d1) != 64 || d1 != d2 {
		t.Fatalf("expected identical 64-char digest, got %q vs %q", d1, d2)
	}

	// Mutate alias, policy version, evidence digest, or map key.
	mutAlias := map[string]ReviewerProvenance{
		"claude": {Alias: "claude-alt", PolicyVersion: "v2.0", EvidenceDigest: "aaa"},
		"codex":  {Alias: "codex", PolicyVersion: "v2.0", EvidenceDigest: "bbb"},
	}
	mutPolicy := map[string]ReviewerProvenance{
		"claude": {Alias: "claude", PolicyVersion: "v2.1", EvidenceDigest: "aaa"},
		"codex":  {Alias: "codex", PolicyVersion: "v2.0", EvidenceDigest: "bbb"},
	}
	mutEv := map[string]ReviewerProvenance{
		"claude": {Alias: "claude", PolicyVersion: "v2.0", EvidenceDigest: "aaa-changed"},
		"codex":  {Alias: "codex", PolicyVersion: "v2.0", EvidenceDigest: "bbb"},
	}
	mutKey := map[string]ReviewerProvenance{
		"claude-2": {Alias: "claude", PolicyVersion: "v2.0", EvidenceDigest: "aaa"},
		"codex":    {Alias: "codex", PolicyVersion: "v2.0", EvidenceDigest: "bbb"},
	}
	for name, m := range map[string]map[string]ReviewerProvenance{
		"alias":  mutAlias,
		"policy": mutPolicy,
		"digest": mutEv,
		"key":    mutKey,
	} {
		if got := ComputeMultiModelEvidenceDigest(m); got == d1 {
			t.Fatalf("mutating %s did not change multi-model provenance digest", name)
		}
	}
}

func TestPolicyVersionValidation(t *testing.T) {
	if CurrentPolicyVersion != "v2.0" {
		t.Fatalf("CurrentPolicyVersion = %q, want v2.0", CurrentPolicyVersion)
	}
	if !IsSupportedPolicyVersion("v2.0") {
		t.Fatalf("IsSupportedPolicyVersion(\"v2.0\") must be true")
	}
	for _, bad := range []string{"", "v1-legacy", "v99.0", "v2.1", "v2"} {
		if IsSupportedPolicyVersion(bad) {
			t.Fatalf("IsSupportedPolicyVersion(%q) must be false", bad)
		}
	}
}

func TestFindingEvaluationIsolatedUnit(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"app.go": {rel: "app.go", missing: false, ok: true},
			},
			true: {
				"app.go": {rel: "app.go", missing: false, ok: true},
			},
		},
	}

	// 1. Omission restoration
	resOmit := &types.RoundResult{Verdict: types.VerdictPass, Findings: nil}
	outOmit := evaluateFindingTransitions(EvalInput{
		AuditType:     types.AuditCodeDelivery,
		WorkspaceRoot: "/repo",
		PriorFindings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10"}},
	}, resOmit, nil, facts)
	if !outOmit.needsRetry || !slices.Equal(outOmit.unverifiedIDs, []string{"F-1"}) || len(resOmit.Findings) != 1 || resOmit.Findings[0].ID != "F-1" {
		t.Fatalf("omission restoration failed: out=%+v findings=%+v", outOmit, resOmit.Findings)
	}

	// 2. Invalid closure + severity downgrade rollback
	resBadClose := &types.RoundResult{
		Verdict:  types.VerdictPass,
		Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "app.go:10"}},
	}
	outBadClose := evaluateFindingTransitions(EvalInput{
		AuditType:     types.AuditCodeDelivery,
		WorkspaceRoot: "/repo",
		PriorFindings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10"}},
	}, resBadClose, nil, facts)
	if !outBadClose.needsRetry || resBadClose.Findings[0].Status != types.StatusOpen || resBadClose.Findings[0].Severity != types.SeverityHigh {
		t.Fatalf("invalid closure rollback failed: out=%+v finding=%+v", outBadClose, resBadClose.Findings[0])
	}

	// 3. Inline code_delivery fallback (passes with HostCommandOutputs, fails without any evidence)
	resInlineOK := &types.RoundResult{
		Verdict:  types.VerdictPass,
		Findings: []types.Finding{{ID: "F-2", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline: Trusted Harness Context"}},
	}
	outInlineOK := evaluateFindingTransitions(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      "/repo",
		PriorFindings:      []types.Finding{{ID: "F-2", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline: Trusted Harness Context"}},
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
	}, resInlineOK, nil, facts)
	if outInlineOK.needsRetry || resInlineOK.Findings[0].Status != types.StatusFixed {
		t.Fatalf("inline code_delivery fallback with host outputs failed: out=%+v finding=%+v", outInlineOK, resInlineOK.Findings[0])
	}

	resInlineNoEv := &types.RoundResult{
		Verdict:  types.VerdictPass,
		Findings: []types.Finding{{ID: "F-2", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "inline: Trusted Harness Context"}},
	}
	outInlineNoEv := evaluateFindingTransitions(EvalInput{
		AuditType:     types.AuditCodeDelivery,
		WorkspaceRoot: "/repo",
		PriorFindings: []types.Finding{{ID: "F-2", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "inline: Trusted Harness Context"}},
	}, resInlineNoEv, nil, facts)
	if !outInlineNoEv.needsRetry || resInlineNoEv.Findings[0].Status != types.StatusOpen {
		t.Fatalf("inline code_delivery without evidence must roll back: out=%+v finding=%+v", outInlineNoEv, resInlineNoEv.Findings[0])
	}

	// 4. Option ownership change rollback without inspection, and pass with inspection
	resOwnerBad := &types.RoundResult{
		Verdict:  types.VerdictFail,
		Findings: []types.Finding{{ID: "F-3", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "B", Location: "app.go:10"}},
	}
	outOwnerBad := evaluateFindingTransitions(EvalInput{
		AuditType:     types.AuditOptionSelection,
		WorkspaceRoot: "/repo",
		PriorFindings: []types.Finding{{ID: "F-3", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10"}},
	}, resOwnerBad, nil, facts)
	if !outOwnerBad.needsRetry || resOwnerBad.Findings[0].OptionID != "A" {
		t.Fatalf("uninspected option ownership change must roll back: out=%+v finding=%+v", outOwnerBad, resOwnerBad.Findings[0])
	}

	resOwnerOK := &types.RoundResult{
		Verdict:  types.VerdictFail,
		Findings: []types.Finding{{ID: "F-3", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "B", Location: "app.go:10"}},
	}
	outOwnerOK := evaluateFindingTransitions(EvalInput{
		AuditType:     types.AuditOptionSelection,
		WorkspaceRoot: "/repo",
		PriorFindings: []types.Finding{{ID: "F-3", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10"}},
	}, resOwnerOK, []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file"}}, facts)
	if outOwnerOK.needsRetry || resOwnerOK.Findings[0].OptionID != "B" {
		t.Fatalf("inspected option ownership change should succeed: out=%+v finding=%+v", outOwnerOK, resOwnerOK.Findings[0])
	}
}

func TestFilteredStagedFilesRequiresInspectedStagedPaths(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"app.go":      {rel: "app.go", missing: false, ok: true},
				"filtered.go": {rel: "filtered.go", missing: false, ok: true},
			},
			true: {
				"app.go":      {rel: "app.go", missing: false, ok: true},
				"filtered.go": {rel: "filtered.go", missing: false, ok: true},
			},
		},
	}

	eng := NewDecisionEngine()
	baseResult := &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "check", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}

	// FilteredStagedFiles entry present ONLY in InspectedStagedDigests (absent from InspectedStagedPaths)
	// MUST still block PASS under Rule 2 while still contributing its digest to EvidenceDigest.
	outOnlyDigest := eng.Evaluate(EvalInput{
		AuditType:              types.AuditCodeDelivery,
		WorkspaceRoot:          "/virtual/repo",
		SubstantiveRound:       1,
		MaxRounds:              3,
		FilteredStagedFiles:    []string{"filtered.go"},
		InspectedStagedPaths:   nil,
		InspectedStagedDigests: []types.StagedEvidenceDigest{{Path: "filtered.go", DiffSHA256: "staged-digest-1"}},
		InspectedEvidence:      []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "wt-sha"}},
		HostCommandOutputs:     []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:                 baseResult,
	}, facts)
	if outOnlyDigest.Result.Verdict != types.VerdictFail {
		t.Fatalf("FilteredStagedFiles present only in InspectedStagedDigests (not InspectedStagedPaths) must FAIL Rule 2, got %q (notes=%v)",
			outOnlyDigest.Result.Verdict, outOnlyDigest.GateNotes)
	}

	// Providing matching InspectedStagedPaths clears Rule 2 -> PASS.
	outWithPath := eng.Evaluate(EvalInput{
		AuditType:              types.AuditCodeDelivery,
		WorkspaceRoot:          "/virtual/repo",
		SubstantiveRound:       1,
		MaxRounds:              3,
		FilteredStagedFiles:    []string{"filtered.go"},
		InspectedStagedPaths:   []string{"filtered.go"},
		InspectedStagedDigests: []types.StagedEvidenceDigest{{Path: "filtered.go", DiffSHA256: "staged-digest-1"}},
		InspectedEvidence:      []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "wt-sha"}},
		HostCommandOutputs:     []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result:                 baseResult,
	}, facts)
	if outWithPath.Result.Verdict != types.VerdictPass {
		t.Fatalf("FilteredStagedFiles present in InspectedStagedPaths should PASS, got %q (notes=%v)",
			outWithPath.Result.Verdict, outWithPath.GateNotes)
	}
}
