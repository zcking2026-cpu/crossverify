package gate

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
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
				"app.go":          {rel: "app.go", missing: false, ok: true},
				"other.go":        {rel: "other.go", missing: false, ok: true},
				"docs/plan.md":    {rel: "docs/plan.md", missing: false, ok: true},
				"docs/missing.md": {rel: "docs/missing.md", missing: true, ok: true},
				"staged_a.go":     {rel: "staged_a.go", missing: false, ok: true},
				"staged_b.go":     {rel: "staged_b.go", missing: false, ok: true},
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

func TestDeterminismAndConflictDuplicateFindingIDs(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"other.go": {rel: "other.go", missing: false, ok: true},
			},
			true: {
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"other.go": {rel: "other.go", missing: false, ok: true},
			},
		},
	}
	eng := NewDecisionEngine()
	baseIn := func() EvalInput {
		return EvalInput{
			AuditType:        types.AuditCodeDelivery,
			WorkspaceRoot:    "/virtual/repo",
			SubstantiveRound: 1,
			MaxRounds:        3,
			InspectedEvidence: []types.FileEvidence{
				{Path: "app.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-app"},
				{Path: "other.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-other"},
			},
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		}
	}

	// 1. Exact duplicate findings collapse idempotently regardless of order -> PASS.
	exactF := types.Finding{
		ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed,
		OptionID: "A", Location: "app.go:10", Summary: "nil check", Evidence: "app.go:10",
		CounterexampleOrImpact: "panic", WhyTestsMissedIt: "no nil test", MinimalFix: "add check",
	}
	inExact := baseIn()
	inExact.SubstantiveRound = 2
	inExact.PriorFindings = []types.Finding{
		{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10", Summary: "nil check", Evidence: "app.go:10", CounterexampleOrImpact: "panic", WhyTestsMissedIt: "no nil test", MinimalFix: "add check"},
		{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10", Summary: "nil check", Evidence: "app.go:10", CounterexampleOrImpact: "panic", WhyTestsMissedIt: "no nil test", MinimalFix: "add check"},
	}
	inExact.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings:           []types.Finding{exactF, exactF},
	}
	outExact := eng.Evaluate(inExact, facts)
	if outExact.Result.Verdict != types.VerdictPass || len(outExact.Result.Findings) != 1 || len(outExact.GateNotes) != 0 {
		t.Fatalf("exact duplicate findings should collapse cleanly to PASS with 1 finding and 0 notes, got verdict=%q findings=%+v notes=%v",
			outExact.Result.Verdict, outExact.Result.Findings, outExact.GateNotes)
	}

	// 2. Conflicting duplicate Finding.ID in res.Findings attempting to weaken a PriorFinding
	//    MUST force FAIL (ESCALATE at MaxRounds), emit deterministic GateNote, retain OPEN/HIGH
	//    and verified prior Location/OptionID regardless of order, AND allow a clean follow-up PASS!
	priorF := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10"}
	weak := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "B", Location: "other.go:20"}
	strong := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10"}

	inConf1 := baseIn()
	inConf1.SubstantiveRound = 2
	inConf1.PriorFindings = []types.Finding{priorF}
	inConf1.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings:           []types.Finding{strong, weak},
	}
	inConf2 := inConf1
	resConf2 := *inConf1.Result
	resConf2.Findings = []types.Finding{weak, strong}
	inConf2.Result = &resConf2

	outConf1 := eng.Evaluate(inConf1, facts)
	outConf2 := eng.Evaluate(inConf2, facts)
	if outConf1.Result.Verdict != types.VerdictFail || outConf2.Result.Verdict != types.VerdictFail {
		t.Fatalf("conflicting duplicate Finding.ID must force FAIL, got %q and %q", outConf1.Result.Verdict, outConf2.Result.Verdict)
	}
	if !slices.Equal(outConf1.GateNotes, outConf2.GateNotes) || len(outConf1.GateNotes) == 0 {
		t.Fatalf("conflicting duplicate Finding.ID GateNotes must be non-empty and order-independent: %v vs %v", outConf1.GateNotes, outConf2.GateNotes)
	}
	if len(outConf1.Result.Findings) != 2 || len(outConf2.Result.Findings) != 2 || !slices.Equal(outConf1.Result.Findings, outConf2.Result.Findings) {
		t.Fatalf("conflicting duplicate Finding.ID with distinct (Location, OptionID) claims must preserve both deterministically: %+v vs %+v", outConf1.Result.Findings, outConf2.Result.Findings)
	}
	kept := outConf1.Result.Findings[0]
	if kept.ID != "F-001" || kept.Status != types.StatusOpen || kept.Severity != types.SeverityHigh || kept.Location != "app.go:10" || kept.OptionID != "A" {
		t.Fatalf("conflicting duplicate weakened verified prior finding: got %+v", kept)
	}
	extra := outConf1.Result.Findings[1]
	if extra.ID != "F-001#conflict-1" || extra.Status != types.StatusOpen || extra.Severity != types.SeverityHigh || extra.Location != "other.go:20" || extra.OptionID != "B" {
		t.Fatalf("conflicting duplicate extra claim mismatch: got %+v", extra)
	}

	// At SubstantiveRound >= MaxRounds, conflict forces ESCALATE.
	inConfEsc := inConf1
	inConfEsc.SubstantiveRound = 3
	outConfEsc := eng.Evaluate(inConfEsc, facts)
	if outConfEsc.Result.Verdict != types.VerdictEscalate {
		t.Fatalf("conflicting duplicate at MaxRounds must ESCALATE, got %q", outConfEsc.Result.Verdict)
	}

	// Save/reload clean follow-up round resolving BOTH primary and conflict claim MUST converge to PASS!
	inFollow := baseIn()
	inFollow.SubstantiveRound = 3
	inFollow.PriorFindings = slices.Clone(outConf1.Result.Findings)
	inFollow.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{
			{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "A", Location: "app.go:10"},
			{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "B", Location: "other.go:20"},
		},
	}
	outFollow := eng.Evaluate(inFollow, facts)
	if outFollow.Result.Verdict != types.VerdictPass {
		t.Fatalf("clean follow-up round after conflicting round must converge to PASS, got %q notes=%v", outFollow.Result.Verdict, outFollow.GateNotes)
	}

	// 3. Conflicting duplicate Finding.ID in PriorFindings across permutations forces FAIL and stays byte-identical.
	priorLow := types.Finding{ID: "F-009", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "other.go:5"}
	priorHigh := types.Finding{ID: "F-009", Stage: 2, Severity: types.SeverityCritical, Status: types.StatusOpen, Location: "app.go:5"}
	inPriorA := baseIn()
	inPriorA.SubstantiveRound = 2
	inPriorA.PriorFindings = []types.Finding{priorLow, priorHigh}
	inPriorA.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings:           []types.Finding{},
	}
	inPriorB := inPriorA
	inPriorB.PriorFindings = []types.Finding{priorHigh, priorLow}
	outPriorA := eng.Evaluate(inPriorA, facts)
	outPriorB := eng.Evaluate(inPriorB, facts)
	if outPriorA.Result.Verdict != types.VerdictFail || outPriorB.Result.Verdict != types.VerdictFail {
		t.Fatalf("conflicting duplicate in PriorFindings must force FAIL, got %q and %q", outPriorA.Result.Verdict, outPriorB.Result.Verdict)
	}
	if !slices.Equal(outPriorA.GateNotes, outPriorB.GateNotes) || !slices.Equal(outPriorA.Result.Findings, outPriorB.Result.Findings) {
		t.Fatalf("conflicting duplicate in PriorFindings must be permutation-invariant:\nA: %+v (%v)\nB: %+v (%v)",
			outPriorA.Result.Findings, outPriorA.GateNotes, outPriorB.Result.Findings, outPriorB.GateNotes)
	}

	// 4. Empty ID == "" collision in res.Findings and in PriorFindings MUST emit blocking GateNote and force non-PASS.
	inEmpty := baseIn()
	inEmpty.SubstantiveRound = 1
	inEmpty.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{
			{ID: "", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "app.go:1"},
			{ID: "", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "other.go:2"},
		},
	}
	outEmpty := eng.Evaluate(inEmpty, facts)
	if outEmpty.Result.Verdict == types.VerdictPass || len(outEmpty.GateNotes) == 0 {
		t.Fatalf("empty Finding.ID collision in res.Findings must force non-PASS and emit blocking GateNote, got verdict=%q notes=%v", outEmpty.Result.Verdict, outEmpty.GateNotes)
	}
	inPriorEmpty := baseIn()
	inPriorEmpty.SubstantiveRound = 2
	inPriorEmpty.PriorFindings = []types.Finding{
		{ID: "", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "app.go:1"},
		{ID: "", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "other.go:2"},
	}
	inPriorEmpty.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	outPriorEmpty := eng.Evaluate(inPriorEmpty, facts)
	if outPriorEmpty.Result.Verdict == types.VerdictPass || len(outPriorEmpty.GateNotes) == 0 {
		t.Fatalf("empty Finding.ID collision in PriorFindings must force non-PASS and emit blocking GateNote, got verdict=%q notes=%v", outPriorEmpty.Result.Verdict, outPriorEmpty.GateNotes)
	}

	// Round 1 (empty PriorFindings) conflicting duplicate F-001 -> save/reload -> clean Round 2 PASS.
	inR1Conf := baseIn()
	inR1Conf.SubstantiveRound = 1
	inR1Conf.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{
			{ID: "F-050", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10"},
			{ID: "F-050", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "app.go:10"},
		},
	}
	outR1Conf := eng.Evaluate(inR1Conf, facts)
	if outR1Conf.Result.Verdict != types.VerdictFail {
		t.Fatalf("Round 1 conflicting duplicate must FAIL, got %q", outR1Conf.Result.Verdict)
	}
	inR2Clean := baseIn()
	inR2Clean.SubstantiveRound = 2
	inR2Clean.PriorFindings = slices.Clone(outR1Conf.Result.Findings)
	inR2Clean.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		Findings: []types.Finding{
			{ID: "F-050", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "app.go:10"},
		},
	}
	outR2Clean := eng.Evaluate(inR2Clean, facts)
	if outR2Clean.Result.Verdict != types.VerdictPass {
		t.Fatalf("clean Round 2 after Round 1 conflict must converge to PASS, got %q notes=%v", outR2Clean.Result.Verdict, outR2Clean.GateNotes)
	}

	// 5. Shuffled omitted PriorFindings MUST produce canonically sorted Result.Findings.
	inOmitA := baseIn()
	inOmitA.SubstantiveRound = 2
	inOmitA.PriorFindings = []types.Finding{
		{ID: "F-003", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:30"},
		{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10"},
		{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:20"},
	}
	inOmitA.Result = &types.RoundResult{
		Verdict:            types.VerdictPass,
		DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "app.go:1"}},
		Stage1PlanChecks:   []types.Stage1Check{{Requirement: "r", Status: "IMPLEMENTED", Evidence: "app.go:1"}},
		Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
	}
	inOmitB := inOmitA
	inOmitB.PriorFindings = []types.Finding{inOmitA.PriorFindings[1], inOmitA.PriorFindings[2], inOmitA.PriorFindings[0]}
	outOmitA := eng.Evaluate(inOmitA, facts)
	outOmitB := eng.Evaluate(inOmitB, facts)
	if !slices.Equal(outOmitA.Result.Findings, outOmitB.Result.Findings) {
		t.Fatalf("shuffled omitted PriorFindings produced different Result.Findings order:\nA: %+v\nB: %+v", outOmitA.Result.Findings, outOmitB.Result.Findings)
	}
	if len(outOmitA.Result.Findings) != 3 || outOmitA.Result.Findings[0].ID != "F-001" || outOmitA.Result.Findings[1].ID != "F-002" || outOmitA.Result.Findings[2].ID != "F-003" {
		t.Fatalf("expected omitted PriorFindings sorted as [F-001, F-002, F-003], got %+v", outOmitA.Result.Findings)
	}
}

func TestDeterminismAndConflictOptionSelection(t *testing.T) {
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
	eng := NewDecisionEngine()
	baseEvs := []types.FileEvidence{{Path: "app.go", StartLine: 1, EndLine: 20, Source: "read_file", ContentSHA256: "sha-app"}}

	// 1. Whitespace-trimmed OptionID / RecommendedOption + exact duplicate OptionAssessment collapse -> PASS.
	optA := types.OptionAssessment{OptionID: " A ", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:5"}}
	optB := types.OptionAssessment{OptionID: "B", Feasibility: "RISKY", CodebaseEvidence: []string{"app.go:10"}}
	outTrim := eng.Evaluate(EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      "/virtual/repo",
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  baseEvs,
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			OptionEvaluation: &types.OptionEvaluation{
				RecommendedOption: " A ",
				Options:           []types.OptionAssessment{optA, optB, optB},
			},
		},
	}, facts)
	if outTrim.Result.Verdict != types.VerdictPass {
		t.Fatalf("trimmed OptionID/RecommendedOption and exact duplicate OptionAssessment should PASS, got %q notes=%v",
			outTrim.Result.Verdict, outTrim.GateNotes)
	}

	// 2. Conflicting duplicate OptionID assessments across permutations MUST force FAIL, emit identical
	//    GateNotes, and prevent viableCount / allInfeasible / assessed divergence!
	optAInfeas := types.OptionAssessment{OptionID: "A", Feasibility: "INFEASIBLE", Dealbreakers: []string{"deadlock"}, CodebaseEvidence: []string{"app.go:5"}}
	optAViable := types.OptionAssessment{OptionID: "A", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:5"}}
	optBInfeas := types.OptionAssessment{OptionID: "B", Feasibility: "INFEASIBLE", Dealbreakers: []string{"broken"}, CodebaseEvidence: []string{"app.go:10"}}

	inOptConf1 := EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      "/virtual/repo",
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  baseEvs,
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			OptionEvaluation: &types.OptionEvaluation{
				RecommendedOption: "A",
				Options:           []types.OptionAssessment{optAInfeas, optAViable, optBInfeas},
			},
		},
	}
	inOptConf2 := inOptConf1
	resOptConf2 := &types.RoundResult{
		Verdict: types.VerdictPass,
		OptionEvaluation: &types.OptionEvaluation{
			RecommendedOption: "A",
			Options:           []types.OptionAssessment{optBInfeas, optAViable, optAInfeas},
		},
	}
	inOptConf2.Result = resOptConf2

	outOptConf1 := eng.Evaluate(inOptConf1, facts)
	outOptConf2 := eng.Evaluate(inOptConf2, facts)
	if outOptConf1.Result.Verdict != types.VerdictFail || outOptConf2.Result.Verdict != types.VerdictFail {
		t.Fatalf("conflicting duplicate OptionID must force FAIL across permutations, got %q and %q",
			outOptConf1.Result.Verdict, outOptConf2.Result.Verdict)
	}
	if !slices.Equal(outOptConf1.GateNotes, outOptConf2.GateNotes) {
		t.Fatalf("conflicting duplicate OptionID GateNotes diverged across permutations:\n1: %v\n2: %v",
			outOptConf1.GateNotes, outOptConf2.GateNotes)
	}

	// Conflicting duplicate OptionID with model-requested ESCALATE (when B is VIABLE and A is [VIABLE, INFEASIBLE])
	// must NOT flip viableCount or allow early ESCALATE in either permutation.
	optBViable := types.OptionAssessment{OptionID: "B", Feasibility: "VIABLE", CodebaseEvidence: []string{"app.go:10"}}
	inOptEsc1 := EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      "/virtual/repo",
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  baseEvs,
		Result: &types.RoundResult{
			Verdict: types.VerdictEscalate,
			OptionEvaluation: &types.OptionEvaluation{
				Options: []types.OptionAssessment{optAViable, optAInfeas, optBViable},
			},
		},
	}
	inOptEsc2 := inOptEsc1
	inOptEsc2.Result = &types.RoundResult{
		Verdict: types.VerdictEscalate,
		OptionEvaluation: &types.OptionEvaluation{
			Options: []types.OptionAssessment{optBViable, optAInfeas, optAViable},
		},
	}
	outOptEsc1 := eng.Evaluate(inOptEsc1, facts)
	outOptEsc2 := eng.Evaluate(inOptEsc2, facts)
	if outOptEsc1.Result.Verdict != types.VerdictFail || outOptEsc2.Result.Verdict != types.VerdictFail {
		t.Fatalf("conflicting duplicate OptionID must block early ESCALATE across permutations, got %q and %q",
			outOptEsc1.Result.Verdict, outOptEsc2.Result.Verdict)
	}
	if !slices.Equal(outOptEsc1.GateNotes, outOptEsc2.GateNotes) {
		t.Fatalf("conflicting duplicate OptionID ESCALATE GateNotes diverged:\n1: %v\n2: %v",
			outOptEsc1.GateNotes, outOptEsc2.GateNotes)
	}

	// 3. Conflicting duplicate Finding.ID with differing OptionIDs ("A" vs "B") MUST preserve BOTH
	//    conflicting OptionID owners so option-blocker checks cannot be bypassed in either permutation!
	fOptA := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:5"}
	fOptB := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "B", Location: "app.go:5"}
	inFindOpt1 := EvalInput{
		AuditType:          types.AuditOptionSelection,
		WorkspaceRoot:      "/virtual/repo",
		SubstantiveRound:   1,
		MaxRounds:          3,
		SubmittedOptionIDs: []string{"A", "B"},
		InspectedEvidence:  baseEvs,
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			OptionEvaluation: &types.OptionEvaluation{
				RecommendedOption: "B",
				Options:           []types.OptionAssessment{optAViable, optB},
			},
			Findings: []types.Finding{fOptA, fOptB},
		},
	}
	inFindOpt2 := inFindOpt1
	resFindOpt2 := *inFindOpt1.Result
	resFindOpt2.Findings = []types.Finding{fOptB, fOptA}
	inFindOpt2.Result = &resFindOpt2

	outFindOpt1 := eng.Evaluate(inFindOpt1, facts)
	outFindOpt2 := eng.Evaluate(inFindOpt2, facts)
	if outFindOpt1.Result.Verdict != types.VerdictFail || outFindOpt2.Result.Verdict != types.VerdictFail {
		t.Fatalf("conflicting finding OptionID owners must force FAIL, got %q and %q", outFindOpt1.Result.Verdict, outFindOpt2.Result.Verdict)
	}
	if !slices.Equal(outFindOpt1.GateNotes, outFindOpt2.GateNotes) {
		t.Fatalf("conflicting finding OptionID GateNotes diverged:\n1: %v\n2: %v", outFindOpt1.GateNotes, outFindOpt2.GateNotes)
	}
	if !strings.Contains(strings.Join(outFindOpt1.GateNotes, "\n"), `affects recommendation`) {
		t.Fatalf("expected option-blocker GateNote for RecommendedOption B even with conflicting OptionID A/B, got %v", outFindOpt1.GateNotes)
	}
}

func TestDeterminismStage1PriorNormalizationAndOutputSorting(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"./app.go": {rel: "app.go", missing: false, ok: true},
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"a.go":     {rel: "a.go", missing: false, ok: true},
				"z.go":     {rel: "z.go", missing: false, ok: true},
			},
			true: {
				"./app.go": {rel: "app.go", missing: false, ok: true},
				"app.go":   {rel: "app.go", missing: false, ok: true},
				"a.go":     {rel: "a.go", missing: false, ok: true},
				"z.go":     {rel: "z.go", missing: false, ok: true},
			},
		},
	}
	eng := NewDecisionEngine()

	// 1. PriorVerifiedStage1 with "./app.go" vs "app.go" (even with swapped SHAs) must normalize BEFORE sorting/deduping!
	cDotZ := types.VerifiedStage1Citation{Path: "./app.go", StartLine: 10, EndLine: 10, ContentSHA256: "sha-zzz"}
	cPlainA := types.VerifiedStage1Citation{Path: "app.go", StartLine: 10, EndLine: 10, ContentSHA256: "sha-aaa"}
	cPlainZ := types.VerifiedStage1Citation{Path: "app.go", StartLine: 10, EndLine: 10, ContentSHA256: "sha-zzz"}
	cDotA := types.VerifiedStage1Citation{Path: "./app.go", StartLine: 10, EndLine: 10, ContentSHA256: "sha-aaa"}
	makeIn := func(prior []types.VerifiedStage1Citation, checks []types.Stage1Check) EvalInput {
		return EvalInput{
			AuditType:                types.AuditCodeDelivery,
			WorkspaceRoot:            "/virtual/repo",
			SubstantiveRound:         2,
			MaxRounds:                3,
			PriorVerifiedStage1Known: true,
			PriorVerifiedStage1:      prior,
			InspectedEvidence: []types.FileEvidence{
				{Path: "z.go", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "sha-z"},
				{Path: "a.go", StartLine: 1, EndLine: 10, Source: "read_file", ContentSHA256: "sha-a"},
			},
			HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
			Result: &types.RoundResult{
				Verdict:            types.VerdictPass,
				DerivedInvariants:  []types.DerivedInvariant{{ID: "INV-1", Description: "ok", SourceRef: "a.go:1"}},
				Stage1PlanChecks:   checks,
				Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			},
		}
	}

	checks1 := []types.Stage1Check{
		{Requirement: "Prior", Status: "IMPLEMENTED", Evidence: "app.go:10"},
		{Requirement: "Z", Status: "IMPLEMENTED", Evidence: "z.go:5"},
		{Requirement: "A", Status: "IMPLEMENTED", Evidence: "a.go:5"},
	}
	checks2 := []types.Stage1Check{checks1[2], checks1[0], checks1[1]}

	out1 := eng.Evaluate(makeIn([]types.VerifiedStage1Citation{cDotZ, cPlainA}, checks1), facts)
	out2 := eng.Evaluate(makeIn([]types.VerifiedStage1Citation{cPlainZ, cDotA}, checks2), facts)
	if out1.Result.Verdict != types.VerdictPass || out2.Result.Verdict != types.VerdictPass {
		t.Fatalf("expected PASS, got %q (%v) and %q (%v)", out1.Result.Verdict, out1.GateNotes, out2.Result.Verdict, out2.GateNotes)
	}
	if out1.EvidenceDigest != out2.EvidenceDigest {
		t.Fatalf("EvidenceDigest differed for ./app.go vs app.go permutation: %q vs %q", out1.EvidenceDigest, out2.EvidenceDigest)
	}
	// If normalized BEFORE sorting, "sha-aaa" < "sha-zzz", so VerifiedStage1Citations[1] ("app.go:10") carries "sha-aaa" in BOTH runs.
	if !slices.Equal(out1.VerifiedStage1Citations, out2.VerifiedStage1Citations) {
		t.Fatalf("VerifiedStage1Citations not sorted/identical across Stage1 permutation:\n1: %+v\n2: %+v",
			out1.VerifiedStage1Citations, out2.VerifiedStage1Citations)
	}
	if len(out1.VerifiedStage1Citations) != 3 ||
		out1.VerifiedStage1Citations[0].Path != "a.go" ||
		out1.VerifiedStage1Citations[1].Path != "app.go" ||
		out1.VerifiedStage1Citations[2].Path != "z.go" ||
		out1.VerifiedStage1Citations[1].ContentSHA256 != "sha-aaa" {
		t.Fatalf("unexpected VerifiedStage1Citations sort/dedup result: %+v", out1.VerifiedStage1Citations)
	}

	// 2. ExtractCitedWorkspacePaths returns canonically sorted unique paths.
	cited := ExtractCitedWorkspacePaths(checks1, "")
	if !slices.Equal(cited, []string{"a.go", "app.go", "z.go"}) {
		t.Fatalf("ExtractCitedWorkspacePaths not canonically sorted: got %v", cited)
	}
}

func TestDeterminismSynthesizeMultiModelLegacyPermutation(t *testing.T) {
	m1A := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "z.go:10", Summary: "z issue"},
			{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "a.go:10", Summary: "a issue"},
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go vet ./...", "go  test ./..."}},
	}
	m1B := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			m1A.Findings[1],
			m1A.Findings[0],
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go vet ./...", "go  test ./..."}},
	}
	m2 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "F-010", Stage: 2, Severity: types.SeverityCritical, Status: types.StatusOpen, Location: "a.go:12", Summary: "overlap a"},
			{ID: "F-011", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "z.go:12", Summary: "overlap z"},
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./..."}},
	}
	syn1 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{"m1": m1A, "m2": m2},
		[]string{"m1", "m2"}, nil, "", nil,
	)
	syn2 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{"m1": m1B, "m2": m2},
		[]string{"m1", "m2"}, nil, "", nil,
	)
	b1, _ := json.Marshal(syn1)
	b2, _ := json.Marshal(syn2)
	if string(b1) != string(b2) {
		t.Fatalf("SynthesizeMultiModelForWorkspace diverged on permuted Findings:\n1: %s\n2: %s", b1, b2)
	}
	if !slices.Equal(syn1.AllRequestedHostCmds, []string{"go  test ./...", "go vet ./..."}) {
		t.Fatalf("AllRequestedHostCmds want sorted lexicographic representatives [\"go  test ./...\", \"go vet ./...\"], got %v", syn1.AllRequestedHostCmds)
	}
}

func TestSynthesizeMultiModelWithFactsZeroLiveFSAndDeepCopy(t *testing.T) {
	ws := t.TempDir()
	appPath := filepath.Join(ws, "app.go")
	otherPath := filepath.Join(ws, "other.go")
	if err := os.WriteFile(appPath, []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write app.go: %v", err)
	}
	if err := os.WriteFile(otherPath, []byte("package app\n"), 0o600); err != nil {
		t.Fatalf("write other.go: %v", err)
	}

	m1 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "other.go:10", Summary: "other"},
			{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10", Summary: "app"},
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go  test ./...", "go vet ./..."}},
		GateNotes:          []string{"note-1"},
	}
	m1Before, _ := json.Marshal(m1)

	m2 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "F-010", Stage: 2, Severity: types.SeverityCritical, Status: types.StatusOpen, Location: filepath.Join(ws, "app.go") + ":12", Summary: "abs app"},
			{ID: "F-011", Stage: 3, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "other.go:100", Summary: "single catch"},
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./..."}},
	}

	results := map[string]*types.RoundResult{"m1": m1, "m2": m2}
	facts := CaptureSynthPathFacts(ws, results)

	synBefore := SynthesizeMultiModelWithFacts(results, []string{"m1", "m2"}, nil, nil, facts)

	// Delete BOTH files from disk AFTER CaptureSynthPathFacts: SynthesizeMultiModelWithFacts MUST
	// perform zero live FS I/O and produce byte-identical output!
	if err := os.Remove(appPath); err != nil {
		t.Fatalf("remove app.go: %v", err)
	}
	if err := os.Remove(otherPath); err != nil {
		t.Fatalf("remove other.go: %v", err)
	}

	// Permute m1's findings order and verify identical report + non-mutation of inputs.
	m1Perm := &types.RoundResult{
		Verdict:            m1.Verdict,
		Findings:           []types.Finding{m1.Findings[1], m1.Findings[0]},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go  test ./...", "go vet ./..."}},
		GateNotes:          []string{"note-1"},
	}
	synAfter := SynthesizeMultiModelWithFacts(map[string]*types.RoundResult{"m1": m1Perm, "m2": m2}, []string{"m1", "m2"}, nil, nil, facts)

	jBefore, _ := json.Marshal(synBefore)
	jAfter, _ := json.Marshal(synAfter)
	if string(jBefore) != string(jAfter) {
		t.Fatalf("SynthesizeMultiModelWithFacts diverged after FS deletion/permutation:\nbefore: %s\nafter:  %s", jBefore, jAfter)
	}
	if len(synBefore.ConsensusIssues) != 1 || synBefore.ConsensusIssues[0].ID != "C-001" {
		t.Fatalf("expected C-001 consensus across app.go:10 and abs app.go:12 even after FS delete, got %+v", synBefore.ConsensusIssues)
	}
	if !slices.Equal(synBefore.AllRequestedHostCmds, []string{"go  test ./...", "go vet ./..."}) {
		t.Fatalf("unexpected AllRequestedHostCmds: %v", synBefore.AllRequestedHostCmds)
	}

	// Swapping model order / whitespace command presentation still produces identical AllRequestedHostCmds.
	m1Swapped := &types.RoundResult{
		Verdict:            m1.Verdict,
		Findings:           m1.Findings,
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test ./...", "go vet ./..."}},
	}
	m2Swapped := &types.RoundResult{
		Verdict:            m2.Verdict,
		Findings:           m2.Findings,
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go  test ./..."}},
	}
	synSwapped := SynthesizeMultiModelWithFacts(map[string]*types.RoundResult{"m1": m1Swapped, "m2": m2Swapped}, []string{"m1", "m2"}, nil, nil, facts)
	if !slices.Equal(synSwapped.AllRequestedHostCmds, synBefore.AllRequestedHostCmds) {
		t.Fatalf("AllRequestedHostCmds diverged under whitespace spelling swap: %v vs %v", synSwapped.AllRequestedHostCmds, synBefore.AllRequestedHostCmds)
	}

	// Mutating synthesized report must NOT alias caller inputs.
	synBefore.PerModelResults["m1"].GateNotes[0] = "MUTATED"
	m1After, _ := json.Marshal(m1)
	if string(m1Before) != string(m1After) {
		t.Fatalf("SynthesizeMultiModelWithFacts mutated/aliased caller input!\nbefore: %s\nafter:  %s", m1Before, m1After)
	}

	// ExtractCitedWorkspacePathsWithFacts must return canonically sorted paths with zero live FS I/O.
	checks := []types.Stage1Check{
		{Requirement: "r2", Status: "IMPLEMENTED", Evidence: "other.go:5"},
		{Requirement: "r1", Status: "IMPLEMENTED", Evidence: "app.go:1"},
	}
	citedFacts := CapturePathFacts(EvalInput{
		WorkspaceRoot: ws,
		Result:        &types.RoundResult{Stage1PlanChecks: checks},
	})
	gotCited := ExtractCitedWorkspacePathsWithFacts(checks, citedFacts)
	if !slices.Equal(gotCited, []string{"app.go", "other.go"}) {
		t.Fatalf("ExtractCitedWorkspacePathsWithFacts = %v, want [app.go other.go]", gotCited)
	}
}

func TestAuthoritativeGateHelpers(t *testing.T) {
	// 1. IsUnresolvedFindingStatus
	for _, st := range []types.FindingStatus{types.StatusOpen, types.StatusDisputed, types.StatusRegressed} {
		if !IsUnresolvedFindingStatus(st) {
			t.Fatalf("IsUnresolvedFindingStatus(%q) want true", st)
		}
	}
	for _, st := range []types.FindingStatus{types.StatusFixed, types.StatusWithdrawn, types.FindingStatus("")} {
		if IsUnresolvedFindingStatus(st) {
			t.Fatalf("IsUnresolvedFindingStatus(%q) want false", st)
		}
	}

	// 2. RestoreUnresolvedPriorFindings (duplicates + conflicts + empty ID + canonical omitted sort + non-mutation)
	cur := []types.Finding{
		{ID: "F-001", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "B", Location: "other.go:20"},
		{ID: "F-001", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10"},
	}
	prior := []types.Finding{
		{ID: "F-003", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "c.go:3"},
		{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "A", Location: "app.go:10"},
		{ID: "F-002", Stage: 2, Severity: types.SeverityCritical, Status: types.StatusRegressed, Location: "b.go:2"},
		{ID: "F-004", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "d.go:4"},
	}
	curBefore, _ := json.Marshal(cur)
	restored, notes := RestoreUnresolvedPriorFindings(cur, prior)
	curAfter, _ := json.Marshal(cur)
	if string(curBefore) != string(curAfter) {
		t.Fatalf("RestoreUnresolvedPriorFindings mutated cur slice")
	}
	if len(notes) == 0 {
		t.Fatalf("expected conflict GateNote for conflicting duplicate F-001 in cur")
	}
	if len(restored) != 4 || restored[0].ID != "F-001" || restored[1].ID != "F-001#conflict-1" || restored[2].ID != "F-002" || restored[3].ID != "F-003" {
		t.Fatalf("expected [F-001, F-001#conflict-1, F-002, F-003], got %+v", restored)
	}
	if restored[0].Status != types.StatusOpen || restored[0].Severity != types.SeverityHigh || restored[0].Location != "app.go:10" || restored[0].OptionID != "A" {
		t.Fatalf("expected F-001 rolled back to prior baseline, got %+v", restored[0])
	}
	if restored[1].Status != types.StatusOpen || restored[1].Severity != types.SeverityHigh || restored[1].Location != "other.go:20" || restored[1].OptionID != "B" {
		t.Fatalf("expected F-001#conflict-1 preserved with worst blocking severity/status, got %+v", restored[1])
	}
	restoredEmpty, emptyNotes := RestoreUnresolvedPriorFindings(
		[]types.Finding{
			{ID: "", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "a.go:1"},
			{ID: "", Stage: 2, Severity: types.SeverityLow, Status: types.StatusFixed, Location: "b.go:2"},
		},
		[]types.Finding{
			{ID: "", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "a.go:1"},
		},
	)
	if len(emptyNotes) == 0 || len(restoredEmpty) != 1 || restoredEmpty[0].Status != types.StatusOpen || restoredEmpty[0].Severity != types.SeverityHigh {
		t.Fatalf("RestoreUnresolvedPriorFindings empty ID collision failed: restored=%+v notes=%v", restoredEmpty, emptyNotes)
	}

	// 3. ApplyPostRoundDowngrade
	rBelow := &types.RoundResult{Verdict: types.VerdictPass}
	if !ApplyPostRoundDowngrade(rBelow, 2, 3, "Rule 2: drifted") || rBelow.Verdict != types.VerdictFail || len(rBelow.GateNotes) != 1 {
		t.Fatalf("ApplyPostRoundDowngrade below maxRounds failed: %+v", rBelow)
	}
	if ApplyPostRoundDowngrade(rBelow, 2, 3, "Rule 2: drifted") || len(rBelow.GateNotes) != 1 {
		t.Fatalf("ApplyPostRoundDowngrade must not flip FAIL or duplicate GateNote: %+v", rBelow)
	}
	rMax := &types.RoundResult{Verdict: types.VerdictNeedsHostEvidence}
	if !ApplyPostRoundDowngrade(rMax, 3, 3, "Rule 2: max round") || rMax.Verdict != types.VerdictEscalate {
		t.Fatalf("ApplyPostRoundDowngrade at maxRounds failed: %+v", rMax)
	}

	// 4. ApplyTriageOnlyCap
	if ApplyTriageOnlyCap(types.VerdictPass) != types.VerdictFail ||
		ApplyTriageOnlyCap(types.VerdictNeedsHostEvidence) != types.VerdictFail ||
		ApplyTriageOnlyCap(types.VerdictFail) != types.VerdictFail ||
		ApplyTriageOnlyCap(types.VerdictEscalate) != types.VerdictEscalate {
		t.Fatalf("ApplyTriageOnlyCap mismatch")
	}

	// 5. ReconcileFailedVerifyCommands (3-way clearing predicate)
	pf1 := types.ExecutedCommandResult{CommandID: "unit", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 1}
	pf2 := types.ExecutedCommandResult{CommandID: "vet", Command: []string{"go", "vet", "./..."}, Status: "executed", ExitCode: 1}
	rem, cleared := ReconcileFailedVerifyCommands(
		[]types.ExecutedCommandResult{pf1, pf2},
		[]types.ExecutedCommandResult{{CommandID: "unit", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0}},
		[]types.HostCommandOutput{{Command: "go vet ./...", ExitCode: 0}},
	)
	if !cleared || len(rem) != 0 {
		t.Fatalf("expected both pf1 (cmd) and pf2 (host output) cleared, got rem=%+v cleared=%v", rem, cleared)
	}
	remStill, clearedStill := ReconcileFailedVerifyCommandsWithTrust(
		[]types.ExecutedCommandResult{pf2},
		nil,
		[]types.HostCommandOutput{{Command: "go vet ./...", ExitCode: 0}},
		map[string]types.VerifyCommand{"vet": {Cmd: []string{"go", "vet", "./..."}}},
	)
	if clearedStill || len(remStill) != 1 {
		t.Fatalf("still-trusted command must NOT be cleared by host output alone, got rem=%+v cleared=%v", remStill, clearedStill)
	}
}

func TestConflictingDuplicateClaimsCrossRoundPersistenceAndRollback(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"a.go": {rel: "a.go", missing: false, ok: true},
				"b.go": {rel: "b.go", missing: false, ok: true},
				"z.go": {rel: "z.go", missing: false, ok: true},
			},
			true: {
				"a.go": {rel: "a.go", missing: false, ok: true},
				"b.go": {rel: "b.go", missing: false, ok: true},
				"z.go": {rel: "z.go", missing: false, ok: true},
			},
		},
	}
	eng := NewDecisionEngine()
	baseEvs := []types.FileEvidence{
		{Path: "a.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-a"},
		{Path: "b.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-b"},
		{Path: "z.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-z"},
	}
	optA := types.OptionAssessment{OptionID: "optA", Feasibility: "RISKY", CodebaseEvidence: []string{"a.go:5"}}
	optB := types.OptionAssessment{OptionID: "optB", Feasibility: "VIABLE", CodebaseEvidence: []string{"b.go:5"}}

	// 1. Verified prior F-001 on (optA, a.go:10) + Round 2 conflicting duplicate F-001 on (optB, b.go:20)
	//    -> FAIL, persists BOTH F-001 (optA, a.go:10) AND F-001#conflict-1 (optB, b.go:20).
	//    Also verify collision avoidance when F-001#conflict-1 is already occupied -> allocates F-001#conflict-2.
	priorR1 := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optA", Location: "a.go:10", Summary: "bug in optA"},
	}
	r2FindingsA := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optA", Location: "a.go:10", Summary: "bug in optA"},
		{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20", Summary: "relocated to optB"},
	}
	r2FindingsB := []types.Finding{r2FindingsA[1], r2FindingsA[0]}

	makeOptIn := func(round int, prior []types.Finding, rec string, fs []types.Finding) EvalInput {
		return EvalInput{
			AuditType:          types.AuditOptionSelection,
			WorkspaceRoot:      "/virtual/repo",
			SubstantiveRound:   round,
			MaxRounds:          5,
			SubmittedOptionIDs: []string{"optA", "optB"},
			InspectedEvidence:  baseEvs,
			PriorFindings:      prior,
			Result: &types.RoundResult{
				Verdict: types.VerdictPass,
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption: rec,
					Options:           []types.OptionAssessment{optA, optB},
				},
				Findings: fs,
			},
		}
	}

	outR2A := eng.Evaluate(makeOptIn(2, priorR1, "optB", r2FindingsA), facts)
	outR2B := eng.Evaluate(makeOptIn(2, priorR1, "optB", r2FindingsB), facts)
	if outR2A.Result.Verdict != types.VerdictFail || outR2B.Result.Verdict != types.VerdictFail {
		t.Fatalf("Round 2 conflict must FAIL, got %q and %q", outR2A.Result.Verdict, outR2B.Result.Verdict)
	}
	if !slices.Equal(outR2A.Result.Findings, outR2B.Result.Findings) {
		t.Fatalf("Round 2 conflict findings diverged on permutation:\nA: %+v\nB: %+v", outR2A.Result.Findings, outR2B.Result.Findings)
	}
	if len(outR2A.Result.Findings) != 2 {
		t.Fatalf("expected 2 persisted findings (primary F-001 + F-001#conflict-1), got %+v", outR2A.Result.Findings)
	}
	if outR2A.Result.Findings[0].ID != "F-001" || outR2A.Result.Findings[0].OptionID != "optA" || outR2A.Result.Findings[0].Location != "a.go:10" ||
		outR2A.Result.Findings[0].Status != types.StatusOpen || outR2A.Result.Findings[0].Severity != types.SeverityHigh {
		t.Fatalf("primary finding corrupted: %+v", outR2A.Result.Findings[0])
	}
	if outR2A.Result.Findings[1].ID != "F-001#conflict-1" || outR2A.Result.Findings[1].OptionID != "optB" || outR2A.Result.Findings[1].Location != "b.go:20" ||
		!IsUnresolvedFindingStatus(outR2A.Result.Findings[1].Status) || !isBlockingSeverity(outR2A.Result.Findings[1].Severity) ||
		!strings.Contains(outR2A.Result.Findings[1].Summary, "F-001") {
		t.Fatalf("conflict-claim finding mismatch: %+v", outR2A.Result.Findings[1])
	}

	// Collision avoidance when F-001#conflict-1 is already occupied by an unrelated finding -> allocates F-001#conflict-2.
	outCollision := eng.Evaluate(makeOptIn(2, priorR1, "optB", []types.Finding{
		r2FindingsA[0],
		r2FindingsA[1],
		{ID: "F-001#conflict-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, OptionID: "optA", Location: "z.go:99"},
	}), facts)
	foundConflict2 := false
	for _, f := range outCollision.Result.Findings {
		if f.ID == "F-001#conflict-2" && f.OptionID == "optB" && f.Location == "b.go:20" {
			foundConflict2 = true
		}
	}
	if !foundConflict2 {
		t.Fatalf("expected collision-free F-001#conflict-2 when F-001#conflict-1 was already occupied, got %+v", outCollision.Result.Findings)
	}

	// 2. Simulate Session JSON persistence & reload -> Round 3 resolving ONLY F-001 (a.go:10) and recommending optB
	//    MUST STILL FAIL because F-001#conflict-1 on (optB, b.go:20) survives!
	rawPersisted, err := json.Marshal(outR2A.Result.Findings)
	if err != nil {
		t.Fatalf("marshal persisted findings: %v", err)
	}
	var reloadedR2 []types.Finding
	if err := json.Unmarshal(rawPersisted, &reloadedR2); err != nil {
		t.Fatalf("unmarshal persisted findings: %v", err)
	}

	outR3Partial := eng.Evaluate(makeOptIn(3, reloadedR2, "optB", []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
	}), facts)
	if outR3Partial.Result.Verdict != types.VerdictFail {
		t.Fatalf("Round 3 resolving ONLY F-001 and recommending optB must FAIL due to F-001#conflict-1, got %q notes=%v",
			outR3Partial.Result.Verdict, outR3Partial.GateNotes)
	}
	var hasSurvivingClaim bool
	for _, f := range outR3Partial.Result.Findings {
		if f.ID == "F-001#conflict-1" && f.OptionID == "optB" && f.Location == "b.go:20" && IsUnresolvedFindingStatus(f.Status) {
			hasSurvivingClaim = true
		}
	}
	if !hasSurvivingClaim {
		t.Fatalf("F-001#conflict-1 did not survive omission in Round 3: %+v", outR3Partial.Result.Findings)
	}

	// 3. Same (Location, OptionID) conflict repeated in Round 3 reuses stable F-001#conflict-1 rather than spawning F-001#conflict-2.
	outR3Repeat := eng.Evaluate(makeOptIn(3, reloadedR2, "optB", r2FindingsA), facts)
	if outR3Repeat.Result.Verdict != types.VerdictFail || len(outR3Repeat.Result.Findings) != 2 ||
		outR3Repeat.Result.Findings[1].ID != "F-001#conflict-1" {
		t.Fatalf("repeated conflict must reuse F-001#conflict-1 without spawning duplicate claim IDs, got %+v", outR3Repeat.Result.Findings)
	}

	// 3b. Attempting to close BOTH F-001 and F-001#conflict-1 without inspecting b.go MUST trigger Rule 1 rollback and FAIL!
	inR3Ungrounded := makeOptIn(3, reloadedR2, "optB", []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
		{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20"},
	})
	inR3Ungrounded.InspectedEvidence = []types.FileEvidence{
		{Path: "a.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-a"},
	}
	outR3Ungrounded := eng.Evaluate(inR3Ungrounded, facts)
	if outR3Ungrounded.Result.Verdict != types.VerdictFail || !outR3Ungrounded.NeedsRule1Retry {
		t.Fatalf("closing F-001#conflict-1 without inspecting b.go must fail with Rule 1 retry, got verdict=%q retry=%v notes=%v",
			outR3Ungrounded.Result.Verdict, outR3Ungrounded.NeedsRule1Retry, outR3Ungrounded.GateNotes)
	}
	if len(outR3Ungrounded.Result.Findings) != 2 || outR3Ungrounded.Result.Findings[1].ID != "F-001#conflict-1" ||
		outR3Ungrounded.Result.Findings[1].Status != types.StatusOpen {
		t.Fatalf("expected F-001#conflict-1 reverted to OPEN, got %+v", outR3Ungrounded.Result.Findings)
	}

	// 4. Round 4 resolving BOTH F-001 (a.go:10) and F-001#conflict-1 (b.go:20) with grounded evidence -> PASS!
	outR4Clean := eng.Evaluate(makeOptIn(4, outR3Repeat.Result.Findings, "optB", []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
		{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20"},
	}), facts)
	if outR4Clean.Result.Verdict != types.VerdictPass {
		t.Fatalf("Round 4 resolving both F-001 and F-001#conflict-1 must PASS, got %q notes=%v", outR4Clean.Result.Verdict, outR4Clean.GateNotes)
	}

	// 5. RestoreUnresolvedPriorFindings preserves ALL conflicting (Location, OptionID) claims identically!
	restored, notes := RestoreUnresolvedPriorFindings(r2FindingsB, priorR1)
	if len(notes) == 0 || len(restored) != 2 {
		t.Fatalf("RestoreUnresolvedPriorFindings expected 2 findings and conflict note, got restored=%+v notes=%v", restored, notes)
	}
	if restored[0].ID != "F-001" || restored[0].OptionID != "optA" || restored[0].Location != "a.go:10" ||
		restored[1].ID != "F-001#conflict-1" || restored[1].OptionID != "optB" || restored[1].Location != "b.go:20" {
		t.Fatalf("RestoreUnresolvedPriorFindings lost or misordered conflicting claim: %+v", restored)
	}
}

func TestOverlappingConflictGroupsDeterministicMergeAndBlocking(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"a.go": {rel: "a.go", missing: false, ok: true},
				"b.go": {rel: "b.go", missing: false, ok: true},
				"c.go": {rel: "c.go", missing: false, ok: true},
			},
			true: {
				"a.go": {rel: "a.go", missing: false, ok: true},
				"b.go": {rel: "b.go", missing: false, ok: true},
				"c.go": {rel: "c.go", missing: false, ok: true},
			},
		},
	}
	eng := NewDecisionEngine()
	baseEvs := []types.FileEvidence{
		{Path: "a.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-a"},
		{Path: "b.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-b"},
		{Path: "c.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-c"},
	}
	optA := types.OptionAssessment{OptionID: "optA", Feasibility: "RISKY", CodebaseEvidence: []string{"a.go:5"}}
	optB := types.OptionAssessment{OptionID: "optB", Feasibility: "VIABLE", CodebaseEvidence: []string{"b.go:5"}}

	prior := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optA", Location: "a.go:10", Summary: "prior parent bug"},
		{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optB", Location: "b.go:20", Summary: "prior child bug"},
	}

	p0 := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optA", Location: "a.go:10", Summary: "parent A raised HIGH"}
	p1 := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optB", Location: "b.go:20", Summary: "parent B raised HIGH"}
	c0 := types.Finding{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20", Summary: "child fixed at LOW"}
	c1 := types.Finding{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optB", Location: "b.go:20", Summary: "child open at LOW"}

	perms := [][]types.Finding{
		{p0, p1, c0, c1},
		{p1, p0, c0, c1},
		{p0, p1, c1, c0},
		{p1, p0, c1, c0},
		{c0, c1, p0, p1},
		{c1, c0, p0, p1},
		{c0, c1, p1, p0},
		{c1, c0, p1, p0},
		{p0, c0, p1, c1},
	}

	makeOptIn := func(round int, pr []types.Finding, fs []types.Finding) EvalInput {
		return EvalInput{
			AuditType:          types.AuditOptionSelection,
			WorkspaceRoot:      "/virtual/repo",
			SubstantiveRound:   round,
			MaxRounds:          5,
			SubmittedOptionIDs: []string{"optA", "optB"},
			InspectedEvidence:  baseEvs,
			PriorFindings:      pr,
			Result: &types.RoundResult{
				Verdict: types.VerdictPass,
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption: "optB",
					Options:           []types.OptionAssessment{optA, optB},
				},
				Findings: fs,
			},
		}
	}

	var baselineOut EvalOutput
	var baselineRestored []types.Finding
	var baselineNotes []string
	for idx, perm := range perms {
		out := eng.Evaluate(makeOptIn(2, prior, perm), facts)
		if out.Result.Verdict != types.VerdictFail {
			t.Fatalf("perm %d: expected Gate FAIL, got %q notes=%v", idx, out.Result.Verdict, out.GateNotes)
		}
		if !strings.Contains(strings.Join(out.GateNotes, "\n"), "blocking HIGH finding F-001#conflict-1") {
			t.Fatalf("perm %d: expected policy option_selection blocking HIGH note for F-001#conflict-1 on optB, got notes=%v findings=%+v",
				idx, out.GateNotes, out.Result.Findings)
		}
		var childOut *types.Finding
		for i := range out.Result.Findings {
			if out.Result.Findings[i].ID == "F-001#conflict-1" {
				childOut = &out.Result.Findings[i]
				break
			}
		}
		if childOut == nil || childOut.Severity != types.SeverityHigh || !IsUnresolvedFindingStatus(childOut.Status) ||
			childOut.Location != "b.go:20" || childOut.OptionID != "optB" {
			t.Fatalf("perm %d: F-001#conflict-1 lost HIGH severity or verified prior binding: %+v (all=%+v)",
				idx, childOut, out.Result.Findings)
		}

		restored, notes := RestoreUnresolvedPriorFindings(perm, prior)
		var childRestored *types.Finding
		for i := range restored {
			if restored[i].ID == "F-001#conflict-1" {
				childRestored = &restored[i]
				break
			}
		}
		if childRestored == nil || childRestored.Severity != types.SeverityHigh || !IsUnresolvedFindingStatus(childRestored.Status) ||
			childRestored.Location != "b.go:20" || childRestored.OptionID != "optB" {
			t.Fatalf("perm %d: RestoreUnresolvedPriorFindings lost HIGH severity or verified prior binding on F-001#conflict-1: %+v (all=%+v)",
				idx, childRestored, restored)
		}

		if idx == 0 {
			baselineOut = out
			baselineRestored = restored
			baselineNotes = notes
		} else {
			if !reflect.DeepEqual(out, baselineOut) {
				t.Fatalf("perm %d: EvaluateRound output diverged from baseline:\nperm: %+v\nbase: %+v", idx, out, baselineOut)
			}
			if !reflect.DeepEqual(restored, baselineRestored) || !reflect.DeepEqual(notes, baselineNotes) {
				t.Fatalf("perm %d: RestoreUnresolvedPriorFindings diverged from baseline:\nperm: %+v (%v)\nbase: %+v (%v)",
					idx, restored, notes, baselineRestored, baselineNotes)
			}
		}
	}

	// Follow-up round carrying persisted ledger forward (closing only F-001, omitting F-001#conflict-1)
	// MUST STILL block optB at HIGH severity!
	outR3 := eng.Evaluate(makeOptIn(3, baselineOut.Result.Findings, []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
	}), facts)
	if outR3.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outR3.GateNotes, "\n"), "blocking HIGH finding F-001#conflict-1") {
		t.Fatalf("follow-up round must still block optB via retained HIGH severity on F-001#conflict-1, got verdict=%q notes=%v findings=%+v",
			outR3.Result.Verdict, outR3.GateNotes, outR3.Result.Findings)
	}

	// Child conflict group trying to relocate F-001#conflict-1 away from verified prior (b.go:20, optB)
	// MUST preserve (b.go:20, optB), HIGH severity, AND materialize extra claim F-001#conflict-1#conflict-1 deterministically!
	cReloc := types.Finding{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optA", Location: "c.go:30", Summary: "child relocated"}
	relocPerms := [][]types.Finding{
		{p0, p1, c0, cReloc},
		{cReloc, c0, p1, p0},
	}
	outRelocA := eng.Evaluate(makeOptIn(2, prior, relocPerms[0]), facts)
	outRelocB := eng.Evaluate(makeOptIn(2, prior, relocPerms[1]), facts)
	if !reflect.DeepEqual(outRelocA, outRelocB) {
		t.Fatalf("relocated overlapping conflict groups diverged across permutations:\nA: %+v\nB: %+v", outRelocA, outRelocB)
	}
	resRelocA, notesRelocA := RestoreUnresolvedPriorFindings(relocPerms[0], prior)
	resRelocB, notesRelocB := RestoreUnresolvedPriorFindings(relocPerms[1], prior)
	if !reflect.DeepEqual(resRelocA, resRelocB) || !reflect.DeepEqual(notesRelocA, notesRelocB) {
		t.Fatalf("RestoreUnresolvedPriorFindings relocated overlapping conflict groups diverged:\nA: %+v\nB: %+v", resRelocA, resRelocB)
	}
	var foundChild, foundGrandChild bool
	for _, f := range outRelocA.Result.Findings {
		if f.ID == "F-001#conflict-1" && f.Severity == types.SeverityHigh && f.Location == "b.go:20" && f.OptionID == "optB" {
			foundChild = true
		}
		if f.ID == "F-001#conflict-1#conflict-1" && f.Location == "c.go:30" && f.OptionID == "optA" {
			foundGrandChild = true
		}
	}
	if !foundChild || !foundGrandChild {
		t.Fatalf("expected both retained HIGH F-001#conflict-1 at (b.go:20, optB) and F-001#conflict-1#conflict-1 at (c.go:30, optA), got %+v", outRelocA.Result.Findings)
	}

	// Overlapping conflict groups inside PriorFindings when omitted from cur must ALSO merge deterministically and retain HIGH!
	priorOverlapA := []types.Finding{p0, p1, c0, c1}
	priorOverlapB := []types.Finding{c1, c0, p1, p0}
	omittedA, omittedNotesA := RestoreUnresolvedPriorFindings(nil, priorOverlapA)
	omittedB, omittedNotesB := RestoreUnresolvedPriorFindings(nil, priorOverlapB)
	if !reflect.DeepEqual(omittedA, omittedB) || !reflect.DeepEqual(omittedNotesA, omittedNotesB) {
		t.Fatalf("omitted overlapping prior conflict groups diverged:\nA: %+v\nB: %+v", omittedA, omittedB)
	}
	var omittedChild *types.Finding
	for i := range omittedA {
		if omittedA[i].ID == "F-001#conflict-1" {
			omittedChild = &omittedA[i]
			break
		}
	}
	if omittedChild == nil || omittedChild.Severity != types.SeverityHigh {
		t.Fatalf("expected omitted overlapping F-001#conflict-1 to retain HIGH severity, got %+v", omittedA)
	}
}

func TestReusedConflictIDWithRelocatedOrMatchingSingleton(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"a.go": {rel: "a.go", missing: false, ok: true},
				"b.go": {rel: "b.go", missing: false, ok: true},
				"c.go": {rel: "c.go", missing: false, ok: true},
				"d.go": {rel: "d.go", missing: false, ok: true},
			},
			true: {
				"a.go": {rel: "a.go", missing: false, ok: true},
				"b.go": {rel: "b.go", missing: false, ok: true},
				"c.go": {rel: "c.go", missing: false, ok: true},
				"d.go": {rel: "d.go", missing: false, ok: true},
			},
		},
	}
	eng := NewDecisionEngine()
	baseEvs := []types.FileEvidence{
		{Path: "a.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-a"},
		{Path: "b.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-b"},
		{Path: "c.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-c"},
		{Path: "d.go", StartLine: 1, EndLine: 50, Source: "read_file", ContentSHA256: "sha-d"},
	}
	optA := types.OptionAssessment{OptionID: "optA", Feasibility: "RISKY", CodebaseEvidence: []string{"a.go:5"}}
	optB := types.OptionAssessment{OptionID: "optB", Feasibility: "VIABLE", CodebaseEvidence: []string{"b.go:5"}}
	optC := types.OptionAssessment{OptionID: "optC", Feasibility: "VIABLE", CodebaseEvidence: []string{"c.go:5"}}

	prior := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optA", Location: "a.go:10", Summary: "prior parent bug"},
		{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optB", Location: "b.go:20", Summary: "prior child bug"},
	}

	makeOptIn := func(round int, pr []types.Finding, rec string, fs []types.Finding) EvalInput {
		return EvalInput{
			AuditType:          types.AuditOptionSelection,
			WorkspaceRoot:      "/virtual/repo",
			SubstantiveRound:   round,
			MaxRounds:          5,
			SubmittedOptionIDs: []string{"optA", "optB", "optC"},
			InspectedEvidence:  baseEvs,
			PriorFindings:      pr,
			Result: &types.RoundResult{
				Verdict: types.VerdictPass,
				OptionEvaluation: &types.OptionEvaluation{
					RecommendedOption: rec,
					Options:           []types.OptionAssessment{optA, optB, optC},
				},
				Findings: fs,
			},
		}
	}

	// 1. Relocated singleton under reused prior child ID (F-001#conflict-1):
	// Parent F-001 conflict reuses F-001#conflict-1 at (b.go:20, optB) while a singleton
	// F-001#conflict-1 claims HIGH OPEN at (c.go:30, optC). Neither claim may be dropped.
	p0 := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optA", Location: "a.go:10", Summary: "parent A"}
	p1 := types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optB", Location: "b.go:20", Summary: "parent B"}
	relocSingleton := types.Finding{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optC", Location: "c.go:30", Summary: "distinct high bug on optC"}

	relocPerms := [][]types.Finding{
		{p0, p1, relocSingleton},
		{p1, p0, relocSingleton},
		{relocSingleton, p0, p1},
		{relocSingleton, p1, p0},
		{p0, relocSingleton, p1},
		{p1, relocSingleton, p0},
	}

	var baselineOut EvalOutput
	var baselineRestored []types.Finding
	var baselineNotes []string
	for idx, perm := range relocPerms {
		out := eng.Evaluate(makeOptIn(2, prior, "optC", perm), facts)
		if out.Result.Verdict != types.VerdictFail {
			t.Fatalf("reloc perm %d: expected Gate FAIL, got %q notes=%v", idx, out.Result.Verdict, out.GateNotes)
		}
		if len(out.Result.Findings) != 3 {
			t.Fatalf("reloc perm %d: expected 3 persisted findings (F-001, F-001#conflict-1, F-001#conflict-1#conflict-1), got %+v", idx, out.Result.Findings)
		}
		byID := map[string]types.Finding{}
		for _, f := range out.Result.Findings {
			byID[f.ID] = f
		}
		if f, ok := byID["F-001"]; !ok || f.Location != "a.go:10" || f.OptionID != "optA" || f.Severity != types.SeverityLow || !IsUnresolvedFindingStatus(f.Status) {
			t.Fatalf("reloc perm %d: unexpected F-001: %+v", idx, out.Result.Findings)
		}
		if f, ok := byID["F-001#conflict-1"]; !ok || f.Location != "b.go:20" || f.OptionID != "optB" || f.Severity != types.SeverityLow || !IsUnresolvedFindingStatus(f.Status) {
			t.Fatalf("reloc perm %d: F-001#conflict-1 lost prior binding (b.go:20, optB): %+v", idx, out.Result.Findings)
		}
		if f, ok := byID["F-001#conflict-1#conflict-1"]; !ok || f.Location != "c.go:30" || f.OptionID != "optC" || f.Severity != types.SeverityHigh || !IsUnresolvedFindingStatus(f.Status) ||
			!strings.Contains(f.Summary, "F-001#conflict-1") {
			t.Fatalf("reloc perm %d: missing or corrupted relocated singleton claim F-001#conflict-1#conflict-1 at (c.go:30, optC): %+v", idx, out.Result.Findings)
		}
		if !strings.Contains(strings.Join(out.GateNotes, "\n"), "blocking HIGH finding F-001#conflict-1#conflict-1") {
			t.Fatalf("reloc perm %d: expected blocking HIGH note for F-001#conflict-1#conflict-1 on optC, got notes=%v", idx, out.GateNotes)
		}

		restored, notes := RestoreUnresolvedPriorFindings(perm, prior)
		if len(restored) != 3 {
			t.Fatalf("reloc perm %d: RestoreUnresolvedPriorFindings expected 3 findings, got %+v", idx, restored)
		}
		restoredByID := map[string]types.Finding{}
		for _, f := range restored {
			restoredByID[f.ID] = f
		}
		if f, ok := restoredByID["F-001#conflict-1"]; !ok || f.Location != "b.go:20" || f.OptionID != "optB" {
			t.Fatalf("reloc perm %d: RestoreUnresolvedPriorFindings lost (b.go:20, optB): %+v", idx, restored)
		}
		if f, ok := restoredByID["F-001#conflict-1#conflict-1"]; !ok || f.Location != "c.go:30" || f.OptionID != "optC" || f.Severity != types.SeverityHigh || !IsUnresolvedFindingStatus(f.Status) {
			t.Fatalf("reloc perm %d: RestoreUnresolvedPriorFindings dropped relocated singleton (c.go:30, optC): %+v", idx, restored)
		}

		if idx == 0 {
			baselineOut = out
			baselineRestored = restored
			baselineNotes = notes
		} else {
			if !reflect.DeepEqual(out, baselineOut) {
				t.Fatalf("reloc perm %d: Evaluate output diverged:\nperm: %+v\nbase: %+v", idx, out, baselineOut)
			}
			if !reflect.DeepEqual(restored, baselineRestored) || !reflect.DeepEqual(notes, baselineNotes) {
				t.Fatalf("reloc perm %d: RestoreUnresolvedPriorFindings diverged:\nperm: %+v (%v)\nbase: %+v (%v)",
					idx, restored, notes, baselineRestored, baselineNotes)
			}
		}
	}

	// Follow-up Round 3 recommending optC while closing only F-001 and F-001#conflict-1
	// (without resolving F-001#conflict-1#conflict-1) MUST be BLOCKED by policy.go:1093!
	outR3Blocked := eng.Evaluate(makeOptIn(3, baselineOut.Result.Findings, "optC", []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
		{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20"},
	}), facts)
	if outR3Blocked.Result.Verdict != types.VerdictFail || !strings.Contains(strings.Join(outR3Blocked.GateNotes, "\n"), "blocking HIGH finding F-001#conflict-1#conflict-1") {
		t.Fatalf("Round 3 recommending optC without resolving F-001#conflict-1#conflict-1 must FAIL with policy blocker note, got verdict=%q notes=%v findings=%+v",
			outR3Blocked.Result.Verdict, outR3Blocked.GateNotes, outR3Blocked.Result.Findings)
	}

	// Follow-up Round 4 resolving all three claims with grounded evidence -> PASS!
	outR4Pass := eng.Evaluate(makeOptIn(4, outR3Blocked.Result.Findings, "optC", []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
		{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20"},
		{ID: "F-001#conflict-1#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optC", Location: "c.go:30"},
	}), facts)
	if outR4Pass.Result.Verdict != types.VerdictPass {
		t.Fatalf("Round 4 resolving all three claims must PASS, got %q notes=%v", outR4Pass.Result.Verdict, outR4Pass.GateNotes)
	}

	// 2. Matching-binding singleton under reused prior child ID (same (b.go:20, optB) with HIGH severity):
	// MUST merge into F-001#conflict-1 cleanly without spawning a duplicate F-001#conflict-1#conflict-1!
	matchSingleton := types.Finding{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optB", Location: "b.go:20", Summary: "same binding raised HIGH"}
	matchPerms := [][]types.Finding{
		{p0, p1, matchSingleton},
		{matchSingleton, p1, p0},
	}
	outMatchA := eng.Evaluate(makeOptIn(2, prior, "optB", matchPerms[0]), facts)
	outMatchB := eng.Evaluate(makeOptIn(2, prior, "optB", matchPerms[1]), facts)
	if !reflect.DeepEqual(outMatchA, outMatchB) {
		t.Fatalf("matching-binding singleton diverged across permutations:\nA: %+v\nB: %+v", outMatchA, outMatchB)
	}
	if len(outMatchA.Result.Findings) != 2 {
		t.Fatalf("matching-binding singleton must merge into F-001#conflict-1 without spawning duplicate ID, got %+v", outMatchA.Result.Findings)
	}
	if outMatchA.Result.Findings[1].ID != "F-001#conflict-1" || outMatchA.Result.Findings[1].Severity != types.SeverityHigh ||
		outMatchA.Result.Findings[1].Location != "b.go:20" || outMatchA.Result.Findings[1].OptionID != "optB" ||
		!IsUnresolvedFindingStatus(outMatchA.Result.Findings[1].Status) {
		t.Fatalf("matching-binding singleton did not merge HIGH severity cleanly: %+v", outMatchA.Result.Findings)
	}
	resMatchA, notesMatchA := RestoreUnresolvedPriorFindings(matchPerms[0], prior)
	resMatchB, notesMatchB := RestoreUnresolvedPriorFindings(matchPerms[1], prior)
	if !reflect.DeepEqual(resMatchA, resMatchB) || !reflect.DeepEqual(notesMatchA, notesMatchB) || len(resMatchA) != 2 ||
		resMatchA[1].ID != "F-001#conflict-1" || resMatchA[1].Severity != types.SeverityHigh {
		t.Fatalf("RestoreUnresolvedPriorFindings matching-binding singleton mismatch: A=%+v B=%+v", resMatchA, resMatchB)
	}

	// 3. Relocated singleton with closed status (StatusFixed) must still materialize with unresolved StatusOpen,
	// and collision avoidance must skip an already-occupied F-001#conflict-1#conflict-1!
	closedReloc := types.Finding{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, OptionID: "optC", Location: "c.go:30", Summary: "closed on wrong loc"}
	occupant := types.Finding{ID: "F-001#conflict-1#conflict-1", Stage: 3, Severity: types.SeverityMedium, Status: types.StatusOpen, OptionID: "optA", Location: "d.go:40", Summary: "already occupied"}
	outColA := eng.Evaluate(makeOptIn(2, prior, "optC", []types.Finding{p0, p1, closedReloc, occupant}), facts)
	outColB := eng.Evaluate(makeOptIn(2, prior, "optC", []types.Finding{occupant, closedReloc, p1, p0}), facts)
	if !reflect.DeepEqual(outColA, outColB) {
		t.Fatalf("collision avoidance on relocated singleton diverged:\nA: %+v\nB: %+v", outColA, outColB)
	}
	colByID := map[string]types.Finding{}
	for _, f := range outColA.Result.Findings {
		colByID[f.ID] = f
	}
	if len(outColA.Result.Findings) != 4 {
		t.Fatalf("expected 4 distinct findings with collision avoidance, got %+v", outColA.Result.Findings)
	}
	if f, ok := colByID["F-001#conflict-1#conflict-2"]; !ok || f.Location != "c.go:30" || f.OptionID != "optC" ||
		f.Severity != types.SeverityHigh || !IsUnresolvedFindingStatus(f.Status) {
		t.Fatalf("expected unresolved F-001#conflict-1#conflict-2 at (c.go:30, optC), got %+v", outColA.Result.Findings)
	}

	// 4. Prior conflict on F-001 where cur submits only a relocated singleton F-001 at (c.go:30, optC):
	// must NOT duplicate the relocated claim or corrupt F-001's preserved (a.go:10, optA) claim.
	priorConflict := []types.Finding{p0, p1}
	singleCurReloc := []types.Finding{
		{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, OptionID: "optC", Location: "c.go:30", Summary: "a relocated single F-001"},
	}
	restoredSingle, _ := RestoreUnresolvedPriorFindings(singleCurReloc, priorConflict)
	if len(restoredSingle) != 3 {
		t.Fatalf("expected exactly 3 claims (F-001, F-001#conflict-1, F-001#conflict-2), got %+v", restoredSingle)
	}
	singleByID := map[string]types.Finding{}
	for _, f := range restoredSingle {
		singleByID[f.ID] = f
	}
	if f := singleByID["F-001"]; f.Location != "a.go:10" || f.OptionID != "optA" || f.Summary != "parent A" {
		t.Fatalf("F-001 corrupted by relocated singleton: %+v", restoredSingle)
	}
	if f := singleByID["F-001#conflict-1"]; f.Location != "b.go:20" || f.OptionID != "optB" {
		t.Fatalf("F-001#conflict-1 corrupted: %+v", restoredSingle)
	}
	if f := singleByID["F-001#conflict-2"]; f.Location != "c.go:30" || f.OptionID != "optC" || f.Severity != types.SeverityHigh {
		t.Fatalf("expected relocated F-001#conflict-2 at (c.go:30, optC), got %+v", restoredSingle)
	}

	// 5. Prior ledger already contains F-001#conflict-1#conflict-1 at (c.go:30, optC):
	// relocating singleton F-001#conflict-1 to (c.go:30, optC) reuses F-001#conflict-1#conflict-1 cleanly,
	// and a concurrent singleton F-001#conflict-1#conflict-1 at (d.go:40, optD) chains to #conflict-1#conflict-1#conflict-1.
	priorChain := append(append([]types.Finding(nil), prior...),
		types.Finding{ID: "F-001#conflict-1#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusOpen, OptionID: "optC", Location: "c.go:30", Summary: "prior grandchild"},
	)
	grandchildReloc := types.Finding{ID: "F-001#conflict-1#conflict-1", Stage: 3, Severity: types.SeverityMedium, Status: types.StatusOpen, OptionID: "optA", Location: "d.go:40", Summary: "grandchild relocated"}
	chainA, chainNotesA := RestoreUnresolvedPriorFindings([]types.Finding{p0, p1, relocSingleton, grandchildReloc}, priorChain)
	chainB, chainNotesB := RestoreUnresolvedPriorFindings([]types.Finding{grandchildReloc, relocSingleton, p1, p0}, priorChain)
	if !reflect.DeepEqual(chainA, chainB) || !reflect.DeepEqual(chainNotesA, chainNotesB) {
		t.Fatalf("chained prior reuse/relocation diverged across permutations:\nA: %+v\nB: %+v", chainA, chainB)
	}
	if len(chainA) != 4 {
		t.Fatalf("expected 4 distinct chained claims, got %+v", chainA)
	}
	chainByID := map[string]types.Finding{}
	for _, f := range chainA {
		chainByID[f.ID] = f
	}
	if f := chainByID["F-001#conflict-1#conflict-1"]; f.Location != "c.go:30" || f.OptionID != "optC" || f.Severity != types.SeverityHigh {
		t.Fatalf("expected reused F-001#conflict-1#conflict-1 upgraded to HIGH at (c.go:30, optC), got %+v", chainA)
	}
	if f := chainByID["F-001#conflict-1#conflict-1#conflict-1"]; f.Location != "d.go:40" || f.OptionID != "optA" || f.Severity != types.SeverityMedium {
		t.Fatalf("expected chained F-001#conflict-1#conflict-1#conflict-1 at (d.go:40, optA), got %+v", chainA)
	}

	// 6. Code delivery audit also retains relocated singleton claim and blocks omitting it in Round 3.
	codeInR2 := EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     "/virtual/repo",
		SubstantiveRound:  2,
		MaxRounds:         5,
		InspectedEvidence: baseEvs,
		PriorFindings:     prior,
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0, Output: "ok"},
		},
		Result: &types.RoundResult{
			Verdict:  types.VerdictPass,
			Findings: []types.Finding{p0, p1, relocSingleton},
		},
	}
	codeOutR2 := eng.Evaluate(codeInR2, facts)
	if codeOutR2.Result.Verdict != types.VerdictFail || len(codeOutR2.Result.Findings) != 3 {
		t.Fatalf("code_delivery Round 2 expected FAIL with 3 findings, got verdict=%q findings=%+v", codeOutR2.Result.Verdict, codeOutR2.Result.Findings)
	}
	codeOutR3 := eng.Evaluate(EvalInput{
		AuditType:         types.AuditCodeDelivery,
		WorkspaceRoot:     "/virtual/repo",
		SubstantiveRound:  3,
		MaxRounds:         5,
		InspectedEvidence: baseEvs,
		PriorFindings:     codeOutR2.Result.Findings,
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0, Output: "ok"},
		},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			Findings: []types.Finding{
				{ID: "F-001", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optA", Location: "a.go:10"},
				{ID: "F-001#conflict-1", Stage: 3, Severity: types.SeverityLow, Status: types.StatusFixed, OptionID: "optB", Location: "b.go:20"},
			},
		},
	}, facts)
	if codeOutR3.Result.Verdict != types.VerdictFail || !codeOutR3.NeedsRule1Retry {
		t.Fatalf("code_delivery Round 3 omitting F-001#conflict-1#conflict-1 must FAIL with Rule 1 retry, got verdict=%q retry=%v notes=%v",
			codeOutR3.Result.Verdict, codeOutR3.NeedsRule1Retry, codeOutR3.GateNotes)
	}
}
