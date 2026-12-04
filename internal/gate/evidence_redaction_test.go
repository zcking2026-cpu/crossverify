package gate

import (
	"slices"
	"testing"

	"crossverify/internal/types"
)

func TestEvidenceMatchesRedactedLineDeniedZeroTolerance(t *testing.T) {
	// Single FileEvidence covering lines 1..20 where line 10 was redacted and lines 9 and 11 are visible.
	evs := []types.FileEvidence{
		{
			Path:                "config.go",
			StartLine:           1,
			EndLine:             20,
			Source:              "read_file",
			ContentSHA256:       "raw-sha",
			SourceContentSHA256: "raw-sha",
			VisibleLineRanges: []types.LineRange{
				{StartLine: 1, EndLine: 9},
				{StartLine: 11, EndLine: 20},
			},
			RedactedLineRanges: []types.LineRange{
				{StartLine: 10, EndLine: 10},
			},
		},
	}

	// Citing redacted line 10 MUST be denied despite adjacent visible lines 9 and 11 being +-1 away (within +-5 tolerance)!
	if evidenceMatchesParsedLoc(evs, parsedLoc{file: "config.go", startLine: 10, endLine: 10}) {
		t.Fatalf("redacted line 10 must be DENIED despite adjacent visible lines 9 & 11 within +-5 tolerance")
	}
	if evidenceMatchesParsedLocWithTolerance(evs, parsedLoc{file: "config.go", startLine: 10, endLine: 10}, 5) {
		t.Fatalf("redacted line 10 must be DENIED with tolerance=5")
	}
	// Multi-line range overlapping redacted line 10 MUST also be denied!
	for _, rng := range [][2]int{{8, 12}, {9, 10}, {10, 11}, {1, 20}} {
		if evidenceMatchesParsedLoc(evs, parsedLoc{file: "config.go", startLine: rng[0], endLine: rng[1]}) {
			t.Fatalf("range [%d,%d] overlapping redacted line 10 must be DENIED", rng[0], rng[1])
		}
	}

	// Citing adjacent visible lines 9 or 11 (or other visible lines) MUST be allowed!
	for _, ln := range []int{1, 9, 11, 20} {
		if !evidenceMatchesParsedLoc(evs, parsedLoc{file: "config.go", startLine: ln, endLine: ln}) {
			t.Fatalf("visible line %d must be ALLOWED", ln)
		}
	}
	// File-level check (startLine=0) with visible lines present MUST be allowed.
	if !evidenceMatchesParsedLoc(evs, parsedLoc{file: "config.go"}) {
		t.Fatalf("file-level check on partially visible file must be ALLOWED")
	}

	// Cross-evidence check: evsSplit[0] covers lines 1..9 (visible only), evsSplit[1] covers 10..20 (line 10 redacted).
	// Line 10 MUST still be DENIED even though evsSplit[0] has line 9 within +-5 tolerance!
	evsSplit := []types.FileEvidence{
		{
			Path:              "config.go",
			StartLine:         1,
			EndLine:           9,
			Source:            "read_file",
			VisibleLineRanges: []types.LineRange{{StartLine: 1, EndLine: 9}},
		},
		{
			Path:               "config.go",
			StartLine:          10,
			EndLine:            20,
			Source:             "read_file",
			VisibleLineRanges:  []types.LineRange{{StartLine: 11, EndLine: 20}},
			RedactedLineRanges: []types.LineRange{{StartLine: 10, EndLine: 10}},
		},
	}
	if evidenceMatchesParsedLoc(evsSplit, parsedLoc{file: "config.go", startLine: 10, endLine: 10}) {
		t.Fatalf("line 10 redacted in second FileEvidence must be DENIED even when first FileEvidence has line 9")
	}
	if !evidenceMatchesParsedLoc(evsSplit, parsedLoc{file: "config.go", startLine: 9, endLine: 9}) {
		t.Fatalf("visible line 9 across split evidence must be ALLOWED")
	}

	// All-redacted FileEvidence (0 visible lines): MUST deny line hits, tolerance neighbors, and file-level checks!
	allRedacted := []types.FileEvidence{
		{
			Path:               "secret_block.go",
			StartLine:          1,
			EndLine:            5,
			Source:             "read_file",
			RedactedLineRanges: []types.LineRange{{StartLine: 1, EndLine: 5}},
		},
	}
	if evidenceMatchesParsedLoc(allRedacted, parsedLoc{file: "secret_block.go", startLine: 3, endLine: 3}) {
		t.Fatalf("line inside all-redacted file must be DENIED")
	}
	if evidenceMatchesParsedLoc(allRedacted, parsedLoc{file: "secret_block.go", startLine: 7, endLine: 7}) {
		t.Fatalf("neighbor line 7 within +-5 of all-redacted [1,5] must be DENIED")
	}
	if evidenceMatchesParsedLoc(allRedacted, parsedLoc{file: "secret_block.go"}) {
		t.Fatalf("file-level check on all-redacted file with zero visible lines must be DENIED")
	}

	// Legacy FileEvidence (empty VisibleLineRanges and RedactedLineRanges): preserves 100% existing behavior.
	legacy := []types.FileEvidence{
		{
			Path:      "legacy.go",
			StartLine: 10,
			EndLine:   20,
			Source:    "read_file",
		},
	}
	if !evidenceMatchesParsedLoc(legacy, parsedLoc{file: "legacy.go", startLine: 15, endLine: 15}) {
		t.Fatalf("legacy evidence exact match must be ALLOWED")
	}
	if !evidenceMatchesParsedLoc(legacy, parsedLoc{file: "legacy.go", startLine: 25, endLine: 25}) {
		t.Fatalf("legacy evidence +-5 tolerance match must be ALLOWED")
	}
	if evidenceMatchesParsedLoc(legacy, parsedLoc{file: "legacy.go", startLine: 26, endLine: 26}) {
		t.Fatalf("legacy evidence beyond +-5 tolerance must be DENIED")
	}
	if evidenceMatchesParsedLocWithTolerance(legacy, parsedLoc{file: "legacy.go", startLine: 21, endLine: 21}, 0) {
		t.Fatalf("legacy evidence outside range with tolerance=0 must be DENIED")
	}
}

func TestDecisionEngineRule1DeniesClosureOnRedactedLineAllowsVisibleLine(t *testing.T) {
	facts := &memPathFactsView{
		resolved: map[bool]map[string]struct {
			rel     string
			missing bool
			ok      bool
		}{
			false: {
				"config.go": {rel: "config.go", missing: false, ok: true},
			},
			true: {
				"config.go": {rel: "config.go", missing: false, ok: true},
			},
		},
	}

	eng := NewDecisionEngine()
	inspected := []types.FileEvidence{
		{
			Path:                "config.go",
			StartLine:           1,
			EndLine:             20,
			Source:              "read_file",
			ContentSHA256:       "raw-sha-config",
			SourceContentSHA256: "raw-sha-config",
			VisibleLineRanges: []types.LineRange{
				{StartLine: 1, EndLine: 9},
				{StartLine: 11, EndLine: 20},
			},
			RedactedLineRanges: []types.LineRange{
				{StartLine: 10, EndLine: 10},
			},
		},
	}

	// Reviewer tries to close F-RED (on redacted line 10) AND F-VIS (on adjacent visible line 9).
	out := eng.Evaluate(EvalInput{
		AuditType:        types.AuditCodeDelivery,
		WorkspaceRoot:    "/virtual/repo",
		SubstantiveRound: 2,
		MaxRounds:        3,
		PriorFindings: []types.Finding{
			{ID: "F-RED", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "config.go:10"},
			{ID: "F-VIS", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "config.go:9"},
		},
		InspectedEvidence:  inspected,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "Secrets never hardcoded", SourceRef: "config.go:9"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Check visible line", Status: "IMPLEMENTED", Evidence: "config.go:9"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
			Findings: []types.Finding{
				{ID: "F-RED", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "config.go:10"},
				{ID: "F-VIS", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusFixed, Location: "config.go:9"},
			},
		},
	}, facts)

	if !out.NeedsRule1Retry {
		t.Fatalf("expected NeedsRule1Retry=true when closing finding on redacted line 10")
	}
	if !slices.Equal(out.UnverifiedFindingIDs, []string{"F-RED"}) {
		t.Fatalf("UnverifiedFindingIDs = %v, want [F-RED] (F-VIS on visible line 9 should close)", out.UnverifiedFindingIDs)
	}
	if out.Result.Verdict != types.VerdictFail {
		t.Fatalf("expected FAIL verdict when redacted-line finding closure is denied, got %q (notes=%v)", out.Result.Verdict, out.GateNotes)
	}
	statusByID := map[string]types.FindingStatus{}
	for _, f := range out.Result.Findings {
		statusByID[f.ID] = f.Status
	}
	if statusByID["F-RED"] != types.StatusOpen {
		t.Fatalf("expected F-RED rolled back to OPEN, got %q", statusByID["F-RED"])
	}
	if statusByID["F-VIS"] != types.StatusFixed {
		t.Fatalf("expected F-VIS on visible line 9 to remain FIXED, got %q", statusByID["F-VIS"])
	}

	// Stage 1 check citing redacted line 10 must also fail Rule 2 grounding, whereas citing line 9 passes!
	outStage1Redacted := eng.Evaluate(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      "/virtual/repo",
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  inspected,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "ok", SourceRef: "config.go:9"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Check redacted line", Status: "IMPLEMENTED", Evidence: "config.go:10"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	}, facts)
	if outStage1Redacted.Result.Verdict != types.VerdictFail {
		t.Fatalf("Stage 1 citation on redacted line 10 must FAIL Rule 2, got %q", outStage1Redacted.Result.Verdict)
	}

	outStage1Visible := eng.Evaluate(EvalInput{
		AuditType:          types.AuditCodeDelivery,
		WorkspaceRoot:      "/virtual/repo",
		SubstantiveRound:   1,
		MaxRounds:          3,
		InspectedEvidence:  inspected,
		HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", ExitCode: 0}},
		Result: &types.RoundResult{
			Verdict: types.VerdictPass,
			DerivedInvariants: []types.DerivedInvariant{
				{ID: "INV-1", Description: "ok", SourceRef: "config.go:9"},
			},
			Stage1PlanChecks: []types.Stage1Check{
				{Requirement: "Check visible line", Status: "IMPLEMENTED", Evidence: "config.go:9"},
			},
			Stage2CodeAndTests: types.Stage2Result{TestIntegrityStatus: "SOLID"},
		},
	}, facts)
	if outStage1Visible.Result.Verdict != types.VerdictPass {
		t.Fatalf("Stage 1 citation on visible line 9 must PASS, got %q (notes=%v)", outStage1Visible.Result.Verdict, outStage1Visible.GateNotes)
	}
}

func TestComputeEvidenceDigestWithLineRangesDeterministicAndSensitive(t *testing.T) {
	evA := types.FileEvidence{
		Path:                "app.go",
		StartLine:           1,
		EndLine:             20,
		Source:              "read_file",
		ContentSHA256:       "raw-1",
		SourceContentSHA256: "raw-1",
		VisibleLineRanges:   []types.LineRange{{StartLine: 11, EndLine: 20}, {StartLine: 1, EndLine: 9}},
		RedactedLineRanges:  []types.LineRange{{StartLine: 10, EndLine: 10}},
	}
	evB := types.FileEvidence{
		Path:                "app.go",
		StartLine:           1,
		EndLine:             20,
		Source:              "read_file",
		ContentSHA256:       "raw-1",
		SourceContentSHA256: "raw-1",
		VisibleLineRanges:   []types.LineRange{{StartLine: 1, EndLine: 9}, {StartLine: 11, EndLine: 20}},
		RedactedLineRanges:  []types.LineRange{{StartLine: 10, EndLine: 10}},
	}

	dA := ComputeEvidenceDigest(EvidenceDigestInput{InspectedEvidence: []types.FileEvidence{evA}})
	dB := ComputeEvidenceDigest(EvidenceDigestInput{InspectedEvidence: []types.FileEvidence{evB}})
	if dA != dB {
		t.Fatalf("expected identical digest for differently ordered VisibleLineRanges, got %q vs %q", dA, dB)
	}
	// Verify caller slice was not mutated in-place.
	if evA.VisibleLineRanges[0].StartLine != 11 {
		t.Fatalf("ComputeEvidenceDigest mutated caller VisibleLineRanges slice in-place: %+v", evA.VisibleLineRanges)
	}

	evDiffRed := evB
	evDiffRed.RedactedLineRanges = []types.LineRange{{StartLine: 10, EndLine: 11}}
	dDiff := ComputeEvidenceDigest(EvidenceDigestInput{InspectedEvidence: []types.FileEvidence{evDiffRed}})
	if dDiff == dB {
		t.Fatalf("expected RedactedLineRanges change to alter EvidenceDigest")
	}
}
