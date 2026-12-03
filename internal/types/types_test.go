package types

import (
	"encoding/json"
	"testing"
)

func TestHostCommandOutputRequiresExitCodeInJSON(t *testing.T) {
	var missing HostCommandOutput
	if err := json.Unmarshal([]byte(`{"command":"go test ./...","output":"ok"}`), &missing); err == nil {
		t.Fatalf("expected error when exit_code is omitted from JSON")
	}

	var explicitZero HostCommandOutput
	if err := json.Unmarshal([]byte(`{"command":"go test ./...","exit_code":0,"output":"ok"}`), &explicitZero); err != nil {
		t.Fatalf("expected explicit exit_code=0 to decode cleanly: %v", err)
	}
	if explicitZero.ExitCode != 0 || explicitZero.Command != "go test ./..." {
		t.Fatalf("unexpected decoded HostCommandOutput: %+v", explicitZero)
	}
}

func TestTokenUsageAddPartialAndCompleteSemantics(t *testing.T) {
	var total TokenUsage
	total.Add(TokenUsage{PromptTokens: 100, CompletionTokens: 50, ReasoningTokens: 20, TotalTokens: 150, Calls: 1, ReportedCalls: 1, UsageComplete: true})
	if !total.UsageComplete || total.Calls != 1 || total.ReportedCalls != 1 || total.TotalTokens != 150 {
		t.Fatalf("expected complete usage after 1/1 call, got %+v", total)
	}
	// Add a call where provider omitted usage -> subtotal is explicitly partial (UsageComplete=false).
	total.Add(TokenUsage{Calls: 1, ReportedCalls: 0})
	if total.UsageComplete || total.Calls != 2 || total.ReportedCalls != 1 || total.TotalTokens != 150 {
		t.Fatalf("expected partial usage (1/2 calls, UsageComplete=false), got %+v", total)
	}
}

func TestStagedEvidenceDigestRoundTrip(t *testing.T) {
	sd := StagedEvidenceDigest{Path: "a.go", DiffSHA256: "deadbeef"}
	sdRaw, err := json.Marshal(sd)
	if err != nil {
		t.Fatalf("Marshal StagedEvidenceDigest: %v", err)
	}
	var sdDec StagedEvidenceDigest
	if err := json.Unmarshal(sdRaw, &sdDec); err != nil {
		t.Fatalf("Unmarshal StagedEvidenceDigest: %v", err)
	}
	if sdDec != sd {
		t.Fatalf("StagedEvidenceDigest round-trip = %+v, want %+v", sdDec, sd)
	}
}
