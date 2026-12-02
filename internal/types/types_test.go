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

func TestSchemaV2TypesAndTransientLegacyTag(t *testing.T) {
	if CurrentSessionSchemaVersion != 2 {
		t.Fatalf("CurrentSessionSchemaVersion = %d, want 2", CurrentSessionSchemaVersion)
	}

	sess := Session{
		AuditID:            "aud_v2_test",
		SchemaVersion:      CurrentSessionSchemaVersion,
		MigratedFromLegacy: true,
		PassBinding: &PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "abc123",
			HeadSHA:             "deadbeef",
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
			FileHashes:          map[string]string{"main.go": "100644:cafe"},
		},
		HumanApproval: &HumanApproval{
			Reason:        "manual check",
			ApprovedByTTY: true,
			Binding: &PassBinding{
				PolicyVersion: "v2.0",
				HeadSHA:       "deadbeef",
			},
		},
		Reviewers: map[string]*ReviewerState{
			"r1": {
				EvaluatedPolicyVersion:  "v2.0",
				EvaluatedEvidenceDigest: "digest123",
			},
		},
	}

	raw, err := json.Marshal(sess)
	if err != nil {
		t.Fatalf("Marshal Session: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("Unmarshal map: %v", err)
	}
	if _, exists := m["migrated_from_legacy"]; exists {
		t.Fatalf("MigratedFromLegacy must not serialize to JSON, got %s", string(raw))
	}
	if got, ok := m["schema_version"].(float64); !ok || int(got) != 2 {
		t.Fatalf("schema_version = %v, want 2", m["schema_version"])
	}

	spoofed := `{"audit_id":"aud_v2","schema_version":2,"migrated_from_legacy":true}`
	var decoded Session
	if err := json.Unmarshal([]byte(spoofed), &decoded); err != nil {
		t.Fatalf("Unmarshal spoofed: %v", err)
	}
	if decoded.MigratedFromLegacy {
		t.Fatalf("MigratedFromLegacy must never be populated from JSON")
	}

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
