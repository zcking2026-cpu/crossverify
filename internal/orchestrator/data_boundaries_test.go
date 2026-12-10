package orchestrator

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"crossverify/internal/persistence"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func TestCrossLayerJSONParityStartRequestAndPersistedAuditSpec(t *testing.T) {
	t.Parallel()
	waitZero := 0
	wait25 := 25

	cases := []struct {
		name string
		req  transport.StartAuditRequest
	}{
		{
			name: "full populated with wait_seconds=25",
			req: transport.StartAuditRequest{
				WorkspacePath:      "/repo/work",
				Objective:          "Verify architecture split",
				AuditType:          types.AuditCodeDelivery,
				DeliveryMode:       types.DeliveryPreCommit,
				ArtifactPaths:      []string{"docs/spec.md", "docs/plan.md"},
				ArtifactText:       "inline artifact text",
				PlanPath:           "docs/plan.md",
				PlanText:           "inline plan text",
				DiffBase:           "HEAD~1",
				FocusPaths:         []string{"internal/types", "internal/persistence"},
				Options:            []types.CandidateOption{{ID: "A", Title: "Opt A", Summary: "Desc A"}},
				HostCommandOutputs: []types.HostCommandOutput{{Command: "go test ./...", Argv: []string{"go", "test", "./..."}, ExitCode: 0, Output: "ok"}},
				Models:             []string{"codex-gpt", "gemini-pro"},
				ReviewerCount:      2,
				TargetFamilies:     []string{"openai", "google"},
				CallerFamily:       "anthropic",
				AllowSameFamily:    true,
				ReasoningEffort:    "high",
				MaxTurns:           20,
				WaitSeconds:        &wait25,
			},
		},
		{
			name: "wait_seconds=0 preserved",
			req: transport.StartAuditRequest{
				WorkspacePath: "/repo/work",
				Objective:     "Async start",
				WaitSeconds:   &waitZero,
			},
		},
		{
			name: "wait_seconds=nil omitted",
			req: transport.StartAuditRequest{
				WorkspacePath: "/repo/work",
				Objective:     "Default wait",
				WaitSeconds:   nil,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			spec := startRequestToPersistedSpec(tc.req)

			reqJSON, err := json.Marshal(tc.req)
			if err != nil {
				t.Fatalf("marshal StartAuditRequest: %v", err)
			}
			specJSON, err := json.Marshal(spec)
			if err != nil {
				t.Fatalf("marshal PersistedAuditSpec: %v", err)
			}
			if string(reqJSON) != string(specJSON) {
				t.Fatalf("JSON mismatch between StartAuditRequest and PersistedAuditSpec:\n req:  %s\n spec: %s", reqJSON, specJSON)
			}

			// Verify cross-decoding preserves exact Go values in both directions.
			var decodedReq transport.StartAuditRequest
			if err := json.Unmarshal(specJSON, &decodedReq); err != nil {
				t.Fatalf("unmarshal specJSON into StartAuditRequest: %v", err)
			}
			if !reflect.DeepEqual(decodedReq, tc.req) {
				t.Fatalf("StartAuditRequest cross-decode mismatch:\n got:  %+v\n want: %+v", decodedReq, tc.req)
			}

			var decodedSpec persistence.PersistedAuditSpec
			if err := json.Unmarshal(reqJSON, &decodedSpec); err != nil {
				t.Fatalf("unmarshal reqJSON into PersistedAuditSpec: %v", err)
			}
			if !reflect.DeepEqual(decodedSpec, spec) {
				t.Fatalf("PersistedAuditSpec cross-decode mismatch:\n got:  %+v\n want: %+v", decodedSpec, spec)
			}

			// Verify prompt projection matches prompt-relevant fields.
			promptIn := persistedSpecToPromptInput(spec)
			if promptIn.Objective != tc.req.Objective ||
				promptIn.AuditType != tc.req.AuditType ||
				promptIn.DeliveryMode != tc.req.DeliveryMode ||
				promptIn.ArtifactText != tc.req.ArtifactText ||
				promptIn.PlanPath != tc.req.PlanPath ||
				promptIn.PlanText != tc.req.PlanText ||
				promptIn.DiffBase != tc.req.DiffBase ||
				!reflect.DeepEqual(promptIn.ArtifactPaths, tc.req.ArtifactPaths) ||
				!reflect.DeepEqual(promptIn.FocusPaths, tc.req.FocusPaths) ||
				!reflect.DeepEqual(promptIn.Options, tc.req.Options) ||
				!reflect.DeepEqual(promptIn.HostCommandOutputs, tc.req.HostCommandOutputs) {
				t.Fatalf("persistedSpecToPromptInput mismatch: got %+v from %+v", promptIn, tc.req)
			}
		})
	}

	// Verify startRequestToPersistedSpec isolates slice/pointer mutations from caller request.
	origWait := 10
	origReq := transport.StartAuditRequest{
		WorkspacePath:  "/repo",
		Objective:      "isolation",
		ArtifactPaths:  []string{"a.md"},
		FocusPaths:     []string{"internal/a"},
		Models:         []string{"m1"},
		TargetFamilies: []string{"openai"},
		Options:        []types.CandidateOption{{ID: "A", Title: "A"}},
		WaitSeconds:    &origWait,
	}
	specCopy := startRequestToPersistedSpec(origReq)
	origReq.ArtifactPaths[0] = "mutated.md"
	origReq.FocusPaths[0] = "mutated"
	origReq.Models[0] = "mutated"
	origReq.TargetFamilies[0] = "mutated"
	origReq.Options[0].Title = "mutated"
	*origReq.WaitSeconds = 99
	if specCopy.ArtifactPaths[0] != "a.md" ||
		specCopy.FocusPaths[0] != "internal/a" ||
		specCopy.Models[0] != "m1" ||
		specCopy.TargetFamilies[0] != "openai" ||
		specCopy.Options[0].Title != "A" ||
		*specCopy.WaitSeconds != 10 {
		t.Fatalf("startRequestToPersistedSpec leaked caller mutations into persisted spec: %+v", specCopy)
	}
}

func TestCrossLayerJSONParityHumanApprovalAndApprovalSummary(t *testing.T) {
	t.Parallel()
	if approvalToSummary(nil) != nil {
		t.Fatalf("approvalToSummary(nil) must return nil")
	}

	ts := time.Date(2026, 12, 3, 14, 0, 0, 0, time.UTC)
	ha := &persistence.HumanApproval{
		ApprovedAt:      ts,
		Reason:          "verified risk accepted",
		AcknowledgedIDs: []string{"F-001", "F-002"},
		ApprovedByTTY:   true,
		OriginalVerdict: types.VerdictEscalate,
		Binding: &types.PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "ev_hash",
			HeadSHA:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			TreeSHA:             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
			FileHashes:          map[string]string{"main.go": "100644:cafe"},
			StagedFileHashes:    map[string]string{"main.go": "100644:beef"},
			DeletedFiles:        []string{"old.go"},
			DeletedFilesTracked: true,
			FileHashesTracked:   true,
			BoundAt:             ts,
		},
	}

	summary := approvalToSummary(ha)
	haJSON, err := json.Marshal(ha)
	if err != nil {
		t.Fatalf("marshal HumanApproval: %v", err)
	}
	sumJSON, err := json.Marshal(summary)
	if err != nil {
		t.Fatalf("marshal ApprovalSummary: %v", err)
	}
	if string(haJSON) != string(sumJSON) {
		t.Fatalf("JSON mismatch between HumanApproval and ApprovalSummary:\n ha:  %s\n sum: %s", haJSON, sumJSON)
	}

	// Verify cross-decoding in both directions.
	var decodedHA persistence.HumanApproval
	if err := json.Unmarshal(sumJSON, &decodedHA); err != nil {
		t.Fatalf("unmarshal ApprovalSummary JSON into HumanApproval: %v", err)
	}
	if !reflect.DeepEqual(&decodedHA, ha) {
		t.Fatalf("HumanApproval cross-decode mismatch:\n got:  %+v\n want: %+v", &decodedHA, ha)
	}

	var decodedSum transport.ApprovalSummary
	if err := json.Unmarshal(haJSON, &decodedSum); err != nil {
		t.Fatalf("unmarshal HumanApproval JSON into ApprovalSummary: %v", err)
	}
	if !reflect.DeepEqual(&decodedSum, summary) {
		t.Fatalf("ApprovalSummary cross-decode mismatch:\n got:  %+v\n want: %+v", &decodedSum, summary)
	}

	// Verify mutation isolation on summary slices/maps.
	summary.AcknowledgedIDs[0] = "MUTATED"
	summary.Binding.FileHashes["main.go"] = "MUTATED"
	summary.Binding.StagedFileHashes["main.go"] = "MUTATED"
	summary.Binding.DeletedFiles[0] = "MUTATED"
	if ha.AcknowledgedIDs[0] != "F-001" ||
		ha.Binding.FileHashes["main.go"] != "100644:cafe" ||
		ha.Binding.StagedFileHashes["main.go"] != "100644:beef" ||
		ha.Binding.DeletedFiles[0] != "old.go" {
		t.Fatalf("approvalToSummary failed deep isolation: mutated source %+v", ha)
	}
}

func TestReverifyRequestToPromptInput(t *testing.T) {
	t.Parallel()
	req := transport.ReverifyRequest{
		AuditID:        "aud_123",
		AuthorResponse: "fixed finding",
		ArtifactPaths:  []string{"docs/design.md"},
		Options:        []types.CandidateOption{{ID: "B", Title: "Opt B"}},
		HostCommandOutputs: []types.HostCommandOutput{
			{Command: "go test ./...", ExitCode: 0, Output: "ok"},
		},
		TriageOnly: true,
	}
	got := reverifyRequestToPromptInput(req)
	if got.AuthorResponse != req.AuthorResponse ||
		got.TriageOnly != req.TriageOnly ||
		!reflect.DeepEqual(got.ArtifactPaths, req.ArtifactPaths) ||
		!reflect.DeepEqual(got.Options, req.Options) ||
		!reflect.DeepEqual(got.HostCommandOutputs, req.HostCommandOutputs) {
		t.Fatalf("reverifyRequestToPromptInput mismatch: got %+v", got)
	}
}
