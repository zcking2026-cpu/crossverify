package transport

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"

	"crossverify/internal/types"
)

func assertExactObjectKeys(t *testing.T, label string, raw []byte, want []string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatalf("%s: unmarshal JSON object: %v\nraw=%s", label, err, string(raw))
	}
	got := make([]string, 0, len(m))
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	wantSorted := append([]string(nil), want...)
	sort.Strings(wantSorted)
	if !reflect.DeepEqual(got, wantSorted) {
		t.Fatalf("%s: JSON keys mismatch\n got:  %v\n want: %v\n raw:  %s", label, got, wantSorted, string(raw))
	}
	return m
}

func TestContractJSONAuditResponseCompactAndFull(t *testing.T) {
	ts := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	compactResp := AuditResponse{
		AuditID:          "aud_contract_compact",
		Status:           types.JobCompleted,
		AuditType:        types.AuditCodeDelivery,
		DeliveryMode:     types.DeliveryPreCommit,
		HostFamily:       "anthropic",
		Reviewers:        []string{"codex-gpt", "gemini-pro"},
		Round:            2,
		SubstantiveRound: 1,
		TriageOnly:       true,
		MaxRounds:        3,
		Verdict:          types.VerdictEscalate,
		NextAction:       "run crossverify approve",
		Progress: &types.ProgressSnapshot{
			AuditID:    "aud_contract_compact",
			Status:     types.JobCompleted,
			Round:      2,
			ModelAlias: "codex-gpt",
			Turn:       4,
			MaxTurns:   10,
			Activity:   "completed",
			UpdatedAt:  ts,
		},
		CompactSummary: &CompactAuditSummary{
			Summary:        "1 critical issue remains",
			SeverityCounts: map[string]int{"CRITICAL": 1},
			BlockingSummaries: []string{
				"[CRITICAL] F-001 internal/foo.go:12",
			},
			SuggestedFixGroups: map[string][]string{
				"group-1": {"F-001"},
			},
			RequestedHostCommands: []string{"go test ./..."},
			OptionEvaluation: &types.OptionEvaluation{
				RecommendedOption: "A",
				Rationale:         "minimal surface",
				Options: []types.OptionAssessment{
					{
						OptionID:         "A",
						Title:            "Option A",
						Feasibility:      "VIABLE",
						Pros:             []string{"clean"},
						Cons:             []string{"none"},
						CodebaseEvidence: []string{"internal/foo.go:1"},
					},
				},
				SuggestedAlternative: "none",
			},
			PerModelOptionEvaluations: map[string]*types.OptionEvaluation{
				"codex-gpt": {
					RecommendedOption: "A",
					Rationale:         "best",
					Options: []types.OptionAssessment{
						{
							OptionID:         "A",
							Feasibility:      "VIABLE",
							Pros:             []string{"safe"},
							Cons:             []string{"minor"},
							CodebaseEvidence: []string{"internal/foo.go:2"},
						},
					},
				},
			},
			GateNotes:  []string{"note 1"},
			DetailHint: "pass detail='full' to inspect full report",
		},
		SessionPath: "/tmp/sessions/aud_contract_compact.json",
		HumanApproval: &ApprovalSummary{
			ApprovedAt:      ts,
			Reason:          "accepted risk",
			AcknowledgedIDs: []string{"F-001"},
			ApprovedByTTY:   true,
			OriginalVerdict: types.VerdictEscalate,
			Binding: &types.PassBinding{
				PolicyVersion:       "v2.0",
				EvidenceDigest:      "ev_digest",
				HeadSHA:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				TreeSHA:             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				FileHashes:          map[string]string{"a.go": "100644:1111"},
				StagedFileHashes:    map[string]string{"s.go": "100644:2222"},
				DeletedFiles:        []string{"old.go"},
				DeletedFilesTracked: true,
				FileHashesTracked:   true,
				BoundAt:             ts,
			},
		},
		LatestTelemetry: &types.RoundTelemetry{
			DurationMs: 1250,
			TotalUsage: types.TokenUsage{
				PromptTokens:     100,
				CompletionTokens: 50,
				ReasoningTokens:  10,
				CacheReadTokens:  20,
				CacheWriteTokens: 5,
				TotalTokens:      150,
				Calls:            1,
				ReportedCalls:    1,
				UsageComplete:    true,
			},
			ByModel: map[string]types.TokenUsage{
				"codex-gpt": {PromptTokens: 100, CompletionTokens: 50, TotalTokens: 150, Calls: 1, ReportedCalls: 1, UsageComplete: true},
			},
			Attempts: []types.AttemptTelemetry{
				{ModelAlias: "codex-gpt", Model: "codex/gpt-5.4", Succeeded: true, DurationMs: 1250, Usage: types.TokenUsage{TotalTokens: 150}},
			},
		},
		CumulativeUsage: &types.TokenUsage{
			PromptTokens:     200,
			CompletionTokens: 100,
			ReasoningTokens:  10,
			CacheReadTokens:  20,
			CacheWriteTokens: 5,
			TotalTokens:      300,
			Calls:            2,
			ReportedCalls:    2,
			UsageComplete:    true,
		},
		Warnings: []string{"warn-1"},
		Error:    "partial warning",
	}

	rawCompact, err := json.Marshal(compactResp)
	if err != nil {
		t.Fatalf("marshal compact AuditResponse: %v", err)
	}
	compactMap := assertExactObjectKeys(t, "AuditResponse(compact)", rawCompact, []string{
		"audit_id", "status", "audit_type", "delivery_mode", "host_family",
		"reviewers", "round", "substantive_round", "triage_only", "max_rounds",
		"verdict", "next_action", "progress", "compact_summary", "session_path",
		"human_approval", "latest_telemetry", "cumulative_usage", "warnings", "error",
	})

	// Lock nested object keys for ProgressSnapshot, CompactAuditSummary, ApprovalSummary, RoundTelemetry, TokenUsage.
	progressRaw, _ := json.Marshal(compactMap["progress"])
	assertExactObjectKeys(t, "ProgressSnapshot", progressRaw, []string{
		"audit_id", "status", "round", "model_alias", "turn", "max_turns", "activity", "updated_at",
	})

	csRaw, _ := json.Marshal(compactMap["compact_summary"])
	assertExactObjectKeys(t, "CompactAuditSummary", csRaw, []string{
		"summary", "severity_counts", "blocking_summaries", "suggested_fix_groups",
		"requested_host_commands", "option_evaluation", "per_model_option_evaluations",
		"gate_notes", "detail_hint",
	})

	haRaw, _ := json.Marshal(compactMap["human_approval"])
	assertExactObjectKeys(t, "ApprovalSummary", haRaw, []string{
		"approved_at", "reason", "acknowledged_finding_ids", "approved_by_tty",
		"original_verdict", "binding",
	})

	telRaw, _ := json.Marshal(compactMap["latest_telemetry"])
	assertExactObjectKeys(t, "RoundTelemetry", telRaw, []string{
		"duration_ms", "total_usage", "by_model", "attempts",
	})

	usageRaw, _ := json.Marshal(compactMap["cumulative_usage"])
	assertExactObjectKeys(t, "TokenUsage", usageRaw, []string{
		"prompt_tokens", "completion_tokens", "reasoning_tokens",
		"cache_read_tokens", "cache_write_tokens", "total_tokens",
		"calls", "reported_calls", "usage_complete",
	})

	var decodedCompact AuditResponse
	if err := json.Unmarshal(rawCompact, &decodedCompact); err != nil {
		t.Fatalf("unmarshal compact AuditResponse: %v", err)
	}
	if !reflect.DeepEqual(decodedCompact, compactResp) {
		t.Fatalf("compact AuditResponse round-trip mismatch:\n got:  %+v\n want: %+v", decodedCompact, compactResp)
	}

	// Full mode AuditResponse with Report and MultiModelReport.
	single := &types.RoundResult{
		Verdict:                  types.VerdictFail,
		Summary:                  "found issue",
		DerivedInvariants:        []types.DerivedInvariant{{ID: "INV-1", Description: "d", SourceRef: "a.go:1"}},
		Stage1PlanChecks:         []types.Stage1Check{{Requirement: "req", Status: "IMPLEMENTED", Evidence: "a.go:1"}},
		Stage2CodeAndTests:       types.Stage2Result{TestIntegrityStatus: "SOLID", CommandsRun: []types.ExecutedCommandResult{}, RequestedHostCommands: []string{}, Findings: []types.Finding{}},
		Stage3SecurityInvariants: types.Stage3Result{Findings: []types.Finding{}},
		Findings: []types.Finding{{
			ID:                     "F-001",
			Stage:                  2,
			Severity:               types.SeverityHigh,
			Status:                 types.StatusRegressed,
			Location:               "a.go:10",
			Summary:                "regressed check",
			Evidence:               "line 10",
			CounterexampleOrImpact: "breaks invariant",
			MinimalFix:             "guard nil",
		}},
		GateNotes: []string{"gate note"},
	}
	fullResp := AuditResponse{
		AuditID:          "aud_contract_full",
		Status:           types.JobCompleted,
		AuditType:        types.AuditCodeDelivery,
		DeliveryMode:     types.DeliveryCommitted,
		HostFamily:       "google",
		Reviewers:        []string{"codex-gpt", "claude-opus"},
		Round:            1,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Verdict:          types.VerdictFail,
		Report:           single,
		MultiModelReport: &types.SynthesizedReport{
			AggregateVerdict: types.VerdictFail,
			PerModelVerdicts: map[string]types.Verdict{"codex-gpt": types.VerdictFail},
			PerModelResults:  map[string]*types.RoundResult{"codex-gpt": single},
			UsedModels:       map[string]string{"codex-gpt": "codex/gpt-5.4"},
			FailedModels:     map[string]string{"claude-opus": "timeout"},
			ConsensusIssues: []types.CorrelationGroup{{
				ID: "C-1", Location: "a.go:10", Stage: 2, Severity: types.SeverityHigh, FindingIDs: []string{"F-001"}, Models: []string{"codex-gpt"},
			}},
			SingleModelCatches:   []types.SingleModelCatch{},
			DirectDisagreements:  []types.Disagreement{},
			AllRequestedHostCmds: []string{"go test ./..."},
		},
	}

	rawFull, err := json.Marshal(fullResp)
	if err != nil {
		t.Fatalf("marshal full AuditResponse: %v", err)
	}
	assertExactObjectKeys(t, "AuditResponse(full)", rawFull, []string{
		"audit_id", "status", "audit_type", "delivery_mode", "host_family",
		"reviewers", "round", "substantive_round", "max_rounds", "verdict",
		"report", "multi_model_report",
	})
	var decodedFull AuditResponse
	if err := json.Unmarshal(rawFull, &decodedFull); err != nil {
		t.Fatalf("unmarshal full AuditResponse: %v", err)
	}
	if !reflect.DeepEqual(decodedFull, fullResp) {
		t.Fatalf("full AuditResponse round-trip mismatch:\n got:  %+v\n want: %+v", decodedFull, fullResp)
	}
}

func TestContractJSONModelsResponseAndModelStatusInfo(t *testing.T) {
	resp := ModelsResponse{
		HostFamily:      "anthropic",
		DefaultCount:    2,
		DefaultReverify: types.ScopeFailingOnly,
		MagpieReachable: false,
		MagpieError:     "connection refused",
		Models: []ModelStatusInfo{
			{
				Alias:              "codex-gpt",
				Family:             "openai",
				Engine:             "magpie-api",
				Model:              "codex/gpt-5.4",
				APIFormat:          "openai-responses",
				Eligible:           true,
				ExcludedSameFamily: false,
				PresentInMagpie:    true,
			},
		},
	}

	raw, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal ModelsResponse: %v", err)
	}
	m := assertExactObjectKeys(t, "ModelsResponse", raw, []string{
		"host_family", "default_reviewer_count", "default_reverify_scope",
		"magpie_reachable", "magpie_error", "models",
	})

	modelsSlice, _ := m["models"].([]any)
	if len(modelsSlice) != 1 {
		t.Fatalf("expected 1 model entry, got %d", len(modelsSlice))
	}
	modelRaw, _ := json.Marshal(modelsSlice[0])
	assertExactObjectKeys(t, "ModelStatusInfo", modelRaw, []string{
		"alias", "family", "engine", "model", "api_format",
		"eligible", "excluded_same_family", "present_in_magpie",
	})

	var decoded ModelsResponse
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal ModelsResponse: %v", err)
	}
	if !reflect.DeepEqual(decoded, resp) {
		t.Fatalf("ModelsResponse round-trip mismatch:\n got:  %+v\n want: %+v", decoded, resp)
	}

	// Verify magpie_error is omitted when empty.
	okResp := ModelsResponse{
		HostFamily:      "google",
		DefaultCount:    1,
		DefaultReverify: types.ScopeAll,
		MagpieReachable: true,
		Models:          []ModelStatusInfo{},
	}
	okRaw, err := json.Marshal(okResp)
	if err != nil {
		t.Fatalf("marshal ok ModelsResponse: %v", err)
	}
	assertExactObjectKeys(t, "ModelsResponse(ok)", okRaw, []string{
		"host_family", "default_reviewer_count", "default_reverify_scope",
		"magpie_reachable", "models",
	})
}
