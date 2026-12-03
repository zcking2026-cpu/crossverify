package types

import (
	"encoding/json"
	"reflect"
	"sort"
	"testing"
	"time"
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

func intPtr(v int) *int {
	return &v
}

func TestContractJSONAuditResponseCompactAndFull(t *testing.T) {
	ts := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)

	compactResp := AuditResponse{
		AuditID:          "aud_contract_compact",
		Status:           JobCompleted,
		AuditType:        AuditCodeDelivery,
		DeliveryMode:     DeliveryPreCommit,
		HostFamily:       "anthropic",
		Reviewers:        []string{"codex-gpt", "gemini-pro"},
		Round:            2,
		SubstantiveRound: 1,
		TriageOnly:       true,
		MaxRounds:        3,
		Verdict:          VerdictEscalate,
		NextAction:       "run crossverify approve",
		Progress: &ProgressSnapshot{
			AuditID:    "aud_contract_compact",
			Status:     JobCompleted,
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
			OptionEvaluation: &OptionEvaluation{
				RecommendedOption: "A",
				Rationale:         "minimal surface",
				Options: []OptionAssessment{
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
			PerModelOptionEvaluations: map[string]*OptionEvaluation{
				"codex-gpt": {
					RecommendedOption: "A",
					Rationale:         "best",
					Options: []OptionAssessment{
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
		HumanApproval: &HumanApproval{
			ApprovedAt:      ts,
			Reason:          "accepted risk",
			AcknowledgedIDs: []string{"F-001"},
			ApprovedByTTY:   true,
			OriginalVerdict: VerdictEscalate,
			Binding: &PassBinding{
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
		LatestTelemetry: &RoundTelemetry{
			DurationMs: 1250,
			TotalUsage: TokenUsage{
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
			ByModel: map[string]TokenUsage{
				"codex-gpt": {PromptTokens: 100, CompletionTokens: 50, TotalTokens: 150, Calls: 1, ReportedCalls: 1, UsageComplete: true},
			},
			Attempts: []AttemptTelemetry{
				{ModelAlias: "codex-gpt", Model: "codex/gpt-5.4", Succeeded: true, DurationMs: 1250, Usage: TokenUsage{TotalTokens: 150}},
			},
		},
		CumulativeUsage: &TokenUsage{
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

	// Lock nested object keys for ProgressSnapshot, CompactAuditSummary, HumanApproval, RoundTelemetry, TokenUsage.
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
	assertExactObjectKeys(t, "HumanApproval", haRaw, []string{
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
	single := &RoundResult{
		Verdict:                  VerdictFail,
		Summary:                  "found issue",
		DerivedInvariants:        []DerivedInvariant{{ID: "INV-1", Description: "d", SourceRef: "a.go:1"}},
		Stage1PlanChecks:         []Stage1Check{{Requirement: "req", Status: "IMPLEMENTED", Evidence: "a.go:1"}},
		Stage2CodeAndTests:       Stage2Result{TestIntegrityStatus: "SOLID", CommandsRun: []ExecutedCommandResult{}, RequestedHostCommands: []string{}, Findings: []Finding{}},
		Stage3SecurityInvariants: Stage3Result{Findings: []Finding{}},
		Findings: []Finding{{
			ID:                     "F-001",
			Stage:                  2,
			Severity:               SeverityHigh,
			Status:                 StatusRegressed,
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
		Status:           JobCompleted,
		AuditType:        AuditCodeDelivery,
		DeliveryMode:     DeliveryCommitted,
		HostFamily:       "google",
		Reviewers:        []string{"codex-gpt", "claude-opus"},
		Round:            1,
		SubstantiveRound: 1,
		MaxRounds:        3,
		Verdict:          VerdictFail,
		Report:           single,
		MultiModelReport: &SynthesizedReport{
			AggregateVerdict: VerdictFail,
			PerModelVerdicts: map[string]Verdict{"codex-gpt": VerdictFail},
			PerModelResults:  map[string]*RoundResult{"codex-gpt": single},
			UsedModels:       map[string]string{"codex-gpt": "codex/gpt-5.4"},
			FailedModels:     map[string]string{"claude-opus": "timeout"},
			ConsensusIssues: []CorrelationGroup{{
				ID: "C-1", Location: "a.go:10", Stage: 2, Severity: SeverityHigh, FindingIDs: []string{"F-001"}, Models: []string{"codex-gpt"},
			}},
			SingleModelCatches:   []SingleModelCatch{},
			DirectDisagreements:  []Disagreement{},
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
		DefaultReverify: ScopeFailingOnly,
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
		DefaultReverify: ScopeAll,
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

func TestContractJSONSessionV1AndV2AndWaitSeconds(t *testing.T) {
	ts := time.Date(2026, 12, 3, 11, 30, 0, 0, time.UTC)

	// 1. Legacy v1 session disk shape (no pass_binding, wait_seconds=0 preserved, MigratedFromLegacy never serialized).
	v1Sess := Session{
		SchemaVersion: 1,
		AuditID:       "aud_v1_disk",
		Status:        JobCompleted,
		OwnerPID:      4242,
		HostFamily:    "anthropic",
		AuditType:     AuditCodeDelivery,
		DeliveryMode:  DeliveryPreCommit,
		WorkspacePath: "/repo/demo",
		Request: StartAuditRequest{
			WorkspacePath: "/repo/demo",
			Objective:     "verify v1",
			AuditType:     AuditCodeDelivery,
			WaitSeconds:   intPtr(0),
		},
		ExplicitTargets:             false,
		TotalRounds:                 1,
		SubstantiveRound:            1,
		MaxRounds:                   3,
		LatestVerdict:               VerdictPass,
		VerifiedDeletedFiles:        []string{"old.go"},
		VerifiedDeletedFilesTracked: true,
		VerifiedHeadSHA:             "1111222233334444555566667777888899990000",
		VerifiedTreeSHA:             "aaaabbbbccccddddeeeeffff0000111122223333",
		VerifiedFileHashes:          map[string]string{"app.go": "100644:cafe"},
		VerifiedStagedFileHashes:    map[string]string{"app.go": "100644:beef"},
		VerifiedFileHashesTracked:   true,
		VerifiedGitUnavailable:      false,
		MigratedFromLegacy:          true,
		Reviewers:                   map[string]*ReviewerState{},
		ReviewerOrder:               []string{},
		Progress: ProgressSnapshot{
			AuditID:   "aud_v1_disk",
			Status:    JobCompleted,
			Round:     1,
			Activity:  "completed",
			UpdatedAt: ts,
		},
		CreatedAt: ts,
		UpdatedAt: ts,
	}

	rawV1, err := json.Marshal(v1Sess)
	if err != nil {
		t.Fatalf("marshal v1 Session: %v", err)
	}
	v1Map := assertExactObjectKeys(t, "Session(v1)", rawV1, []string{
		"schema_version", "audit_id", "status", "owner_pid", "host_family",
		"audit_type", "delivery_mode", "workspace_path", "request",
		"explicit_targets", "total_rounds", "substantive_round", "max_rounds",
		"latest_verdict", "cumulative_usage",
		"verified_deleted_files", "verified_deleted_files_tracked",
		"verified_head_sha", "verified_tree_sha",
		"verified_file_hashes", "verified_staged_file_hashes", "verified_file_hashes_tracked",
		"reviewers", "reviewer_order", "progress", "created_at", "updated_at",
	})
	reqMap, _ := v1Map["request"].(map[string]any)
	if wsVal, exists := reqMap["wait_seconds"]; !exists || wsVal != float64(0) {
		t.Fatalf("request.wait_seconds=0 must be preserved in JSON, got exists=%v val=%v", exists, wsVal)
	}
	if _, exists := v1Map["migrated_from_legacy"]; exists {
		t.Fatalf("MigratedFromLegacy must never be serialized")
	}

	var decodedV1 Session
	if err := json.Unmarshal(rawV1, &decodedV1); err != nil {
		t.Fatalf("unmarshal v1 Session: %v", err)
	}
	if decodedV1.MigratedFromLegacy {
		t.Fatalf("decoded v1 Session must have MigratedFromLegacy=false")
	}
	decodedV1.MigratedFromLegacy = true // expected transient field excluded from JSON
	if !reflect.DeepEqual(decodedV1, v1Sess) {
		t.Fatalf("v1 Session round-trip mismatch:\n got:  %+v\n want: %+v", decodedV1, v1Sess)
	}

	// 2. Native v2 session disk shape (with pass_binding, human_approval, active_attempt, attempt_log, inline_revs, history, request.wait_seconds=25).
	v2Sess := Session{
		SchemaVersion:       CurrentSessionSchemaVersion,
		AuditID:             "aud_v2_disk",
		Status:              JobCompleted,
		OwnerPID:            9001,
		HostFamily:          "google",
		AuditType:           AuditCodeDelivery,
		DeliveryMode:        DeliveryPreCommit,
		WorkspacePath:       "/repo/demo",
		Request:             StartAuditRequest{WorkspacePath: "/repo/demo", Objective: "verify v2", WaitSeconds: intPtr(25)},
		ExplicitTargets:     true,
		TotalRounds:         2,
		SubstantiveRound:    1,
		LastRoundTriageOnly: true,
		MaxRounds:           3,
		LatestVerdict:       VerdictEscalate,
		LatestTelemetry:     &RoundTelemetry{DurationMs: 500, TotalUsage: TokenUsage{TotalTokens: 100, Calls: 1, ReportedCalls: 1, UsageComplete: true}},
		CumulativeUsage:     TokenUsage{TotalTokens: 100, Calls: 1, ReportedCalls: 1, UsageComplete: true},
		ActiveAttempt:       &ActiveAttempt{AttemptID: "att_123456", StartedAt: ts},
		AttemptLog: []AttemptRecord{{
			AttemptID: "att_111111", RoundNumber: 1, Status: "completed", StartedAt: ts, CompletedAt: ts,
			Telemetry: RoundTelemetry{DurationMs: 500},
		}},
		VerifiedGitUnavailable: true,
		PassBinding: &PassBinding{
			PolicyVersion:       "v2.0",
			EvidenceDigest:      "digest_pass",
			HeadSHA:             "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
			FileHashes:          map[string]string{"main.go": "100644:deadbeef"},
			DeletedFilesTracked: true,
			FileHashesTracked:   true,
			BoundAt:             ts,
		},
		HumanApproval: &HumanApproval{
			ApprovedAt:      ts,
			Reason:          "approved by human",
			AcknowledgedIDs: []string{"F-002"},
			ApprovedByTTY:   true,
			OriginalVerdict: VerdictEscalate,
			Binding: &PassBinding{
				PolicyVersion: "v2.0",
				HeadSHA:       "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				TreeSHA:       "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
				BoundAt:       ts,
			},
		},
		Reviewers: map[string]*ReviewerState{
			"codex-gpt": {
				Model:                   ModelConfig{Alias: "codex-gpt", Family: "openai", Engine: "magpie-api", Model: "codex/gpt-5.4"},
				LatestVerdict:           VerdictEscalate,
				EvaluatedPolicyVersion:  "v2.0",
				EvaluatedEvidenceDigest: "digest_r1",
				TurnsUsed:               3,
			},
		},
		ReviewerOrder: []string{"codex-gpt"},
		InlineRevs:    []InlineArtifactRev{{Round: 1, SHA256: "abc", Changed: true, Text: "doc"}},
		History:       []RoundHistoryEntry{{RoundNumber: 1, SubstantiveRound: 1, Verdict: VerdictEscalate, CompletedAt: ts}},
		Warnings:      []string{"w1"},
		LastError:     "none",
		Progress:      ProgressSnapshot{AuditID: "aud_v2_disk", Status: JobCompleted, Round: 2, Activity: "done", UpdatedAt: ts},
		CreatedAt:     ts,
		UpdatedAt:     ts,
	}

	rawV2, err := json.Marshal(v2Sess)
	if err != nil {
		t.Fatalf("marshal v2 Session: %v", err)
	}
	v2Map := assertExactObjectKeys(t, "Session(v2)", rawV2, []string{
		"schema_version", "audit_id", "status", "owner_pid", "host_family",
		"audit_type", "delivery_mode", "workspace_path", "request",
		"explicit_targets", "total_rounds", "substantive_round", "last_round_triage_only",
		"max_rounds", "latest_verdict", "latest_telemetry", "cumulative_usage",
		"active_attempt", "attempt_log", "verified_git_unavailable", "pass_binding",
		"human_approval", "reviewers", "reviewer_order", "inline_revs",
		"history", "warnings", "last_error", "progress", "created_at", "updated_at",
	})
	reqV2Map, _ := v2Map["request"].(map[string]any)
	if wsVal, exists := reqV2Map["wait_seconds"]; !exists || wsVal != float64(25) {
		t.Fatalf("request.wait_seconds=25 mismatch: exists=%v val=%v", exists, wsVal)
	}

	var decodedV2 Session
	if err := json.Unmarshal(rawV2, &decodedV2); err != nil {
		t.Fatalf("unmarshal v2 Session: %v", err)
	}
	if !reflect.DeepEqual(decodedV2, v2Sess) {
		t.Fatalf("v2 Session round-trip mismatch:\n got:  %+v\n want: %+v", decodedV2, v2Sess)
	}

	// Verify nil WaitSeconds is omitted from serialized request.
	v2NilWait := v2Sess
	v2NilWait.Request.WaitSeconds = nil
	rawNilWait, err := json.Marshal(v2NilWait)
	if err != nil {
		t.Fatalf("marshal v2NilWait: %v", err)
	}
	var mNil map[string]any
	_ = json.Unmarshal(rawNilWait, &mNil)
	reqNilMap, _ := mNil["request"].(map[string]any)
	if _, exists := reqNilMap["wait_seconds"]; exists {
		t.Fatalf("nil request.wait_seconds should be omitted, got %+v", reqNilMap)
	}
}

func TestContractJSONHumanOverrideV1V2AndAuthV1(t *testing.T) {
	ts := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	revoked := ts.Add(5 * time.Minute)

	// 1. HumanOverrideAuth v1
	auth := HumanOverrideAuth{
		SchemaVersion: CurrentOverrideAuthSchemaVersion,
		Algorithm:     "pbkdf2-sha256",
		Iterations:    600000,
		SaltHex:       "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
		HashHex:       "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100",
		UpdatedAt:     ts,
	}
	rawAuth, err := json.Marshal(auth)
	if err != nil {
		t.Fatalf("marshal HumanOverrideAuth: %v", err)
	}
	assertExactObjectKeys(t, "HumanOverrideAuth(v1)", rawAuth, []string{
		"schema_version", "algorithm", "iterations", "salt_hex", "hash_hex", "updated_at",
	})
	var decodedAuth HumanOverrideAuth
	if err := json.Unmarshal(rawAuth, &decodedAuth); err != nil {
		t.Fatalf("unmarshal HumanOverrideAuth: %v", err)
	}
	if !reflect.DeepEqual(decodedAuth, auth) {
		t.Fatalf("HumanOverrideAuth round-trip mismatch: got %+v want %+v", decodedAuth, auth)
	}

	// 2. HumanOverride v1 (push without remote_ref or target_branch)
	ovrV1 := HumanOverride{
		SchemaVersion:       1,
		OverrideID:          "ovr_1111222233334444",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "push",
		Reason:              "legacy emergency push",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		AuthorizedRefs: []AuthorizedRefSnapshot{
			{
				Ref:       "refs/heads/feat",
				CommitSHA: "cccccccccccccccccccccccccccccccccccccccc",
				TreeSHA:   "dddddddddddddddddddddddddddddddddddddddd",
			},
		},
	}
	rawOvrV1, err := json.Marshal(ovrV1)
	if err != nil {
		t.Fatalf("marshal HumanOverride v1: %v", err)
	}
	mOvrV1 := assertExactObjectKeys(t, "HumanOverride(v1)", rawOvrV1, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "authorized_refs",
	})
	refsV1, _ := mOvrV1["authorized_refs"].([]any)
	refV1Raw, _ := json.Marshal(refsV1[0])
	assertExactObjectKeys(t, "AuthorizedRefSnapshot(v1)", refV1Raw, []string{
		"ref", "commit_sha", "tree_sha",
	})
	var decodedOvrV1 HumanOverride
	if err := json.Unmarshal(rawOvrV1, &decodedOvrV1); err != nil {
		t.Fatalf("unmarshal HumanOverride v1: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV1, ovrV1) {
		t.Fatalf("HumanOverride v1 round-trip mismatch: got %+v want %+v", decodedOvrV1, ovrV1)
	}

	// 3. HumanOverride v2 push (with authorized_refs[].remote_ref)
	ovrV2Push := HumanOverride{
		SchemaVersion:       CurrentOverrideRecordSchemaVersion,
		OverrideID:          "ovr_5555666677778888",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "push",
		Reason:              "v2 cross-ref push",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		RevokedAt:           &revoked,
		AuthorizedRefs: []AuthorizedRefSnapshot{
			{
				Ref:       "refs/heads/feat",
				RemoteRef: "refs/heads/staging",
				CommitSHA: "cccccccccccccccccccccccccccccccccccccccc",
				TreeSHA:   "dddddddddddddddddddddddddddddddddddddddd",
			},
		},
	}
	rawOvrV2Push, err := json.Marshal(ovrV2Push)
	if err != nil {
		t.Fatalf("marshal HumanOverride v2 push: %v", err)
	}
	mOvrV2Push := assertExactObjectKeys(t, "HumanOverride(v2 push)", rawOvrV2Push, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "revoked_at", "authorized_refs",
	})
	refsV2, _ := mOvrV2Push["authorized_refs"].([]any)
	refV2Raw, _ := json.Marshal(refsV2[0])
	assertExactObjectKeys(t, "AuthorizedRefSnapshot(v2 push)", refV2Raw, []string{
		"ref", "remote_ref", "commit_sha", "tree_sha",
	})
	var decodedOvrV2Push HumanOverride
	if err := json.Unmarshal(rawOvrV2Push, &decodedOvrV2Push); err != nil {
		t.Fatalf("unmarshal HumanOverride v2 push: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV2Push, ovrV2Push) {
		t.Fatalf("HumanOverride v2 push round-trip mismatch: got %+v want %+v", decodedOvrV2Push, ovrV2Push)
	}

	// 4. HumanOverride v2 merge (with target_branch)
	ovrV2Merge := HumanOverride{
		SchemaVersion:       CurrentOverrideRecordSchemaVersion,
		OverrideID:          "ovr_9999aaaabbbbcccc",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "merge",
		Reason:              "v2 merge to main",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		TargetBranch:        "refs/heads/main",
		AuthorizedRefs: []AuthorizedRefSnapshot{
			{
				Ref:       "refs/heads/feat",
				CommitSHA: "cccccccccccccccccccccccccccccccccccccccc",
				TreeSHA:   "dddddddddddddddddddddddddddddddddddddddd",
			},
		},
	}
	rawOvrV2Merge, err := json.Marshal(ovrV2Merge)
	if err != nil {
		t.Fatalf("marshal HumanOverride v2 merge: %v", err)
	}
	assertExactObjectKeys(t, "HumanOverride(v2 merge)", rawOvrV2Merge, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "authorized_refs", "target_branch",
	})
	var decodedOvrV2Merge HumanOverride
	if err := json.Unmarshal(rawOvrV2Merge, &decodedOvrV2Merge); err != nil {
		t.Fatalf("unmarshal HumanOverride v2 merge: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV2Merge, ovrV2Merge) {
		t.Fatalf("HumanOverride v2 merge round-trip mismatch: got %+v want %+v", decodedOvrV2Merge, ovrV2Merge)
	}

	// 5. HumanOverride v2 commit (with commit_binding)
	ovrV2Commit := HumanOverride{
		SchemaVersion:       CurrentOverrideRecordSchemaVersion,
		OverrideID:          "ovr_ddddeeeeffff0000",
		WorkspacePath:       "/repo/demo",
		GitDir:              "/repo/demo/.git",
		Action:              "commit",
		Reason:              "v2 commit",
		TokenSHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		AuthFingerprint:     "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		CreatedByTTY:        true,
		HumanSecretVerified: true,
		CreatedAt:           ts,
		ExpiresAt:           ts.Add(15 * time.Minute),
		CommitBinding: &PassBinding{
			PolicyVersion:       "v2.0",
			HeadSHA:             "cccccccccccccccccccccccccccccccccccccccc",
			TreeSHA:             "dddddddddddddddddddddddddddddddddddddddd",
			FileHashesTracked:   true,
			DeletedFilesTracked: true,
			BoundAt:             ts,
		},
	}
	rawOvrV2Commit, err := json.Marshal(ovrV2Commit)
	if err != nil {
		t.Fatalf("marshal HumanOverride v2 commit: %v", err)
	}
	assertExactObjectKeys(t, "HumanOverride(v2 commit)", rawOvrV2Commit, []string{
		"schema_version", "override_id", "workspace_path", "git_dir", "action",
		"reason", "token_sha256", "auth_fingerprint", "created_by_tty",
		"human_secret_verified", "created_at", "expires_at", "commit_binding",
	})
	var decodedOvrV2Commit HumanOverride
	if err := json.Unmarshal(rawOvrV2Commit, &decodedOvrV2Commit); err != nil {
		t.Fatalf("unmarshal HumanOverride v2 commit: %v", err)
	}
	if !reflect.DeepEqual(decodedOvrV2Commit, ovrV2Commit) {
		t.Fatalf("HumanOverride v2 commit round-trip mismatch: got %+v want %+v", decodedOvrV2Commit, ovrV2Commit)
	}
}
