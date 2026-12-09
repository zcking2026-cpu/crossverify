package transport

import (
	"encoding/json"
	"math"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"crossverify/internal/types"
)

func boolPtr(v bool) *bool {
	return &v
}

func float64Ptr(v float64) *float64 {
	return &v
}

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

func TestContractJSONStartAuditRequestLegacyZeroNewKeysAndExplicitFalse(t *testing.T) {
	// Legacy request with all 6 new fields omitted must emit ZERO new JSON keys.
	legacy := StartAuditRequest{
		WorkspacePath: "/repo/legacy",
		Objective:     "legacy audit",
		AuditType:     types.AuditCodeDelivery,
	}
	rawLegacy, err := json.Marshal(legacy)
	if err != nil {
		t.Fatalf("marshal legacy StartAuditRequest: %v", err)
	}
	assertExactObjectKeys(t, "StartAuditRequest(legacy)", rawLegacy, []string{
		"workspace_path", "objective", "audit_type",
	})

	// Explicit &false MUST serialize false (never omitted).
	explicitFalse := StartAuditRequest{
		WorkspacePath:         "/repo/explicit",
		Objective:             "explicit false flags",
		AuditType:             types.AuditCodeDelivery,
		TaskType:              types.TaskRefactoring,
		WorkflowDepth:         types.WorkflowDepthDeep,
		IncludeDiscovery:      boolPtr(false),
		IncludeImpactAnalysis: boolPtr(false),
		AutonomyMode:          "supervised",
		UseKnowledgeGraph:     boolPtr(false),
	}
	rawExplicit, err := json.Marshal(explicitFalse)
	if err != nil {
		t.Fatalf("marshal explicitFalse StartAuditRequest: %v", err)
	}
	m := assertExactObjectKeys(t, "StartAuditRequest(explicit_false)", rawExplicit, []string{
		"workspace_path", "objective", "audit_type",
		"task_type", "workflow_depth", "include_discovery",
		"include_impact_analysis", "autonomy_mode", "use_knowledge_graph",
	})
	for _, key := range []string{"include_discovery", "include_impact_analysis", "use_knowledge_graph"} {
		val, ok := m[key].(bool)
		if !ok || val != false {
			t.Fatalf("StartAuditRequest.%s = %#v (ok=%v), want false", key, m[key], ok)
		}
	}

	var decoded StartAuditRequest
	if err := json.Unmarshal(rawExplicit, &decoded); err != nil {
		t.Fatalf("unmarshal explicitFalse StartAuditRequest: %v", err)
	}
	if !reflect.DeepEqual(decoded, explicitFalse) {
		t.Fatalf("StartAuditRequest(explicit_false) round-trip mismatch:\n got:  %+v\n want: %+v", decoded, explicitFalse)
	}
	if decoded.IncludeDiscovery == nil || *decoded.IncludeDiscovery != false {
		t.Fatalf("decoded IncludeDiscovery = %v, want non-nil &false", decoded.IncludeDiscovery)
	}
	if decoded.IncludeImpactAnalysis == nil || *decoded.IncludeImpactAnalysis != false {
		t.Fatalf("decoded IncludeImpactAnalysis = %v, want non-nil &false", decoded.IncludeImpactAnalysis)
	}
	if decoded.UseKnowledgeGraph == nil || *decoded.UseKnowledgeGraph != false {
		t.Fatalf("decoded UseKnowledgeGraph = %v, want non-nil &false", decoded.UseKnowledgeGraph)
	}

	// Verify AuditResponse with WorkflowPlan round-trips cleanly.
	respWithPlan := AuditResponse{
		AuditID:          "aud_wp",
		Status:           types.JobCompleted,
		AuditType:        types.AuditCodeDelivery,
		Round:            1,
		SubstantiveRound: 1,
		MaxRounds:        3,
		WorkflowPlan: &types.EffectiveWorkflowPlan{
			PlanVersion:              types.CurrentWorkflowPlanVersion,
			TaskType:                 types.TaskRefactoring,
			Depth:                    types.WorkflowDepthDeep,
			AuditType:                types.AuditCodeDelivery,
			UnderstandingDepth:       "deep",
			EnableDiscovery:          false,
			EnableImpactAnalysis:     false,
			RecommendedRoles:         []string{"architecture"},
			SuggestedMaxDebateRounds: 3,
			UseKnowledgeGraph:        false,
			EffectiveAutonomyMode:    "supervised",
			Rationale:                "refactoring plan",
		},
	}
	rawResp, err := json.Marshal(respWithPlan)
	if err != nil {
		t.Fatalf("marshal AuditResponse(workflow_plan): %v", err)
	}
	assertExactObjectKeys(t, "AuditResponse(workflow_plan)", rawResp, []string{
		"audit_id", "status", "audit_type", "round", "substantive_round",
		"max_rounds", "workflow_plan",
	})
	var decodedResp AuditResponse
	if err := json.Unmarshal(rawResp, &decodedResp); err != nil {
		t.Fatalf("unmarshal AuditResponse(workflow_plan): %v", err)
	}
	if !reflect.DeepEqual(decodedResp, respWithPlan) {
		t.Fatalf("AuditResponse(workflow_plan) round-trip mismatch:\n got:  %+v\n want: %+v", decodedResp, respWithPlan)
	}
}

func TestContractJSONProjectRequestAndResponseRoundTrip(t *testing.T) {
	ts := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

	// 1. Minimal ProjectRequest omits all 18 optional fields.
	minReq := ProjectRequest{
		Action:        ProjectActionSync,
		WorkspacePath: "/repo/demo",
	}
	rawMinReq, err := json.Marshal(minReq)
	if err != nil {
		t.Fatalf("marshal minimal ProjectRequest: %v", err)
	}
	assertExactObjectKeys(t, "ProjectRequest(minimal)", rawMinReq, []string{
		"action", "workspace_path",
	})

	// 2. Fully populated ProjectRequest (including explicit &false *bool fields).
	fullReq := ProjectRequest{
		Action:                ProjectActionDiscover,
		WorkspacePath:         "/repo/demo",
		VerifyContent:         boolPtr(false),
		ForceFull:             true,
		MaxFiles:              500,
		Paths:                 []string{"internal/intel"},
		QueryKind:             types.QueryBlastRadius,
		Target:                "internal/intel",
		TargetPaths:           []string{"internal/intel/graph.go"},
		FocusPaths:            []string{"internal/types"},
		ProposedChange:        "add knowledge graph sync",
		Perspectives:          []string{string(types.PerspectiveArchitecture), string(types.PerspectiveReliability)},
		IncludeEvolutionRisks: boolPtr(false),
		MaxOpportunities:      15,
		MaxDepth:              4,
		AutoSync:              boolPtr(false),
		UseModel:              true,
		Models:                []string{"codex-gpt"},
		CostBudgetUSD:         2.5,
		Detail:                "compact",
	}
	rawFullReq, err := json.Marshal(fullReq)
	if err != nil {
		t.Fatalf("marshal full ProjectRequest: %v", err)
	}
	reqMap := assertExactObjectKeys(t, "ProjectRequest(full)", rawFullReq, []string{
		"action", "workspace_path", "verify_content", "force_full", "max_files",
		"paths", "query_kind", "target", "target_paths", "focus_paths",
		"proposed_change", "perspectives", "include_evolution_risks",
		"max_opportunities", "max_depth", "auto_sync", "use_model",
		"models", "cost_budget_usd", "detail",
	})
	for _, key := range []string{"verify_content", "include_evolution_risks", "auto_sync"} {
		val, ok := reqMap[key].(bool)
		if !ok || val != false {
			t.Fatalf("ProjectRequest.%s = %#v (ok=%v), want false", key, reqMap[key], ok)
		}
	}
	var decodedReq ProjectRequest
	if err := json.Unmarshal(rawFullReq, &decodedReq); err != nil {
		t.Fatalf("unmarshal full ProjectRequest: %v", err)
	}
	wantFullReq := fullReq
	wantFullReq.FocusSpecified = true
	if !reflect.DeepEqual(decodedReq, wantFullReq) {
		t.Fatalf("ProjectRequest round-trip mismatch:\n got:  %+v\n want: %+v", decodedReq, wantFullReq)
	}

	// 3. Minimal ProjectResponse emits only "action".
	minResp := ProjectResponse{Action: ProjectActionInvalidate}
	rawMinResp, err := json.Marshal(minResp)
	if err != nil {
		t.Fatalf("marshal minimal ProjectResponse: %v", err)
	}
	assertExactObjectKeys(t, "ProjectResponse(minimal)", rawMinResp, []string{"action"})

	// 4. Fully populated ProjectResponse round-trip.
	fullResp := ProjectResponse{
		Action:        ProjectActionImpact,
		WorkspaceHash: "ws_hash_1234",
		GraphSummary: &types.KnowledgeGraphSummary{
			WorkspaceHash:            "ws_hash_1234",
			Generation:               3,
			DenyPolicyDigest:         "deny_sha",
			Complete:                 true,
			AuthoritativeEnumeration: true,
			FileCount:                42,
			NodeCount:                120,
			EdgeCount:                210,
			StaleNodeCount:           1,
			SyncedAt:                 ts,
		},
		QueryResult: &types.GraphQueryResult{
			Kind:            types.QueryBlastRadius,
			TargetPaths:     []string{"internal/transport/dto.go"},
			ClosureVerified: true,
			EpistemicTier:   types.EpistemicConfirmed,
		},
		Understanding: &types.ProjectUnderstanding{
			WorkspaceHash:  "ws_hash_1234",
			PurposeSummary: "Cross-model verifier",
			TestingProfile: types.TestingProfile{
				TotalTestFiles:     10,
				TotalTestFunctions: 80,
				EpistemicTier:      types.EpistemicConfirmed,
			},
			ClosureVerified: true,
			GeneratedAt:     ts,
		},
		Opportunities: []types.DiscoveryOpportunity{
			{
				ID:                 "OPP-1",
				Title:              "Cache parsed ASTs",
				Perspective:        types.PerspectivePerformance,
				EpistemicTier:      types.EpistemicStronglySupported,
				WhatIsMissing:      "Incremental AST cache",
				WhyItMatters:       "Reduces sync latency",
				UserValue:          4,
				EngineeringImpact:  4,
				ImplementationCost: 2,
				TechnicalRisk:      1,
				Confidence:         0.85,
				PriorityScore:      7.2,
			},
		},
		EvolutionRisks: []types.DiscoveryOpportunity{
			{
				ID:                 "RISK-1",
				Title:              "Schema migration drift",
				Perspective:        types.PerspectiveCompatibility,
				EvolutionCategory:  types.RiskDataMigration,
				EpistemicTier:      types.EpistemicInferred,
				WhatIsMissing:      "Versioned migration tests",
				WhyItMatters:       "Prevents disk breaks",
				UserValue:          5,
				EngineeringImpact:  5,
				ImplementationCost: 2,
				TechnicalRisk:      2,
				Confidence:         0.75,
				PriorityScore:      8.0,
			},
		},
		Impact: &types.SystemImpactReport{
			WorkspaceHash:  "ws_hash_1234",
			TargetPaths:    []string{"internal/transport/dto.go"},
			ProposedChange: "extend StartAuditRequest",
			RelatedModules: types.ImpactDimensionDetail{
				Dimension:     "related_modules",
				Severity:      "medium",
				EpistemicTier: types.EpistemicConfirmed,
				Summary:       "affects orchestrator and mcp",
			},
			PublicInterfaces:      types.ImpactDimensionDetail{Dimension: "public_interfaces", Severity: "low", EpistemicTier: types.EpistemicConfirmed, Summary: "additive"},
			ExistingBehavior:      types.ImpactDimensionDetail{Dimension: "existing_behavior", Severity: "low", EpistemicTier: types.EpistemicConfirmed, Summary: "unchanged"},
			DataStructures:        types.ImpactDimensionDetail{Dimension: "data_structures", Severity: "low", EpistemicTier: types.EpistemicConfirmed, Summary: "optional fields"},
			Dependencies:          types.ImpactDimensionDetail{Dimension: "dependencies", Severity: "low", EpistemicTier: types.EpistemicConfirmed, Summary: "stdlib + types only"},
			AffectedTests:         types.ImpactDimensionDetail{Dimension: "affected_tests", Severity: "low", EpistemicTier: types.EpistemicConfirmed, Summary: "contract json tests"},
			Performance:           types.ImpactDimensionDetail{Dimension: "performance", Severity: "low", EpistemicTier: types.EpistemicInferred, Summary: "negligible"},
			UserExperience:        types.ImpactDimensionDetail{Dimension: "user_experience", Severity: "low", EpistemicTier: types.EpistemicInferred, Summary: "backwards compatible"},
			BackwardCompatibility: types.ImpactDimensionDetail{Dimension: "backward_compatibility", Severity: "low", EpistemicTier: types.EpistemicConfirmed, Summary: "zero new keys when omitted"},
			ClosureVerified:       true,
			GeneratedAt:           ts,
		},
		InvalidatedScope:    "paths",
		CostLedgerPreserved: true,
		CostLedger: &types.CostLedgerSnapshot{
			BudgetUSD: 2.5,
			SpentUSD:  0.12,
		},
		EstimatedCostUSD: float64Ptr(0.12),
		Warnings:         []string{"partial graph"},
		NextAction:       "review impact report",
	}

	rawFullResp, err := json.Marshal(fullResp)
	if err != nil {
		t.Fatalf("marshal full ProjectResponse: %v", err)
	}
	assertExactObjectKeys(t, "ProjectResponse(full)", rawFullResp, []string{
		"action", "workspace_hash", "graph_summary", "query_result", "understanding",
		"opportunities", "evolution_risks", "impact", "invalidated_scope",
		"cost_ledger_preserved", "cost_ledger", "estimated_cost_usd",
		"warnings", "next_action",
	})

	var decodedResp ProjectResponse
	if err := json.Unmarshal(rawFullResp, &decodedResp); err != nil {
		t.Fatalf("unmarshal full ProjectResponse: %v", err)
	}
	if !reflect.DeepEqual(decodedResp, fullResp) {
		t.Fatalf("ProjectResponse round-trip mismatch:\n got:  %+v\n want: %+v", decodedResp, fullResp)
	}
}

func TestNormalizeAndValidateProjectRequest(t *testing.T) {
	t.Run("valid actions and defaults", func(t *testing.T) {
		cases := []struct {
			name  string
			req   ProjectRequest
			check func(t *testing.T, got ProjectRequest)
		}{
			{
				name: "sync applies defaults and trims whitespace",
				req: ProjectRequest{
					Action:        "  SYNC ",
					WorkspacePath: "  /repo/demo  ",
					Paths:         []string{" internal/a.go ", "", "  "},
					VerifyContent: boolPtr(false),
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.Action != ProjectActionSync {
						t.Fatalf("Action = %q, want %q", got.Action, ProjectActionSync)
					}
					if got.WorkspacePath != "/repo/demo" {
						t.Fatalf("WorkspacePath = %q, want /repo/demo", got.WorkspacePath)
					}
					if got.Detail != "full" {
						t.Fatalf("Detail = %q, want full", got.Detail)
					}
					if got.MaxFiles != DefaultProjectMaxFiles || got.MaxOpportunities != DefaultProjectMaxOpportunities || got.MaxDepth != DefaultProjectMaxDepth {
						t.Fatalf("unexpected defaults: max_files=%d max_opp=%d max_depth=%d", got.MaxFiles, got.MaxOpportunities, got.MaxDepth)
					}
					if !reflect.DeepEqual(got.Paths, []string{"internal/a.go"}) {
						t.Fatalf("Paths = %v, want [internal/a.go]", got.Paths)
					}
					if got.VerifyContent == nil || *got.VerifyContent != false {
						t.Fatalf("VerifyContent = %v, want &false", got.VerifyContent)
					}
				},
			},
			{
				name: "sync accepts exact upper bounds and compact detail",
				req: ProjectRequest{
					Action:           ProjectActionSync,
					WorkspacePath:    "/repo/demo",
					MaxFiles:         MaxProjectMaxFiles,
					MaxOpportunities: MaxProjectMaxOpportunities,
					MaxDepth:         MaxProjectMaxDepth,
					Detail:           " COMPACT ",
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.Detail != "compact" || got.MaxFiles != 20000 || got.MaxOpportunities != 100 || got.MaxDepth != 10 {
						t.Fatalf("unexpected normalized values: %+v", got)
					}
				},
			},
			{
				name: "invalidate static succeeds",
				req: ProjectRequest{
					Action:        ProjectActionInvalidate,
					WorkspacePath: "/repo/demo",
					Paths:         []string{"internal/transport/dto.go"},
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.Action != ProjectActionInvalidate || len(got.Paths) != 1 {
						t.Fatalf("unexpected invalidate result: %+v", got)
					}
				},
			},
			{
				name: "query modules_for_feature with target",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.GraphQueryKind(" MODULES_FOR_FEATURE "),
					Target:        "  auth  ",
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryModulesForFeature || got.Target != "auth" {
						t.Fatalf("unexpected query result: %+v", got)
					}
				},
			},
			{
				name: "query features_depending_on_module with target",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryFeaturesDependingOnModule,
					Target:        "internal/transport",
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryFeaturesDependingOnModule || got.Target != "internal/transport" {
						t.Fatalf("unexpected query result: %+v", got)
					}
				},
			},
			{
				name: "query blast_radius with target_paths",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryBlastRadius,
					TargetPaths:   []string{"internal/types/intel.go"},
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryBlastRadius || !reflect.DeepEqual(got.TargetPaths, []string{"internal/types/intel.go"}) {
						t.Fatalf("unexpected blast_radius result: %+v", got)
					}
				},
			},
			{
				name: "query blast_radius with target only",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryBlastRadius,
					Target:        "internal/types",
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.Target != "internal/types" {
						t.Fatalf("unexpected blast_radius target: %+v", got)
					}
				},
			},
			{
				name: "query scope kinds allow empty target and target_paths",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryDecisionsForScope,
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryDecisionsForScope {
						t.Fatalf("unexpected query kind: %+v", got)
					}
				},
			},
			{
				name: "query prior_findings_for_scope",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryPriorFindingsForScope,
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryPriorFindingsForScope {
						t.Fatalf("unexpected query kind: %+v", got)
					}
				},
			},
			{
				name: "query tests_covering_scope",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryTestsCoveringScope,
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryTestsCoveringScope {
						t.Fatalf("unexpected query kind: %+v", got)
					}
				},
			},
			{
				name: "query open_tasks_for_scope",
				req: ProjectRequest{
					Action:        ProjectActionQuery,
					WorkspacePath: "/repo/demo",
					QueryKind:     types.QueryOpenTasksForScope,
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.QueryKind != types.QueryOpenTasksForScope {
						t.Fatalf("unexpected query kind: %+v", got)
					}
				},
			},
			{
				name: "understand allows use_model=true and budget",
				req: ProjectRequest{
					Action:        ProjectActionUnderstand,
					WorkspacePath: "/repo/demo",
					UseModel:      true,
					Models:        []string{" codex-gpt "},
					CostBudgetUSD: 1.25,
				},
				check: func(t *testing.T, got ProjectRequest) {
					if !got.UseModel || got.CostBudgetUSD != 1.25 || !reflect.DeepEqual(got.Models, []string{"codex-gpt"}) {
						t.Fatalf("unexpected understand result: %+v", got)
					}
				},
			},
			{
				name: "discover normalizes valid perspectives and deduplicates",
				req: ProjectRequest{
					Action:        ProjectActionDiscover,
					WorkspacePath: "/repo/demo",
					Perspectives:  []string{" Architecture ", "reliability", "ARCHITECTURE"},
					UseModel:      true,
				},
				check: func(t *testing.T, got ProjectRequest) {
					want := []string{"architecture", "reliability"}
					if !reflect.DeepEqual(got.Perspectives, want) {
						t.Fatalf("Perspectives = %v, want %v", got.Perspectives, want)
					}
				},
			},
			{
				name: "discover with empty perspectives succeeds",
				req: ProjectRequest{
					Action:        ProjectActionDiscover,
					WorkspacePath: "/repo/demo",
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.Perspectives != nil {
						t.Fatalf("Perspectives = %v, want nil", got.Perspectives)
					}
				},
			},
			{
				name: "impact with target_paths only",
				req: ProjectRequest{
					Action:        ProjectActionImpact,
					WorkspacePath: "/repo/demo",
					TargetPaths:   []string{"internal/transport/dto.go"},
					UseModel:      true,
				},
				check: func(t *testing.T, got ProjectRequest) {
					if !reflect.DeepEqual(got.TargetPaths, []string{"internal/transport/dto.go"}) {
						t.Fatalf("TargetPaths = %v", got.TargetPaths)
					}
				},
			},
			{
				name: "impact with proposed_change only",
				req: ProjectRequest{
					Action:         ProjectActionImpact,
					WorkspacePath:  "/repo/demo",
					ProposedChange: "  split persistence layer  ",
				},
				check: func(t *testing.T, got ProjectRequest) {
					if got.ProposedChange != "split persistence layer" {
						t.Fatalf("ProposedChange = %q", got.ProposedChange)
					}
				},
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				got, err := NormalizeAndValidateProjectRequest(tc.req)
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				tc.check(t, got)
			})
		}
	})

	t.Run("static actions reject use_model=true with exact error", func(t *testing.T) {
		for _, act := range []string{ProjectActionSync, ProjectActionInvalidate, ProjectActionQuery} {
			req := ProjectRequest{
				Action:        act,
				WorkspacePath: "/repo/demo",
				UseModel:      true,
				QueryKind:     types.QueryDecisionsForScope,
			}
			_, err := NormalizeAndValidateProjectRequest(req)
			want := `action "` + act + `" is strictly static and does not support use_model=true`
			if err == nil || err.Error() != want {
				t.Fatalf("action=%s: got err=%v, want %q", act, err, want)
			}
		}
	})

	t.Run("validation errors", func(t *testing.T) {
		cases := []struct {
			name        string
			req         ProjectRequest
			errContains string
		}{
			{
				name:        "missing action",
				req:         ProjectRequest{WorkspacePath: "/repo/demo"},
				errContains: "unsupported project action",
			},
			{
				name:        "invalid action",
				req:         ProjectRequest{Action: "rebuild", WorkspacePath: "/repo/demo"},
				errContains: "unsupported project action",
			},
			{
				name:        "missing workspace_path",
				req:         ProjectRequest{Action: ProjectActionSync, WorkspacePath: "   "},
				errContains: "workspace_path",
			},
			{
				name:        "invalid detail",
				req:         ProjectRequest{Action: ProjectActionSync, WorkspacePath: "/repo/demo", Detail: "verbose"},
				errContains: "invalid detail",
			},
			{
				name:        "negative cost_budget_usd",
				req:         ProjectRequest{Action: ProjectActionUnderstand, WorkspacePath: "/repo/demo", CostBudgetUSD: -0.01},
				errContains: "cost_budget_usd",
			},
			{
				name:        "NaN cost_budget_usd",
				req:         ProjectRequest{Action: ProjectActionUnderstand, WorkspacePath: "/repo/demo", CostBudgetUSD: math.NaN()},
				errContains: "cost_budget_usd",
			},
			{
				name:        "+Inf cost_budget_usd",
				req:         ProjectRequest{Action: ProjectActionUnderstand, WorkspacePath: "/repo/demo", CostBudgetUSD: math.Inf(1)},
				errContains: "cost_budget_usd",
			},
			{
				name:        "-Inf cost_budget_usd",
				req:         ProjectRequest{Action: ProjectActionUnderstand, WorkspacePath: "/repo/demo", CostBudgetUSD: math.Inf(-1)},
				errContains: "cost_budget_usd",
			},
			{
				name:        "negative max_files",
				req:         ProjectRequest{Action: ProjectActionSync, WorkspacePath: "/repo/demo", MaxFiles: -1},
				errContains: "max_files",
			},
			{
				name:        "max_files above upper bound",
				req:         ProjectRequest{Action: ProjectActionSync, WorkspacePath: "/repo/demo", MaxFiles: 20001},
				errContains: "max_files",
			},
			{
				name:        "negative max_opportunities",
				req:         ProjectRequest{Action: ProjectActionDiscover, WorkspacePath: "/repo/demo", MaxOpportunities: -1},
				errContains: "max_opportunities",
			},
			{
				name:        "max_opportunities above upper bound",
				req:         ProjectRequest{Action: ProjectActionDiscover, WorkspacePath: "/repo/demo", MaxOpportunities: 101},
				errContains: "max_opportunities",
			},
			{
				name:        "negative max_depth",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo", QueryKind: types.QueryDecisionsForScope, MaxDepth: -1},
				errContains: "max_depth",
			},
			{
				name:        "max_depth above upper bound",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo", QueryKind: types.QueryDecisionsForScope, MaxDepth: 11},
				errContains: "max_depth",
			},
			{
				name:        "query missing query_kind",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo"},
				errContains: "query_kind",
			},
			{
				name:        "query invalid query_kind",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo", QueryKind: "bogus_query"},
				errContains: "query_kind",
			},
			{
				name:        "query modules_for_feature missing target",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo", QueryKind: types.QueryModulesForFeature, Target: "   "},
				errContains: "target",
			},
			{
				name:        "query features_depending_on_module missing target",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo", QueryKind: types.QueryFeaturesDependingOnModule},
				errContains: "target",
			},
			{
				name:        "query blast_radius missing target_paths and target",
				req:         ProjectRequest{Action: ProjectActionQuery, WorkspacePath: "/repo/demo", QueryKind: types.QueryBlastRadius, TargetPaths: []string{"  "}, Target: "  "},
				errContains: "target_paths",
			},
			{
				name:        "discover invalid perspective",
				req:         ProjectRequest{Action: ProjectActionDiscover, WorkspacePath: "/repo/demo", Perspectives: []string{"architecture", "nonexistent"}},
				errContains: "perspective",
			},
			{
				name:        "discover blank perspective entry rejected",
				req:         ProjectRequest{Action: ProjectActionDiscover, WorkspacePath: "/repo/demo", Perspectives: []string{"  "}},
				errContains: "perspective",
			},
			{
				name:        "impact missing target_paths and proposed_change",
				req:         ProjectRequest{Action: ProjectActionImpact, WorkspacePath: "/repo/demo", TargetPaths: []string{" "}, ProposedChange: "  "},
				errContains: "target_paths",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := NormalizeAndValidateProjectRequest(tc.req)
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errContains)
				}
				if !strings.Contains(err.Error(), tc.errContains) {
					t.Fatalf("error = %q, want substring %q", err.Error(), tc.errContains)
				}
			})
		}
	})

	t.Run("isolates caller slice and pointer mutations", func(t *testing.T) {
		flag := true
		orig := ProjectRequest{
			Action:                ProjectActionDiscover,
			WorkspacePath:         "/repo/demo",
			Paths:                 []string{"a.go"},
			TargetPaths:           []string{"b.go"},
			FocusPaths:            []string{"c.go"},
			Perspectives:          []string{"architecture"},
			Models:                []string{"codex-gpt"},
			VerifyContent:         &flag,
			IncludeEvolutionRisks: &flag,
			AutoSync:              &flag,
		}
		got, err := NormalizeAndValidateProjectRequest(orig)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		orig.Paths[0] = "MUTATED"
		orig.TargetPaths[0] = "MUTATED"
		orig.FocusPaths[0] = "MUTATED"
		orig.Perspectives[0] = "MUTATED"
		orig.Models[0] = "MUTATED"
		flag = false
		if got.Paths[0] != "a.go" ||
			got.TargetPaths[0] != "b.go" ||
			got.FocusPaths[0] != "c.go" ||
			got.Perspectives[0] != "architecture" ||
			got.Models[0] != "codex-gpt" ||
			!*got.VerifyContent ||
			!*got.IncludeEvolutionRisks ||
			!*got.AutoSync {
			t.Fatalf("caller mutation leaked into normalized ProjectRequest: %+v", got)
		}
	})
}

func TestContractJSONTasksRequestAndResponsePhase4(t *testing.T) {
	ts := time.Date(2026, 12, 5, 19, 30, 0, 0, time.UTC)
	completedAt := ts.Add(2 * time.Minute)

	// 1. Legacy TasksRequest with zero Phase 4 fields omits all Phase 4 JSON keys.
	legacyReq := TasksRequest{
		Action:           "update",
		AuditID:          "aud_tasks_legacy",
		TaskID:           "tsk_1",
		ExpectedRevision: 2,
		Status:           types.TaskImplemented,
		AffectedFiles:    []string{"internal/transport/collab_dto.go"},
		VerificationMode: types.TaskVerifyServerCommandAndReview,
		VerifyCommandIDs: []string{"go-test"},
		Detail:           "compact",
		IdempotencyKey:   "idem_legacy_1",
	}
	rawLegacyReq, err := json.Marshal(legacyReq)
	if err != nil {
		t.Fatalf("marshal legacy TasksRequest: %v", err)
	}
	assertExactObjectKeys(t, "TasksRequest(legacy)", rawLegacyReq, []string{
		"action", "audit_id", "task_id", "expected_revision", "status",
		"affected_files", "verification_mode", "verify_command_ids",
		"detail", "idempotency_key",
	})

	// 2. Legacy TasksResponse with zero Phase 4 fields omits all Phase 4 JSON keys.
	legacyResp := TasksResponse{
		AuditID:            "aud_tasks_legacy",
		CollaborationState: types.CollabImprovementPending,
		Task: &types.ImprovementTask{
			ID:               "tsk_1",
			AuditID:          "aud_tasks_legacy",
			Revision:         2,
			Title:            "Fix race condition",
			VerificationMode: types.TaskVerifyServerCommandAndReview,
			Status:           types.TaskImplemented,
			CreatedAt:        ts,
			UpdatedAt:        ts,
		},
		Replayed:   true,
		NextAction: "run verify_tasks action=verify",
		Warnings:   []string{"warn-legacy"},
	}
	rawLegacyResp, err := json.Marshal(legacyResp)
	if err != nil {
		t.Fatalf("marshal legacy TasksResponse: %v", err)
	}
	assertExactObjectKeys(t, "TasksResponse(legacy)", rawLegacyResp, []string{
		"audit_id", "collaboration_state", "task", "replayed", "next_action", "warnings",
	})

	// 3. Phase 4 populated TasksRequest round-trip.
	phase4Req := TasksRequest{
		Action:           "execute",
		AuditID:          "aud_tasks_p4",
		TaskID:           "tsk_4",
		ExpectedRevision: 3,
		Edits: []types.FileEditOp{
			{
				Path:               "internal/foo/bar.go",
				Action:             "modify",
				Content:            "package foo\n",
				ExpectedBaseSHA256: "abc123base",
			},
			{
				Path:   "internal/foo/obsolete.go",
				Action: "delete",
			},
		},
		AttemptID:              "att_p4_01",
		Reconcile:              true,
		MaxDiagnosisIterations: 4,
		AutonomyMode:           "supervised",
	}
	rawP4Req, err := json.Marshal(phase4Req)
	if err != nil {
		t.Fatalf("marshal Phase 4 TasksRequest: %v", err)
	}
	assertExactObjectKeys(t, "TasksRequest(phase4)", rawP4Req, []string{
		"action", "audit_id", "task_id", "expected_revision",
		"edits", "attempt_id", "reconcile", "max_diagnosis_iterations", "autonomy_mode",
	})
	var decodedReq TasksRequest
	if err := json.Unmarshal(rawP4Req, &decodedReq); err != nil {
		t.Fatalf("unmarshal Phase 4 TasksRequest: %v", err)
	}
	if !reflect.DeepEqual(decodedReq, phase4Req) {
		t.Fatalf("TasksRequest(phase4) round-trip mismatch:\n got:  %+v\n want: %+v", decodedReq, phase4Req)
	}

	// 4. Phase 4 populated TasksResponse round-trip.
	recoveryEntries := []types.PromotionRecoveryEntry{
		{
			Path:            "internal/foo/bar.go",
			Classification:  "APPLIED",
			PreWriteSHA:     "pre_sha_1",
			ExpectedPostSHA: "post_sha_1",
			LiveSHA:         "post_sha_1",
		},
		{
			Path:            "internal/foo/obsolete.go",
			Classification:  "CONFLICTED",
			PreWriteSHA:     "pre_sha_2",
			ExpectedPostSHA: "",
			LiveSHA:         "live_sha_2",
		},
	}
	phase4Resp := TasksResponse{
		AuditID:            "aud_tasks_p4",
		CollaborationState: types.CollabImplementationRunning,
		ExecutionPlan: &types.TaskExecutionPlan{
			AttemptID:            "att_p4_01",
			TaskID:               "tsk_4",
			TaskRevision:         3,
			Summary:              "Apply staged edits and run unit tests",
			TargetPaths:          []string{"internal/foo/bar.go", "internal/foo/obsolete.go"},
			Edits:                phase4Req.Edits,
			VerifyCommandIDs:     []string{"go-test"},
			ConsequentialReasons: []string{"deletes tracked file"},
			RequiresConfirmation: true,
			CreatedAt:            ts,
		},
		ActiveExecution: &types.TaskExecutionAttempt{
			AttemptID:              "att_p4_01",
			TaskID:                 "tsk_4",
			TaskRevision:           3,
			AutonomyMode:           "supervised",
			Status:                 types.TaskExecAwaitingConfirmation,
			StagingDir:             "/tmp/staging/att_p4_01",
			BaseManifestSHA256:     "base_manifest_sha",
			StagedPatchSHA256:      "staged_patch_sha",
			TargetFiles:            []string{"internal/foo/bar.go", "internal/foo/obsolete.go"},
			Edits:                  phase4Req.Edits,
			VerifyCommandIDs:       []string{"go-test"},
			CommandResults:         []types.ExecutedCommandResult{{CommandID: "go-test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "ok"}},
			DiagnosisIterations:    1,
			MaxDiagnosisIterations: 4,
			ConsequentialReasons:   []string{"deletes tracked file"},
			ConfirmationRequired:   true,
			ConfirmationID:         "conf_1",
			ApprovalID:             "appr_1",
			PromotionIntent: &types.PromotionIntent{
				AttemptID:               "att_p4_01",
				WorkspaceHash:           "ws_hash_p4",
				AuditID:                 "aud_tasks_p4",
				TaskID:                  "tsk_4",
				TaskRevision:            3,
				OwnerPID:                4242,
				Status:                  types.PromotionIntentInterrupted,
				TargetFiles:             []string{"internal/foo/bar.go"},
				PreWriteHashes:          map[string]string{"internal/foo/bar.go": "pre_sha_1"},
				ExpectedPostWriteHashes: map[string]string{"internal/foo/bar.go": "post_sha_1"},
				BackupBundlePath:        "/tmp/backup/att_p4_01.tar",
				BackupBundleSHA256:      "backup_sha_1",
				StartedAt:               ts,
				UpdatedAt:               completedAt,
			},
			RecoveryEntries: recoveryEntries,
			Warnings:        []string{"requires operator confirmation"},
			LastError:       "",
			StartedAt:       ts,
			UpdatedAt:       completedAt,
			CompletedAt:     &completedAt,
		},
		ConfirmationRequired: true,
		RecoveryEntries:      recoveryEntries,
		NextAction:           "confirm consequential promotion",
	}
	rawP4Resp, err := json.Marshal(phase4Resp)
	if err != nil {
		t.Fatalf("marshal Phase 4 TasksResponse: %v", err)
	}
	assertExactObjectKeys(t, "TasksResponse(phase4)", rawP4Resp, []string{
		"audit_id", "collaboration_state", "next_action",
		"execution_plan", "active_execution", "confirmation_required", "recovery_entries",
	})
	var decodedResp TasksResponse
	if err := json.Unmarshal(rawP4Resp, &decodedResp); err != nil {
		t.Fatalf("unmarshal Phase 4 TasksResponse: %v", err)
	}
	if !reflect.DeepEqual(decodedResp, phase4Resp) {
		t.Fatalf("TasksResponse(phase4) round-trip mismatch:\n got:  %+v\n want: %+v", decodedResp, phase4Resp)
	}
}

func TestContractJSONPhase8CollabAndProjectDTOs(t *testing.T) {
	ts := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)

	// 1. DecideRequest with AcceptedRecommendationReasons round-trips and omits when empty.
	minDecide := DecideRequest{Action: "record", AuditID: "aud_1"}
	rawMinDecide, err := json.Marshal(minDecide)
	if err != nil {
		t.Fatalf("marshal minimal DecideRequest: %v", err)
	}
	assertExactObjectKeys(t, "DecideRequest(minimal)", rawMinDecide, []string{"action", "audit_id"})

	fullDecide := DecideRequest{
		Action:                        "record",
		AuditID:                       "aud_1",
		AcceptedRecommendations:       []string{"rec-1"},
		AcceptedRecommendationReasons: map[string]string{"rec-1": "removes data race"},
	}
	rawFullDecide, err := json.Marshal(fullDecide)
	if err != nil {
		t.Fatalf("marshal Phase 8 DecideRequest: %v", err)
	}
	assertExactObjectKeys(t, "DecideRequest(phase8)", rawFullDecide, []string{
		"action", "audit_id", "accepted_recommendations", "accepted_recommendation_reasons",
	})
	var decDecide DecideRequest
	if err := json.Unmarshal(rawFullDecide, &decDecide); err != nil {
		t.Fatalf("unmarshal Phase 8 DecideRequest: %v", err)
	}
	if !reflect.DeepEqual(decDecide, fullDecide) {
		t.Fatalf("DecideRequest(phase8) round-trip mismatch:\n got:  %+v\n want: %+v", decDecide, fullDecide)
	}

	// 2. TasksResponse Phase 8 fields round-trip cleanly.
	p8TasksResp := TasksResponse{
		AuditID:            "aud_tasks_p8",
		CollaborationState: types.CollabImprovementPending,
		WorkflowCoordination: &types.TaskWorkflowCoordination{
			ReadyTaskIDs:     []string{"tsk_1"},
			BlockedTasks:     map[string][]string{"tsk_2": {"tsk_1"}},
			TopologicalOrder: []string{"tsk_1", "tsk_2"},
			PerTaskGuidance: map[string]types.TaskActionGuidance{
				"tsk_1": {
					TaskID:   "tsk_1",
					Status:   types.TaskOpen,
					Ready:    true,
					NextStep: "implement tsk_1",
					Milestones: &types.TaskVerificationMilestones{
						CodeModified:   true,
						CodeModifiedAt: &ts,
						TestsStatus:    "passed",
						TestsPassed:    true,
					},
				},
			},
		},
		CommandResults: []types.ExecutedCommandResult{
			{CommandID: "go-test", Command: []string{"go", "test", "./..."}, Status: "executed", ExitCode: 0, Output: "ok"},
		},
		DiagnosisSummary: "all checks green",
	}
	rawP8Tasks, err := json.Marshal(p8TasksResp)
	if err != nil {
		t.Fatalf("marshal Phase 8 TasksResponse: %v", err)
	}
	assertExactObjectKeys(t, "TasksResponse(phase8)", rawP8Tasks, []string{
		"audit_id", "collaboration_state", "workflow_coordination", "command_results", "diagnosis_summary",
	})
	var decTasks TasksResponse
	if err := json.Unmarshal(rawP8Tasks, &decTasks); err != nil {
		t.Fatalf("unmarshal Phase 8 TasksResponse: %v", err)
	}
	if !reflect.DeepEqual(decTasks, p8TasksResp) {
		t.Fatalf("TasksResponse(phase8) round-trip mismatch:\n got:  %+v\n want: %+v", decTasks, p8TasksResp)
	}

	// 3. ProjectRequest DeepMode round-trips and omits when false.
	deepReq := ProjectRequest{
		Action:        ProjectActionImprove,
		WorkspacePath: "/repo/demo",
		DeepMode:      true,
	}
	rawDeep, err := json.Marshal(deepReq)
	if err != nil {
		t.Fatalf("marshal ProjectRequest(deep_mode): %v", err)
	}
	assertExactObjectKeys(t, "ProjectRequest(deep_mode)", rawDeep, []string{
		"action", "workspace_path", "deep_mode",
	})
	var decDeep ProjectRequest
	if err := json.Unmarshal(rawDeep, &decDeep); err != nil {
		t.Fatalf("unmarshal ProjectRequest(deep_mode): %v", err)
	}
	wantDeep := deepReq
	wantDeep.DeepModeSet = true
	if !reflect.DeepEqual(decDeep, wantDeep) {
		t.Fatalf("ProjectRequest(deep_mode) round-trip mismatch:\n got:  %+v\n want: %+v", decDeep, wantDeep)
	}
}

func TestContractJSONPhase9ProjectResponseAndTasksRequest(t *testing.T) {
	// 1. ProjectResponse with Phase 9 top-level 7-state reasoning status fields round-trips with exact keys.
	resp := ProjectResponse{
		Action:                     ProjectActionSync,
		WorkspaceHash:              "ws_p9",
		ReasoningStatus:            types.ReasoningStatusStaticOnly,
		ReasoningStatusLabel:       types.ReasoningStatusStaticOnly.Label(),
		ReasoningStatusExplanation: "sync is strictly static ($0) and runs no model calls.",
		DeeperReasoningHint:        "Run understand, discover, or improve with use_model=true for model reasoning.",
	}
	rawResp, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal Phase 9 ProjectResponse: %v", err)
	}
	assertExactObjectKeys(t, "ProjectResponse(phase9)", rawResp, []string{
		"action", "workspace_hash", "reasoning_status", "reasoning_status_label",
		"reasoning_status_explanation", "deeper_reasoning_hint",
	})
	var decResp ProjectResponse
	if err := json.Unmarshal(rawResp, &decResp); err != nil {
		t.Fatalf("unmarshal Phase 9 ProjectResponse: %v", err)
	}
	if !reflect.DeepEqual(decResp, resp) {
		t.Fatalf("ProjectResponse(phase9) round-trip mismatch:\n got:  %+v\n want: %+v", decResp, resp)
	}

	// 2. TasksRequest with Phase 9 opportunity provenance fields round-trips with exact keys.
	req := TasksRequest{
		Action:                     "create",
		AuditID:                    "aud_p9",
		Title:                      "Add CSV export",
		SourceOpportunityID:        "opp_prod_1",
		RecommendationBucket:       types.BucketProductOpportunity,
		OptionalProductOpportunity: true,
	}
	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal Phase 9 TasksRequest: %v", err)
	}
	assertExactObjectKeys(t, "TasksRequest(phase9)", rawReq, []string{
		"action", "audit_id", "title", "source_opportunity_id",
		"recommendation_bucket", "optional_product_opportunity",
	})
	var decReq TasksRequest
	if err := json.Unmarshal(rawReq, &decReq); err != nil {
		t.Fatalf("unmarshal Phase 9 TasksRequest: %v", err)
	}
	if !reflect.DeepEqual(decReq, req) {
		t.Fatalf("TasksRequest(phase9) round-trip mismatch:\n got:  %+v\n want: %+v", decReq, req)
	}

	// 3. TasksRequest.Normalize() trims strings, normalizes bucket aliases, preserves unknown bucket trimmed, and handles nil safely.
	var nilReq *TasksRequest
	nilReq.Normalize()

	normReq := TasksRequest{
		Action:               "  CREATE ",
		AuditID:              " aud_p9 ",
		Title:                "  Add export  ",
		SourceOpportunityID:  "  opp_123  ",
		RecommendationBucket: "  PRODUCT-OPPORTUNITY ",
		Detail:               " COMPACT ",
		AutonomyMode:         " COLLABORATIVE ",
	}
	normReq.Normalize()
	if normReq.Action != "create" ||
		normReq.AuditID != "aud_p9" ||
		normReq.Title != "Add export" ||
		normReq.SourceOpportunityID != "opp_123" ||
		normReq.RecommendationBucket != types.BucketProductOpportunity ||
		normReq.Detail != "compact" ||
		normReq.AutonomyMode != "collaborative" {
		t.Fatalf("TasksRequest.Normalize() unexpected result: %+v", normReq)
	}

	aliasReq := TasksRequest{RecommendationBucket: "  optional_improvement "}
	aliasReq.Normalize()
	if aliasReq.RecommendationBucket != types.BucketValuableImprovement {
		t.Fatalf("alias bucket normalized to %q, want %q", aliasReq.RecommendationBucket, types.BucketValuableImprovement)
	}

	blankBucketReq := TasksRequest{RecommendationBucket: "   "}
	blankBucketReq.Normalize()
	if blankBucketReq.RecommendationBucket != "" {
		t.Fatalf("blank bucket normalized to %q, want empty", blankBucketReq.RecommendationBucket)
	}

	unknownBucketReq := TasksRequest{RecommendationBucket: "  bogus_bucket  "}
	unknownBucketReq.Normalize()
	if unknownBucketReq.RecommendationBucket != "bogus_bucket" {
		t.Fatalf("unknown bucket should stay trimmed for fail-closed validation, got %q", unknownBucketReq.RecommendationBucket)
	}
}

func TestContractJSONPhase10TasksRequestAndProjectResponse(t *testing.T) {
	ts := time.Date(2026, 12, 9, 8, 0, 0, 0, time.UTC)
	exp := ts.Add(4 * time.Hour)

	// 1. TasksRequest with ObjectiveGrantID round-trips with exact keys and normalizes whitespace.
	req := TasksRequest{
		Action:           "create",
		AuditID:          "aud_obj_1234567890ab",
		Title:            "Apply scoped config refactor",
		ObjectiveGrantID: "objg_1234567890ab",
	}
	rawReq, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("marshal Phase 10 TasksRequest: %v", err)
	}
	assertExactObjectKeys(t, "TasksRequest(phase10)", rawReq, []string{
		"action", "audit_id", "title", "objective_grant_id",
	})
	var decReq TasksRequest
	if err := json.Unmarshal(rawReq, &decReq); err != nil {
		t.Fatalf("unmarshal Phase 10 TasksRequest: %v", err)
	}
	if !reflect.DeepEqual(decReq, req) {
		t.Fatalf("TasksRequest(phase10) round-trip mismatch:\n got:  %+v\n want: %+v", decReq, req)
	}

	untrimmed := TasksRequest{
		Action:           "  EXECUTE ",
		AuditID:          " aud_obj_1234567890ab ",
		ObjectiveGrantID: "  objg_1234567890ab  ",
	}
	untrimmed.Normalize()
	if untrimmed.ObjectiveGrantID != "objg_1234567890ab" {
		t.Fatalf("TasksRequest.Normalize() ObjectiveGrantID = %q, want %q", untrimmed.ObjectiveGrantID, "objg_1234567890ab")
	}

	// 2. ProjectResponse with LocalReview and 11-field WorkspaceWorkflowStatus round-trips with exact keys.
	lr := &types.WorkflowLocalReviewView{
		Freshness:           "FRESH",
		DigestVerified:      true,
		Status:              "completed",
		ReasoningStatus:     types.ReasoningStatusMultiModel,
		ReasoningWhy:        "2 external models ran",
		ModelsUsed:          []string{"codex-gpt", "claude-opus"},
		ProviderFamilies:    []string{"openai", "anthropic"},
		CostUSD:             0.03,
		DurationMs:          1200,
		PendingGeneration:   1,
		CompletedGeneration: 1,
	}
	wsStatus := &types.WorkspaceWorkflowStatus{
		WorkspacePath: "/repo/p10",
		WorkspaceHash: "ws_hash_p10",
		GeneratedAt:   ts,
		CurrentObjective: types.WorkflowObjectiveView{
			Status:         "active",
			GrantID:        "objg_1234567890ab",
			DefaultAuditID: "aud_obj_1234567890ab",
			Summary:        "Zero-friction workflow",
			ScopePaths:     []string{"internal/**"},
			IssuedBy:       "operator_tty",
			ExpiresAt:      &exp,
		},
		LocalChanges: types.WorkflowLocalChangesView{
			CanonicalSnapshotID: "revsnap_v1:abc",
			Branch:              "feat/p10",
			HeadSHA:             "deadbeef",
			Clean:               false,
			StagedFiles:         []string{"a.go"},
		},
		ParticipatingModels: types.WorkflowModelsView{
			HostFamily:               "google",
			ConfiguredExternalModels: []string{"codex-gpt"},
			ExternalFamilies:         []string{"openai"},
		},
		LocalReview: *lr,
		ConfirmedIssues: []types.WorkflowIssueItem{
			{Source: "local_review", ID: "AR-1", Severity: "HIGH", Title: "Check nil", FilePath: "a.go", Line: 10, Grounded: true},
		},
		SuggestedImprovements: []types.WorkflowImprovementItem{},
		Disagreements:         []types.WorkflowDisagreementItem{},
		TestsExecuted: []types.WorkflowTestRecord{
			{Source: "task_verify", Command: "go test ./...", ExitCode: 0, Passed: true, Freshness: "FRESH", RecordedAt: &ts},
		},
		RepairsCompleted: types.WorkflowRepairsView{
			Total:    1,
			Verified: 1,
		},
		VerificationStatus: types.WorkflowVerificationBadges{
			LocalAdvisoryReview:         "FRESH_ISSUES_FOUND",
			WriteAuthorization:          "WORKSPACE_SCOPED_GRANT",
			WriteScopePaths:             []string{"internal/**"},
			PendingConfirmations:        0,
			IndependentTaskVerification: "VERIFIED",
			ProtectedGitDeliveryAuth:    "NOT_REQUIRED_FEATURE_BRANCH",
		},
		GitPublication: types.WorkflowGitPublicationView{
			CurrentBranch:             "feat/p10",
			IsProtectedBranch:         false,
			AutoCommitFeatureBranches: false,
			AutoPushFeatureBranches:   false,
			Status:                    "not_published",
			NextAction:                "run crossverify publish",
		},
	}

	resp := ProjectResponse{
		Action:         ProjectActionWorkflowStatus,
		WorkspaceHash:  "ws_hash_p10",
		LocalReview:    lr,
		WorkflowStatus: wsStatus,
	}
	rawResp, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("marshal Phase 10 ProjectResponse: %v", err)
	}
	respMap := assertExactObjectKeys(t, "ProjectResponse(phase10)", rawResp, []string{
		"action", "workspace_hash", "local_review", "workflow_status",
	})
	wsRaw, _ := json.Marshal(respMap["workflow_status"])
	wsMap := assertExactObjectKeys(t, "WorkspaceWorkflowStatus(11-fields)", wsRaw, []string{
		"workspace_path", "workspace_hash", "generated_at",
		"current_objective", "local_changes", "participating_models",
		"local_review", "confirmed_issues", "suggested_improvements",
		"disagreements", "tests_executed", "repairs_completed",
		"verification_status", "git_publication",
	})
	badgeRaw, _ := json.Marshal(wsMap["verification_status"])
	assertExactObjectKeys(t, "WorkflowVerificationBadges", badgeRaw, []string{
		"local_advisory_review", "write_authorization", "write_scope_paths",
		"pending_confirmations", "independent_task_verification", "protected_git_delivery_auth",
	})

	var decResp ProjectResponse
	if err := json.Unmarshal(rawResp, &decResp); err != nil {
		t.Fatalf("unmarshal Phase 10 ProjectResponse: %v", err)
	}
	if !reflect.DeepEqual(decResp, resp) {
		t.Fatalf("ProjectResponse(phase10) round-trip mismatch:\n got:  %+v\n want: %+v", decResp, resp)
	}
}
