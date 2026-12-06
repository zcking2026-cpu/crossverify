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

func TestSynthesizeAdvisoryLegacyFieldsUnchanged(t *testing.T) {
	resA := &types.RoundResult{
		Verdict: types.VerdictPass,
		Findings: []types.Finding{
			{
				ID:                     "F-001",
				Stage:                  3,
				Severity:               types.SeverityHigh,
				Status:                 types.StatusOpen,
				Location:               "internal/auth.go:40-45",
				Summary:                "Missing nil check on session user in HandleAuth",
				Evidence:               "internal/auth.go:42 dereferences user.ID",
				CounterexampleOrImpact: "Panics when session user is nil",
			},
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go vet ./..."}},
	}
	resB := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{
				ID:                     "F-001",
				Stage:                  3,
				Severity:               types.SeverityCritical,
				Status:                 types.StatusOpen,
				Location:               "internal/auth.go:42",
				Summary:                "Missing nil guard on session user in HandleAuth",
				Evidence:               "internal/auth.go:42 reads user.ID directly",
				CounterexampleOrImpact: "Session user nil causes panic",
			},
			{
				ID:       "F-002",
				Stage:    2,
				Severity: types.SeverityMedium,
				Status:   types.StatusOpen,
				Location: "internal/cache.go:10",
				Summary:  "Unbounded cache growth",
			},
		},
		Stage2CodeAndTests: types.Stage2Result{RequestedHostCommands: []string{"go test -race ./..."}},
	}

	syn := SynthesizeMultiModel(
		map[string]*types.RoundResult{"claude-opus": resA, "codex-gpt": resB},
		[]string{"claude-opus", "codex-gpt"},
		nil,
	)

	if syn.AggregateVerdict != types.VerdictFail {
		t.Fatalf("AggregateVerdict = %q, want FAIL", syn.AggregateVerdict)
	}
	wantConsensus := []types.CorrelationGroup{{
		ID:         "C-001",
		Location:   "internal/auth.go:40-45",
		Stage:      3,
		Severity:   types.SeverityCritical,
		FindingIDs: []string{"claude-opus:F-001", "codex-gpt:F-001"},
		Models:     []string{"claude-opus", "codex-gpt"},
	}}
	if !reflect.DeepEqual(syn.ConsensusIssues, wantConsensus) {
		t.Fatalf("ConsensusIssues = %+v, want %+v", syn.ConsensusIssues, wantConsensus)
	}
	wantSingle := []types.SingleModelCatch{{
		ModelAlias: "codex-gpt",
		Finding: types.Finding{
			ID:       "codex-gpt:F-002",
			Stage:    2,
			Severity: types.SeverityMedium,
			Status:   types.StatusOpen,
			Location: "internal/cache.go:10",
			Summary:  "Unbounded cache growth",
		},
	}}
	if !reflect.DeepEqual(syn.SingleModelCatches, wantSingle) {
		t.Fatalf("SingleModelCatches = %+v, want %+v", syn.SingleModelCatches, wantSingle)
	}
	if len(syn.DirectDisagreements) != 1 || syn.DirectDisagreements[0].Area != "overall_verdict" {
		t.Fatalf("DirectDisagreements = %+v, want 1 overall_verdict entry", syn.DirectDisagreements)
	}
	if !slices.Equal(syn.AllRequestedHostCmds, []string{"go test -race ./...", "go vet ./..."}) {
		t.Fatalf("AllRequestedHostCmds = %v", syn.AllRequestedHostCmds)
	}
	if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("expected 1 additive RelationDuplicate advisory link, got %+v", syn.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryDuplicateSameLocationAndHighLexicalSameFile(t *testing.T) {
	// 1. Overlapping location duplicate across 2 distinct effective models.
	resA := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{{
			ID:                     "F-001",
			Stage:                  3,
			Severity:               types.SeverityHigh,
			Status:                 types.StatusOpen,
			Location:               "internal/auth.go:42",
			Summary:                "Missing nil check before dereferencing user in HandleAuth",
			CounterexampleOrImpact: "Panics when user is nil",
		}},
	}
	resB := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{{
			ID:                     "F-009",
			Stage:                  3,
			Severity:               types.SeverityCritical,
			Status:                 types.StatusOpen,
			Location:               "internal/auth.go#L44",
			Summary:                "Missing nil guard before dereferencing user in HandleAuth",
			CounterexampleOrImpact: "Nil user causes panic",
		}},
	}
	syn := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{"codex": resB, "claude": resA},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)

	if len(syn.AdvisoryLinks) != 1 {
		t.Fatalf("expected 1 advisory link, got %+v", syn.AdvisoryLinks)
	}
	rel := syn.AdvisoryLinks[0]
	if rel.ClusterID != "ADV-001" || rel.RelationKind != types.RelationDuplicate {
		t.Fatalf("got %+v, want ClusterID=ADV-001 RelationDuplicate", rel)
	}
	if rel.Location != "internal/auth.go:42" || rel.Stage != 3 {
		t.Fatalf("unexpected location/stage: %+v", rel)
	}
	if !slices.Equal(rel.FindingIDs, []string{"claude:F-001", "codex:F-009"}) {
		t.Fatalf("FindingIDs = %v, want [claude:F-001 codex:F-009]", rel.FindingIDs)
	}
	if !slices.Equal(rel.Models, []string{"claude", "codex"}) {
		t.Fatalf("Models = %v, want [claude codex]", rel.Models)
	}
	if strings.TrimSpace(rel.Note) == "" {
		t.Fatalf("expected non-empty Note on AdvisoryFindingRelation")
	}
	// Distinct findings & severities must remain preserved in PerModelResults.
	if syn.PerModelResults["claude"].Findings[0].ID != "claude:F-001" || syn.PerModelResults["claude"].Findings[0].Severity != types.SeverityHigh {
		t.Fatalf("claude finding altered: %+v", syn.PerModelResults["claude"].Findings)
	}
	if syn.PerModelResults["codex"].Findings[0].ID != "codex:F-009" || syn.PerModelResults["codex"].Findings[0].Severity != types.SeverityCritical {
		t.Fatalf("codex finding altered: %+v", syn.PerModelResults["codex"].Findings)
	}

	// 2. Non-overlapping lines on same normalized file + same stage with strong lexical similarity (jaccard >= 0.65).
	synFar := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/db.go:15",
					Summary:  "SQL injection in buildUserQuery via unsanitized filter string",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-002",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/db.go:180",
					Summary:  "SQL injection in buildUserQuery from unsanitized filter input",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synFar.ConsensusIssues) != 0 {
		t.Fatalf("distant lines must NOT alter ConsensusIssues: %+v", synFar.ConsensusIssues)
	}
	if len(synFar.AdvisoryLinks) != 1 || synFar.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("expected RelationDuplicate on same file high-jaccard claim, got %+v", synFar.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryRefinementModerateSimilarityAndExtraSpecificity(t *testing.T) {
	// 1. Overlapping location with moderate token similarity (< 0.55).
	synMod := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/auth.go:42",
					Summary:  "Authentication bypass in HandleLogin",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "F-003",
					Stage:                  3,
					Severity:               types.SeverityCritical,
					Status:                 types.StatusOpen,
					Location:               "internal/auth.go:45",
					Summary:                "HandleLogin accepts empty bearer header without JWT signature expiry verification",
					CounterexampleOrImpact: "Unauthenticated caller receives admin session token",
					MinimalFix:             "Reject empty Authorization header before calling ParseJWT",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synMod.AdvisoryLinks) != 1 || synMod.AdvisoryLinks[0].RelationKind != types.RelationRefinement {
		t.Fatalf("expected RelationRefinement for moderate similarity, got %+v", synMod.AdvisoryLinks)
	}

	// 2. High summary overlap (>= 0.55), but second finding adds substantive MinimalFix + CounterexampleOrImpact.
	synRich := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/query.go:20",
					Summary:  "SQL injection vulnerability in BuildOrderClause when sort column parameter is interpolated",
					Evidence: "internal/query.go:20",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "F-002",
					Stage:                  2,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "internal/query.go:21",
					Summary:                "SQL injection vulnerability in BuildOrderClause when sort column parameter is interpolated",
					Evidence:               "internal/query.go:21",
					CounterexampleOrImpact: "Attacker passes UNION SELECT payload to exfiltrate credentials table",
					MinimalFix:             "Map sort parameter through strict allowlist switch before formatting query",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synRich.AdvisoryLinks) != 1 || synRich.AdvisoryLinks[0].RelationKind != types.RelationRefinement {
		t.Fatalf("expected RelationRefinement when second finding supplies extra specificity, got %+v", synRich.AdvisoryLinks)
	}

	// 3. Two findings agreeing on defect ("broken") with differing MinimalFix verb ("Remove" vs "Add") must NOT falsely conflict.
	synAgreedDefect := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "F-001",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/regex.go:18",
					Summary:    "Regex validation is broken and allows arbitrary bypass",
					MinimalFix: "Remove permissive wildcard branch",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "F-002",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/regex.go:19",
					Summary:    "Regex validation is broken and allows bypass",
					MinimalFix: "Add anchored strict character class",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synAgreedDefect.AdvisoryLinks) != 1 || synAgreedDefect.AdvisoryLinks[0].RelationKind == types.RelationConflict {
		t.Fatalf("agreed defect with differing minimal fix suggestions must not emit RelationConflict: %+v", synAgreedDefect.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryConflictsPolarityAndOptionIDAndNeverMerged(t *testing.T) {
	// 1. Opposing safety/defect polarity at same location: BOTH findings preserved distinctly!
	synPol := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    3,
					Severity: types.SeverityCritical,
					Status:   types.StatusOpen,
					Location: "internal/auth.go:42",
					Summary:  "Must-fix: token signature validation is broken and vulnerable to bypass",
				}},
			},
			"codex": {
				Verdict: types.VerdictPass,
				Findings: []types.Finding{{
					ID:       "F-002",
					Stage:    3,
					Severity: types.SeverityLow,
					Status:   types.StatusWithdrawn,
					Location: "internal/auth.go:43",
					Summary:  "False positive: token signature validation is valid and safe",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synPol.AdvisoryLinks) != 1 {
		t.Fatalf("expected 1 conflict link, got %+v", synPol.AdvisoryLinks)
	}
	cPol := synPol.AdvisoryLinks[0]
	if cPol.ClusterID != "ADV-001" || cPol.RelationKind != types.RelationConflict {
		t.Fatalf("want RelationConflict ADV-001, got %+v", cPol)
	}
	if !slices.Equal(cPol.FindingIDs, []string{"claude:F-001", "codex:F-002"}) {
		t.Fatalf("conflict must retain both finding IDs, got %v", cPol.FindingIDs)
	}
	if strings.TrimSpace(cPol.Note) == "" {
		t.Fatalf("conflict must include concise Note describing contradiction")
	}
	// Verify distinct canonical findings & severities preserved in ConsensusIssues/PerModelResults.
	if synPol.PerModelResults["claude"].Findings[0].Severity != types.SeverityCritical ||
		synPol.PerModelResults["codex"].Findings[0].Severity != types.SeverityLow ||
		synPol.PerModelResults["codex"].Findings[0].Status != types.StatusWithdrawn {
		t.Fatalf("conflicting findings must preserve distinct severities and statuses")
	}

	// 2. Opposing OptionID conclusions on the same anchor -> RelationConflict, both preserved.
	synOpt := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictPass,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					OptionID: "A",
					Location: "internal/router.go:30",
					Summary:  "Global mutex contention under parallel requests",
				}},
			},
			"codex": {
				Verdict: types.VerdictPass,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					OptionID: "B",
					Location: "internal/router.go:30",
					Summary:  "Global mutex contention under parallel requests",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synOpt.AdvisoryLinks) != 1 || synOpt.AdvisoryLinks[0].RelationKind != types.RelationConflict {
		t.Fatalf("opposing OptionID on same anchor must emit RelationConflict, got %+v", synOpt.AdvisoryLinks)
	}
	if !strings.Contains(synOpt.AdvisoryLinks[0].Note, "OptionID") {
		t.Fatalf("expected OptionID conflict note, got %q", synOpt.AdvisoryLinks[0].Note)
	}
	if synOpt.PerModelResults["claude"].Findings[0].OptionID != "A" || synOpt.PerModelResults["codex"].Findings[0].OptionID != "B" {
		t.Fatalf("both OptionIDs must remain preserved distinctly")
	}

	// 3. Opposing action polarity (remove vs retain) + 3-model separation (duplicate cluster never absorbs conflict!).
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:50",
					Summary:  "Retain legacy retry backoff guard; removing it breaks transient reconnects",
				}},
			},
			"gemini": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "G-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:52",
					Summary:  "Keep legacy retry backoff guard because transient reconnects break without it",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityLow,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:51",
					Summary:  "Remove redundant legacy retry backoff guard",
				}},
			},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		map[string]string{
			"claude": "anthropic/claude-opus-4-6",
			"gemini": "google/gemini-2.5-pro",
			"codex":  "openai/gpt-5.4",
		},
	)
	var dupCount, conflictCount int
	for _, rel := range syn3.AdvisoryLinks {
		switch rel.RelationKind {
		case types.RelationDuplicate, types.RelationRefinement:
			dupCount++
			if slices.Contains(rel.FindingIDs, "codex:C-001") {
				t.Fatalf("conflicting finding codex:C-001 was merged into non-conflict cluster %+v", rel)
			}
		case types.RelationConflict:
			conflictCount++
		}
	}
	if dupCount != 1 || conflictCount != 2 {
		t.Fatalf("expected 1 non-conflict cluster {claude,gemini} and 2 RelationConflict links against codex, got %+v", syn3.AdvisoryLinks)
	}

	// 4. Non-overlapping lines on same file: explicit contradiction with >=2 shared subject tokens links,
	//    while unrelated distant findings (<2 shared subject tokens) do NOT falsely conflict.
	synSameFileConflict := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{
					{
						ID:       "F-001",
						Stage:    3,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "internal/auth.go:10",
						Summary:  "VerifyJWT signature validation is broken and unsafe",
					},
					{
						ID:       "F-002",
						Stage:    3,
						Severity: types.SeverityLow,
						Status:   types.StatusOpen,
						Location: "internal/auth.go:120",
						Summary:  "Session cookie check is valid",
					},
				},
			},
			"codex": {
				Verdict: types.VerdictPass,
				Findings: []types.Finding{
					{
						ID:       "C-001",
						Stage:    3,
						Severity: types.SeverityLow,
						Status:   types.StatusOpen,
						Location: "internal/auth.go:240",
						Summary:  "VerifyJWT signature validation is valid and safe",
					},
					{
						ID:       "C-002",
						Stage:    3,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "internal/auth.go:320",
						Summary:  "OAuth header check is broken",
					},
				},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		map[string]string{"claude": "anthropic/claude-opus-4-6", "codex": "openai/gpt-5.4"},
	)
	if len(synSameFileConflict.AdvisoryLinks) != 1 {
		t.Fatalf("expected only 1 subject-matched conflict (VerifyJWT) and no spurious conflict on <2 shared tokens, got %+v", synSameFileConflict.AdvisoryLinks)
	}
	if !slices.Equal(synSameFileConflict.AdvisoryLinks[0].FindingIDs, []string{"claude:F-001", "codex:C-001"}) {
		t.Fatalf("unexpected conflict FindingIDs: %+v", synSameFileConflict.AdvisoryLinks[0])
	}
}

func TestSynthesizeAdvisoryFailoverSameEffectiveModelNoFalseLinkINV6(t *testing.T) {
	// Two aliases backed by the same effective model after failover MUST NOT emit cross-model AdvisoryLinks.
	res1 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityCritical,
			Status:   types.StatusOpen,
			Location: "internal/auth.go:42",
			Summary:  "Missing nil check before dereferencing user",
		}},
	}
	res2 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{{
			ID:       "F-001",
			Stage:    3,
			Severity: types.SeverityCritical,
			Status:   types.StatusOpen,
			Location: "internal/auth.go:42",
			Summary:  "Missing nil check before dereferencing user",
		}},
	}
	synDup := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{"slot-a": res1, "slot-b": res2},
		[]string{"slot-a", "slot-b"},
		nil,
		"",
		map[string]string{
			"slot-a": "codex/gpt-5.4",
			"slot-b": "Codex/GPT-5.4", // case-insensitive same effective model
		},
	)
	if synDup.AggregateVerdict != types.VerdictEscalate {
		t.Fatalf("duplicate effective model must ESCALATE, got %q", synDup.AggregateVerdict)
	}
	if len(synDup.ConsensusIssues) != 0 {
		t.Fatalf("duplicate effective model must not produce ConsensusIssues, got %+v", synDup.ConsensusIssues)
	}
	if synDup.AdvisoryLinks != nil {
		t.Fatalf("INV-6: duplicate effective model after failover MUST leave AdvisoryLinks nil, got %+v", synDup.AdvisoryLinks)
	}

	// If a 3rd alias with a genuinely distinct effective model participates, the two duplicate-effective
	// aliases must never form a 3-way consensus or link with each other.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"slot-a": res1,
			"slot-b": res2,
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-009",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/auth.go:42",
					Summary:  "Missing nil check before dereferencing user",
				}},
			},
		},
		[]string{"slot-a", "slot-b", "claude"},
		nil,
		"",
		map[string]string{
			"slot-a": "codex/gpt-5.4",
			"slot-b": "codex/gpt-5.4",
			"claude": "anthropic/claude-opus-4-6",
		},
	)
	if len(syn3.AdvisoryLinks) != 1 {
		t.Fatalf("expected exactly 1 advisory link between distinct effective models, got %+v", syn3.AdvisoryLinks)
	}
	if len(syn3.AdvisoryLinks[0].Models) != 2 || !slices.Contains(syn3.AdvisoryLinks[0].Models, "claude") {
		t.Fatalf("advisory link must only pair distinct effective models, got %+v", syn3.AdvisoryLinks[0])
	}
}

func TestSynthesizeAdvisorySingleModelAndDisjointNilAndZeroLiveFSDeterminism(t *testing.T) {
	// 1. Single-model audit -> AdvisoryLinks is nil and omitted in JSON.
	single := SynthesizeMultiModel(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{
					{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:10", Summary: "Missing nil check"},
					{ID: "F-002", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "app.go:11", Summary: "Missing nil check"},
				},
			},
		},
		[]string{"claude"},
		nil,
	)
	if single.AdvisoryLinks != nil {
		t.Fatalf("single-model audit must leave AdvisoryLinks nil, got %+v", single.AdvisoryLinks)
	}
	rawSingle, err := json.Marshal(single)
	if err != nil {
		t.Fatalf("marshal single report: %v", err)
	}
	if strings.Contains(string(rawSingle), "advisory_links") {
		t.Fatalf("single-model JSON must omit advisory_links, got %s", rawSingle)
	}

	// 2. Disjoint files across 2 distinct models -> AdvisoryLinks is nil.
	disjoint := SynthesizeMultiModel(
		map[string]*types.RoundResult{
			"claude": {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "a.go:10", Summary: "Bug in a"}}},
			"codex":  {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "b.go:10", Summary: "Bug in b"}}},
		},
		[]string{"claude", "codex"},
		nil,
	)
	if disjoint.AdvisoryLinks != nil {
		t.Fatalf("disjoint files must leave AdvisoryLinks nil, got %+v", disjoint.AdvisoryLinks)
	}

	// 3. Zero live FS I/O + permutation invariance after deleting files post-CaptureSynthPathFacts.
	ws := t.TempDir()
	authPath := filepath.Join(ws, "internal", "auth.go")
	if err := os.MkdirAll(filepath.Dir(authPath), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(authPath, []byte("package internal\n"), 0o600); err != nil {
		t.Fatalf("write auth.go: %v", err)
	}

	m1 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "F-002", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/auth.go:90", Summary: "Unused helper"},
			{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/auth.go:42", Summary: "Missing nil check in HandleAuth"},
		},
	}
	m2 := &types.RoundResult{
		Verdict: types.VerdictFail,
		Findings: []types.Finding{
			{ID: "C-001", Stage: 3, Severity: types.SeverityCritical, Status: types.StatusOpen, Location: authPath + "#L43", Summary: "Missing nil guard in HandleAuth"},
		},
	}
	results := map[string]*types.RoundResult{"m1": m1, "m2": m2}
	facts := CaptureSynthPathFacts(ws, results)
	before := SynthesizeMultiModelWithFacts(results, []string{"m1", "m2"}, nil, nil, facts)

	if err := os.Remove(authPath); err != nil {
		t.Fatalf("remove auth.go: %v", err)
	}
	m1Perm := &types.RoundResult{
		Verdict:  m1.Verdict,
		Findings: []types.Finding{m1.Findings[1], m1.Findings[0]},
	}
	after := SynthesizeMultiModelWithFacts(map[string]*types.RoundResult{"m1": m1Perm, "m2": m2}, []string{"m1", "m2"}, nil, nil, facts)

	b1, _ := json.Marshal(before)
	b2, _ := json.Marshal(after)
	if string(b1) != string(b2) {
		t.Fatalf("AdvisoryLinks/SynthesizedReport diverged after FS delete & permutation:\n1: %s\n2: %s", b1, b2)
	}
	if len(before.AdvisoryLinks) != 1 || before.AdvisoryLinks[0].Location != "internal/auth.go:42" {
		t.Fatalf("expected canonical workspace-relative location after FS delete, got %+v", before.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryMutuallyExclusiveConcreteValuesConflict(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Same stage/line/action with mutually exclusive concrete durations -> RelationConflict, never duplicate/refinement.
	synDur := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Keep the retry timeout at 30 seconds",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Keep the retry timeout at 60 seconds",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synDur.AdvisoryLinks) != 1 || synDur.AdvisoryLinks[0].RelationKind != types.RelationConflict {
		t.Fatalf("mutually exclusive duration recommendations must emit RelationConflict, got %+v", synDur.AdvisoryLinks)
	}
	if !slices.Equal(synDur.AdvisoryLinks[0].FindingIDs, []string{"claude:F-001", "codex:C-001"}) {
		t.Fatalf("unexpected conflict FindingIDs: %+v", synDur.AdvisoryLinks[0])
	}

	// 2. 3-model separation: matching 30s/30 seconds cluster together; 60s never enters duplicate/refinement cluster.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Keep the retry timeout at 30 seconds",
				}},
			},
			"gemini": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "G-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Retain retry timeout of 30s",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Keep the retry timeout at 60 seconds",
				}},
			},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		effModels,
	)
	var dupCount, conflictCount int
	for _, rel := range syn3.AdvisoryLinks {
		switch rel.RelationKind {
		case types.RelationDuplicate, types.RelationRefinement:
			dupCount++
			if slices.Contains(rel.FindingIDs, "codex:C-001") {
				t.Fatalf("conflicting 60s finding must never enter duplicate/refinement cluster: %+v", rel)
			}
		case types.RelationConflict:
			conflictCount++
		}
	}
	if dupCount != 1 || conflictCount != 2 {
		t.Fatalf("expected 1 duplicate cluster {claude,gemini} and 2 conflict links against codex, got %+v", syn3.AdvisoryLinks)
	}

	// 3. Boolean and quoted protocol values on same location/topic -> RelationConflict.
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{name: "boolean_key_val", sumA: "Set enabled=true.", sumB: "Set enabled=false."},
		{name: "quoted_tls", sumA: `Require "TLS 1.2" for outbound calls`, sumB: `Require "TLS 1.3" for outbound calls`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict:  types.VerdictFail,
						Findings: []types.Finding{{ID: "F-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/tls.go:18", Summary: tc.sumA}},
					},
					"codex": {
						Verdict:  types.VerdictFail,
						Findings: []types.Finding{{ID: "C-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/tls.go:18", Summary: tc.sumB}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != types.RelationConflict {
				t.Fatalf("%s: expected 1 RelationConflict, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}
}

func TestSynthesizeAdvisoryDifferingOrAmbiguousRecommendationsNeverClustered(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
	}

	// 1. Differing key=value and quoted string recommendations must NEVER enter duplicate/refinement clusters.
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{name: "max_retries_3_vs_5", sumA: "Set max_retries=3", sumB: "Set max_retries=5"},
		{name: "strict_vs_relaxed", sumA: `Use "strict"`, sumB: `Use "relaxed"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict:  types.VerdictFail,
						Findings: []types.Finding{{ID: "F-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cfg.go:12", Summary: tc.sumA}},
					},
					"codex": {
						Verdict:  types.VerdictFail,
						Findings: []types.Finding{{ID: "C-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cfg.go:12", Summary: tc.sumB}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: differing parameter recommendations must never enter duplicate/refinement cluster: %+v", tc.name, rel)
				}
			}
			if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != types.RelationConflict {
				t.Fatalf("%s: expected RelationConflict, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}

	// 2. Ambiguous / unaligned overlapping-line findings without affirmative agreement must stay unlinked (nil).
	for _, tc := range []struct {
		name string
		fA   types.Finding
		fB   types.Finding
	}{
		{
			name: "different_settings_same_line",
			fA:   types.Finding{ID: "F-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cfg.go:12", Summary: "Set retry timeout to 30 seconds"},
			fB:   types.Finding{ID: "C-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cfg.go:13", Summary: "Set max_retries=5"},
		},
		{
			name: "concrete_vs_unspecified_non_defect",
			fA:   types.Finding{ID: "F-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cfg.go:12", Summary: "Keep retry timeout at 30 seconds"},
			fB:   types.Finding{ID: "C-1", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/cfg.go:12", Summary: "Keep retry timeout"},
		},
		{
			name: "unrelated_topics_within_5_lines",
			fA:   types.Finding{ID: "F-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/handler.go:40", Summary: "Missing error check on Close"},
			fB:   types.Finding{ID: "C-1", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/handler.go:43", Summary: "Integer overflow in size calculation"},
		},
		{
			name: "empty_summaries_same_line",
			fA:   types.Finding{ID: "F-1", Stage: 2, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "internal/handler.go:40"},
			fB:   types.Finding{ID: "C-1", Stage: 2, Severity: types.SeverityLow, Status: types.StatusOpen, Location: "internal/handler.go:40"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {Verdict: types.VerdictFail, Findings: []types.Finding{tc.fA}},
					"codex":  {Verdict: types.VerdictFail, Findings: []types.Finding{tc.fB}},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			if syn.AdvisoryLinks != nil {
				t.Fatalf("%s: ambiguous/unrelated overlapping findings must stay unlinked, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}
}

func TestSynthesizeAdvisoryMatchingConcreteValuesDuplicateAndRefinement(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
	}

	// 1. Genuine duplicate with normalized matching concrete values ("30 seconds" vs "30s").
	synDup := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Keep retry timeout at 30 seconds",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Retain retry timeout of 30s",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synDup.AdvisoryLinks) != 1 || synDup.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("expected RelationDuplicate for matching concrete values (30 seconds vs 30s), got %+v", synDup.AdvisoryLinks)
	}

	// 2. Matching key=value across camelCase vs snake_case ("max_retries=3" vs "maxRetries=3").
	synKeyDup := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:30",
					Summary:  "Keep max_retries=3",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:30",
					Summary:  "Keep maxRetries=3",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synKeyDup.AdvisoryLinks) != 1 || synKeyDup.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("expected RelationDuplicate for matching max_retries=3 vs maxRetries=3, got %+v", synKeyDup.AdvisoryLinks)
	}

	// 3. Genuine refinement with matching concrete value plus substantive CounterexampleOrImpact + MinimalFix.
	synRef := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityMedium,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Keep retry timeout at 30 seconds",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "C-001",
					Stage:                  2,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "internal/retry.go:26",
					Summary:                "Retain retry timeout of 30s",
					CounterexampleOrImpact: "Shorter timeouts drop slow TLS handshakes under peak load",
					MinimalFix:             "Configure retryTimeout = 30 * time.Second on http.Client",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synRef.AdvisoryLinks) != 1 || synRef.AdvisoryLinks[0].RelationKind != types.RelationRefinement {
		t.Fatalf("expected RelationRefinement when matching value is enriched with impact/fix, got %+v", synRef.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryQuotedSettingCaseAndWhitespaceSensitivity(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Same setting with quoted literals differing only by case or significant whitespace -> RelationConflict, never clustered.
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{
			name: "case_difference",
			sumA: `Set routePrefix="/API" for gateway routes`,
			sumB: `Set routePrefix="/api" for gateway routes`,
		},
		{
			name: "leading_trailing_whitespace_difference",
			sumA: `Set prefix=" /api " for gateway routes`,
			sumB: `Set prefix="/api" for gateway routes`,
		},
		{
			name: "multi_space_difference",
			sumA: `Set prefix="  /api  " for gateway routes`,
			sumB: `Set prefix=" /api " for gateway routes`,
		},
		{
			name: "header_whitespace_difference",
			sumA: `Set header=" X-Token " on request`,
			sumB: `Set header="X-Token" on request`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "F-001",
							Stage:    2,
							Severity: types.SeverityHigh,
							Status:   types.StatusOpen,
							Location: "internal/router.go:25",
							Summary:  tc.sumA,
						}},
					},
					"codex": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "C-001",
							Stage:    2,
							Severity: types.SeverityHigh,
							Status:   types.StatusOpen,
							Location: "internal/router.go:25",
							Summary:  tc.sumB,
						}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: differing quoted setting values must never enter duplicate/refinement cluster: %+v", tc.name, rel)
				}
			}
			if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != types.RelationConflict {
				t.Fatalf("%s: expected 1 RelationConflict, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}

	// 2. Identical exact case-sensitive quoted literals still cluster cleanly as duplicate.
	synDup := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Set routePrefix="/API" for gateway routes`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep routePrefix="/API" for gateway routes`,
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synDup.AdvisoryLinks) != 1 || synDup.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("identical case-sensitive quoted literals must cluster as RelationDuplicate, got %+v", synDup.AdvisoryLinks)
	}

	// 3. 3-model separation: two identical "/API" cluster as duplicate; differing "/api" only produces conflicts.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Set routePrefix="/API" for gateway routes`,
				}},
			},
			"gemini": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "G-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep routePrefix="/API" for gateway routes`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Set routePrefix="/api" for gateway routes`,
				}},
			},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		effModels,
	)
	var dupCount, conflictCount int
	for _, rel := range syn3.AdvisoryLinks {
		switch rel.RelationKind {
		case types.RelationDuplicate, types.RelationRefinement:
			dupCount++
			if slices.Contains(rel.FindingIDs, "codex:C-001") {
				t.Fatalf("conflicting case finding must never enter duplicate/refinement cluster: %+v", rel)
			}
		case types.RelationConflict:
			conflictCount++
		}
	}
	if dupCount != 1 || conflictCount != 2 {
		t.Fatalf("expected 1 duplicate cluster {claude,gemini} and 2 conflict links against codex, got %+v", syn3.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryUnkeyedProseQuotedCaseAndWhitespaceSensitivity(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Unkeyed natural-language prose quoted literals differing by case or whitespace must NEVER produce duplicate/refinement links or share an advisory cluster.
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{
			name: "prose_case_difference",
			sumA: `Keep "/API" as the route prefix`,
			sumB: `Keep "/api" as the route prefix`,
		},
		{
			name: "prose_whitespace_difference",
			sumA: `Keep " /api " as the route prefix`,
			sumB: `Keep "/api" as the route prefix`,
		},
		{
			name: "prose_return_case_difference",
			sumA: `Return "OK"`,
			sumB: `Return "ok"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "F-001",
							Stage:    2,
							Severity: types.SeverityHigh,
							Status:   types.StatusOpen,
							Location: "internal/router.go:25",
							Summary:  tc.sumA,
						}},
					},
					"codex": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "C-001",
							Stage:    2,
							Severity: types.SeverityHigh,
							Status:   types.StatusOpen,
							Location: "internal/router.go:25",
							Summary:  tc.sumB,
						}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: differing unkeyed prose quoted values must never produce duplicate/refinement link or shared cluster: %+v", tc.name, rel)
				}
			}
			if len(syn.AdvisoryLinks) > 0 {
				for _, rel := range syn.AdvisoryLinks {
					if rel.RelationKind != types.RelationConflict {
						t.Fatalf("%s: expected either unlinked or RelationConflict, got %+v", tc.name, rel)
					}
				}
			}
		})
	}

	// 2. Identical exact unkeyed prose quoted literals still corroborate cleanly as duplicate.
	synDup := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep "/API" as the route prefix`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep "/API" as the route prefix`,
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synDup.AdvisoryLinks) != 1 || synDup.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("identical unkeyed prose quoted literals must corroborate as RelationDuplicate, got %+v", synDup.AdvisoryLinks)
	}

	// 3. 3-model separation: two identical prose "/API" cluster as duplicate; differing "/api" stays out of the cluster.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep "/API" as the route prefix`,
				}},
			},
			"gemini": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "G-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep "/API" as the route prefix`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/router.go:25",
					Summary:  `Keep "/api" as the route prefix`,
				}},
			},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		effModels,
	)
	var dupCount int
	for _, rel := range syn3.AdvisoryLinks {
		if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
			dupCount++
			if slices.Contains(rel.FindingIDs, "codex:C-001") {
				t.Fatalf("differing unkeyed prose quoted literal must never enter duplicate/refinement cluster: %+v", rel)
			}
		}
	}
	if dupCount != 1 {
		t.Fatalf("expected 1 duplicate cluster {claude,gemini}, got %+v", syn3.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryOpposingAndAsymmetricQualifiers(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Opposing temporal/ordering, directional, containment, frequency, and position qualifiers -> RelationConflict, never clustered.
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{
			name: "before_vs_after",
			sumA: "Publisher dispatches events before subscriber starts",
			sumB: "Publisher dispatches events after subscriber starts",
		},
		{
			name: "above_vs_below",
			sumA: "Threshold check triggers above limit",
			sumB: "Threshold check triggers below limit",
		},
		{
			name: "inside_vs_outside",
			sumA: "Lock is acquired inside retry loop",
			sumB: "Lock is acquired outside retry loop",
		},
		{
			name: "always_vs_never",
			sumA: "Always flush buffer on error",
			sumB: "Never flush buffer on error",
		},
		{
			name: "first_vs_last",
			sumA: "Handler processes first record in batch",
			sumB: "Handler processes last record in batch",
		},
		{
			name: "sync_vs_async",
			sumA: "Dispatcher invokes webhook as synchronous call",
			sumB: "Dispatcher invokes webhook as asynchronous call",
		},
		{
			name: "blocking_vs_nonblocking",
			sumA: "Queue uses blocking send on full buffer",
			sumB: "Queue uses non-blocking send on full buffer",
		},
		{
			name: "nil_vs_nonnil",
			sumA: "Return nil value on cache miss",
			sumB: "Return non-nil value on cache miss",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "F-001",
							Stage:    2,
							Severity: types.SeverityHigh,
							Status:   types.StatusOpen,
							Location: "internal/pubsub.go:40",
							Summary:  tc.sumA,
						}},
					},
					"codex": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "C-001",
							Stage:    2,
							Severity: types.SeverityHigh,
							Status:   types.StatusOpen,
							Location: "internal/pubsub.go:40",
							Summary:  tc.sumB,
						}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: opposing qualifiers must never enter duplicate/refinement cluster: %+v", tc.name, rel)
				}
			}
			if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != types.RelationConflict {
				t.Fatalf("%s: expected 1 RelationConflict, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}

	// 2. 3-model separation: matching "before" claims cluster as duplicate; opposing "after" stays out of cluster and conflicts.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/pubsub.go:40",
					Summary:  "Publisher dispatches events before subscriber starts",
				}},
			},
			"gemini": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "G-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/pubsub.go:41",
					Summary:  "Publisher dispatches events prior to subscriber starts",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/pubsub.go:40",
					Summary:  "Publisher dispatches events after subscriber starts",
				}},
			},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		effModels,
	)
	var dupCount, conflictCount int
	for _, rel := range syn3.AdvisoryLinks {
		switch rel.RelationKind {
		case types.RelationDuplicate, types.RelationRefinement:
			dupCount++
			if slices.Contains(rel.FindingIDs, "codex:C-001") {
				t.Fatalf("opposing after-qualifier finding must never enter duplicate/refinement cluster: %+v", rel)
			}
		case types.RelationConflict:
			conflictCount++
		}
	}
	if dupCount != 1 || conflictCount != 2 {
		t.Fatalf("expected 1 duplicate cluster {claude,gemini} and 2 conflict links against codex, got %+v", syn3.AdvisoryLinks)
	}

	// 3. Asymmetric critical qualifier or negation leaves uncertain pairs unlinked (never duplicate/refinement).
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{
			name: "asymmetric_before",
			sumA: "Publisher dispatches events before subscriber starts",
			sumB: "Publisher dispatches events",
		},
		{
			name: "asymmetric_negation_not",
			sumA: "Publisher dispatches events",
			sumB: "Publisher does not dispatch events",
		},
		{
			name: "asymmetric_only",
			sumA: "Publisher dispatches events only on reconnect",
			sumB: "Publisher dispatches events on reconnect",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "F-001",
							Stage:    2,
							Severity: types.SeverityMedium,
							Status:   types.StatusOpen,
							Location: "internal/pubsub.go:40",
							Summary:  tc.sumA,
						}},
					},
					"codex": {
						Verdict: types.VerdictFail,
						Findings: []types.Finding{{
							ID:       "C-001",
							Stage:    2,
							Severity: types.SeverityMedium,
							Status:   types.StatusOpen,
							Location: "internal/pubsub.go:40",
							Summary:  tc.sumB,
						}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: asymmetric qualifier/negation must remain unlinked, got %+v", tc.name, rel)
				}
			}
		})
	}
}

func TestSynthesizeAdvisoryEvidenceAndImpactQuotedLiterals(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Contradictory quoted literals ONLY in Evidence -> RelationConflict, never clustered.
	synEv := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/dispatcher.go:55",
					Summary:  "Dispatcher emits the wrong status",
					Evidence: `dispatcher.go:55 sets status="Ready"`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    3,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/dispatcher.go:55",
					Summary:  "Dispatcher emits the wrong status",
					Evidence: `dispatcher.go:55 sets status="ready"`,
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	for _, rel := range synEv.AdvisoryLinks {
		if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
			t.Fatalf("contradictory quoted literal in Evidence must never cluster as duplicate/refinement: %+v", rel)
		}
	}
	if len(synEv.AdvisoryLinks) != 1 || synEv.AdvisoryLinks[0].RelationKind != types.RelationConflict {
		t.Fatalf("expected 1 RelationConflict for contradictory Evidence status literals, got %+v", synEv.AdvisoryLinks)
	}

	// 2. Contradictory quoted literals ONLY in CounterexampleOrImpact -> RelationConflict, never clustered.
	synImpact := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "F-001",
					Stage:                  3,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "internal/dispatcher.go:55",
					Summary:                "Dispatcher emits the wrong status",
					CounterexampleOrImpact: `Request fails when header="X-Auth" is forwarded`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "C-001",
					Stage:                  3,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "internal/dispatcher.go:55",
					Summary:                "Dispatcher emits the wrong status",
					CounterexampleOrImpact: `Request fails when header="x-auth" is forwarded`,
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	for _, rel := range synImpact.AdvisoryLinks {
		if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
			t.Fatalf("contradictory quoted literal in CounterexampleOrImpact must never cluster as duplicate/refinement: %+v", rel)
		}
	}
	if len(synImpact.AdvisoryLinks) != 1 || synImpact.AdvisoryLinks[0].RelationKind != types.RelationConflict {
		t.Fatalf("expected 1 RelationConflict for contradictory CounterexampleOrImpact header literals, got %+v", synImpact.AdvisoryLinks)
	}

	// 3. Matching qualifiers + matching Evidence & CounterexampleOrImpact quoted literals still cluster cleanly as RelationDuplicate.
	synMatch := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "F-001",
					Stage:                  3,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "internal/dispatcher.go:55",
					Summary:                "Dispatcher emits the wrong status before initialization completes",
					Evidence:               `dispatcher.go:55 sets status="Ready"`,
					CounterexampleOrImpact: `Request fails when header="X-Auth" is forwarded`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:                     "C-001",
					Stage:                  3,
					Severity:               types.SeverityHigh,
					Status:                 types.StatusOpen,
					Location:               "internal/dispatcher.go:55",
					Summary:                "Dispatcher emits the wrong status before initialization completes",
					Evidence:               `dispatcher.go:55 sets status="Ready"`,
					CounterexampleOrImpact: `Request fails when header="X-Auth" is forwarded`,
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synMatch.AdvisoryLinks) != 1 || synMatch.AdvisoryLinks[0].RelationKind != types.RelationDuplicate {
		t.Fatalf("matching qualifiers and matching Evidence/CounterexampleOrImpact literals must cluster as RelationDuplicate, got %+v", synMatch.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryOrderedAndDirectionalClauses(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Reversed operands with identical bag-of-tokens & qualifiers MUST emit RelationConflict and never cluster.
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{
			name: "before_operand_reversal",
			sumA: "Publisher starts before subscriber",
			sumB: "Subscriber starts before publisher",
		},
		{
			name: "above_operand_reversal",
			sumA: "Cache checked above auth layer",
			sumB: "Auth layer checked above cache",
		},
		{
			name: "greater_than_reversal",
			sumA: "Response size is greater than limit",
			sumB: "Limit is greater than response size",
		},
		{
			name: "from_to_reversal",
			sumA: "Copy data from primary to replica",
			sumB: "Copy data from replica to primary",
		},
		{
			name: "instead_of_reversal",
			sumA: "Use mutex instead of channel",
			sumB: "Use channel instead of mutex",
		},
		{
			name: "until_reversal",
			sumA: "Block writes until handshake finishes",
			sumB: "Handshake finishes until block writes",
		},
		{
			name: "inside_reversal",
			sumA: "Lock acquired inside retry loop",
			sumB: "Retry loop inside lock acquired",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {
						Verdict:  types.VerdictFail,
						Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: tc.sumA}},
					},
					"codex": {
						Verdict:  types.VerdictFail,
						Findings: []types.Finding{{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: tc.sumB}},
					},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: reversed directional operands must never cluster as duplicate/refinement: %+v", tc.name, rel)
				}
			}
			if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != types.RelationConflict {
				t.Fatalf("%s: expected 1 RelationConflict, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}

	// 2. Semantic equivalents using inverse connectors or identical phrasing corroborate cleanly without false conflict.
	for _, tc := range []struct {
		name     string
		fA       types.Finding
		fB       types.Finding
		wantKind types.FindingRelationKind
	}{
		{
			name:     "before_vs_after_inverse_equivalent",
			fA:       types.Finding{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Publisher starts before subscriber"},
			fB:       types.Finding{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Subscriber starts after publisher"},
			wantKind: types.RelationDuplicate,
		},
		{
			name:     "before_identical",
			fA:       types.Finding{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Publisher starts before subscriber"},
			fB:       types.Finding{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Publisher starts before subscriber"},
			wantKind: types.RelationDuplicate,
		},
		{
			name:     "above_vs_below_inverse_equivalent",
			fA:       types.Finding{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Cache checked above auth layer"},
			fB:       types.Finding{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Auth layer checked below cache"},
			wantKind: types.RelationDuplicate,
		},
		{
			name:     "higher_vs_lower_than_equivalent",
			fA:       types.Finding{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Timeout value is higher than threshold"},
			fB:       types.Finding{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Threshold is lower than timeout value"},
			wantKind: types.RelationDuplicate,
		},
		{
			name:     "instead_of_vs_rather_than_equivalent",
			fA:       types.Finding{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Use mutex instead of channel"},
			fB:       types.Finding{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Use mutex rather than channel"},
			wantKind: types.RelationDuplicate,
		},
		{
			name: "summary_symptom_and_minimal_fix_identical_no_self_conflict",
			fA: types.Finding{
				ID:         "F-001",
				Stage:      2,
				Severity:   types.SeverityHigh,
				Status:     types.StatusOpen,
				Location:   "internal/order.go:20",
				Summary:    "Subscriber starts before publisher",
				MinimalFix: "Start publisher before subscriber",
			},
			fB: types.Finding{
				ID:         "C-001",
				Stage:      2,
				Severity:   types.SeverityHigh,
				Status:     types.StatusOpen,
				Location:   "internal/order.go:20",
				Summary:    "Subscriber starts before publisher",
				MinimalFix: "Start publisher before subscriber",
			},
			wantKind: types.RelationDuplicate,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {Verdict: types.VerdictFail, Findings: []types.Finding{tc.fA}},
					"codex":  {Verdict: types.VerdictFail, Findings: []types.Finding{tc.fB}},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			if len(syn.AdvisoryLinks) != 1 || syn.AdvisoryLinks[0].RelationKind != tc.wantKind {
				t.Fatalf("%s: expected 1 %s link, got %+v", tc.name, tc.wantKind, syn.AdvisoryLinks)
			}
		})
	}

	// 3. 3-model separation: semantic equivalents cluster together; reversed order stays out and conflicts.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Publisher starts before subscriber"}}},
			"gemini": {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "G-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:21", Summary: "Subscriber starts after publisher"}}},
			"codex":  {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "C-001", Stage: 2, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: "Subscriber starts before publisher"}}},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		effModels,
	)
	var dupCount, conflictCount int
	for _, rel := range syn3.AdvisoryLinks {
		switch rel.RelationKind {
		case types.RelationDuplicate, types.RelationRefinement:
			dupCount++
			if !slices.Equal(rel.FindingIDs, []string{"claude:F-001", "gemini:G-001"}) {
				t.Fatalf("unexpected duplicate cluster members: %+v", rel)
			}
		case types.RelationConflict:
			conflictCount++
		}
	}
	if dupCount != 1 || conflictCount != 2 {
		t.Fatalf("expected 1 duplicate cluster {claude,gemini} and 2 conflicts against codex, got %+v", syn3.AdvisoryLinks)
	}

	// 4. Ambiguous / missing operand roles or asymmetric directional clauses must stay unlinked (never duplicate/refinement).
	for _, tc := range []struct {
		name string
		sumA string
		sumB string
	}{
		{
			name: "missing_right_operand",
			sumA: "Starts before",
			sumB: "Starts before subscriber",
		},
		{
			name: "from_to_missing_right_operand",
			sumA: "From primary to",
			sumB: "From primary to replica",
		},
		{
			name: "asymmetric_from_to",
			sumA: "Copy primary data from primary to replica",
			sumB: "Copy primary replica data",
		},
		{
			name: "disjoint_right_operands",
			sumA: "Cache service starts before metrics",
			sumB: "Cache service starts before logging",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "F-001", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: tc.sumA}}},
					"codex":  {Verdict: types.VerdictFail, Findings: []types.Finding{{ID: "C-001", Stage: 2, Severity: types.SeverityMedium, Status: types.StatusOpen, Location: "internal/order.go:20", Summary: tc.sumB}}},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: ambiguous operand roles must stay unlinked, got %+v", tc.name, rel)
				}
			}
			if syn.AdvisoryLinks != nil {
				t.Fatalf("%s: expected nil AdvisoryLinks, got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}
}

func TestSynthesizeAdvisoryConcreteValueRoleSeparation(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
		"gemini": "google/gemini-2.5-pro",
	}

	// 1. Exact counterexample: swapped Evidence observation vs MinimalFix recommendation MUST emit RelationConflict
	//    and NEVER cross-match Evidence with MinimalFix into RelationDuplicate/RelationRefinement.
	synCounter := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "F-001",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/dispatcher.go:55",
					Summary:    "Dispatcher emits the wrong status",
					Evidence:   `Observed status="Ready"`,
					MinimalFix: `Change to status="ready"`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "C-001",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/dispatcher.go:55",
					Summary:    "Dispatcher emits the wrong status",
					Evidence:   `Observed status="ready"`,
					MinimalFix: `Change to status="Ready"`,
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	for _, rel := range synCounter.AdvisoryLinks {
		if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
			t.Fatalf("swapped Evidence vs MinimalFix literals must NEVER emit duplicate/refinement or share cluster: %+v", rel)
		}
	}
	if len(synCounter.AdvisoryLinks) != 1 || synCounter.AdvisoryLinks[0].RelationKind != types.RelationConflict {
		t.Fatalf("expected 1 RelationConflict for swapped Evidence/MinimalFix literals, got %+v", synCounter.AdvisoryLinks)
	}

	// 2. 3-model separation: matching Evidence+MinimalFix cluster as duplicate; swapped model only conflicts.
	syn3 := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "F-001",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/dispatcher.go:55",
					Summary:    "Dispatcher emits the wrong status",
					Evidence:   `Observed status="Ready"`,
					MinimalFix: `Change to status="ready"`,
				}},
			},
			"gemini": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "G-001",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/dispatcher.go:56",
					Summary:    "Dispatcher emits the wrong status",
					Evidence:   `Observed status="Ready"`,
					MinimalFix: `Change to status="ready"`,
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "C-001",
					Stage:      3,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/dispatcher.go:55",
					Summary:    "Dispatcher emits the wrong status",
					Evidence:   `Observed status="ready"`,
					MinimalFix: `Change to status="Ready"`,
				}},
			},
		},
		[]string{"claude", "gemini", "codex"},
		nil,
		"",
		effModels,
	)
	var dupCount, conflictCount int
	for _, rel := range syn3.AdvisoryLinks {
		switch rel.RelationKind {
		case types.RelationDuplicate, types.RelationRefinement:
			dupCount++
			if slices.Contains(rel.FindingIDs, "codex:C-001") {
				t.Fatalf("swapped role finding codex:C-001 must never enter cluster: %+v", rel)
			}
		case types.RelationConflict:
			conflictCount++
		}
	}
	if dupCount != 1 || conflictCount != 2 {
		t.Fatalf("expected 1 duplicate cluster {claude,gemini} and 2 conflicts against codex, got %+v", syn3.AdvisoryLinks)
	}

	// 3. Observation literal vs Summary/MinimalFix literal with ambiguous pairing stays unlinked (never duplicate/refinement).
	for _, tc := range []struct {
		name string
		fA   types.Finding
		fB   types.Finding
	}{
		{
			name: "evidence_vs_minimal_fix_same_literal",
			fA:   types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/dispatcher.go:55", Summary: "Dispatcher emits the wrong status", Evidence: `Observed status="Ready"`},
			fB:   types.Finding{ID: "C-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/dispatcher.go:55", Summary: "Dispatcher emits the wrong status", MinimalFix: `Change to status="Ready"`},
		},
		{
			name: "evidence_vs_minimal_fix_different_literal",
			fA:   types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/dispatcher.go:55", Summary: "Dispatcher emits the wrong status", Evidence: `Observed status="Ready"`},
			fB:   types.Finding{ID: "C-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/dispatcher.go:55", Summary: "Dispatcher emits the wrong status", MinimalFix: `Change to status="ready"`},
		},
		{
			name: "evidence_vs_summary_different_literal",
			fA:   types.Finding{ID: "F-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/dispatcher.go:55", Summary: "Dispatcher emits the wrong status", Evidence: `Observed status="Ready"`},
			fB:   types.Finding{ID: "C-001", Stage: 3, Severity: types.SeverityHigh, Status: types.StatusOpen, Location: "internal/dispatcher.go:55", Summary: `Dispatcher emits wrong status="ready"`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			syn := SynthesizeMultiModelForWorkspace(
				map[string]*types.RoundResult{
					"claude": {Verdict: types.VerdictFail, Findings: []types.Finding{tc.fA}},
					"codex":  {Verdict: types.VerdictFail, Findings: []types.Finding{tc.fB}},
				},
				[]string{"claude", "codex"},
				nil,
				"",
				effModels,
			)
			for _, rel := range syn.AdvisoryLinks {
				if rel.RelationKind == types.RelationDuplicate || rel.RelationKind == types.RelationRefinement {
					t.Fatalf("%s: observation must never cross-match recommendation/summary as duplicate/refinement: %+v", tc.name, rel)
				}
			}
			if syn.AdvisoryLinks != nil {
				t.Fatalf("%s: expected unlinked (nil AdvisoryLinks), got %+v", tc.name, syn.AdvisoryLinks)
			}
		})
	}

	// 4. Buggy Summary (30s) corroborated by Summary (30s) + MinimalFix (60s) refines cleanly without self-conflict.
	synRefineFix := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "internal/retry.go:25",
					Summary:  "Retry timeout of 30s causes premature failure",
				}},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:         "C-001",
					Stage:      2,
					Severity:   types.SeverityHigh,
					Status:     types.StatusOpen,
					Location:   "internal/retry.go:25",
					Summary:    "Retry timeout of 30s causes premature failure",
					MinimalFix: "Increase retry timeout to 60s on outbound client",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synRefineFix.AdvisoryLinks) != 1 || synRefineFix.AdvisoryLinks[0].RelationKind != types.RelationRefinement {
		t.Fatalf("expected 1 RelationRefinement when second finding adds MinimalFix value, got %+v", synRefineFix.AdvisoryLinks)
	}
}

func TestSynthesizeAdvisoryDisambiguatedClaimIDs(t *testing.T) {
	effModels := map[string]string{
		"claude": "anthropic/claude-opus-4-6",
		"codex":  "openai/gpt-5.4",
	}

	// 1. Reviewer claude reuses F-001 across two distinct claims at adjacent lines (app.go:10 and app.go:11);
	//    codex corroborates ONLY the first (app.go:10). AdvisoryLinks MUST emit claude:F-001#1 (not bare
	//    claude:F-001 and not claude:F-001#2), while legacy fields remain bare claude:F-001.
	syn := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{
					{
						ID:       "F-001",
						Stage:    3,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "app.go:10",
						Summary:  "Missing nil check on session user in HandleAuth",
					},
					{
						ID:       "F-001",
						Stage:    3,
						Severity: types.SeverityMedium,
						Status:   types.StatusOpen,
						Location: "app.go:11",
						Summary:  "Unbounded slice allocation while parsing request headers",
					},
				},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "F-001",
					Stage:    3,
					Severity: types.SeverityCritical,
					Status:   types.StatusOpen,
					Location: "app.go:10",
					Summary:  "Missing nil guard on session user in HandleAuth",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(syn.AdvisoryLinks) != 1 {
		t.Fatalf("expected 1 advisory link, got %+v", syn.AdvisoryLinks)
	}
	rel := syn.AdvisoryLinks[0]
	if rel.RelationKind != types.RelationDuplicate {
		t.Fatalf("expected RelationDuplicate, got %+v", rel)
	}
	if !slices.Equal(rel.FindingIDs, []string{"claude:F-001#1", "codex:F-001"}) {
		t.Fatalf("AdvisoryLinks.FindingIDs = %v, want [claude:F-001#1 codex:F-001]", rel.FindingIDs)
	}
	// Legacy ConsensusIssues and PerModelResults must keep bare claude:F-001 unchanged.
	if len(syn.ConsensusIssues) != 1 || !slices.Contains(syn.ConsensusIssues[0].FindingIDs, "claude:F-001") {
		t.Fatalf("legacy ConsensusIssues altered: %+v", syn.ConsensusIssues)
	}
	if syn.PerModelResults["claude"].Findings[0].ID != "claude:F-001" || syn.PerModelResults["claude"].Findings[1].ID != "claude:F-001" {
		t.Fatalf("legacy PerModelResults Finding.ID altered: %+v", syn.PerModelResults["claude"].Findings)
	}

	// 2. Sequence numbering MUST follow original res.Findings order (matching collab.IngestRoundFindings),
	//    even when canonical location sorting places #2 before #1, and applies to RelationConflict too.
	synOrder := SynthesizeMultiModelForWorkspace(
		map[string]*types.RoundResult{
			"claude": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{
					{
						ID:       "claude:F-001",
						Stage:    2,
						Severity: types.SeverityMedium,
						Status:   types.StatusOpen,
						Location: "app.go:50",
						Summary:  "Unbounded buffer growth in flushQueue",
					},
					{
						ID:       "F-001",
						Stage:    2,
						Severity: types.SeverityHigh,
						Status:   types.StatusOpen,
						Location: "app.go:10",
						Summary:  "Publisher starts before subscriber",
					},
				},
			},
			"codex": {
				Verdict: types.VerdictFail,
				Findings: []types.Finding{{
					ID:       "C-001",
					Stage:    2,
					Severity: types.SeverityHigh,
					Status:   types.StatusOpen,
					Location: "app.go:10",
					Summary:  "Subscriber starts before publisher",
				}},
			},
		},
		[]string{"claude", "codex"},
		nil,
		"",
		effModels,
	)
	if len(synOrder.AdvisoryLinks) != 1 || synOrder.AdvisoryLinks[0].RelationKind != types.RelationConflict {
		t.Fatalf("expected 1 RelationConflict link, got %+v", synOrder.AdvisoryLinks)
	}
	if !slices.Equal(synOrder.AdvisoryLinks[0].FindingIDs, []string{"claude:F-001#2", "codex:C-001"}) {
		t.Fatalf("expected disambiguated second res.Findings claim claude:F-001#2, got %v", synOrder.AdvisoryLinks[0].FindingIDs)
	}
}
