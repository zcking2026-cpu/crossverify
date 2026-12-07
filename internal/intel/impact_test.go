package intel

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"crossverify/internal/types"
)

func impactTestBuildMultiPackageRepo(t *testing.T) (string, map[string]string) {
	t.Helper()
	ws := t.TempDir()
	files := map[string]string{
		"go.mod": `module example.com/demo

go 1.24

require (
	gopkg.in/yaml.v3 v3.0.1
)
`,
		"pkg/core/core.go": `package core

import (
	"net/http"
	"sync"

	"gopkg.in/yaml.v3"
)

// Account is the core exported data model persisted across services.
type Account struct {
	ID   string
	Name string
}

// Store defines the exported storage interface for accounts.
type Store interface {
	Load(id string) (*Account, error)
}

var storeMu sync.Mutex

// SaveAccount validates and persists an Account and exposes the HTTP API.
func SaveAccount(a *Account) error {
	storeMu.Lock()
	defer storeMu.Unlock()
	_ = yaml.Node{}
	http.HandleFunc("/v1/accounts", nil)
	return nil
}
`,
		"pkg/consumer/consumer.go": `package consumer

import "example.com/demo/pkg/core"

// SyncAccount delegates account persistence to pkg/core.
func SyncAccount(id string) error {
	return core.SaveAccount(&core.Account{ID: id})
}
`,
		"pkg/consumer/consumer_test.go": `package consumer

import "testing"

func TestSyncAccount(t *testing.T) {
	if err := SyncAccount("acc_1"); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
}
`,
		"pkg/cli/cli.go": `package cli

import (
	"flag"

	"example.com/demo/pkg/consumer"
)

// RunAccountsCLI runs the accounts subcommand.
func RunAccountsCLI(id string) error {
	_ = flag.NewFlagSet("accounts", flag.ContinueOnError)
	return consumer.SyncAccount(id)
}
`,
		"pkg/other/other.go": `package other

// Ping is an unrelated package function.
func Ping() string { return "pong" }
`,
		"README.md": `# Demo Platform

## Core Account Compatibility
- pkg/core Account schema and /v1/accounts HTTP API MUST remain backward compatible across releases.
`,
		".env": "OPENAI_API_KEY=sk-proj1234567890abcdef1234567890\n",
	}
	writeTestFiles(t, ws, files)
	return ws, files
}

func impactTestContains(items []string, substr string) bool {
	for _, it := range items {
		if strings.Contains(it, substr) {
			return true
		}
	}
	return false
}

func impactTestExact(items []string, want string) bool {
	for _, it := range items {
		if it == want {
			return true
		}
	}
	return false
}

func TestAnalyzeImpactMultiPackageGoRepo(t *testing.T) {
	ws, _ := impactTestBuildMultiPackageRepo(t)
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_impact_multi",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}
	if !g.Complete || g.HintOnly || !g.AuthoritativeEnumeration {
		t.Fatalf("expected complete authoritative graph, got Complete=%v HintOnly=%v AuthEnum=%v Warnings=%v",
			g.Complete, g.HintOnly, g.AuthoritativeEnumeration, g.Warnings)
	}

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	decCore := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_core_compat",
		AuditID:   "aud_prev_1",
		Outcome:   types.DecisionAccept,
		Rationale: "PRIVATE UNVERIFIED RATIONALE MUST NEVER LEAK",
		CreatedAt: now,
	})
	decOther := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_other_unrelated",
		AuditID:   "aud_prev_2",
		Outcome:   types.DecisionAccept,
		Rationale: "Unrelated package decision",
		CreatedAt: now,
	})
	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:       "decision",
			Decision:   &decCore,
			RawPaths:   []string{"pkg/core/core.go:11"},
			RecordedAt: now,
		},
		{
			Kind:       "decision",
			Decision:   &decOther,
			RawPaths:   []string{"pkg/other/other.go:3"},
			RecordedAt: now,
		},
		{
			Kind:               "finding",
			SourceAuditID:      "aud_prev_1",
			CanonicalID:        "fnd:r1:gpt:F-2#1",
			StatusOrOutcome:    "OPEN",
			Severity:           "HIGH",
			RevisionOrSnapshot: "snap_1",
			RawPaths:           []string{"pkg/consumer/consumer.go:6"},
			RecordedAt:         now,
		},
		{
			Kind:               "task",
			SourceAuditID:      "aud_prev_1",
			CanonicalID:        "tsk_core_tests",
			StatusOrOutcome:    string(types.TaskInProgress),
			RevisionOrSnapshot: "rev_1",
			RawPaths:           []string{"pkg/core/core.go"},
			RecordedAt:         now,
		},
	})

	secretInProposal := "sk-proj1234567890abcdef1234567890"
	report, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:      []string{"pkg/core/core.go"},
		ProposedChange:   "Rename Account fields and remove /v1/accounts endpoint in pkg/core (key=" + secretInProposal + ")",
		MaxDepth:         3,
		CrossSessionRefs: crossRefs,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact: %v", err)
	}

	// Freshness invariants.
	if !report.ClosureVerified {
		t.Fatalf("expected ClosureVerified=true, got false (stale=%v warnings=%v)", report.StalePaths, report.Warnings)
	}
	if report.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=false, got true (stale=%v warnings=%v)", report.StalePaths, report.Warnings)
	}
	if len(report.StalePaths) != 0 {
		t.Fatalf("expected no StalePaths, got %v", report.StalePaths)
	}
	if report.GeneratedAt.IsZero() {
		t.Fatalf("expected non-zero GeneratedAt")
	}

	// Secret redaction check across entire marshaled report.
	rawJSON, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("marshal report: %v", err)
	}
	rawStr := string(rawJSON)
	if strings.Contains(rawStr, secretInProposal) {
		t.Fatalf("secret leaked into SystemImpactReport JSON")
	}
	if strings.Contains(rawStr, "PRIVATE UNVERIFIED RATIONALE") {
		t.Fatalf("unverified decision rationale leaked into SystemImpactReport JSON")
	}
	if strings.Contains(rawStr, ".env") {
		t.Fatalf("denied .env path leaked into SystemImpactReport JSON")
	}

	// Verify all 9 dimensions are populated with canonical dimension names and valid severities/tiers.
	allDims := []struct {
		wantName string
		dim      types.ImpactDimensionDetail
	}{
		{"related_modules", report.RelatedModules},
		{"public_interfaces", report.PublicInterfaces},
		{"existing_behavior", report.ExistingBehavior},
		{"data_structures", report.DataStructures},
		{"dependencies", report.Dependencies},
		{"affected_tests", report.AffectedTests},
		{"performance", report.Performance},
		{"user_experience", report.UserExperience},
		{"backward_compatibility", report.BackwardCompatibility},
	}
	for _, d := range allDims {
		if d.dim.Dimension != d.wantName {
			t.Errorf("dimension name = %q, want %q", d.dim.Dimension, d.wantName)
		}
		if d.dim.Summary == "" {
			t.Errorf("dimension %q has empty summary", d.wantName)
		}
		if d.dim.Severity != "low" && d.dim.Severity != "medium" && d.dim.Severity != "high" {
			t.Errorf("dimension %q invalid severity %q", d.wantName, d.dim.Severity)
		}
		if !d.dim.EpistemicTier.IsValid() {
			t.Errorf("dimension %q invalid epistemic tier %q", d.wantName, d.dim.EpistemicTier)
		}
	}

	// 1. RelatedModules: transitive blast radius pkg/core, pkg/consumer, pkg/cli (not pkg/other).
	for _, wantMod := range []string{"pkg/core", "pkg/consumer", "pkg/cli"} {
		if !impactTestExact(report.RelatedModules.AffectedItems, wantMod) {
			t.Errorf("RelatedModules missing %q: %v", wantMod, report.RelatedModules.AffectedItems)
		}
	}
	if impactTestExact(report.RelatedModules.AffectedItems, "pkg/other") {
		t.Errorf("RelatedModules must not include unrelated pkg/other: %v", report.RelatedModules.AffectedItems)
	}
	if report.RelatedModules.EpistemicTier != types.EpistemicInferred || report.RelatedModules.Stale {
		t.Errorf("RelatedModules traversing name-resolved EdgeCalls expected INFERRED & Stale=false, got tier=%s stale=%v",
			report.RelatedModules.EpistemicTier, report.RelatedModules.Stale)
	}

	// 2. PublicInterfaces: exported functions & API in target + directly impacted module.
	if !impactTestContains(report.PublicInterfaces.AffectedItems, "SaveAccount") ||
		!impactTestContains(report.PublicInterfaces.AffectedItems, "/v1/accounts") ||
		!impactTestContains(report.PublicInterfaces.AffectedItems, "SyncAccount") {
		t.Errorf("PublicInterfaces missing expected symbols: %v", report.PublicInterfaces.AffectedItems)
	}
	if report.PublicInterfaces.EpistemicTier != types.EpistemicConfirmed || report.PublicInterfaces.Stale {
		t.Errorf("PublicInterfaces expected CONFIRMED & Stale=false, got tier=%s stale=%v",
			report.PublicInterfaces.EpistemicTier, report.PublicInterfaces.Stale)
	}

	// 3. ExistingBehavior: modules + cross-session refs (excluding unrelated pkg/other).
	if !impactTestContains(report.ExistingBehavior.AffectedItems, "dec_core_compat") ||
		!impactTestContains(report.ExistingBehavior.AffectedItems, "fnd:r1:gpt:F-2#1") {
		t.Errorf("ExistingBehavior missing expected cross-session refs: %v", report.ExistingBehavior.AffectedItems)
	}
	if report.ExistingBehavior.EpistemicTier != types.EpistemicInferred {
		t.Errorf("ExistingBehavior expected INFERRED, got %s", report.ExistingBehavior.EpistemicTier)
	}

	// 4. DataStructures: exported Account & Store.
	if !impactTestContains(report.DataStructures.AffectedItems, "Account") ||
		!impactTestContains(report.DataStructures.AffectedItems, "Store") {
		t.Errorf("DataStructures missing Account/Store: %v", report.DataStructures.AffectedItems)
	}
	if report.DataStructures.EpistemicTier != types.EpistemicConfirmed || report.DataStructures.Stale {
		t.Errorf("DataStructures expected CONFIRMED & Stale=false, got tier=%s stale=%v",
			report.DataStructures.EpistemicTier, report.DataStructures.Stale)
	}

	// 5. Dependencies: internal imports + external/manifest gopkg.in/yaml.v3.
	if !impactTestContains(report.Dependencies.AffectedItems, "pkg/consumer -> pkg/core") ||
		!impactTestContains(report.Dependencies.AffectedItems, "pkg/cli -> pkg/consumer") ||
		!impactTestContains(report.Dependencies.AffectedItems, "gopkg.in/yaml.v3") {
		t.Errorf("Dependencies missing expected links/deps: %v", report.Dependencies.AffectedItems)
	}

	// 6. AffectedTests: lists pkg/consumer TestSyncAccount + warning for untested impacted modules.
	if !impactTestContains(report.AffectedTests.AffectedItems, "TestSyncAccount") ||
		!impactTestContains(report.AffectedTests.AffectedItems, "pkg/consumer/consumer_test.go") {
		t.Errorf("AffectedTests missing pkg/consumer test: %v", report.AffectedTests.AffectedItems)
	}
	if report.AffectedTests.EpistemicTier != types.EpistemicInferred || report.AffectedTests.Stale {
		t.Errorf("AffectedTests with symbol-level EdgeTests/EdgeCalls expected INFERRED & Stale=false, got tier=%s stale=%v",
			report.AffectedTests.EpistemicTier, report.AffectedTests.Stale)
	}
	if !impactTestContains(report.Warnings, "zero indexed tests") {
		t.Errorf("expected warning for impacted modules with zero tests, got %v", report.Warnings)
	}

	// 7. Performance: heuristic/structural -> INFERRED or SPECULATIVE (never CONFIRMED).
	if report.Performance.EpistemicTier != types.EpistemicInferred && report.Performance.EpistemicTier != types.EpistemicSpeculative {
		t.Errorf("Performance must be INFERRED or SPECULATIVE, got %s", report.Performance.EpistemicTier)
	}

	// 8. UserExperience: INFERRED, includes /v1/accounts, pkg/cli, accounts subcommand, README.
	if report.UserExperience.EpistemicTier != types.EpistemicInferred {
		t.Errorf("UserExperience expected INFERRED, got %s", report.UserExperience.EpistemicTier)
	}
	if !impactTestContains(report.UserExperience.AffectedItems, "/v1/accounts") ||
		!impactTestContains(report.UserExperience.AffectedItems, "pkg/cli") {
		t.Errorf("UserExperience missing API/CLI surface: %v", report.UserExperience.AffectedItems)
	}

	// 9. BackwardCompatibility: high severity, INFERRED, flags exported Account & /v1/accounts.
	if report.BackwardCompatibility.Severity != "high" {
		t.Errorf("BackwardCompatibility expected high severity, got %q", report.BackwardCompatibility.Severity)
	}
	if report.BackwardCompatibility.EpistemicTier != types.EpistemicInferred {
		t.Errorf("BackwardCompatibility expected INFERRED, got %s", report.BackwardCompatibility.EpistemicTier)
	}
	if !impactTestContains(report.BackwardCompatibility.AffectedItems, "Account") ||
		!impactTestContains(report.BackwardCompatibility.AffectedItems, "/v1/accounts") {
		t.Errorf("BackwardCompatibility missing exported Account/API: %v", report.BackwardCompatibility.AffectedItems)
	}

	// RequirementConflicts: both cross-session decision ref AND README doc requirement.
	foundDecisionConflict := false
	foundDocConflict := false
	for _, c := range report.RequirementConflicts {
		if c.EpistemicTier != types.EpistemicInferred {
			t.Errorf("RequirementConflict %s expected INFERRED, got %s", c.ID, c.EpistemicTier)
		}
		if c.SourceKind == "cross_session_decision" && c.ReferenceID == "dec_core_compat" {
			foundDecisionConflict = true
			if !strings.Contains(c.Summary, "aud_prev_1") ||
				!strings.Contains(c.Summary, decCore.RecordDigest) ||
				!strings.Contains(c.Summary, "pkg/core/core.go") {
				t.Errorf("decision conflict missing required structured fields: %+v", c)
			}
		}
		if c.SourceKind == "documentation" && impactTestContains(c.EvidenceRefs, "README.md") {
			foundDocConflict = true
		}
	}
	if !foundDecisionConflict {
		t.Errorf("expected cross-session decision conflict for dec_core_compat, got %+v", report.RequirementConflicts)
	}
	if !foundDocConflict {
		t.Errorf("expected documentation requirement conflict from README.md, got %+v", report.RequirementConflicts)
	}

	// CrossSessionRefs filtered strictly to blast radius (dec_other_unrelated excluded).
	if len(report.CrossSessionRefs) != 3 {
		t.Fatalf("expected 3 blast-scoped CrossSessionRefs, got %d: %+v", len(report.CrossSessionRefs), report.CrossSessionRefs)
	}
	for _, r := range report.CrossSessionRefs {
		if r.CanonicalID == "dec_other_unrelated" {
			t.Errorf("unrelated cross-session ref dec_other_unrelated should not be in blast scope")
		}
	}

	// SimplificationOpportunities: detects thin pass-through pkg/consumer wrapper.
	if len(report.SimplificationOpportunities) == 0 {
		t.Errorf("expected at least one structural simplification opportunity (e.g. thin pass-through pkg/consumer)")
	}

	// MaxDepth=1 limits reverse blast radius to direct importer pkg/consumer (excludes transitive pkg/cli).
	shallow, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths: []string{"pkg/core/core.go"},
		MaxDepth:    1,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact shallow: %v", err)
	}
	if !impactTestExact(shallow.RelatedModules.AffectedItems, "pkg/core") ||
		!impactTestExact(shallow.RelatedModules.AffectedItems, "pkg/consumer") ||
		impactTestExact(shallow.RelatedModules.AffectedItems, "pkg/cli") {
		t.Fatalf("MaxDepth=1 expected [pkg/consumer pkg/core] without pkg/cli, got %v", shallow.RelatedModules.AffectedItems)
	}
}

func TestAnalyzeImpactFullScopeDriftDowngradesExhaustive(t *testing.T) {
	// Use an import-only Go workspace (no name-resolved EdgeCalls or symbol EdgeTests)
	// so clean exhaustive baseline is CONFIRMED and disk drift cleanly downgrades CONFIRMED -> INFERRED.
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/demo\n\ngo 1.24\n",
		"pkg/core/core.go": `package core

type Account struct {
	ID string
}

func SaveAccount(a *Account) error { return nil }
`,
		"pkg/consumer/consumer.go": `package consumer

import "example.com/demo/pkg/core"

type ConsumerAccount struct {
	Core core.Account
}
`,
		"pkg/consumer/consumer_test.go": `package consumer

import "testing"

func TestConsumer(t *testing.T) {}
`,
		"pkg/other/other.go": `package other

func Ping() string { return "pong" }
`,
	})
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_impact_drift",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Baseline: clean graph -> RelatedModules & AffectedTests are CONFIRMED.
	baseReport, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"pkg/core/core.go"},
		ProposedChange: "Modify Account struct",
	})
	if err != nil {
		t.Fatalf("baseline AnalyzeImpact: %v", err)
	}
	if baseReport.InventoryDrifted || !baseReport.ClosureVerified {
		t.Fatalf("expected clean baseline, got ClosureVerified=%v InventoryDrifted=%v",
			baseReport.ClosureVerified, baseReport.InventoryDrifted)
	}
	if baseReport.RelatedModules.EpistemicTier != types.EpistemicConfirmed || baseReport.AffectedTests.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected CONFIRMED exhaustive dims on clean repo, got related=%s tests=%s",
			baseReport.RelatedModules.EpistemicTier, baseReport.AffectedTests.EpistemicTier)
	}

	// F-004 Full-Scope Drift Test: edit previously unrelated indexed Go file pkg/other/other.go
	// to add an import of pkg/core WITHOUT re-syncing g!
	writeTestFiles(t, ws, map[string]string{
		"pkg/other/other.go": `package other

import "example.com/demo/pkg/core"

// Ping now touches pkg/core without graph re-sync.
func Ping() string {
	_ = core.Account{}
	return "pong"
}
`,
	})

	drifted, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"pkg/core/core.go"},
		ProposedChange: "Modify Account struct",
	})
	if err != nil {
		t.Fatalf("drifted AnalyzeImpact: %v", err)
	}
	if !drifted.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=true after unrelated file drift")
	}
	if !impactTestExact(drifted.StalePaths, "pkg/other/other.go") {
		t.Fatalf("expected pkg/other/other.go in StalePaths, got %v", drifted.StalePaths)
	}
	if drifted.RelatedModules.EpistemicTier != types.EpistemicInferred || !drifted.RelatedModules.Stale {
		t.Fatalf("expected RelatedModules downgraded to INFERRED & Stale=true, got tier=%s stale=%v",
			drifted.RelatedModules.EpistemicTier, drifted.RelatedModules.Stale)
	}
	if drifted.AffectedTests.EpistemicTier != types.EpistemicInferred || !drifted.AffectedTests.Stale {
		t.Fatalf("expected AffectedTests downgraded to INFERRED & Stale=true, got tier=%s stale=%v",
			drifted.AffectedTests.EpistemicTier, drifted.AffectedTests.Stale)
	}
	if !impactTestContains(drifted.Warnings, "drifted") || !impactTestContains(drifted.Warnings, "downgraded") {
		t.Fatalf("expected explicit drift & downgrade warnings, got %v", drifted.Warnings)
	}
	// Positive facts in unchanged Go AST target files remain CONFIRMED.
	if drifted.DataStructures.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected unchanged target DataStructures positive fact to remain CONFIRMED, got %s", drifted.DataStructures.EpistemicTier)
	}

	// Mutating target pkg/core/core.go directly MUST also downgrade positive facts to INFERRED + Stale.
	writeTestFiles(t, ws, map[string]string{
		"pkg/core/core.go": "package core\ntype Account struct { ID string; Extra int }\n",
	})
	targetDrifted, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"pkg/core/core.go"},
		ProposedChange: "Modify Account struct",
	})
	if err != nil {
		t.Fatalf("targetDrifted AnalyzeImpact: %v", err)
	}
	if targetDrifted.ClosureVerified {
		t.Fatalf("expected ClosureVerified=false when target file mutated")
	}
	if targetDrifted.PublicInterfaces.EpistemicTier != types.EpistemicInferred || !targetDrifted.PublicInterfaces.Stale {
		t.Fatalf("expected PublicInterfaces downgraded on target mutation, got tier=%s stale=%v",
			targetDrifted.PublicInterfaces.EpistemicTier, targetDrifted.PublicInterfaces.Stale)
	}
	if targetDrifted.DataStructures.EpistemicTier != types.EpistemicInferred || !targetDrifted.DataStructures.Stale {
		t.Fatalf("expected DataStructures downgraded on target mutation, got tier=%s stale=%v",
			targetDrifted.DataStructures.EpistemicTier, targetDrifted.DataStructures.Stale)
	}
}

func TestAnalyzeImpactDenyPolicyAndEscapingTargets(t *testing.T) {
	ws, _ := impactTestBuildMultiPackageRepo(t)
	writeTestFiles(t, ws, map[string]string{
		"pkg/private/priv.go": `package private

import "example.com/demo/pkg/core"

// SecretSync touches core from a module that will be denied by tightened policy.
func SecretSync() error {
	return core.SaveAccount(&core.Account{ID: "x"})
}
`,
	})

	// Initial sync with default deny policy (pkg/private/priv.go gets indexed).
	sbLoose := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sbLoose, nil, SyncOptions{
		WorkspaceHash: "ws_impact_deny",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph loose: %v", err)
	}
	if _, ok := g.Files["pkg/private/priv.go"]; !ok {
		t.Fatalf("expected pkg/private/priv.go indexed before policy tightening")
	}

	// Tightened sandbox denies pkg/private/*.
	sbStrict := newTestSandbox(t, ws, []string{"pkg/private/*"})

	// 1. Target matching .env -> rejected!
	if _, err := AnalyzeImpact(sbStrict, g, ImpactOptions{
		TargetPaths: []string{".env"},
	}); err == nil {
		t.Fatalf("expected error for sensitive .env target")
	}

	// 2. Escaping target ../outside -> rejected!
	if _, err := AnalyzeImpact(sbStrict, g, ImpactOptions{
		TargetPaths: []string{"../outside.go"},
	}); err == nil {
		t.Fatalf("expected error for escaping ../outside.go target")
	}

	// 3. Target matching tightened custom deny glob -> rejected!
	if _, err := AnalyzeImpact(sbStrict, g, ImpactOptions{
		TargetPaths: []string{"pkg/private/priv.go"},
	}); err == nil {
		t.Fatalf("expected error for tightened denied target pkg/private/priv.go")
	}

	// 4. Analyze pkg/core/core.go under tightened sandbox with stale graph containing pkg/private/priv.go
	// AND synthetic tainted CrossSessionRefs: denied paths must NEVER appear anywhere in the report!
	taintedRefs := []types.CrossSessionRef{
		{
			Kind:          "decision",
			SourceAuditID: "aud_tainted",
			CanonicalID:   "dec_tainted_env",
			RecordDigest:  strings.Repeat("a", 64),
			DigestKind:    DigestKindStoredRecord,
			SafePaths:     []string{".env"},
		},
		{
			Kind:          "finding",
			SourceAuditID: "aud_tainted",
			CanonicalID:   "fnd_tainted_priv",
			RecordDigest:  strings.Repeat("b", 64),
			DigestKind:    DigestKindProjectionReference,
			SafePaths:     []string{"pkg/private/priv.go"},
		},
	}
	report, err := AnalyzeImpact(sbStrict, g, ImpactOptions{
		TargetPaths:      []string{"pkg/core/core.go"},
		ProposedChange:   "Change Account",
		CrossSessionRefs: taintedRefs,
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact strict: %v", err)
	}
	if !report.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=true when deny policy tightened since graph sync")
	}
	raw, _ := json.Marshal(report)
	rawStr := string(raw)
	for _, forbidden := range []string{".env", "pkg/private/priv.go", "pkg/private", "dec_tainted_env", "fnd_tainted_priv"} {
		if strings.Contains(rawStr, forbidden) {
			t.Fatalf("denied/tainted value %q leaked into report JSON: %s", forbidden, rawStr)
		}
	}
}

func TestAnalyzeImpactProposalMatchingValidationAndHeuristicCap(t *testing.T) {
	ws, _ := impactTestBuildMultiPackageRepo(t)
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_impact_match",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Input validation errors.
	if _, err := AnalyzeImpact(nil, g, ImpactOptions{TargetPaths: []string{"pkg/core/core.go"}}); err == nil {
		t.Fatalf("expected error for nil sandbox")
	}
	if _, err := AnalyzeImpact(sb, nil, ImpactOptions{TargetPaths: []string{"pkg/core/core.go"}}); err == nil {
		t.Fatalf("expected error for nil graph")
	}
	if _, err := AnalyzeImpact(sb, g, ImpactOptions{}); err == nil {
		t.Fatalf("expected error when both TargetPaths and ProposedChange are empty")
	}

	// ProposedChange-only mode (TargetPaths empty) matches pkg/core/core.go deterministically.
	report, err := AnalyzeImpact(sb, g, ImpactOptions{
		ProposedChange: "Rename Account struct and SaveAccount in core",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact proposal-only: %v", err)
	}
	if !impactTestExact(report.TargetPaths, "pkg/core/core.go") {
		t.Fatalf("expected proposal matching to resolve pkg/core/core.go, got %v", report.TargetPaths)
	}
	if !impactTestExact(report.RelatedModules.AffectedItems, "pkg/consumer") ||
		!impactTestExact(report.RelatedModules.AffectedItems, "pkg/cli") {
		t.Fatalf("expected transitive blast radius from proposal-matched target, got %v", report.RelatedModules.AffectedItems)
	}

	// Heuristic (TypeScript) workspace: positive facts & exhaustive dims must NEVER reach CONFIRMED.
	tsWS := t.TempDir()
	writeTestFiles(t, tsWS, map[string]string{
		"src/core/model.ts": `export interface OrderDTO { id: string; }
export function saveOrder(o: OrderDTO) { return o; }
`,
		"src/api/routes.ts": `import { saveOrder } from '../core/model';
export function handleOrder() { return saveOrder({ id: '1' }); }
app.post('/v1/orders', handleOrder);
`,
	})
	tsSB := newTestSandbox(t, tsWS, nil)
	tsG, err := SyncGraph(context.Background(), tsSB, nil, SyncOptions{
		WorkspaceHash: "ws_ts",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph ts: %v", err)
	}
	tsReport, err := AnalyzeImpact(tsSB, tsG, ImpactOptions{
		TargetPaths:    []string{"src/core/model.ts"},
		ProposedChange: "Change OrderDTO",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact ts: %v", err)
	}
	if tsReport.RelatedModules.EpistemicTier != types.EpistemicInferred ||
		tsReport.PublicInterfaces.EpistemicTier != types.EpistemicInferred ||
		tsReport.DataStructures.EpistemicTier != types.EpistemicInferred ||
		tsReport.AffectedTests.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected all regex_heuristic dimensions capped at INFERRED, got related=%s pub=%s ds=%s tests=%s",
			tsReport.RelatedModules.EpistemicTier, tsReport.PublicInterfaces.EpistemicTier,
			tsReport.DataStructures.EpistemicTier, tsReport.AffectedTests.EpistemicTier)
	}
}

func TestBuildAndMergeModelImpactSecurityAndEpistemicInvariants(t *testing.T) {
	ws, _ := impactTestBuildMultiPackageRepo(t)
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_impact_merge",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	// Mutate pkg/other/other.go so base has InventoryDrifted=true and RelatedModules=INFERRED,
	// and mutate pkg/core/core.go? Keep base drifted so ClosureVerified=false too for strong override testing.
	writeTestFiles(t, ws, map[string]string{
		"pkg/other/other.go": "package other\nfunc Ping() string { return \"changed\" }\n",
	})
	base, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"pkg/core/core.go"},
		ProposedChange: "Rename Account fields with secret ghp_1234567890abcdef1234567890",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact base: %v", err)
	}
	// Simulate base having ClosureVerified=false and InventoryDrifted=true.
	base.ClosureVerified = false
	base.InventoryDrifted = true
	base.StalePaths = []string{"pkg/other/other.go"}

	// BuildImpactModelPrompt must be redacted and deny-filtered.
	sysPrompt, userPrompt := BuildImpactModelPrompt(base, g)
	if sysPrompt == "" || userPrompt == "" {
		t.Fatalf("expected non-empty model prompts")
	}
	combinedPrompt := sysPrompt + "\n" + userPrompt
	if strings.Contains(combinedPrompt, "ghp_1234567890abcdef1234567890") {
		t.Fatalf("secret leaked into BuildImpactModelPrompt output")
	}
	if strings.Contains(combinedPrompt, ".env") {
		t.Fatalf("denied .env leaked into BuildImpactModelPrompt output")
	}
	if !strings.Contains(sysPrompt, "JSON") || !strings.Contains(sysPrompt, "INFERRED") {
		t.Fatalf("expected systemPrompt to specify JSON schema and INFERRED epistemic cap")
	}

	// Snapshot base JSON before merge to verify MergeModelImpact never mutates base.
	baseSnapBefore, _ := json.Marshal(base)

	modelSecret := "sk-proj9876543210fedcba9876543210"
	rawModelJSON := "```json\n" + `{
  "closure_verified": true,
  "inventory_drifted": false,
  "stale_paths": [],
  "dimension_updates": {
    "related_modules": {
      "summary": "Core change propagates across consumer and cli (token ` + modelSecret + `).",
      "epistemic_tier": "CONFIRMED",
      "evidence_refs": ["pkg/core/core.go"]
    },
    "performance": {
      "summary": "Lock contention on storeMu could rise under concurrent saves.",
      "severity": "high",
      "epistemic_tier": "CONFIRMED",
      "affected_items": ["storeMu lock contention"],
      "evidence_refs": ["pkg/core/core.go:24"]
    },
    "backward_compatibility": {
      "summary": "Tainted claim referencing .env must be rejected.",
      "severity": "high",
      "epistemic_tier": "CONFIRMED",
      "evidence_refs": [".env"]
    },
    "user_experience": {
      "summary": "Tainted affected item referencing .env must be rejected.",
      "affected_items": [".env"],
      "evidence_refs": ["pkg/cli/cli.go"]
    }
  },
  "requirement_conflicts": [
    {
      "id": "conflict:denied_env",
      "summary": "Denied file conflict",
      "evidence_refs": [".env"],
      "epistemic_tier": "CONFIRMED"
    },
    {
      "id": "conflict:unindexed_ghost",
      "summary": "Unindexed file conflict",
      "evidence_refs": ["pkg/ghost/ghost.go:1"],
      "epistemic_tier": "CONFIRMED"
    },
    {
      "id": "conflict:valid_model",
      "summary": "Removing /v1/accounts breaks external HTTP callers (token ` + modelSecret + `).",
      "source_kind": "cross_session_decision",
      "reference_id": "forged_ref",
      "evidence_refs": ["pkg/core/core.go:28"],
      "epistemic_tier": "CONFIRMED"
    }
  ],
  "simplification_opportunities": [
    {
      "id": "simplify:denied_env",
      "summary": "Denied simplification",
      "affected_paths": [".env"],
      "epistemic_tier": "CONFIRMED"
    },
    {
      "id": "simplify:valid_model",
      "summary": "Inline trivial consumer wrapper if CLI can call core directly.",
      "affected_paths": ["pkg/consumer/consumer.go"],
      "expected_benefit": "Removes redundant forwarding hop",
      "epistemic_tier": "CONFIRMED"
    }
  ]
}` + "\n```"

	merged, err := MergeModelImpact(base, rawModelJSON, sb, g)
	if err != nil {
		t.Fatalf("MergeModelImpact: %v", err)
	}

	// Base must not be mutated.
	baseSnapAfter, _ := json.Marshal(base)
	if string(baseSnapBefore) != string(baseSnapAfter) {
		t.Fatalf("MergeModelImpact mutated base report in place")
	}

	// Freshness invariants must NEVER be overridden.
	if merged.ClosureVerified != false {
		t.Fatalf("MergeModelImpact overrode ClosureVerified to true")
	}
	if merged.InventoryDrifted != true {
		t.Fatalf("MergeModelImpact overrode InventoryDrifted to false")
	}
	if len(merged.StalePaths) != 1 || merged.StalePaths[0] != "pkg/other/other.go" {
		t.Fatalf("MergeModelImpact overrode StalePaths: %v", merged.StalePaths)
	}

	// Epistemic tier must NEVER be upgraded to CONFIRMED.
	if merged.RelatedModules.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("MergeModelImpact promoted RelatedModules to CONFIRMED")
	}
	if merged.Performance.EpistemicTier == types.EpistemicConfirmed {
		t.Fatalf("MergeModelImpact promoted Performance to CONFIRMED")
	}
	if merged.Performance.Severity != "high" || !impactTestContains(merged.Performance.AffectedItems, "storeMu lock contention") {
		t.Fatalf("expected valid performance enrichment merged, got %+v", merged.Performance)
	}

	// Tainted dimension updates must be rejected cleanly.
	if strings.Contains(merged.BackwardCompatibility.Summary, "Tainted claim") {
		t.Fatalf("denied-path backward_compatibility update was not rejected")
	}
	if strings.Contains(merged.UserExperience.Summary, "Tainted affected item") {
		t.Fatalf("denied-path user_experience update was not rejected")
	}

	// Valid conflict merged with INFERRED tier and non-spoofed model_analysis source kind; denied/ghost rejected.
	foundValidConflict := false
	for _, c := range merged.RequirementConflicts {
		if c.ID == "conflict:denied_env" || c.ID == "conflict:unindexed_ghost" {
			t.Fatalf("denied/unindexed model conflict was not rejected: %+v", c)
		}
		if c.ID == "conflict:valid_model" {
			foundValidConflict = true
			if c.EpistemicTier != types.EpistemicInferred {
				t.Errorf("model conflict must be capped at INFERRED, got %s", c.EpistemicTier)
			}
			if c.SourceKind != "model_analysis" {
				t.Errorf("model conflict must not spoof source_kind, got %q", c.SourceKind)
			}
			if !impactTestExact(c.EvidenceRefs, "pkg/core/core.go:28") {
				t.Errorf("unexpected conflict evidence_refs: %v", c.EvidenceRefs)
			}
		}
	}
	if !foundValidConflict {
		t.Fatalf("expected conflict:valid_model to be merged, got %+v", merged.RequirementConflicts)
	}

	// Valid simplification merged with INFERRED tier; denied rejected.
	foundValidSimp := false
	for _, s := range merged.SimplificationOpportunities {
		if s.ID == "simplify:denied_env" {
			t.Fatalf("denied simplification was not rejected: %+v", s)
		}
		if s.ID == "simplify:valid_model" {
			foundValidSimp = true
			if s.EpistemicTier != types.EpistemicInferred {
				t.Errorf("model simplification must be capped at INFERRED, got %s", s.EpistemicTier)
			}
		}
	}
	if !foundValidSimp {
		t.Fatalf("expected simplify:valid_model to be merged, got %+v", merged.SimplificationOpportunities)
	}

	// Redaction + zero denied paths across entire merged JSON.
	mergedRaw, _ := json.Marshal(merged)
	mergedStr := string(mergedRaw)
	if strings.Contains(mergedStr, modelSecret) {
		t.Fatalf("model secret leaked into merged report JSON")
	}
	if strings.Contains(mergedStr, ".env") || strings.Contains(mergedStr, "pkg/ghost/ghost.go") {
		t.Fatalf("denied/unindexed path leaked into merged report JSON: %s", mergedStr)
	}

	// Error cases for MergeModelImpact.
	if _, err := MergeModelImpact(base, "", sb, g); err == nil {
		t.Fatalf("expected error on empty JSON")
	}
	if _, err := MergeModelImpact(base, "{not json", sb, g); err == nil {
		t.Fatalf("expected error on malformed JSON")
	}
	if _, err := MergeModelImpact(base, `{} {"extra":1}`, sb, g); err == nil {
		t.Fatalf("expected error on trailing JSON tokens")
	}
	if _, err := MergeModelImpact(base, `[]`, sb, g); err == nil {
		t.Fatalf("expected error on JSON array")
	}
	if _, err := MergeModelImpact(base, `{}`, nil, g); err == nil {
		t.Fatalf("expected error on nil sandbox")
	}
	if _, err := MergeModelImpact(base, `{}`, sb, nil); err == nil {
		t.Fatalf("expected error on nil graph")
	}

	// Adding new unverified affected_items to a CONFIRMED dimension must downgrade it to INFERRED,
	// and escaping ../outside.go items must be rejected cleanly.
	confirmedBase := types.CloneSystemImpactReport(base)
	confirmedBase.PublicInterfaces.EpistemicTier = types.EpistemicConfirmed
	confirmedBase.DataStructures.EpistemicTier = types.EpistemicConfirmed
	mergedDowngrade, err := MergeModelImpact(confirmedBase, `{
  "dimension_updates": {
    "public_interfaces": {
      "affected_items": ["model_hypothesized_endpoint"],
      "evidence_refs": ["pkg/core/core.go"]
    },
    "data_structures": {
      "affected_items": ["leak (../outside.go)"],
      "evidence_refs": ["pkg/core/core.go"]
    }
  }
}`, sb, g)
	if err != nil {
		t.Fatalf("MergeModelImpact downgrade check: %v", err)
	}
	if mergedDowngrade.PublicInterfaces.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected CONFIRMED PublicInterfaces to downgrade to INFERRED on model-added item, got %s",
			mergedDowngrade.PublicInterfaces.EpistemicTier)
	}
	if impactTestContains(mergedDowngrade.DataStructures.AffectedItems, "../outside.go") {
		t.Fatalf("escaping path in affected_items was not rejected: %v", mergedDowngrade.DataStructures.AffectedItems)
	}
}

func TestAnalyzeImpactSimplificationHighFanOutAndMonolith(t *testing.T) {
	ws := t.TempDir()
	var monolithBody strings.Builder
	monolithBody.WriteString("package hub\n\nimport (\n")
	for i := 1; i <= 5; i++ {
		monolithBody.WriteString("\t\"example.com/big/pkg/dep" + string(rune('0'+i)) + "\"\n")
	}
	monolithBody.WriteString(")\n\n")
	for i := 1; i <= 13; i++ {
		name := "Op" + string(rune('A'+i-1))
		monolithBody.WriteString("func " + name + "() int {\n")
		if i <= 5 {
			monolithBody.WriteString("\treturn dep" + string(rune('0'+i)) + ".Val()\n")
		} else {
			monolithBody.WriteString("\treturn 1\n")
		}
		monolithBody.WriteString("}\n\n")
	}

	files := map[string]string{
		"go.mod":          "module example.com/big\n\ngo 1.24\n",
		"pkg/hub/hub.go":  monolithBody.String(),
		"pkg/dep1/dep.go": "package dep1\nfunc Val() int { return 1 }\n",
		"pkg/dep2/dep.go": "package dep2\nfunc Val() int { return 2 }\n",
		"pkg/dep3/dep.go": "package dep3\nfunc Val() int { return 3 }\n",
		"pkg/dep4/dep.go": "package dep4\nfunc Val() int { return 4 }\n",
		"pkg/dep5/dep.go": "package dep5\nfunc Val() int { return 5 }\n",
	}
	writeTestFiles(t, ws, files)
	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_big",
		VerifyContent: true,
	})
	if err != nil {
		t.Fatalf("SyncGraph: %v", err)
	}

	report, err := AnalyzeImpact(sb, g, ImpactOptions{
		TargetPaths:    []string{"pkg/hub/hub.go"},
		ProposedChange: "Refactor hub",
	})
	if err != nil {
		t.Fatalf("AnalyzeImpact: %v", err)
	}
	foundFanOut := false
	foundMonolith := false
	for _, opp := range report.SimplificationOpportunities {
		if strings.HasPrefix(opp.ID, "simplify:fanout:") {
			foundFanOut = true
		}
		if strings.HasPrefix(opp.ID, "simplify:monolith:") {
			foundMonolith = true
		}
		if opp.EpistemicTier != types.EpistemicInferred {
			t.Errorf("SimplificationOpportunity %s must be INFERRED, got %s", opp.ID, opp.EpistemicTier)
		}
	}
	if !foundFanOut || !foundMonolith {
		t.Fatalf("expected both high-fanout and monolith simplifications, got %+v", report.SimplificationOpportunities)
	}
}
