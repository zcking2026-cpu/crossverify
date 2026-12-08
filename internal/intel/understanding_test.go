package intel

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func TestBuildUnderstandingGoProjectStratificationAndGaps(t *testing.T) {
	ws := t.TempDir()
	secretOpenAI := "sk-proj1234567890abcdef1234567890"

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/acme\n\ngo 1.24\n",
		"cmd/acme/main.go": `package main

import "example.com/acme/pkg/auth"

func main() {
	_ = auth.Login("user")
}
`,
		"pkg/auth/auth.go": `package auth

import "net/http"

// UserAccount stores login identity (never leak ` + secretOpenAI + `).
type UserAccount struct {
	ID string
}

// Login authenticates a user and registers the HTTP endpoint.
func Login(name string) *UserAccount {
	http.HandleFunc("/v1/login", nil)
	return &UserAccount{ID: name}
}
`,
		"pkg/auth/auth_test.go": `package auth

import "testing"

func TestLogin(t *testing.T) {}
func TestUserAccount(t *testing.T) {}
`,
		"pkg/billing/billing.go": `package billing

import "example.com/acme/pkg/auth"

// Invoice represents a customer invoice.
type Invoice struct {
	Owner *auth.UserAccount
}

func Charge(inv *Invoice) error { return nil }
`,
		"README.md": `# Acme Service

## Requirements
- User login authentication via /v1/login using UserAccount
- Quantum ledger synchronization with Mars satellite telemetry
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_acme",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v complete=%v warnings=%v", err, g.Complete, g.Warnings)
	}

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	dec := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_auth_01",
		AuditID:   "aud_01",
		Outcome:   types.DecisionAccept,
		Rationale: "PRIVATE RATIONALE MUST NOT LEAK",
		CreatedAt: now,
	})
	crossRefs := BuildCrossSessionRefs(sb, []RawCrossSessionRecord{
		{
			Kind:       "decision",
			Decision:   &dec,
			RawPaths:   []string{"pkg/auth/auth.go:11"},
			RecordedAt: now,
		},
		{
			Kind:               "finding",
			SourceAuditID:      "aud_01",
			CanonicalID:        "fnd:r1:gpt:F-1#1",
			StatusOrOutcome:    "OPEN",
			Severity:           "MEDIUM",
			RevisionOrSnapshot: "snap1",
			RawPaths:           []string{"pkg/auth/auth.go:11"},
			RecordedAt:         now,
		},
	})

	// Reject nil sandbox / nil graph cleanly.
	if _, err := BuildUnderstanding(nil, g, nil, crossRefs, 0); err == nil {
		t.Fatalf("expected error for nil sandbox")
	}
	if _, err := BuildUnderstanding(sb, nil, nil, crossRefs, 0); err == nil {
		t.Fatalf("expected error for nil graph")
	}

	u, err := BuildUnderstanding(sb, g, nil, crossRefs, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}

	if u.WorkspaceHash != "ws_acme" {
		t.Errorf("WorkspaceHash = %q, want ws_acme", u.WorkspaceHash)
	}
	if !u.ClosureVerified || u.InventoryDrifted || len(u.StalePaths) != 0 {
		t.Fatalf("expected clean verified understanding, got Closure=%v Drifted=%v Stale=%v Warnings=%v",
			u.ClosureVerified, u.InventoryDrifted, u.StalePaths, u.Warnings)
	}

	// 1. TestingProfile must be CONFIRMED on clean Go AST graph, separating tested vs untested modules.
	if u.TestingProfile.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("TestingProfile.EpistemicTier = %s, want CONFIRMED (warnings=%v)", u.TestingProfile.EpistemicTier, u.Warnings)
	}
	if u.TestingProfile.TotalTestFiles != 1 || u.TestingProfile.TotalTestFunctions != 2 {
		t.Errorf("unexpected test counts: %+v", u.TestingProfile)
	}
	if !reflect.DeepEqual(u.TestingProfile.TestedModules, []string{"pkg/auth"}) {
		t.Errorf("TestedModules = %v, want [pkg/auth]", u.TestingProfile.TestedModules)
	}
	if !reflect.DeepEqual(u.TestingProfile.UntestedModules, []string{"cmd/acme", "pkg/billing"}) {
		t.Errorf("UntestedModules = %v, want [cmd/acme pkg/billing]", u.TestingProfile.UntestedModules)
	}

	// 2. Entrypoints, APIs, DataModels, HistoricalDecisions.
	if !reflect.DeepEqual(u.Entrypoints, []string{"cmd/acme/main.go"}) {
		t.Errorf("Entrypoints = %v, want [cmd/acme/main.go]", u.Entrypoints)
	}
	if len(u.APIs) != 1 || u.APIs[0].Name != "/v1/login" {
		t.Errorf("APIs = %+v, want [/v1/login]", u.APIs)
	}
	modelNames := make([]string, 0, len(u.DataModels))
	for _, dm := range u.DataModels {
		modelNames = append(modelNames, dm.Name)
	}
	if !reflect.DeepEqual(modelNames, []string{"UserAccount", "Invoice"}) {
		t.Errorf("DataModels = %v, want [UserAccount Invoice]", modelNames)
	}
	if len(u.HistoricalDecisions) != 1 || u.HistoricalDecisions[0].CanonicalID != "dec_auth_01" {
		t.Errorf("HistoricalDecisions = %+v, want only dec_auth_01", u.HistoricalDecisions)
	}

	// 3. ConfirmedFacts strictly contains live-verified AST/test/manifest facts and NEVER documentation!
	if len(u.ConfirmedFacts) == 0 {
		t.Fatalf("expected non-empty ConfirmedFacts")
	}
	seenSourceKinds := map[string]bool{}
	for _, cf := range u.ConfirmedFacts {
		if cf.EpistemicTier != types.EpistemicConfirmed {
			t.Errorf("ConfirmedFacts entry %s has tier %s, want CONFIRMED", cf.ID, cf.EpistemicTier)
		}
		if cf.Stale {
			t.Errorf("ConfirmedFacts entry %s unexpectedly marked Stale", cf.ID)
		}
		if cf.SourceKind != "ast_code" && cf.SourceKind != "test_code" && cf.SourceKind != "manifest" {
			t.Errorf("ConfirmedFacts entry %s has disallowed SourceKind %q", cf.ID, cf.SourceKind)
		}
		for _, ref := range cf.EvidenceRefs {
			if strings.HasSuffix(strings.ToLower(ref), ".md") {
				t.Errorf("markdown file %q leaked into ConfirmedFacts claim %s", ref, cf.ID)
			}
		}
		if strings.Contains(cf.Statement, "Quantum ledger") || strings.Contains(cf.Statement, "Mars satellite") {
			t.Errorf("README statement leaked into ConfirmedFacts: %+v", cf)
		}
		seenSourceKinds[cf.SourceKind] = true
	}
	for _, wantKind := range []string{"ast_code", "test_code", "manifest"} {
		if !seenSourceKinds[wantKind] {
			t.Errorf("expected at least one ConfirmedFacts entry with SourceKind=%q, got %v", wantKind, seenSourceKinds)
		}
	}

	// 4. DocumentedRequirements strictly captures README bullets as documentation / INFERRED.
	if len(u.DocumentedRequirements) != 2 {
		t.Fatalf("DocumentedRequirements count = %d, want 2: %+v", len(u.DocumentedRequirements), u.DocumentedRequirements)
	}
	for _, dr := range u.DocumentedRequirements {
		if dr.SourceKind != "documentation" || dr.EpistemicTier != types.EpistemicInferred {
			t.Errorf("DocumentedRequirements claim %s has (%s, %s), want (documentation, INFERRED)",
				dr.ID, dr.SourceKind, dr.EpistemicTier)
		}
		if !reflect.DeepEqual(dr.EvidenceRefs, []string{"README.md"}) {
			t.Errorf("DocumentedRequirements claim %s EvidenceRefs = %v, want [README.md]", dr.ID, dr.EvidenceRefs)
		}
	}

	// 5. KnownGaps must catch untested modules (pkg/billing, cmd/acme) AND unimplemented doc requirement
	// ("Quantum ledger..."), while NOT flagging the implemented login requirement!
	foundUntestedBilling := false
	foundUnimplQuantum := false
	falselyFlaggedLogin := false
	for _, gap := range u.KnownGaps {
		if strings.Contains(gap.Statement, "pkg/billing") && strings.Contains(gap.Statement, "no test") {
			foundUntestedBilling = true
			if gap.EpistemicTier != types.EpistemicStronglySupported {
				t.Errorf("absence-derived untested module gap on clean Go AST graph must cap at STRONGLY_SUPPORTED (never CONFIRMED), got %s", gap.EpistemicTier)
			}
		}
		if strings.Contains(gap.Statement, "Quantum ledger") {
			foundUnimplQuantum = true
		}
		if strings.Contains(gap.Statement, "/v1/login") {
			falselyFlaggedLogin = true
		}
	}
	if !foundUntestedBilling {
		t.Errorf("KnownGaps missed untested module pkg/billing: %+v", u.KnownGaps)
	}
	if !foundUnimplQuantum {
		t.Errorf("KnownGaps missed unimplemented README requirement: %+v", u.KnownGaps)
	}
	if falselyFlaggedLogin {
		t.Errorf("KnownGaps falsely flagged implemented /v1/login README requirement: %+v", u.KnownGaps)
	}

	// 6. FocusPaths scoping limits modules/APIs/data models and records scope in PurposeSummary.
	uFocused, err := BuildUnderstanding(sb, g, []string{"pkg/auth"}, crossRefs, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding focused: %v", err)
	}
	if len(uFocused.Modules) != 1 || uFocused.Modules[0].Module != "pkg/auth" {
		t.Errorf("focused Modules = %+v, want only pkg/auth", uFocused.Modules)
	}
	if len(uFocused.DataModels) != 1 || uFocused.DataModels[0].Name != "UserAccount" {
		t.Errorf("focused DataModels = %+v, want only UserAccount", uFocused.DataModels)
	}
	if !strings.Contains(uFocused.PurposeSummary, "pkg/auth") {
		t.Errorf("focused PurposeSummary should mention focus path pkg/auth: %q", uFocused.PurposeSummary)
	}

	// 7. Determinism & zero secret leakage across serialized JSON.
	u2, err := BuildUnderstanding(sb, g, nil, crossRefs, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding repeat: %v", err)
	}
	uCopy1 := u
	uCopy2 := u2
	uCopy1.GeneratedAt = time.Time{}
	uCopy2.GeneratedAt = time.Time{}
	if !reflect.DeepEqual(uCopy1, uCopy2) {
		t.Fatalf("BuildUnderstanding output is not deterministic across repeated invocations")
	}

	rawJSON, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("marshal understanding: %v", err)
	}
	if strings.Contains(string(rawJSON), secretOpenAI) {
		t.Fatalf("unredacted secret leaked into ProjectUnderstanding JSON")
	}
	if strings.Contains(string(rawJSON), "PRIVATE RATIONALE") {
		t.Fatalf("unverified decision rationale leaked into ProjectUnderstanding JSON")
	}
}

func TestBuildUnderstandingLiveDriftDowngradesAffectedClaims(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/driftu\n\ngo 1.24\n",
		"pkg/auth/auth.go": `package auth

import "net/http"

type Session struct {
	Token string
}

func Authenticate() {
	http.HandleFunc("/v1/auth", nil)
}
`,
		"pkg/auth/auth_test.go": `package auth

import "testing"

func TestAuthenticate(t *testing.T) {}
`,
		"pkg/billing/billing.go": `package billing

type Receipt struct {
	Amount int
}

func Issue() *Receipt { return &Receipt{} }
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_drift_u",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph: err=%v complete=%v", err, g.Complete)
	}

	// Verify baseline clean state has CONFIRMED claims for pkg/auth/auth.go.
	uClean, err := BuildUnderstanding(sb, g, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding clean: %v", err)
	}
	if uClean.InventoryDrifted || uClean.TestingProfile.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected clean baseline CONFIRMED, got drifted=%v tier=%s", uClean.InventoryDrifted, uClean.TestingProfile.EpistemicTier)
	}
	hadAuthConfirmedBefore := false
	for _, cf := range uClean.ConfirmedFacts {
		for _, ref := range cf.EvidenceRefs {
			if ref == "pkg/auth/auth.go" {
				hadAuthConfirmedBefore = true
			}
		}
	}
	if !hadAuthConfirmedBefore {
		t.Fatalf("expected clean baseline ConfirmedFacts to include pkg/auth/auth.go claims")
	}

	// Mutate pkg/auth/auth.go on disk AFTER sync!
	writeTestFiles(t, ws, map[string]string{
		"pkg/auth/auth.go": `package auth

import "net/http"

type Session struct {
	Token string
	Epoch int
}

func Authenticate() {
	http.HandleFunc("/v2/auth", nil)
}
`,
	})

	uDrifted, err := BuildUnderstanding(sb, g, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding drifted: %v", err)
	}

	if !uDrifted.InventoryDrifted {
		t.Fatalf("expected InventoryDrifted=true after live file modification")
	}
	if uDrifted.ClosureVerified {
		t.Fatalf("expected ClosureVerified=false when scoped file drifted on disk")
	}
	foundStaleAuth := false
	for _, sp := range uDrifted.StalePaths {
		if sp == "pkg/auth/auth.go" {
			foundStaleAuth = true
		}
	}
	if !foundStaleAuth {
		t.Fatalf("expected StalePaths to include pkg/auth/auth.go, got %v", uDrifted.StalePaths)
	}

	// Exhaustive TestingProfile MUST downgrade from CONFIRMED -> INFERRED.
	if uDrifted.TestingProfile.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("expected TestingProfile.EpistemicTier=INFERRED after drift, got %s", uDrifted.TestingProfile.EpistemicTier)
	}

	// ZERO claims citing pkg/auth/auth.go may remain in ConfirmedFacts!
	for _, cf := range uDrifted.ConfirmedFacts {
		for _, ref := range cf.EvidenceRefs {
			if ref == "pkg/auth/auth.go" {
				t.Fatalf("drifted file pkg/auth/auth.go MUST NOT remain in ConfirmedFacts: %+v", cf)
			}
		}
	}

	// Untouched pkg/billing/billing.go positive claim should still be verifiable in ConfirmedFacts.
	foundBillingConfirmed := false
	for _, cf := range uDrifted.ConfirmedFacts {
		for _, ref := range cf.EvidenceRefs {
			if ref == "pkg/billing/billing.go" {
				foundBillingConfirmed = true
			}
		}
	}
	if !foundBillingConfirmed {
		t.Errorf("expected untouched pkg/billing/billing.go claim to remain in ConfirmedFacts")
	}

	// Downgraded pkg/auth/auth.go claims MUST appear in InferredRequirements with Stale=true & INFERRED!
	foundDowngradedAuth := false
	for _, ir := range uDrifted.InferredRequirements {
		if ir.Stale && ir.EpistemicTier == types.EpistemicInferred {
			for _, ref := range ir.EvidenceRefs {
				if ref == "pkg/auth/auth.go" {
					foundDowngradedAuth = true
				}
			}
		}
	}
	if !foundDowngradedAuth {
		t.Fatalf("expected downgraded stale claim for pkg/auth/auth.go in InferredRequirements, got %+v", uDrifted.InferredRequirements)
	}

	// Hint-only graph MUST produce zero ConfirmedFacts.
	gHint, err := SyncGraph(context.Background(), sb, g, SyncOptions{
		WorkspaceHash: "ws_drift_u",
		VerifyContent: false,
	})
	if err != nil {
		t.Fatalf("SyncGraph hint-only: %v", err)
	}
	uHint, err := BuildUnderstanding(sb, gHint, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding hint-only: %v", err)
	}
	if len(uHint.ConfirmedFacts) != 0 {
		t.Fatalf("hint-only graph MUST have 0 ConfirmedFacts, got %+v", uHint.ConfirmedFacts)
	}
	if uHint.TestingProfile.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("hint-only TestingProfile.EpistemicTier = %s, want INFERRED", uHint.TestingProfile.EpistemicTier)
	}
}

func TestBuildUnderstandingAndCompactContextDenyPolicyFiltering(t *testing.T) {
	ws := t.TempDir()
	secretBodyToken := "ghp_1234567890abcdef1234567890"
	rawBodyMarker := "UNIQUE_RAW_FUNCTION_BODY_LITERAL_NEVER_EMIT"

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/secu\n\ngo 1.24\n",
		"pkg/public/pub.go": `package public

import "net/http"

// PublicItem is exposed safely. Token ` + secretBodyToken + `.
type PublicItem struct {
	ID string
}

func ServePublic() string {
	http.HandleFunc("/v1/public", nil)
	return "` + rawBodyMarker + `"
}
`,
		"pkg/public/pub_test.go": `package public

import "testing"

func TestServePublic(t *testing.T) {}
`,
		"pkg/consumer/use.go": `package consumer

import "example.com/secu/pkg/public"

func Consume() string {
	return public.ServePublic()
}
`,
		"vault/keys.go": `package vault

import "net/http"

type PrivateVaultKey struct {
	Raw string
}

func LoadVaultSecret() {
	http.HandleFunc("/internal/vault", nil)
}
`,
		"pkg/public/private_x.go": `package public

func HiddenSibling() {}
`,
	})

	// Initial sync BEFORE deny globs are added so the graph actively contains vault/ and private_x.go!
	sbInitial := newTestSandbox(t, ws, nil)
	gUnpurged, err := SyncGraph(context.Background(), sbInitial, nil, SyncOptions{
		WorkspaceHash: "ws_secu",
		VerifyContent: true,
	})
	if err != nil || !gUnpurged.Complete {
		t.Fatalf("initial SyncGraph: err=%v complete=%v", err, gUnpurged.Complete)
	}
	if _, ok := gUnpurged.Files["vault/keys.go"]; !ok {
		t.Fatalf("expected vault/keys.go in unpurged graph before deny tightening")
	}

	// Tighten deny policy live without re-syncing gUnpurged!
	sbDenied := newTestSandbox(t, ws, []string{"vault/**", "*private_x*"})

	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	decDenied := buildCanonicalDecision(t, types.DecisionRecord{
		ID:        "dec_vault_1",
		AuditID:   "aud_sec",
		Outcome:   types.DecisionAccept,
		Rationale: "vault decision",
		CreatedAt: now,
	})
	// Build cross-ref under sbInitial so it passes initially, then feed to BuildUnderstanding under sbDenied!
	crossRefs := BuildCrossSessionRefs(sbInitial, []RawCrossSessionRecord{
		{
			Kind:       "decision",
			Decision:   &decDenied,
			RawPaths:   []string{"vault/keys.go:5"},
			RecordedAt: now,
		},
	})

	u, err := BuildUnderstanding(sbDenied, gUnpurged, []string{"pkg/public", "vault/keys.go"}, crossRefs, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding denied: %v", err)
	}

	uBytes, err := json.Marshal(u)
	if err != nil {
		t.Fatalf("marshal understanding: %v", err)
	}
	uJSON := string(uBytes)
	for _, forbidden := range []string{"vault/keys.go", "PrivateVaultKey", "/internal/vault", "private_x.go", "HiddenSibling", secretBodyToken} {
		if strings.Contains(uJSON, forbidden) {
			t.Fatalf("denied/secret string %q leaked into BuildUnderstanding output: %s", forbidden, uJSON)
		}
	}
	if len(u.HistoricalDecisions) != 0 {
		t.Fatalf("denied historical decision leaked: %+v", u.HistoricalDecisions)
	}

	// BuildCompactGraphContext on unpurged graph with tightened sandbox MUST emit zero denied paths,
	// zero raw file bodies, zero secrets, include focus blast hints, and obey maxChars!
	ctxFull := BuildCompactGraphContext(sbDenied, gUnpurged, []string{"pkg/public/pub.go", "vault/keys.go"}, 4000)
	if ctxFull == "" {
		t.Fatalf("expected non-empty compact graph context")
	}
	for _, forbidden := range []string{"vault/keys.go", "vault", "PrivateVaultKey", "/internal/vault", "private_x.go", secretBodyToken, rawBodyMarker} {
		if strings.Contains(ctxFull, forbidden) {
			t.Fatalf("forbidden string %q leaked into BuildCompactGraphContext:\n%s", forbidden, ctxFull)
		}
	}
	if !strings.Contains(ctxFull, "pkg/public") || !strings.Contains(ctxFull, "/v1/public") || !strings.Contains(ctxFull, "PublicItem") {
		t.Errorf("expected safe public symbols in compact context:\n%s", ctxFull)
	}
	if !strings.Contains(ctxFull, "pkg/consumer") {
		t.Errorf("expected blast-radius dependent pkg/consumer in compact context:\n%s", ctxFull)
	}

	// Deterministic repeatability.
	ctxRepeat := BuildCompactGraphContext(sbDenied, gUnpurged, []string{"pkg/public/pub.go", "vault/keys.go"}, 4000)
	if ctxFull != ctxRepeat {
		t.Fatalf("BuildCompactGraphContext is not deterministic")
	}

	// Strict maxChars truncation bound.
	for _, limit := range []int{120, 40, 10} {
		ctxBounded := BuildCompactGraphContext(sbDenied, gUnpurged, []string{"pkg/public"}, limit)
		if len(ctxBounded) > limit {
			t.Fatalf("BuildCompactGraphContext exceeded maxChars=%d: got len=%d", limit, len(ctxBounded))
		}
	}

	// Nil safety.
	if got := BuildCompactGraphContext(nil, gUnpurged, nil, 100); got != "" {
		t.Errorf("expected empty string on nil sandbox, got %q", got)
	}
	if got := BuildCompactGraphContext(sbDenied, nil, nil, 100); got != "" {
		t.Errorf("expected empty string on nil graph, got %q", got)
	}
}

func TestUnderstandingModelPromptAndMergeGuards(t *testing.T) {
	ws := t.TempDir()
	secretOpenAI := "sk-proj9876543210fedcba9876543210"

	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/merge\n\ngo 1.24\n",
		"pkg/orders/orders.go": `package orders

type Order struct {
	ID string
}

func CreateOrder(id string) *Order { return &Order{ID: id} }
`,
		"pkg/orders/orders_test.go": `package orders

import "testing"

func TestCreateOrder(t *testing.T) {}
`,
		".env":             "API_KEY=" + secretOpenAI + "\n",
		"vault/secret.go":  "package vault\nfunc Secret() {}\n",
		"pkg/web/index.ts": "export function render() { return true; }\n",
	})

	sb := newTestSandbox(t, ws, []string{"vault/**"})
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_merge",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph: err=%v complete=%v", err, g.Complete)
	}

	base, err := BuildUnderstanding(sb, g, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}
	// Non-Go heuristic file in workspace must downgrade exhaustive TestingProfile to INFERRED
	// and populate heuristic UnverifiedAssumptions.
	if base.TestingProfile.EpistemicTier != types.EpistemicInferred {
		t.Fatalf("mixed Go+TS workspace TestingProfile.EpistemicTier = %s, want INFERRED", base.TestingProfile.EpistemicTier)
	}
	foundHeuristicAssumption := false
	for _, a := range base.UnverifiedAssumptions {
		if a.ID == "assumption:heuristic_extractors" {
			foundHeuristicAssumption = true
		}
	}
	if !foundHeuristicAssumption {
		t.Fatalf("expected heuristic_extractors assumption for mixed Go+TS workspace, got %+v", base.UnverifiedAssumptions)
	}

	// BuildUnderstandingModelPrompt produces strictly redacted prompt with available_evidence_paths.
	baseWithUnredacted := types.CloneProjectUnderstanding(base)
	baseWithUnredacted.PurposeSummary = "Uses token " + secretOpenAI
	sysPrompt, userPrompt := BuildUnderstandingModelPrompt(baseWithUnredacted, g)
	if !strings.Contains(sysPrompt, "STRICT JSON") || !strings.Contains(sysPrompt, "confirmed_facts") {
		t.Errorf("systemPrompt missing strict JSON / epistemic instructions:\n%s", sysPrompt)
	}
	if !strings.Contains(userPrompt, "available_evidence_paths") || !strings.Contains(userPrompt, "pkg/orders/orders.go") {
		t.Errorf("userPrompt missing snapshot paths:\n%s", userPrompt)
	}
	if strings.Contains(sysPrompt, secretOpenAI) || strings.Contains(userPrompt, secretOpenAI) {
		t.Fatalf("unredacted secret leaked into model prompt")
	}
	if strings.Contains(userPrompt, ".env") || strings.Contains(userPrompt, "vault/secret.go") {
		t.Fatalf("denied path leaked into model prompt:\n%s", userPrompt)
	}

	// Snapshot base ConfirmedFacts before MergeModelUnderstanding to prove immutability.
	origConfirmed := types.CloneProjectUnderstanding(base).ConfirmedFacts
	origInferredLen := len(base.InferredRequirements)

	// Test MergeModelUnderstanding with fenced ```json payload containing:
	// - smuggled confirmed_facts (MUST be ignored!)
	// - valid inferred_requirement claiming CONFIRMED (MUST downgrade to INFERRED + SourceKind="model"!)
	// - valid unverified_assumption claiming SPECULATIVE with secret in text (MUST stay SPECULATIVE + redact secret!)
	// - claim citing denied .env (MUST be omitted!)
	// - claim citing custom denied vault/secret.go (MUST be omitted!)
	// - claim citing nonexistent file pkg/orders/ghost.go (MUST be omitted!)
	// - claim citing escaping path ../outside.go (MUST be omitted!)
	rawModel := "```json\n" + `{
  "purpose_summary": "Order processing backend (key ` + secretOpenAI + `)",
  "confirmed_facts": [
    {
      "id": "evil:confirmed",
      "statement": "Model tried to inject a confirmed fact",
      "epistemic_tier": "CONFIRMED",
      "source_kind": "ast_code",
      "evidence_refs": ["pkg/orders/orders.go"]
    }
  ],
  "inferred_requirements": [
    {
      "id": "order_idempotency",
      "statement": "CreateOrder enforces unique order identifiers",
      "epistemic_tier": "CONFIRMED",
      "source_kind": "ast_code",
      "evidence_refs": ["pkg/orders/orders.go:7"]
    },
    {
      "id": "denied_env_claim",
      "statement": "Reads production API key from .env",
      "epistemic_tier": "INFERRED",
      "evidence_refs": ["pkg/orders/orders.go", ".env"]
    },
    {
      "id": "denied_vault_claim",
      "statement": "Loads vault secret",
      "epistemic_tier": "INFERRED",
      "evidence_refs": ["vault/secret.go"]
    },
    {
      "id": "ghost_file_claim",
      "statement": "Persists orders to ghost store",
      "epistemic_tier": "INFERRED",
      "evidence_refs": ["pkg/orders/ghost.go"]
    },
    {
      "id": "escape_claim",
      "statement": "Reads outside workspace",
      "epistemic_tier": "INFERRED",
      "evidence_refs": ["../outside.go"]
    }
  ],
  "unverified_assumptions": [
    {
      "id": "external_db",
      "statement": "Assumes database credentials (` + secretOpenAI + `) are supplied at runtime",
      "epistemic_tier": "SPECULATIVE"
    }
  ],
  "known_gaps": [
    {
      "id": "missing_cancellation",
      "statement": "No order cancellation workflow is exposed alongside CreateOrder",
      "epistemic_tier": "STRONGLY_SUPPORTED",
      "evidence_refs": ["pkg/orders/orders.go"]
    }
  ]
}` + "\n```"

	merged, err := MergeModelUnderstanding(base, rawModel, sb, g)
	if err != nil {
		t.Fatalf("MergeModelUnderstanding: %v", err)
	}

	// 1. Base must NOT be mutated.
	if len(base.InferredRequirements) != origInferredLen {
		t.Fatalf("MergeModelUnderstanding mutated base.InferredRequirements")
	}
	// 2. ConfirmedFacts must be completely untouched.
	if !reflect.DeepEqual(merged.ConfirmedFacts, origConfirmed) {
		t.Fatalf("MergeModelUnderstanding modified ConfirmedFacts!\nwant: %+v\ngot:  %+v", origConfirmed, merged.ConfirmedFacts)
	}
	// 3. PurposeSummary updated & secret redacted.
	if !strings.Contains(merged.PurposeSummary, "Order processing backend") || strings.Contains(merged.PurposeSummary, secretOpenAI) {
		t.Fatalf("unexpected PurposeSummary after merge: %q", merged.PurposeSummary)
	}
	if !strings.Contains(merged.PurposeSummary, sandbox.RedactionMarker) {
		t.Errorf("expected redaction marker in PurposeSummary: %q", merged.PurposeSummary)
	}

	// 4. Valid model inferred_requirement merged safely as INFERRED + SourceKind="model",
	// while denied/nonexistent/escaping claims were omitted!
	foundValidInferred := false
	for _, ir := range merged.InferredRequirements {
		if ir.ID == "model:order_idempotency" {
			foundValidInferred = true
			if ir.EpistemicTier != types.EpistemicInferred {
				t.Errorf("model claim claiming CONFIRMED must downgrade to INFERRED, got %s", ir.EpistemicTier)
			}
			if ir.SourceKind != "model" {
				t.Errorf("model claim SourceKind = %q, want model", ir.SourceKind)
			}
			if !reflect.DeepEqual(ir.EvidenceRefs, []string{"pkg/orders/orders.go"}) {
				t.Errorf("model claim EvidenceRefs = %v, want [pkg/orders/orders.go]", ir.EvidenceRefs)
			}
		}
		for _, bad := range []string{"denied_env", "denied_vault", "ghost_file", "escape_claim"} {
			if strings.Contains(ir.ID, bad) {
				t.Fatalf("invalid/denied model claim %q was not omitted: %+v", ir.ID, ir)
			}
		}
	}
	if !foundValidInferred {
		t.Fatalf("expected valid model inferred_requirement model:order_idempotency in %+v", merged.InferredRequirements)
	}

	// 5. Speculative assumption preserved as SPECULATIVE + SourceKind="model" + secret redacted.
	foundSpeculative := false
	for _, a := range merged.UnverifiedAssumptions {
		if a.ID == "model:external_db" {
			foundSpeculative = true
			if a.EpistemicTier != types.EpistemicSpeculative || a.SourceKind != "model" {
				t.Errorf("unexpected assumption tier/kind: %+v", a)
			}
			if strings.Contains(a.Statement, secretOpenAI) || !strings.Contains(a.Statement, sandbox.RedactionMarker) {
				t.Errorf("secret not properly redacted in model assumption: %q", a.Statement)
			}
		}
	}
	if !foundSpeculative {
		t.Fatalf("expected merged speculative assumption model:external_db")
	}

	// 6. Known gap claiming STRONGLY_SUPPORTED downgraded to INFERRED + SourceKind="model".
	foundGap := false
	for _, gap := range merged.KnownGaps {
		if gap.ID == "model:missing_cancellation" {
			foundGap = true
			if gap.EpistemicTier != types.EpistemicInferred || gap.SourceKind != "model" {
				t.Errorf("unexpected merged known gap tier/kind: %+v", gap)
			}
		}
	}
	if !foundGap {
		t.Fatalf("expected merged known gap model:missing_cancellation")
	}

	// 7. Entire serialized merged JSON must not leak denied paths or secrets.
	mergedBytes, _ := json.Marshal(merged)
	mergedJSON := string(mergedBytes)
	for _, bad := range []string{secretOpenAI, ".env", "vault/secret.go", "ghost.go", "outside.go", "evil:confirmed"} {
		if strings.Contains(mergedJSON, bad) {
			t.Fatalf("forbidden content %q leaked into merged ProjectUnderstanding JSON: %s", bad, mergedJSON)
		}
	}

	// 8. Error handling on invalid inputs.
	if _, err := MergeModelUnderstanding(base, "", sb, g); err == nil {
		t.Errorf("expected error for empty model JSON")
	}
	if _, err := MergeModelUnderstanding(base, "not valid json", sb, g); err == nil {
		t.Errorf("expected error for invalid model JSON")
	}
	if _, err := MergeModelUnderstanding(base, "null", sb, g); err == nil {
		t.Errorf("expected error for null model JSON")
	}
	if _, err := MergeModelUnderstanding(base, "[]", sb, g); err == nil {
		t.Errorf("expected error for array model JSON")
	}
	if _, err := MergeModelUnderstanding(base, "{}", nil, g); err == nil {
		t.Errorf("expected error for nil sandbox")
	}
	if _, err := MergeModelUnderstanding(base, "{}", sb, nil); err == nil {
		t.Errorf("expected error for nil graph")
	}
}

func TestBuildUnderstandingEntrypointAndHeuristicAPIStratificationF006(t *testing.T) {
	ws := t.TempDir()
	writeTestFiles(t, ws, map[string]string{
		"go.mod": "module example.com/epcheck\n\ngo 1.24\n",
		"cmd/app/main.go": `package main

import "example.com/epcheck/pkg/svc"

func main() {
	svc.Serve()
}
`,
		"cmd/app/helper.go": `package main

func initConfig() {}
`,
		"cmd/badrec/main.go": `package main

type Runner struct{}

func (r Runner) main() {}
`,
		"cmd/badparam/main.go": `package main

func main(x int) {}
`,
		"cmd/badret/main.go": `package main

func main() int { return 0 }
`,
		"cmd/badgen/main.go": `package main

func main[T any]() {}
`,
		"pkg/svc/svc.go": `package svc

// ExposedRecord is directly observed in AST.
type ExposedRecord struct {
	ID string
}

type localRouter struct{}

func (l localRouter) GET(path string, h any) {}
func AddTool(name string)                    {}

func Serve() {
	var r localRouter
	r.GET("/internal/fake", nil)
	AddTool("local_helper_tool")
}
`,
		"pkg/svc/svc_test.go": `package svc

import "testing"

func TestServe(t *testing.T) {}
`,
	})

	sb := newTestSandbox(t, ws, nil)
	g, err := SyncGraph(context.Background(), sb, nil, SyncOptions{
		WorkspaceHash: "ws_f006",
		VerifyContent: true,
	})
	if err != nil || !g.Complete {
		t.Fatalf("SyncGraph failed: err=%v complete=%v warnings=%v", err, g.Complete, g.Warnings)
	}

	if got := g.Nodes["file:cmd/app/main.go"].Metadata["has_go_func_main"]; got != "true" {
		t.Fatalf("expected has_go_func_main=true on cmd/app/main.go, got %q", got)
	}
	for _, nonMain := range []string{
		"file:cmd/app/helper.go",
		"file:cmd/badrec/main.go",
		"file:cmd/badparam/main.go",
		"file:cmd/badret/main.go",
		"file:cmd/badgen/main.go",
	} {
		if got := g.Nodes[nonMain].Metadata["has_go_func_main"]; got != "" {
			t.Fatalf("non-entrypoint %s must not set has_go_func_main, got %q", nonMain, got)
		}
	}

	u, err := BuildUnderstanding(sb, g, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding: %v", err)
	}

	confirmedByID := map[string]types.UnderstandingClaim{}
	for _, cf := range u.ConfirmedFacts {
		confirmedByID[cf.ID] = cf
	}
	inferredByID := map[string]types.UnderstandingClaim{}
	for _, ir := range u.InferredRequirements {
		inferredByID[ir.ID] = ir
	}

	// Only cmd/app/main.go (with actual executable func main()) may be a CONFIRMED entrypoint!
	if cf, ok := confirmedByID["fact:entrypoint:cmd/app/main.go"]; !ok || cf.EpistemicTier != types.EpistemicConfirmed {
		t.Fatalf("expected cmd/app/main.go in ConfirmedFacts, got %+v", u.ConfirmedFacts)
	}
	for _, badEP := range []string{
		"fact:entrypoint:cmd/app/helper.go",
		"fact:entrypoint:cmd/badrec/main.go",
		"fact:entrypoint:cmd/badparam/main.go",
		"fact:entrypoint:cmd/badret/main.go",
		"fact:entrypoint:cmd/badgen/main.go",
	} {
		if _, leaked := confirmedByID[badEP]; leaked {
			t.Fatalf("non-main entrypoint candidate %s must NOT be promoted to ConfirmedFacts", badEP)
		}
		if ir, ok := inferredByID[badEP]; !ok || ir.EpistemicTier != types.EpistemicInferred || ir.SourceKind != "heuristic" {
			t.Fatalf("expected candidate %s in InferredRequirements as INFERRED/heuristic, got %+v (ok=%v)", badEP, ir, ok)
		}
	}

	// Local helper methods named GET / AddTool must stay INFERRED (never CONFIRMED exposed APIs)!
	for _, cf := range u.ConfirmedFacts {
		if strings.HasPrefix(cf.ID, "fact:api:") || strings.Contains(cf.Statement, "/internal/fake") || strings.Contains(cf.Statement, "local_helper_tool") {
			t.Fatalf("heuristic API claim leaked into ConfirmedFacts: %+v", cf)
		}
	}
	foundFakeRouteInferred := false
	foundLocalToolInferred := false
	for _, ir := range u.InferredRequirements {
		if strings.HasPrefix(ir.ID, "fact:api:") {
			if ir.EpistemicTier != types.EpistemicInferred || ir.SourceKind != "heuristic" {
				t.Fatalf("heuristic API claim %s has wrong tier/kind: %+v", ir.ID, ir)
			}
			if strings.Contains(ir.Statement, "/internal/fake") {
				foundFakeRouteInferred = true
			}
			if strings.Contains(ir.Statement, "local_helper_tool") {
				foundLocalToolInferred = true
			}
		}
	}
	if !foundFakeRouteInferred || !foundLocalToolInferred {
		t.Fatalf("expected heuristic API claims in InferredRequirements, got %+v", u.InferredRequirements)
	}

	// Directly observed declarations (manifest, module summary, exported struct, test summary) stay CONFIRMED.
	for _, wantConfirmed := range []string{
		"fact:manifest:project:example.com/epcheck",
		"fact:module:pkg/svc",
		"fact:model:model:pkg/svc/svc.go:ExposedRecord",
		"fact:tests:pkg/svc",
	} {
		if _, ok := confirmedByID[wantConfirmed]; !ok {
			t.Fatalf("expected directly observed declaration %s in ConfirmedFacts, got %+v", wantConfirmed, confirmedByID)
		}
	}
}

func TestUnderstandingTotalsRequireExhaustiveAndExcludeHeuristicAPIsF004(t *testing.T) {
	// 1. Capped verified sync indexing only 1 of 2 Go source files in pkg/mod MUST NOT emit
	//    exact file/symbol/test totals as CONFIRMED (must route to INFERRED with indexed wording).
	wsCapped := t.TempDir()
	writeTestFiles(t, wsCapped, map[string]string{
		"go.mod": "module example.com/f004cap\n\ngo 1.24\n",
		"pkg/mod/a.go": `package mod

type Alpha struct {
	ID string
}

func First() {}
`,
		"pkg/mod/a_test.go": `package mod

import "testing"

func TestFirst(t *testing.T) {}
`,
		"pkg/mod/b.go": `package mod

type Beta struct {
	ID string
}

func Second() {}
`,
	})
	sbCapped := newTestSandbox(t, wsCapped, nil)
	gCapped, err := SyncGraph(context.Background(), sbCapped, nil, SyncOptions{
		WorkspaceHash: "ws_f004_cap",
		VerifyContent: true,
		MaxFiles:      3, // walks go.mod, pkg/mod/a.go, pkg/mod/a_test.go and skips pkg/mod/b.go
	})
	if err != nil {
		t.Fatalf("SyncGraph capped failed: %v", err)
	}
	if gCapped.Complete || gCapped.AuthoritativeEnumeration {
		t.Fatalf("precondition failed: expected incomplete/non-authoritative capped graph, got %+v", SummarizeGraph(gCapped))
	}
	if _, hasB := gCapped.Files["pkg/mod/b.go"]; hasB {
		t.Fatalf("precondition failed: expected pkg/mod/b.go to be skipped under MaxFiles=3")
	}

	uCapped, err := BuildUnderstanding(sbCapped, gCapped, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding capped failed: %v", err)
	}

	for _, cf := range uCapped.ConfirmedFacts {
		if cf.ID == "fact:module:pkg/mod" || cf.ID == "fact:tests:pkg/mod" ||
			strings.Contains(cf.Statement, "contains 2 file(s)") ||
			strings.Contains(cf.Statement, "contains 1 file(s)") {
			t.Fatalf("capped non-exhaustive sync must NOT confirm module/test inventory totals: %+v", cf)
		}
	}

	var foundInferredMod, foundInferredTests bool
	for _, ir := range uCapped.InferredRequirements {
		if ir.ID == "fact:module:pkg/mod" {
			foundInferredMod = true
			if ir.EpistemicTier != types.EpistemicInferred || !strings.Contains(ir.Statement, "Indexed graph currently observes") {
				t.Fatalf("unexpected non-exhaustive module claim: %+v", ir)
			}
		}
		if ir.ID == "fact:tests:pkg/mod" {
			foundInferredTests = true
			if ir.EpistemicTier != types.EpistemicInferred || !strings.Contains(ir.Statement, "Indexed graph currently observes") {
				t.Fatalf("unexpected non-exhaustive test claim: %+v", ir)
			}
		}
	}
	if !foundInferredMod || !foundInferredTests {
		t.Fatalf("expected non-exhaustive module and test claims in InferredRequirements, got %+v", uCapped.InferredRequirements)
	}

	// 2. Complete verified Go graph with heuristic API selector calls (GET / AddTool / HandleFunc)
	//    must NOT include heuristic NodeAPI entries in confirmed ExportedSymbols declaration counts.
	wsFull := t.TempDir()
	writeTestFiles(t, wsFull, map[string]string{
		"go.mod": "module example.com/f004api\n\ngo 1.24\n",
		"pkg/svc/svc.go": `package svc

import "net/http"

type ServiceItem struct {
	ID string
}

type localRouter struct{}

func (l localRouter) GET(p string, h any) {}
func AddTool(name string)                 {}
func helper()                             {}

func StartService() {
	var r localRouter
	r.GET("/internal/fake1", nil)
	r.GET("/internal/fake2", nil)
	AddTool("local_helper_1")
	AddTool("local_helper_2")
	http.HandleFunc("/v1/real", nil)
}
`,
		"pkg/svc/svc_test.go": `package svc

import "testing"

func TestStartService(t *testing.T) {}
`,
	})
	sbFull := newTestSandbox(t, wsFull, nil)
	gFull, err := SyncGraph(context.Background(), sbFull, nil, SyncOptions{
		WorkspaceHash: "ws_f004_api",
		VerifyContent: true,
	})
	if err != nil || !gFull.Complete {
		t.Fatalf("SyncGraph full failed: err=%v sum=%+v", err, SummarizeGraph(gFull))
	}

	uFull, err := BuildUnderstanding(sbFull, gFull, nil, nil, 0)
	if err != nil {
		t.Fatalf("BuildUnderstanding full failed: %v", err)
	}
	if len(uFull.APIs) != 5 {
		t.Fatalf("expected 5 heuristic NodeAPI entries in uFull.APIs, got %d: %+v", len(uFull.APIs), uFull.APIs)
	}
	if len(uFull.Modules) != 1 || uFull.Modules[0].Module != "pkg/svc" {
		t.Fatalf("expected single pkg/svc module summary, got %+v", uFull.Modules)
	}
	// Directly observed exported AST declarations in pkg/svc:
	// ServiceItem (struct), GET (method), AddTool (func), StartService (func) => 4 (NOT 9).
	if uFull.Modules[0].ExportedSymbols != 4 {
		t.Fatalf("ExportedSymbols = %d, want 4 (must exclude 5 heuristic NodeAPI nodes)", uFull.Modules[0].ExportedSymbols)
	}
	var modConfirmed *types.UnderstandingClaim
	for i := range uFull.ConfirmedFacts {
		if uFull.ConfirmedFacts[i].ID == "fact:module:pkg/svc" {
			modConfirmed = &uFull.ConfirmedFacts[i]
			break
		}
	}
	if modConfirmed == nil || !strings.Contains(modConfirmed.Statement, "4 exported declaration(s)") {
		t.Fatalf("expected confirmed module fact with 4 exported declaration(s), got %+v (all=%+v)", modConfirmed, uFull.ConfirmedFacts)
	}
}
