package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"crossverify/internal/transport"
	"crossverify/internal/types"
)

func createSyntheticGoRepo(t *testing.T) string {
	t.Helper()
	ws := filepath.Join(t.TempDir(), "sample-repo")
	files := map[string]string{
		"go.mod": "module example.com/sample\n\ngo 1.22\n",
		"README.md": `# Sample Service

This repository implements an order processing service with authentication and billing modules.

## Requirements
- Validate order totals before charging payment.
- Expose health and order endpoints for clients.
`,
		"cmd/server/main.go": `package main

import (
	"fmt"
	"example.com/sample/internal/orders"
)

func main() {
	svc := orders.NewService()
	fmt.Println(svc.ProcessOrder("ord-1", 100))
}
`,
		"internal/auth/auth.go": `package auth

// ValidateToken verifies a bearer token string.
func ValidateToken(token string) bool {
	return len(token) > 0
}
`,
		"internal/orders/service.go": `package orders

import "example.com/sample/internal/auth"

// Order represents a customer order.
type Order struct {
	ID    string
	Total int
}

// Service processes customer orders.
type Service struct{}

// NewService constructs a Service.
func NewService() *Service {
	return &Service{}
}

// ProcessOrder validates authentication and calculates order status.
func (s *Service) ProcessOrder(id string, total int) string {
	if !auth.ValidateToken(id) || total <= 0 {
		return "rejected"
	}
	return "accepted"
}
`,
		"internal/orders/service_test.go": `package orders

import "testing"

func TestProcessOrder(t *testing.T) {
	svc := NewService()
	if got := svc.ProcessOrder("ord-1", 10); got != "accepted" {
		t.Fatalf("unexpected status: %s", got)
	}
}
`,
	}

	for rel, content := range files {
		full := filepath.Join(ws, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", full, err)
		}
		if err := os.WriteFile(full, []byte(content), 0o600); err != nil {
			t.Fatalf("write %s: %v", full, err)
		}
	}
	return ws
}

func TestCLIProjectHelpAndTopLevelUsage(t *testing.T) {
	ctx := context.Background()
	nonexistentSess := filepath.Join(t.TempDir(), "should_not_exist_sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "nonexistent_config.yaml"))

	// Top-level --help documents crossverify project.
	var out, errOut bytes.Buffer
	if code := Run(ctx, []string{"--help"}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("--help failed: code=%d err=%q", code, errOut.String())
	}
	if !strings.Contains(out.String(), "crossverify project") {
		t.Fatalf("top-level --help missing crossverify project:\n%s", out.String())
	}

	// Project usage forms exit 0 cleanly without creating sessions dir.
	helpCases := [][]string{
		{"project"},
		{"project", "-h"},
		{"project", "--help"},
		{"project", "help"},
		{"project", "sync", "--help"},
		{"project", "query", "-h"},
	}
	for _, args := range helpCases {
		out.Reset()
		errOut.Reset()
		code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
		if code != 0 {
			t.Fatalf("args=%v expected exit 0, got %d (out=%q err=%q)", args, code, out.String(), errOut.String())
		}
		if errOut.Len() != 0 {
			t.Fatalf("args=%v expected empty stderr, got %q", args, errOut.String())
		}
		for _, want := range []string{"crossverify project <action>", "sync", "invalidate", "query", "understand", "discover", "impact", "--verify-content", "--auto-sync", "--json"} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("args=%v usage missing %q:\n%s", args, want, out.String())
			}
		}
	}

	if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
		t.Fatalf("help commands must not create sessions dir %s (stat err=%v)", nonexistentSess, err)
	}
}

func TestCLIProjectAllSixSubcommandsJSONAndHuman(t *testing.T) {
	ctx := context.Background()
	ws := createSyntheticGoRepo(t)
	base := t.TempDir()
	sessDir := filepath.Join(base, "sessions")
	// Deliberately point CROSSVERIFY_CONFIG to a nonexistent file to verify static fallback to DefaultConfig().
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(base, "missing_default_config.yaml"))

	runCLI := func(args ...string) (int, string, string) {
		var out, errOut bytes.Buffer
		code := Run(ctx, args, strings.NewReader(""), &out, &errOut)
		return code, out.String(), errOut.String()
	}

	// 1. sync (--json and human-readable, plus --verify-content=false tri-state check)
	code, outStr, errStr := runCLI("project", "sync", "--workspace", ws, "--json")
	if code != 0 || errStr != "" {
		t.Fatalf("sync --json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var syncResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &syncResp); err != nil {
		t.Fatalf("unmarshal sync JSON: %v\nraw:\n%s", err, outStr)
	}
	if syncResp.Action != transport.ProjectActionSync || syncResp.WorkspaceHash == "" || syncResp.GraphSummary == nil {
		t.Fatalf("unexpected sync JSON response: %+v", syncResp)
	}
	if syncResp.GraphSummary.FileCount < 5 || syncResp.GraphSummary.NodeCount == 0 || !syncResp.GraphSummary.Complete {
		t.Fatalf("unexpected sync graph summary: %+v", syncResp.GraphSummary)
	}

	// sync human-readable with -w shorthand and --verify-content=false
	code, outStr, errStr = runCLI("project", "sync", "-w", ws, "--verify-content=false")
	if code != 0 || errStr != "" {
		t.Fatalf("sync human failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	for _, want := range []string{"Project Action: sync", "Workspace Hash: " + syncResp.WorkspaceHash, "Graph: gen=", "files=", "nodes="} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("sync human output missing %q:\n%s", want, outStr)
		}
	}

	// Verify --verify-content=false actually flowed into SyncGraph (HintOnly=true on unchanged incremental reuse).
	code, outStr, errStr = runCLI("project", "sync", "-w", ws, "--verify-content=false", "--json")
	if code != 0 || errStr != "" {
		t.Fatalf("sync --verify-content=false --json failed: code=%d err=%q", code, errStr)
	}
	var hintSyncResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &hintSyncResp); err != nil {
		t.Fatalf("unmarshal hint sync JSON: %v", err)
	}
	if hintSyncResp.GraphSummary == nil || !hintSyncResp.GraphSummary.HintOnly {
		t.Fatalf("expected HintOnly=true when --verify-content=false reuses unchanged files, got %+v", hintSyncResp.GraphSummary)
	}

	// Restore verified full sync for downstream queries.
	code, _, errStr = runCLI("project", "sync", "--workspace", ws, "--verify-content=true", "--force-full", "--json")
	if code != 0 || errStr != "" {
		t.Fatalf("sync --force-full failed: code=%d err=%q", code, errStr)
	}

	// 2. query (blast_radius with --target-paths, both --json and human)
	code, outStr, errStr = runCLI(
		"project", "query",
		"--workspace", ws,
		"--query-kind", string(types.QueryBlastRadius),
		"--target-paths", "internal/auth/auth.go",
		"--max-depth", "3",
		"--json",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("query --json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var queryResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &queryResp); err != nil {
		t.Fatalf("unmarshal query JSON: %v\nraw:\n%s", err, outStr)
	}
	if queryResp.Action != transport.ProjectActionQuery || queryResp.QueryResult == nil || queryResp.QueryResult.Kind != types.QueryBlastRadius {
		t.Fatalf("unexpected query JSON response: %+v", queryResp)
	}
	if len(queryResp.QueryResult.Nodes) == 0 {
		t.Fatalf("expected non-empty blast_radius nodes, got %+v", queryResp.QueryResult)
	}

	code, outStr, errStr = runCLI(
		"project", "query",
		"--workspace", ws,
		"--query-kind", string(types.QueryBlastRadius),
		"--target-paths", "internal/auth/auth.go",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("query human failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	for _, want := range []string{"Project Action: query", "Query: kind=blast_radius", "Target Paths: internal/auth/auth.go", "Nodes ("} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("query human output missing %q:\n%s", want, outStr)
		}
	}

	// 3. understand (--json and human-readable with --focus-paths)
	code, outStr, errStr = runCLI(
		"project", "understand",
		"--workspace", ws,
		"--focus-paths", "internal/orders",
		"--json",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("understand --json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var underResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &underResp); err != nil {
		t.Fatalf("unmarshal understand JSON: %v\nraw:\n%s", err, outStr)
	}
	if underResp.Action != transport.ProjectActionUnderstand || underResp.Understanding == nil {
		t.Fatalf("unexpected understand JSON response: %+v", underResp)
	}
	if len(underResp.Understanding.Modules) == 0 {
		t.Fatalf("expected modules in ProjectUnderstanding, got %+v", underResp.Understanding)
	}

	code, outStr, errStr = runCLI("project", "understand", "--workspace", ws, "--detail", "compact")
	if code != 0 || errStr != "" {
		t.Fatalf("understand human failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	for _, want := range []string{"Project Action: understand", "Understanding:", "Modules (", "Testing Profile:"} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("understand human output missing %q:\n%s", want, outStr)
		}
	}

	// 4. discover (--json and human-readable, plus --perspectives and --include-evolution-risks=false)
	code, outStr, errStr = runCLI(
		"project", "discover",
		"--workspace", ws,
		"--perspectives", "architecture,reliability",
		"--perspectives", "code_quality",
		"--max-opportunities", "10",
		"--json",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("discover --json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var discResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &discResp); err != nil {
		t.Fatalf("unmarshal discover JSON: %v\nraw:\n%s", err, outStr)
	}
	if discResp.Action != transport.ProjectActionDiscover || discResp.GraphSummary == nil {
		t.Fatalf("unexpected discover JSON response: %+v", discResp)
	}

	// Verify --include-evolution-risks=false suppresses evolution risks.
	code, outStr, errStr = runCLI(
		"project", "discover",
		"--workspace", ws,
		"--include-evolution-risks=false",
		"--json",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("discover --include-evolution-risks=false failed: code=%d err=%q", code, errStr)
	}
	var discNoEvo transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &discNoEvo); err != nil {
		t.Fatalf("unmarshal discover no-evo JSON: %v", err)
	}
	if len(discNoEvo.EvolutionRisks) != 0 {
		t.Fatalf("expected 0 evolution_risks when --include-evolution-risks=false, got %d", len(discNoEvo.EvolutionRisks))
	}

	code, outStr, errStr = runCLI("project", "discover", "--workspace", ws)
	if code != 0 || errStr != "" {
		t.Fatalf("discover human failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	for _, want := range []string{"Project Action: discover", "Opportunities", "Evolution Risks"} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("discover human output missing %q:\n%s", want, outStr)
		}
	}

	// 5. impact (--json and human-readable)
	code, outStr, errStr = runCLI(
		"project", "impact",
		"--workspace", ws,
		"--target-paths", "internal/auth/auth.go",
		"--proposed-change", "Require signed JWT claims in ValidateToken",
		"--max-depth", "3",
		"--json",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("impact --json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var impResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &impResp); err != nil {
		t.Fatalf("unmarshal impact JSON: %v\nraw:\n%s", err, outStr)
	}
	if impResp.Action != transport.ProjectActionImpact || impResp.Impact == nil {
		t.Fatalf("unexpected impact JSON response: %+v", impResp)
	}
	if impResp.Impact.RelatedModules.Dimension == "" || impResp.Impact.BackwardCompatibility.Dimension == "" {
		t.Fatalf("expected populated 9-dimension impact report, got %+v", impResp.Impact)
	}

	code, outStr, errStr = runCLI(
		"project", "impact",
		"--workspace", ws,
		"--target-paths", "internal/auth/auth.go",
		"--proposed-change", "Require signed JWT claims in ValidateToken",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("impact human failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	for _, want := range []string{
		"Project Action: impact",
		"Impact Dimensions (9):",
		"Proposed Change: Require signed JWT claims in ValidateToken",
		"related_modules",
		"backward_compatibility",
	} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("impact human output missing %q:\n%s", want, outStr)
		}
	}

	// 6. invalidate (path-scoped --json, then full human-readable)
	code, outStr, errStr = runCLI(
		"project", "invalidate",
		"--workspace", ws,
		"--paths", "internal/auth/auth.go",
		"--json",
	)
	if code != 0 || errStr != "" {
		t.Fatalf("invalidate --paths --json failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	var invPathsResp transport.ProjectResponse
	if err := json.Unmarshal([]byte(outStr), &invPathsResp); err != nil {
		t.Fatalf("unmarshal invalidate paths JSON: %v\nraw:\n%s", err, outStr)
	}
	if invPathsResp.Action != transport.ProjectActionInvalidate || invPathsResp.InvalidatedScope != "paths" || !invPathsResp.CostLedgerPreserved {
		t.Fatalf("unexpected invalidate paths response: %+v", invPathsResp)
	}

	code, outStr, errStr = runCLI("project", "invalidate", "--workspace", ws)
	if code != 0 || errStr != "" {
		t.Fatalf("invalidate full human failed: code=%d out=%q err=%q", code, outStr, errStr)
	}
	for _, want := range []string{"Project Action: invalidate", "Invalidated Scope: full", "Cost Ledger Preserved: true"} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("invalidate human output missing %q:\n%s", want, outStr)
		}
	}

	// Verify --auto-sync=false fails after full invalidation (proving tri-state bool false is honored).
	code, _, errStr = runCLI("project", "understand", "--workspace", ws, "--auto-sync=false")
	if code == 0 {
		t.Fatalf("expected non-zero exit for understand --auto-sync=false after full invalidation")
	}
	if !strings.Contains(strings.ToLower(errStr), "sync") {
		t.Fatalf("expected stderr to mention sync requirement, got %q", errStr)
	}
}

func TestCLIProjectValidationErrorsCreateNoDirectories(t *testing.T) {
	ctx := context.Background()
	ws := createSyntheticGoRepo(t)
	base := t.TempDir()
	nonexistentSess := filepath.Join(base, "never_created_sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(base, "nonexistent_config.yaml"))

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "unknown_action",
			args:    []string{"project", "bogus_action", "--workspace", ws},
			wantErr: "unsupported project action",
		},
		{
			name:    "sync_with_use_model",
			args:    []string{"project", "sync", "--workspace", ws, "--use-model"},
			wantErr: "strictly static",
		},
		{
			name:    "query_missing_query_kind",
			args:    []string{"project", "query", "--workspace", ws},
			wantErr: "query_kind",
		},
		{
			name:    "impact_missing_target_and_proposed_change",
			args:    []string{"project", "impact", "--workspace", ws},
			wantErr: "target_paths or proposed_change",
		},
		{
			name:    "discover_invalid_perspective",
			args:    []string{"project", "discover", "--workspace", ws, "--perspectives", "not_a_perspective"},
			wantErr: "perspective",
		},
		{
			name:    "invalid_detail",
			args:    []string{"project", "sync", "--workspace", ws, "--detail", "verbose"},
			wantErr: "invalid detail",
		},
		{
			name:    "negative_budget",
			args:    []string{"project", "understand", "--workspace", ws, "--budget", "-1"},
			wantErr: "cost_budget_usd",
		},
		{
			name:    "explicit_empty_workspace",
			args:    []string{"project", "sync", "--workspace", ""},
			wantErr: "workspace_path is required",
		},
		{
			name:    "unexpected_positional_arg",
			args:    []string{"project", "sync", "--workspace", ws, "extra"},
			wantErr: "unexpected positional",
		},
		{
			name:    "invalid_bool_tri_state",
			args:    []string{"project", "sync", "--workspace", ws, "--verify-content=maybe"},
			wantErr: "verify-content",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			code := Run(ctx, tc.args, strings.NewReader(""), &out, &errOut)
			if code != 2 {
				t.Fatalf("args=%v expected exit 2, got %d (out=%q err=%q)", tc.args, code, out.String(), errOut.String())
			}
			if !strings.Contains(strings.ToLower(errOut.String()), strings.ToLower(tc.wantErr)) {
				t.Fatalf("args=%v expected stderr containing %q, got %q", tc.args, tc.wantErr, errOut.String())
			}
			if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
				t.Fatalf("args=%v unexpectedly created sessions dir %s (stat err=%v)", tc.args, nonexistentSess, err)
			}
		})
	}
}

func TestCLIProjectConfigFailClosed(t *testing.T) {
	ctx := context.Background()
	ws := createSyntheticGoRepo(t)
	base := t.TempDir()
	nonexistentSess := filepath.Join(base, "sessions_unused")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)

	missingCfg := filepath.Join(base, "explicit_missing.yaml")
	invalidCfg := filepath.Join(base, "invalid.yaml")
	if err := os.WriteFile(invalidCfg, []byte("magpie: [not: valid: yaml\n"), 0o600); err != nil {
		t.Fatalf("write invalid yaml: %v", err)
	}

	// Explicit --config pointing to a missing file fails closed even for static sync.
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"project", "sync", "--workspace", ws, "--config", missingCfg}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for explicit missing --config, got 0 (out=%q)", out.String())
	}

	// Explicit --config pointing to invalid YAML fails closed.
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"project", "sync", "--workspace", ws, "--config", invalidCfg}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for invalid --config YAML, got 0 (out=%q)", out.String())
	}

	// Missing default config with --use-model fails closed before creating any store dir.
	t.Setenv("CROSSVERIFY_CONFIG", missingCfg)
	out.Reset()
	errOut.Reset()
	code = Run(ctx, []string{"project", "understand", "--workspace", ws, "--use-model"}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit for missing config with --use-model, got 0 (out=%q)", out.String())
	}

	if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
		t.Fatalf("failed config loads must not create sessions dir %s (stat err=%v)", nonexistentSess, err)
	}
}

func TestCLIProjectOverlapGuardCreatesZeroDirectories(t *testing.T) {
	ctx := context.Background()
	ws := createSyntheticGoRepo(t)
	nestedSess := filepath.Join(ws, "nested_sessions")
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "nonexistent_config.yaml"))

	// Case 1: CROSSVERIFY_SESSIONS_DIR=<workspace>/nested_sessions (nonexistent)
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nestedSess)
	for _, actionArgs := range [][]string{
		{"project", "sync", "--workspace", ws},
		{"project", "understand", "--workspace", ws},
		{"project", "discover", "--workspace", ws},
		{"project", "impact", "--workspace", ws, "--target-paths", "internal/auth/auth.go"},
		{"project", "invalidate", "--workspace", ws},
	} {
		var out, errOut bytes.Buffer
		code := Run(ctx, actionArgs, strings.NewReader(""), &out, &errOut)
		if code == 0 {
			t.Fatalf("args=%v expected non-zero exit on overlap, got 0 (out=%q)", actionArgs, out.String())
		}
		if !strings.Contains(strings.ToLower(errOut.String()), "inside target workspace") {
			t.Fatalf("args=%v expected overlap error in stderr, got %q", actionArgs, errOut.String())
		}
		if _, err := os.Stat(nestedSess); !os.IsNotExist(err) {
			t.Fatalf("F-010 violation: args=%v created nested_sessions dir %s inside workspace (stat err=%v)", actionArgs, nestedSess, err)
		}
	}

	// Case 2: --sessions-dir flag override pointing inside workspace (even when env var is outside).
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", filepath.Join(t.TempDir(), "outside_sessions"))
	flagNested := filepath.Join(ws, "flag_nested_sessions")
	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"project", "sync", "--workspace", ws, "--sessions-dir", flagNested}, strings.NewReader(""), &out, &errOut)
	if code == 0 {
		t.Fatalf("expected non-zero exit when --sessions-dir overlaps workspace, got 0 (out=%q)", out.String())
	}
	if _, err := os.Stat(flagNested); !os.IsNotExist(err) {
		t.Fatalf("F-010 violation: --sessions-dir created %s inside workspace (stat err=%v)", flagNested, err)
	}
}

func TestCLIProjectDefaultsWorkspaceToCWD(t *testing.T) {
	ctx := context.Background()
	ws := createSyntheticGoRepo(t)
	sessDir := filepath.Join(t.TempDir(), "sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", sessDir)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(t.TempDir(), "nonexistent_config.yaml"))

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatalf("Getwd: %v", err)
	}
	if err := os.Chdir(ws); err != nil {
		t.Fatalf("Chdir(%s): %v", ws, err)
	}
	t.Cleanup(func() {
		_ = os.Chdir(origWD)
	})

	var out, errOut bytes.Buffer
	code := Run(ctx, []string{"project", "sync", "--json"}, strings.NewReader(""), &out, &errOut)
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("project sync with default cwd failed: code=%d out=%q err=%q", code, out.String(), errOut.String())
	}
	var resp transport.ProjectResponse
	if err := json.Unmarshal(out.Bytes(), &resp); err != nil {
		t.Fatalf("unmarshal sync JSON: %v", err)
	}
	if resp.GraphSummary == nil || resp.GraphSummary.FileCount < 5 {
		t.Fatalf("expected cwd workspace files to be indexed, got %+v", resp.GraphSummary)
	}
}

func TestCLIMCPLazyStartupCreatesZeroDirectories(t *testing.T) {
	ctx := context.Background()
	base := t.TempDir()
	nonexistentSess := filepath.Join(base, "mcp_lazy_sessions")
	t.Setenv("CROSSVERIFY_SESSIONS_DIR", nonexistentSess)
	t.Setenv("CROSSVERIFY_CONFIG", filepath.Join(base, "nonexistent_config.yaml"))

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","clientInfo":{"name":"test-client","version":"1.0"}}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
	}, "\n") + "\n"

	var stdout, stderr bytes.Buffer
	code := Run(ctx, []string{"mcp"}, strings.NewReader(input), &stdout, &stderr)
	if code != 0 {
		t.Fatalf("crossverify mcp failed: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr from crossverify mcp: %q", stderr.String())
	}

	lines := strings.Split(strings.TrimSpace(stdout.String()), "\n")
	if len(lines) != 2 {
		t.Fatalf("expected 2 JSON-RPC responses (initialize + tools/list), got %d:\n%s", len(lines), stdout.String())
	}

	var initResp struct {
		ID     int `json:"id"`
		Result struct {
			ServerInfo struct {
				Name string `json:"name"`
			} `json:"serverInfo"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &initResp); err != nil {
		t.Fatalf("unmarshal initialize response: %v (raw=%q)", err, lines[0])
	}
	if initResp.ID != 1 || initResp.Result.ServerInfo.Name != "crossverify" {
		t.Fatalf("unexpected initialize response: %+v", initResp)
	}

	var listResp struct {
		ID     int `json:"id"`
		Result struct {
			Tools []struct {
				Name string `json:"name"`
			} `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal([]byte(lines[1]), &listResp); err != nil {
		t.Fatalf("unmarshal tools/list response: %v (raw=%q)", err, lines[1])
	}
	if listResp.ID != 2 || len(listResp.Result.Tools) == 0 {
		t.Fatalf("unexpected tools/list response: %+v", listResp)
	}

	// F-010: MCP startup + initialize + tools/list MUST create ZERO directories on disk!
	if _, err := os.Stat(nonexistentSess); !os.IsNotExist(err) {
		t.Fatalf("F-010 violation: crossverify mcp startup created sessions dir %s (stat err=%v)", nonexistentSess, err)
	}
}
