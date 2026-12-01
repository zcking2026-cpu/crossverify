package cli

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/hook"
	"crossverify/internal/mcp"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const Version = "0.1.0"

func sessionsDir() string {
	if env := strings.TrimSpace(os.Getenv("CROSSVERIFY_SESSIONS_DIR")); env != "" {
		return env
	}
	return session.DefaultSessionsDir()
}

func buildService(cfgPath string) (*config.Config, *orchestrator.Service, error) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfg = config.DefaultConfig()
		} else {
			return nil, nil, err
		}
	}
	store, err := session.NewStore(sessionsDir())
	if err != nil {
		return nil, nil, err
	}
	pb := prompts.NewBuilder(cfg.PromptsDir)
	reg := engine.NewRegistry()
	reg.Register(engine.NewMagpieAPIEngine(cfg.Magpie, pb))
	return cfg, orchestrator.New(cfg, store, reg, pb), nil
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `crossverify %s — cross-model independent verification gate (MCP + CLI)

Usage:
  crossverify mcp                         Run Stdio MCP server (for Antigravity, Codex, Claude Desktop)
  crossverify audit [flags]               Run a 3-stage verification audit from the terminal
  crossverify reverify [flags]            Continue an existing audit session for re-verification
  crossverify status --id <id> [flags]    Inspect status/report of an audit session
  crossverify cancel --id <id>            Cancel a running audit session
  crossverify doctor                      Verify config, Magpie connectivity, and configured models
  crossverify trust add <workspace_path>  Trust .crossverify.yaml verify_commands for a workspace
  crossverify hook pre-tool               PreToolUse commit gate (Antigravity / Codex / Claude Code)
  crossverify hook git-pre-commit [dir]   Universal Git pre-commit hook check
  crossverify --help | --version
`, Version)
}

func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	sub := args[0]
	rest := args[1:]

	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "-v", "--version", "version":
		fmt.Fprintf(stdout, "crossverify %s\n", Version)
		return 0
	case "mcp", "--stdio":
		return runMCP(ctx, stdin, stdout, stderr)
	case "doctor":
		return runDoctor(ctx, stdout, stderr)
	case "trust":
		return runTrust(rest, stdout, stderr)
	case "hook":
		return runHook(rest, stdin, stdout, stderr)
	case "audit":
		return runAudit(ctx, rest, stdout, stderr)
	case "reverify":
		return runReverify(ctx, rest, stdout, stderr)
	case "status":
		return runStatus(ctx, rest, stdout, stderr)
	case "cancel":
		return runCancel(rest, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 2
	}
}

func runMCP(ctx context.Context, stdin io.Reader, stdout, stderr io.Writer) int {
	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "crossverify mcp init error: %v\n", err)
		return 1
	}
	srv := mcp.NewServer(svc, Version)
	if err := srv.Serve(ctx, stdin, stdout); err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "crossverify mcp error: %v\n", err)
		return 1
	}
	return 0
}

func runDoctor(ctx context.Context, stdout, stderr io.Writer) int {
	cfgPath := config.DefaultConfigPath()
	cfg, err := config.Load(cfgPath)
	cfgMissing := false
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			cfgMissing = true
			cfg = config.DefaultConfig()
		} else {
			fmt.Fprintf(stderr, "config error (%s): %v\n", cfgPath, err)
			return 1
		}
	}

	fmt.Fprintf(stdout, "crossverify doctor (%s)\n", Version)
	fmt.Fprintf(stdout, "  Config path:   %s", cfgPath)
	if cfgMissing {
		fmt.Fprintf(stdout, " (NOT FOUND — using defaults)\n")
	} else {
		fmt.Fprintf(stdout, " (loaded)\n")
	}
	fmt.Fprintf(stdout, "  Sessions dir:  %s\n", sessionsDir())
	fmt.Fprintf(stdout, "  Magpie URL:    %s\n", cfg.Magpie.BaseURL)
	hostFam := config.DetectHostFamily("", os.Getenv("CROSSVERIFY_HOST_FAMILY"), "")
	if hostFam == "" {
		fmt.Fprintf(stdout, "  Host family:   (unset via CROSSVERIFY_HOST_FAMILY; will detect from MCP clientInfo)\n")
	} else {
		fmt.Fprintf(stdout, "  Host family:   %s\n", hostFam)
	}

	eng := engine.NewMagpieAPIEngine(cfg.Magpie, prompts.NewBuilder(cfg.PromptsDir))
	health := eng.Health(ctx)
	if health.Reachable {
		fmt.Fprintf(stdout, "  Magpie status: reachable (%d models advertised)\n", len(health.AvailableModels))
	} else {
		fmt.Fprintf(stdout, "  Magpie status: UNREACHABLE (%s)\n", health.Error)
	}

	availSet := map[string]bool{}
	for _, id := range health.AvailableModels {
		availSet[strings.ToLower(id)] = true
	}

	if len(cfg.Models) == 0 {
		fmt.Fprintf(stdout, "\nNo models configured yet. Create %s with a starter config:\n\n", cfgPath)
		fmt.Fprintf(stdout, `magpie:
  base_url: "http://127.0.0.1:3425/v1"
  api_key: "magpie"
defaults:
  reviewer_count: 1
  reverify_scope: failing_only
models:
  - alias: claude-opus
    family: anthropic
    engine: magpie-api
    model: "claude/claude-opus-4-6"
    reasoning_effort: "high"
  - alias: codex-gpt
    family: openai
    engine: magpie-api
    model: "codex/gpt-5.4"
    reasoning_effort: "high"
  - alias: agy-gemini
    family: google
    engine: magpie-api
    model: "antigravity/gemini-2.5-pro"
    reasoning_effort: "high"
`)
	} else {
		fmt.Fprintf(stdout, "\nConfigured models (default reviewer_count=%d, reverify_scope=%s):\n", cfg.Defaults.ReviewerCount, cfg.Defaults.ReverifyScope)
		for _, m := range cfg.Models {
			presence := "not in /v1/models"
			if !health.Reachable {
				presence = "unchecked (magpie unreachable)"
			} else if availSet[strings.ToLower(m.Model)] {
				presence = "available in magpie"
			}
			fmt.Fprintf(stdout, "  - %-16s family=%-10s model=%-32s [%s]\n", m.Alias, m.Family, m.Model, presence)
		}
	}

	if !health.Reachable || cfgMissing {
		return 1
	}
	return 0
}

func runTrust(args []string, stdout, stderr io.Writer) int {
	if len(args) < 2 || args[0] != "add" {
		fmt.Fprintf(stderr, "Usage: crossverify trust add <workspace_path>\n")
		return 2
	}
	ws := args[1]
	cfgPath := config.DefaultConfigPath()
	sha, names, err := config.TrustWorkspaceCommands(cfgPath, ws)
	if err != nil {
		fmt.Fprintf(stderr, "trust add failed: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Trusted .crossverify.yaml for %s\n  Commands: %s\n  SHA-256:  %s\n  Saved to: %s\n", ws, strings.Join(names, ", "), sha, cfgPath)
	return 0
}

func runHook(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintf(stderr, "Usage: crossverify hook <pre-tool|git-pre-commit> [workspace_dir]\n")
		return 2
	}
	switch args[0] {
	case "pre-tool":
		return hook.RunPreTool(stdin, stdout, stderr, sessionsDir())
	case "git-pre-commit":
		ws := ""
		if len(args) > 1 {
			ws = args[1]
		}
		return hook.RunGitPreCommit(ws, stdout, stderr, sessionsDir())
	default:
		fmt.Fprintf(stderr, "unknown hook mode %q (expected pre-tool or git-pre-commit)\n", args[0])
		return 2
	}
}

func splitCSV(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	var out []string
	for _, p := range parts {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

func printAuditResult(w io.Writer, resp *types.AuditResponse, asJSON bool) {
	if asJSON {
		b, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	fmt.Fprintf(w, "Audit ID: %s | Status: %s | Verdict: %s | Round: %d (substantive %d/%d)\n",
		resp.AuditID, resp.Status, resp.Verdict, resp.Round, resp.SubstantiveRound, resp.MaxRounds)
	if resp.Report != nil && resp.Report.Summary != "" {
		fmt.Fprintf(w, "Summary: %s\n", resp.Report.Summary)
	}
	if resp.NextAction != "" {
		fmt.Fprintf(w, "Next: %s\n", resp.NextAction)
	}
	if resp.Error != "" {
		fmt.Fprintf(w, "Error: %s\n", resp.Error)
	}
}

func runAudit(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit", flag.ContinueOnError)
	fs.SetOutput(stderr)
	ws := fs.String("workspace", ".", "Workspace root path")
	objective := fs.String("objective", "", "Neutral verification objective")
	auditType := fs.String("type", string(types.AuditCodeDelivery), "code_delivery|design_or_plan|general_artifact")
	planPath := fs.String("plan", "", "Plan/spec file path")
	artifacts := fs.String("artifact", "", "Comma-separated artifact file paths")
	diffBase := fs.String("diff-base", "", "Git diff base ref")
	modelsCSV := fs.String("models", "", "Comma-separated explicit models/aliases")
	count := fs.Int("count", 0, "Reviewer model count")
	callerFam := fs.String("caller-family", "", "Host model family")
	allowSame := fs.Bool("allow-same-family", false, "Allow same-family review")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}
	wait := 25
	resp, err := svc.StartAudit(ctx, types.StartAuditRequest{
		WorkspacePath:   *ws,
		Objective:       *objective,
		AuditType:       types.AuditType(*auditType),
		PlanPath:        *planPath,
		ArtifactPaths:   splitCSV(*artifacts),
		DiffBase:        *diffBase,
		Models:          splitCSV(*modelsCSV),
		ReviewerCount:   *count,
		CallerFamily:    *callerFam,
		AllowSameFamily: *allowSame,
		WaitSeconds:     &wait,
	}, "", nil)
	if err != nil {
		fmt.Fprintf(stderr, "audit error: %v\n", err)
		return 1
	}
	for resp.Status == types.JobRunning {
		resp, err = svc.GetStatus(ctx, resp.AuditID, 25, nil)
		if err != nil {
			fmt.Fprintf(stderr, "poll error: %v\n", err)
			return 1
		}
	}
	printAuditResult(stdout, resp, *asJSON)
	if resp.Status != types.JobCompleted {
		return 1
	}
	return 0
}

func runReverify(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reverify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "Audit ID")
	response := fs.String("response", "", "Author response / fix summary")
	artifacts := fs.String("artifact", "", "Comma-separated updated artifact paths")
	scope := fs.String("scope", "", "failing_only|all")
	coldStart := fs.Bool("cold-start", false, "Fresh model context without prior transcript")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}
	wait := 25
	resp, err := svc.Reverify(ctx, types.ReverifyRequest{
		AuditID:        *id,
		AuthorResponse: *response,
		ArtifactPaths:  splitCSV(*artifacts),
		ReverifyScope:  types.ReverifyScope(*scope),
		ColdStart:      *coldStart,
		WaitSeconds:    &wait,
	}, nil)
	if err != nil {
		fmt.Fprintf(stderr, "reverify error: %v\n", err)
		return 1
	}
	for resp.Status == types.JobRunning {
		resp, err = svc.GetStatus(ctx, resp.AuditID, 25, nil)
		if err != nil {
			fmt.Fprintf(stderr, "poll error: %v\n", err)
			return 1
		}
	}
	printAuditResult(stdout, resp, *asJSON)
	if resp.Status != types.JobCompleted {
		return 1
	}
	return 0
}

func runStatus(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "Audit ID")
	wait := fs.Int("wait", 0, "Seconds to wait if running (0-50)")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}
	resp, err := svc.GetStatus(ctx, *id, *wait, nil)
	if err != nil {
		fmt.Fprintf(stderr, "status error: %v\n", err)
		return 1
	}
	printAuditResult(stdout, resp, *asJSON)
	return 0
}

func runCancel(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cancel", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "Audit ID")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}
	resp, err := svc.Cancel(*id)
	if err != nil {
		fmt.Fprintf(stderr, "cancel error: %v\n", err)
		return 1
	}
	printAuditResult(stdout, resp, false)
	return 0
}
