package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/hook"
	"crossverify/internal/mcp"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const Version = "1.1.0"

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
  crossverify approve --id <id> --reason "..."  Human-only interactive terminal sign-off for an audit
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
	case "approve":
		return runApprove(ctx, rest, stdin, stdout, stderr)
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

	usableModels := 0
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
			inMagpie := health.Reachable && availSet[strings.ToLower(m.Model)]
			presence := "not in /v1/models"
			if !health.Reachable {
				presence = "unchecked (magpie unreachable)"
			} else if inMagpie {
				presence = "available in magpie"
				sameFam := hostFam != "" && strings.EqualFold(m.Family, hostFam)
				if cfg.Defaults.AllowSameFamily || !sameFam {
					usableModels++
				}
			}
			fmt.Fprintf(stdout, "  - %-16s family=%-10s model=%-32s [%s]\n", m.Alias, m.Family, m.Model, presence)
		}
	}

	if !health.Reachable || cfgMissing {
		return 1
	}
	if len(cfg.Models) == 0 {
		fmt.Fprintln(stderr, "doctor error: no reviewer models are configured in config.yaml")
		return 1
	}
	if usableModels == 0 {
		if hostFam != "" && !cfg.Defaults.AllowSameFamily {
			fmt.Fprintf(stderr, "doctor error: no online cross-family reviewer model is available in Magpie for host family %q\n", hostFam)
		} else {
			fmt.Fprintln(stderr, "doctor error: none of the configured reviewer models are online in Magpie /v1/models")
		}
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

type multiStringFlag []string

func (m *multiStringFlag) String() string {
	return strings.Join(*m, ",")
}

func (m *multiStringFlag) Set(val string) error {
	*m = append(*m, val)
	return nil
}

// parseArtifactPathFlags parses repeatable --artifact values while preserving literal boundary
// whitespace (never trimming `" spec.md"` into `"spec.md"`). Supports both repeatable flags
// (`--artifact "a.md" --artifact " spec.md"`) and legacy single-flag CSV (`--artifact a.md,b.md`) (F-008).
func parseArtifactPathFlags(rawValues []string, workspaceRoot string) []string {
	if len(rawValues) == 0 {
		return nil
	}
	var out []string
	if len(rawValues) > 1 {
		for _, v := range rawValues {
			if v != "" {
				out = append(out, v)
			}
		}
		return out
	}
	single := rawValues[0]
	if single == "" {
		return nil
	}
	if !strings.Contains(single, ",") {
		return []string{single}
	}
	// If the literal path containing a comma exists on disk, treat it as a single path.
	if workspaceRoot != "" {
		cand := single
		if !filepath.IsAbs(filepath.FromSlash(cand)) {
			cand = filepath.Join(workspaceRoot, filepath.FromSlash(cand))
		}
		if _, err := os.Stat(cand); err == nil {
			return []string{single}
		}
	}
	for _, p := range strings.Split(single, ",") {
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}

// parseHostCmdJSONFlags parses repeatable --host-cmd-json values (each a JSON object,
// JSON array of HostCommandOutput objects, or @path/to/file.json) enforcing explicit exit_code (F-019).
func parseHostCmdJSONFlags(rawValues []string) ([]types.HostCommandOutput, error) {
	var out []types.HostCommandOutput
	for _, raw := range rawValues {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		var data []byte
		if strings.HasPrefix(s, "@") {
			path := strings.TrimSpace(s[1:])
			if path == "" {
				return nil, errors.New("empty @file path for --host-cmd-json")
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read --host-cmd-json file %q: %w", path, err)
			}
			data = b
		} else {
			data = []byte(s)
		}
		trimmed := strings.TrimSpace(string(data))
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "[") {
			var arr []types.HostCommandOutput
			if err := json.Unmarshal([]byte(trimmed), &arr); err != nil {
				return nil, err
			}
			out = append(out, arr...)
		} else {
			var one types.HostCommandOutput
			if err := json.Unmarshal([]byte(trimmed), &one); err != nil {
				return nil, err
			}
			out = append(out, one)
		}
	}
	return out, nil
}

func formatUsageSummary(u types.TokenUsage) string {
	if u.ReportedCalls == 0 {
		return fmt.Sprintf("unavailable (%d call(s))", u.Calls)
	}
	status := "complete"
	if !u.UsageComplete {
		status = fmt.Sprintf("partial %d/%d calls", u.ReportedCalls, u.Calls)
	}
	extra := ""
	if u.ReasoningTokens > 0 {
		extra += fmt.Sprintf(" reasoning=%d", u.ReasoningTokens)
	}
	if u.CacheReadTokens > 0 {
		extra += fmt.Sprintf(" cache_read=%d", u.CacheReadTokens)
	}
	return fmt.Sprintf("prompt=%d completion=%d%s total=%d (%s)", u.PromptTokens, u.CompletionTokens, extra, u.TotalTokens, status)
}

func printAuditResult(w io.Writer, resp *types.AuditResponse, asJSON bool) {
	if asJSON {
		b, _ := json.MarshalIndent(resp, "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	fmt.Fprintf(w, "Audit ID: %s | Type: %s | Status: %s | Verdict: %s | Round: %d (substantive %d/%d)\n",
		resp.AuditID, resp.AuditType, resp.Status, resp.Verdict, resp.Round, resp.SubstantiveRound, resp.MaxRounds)
	if resp.HumanApproval != nil {
		fmt.Fprintf(w, "Human Approval: approved at %s | reason: %s", resp.HumanApproval.ApprovedAt.Format(time.RFC3339), resp.HumanApproval.Reason)
		if len(resp.HumanApproval.AcknowledgedIDs) > 0 {
			fmt.Fprintf(w, " | acknowledged: %v", resp.HumanApproval.AcknowledgedIDs)
		}
		fmt.Fprintln(w)
	}
	if resp.LatestTelemetry != nil {
		fmt.Fprintf(w, "Round telemetry: %dms | usage: %s\n", resp.LatestTelemetry.DurationMs, formatUsageSummary(resp.LatestTelemetry.TotalUsage))
	}
	if resp.CumulativeUsage != nil {
		fmt.Fprintf(w, "Session cumulative usage: %s\n", formatUsageSummary(*resp.CumulativeUsage))
	}
	if resp.Report != nil {
		if resp.Report.Summary != "" {
			fmt.Fprintf(w, "Summary: %s\n", resp.Report.Summary)
		}
		if oe := resp.Report.OptionEvaluation; oe != nil {
			fmt.Fprintf(w, "Recommended Option: %s | Rationale: %s\n", oe.RecommendedOption, oe.Rationale)
			for _, opt := range oe.Options {
				fmt.Fprintf(w, "  - Option %s [%s]: %s\n", opt.OptionID, opt.Feasibility, opt.Title)
			}
			if oe.SuggestedAlternative != "" {
				fmt.Fprintf(w, "Suggested Alternative: %s\n", oe.SuggestedAlternative)
			}
		}
		if len(resp.Report.Findings) > 0 {
			fmt.Fprintf(w, "Findings (%d):\n", len(resp.Report.Findings))
			for _, f := range resp.Report.Findings {
				optTag := ""
				if f.OptionID != "" {
					optTag = " opt=" + f.OptionID
				}
				fmt.Fprintf(w, "  - %s [%s %s%s] %s: %s\n", f.ID, f.Severity, f.Status, optTag, f.Location, f.Summary)
				if mf := strings.TrimSpace(f.MinimalFix); mf != "" {
					fmt.Fprintf(w, "      minimal_fix: %s\n", mf)
				}
			}
		}
	}
	if resp.MultiModelReport != nil {
		fmt.Fprintf(w, "Multi-model verdicts: %v (consensus=%d, single_catches=%d, disagreements=%d)\n",
			resp.MultiModelReport.PerModelVerdicts,
			len(resp.MultiModelReport.ConsensusIssues),
			len(resp.MultiModelReport.SingleModelCatches),
			len(resp.MultiModelReport.DirectDisagreements))
		for _, d := range resp.MultiModelReport.DirectDisagreements {
			fmt.Fprintf(w, "  - Disagreement [%s]: %s\n", d.Area, d.Note)
		}
	}
	for _, warn := range resp.Warnings {
		fmt.Fprintf(w, "Warning: %s\n", warn)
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
	auditType := fs.String("type", string(types.AuditCodeDelivery), "code_delivery|design_or_plan|general_artifact|option_selection")
	deliveryMode := fs.String("delivery-mode", "", "For code_delivery: pre_commit (default) or committed")
	planPath := fs.String("plan", "", "Plan/spec file path")
	var artifactFlags multiStringFlag
	fs.Var(&artifactFlags, "artifact", "Artifact file path (repeatable; or comma-separated without trimming literal boundary whitespace)")
	optionsJSON := fs.String("options-json", "", "JSON array of candidate options for option_selection")
	var hostCmdJSONs multiStringFlag
	fs.Var(&hostCmdJSONs, "host-cmd-json", "Host verification command output as JSON object/array or @file (repeatable; requires explicit exit_code)")
	diffBase := fs.String("diff-base", "", "Git diff base ref")
	modelsCSV := fs.String("models", "", "Comma-separated explicit models/aliases")
	count := fs.Int("count", 0, "Reviewer model count")
	callerFam := fs.String("caller-family", "", "Host model family")
	allowSame := fs.Bool("allow-same-family", false, "Allow same-family review")
	effort := fs.String("effort", "", "Optional one-round reasoning_effort override (low|medium|high|xhigh|none)")
	maxTurns := fs.Int("max-turns", 0, "Optional one-round max_turns override (0 inherits; explicit non-zero in [4, 40])")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var opts []types.CandidateOption
	if strings.TrimSpace(*optionsJSON) != "" {
		if err := json.Unmarshal([]byte(*optionsJSON), &opts); err != nil {
			fmt.Fprintf(stderr, "invalid --options-json: %v\n", err)
			return 2
		}
	}
	hostOutputs, err := parseHostCmdJSONFlags(hostCmdJSONs)
	if err != nil {
		fmt.Fprintf(stderr, "invalid --host-cmd-json: %v\n", err)
		return 2
	}

	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}
	wait := 25
	resp, err := svc.StartAudit(ctx, types.StartAuditRequest{
		WorkspacePath:      *ws,
		Objective:          *objective,
		AuditType:          types.AuditType(*auditType),
		DeliveryMode:       types.DeliveryMode(*deliveryMode),
		PlanPath:           *planPath,
		ArtifactPaths:      parseArtifactPathFlags(artifactFlags, *ws),
		Options:            opts,
		HostCommandOutputs: hostOutputs,
		DiffBase:           *diffBase,
		Models:             splitCSV(*modelsCSV),
		ReviewerCount:      *count,
		CallerFamily:       *callerFam,
		AllowSameFamily:    *allowSame,
		ReasoningEffort:    *effort,
		MaxTurns:           *maxTurns,
		WaitSeconds:        &wait,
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
	var artifactFlags multiStringFlag
	fs.Var(&artifactFlags, "artifact", "Updated artifact file path (repeatable; or comma-separated without trimming literal boundary whitespace)")
	optionsJSON := fs.String("options-json", "", "JSON array of updated candidate options for option_selection")
	var hostCmdJSONs multiStringFlag
	fs.Var(&hostCmdJSONs, "host-cmd-json", "Host verification command output as JSON object/array or @file (repeatable; requires explicit exit_code)")
	scope := fs.String("scope", "", "failing_only|all")
	coldStart := fs.Bool("cold-start", false, "Fresh model context without prior transcript")
	triageOnly := fs.Bool("triage-only", false, "Pre-code plan-alignment mode (no substantive round consumed; never grants PASS)")
	effort := fs.String("effort", "", "Optional one-round reasoning_effort override (low|medium|high|xhigh|none)")
	maxTurns := fs.Int("max-turns", 0, "Optional one-round max_turns override (0 inherits; explicit non-zero in [4, 40])")
	asJSON := fs.Bool("json", false, "Output JSON")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var opts []types.CandidateOption
	if strings.TrimSpace(*optionsJSON) != "" {
		if err := json.Unmarshal([]byte(*optionsJSON), &opts); err != nil {
			fmt.Fprintf(stderr, "invalid --options-json: %v\n", err)
			return 2
		}
	}
	hostOutputs, err := parseHostCmdJSONFlags(hostCmdJSONs)
	if err != nil {
		fmt.Fprintf(stderr, "invalid --host-cmd-json: %v\n", err)
		return 2
	}

	_, svc, err := buildService(config.DefaultConfigPath())
	if err != nil {
		fmt.Fprintf(stderr, "init error: %v\n", err)
		return 1
	}
	wsForArtifacts := ""
	if len(artifactFlags) == 1 && strings.Contains(artifactFlags[0], ",") && strings.TrimSpace(*id) != "" {
		if store, serr := session.NewStore(sessionsDir()); serr == nil {
			if sess, lerr := store.Load(strings.TrimSpace(*id)); lerr == nil {
				wsForArtifacts = sess.Request.WorkspacePath
				if wsForArtifacts == "" {
					wsForArtifacts = sess.WorkspacePath
				}
			}
		}
	}

	wait := 25
	resp, err := svc.Reverify(ctx, types.ReverifyRequest{
		AuditID:            *id,
		AuthorResponse:     *response,
		ArtifactPaths:      parseArtifactPathFlags(artifactFlags, wsForArtifacts),
		Options:            opts,
		HostCommandOutputs: hostOutputs,
		ReverifyScope:      types.ReverifyScope(*scope),
		ColdStart:          *coldStart,
		TriageOnly:         *triageOnly,
		ReasoningEffort:    *effort,
		MaxTurns:           *maxTurns,
		WaitSeconds:        &wait,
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

// isInteractiveTerminalHook allows deterministic unit tests of TTY enforcement in runApprove.
var isInteractiveTerminalHook func(r io.Reader) bool

func isInteractiveTerminal(r io.Reader) bool {
	if isInteractiveTerminalHook != nil {
		return isInteractiveTerminalHook(r)
	}
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func collectOpenFindingIDs(sess *types.Session) []string {
	if sess == nil {
		return nil
	}
	seen := map[string]bool{}
	var ids []string
	addFrom := func(findings []types.Finding) {
		for _, f := range findings {
			if f.ID == "" || seen[f.ID] {
				continue
			}
			if f.Status == types.StatusOpen || f.Status == types.StatusDisputed {
				seen[f.ID] = true
				ids = append(ids, f.ID)
			}
		}
	}
	if sess.LatestSingle != nil {
		addFrom(sess.LatestSingle.Findings)
	}
	for _, st := range sess.Reviewers {
		if st != nil && st.LatestResult != nil {
			addFrom(st.LatestResult.Findings)
		}
	}
	slices.Sort(ids)
	return ids
}

// runApprove implements `crossverify approve --id <audit_id> --reason "..."`, a strictly human-only
// interactive terminal sign-off that records approval metadata and binds it to the current Git tree.
func runApprove(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("approve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	id := fs.String("id", "", "Audit ID to approve (required)")
	reason := fs.String("reason", "", "Human approval rationale (required)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	auditID := strings.TrimSpace(*id)
	reasonText := strings.TrimSpace(*reason)
	if auditID == "" || reasonText == "" {
		fmt.Fprintln(stderr, "approve error: both --id and non-empty --reason are required")
		return 2
	}
	if !isInteractiveTerminal(stdin) {
		fmt.Fprintln(stderr, "approve error: crossverify approve must be run interactively by a human in a terminal (TTY required)")
		return 1
	}

	store, err := session.NewStore(sessionsDir())
	if err != nil {
		fmt.Fprintf(stderr, "approve error: %v\n", err)
		return 1
	}
	sess, err := store.Load(auditID)
	if err != nil {
		fmt.Fprintf(stderr, "approve error: load audit %s: %v\n", auditID, err)
		return 1
	}
	if sess.Status == types.JobRunning {
		fmt.Fprintf(stderr, "approve error: audit %s is currently running; wait for completion or cancel first\n", auditID)
		return 1
	}
	if sess.AuditType != "" && sess.AuditType != types.AuditCodeDelivery {
		fmt.Fprintf(stderr, "approve error: only code_delivery audits can unlock git commit/push (got audit_type=%s)\n", sess.AuditType)
		return 1
	}

	origTotalRounds := sess.TotalRounds
	origUpdatedAt := sess.UpdatedAt
	openIDs := collectOpenFindingIDs(sess)
	fmt.Fprintf(stdout, "CrossVerify Human Sign-Off\n")
	fmt.Fprintf(stdout, "  Audit ID:         %s\n", sess.AuditID)
	fmt.Fprintf(stdout, "  Workspace:        %s\n", sess.WorkspacePath)
	fmt.Fprintf(stdout, "  Original Verdict: %s\n", sess.LatestVerdict)
	if len(openIDs) > 0 {
		fmt.Fprintf(stdout, "  Open Findings:    %s\n", strings.Join(openIDs, ", "))
	} else {
		fmt.Fprintf(stdout, "  Open Findings:    (none)\n")
	}
	fmt.Fprintf(stdout, "  Reason:           %s\n", reasonText)
	fmt.Fprintf(stdout, `Type "APPROVE" to sign off and unlock git commit/push for the current workspace state: `)

	br := bufio.NewReader(stdin)
	line, readErr := br.ReadString('\n')
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		fmt.Fprintf(stderr, "approve error: failed to read confirmation: %v\n", readErr)
		return 1
	}
	if strings.TrimSpace(line) != "APPROVE" {
		fmt.Fprintln(stderr, "Approval cancelled (confirmation did not match \"APPROVE\").")
		return 1
	}

	// F-007: Re-load session after interactive confirmation so concurrent verify_reverify rounds
	// or running jobs are never silently overwritten.
	fresh, err := store.Load(auditID)
	if err != nil {
		fmt.Fprintf(stderr, "approve error: reload audit %s: %v\n", auditID, err)
		return 1
	}
	if fresh.Status == types.JobRunning {
		fmt.Fprintf(stderr, "approve error: audit %s started running while awaiting confirmation; aborting approval\n", auditID)
		return 1
	}
	if fresh.TotalRounds != origTotalRounds || !fresh.UpdatedAt.Equal(origUpdatedAt) {
		fmt.Fprintf(stderr, "approve error: audit %s changed while awaiting confirmation (rounds %d->%d); inspect latest status and re-run crossverify approve\n",
			auditID, origTotalRounds, fresh.TotalRounds)
		return 1
	}

	// F-008: Bind approval strictly to the current workspace Git state; fail cleanly if Git is unavailable.
	ws := fresh.Request.WorkspacePath
	if ws == "" {
		ws = fresh.WorkspacePath
	}
	sb, sberr := sandbox.New(ws, nil, nil)
	if sberr != nil {
		fmt.Fprintf(stderr, "approve error: cannot bind approval because workspace %q is unavailable: %v\n", ws, sberr)
		return 1
	}
	gc := sb.CollectTrustedGitContext(ctx, "", types.DeliveryPreCommit)
	if !gc.Available {
		fmt.Fprintf(stderr, "approve error: cannot bind approval because Git workspace snapshot is unavailable for %q\n", ws)
		return 1
	}

	delCopy := append([]string{}, gc.DeletedFiles...)
	slices.Sort(delCopy)
	fresh.VerifiedDeletedFiles = delCopy
	fresh.VerifiedDeletedFilesTracked = true
	fresh.VerifiedHeadSHA = gc.HeadFullSHA
	fresh.VerifiedTreeSHA = ""
	if len(gc.FileHashes) == 0 && len(delCopy) == 0 {
		fresh.VerifiedTreeSHA = gc.HeadTreeSHA
	}
	fh := make(map[string]string, len(gc.FileHashes))
	for k, v := range gc.FileHashes {
		fh[k] = v
	}
	fresh.VerifiedFileHashes = fh
	fresh.VerifiedStagedFileHashes = nil
	if len(gc.StagedFileHashes) > 0 {
		sfh := make(map[string]string, len(gc.StagedFileHashes))
		for k, v := range gc.StagedFileHashes {
			sfh[k] = v
		}
		fresh.VerifiedStagedFileHashes = sfh
	}
	fresh.VerifiedFileHashesTracked = true
	fresh.VerifiedGitUnavailable = false

	now := time.Now().UTC()
	fresh.HumanApproval = &types.HumanApproval{
		ApprovedAt:      now,
		Reason:          reasonText,
		AcknowledgedIDs: openIDs,
		ApprovedByTTY:   true,
		OriginalVerdict: fresh.LatestVerdict,
	}
	fresh.UpdatedAt = now
	if err := store.Save(fresh); err != nil {
		fmt.Fprintf(stderr, "approve error: save session: %v\n", err)
		return 1
	}
	fmt.Fprintf(stdout, "Approved audit %s at %s. Subsequent workspace edits will invalidate this approval.\n",
		fresh.AuditID, now.Format(time.RFC3339))
	return 0
}
