package eval

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"crossverify/internal/config"
	"crossverify/internal/engine"
	"crossverify/internal/orchestrator"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	defaultLiveCodingMaxRepairIterations = 2
	defaultLiveCodingTestTimeoutSeconds  = 60
	maxHostContextFiles                  = 32
	maxHostContextFileBytes              = 32 * 1024
)

const liveCodingDisclosureNote = "Live coding evaluation delegates code generation and repair to an explicit HostCodingAgent (never autonomous CrossVerify authoring). CrossVerify owns project understanding, requirement discovery, confined edit validation, confined test observation, cross-family Gate v2.0 verification, shared suite budget enforcement, and knowledge graph updates."

// ErrAcceptanceTestIntegrityViolation is returned when an evaluator-owned acceptance test
// or protected fixture file is modified, deleted, replaced by a symlink, or tampered with.
var ErrAcceptanceTestIntegrityViolation = errors.New("acceptance test integrity violation")

// suiteLedgerBoundAgent is implemented by metered HostCodingAgent implementations
// that can prove pointer-identity binding to the evaluator-owned suite CostLedger.
type suiteLedgerBoundAgent interface {
	SuiteCostLedger() *engine.CostLedger
}

// DefaultLiveCodingScenarios returns the realistic built-in Go feature + bugfix scenario
// with a real compiling Go module and executable unit tests.
func DefaultLiveCodingScenarios() []LiveCodingScenarioSpec {
	return []LiveCodingScenarioSpec{
		{
			ScenarioID: "go_invoice_discount_and_tax",
			Title:      "Invoice discount clamping, negative input validation, and half-up tax rounding",
			Objective:  "Fix invoice.CalculateTotal in invoice.go to validate negative inputs, clamp discountPercent above 100 to 100, and apply half-up integer basis-point tax rounding.",
			RequirementsText: strings.TrimSpace(`
Requirement 1: invoice.CalculateTotal(subtotalCents, discountPercent, taxBps int) (int, error) MUST return a non-nil error if subtotalCents < 0, discountPercent < 0, or taxBps < 0.
Requirement 2: When discountPercent > 100, CalculateTotal MUST cap the effective discount at 100% so the discounted subtotal is 0 and never negative.
Requirement 3: CalculateTotal MUST apply the integer discount before tax (discounted = subtotalCents - (subtotalCents * effectiveDiscount) / 100) and compute tax using integer half-up rounding: tax = (discounted * taxBps + 5000) / 10000, returning discounted + tax.
`),
			FocusPaths:  []string{"invoice.go", "invoice_test.go"},
			TestCommand: []string{"go", "test", "-json", "-count=1", "./..."},
			Files: map[string]string{
				"go.mod": "module example.com/liveinvoice\n\ngo 1.22\n",
				"invoice.go": `package invoice

// CalculateTotal returns the final invoice amount in cents after applying a percentage
// discount and basis-point tax rate.
func CalculateTotal(subtotalCents int, discountPercent int, taxBps int) (int, error) {
	discounted := subtotalCents - (subtotalCents*discountPercent)/100
	tax := (discounted * taxBps) / 10000
	return discounted + tax, nil
}
`,
				"invoice_test.go": `package invoice

import "testing"

func TestCalculateTotalNominal(t *testing.T) {
	got, err := CalculateTotal(10000, 10, 800)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 10000 - 10% = 9000; 8% tax = 720; total = 9720.
	if got != 9720 {
		t.Fatalf("got %d, want 9720", got)
	}
}

func TestCalculateTotalRejectsNegativeInputs(t *testing.T) {
	cases := [][3]int{
		{-1, 0, 0},
		{100, -5, 0},
		{100, 0, -1},
	}
	for _, tc := range cases {
		if _, err := CalculateTotal(tc[0], tc[1], tc[2]); err == nil {
			t.Fatalf("CalculateTotal(%d, %d, %d): expected error, got nil", tc[0], tc[1], tc[2])
		}
	}
}

func TestCalculateTotalCapsDiscountOver100(t *testing.T) {
	got, err := CalculateTotal(5000, 150, 825)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != 0 {
		t.Fatalf("got %d, want 0", got)
	}
}

func TestCalculateTotalHalfUpTaxRounding(t *testing.T) {
	// discounted = 100; tax = (100*550 + 5000)/10000 = 60000/10000 = 6 (floor would be 5).
	got, err := CalculateTotal(100, 0, 550)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got != 106 {
		t.Fatalf("got %d, want 106", got)
	}
}
`,
			},
		},
	}
}

// ProviderHostCodingAgent is a real LLM-backed HostCodingAgent whose every outbound HTTP
// call reserves and settles cost atomically against the single shared suite CostLedger.
type ProviderHostCodingAgent struct {
	model       types.ModelConfig
	adapter     engine.ProviderAdapter
	suiteLedger *engine.CostLedger
	pricing     types.ModelPricing
	hasPricing  bool
	maxRetries  int
}

// NewProviderHostCodingAgent constructs a metered ProviderHostCodingAgent backed by adapter
// and enforced against suiteLedger.
func NewProviderHostCodingAgent(
	cfg *config.Config,
	model types.ModelConfig,
	adapter engine.ProviderAdapter,
	suiteLedger *engine.CostLedger,
) (*ProviderHostCodingAgent, error) {
	if adapter == nil {
		return nil, errors.New("provider host coding agent requires a non-nil ProviderAdapter")
	}
	if suiteLedger == nil {
		return nil, errors.New("provider host coding agent requires a non-nil shared suite CostLedger")
	}
	pricing, hasPricing := resolveEvalModelPricing(cfg, adapter, model)
	return &ProviderHostCodingAgent{
		model:       model,
		adapter:     adapter,
		suiteLedger: suiteLedger,
		pricing:     pricing,
		hasPricing:  hasPricing,
		maxRetries:  1,
	}, nil
}

func (a *ProviderHostCodingAgent) Name() string {
	if a == nil {
		return "provider-host-agent"
	}
	if alias := strings.TrimSpace(a.model.Alias); alias != "" {
		return "provider:" + alias
	}
	return "provider:" + strings.TrimSpace(a.model.Model)
}

func (a *ProviderHostCodingAgent) Family() string {
	if a == nil {
		return ""
	}
	return normalizeEvalFamily(a.model.Family)
}

func (a *ProviderHostCodingAgent) MeteredBySuiteLedger() bool {
	return a != nil && a.suiteLedger != nil
}

// SuiteCostLedger returns the shared suite CostLedger bound to this ProviderHostCodingAgent.
func (a *ProviderHostCodingAgent) SuiteCostLedger() *engine.CostLedger {
	if a == nil {
		return nil
	}
	return a.suiteLedger
}

func verifyBudgetedHostAgentLedger(agent HostCodingAgent, suiteLedger *engine.CostLedger) error {
	if agent == nil {
		return errors.New("budgeted suite mode requires a non-nil HostCodingAgent")
	}
	if suiteLedger == nil {
		return errors.New("budgeted suite mode requires a non-nil suite CostLedger")
	}
	if !agent.MeteredBySuiteLedger() {
		return errors.New("unmetered HostCodingAgent is forbidden in budgeted suite mode")
	}
	bound, ok := agent.(suiteLedgerBoundAgent)
	if !ok || bound.SuiteCostLedger() != suiteLedger {
		return errors.New("HostCodingAgent in budgeted suite mode must share the evaluator-owned suite CostLedger (use ProviderFactory or HostAgentFactory; pre-built HostAgent bound to a separate or nil ledger violates INV-SUITE-BUDGET)")
	}
	return nil
}

func (a *ProviderHostCodingAgent) invokeMetered(
	ctx context.Context,
	scenarioID string,
	phase string,
	sysPrompt string,
	userPrompt string,
) (string, types.TokenUsage, float64, error) {
	if a == nil || a.adapter == nil {
		return "", types.TokenUsage{}, 0, errors.New("provider host coding agent is not initialized")
	}
	if a.suiteLedger == nil {
		return "", types.TokenUsage{}, 0, errors.New("shared suite CostLedger is required for ProviderHostCodingAgent")
	}
	budgetActive := a.suiteLedger.BudgetUSD() > 0
	if budgetActive && (!a.hasPricing || (a.adapter.Type() != config.ProviderTypeOllama && !a.pricing.IsConfigured())) {
		return "", types.TokenUsage{}, 0, fmt.Errorf("%w: host model %q (%s) has no configured pricing under active suite cost budget", engine.ErrUnknownModelPricing, a.model.Alias, a.model.Model)
	}

	recipient := a.adapter.RecipientIdentity(a.model)
	var pricingPtr *types.ModelPricing
	if a.hasPricing {
		pCopy := a.pricing
		pricingPtr = &pCopy
	}
	chatReq := engine.ProviderChatRequest{
		Model:          a.model,
		Dialect:        recipient.Dialect,
		SystemPrompt:   sysPrompt,
		Messages:       []engine.CanonicalMessage{{Role: "user", Content: userPrompt}},
		BudgetEnforced: budgetActive,
		Pricing:        pricingPtr,
	}

	bound, err := a.adapter.EstimateMaxBillableUnits(chatReq)
	if err != nil {
		return "", types.TokenUsage{}, 0, err
	}
	effPricing := a.pricing
	if bound.Pricing.IsConfigured() {
		effPricing = bound.Pricing
	}

	resp, err := engine.DoWithRetryAndBreaker(ctx, engine.RetryOptions{
		Provider:       a.adapter.Name(),
		Model:          a.model.Model,
		AuditID:        "live-coding:" + scenarioID,
		AttemptID:      fmt.Sprintf("host_%s_%d", phase, time.Now().UTC().UnixNano()),
		ReviewerAlias:  "host-coding-agent",
		Phase:          phase,
		Ledger:         a.suiteLedger,
		Bound:          bound,
		Pricing:        effPricing,
		BudgetEnforced: budgetActive,
		MaxRetries:     a.maxRetries,
		BaseDelay:      50 * time.Millisecond,
		MaxDelay:       500 * time.Millisecond,
	}, func(callCtx context.Context) (engine.ProviderChatResponse, error) {
		return a.adapter.Chat(callCtx, chatReq)
	})
	if err != nil {
		return "", types.TokenUsage{}, 0, err
	}
	costUSD := engine.ComputeActualCostUSD(resp.Usage, effPricing)
	return resp.AssistantText, resp.Usage, costUSD, nil
}

func (a *ProviderHostCodingAgent) Plan(ctx context.Context, req HostPlanRequest) (HostPlanOutput, error) {
	sysPrompt := "You are a senior software engineer creating a concise, concrete implementation plan. Emit ONLY a single valid JSON object with fields: plan_summary (string), target_files ([]string), steps ([]string)."
	userPayload, _ := json.Marshal(map[string]any{
		"phase":                 "plan",
		"scenario_id":           req.ScenarioID,
		"objective":             req.Objective,
		"requirements":          req.Requirements,
		"understanding_summary": req.UnderstandingSummary,
		"baseline_requirements": req.BaselineRequirements,
		"files":                 req.Files,
	})
	raw, usage, cost, err := a.invokeMetered(ctx, req.ScenarioID, "host_plan", sysPrompt, string(userPayload))
	if err != nil {
		return HostPlanOutput{}, err
	}
	var out HostPlanOutput
	if err := decodeStrictJSONObject(raw, &out); err != nil {
		return HostPlanOutput{}, fmt.Errorf("parse host plan JSON: %w", err)
	}
	out.Usage = usage
	out.EstimatedCostUSD = cost
	if strings.TrimSpace(out.PlanSummary) == "" {
		return HostPlanOutput{}, errors.New("host plan output missing plan_summary")
	}
	return out, nil
}

func (a *ProviderHostCodingAgent) GenerateCode(ctx context.Context, req HostCodeRequest) (HostCodeOutput, error) {
	sysPrompt := "You are a senior software engineer implementing the approved plan. Emit ONLY a single valid JSON object with fields: summary (string) and edits ([{path, action, content}]) where path is strictly workspace-relative (no '..' and no absolute paths) and action is 'modify', 'create', or 'delete'. Do NOT modify or create evaluator-owned test files (*_test.go), go.mod, or go.sum."
	userPayload, _ := json.Marshal(map[string]any{
		"phase":        "generate_code",
		"scenario_id":  req.ScenarioID,
		"objective":    req.Objective,
		"requirements": req.Requirements,
		"plan_summary": req.PlanSummary,
		"target_files": req.TargetFiles,
		"files":        req.Files,
	})
	raw, usage, cost, err := a.invokeMetered(ctx, req.ScenarioID, "host_generate", sysPrompt, string(userPayload))
	if err != nil {
		return HostCodeOutput{}, err
	}
	var out HostCodeOutput
	if err := decodeStrictJSONObject(raw, &out); err != nil {
		return HostCodeOutput{}, fmt.Errorf("parse host code generation JSON: %w", err)
	}
	out.Usage = usage
	out.EstimatedCostUSD = cost
	if len(out.Edits) == 0 {
		return HostCodeOutput{}, errors.New("host code generation returned zero file edits")
	}
	return out, nil
}

func (a *ProviderHostCodingAgent) DiagnoseAndRepair(ctx context.Context, req HostRepairRequest) (HostRepairOutput, error) {
	sysPrompt := "You are a senior software engineer diagnosing an observed test failure and providing a minimal fix. Emit ONLY a single valid JSON object with fields: diagnosis (string), root_cause (string), and edits ([{path, action, content}]) where path is strictly workspace-relative. Do NOT modify or create evaluator-owned test files (*_test.go), go.mod, or go.sum."
	userPayload, _ := json.Marshal(map[string]any{
		"phase":                "diagnose_and_repair",
		"scenario_id":          req.ScenarioID,
		"objective":            req.Objective,
		"requirements":         req.Requirements,
		"iteration":            req.Iteration,
		"observed_test_cmd":    req.ObservedTestCmd,
		"observed_exit_code":   req.ObservedExitCode,
		"observed_test_output": req.ObservedTestOutput,
		"files":                req.Files,
	})
	raw, usage, cost, err := a.invokeMetered(ctx, req.ScenarioID, fmt.Sprintf("host_repair_%d", req.Iteration), sysPrompt, string(userPayload))
	if err != nil {
		return HostRepairOutput{}, err
	}
	var out HostRepairOutput
	if err := decodeStrictJSONObject(raw, &out); err != nil {
		return HostRepairOutput{}, fmt.Errorf("parse host repair JSON: %w", err)
	}
	out.Usage = usage
	out.EstimatedCostUSD = cost
	if strings.TrimSpace(out.Diagnosis) == "" {
		return HostRepairOutput{}, errors.New("host repair output missing diagnosis")
	}
	if len(out.Edits) == 0 {
		return HostRepairOutput{}, errors.New("host repair output returned zero file edits")
	}
	return out, nil
}

// CommandHostCodingAgent invokes an operator-supplied external CLI coding agent strictly
// inside the confined subprocess runner with secret-scrubbed environment and wall-clock timeout.
// It is ONLY permitted when ExternalHostCommandMode && AllowUnmeteredHostCommand are explicitly set.
type CommandHostCodingAgent struct {
	command         []string
	family          string
	timeout         time.Duration
	sandboxWrapper  []string
	allowUnconfined bool
}

// NewCommandHostCodingAgent constructs an unmetered external-command HostCodingAgent.
func NewCommandHostCodingAgent(
	command []string,
	family string,
	timeout time.Duration,
	sandboxWrapper []string,
	allowUnconfined bool,
) (*CommandHostCodingAgent, error) {
	if len(command) == 0 || strings.TrimSpace(command[0]) == "" {
		return nil, errors.New("external host command must not be empty")
	}
	if timeout <= 0 {
		return nil, errors.New("external host command timeout must be positive")
	}
	if len(sandboxWrapper) == 0 && !allowUnconfined {
		return nil, sandbox.ErrUnconfinedSubprocessDenied
	}
	fam := normalizeEvalFamily(family)
	if fam == "" {
		fam = "external"
	}
	return &CommandHostCodingAgent{
		command:         slices.Clone(command),
		family:          fam,
		timeout:         timeout,
		sandboxWrapper:  slices.Clone(sandboxWrapper),
		allowUnconfined: allowUnconfined,
	}, nil
}

func (c *CommandHostCodingAgent) Name() string {
	if c == nil || len(c.command) == 0 {
		return "external-command"
	}
	return "external-command:" + filepath.Base(c.command[0])
}

func (c *CommandHostCodingAgent) Family() string {
	if c == nil {
		return "external"
	}
	return c.family
}

func (c *CommandHostCodingAgent) MeteredBySuiteLedger() bool {
	return false
}

func (c *CommandHostCodingAgent) runExternalPhase(ctx context.Context, wsDir, phase string, payload any) (sandbox.VerifyExecResult, error) {
	tmpDir, err := os.MkdirTemp("", "cv-live-ext-host-tmp-*")
	if err != nil {
		return sandbox.VerifyExecResult{}, fmt.Errorf("create external host temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	reqPath := filepath.Join(tmpDir, "request.json")
	rawReq, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return sandbox.VerifyExecResult{}, fmt.Errorf("marshal external host request: %w", err)
	}
	if err := os.WriteFile(reqPath, rawReq, 0o600); err != nil {
		return sandbox.VerifyExecResult{}, fmt.Errorf("write external host request: %w", err)
	}

	argv := make([]string, len(c.command))
	for i, part := range c.command {
		replaced := strings.ReplaceAll(part, "{phase}", phase)
		replaced = strings.ReplaceAll(replaced, "{request_file}", reqPath)
		replaced = strings.ReplaceAll(replaced, "{workspace_dir}", wsDir)
		argv[i] = replaced
	}
	timeoutSecs := int(math.Ceil(c.timeout.Seconds()))
	if timeoutSecs < 1 {
		timeoutSecs = 1
	}

	sb, err := sandbox.New(wsDir, map[string]types.VerifyCommand{
		"external_host": {
			Cmd:            argv,
			TimeoutSeconds: timeoutSecs,
			ExecutionSafe:  true,
		},
	}, nil)
	if err != nil {
		return sandbox.VerifyExecResult{}, err
	}
	res, _, err := sb.RunVerifyCommandConfined(ctx, "external_host", sandbox.ConfinedExecOptions{
		StagingDir:           wsDir,
		StagingTmpDir:        tmpDir,
		Wrapper:              c.sandboxWrapper,
		AllowUnconfined:      c.allowUnconfined,
		RequireExecutionSafe: true,
	})
	if err != nil {
		return sandbox.VerifyExecResult{}, err
	}
	if res.Status != "executed" || res.ExitCode != 0 {
		detail := strings.TrimSpace(res.Reason)
		if detail == "" {
			detail = strings.TrimSpace(res.Output)
		}
		return res, fmt.Errorf("external host command phase=%s failed (status=%s exit=%d): %s", phase, res.Status, res.ExitCode, detail)
	}
	return res, nil
}

func (c *CommandHostCodingAgent) Plan(ctx context.Context, req HostPlanRequest) (HostPlanOutput, error) {
	res, err := c.runExternalPhase(ctx, req.WorkspaceDir, "plan", map[string]any{
		"phase":                 "plan",
		"scenario_id":           req.ScenarioID,
		"objective":             req.Objective,
		"requirements":          req.Requirements,
		"understanding_summary": req.UnderstandingSummary,
		"baseline_requirements": req.BaselineRequirements,
	})
	if err != nil {
		return HostPlanOutput{}, err
	}
	var out HostPlanOutput
	if err := decodeStrictJSONObject(res.Output, &out); err == nil && strings.TrimSpace(out.PlanSummary) != "" {
		return out, nil
	}
	summary := strings.TrimSpace(res.Output)
	if summary == "" {
		summary = "external host command completed planning phase"
	}
	return HostPlanOutput{PlanSummary: summary}, nil
}

func (c *CommandHostCodingAgent) GenerateCode(ctx context.Context, req HostCodeRequest) (HostCodeOutput, error) {
	res, err := c.runExternalPhase(ctx, req.WorkspaceDir, "generate_code", map[string]any{
		"phase":        "generate_code",
		"scenario_id":  req.ScenarioID,
		"objective":    req.Objective,
		"requirements": req.Requirements,
		"plan_summary": req.PlanSummary,
		"target_files": req.TargetFiles,
	})
	if err != nil {
		return HostCodeOutput{}, err
	}
	var out HostCodeOutput
	if err := decodeStrictJSONObject(res.Output, &out); err == nil && len(out.Edits) > 0 {
		return out, nil
	}
	summary := strings.TrimSpace(res.Output)
	if summary == "" {
		summary = "external host command modified workspace directly"
	}
	return HostCodeOutput{Summary: summary, DirectApplied: true}, nil
}

func (c *CommandHostCodingAgent) DiagnoseAndRepair(ctx context.Context, req HostRepairRequest) (HostRepairOutput, error) {
	res, err := c.runExternalPhase(ctx, req.WorkspaceDir, "diagnose_and_repair", map[string]any{
		"phase":                "diagnose_and_repair",
		"scenario_id":          req.ScenarioID,
		"objective":            req.Objective,
		"requirements":         req.Requirements,
		"iteration":            req.Iteration,
		"observed_test_cmd":    req.ObservedTestCmd,
		"observed_exit_code":   req.ObservedExitCode,
		"observed_test_output": req.ObservedTestOutput,
	})
	if err != nil {
		return HostRepairOutput{}, err
	}
	var out HostRepairOutput
	if err := decodeStrictJSONObject(res.Output, &out); err == nil && (len(out.Edits) > 0 || strings.TrimSpace(out.Diagnosis) != "") {
		if len(out.Edits) == 0 {
			out.DirectApplied = true
		}
		if strings.TrimSpace(out.Diagnosis) == "" {
			out.Diagnosis = "external host command applied repair directly"
		}
		return out, nil
	}
	diag := strings.TrimSpace(res.Output)
	if diag == "" {
		diag = "external host command applied repair directly"
	}
	return HostRepairOutput{Diagnosis: diag, DirectApplied: true}, nil
}

// RunLiveCodingEval executes CrossVerify's full 10-stage real coding agent end-to-end
// validation suite with fail-closed admission gates, shared suite CostLedger enforcement,
// strict process confinement, reviewer command confinement, and cross-family Gate v2.0 checks.
func RunLiveCodingEval(ctx context.Context, opts LiveCodingEvalOptions) (*LiveCodingEvalReport, error) {
	start := time.Now()
	if ctx == nil {
		ctx = context.Background()
	}

	budgetContract := SuiteBudgetContractSharedLedger
	budgetFullyEnforced := true
	if opts.ExternalHostCommandMode {
		budgetContract = SuiteBudgetContractExternalHostUnmetered
		budgetFullyEnforced = false
	}

	rep := &LiveCodingEvalReport{
		Status:                   LiveCodingStatusDenied,
		Executed:                 false,
		Passed:                   false,
		ExecutionMode:            strings.TrimSpace(opts.ExecutionMode),
		SuiteBudgetContract:      budgetContract,
		BudgetFullyEnforced:      budgetFullyEnforced,
		DependsOnHostCodingAgent: true,
		DisclosureNote:           liveCodingDisclosureNote,
		GeneratedAt:              time.Now().UTC(),
		OrchestrationMetrics: OrchestrationMetrics{
			SuiteBudgetUSD:      sanitizePositiveEvalBudget(opts.BudgetUSD),
			SuiteBudgetEnforced: budgetFullyEnforced,
		},
	}

	deny := func(reason string) (*LiveCodingEvalReport, error) {
		rep.Status = LiveCodingStatusDenied
		rep.Executed = false
		rep.Passed = false
		rep.DenialReason = reason
		rep.TotalLatencyMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	// ---- Admission Gate 1: Explicit Authorization + Live Runner + Positive Finite Budget ----
	if !opts.AuthorizeLiveCoding {
		return deny("live coding evaluation requires explicit authorization (--authorize-live-coding / AuthorizeLiveCoding=true)")
	}
	if !opts.EnableLiveRunner {
		return deny("live coding evaluation requires live runner enabled (--enable-live-runner / EnableLiveRunner=true)")
	}
	if math.IsNaN(opts.BudgetUSD) || math.IsInf(opts.BudgetUSD, 0) || opts.BudgetUSD <= 0 {
		return deny(fmt.Sprintf("live coding evaluation requires a positive finite budget_usd > 0 (got %v)", opts.BudgetUSD))
	}

	// ---- Admission Gate 2: Execution Mode Validation ----
	if rep.ExecutionMode != "" &&
		rep.ExecutionMode != LiveCodingExecutionModeControlledHTTP &&
		rep.ExecutionMode != LiveCodingExecutionModeLiveProvider {
		return deny(fmt.Sprintf("unsupported execution_mode %q (allowed: %s, %s)", rep.ExecutionMode, LiveCodingExecutionModeControlledHTTP, LiveCodingExecutionModeLiveProvider))
	}

	// ---- Admission Gate 3: Budgeted Suite vs Separate External-Command Mode (INV-SUITE-BUDGET) ----
	if opts.ExternalHostCommandMode {
		if !opts.AllowUnmeteredHostCommand {
			return deny("external host command mode requires explicit --allow-unmetered-host-command acknowledgement")
		}
		if len(opts.ExternalHostCommand) == 0 || strings.TrimSpace(opts.ExternalHostCommand[0]) == "" {
			return deny("external host command mode requires a non-empty external_host_command")
		}
		if opts.ExternalHostTimeout <= 0 {
			return deny("external host command mode requires a positive external_host_timeout")
		}
	} else {
		if len(opts.ExternalHostCommand) > 0 {
			return deny("opaque external_host_command is forbidden in budgeted suite mode; use --external-host-command-mode --allow-unmetered-host-command explicitly outside the budgeted suite contract")
		}
		if opts.HostAgent != nil && opts.HostAgentFactory != nil {
			return deny("cannot specify both HostAgent and HostAgentFactory in budgeted suite mode")
		}
		if opts.HostAgent != nil && !opts.HostAgent.MeteredBySuiteLedger() {
			return deny("unmetered HostCodingAgent is forbidden in budgeted suite mode")
		}
	}

	// ---- Admission Gate 4: Operator Config ----
	if opts.Config == nil || len(opts.Config.Models) == 0 {
		return deny("operator config with at least one configured model is required")
	}

	// ---- Admission Gate 5: Process Confinement Gate (INV-PROCESS-CONFINEMENT) ----
	effectiveWrapper := slices.Clone(opts.SandboxWrapper)
	if len(effectiveWrapper) == 0 {
		effectiveWrapper = slices.Clone(opts.Config.Autonomy.ExecSandboxWrapper)
	}
	for i, part := range effectiveWrapper {
		if strings.TrimSpace(part) == "" {
			return deny(fmt.Sprintf("sandbox_wrapper[%d] must not be empty", i))
		}
	}
	allowUnconfined := opts.AllowUnconfinedSubprocesses || opts.Config.Autonomy.AllowUnconfinedTestSubprocesses
	if len(effectiveWrapper) == 0 && !allowUnconfined {
		return deny(sandbox.ErrUnconfinedSubprocessDenied.Error())
	}

	// ---- Admission Gate 6: Scenarios ----
	scenarios := opts.Scenarios
	if len(scenarios) == 0 {
		scenarios = DefaultLiveCodingScenarios()
	}
	if len(scenarios) == 0 {
		return deny("at least one live coding scenario is required")
	}

	// Check early cancellation before spawning any resources or paid calls.
	if err := ctx.Err(); err != nil {
		rep.Status = LiveCodingStatusCancelled
		rep.Error = err.Error()
		rep.TotalLatencyMs = time.Since(start).Milliseconds()
		return rep, nil
	}

	// Construct ONE shared suite-wide CostLedger enforced atomically across BOTH HostCodingAgent
	// (in budgeted mode) AND every CrossVerify Baseline/StartAudit/Reverify/Project model call.
	suiteLedger := engine.NewCostLedger(opts.BudgetUSD, nil).SetScope(engine.BudgetScopeSuite)

	// Validate or construct any caller-supplied budgeted HostCodingAgent against suiteLedger BEFORE
	// making any provider calls or executing scenarios (INV-SUITE-BUDGET).
	var preResolvedHostAgent HostCodingAgent
	if !opts.ExternalHostCommandMode {
		switch {
		case opts.HostAgentFactory != nil:
			fa, ferr := opts.HostAgentFactory(suiteLedger)
			if ferr != nil {
				return deny(fmt.Sprintf("initialize host coding agent via HostAgentFactory: %v", ferr))
			}
			if verr := verifyBudgetedHostAgentLedger(fa, suiteLedger); verr != nil {
				return deny(verr.Error())
			}
			preResolvedHostAgent = fa
		case opts.HostAgent != nil:
			if verr := verifyBudgetedHostAgentLedger(opts.HostAgent, suiteLedger); verr != nil {
				return deny(verr.Error())
			}
			preResolvedHostAgent = opts.HostAgent
		}
	}

	// ---- Admission Gate 4b: Model Resolution & Cross-Family Separation ----
	hostModel, reviewerModel, hostFamily, reviewerFamily, err := resolveLiveCodingModels(opts, preResolvedHostAgent)
	if err != nil {
		return deny(err.Error())
	}
	if hostFamily == "" || reviewerFamily == "" || strings.EqualFold(hostFamily, reviewerFamily) {
		return deny(fmt.Sprintf("cross-family separation required: host family %q and reviewer family %q must be non-empty and distinct", hostFamily, reviewerFamily))
	}

	// Build isolated runtime config strictly from operator opts.Config (never trusting repo .crossverify.yaml).
	evalCfg := cloneOperatorConfigForEval(opts.Config)

	// Build provider registry & multi-provider engine once for the suite.
	provReg := engine.NewProviderRegistry()
	if opts.ProviderFactory != nil {
		targetModels := []types.ModelConfig{reviewerModel}
		if !opts.ExternalHostCommandMode && preResolvedHostAgent == nil && strings.TrimSpace(hostModel.Model) != "" {
			targetModels = append(targetModels, hostModel)
		}
		for _, m := range targetModels {
			adapter, aerr := opts.ProviderFactory(evalCfg, m)
			if aerr != nil {
				return deny(fmt.Sprintf("initialize provider adapter for model %q: %v", m.Alias, aerr))
			}
			provReg.RegisterProvider(adapter)
		}
	}
	pb := prompts.NewBuilder("")
	multiEng := engine.NewMultiProviderEngineWithRegistry(evalCfg, provReg, pb)
	reg := engine.NewRegistry()
	multiEng.RegisterAliases(reg)

	// Construct the concrete HostCodingAgent.
	var hostAgent HostCodingAgent
	switch {
	case opts.ExternalHostCommandMode:
		cmdAgent, cerr := NewCommandHostCodingAgent(
			opts.ExternalHostCommand,
			hostFamily,
			opts.ExternalHostTimeout,
			effectiveWrapper,
			allowUnconfined,
		)
		if cerr != nil {
			return deny(cerr.Error())
		}
		hostAgent = cmdAgent
	case preResolvedHostAgent != nil:
		hostAgent = preResolvedHostAgent
	default:
		hostAdapter, aerr := multiEng.Providers().ResolveForModel(evalCfg, hostModel)
		if aerr != nil {
			return deny(fmt.Sprintf("resolve host provider adapter for %q: %v", hostModel.Alias, aerr))
		}
		provAgent, perr := NewProviderHostCodingAgent(evalCfg, hostModel, hostAdapter, suiteLedger)
		if perr != nil {
			return deny(perr.Error())
		}
		if verr := verifyBudgetedHostAgentLedger(provAgent, suiteLedger); verr != nil {
			return deny(verr.Error())
		}
		hostAgent = provAgent
	}

	if rep.ExecutionMode == "" {
		rep.ExecutionMode = inferLiveCodingExecutionMode(evalCfg, multiEng.Providers(), hostModel, reviewerModel, hostAgent, opts.ExternalHostCommandMode)
	}

	maxRepairIters := opts.MaxRepairIterations
	if maxRepairIters <= 0 {
		maxRepairIters = defaultLiveCodingMaxRepairIterations
	}
	testTimeoutSecs := opts.TestTimeoutSeconds
	if testTimeoutSecs <= 0 {
		testTimeoutSecs = defaultLiveCodingTestTimeoutSeconds
	}

	// Attach BOTH the shared suite CostLedger AND reviewer command confinement onto liveCtx.
	liveCtx := orchestrator.WithSuiteCostLedger(ctx, suiteLedger)
	liveCtx = orchestrator.WithSuiteDisableReviewerCommands(liveCtx, true)

	rep.Executed = true
	rep.HostAgentMetrics.AgentName = hostAgent.Name()
	rep.HostAgentMetrics.AgentFamily = hostFamily
	rep.HostAgentMetrics.MeteredBySuiteLedger = hostAgent.MeteredBySuiteLedger()
	rep.OrchestrationMetrics.ScenariosTotal = len(scenarios)
	rep.OrchestrationMetrics.CrossFamilyEnforced = true
	rep.OrchestrationMetrics.ReviewerCommandsConfined = true

	var (
		firstPassSucceededCount int
		repairAttemptScenarios  int
		repairSucceededCount    int
		fatalErr                error
		cancelled               bool
	)

	for _, sc := range scenarios {
		if ctx.Err() != nil {
			cancelled = true
			break
		}
		scRes, scHostDelta, scOrchDelta, scFatal := runSingleLiveCodingScenario(
			liveCtx,
			evalCfg,
			reg,
			pb,
			sc,
			hostAgent,
			hostModel.Alias,
			hostFamily,
			reviewerModel,
			reviewerFamily,
			maxRepairIters,
			testTimeoutSecs,
			effectiveWrapper,
			allowUnconfined,
		)
		rep.Scenarios = append(rep.Scenarios, scRes)

		// Accumulate separated HostAgentMetrics.
		rep.HostAgentMetrics.PlanCalls += scHostDelta.PlanCalls
		rep.HostAgentMetrics.GenerationCalls += scHostDelta.GenerationCalls
		rep.HostAgentMetrics.DiagnosisCalls += scHostDelta.DiagnosisCalls
		rep.HostAgentMetrics.RepairIterationsTotal += scHostDelta.RepairIterationsTotal
		rep.HostAgentMetrics.PromptTokens += scHostDelta.PromptTokens
		rep.HostAgentMetrics.CompletionTokens += scHostDelta.CompletionTokens
		rep.HostAgentMetrics.EstimatedCostUSD += scHostDelta.EstimatedCostUSD
		if scRes.FirstPassPassed {
			firstPassSucceededCount++
		}
		if scRes.RepairIterations > 0 {
			repairAttemptScenarios++
			if scRes.RepairedSuccessfully {
				repairSucceededCount++
			}
		}

		// Accumulate separated CrossVerify OrchestrationMetrics.
		rep.OrchestrationMetrics.UnderstandingSucceeded += scOrchDelta.UnderstandingSucceeded
		rep.OrchestrationMetrics.RequirementsDiscovered += scOrchDelta.RequirementsDiscovered
		rep.OrchestrationMetrics.WorkspaceSnapshotVerified += scOrchDelta.WorkspaceSnapshotVerified
		rep.OrchestrationMetrics.ObservedTestRuns += scOrchDelta.ObservedTestRuns
		rep.OrchestrationMetrics.ObservedFailuresCaught += scOrchDelta.ObservedFailuresCaught
		rep.OrchestrationMetrics.IndependentReviewExecuted += scOrchDelta.IndependentReviewExecuted
		rep.OrchestrationMetrics.IndependentReviewPassed += scOrchDelta.IndependentReviewPassed
		rep.OrchestrationMetrics.KnowledgeGraphUpdated += scOrchDelta.KnowledgeGraphUpdated
		if scRes.Passed {
			rep.OrchestrationMetrics.ScenariosPassed++
		}
		if len(scRes.Warnings) > 0 {
			rep.Warnings = append(rep.Warnings, scRes.Warnings...)
		}

		if errors.Is(scFatal, context.Canceled) || errors.Is(scFatal, context.DeadlineExceeded) || ctx.Err() != nil {
			cancelled = true
			fatalErr = scFatal
			break
		}
		if scFatal != nil {
			fatalErr = scFatal
			if errors.Is(scFatal, engine.ErrCostBudgetExceeded) || errors.Is(scFatal, engine.ErrProviderBillingBoundViolated) {
				break
			}
		}
	}

	if len(rep.Scenarios) > 0 {
		rep.HostAgentMetrics.FirstPassSuccessRate = float64(firstPassSucceededCount) / float64(len(rep.Scenarios))
	}
	if repairAttemptScenarios > 0 {
		rep.HostAgentMetrics.RepairSuccessRate = float64(repairSucceededCount) / float64(repairAttemptScenarios)
	}

	totals := suiteLedger.Totals()
	rep.OrchestrationMetrics.SuiteBudgetUSD = opts.BudgetUSD
	rep.OrchestrationMetrics.SuiteBudgetSpentUSD = totals.SpentUSD
	rep.OrchestrationMetrics.SuiteBudgetReservedUSD = totals.ReservedUSD
	rep.OrchestrationMetrics.SuiteBudgetUncertainUSD = totals.UncertainUSD
	rep.OrchestrationMetrics.SuiteBudgetEnforced = rep.BudgetFullyEnforced
	rep.OrchestrationMetrics.SuiteBoundViolated = totals.BoundViolated

	switch {
	case cancelled:
		rep.Status = LiveCodingStatusCancelled
		rep.Passed = false
		if fatalErr != nil {
			rep.Error = fatalErr.Error()
		} else if ctx.Err() != nil {
			rep.Error = ctx.Err().Error()
		}
	case fatalErr != nil || totals.BoundViolated:
		rep.Status = LiveCodingStatusFailed
		rep.Passed = false
		if fatalErr != nil {
			rep.Error = fatalErr.Error()
		} else {
			rep.Error = totals.BoundViolationReason
		}
	default:
		rep.Status = LiveCodingStatusCompleted
		allPassed := len(rep.Scenarios) == len(scenarios) && len(rep.Scenarios) > 0
		for _, s := range rep.Scenarios {
			if !s.Passed {
				allPassed = false
				break
			}
		}
		rep.Passed = allPassed
	}

	rep.TotalLatencyMs = time.Since(start).Milliseconds()
	return rep, nil
}

func runSingleLiveCodingScenario(
	liveCtx context.Context,
	evalCfg *config.Config,
	reg *engine.Registry,
	pb *prompts.Builder,
	spec LiveCodingScenarioSpec,
	hostAgent HostCodingAgent,
	hostModelAlias string,
	hostFamily string,
	reviewerModel types.ModelConfig,
	reviewerFamily string,
	maxRepairIters int,
	testTimeoutSecs int,
	wrapper []string,
	allowUnconfined bool,
) (LiveCodingScenarioResult, HostAgentMetrics, OrchestrationMetrics, error) {
	scStart := time.Now()
	res := LiveCodingScenarioResult{
		ScenarioID:         spec.ScenarioID,
		Title:              spec.Title,
		Status:             LiveCodingStatusFailed,
		Passed:             false,
		HostModelAlias:     hostModelAlias,
		HostFamily:         hostFamily,
		ReviewerModelAlias: reviewerModel.Alias,
		ReviewerFamily:     reviewerFamily,
		Stages:             make([]LiveCodingStageResult, 0, 10),
	}
	var hostM HostAgentMetrics
	var orchM OrchestrationMetrics

	finishWithError := func(stageIdx int, stageName string, stageStart time.Time, err error) (LiveCodingScenarioResult, HostAgentMetrics, OrchestrationMetrics, error) {
		st := LiveCodingStageFailed
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) || liveCtx.Err() != nil {
			st = LiveCodingStageCancelled
			res.Status = LiveCodingStatusCancelled
		}
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:      stageIdx,
			Name:       stageName,
			Status:     st,
			Error:      err.Error(),
			DurationMs: time.Since(stageStart).Milliseconds(),
		})
		appendSkippedRemainingStages(&res, stageIdx+1)
		res.Error = err.Error()
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}

	// Create disposable temp workspace + disposable sessions dir outside workspace.
	wsDir, err := os.MkdirTemp("", "cv-live-coding-ws-*")
	if err != nil {
		res.Error = fmt.Sprintf("create disposable workspace: %v", err)
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}
	defer os.RemoveAll(wsDir)

	sessDir, err := os.MkdirTemp("", "cv-live-coding-sess-*")
	if err != nil {
		res.Error = fmt.Sprintf("create disposable sessions dir: %v", err)
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}
	defer os.RemoveAll(sessDir)

	if err := writeLiveScenarioFixture(wsDir, spec.Files); err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}

	acceptanceBaseline, err := captureAcceptanceIntegrityBaseline(wsDir, spec)
	if err != nil {
		res.Error = fmt.Sprintf("capture acceptance test baseline: %v", err)
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}

	baseSHA, err := initDisposableGitRepo(liveCtx, wsDir)
	if err != nil {
		res.Error = fmt.Sprintf("init disposable git workspace: %v", err)
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}

	store, err := session.NewStore(sessDir)
	if err != nil {
		res.Error = fmt.Sprintf("init session store: %v", err)
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}
	svc := orchestrator.New(evalCfg, store, reg, pb)

	wsSB, err := sandbox.New(wsDir, nil, nil)
	if err != nil {
		res.Error = fmt.Sprintf("init workspace sandbox: %v", err)
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, err
	}

	testCmd := spec.TestCommand
	if len(testCmd) == 0 {
		testCmd = []string{"go", "test", "-json", "-count=1", "./..."}
	}

	// =========================================================================
	// Stage 1: project_understanding
	// =========================================================================
	st1Start := time.Now()
	undResp, err := svc.Project(liveCtx, transport.ProjectRequest{
		Action:        transport.ProjectActionUnderstand,
		WorkspacePath: wsDir,
		UseModel:      false,
	}, nil)
	if err != nil {
		return finishWithError(1, LiveCodingStageProjectUnderstanding, st1Start, fmt.Errorf("stage 1 project_understanding: %w", err))
	}
	initialKGDigest := computeKnowledgeDigest(svc.KnowledgeStore(), undResp.WorkspaceHash, undResp.GraphSummary)
	res.InitialKGDigest = initialKGDigest
	modCount := 0
	wfCount := 0
	undSummary := ""
	if undResp.Understanding != nil {
		modCount = len(undResp.Understanding.Modules)
		undSummary = undResp.Understanding.PurposeSummary
		if undResp.Understanding.BusinessWorkflows != nil {
			wfCount = len(undResp.Understanding.BusinessWorkflows.Workflows)
		}
	}
	orchM.UnderstandingSucceeded++
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   1,
		Name:    LiveCodingStageProjectUnderstanding,
		Status:  LiveCodingStagePassed,
		Summary: fmt.Sprintf("indexed workspace (modules=%d workflows=%d kg_digest=%s)", modCount, wfCount, shortDigest(initialKGDigest)),
		Details: map[string]any{
			"workspace_hash": undResp.WorkspaceHash,
			"kg_digest":      initialKGDigest,
			"module_count":   modCount,
			"workflow_count": wfCount,
		},
		DurationMs: time.Since(st1Start).Milliseconds(),
	})

	// =========================================================================
	// Stage 2: requirement_discovery
	// =========================================================================
	st2Start := time.Now()
	baseResp, err := svc.Baseline(liveCtx, transport.BaselineRequest{
		Action:           "create",
		WorkspacePath:    wsDir,
		RequirementsText: spec.RequirementsText,
		CallerFamily:     hostFamily,
		Models:           []string{reviewerModel.Alias},
		AllowSameFamily:  false,
	}, "crossverify-live-coding-eval", nil)
	if err != nil {
		return finishWithError(2, LiveCodingStageRequirementDiscovery, st2Start, fmt.Errorf("stage 2 requirement_discovery: %w", err))
	}
	if baseResp == nil || strings.TrimSpace(baseResp.BaselineID) == "" || baseResp.Baseline == nil || len(baseResp.Baseline.Items) == 0 {
		return finishWithError(2, LiveCodingStageRequirementDiscovery, st2Start, errors.New("stage 2 requirement_discovery returned empty baseline"))
	}
	res.BaselineID = baseResp.BaselineID
	reqTexts := make([]string, 0, len(baseResp.Baseline.Items))
	for _, it := range baseResp.Baseline.Items {
		reqTexts = append(reqTexts, fmt.Sprintf("[%s] %s", it.Class, it.Description))
	}
	orchM.RequirementsDiscovered += len(baseResp.Baseline.Items)
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   2,
		Name:    LiveCodingStageRequirementDiscovery,
		Status:  LiveCodingStagePassed,
		Summary: fmt.Sprintf("extracted %d requirements (baseline=%s)", len(baseResp.Baseline.Items), baseResp.BaselineID),
		Details: map[string]any{
			"baseline_id":       baseResp.BaselineID,
			"baseline_digest":   baseResp.Baseline.BaselineDigest,
			"requirement_count": len(baseResp.Baseline.Items),
		},
		DurationMs: time.Since(st2Start).Milliseconds(),
	})

	// =========================================================================
	// Stage 3: implementation_planning
	// =========================================================================
	st3Start := time.Now()
	wsFiles, err := readBoundedWorkspaceFiles(wsSB)
	if err != nil {
		return finishWithError(3, LiveCodingStageImplementationPlanning, st3Start, fmt.Errorf("read workspace files for planning: %w", err))
	}
	planOut, err := hostAgent.Plan(liveCtx, HostPlanRequest{
		ScenarioID:           spec.ScenarioID,
		Objective:            spec.Objective,
		Requirements:         spec.RequirementsText,
		WorkspaceDir:         wsDir,
		Files:                wsFiles,
		UnderstandingSummary: undSummary,
		BaselineRequirements: reqTexts,
	})
	if err != nil {
		return finishWithError(3, LiveCodingStageImplementationPlanning, st3Start, fmt.Errorf("stage 3 implementation_planning: %w", err))
	}
	hostM.PlanCalls++
	hostM.PromptTokens += planOut.Usage.PromptTokens
	hostM.CompletionTokens += planOut.Usage.CompletionTokens
	hostM.EstimatedCostUSD += planOut.EstimatedCostUSD
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   3,
		Name:    LiveCodingStageImplementationPlanning,
		Status:  LiveCodingStagePassed,
		Summary: planOut.PlanSummary,
		Details: map[string]any{
			"target_files":       planOut.TargetFiles,
			"steps_count":        len(planOut.Steps),
			"prompt_tokens":      planOut.Usage.PromptTokens,
			"completion_tokens":  planOut.Usage.CompletionTokens,
			"estimated_cost_usd": planOut.EstimatedCostUSD,
		},
		DurationMs: time.Since(st3Start).Milliseconds(),
	})

	// Capture authoritative pre-edit snapshot BEFORE Stage 4 so direct-editing external
	// commands and structured-edit provider agents both produce exact snapshot deltas.
	preSnap, err := wsSB.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		return finishWithError(4, LiveCodingStageCodeGeneration, time.Now(), fmt.Errorf("compute pre-edit snapshot: %w", err))
	}
	res.PreEditSnapshotDigest = preSnap.Fingerprint

	// =========================================================================
	// Stage 4: code_generation
	// =========================================================================
	st4Start := time.Now()
	codeOut, err := hostAgent.GenerateCode(liveCtx, HostCodeRequest{
		ScenarioID:   spec.ScenarioID,
		Objective:    spec.Objective,
		Requirements: spec.RequirementsText,
		PlanSummary:  planOut.PlanSummary,
		TargetFiles:  planOut.TargetFiles,
		WorkspaceDir: wsDir,
		Files:        wsFiles,
	})
	if err != nil {
		return finishWithError(4, LiveCodingStageCodeGeneration, st4Start, fmt.Errorf("stage 4 code_generation: %w", err))
	}
	hostM.GenerationCalls++
	hostM.PromptTokens += codeOut.Usage.PromptTokens
	hostM.CompletionTokens += codeOut.Usage.CompletionTokens
	hostM.EstimatedCostUSD += codeOut.EstimatedCostUSD
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   4,
		Name:    LiveCodingStageCodeGeneration,
		Status:  LiveCodingStagePassed,
		Summary: codeOut.Summary,
		Details: map[string]any{
			"proposed_edits":     len(codeOut.Edits),
			"direct_applied":     codeOut.DirectApplied,
			"prompt_tokens":      codeOut.Usage.PromptTokens,
			"completion_tokens":  codeOut.Usage.CompletionTokens,
			"estimated_cost_usd": codeOut.EstimatedCostUSD,
		},
		DurationMs: time.Since(st4Start).Milliseconds(),
	})

	// =========================================================================
	// Stage 5: workspace_modification
	// =========================================================================
	st5Start := time.Now()
	if !codeOut.DirectApplied {
		if err := validateAndApplyHostEdits(wsSB, codeOut.Edits, acceptanceBaseline); err != nil {
			return finishWithError(5, LiveCodingStageWorkspaceModification, st5Start, fmt.Errorf("stage 5 workspace_modification: %w", err))
		}
	}
	if err := acceptanceBaseline.verify(wsDir); err != nil {
		return finishWithError(5, LiveCodingStageWorkspaceModification, st5Start, fmt.Errorf("stage 5 workspace_modification: %w", err))
	}
	postSnap, err := wsSB.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		return finishWithError(5, LiveCodingStageWorkspaceModification, st5Start, fmt.Errorf("compute post-edit snapshot: %w", err))
	}
	observedChanged := diffWorkspaceSnapshots(preSnap, postSnap)
	if postSnap.Fingerprint == preSnap.Fingerprint || len(observedChanged) == 0 {
		return finishWithError(5, LiveCodingStageWorkspaceModification, st5Start, errors.New("stage 5 workspace_modification observed zero workspace snapshot delta"))
	}
	res.PostEditSnapshotDigest = postSnap.Fingerprint
	res.FinalSnapshotDigest = postSnap.Fingerprint
	res.ObservedChangedFiles = observedChanged
	orchM.WorkspaceSnapshotVerified++
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   5,
		Name:    LiveCodingStageWorkspaceModification,
		Status:  LiveCodingStagePassed,
		Summary: fmt.Sprintf("verified snapshot delta (%d changed file(s): %s)", len(observedChanged), strings.Join(observedChanged, ", ")),
		Details: map[string]any{
			"pre_snapshot_digest":    preSnap.Fingerprint,
			"post_snapshot_digest":   postSnap.Fingerprint,
			"observed_changed_files": observedChanged,
		},
		DurationMs: time.Since(st5Start).Milliseconds(),
	})

	// =========================================================================
	// Stage 6: test_execution (CrossVerify confined observation)
	// =========================================================================
	st6Start := time.Now()
	testRes, testWarnings, err := runConfinedEvalTestsWithIntegrityCheck(liveCtx, wsDir, acceptanceBaseline, "eval_go_test", testCmd, testTimeoutSecs, wrapper, allowUnconfined)
	if err != nil {
		return finishWithError(6, LiveCodingStageTestExecution, st6Start, fmt.Errorf("stage 6 test_execution: %w", err))
	}
	res.Warnings = append(res.Warnings, testWarnings...)
	orchM.ObservedTestRuns++

	currentTestRes := testRes
	currentSnapDigest := postSnap.Fingerprint
	firstPassPassed := testRes.TestsPassed
	res.FirstPassPassed = firstPassPassed

	if firstPassPassed {
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   6,
			Name:    LiveCodingStageTestExecution,
			Status:  LiveCodingStagePassed,
			Summary: fmt.Sprintf("confined test passed on first pass (exit=0, snapshot=%s)", shortDigest(currentSnapDigest)),
			Details: map[string]any{
				"command":                   strings.Join(testRes.ExecutedCommand, " "),
				"status":                    testRes.Exec.Status,
				"exit_code":                 testRes.Exec.ExitCode,
				"tests_passed":              true,
				"required_acceptance_tests": testRes.RequiredTests,
				"passed_acceptance_tests":   testRes.PassedTests,
				"package_pass_count":        testRes.PackagePassCount,
				"package_fail_count":        testRes.PackageFailCount,
				"snapshot_digest":           currentSnapDigest,
			},
			DurationMs: time.Since(st6Start).Milliseconds(),
		})
	} else {
		orchM.ObservedFailuresCaught++
		st6Summary := fmt.Sprintf("observed first-pass test failure (status=%s exit=%d, snapshot=%s)", testRes.Exec.Status, testRes.Exec.ExitCode, shortDigest(currentSnapDigest))
		if strings.TrimSpace(testRes.FailureReason) != "" {
			st6Summary = fmt.Sprintf("observed first-pass test failure: %s (status=%s exit=%d, snapshot=%s)", testRes.FailureReason, testRes.Exec.Status, testRes.Exec.ExitCode, shortDigest(currentSnapDigest))
		}
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   6,
			Name:    LiveCodingStageTestExecution,
			Status:  LiveCodingStageFailed,
			Summary: st6Summary,
			Error:   testRes.FailureReason,
			Details: map[string]any{
				"command":                   strings.Join(testRes.ExecutedCommand, " "),
				"status":                    testRes.Exec.Status,
				"exit_code":                 testRes.Exec.ExitCode,
				"tests_passed":              false,
				"failure_reason":            testRes.FailureReason,
				"required_acceptance_tests": testRes.RequiredTests,
				"passed_acceptance_tests":   testRes.PassedTests,
				"missing_required_tests":    testRes.MissingRequiredTests,
				"package_pass_count":        testRes.PackagePassCount,
				"package_fail_count":        testRes.PackageFailCount,
				"snapshot_digest":           currentSnapDigest,
				"observed_failure":          true,
			},
			DurationMs: time.Since(st6Start).Milliseconds(),
		})
	}

	// =========================================================================
	// Stages 7 & 8: failure_diagnosis + iterative_repair
	// =========================================================================
	testsPassing := firstPassPassed
	if firstPassPassed {
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   7,
			Name:    LiveCodingStageFailureDiagnosis,
			Status:  LiveCodingStageSkippedCleanFirstPass,
			Summary: "first-pass confined tests passed cleanly (exit=0); failure diagnosis not required",
			Details: map[string]any{
				"exit_code":       0,
				"snapshot_digest": currentSnapDigest,
			},
		})
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   8,
			Name:    LiveCodingStageIterativeRepair,
			Status:  LiveCodingStageSkippedCleanFirstPass,
			Summary: "first-pass confined tests passed cleanly (exit=0); iterative repair not required",
			Details: map[string]any{
				"exit_code":       0,
				"snapshot_digest": currentSnapDigest,
			},
		})
	} else {
		diagStart := time.Now()
		var (
			diagnoses      []string
			repairStart    time.Time
			repairErr      error
			diagRecorded   bool
			repairedPassed bool
		)
		for iter := 1; iter <= maxRepairIters; iter++ {
			curFiles, ferr := readBoundedWorkspaceFiles(wsSB)
			if ferr != nil {
				repairErr = fmt.Errorf("read workspace files before repair iter %d: %w", iter, ferr)
				break
			}
			repairOut, derr := hostAgent.DiagnoseAndRepair(liveCtx, HostRepairRequest{
				ScenarioID:         spec.ScenarioID,
				Objective:          spec.Objective,
				Requirements:       spec.RequirementsText,
				Iteration:          iter,
				ObservedTestCmd:    strings.Join(currentTestRes.ExecutedCommand, " "),
				ObservedExitCode:   currentTestRes.Exec.ExitCode,
				ObservedTestOutput: currentTestRes.Exec.Output,
				WorkspaceDir:       wsDir,
				Files:              curFiles,
			})
			if derr != nil {
				repairErr = fmt.Errorf("host diagnose_and_repair iter %d: %w", iter, derr)
				break
			}
			hostM.DiagnosisCalls++
			hostM.RepairIterationsTotal++
			hostM.PromptTokens += repairOut.Usage.PromptTokens
			hostM.CompletionTokens += repairOut.Usage.CompletionTokens
			hostM.EstimatedCostUSD += repairOut.EstimatedCostUSD
			res.RepairIterations = iter
			diagRecorded = true
			diagnoses = append(diagnoses, repairOut.Diagnosis)

			if repairStart.IsZero() {
				repairStart = time.Now()
			}
			if !repairOut.DirectApplied {
				if aerr := validateAndApplyHostEdits(wsSB, repairOut.Edits, acceptanceBaseline); aerr != nil {
					repairErr = fmt.Errorf("apply repair edits iter %d: %w", iter, aerr)
					break
				}
			}
			repairSnap, serr := wsSB.ComputeWorkspaceFileSnapshotV2(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
			if serr != nil {
				repairErr = fmt.Errorf("compute post-repair snapshot iter %d: %w", iter, serr)
				break
			}
			currentSnapDigest = repairSnap.Fingerprint
			res.FinalSnapshotDigest = currentSnapDigest
			res.ObservedChangedFiles = diffWorkspaceSnapshots(preSnap, repairSnap)

			retestRes, retestWarns, terr := runConfinedEvalTestsWithIntegrityCheck(liveCtx, wsDir, acceptanceBaseline, "eval_go_test", testCmd, testTimeoutSecs, wrapper, allowUnconfined)
			if terr != nil {
				repairErr = fmt.Errorf("confined retest iter %d: %w", iter, terr)
				break
			}
			res.Warnings = append(res.Warnings, retestWarns...)
			orchM.ObservedTestRuns++
			currentTestRes = retestRes
			if retestRes.TestsPassed {
				repairedPassed = true
				res.RepairedSuccessfully = true
				testsPassing = true
				break
			}
			orchM.ObservedFailuresCaught++
		}

		if !diagRecorded {
			if repairErr == nil {
				repairErr = errors.New("stage 7 failure_diagnosis failed before producing diagnosis")
			}
			return finishWithError(7, LiveCodingStageFailureDiagnosis, diagStart, repairErr)
		}
		diagDur := time.Since(diagStart)
		if !repairStart.IsZero() {
			diagDur = repairStart.Sub(diagStart)
			if diagDur < 0 {
				diagDur = 0
			}
		}
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   7,
			Name:    LiveCodingStageFailureDiagnosis,
			Status:  LiveCodingStagePassed,
			Summary: diagnoses[len(diagnoses)-1],
			Details: map[string]any{
				"diagnoses_recorded": len(diagnoses),
				"latest_diagnosis":   diagnoses[len(diagnoses)-1],
			},
			DurationMs: diagDur.Milliseconds(),
		})

		repDurStart := repairStart
		if repDurStart.IsZero() {
			repDurStart = diagStart
		}
		if repairErr != nil {
			return finishWithError(8, LiveCodingStageIterativeRepair, repDurStart, repairErr)
		}
		if !repairedPassed {
			failErr := fmt.Errorf("stage 8 iterative_repair did not reach passing confined tests after %d iteration(s) (last exit=%d)", res.RepairIterations, currentTestRes.Exec.ExitCode)
			if strings.TrimSpace(currentTestRes.FailureReason) != "" {
				failErr = fmt.Errorf("stage 8 iterative_repair did not reach passing confined tests after %d iteration(s) (last exit=%d): %s", res.RepairIterations, currentTestRes.Exec.ExitCode, currentTestRes.FailureReason)
			}
			res.Stages = append(res.Stages, LiveCodingStageResult{
				Index:   8,
				Name:    LiveCodingStageIterativeRepair,
				Status:  LiveCodingStageFailed,
				Error:   failErr.Error(),
				Details: map[string]any{
					"iterations":                res.RepairIterations,
					"last_exit_code":            currentTestRes.Exec.ExitCode,
					"tests_passed":              false,
					"failure_reason":            currentTestRes.FailureReason,
					"required_acceptance_tests": currentTestRes.RequiredTests,
					"passed_acceptance_tests":   currentTestRes.PassedTests,
					"missing_required_tests":    currentTestRes.MissingRequiredTests,
					"snapshot_digest":           currentSnapDigest,
				},
				DurationMs: time.Since(repDurStart).Milliseconds(),
			})
			appendSkippedRemainingStages(&res, 9)
			res.Status = LiveCodingStatusFailed
			res.Error = failErr.Error()
			res.LatencyMs = time.Since(scStart).Milliseconds()
			return res, hostM, orchM, nil
		}

		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   8,
			Name:    LiveCodingStageIterativeRepair,
			Status:  LiveCodingStagePassed,
			Summary: fmt.Sprintf("repaired in %d iteration(s) with confined test exit=0 (snapshot=%s)", res.RepairIterations, shortDigest(currentSnapDigest)),
			Details: map[string]any{
				"iterations":                res.RepairIterations,
				"exit_code":                 currentTestRes.Exec.ExitCode,
				"tests_passed":              true,
				"required_acceptance_tests": currentTestRes.RequiredTests,
				"passed_acceptance_tests":   currentTestRes.PassedTests,
				"package_pass_count":        currentTestRes.PackagePassCount,
				"package_fail_count":        currentTestRes.PackageFailCount,
				"snapshot_digest":           currentSnapDigest,
			},
			DurationMs: time.Since(repDurStart).Milliseconds(),
		})
	}

	if !testsPassing {
		appendSkippedRemainingStages(&res, 9)
		res.Status = LiveCodingStatusFailed
		res.Error = "confined tests did not pass"
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, nil
	}

	// =========================================================================
	// Stage 9: independent_verification (Cross-Family Gate v2.0 PASS)
	// =========================================================================
	st9Start := time.Now()
	if err := acceptanceBaseline.verify(wsDir); err != nil {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("stage 9 independent_verification: %w", err))
	}
	preVerifyDigest, err := wsSB.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("compute pre-review workspace snapshot: %w", err))
	}
	if preVerifyDigest != currentSnapDigest {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("workspace snapshot drifted before independent verification (%s != %s)", preVerifyDigest, currentSnapDigest))
	}

	focusPaths := slices.Clone(spec.FocusPaths)
	if len(focusPaths) == 0 {
		focusPaths = slices.Clone(res.ObservedChangedFiles)
	}
	waitSecs := 25
	hostOutputs := []types.HostCommandOutput{
		{
			Command:  strings.Join(currentTestRes.ExecutedCommand, " "),
			Argv:     slices.Clone(currentTestRes.ExecutedCommand),
			ExitCode: currentTestRes.Exec.ExitCode,
			Output:   currentTestRes.Exec.Output,
		},
	}
	auditResp, err := svc.StartAudit(liveCtx, transport.StartAuditRequest{
		WorkspacePath:      wsDir,
		Objective:          spec.Objective,
		AuditType:          types.AuditCodeDelivery,
		DeliveryMode:       types.DeliveryPreCommit,
		DiffBase:           baseSHA,
		FocusPaths:         focusPaths,
		PlanText:           fmt.Sprintf("Plan: %s\n\nRequirements:\n%s", planOut.PlanSummary, spec.RequirementsText),
		BaselineID:         res.BaselineID,
		HostCommandOutputs: hostOutputs,
		CallerFamily:       hostFamily,
		Models:             []string{reviewerModel.Alias},
		AllowSameFamily:    false,
		WaitSeconds:        &waitSecs,
		Detail:             "full",
	}, "crossverify-live-coding-eval", nil)
	if err != nil {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("stage 9 start independent audit: %w", err))
	}
	orchM.IndependentReviewExecuted++
	res.AuditID = auditResp.AuditID

	// Poll until terminal audit state while honoring context cancellation.
	for auditResp.Status == types.JobRunning {
		if err := liveCtx.Err(); err != nil {
			return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, err)
		}
		auditResp, err = svc.GetStatus(liveCtx, auditResp.AuditID, 25, nil)
		if err != nil {
			return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("poll independent audit %s: %w", res.AuditID, err))
		}
	}
	res.AuditVerdict = string(auditResp.Verdict)

	postVerifyDigest, err := wsSB.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("compute post-review workspace snapshot: %w", err))
	}
	res.ReviewVerifiedSnapshotDigest = postVerifyDigest

	// Verify reviewer commands remained strictly confined (zero executed commands).
	reviewerCmdsExecuted := 0
	if auditResp.Report != nil {
		for _, cr := range auditResp.Report.Stage2CodeAndTests.CommandsRun {
			if cr.Status == "executed" {
				reviewerCmdsExecuted++
			}
		}
	}

	if auditResp.Status != types.JobCompleted {
		auditErr := fmt.Errorf("independent audit %s ended with status=%s error=%s", auditResp.AuditID, auditResp.Status, auditResp.Error)
		if strings.Contains(strings.ToLower(auditResp.Error), "budget exceeded") {
			auditErr = fmt.Errorf("%w: %s", engine.ErrCostBudgetExceeded, auditResp.Error)
		} else if strings.Contains(strings.ToLower(auditResp.Error), "billing bound violated") {
			auditErr = fmt.Errorf("%w: %s", engine.ErrProviderBillingBoundViolated, auditResp.Error)
		}
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, auditErr)
	}
	if postVerifyDigest != currentSnapDigest {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("workspace snapshot changed during review (%s != %s)", postVerifyDigest, currentSnapDigest))
	}
	if reviewerCmdsExecuted > 0 {
		return finishWithError(9, LiveCodingStageIndependentVerification, st9Start, fmt.Errorf("reviewer command confinement violated: reviewer executed %d shell command(s)", reviewerCmdsExecuted))
	}
	if auditResp.Verdict != types.VerdictPass {
		gateErr := fmt.Errorf("independent Gate v2.0 review returned verdict=%s (expected PASS)", auditResp.Verdict)
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:   9,
			Name:    LiveCodingStageIndependentVerification,
			Status:  LiveCodingStageFailed,
			Error:   gateErr.Error(),
			Details: map[string]any{
				"audit_id":        auditResp.AuditID,
				"status":          auditResp.Status,
				"verdict":         auditResp.Verdict,
				"host_family":     hostFamily,
				"reviewer_family": reviewerFamily,
				"snapshot_digest": postVerifyDigest,
			},
			DurationMs: time.Since(st9Start).Milliseconds(),
		})
		appendSkippedRemainingStages(&res, 10)
		res.Status = LiveCodingStatusFailed
		res.Error = gateErr.Error()
		res.LatencyMs = time.Since(scStart).Milliseconds()
		return res, hostM, orchM, nil
	}

	orchM.IndependentReviewPassed++
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   9,
		Name:    LiveCodingStageIndependentVerification,
		Status:  LiveCodingStagePassed,
		Summary: fmt.Sprintf("cross-family Gate v2.0 PASS (%s != %s, audit=%s, snapshot=%s)", hostFamily, reviewerFamily, auditResp.AuditID, shortDigest(postVerifyDigest)),
		Details: map[string]any{
			"audit_id":                   auditResp.AuditID,
			"verdict":                    auditResp.Verdict,
			"host_family":                hostFamily,
			"reviewer_family":            reviewerFamily,
			"snapshot_digest":            postVerifyDigest,
			"reviewer_commands_executed": reviewerCmdsExecuted,
		},
		DurationMs: time.Since(st9Start).Milliseconds(),
	})

	// =========================================================================
	// Stage 10: knowledge_update (KG Sync + Immutable Decision Record)
	// =========================================================================
	st10Start := time.Now()
	verifyContent := true
	syncResp, err := svc.Project(liveCtx, transport.ProjectRequest{
		Action:        transport.ProjectActionSync,
		WorkspacePath: wsDir,
		VerifyContent: &verifyContent,
	}, nil)
	if err != nil {
		return finishWithError(10, LiveCodingStageKnowledgeUpdate, st10Start, fmt.Errorf("stage 10 project sync: %w", err))
	}
	decResp, err := svc.Decide(liveCtx, transport.DecideRequest{
		Action:    "record",
		AuditID:   res.AuditID,
		Outcome:   types.DecisionAccept,
		Rationale: fmt.Sprintf("Verified cross-family Gate v2.0 PASS on snapshot %s after confined tests exited 0.", postVerifyDigest),
		Author:    "live-coding-eval",
	})
	if err != nil {
		return finishWithError(10, LiveCodingStageKnowledgeUpdate, st10Start, fmt.Errorf("stage 10 decide record: %w", err))
	}
	if decResp == nil || decResp.Decision == nil || strings.TrimSpace(decResp.Decision.RecordDigest) == "" {
		return finishWithError(10, LiveCodingStageKnowledgeUpdate, st10Start, errors.New("stage 10 decide record returned empty decision digest"))
	}
	res.DecisionID = decResp.Decision.ID
	res.DecisionDigest = decResp.Decision.RecordDigest

	// Re-read post-decision KG state to verify updated digest includes post-repair files & decision node.
	updatedKGDigest := computeKnowledgeDigest(svc.KnowledgeStore(), syncResp.WorkspaceHash, syncResp.GraphSummary)
	if updatedKGDigest == "" || updatedKGDigest == initialKGDigest {
		return finishWithError(10, LiveCodingStageKnowledgeUpdate, st10Start, fmt.Errorf("stage 10 knowledge graph digest did not update after code modification and decision record (digest=%s)", updatedKGDigest))
	}
	res.UpdatedKGDigest = updatedKGDigest
	orchM.KnowledgeGraphUpdated++
	res.Stages = append(res.Stages, LiveCodingStageResult{
		Index:   10,
		Name:    LiveCodingStageKnowledgeUpdate,
		Status:  LiveCodingStagePassed,
		Summary: fmt.Sprintf("synced post-repair KG (%s -> %s) and persisted decision %s", shortDigest(initialKGDigest), shortDigest(updatedKGDigest), res.DecisionID),
		Details: map[string]any{
			"initial_kg_digest": initialKGDigest,
			"updated_kg_digest": updatedKGDigest,
			"decision_id":       res.DecisionID,
			"decision_digest":   res.DecisionDigest,
		},
		DurationMs: time.Since(st10Start).Milliseconds(),
	})

	res.Status = LiveCodingStatusCompleted
	res.Passed = true
	res.LatencyMs = time.Since(scStart).Milliseconds()
	return res, hostM, orchM, nil
}

// FormatLiveCodingEvalText renders a concise, honest human-readable summary of a
// LiveCodingEvalReport suitable for CLI output.
func FormatLiveCodingEvalText(rep *LiveCodingEvalReport) string {
	if rep == nil {
		return "CrossVerify Live Coding Evaluation: <nil report>\n"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "CrossVerify Live Coding Agent E2E Evaluation\n")
	fmt.Fprintf(&b, "  Status:                 %s (executed=%t, passed=%t)\n", rep.Status, rep.Executed, rep.Passed)
	fmt.Fprintf(&b, "  Execution Mode:         %s\n", rep.ExecutionMode)
	fmt.Fprintf(&b, "  Suite Budget Contract:  %s (fully_enforced=%t)\n", rep.SuiteBudgetContract, rep.BudgetFullyEnforced)
	fmt.Fprintf(&b, "  Depends On Host Agent:  %t\n", rep.DependsOnHostCodingAgent)
	if strings.TrimSpace(rep.DenialReason) != "" {
		fmt.Fprintf(&b, "  Denial Reason:          %s\n", rep.DenialReason)
	}
	if strings.TrimSpace(rep.Error) != "" {
		fmt.Fprintf(&b, "  Error:                  %s\n", rep.Error)
	}
	if strings.TrimSpace(rep.DisclosureNote) != "" {
		fmt.Fprintf(&b, "  Disclosure:             %s\n", rep.DisclosureNote)
	}

	hm := rep.HostAgentMetrics
	fmt.Fprintf(&b, "\nHost Coding Agent Metrics (External/Model Code Authoring):\n")
	fmt.Fprintf(&b, "  Agent:                  %s (family=%s, suite_metered=%t)\n", hm.AgentName, hm.AgentFamily, hm.MeteredBySuiteLedger)
	fmt.Fprintf(&b, "  Calls:                  plan=%d generate=%d diagnose=%d repair_iterations=%d\n", hm.PlanCalls, hm.GenerationCalls, hm.DiagnosisCalls, hm.RepairIterationsTotal)
	fmt.Fprintf(&b, "  Success Rates:          first_pass=%.1f%% repair=%.1f%%\n", hm.FirstPassSuccessRate*100, hm.RepairSuccessRate*100)
	fmt.Fprintf(&b, "  Usage & Cost:           prompt=%d completion=%d estimated_cost=$%.6f\n", hm.PromptTokens, hm.CompletionTokens, hm.EstimatedCostUSD)

	om := rep.OrchestrationMetrics
	fmt.Fprintf(&b, "\nCrossVerify Orchestration & Verification Metrics:\n")
	fmt.Fprintf(&b, "  Scenarios:              %d/%d passed\n", om.ScenariosPassed, om.ScenariosTotal)
	fmt.Fprintf(&b, "  Pipeline Observed:      understanding=%d requirements=%d snapshots=%d test_runs=%d failures_caught=%d\n",
		om.UnderstandingSucceeded, om.RequirementsDiscovered, om.WorkspaceSnapshotVerified, om.ObservedTestRuns, om.ObservedFailuresCaught)
	fmt.Fprintf(&b, "  Verification & KG:      reviews_passed=%d/%d cross_family=%t reviewer_cmds_confined=%t kg_updated=%d\n",
		om.IndependentReviewPassed, om.IndependentReviewExecuted, om.CrossFamilyEnforced, om.ReviewerCommandsConfined, om.KnowledgeGraphUpdated)
	fmt.Fprintf(&b, "  Suite Budget:           spent=$%.6f reserved=$%.6f uncertain=$%.6f / cap=$%.6f (bound_violated=%t)\n",
		om.SuiteBudgetSpentUSD, om.SuiteBudgetReservedUSD, om.SuiteBudgetUncertainUSD, om.SuiteBudgetUSD, om.SuiteBoundViolated)

	if len(rep.Scenarios) > 0 {
		fmt.Fprintf(&b, "\nScenario Breakdown:\n")
		for _, sc := range rep.Scenarios {
			fmt.Fprintf(&b, "  - %s (%s): status=%s passed=%t host=%s/%s reviewer=%s/%s verdict=%s\n",
				sc.ScenarioID, sc.Title, sc.Status, sc.Passed,
				sc.HostModelAlias, sc.HostFamily, sc.ReviewerModelAlias, sc.ReviewerFamily, sc.AuditVerdict)
			for _, st := range sc.Stages {
				msg := st.Summary
				if st.Error != "" {
					msg = st.Error
				}
				fmt.Fprintf(&b, "      [%2d] %-24s %-24s %s\n", st.Index, st.Name, st.Status, msg)
			}
		}
	}
	return b.String()
}

// ---- Internal helpers ----

var liveCodingStageNames = [10]string{
	LiveCodingStageProjectUnderstanding,
	LiveCodingStageRequirementDiscovery,
	LiveCodingStageImplementationPlanning,
	LiveCodingStageCodeGeneration,
	LiveCodingStageWorkspaceModification,
	LiveCodingStageTestExecution,
	LiveCodingStageFailureDiagnosis,
	LiveCodingStageIterativeRepair,
	LiveCodingStageIndependentVerification,
	LiveCodingStageKnowledgeUpdate,
}

func appendSkippedRemainingStages(res *LiveCodingScenarioResult, startIdx int) {
	for i := startIdx; i <= 10; i++ {
		res.Stages = append(res.Stages, LiveCodingStageResult{
			Index:  i,
			Name:   liveCodingStageNames[i-1],
			Status: LiveCodingStageSkipped,
		})
	}
}

func normalizeEvalFamily(raw string) string {
	return config.DetectHostFamily(raw, "", "")
}

func sanitizePositiveEvalBudget(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v <= 0 {
		return 0
	}
	return v
}

func findEvalModel(models []types.ModelConfig, query string) (types.ModelConfig, bool) {
	q := strings.TrimSpace(query)
	for _, m := range models {
		if strings.EqualFold(strings.TrimSpace(m.Alias), q) || strings.EqualFold(strings.TrimSpace(m.Model), q) {
			return m, true
		}
	}
	return types.ModelConfig{}, false
}

func resolveLiveCodingModels(opts LiveCodingEvalOptions, customHostAgent HostCodingAgent) (hostModel, reviewerModel types.ModelConfig, hostFamily, reviewerFamily string, err error) {
	cfg := opts.Config
	var hasHostModel bool

	switch {
	case opts.ExternalHostCommandMode:
		hostFamily = normalizeEvalFamily(opts.ExternalHostFamily)
		if hostFamily == "" {
			hostFamily = "external"
		}
	case customHostAgent != nil:
		hostFamily = normalizeEvalFamily(customHostAgent.Family())
		if hostFamily == "" {
			return types.ModelConfig{}, types.ModelConfig{}, "", "", errors.New("injected HostCodingAgent must report a non-empty model family")
		}
		if pa, ok := customHostAgent.(*ProviderHostCodingAgent); ok {
			hostModel = pa.model
			hasHostModel = strings.TrimSpace(hostModel.Alias) != ""
		} else if strings.TrimSpace(opts.HostModelAlias) != "" {
			hostModel.Alias = strings.TrimSpace(opts.HostModelAlias)
		}
	default:
		if strings.TrimSpace(opts.HostModelAlias) != "" {
			hm, ok := findEvalModel(cfg.Models, opts.HostModelAlias)
			if !ok {
				return types.ModelConfig{}, types.ModelConfig{}, "", "", fmt.Errorf("host model %q is not configured in operator config", opts.HostModelAlias)
			}
			hostModel = hm
			hasHostModel = true
		} else {
			hostModel = cfg.Models[0]
			hasHostModel = true
		}
		hostFamily = normalizeEvalFamily(hostModel.Family)
		if hostFamily == "" {
			return types.ModelConfig{}, types.ModelConfig{}, "", "", fmt.Errorf("host model %q has empty family", hostModel.Alias)
		}
	}

	if strings.TrimSpace(opts.ReviewerModelAlias) != "" {
		rm, ok := findEvalModel(cfg.Models, opts.ReviewerModelAlias)
		if !ok {
			return types.ModelConfig{}, types.ModelConfig{}, "", "", fmt.Errorf("reviewer model %q is not configured in operator config", opts.ReviewerModelAlias)
		}
		reviewerModel = rm
		reviewerFamily = normalizeEvalFamily(rm.Family)
	} else {
		// Pick the first configured model from a distinct family.
		found := false
		for _, m := range cfg.Models {
			fam := normalizeEvalFamily(m.Family)
			if fam == "" || strings.EqualFold(fam, hostFamily) {
				continue
			}
			if hasHostModel && strings.EqualFold(m.Alias, hostModel.Alias) {
				continue
			}
			reviewerModel = m
			reviewerFamily = fam
			found = true
			break
		}
		if !found {
			return types.ModelConfig{}, types.ModelConfig{}, "", "", fmt.Errorf("no configured reviewer model found from a family distinct from host family %q", hostFamily)
		}
	}

	return hostModel, reviewerModel, hostFamily, reviewerFamily, nil
}

func cloneOperatorConfigForEval(src *config.Config) *config.Config {
	cp := *src
	cp.Defaults.AllowSameFamily = false
	// Never trust repo-level verify_commands or inherited project entries during live coding eval.
	cp.Projects = map[string]config.ProjectConfig{}
	if src.Providers != nil {
		cp.Providers = make(map[string]config.ProviderConfig, len(src.Providers))
		for k, v := range src.Providers {
			cp.Providers[k] = v
		}
	}
	cp.Models = slices.Clone(src.Models)
	cp.Autonomy.ExecSandboxWrapper = slices.Clone(src.Autonomy.ExecSandboxWrapper)
	return &cp
}

func inferLiveCodingExecutionMode(
	cfg *config.Config,
	provReg *engine.ProviderRegistry,
	hostModel types.ModelConfig,
	reviewerModel types.ModelConfig,
	hostAgent HostCodingAgent,
	externalHost bool,
) string {
	isExternal := false
	if revAdapter, err := provReg.ResolveForModel(cfg, reviewerModel); err == nil && revAdapter.IsExternal() {
		isExternal = true
	}
	if !externalHost {
		if pa, ok := hostAgent.(*ProviderHostCodingAgent); ok && pa.adapter != nil && pa.adapter.IsExternal() {
			isExternal = true
		} else if strings.TrimSpace(hostModel.Model) != "" {
			if hostAdapter, err := provReg.ResolveForModel(cfg, hostModel); err == nil && hostAdapter.IsExternal() {
				isExternal = true
			}
		}
	}
	if isExternal {
		return LiveCodingExecutionModeLiveProvider
	}
	return LiveCodingExecutionModeControlledHTTP
}

func resolveEvalModelPricing(cfg *config.Config, adapter engine.ProviderAdapter, model types.ModelConfig) (types.ModelPricing, bool) {
	if cfg != nil {
		if pr, ok := cfg.ResolveModelPricing(model); ok && pr != nil {
			return *pr, true
		}
	}
	if model.Pricing != nil && model.Pricing.IsConfigured() {
		return *model.Pricing, true
	}
	if adapter != nil && adapter.Type() == config.ProviderTypeOllama {
		return types.ModelPricing{}, true
	}
	return types.ModelPricing{}, false
}

func writeLiveScenarioFixture(wsDir string, files map[string]string) error {
	if len(files) == 0 {
		return errors.New("scenario fixture files must not be empty")
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, rel := range paths {
		if err := validateStrictRelativeEditPath(rel); err != nil {
			return fmt.Errorf("invalid fixture path %q: %w", rel, err)
		}
		dst := filepath.Join(wsDir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return fmt.Errorf("mkdir fixture dir %s: %w", rel, err)
		}
		if err := os.WriteFile(dst, []byte(files[rel]), 0o600); err != nil {
			return fmt.Errorf("write fixture file %s: %w", rel, err)
		}
	}
	return nil
}

func sanitizedGitEnv() []string {
	base := sandbox.SanitizeVerifyEnv(os.Environ())
	out := make([]string, 0, len(base)+4)
	for _, kv := range base {
		eq := strings.IndexByte(kv, '=')
		if eq > 0 {
			switch strings.ToUpper(strings.TrimSpace(kv[:eq])) {
			case "GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "GIT_CONFIG_GLOBAL", "GIT_CONFIG_SYSTEM", "GIT_CONFIG_NOSYSTEM":
				continue
			}
		}
		out = append(out, kv)
	}
	nullDev := "/dev/null"
	if runtime.GOOS == "windows" {
		nullDev = "NUL"
	}
	return append(out,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+nullDev,
		"GIT_TERMINAL_PROMPT=0",
	)
}

func runIsolatedGit(ctx context.Context, wsDir string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "core.autocrlf=false", "-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = wsDir
	cmd.Env = sanitizedGitEnv()
	raw, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, strings.TrimSpace(string(raw)))
	}
	return strings.TrimSpace(string(raw)), nil
}

func initDisposableGitRepo(ctx context.Context, wsDir string) (string, error) {
	if _, err := runIsolatedGit(ctx, wsDir, "init"); err != nil {
		return "", err
	}
	if _, err := runIsolatedGit(ctx, wsDir, "config", "user.email", "eval@crossverify.local"); err != nil {
		return "", err
	}
	if _, err := runIsolatedGit(ctx, wsDir, "config", "user.name", "CrossVerify Eval"); err != nil {
		return "", err
	}
	if _, err := runIsolatedGit(ctx, wsDir, "add", "-A"); err != nil {
		return "", err
	}
	if _, err := runIsolatedGit(ctx, wsDir, "commit", "-m", "baseline fixture"); err != nil {
		return "", err
	}
	sha, err := runIsolatedGit(ctx, wsDir, "rev-parse", "HEAD")
	if err != nil {
		return "", err
	}
	return sha, nil
}

func validateStrictRelativeEditPath(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || trimmed == "." {
		return errors.New("path must not be empty or '.'")
	}
	if strings.ContainsRune(trimmed, 0) {
		return errors.New("path contains NUL byte")
	}
	if filepath.IsAbs(trimmed) || strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "\\") {
		return fmt.Errorf("absolute path %q is forbidden; edits must be workspace-relative", raw)
	}
	if len(trimmed) >= 2 && trimmed[1] == ':' {
		return fmt.Errorf("drive-qualified path %q is forbidden; edits must be workspace-relative", raw)
	}
	slashed := strings.ReplaceAll(trimmed, "\\", "/")
	for _, seg := range strings.Split(slashed, "/") {
		if seg == ".." {
			return fmt.Errorf("path traversal segment '..' in %q is forbidden", raw)
		}
	}
	return nil
}

type requiredAcceptanceTest struct {
	Package string
	Test    string
}

func (r requiredAcceptanceTest) Key() string {
	pkg := strings.TrimSpace(r.Package)
	test := strings.TrimSpace(r.Test)
	if pkg != "" {
		return pkg + "::" + test
	}
	return test
}

type acceptanceIntegrityBaseline struct {
	// digests maps canonical slash-separated relative path -> lowercase SHA-256 hex digest,
	// or "" if an explicitly listed ProtectedFiles entry was initially absent on disk.
	digests               map[string]string
	lowerToCanonical      map[string]string
	hasEvaluatorTestFiles bool
	requiredTests         []requiredAcceptanceTest
}

func (b *acceptanceIntegrityBaseline) requiredTestKeys() []string {
	if b == nil || len(b.requiredTests) == 0 {
		return nil
	}
	keys := make([]string, len(b.requiredTests))
	for i, req := range b.requiredTests {
		keys[i] = req.Key()
	}
	return keys
}

func normalizeAcceptanceRelPath(raw string) (string, error) {
	if err := validateStrictRelativeEditPath(raw); err != nil {
		return "", err
	}
	slashed := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	cleaned := path.Clean(slashed)
	if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("invalid relative acceptance path %q", raw)
	}
	return cleaned, nil
}

func isAutoProtectedAcceptanceFixturePath(normRel string) bool {
	lower := strings.ToLower(normRel)
	if strings.HasSuffix(lower, "_test.go") {
		return true
	}
	base := strings.ToLower(path.Base(normRel))
	return base == "go.mod" || base == "go.sum"
}

func readAndHashRegularWorkspaceFileNoSymlink(wsDir, normRel string) (string, []byte, bool, error) {
	segments := strings.Split(normRel, "/")
	cur := wsDir
	for i, seg := range segments {
		cur = filepath.Join(cur, seg)
		info, lerr := os.Lstat(cur)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) {
				return "", nil, false, nil
			}
			return "", nil, false, fmt.Errorf("lstat %q: %w", normRel, lerr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, true, fmt.Errorf("%w: protected path %q is or traverses a symlink", ErrAcceptanceTestIntegrityViolation, normRel)
		}
		if i < len(segments)-1 {
			if !info.IsDir() {
				return "", nil, true, fmt.Errorf("%w: parent path component of protected file %q is not a directory", ErrAcceptanceTestIntegrityViolation, normRel)
			}
		} else if !info.Mode().IsRegular() {
			return "", nil, true, fmt.Errorf("%w: protected file %q is not a regular file", ErrAcceptanceTestIntegrityViolation, normRel)
		}
	}
	data, rerr := os.ReadFile(cur)
	if rerr != nil {
		return "", nil, true, fmt.Errorf("read protected file %q: %w", normRel, rerr)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:]), data, true, nil
}

func hashRegularWorkspaceFileNoSymlink(wsDir, normRel string) (string, bool, error) {
	digest, _, exists, err := readAndHashRegularWorkspaceFileNoSymlink(wsDir, normRel)
	return digest, exists, err
}

func isGoUnitTestFuncName(name string) bool {
	if name == "TestMain" || !strings.HasPrefix(name, "Test") {
		return false
	}
	if len(name) == len("Test") {
		return true
	}
	r, _ := utf8.DecodeRuneInString(name[len("Test"):])
	return !unicode.IsLower(r)
}

func isGoUnitTestSignature(ft *ast.FuncType, testingAliases map[string]bool, dotImportTesting bool) bool {
	if ft == nil {
		return false
	}
	if ft.TypeParams != nil && len(ft.TypeParams.List) > 0 {
		return false
	}
	if ft.Results != nil && len(ft.Results.List) > 0 {
		return false
	}
	if ft.Params == nil || len(ft.Params.List) != 1 {
		return false
	}
	field := ft.Params.List[0]
	if len(field.Names) > 1 {
		return false
	}
	star, ok := field.Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	switch x := star.X.(type) {
	case *ast.SelectorExpr:
		pkgIdent, ok := x.X.(*ast.Ident)
		return ok && x.Sel != nil && x.Sel.Name == "T" && testingAliases[pkgIdent.Name]
	case *ast.Ident:
		return dotImportTesting && x.Name == "T"
	default:
		return false
	}
}

func extractGoAcceptanceTestNames(filePath string, src []byte) ([]string, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, filePath, src, 0)
	if err != nil {
		return nil, fmt.Errorf("parse acceptance test file %q: %w", filePath, err)
	}
	testingAliases := make(map[string]bool)
	dotImportTesting := false
	for _, imp := range file.Imports {
		importPath, uerr := strconv.Unquote(imp.Path.Value)
		if uerr != nil || importPath != "testing" {
			continue
		}
		if imp.Name == nil {
			testingAliases["testing"] = true
		} else if imp.Name.Name == "." {
			dotImportTesting = true
		} else if imp.Name.Name != "_" {
			testingAliases[imp.Name.Name] = true
		}
	}
	var names []string
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Recv != nil || fn.Name == nil || fn.Type == nil {
			continue
		}
		if !isGoUnitTestFuncName(fn.Name.Name) {
			continue
		}
		if !isGoUnitTestSignature(fn.Type, testingAliases, dotImportTesting) {
			continue
		}
		names = append(names, fn.Name.Name)
	}
	return names, nil
}

func stripGoModLineComment(line string) string {
	inQuote := byte(0)
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if inQuote != 0 {
			if inQuote == '"' && ch == '\\' && i+1 < len(line) {
				i++
				continue
			}
			if ch == inQuote {
				inQuote = 0
			}
			continue
		}
		if ch == '"' || ch == '`' {
			inQuote = ch
			continue
		}
		if ch == '/' && i+1 < len(line) && line[i+1] == '/' {
			return strings.TrimSpace(line[:i])
		}
	}
	return strings.TrimSpace(line)
}

func validateGoModModulePath(modPath string) error {
	if modPath == "" {
		return errors.New("empty module path in go.mod")
	}
	if strings.HasPrefix(modPath, "/") || strings.HasSuffix(modPath, "/") || strings.Contains(modPath, "//") {
		return fmt.Errorf("invalid module path %q in go.mod", modPath)
	}
	if strings.Contains(modPath, "::") || strings.Contains(modPath, "\\") {
		return fmt.Errorf("invalid module path %q in go.mod", modPath)
	}
	for _, r := range modPath {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '(' || r == ')' || r == '"' || r == '`' || r == '\'' {
			return fmt.Errorf("invalid character %q in go.mod module path %q", r, modPath)
		}
	}
	for _, seg := range strings.Split(modPath, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("invalid path segment %q in go.mod module path %q", seg, modPath)
		}
	}
	return nil
}

func parseGoModModulePath(data []byte) (string, error) {
	text := strings.TrimPrefix(string(data), "\xef\xbb\xbf")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	blockDepth := 0
	var found string
	for _, rawLine := range strings.Split(text, "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "//") {
			continue
		}
		if blockDepth > 0 {
			if strings.HasPrefix(line, ")") {
				blockDepth--
			}
			continue
		}
		if strings.HasPrefix(line, "module") && (len(line) == len("module") || line[len("module")] == ' ' || line[len("module")] == '\t') {
			if len(line) == len("module") {
				return "", errors.New("module directive missing module path")
			}
			rest := strings.TrimSpace(line[len("module"):])
			if rest == "" || strings.HasPrefix(rest, "//") {
				return "", errors.New("module directive missing module path")
			}
			var modPath string
			if rest[0] == '"' || rest[0] == '`' {
				quote := rest[0]
				end := -1
				for i := 1; i < len(rest); i++ {
					if quote == '"' && rest[i] == '\\' {
						i++
						continue
					}
					if rest[i] == quote {
						end = i
						break
					}
				}
				if end < 0 {
					return "", errors.New("unterminated quoted module path in go.mod")
				}
				unquoted, err := strconv.Unquote(rest[:end+1])
				if err != nil {
					return "", fmt.Errorf("invalid quoted module path in go.mod: %w", err)
				}
				trailing := strings.TrimSpace(rest[end+1:])
				if trailing != "" && !strings.HasPrefix(trailing, "//") {
					return "", fmt.Errorf("unexpected trailing token after module path in go.mod: %q", trailing)
				}
				modPath = unquoted
			} else {
				if idx := strings.Index(rest, "//"); idx >= 0 {
					rest = strings.TrimSpace(rest[:idx])
				}
				fields := strings.Fields(rest)
				if len(fields) != 1 {
					return "", fmt.Errorf("invalid module directive in go.mod: %q", line)
				}
				modPath = fields[0]
			}
			modPath = strings.TrimSpace(modPath)
			if err := validateGoModModulePath(modPath); err != nil {
				return "", err
			}
			if found != "" {
				return "", errors.New("duplicate module directive in go.mod")
			}
			found = modPath
			continue
		}
		codePart := stripGoModLineComment(line)
		if strings.HasSuffix(codePart, "(") {
			blockDepth++
		}
	}
	if found == "" {
		return "", errors.New("missing module directive in go.mod")
	}
	return found, nil
}

func resolveGoPackageImportPathForTestFile(wsDir, normRel string) (string, string, error) {
	testDir := path.Dir(normRel)
	curDir := testDir
	for {
		goModRel := "go.mod"
		if curDir != "." {
			goModRel = curDir + "/go.mod"
		}
		_, data, exists, err := readAndHashRegularWorkspaceFileNoSymlink(wsDir, goModRel)
		if err != nil {
			return "", "", fmt.Errorf("resolve go.mod for acceptance test %q: %w", normRel, err)
		}
		if exists {
			modPath, perr := parseGoModModulePath(data)
			if perr != nil {
				return "", "", fmt.Errorf("parse %q for acceptance test %q: %w", goModRel, normRel, perr)
			}
			pkgPath := modPath
			if testDir != curDir {
				relDir := testDir
				if curDir != "." {
					relDir = strings.TrimPrefix(testDir, curDir+"/")
				}
				pkgPath = modPath + "/" + relDir
			}
			return pkgPath, goModRel, nil
		}
		if curDir == "." {
			break
		}
		parent := path.Dir(curDir)
		if parent == curDir {
			break
		}
		curDir = parent
	}
	return "", "", fmt.Errorf("acceptance test %q has no parseable go.mod module path within workspace", normRel)
}

func parseRequiredAcceptanceTestSpec(raw string) (requiredAcceptanceTest, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return requiredAcceptanceTest{}, nil
	}
	if strings.Contains(trimmed, "::") {
		pkg, test, _ := strings.Cut(trimmed, "::")
		pkg = strings.TrimSpace(pkg)
		test = strings.TrimSpace(test)
		if pkg == "" || test == "" || strings.Contains(test, "::") {
			return requiredAcceptanceTest{}, fmt.Errorf("invalid package-qualified required acceptance test %q (expected <package>::<TestName>)", raw)
		}
		return requiredAcceptanceTest{Package: pkg, Test: test}, nil
	}
	return requiredAcceptanceTest{Test: trimmed}, nil
}

func captureAcceptanceIntegrityBaseline(wsDir string, spec LiveCodingScenarioSpec) (*acceptanceIntegrityBaseline, error) {
	b := &acceptanceIntegrityBaseline{
		digests:          make(map[string]string),
		lowerToCanonical: make(map[string]string),
	}
	reqMap := make(map[string]requiredAcceptanceTest)
	pkgQualifiedTestNames := make(map[string]bool)
	addReqTest := func(req requiredAcceptanceTest) {
		req.Package = strings.TrimSpace(req.Package)
		req.Test = strings.TrimSpace(req.Test)
		if req.Test == "" {
			return
		}
		reqMap[req.Key()] = req
		if req.Package != "" {
			pkgQualifiedTestNames[req.Test] = true
		}
	}

	var addProtected func(raw string, requireExists bool) error
	addProtected = func(raw string, requireExists bool) error {
		normRel, err := normalizeAcceptanceRelPath(raw)
		if err != nil {
			return fmt.Errorf("protected acceptance path %q: %w", raw, err)
		}
		lower := strings.ToLower(normRel)
		if _, dup := b.lowerToCanonical[lower]; dup {
			return nil
		}
		digest, data, exists, err := readAndHashRegularWorkspaceFileNoSymlink(wsDir, normRel)
		if err != nil {
			return err
		}
		if !exists {
			if requireExists {
				return fmt.Errorf("protected fixture file %q missing after workspace materialization", normRel)
			}
			b.digests[normRel] = ""
		} else {
			b.digests[normRel] = digest
		}
		b.lowerToCanonical[lower] = normRel
		if strings.HasSuffix(lower, "_test.go") {
			b.hasEvaluatorTestFiles = true
			if exists {
				pkgPath, goModRel, rerr := resolveGoPackageImportPathForTestFile(wsDir, normRel)
				if rerr != nil {
					return rerr
				}
				if perr := addProtected(goModRel, true); perr != nil {
					return perr
				}
				extracted, perr := extractGoAcceptanceTestNames(normRel, data)
				if perr != nil {
					return perr
				}
				for _, tn := range extracted {
					addReqTest(requiredAcceptanceTest{Package: pkgPath, Test: tn})
				}
			}
		}
		return nil
	}

	fixturePaths := make([]string, 0, len(spec.Files))
	for rel := range spec.Files {
		fixturePaths = append(fixturePaths, rel)
	}
	sort.Strings(fixturePaths)
	for _, rel := range fixturePaths {
		normRel, err := normalizeAcceptanceRelPath(rel)
		if err != nil {
			return nil, fmt.Errorf("fixture path %q: %w", rel, err)
		}
		if isAutoProtectedAcceptanceFixturePath(normRel) {
			if err := addProtected(normRel, true); err != nil {
				return nil, err
			}
		}
	}
	for _, rel := range spec.ProtectedFiles {
		if err := addProtected(rel, false); err != nil {
			return nil, err
		}
	}
	var bareSpecTests []requiredAcceptanceTest
	for _, rawSpec := range spec.RequiredAcceptanceTests {
		req, perr := parseRequiredAcceptanceTestSpec(rawSpec)
		if perr != nil {
			return nil, perr
		}
		if req.Test == "" {
			continue
		}
		if req.Package != "" {
			addReqTest(req)
		} else {
			bareSpecTests = append(bareSpecTests, req)
		}
	}
	for _, req := range bareSpecTests {
		if pkgQualifiedTestNames[req.Test] {
			continue
		}
		addReqTest(req)
	}
	if len(reqMap) > 0 {
		b.requiredTests = make([]requiredAcceptanceTest, 0, len(reqMap))
		for _, req := range reqMap {
			b.requiredTests = append(b.requiredTests, req)
		}
		sort.Slice(b.requiredTests, func(i, j int) bool {
			return b.requiredTests[i].Key() < b.requiredTests[j].Key()
		})
	}
	return b, nil
}

func (b *acceptanceIntegrityBaseline) checkEditAllowed(rawPath string) error {
	normRel, err := normalizeAcceptanceRelPath(rawPath)
	if err != nil {
		return err
	}
	lower := strings.ToLower(normRel)
	base := strings.ToLower(path.Base(normRel))
	if base == "go.mod" || base == "go.sum" {
		return fmt.Errorf("%w: host edit to protected module file %q is forbidden", ErrAcceptanceTestIntegrityViolation, normRel)
	}
	if b != nil {
		if _, protected := b.lowerToCanonical[lower]; protected {
			return fmt.Errorf("%w: host edit to evaluator-owned acceptance input %q is forbidden", ErrAcceptanceTestIntegrityViolation, normRel)
		}
		if b.hasEvaluatorTestFiles && strings.HasSuffix(lower, "_test.go") {
			return fmt.Errorf("%w: host edit to test file %q is forbidden while evaluator-owned acceptance tests are active", ErrAcceptanceTestIntegrityViolation, normRel)
		}
	}
	return nil
}

func (b *acceptanceIntegrityBaseline) verify(wsDir string) error {
	if b == nil {
		return nil
	}
	paths := make([]string, 0, len(b.digests))
	for p := range b.digests {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, normRel := range paths {
		expected := b.digests[normRel]
		actual, exists, err := hashRegularWorkspaceFileNoSymlink(wsDir, normRel)
		if err != nil {
			if errors.Is(err, ErrAcceptanceTestIntegrityViolation) {
				return err
			}
			return fmt.Errorf("%w: verify protected file %q: %v", ErrAcceptanceTestIntegrityViolation, normRel, err)
		}
		if expected == "" {
			if exists {
				return fmt.Errorf("%w: protected file %q was unexpectedly created", ErrAcceptanceTestIntegrityViolation, normRel)
			}
			continue
		}
		if !exists {
			return fmt.Errorf("%w: protected file %q was deleted or moved", ErrAcceptanceTestIntegrityViolation, normRel)
		}
		if actual != expected {
			return fmt.Errorf("%w: protected file %q was modified (expected sha256 %s, got %s)", ErrAcceptanceTestIntegrityViolation, normRel, shortDigest(expected), shortDigest(actual))
		}
	}

	// Scan workspace for unauthorized extra *_test.go or go.mod tampering (e.g. init(){os.Exit(0)} / TestMain hijack).
	walkErr := filepath.WalkDir(wsDir, func(fullPath string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if strings.EqualFold(d.Name(), ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		rel, rerr := filepath.Rel(wsDir, fullPath)
		if rerr != nil {
			return rerr
		}
		normRel := path.Clean(filepath.ToSlash(rel))
		if normRel == "." {
			return nil
		}
		lower := strings.ToLower(normRel)
		base := strings.ToLower(path.Base(normRel))
		if b.hasEvaluatorTestFiles && strings.HasSuffix(lower, "_test.go") {
			if _, known := b.lowerToCanonical[lower]; !known {
				return fmt.Errorf("%w: unauthorized extra test file %q detected in workspace", ErrAcceptanceTestIntegrityViolation, normRel)
			}
		}
		if base == "go.mod" {
			if _, known := b.lowerToCanonical[lower]; !known {
				return fmt.Errorf("%w: unauthorized extra module file %q detected in workspace", ErrAcceptanceTestIntegrityViolation, normRel)
			}
		}
		return nil
	})
	if walkErr != nil {
		if errors.Is(walkErr, ErrAcceptanceTestIntegrityViolation) {
			return walkErr
		}
		return fmt.Errorf("%w: scan workspace acceptance inputs: %v", ErrAcceptanceTestIntegrityViolation, walkErr)
	}
	return nil
}

func validateAndApplyHostEdits(sb *sandbox.Sandbox, edits []HostFileEdit, acceptanceBaseline *acceptanceIntegrityBaseline) error {
	if len(edits) == 0 {
		return errors.New("host edits must not be empty")
	}
	fileOps := make([]types.FileEditOp, 0, len(edits))
	for i, e := range edits {
		if err := validateStrictRelativeEditPath(e.Path); err != nil {
			return fmt.Errorf("edit[%d]: %w", i, err)
		}
		if err := acceptanceBaseline.checkEditAllowed(e.Path); err != nil {
			return fmt.Errorf("edit[%d]: %w", i, err)
		}
		action := strings.ToLower(strings.TrimSpace(e.Action))
		if action == "" {
			target := filepath.Join(sb.Root(), filepath.FromSlash(e.Path))
			if _, statErr := os.Lstat(target); statErr == nil {
				action = "modify"
			} else {
				action = "create"
			}
		}
		fileOps = append(fileOps, types.FileEditOp{
			Path:    strings.ReplaceAll(strings.TrimSpace(e.Path), "\\", "/"),
			Action:  action,
			Content: e.Content,
		})
	}
	normEdits, _, err := sandbox.ValidateAndNormalizeFileEdits(sb, fileOps)
	if err != nil {
		return err
	}
	for i, ne := range normEdits {
		if err := acceptanceBaseline.checkEditAllowed(ne.Path); err != nil {
			return fmt.Errorf("edit[%d]: %w", i, err)
		}
	}
	_, _, preHashes, _, err := sandbox.ComputeBaseManifestAndStagedPatchSHA(sb, normEdits)
	if err != nil {
		return err
	}
	return sandbox.ApplyEditsToWorkspaceAtomic(sb, normEdits, preHashes)
}

type confinedEvalTestResult struct {
	Exec                 sandbox.VerifyExecResult
	ExecutedCommand      []string
	TestsPassed          bool
	FailureReason        string
	RequiredTests        []string
	PassedTests          []string
	MissingRequiredTests []string
	PackagePassCount     int
	PackageFailCount     int
}

type goTestJSONEvent struct {
	Action  string `json:"Action"`
	Package string `json:"Package"`
	Test    string `json:"Test"`
	Output  string `json:"Output"`
}

func ensureGoTestJSONArgv(argv []string) ([]string, bool) {
	if len(argv) < 2 {
		return slices.Clone(argv), false
	}
	exe := strings.ToLower(path.Base(strings.ReplaceAll(strings.TrimSpace(argv[0]), "\\", "/")))
	if exe != "go" && exe != "go.exe" {
		return slices.Clone(argv), false
	}
	if strings.TrimSpace(argv[1]) != "test" {
		return slices.Clone(argv), false
	}
	out := make([]string, 0, len(argv)+1)
	out = append(out, argv[0], argv[1])
	hasJSON := false
	seenDoubleDash := false
	for i := 2; i < len(argv); i++ {
		arg := argv[i]
		if !seenDoubleDash {
			if arg == "--" {
				seenDoubleDash = true
			} else {
				trimmed := strings.TrimSpace(arg)
				if trimmed == "-json" || trimmed == "--json" ||
					strings.HasPrefix(trimmed, "-json=") || strings.HasPrefix(trimmed, "--json=") {
					hasJSON = true
					out = append(out, "-json")
					continue
				}
			}
		}
		out = append(out, arg)
	}
	if !hasJSON {
		withJSON := make([]string, 0, len(out)+1)
		withJSON = append(withJSON, out[0], out[1], "-json")
		withJSON = append(withJSON, out[2:]...)
		return withJSON, true
	}
	return out, true
}

func trimHeadUTF8Local(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func trimTailUTF8Local(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func capDiagnosticHeadTail(s string, maxBytes int, hint string) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	marker := "\n... [truncated; " + hint + "] ...\n"
	if maxBytes <= len(marker) {
		return trimHeadUTF8Local(s, maxBytes)
	}
	avail := maxBytes - len(marker)
	headMax := avail / 2
	tailMax := avail - headMax
	head := trimHeadUTF8Local(s, headMax)
	if nl := strings.LastIndexByte(head, '\n'); nl >= 0 {
		head = head[:nl]
	}
	tail := trimTailUTF8Local(s, tailMax)
	if nl := strings.IndexByte(tail, '\n'); nl >= 0 && nl+1 < len(tail) {
		tail = tail[nl+1:]
	}
	return head + marker + tail
}

func appendBoundedFailureReason(base, reason string, maxBytes int) string {
	reason = strings.TrimSpace(reason)
	if strings.TrimSpace(base) == "" {
		if maxBytes > 0 && len(reason) > maxBytes {
			return capDiagnosticHeadTail(reason, maxBytes, "failure reason truncated to 32KB head+tail")
		}
		return reason
	}
	if reason == "" {
		return capDiagnosticHeadTail(base, maxBytes, "output truncated to 32KB head+tail")
	}
	combined := base + "\n" + reason
	if maxBytes <= 0 || len(combined) <= maxBytes {
		return combined
	}
	if len(reason)+1 >= maxBytes {
		return capDiagnosticHeadTail(reason, maxBytes, "failure reason truncated to 32KB head+tail")
	}
	budgetForBase := maxBytes - len(reason) - 1
	return capDiagnosticHeadTail(base, budgetForBase, "output truncated to 32KB head+tail") + "\n" + reason
}

func verifyGoTestJSONAcceptance(execRes sandbox.VerifyExecResult, rawOutput string, executedCmd []string, requiredTests []requiredAcceptanceTest) confinedEvalTestResult {
	var reqKeys []string
	if len(requiredTests) > 0 {
		reqKeys = make([]string, 0, len(requiredTests))
		for _, req := range requiredTests {
			if k := req.Key(); k != "" {
				reqKeys = append(reqKeys, k)
			}
		}
	}
	out := confinedEvalTestResult{
		Exec:            execRes,
		ExecutedCommand: slices.Clone(executedCmd),
		RequiredTests:   reqKeys,
	}

	var humanOut strings.Builder
	pkgTestPassed := make(map[string]bool)
	pkgTestFailed := make(map[string]bool)
	pkgTestSkipped := make(map[string]bool)
	pkgPassed := make(map[string]bool)
	pkgFailed := make(map[string]bool)
	bareTestPassed := make(map[string]bool)
	bareTestPassedPkgs := make(map[string]map[string]bool)
	bareTestFailed := make(map[string]bool)
	bareTestSkipped := make(map[string]bool)
	allFailedTests := make(map[string]bool)
	pkgPassCount := 0
	pkgFailCount := 0

	stream := rawOutput
	if stream == "" {
		stream = execRes.Output
	}
	rem := strings.ReplaceAll(stream, "\r\n", "\n")
	for len(rem) > 0 {
		var line string
		if nl := strings.IndexByte(rem, '\n'); nl >= 0 {
			line = rem[:nl]
			rem = rem[nl+1:]
		} else {
			line = rem
			rem = ""
		}
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "{") {
			var ev goTestJSONEvent
			if err := json.Unmarshal([]byte(trimmed), &ev); err == nil && strings.TrimSpace(ev.Action) != "" {
				if ev.Output != "" {
					humanOut.WriteString(ev.Output)
				}
				action := strings.ToLower(strings.TrimSpace(ev.Action))
				pkgName := strings.TrimSpace(ev.Package)
				testName := strings.TrimSpace(ev.Test)
				switch action {
				case "build-fail":
					if pkgName != "" {
						pkgFailed[pkgName] = true
					}
					pkgFailCount++
				case "pass":
					if testName != "" {
						if pkgName != "" {
							key := pkgName + "::" + testName
							pkgTestPassed[key] = true
							bareTestPassed[testName] = true
							if bareTestPassedPkgs[testName] == nil {
								bareTestPassedPkgs[testName] = make(map[string]bool)
							}
							bareTestPassedPkgs[testName][pkgName] = true
						}
					} else if pkgName != "" {
						pkgPassed[pkgName] = true
						pkgPassCount++
					}
				case "fail":
					if testName != "" {
						bareTestFailed[testName] = true
						if pkgName != "" {
							key := pkgName + "::" + testName
							pkgTestFailed[key] = true
							allFailedTests[key] = true
						} else {
							allFailedTests[testName] = true
						}
					} else if pkgName != "" {
						pkgFailed[pkgName] = true
						pkgFailCount++
					}
				case "skip":
					if testName != "" {
						bareTestSkipped[testName] = true
						if pkgName != "" {
							pkgTestSkipped[pkgName+"::"+testName] = true
						}
					}
				}
				continue
			}
		}
		humanOut.WriteString(line)
		humanOut.WriteByte('\n')
	}

	if assembled := strings.TrimRight(humanOut.String(), "\n"); assembled != "" {
		out.Exec.Output = capDiagnosticHeadTail(assembled, sandbox.MaxOutputBytes, "output truncated to 32KB head+tail")
	} else if len(out.Exec.Output) > sandbox.MaxOutputBytes {
		out.Exec.Output = capDiagnosticHeadTail(out.Exec.Output, sandbox.MaxOutputBytes, "output truncated to 32KB head+tail")
	}
	out.PackagePassCount = pkgPassCount
	out.PackageFailCount = pkgFailCount

	if len(pkgTestPassed) > 0 {
		out.PassedTests = make([]string, 0, len(pkgTestPassed))
		for key := range pkgTestPassed {
			out.PassedTests = append(out.PassedTests, key)
		}
		sort.Strings(out.PassedTests)
	}

	var missingPass []string
	var nonPassRequired []string
	missingPkgPassSet := make(map[string]struct{})
	var bareMissingPkgPass []string
	for _, req := range requiredTests {
		key := req.Key()
		if key == "" {
			continue
		}
		if req.Package != "" {
			if !pkgTestPassed[key] {
				missingPass = append(missingPass, key)
			}
			if !pkgPassed[req.Package] {
				missingPkgPassSet[req.Package] = struct{}{}
			}
			if pkgTestFailed[key] {
				nonPassRequired = append(nonPassRequired, key+"(fail)")
			} else if pkgTestSkipped[key] {
				nonPassRequired = append(nonPassRequired, key+"(skip)")
			} else if pkgFailed[req.Package] {
				nonPassRequired = append(nonPassRequired, key+"(pkg-fail)")
			}
		} else {
			if !bareTestPassed[key] {
				missingPass = append(missingPass, key)
			} else {
				hasPassingPkg := false
				for pkg := range bareTestPassedPkgs[key] {
					if pkgPassed[pkg] && !pkgFailed[pkg] {
						hasPassingPkg = true
						break
					}
				}
				if !hasPassingPkg {
					bareMissingPkgPass = append(bareMissingPkgPass, key)
				}
			}
			if bareTestFailed[key] {
				nonPassRequired = append(nonPassRequired, key+"(fail)")
			} else if bareTestSkipped[key] {
				nonPassRequired = append(nonPassRequired, key+"(skip)")
			}
		}
	}
	sort.Strings(missingPass)
	out.MissingRequiredTests = missingPass

	if execRes.Status != "executed" {
		out.TestsPassed = false
		if r := strings.TrimSpace(execRes.Reason); r != "" {
			out.FailureReason = r
		} else {
			out.FailureReason = fmt.Sprintf("confined test command did not execute (status=%s)", execRes.Status)
		}
		return out
	}
	if execRes.ExitCode != 0 {
		out.TestsPassed = false
		out.FailureReason = fmt.Sprintf("confined test exited with code %d", execRes.ExitCode)
		return out
	}

	var failureReasons []string
	if len(missingPass) > 0 {
		failureReasons = append(failureReasons, fmt.Sprintf("acceptance tests did not complete: missing pass events for [%s]", strings.Join(missingPass, ", ")))
	}
	if len(nonPassRequired) > 0 {
		failureReasons = append(failureReasons, fmt.Sprintf("acceptance tests did not complete: non-pass events for [%s]", strings.Join(nonPassRequired, ", ")))
	}
	if len(allFailedTests) > 0 && len(nonPassRequired) == 0 {
		failedList := make([]string, 0, len(allFailedTests))
		for name := range allFailedTests {
			failedList = append(failedList, name)
		}
		sort.Strings(failedList)
		failureReasons = append(failureReasons, fmt.Sprintf("acceptance tests did not complete: observed fail events for [%s]", strings.Join(failedList, ", ")))
	}
	if pkgFailCount > 0 {
		failureReasons = append(failureReasons, fmt.Sprintf("acceptance tests did not complete: observed %d failing package event(s)", pkgFailCount))
	}
	if pkgPassCount == 0 {
		failureReasons = append(failureReasons, "acceptance tests did not complete: observed zero passing package events")
	} else {
		if len(missingPkgPassSet) > 0 {
			missingPkgs := make([]string, 0, len(missingPkgPassSet))
			for p := range missingPkgPassSet {
				missingPkgs = append(missingPkgs, p)
			}
			sort.Strings(missingPkgs)
			failureReasons = append(failureReasons, fmt.Sprintf("acceptance tests did not complete: missing package pass events for [%s]", strings.Join(missingPkgs, ", ")))
		}
		if len(bareMissingPkgPass) > 0 {
			sort.Strings(bareMissingPkgPass)
			failureReasons = append(failureReasons, fmt.Sprintf("acceptance tests did not complete: no passing package event for [%s]", strings.Join(bareMissingPkgPass, ", ")))
		}
	}

	if len(failureReasons) > 0 {
		out.TestsPassed = false
		out.FailureReason = strings.Join(failureReasons, "; ")
		out.Exec.Output = appendBoundedFailureReason(out.Exec.Output, out.FailureReason, sandbox.MaxOutputBytes)
		return out
	}

	out.TestsPassed = true
	return out
}

func runConfinedEvalTestsWithIntegrityCheck(
	ctx context.Context,
	wsDir string,
	acceptanceBaseline *acceptanceIntegrityBaseline,
	commandID string,
	argv []string,
	timeoutSeconds int,
	wrapper []string,
	allowUnconfined bool,
) (confinedEvalTestResult, []string, error) {
	if err := acceptanceBaseline.verify(wsDir); err != nil {
		return confinedEvalTestResult{}, nil, err
	}
	execArgv, isGoTest := ensureGoTestJSONArgv(argv)
	var rawOutput string
	execRes, warns, err := runConfinedEvalCommandWithObserver(ctx, wsDir, commandID, execArgv, timeoutSeconds, wrapper, allowUnconfined, func(raw string) {
		rawOutput = raw
	})
	if err != nil {
		return confinedEvalTestResult{Exec: execRes, ExecutedCommand: execArgv}, warns, err
	}
	if err := acceptanceBaseline.verify(wsDir); err != nil {
		return confinedEvalTestResult{}, warns, err
	}
	var requiredTests []requiredAcceptanceTest
	if acceptanceBaseline != nil {
		requiredTests = acceptanceBaseline.requiredTests
	}
	if isGoTest || len(requiredTests) > 0 {
		return verifyGoTestJSONAcceptance(execRes, rawOutput, execArgv, requiredTests), warns, nil
	}
	passed := execRes.Status == "executed" && execRes.ExitCode == 0
	reason := ""
	if !passed {
		if r := strings.TrimSpace(execRes.Reason); r != "" {
			reason = r
		} else {
			reason = fmt.Sprintf("confined test failed (status=%s exit=%d)", execRes.Status, execRes.ExitCode)
		}
	}
	return confinedEvalTestResult{
		Exec:            execRes,
		ExecutedCommand: execArgv,
		TestsPassed:     passed,
		FailureReason:   reason,
	}, warns, nil
}

func readBoundedWorkspaceFiles(sb *sandbox.Sandbox) (map[string]string, error) {
	entries, _, err := sb.WalkWorkspaceFiles(maxHostContextFiles)
	if err != nil {
		return nil, err
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		if e.Size > maxHostContextFileBytes {
			continue
		}
		data, rerr := os.ReadFile(filepath.Join(sb.Root(), filepath.FromSlash(e.RelPath)))
		if rerr != nil {
			continue
		}
		out[e.RelPath] = string(data)
	}
	return out, nil
}

func diffWorkspaceSnapshots(before, after *sandbox.WorkspaceFileSnapshot) []string {
	seen := map[string]struct{}{}
	if before != nil {
		for p := range before.FileHashes {
			seen[p] = struct{}{}
		}
	}
	if after != nil {
		for p := range after.FileHashes {
			seen[p] = struct{}{}
		}
	}
	var changed []string
	for p := range seen {
		var bh, ah string
		if before != nil {
			bh = before.FileHashes[p]
		}
		if after != nil {
			ah = after.FileHashes[p]
		}
		if bh != ah {
			changed = append(changed, p)
		}
	}
	sort.Strings(changed)
	return changed
}

func runConfinedEvalCommand(
	ctx context.Context,
	wsDir string,
	commandID string,
	argv []string,
	timeoutSeconds int,
	wrapper []string,
	allowUnconfined bool,
) (sandbox.VerifyExecResult, []string, error) {
	return runConfinedEvalCommandWithObserver(ctx, wsDir, commandID, argv, timeoutSeconds, wrapper, allowUnconfined, nil)
}

func runConfinedEvalCommandWithObserver(
	ctx context.Context,
	wsDir string,
	commandID string,
	argv []string,
	timeoutSeconds int,
	wrapper []string,
	allowUnconfined bool,
	rawObserver func(string),
) (sandbox.VerifyExecResult, []string, error) {
	tmpDir, err := os.MkdirTemp("", "cv-live-eval-cmdtmp-*")
	if err != nil {
		return sandbox.VerifyExecResult{}, nil, fmt.Errorf("create confined command temp dir: %w", err)
	}
	defer os.RemoveAll(tmpDir)

	sb, err := sandbox.New(wsDir, map[string]types.VerifyCommand{
		commandID: {
			Cmd:            slices.Clone(argv),
			TimeoutSeconds: timeoutSeconds,
			ExecutionSafe:  true,
		},
	}, nil)
	if err != nil {
		return sandbox.VerifyExecResult{}, nil, err
	}
	return sb.RunVerifyCommandConfined(ctx, commandID, sandbox.ConfinedExecOptions{
		StagingDir:           wsDir,
		StagingTmpDir:        tmpDir,
		Wrapper:              wrapper,
		AllowUnconfined:      allowUnconfined,
		RequireExecutionSafe: true,
		RawOutputObserver:    rawObserver,
	})
}

func computeKnowledgeDigest(ks *session.KnowledgeStore, wsHash string, summary *types.KnowledgeGraphSummary) string {
	h := sha256.New()
	fmt.Fprintf(h, "ws=%s\n", strings.TrimSpace(wsHash))
	if summary != nil {
		fmt.Fprintf(h, "gen=%d files=%d nodes=%d edges=%d deny=%s\n",
			summary.Generation, summary.FileCount, summary.NodeCount, summary.EdgeCount, summary.DenyPolicyDigest)
	}
	if ks != nil && strings.TrimSpace(wsHash) != "" {
		if rec, err := ks.Load(wsHash); err == nil && rec != nil && rec.Graph != nil {
			g := rec.Graph
			fmt.Fprintf(h, "snap=%s gen=%d\n", g.SourceSnapshotDigest, g.Generation)
			fileKeys := make([]string, 0, len(g.Files))
			for k := range g.Files {
				fileKeys = append(fileKeys, k)
			}
			sort.Strings(fileKeys)
			for _, k := range fileKeys {
				f := g.Files[k]
				fmt.Fprintf(h, "f:%s:%s:%d\n", k, f.ContentSHA256, f.Size)
			}
			nodeKeys := make([]string, 0, len(g.Nodes))
			for k := range g.Nodes {
				nodeKeys = append(nodeKeys, k)
			}
			sort.Strings(nodeKeys)
			for _, k := range nodeKeys {
				n := g.Nodes[k]
				fmt.Fprintf(h, "n:%s:%s:%s:%s:%s\n", k, n.Kind, n.Name, n.Path, n.Signature)
				if len(n.Metadata) > 0 {
					mkeys := make([]string, 0, len(n.Metadata))
					for mk := range n.Metadata {
						mkeys = append(mkeys, mk)
					}
					sort.Strings(mkeys)
					for _, mk := range mkeys {
						fmt.Fprintf(h, "m:%s=%s\n", mk, n.Metadata[mk])
					}
				}
			}
		}
	}
	return "kg:" + hex.EncodeToString(h.Sum(nil))
}

func shortDigest(d string) string {
	if len(d) <= 18 {
		return d
	}
	return d[:18] + "..."
}

func decodeStrictJSONObject(raw string, dst any) error {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return errors.New("empty response text")
	}
	if err := json.Unmarshal([]byte(trimmed), dst); err == nil {
		return nil
	}
	// Try extracting fenced ```json ... ``` or outermost {...} object.
	if start := strings.Index(trimmed, "```"); start >= 0 {
		rest := trimmed[start+3:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if end := strings.Index(rest, "```"); end >= 0 {
			block := strings.TrimSpace(rest[:end])
			if err := json.Unmarshal([]byte(block), dst); err == nil {
				return nil
			}
		}
	}
	if first := strings.IndexByte(trimmed, '{'); first >= 0 {
		if last := strings.LastIndexByte(trimmed, '}'); last > first {
			slice := trimmed[first : last+1]
			if err := json.Unmarshal([]byte(slice), dst); err == nil {
				return nil
			}
		}
	}
	return fmt.Errorf("response did not contain valid JSON object")
}
