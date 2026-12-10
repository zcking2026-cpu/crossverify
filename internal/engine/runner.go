package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/pathutil"
	"crossverify/internal/prompts"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

// beforeSendAbortError wraps a caller-supplied BeforeSend rejection so callers
// can match both their original error and ErrBeforeSendAborted, while also
// matching ErrEgressPolicyDenied so IsFailoverEligible and retry helpers always
// classify it as terminal, non-retryable, and ineligible for failover.
type beforeSendAbortError struct {
	err error
}

func (e *beforeSendAbortError) Error() string {
	if e == nil || e.err == nil {
		return ErrBeforeSendAborted.Error()
	}
	return fmt.Sprintf("%s: %v", ErrBeforeSendAborted.Error(), e.err)
}

func (e *beforeSendAbortError) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func (e *beforeSendAbortError) Is(target error) bool {
	return target == ErrBeforeSendAborted || target == ErrEgressPolicyDenied
}

// beforeSendInternalAbort is returned solely inside DoWithRetryAndBreaker's
// sendFn closure when BeforeSend rejects a send. Matching ErrEgressPolicyDenied
// guarantees CostLedger.Release(resID) and blocks retries; matching
// context.Canceled (alongside canceling the per-send child context) ensures
// CircuitBreaker.CancelProbe() runs without recording a spurious provider
// failure or false probe success.
type beforeSendInternalAbort struct {
	err error
}

func (e *beforeSendInternalAbort) Error() string {
	if e == nil || e.err == nil {
		return ErrBeforeSendAborted.Error()
	}
	return fmt.Sprintf("%s: %v", ErrBeforeSendAborted.Error(), e.err)
}

func (e *beforeSendInternalAbort) Unwrap() error {
	if e == nil {
		return nil
	}
	return e.err
}

func (e *beforeSendInternalAbort) Is(target error) bool {
	return target == ErrBeforeSendAborted || target == ErrEgressPolicyDenied || target == context.Canceled
}

// MultiProviderEngine orchestrates reviewer turns across all 5 concrete ProviderAdapters,
// enforcing egress policies, per-send cost reservations, circuit breakers, digest-bound
// warm-resume, read-only tool memoization, and grace-turn byte bounds without importing gate.
type MultiProviderEngine struct {
	cfg           *config.Config
	providers     *ProviderRegistry
	promptBuilder *prompts.Builder

	breakersMu       sync.Mutex
	fallbackBreakers map[string]*CircuitBreaker

	maxHTTPRetries   int
	retryBackoffBase time.Duration
	retryBackoffMax  time.Duration

	// disablePriorCompactionForTest disables prior-round transcript compaction exclusively for
	// white-box warm-resume parity tests. Always false in production.
	disablePriorCompactionForTest bool
	onToolMemoHitForTest          func(tool string)
}

func NewMultiProviderEngine(cfg *config.Config, promptBuilder *prompts.Builder) *MultiProviderEngine {
	return NewMultiProviderEngineWithRegistry(cfg, nil, promptBuilder)
}

func NewMultiProviderEngineWithRegistry(cfg *config.Config, providers *ProviderRegistry, promptBuilder *prompts.Builder) *MultiProviderEngine {
	if cfg == nil {
		cfg = config.DefaultConfig()
	}
	if providers == nil {
		providers = NewProviderRegistry()
	}
	providers.seedFromConfig(cfg)
	if promptBuilder == nil {
		promptBuilder = prompts.NewBuilder(cfg.PromptsDir)
	}
	return &MultiProviderEngine{
		cfg:              cfg,
		providers:        providers,
		promptBuilder:    promptBuilder,
		fallbackBreakers: map[string]*CircuitBreaker{},
		maxHTTPRetries:   2,
		retryBackoffBase: 2 * time.Second,
		retryBackoffMax:  30 * time.Second,
	}
}

func (m *MultiProviderEngine) Kind() string {
	return "multi-provider"
}

func (m *MultiProviderEngine) Providers() *ProviderRegistry {
	return m.providers
}

func (m *MultiProviderEngine) RegisterAliases(reg *Registry) {
	if reg == nil {
		return
	}
	reg.Register(m)
	reg.RegisterAlias("magpie-api", m)
	for _, p := range m.providers.ListProviders() {
		reg.RegisterAlias(p.Name(), m)
		reg.RegisterAlias(p.Type(), m)
	}
}

func (m *MultiProviderEngine) Health(ctx context.Context) EngineHealth {
	statuses := m.providers.HealthAll(ctx)
	if len(statuses) == 0 {
		return EngineHealth{Reachable: false, Error: "no providers configured"}
	}
	seenModels := map[string]bool{}
	var models []string
	var errs []string
	anyReachable := false
	for _, st := range statuses {
		if st.Reachable {
			anyReachable = true
			for _, id := range st.Models {
				if !seenModels[id] {
					seenModels[id] = true
					models = append(models, id)
				}
			}
		} else if st.Error != "" {
			errs = append(errs, fmt.Sprintf("%s: %s", st.Name, st.Error))
		}
	}
	return EngineHealth{
		Reachable:       anyReachable,
		AvailableModels: models,
		Error:           strings.Join(errs, "; "),
	}
}

func (m *MultiProviderEngine) breakerFor(adapter ProviderAdapter) *CircuitBreaker {
	if bp, ok := adapter.(circuitBreakerProvider); ok {
		if cb := bp.circuitBreaker(); cb != nil {
			return cb
		}
	}
	name := adapter.Name()
	m.breakersMu.Lock()
	defer m.breakersMu.Unlock()
	if m.fallbackBreakers == nil {
		m.fallbackBreakers = map[string]*CircuitBreaker{}
	}
	cb, ok := m.fallbackBreakers[name]
	if !ok {
		cb = NewCircuitBreaker(defaultCircuitFailureThreshold, defaultCircuitCooldown, time.Now)
		m.fallbackBreakers[name] = cb
	}
	return cb
}

func mergeFailedCommands(existing, observed []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	out := append([]types.ExecutedCommandResult{}, existing...)
	for _, cr := range observed {
		if (cr.Status == "executed" && cr.ExitCode != 0) || cr.Status == "timeout" {
			dup := false
			for i, ex := range out {
				if ex.CommandID == cr.CommandID && slices.Equal(ex.Command, cr.Command) {
					out[i] = cr
					dup = true
					break
				}
			}
			if !dup {
				out = append(out, cr)
			}
		}
	}
	return out
}

func reviewerTools(allowVerifyCmd bool) []ToolDef {
	tools := []ToolDef{
		{
			Name:        "read_file",
			Description: "Read a text file inside the workspace with line numbers (max 250 lines / 32KB per call).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":       map[string]any{"type": "string", "description": "Workspace-relative file path"},
					"start_line": map[string]any{"type": "integer", "description": "1-based start line"},
					"end_line":   map[string]any{"type": "integer", "description": "1-based end line"},
				},
				"required": []string{"path"},
			},
		},
		{
			Name:        "list_dir",
			Description: "List files and directories inside the workspace (excluding .git, node_modules, vendor).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"path":      map[string]any{"type": "string"},
					"max_depth": map[string]any{"type": "integer"},
				},
			},
		},
		{
			Name:        "glob_files",
			Description: "Find workspace files matching a glob pattern (e.g. '**/*.go').",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern": map[string]any{"type": "string"},
				},
				"required": []string{"pattern"},
			},
		},
		{
			Name:        "grep_search",
			Description: "Search text/regex across workspace files.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"pattern":     map[string]any{"type": "string"},
					"path":        map[string]any{"type": "string"},
					"glob":        map[string]any{"type": "string"},
					"max_matches": map[string]any{"type": "integer"},
				},
				"required": []string{"pattern"},
			},
		},
		{
			Name:        "git_status",
			Description: "Inspect read-only git working tree status.",
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		},
		{
			Name:        "git_diff",
			Description: "Inspect read-only git diff against a base ref or uncommitted changes.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"base":  map[string]any{"type": "string"},
					"paths": map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
				},
			},
		},
		{
			Name:        "git_log",
			Description: "Inspect recent git commit log entries.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"limit": map[string]any{"type": "integer"},
					"path":  map[string]any{"type": "string"},
				},
			},
		},
		{
			Name:        "git_show",
			Description: "Show a file or commit at a git revision.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"rev":  map[string]any{"type": "string"},
					"path": map[string]any{"type": "string"},
				},
			},
		},
	}
	if allowVerifyCmd {
		tools = append(tools, ToolDef{
			Name:        "run_verify_command",
			Description: "Execute a pre-trusted allowlisted verification command by its named command_id.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"command_id": map[string]any{"type": "string"},
				},
				"required": []string{"command_id"},
			},
		})
	}
	return tools
}

func isMemoizableReadTool(name string) bool {
	switch name {
	case "read_file", "list_dir", "list_files", "glob_files", "grep_search", "git_status", "git_diff", "git_show", "git_log":
		return true
	default:
		return false
	}
}

func canonicalizeJSONArgs(raw string) (string, bool) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		trimmed = "{}"
	}
	var v any
	dec := json.NewDecoder(strings.NewReader(trimmed))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		return "", false
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return "", false
	}
	b, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(b), true
}

func statMarker(path string) string {
	info, err := os.Stat(path)
	if err != nil {
		return "missing"
	}
	return fmt.Sprintf("%d:%d", info.Size(), info.ModTime().UnixNano())
}

func computeToolSnapshotKey(sb *sandbox.Sandbox, toolName, canonicalArgs, attemptScope string) string {
	if sb == nil {
		return attemptScope
	}
	root := sb.Root()
	var parsed map[string]any
	_ = json.Unmarshal([]byte(canonicalArgs), &parsed)

	switch toolName {
	case "read_file":
		rawPath, _ := parsed["path"].(string)
		if resolved, rel, _, err := pathutil.ResolveWorkspacePath(rawPath, root, false); err == nil {
			return fmt.Sprintf("rf:%s:%s:%s", attemptScope, rel, statMarker(resolved))
		}
	case "git_status", "git_diff", "git_show", "git_log":
		gitHead := statMarker(filepath.Join(root, ".git", "HEAD"))
		gitIdx := statMarker(filepath.Join(root, ".git", "index"))
		var extra []string
		if rawPaths, ok := parsed["paths"].([]any); ok {
			for _, item := range rawPaths {
				if p, ok := item.(string); ok && p != "" {
					if resolved, rel, _, err := pathutil.ResolveWorkspacePath(p, root, false); err == nil {
						extra = append(extra, rel+"="+statMarker(resolved))
					}
				}
			}
		}
		if rawPath, ok := parsed["path"].(string); ok && rawPath != "" {
			if resolved, rel, _, err := pathutil.ResolveWorkspacePath(rawPath, root, false); err == nil {
				extra = append(extra, rel+"="+statMarker(resolved))
			}
		}
		return fmt.Sprintf("git:%s:%s:%s:%s", attemptScope, gitHead, gitIdx, strings.Join(extra, ","))
	}
	return fmt.Sprintf("ws:%s:%s", attemptScope, statMarker(root))
}

type toolMemoKey struct {
	snapshotKey   string
	toolName      string
	canonicalArgs string
}

type memoizedToolResult struct {
	output   string
	evidence []types.FileEvidence
}

func appendCanonicalUserText(msgs []CanonicalMessage, text string) []CanonicalMessage {
	if len(msgs) > 0 && msgs[len(msgs)-1].Role == "user" {
		if msgs[len(msgs)-1].Content == "" {
			msgs[len(msgs)-1].Content = text
		} else {
			msgs[len(msgs)-1].Content = msgs[len(msgs)-1].Content + "\n\n" + text
		}
		return msgs
	}
	return append(msgs, CanonicalMessage{Role: "user", Content: text})
}

func (m *MultiProviderEngine) resolveModelPricing(adapter ProviderAdapter, model types.ModelConfig) (types.ModelPricing, bool) {
	if m.cfg != nil {
		if pr, ok := m.cfg.ResolveModelPricing(model); ok && pr != nil {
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

type runnerTuning struct {
	maxHTTPRetries                int
	retryBackoffBase              time.Duration
	disablePriorCompactionForTest bool
}

func (m *MultiProviderEngine) RunRound(ctx context.Context, req RoundRequest, onProgress ProgressCallback) (RoundOutcome, error) {
	return m.runRoundWithTuning(ctx, req, onProgress, runnerTuning{
		maxHTTPRetries:                m.maxHTTPRetries,
		retryBackoffBase:              m.retryBackoffBase,
		disablePriorCompactionForTest: m.disablePriorCompactionForTest,
	})
}

func (m *MultiProviderEngine) runRoundWithTuning(ctx context.Context, req RoundRequest, onProgress ProgressCallback, tuning runnerTuning) (RoundOutcome, error) {
	roundStart := time.Now()
	candidates := []types.ModelConfig{req.Target}
	if req.AllowFailover {
		candidates = append(candidates, req.FallbackTargets...)
	}

	var allAttempts []types.AttemptTelemetry
	var allExecuted []types.ExecutedCommandResult
	var allWarnings []string
	carriedFailed := append([]types.ExecutedCommandResult{}, req.PriorFailedCommands...)
	var lastErr error
	var lastOut RoundOutcome

	for idx, cand := range candidates {
		if ctx.Err() != nil {
			return RoundOutcome{
				Attempts:          allAttempts,
				ExecutedCmds:      allExecuted,
				CarriedFailedCmds: carriedFailed,
				Warnings:          allWarnings,
				DurationMs:        time.Since(roundStart).Milliseconds(),
			}, ctx.Err()
		}
		if req.IsCancelled != nil && req.IsCancelled() {
			return RoundOutcome{
				Attempts:          allAttempts,
				ExecutedCmds:      allExecuted,
				CarriedFailedCmds: carriedFailed,
				Warnings:          allWarnings,
				DurationMs:        time.Since(roundStart).Milliseconds(),
			}, context.Canceled
		}

		adapter, err := m.providers.ResolveForModel(m.cfg, cand)
		if err != nil {
			allAttempts = append(allAttempts, types.AttemptTelemetry{
				ModelAlias: cand.Alias,
				Model:      cand.Model,
				Succeeded:  false,
				Error:      err.Error(),
			})
			lastErr = err
			if !req.AllowFailover || !IsFailoverEligible(err) || idx == len(candidates)-1 {
				return RoundOutcome{
					UsedModel:         cand,
					Attempts:          allAttempts,
					ExecutedCmds:      allExecuted,
					CarriedFailedCmds: carriedFailed,
					Warnings:          allWarnings,
					DurationMs:        time.Since(roundStart).Milliseconds(),
				}, err
			}
			continue
		}

		if egressErr := CheckEgressPolicy(req.EgressPolicy, adapter.Name(), adapter.Type(), adapter.BaseURL()); egressErr != nil {
			allAttempts = append(allAttempts, types.AttemptTelemetry{
				ModelAlias: cand.Alias,
				Model:      cand.Model,
				Succeeded:  false,
				Error:      egressErr.Error(),
			})
			allWarnings = append(allWarnings, fmt.Sprintf("candidate %s blocked by egress policy: %v", cand.Alias, egressErr))
			lastErr = egressErr
			if !req.AllowFailover || idx == len(candidates)-1 {
				return RoundOutcome{
					UsedModel:         cand,
					RecipientIdentity: adapter.RecipientIdentity(cand),
					Attempts:          allAttempts,
					ExecutedCmds:      allExecuted,
					CarriedFailedCmds: carriedFailed,
					Warnings:          allWarnings,
					DurationMs:        time.Since(roundStart).Milliseconds(),
				}, egressErr
			}
			continue
		}

		attemptReq := req
		attemptReq.Target = cand
		attemptReq.PriorFailedCommands = carriedFailed
		if idx > 0 {
			attemptReq.ColdStart = true
			attemptReq.PriorTranscript = nil
			attemptReq.PriorRecipientBinding = nil
			attemptReq.PriorDialect = ""
		}

		out, err := m.runSingleCandidate(ctx, idx, adapter, attemptReq, onProgress, tuning)
		allAttempts = append(allAttempts, out.Attempts...)
		allExecuted = append(allExecuted, out.ExecutedCmds...)
		allWarnings = append(allWarnings, out.Warnings...)
		carriedFailed = mergeFailedCommands(carriedFailed, out.ExecutedCmds)

		if err == nil {
			out.WinningCandidateIndex = idx
			out.Attempts = allAttempts
			out.ExecutedCmds = allExecuted
			out.CarriedFailedCmds = carriedFailed
			out.Warnings = allWarnings
			out.DurationMs = time.Since(roundStart).Milliseconds()
			return out, nil
		}

		lastErr = err
		lastOut = out
		if !req.AllowFailover || errors.Is(err, ErrBeforeSendAborted) || !IsFailoverEligible(err) {
			return RoundOutcome{
				WinningCandidateIndex:  idx,
				FinalTurn:              out.FinalTurn,
				UsedModel:              out.UsedModel,
				RecipientIdentity:      out.RecipientIdentity,
				Transcript:             out.Transcript,
				TranscriptSHA256:       out.TranscriptSHA256,
				Dialect:                out.Dialect,
				TurnsUsed:              out.TurnsUsed,
				BudgetExhausted:        out.BudgetExhausted,
				ToolCalls:              out.ToolCalls,
				InspectedEvidence:      out.InspectedEvidence,
				InspectedStagedPaths:   out.InspectedStagedPaths,
				InspectedStagedDigests: out.InspectedStagedDigests,
				ExecutedCmds:           allExecuted,
				CarriedFailedCmds:      carriedFailed,
				Attempts:               allAttempts,
				Warnings:               allWarnings,
				DurationMs:             time.Since(roundStart).Milliseconds(),
			}, err
		}
		if onProgress != nil {
			onProgress(types.ProgressSnapshot{
				AuditID:    req.AuditID,
				Status:     types.JobRunning,
				Round:      req.Round,
				ModelAlias: cand.Alias,
				Activity:   fmt.Sprintf("model %s failed (%v); failing over cold to next candidate", cand.Alias, err),
				UpdatedAt:  time.Now().UTC(),
			})
		}
	}

	return RoundOutcome{
		FinalTurn:              lastOut.FinalTurn,
		UsedModel:              lastOut.UsedModel,
		RecipientIdentity:      lastOut.RecipientIdentity,
		Transcript:             lastOut.Transcript,
		TranscriptSHA256:       lastOut.TranscriptSHA256,
		Dialect:                lastOut.Dialect,
		TurnsUsed:              lastOut.TurnsUsed,
		BudgetExhausted:        lastOut.BudgetExhausted,
		ToolCalls:              lastOut.ToolCalls,
		InspectedEvidence:      lastOut.InspectedEvidence,
		InspectedStagedPaths:   lastOut.InspectedStagedPaths,
		InspectedStagedDigests: lastOut.InspectedStagedDigests,
		ExecutedCmds:           allExecuted,
		CarriedFailedCmds:      carriedFailed,
		Attempts:               allAttempts,
		Warnings:               allWarnings,
		DurationMs:             time.Since(roundStart).Milliseconds(),
	}, lastErr
}

func (m *MultiProviderEngine) runSingleCandidate(
	ctx context.Context,
	candIdx int,
	adapter ProviderAdapter,
	req RoundRequest,
	onProgress ProgressCallback,
	tuning runnerTuning,
) (RoundOutcome, error) {
	candStart := time.Now()
	recipientID := adapter.RecipientIdentity(req.Target)
	dialect := recipientID.Dialect

	maxTurns := req.MaxTurns
	if maxTurns <= 0 {
		maxTurns = 20
	}
	hardCap := req.HardContextBytes
	if hardCap <= 0 {
		hardCap = config.DefaultHardContextBytes
	}
	softCap := req.SoftContextBytes
	if softCap <= 0 {
		softCap = config.DefaultSoftContextBytes
	}
	if softCap > hardCap {
		softCap = hardCap / 2
		if softCap <= 0 {
			softCap = hardCap
		}
	}

	var warnings []string
	if adapter.Type() == config.ProviderTypeMagpie && dialect == config.APIFormatAnthropicMessages {
		if eff := strings.TrimSpace(req.Target.ReasoningEffort); eff != "" && !strings.EqualFold(eff, "none") {
			warnings = append(warnings, fmt.Sprintf("reasoning_effort=%q is not supported by anthropic_messages dialect for %s; ignored", eff, req.Target.Alias))
		}
	}

	var tools []ToolDef
	if !req.DisableTools {
		allowCmd := req.AuditType != types.AuditOptionSelection && req.Sandbox != nil && len(req.Sandbox.TrustedCommandIDs()) > 0
		tools = reviewerTools(allowCmd)
	}

	var msgs []CanonicalMessage
	canResume := false
	if !req.ColdStart && len(req.PriorTranscript) > 0 {
		switch {
		case req.PriorRecipientBinding == nil:
			warnings = append(warnings, "warm-resume forced cold start: missing prior recipient binding")
		case !req.PriorRecipientBinding.Identity.IsComplete():
			warnings = append(warnings, "warm-resume forced cold start: incomplete prior recipient identity")
		case !req.PriorRecipientBinding.Identity.Equals(recipientID):
			warnings = append(warnings, fmt.Sprintf("warm-resume forced cold start: recipient identity changed (%s/%s -> %s/%s)",
				req.PriorRecipientBinding.Identity.ProviderName, req.PriorRecipientBinding.Identity.CanonicalModelID,
				recipientID.ProviderName, recipientID.CanonicalModelID))
		case req.PriorRecipientBinding.TranscriptSHA256 != types.SHA256Hex(req.PriorTranscript):
			warnings = append(warnings, "warm-resume forced cold start: prior transcript SHA-256 mismatch")
		case req.Round <= 1 || req.PriorRecipientBinding.TranscriptGeneration != uint64(req.Round-1):
			warnings = append(warnings, fmt.Sprintf("warm-resume forced cold start: transcript generation mismatch (got=%d, want=%d)",
				req.PriorRecipientBinding.TranscriptGeneration, max(0, req.Round-1)))
		default:
			canResume = true
		}
	}

	if canResume {
		var priorMsgs []CanonicalMessage
		if err := json.Unmarshal(req.PriorTranscript, &priorMsgs); err != nil || !ValidateCanonicalTranscript(priorMsgs) {
			warnings = append(warnings, "warm-resume forced cold start: prior transcript invalid")
			msgs = nil
		} else {
			priorMsgs = filterNativeThinkingForRecipient(priorMsgs, recipientID)
			if !tuning.disablePriorCompactionForTest {
				priorMsgs, _ = CompactCanonicalMessages(priorMsgs, softCap, hardCap)
			}
			if len(priorMsgs) > 0 && priorMsgs[0].Role == "system" {
				priorMsgs[0].Content = req.SystemPrompt
			} else if req.SystemPrompt != "" {
				priorMsgs = append([]CanonicalMessage{{Role: "system", Content: req.SystemPrompt}}, priorMsgs...)
			}
			msgs = priorMsgs
		}
	}

	if len(msgs) == 0 {
		if req.SystemPrompt != "" {
			msgs = append(msgs, CanonicalMessage{Role: "system", Content: req.SystemPrompt})
		}
		msgs = append(msgs, CanonicalMessage{Role: "user", Content: req.UserPrompt, CacheHint: true})
	} else {
		msgs = append(msgs, CanonicalMessage{Role: "user", Content: req.UserPrompt})
	}

	var toolCalls []types.ToolCallRecord
	var inspectedEvs []types.FileEvidence
	var inspectedStagedPaths []string
	var inspectedStagedDigests []types.StagedEvidenceDigest
	var executedCmds []types.ExecutedCommandResult
	var candUsage types.TokenUsage
	memoCache := map[toolMemoKey]memoizedToolResult{}
	attemptScope := fmt.Sprintf("%s:%s:%d:%d", req.AuditID, req.AttemptID, req.Round, candIdx)

	malformedRetries := 0
	parseRetries := 0
	rule1Retried := false
	rule1CorrectionToolTurnsRemaining := 0
	wrapUpInjected := false
	finalTurnInjected := false
	byteNudgeInjected := false
	graceToolTurnsUsed := 0
	budgetExhausted := false
	currentTurn := 0

	pricing, hasPricing := m.resolveModelPricing(adapter, req.Target)

	makeAttempt := func(succeeded bool, err error) types.AttemptTelemetry {
		at := types.AttemptTelemetry{
			ModelAlias: req.Target.Alias,
			Model:      req.Target.Model,
			Succeeded:  succeeded,
			DurationMs: time.Since(candStart).Milliseconds(),
			Usage:      candUsage,
		}
		if err != nil {
			at.Error = err.Error()
		}
		return at
	}

	serializeSavedTranscript := func(emitCapWarning bool) ([]byte, string) {
		if len(msgs) == 0 {
			return nil, ""
		}
		saved := ScrubCanonicalMessages(msgs)
		if !tuning.disablePriorCompactionForTest {
			if raw, _ := json.Marshal(saved); len(raw) > softCap {
				saved, _ = CompactCanonicalMessages(saved, softCap, softCap)
			}
		}
		b, sha, err := MarshalCanonicalTranscript(saved)
		if err != nil {
			return nil, ""
		}
		if (!tuning.disablePriorCompactionForTest && len(b) > softCap) || !ValidateCanonicalTranscript(saved) {
			if emitCapWarning {
				warnings = append(warnings, fmt.Sprintf("saved %s transcript exceeded soft_context_bytes (%d) even after compaction; cleared for cold start next round", dialect, softCap))
			}
			return nil, ""
		}
		return b, sha
	}

	failOutcome := func(err error) (RoundOutcome, error) {
		trBytes, trSHA := serializeSavedTranscript(false)
		return RoundOutcome{
			WinningCandidateIndex:  candIdx,
			FinalTurn:              currentTurn,
			UsedModel:              req.Target,
			RecipientIdentity:      recipientID,
			Transcript:             trBytes,
			TranscriptSHA256:       trSHA,
			Dialect:                dialect,
			TurnsUsed:              currentTurn,
			BudgetExhausted:        budgetExhausted,
			ToolCalls:              toolCalls,
			InspectedEvidence:      inspectedEvs,
			InspectedStagedPaths:   inspectedStagedPaths,
			InspectedStagedDigests: inspectedStagedDigests,
			ExecutedCmds:           executedCmds,
			CarriedFailedCmds:      req.PriorFailedCommands,
			Attempts:               []types.AttemptTelemetry{makeAttempt(false, err)},
			Warnings:               warnings,
			DurationMs:             time.Since(candStart).Milliseconds(),
		}, err
	}

	emit := func(turn int, activity string) {
		if onProgress != nil {
			onProgress(types.ProgressSnapshot{
				AuditID:    req.AuditID,
				Status:     types.JobRunning,
				Round:      req.Round,
				ModelAlias: req.Target.Alias,
				Turn:       turn,
				MaxTurns:   maxTurns,
				Activity:   activity,
				UpdatedAt:  time.Now().UTC(),
			})
		}
	}

	measureWireBytes := func(chatReq ProviderChatRequest) (int, error) {
		if ws, ok := adapter.(wireSizer); ok {
			return ws.estimateWireBytes(chatReq)
		}
		b, err := json.Marshal(chatReq)
		if err != nil {
			return 0, err
		}
		return len(b), nil
	}

	for turn := 1; turn <= maxTurns; turn++ {
		currentTurn = turn
		if ctx.Err() != nil {
			return failOutcome(ctx.Err())
		}
		if req.IsCancelled != nil && req.IsCancelled() {
			return failOutcome(context.Canceled)
		}

		isFinalTurn := turn == maxTurns
		reqTools := tools
		if req.DisableTools {
			reqTools = nil
		} else if isFinalTurn {
			reqTools = nil
			if !finalTurnInjected {
				finalTurnInjected = true
				msgs = appendCanonicalUserText(msgs, m.promptBuilder.FinalTurnWrapUpPrompt())
			}
		}

		activeLedgers := DeduplicateCostLedgers(req.CostLedger, req.SecondaryCostLedger, req.AdditionalCostLedgers)
		budgetEnforced := AnyLedgerHasBudget(activeLedgers)
		if budgetEnforced && (!hasPricing || (adapter.Type() != config.ProviderTypeOllama && !pricing.IsConfigured())) {
			return failOutcome(fmt.Errorf("%w: model %q (%s) has no configured pricing under active cost budget", ErrUnknownModelPricing, req.Target.Alias, req.Target.Model))
		}

		scrubbedSys, _ := sandbox.RedactSecrets(req.SystemPrompt)
		buildChatReq := func(enforced bool) ProviderChatRequest {
			scrubbedMsgs := ScrubCanonicalMessages(msgs)
			var pricingPtr *types.ModelPricing
			if hasPricing {
				pCopy := pricing
				pricingPtr = &pCopy
			}
			return ProviderChatRequest{
				Model:          req.Target,
				Dialect:        dialect,
				SystemPrompt:   scrubbedSys,
				Messages:       scrubbedMsgs,
				Tools:          reqTools,
				BudgetEnforced: enforced,
				Pricing:        pricingPtr,
			}
		}

		chatReq := buildChatReq(budgetEnforced)
		wireBytes, buildErr := measureWireBytes(chatReq)
		if buildErr != nil {
			return failOutcome(buildErr)
		}
		if wireBytes > hardCap {
			return failOutcome(fmt.Errorf("request payload (%d bytes) exceeds hard_context_bytes (%d); trim inline artifact or use cold_start", wireBytes, hardCap))
		}

		turnTrigger := !isFinalTurn && maxTurns >= 3 && turn == maxTurns-1
		byteTrigger := !isFinalTurn && wireBytes >= softCap && (len(toolCalls) > 0 || turn >= 2)
		if !req.DisableTools && !wrapUpInjected && (turnTrigger || byteTrigger) {
			wrapUpInjected = true
			if byteTrigger {
				byteNudgeInjected = true
			}
			msgs = appendCanonicalUserText(msgs, m.promptBuilder.WrapUpPrompt(maxTurns-turn+1))
			chatReq = buildChatReq(budgetEnforced)
			wireBytes, buildErr = measureWireBytes(chatReq)
			if buildErr != nil {
				return failOutcome(buildErr)
			}
			if wireBytes > hardCap {
				return failOutcome(fmt.Errorf("request payload (%d bytes) exceeds hard_context_bytes (%d) after wrap-up nudge", wireBytes, hardCap))
			}
		}

		reestimateBound := func(enforced bool) (BillableUpperBound, types.ModelPricing, error) {
			if enforced && (!hasPricing || (adapter.Type() != config.ProviderTypeOllama && !pricing.IsConfigured())) {
				return BillableUpperBound{}, types.ModelPricing{}, fmt.Errorf("%w: model %q (%s) has no configured pricing under active cost budget", ErrUnknownModelPricing, req.Target.Alias, req.Target.Model)
			}
			reReq := buildChatReq(enforced)
			b, bErr := adapter.EstimateMaxBillableUnits(reReq)
			if bErr != nil {
				return BillableUpperBound{}, types.ModelPricing{}, bErr
			}
			chatReq = reReq
			effPricing := pricing
			if b.Pricing.IsConfigured() {
				effPricing = b.Pricing
			}
			return b, effPricing, nil
		}

		bound, effPricing, boundErr := reestimateBound(budgetEnforced)
		if boundErr != nil {
			return failOutcome(boundErr)
		}

		emit(turn, fmt.Sprintf("turn %d/%d querying %s", turn, maxTurns, req.Target.Model))

		if egressErr := CheckEgressPolicy(req.EgressPolicy, adapter.Name(), adapter.Type(), adapter.BaseURL()); egressErr != nil {
			return failOutcome(egressErr)
		}

		chatCtx := WithEgressPolicy(ctx, req.EgressPolicy)
		sendCtx, cancelSend := context.WithCancel(chatCtx)
		var beforeSendErr error
		sentAnyCall := false
		resp, sendErr := DoWithRetryAndBreaker(sendCtx, RetryOptions{
			Provider:              adapter.Name(),
			Model:                 req.Target.Model,
			AuditID:               req.AuditID,
			AttemptID:             req.AttemptID,
			ReviewerAlias:         req.ReviewerAlias,
			Phase:                 fmt.Sprintf("round_%d_turn_%d", req.Round, turn),
			Breaker:               m.breakerFor(adapter),
			Ledger:                req.CostLedger,
			SecondaryLedger:       req.SecondaryCostLedger,
			AdditionalCostLedgers: req.AdditionalCostLedgers,
			Bound:                 bound,
			Pricing:               effPricing,
			BudgetEnforced:        budgetEnforced,
			ReestimateOnCeiling:   func() (BillableUpperBound, types.ModelPricing, error) { return reestimateBound(true) },
			MaxRetries:            tuning.maxHTTPRetries,
			BaseDelay:             tuning.retryBackoffBase,
			MaxDelay:              m.retryBackoffMax,
		}, func(callCtx context.Context) (ProviderChatResponse, error) {
			if req.BeforeSend != nil {
				if preErr := req.BeforeSend(callCtx); preErr != nil {
					beforeSendErr = preErr
					cancelSend()
					return ProviderChatResponse{}, &beforeSendInternalAbort{err: preErr}
				}
			}
			sentAnyCall = true
			return adapter.Chat(WithEgressPolicy(callCtx, req.EgressPolicy), chatReq)
		})
		cancelSend()
		if sendErr == nil {
			candUsage.Add(resp.Usage)
		} else {
			if beforeSendErr != nil {
				if sentAnyCall {
					candUsage.Add(types.TokenUsage{Calls: 1})
				}
				return failOutcome(&beforeSendAbortError{err: beforeSendErr})
			}
			candUsage.Add(types.TokenUsage{Calls: 1})
			return failOutcome(sendErr)
		}

		invoked := make([]CanonicalToolCall, len(resp.ToolCalls))
		copy(invoked, resp.ToolCalls)
		for i := range invoked {
			if strings.TrimSpace(invoked[i].ID) == "" {
				invoked[i].ID = fmt.Sprintf("call_%d_%d", turn, i+1)
			}
		}

		if req.DisableTools && len(invoked) > 0 {
			if turn >= maxTurns {
				return failOutcome(errors.New("model attempted tool call while DisableTools is enabled"))
			}
			// Never execute any tool and never emit orphaned tool_calls in canonical messages.
			if strings.TrimSpace(resp.AssistantText) != "" {
				msgs = append(msgs, CanonicalMessage{
					Role:           "assistant",
					Content:        resp.AssistantText,
					NativeThinking: cloneProviderNativeBlocks(resp.NativeThinking),
				})
			}
			msgs = appendCanonicalUserText(msgs, "Tools are disabled for this request. Do not invoke any tools; respond with a plain valid JSON object matching the requested schema.")
			continue
		}

		msgs = append(msgs, CanonicalMessage{
			Role:           "assistant",
			Content:        resp.AssistantText,
			ToolCalls:      invoked,
			NativeThinking: cloneProviderNativeBlocks(resp.NativeThinking),
		})

		if len(invoked) > 0 {
			if len(invoked) > maxToolCallsPerTurn {
				return failOutcome(fmt.Errorf("provider returned %d tool calls in a single turn (max allowed: %d)", len(invoked), maxToolCallsPerTurn))
			}
			allowRule1Grace := byteNudgeInjected && rule1CorrectionToolTurnsRemaining > 0
			turnDenyBase := byteNudgeInjected && !allowRule1Grace && graceToolTurnsUsed >= 1
			isGraceTurn := byteNudgeInjected && (allowRule1Grace || graceToolTurnsUsed == 0 || rule1Retried)
			graceBytesUsed := 0
			if allowRule1Grace {
				rule1CorrectionToolTurnsRemaining--
				if graceToolTurnsUsed == 0 {
					graceToolTurnsUsed = 1
				}
			} else if byteNudgeInjected && graceToolTurnsUsed == 0 {
				graceToolTurnsUsed++
			} else if rule1CorrectionToolTurnsRemaining > 0 {
				rule1CorrectionToolTurnsRemaining--
			}

			for tcIdx, tc := range invoked {
				if ctx.Err() != nil || (req.IsCancelled != nil && req.IsCancelled()) {
					return failOutcome(context.Canceled)
				}
				args := strings.TrimSpace(tc.Arguments)
				if args == "" {
					args = "{}"
				}
				emit(turn, fmt.Sprintf("turn %d/%d running tool %s", turn, maxTurns, tc.Name))

				var resultText string
				var evs []types.FileEvidence
				var execErr error

				denyThisTool := turnDenyBase && !(rule1Retried && (tc.Name == "read_file" || tc.Name == "git_diff"))
				if denyThisTool {
					budgetExhausted = true
					execErr = errors.New("context budget exhausted; stop exploring and emit your final JSON RoundResult now (mark unverified areas PARTIAL/OPEN rather than claiming PASS)")
					resultText = "ERROR: " + execErr.Error()
				} else if tc.Name == "run_verify_command" && req.AuditType == types.AuditOptionSelection {
					execErr = errors.New("run_verify_command is disabled in read-only option_selection mode")
					resultText = "ERROR: " + execErr.Error()
				} else if canonArgs, validJSON := canonicalizeJSONArgs(args); !validJSON {
					malformedRetries++
					if malformedRetries > 2 {
						return failOutcome(fmt.Errorf("tool %s received malformed JSON arguments >2 times: %q", tc.Name, tc.Arguments))
					}
					execErr = fmt.Errorf("malformed JSON arguments %q — retry with valid JSON object", tc.Arguments)
					resultText = "ERROR: " + execErr.Error()
				} else if req.Sandbox == nil {
					execErr = errors.New("sandbox unavailable")
					resultText = "ERROR: sandbox unavailable"
				} else {
					memoized := false
					var mKey toolMemoKey
					if isMemoizableReadTool(tc.Name) {
						snapKey := computeToolSnapshotKey(req.Sandbox, tc.Name, canonArgs, attemptScope)
						mKey = toolMemoKey{
							snapshotKey:   snapKey,
							toolName:      tc.Name,
							canonicalArgs: canonArgs,
						}
						if cached, ok := memoCache[mKey]; ok {
							resultText = cached.output
							evs = append([]types.FileEvidence(nil), cached.evidence...)
							memoized = true
							if m.onToolMemoHitForTest != nil {
								m.onToolMemoHitForTest(tc.Name)
							}
						}
					}
					if !memoized {
						resultText, evs, execErr = req.Sandbox.ExecuteToolWithEvidence(ctx, tc.Name, args)
						if execErr != nil {
							resultText = "ERROR: " + execErr.Error()
						} else if isMemoizableReadTool(tc.Name) {
							memoCache[mKey] = memoizedToolResult{
								output:   resultText,
								evidence: append([]types.FileEvidence(nil), evs...),
							}
						}
					}
					if tc.Name == "run_verify_command" && execErr == nil {
						var vres sandbox.VerifyExecResult
						if json.Unmarshal([]byte(resultText), &vres) == nil {
							executedCmds = append(executedCmds, types.ExecutedCommandResult{
								CommandID: vres.CommandID,
								Command:   vres.Command,
								Status:    vres.Status,
								ExitCode:  vres.ExitCode,
								Output:    vres.Output,
								Reason:    vres.Reason,
							})
						}
					}
				}

				if isGraceTurn {
					const capNotice = "[grace-turn cap]"
					reservedForRemaining := (len(invoked) - 1 - tcIdx) * 2
					rem := graceBatchOutputCapBytes - graceBytesUsed - reservedForRemaining
					if rem < 2 {
						resultText = ""
						evs = nil
					} else if jsonStringWireLen(resultText) > rem {
						if execErr != nil {
							resultText = fitStringToWireBudget(resultText, capNotice, rem, false)
							evs = nil
						} else if tc.Name == "git_diff" {
							var gr sandbox.GitResult
							if json.Unmarshal([]byte(resultText), &gr) == nil {
								const spliceMarker = "\n... [truncated; grace-turn output cap reached] ...\n"
								gr.Truncated = true
								lo, hi := 0, len(gr.Output)
								best := ""
								bestRaw := ""
								for lo <= hi {
									mid := (lo + hi) / 2
									prefix := trimUTF8(gr.Output, mid)
									if mid < len(gr.Output) {
										if nl := strings.LastIndexByte(prefix, '\n'); nl >= 0 {
											prefix = prefix[:nl]
										} else {
											prefix = ""
										}
									}
									candStr := prefix + spliceMarker
									grTry := gr
									grTry.Output = candStr
									b, _ := json.Marshal(grTry)
									if jsonStringWireLen(string(b)) <= rem {
										best = candStr
										bestRaw = string(b)
										lo = mid + 1
									} else {
										hi = mid - 1
									}
								}
								if bestRaw != "" {
									resultText = bestRaw
									if len(evs) > 0 && req.Sandbox != nil {
										type shaPair struct{ raw, lf string }
										prevSHAs := map[string]shaPair{}
										for _, pe := range evs {
											if pe.ContentSHA256 != "" || pe.ContentLFSHA256 != "" {
												prevSHAs[pe.Path] = shaPair{raw: pe.ContentSHA256, lf: pe.ContentLFSHA256}
											}
										}
										evs = sandbox.ExtractDiffEvidence(best, req.Sandbox.Root())
										for i := range evs {
											if !evs[i].IsDeletion {
												sp := prevSHAs[evs[i].Path]
												evs[i].ContentSHA256 = sp.raw
												evs[i].ContentLFSHA256 = sp.lf
												evs[i].SourceContentSHA256 = sp.raw
												evs[i].SourceLFSHA256 = sp.lf
											}
										}
									}
								} else {
									resultText = fitStringToWireBudget("", capNotice, rem, false)
									evs = nil
								}
							} else {
								resultText = fitStringToWireBudget(resultText, capNotice, rem, false)
								evs = nil
							}
						} else if tc.Name == "read_file" {
							canonicalRel := ""
							origSHA := ""
							origLFSHA := ""
							if len(evs) > 0 {
								canonicalRel = evs[0].Path
								origSHA = evs[0].ContentSHA256
								origLFSHA = evs[0].ContentLFSHA256
							}
							marker := "\n" + capNotice
							resultText = fitStringToWireBudget(resultText, marker, rem, true)
							if canonicalRel != "" && strings.Contains(resultText, "\n") {
								evs = sandbox.ExtractReadFileEvidence(resultText, canonicalRel)
								for i := range evs {
									evs[i].ContentSHA256 = origSHA
									evs[i].ContentLFSHA256 = origLFSHA
									evs[i].SourceContentSHA256 = origSHA
									evs[i].SourceLFSHA256 = origLFSHA
								}
							} else {
								evs = nil
							}
						} else {
							resultText = fitStringToWireBudget(resultText, capNotice, rem, false)
							evs = nil
						}
					}
					graceBytesUsed += jsonStringWireLen(resultText)
				}

				var inspectedPathList []string
				pathSeen := map[string]bool{}
				for _, ev := range evs {
					if ev.Path != "" && !pathSeen[ev.Path] {
						pathSeen[ev.Path] = true
						inspectedPathList = append(inspectedPathList, ev.Path)
					}
				}
				rec := types.ToolCallRecord{
					Turn:           turn,
					Tool:           tc.Name,
					Args:           args,
					PathsInspected: inspectedPathList,
				}
				if execErr != nil {
					rec.Error = execErr.Error()
				}
				toolCalls = append(toolCalls, rec)
				inspectedEvs = append(inspectedEvs, evs...)

				if tc.Name == "git_diff" && execErr == nil && req.Sandbox != nil {
					var da struct {
						Base string `json:"base"`
					}
					if json.Unmarshal([]byte(args), &da) == nil && strings.EqualFold(strings.TrimSpace(da.Base), "staged") {
						var gr sandbox.GitResult
						if json.Unmarshal([]byte(resultText), &gr) == nil && gr.Available {
							inspectedStagedPaths = append(inspectedStagedPaths, sandbox.ExtractDiffStagedPaths(gr.Output, req.Sandbox.Root())...)
							inspectedStagedDigests = append(inspectedStagedDigests, sandbox.ExtractDiffStagedDigests(gr.Output, req.Sandbox.Root())...)
						}
					}
				}

				msgs = append(msgs, CanonicalMessage{
					Role:       "tool",
					ToolCallID: tc.ID,
					ToolName:   tc.Name,
					Content:    resultText,
				})
			}
			continue
		}

		// No tool calls -> run PostTurnValidator (or default JSON parse fallback with 1 retry).
		if executedCmds == nil {
			executedCmds = []types.ExecutedCommandResult{}
		}
		var valRes TurnValidationResult
		if req.Validator == nil {
			if _, perr := prompts.ParseRoundResultForAuditType(resp.AssistantText, req.AuditType); perr != nil {
				if parseRetries < 1 && turn < maxTurns {
					parseRetries++
					fixMsg := fmt.Sprintf("Your response could not be parsed as a valid RoundResult JSON (%v). Emit ONLY a single valid JSON object matching the schema now.", perr)
					msgs = appendCanonicalUserText(msgs, fixMsg)
					continue
				}
				return failOutcome(fmt.Errorf("failed to parse reviewer RoundResult after turn %d: %w", turn, perr))
			}
			valRes = TurnValidationResult{Accepted: true}
		} else {
			valRes = req.Validator(TurnValidationInput{
				AuditID:           req.AuditID,
				AttemptID:         req.AttemptID,
				Round:             req.Round,
				ReviewerAlias:     req.ReviewerAlias,
				CandidateIndex:    candIdx,
				Turn:              turn,
				MaxTurns:          maxTurns,
				RawAssistantText:  resp.AssistantText,
				Evidence:          append([]types.FileEvidence(nil), inspectedEvs...),
				StagedPaths:       append([]string(nil), inspectedStagedPaths...),
				StagedDigests:     append([]types.StagedEvidenceDigest(nil), inspectedStagedDigests...),
				ExecutedCmds:      append([]types.ExecutedCommandResult(nil), executedCmds...),
				CarriedFailedCmds: append([]types.ExecutedCommandResult(nil), req.PriorFailedCommands...),
				BudgetExhausted:   budgetExhausted,
			})
		}

		if valRes.FatalErr != nil {
			return failOutcome(valRes.FatalErr)
		}
		if !valRes.Accepted {
			if valRes.RetryPrompt != "" && turn < maxTurns {
				if valRes.AllowRule1ReadTools && !rule1Retried {
					rule1Retried = true
					rule1CorrectionToolTurnsRemaining = 1
				}
				msgs = appendCanonicalUserText(msgs, valRes.RetryPrompt)
				continue
			}
			return failOutcome(fmt.Errorf("post-turn validator rejected reviewer output on turn %d/%d", turn, maxTurns))
		}

		transcript, transcriptSHA := serializeSavedTranscript(true)
		citedPaths := valRes.CitedWorkspacePaths
		if citedPaths == nil {
			citedPaths = []string{}
		}

		return RoundOutcome{
			WinningCandidateIndex:  candIdx,
			FinalTurn:              turn,
			RawAssistantText:       resp.AssistantText,
			UsedModel:              req.Target,
			RecipientIdentity:      recipientID,
			Transcript:             transcript,
			TranscriptSHA256:       transcriptSHA,
			Dialect:                dialect,
			TurnsUsed:              turn,
			BudgetExhausted:        budgetExhausted,
			ToolCalls:              toolCalls,
			InspectedEvidence:      inspectedEvs,
			InspectedStagedPaths:   inspectedStagedPaths,
			InspectedStagedDigests: inspectedStagedDigests,
			CitedWorkspacePaths:    citedPaths,
			ExecutedCmds:           executedCmds,
			CarriedFailedCmds:      req.PriorFailedCommands,
			Attempts:               []types.AttemptTelemetry{makeAttempt(true, nil)},
			Warnings:               warnings,
			DurationMs:             time.Since(candStart).Milliseconds(),
		}, nil
	}

	return failOutcome(fmt.Errorf("reviewer %s exhausted max_turns (%d) without emitting a final verdict", req.Target.Alias, maxTurns))
}
