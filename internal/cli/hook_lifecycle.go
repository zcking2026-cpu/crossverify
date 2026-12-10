package cli

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"crossverify/internal/config"
	"crossverify/internal/hook"
	"crossverify/internal/orchestrator"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const (
	maxObjectiveSummaryChars = 500
	maxWorkerHandoffDepth    = 32
	workerHandoffDepthEnv    = "CROSSVERIFY_WORKER_HANDOFF_DEPTH"
)

var (
	// Test-only unexported seams for deterministic unit tests without touching real user state or spawning OS processes.
	operatorConfigPathForLifecycleHook = config.OperatorConfigPath
	spawnDetachedWorkerHook            = spawnDetachedAutoReviewWorker
	userHomeDirForHookInstall          = os.UserHomeDir
	executablePathForHookInstall       = os.Executable
	stopHookWaitDurationHook           = func(waitSeconds int) time.Duration {
		return time.Duration(waitSeconds) * time.Second
	}
	stopHookWaitTimerHook = func(waitDur time.Duration) (<-chan time.Time, func()) {
		timer := time.NewTimer(waitDur)
		return timer.C, func() { timer.Stop() }
	}

	opportunityTokenRegexp = regexp.MustCompile(`(?:^|[^a-zA-Z0-9_-])(opp_[a-zA-Z0-9_-]+)`)
)

func resolveDefaultWorkspaceDir(explicit string, visited bool) (string, error) {
	if visited {
		trimmed := strings.TrimSpace(explicit)
		if trimmed == "" {
			return "", errors.New("--workspace must not be empty")
		}
		return trimmed, nil
	}
	cwd, err := os.Getwd()
	if err != nil || strings.TrimSpace(cwd) == "" {
		return ".", nil
	}
	cur := filepath.Clean(cwd)
	for {
		if _, statErr := os.Stat(filepath.Join(cur, ".git")); statErr == nil {
			return cur, nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(cwd), nil
		}
		cur = parent
	}
}

func resolveHookEventWorkspace(ev hook.LifecycleEvent) string {
	cwd := strings.TrimSpace(ev.CWD)
	var ws0 string
	for _, p := range ev.WorkspacePaths {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			ws0 = trimmed
			break
		}
	}
	if ws0 != "" {
		if cwd == "" {
			return ws0
		}
		// Prefer workspace root when cwd is inside the declared workspace root.
		normWS0, err0 := config.NormalizeWorkspacePath(ws0)
		normCWD, errC := config.NormalizeWorkspacePath(cwd)
		if err0 == nil && errC == nil {
			a, b := normWS0, normCWD
			if runtime.GOOS == "windows" {
				a, b = strings.ToLower(a), strings.ToLower(b)
			}
			if b == a || strings.HasPrefix(b, a+"/") {
				return ws0
			}
		}
		return cwd
	}
	if cwd != "" {
		return cwd
	}
	ws, err := resolveDefaultWorkspaceDir("", false)
	if err != nil {
		return "."
	}
	return ws
}

func writeLifecycleOutput(stdout io.Writer, format hook.PreToolFormat, eventType, advisoryText string, forceContinue bool) {
	if stdout == nil {
		return
	}
	safeText := ""
	if strings.TrimSpace(advisoryText) != "" {
		safeText = redactCLIString(advisoryText)
	}
	payload, err := hook.FormatLifecycleAdvisoryOutput(format, eventType, safeText, forceContinue)
	if err != nil {
		// Fail open with host-appropriate idle payload.
		payload, _ = hook.FormatLifecycleAdvisoryOutput(format, eventType, "", false)
	}
	if len(payload) > 0 {
		_, _ = stdout.Write(append(payload, '\n'))
	}
}

func isDeliverableAutoReviewReportStatus(status string) bool {
	switch strings.TrimSpace(status) {
	case "completed", "degraded", "static_only", "provider_unavailable", "budget_exhausted":
		return true
	default:
		return false
	}
}

func pollAndMarkUnreadAdvisory(autoStore *session.AutoReviewStore, wsHash string, now time.Time) string {
	if autoStore == nil || strings.TrimSpace(wsHash) == "" {
		return ""
	}
	state, err := autoStore.LoadStateArtifactFree(wsHash)
	if err != nil || state == nil || state.LatestReview == nil {
		return ""
	}
	rep := state.LatestReview
	if !rep.DigestVerified ||
		rep.DeliveredToHost ||
		strings.TrimSpace(rep.SnapshotID) == "" ||
		!isDeliverableAutoReviewReportStatus(rep.Status) ||
		session.HasDeliveredSnapshot(state, rep.SnapshotID) {
		return ""
	}
	text := orchestrator.FormatAutoReviewAdvisoryText(rep)
	if strings.TrimSpace(text) == "" {
		return ""
	}
	_ = autoStore.MarkAdvisoryDelivered(wsHash, rep.SnapshotID, now)
	return text
}

func summarizeObjectivePrompt(raw string, maxChars int) string {
	collapsed := strings.Join(strings.Fields(strings.TrimSpace(raw)), " ")
	if maxChars <= 0 || len(collapsed) <= maxChars {
		return collapsed
	}
	if maxChars <= 3 {
		return trimUTF8String(collapsed, maxChars)
	}
	return trimUTF8String(collapsed, maxChars-3) + "..."
}

func trimUTF8String(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	n := maxBytes
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

func extractOpportunityIDsFromPrompt(prompt string) []string {
	if strings.TrimSpace(prompt) == "" {
		return nil
	}
	matches := opportunityTokenRegexp.FindAllStringSubmatch(prompt, -1)
	if len(matches) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(matches))
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) < 2 {
			continue
		}
		tok := strings.TrimRight(strings.TrimSpace(m[1]), "-")
		if !strings.HasPrefix(tok, "opp_") || len(tok) <= len("opp_") {
			continue
		}
		if _, dup := seen[tok]; dup {
			continue
		}
		seen[tok] = struct{}{}
		out = append(out, tok)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func isValidSHA256HexString(raw string) bool {
	s := strings.TrimSpace(raw)
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}

func isHostTrustedForObjectiveGrant(opCfg *config.Config, format hook.PreToolFormat) bool {
	if opCfg == nil {
		return false
	}
	host := strings.ToLower(strings.TrimSpace(string(format)))
	switch host {
	case string(hook.PreToolFormatAntigravity), string(hook.PreToolFormatClaude), string(hook.PreToolFormatCodex):
	default:
		return false
	}
	for _, trusted := range opCfg.Autonomy.TrustedHookHosts {
		if strings.EqualFold(strings.TrimSpace(trusted), host) {
			return true
		}
	}
	return false
}

// verifyLauncherHookGrantAuth enforces all 4 honest launcher-only grant authentication conditions (F-002):
//  1. Resolved host format (antigravity|claude|codex) is explicitly listed in operator autonomy.trusted_hook_hosts;
//  2. Operator configured a valid non-empty 64-char hex autonomy.trusted_hook_auth_sha256;
//  3. CROSSVERIFY_IN_SUBPROCESS != "1", CROSSVERIFY_HOOK_AUTH_SECRET is non-empty, and constant-time SHA-256 hex match succeeds;
//  4. Event has non-empty UserPrompt and matches UserPromptSubmit or PreInvocation (invocationNum == 0).
func verifyLauncherHookGrantAuth(opCfg *config.Config, ev hook.LifecycleEvent) bool {
	if opCfg == nil {
		return false
	}
	// Condition 1: explicit trusted host format.
	if !isHostTrustedForObjectiveGrant(opCfg, ev.Format) {
		return false
	}
	// Condition 2: valid 64-hex operator trusted_hook_auth_sha256.
	expectedSHA := strings.ToLower(strings.TrimSpace(opCfg.Autonomy.TrustedHookAuthSHA256))
	if !isValidSHA256HexString(expectedSHA) {
		return false
	}
	// Condition 3: not inside CrossVerify subprocess + constant-time SHA-256 secret match.
	if strings.TrimSpace(os.Getenv("CROSSVERIFY_IN_SUBPROCESS")) == "1" {
		return false
	}
	secret := os.Getenv("CROSSVERIFY_HOOK_AUTH_SECRET")
	if strings.TrimSpace(secret) == "" {
		return false
	}
	actualSHA := types.SHA256Hex([]byte(secret))
	if subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return false
	}
	// Condition 4: non-empty prompt and valid prompt event cadence.
	if strings.TrimSpace(ev.UserPrompt) == "" {
		return false
	}
	switch ev.EventType {
	case hook.LifecycleEventUserPromptSubmit:
		return true
	case hook.LifecycleEventPreInvocation:
		return !ev.HasInvocationNum || ev.InvocationNum == 0
	default:
		return false
	}
}

func loadOperatorConfigForLifecycleHook() *config.Config {
	opPath, err := operatorConfigPathForLifecycleHook()
	if err != nil || strings.TrimSpace(opPath) == "" {
		return nil
	}
	cfg, _, err := config.LoadWithWarnings(opPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return config.DefaultConfig()
		}
		// Invalid operator config fails closed for grant authentication.
		return nil
	}
	return cfg
}

func runHookPromptLifecycle(
	ctx context.Context,
	cmdName string,
	expectedEvent string,
	args []string,
	stdin io.Reader,
	stdout, stderr io.Writer,
) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("hook "+cmdName, flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	formatFlag := fs.String("format", "", "Host lifecycle wire format (auto|antigravity|claude|codex)")
	_ = fs.String("config", "", "Optional config.yaml path (ignored for grant authentication, which strictly uses operator config)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")

	defaultIdleFmt := hook.PreToolFormatAuto
	if expectedEvent == hook.LifecycleEventPreInvocation {
		defaultIdleFmt = hook.PreToolFormatAntigravity
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRedactedf(stdout, "Usage: crossverify hook %s [--format auto|antigravity|claude|codex] [--config path] [--sessions-dir path]\n", cmdName)
			return 0
		}
		writeLifecycleOutput(stdout, defaultIdleFmt, expectedEvent, "", false)
		return 0
	}

	var sessionsDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "sessions-dir" {
			sessionsDirVisited = true
		}
	})

	fmtHint, err := hook.ParsePreToolFormat(*formatFlag)
	if err != nil {
		writeLifecycleOutput(stdout, defaultIdleFmt, expectedEvent, "", false)
		return 0
	}
	if fmtHint == hook.PreToolFormatAuto && expectedEvent == hook.LifecycleEventPreInvocation {
		fmtHint = hook.PreToolFormatAntigravity
	}

	ev, err := hook.DecodeLifecycleEvent(stdin, fmtHint, expectedEvent)
	if err != nil {
		writeLifecycleOutput(stdout, fmtHint, expectedEvent, "", false)
		return 0
	}

	wsRaw := resolveHookEventWorkspace(ev)
	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, sessDir); err != nil {
		writeLifecycleOutput(stdout, ev.Format, ev.EventType, "", false)
		return 0
	}
	canonWS, wsHash, err := config.WorkspaceIdentity(wsRaw)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, ev.EventType, "", false)
		return 0
	}

	now := time.Now().UTC()
	autoStore := session.NewAutoReviewStore(sessDir)
	leaseStore := session.NewExecutionLeaseStore(sessDir)
	sessStore := session.NewStoreLazy(sessDir)

	var advisoryParts []string

	// F-018: Deliver any undelivered digest-verified local review advisory (critical for Antigravity
	// PreInvocation and Claude/Codex UserPromptSubmit deferred delivery).
	if unread := pollAndMarkUnreadAdvisory(autoStore, wsHash, now); unread != "" {
		advisoryParts = append(advisoryParts, unread)
	}

	// Antigravity cadence: only process user prompt capture on first invocation of a turn (invocationNum == 0 or omitted).
	processPrompt := true
	if expectedEvent == hook.LifecycleEventPreInvocation && ev.HasInvocationNum && ev.InvocationNum != 0 {
		processPrompt = false
	}

	promptText := strings.TrimSpace(ev.UserPrompt)
	if processPrompt && promptText != "" {
		summary := summarizeObjectivePrompt(promptText, maxObjectiveSummaryChars)
		// Strictly read operator policy from OperatorConfigPath() (F-002).
		opCfg := loadOperatorConfigForLifecycleHook()
		hostSessionID := strings.TrimSpace(ev.SessionID)
		if hostSessionID == "" {
			hostSessionID = strings.TrimSpace(os.Getenv("CROSSVERIFY_CALLER_SESSION_ID"))
		}
		if verifyLauncherHookGrantAuth(opCfg, ev) && hostSessionID != "" {
			selectedOpps := extractOpportunityIDsFromPrompt(promptText)
			ttlMins := opCfg.Autonomy.EffectiveObjectiveGrantTTLMinutes()
			savedGrant, gerr := leaseStore.SaveObjectiveGrant(&types.ObjectiveGrantRecord{
				SchemaVersion:          types.ObjectiveGrantSchemaVersion,
				HostSessionID:          hostSessionID,
				WorkspaceHash:          wsHash,
				WorkspacePath:          canonWS,
				ObjectiveSummary:       summary,
				PromptDigest:           types.SHA256Hex([]byte(promptText)),
				SelectedOpportunityIDs: selectedOpps,
				IssuedBy:               "host_authenticated_launcher",
				HostFormat:             string(ev.Format),
				IssuedAt:               now,
				ExpiresAt:              now.Add(time.Duration(ttlMins) * time.Minute),
			})
			if gerr == nil && savedGrant != nil {
				if berr := sessStore.BootstrapObjectiveAudit(savedGrant.DefaultAuditID, canonWS, savedGrant.ObjectiveSummary, now); berr == nil {
					msg := fmt.Sprintf("[CrossVerify Objective] objective_grant_id=%s task_audit_id=%s (expires %s)",
						savedGrant.GrantID, savedGrant.DefaultAuditID, savedGrant.ExpiresAt.Format(time.RFC3339))
					if len(savedGrant.SelectedOpportunityIDs) > 0 {
						msg += fmt.Sprintf(" selected_opportunities=%s", strings.Join(savedGrant.SelectedOpportunityIDs, ","))
					}
					advisoryParts = append(advisoryParts, msg)
				}
			}
		} else {
			// Strictly advisory fallback (F-002): mint ZERO ObjectiveGrantRecord, record non-authorizing hint only.
			_ = leaseStore.SaveAdvisoryObjectiveHint(session.AdvisoryObjectiveHint{
				WorkspaceHash: wsHash,
				WorkspacePath: canonWS,
				Summary:       summary,
				HostFormat:    string(ev.Format),
				HostSessionID: strings.TrimSpace(ev.SessionID),
				RecordedAt:    now,
			})
			// Emit concise one-line authorize hint ONLY if workspace has no active objective grant.
			activeGrants, aerr := leaseStore.FindActiveObjectiveGrantsArtifactFree(wsHash, now)
			if aerr == nil && len(activeGrants) == 0 && strings.TrimSpace(os.Getenv("CROSSVERIFY_IN_SUBPROCESS")) != "1" {
				advisoryParts = append(advisoryParts,
					"[CrossVerify] Objective recorded as advisory hint only (zero write authority). Run 'crossverify authorize' in your terminal for one-time scoped task authorization.")
			}
		}
	}

	writeLifecycleOutput(stdout, ev.Format, ev.EventType, strings.Join(advisoryParts, "\n"), false)
	return 0
}

func runHookUserPrompt(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runHookPromptLifecycle(ctx, "user-prompt", hook.LifecycleEventUserPromptSubmit, args, stdin, stdout, stderr)
}

func runHookPreInvocation(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return runHookPromptLifecycle(ctx, "pre-invocation", hook.LifecycleEventPreInvocation, args, stdin, stdout, stderr)
}

func loadLifecycleHookService(cfgFlag string, cfgVisited bool, sessDirFlag string, sessDirVisited bool) (*config.Config, *orchestrator.Service, string, string, error) {
	cfgPath := strings.TrimSpace(cfgFlag)
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, _, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !cfgVisited {
			cfg = config.DefaultConfig()
		} else {
			return nil, nil, "", "", err
		}
	}
	sessDir := resolveEffectiveSessionsDir(sessDirFlag, sessDirVisited)
	store := session.NewStoreLazy(sessDir)
	svc := buildServiceWithStore(cfg, store)
	effectiveCfgPath := ""
	if cfgVisited {
		effectiveCfgPath = cfgPath
	} else if _, statErr := os.Stat(cfgPath); statErr == nil {
		effectiveCfgPath = cfgPath
	}
	return cfg, svc, sessDir, effectiveCfgPath, nil
}

func runHookPostTool(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("hook post-tool", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	formatFlag := fs.String("format", "", "Host lifecycle wire format (auto|antigravity|claude|codex)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRedacted(stdout, "Usage: crossverify hook post-tool [--format auto|antigravity|claude|codex] [--config path] [--sessions-dir path]\n")
			return 0
		}
		writeLifecycleOutput(stdout, hook.PreToolFormatAuto, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	var cfgVisited, sessionsDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		}
	})

	fmtHint, err := hook.ParsePreToolFormat(*formatFlag)
	if err != nil {
		writeLifecycleOutput(stdout, hook.PreToolFormatAuto, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	ev, err := hook.DecodeLifecycleEvent(stdin, fmtHint, hook.LifecycleEventPostToolUse)
	if err != nil {
		writeLifecycleOutput(stdout, fmtHint, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	wsRaw := resolveHookEventWorkspace(ev)
	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, sessDir); err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}
	canonWS, wsHash, err := config.WorkspaceIdentity(wsRaw)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	now := time.Now().UTC()

	// Fast path for non-mutating tools: only poll undelivered completed advisory on hosts whose
	// PostToolUse supports context injection (Claude/Codex). Antigravity PostToolUse MUST always
	// output {} and leave DeliveredToHost=false so PreInvocation delivers it on the next turn (F-018).
	if !ev.IsFileMutationTool {
		if ev.Format != hook.PreToolFormatAntigravity {
			autoStore := session.NewAutoReviewStore(sessDir)
			if advText := pollAndMarkUnreadAdvisory(autoStore, wsHash, now); advText != "" {
				writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, advText, false)
				return 0
			}
		}
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	_, svc, effectiveSessDir, effectiveCfgPath, err := loadLifecycleHookService(*cfgPathFlag, cfgVisited, *sessionsDirFlag, sessionsDirVisited)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	hostClient, callerFamily := resolveHostProvenanceFromFormat(ev.Format)
	res, err := svc.RecordHookEditAndPollAdvisory(ctx, orchestrator.HookEditNotice{
		WorkspacePath:  canonWS,
		EditedPaths:    ev.EditedPaths,
		HostFormat:     string(ev.Format),
		HostClientName: hostClient,
		CallerFamily:   callerFamily,
		Now:            now,
	})
	if err != nil || res == nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, "", false)
		return 0
	}

	if res.ShouldTriggerWorker && strings.TrimSpace(os.Getenv("CROSSVERIFY_IN_SUBPROCESS")) != "1" {
		_ = spawnDetachedWorkerHook(canonWS, effectiveSessDir, effectiveCfgPath, "")
	}

	// Only deliver & mark DeliveredToHost on Claude/Codex where PostToolUse actually displays additionalContext.
	// On Antigravity, PostToolUse strictly outputs {} and leaves DeliveredToHost=false for PreInvocation (F-018).
	if res.UnreadAdvisory != nil && ev.Format != hook.PreToolFormatAntigravity {
		if advText := orchestrator.FormatAutoReviewAdvisoryText(res.UnreadAdvisory); strings.TrimSpace(advText) != "" {
			_ = svc.AutoReviewStore().MarkAdvisoryDelivered(res.WorkspaceHash, res.UnreadAdvisory.SnapshotID, now)
			writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, advText, false)
			return 0
		}
	}

	writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventPostToolUse, "", false)
	return 0
}

func runHookStop(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("hook stop", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	formatFlag := fs.String("format", "", "Host lifecycle wire format (auto|antigravity|claude|codex)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")
	waitSecondsFlag := fs.Int("wait-seconds", -1, "Override inline wait timeout in seconds before handing off to background worker")
	forceFlag := fs.Bool("force", false, "Run local review even when auto_review.enabled is false or snapshot was previously reviewed")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRedacted(stdout, "Usage: crossverify hook stop [--format auto|antigravity|claude|codex] [--config path] [--sessions-dir path] [--wait-seconds N] [--force]\n")
			return 0
		}
		writeLifecycleOutput(stdout, hook.PreToolFormatAuto, hook.LifecycleEventStop, "", false)
		return 0
	}

	var cfgVisited, sessionsDirVisited, waitVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "wait-seconds":
			waitVisited = true
		}
	})

	fmtHint, err := hook.ParsePreToolFormat(*formatFlag)
	if err != nil {
		writeLifecycleOutput(stdout, hook.PreToolFormatAuto, hook.LifecycleEventStop, "", false)
		return 0
	}

	ev, err := hook.DecodeLifecycleEvent(stdin, fmtHint, hook.LifecycleEventStop)
	if err != nil {
		writeLifecycleOutput(stdout, fmtHint, hook.LifecycleEventStop, "", false)
		return 0
	}

	// Prevent continuation loops on Antigravity when continuationActive is already true (F-018).
	if ev.Format == hook.PreToolFormatAntigravity && ev.ContinuationActive {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	cfg, svc, effectiveSessDir, effectiveCfgPath, err := loadLifecycleHookService(*cfgPathFlag, cfgVisited, *sessionsDirFlag, sessionsDirVisited)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	autoCfg := cfg.AutoReview.ResolveAutoReviewConfig()
	if !autoCfg.EffectiveAutoReviewEnabled() && !*forceFlag {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	wsRaw := resolveHookEventWorkspace(ev)
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, effectiveSessDir); err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}
	pol, err := config.ResolveWorkspacePolicyStrict(cfg, wsRaw)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}
	sb, err := sandbox.New(filepath.FromSlash(pol.CanonicalWorkspace), nil, pol.DenyGlobs)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	snap, err := orchestrator.CollectLocalReviewSnapshot(ctx, sb, autoCfg.ExcludeGlobs, autoCfg.MaxDiffBytes)
	if err != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}
	if snap.Clean {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	now := time.Now().UTC()
	autoStore := svc.AutoReviewStore()
	prevState, _ := autoStore.LoadStateArtifactFree(pol.WorkspaceHash)
	hostClient, callerFamily := resolveHostProvenanceFromFormat(ev.Format)

	deliverReport := func(rep *types.AutoReviewReport, cacheHit bool) int {
		if rep == nil || !isDeliverableAutoReviewReportStatus(rep.Status) {
			writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
			return 0
		}
		advText := orchestrator.FormatAutoReviewAdvisoryTextWithCache(rep, cacheHit)
		if strings.TrimSpace(advText) == "" {
			writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
			return 0
		}
		if strings.TrimSpace(rep.SnapshotID) != "" {
			_ = autoStore.MarkAdvisoryDelivered(pol.WorkspaceHash, rep.SnapshotID, time.Now().UTC())
		}
		forceContinue := len(rep.ConfirmedIssues) > 0 && !ev.ContinuationActive
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, advText, forceContinue)
		return 0
	}

	// If current canonical snapshot already has a verified review (and not forced), either deliver it
	// once if unread or stay silent if already delivered (F-018 dedupe).
	if !*forceFlag && prevState != nil && prevState.LatestReview != nil &&
		prevState.LatestReview.DigestVerified &&
		prevState.LatestReview.SnapshotID == snap.CanonicalSnapshotID &&
		prevState.LatestReview.Status == "completed" {
		if !prevState.LatestReview.DeliveredToHost && !session.HasDeliveredSnapshot(prevState, prevState.LatestReview.SnapshotID) {
			return deliverReport(prevState.LatestReview, true)
		}
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	if !*forceFlag && snap.ChangedLines < autoCfg.MinChangedLines {
		// No meaningful threshold-crossing changes; still surface any unread advisory from an earlier review.
		if prevState != nil && prevState.LatestReview != nil &&
			prevState.LatestReview.DigestVerified &&
			!prevState.LatestReview.DeliveredToHost &&
			isDeliverableAutoReviewReportStatus(prevState.LatestReview.Status) &&
			!session.HasDeliveredSnapshot(prevState, prevState.LatestReview.SnapshotID) {
			return deliverReport(prevState.LatestReview, false)
		}
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	waitSeconds := autoCfg.EffectiveHookWaitSeconds()
	if waitVisited {
		waitSeconds = *waitSecondsFlag
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}
	waitDur := stopHookWaitDurationHook(waitSeconds)

	// Record local change generation with host provenance so worker handoff sees pending work
	// and preserves native-host family exclusion even if inline call times out (F-006).
	_, _ = autoStore.RecordLocalChangeWithHost(
		pol.WorkspaceHash,
		pol.CanonicalWorkspace,
		snap.CanonicalSnapshotID,
		snap.ChangedFiles,
		snap.ChangedLines,
		hostClient,
		callerFamily,
		now,
	)

	allowStopWake := strings.TrimSpace(os.Getenv("CROSSVERIFY_IN_SUBPROCESS")) != "1"

	// Zero wait budget: immediately hand off to detached worker for asynchronous completion + deferred delivery.
	if waitDur <= 0 {
		if allowStopWake {
			_ = spawnDetachedWorkerHook(pol.CanonicalWorkspace, effectiveSessDir, effectiveCfgPath, "")
		}
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	runCtx, cancel := context.WithTimeout(ctx, waitDur)
	defer cancel()

	claimTTL := waitDur + 30*time.Second
	if claimTTL < session.DefaultAutoReviewClaimTTL {
		claimTTL = session.DefaultAutoReviewClaimTTL
	}
	tok, claimedGen, claimed, _, claimErr := autoStore.ClaimPendingReview(
		pol.WorkspaceHash,
		pol.CanonicalWorkspace,
		snap.CanonicalSnapshotID,
		os.Getpid(),
		claimTTL,
		time.Time{},
	)
	if claimErr != nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	if !claimed {
		// Another live worker already owns this workspace; poll briefly up to waitDur for its result.
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-runCtx.Done():
				writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
				return 0
			case <-ticker.C:
				st, lerr := autoStore.LoadStateArtifactFree(pol.WorkspaceHash)
				if lerr != nil || st == nil {
					continue
				}
				if st.LatestReview != nil &&
					st.LatestReview.DigestVerified &&
					st.LatestReview.SnapshotID == snap.CanonicalSnapshotID &&
					isDeliverableAutoReviewReportStatus(st.LatestReview.Status) {
					if !st.LatestReview.DeliveredToHost && !session.HasDeliveredSnapshot(st, st.LatestReview.SnapshotID) {
						return deliverReport(st.LatestReview, false)
					}
					writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
					return 0
				}
			}
		}
	}

	// Release claim BEFORE cancelling the in-flight review context on deadline expiry so
	// BeforeSend/CompleteClaim observe ErrAutoReviewOwnershipLost deterministically and never
	// overwrite LatestReview with a timeout-induced provider_unavailable report.
	httpCtx, httpCancel := context.WithCancel(ctx)
	defer httpCancel()
	doneCh := make(chan struct{})
	var timedOutFlag atomic.Bool
	var watcherWG sync.WaitGroup
	watcherWG.Add(1)
	go func() {
		defer watcherWG.Done()
		timeoutCh, stopTimer := stopHookWaitTimerHook(waitDur)
		defer stopTimer()
		select {
		case <-doneCh:
			return
		case <-ctx.Done():
			httpCancel()
			return
		case <-timeoutCh:
			timedOutFlag.Store(true)
			_ = autoStore.ReleaseClaim(pol.WorkspaceHash, tok, true, time.Time{})
			httpCancel()
		}
	}()

	res, runErr := svc.RunLocalAutoReviewDetailed(httpCtx, orchestrator.LocalAutoReviewRequest{
		WorkspacePath:  pol.CanonicalWorkspace,
		Force:          *forceFlag,
		Trigger:        "stop",
		OwnerToken:     tok,
		Generation:     claimedGen,
		HostClientName: hostClient,
		CallerFamily:   callerFamily,
	})
	close(doneCh)
	watcherWG.Wait()

	timedOut := timedOutFlag.Load() || errors.Is(runErr, context.DeadlineExceeded)
	if timedOut && (runErr != nil || res == nil || res.Report == nil || res.Report.Status != "completed") {
		// Ensure pending generation stays ahead of completed generation with host provenance,
		// release claim as queued_busy, and wake detached successor worker via shared helper (F-004).
		_, _ = autoStore.RecordLocalChangeWithHost(
			pol.WorkspaceHash,
			pol.CanonicalWorkspace,
			snap.CanonicalSnapshotID,
			snap.ChangedFiles,
			snap.ChangedLines,
			hostClient,
			callerFamily,
			time.Now().UTC(),
		)
		_ = releaseAndWakePendingAutoReview(
			autoStore,
			pol.WorkspaceHash,
			tok,
			true,
			false,
			allowStopWake,
			pol.CanonicalWorkspace,
			effectiveSessDir,
			effectiveCfgPath,
		)
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}

	// Always release claim and scan FindNextPendingWorkspace AFTER release so edits arriving
	// during or right after inline completion wake a successor worker automatically (F-004).
	_ = releaseAndWakePendingAutoReview(
		autoStore,
		pol.WorkspaceHash,
		tok,
		false,
		false,
		allowStopWake,
		pol.CanonicalWorkspace,
		effectiveSessDir,
		effectiveCfgPath,
	)
	if runErr != nil || res == nil || res.Report == nil {
		writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
		return 0
	}
	if !*forceFlag && res.CacheHit && strings.TrimSpace(res.Report.SnapshotID) != "" {
		if latestState, lerr := autoStore.LoadStateArtifactFree(pol.WorkspaceHash); lerr == nil && session.HasDeliveredSnapshot(latestState, res.Report.SnapshotID) {
			writeLifecycleOutput(stdout, ev.Format, hook.LifecycleEventStop, "", false)
			return 0
		}
	}
	return deliverReport(res.Report, res.CacheHit)
}

func runHookAutoReviewWorker(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("hook auto-review-worker", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	workspaceFlag := fs.String("workspace", "", "Target workspace path")
	tokenFlag := fs.String("token", "", "Optional pre-acquired auto-review owner token")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")
	handoffDepthFlag := fs.Int("handoff-depth", -1, "Internal bounded successor handoff depth")
	hostClientFlag := fs.String("host-client", "", "Optional fallback originating host client name")
	callerFamilyFlag := fs.String("caller-family", "", "Optional fallback originating caller family")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			writeRedacted(stdout, "Usage: crossverify hook auto-review-worker --workspace <dir> [--token <ownerToken>] [--config <path>] [--sessions-dir <path>] [--host-client <name>] [--caller-family <family>]\n")
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "hook auto-review-worker error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "hook auto-review-worker error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var workspaceVisited, cfgVisited, sessionsDirVisited, depthVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace":
			workspaceVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "handoff-depth":
			depthVisited = true
		}
	})

	wsRaw, err := resolveDefaultWorkspaceDir(*workspaceFlag, workspaceVisited)
	if err != nil {
		writeRedactedErrf(stderr, "hook auto-review-worker error: %v\n", err)
		return 2
	}
	canonWS, wsHash, err := config.WorkspaceIdentity(wsRaw)
	if err != nil {
		writeRedactedErrf(stderr, "hook auto-review-worker error: resolve workspace %q: %v\n", wsRaw, err)
		return 1
	}

	_, svc, effectiveSessDir, effectiveCfgPath, err := loadLifecycleHookService(*cfgPathFlag, cfgVisited, *sessionsDirFlag, sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "hook auto-review-worker init error: %v\n", err)
		return 1
	}

	depth := 0
	if depthVisited {
		depth = *handoffDepthFlag
	} else if rawDepth := strings.TrimSpace(os.Getenv(workerHandoffDepthEnv)); rawDepth != "" {
		if parsed, perr := strconv.Atoi(rawDepth); perr == nil && parsed > 0 {
			depth = parsed
		}
	}

	tok := strings.TrimSpace(*tokenFlag)
	rep, err := svc.RunAutoReviewWorkerPassWithHost(
		ctx,
		canonWS,
		tok,
		strings.TrimSpace(*hostClientFlag),
		strings.TrimSpace(*callerFamilyFlag),
		nil,
	)
	skipWake := rep != nil && (rep.Status == "queued_busy" || rep.Status == "running")
	_ = releaseAndWakePendingAutoReview(
		svc.AutoReviewStore(),
		wsHash,
		tok,
		false,
		true,
		!skipWake && depth < maxWorkerHandoffDepth,
		"",
		effectiveSessDir,
		effectiveCfgPath,
	)
	if err != nil {
		writeRedactedErrf(stderr, "hook auto-review-worker error: %v\n", err)
		return 1
	}
	return 0
}

func resolveHostProvenanceFromFormat(format hook.PreToolFormat) (hostClientName, callerFamily string) {
	switch format {
	case hook.PreToolFormatAntigravity:
		hostClientName = "antigravity"
		callerFamily = "google"
	case hook.PreToolFormatClaude:
		hostClientName = "claude-code"
		callerFamily = "anthropic"
	case hook.PreToolFormatCodex:
		hostClientName = "codex"
		callerFamily = "openai"
	}
	if envFam := config.DetectHostFamily("", os.Getenv("CROSSVERIFY_HOST_FAMILY"), ""); envFam != "" {
		callerFamily = envFam
	}
	return hostClientName, callerFamily
}

// releaseAndWakePendingAutoReview ensures claim/slot release and scans FindNextPendingWorkspace
// strictly AFTER release so inline Stop and detached workers share one wakeup path (F-004).
func releaseAndWakePendingAutoReview(
	autoStore *session.AutoReviewStore,
	wsHash, ownerToken string,
	markQueuedBusy bool,
	releaseSlot bool,
	allowWake bool,
	fallbackWSPath string,
	sessionsDir, cfgPath string,
) error {
	if autoStore == nil {
		return nil
	}
	wsHash = strings.TrimSpace(wsHash)
	ownerToken = strings.TrimSpace(ownerToken)
	if wsHash != "" && ownerToken != "" {
		_ = autoStore.ReleaseClaim(wsHash, ownerToken, markQueuedBusy, time.Time{})
		if releaseSlot {
			_ = autoStore.ReleaseGlobalSlot(wsHash, ownerToken)
		}
	}
	if !allowWake {
		return nil
	}
	nextWork, ferr := autoStore.FindNextPendingWorkspace(time.Time{})
	if ferr == nil && nextWork != nil && strings.TrimSpace(nextWork.WorkspacePath) != "" {
		return spawnDetachedWorkerHook(nextWork.WorkspacePath, sessionsDir, cfgPath, "")
	}
	if markQueuedBusy && strings.TrimSpace(fallbackWSPath) != "" {
		return spawnDetachedWorkerHook(fallbackWSPath, sessionsDir, cfgPath, "")
	}
	return nil
}

func buildDetachedAutoReviewWorkerArgs(
	workspacePath, sessionsDir, cfgPath, ownerToken, hostClient, callerFamily string,
	nextDepth int,
) []string {
	args := []string{"hook", "auto-review-worker", "--workspace", workspacePath}
	if trimmed := strings.TrimSpace(sessionsDir); trimmed != "" {
		args = append(args, "--sessions-dir", trimmed)
	}
	if trimmed := strings.TrimSpace(cfgPath); trimmed != "" {
		args = append(args, "--config", trimmed)
	}
	if trimmed := strings.TrimSpace(ownerToken); trimmed != "" {
		args = append(args, "--token", trimmed)
	}
	if trimmed := strings.TrimSpace(hostClient); trimmed != "" {
		args = append(args, "--host-client", trimmed)
	}
	if trimmed := strings.TrimSpace(callerFamily); trimmed != "" {
		args = append(args, "--caller-family", trimmed)
	}
	args = append(args, "--handoff-depth", strconv.Itoa(nextDepth))
	return args
}

func spawnDetachedAutoReviewWorker(workspacePath, sessionsDir, cfgPath, ownerToken string) error {
	exe, err := executablePathForHookInstall()
	if err != nil || strings.TrimSpace(exe) == "" {
		return fmt.Errorf("resolve crossverify executable: %w", err)
	}

	nextDepth := 1
	if rawDepth := strings.TrimSpace(os.Getenv(workerHandoffDepthEnv)); rawDepth != "" {
		if parsed, perr := strconv.Atoi(rawDepth); perr == nil && parsed >= 0 {
			nextDepth = parsed + 1
		}
	}
	if nextDepth > maxWorkerHandoffDepth {
		return nil
	}

	var hostClient, callerFamily string
	effectiveSess := resolveEffectiveSessionsDir(sessionsDir, strings.TrimSpace(sessionsDir) != "")
	if _, wsHash, idErr := config.WorkspaceIdentity(workspacePath); idErr == nil && strings.TrimSpace(effectiveSess) != "" {
		if st, serr := session.NewAutoReviewStore(effectiveSess).LoadStateArtifactFree(wsHash); serr == nil && st != nil {
			hostClient = strings.TrimSpace(st.PendingHostClientName)
			callerFamily = strings.TrimSpace(st.PendingCallerFamily)
			if hostClient == "" && callerFamily == "" && st.ActiveClaim != nil {
				hostClient = strings.TrimSpace(st.ActiveClaim.HostClientName)
				callerFamily = strings.TrimSpace(st.ActiveClaim.CallerFamily)
			}
		}
	}

	args := buildDetachedAutoReviewWorkerArgs(workspacePath, sessionsDir, cfgPath, ownerToken, hostClient, callerFamily, nextDepth)

	cmd := exec.Command(exe, args...)
	// Keep detached worker disconnected from parent stdio pipes so host hooks exit immediately.
	cmd.Stdin = nil
	cmd.Stdout = nil
	cmd.Stderr = nil

	// Set CROSSVERIFY_IN_SUBPROCESS=1 and strip CROSSVERIFY_HOOK_AUTH_SECRET (F-002 defense-in-depth).
	env := make([]string, 0, len(os.Environ())+2)
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToUpper(kv[:eq])
		if k == "CROSSVERIFY_HOOK_AUTH_SECRET" || k == "CROSSVERIFY_IN_SUBPROCESS" || k == workerHandoffDepthEnv {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"CROSSVERIFY_IN_SUBPROCESS=1",
		fmt.Sprintf("%s=%d", workerHandoffDepthEnv, nextDepth),
	)
	cmd.Env = env

	if err := cmd.Start(); err != nil {
		return err
	}
	if cmd.Process != nil {
		_ = cmd.Process.Release()
	}
	return nil
}

// ============================================================================
// Host Lifecycle Hook Installer (`crossverify hook install`) — F-004
// ============================================================================

type hookInstallOutput struct {
	Host                string                  `json:"host"`
	DisplayName         string                  `json:"display_name"`
	TargetPath          string                  `json:"target_path"`
	BinaryPath          string                  `json:"binary_path"`
	DryRun              bool                    `json:"dry_run"`
	Written             bool                    `json:"written"`
	IncludeExperimental bool                    `json:"include_experimental"`
	InstalledEvents     []string                `json:"installed_events"`
	SkippedExperimental []string                `json:"skipped_experimental,omitempty"`
	FallbackCommands    []string                `json:"fallback_commands"`
	Capability          hook.HostCapabilitySpec `json:"capability"`
	MergedConfig        map[string]any          `json:"merged_config"`
}

func printHookInstallUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify hook install --host <antigravity|claude|codex> [flags]

Non-destructively merge CrossVerify lifecycle hooks into the target host configuration while
preserving existing user hooks and existing PreToolUse entries. Defaults to safe dry-run preview
unless --write is explicitly passed.

Flags:
      --host <antigravity|claude|codex>  Target coding host (required)
      --binary <path>                    Path to crossverify binary (defaults to current executable)
      --out <path>                       Target host config file path (defaults to canonical host config path)
      --dry-run                          Preview merged JSON without writing to disk (default when --write is omitted)
      --write                            Atomically write merged JSON to target path (0600)
      --include-experimental             Include experimental lifecycle hooks (Codex UserPromptSubmit/PostToolUse/Stop)
      --json                             Output structured JSON result
  -h, --help                             Show this help message
`)
}

func defaultHostHookConfigPath(host hook.PreToolFormat) (string, error) {
	home, err := userHomeDirForHookInstall()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("resolve user home directory: %w", err)
	}
	switch host {
	case hook.PreToolFormatAntigravity:
		return filepath.Join(home, ".gemini", "config", "plugins", "crossverify", "hooks.json"), nil
	case hook.PreToolFormatClaude:
		return filepath.Join(home, ".claude", "settings.json"), nil
	case hook.PreToolFormatCodex:
		return filepath.Join(home, ".codex", "hooks.json"), nil
	default:
		return "", fmt.Errorf("unsupported host %q", host)
	}
}

func formatHookBinaryCommand(binaryPath, hookArgs string) string {
	bin := strings.TrimSpace(binaryPath)
	if strings.ContainsAny(bin, " \t") && !(strings.HasPrefix(bin, `"`) && strings.HasSuffix(bin, `"`)) {
		bin = `"` + bin + `"`
	}
	return bin + " " + strings.TrimSpace(hookArgs)
}

func readExistingJSONObject(path string) (map[string]any, error) {
	info, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return map[string]any{}, nil
		}
		return nil, fmt.Errorf("inspect existing config %s: %w", path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("refusing to read/write symlinked hook config %s", path)
	}
	if info.IsDir() {
		return nil, fmt.Errorf("target hook config path %s is a directory", path)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read existing config %s: %w", path, err)
	}
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return map[string]any{}, nil
	}
	var root map[string]any
	if err := json.Unmarshal(trimmed, &root); err != nil {
		return nil, fmt.Errorf("parse existing JSON object in %s: %w", path, err)
	}
	if root == nil {
		return map[string]any{}, nil
	}
	return root, nil
}

func writeJSONFileAtomic0600(targetPath string, data []byte) error {
	if info, err := os.Lstat(targetPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to overwrite symlink %s", targetPath)
		}
		if info.IsDir() {
			return fmt.Errorf("target path %s is a directory", targetPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create parent directory %s: %w", dir, err)
	}
	tmp, err := os.CreateTemp(dir, ".crossverify-hook-install-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, targetPath); err != nil {
		// Windows os.Rename fails if target exists; remove then retry.
		if runtime.GOOS == "windows" {
			_ = os.Remove(targetPath)
			if err2 := os.Rename(tmpName, targetPath); err2 != nil {
				return fmt.Errorf("rename %s -> %s: %w", tmpName, targetPath, err2)
			}
		} else {
			return fmt.Errorf("rename %s -> %s: %w", tmpName, targetPath, err)
		}
	}
	cleanup = false
	return nil
}

func hookEventArrayContainsCommand(arr []any, targetCmd string) bool {
	for _, entry := range arr {
		m, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if cmdStr, okStr := m["command"].(string); okStr && strings.TrimSpace(cmdStr) == targetCmd {
			return true
		}
		if nested, okArr := m["hooks"].([]any); okArr {
			for _, sub := range nested {
				sm, okSub := sub.(map[string]any)
				if !okSub {
					continue
				}
				if cmdStr, okStr := sm["command"].(string); okStr && strings.TrimSpace(cmdStr) == targetCmd {
					return true
				}
			}
		}
	}
	return false
}

func ensureFlatHookEvent(container map[string]any, eventName, command string, timeout int) error {
	var list []any
	if existing, ok := container[eventName]; ok && existing != nil {
		arr, okArr := existing.([]any)
		if !okArr {
			return fmt.Errorf("existing %q entry is not a JSON array", eventName)
		}
		list = arr
	}
	if hookEventArrayContainsCommand(list, command) {
		container[eventName] = list
		return nil
	}
	list = append(list, map[string]any{
		"type":    "command",
		"command": command,
		"timeout": timeout,
	})
	container[eventName] = list
	return nil
}

func ensureGroupedHookEvent(container map[string]any, eventName, matcher, command string, timeout int) error {
	var list []any
	if existing, ok := container[eventName]; ok && existing != nil {
		arr, okArr := existing.([]any)
		if !okArr {
			return fmt.Errorf("existing %q entry is not a JSON array", eventName)
		}
		list = arr
	}
	if hookEventArrayContainsCommand(list, command) {
		container[eventName] = list
		return nil
	}
	group := map[string]any{
		"hooks": []any{
			map[string]any{
				"type":    "command",
				"command": command,
				"timeout": timeout,
			},
		},
	}
	if strings.TrimSpace(matcher) != "" {
		group["matcher"] = matcher
	}
	list = append(list, group)
	container[eventName] = list
	return nil
}

func mergeHostHookConfig(
	host hook.PreToolFormat,
	existing map[string]any,
	binaryPath string,
	includeExperimental bool,
) (merged map[string]any, installedEvents []string, skippedExperimental []string, err error) {
	if existing == nil {
		existing = map[string]any{}
	}

	switch host {
	case hook.PreToolFormatAntigravity:
		// Preserve "crossverify-commit-gate" untouched when present; add it ONLY if absent.
		if existing["crossverify-commit-gate"] == nil {
			existing["crossverify-commit-gate"] = map[string]any{
				"PreToolUse": []any{
					map[string]any{
						"matcher": "run_command",
						"hooks": []any{
							map[string]any{
								"type":    "command",
								"command": formatHookBinaryCommand(binaryPath, "hook pre-tool --format antigravity"),
								"timeout": 10,
							},
						},
					},
				},
			}
		}

		// Merge "crossverify-workflow" group with exact Antigravity hooks.md layouts:
		// flat PreInvocation, grouped PostToolUse, flat Stop.
		var wfGroup map[string]any
		if rawWF, ok := existing["crossverify-workflow"]; ok && rawWF != nil {
			m, okMap := rawWF.(map[string]any)
			if !okMap {
				return nil, nil, nil, errors.New(`existing "crossverify-workflow" entry is not a JSON object`)
			}
			wfGroup = m
		} else {
			wfGroup = map[string]any{}
		}

		if err := ensureFlatHookEvent(
			wfGroup,
			hook.LifecycleEventPreInvocation,
			formatHookBinaryCommand(binaryPath, "hook pre-invocation --format antigravity"),
			10,
		); err != nil {
			return nil, nil, nil, err
		}
		if err := ensureGroupedHookEvent(
			wfGroup,
			hook.LifecycleEventPostToolUse,
			"edit_file|write_file|run_command",
			formatHookBinaryCommand(binaryPath, "hook post-tool --format antigravity"),
			10,
		); err != nil {
			return nil, nil, nil, err
		}
		if err := ensureFlatHookEvent(
			wfGroup,
			hook.LifecycleEventStop,
			formatHookBinaryCommand(binaryPath, "hook stop --format antigravity"),
			15,
		); err != nil {
			return nil, nil, nil, err
		}
		existing["crossverify-workflow"] = wfGroup

		installedEvents = []string{
			"PreToolUse",
			hook.LifecycleEventPreInvocation,
			hook.LifecycleEventPostToolUse,
			hook.LifecycleEventStop,
		}
		return existing, installedEvents, nil, nil

	case hook.PreToolFormatClaude:
		var hooksMap map[string]any
		if rawHooks, ok := existing["hooks"]; ok && rawHooks != nil {
			m, okMap := rawHooks.(map[string]any)
			if !okMap {
				return nil, nil, nil, errors.New(`existing "hooks" entry is not a JSON object`)
			}
			hooksMap = m
		} else {
			hooksMap = map[string]any{}
		}

		if err := ensureGroupedHookEvent(
			hooksMap,
			"PreToolUse",
			"Bash",
			formatHookBinaryCommand(binaryPath, "hook pre-tool --format claude"),
			10,
		); err != nil {
			return nil, nil, nil, err
		}
		if err := ensureGroupedHookEvent(
			hooksMap,
			hook.LifecycleEventUserPromptSubmit,
			"",
			formatHookBinaryCommand(binaryPath, "hook user-prompt --format claude"),
			10,
		); err != nil {
			return nil, nil, nil, err
		}
		if err := ensureGroupedHookEvent(
			hooksMap,
			hook.LifecycleEventPostToolUse,
			"Edit|Write|MultiEdit|NotebookEdit|Bash",
			formatHookBinaryCommand(binaryPath, "hook post-tool --format claude"),
			10,
		); err != nil {
			return nil, nil, nil, err
		}
		if err := ensureGroupedHookEvent(
			hooksMap,
			hook.LifecycleEventStop,
			"",
			formatHookBinaryCommand(binaryPath, "hook stop --format claude"),
			15,
		); err != nil {
			return nil, nil, nil, err
		}
		existing["hooks"] = hooksMap

		installedEvents = []string{
			"PreToolUse",
			hook.LifecycleEventUserPromptSubmit,
			hook.LifecycleEventPostToolUse,
			hook.LifecycleEventStop,
		}
		return existing, installedEvents, nil, nil

	case hook.PreToolFormatCodex:
		var hooksMap map[string]any
		if rawHooks, ok := existing["hooks"]; ok && rawHooks != nil {
			m, okMap := rawHooks.(map[string]any)
			if !okMap {
				return nil, nil, nil, errors.New(`existing "hooks" entry is not a JSON object`)
			}
			hooksMap = m
		} else {
			hooksMap = map[string]any{}
		}

		if err := ensureGroupedHookEvent(
			hooksMap,
			"PreToolUse",
			"shell|exec_command",
			formatHookBinaryCommand(binaryPath, "hook pre-tool --format codex"),
			10,
		); err != nil {
			return nil, nil, nil, err
		}
		installedEvents = []string{"PreToolUse"}

		if includeExperimental {
			if err := ensureGroupedHookEvent(
				hooksMap,
				hook.LifecycleEventUserPromptSubmit,
				"",
				formatHookBinaryCommand(binaryPath, "hook user-prompt --format codex"),
				10,
			); err != nil {
				return nil, nil, nil, err
			}
			if err := ensureGroupedHookEvent(
				hooksMap,
				hook.LifecycleEventPostToolUse,
				"apply_patch|shell|exec_command",
				formatHookBinaryCommand(binaryPath, "hook post-tool --format codex"),
				10,
			); err != nil {
				return nil, nil, nil, err
			}
			if err := ensureGroupedHookEvent(
				hooksMap,
				hook.LifecycleEventStop,
				"",
				formatHookBinaryCommand(binaryPath, "hook stop --format codex"),
				15,
			); err != nil {
				return nil, nil, nil, err
			}
			installedEvents = append(installedEvents,
				hook.LifecycleEventUserPromptSubmit,
				hook.LifecycleEventPostToolUse,
				hook.LifecycleEventStop,
			)
		} else {
			skippedExperimental = []string{
				hook.LifecycleEventUserPromptSubmit,
				hook.LifecycleEventPostToolUse,
				hook.LifecycleEventStop,
			}
		}

		existing["hooks"] = hooksMap
		return existing, installedEvents, skippedExperimental, nil

	default:
		return nil, nil, nil, fmt.Errorf("unsupported host %q (expected antigravity, claude, or codex)", host)
	}
}

func runHookInstall(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	_ = ctx
	fs := flag.NewFlagSet("hook install", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	hostFlag := fs.String("host", "", "Target coding host: antigravity, claude, or codex (required)")
	binaryFlag := fs.String("binary", "", "Path to crossverify binary (defaults to current executable)")
	outFlag := fs.String("out", "", "Target host config path (defaults to canonical host config path)")
	dryRunFlag := fs.Bool("dry-run", false, "Preview merged JSON without writing to disk")
	writeFlag := fs.Bool("write", false, "Write merged JSON atomically to target path")
	includeExperimentalFlag := fs.Bool("include-experimental", false, "Include experimental lifecycle hooks (Codex)")
	asJSON := fs.Bool("json", false, "Output structured JSON result")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printHookInstallUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "hook install error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "hook install error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	if *dryRunFlag && *writeFlag {
		writeRedactedErr(stderr, "hook install error: --dry-run and --write cannot both be set\n")
		return 2
	}

	rawHost := strings.TrimSpace(*hostFlag)
	if rawHost == "" {
		writeRedactedErr(stderr, "hook install error: --host is required (allowed: antigravity, claude, codex)\n")
		return 2
	}
	hostFmt, err := hook.ParsePreToolFormat(rawHost)
	if err != nil || hostFmt == hook.PreToolFormatAuto {
		writeRedactedErrf(stderr, "hook install error: invalid --host %q (allowed: antigravity, claude, codex)\n", rawHost)
		return 2
	}
	capSpec, ok := hook.LookupHostCapability(hostFmt)
	if !ok {
		writeRedactedErrf(stderr, "hook install error: unsupported host %q\n", rawHost)
		return 2
	}

	binPath := strings.TrimSpace(*binaryFlag)
	if binPath == "" {
		exe, exeErr := executablePathForHookInstall()
		if exeErr != nil || strings.TrimSpace(exe) == "" {
			writeRedactedErrf(stderr, "hook install error: resolve current executable path: %v\n", exeErr)
			return 1
		}
		binPath = exe
	}
	if strings.ContainsAny(binPath, "\r\n\x00") {
		writeRedactedErr(stderr, "hook install error: --binary contains invalid control characters\n")
		return 2
	}

	outPath := strings.TrimSpace(*outFlag)
	if outPath == "" {
		defPath, derr := defaultHostHookConfigPath(hostFmt)
		if derr != nil {
			writeRedactedErrf(stderr, "hook install error: %v\n", derr)
			return 1
		}
		outPath = defPath
	}

	existing, err := readExistingJSONObject(outPath)
	if err != nil {
		writeRedactedErrf(stderr, "hook install error: %v\n", err)
		return 1
	}

	merged, installedEvents, skippedExperimental, err := mergeHostHookConfig(hostFmt, existing, binPath, *includeExperimentalFlag)
	if err != nil {
		writeRedactedErrf(stderr, "hook install error: %v\n", err)
		return 1
	}

	mergedBytes, err := json.MarshalIndent(merged, "", "  ")
	if err != nil {
		writeRedactedErrf(stderr, "hook install error: marshal merged config: %v\n", err)
		return 1
	}
	mergedBytes = append(mergedBytes, '\n')

	dryRun := !*writeFlag
	written := false
	if *writeFlag {
		if err := writeJSONFileAtomic0600(outPath, mergedBytes); err != nil {
			writeRedactedErrf(stderr, "hook install error: write %s: %v\n", outPath, err)
			return 1
		}
		written = true
	}

	out := hookInstallOutput{
		Host:                string(hostFmt),
		DisplayName:         capSpec.DisplayName,
		TargetPath:          outPath,
		BinaryPath:          binPath,
		DryRun:              dryRun,
		Written:             written,
		IncludeExperimental: *includeExperimentalFlag,
		InstalledEvents:     installedEvents,
		SkippedExperimental: skippedExperimental,
		FallbackCommands:    []string{"crossverify authorize", "crossverify review"},
		Capability:          capSpec,
		MergedConfig:        merged,
	}

	if *asJSON {
		b, merr := json.MarshalIndent(out, "", "  ")
		if merr != nil {
			writeRedactedErrf(stderr, "hook install error: encode JSON output: %v\n", merr)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}

	modeLabel := "DRY-RUN preview (pass --write to apply)"
	if written {
		modeLabel = "WRITTEN (0600 atomic)"
	}
	writeRedactedf(stdout, "CrossVerify Host Hook Installer (%s)\n", capSpec.DisplayName)
	writeRedactedf(stdout, "  Host:             %s\n", out.Host)
	writeRedactedf(stdout, "  Mode:             %s\n", modeLabel)
	writeRedactedf(stdout, "  Target Path:      %s\n", out.TargetPath)
	writeRedactedf(stdout, "  Binary Path:      %s\n", out.BinaryPath)
	writeRedactedf(stdout, "  Installed Events: %s\n", strings.Join(out.InstalledEvents, ", "))
	if len(out.SkippedExperimental) > 0 {
		writeRedactedf(stdout, "  Experimental (not installed by default): %s (pass --include-experimental to opt in)\n",
			strings.Join(out.SkippedExperimental, ", "))
	}
	writeRedactedf(stdout, "  Wire Contract:    %s\n", capSpec.WireOutputContract)
	writeRedactedf(stdout, "  CLI Fallback:     %s (use `crossverify authorize` for one-time scoped grants and `crossverify review` for explicit local reviews)\n",
		strings.Join(out.FallbackCommands, " + "))
	if strings.TrimSpace(capSpec.Notes) != "" {
		writeRedactedf(stdout, "  Note:             %s\n", capSpec.Notes)
	}
	writeRedactedf(stdout, "\nMerged JSON (%s):\n%s", out.TargetPath, string(mergedBytes))
	return 0
}

// ============================================================================
// Explicit Local Review CLI Fallback (`crossverify review`) — F-003
// ============================================================================

func printReviewUsage(w io.Writer) {
	writeRedacted(w, `Usage:
  crossverify review [flags]

Run an explicit strictly local, advisory multi-model code review over uncommitted workspace
changes (zero GitHub upload, zero PassBinding mutation). Serves as the universal CLI fallback
when native host lifecycle hooks are unavailable or disabled.

Flags:
  -w, --workspace <dir>       Target workspace directory (defaults to current Git root or working directory)
      --force                 Force re-review even if the current snapshot already has a cached review
      --static-only           Run deterministic $0 static-only local review without calling external models
      --config <path>         Path to operator config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)
      --sessions-dir <path>   Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)
      --json                  Output indented JSON of AutoReviewReport
  -h, --help                  Show this help message
`)
}

func runReview(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("review", flag.ContinueOnError)
	var flagBuf bytes.Buffer
	fs.SetOutput(&flagBuf)
	fs.Usage = func() {}

	var workspaceFlag string
	fs.StringVar(&workspaceFlag, "workspace", "", "Target workspace directory")
	fs.StringVar(&workspaceFlag, "w", "", "Target workspace directory (shorthand)")
	forceFlag := fs.Bool("force", false, "Force fresh review even if current snapshot is already reviewed")
	staticOnlyFlag := fs.Bool("static-only", false, "Run deterministic $0 static-only local review without model calls")
	cfgPathFlag := fs.String("config", "", "Path to operator config.yaml")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override")
	asJSON := fs.Bool("json", false, "Output indented JSON of AutoReviewReport")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printReviewUsage(stdout)
			return 0
		}
		if flagBuf.Len() > 0 {
			writeRedactedErr(stderr, flagBuf.String())
		} else {
			writeRedactedErrf(stderr, "review error: %v\n", err)
		}
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "review error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var workspaceVisited, cfgVisited, sessionsDirVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "workspace", "w":
			workspaceVisited = true
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "review error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "review error: --sessions-dir must not be empty\n")
		return 2
	}

	wsRoot, err := resolveDefaultWorkspaceDir(workspaceFlag, workspaceVisited)
	if err != nil {
		writeRedactedErrf(stderr, "review error: %v\n", err)
		return 2
	}

	cfg, svc, warnings, err := buildTasksService(*cfgPathFlag, cfgVisited, *sessionsDirFlag, sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "review init error: %v\n", err)
		return 1
	}
	effectiveSessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	effectiveCfgPath := ""
	if cfgVisited {
		effectiveCfgPath = strings.TrimSpace(*cfgPathFlag)
	} else {
		defaultCfgPath := config.DefaultConfigPath()
		if _, statErr := os.Stat(defaultCfgPath); statErr == nil {
			effectiveCfgPath = defaultCfgPath
		}
	}
	if !*asJSON {
		for _, w := range warnings {
			writeRedactedErrf(stderr, "Warning: %s\n", w)
		}
	}

	res, err := svc.RunLocalAutoReviewDetailed(ctx, orchestrator.LocalAutoReviewRequest{
		WorkspacePath: wsRoot,
		Force:         *forceFlag,
		StaticOnly:    *staticOnlyFlag,
		Trigger:       "cli_review",
	})
	if cfg != nil && svc != nil && (res == nil || !res.OwnershipBusy) {
		autoCfg := cfg.AutoReview.ResolveAutoReviewConfig()
		allowWake := autoCfg.EffectiveAutoReviewEnabled() &&
			strings.TrimSpace(os.Getenv("CROSSVERIFY_IN_SUBPROCESS")) != "1"
		if allowWake {
			_ = releaseAndWakePendingAutoReview(
				svc.AutoReviewStore(),
				"",
				"",
				false,
				false,
				true,
				"",
				effectiveSessDir,
				effectiveCfgPath,
			)
		}
	}
	if err != nil {
		writeRedactedErrf(stderr, "review error: %v\n", err)
		return 1
	}
	if res == nil || res.Report == nil {
		writeRedactedErr(stderr, "review error: empty review result\n")
		return 1
	}

	if *asJSON {
		b, merr := json.MarshalIndent(res.Report, "", "  ")
		if merr != nil {
			writeRedactedErrf(stderr, "review error: encode JSON report: %v\n", merr)
			return 1
		}
		_, _ = fmt.Fprintln(stdout, string(b))
		return 0
	}

	printLocalAutoReviewRunResult(stdout, res)
	return 0
}

func printLocalAutoReviewReport(w io.Writer, rep *types.AutoReviewReport) {
	if w == nil || rep == nil {
		return
	}
	printLocalAutoReviewRunResult(w, &orchestrator.LocalAutoReviewRunResult{
		Report:             rep,
		CacheHit:           rep.Deduped,
		IncrementalCostUSD: rep.CostUSD,
		ElapsedMs:          rep.DurationMs,
	})
}

func printLocalAutoReviewRunResult(w io.Writer, res *orchestrator.LocalAutoReviewRunResult) {
	if w == nil || res == nil || res.Report == nil {
		return
	}
	rep := res.Report
	header := fmt.Sprintf("CrossVerify Local Review (%s)", fallbackDash(rep.ReviewID))
	if res.OwnershipBusy {
		header += " [BUSY]"
	} else if res.CacheHit || rep.Deduped {
		header += " [CACHED]"
	}
	writeRedactedf(w, "%s\n", header)
	writeRedactedf(w, "  Workspace:       %s\n", fallbackDash(rep.WorkspacePath))
	writeRedactedf(w, "  Snapshot ID:     %s\n", fallbackDash(rep.SnapshotID))
	reasoningLabel := rep.ReasoningStatus.Label()
	if reasoningLabel == "" {
		reasoningLabel = fallbackDash(string(rep.ReasoningStatus))
	}
	writeRedactedf(w, "  Status:          %s | Reasoning: %s\n", fallbackDash(rep.Status), reasoningLabel)
	if len(rep.ModelsUsed) > 0 {
		writeRedactedf(w, "  Models Used:     %s", strings.Join(rep.ModelsUsed, ", "))
		if len(rep.ProviderFamilies) > 0 {
			writeRedactedf(w, " (families: %s)", strings.Join(rep.ProviderFamilies, ", "))
		}
		writeRedacted(w, "\n")
	} else {
		writeRedacted(w, "  Models Used:     none\n")
	}
	writeRedactedf(w, "  Changes:         total=%d (staged=%d, unstaged=%d, untracked=%d, deleted=%d, renamed=%d)\n",
		len(rep.ChangedFiles), len(rep.StagedFiles), len(rep.UnstagedFiles), len(rep.UntrackedFiles), len(rep.DeletedFiles), len(rep.RenamedFiles))
	costUSD := res.IncrementalCostUSD
	elapsedMs := res.ElapsedMs
	if !res.CacheHit && !res.OwnershipBusy {
		if costUSD == 0 && rep.CostUSD != 0 {
			costUSD = rep.CostUSD
		}
		if elapsedMs == 0 && rep.DurationMs != 0 {
			elapsedMs = rep.DurationMs
		}
	}
	writeRedactedf(w, "  Cost / Latency:  $%.4f | %dms | Digest Verified: %t\n", costUSD, elapsedMs, rep.DigestVerified)
	if strings.TrimSpace(rep.ReasoningWhy) != "" {
		writeRedactedf(w, "  Reasoning Note:  %s\n", singleLineRedacted(rep.ReasoningWhy))
	}
	if rep.Truncated || strings.TrimSpace(rep.IncompleteReason) != "" {
		reason := strings.TrimSpace(rep.IncompleteReason)
		if reason == "" {
			reason = "diff payload truncated"
		}
		writeRedactedf(w, "  Coverage Note:   %s\n", singleLineRedacted(reason))
	}
	if len(rep.ConfirmedIssues) > 0 {
		writeRedactedf(w, "\nConfirmed Issues (%d):\n", len(rep.ConfirmedIssues))
		for _, iss := range rep.ConfirmedIssues {
			loc := fallbackDash(iss.FilePath)
			if iss.FilePath != "" && iss.Line > 0 {
				loc = fmt.Sprintf("%s:%d", iss.FilePath, iss.Line)
			}
			sev := strings.ToUpper(strings.TrimSpace(iss.Severity))
			if sev == "" {
				sev = "MEDIUM"
			}
			writeRedactedf(w, "  - [%s] %s — %s\n", sev, loc, singleLineRedacted(iss.Title))
			if strings.TrimSpace(iss.Description) != "" {
				writeRedactedf(w, "      Detail: %s\n", singleLineRedacted(iss.Description))
			}
			if strings.TrimSpace(iss.SuggestedFix) != "" {
				writeRedactedf(w, "      Fix:    %s\n", singleLineRedacted(iss.SuggestedFix))
			}
		}
	}
	if len(rep.SuggestedImprovements) > 0 {
		writeRedactedf(w, "\nSuggested Improvements (%d):\n", len(rep.SuggestedImprovements))
		for _, imp := range rep.SuggestedImprovements {
			loc := ""
			if imp.FilePath != "" {
				loc = imp.FilePath
				if imp.Line > 0 {
					loc = fmt.Sprintf("%s:%d", imp.FilePath, imp.Line)
				}
				loc += " — "
			}
			writeRedactedf(w, "  - %s%s\n", loc, singleLineRedacted(imp.Title))
		}
	}
	if len(rep.Disagreements) > 0 {
		writeRedactedf(w, "\nModel Disagreements (%d):\n", len(rep.Disagreements))
		for _, d := range rep.Disagreements {
			writeRedactedf(w, "  - %s\n", singleLineRedacted(d.Topic))
			if strings.TrimSpace(d.PrimaryResolution) != "" {
				writeRedactedf(w, "      Resolution: %s\n", singleLineRedacted(d.PrimaryResolution))
			}
		}
	}
	if strings.TrimSpace(rep.PrimarySynthesis) != "" {
		writeRedactedf(w, "\nSummary:\n  %s\n", singleLineRedacted(rep.PrimarySynthesis))
	}
	if len(rep.StaticFacts) > 0 && len(rep.ConfirmedIssues) == 0 {
		limit := len(rep.StaticFacts)
		if limit > 5 {
			limit = 5
		}
		writeRedactedf(w, "\nStatic Facts (%d):\n", len(rep.StaticFacts))
		for _, fact := range rep.StaticFacts[:limit] {
			writeRedactedf(w, "  - %s\n", singleLineRedacted(fact))
		}
	}
	writeRedacted(w, "\nAdvisory only: local review never mints PassBinding or bypasses protected Git delivery gates.\n")
}
