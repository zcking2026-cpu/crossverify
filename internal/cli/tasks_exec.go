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
	"os/user"
	"path"
	"sort"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/orchestrator"
	"crossverify/internal/persistence"
	"crossverify/internal/session"
	"crossverify/internal/transport"
	"crossverify/internal/types"
)

const (
	defaultTaskApprovalTTL = 60 * time.Minute
	maxTaskApprovalTTL     = 24 * time.Hour
)

func resolveTasksAuditIDFlag(auditFlag, idFlag string) (string, error) {
	audit := strings.TrimSpace(auditFlag)
	id := strings.TrimSpace(idFlag)
	if audit != "" && id != "" && audit != id {
		return "", fmt.Errorf("--audit (%q) and --id (%q) cannot differ", audit, id)
	}
	if audit != "" {
		return audit, nil
	}
	if id != "" {
		return id, nil
	}
	return "", errors.New("--audit (or --id) is required")
}

func resolveEffectiveSessionsDir(explicitDir string, visited bool) string {
	if visited {
		return strings.TrimSpace(explicitDir)
	}
	return sessionsDir()
}

func buildTasksService(cfgFlag string, cfgVisited bool, sessDirFlag string, sessDirVisited bool) (*config.Config, *orchestrator.Service, []string, error) {
	cfgPath := strings.TrimSpace(cfgFlag)
	if !cfgVisited {
		cfgPath = config.DefaultConfigPath()
	}
	cfg, warnings, err := config.LoadWithWarnings(cfgPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && !cfgVisited {
			cfg = config.DefaultConfig()
			warnings = nil
		} else {
			return nil, nil, nil, err
		}
	}
	sessDir := resolveEffectiveSessionsDir(sessDirFlag, sessDirVisited)
	store := session.NewStoreLazy(sessDir)
	return cfg, buildServiceWithStore(cfg, store), warnings, nil
}

func currentOperatorUser() string {
	if u, err := user.Current(); err == nil && u != nil {
		if name := strings.TrimSpace(u.Username); name != "" {
			return name
		}
	}
	for _, key := range []string{"USER", "USERNAME", "LOGNAME"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	return "operator"
}

func loadTaskAndCollabForOperatorAction(sessDir, auditID, taskID string) (*persistence.Session, *persistence.CollabState, *types.ImprovementTask, string, string, error) {
	store := session.NewStoreLazy(sessDir)
	sess, err := store.LoadArtifactFree(auditID)
	if err != nil {
		return nil, nil, nil, "", "", fmt.Errorf("load audit %s: %w", auditID, err)
	}
	ws := session.ResolveSessionWorkspace(sess)
	if ws == "" {
		return nil, nil, nil, "", "", fmt.Errorf("audit %s has no workspace_path", auditID)
	}
	if err := config.ValidateNoWorkspaceStoreOverlap(ws, sessDir); err != nil {
		return nil, nil, nil, "", "", err
	}
	canonWS, wsHash, err := config.WorkspaceIdentity(ws)
	if err != nil {
		return nil, nil, nil, "", "", err
	}
	collabStore := session.NewCollabStore(sessDir)
	cs, err := collabStore.LoadArtifactFree(auditID)
	if err != nil {
		return nil, nil, nil, "", "", fmt.Errorf("load collaboration state for audit %s: %w", auditID, err)
	}
	for i := range cs.Tasks {
		if cs.Tasks[i].ID == taskID {
			cp := types.CloneImprovementTask(cs.Tasks[i])
			if cp.Revision == 0 {
				return nil, nil, nil, "", "", fmt.Errorf("improvement task %s in audit %s has invalid revision 0", taskID, auditID)
			}
			return sess, cs, &cp, canonWS, wsHash, nil
		}
	}
	return nil, nil, nil, "", "", fmt.Errorf("improvement task %q not found in audit %s", taskID, auditID)
}

func loadTaskForOperatorAction(sessDir, auditID, taskID string) (*persistence.Session, *types.ImprovementTask, string, string, error) {
	sess, _, task, canonWS, wsHash, err := loadTaskAndCollabForOperatorAction(sessDir, auditID, taskID)
	return sess, task, canonWS, wsHash, err
}

func normalizeApprovalScopeFilesCLI(paths []string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		slash := strings.ReplaceAll(trimmed, "\\", "/")
		cleaned := strings.TrimPrefix(path.Clean(slash), "./")
		if cleaned == "" || cleaned == "." {
			continue
		}
		if _, dup := seen[cleaned]; dup {
			continue
		}
		seen[cleaned] = struct{}{}
		out = append(out, cleaned)
	}
	sort.Strings(out)
	return out
}

func parseScopeFilesFlagCLI(raw string) ([]string, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	rawPaths := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed == "" {
			continue
		}
		slash := strings.ReplaceAll(trimmed, "\\", "/")
		if strings.HasPrefix(slash, "/") || (len(slash) >= 2 && slash[1] == ':') {
			return nil, fmt.Errorf("invalid --scope-files path %q: must be workspace-relative", trimmed)
		}
		cleaned := strings.TrimPrefix(path.Clean(slash), "./")
		if cleaned == "" || cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "../") {
			return nil, fmt.Errorf("invalid --scope-files path %q: must be workspace-relative", trimmed)
		}
		rawPaths = append(rawPaths, cleaned)
	}
	return normalizeApprovalScopeFilesCLI(rawPaths), nil
}

func resolveTaskOriginClassForApprovalCLI(task *types.ImprovementTask, cs *persistence.CollabState) string {
	if task == nil {
		return types.TaskOriginUnclassifiedAgent
	}
	return orchestrator.ResolveEffectiveTaskOriginClass(*task, cs)
}

func joinConsequentialOperationKind(reasons []string) string {
	var clean []string
	for _, r := range reasons {
		if trimmed := strings.TrimSpace(r); trimmed != "" {
			clean = append(clean, trimmed)
		}
	}
	if len(clean) == 0 {
		return "consequential_operation"
	}
	return strings.Join(clean, ",")
}

func explainTaskApprovalWhyRequired(originClass string, hasExpandedScope bool) string {
	var reasons []string
	switch originClass {
	case types.TaskOriginOptionalProductOpportunity:
		reasons = append(reasons, "optional_product_opportunity (optional feature/opportunity requires explicit --opt-in-optional)")
	case types.TaskOriginUnclassifiedAgent:
		reasons = append(reasons, "unclassified_agent (task lacks verified finding or active user objective authorization)")
	}
	if hasExpandedScope {
		reasons = append(reasons, "expanded scope beyond declared affected_files")
	}
	if len(reasons) == 0 {
		reasons = append(reasons, "operator pre-approval policy (require_task_approval=true) or explicit scope authorization")
	}
	return strings.Join(reasons, "; ") + " — ordinary user_authorized_request objectives do not require crossverify tasks approve"
}

// runTasksApprove implements `crossverify tasks approve --audit <id> --task <id> --reason "..." [--opt-in-optional] [--scope-files <csv>] [--ttl 60m] [--config ...] [--sessions-dir ...]`,
// an interactive TTY-only out-of-band operator approval for collaborative/optional/unclassified/expanded-scope task execution (F-011, Phase 9 F-001/F-002).
func runTasksApprove(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("tasks approve", flag.ContinueOnError)
	auditFlag := fs.String("audit", "", "Audit ID (required)")
	taskFlag := fs.String("task", "", "Improvement task ID (required)")
	reasonFlag := fs.String("reason", "", "Operator approval rationale (required)")
	optInOptionalFlag := fs.Bool("opt-in-optional", false, "Explicitly opt in to executing an optional product opportunity task")
	scopeFilesFlag := fs.String("scope-files", "", "Optional comma-separated workspace-relative files to explicitly authorize beyond declared affected_files")
	ttlFlag := fs.Duration("ttl", defaultTaskApprovalTTL, "Approval TTL (default 60m, max 24h)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "tasks approve error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var cfgVisited, sessionsDirVisited, scopeFilesVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "scope-files":
			scopeFilesVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "tasks approve error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "tasks approve error: --sessions-dir must not be empty\n")
		return 2
	}
	extraScopeFiles, scopeErr := parseScopeFilesFlagCLI(*scopeFilesFlag)
	if scopeErr != nil {
		writeRedactedErrf(stderr, "tasks approve error: %v\n", scopeErr)
		return 2
	}
	if scopeFilesVisited && len(extraScopeFiles) == 0 {
		writeRedactedErr(stderr, "tasks approve error: --scope-files must contain at least one valid workspace-relative path when specified\n")
		return 2
	}

	auditID := strings.TrimSpace(*auditFlag)
	taskID := strings.TrimSpace(*taskFlag)
	reasonText := strings.TrimSpace(*reasonFlag)
	if auditID == "" || taskID == "" || reasonText == "" {
		writeRedactedErr(stderr, "tasks approve error: --audit, --task, and non-empty --reason are required\n")
		return 2
	}
	if *ttlFlag <= 0 || *ttlFlag > maxTaskApprovalTTL {
		writeRedactedErrf(stderr, "tasks approve error: --ttl must be > 0 and <= %s (got %s)\n", maxTaskApprovalTTL, *ttlFlag)
		return 2
	}

	// Strictly human-only interactive terminal guard: fail closed before touching stores or writing any files.
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "tasks approve error: crossverify tasks approve must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "tasks approve error", "cancelled", err)
	}

	_, svc, warnings, err := buildTasksService(strings.TrimSpace(*cfgPathFlag), cfgVisited, strings.TrimSpace(*sessionsDirFlag), sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "tasks approve init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	leaseStore := svc.ExecutionLeaseStore()
	if leaseStore == nil {
		writeRedactedErr(stderr, "tasks approve error: execution lease store is not initialized\n")
		return 1
	}

	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	_, cs, task, canonWS, wsHash, err := loadTaskAndCollabForOperatorAction(sessDir, auditID, taskID)
	if err != nil {
		writeRedactedErrf(stderr, "tasks approve error: %v\n", err)
		return 1
	}
	affDigest := session.ComputeAffectedFilesDigest(task.AffectedFiles)
	declaredScopeFiles := normalizeApprovalScopeFilesCLI(task.AffectedFiles)
	combinedScopeRaw := make([]string, 0, len(declaredScopeFiles)+len(extraScopeFiles))
	combinedScopeRaw = append(combinedScopeRaw, declaredScopeFiles...)
	combinedScopeRaw = append(combinedScopeRaw, extraScopeFiles...)
	scopeFiles := normalizeApprovalScopeFilesCLI(combinedScopeRaw)
	originClass := resolveTaskOriginClassForApprovalCLI(task, cs)
	optInOptional := *optInOptionalFlag

	writeRedacted(stdout, "CrossVerify Exceptional Task Authorization\n")
	writeRedactedf(stdout, "  Why Required:          %s\n", explainTaskApprovalWhyRequired(originClass, len(extraScopeFiles) > 0))
	writeRedactedf(stdout, "  Audit ID:              %s\n", auditID)
	writeRedactedf(stdout, "  Task ID:               %s (rev %d, status=%s)\n", task.ID, task.Revision, task.Status)
	writeRedactedf(stdout, "  Title:                 %s\n", fallbackDash(singleLineRedacted(task.Title)))
	writeRedactedf(stdout, "  Task Origin Class:     %s\n", originClass)
	if task.SourceOpportunityID != "" {
		writeRedactedf(stdout, "  Source Opportunity:    %s\n", singleLineRedacted(task.SourceOpportunityID))
	}
	if task.RecommendationBucket != "" {
		writeRedactedf(stdout, "  Recommendation Bucket: %s\n", task.RecommendationBucket)
	}
	writeRedactedf(stdout, "  Opt-In Optional:       %t\n", optInOptional)
	writeRedactedf(stdout, "  Workspace:             %s\n", canonWS)
	if len(task.AffectedFiles) > 0 {
		writeRedactedf(stdout, "  Affected Files:        %s\n", singleLineRedacted(strings.Join(task.AffectedFiles, ", ")))
	} else {
		writeRedacted(stdout, "  Affected Files:        (none)\n")
	}
	if len(extraScopeFiles) > 0 {
		writeRedactedf(stdout, "  Expanded Scope Files:  %s\n", singleLineRedacted(strings.Join(extraScopeFiles, ", ")))
		writeRedactedf(stdout, "  Approved Scope Union:  %s\n", singleLineRedacted(strings.Join(scopeFiles, ", ")))
	}
	writeRedactedf(stdout, "  Affected Files Digest: %s\n", affDigest)
	writeRedactedf(stdout, "  TTL:                   %s\n", *ttlFlag)
	writeRedactedf(stdout, "  Reason:                %s\n", reasonText)
	if originClass == types.TaskOriginOptionalProductOpportunity && !optInOptional {
		writeRedactedErrf(stderr, "tasks approve error: task %s is classified as optional_product_opportunity; re-run with --opt-in-optional to explicitly authorize execution\n", task.ID)
		return 1
	}

	br := bufio.NewReader(stdin)
	line, readErr := readPromptLineCtx(ctx, `Type "APPROVE" to authorize collaborative execution for this task revision: `, br, stdin, stdout)
	if readErr != nil {
		return writePromptReadError(stderr, "tasks approve error", "failed to read confirmation", readErr)
	}
	if strings.TrimSpace(line) != "APPROVE" {
		writeRedactedErr(stderr, "Task approval cancelled (confirmation did not match \"APPROVE\").\n")
		return 1
	}

	// Staleness re-check before persisting approval.
	_, freshCS, freshTask, freshCanonWS, freshWSHash, err := loadTaskAndCollabForOperatorAction(sessDir, auditID, taskID)
	if err != nil {
		writeRedactedErrf(stderr, "tasks approve error: %v\n", err)
		return 1
	}
	freshAffDigest := session.ComputeAffectedFilesDigest(freshTask.AffectedFiles)
	freshOriginClass := resolveTaskOriginClassForApprovalCLI(freshTask, freshCS)
	if freshTask.Revision != task.Revision ||
		freshAffDigest != affDigest ||
		freshWSHash != wsHash ||
		freshCanonWS != canonWS ||
		freshOriginClass != originClass ||
		freshTask.OptionalProductOpportunity != task.OptionalProductOpportunity ||
		freshTask.RecommendationBucket != task.RecommendationBucket {
		writeRedactedErrf(stderr, "tasks approve error: task %s changed during operator review (revision %d -> %d); re-run after inspecting updated state\n",
			task.ID, task.Revision, freshTask.Revision)
		return 1
	}

	now := time.Now().UTC()
	saved, err := leaseStore.SaveTaskApproval(types.TaskApprovalRecord{
		WorkspaceHash:       wsHash,
		CanonicalWorkspace:  canonWS,
		AuditID:             auditID,
		TaskID:              task.ID,
		TaskRevision:        int(task.Revision),
		AffectedFilesDigest: affDigest,
		OptInOptional:       optInOptional,
		TaskOriginClass:     originClass,
		ScopeFiles:          scopeFiles,
		ApprovedBy:          currentOperatorUser(),
		Reason:              reasonText,
		ApprovedAt:          now,
		ExpiresAt:           now.Add(*ttlFlag),
	})
	if err != nil {
		writeRedactedErrf(stderr, "tasks approve error: save task approval: %v\n", err)
		return 1
	}

	writeRedacted(stdout, "Task execution approved.\n")
	writeRedactedf(stdout, "  ApprovalID:          %s\n", saved.ApprovalID)
	writeRedactedf(stdout, "  TaskID:              %s\n", saved.TaskID)
	writeRedactedf(stdout, "  TaskRevision:        %d\n", saved.TaskRevision)
	writeRedactedf(stdout, "  TaskOriginClass:     %s\n", saved.TaskOriginClass)
	writeRedactedf(stdout, "  OptInOptional:       %t\n", saved.OptInOptional)
	if len(saved.ScopeFiles) > 0 {
		writeRedactedf(stdout, "  ScopeFiles:          %s\n", singleLineRedacted(strings.Join(saved.ScopeFiles, ", ")))
	}
	writeRedactedf(stdout, "  AffectedFilesDigest: %s\n", saved.AffectedFilesDigest)
	writeRedactedf(stdout, "  ExpiresAt:           %s\n", saved.ExpiresAt.Format(time.RFC3339))
	return 0
}

// runTasksConfirm implements `crossverify tasks confirm --audit <id> --task <id> --attempt <id> --patch-sha <sha> --reason "..." [--base-sha <sha>] [--ttl 60m] [--config ...] [--sessions-dir ...]`,
// an interactive TTY-only patch-bound out-of-band operator confirmation for consequential operations (F-011).
func runTasksConfirm(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("tasks confirm", flag.ContinueOnError)
	auditFlag := fs.String("audit", "", "Audit ID (required)")
	taskFlag := fs.String("task", "", "Improvement task ID (required)")
	attemptFlag := fs.String("attempt", "", "Execution attempt ID (required)")
	patchSHAFlag := fs.String("patch-sha", "", "Expected immutable staged patch SHA-256 (required)")
	baseSHAFlag := fs.String("base-sha", "", "Optional expected pre-write base manifest SHA-256")
	reasonFlag := fs.String("reason", "", "Operator confirmation rationale (required)")
	ttlFlag := fs.Duration("ttl", defaultTaskApprovalTTL, "Confirmation TTL (default 60m, max 24h)")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "tasks confirm error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var cfgVisited, sessionsDirVisited, baseSHAVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "base-sha":
			baseSHAVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "tasks confirm error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "tasks confirm error: --sessions-dir must not be empty\n")
		return 2
	}
	if baseSHAVisited && strings.TrimSpace(*baseSHAFlag) == "" {
		writeRedactedErr(stderr, "tasks confirm error: --base-sha must not be empty when specified\n")
		return 2
	}

	auditID := strings.TrimSpace(*auditFlag)
	taskID := strings.TrimSpace(*taskFlag)
	attemptID := strings.TrimSpace(*attemptFlag)
	patchSHA := strings.TrimSpace(*patchSHAFlag)
	baseSHA := strings.TrimSpace(*baseSHAFlag)
	reasonText := strings.TrimSpace(*reasonFlag)
	if auditID == "" || taskID == "" || attemptID == "" || patchSHA == "" || reasonText == "" {
		writeRedactedErr(stderr, "tasks confirm error: --audit, --task, --attempt, --patch-sha, and non-empty --reason are required\n")
		return 2
	}
	if *ttlFlag <= 0 || *ttlFlag > maxTaskApprovalTTL {
		writeRedactedErrf(stderr, "tasks confirm error: --ttl must be > 0 and <= %s (got %s)\n", maxTaskApprovalTTL, *ttlFlag)
		return 2
	}

	// Strictly human-only interactive terminal guard: fail closed before touching stores or writing any files.
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "tasks confirm error: crossverify tasks confirm must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "tasks confirm error", "cancelled", err)
	}

	_, svc, warnings, err := buildTasksService(strings.TrimSpace(*cfgPathFlag), cfgVisited, strings.TrimSpace(*sessionsDirFlag), sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "tasks confirm init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}
	leaseStore := svc.ExecutionLeaseStore()
	if leaseStore == nil {
		writeRedactedErr(stderr, "tasks confirm error: execution lease store is not initialized\n")
		return 1
	}

	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	_, task, canonWS, wsHash, err := loadTaskForOperatorAction(sessDir, auditID, taskID)
	if err != nil {
		writeRedactedErrf(stderr, "tasks confirm error: %v\n", err)
		return 1
	}

	ae := task.ActiveExecution
	if ae == nil || ae.AttemptID != attemptID {
		got := "(none)"
		if ae != nil && strings.TrimSpace(ae.AttemptID) != "" {
			got = ae.AttemptID
		}
		writeRedactedErrf(stderr, "tasks confirm error: task %s active execution attempt is %s, expected %s\n", task.ID, got, attemptID)
		return 1
	}
	if ae.TaskRevision > 0 && ae.TaskRevision != int(task.Revision) {
		writeRedactedErrf(stderr, "tasks confirm error: active execution attempt %s is bound to stale task revision %d (current revision %d)\n",
			attemptID, ae.TaskRevision, task.Revision)
		return 1
	}
	stagedPatchSHA := strings.TrimSpace(ae.StagedPatchSHA256)
	if stagedPatchSHA == "" {
		writeRedactedErrf(stderr, "tasks confirm error: active execution attempt %s has no staged_patch_sha256\n", attemptID)
		return 1
	}
	if !strings.EqualFold(stagedPatchSHA, patchSHA) {
		writeRedactedErrf(stderr, "tasks confirm error: --patch-sha mismatch for attempt %s (provided %s, active staged patch is %s)\n",
			attemptID, patchSHA, stagedPatchSHA)
		return 1
	}
	baseManifestSHA := strings.TrimSpace(ae.BaseManifestSHA256)
	if baseManifestSHA == "" {
		writeRedactedErrf(stderr, "tasks confirm error: active execution attempt %s has no base_manifest_sha256\n", attemptID)
		return 1
	}
	if baseSHA != "" && !strings.EqualFold(baseManifestSHA, baseSHA) {
		writeRedactedErrf(stderr, "tasks confirm error: --base-sha mismatch for attempt %s (provided %s, active base manifest is %s)\n",
			attemptID, baseSHA, baseManifestSHA)
		return 1
	}

	targetPathsDigest := session.ComputeAffectedFilesDigest(ae.TargetFiles)
	opKind := joinConsequentialOperationKind(ae.ConsequentialReasons)

	writeRedacted(stdout, "CrossVerify Consequential Patch Confirmation\n")
	writeRedactedf(stdout, "  Consequential Reasons:      %s\n", opKind)
	writeRedactedf(stdout, "  Audit ID:                   %s\n", auditID)
	writeRedactedf(stdout, "  Task ID:                    %s (rev %d)\n", task.ID, task.Revision)
	writeRedactedf(stdout, "  Attempt ID:                 %s (status=%s)\n", attemptID, fallbackDash(string(ae.Status)))
	writeRedactedf(stdout, "  Workspace:                  %s\n", canonWS)
	writeRedactedf(stdout, "  Operation Kind:             %s\n", opKind)
	if len(ae.TargetFiles) > 0 {
		writeRedactedf(stdout, "  Target Files:               %s\n", singleLineRedacted(strings.Join(ae.TargetFiles, ", ")))
	} else {
		writeRedacted(stdout, "  Target Files:               (none)\n")
	}
	writeRedactedf(stdout, "  Target Paths Digest:        %s\n", targetPathsDigest)
	writeRedactedf(stdout, "  PreWriteBaseManifestSHA256: %s\n", baseManifestSHA)
	writeRedactedf(stdout, "  ImmutableStagedPatchSHA256: %s\n", stagedPatchSHA)
	writeRedactedf(stdout, "  TTL:                        %s\n", *ttlFlag)
	writeRedactedf(stdout, "  Reason:                     %s\n", reasonText)

	br := bufio.NewReader(stdin)
	line, readErr := readPromptLineCtx(ctx, `Type "CONFIRM" to authorize this exact staged patch for consequential execution: `, br, stdin, stdout)
	if readErr != nil {
		return writePromptReadError(stderr, "tasks confirm error", "failed to read confirmation", readErr)
	}
	if strings.TrimSpace(line) != "CONFIRM" {
		writeRedactedErr(stderr, "Consequential confirmation cancelled (confirmation did not match \"CONFIRM\").\n")
		return 1
	}

	// Staleness re-check before persisting confirmation.
	_, freshTask, freshCanonWS, freshWSHash, err := loadTaskForOperatorAction(sessDir, auditID, taskID)
	if err != nil {
		writeRedactedErrf(stderr, "tasks confirm error: %v\n", err)
		return 1
	}
	freshAE := freshTask.ActiveExecution
	if freshAE == nil ||
		freshAE.AttemptID != attemptID ||
		freshTask.Revision != task.Revision ||
		strings.TrimSpace(freshAE.StagedPatchSHA256) != stagedPatchSHA ||
		strings.TrimSpace(freshAE.BaseManifestSHA256) != baseManifestSHA ||
		session.ComputeAffectedFilesDigest(freshAE.TargetFiles) != targetPathsDigest ||
		freshWSHash != wsHash ||
		freshCanonWS != canonWS {
		writeRedactedErrf(stderr, "tasks confirm error: task %s active execution changed during operator review; re-run after inspecting updated state\n", task.ID)
		return 1
	}

	now := time.Now().UTC()
	saved, err := leaseStore.SaveConsequentialConfirmation(types.ConsequentialConfirmationRecord{
		WorkspaceHash:              wsHash,
		CanonicalWorkspace:         canonWS,
		AuditID:                    auditID,
		TaskID:                     task.ID,
		TaskRevision:               int(task.Revision),
		ExecutionAttemptID:         attemptID,
		PreWriteBaseManifestSHA256: baseManifestSHA,
		ImmutableStagedPatchSHA256: stagedPatchSHA,
		OperationKind:              opKind,
		TargetPathsDigest:          targetPathsDigest,
		ApprovedBy:                 currentOperatorUser(),
		Reason:                     reasonText,
		ConfirmedAt:                now,
		ExpiresAt:                  now.Add(*ttlFlag),
	})
	if err != nil {
		writeRedactedErrf(stderr, "tasks confirm error: save consequential confirmation: %v\n", err)
		return 1
	}

	writeRedacted(stdout, "Consequential operation confirmed.\n")
	writeRedactedf(stdout, "  ConfirmationID:             %s\n", saved.ConfirmationID)
	writeRedactedf(stdout, "  ImmutableStagedPatchSHA256: %s\n", saved.ImmutableStagedPatchSHA256)
	writeRedactedf(stdout, "  PreWriteBaseManifestSHA256: %s\n", saved.PreWriteBaseManifestSHA256)
	writeRedactedf(stdout, "  ExpiresAt:                  %s\n", saved.ExpiresAt.Format(time.RFC3339))
	return 0
}

func resolveRollbackTargetAttempt(
	task *types.ImprovementTask,
	auditID string,
	wsHash string,
	requestedAttemptID string,
	leaseStore *session.ExecutionLeaseStore,
) (attemptID string, source string, ok bool) {
	if task == nil {
		return "", "", false
	}
	reqAtt := strings.TrimSpace(requestedAttemptID)
	if task.ActiveExecution != nil &&
		(reqAtt == "" || task.ActiveExecution.AttemptID == reqAtt) &&
		task.ActiveExecution.PromotionIntent != nil {
		resolved := strings.TrimSpace(task.ActiveExecution.PromotionIntent.AttemptID)
		if resolved == "" {
			resolved = strings.TrimSpace(task.ActiveExecution.AttemptID)
		}
		if resolved != "" {
			return resolved, "active", true
		}
	}
	for i := len(task.ExecutionHistory) - 1; i >= 0; i-- {
		h := &task.ExecutionHistory[i]
		if h.PromotionIntent == nil {
			continue
		}
		if reqAtt != "" && h.AttemptID != reqAtt {
			continue
		}
		resolved := strings.TrimSpace(h.PromotionIntent.AttemptID)
		if resolved == "" {
			resolved = strings.TrimSpace(h.AttemptID)
		}
		if resolved != "" {
			return resolved, "history", true
		}
	}
	if leaseStore != nil && strings.TrimSpace(wsHash) != "" {
		if lease, lerr := leaseStore.LoadLeaseArtifactFree(wsHash); lerr == nil && lease != nil && lease.PromotionIntent != nil {
			if lease.AuditID == auditID && lease.TaskID == task.ID && (reqAtt == "" || lease.AttemptID == reqAtt) {
				resolved := strings.TrimSpace(lease.PromotionIntent.AttemptID)
				if resolved == "" {
					resolved = strings.TrimSpace(lease.AttemptID)
				}
				if resolved != "" {
					return resolved, "lease", true
				}
			}
		}
	}
	return "", "", false
}

// runTasksRollback implements `crossverify tasks rollback --audit <id> --task <id> [--attempt <id>] [--reconcile] [--json] [--config ...] [--sessions-dir ...]`,
// an interactive TTY-only verified backup-bundle rollback and optional quarantine reconciliation (F-013).
func runTasksRollback(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if ctx == nil {
		ctx = context.Background()
	}
	fs := flag.NewFlagSet("tasks rollback", flag.ContinueOnError)
	auditFlag := fs.String("audit", "", "Audit ID (required)")
	taskFlag := fs.String("task", "", "Improvement task ID (required)")
	attemptFlag := fs.String("attempt", "", "Optional execution attempt ID to roll back")
	reconcileFlag := fs.Bool("reconcile", false, "Clear workspace quarantine after inspecting rollback conflicts (preserves conflicted files)")
	asJSON := fs.Bool("json", false, "Output JSON")
	cfgPathFlag := fs.String("config", "", "Path to config.yaml (defaults to CROSSVERIFY_CONFIG or standard path)")
	sessionsDirFlag := fs.String("sessions-dir", "", "Optional sessions directory override (defaults to CROSSVERIFY_SESSIONS_DIR or standard path)")
	if err := parseFlagSetRedacted(fs, args, stderr); err != nil {
		return 2
	}
	if fs.NArg() > 0 {
		writeRedactedErrf(stderr, "tasks rollback error: unexpected positional arguments (%d argument(s))\n", fs.NArg())
		return 2
	}

	var cfgVisited, sessionsDirVisited, attemptVisited bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "config":
			cfgVisited = true
		case "sessions-dir":
			sessionsDirVisited = true
		case "attempt":
			attemptVisited = true
		}
	})
	if cfgVisited && strings.TrimSpace(*cfgPathFlag) == "" {
		writeRedactedErr(stderr, "tasks rollback error: --config must not be empty\n")
		return 2
	}
	if sessionsDirVisited && strings.TrimSpace(*sessionsDirFlag) == "" {
		writeRedactedErr(stderr, "tasks rollback error: --sessions-dir must not be empty\n")
		return 2
	}
	if attemptVisited && strings.TrimSpace(*attemptFlag) == "" {
		writeRedactedErr(stderr, "tasks rollback error: --attempt must not be empty when specified\n")
		return 2
	}

	auditID := strings.TrimSpace(*auditFlag)
	taskID := strings.TrimSpace(*taskFlag)
	if auditID == "" || taskID == "" {
		writeRedactedErr(stderr, "tasks rollback error: both --audit and --task are required\n")
		return 2
	}

	// Strictly human-only interactive terminal guard: fail closed before touching stores or mutating any files.
	if !isInteractiveTerminal(stdin) {
		writeRedactedErr(stderr, "tasks rollback error: crossverify tasks rollback must be run interactively by a human in a terminal (TTY required)\n")
		return 1
	}
	if err := ctx.Err(); err != nil {
		return writePromptReadError(stderr, "tasks rollback error", "cancelled", err)
	}

	_, svc, warnings, err := buildTasksService(strings.TrimSpace(*cfgPathFlag), cfgVisited, strings.TrimSpace(*sessionsDirFlag), sessionsDirVisited)
	if err != nil {
		writeRedactedErrf(stderr, "tasks rollback init error: %v\n", err)
		return 1
	}
	for _, w := range warnings {
		writeRedactedErrf(stderr, "Warning: %s\n", w)
	}

	sessDir := resolveEffectiveSessionsDir(*sessionsDirFlag, sessionsDirVisited)
	_, task, canonWS, wsHash, err := loadTaskForOperatorAction(sessDir, auditID, taskID)
	if err != nil {
		writeRedactedErrf(stderr, "tasks rollback error: %v\n", err)
		return 1
	}

	requestedAttemptID := strings.TrimSpace(*attemptFlag)
	resolvedAttemptID, attemptSource, ok := resolveRollbackTargetAttempt(task, auditID, wsHash, requestedAttemptID, svc.ExecutionLeaseStore())
	if !ok {
		if requestedAttemptID != "" {
			writeRedactedErrf(stderr, "tasks rollback error: no promotion intent found to roll back for task %s attempt %s\n", task.ID, requestedAttemptID)
		} else {
			writeRedactedErrf(stderr, "tasks rollback error: no promotion intent found to roll back for task %s\n", task.ID)
		}
		return 1
	}
	displayedRevision := task.Revision

	displayAttempt := resolvedAttemptID
	if requestedAttemptID == "" {
		switch attemptSource {
		case "active":
			displayAttempt = resolvedAttemptID + " (active)"
		case "history":
			displayAttempt = resolvedAttemptID + " (latest history)"
		case "lease":
			displayAttempt = resolvedAttemptID + " (lease)"
		}
	}
	reconcileDesc := "false (restore backups; keep quarantine on conflicts)"
	if *reconcileFlag {
		reconcileDesc = "true (clear workspace quarantine; preserve conflicted files)"
	}

	// Keep --json stdout strictly machine-readable by writing interactive confirmation prompts to stderr.
	promptOut := stdout
	if *asJSON {
		promptOut = stderr
	}
	writeRedacted(promptOut, "CrossVerify Task Execution Rollback\n")
	writeRedactedf(promptOut, "  Audit ID:  %s\n", auditID)
	writeRedactedf(promptOut, "  Task ID:   %s (rev %d, status=%s)\n",
		task.ID, displayedRevision, fallbackDash(singleLineRedacted(string(task.Status))))
	writeRedactedf(promptOut, "  Workspace: %s\n", canonWS)
	writeRedactedf(promptOut, "  Attempt:   %s\n", fallbackDash(singleLineRedacted(displayAttempt)))
	writeRedactedf(promptOut, "  Reconcile: %s\n", reconcileDesc)

	br := bufio.NewReader(stdin)
	line, readErr := readPromptLineCtx(ctx, `Proceed with task rollback? Type "yes" (or "y") to confirm [y/N]: `, br, stdin, promptOut)
	if readErr != nil {
		if errors.Is(readErr, io.EOF) {
			writeRedactedErr(stderr, "Task rollback cancelled (no confirmation received).\n")
			return 1
		}
		return writePromptReadError(stderr, "tasks rollback error", "failed to read confirmation", readErr)
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	if answer != "yes" && answer != "y" {
		writeRedactedErr(stderr, "Task rollback cancelled.\n")
		return 1
	}

	// Route confirmed interactive human rollback through the Go-internal operator path so recovery
	// still works when agent writes are disabled (e.g. advisory mode / allow_writes=false).
	resp, err := svc.TasksOperatorRollback(ctx, transport.TasksRequest{
		Action:           "rollback",
		AuditID:          auditID,
		TaskID:           taskID,
		AttemptID:        resolvedAttemptID,
		ExpectedRevision: displayedRevision,
		Reconcile:        *reconcileFlag,
	})
	if err != nil {
		writeRedactedErrf(stderr, "tasks rollback error: %v\n", err)
		return 1
	}
	printTasksRollbackResult(stdout, resp, *asJSON)
	return 0
}

func printTasksRollbackResult(w io.Writer, resp *transport.TasksResponse, asJSON bool) {
	if w == nil {
		return
	}
	if asJSON {
		b, _ := json.MarshalIndent(redactTasksResponseForCLI(resp), "", "  ")
		fmt.Fprintln(w, string(b))
		return
	}
	if resp == nil {
		return
	}
	writeRedactedf(w, "Audit ID: %s | Collaboration State: %s\n", resp.AuditID, fallbackDash(string(resp.CollaborationState)))
	if resp.Task != nil {
		writeRedactedf(w, "Task: %s (rev %d, status=%s)\n",
			fallbackDash(singleLineRedacted(resp.Task.ID)),
			resp.Task.Revision,
			fallbackDash(singleLineRedacted(string(resp.Task.Status))))
	}
	if resp.ActiveExecution != nil {
		writeRedactedf(w, "Attempt: %s (status=%s)\n",
			fallbackDash(singleLineRedacted(resp.ActiveExecution.AttemptID)),
			fallbackDash(singleLineRedacted(string(resp.ActiveExecution.Status))))
	}
	if len(resp.RecoveryEntries) == 0 {
		writeRedacted(w, "\nRecovery Entries: (none)\n")
	} else {
		var unchangedCount, appliedCount, conflictedCount int
		for _, ent := range resp.RecoveryEntries {
			switch strings.ToUpper(strings.TrimSpace(ent.Classification)) {
			case "UNCHANGED":
				unchangedCount++
			case "APPLIED":
				appliedCount++
			case "CONFLICTED":
				conflictedCount++
			}
		}
		writeRedactedf(w, "\nRecovery Entries (%d) [UNCHANGED=%d, APPLIED=%d, CONFLICTED=%d]:\n",
			len(resp.RecoveryEntries), unchangedCount, appliedCount, conflictedCount)
		writeRedactedf(w, "  %-12s %-32s %-18s %s\n", "STATUS", "PATH", "PRE_WRITE_SHA", "LIVE_SHA")
		for _, ent := range resp.RecoveryEntries {
			writeRedactedf(w, "  %-12s %-32s %-18s %s\n",
				fallbackDash(singleLineRedacted(ent.Classification)),
				fallbackDash(singleLineRedacted(ent.Path)),
				fallbackDash(abbreviateSHAForDisplay(ent.PreWriteSHA)),
				fallbackDash(abbreviateSHAForDisplay(ent.LiveSHA)))
		}
	}
	for _, warn := range resp.Warnings {
		writeRedactedf(w, "Warning: %s\n", warn)
	}
	if strings.TrimSpace(resp.NextAction) != "" {
		writeRedactedf(w, "Next: %s\n", resp.NextAction)
	}
}

func abbreviateSHAForDisplay(sha string) string {
	s := singleLineRedacted(sha)
	if len(s) > 16 {
		return s[:16]
	}
	return s
}

func redactFileEditOpsForCLI(edits []types.FileEditOp) []types.FileEditOp {
	if edits == nil {
		return nil
	}
	out := make([]types.FileEditOp, len(edits))
	for i, e := range edits {
		e.Path = redactCLIString(e.Path)
		e.Action = redactCLIString(e.Action)
		e.Content = redactCLIString(e.Content)
		e.ExpectedBaseSHA256 = redactCLIString(e.ExpectedBaseSHA256)
		out[i] = e
	}
	return out
}

func redactExecutedCommandResultsForCLI(results []types.ExecutedCommandResult) []types.ExecutedCommandResult {
	if results == nil {
		return nil
	}
	out := make([]types.ExecutedCommandResult, len(results))
	for i, r := range results {
		r.CommandID = redactCLIString(r.CommandID)
		r.Command = redactStringSlice(r.Command)
		r.Status = redactCLIString(r.Status)
		r.Output = redactCLIString(r.Output)
		r.Reason = redactCLIString(r.Reason)
		out[i] = r
	}
	return out
}

func redactPromotionIntentForCLI(intent *types.PromotionIntent) *types.PromotionIntent {
	if intent == nil {
		return nil
	}
	cp := *intent
	cp.AttemptID = redactCLIString(cp.AttemptID)
	cp.WorkspaceHash = redactCLIString(cp.WorkspaceHash)
	cp.AuditID = redactCLIString(cp.AuditID)
	cp.TaskID = redactCLIString(cp.TaskID)
	cp.Status = types.PromotionIntentStatus(redactCLIString(string(cp.Status)))
	cp.TargetFiles = redactStringSlice(intent.TargetFiles)
	cp.PreWriteHashes = redactStringMap(intent.PreWriteHashes)
	cp.ExpectedPostWriteHashes = redactStringMap(intent.ExpectedPostWriteHashes)
	cp.BackupBundlePath = redactCLIString(cp.BackupBundlePath)
	cp.BackupBundleSHA256 = redactCLIString(cp.BackupBundleSHA256)
	return &cp
}

func redactPromotionRecoveryEntriesForCLI(entries []types.PromotionRecoveryEntry) []types.PromotionRecoveryEntry {
	if entries == nil {
		return nil
	}
	out := make([]types.PromotionRecoveryEntry, len(entries))
	for i, e := range entries {
		e.Path = redactCLIString(e.Path)
		e.Classification = redactCLIString(e.Classification)
		e.PreWriteSHA = redactCLIString(e.PreWriteSHA)
		e.ExpectedPostSHA = redactCLIString(e.ExpectedPostSHA)
		e.LiveSHA = redactCLIString(e.LiveSHA)
		out[i] = e
	}
	return out
}

func redactTaskExecutionPlanForCLI(plan types.TaskExecutionPlan) types.TaskExecutionPlan {
	plan.AttemptID = redactCLIString(plan.AttemptID)
	plan.TaskID = redactCLIString(plan.TaskID)
	plan.Summary = redactCLIString(plan.Summary)
	plan.TargetPaths = redactStringSlice(plan.TargetPaths)
	plan.Edits = redactFileEditOpsForCLI(plan.Edits)
	plan.VerifyCommandIDs = redactStringSlice(plan.VerifyCommandIDs)
	plan.ConsequentialReasons = redactStringSlice(plan.ConsequentialReasons)
	return plan
}

func redactTaskExecutionAttemptForCLI(att types.TaskExecutionAttempt) types.TaskExecutionAttempt {
	att.AttemptID = redactCLIString(att.AttemptID)
	att.TaskID = redactCLIString(att.TaskID)
	att.AutonomyMode = redactCLIString(att.AutonomyMode)
	att.Status = types.TaskExecutionStatus(redactCLIString(string(att.Status)))
	att.StagingDir = redactCLIString(att.StagingDir)
	att.BaseManifestSHA256 = redactCLIString(att.BaseManifestSHA256)
	att.StagedPatchSHA256 = redactCLIString(att.StagedPatchSHA256)
	att.TargetFiles = redactStringSlice(att.TargetFiles)
	att.Edits = redactFileEditOpsForCLI(att.Edits)
	att.VerifyCommandIDs = redactStringSlice(att.VerifyCommandIDs)
	att.CommandResults = redactExecutedCommandResultsForCLI(att.CommandResults)
	att.ConsequentialReasons = redactStringSlice(att.ConsequentialReasons)
	att.ConfirmationID = redactCLIString(att.ConfirmationID)
	att.ApprovalID = redactCLIString(att.ApprovalID)
	att.PromotionIntent = redactPromotionIntentForCLI(att.PromotionIntent)
	att.RecoveryEntries = redactPromotionRecoveryEntriesForCLI(att.RecoveryEntries)
	att.Warnings = redactStringSlice(att.Warnings)
	att.LastError = redactCLIString(att.LastError)
	if att.CompletedAt != nil {
		ts := *att.CompletedAt
		att.CompletedAt = &ts
	}
	return att
}
