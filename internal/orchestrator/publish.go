package orchestrator

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/pathutil"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const publicationValidationReceiptTTL = 60 * time.Minute

// ValidateProspectiveTreeRequest specifies the workspace, target paths, and verification commands
// used to validate an exact materialized Git tree before feature-branch publication (F-008).
type ValidateProspectiveTreeRequest struct {
	WorkspacePath    string   `json:"workspace_path"`
	Paths            []string `json:"paths,omitempty"`
	VerifyCommandIDs []string `json:"verify_command_ids,omitempty"`
}

// PublishDeliveryCheckRequest passes resolved Git repository and isolated-index context to
// the injected delivery authorizer without introducing an internal/orchestrator -> internal/hook cycle.
type PublishDeliveryCheckRequest struct {
	Action           string // "commit" | "push"
	SessionsDir      string
	WorkDir          string
	GitDir           string
	WorkTree         string
	IndexFile        string
	Ref              string
	RemoteRef        string
	CommitSHA        string
	TreeSHA          string
	OverrideToken    string
	PassTTL          time.Duration
	HumanApprovalTTL time.Duration
	Now              time.Time
}

// PublishDeliveryCheckResult captures the Git delivery gate outcome.
type PublishDeliveryCheckResult struct {
	Allowed bool
	Reason  string
}

// PublishDeliveryAuthorizerFunc evaluates gated commit/push authorization (F-017, INV-1).
type PublishDeliveryAuthorizerFunc func(req PublishDeliveryCheckRequest) PublishDeliveryCheckResult

var (
	defaultPublishDeliveryAuthorizerMu sync.RWMutex
	defaultPublishDeliveryAuthorizerFn PublishDeliveryAuthorizerFunc
)

// RegisterDefaultPublishDeliveryAuthorizer registers the process-default Git delivery
// authorizer (wired by internal/cli using hook.NewAuthorizer).
func RegisterDefaultPublishDeliveryAuthorizer(fn PublishDeliveryAuthorizerFunc) {
	defaultPublishDeliveryAuthorizerMu.Lock()
	defaultPublishDeliveryAuthorizerFn = fn
	defaultPublishDeliveryAuthorizerMu.Unlock()
}

func resolvePublishDeliveryAuthorizer(explicit PublishDeliveryAuthorizerFunc) PublishDeliveryAuthorizerFunc {
	if explicit != nil {
		return explicit
	}
	defaultPublishDeliveryAuthorizerMu.RLock()
	fn := defaultPublishDeliveryAuthorizerFn
	defaultPublishDeliveryAuthorizerMu.RUnlock()
	return fn
}

// PublishFeatureBranchRequest configures optional, explicitly opted-in feature-branch commit and
// single-ref push publication, strictly separate from verify_project (F-002, F-008, F-009, F-015, F-017).
type PublishFeatureBranchRequest struct {
	WorkspacePath      string                        `json:"workspace_path"`
	Branch             string                        `json:"branch,omitempty"`
	CreateBranch       bool                          `json:"create_branch,omitempty"`
	Remote             string                        `json:"remote,omitempty"`
	CommitMessage      string                        `json:"commit_message,omitempty"`
	Commit             bool                          `json:"commit,omitempty"`
	Push               bool                          `json:"push,omitempty"`
	RunChecks          bool                          `json:"run_checks,omitempty"`
	VerifyCommandIDs   []string                      `json:"verify_command_ids,omitempty"`
	Paths              []string                      `json:"paths,omitempty"`
	DryRun             bool                          `json:"dry_run,omitempty"`
	DeliveryAuthorizer PublishDeliveryAuthorizerFunc `json:"-"`
}

// PublishFeatureBranchResult reports the outcome, validation receipt, live-index reconciliation
// summary, and persisted publication record for PublishFeatureBranch.
type PublishFeatureBranchResult struct {
	DryRun              bool                                `json:"dry_run"`
	Branch              string                              `json:"branch"`
	Remote              string                              `json:"remote,omitempty"`
	DestinationRef      string                              `json:"destination_ref,omitempty"`
	BaseHeadSHA         string                              `json:"base_head_sha,omitempty"`
	CommitSHA           string                              `json:"commit_sha,omitempty"`
	TreeSHA             string                              `json:"tree_sha,omitempty"`
	ProspectiveTreeSHA  string                              `json:"prospective_tree_sha,omitempty"`
	ValidationReceipt   *types.PublicationValidationReceipt `json:"validation_receipt,omitempty"`
	Record              *types.PublicationRecord            `json:"record,omitempty"`
	Committed           bool                                `json:"committed"`
	Pushed              bool                                `json:"pushed"`
	LiveIndexReconciled []string                            `json:"live_index_reconciled,omitempty"`
	LiveIndexPreserved  []string                            `json:"live_index_preserved,omitempty"`
	Message             string                              `json:"message,omitempty"`
}

type publishGitContext struct {
	repoRoot   string
	realGitDir string
	repoPrefix string // "" at repo root or "subdir/" with trailing slash
}

type gitTreeIndexEntry struct {
	Present bool
	Mode    string
	OID     string
}

func (s *Service) effectivePublicationStore() *session.PublicationStore {
	if s != nil && s.publicationStore != nil {
		return s.publicationStore
	}
	return session.NewPublicationStore(s.effectiveServiceSessionsDir())
}

func (s *Service) effectiveServiceSessionsDir() string {
	if s != nil && strings.TrimSpace(s.sessionsDir) != "" {
		return s.sessionsDir
	}
	if s != nil && s.store != nil {
		return filepath.Dir(s.store.SessionPath("probe"))
	}
	return session.DefaultSessionsDir()
}

// resolveServiceEffectiveGitPolicy resolves the effective Git policy for Service operations,
// applying the exact same environment variable precedence as config.ResolveEffectiveGitPolicy
// over the in-memory operator config.
func resolveServiceEffectiveGitPolicy(cfg *config.Config) (config.EffectiveGitPolicy, error) {
	rawHookMode := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE"))
	strictEnv := strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"

	if rawHookMode != "" && !strings.EqualFold(rawHookMode, config.GitPolicyModeStrict) && strictEnv {
		return config.EffectiveGitPolicy{}, fmt.Errorf("%w: conflicting CROSSVERIFY_HOOK_MODE and CROSSVERIFY_STRICT_COMMIT_GATE=1; failing closed", config.ErrGitPolicyConflict)
	}
	envMode, err := config.ValidateGitPolicyMode(rawHookMode)
	if err != nil {
		return config.EffectiveGitPolicy{}, fmt.Errorf("%w: invalid CROSSVERIFY_HOOK_MODE: %v; failing closed", config.ErrGitPolicyInvalid, err)
	}
	if envMode == "" && strictEnv {
		envMode = config.GitPolicyModeStrict
	}

	var gp config.GitPolicyConfig
	if cfg != nil {
		if err := config.ValidateGitPolicy(&cfg.GitPolicy); err != nil {
			return config.EffectiveGitPolicy{}, fmt.Errorf("%w: invalid operator git_policy: %v; failing closed", config.ErrGitPolicyInvalid, err)
		}
		gp = cfg.GitPolicy
	}

	mode := config.GitPolicyModeProtected
	if trimmed := strings.ToLower(strings.TrimSpace(gp.Mode)); trimmed != "" {
		mode = trimmed
	}
	if envMode != "" {
		mode = envMode
	}

	var protectedBranches []string
	if rawEnvBranches := strings.TrimSpace(os.Getenv("CROSSVERIFY_PROTECTED_BRANCHES")); rawEnvBranches != "" {
		parts := strings.Split(rawEnvBranches, ",")
		parsed := make([]string, 0, len(parts))
		for _, p := range parts {
			parsed = append(parsed, strings.TrimSpace(p))
		}
		if verr := config.ValidateGitPolicy(&config.GitPolicyConfig{ProtectedBranches: parsed}); verr != nil {
			return config.EffectiveGitPolicy{}, fmt.Errorf("%w: invalid CROSSVERIFY_PROTECTED_BRANCHES: %v; failing closed", config.ErrGitPolicyInvalid, verr)
		}
		protectedBranches = parsed
	} else if len(gp.ProtectedBranches) > 0 {
		protectedBranches = slices.Clone(gp.ProtectedBranches)
	} else {
		protectedBranches = config.DefaultProtectedBranches()
	}

	var passTTL, humanTTL time.Duration
	var passMins, humanMins int
	if rawAge := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); rawAge != "" {
		if n, convErr := strconv.Atoi(rawAge); convErr == nil && n > 0 {
			d := time.Duration(n) * time.Minute
			passTTL = d
			humanTTL = d
			passMins = n
			humanMins = n
		}
	}
	if passTTL == 0 {
		passMins = config.DefaultLegacyPassTTLMinutes
		if mode == config.GitPolicyModeProtected {
			passMins = config.DefaultProtectedPassTTLMinutes
		}
		if gp.PassTTLMinutes > 0 {
			passMins = gp.PassTTLMinutes
		}
		humanMins = config.DefaultHumanApprovalTTLMinutes
		if gp.HumanApprovalTTLMinutes > 0 {
			humanMins = gp.HumanApprovalTTLMinutes
		}
		passTTL = time.Duration(passMins) * time.Minute
		humanTTL = time.Duration(humanMins) * time.Minute
	}

	gateForcePush := gp.GateNonProtectedForcePush
	gateDeletes := gp.GateNonProtectedDeletes
	if mode == config.GitPolicyModeStrict {
		gateForcePush = true
		gateDeletes = true
	}

	return config.EffectiveGitPolicy{
		GitPolicyConfig: config.GitPolicyConfig{
			Mode:                      mode,
			ProtectedBranches:         protectedBranches,
			ProtectedRefPatterns:      slices.Clone(gp.ProtectedRefPatterns),
			PassTTLMinutes:            passMins,
			HumanApprovalTTLMinutes:   humanMins,
			GateNonProtectedForcePush: gateForcePush,
			GateNonProtectedDeletes:   gateDeletes,
			AutoCommitFeatureBranches: gp.AutoCommitFeatureBranches,
			AutoPushFeatureBranches:   gp.AutoPushFeatureBranches,
			AllowedRemoteNames:        slices.Clone(gp.AllowedRemoteNames),
			AllowedBranchPatterns:     slices.Clone(gp.AllowedBranchPatterns),
		},
		PassTTL:      passTTL,
		HumanTTL:     humanTTL,
		ConfigSource: "service_config",
	}, nil
}

func resolvePublishGitContext(ctx context.Context, wsNativePath string) (publishGitContext, error) {
	topOut, topErr, topCode, err := sandbox.RunHardenedGit(ctx, wsNativePath, "rev-parse", "--show-toplevel")
	if err != nil {
		return publishGitContext{}, fmt.Errorf("resolve git repository root: %w", err)
	}
	if topCode != 0 {
		return publishGitContext{}, fmt.Errorf("workspace %q is not inside a Git repository: %s", wsNativePath, strings.TrimSpace(topErr))
	}
	repoRoot := filepath.Clean(filepath.FromSlash(strings.TrimSpace(topOut)))
	if evalRoot, eerr := filepath.EvalSymlinks(repoRoot); eerr == nil {
		repoRoot = filepath.Clean(evalRoot)
	}

	gdOut, gdErr, gdCode, err := sandbox.RunHardenedGit(ctx, wsNativePath, "rev-parse", "--absolute-git-dir")
	if err != nil {
		return publishGitContext{}, fmt.Errorf("resolve git metadata directory: %w", err)
	}
	if gdCode != 0 {
		return publishGitContext{}, fmt.Errorf("resolve git metadata directory failed (exit %d): %s", gdCode, strings.TrimSpace(gdErr))
	}
	realGitDir := filepath.Clean(filepath.FromSlash(strings.TrimSpace(gdOut)))
	if evalGD, eerr := filepath.EvalSymlinks(realGitDir); eerr == nil {
		realGitDir = filepath.Clean(evalGD)
	}

	prefOut, prefErr, prefCode, err := sandbox.RunHardenedGit(ctx, wsNativePath, "rev-parse", "--show-prefix")
	if err != nil {
		return publishGitContext{}, fmt.Errorf("resolve git workspace prefix: %w", err)
	}
	if prefCode != 0 {
		return publishGitContext{}, fmt.Errorf("resolve git workspace prefix failed (exit %d): %s", prefCode, strings.TrimSpace(prefErr))
	}
	prefix := strings.TrimRight(prefOut, "\r\n")
	if runtime.GOOS == "windows" {
		prefix = strings.ReplaceAll(prefix, "\\", "/")
	}
	prefix = strings.TrimPrefix(prefix, "./")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	return publishGitContext{
		repoRoot:   repoRoot,
		realGitDir: realGitDir,
		repoPrefix: prefix,
	}, nil
}

func publishSanitizedGitEnv(indexFile, gitDir, workTree string) []string {
	blocked := map[string]bool{
		"GIT_DIR":                          true,
		"GIT_COMMON_DIR":                   true,
		"GIT_WORK_TREE":                    true,
		"GIT_INDEX_FILE":                   true,
		"GIT_OBJECT_DIRECTORY":             true,
		"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
		"GIT_EXTERNAL_DIFF":                true,
		"GIT_PAGER":                        true,
		"GIT_CONFIG":                       true,
		"GIT_CONFIG_PARAMETERS":            true,
		"GIT_CONFIG_COUNT":                 true,
		"GIT_LITERAL_PATHSPECS":            true,
		"GIT_GLOB_PATHSPECS":               true,
		"GIT_NOGLOB_PATHSPECS":             true,
		"GIT_ICASE_PATHSPECS":              true,
		"GIT_NO_REPLACE_OBJECTS":           true,
	}
	env := make([]string, 0, len(os.Environ())+10)
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		k := strings.ToUpper(kv[:eq])
		if blocked[k] || strings.HasPrefix(k, "GIT_CONFIG_KEY_") || strings.HasPrefix(k, "GIT_CONFIG_VALUE_") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_LITERAL_PATHSPECS=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_PAGER=cat",
	)
	if strings.TrimSpace(gitDir) != "" {
		env = append(env, "GIT_DIR="+gitDir)
	}
	if strings.TrimSpace(workTree) != "" {
		env = append(env, "GIT_WORK_TREE="+workTree)
	}
	if strings.TrimSpace(indexFile) != "" {
		env = append(env, "GIT_INDEX_FILE="+indexFile)
	}
	return env
}

func runPublishGit(ctx context.Context, repoRoot, indexFile, gitDir, workTree string, args ...string) (string, string, int, error) {
	tctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()

	fullArgs := []string{
		"--no-optional-locks",
		"--no-replace-objects",
		"-c", "core.quotepath=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=",
	}
	if gitDir == "" && workTree == "" && repoRoot != "" {
		fullArgs = append(fullArgs, "-C", repoRoot)
	}
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(tctx, "git", fullArgs...)
	if workTree != "" {
		cmd.Dir = workTree
	} else if repoRoot != "" {
		cmd.Dir = repoRoot
	}
	cmd.Env = publishSanitizedGitEnv(indexFile, gitDir, workTree)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return stdout.String(), stderr.String(), exitErr.ExitCode(), nil
		}
		return stdout.String(), stderr.String(), -1, err
	}
	return stdout.String(), stderr.String(), 0, nil
}

func normalizePublishTargetPaths(sb *sandbox.Sandbox, gctx publishGitContext, rawPaths []string) ([]string, error) {
	seen := make(map[string]struct{}, len(rawPaths))
	out := make([]string, 0, len(rawPaths))
	for _, raw := range rawPaths {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			continue
		}
		if strings.HasPrefix(trimmed, "-") || strings.HasPrefix(trimmed, ":") || strings.ContainsRune(trimmed, 0) {
			return nil, fmt.Errorf("invalid publication path %q", raw)
		}
		slashed := strings.ReplaceAll(trimmed, "\\", "/")
		if !filepath.IsAbs(filepath.FromSlash(trimmed)) && (strings.HasPrefix(slashed, "/") || (runtime.GOOS == "windows" && strings.HasPrefix(trimmed, `\`))) {
			return nil, fmt.Errorf("publication path %q escapes workspace root", raw)
		}
		_, relSlash, _, err := pathutil.ResolveWorkspacePath(trimmed, sb.Root(), true)
		if err != nil {
			return nil, fmt.Errorf("invalid publication path %q: %w", raw, err)
		}
		normRel := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(relSlash), "\\", "/")), "./")
		if normRel == "" || normRel == "." || normRel == ".." || strings.HasPrefix(normRel, "../") {
			return nil, fmt.Errorf("publication path %q must reference a file inside the workspace", raw)
		}
		if normRel == ".git" || strings.HasPrefix(normRel, ".git/") {
			return nil, fmt.Errorf("publication path %q must not target .git metadata", raw)
		}
		repoRel := gctx.repoPrefix + normRel
		if _, dup := seen[repoRel]; dup {
			continue
		}
		seen[repoRel] = struct{}{}
		out = append(out, repoRel)
	}
	sort.Strings(out)
	return out, nil
}

func collectDefaultPublishPaths(ctx context.Context, gctx publishGitContext) ([]string, error) {
	out, errOut, code, err := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
	if err != nil {
		return nil, fmt.Errorf("collect workspace status for publication: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git status failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	seen := make(map[string]struct{})
	var paths []string
	addPath := func(raw string) {
		p := strings.TrimPrefix(path.Clean(strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")), "./")
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || p == ".git" || strings.HasPrefix(p, ".git/") {
			return
		}
		if gctx.repoPrefix != "" && !strings.HasPrefix(p, gctx.repoPrefix) {
			return
		}
		if _, dup := seen[p]; dup {
			return
		}
		seen[p] = struct{}{}
		paths = append(paths, p)
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		statusCode, oldPath, newPath, ok := sandbox.ParseGitPorcelainLine(line)
		if !ok || newPath == "" {
			continue
		}
		if (statusCode[0] == 'R' || statusCode[0] == 'C') && oldPath != "" {
			addPath(oldPath)
		}
		addPath(newPath)
	}
	sort.Strings(paths)
	return paths, nil
}

func resolvePublishVerifyCommands(pol *config.ResolvedWorkspacePolicy, requested []string) ([]string, error) {
	if pol == nil || len(pol.TrustedVerifyCommands) == 0 {
		return nil, errors.New("materialized-tree validation requires at least one operator-configured execution_safe verify_command")
	}
	if len(requested) > 0 {
		seen := make(map[string]struct{}, len(requested))
		out := make([]string, 0, len(requested))
		for _, raw := range requested {
			id := strings.TrimSpace(raw)
			if id == "" {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			spec, ok := pol.TrustedVerifyCommands[id]
			if !ok || len(spec.Cmd) == 0 {
				return nil, fmt.Errorf("verify_command %q is not configured in workspace trusted verify_commands", id)
			}
			if !spec.ExecutionSafe {
				return nil, fmt.Errorf("%w: %s", sandbox.ErrCommandNotExecutionSafe, id)
			}
			seen[id] = struct{}{}
			out = append(out, id)
		}
		if len(out) == 0 {
			return nil, errors.New("materialized-tree validation requires at least one non-empty execution_safe verify_command_id")
		}
		return out, nil
	}

	var safeIDs []string
	for id, spec := range pol.TrustedVerifyCommands {
		if spec.ExecutionSafe && len(spec.Cmd) > 0 {
			safeIDs = append(safeIDs, id)
		}
	}
	sort.Strings(safeIDs)
	if len(safeIDs) == 0 {
		return nil, errors.New("materialized-tree validation requires at least one operator-configured execution_safe verify_command")
	}
	return safeIDs, nil
}

func buildIsolatedProspectiveIndex(
	ctx context.Context,
	gctx publishGitContext,
	baseHeadSHA string,
	targetPaths []string,
	tmpIdxPath string,
) (string, error) {
	// 1. Initialize fresh isolated index from baseHeadSHA (never touching live .git/index).
	_, errOut, code, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot, "read-tree", baseHeadSHA)
	if err != nil {
		return "", fmt.Errorf("git read-tree HEAD into isolated index: %w", err)
	}
	if code != 0 {
		return "", fmt.Errorf("git read-tree %s into isolated index failed (exit %d): %s", baseHeadSHA, code, strings.TrimSpace(errOut))
	}

	// 2. Stage ONLY targetPaths from the live worktree into tmpIdx.
	// Remove deleted paths (including POSIX ENOTDIR when an ancestor directory was replaced by a file)
	// before adding replacement files so directory<->file transitions succeed cleanly on all OSes.
	var pathsToAdd []string
	for _, relSlash := range targetPaths {
		fullPath := filepath.Join(gctx.repoRoot, filepath.FromSlash(relSlash))
		info, lerr := os.Lstat(fullPath)
		if lerr != nil {
			if errors.Is(lerr, os.ErrNotExist) || errors.Is(lerr, syscall.ENOTDIR) {
				_, rmErr, rmCode, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot, "update-index", "--force-remove", "--", relSlash)
				if err != nil {
					return "", fmt.Errorf("remove deleted path %q from isolated index: %w", relSlash, err)
				}
				if rmCode != 0 {
					return "", fmt.Errorf("remove deleted path %q from isolated index failed (exit %d): %s", relSlash, rmCode, strings.TrimSpace(rmErr))
				}
				continue
			}
			return "", fmt.Errorf("stat publication path %q: %w", relSlash, lerr)
		}
		if info.IsDir() {
			return "", fmt.Errorf("publication path %q is a directory; specify file paths", relSlash)
		}
		pathsToAdd = append(pathsToAdd, relSlash)
	}
	for _, relSlash := range pathsToAdd {
		_, addErr, addCode, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot, "update-index", "--add", "--replace", "--", relSlash)
		if err != nil {
			return "", fmt.Errorf("stage path %q into isolated index: %w", relSlash, err)
		}
		if addCode != 0 {
			return "", fmt.Errorf("stage path %q into isolated index failed (exit %d): %s", relSlash, addCode, strings.TrimSpace(addErr))
		}
	}

	// 3. Write prospective tree object strictly from tmpIdx.
	treeOut, treeErr, treeCode, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot, "write-tree")
	if err != nil {
		return "", fmt.Errorf("git write-tree from isolated index: %w", err)
	}
	if treeCode != 0 {
		return "", fmt.Errorf("git write-tree from isolated index failed (exit %d): %s", treeCode, strings.TrimSpace(treeErr))
	}
	treeSHA := strings.TrimSpace(treeOut)
	if treeSHA == "" {
		return "", errors.New("git write-tree returned empty tree SHA")
	}
	return treeSHA, nil
}

func makeRealTempDir(prefix, workspaceRoot string) (string, func(), error) {
	rawDir, err := os.MkdirTemp("", prefix)
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(rawDir) }
	resolved, err := filepath.EvalSymlinks(rawDir)
	if err != nil {
		cleanup()
		return "", nil, fmt.Errorf("resolve temp directory %q: %w", rawDir, err)
	}
	resolved = filepath.Clean(resolved)
	if workspaceRoot != "" && (pathutil.IsWithinCanonicalRoot(workspaceRoot, resolved) || pathutil.IsWithinCanonicalRoot(resolved, workspaceRoot)) {
		cleanup()
		return "", nil, fmt.Errorf("temporary staging directory %q overlaps workspace %q", resolved, workspaceRoot)
	}
	return resolved, func() { _ = os.RemoveAll(resolved) }, nil
}

// ValidateProspectiveTree constructs the exact prospective Git tree in an isolated temporary
// GIT_INDEX_FILE, materializes that exact tree into a fresh StagingDir, runs configured
// execution_safe confined checks inside StagingDir via mandatory autonomy.exec_sandbox_wrapper
// (never against the live mixed worktree and never unconfined), and persists a digest-verified
// PublicationValidationReceipt bound to (BaseHeadSHA, ProspectiveTreeSHA) (F-002, F-008).
func (s *Service) ValidateProspectiveTree(ctx context.Context, req ValidateProspectiveTreeRequest) (*types.PublicationValidationReceipt, error) {
	return s.validateMaterializedTree(ctx, materializedTreeValidationSpec{
		WorkspacePath:    req.WorkspacePath,
		VerifyCommandIDs: req.VerifyCommandIDs,
		CommittedHead:    false,
		Paths:            req.Paths,
	})
}

type materializedTreeValidationSpec struct {
	WorkspacePath    string
	VerifyCommandIDs []string
	CommittedHead    bool
	Paths            []string
}

func validatePublishSandboxWrapper(wrapper []string) ([]string, error) {
	if len(wrapper) == 0 || strings.TrimSpace(wrapper[0]) == "" {
		return nil, errors.New("materialized-tree publication validation requires operator autonomy.exec_sandbox_wrapper to be configured (unconfined test subprocesses are not permitted for publication validation receipts)")
	}
	for i, part := range wrapper {
		if strings.TrimSpace(part) == "" {
			return nil, fmt.Errorf("autonomy.exec_sandbox_wrapper[%d] must not be empty", i)
		}
	}
	return wrapper, nil
}

func (s *Service) validateMaterializedTree(ctx context.Context, spec materializedTreeValidationSpec) (*types.PublicationValidationReceipt, error) {
	if s == nil || s.cfg == nil {
		return nil, errors.New("orchestrator service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wsRaw := strings.TrimSpace(spec.WorkspacePath)
	if wsRaw == "" {
		return nil, errors.New("workspace_path is required")
	}

	wrapper, werr := validatePublishSandboxWrapper(s.cfg.Autonomy.ExecSandboxWrapper)
	if werr != nil {
		return nil, werr
	}

	sessionsDir := s.effectiveServiceSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, sessionsDir); err != nil {
		return nil, err
	}
	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsRaw)
	if err != nil {
		return nil, err
	}
	wsNative := filepath.FromSlash(pol.CanonicalWorkspace)
	sb, err := sandbox.New(wsNative, pol.TrustedVerifyCommands, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}

	cmdIDs, err := resolvePublishVerifyCommands(pol, spec.VerifyCommandIDs)
	if err != nil {
		return nil, err
	}

	gctx, err := resolvePublishGitContext(ctx, wsNative)
	if err != nil {
		return nil, err
	}

	headOut, headErr, headCode, err := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD commit: %w", err)
	}
	if headCode != 0 {
		return nil, fmt.Errorf("repository has no valid HEAD commit: %s", strings.TrimSpace(headErr))
	}
	baseHeadSHA := strings.TrimSpace(headOut)

	tmpRoot, cleanupTmp, err := makeRealTempDir("crossverify-pubval-*", sb.Root())
	if err != nil {
		return nil, fmt.Errorf("create publication validation temp directory: %w", err)
	}
	defer cleanupTmp()

	tmpIdxPath := filepath.Join(tmpRoot, "index")
	var (
		targetPaths        []string
		prospectiveTreeSHA string
	)
	if spec.CommittedHead {
		headTreeOut, headTreeErr, headTreeCode, herr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "rev-parse", "--verify", baseHeadSHA+"^{tree}")
		if herr != nil || headTreeCode != 0 {
			return nil, fmt.Errorf("resolve HEAD tree SHA: %s (%v)", strings.TrimSpace(headTreeErr), herr)
		}
		headTreeSHA := strings.TrimSpace(headTreeOut)
		if headTreeSHA == "" {
			return nil, errors.New("resolve HEAD tree SHA returned empty tree SHA")
		}
		_, rtErr, rtCode, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot, "read-tree", baseHeadSHA)
		if err != nil {
			return nil, fmt.Errorf("git read-tree HEAD into isolated index: %w", err)
		}
		if rtCode != 0 {
			return nil, fmt.Errorf("git read-tree %s into isolated index failed (exit %d): %s", baseHeadSHA, rtCode, strings.TrimSpace(rtErr))
		}
		wtOut, wtErr, wtCode, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot, "write-tree")
		if err != nil {
			return nil, fmt.Errorf("git write-tree committed HEAD index: %w", err)
		}
		if wtCode != 0 {
			return nil, fmt.Errorf("git write-tree committed HEAD index failed (exit %d): %s", wtCode, strings.TrimSpace(wtErr))
		}
		if strings.TrimSpace(wtOut) != headTreeSHA {
			return nil, fmt.Errorf("committed HEAD tree mismatch (got %q, want %q)", strings.TrimSpace(wtOut), headTreeSHA)
		}
		prospectiveTreeSHA = headTreeSHA
	} else {
		if len(spec.Paths) > 0 {
			targetPaths, err = normalizePublishTargetPaths(sb, gctx, spec.Paths)
			if err != nil {
				return nil, err
			}
		} else {
			targetPaths, err = collectDefaultPublishPaths(ctx, gctx)
			if err != nil {
				return nil, err
			}
		}
		prospectiveTreeSHA, err = buildIsolatedProspectiveIndex(ctx, gctx, baseHeadSHA, targetPaths, tmpIdxPath)
		if err != nil {
			return nil, err
		}
	}

	stagingDir := filepath.Join(tmpRoot, "stage")
	stagingTmpDir := filepath.Join(tmpRoot, "tmp")
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return nil, fmt.Errorf("create materialized staging dir: %w", err)
	}
	if err := os.MkdirAll(stagingTmpDir, 0o700); err != nil {
		return nil, fmt.Errorf("create materialized staging tmp dir: %w", err)
	}

	// Materialize the EXACT ProspectiveTreeSHA from tmpIdx into StagingDir (F-008).
	_, coErr, coCode, err := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, stagingDir, "checkout-index", "-a", "-f")
	if err != nil {
		return nil, fmt.Errorf("materialize prospective tree into staging dir: %w", err)
	}
	if coCode != 0 {
		return nil, fmt.Errorf("materialize prospective tree failed (exit %d): %s", coCode, strings.TrimSpace(coErr))
	}

	effectiveStagingDir := stagingDir
	if gctx.repoPrefix != "" {
		effectiveStagingDir = filepath.Join(stagingDir, filepath.FromSlash(strings.TrimSuffix(gctx.repoPrefix, "/")))
		if err := os.MkdirAll(effectiveStagingDir, 0o700); err != nil {
			return nil, fmt.Errorf("prepare nested staging workspace dir: %w", err)
		}
	}

	exitCodes := make(map[string]int, len(cmdIDs))
	for _, cmdID := range cmdIDs {
		res, _, rerr := sb.RunVerifyCommandConfined(ctx, cmdID, sandbox.ConfinedExecOptions{
			StagingDir:           effectiveStagingDir,
			StagingTmpDir:        stagingTmpDir,
			Wrapper:              wrapper,
			AllowUnconfined:      false,
			RequireExecutionSafe: true,
		})
		if rerr != nil {
			return nil, fmt.Errorf("materialized-tree validation command %q failed: %w", cmdID, rerr)
		}
		if res.Status != "executed" || res.ExitCode != 0 {
			detail := strings.TrimSpace(res.Reason)
			if detail == "" {
				detail = strings.TrimSpace(res.Output)
			}
			if len(detail) > 600 {
				detail = detail[:600] + "..."
			}
			detail, _ = sandbox.RedactSecrets(detail)
			return nil, fmt.Errorf("materialized-tree validation command %q failed against prospective tree %s (status=%s, exit_code=%d): %s",
				cmdID, prospectiveTreeSHA[:min(12, len(prospectiveTreeSHA))], res.Status, res.ExitCode, detail)
		}
		exitCodes[cmdID] = res.ExitCode
	}

	now := time.Now().UTC().Round(0)
	pubStore := s.effectivePublicationStore()
	saved, err := pubStore.SaveValidationReceipt(&types.PublicationValidationReceipt{
		SchemaVersion:      types.PublicationValidationSchemaVersion,
		WorkspaceHash:      pol.WorkspaceHash,
		WorkspacePath:      pol.CanonicalWorkspace,
		BaseHeadSHA:        baseHeadSHA,
		ProspectiveTreeSHA: prospectiveTreeSHA,
		ValidatedPaths:     slices.Clone(targetPaths),
		ValidationCommands: slices.Clone(cmdIDs),
		ExitCodes:          exitCodes,
		Confined:           true,
		ConfinementMode:    types.PublicationConfinementSandboxWrapper,
		ValidatedAt:        now,
		ExpiresAt:          now.Add(publicationValidationReceiptTTL),
	})
	if err != nil {
		return nil, fmt.Errorf("persist publication validation receipt: %w", err)
	}
	return saved, nil
}

func parseGitTreeEntriesZ(raw string) (map[string]gitTreeIndexEntry, error) {
	entries := make(map[string]gitTreeIndexEntry)
	for _, rec := range bytes.Split([]byte(raw), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 {
			return nil, fmt.Errorf("malformed git ls-tree record %q", string(rec))
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) < 3 {
			return nil, fmt.Errorf("malformed git ls-tree metadata %q", string(rec[:tab]))
		}
		p := filepath.ToSlash(string(rec[tab+1:]))
		entries[p] = gitTreeIndexEntry{
			Present: true,
			Mode:    meta[0],
			OID:     meta[2],
		}
	}
	return entries, nil
}

func parseGitStageEntriesZ(raw string) (map[string]gitTreeIndexEntry, error) {
	entries := make(map[string]gitTreeIndexEntry)
	for _, rec := range bytes.Split([]byte(raw), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 {
			return nil, fmt.Errorf("malformed git ls-files --stage record %q", string(rec))
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) < 3 {
			return nil, fmt.Errorf("malformed git ls-files --stage metadata %q", string(rec[:tab]))
		}
		if meta[2] != "0" {
			// Unmerged conflict entry: mark as non-matching sentinel so live index is preserved untouched.
			p := filepath.ToSlash(string(rec[tab+1:]))
			entries[p] = gitTreeIndexEntry{
				Present: true,
				Mode:    meta[0] + ":stage" + meta[2],
				OID:     meta[1],
			}
			continue
		}
		p := filepath.ToSlash(string(rec[tab+1:]))
		entries[p] = gitTreeIndexEntry{
			Present: true,
			Mode:    meta[0],
			OID:     meta[1],
		}
	}
	return entries, nil
}

func snapshotTreeEntries(ctx context.Context, gctx publishGitContext, treeish string) (map[string]gitTreeIndexEntry, error) {
	out, errOut, code, err := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "ls-tree", "-r", "-z", treeish)
	if err != nil {
		return nil, fmt.Errorf("git ls-tree %s: %w", treeish, err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git ls-tree %s failed (exit %d): %s", treeish, code, strings.TrimSpace(errOut))
	}
	return parseGitTreeEntriesZ(out)
}

func resolveLiveIndexPath(gctx publishGitContext) (string, error) {
	if raw := strings.TrimSpace(os.Getenv("GIT_INDEX_FILE")); raw != "" {
		abs, err := filepath.Abs(filepath.FromSlash(raw))
		if err != nil {
			return "", fmt.Errorf("resolve GIT_INDEX_FILE %q: %w", raw, err)
		}
		return filepath.Clean(abs), nil
	}
	return filepath.Join(gctx.realGitDir, "index"), nil
}

func snapshotLiveIndexEntries(ctx context.Context, gctx publishGitContext, liveIndexPath string) (map[string]gitTreeIndexEntry, error) {
	out, errOut, code, err := sandbox.RunHardenedGitWithIndex(ctx, gctx.repoRoot, liveIndexPath, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, fmt.Errorf("git ls-files --stage: %w", err)
	}
	if code != 0 {
		return nil, fmt.Errorf("git ls-files --stage failed (exit %d): %s", code, strings.TrimSpace(errOut))
	}
	return parseGitStageEntriesZ(out)
}

type liveIndexReconcileUpdate struct {
	Path  string
	Entry gitTreeIndexEntry
}

type liveIndexReconcilePlan struct {
	Removals   []string
	Additions  []liveIndexReconcileUpdate
	Reconciled []string
	Preserved  []string
}

func (p *liveIndexReconcilePlan) needsInstall() bool {
	return p != nil && (len(p.Removals) > 0 || len(p.Additions) > 0)
}

func buildLiveIndexReconcilePlan(
	publishedPaths []string,
	baseEntries, liveEntries, pubEntries map[string]gitTreeIndexEntry,
) (*liveIndexReconcilePlan, error) {
	plan := &liveIndexReconcilePlan{}
	removedSet := make(map[string]bool)
	updatedSet := make(map[string]bool)

	for _, p := range publishedPaths {
		baseE := baseEntries[p]
		liveE := liveEntries[p]
		pubE := pubEntries[p]
		if liveE == baseE {
			if liveE != pubE {
				if pubE.Present {
					plan.Additions = append(plan.Additions, liveIndexReconcileUpdate{Path: p, Entry: pubE})
					updatedSet[p] = true
				} else {
					plan.Removals = append(plan.Removals, p)
					removedSet[p] = true
				}
				plan.Reconciled = append(plan.Reconciled, p)
			}
		} else if liveE != pubE {
			plan.Preserved = append(plan.Preserved, p)
		}
	}

	if !plan.needsInstall() {
		return plan, nil
	}

	surviving := make(map[string]bool, len(liveEntries))
	for k, v := range liveEntries {
		if !v.Present || removedSet[k] || updatedSet[k] {
			continue
		}
		surviving[k] = true
	}

	for _, add := range plan.Additions {
		cur := add.Path
		for {
			slash := strings.LastIndexByte(cur, '/')
			if slash <= 0 {
				break
			}
			anc := cur[:slash]
			if surviving[anc] {
				return nil, fmt.Errorf("live index reconciliation conflict: cannot publish %q while preserved staged file %q exists at ancestor path", add.Path, anc)
			}
			cur = anc
		}
		prefix := add.Path + "/"
		var descConflicts []string
		for k := range surviving {
			if strings.HasPrefix(k, prefix) {
				descConflicts = append(descConflicts, k)
			}
		}
		if len(descConflicts) > 0 {
			sort.Strings(descConflicts)
			return nil, fmt.Errorf("live index reconciliation conflict: cannot publish %q while preserved staged entry %q exists beneath it", add.Path, descConflicts[0])
		}
	}

	return plan, nil
}

func copyRegularFile0600(src, dst string) error {
	fi, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular index file %q", src)
	}
	if fi.Size() == 0 {
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	return out.Close()
}

func prepareReconciledIndexFile(
	ctx context.Context,
	gctx publishGitContext,
	liveIndexPath, preparedIdxPath string,
	plan *liveIndexReconcilePlan,
) error {
	if !plan.needsInstall() {
		return nil
	}
	if err := copyRegularFile0600(liveIndexPath, preparedIdxPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("copy live index for pre-verified reconciliation: %w", err)
	}

	// Apply removals BEFORE additions so file<->directory replacements within publishedPaths succeed cleanly.
	const batchSize = 50
	for i := 0; i < len(plan.Removals); i += batchSize {
		end := min(i+batchSize, len(plan.Removals))
		args := append([]string{"update-index", "--force-remove", "--"}, plan.Removals[i:end]...)
		_, uiErr, uiCode, uierr := runPublishGit(ctx, gctx.repoRoot, preparedIdxPath, gctx.realGitDir, gctx.repoRoot, args...)
		if uierr != nil || uiCode != 0 {
			return fmt.Errorf("prepare reconciled live index deletions %v failed (exit %d): %s (%v)",
				plan.Removals[i:end], uiCode, strings.TrimSpace(uiErr), uierr)
		}
	}

	for _, add := range plan.Additions {
		_, uiErr, uiCode, uierr := runPublishGit(ctx, gctx.repoRoot, preparedIdxPath, gctx.realGitDir, gctx.repoRoot,
			"update-index", "--add", "--cacheinfo", add.Entry.Mode, add.Entry.OID, add.Path)
		if uierr != nil || uiCode != 0 {
			return fmt.Errorf("prepare reconciled live index entry %q failed (exit %d): %s (%v)",
				add.Path, uiCode, strings.TrimSpace(uiErr), uierr)
		}
	}
	return nil
}

var publishRenameIndexHook = os.Rename

type liveIndexLock struct {
	liveIndexPath string
	lockPath      string
	file          *os.File
	consumed      bool
}

func acquireLiveIndexLock(liveIndexPath string) (*liveIndexLock, error) {
	if fi, err := os.Lstat(liveIndexPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return nil, fmt.Errorf("refusing to use non-regular live index %q", liveIndexPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("stat live index %q: %w", liveIndexPath, err)
	}
	if err := os.MkdirAll(filepath.Dir(liveIndexPath), 0o755); err != nil {
		return nil, fmt.Errorf("ensure live index directory: %w", err)
	}

	lockPath := liveIndexPath + ".lock"
	lockFile, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("acquire Git index lock %q: %w", lockPath, err)
	}
	return &liveIndexLock{
		liveIndexPath: liveIndexPath,
		lockPath:      lockPath,
		file:          lockFile,
	}, nil
}

func (l *liveIndexLock) closeHandle() error {
	if l == nil || l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func (l *liveIndexLock) release() {
	if l == nil {
		return
	}
	_ = l.closeHandle()
	if !l.consumed {
		_ = os.Remove(l.lockPath)
		l.consumed = true
	}
}

func (l *liveIndexLock) stagePreparedFile(preparedIdxPath string) error {
	if l == nil {
		return errors.New("live index lock is nil")
	}
	if l.file == nil {
		return fmt.Errorf("live index lock %q is not open", l.lockPath)
	}
	src, err := os.Open(preparedIdxPath)
	if err != nil {
		return fmt.Errorf("open prepared index %q: %w", preparedIdxPath, err)
	}
	defer src.Close()

	if _, err := io.Copy(l.file, src); err != nil {
		return fmt.Errorf("write Git index lock %q: %w", l.lockPath, err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("sync Git index lock %q: %w", l.lockPath, err)
	}
	// Close handle before ref advancement/rename (required on Windows while keeping .lock on disk).
	if err := l.closeHandle(); err != nil {
		return fmt.Errorf("close Git index lock %q: %w", l.lockPath, err)
	}
	return nil
}

func (l *liveIndexLock) installPrepared(
	ctx context.Context,
	gctx publishGitContext,
	refreshUpdates []liveIndexReconcileUpdate,
) error {
	if l == nil {
		return errors.New("live index lock is nil")
	}
	if err := l.closeHandle(); err != nil {
		return fmt.Errorf("close Git index lock %q: %w", l.lockPath, err)
	}
	if fi, err := os.Lstat(l.liveIndexPath); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite non-regular live index %q", l.liveIndexPath)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("stat live index %q: %w", l.liveIndexPath, err)
	}

	if err := publishRenameIndexHook(l.lockPath, l.liveIndexPath); err != nil {
		return fmt.Errorf("install live index %q: %w", l.liveIndexPath, err)
	}
	l.consumed = true

	// Best-effort stat refresh so unchanged worktree matches reconciled cacheinfo without modifying content/mode.
	const batchSize = 50
	for i := 0; i < len(refreshUpdates); i += batchSize {
		end := min(i+batchSize, len(refreshUpdates))
		args := make([]string, 0, 4+(end-i))
		args = append(args, "update-index", "-q", "--refresh", "--")
		for _, upd := range refreshUpdates[i:end] {
			args = append(args, upd.Path)
		}
		_, _, _, _ = runPublishGit(ctx, gctx.repoRoot, l.liveIndexPath, gctx.realGitDir, gctx.repoRoot, args...)
	}
	return nil
}

func validateTargetBranchName(ctx context.Context, repoRoot, rawBranch string) (string, error) {
	b := strings.TrimSpace(rawBranch)
	if b == "" {
		return "", errors.New("branch name is empty")
	}
	if strings.ContainsRune(b, 0) || strings.HasPrefix(b, "-") || strings.ContainsAny(b, " \t\r\n:") {
		return "", fmt.Errorf("invalid branch name %q", rawBranch)
	}
	if strings.HasPrefix(b, "refs/") {
		if !strings.HasPrefix(b, "refs/heads/") {
			return "", fmt.Errorf("publication branch %q must target refs/heads/* (non-branch refs are forbidden)", rawBranch)
		}
		b = strings.TrimPrefix(b, "refs/heads/")
	}
	if b == "" {
		return "", fmt.Errorf("invalid branch name %q", rawBranch)
	}
	_, errOut, code, err := sandbox.RunHardenedGit(ctx, repoRoot, "check-ref-format", "--branch", b)
	if err != nil {
		return "", fmt.Errorf("validate branch name %q: %w", b, err)
	}
	if code != 0 {
		return "", fmt.Errorf("invalid Git branch name %q: %s", b, strings.TrimSpace(errOut))
	}
	return b, nil
}

func isValidGitHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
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

// PublishFeatureBranch performs explicitly opted-in, materialized-tree-validated feature-branch
// commit and/or single-ref push publication with isolated-index Git policy gating, full
// (present, mode, oid) live-index reconciliation, and unconditional protected-ref enforcement
// across all git_policy modes (F-002, F-008, F-009, F-015, F-017, INV-1).
func (s *Service) PublishFeatureBranch(ctx context.Context, req PublishFeatureBranchRequest) (*PublishFeatureBranchResult, error) {
	if s == nil || s.cfg == nil {
		return nil, errors.New("orchestrator service is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !req.Commit && !req.Push {
		return nil, errors.New("at least one of commit or push must be enabled for publication")
	}
	wsRaw := strings.TrimSpace(req.WorkspacePath)
	if wsRaw == "" {
		return nil, errors.New("workspace_path is required")
	}

	sessionsDir := s.effectiveServiceSessionsDir()
	if err := config.ValidateNoWorkspaceStoreOverlap(wsRaw, sessionsDir); err != nil {
		return nil, err
	}
	pol, err := config.ResolveWorkspacePolicyStrict(s.cfg, wsRaw)
	if err != nil {
		return nil, err
	}
	wsNative := filepath.FromSlash(pol.CanonicalWorkspace)
	sb, err := sandbox.New(wsNative, pol.TrustedVerifyCommands, pol.DenyGlobs)
	if err != nil {
		return nil, err
	}

	effPolicy, err := resolveServiceEffectiveGitPolicy(s.cfg)
	if err != nil {
		return nil, err
	}

	// 1. Explicit opt-in enforcement (fail closed by default).
	if req.Commit && !effPolicy.AutoCommitFeatureBranches {
		return nil, errors.New("feature-branch commit publication is disabled by default; set git_policy.auto_commit_feature_branches: true and configure git_policy.allowed_branch_patterns in operator global config.yaml")
	}
	if req.Push && !effPolicy.AutoPushFeatureBranches {
		return nil, errors.New("feature-branch push publication is disabled by default; set git_policy.auto_push_feature_branches: true, git_policy.allowed_remote_names, and git_policy.allowed_branch_patterns in operator global config.yaml")
	}

	gctx, err := resolvePublishGitContext(ctx, wsNative)
	if err != nil {
		return nil, err
	}

	headOut, headErr, headCode, err := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil {
		return nil, fmt.Errorf("resolve HEAD commit: %w", err)
	}
	if headCode != 0 {
		return nil, fmt.Errorf("repository has no valid HEAD commit: %s", strings.TrimSpace(headErr))
	}
	curHead := strings.TrimSpace(headOut)

	headTreeOut, headTreeErr, headTreeCode, herr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "rev-parse", "--verify", curHead+"^{tree}")
	if herr != nil || headTreeCode != 0 {
		return nil, fmt.Errorf("resolve HEAD tree SHA: %s (%v)", strings.TrimSpace(headTreeErr), herr)
	}
	headTreeSHA := strings.TrimSpace(headTreeOut)
	if headTreeSHA == "" {
		return nil, errors.New("resolve HEAD tree SHA returned empty tree SHA")
	}

	// 2. Branch & unconditional protected-ref / allowlist validation (F-009).
	currentBranch := ""
	capturedHeadFullRef := ""
	fullSymOut, _, fullSymCode, fullSymErr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "symbolic-ref", "--quiet", "HEAD")
	if fullSymErr == nil && fullSymCode == 0 {
		capturedHeadFullRef = strings.TrimSpace(fullSymOut)
	}
	symOut, _, symCode, err := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err == nil && symCode == 0 {
		currentBranch = strings.TrimSpace(symOut)
	}
	if currentBranch == "" && (!req.CreateBranch || strings.TrimSpace(req.Branch) == "") {
		return nil, errors.New("publication denied on detached HEAD: checkout an allowed feature branch or pass --create-branch --branch <name>")
	}

	targetBranch := currentBranch
	if strings.TrimSpace(req.Branch) != "" {
		validatedBranch, berr := validateTargetBranchName(ctx, gctx.repoRoot, req.Branch)
		if berr != nil {
			return nil, berr
		}
		targetBranch = validatedBranch
	}
	if targetBranch == "" {
		return nil, errors.New("target branch is required")
	}
	destRef := "refs/heads/" + targetBranch

	// Unconditionally enforce protected-ref & branch allowlist in EVERY git_policy.mode (including advisory!) (F-009).
	if config.MatchesProtectedRef(destRef, effPolicy.ProtectedBranches, effPolicy.ProtectedRefPatterns) ||
		config.MatchesProtectedRef(destRef, config.DefaultProtectedBranches(), nil) {
		return nil, fmt.Errorf("publication denied: destination ref %q matches protected branch/ref policy (unconditionally enforced in all git_policy modes including %q)", destRef, effPolicy.Mode)
	}
	if !config.MatchesAllowedBranchPatterns(targetBranch, effPolicy.AllowedBranchPatterns) {
		return nil, fmt.Errorf("publication denied: branch %q does not match operator git_policy.allowed_branch_patterns %v", targetBranch, effPolicy.AllowedBranchPatterns)
	}

	if req.CreateBranch {
		_, _, refCode, refErr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "show-ref", "--verify", "--quiet", destRef)
		if refErr != nil {
			return nil, fmt.Errorf("check branch existence %q: %w", destRef, refErr)
		}
		if refCode == 0 {
			return nil, fmt.Errorf("cannot create branch %q: %s already exists", targetBranch, destRef)
		}
	} else if req.Commit && currentBranch != "" && targetBranch != currentBranch {
		return nil, fmt.Errorf("cannot commit to branch %q while checked out on %q without create_branch=true", targetBranch, currentBranch)
	}

	// Remote allowlist validation when pushing.
	remote := strings.TrimSpace(req.Remote)
	if req.Push {
		if remote == "" {
			if len(effPolicy.AllowedRemoteNames) == 1 {
				remote = strings.TrimSpace(effPolicy.AllowedRemoteNames[0])
			} else if slices.Contains(effPolicy.AllowedRemoteNames, "origin") {
				remote = "origin"
			} else {
				return nil, errors.New("push publication requires an explicit remote listed in git_policy.allowed_remote_names")
			}
		}
		if strings.ContainsAny(remote, " \t\r\n/\\") || strings.Contains(remote, "..") || strings.HasPrefix(remote, "-") {
			return nil, fmt.Errorf("invalid push remote name %q", remote)
		}
		if !slices.Contains(effPolicy.AllowedRemoteNames, remote) {
			return nil, fmt.Errorf("publication denied: remote %q is not listed in operator git_policy.allowed_remote_names %v", remote, effPolicy.AllowedRemoteNames)
		}
		_, remErr, remCode, rerr := runPublishGit(ctx, gctx.repoRoot, "", "", "", "remote", "get-url", "--", remote)
		if rerr != nil {
			return nil, fmt.Errorf("verify git remote %q: %w", remote, rerr)
		}
		if remCode != 0 {
			return nil, fmt.Errorf("git remote %q is not configured in repository: %s", remote, strings.TrimSpace(remErr))
		}
	}

	now := time.Now().UTC().Round(0)
	pubStore := s.effectivePublicationStore()

	// 3. Materialized-tree validation receipt check & isolated-index tree verification (F-001, F-002, F-008).
	var (
		receipt            *types.PublicationValidationReceipt
		publishedPaths     []string
		prospectiveTreeSHA string
		tmpRoot            string
		tmpIdxPath         string
		cleanupIdx         func()
	)
	if req.Commit {
		if req.RunChecks {
			var verr error
			receipt, verr = s.ValidateProspectiveTree(ctx, ValidateProspectiveTreeRequest{
				WorkspacePath:    req.WorkspacePath,
				Paths:            req.Paths,
				VerifyCommandIDs: req.VerifyCommandIDs,
			})
			if verr != nil {
				return nil, verr
			}
		} else {
			loaded, lerr := pubStore.LoadValidationReceiptArtifactFree(pol.WorkspaceHash)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					return nil, errors.New("missing materialized-tree validation receipt; run ValidateProspectiveTree or pass run_checks=true before committing")
				}
				return nil, fmt.Errorf("load publication validation receipt: %w", lerr)
			}
			if verr := session.VerifyPublicationValidationReceipt(loaded, pol.WorkspaceHash, now); verr != nil {
				return nil, fmt.Errorf("publication validation receipt invalid or expired: %w", verr)
			}
			receipt = loaded
		}

		if len(req.Paths) > 0 {
			normReqPaths, perr := normalizePublishTargetPaths(sb, gctx, req.Paths)
			if perr != nil {
				return nil, perr
			}
			sortedReceiptPaths := slices.Clone(receipt.ValidatedPaths)
			sort.Strings(sortedReceiptPaths)
			if !slices.Equal(normReqPaths, sortedReceiptPaths) {
				return nil, fmt.Errorf("requested publication paths %v do not match validated receipt paths %v; re-run validation", normReqPaths, sortedReceiptPaths)
			}
			publishedPaths = normReqPaths
		} else {
			publishedPaths = slices.Clone(receipt.ValidatedPaths)
			sort.Strings(publishedPaths)
		}

		var terr error
		tmpRoot, cleanupIdx, terr = makeRealTempDir("crossverify-pubidx-*", sb.Root())
		if terr != nil {
			return nil, fmt.Errorf("create isolated publication index dir: %w", terr)
		}
		defer cleanupIdx()

		tmpIdxPath = filepath.Join(tmpRoot, "index")
		actualTreeSHA, berr := buildIsolatedProspectiveIndex(ctx, gctx, curHead, publishedPaths, tmpIdxPath)
		if berr != nil {
			return nil, berr
		}
		if curHead != receipt.BaseHeadSHA {
			return nil, fmt.Errorf("HEAD moved since validation receipt (%s != %s); re-run materialized-tree validation",
				curHead[:min(12, len(curHead))], receipt.BaseHeadSHA[:min(12, len(receipt.BaseHeadSHA))])
		}
		if actualTreeSHA != receipt.ProspectiveTreeSHA {
			return nil, fmt.Errorf("prospective tree diverged from validated receipt (%s != %s); re-run materialized-tree validation",
				actualTreeSHA[:min(12, len(actualTreeSHA))], receipt.ProspectiveTreeSHA[:min(12, len(receipt.ProspectiveTreeSHA))])
		}
		if headTreeSHA == actualTreeSHA {
			return nil, errors.New("nothing to commit: prospective tree is identical to current HEAD")
		}
		prospectiveTreeSHA = actualTreeSHA

		// 4. Isolated-index gated commit authorization (F-017, INV-1).
		commitGated := effPolicy.Mode == config.GitPolicyModeStrict ||
			(effPolicy.Mode != config.GitPolicyModeAdvisory &&
				config.MatchesProtectedRef(destRef, effPolicy.ProtectedBranches, effPolicy.ProtectedRefPatterns))
		if commitGated {
			authFn := resolvePublishDeliveryAuthorizer(req.DeliveryAuthorizer)
			if authFn == nil {
				return nil, fmt.Errorf("publication commit blocked by Git policy (%s): Git delivery authorizer is not configured", effPolicy.Mode)
			}
			dec := authFn(PublishDeliveryCheckRequest{
				Action:           "commit",
				SessionsDir:      sessionsDir,
				WorkDir:          gctx.repoRoot,
				GitDir:           gctx.realGitDir,
				WorkTree:         gctx.repoRoot,
				IndexFile:        tmpIdxPath,
				OverrideToken:    strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
				PassTTL:          effPolicy.PassTTL,
				HumanApprovalTTL: effPolicy.HumanTTL,
				Now:              now,
			})
			if !dec.Allowed {
				return nil, fmt.Errorf("publication commit blocked by Git policy (%s): %s", effPolicy.Mode, dec.Reason)
			}
		}
	} else {
		// Push-only publication (F-001): validate committed curHead^{tree} (NEVER dirty worktree),
		// or verify an existing confined receipt whose ProspectiveTreeSHA matches headTreeSHA!
		if req.RunChecks {
			var verr error
			receipt, verr = s.validateMaterializedTree(ctx, materializedTreeValidationSpec{
				WorkspacePath:    req.WorkspacePath,
				VerifyCommandIDs: req.VerifyCommandIDs,
				CommittedHead:    true,
			})
			if verr != nil {
				return nil, verr
			}
			if receipt.BaseHeadSHA != curHead || receipt.ProspectiveTreeSHA != headTreeSHA {
				return nil, fmt.Errorf("HEAD moved during committed-tree validation (%s/%s != %s/%s)",
					receipt.BaseHeadSHA[:min(12, len(receipt.BaseHeadSHA))],
					receipt.ProspectiveTreeSHA[:min(12, len(receipt.ProspectiveTreeSHA))],
					curHead[:min(12, len(curHead))],
					headTreeSHA[:min(12, len(headTreeSHA))])
			}
		} else {
			loaded, lerr := pubStore.LoadValidationReceiptArtifactFree(pol.WorkspaceHash)
			if lerr != nil {
				if errors.Is(lerr, os.ErrNotExist) {
					return nil, fmt.Errorf("missing materialized-tree validation receipt for HEAD tree %s; pass run_checks=true to validate committed HEAD before pushing",
						headTreeSHA[:min(12, len(headTreeSHA))])
				}
				return nil, fmt.Errorf("load publication validation receipt: %w", lerr)
			}
			if verr := session.VerifyPublicationValidationReceipt(loaded, pol.WorkspaceHash, now); verr != nil {
				return nil, fmt.Errorf("publication validation receipt invalid or expired: %w", verr)
			}
			if loaded.ProspectiveTreeSHA != headTreeSHA {
				return nil, fmt.Errorf("validation receipt prospective tree %s does not match current HEAD tree %s; pass run_checks=true to validate committed HEAD before pushing",
					loaded.ProspectiveTreeSHA[:min(12, len(loaded.ProspectiveTreeSHA))],
					headTreeSHA[:min(12, len(headTreeSHA))])
			}
			receipt = loaded
		}
		prospectiveTreeSHA = headTreeSHA
	}

	// 5. Dry-run preview (zero branch/commit/push mutations).
	if req.DryRun {
		return &PublishFeatureBranchResult{
			DryRun:             true,
			Branch:             targetBranch,
			Remote:             remote,
			DestinationRef:     destRef,
			BaseHeadSHA:        curHead,
			TreeSHA:            prospectiveTreeSHA,
			ProspectiveTreeSHA: prospectiveTreeSHA,
			ValidationReceipt:  types.ClonePublicationValidationReceipt(receipt),
			Committed:          false,
			Pushed:             false,
			Message:            fmt.Sprintf("dry-run passed for %s (commit=%t, push=%t)", destRef, req.Commit, req.Push),
		}, nil
	}

	persistPublicationResult := func(committedState, pushedState bool, liveReconciled, livePreserved []string, commitSHA, treeSHA, msg string, extraRecovery ...string) (*PublishFeatureBranchResult, error) {
		var recoveryCmds []string
		if committedState {
			recoveryCmds = []string{
				"git reset --soft HEAD~1",
				fmt.Sprintf("git revert %s", commitSHA),
			}
		} else {
			recoveryCmds = []string{
				fmt.Sprintf("git revert %s", commitSHA),
			}
		}
		recoveryCmds = append(recoveryCmds, extraRecovery...)
		pubRec := &types.PublicationRecord{
			SchemaVersion:    types.PublicationRecordSchemaVersion,
			WorkspaceHash:    pol.WorkspaceHash,
			WorkspacePath:    pol.CanonicalWorkspace,
			Branch:           targetBranch,
			Remote:           remote,
			DestinationRef:   destRef,
			CommitSHA:        commitSHA,
			TreeSHA:          treeSHA,
			Committed:        committedState,
			Pushed:           pushedState,
			RecoveryCommands: recoveryCmds,
			PublishedAt:      now,
		}
		if receipt != nil {
			pubRec.ValidationReceiptID = receipt.ReceiptID
			pubRec.ValidationReceiptDigest = receipt.RecordDigest
		}
		savedRec, saveErr := pubStore.SavePublicationRecord(pubRec)
		res := &PublishFeatureBranchResult{
			DryRun:              false,
			Branch:              targetBranch,
			Remote:              remote,
			DestinationRef:      destRef,
			BaseHeadSHA:         curHead,
			CommitSHA:           commitSHA,
			TreeSHA:             treeSHA,
			ProspectiveTreeSHA:  treeSHA,
			ValidationReceipt:   types.ClonePublicationValidationReceipt(receipt),
			Record:              savedRec,
			Committed:           committedState,
			Pushed:              pushedState,
			LiveIndexReconciled: liveReconciled,
			LiveIndexPreserved:  livePreserved,
			Message:             msg,
		}
		return res, saveErr
	}

	authorizePush := func(commitOID, treeOID string) error {
		pushGated := effPolicy.Mode == config.GitPolicyModeStrict ||
			effPolicy.Mode == config.GitPolicyModeLegacy ||
			(effPolicy.Mode != config.GitPolicyModeAdvisory &&
				config.MatchesProtectedRef(destRef, effPolicy.ProtectedBranches, effPolicy.ProtectedRefPatterns))
		if pushGated {
			authFn := resolvePublishDeliveryAuthorizer(req.DeliveryAuthorizer)
			if authFn == nil {
				return fmt.Errorf("publication push blocked by Git policy (%s): Git delivery authorizer is not configured", effPolicy.Mode)
			}
			dec := authFn(PublishDeliveryCheckRequest{
				Action:           "push",
				SessionsDir:      sessionsDir,
				WorkDir:          gctx.repoRoot,
				GitDir:           gctx.realGitDir,
				WorkTree:         gctx.repoRoot,
				Ref:              destRef,
				RemoteRef:        destRef,
				CommitSHA:        commitOID,
				TreeSHA:          treeOID,
				OverrideToken:    strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
				PassTTL:          effPolicy.PassTTL,
				HumanApprovalTTL: effPolicy.HumanTTL,
				Now:              now,
			})
			if !dec.Allowed {
				return fmt.Errorf("publication push blocked by Git policy (%s): %s", effPolicy.Mode, dec.Reason)
			}
		}
		if !isValidGitHexOID(commitOID) || !strings.HasPrefix(destRef, "refs/heads/") || strings.ContainsAny(destRef, ":* \t\r\n") {
			return fmt.Errorf("refusing malformed push refspec %q:%q", commitOID, destRef)
		}
		return nil
	}

	commitSHA := curHead
	treeSHA := prospectiveTreeSHA
	committed := false
	var liveReconciled, livePreserved []string

	// 6 & 7. Acquire Git live-index .lock BEFORE snapshotting liveEntries, snapshot & prepare
	// reconciled index while locked, create exact-tree commit, advance ref, and atomically
	// install reconciled index (Batch 3 F-003, F-015).
	if req.Commit {
		if partialRes, err := func() (*PublishFeatureBranchResult, error) {
			liveIndexPath, lperr := resolveLiveIndexPath(gctx)
			if lperr != nil {
				return nil, lperr
			}
			idxLock, lockErr := acquireLiveIndexLock(liveIndexPath)
			if lockErr != nil {
				return nil, lockErr
			}
			defer idxLock.release()

			// Re-verify checked-out HEAD ref/detached state AND commit while holding the live-index lock
			// so a branch switch during validation cannot reconcile the wrong checkout (Batch 3 F-009).
			if herr := verifyLockedHeadIdentity(ctx, gctx, curHead, capturedHeadFullRef); herr != nil {
				return nil, herr
			}

			baseEntries, berr := snapshotTreeEntries(ctx, gctx, curHead)
			if berr != nil {
				return nil, fmt.Errorf("snapshot HEAD tree entries: %w", berr)
			}
			liveEntries, lerr := snapshotLiveIndexEntries(ctx, gctx, liveIndexPath)
			if lerr != nil {
				return nil, fmt.Errorf("snapshot live index entries: %w", lerr)
			}
			pubEntries, perr := snapshotTreeEntries(ctx, gctx, prospectiveTreeSHA)
			if perr != nil {
				return nil, fmt.Errorf("snapshot prospective tree entries: %w", perr)
			}

			reconcilePlan, rerr := buildLiveIndexReconcilePlan(publishedPaths, baseEntries, liveEntries, pubEntries)
			if rerr != nil {
				return nil, rerr
			}
			preparedIdxPath := filepath.Join(tmpRoot, "prepared-live-index")
			if reconcilePlan.needsInstall() {
				if perr := prepareReconciledIndexFile(ctx, gctx, liveIndexPath, preparedIdxPath, reconcilePlan); perr != nil {
					return nil, perr
				}
				if serr := idxLock.stagePreparedFile(preparedIdxPath); serr != nil {
					return nil, serr
				}
			} else if cerr := idxLock.closeHandle(); cerr != nil {
				return nil, fmt.Errorf("close Git index lock %q: %w", idxLock.lockPath, cerr)
			}

			msg := strings.TrimSpace(req.CommitMessage)
			if msg == "" {
				msg = fmt.Sprintf("crossverify: publish %s", targetBranch)
			}

			cOut, cErr, cCode, cerr := runPublishGit(ctx, gctx.repoRoot, tmpIdxPath, gctx.realGitDir, gctx.repoRoot,
				"commit-tree", prospectiveTreeSHA, "-p", curHead, "-m", msg)
			if cerr != nil {
				return nil, fmt.Errorf("create commit from prospective tree: %w", cerr)
			}
			if cCode != 0 {
				return nil, fmt.Errorf("git commit-tree failed (exit %d): %s", cCode, strings.TrimSpace(cErr))
			}
			newCommitSHA := strings.TrimSpace(cOut)
			if !isValidGitHexOID(newCommitSHA) {
				return nil, fmt.Errorf("git commit-tree returned invalid commit SHA %q", newCommitSHA)
			}

			// Verify commit tree identity BEFORE advancing any ref.
			verTreeOut, verTreeErr, verTreeCode, verr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "rev-parse", "--verify", newCommitSHA+"^{tree}")
			if verr != nil || verTreeCode != 0 || strings.TrimSpace(verTreeOut) != prospectiveTreeSHA {
				return nil, fmt.Errorf("created commit %s tree mismatch (got %q, want %q, err=%s)",
					newCommitSHA, strings.TrimSpace(verTreeOut), prospectiveTreeSHA, strings.TrimSpace(verTreeErr))
			}

			if req.CreateBranch {
				// Atomically create destRef at newCommitSHA (empty oldval fails if ref already exists).
				_, uErr, uCode, uerr := runPublishGit(ctx, gctx.repoRoot, "", gctx.realGitDir, gctx.repoRoot,
					"update-ref", destRef, newCommitSHA, "")
				if uerr != nil || uCode != 0 {
					return nil, fmt.Errorf("create branch ref %s failed (exit %d): %s (%v)", destRef, uCode, strings.TrimSpace(uErr), uerr)
				}
				commitSHA = newCommitSHA
				treeSHA = prospectiveTreeSHA
				committed = true

				_, sErr, sCode, serr := runPublishGit(ctx, gctx.repoRoot, "", gctx.realGitDir, gctx.repoRoot,
					"symbolic-ref", "HEAD", destRef)
				if serr != nil || sCode != 0 {
					idxLock.release()
					symErr := fmt.Errorf("commit %s created %s, but pointing HEAD failed (exit %d): %s (%v)",
						commitSHA, destRef, sCode, strings.TrimSpace(sErr), serr)
					partialRes, saveErr := persistPublicationResult(true, false, nil, reconcilePlan.Preserved, commitSHA, treeSHA, symErr.Error())
					if saveErr != nil {
						return partialRes, fmt.Errorf("%w (also failed to persist publication record: %v)", symErr, saveErr)
					}
					return partialRes, symErr
				}
			} else {
				// Atomically advance destRef from curHead to newCommitSHA.
				_, uErr, uCode, uerr := runPublishGit(ctx, gctx.repoRoot, "", gctx.realGitDir, gctx.repoRoot,
					"update-ref", destRef, newCommitSHA, curHead)
				if uerr != nil || uCode != 0 {
					return nil, fmt.Errorf("advance branch ref %s failed (exit %d): %s (%v)", destRef, uCode, strings.TrimSpace(uErr), uerr)
				}
				commitSHA = newCommitSHA
				treeSHA = prospectiveTreeSHA
				committed = true
			}

			if reconcilePlan.needsInstall() {
				if ierr := idxLock.installPrepared(ctx, gctx, reconcilePlan.Additions); ierr != nil {
					idxLock.release()
					postErr := fmt.Errorf("commit %s succeeded on %s, but live-index installation failed: %w", commitSHA, destRef, ierr)
					partialRes, saveErr := persistPublicationResult(true, false, nil, reconcilePlan.Preserved, commitSHA, treeSHA, postErr.Error(), "git status")
					if saveErr != nil {
						return partialRes, fmt.Errorf("%w (also failed to persist publication record: %v)", postErr, saveErr)
					}
					return partialRes, postErr
				}
				liveReconciled = reconcilePlan.Reconciled
			} else {
				idxLock.release()
			}
			livePreserved = reconcilePlan.Preserved
			return nil, nil
		}(); err != nil {
			return partialRes, err
		}
	} else {
		if req.Push {
			if perr := authorizePush(commitSHA, treeSHA); perr != nil {
				return nil, perr
			}
		}
		if req.CreateBranch {
			liveIndexPath, lperr := resolveLiveIndexPath(gctx)
			if lperr != nil {
				return nil, lperr
			}
			idxLock, lockErr := acquireLiveIndexLock(liveIndexPath)
			if lockErr != nil {
				return nil, lockErr
			}
			defer idxLock.release()
			if cerr := idxLock.closeHandle(); cerr != nil {
				return nil, fmt.Errorf("close Git index lock %q: %w", idxLock.lockPath, cerr)
			}
			if herr := verifyLockedHeadIdentity(ctx, gctx, curHead, capturedHeadFullRef); herr != nil {
				return nil, herr
			}
			_, uErr, uCode, uerr := runPublishGit(ctx, gctx.repoRoot, "", gctx.realGitDir, gctx.repoRoot,
				"update-ref", destRef, curHead, "")
			if uerr != nil || uCode != 0 {
				return nil, fmt.Errorf("create branch ref %s failed (exit %d): %s (%v)", destRef, uCode, strings.TrimSpace(uErr), uerr)
			}
			_, sErr, sCode, serr := runPublishGit(ctx, gctx.repoRoot, "", gctx.realGitDir, gctx.repoRoot,
				"symbolic-ref", "HEAD", destRef)
			if serr != nil || sCode != 0 {
				return nil, fmt.Errorf("point HEAD to %s failed (exit %d): %s (%v)", destRef, sCode, strings.TrimSpace(sErr), serr)
			}
			idxLock.release()
		}
	}

	// 8. Strictly single-ref push disabling push.followTags, submodule push recursion, and implicit refspecs (F-008, F-009, INV-1).
	pushed := false
	if req.Push {
		if req.Commit {
			if perr := authorizePush(commitSHA, treeSHA); perr != nil {
				postErr := fmt.Errorf("commit %s succeeded on %s, but push failed: %w", commitSHA, destRef, perr)
				partialRes, saveErr := persistPublicationResult(true, false, liveReconciled, livePreserved, commitSHA, treeSHA, postErr.Error())
				if saveErr != nil {
					return partialRes, fmt.Errorf("%w (also failed to persist publication record: %v)", postErr, saveErr)
				}
				return partialRes, postErr
			}
		}

		refspec := commitSHA + ":" + destRef
		_, pErr, pCode, perr := runPublishGit(ctx, gctx.repoRoot, "", "", "",
			"-c", "push.followTags=false",
			"-c", "push.default=nothing",
			"-c", "push.autoSetupRemote=false",
			"-c", "push.recurseSubmodules=no",
			"push", "--no-follow-tags", "--recurse-submodules=no", "--", remote, refspec)
		if perr != nil || pCode != 0 {
			var pushErr error
			if perr != nil {
				pushErr = fmt.Errorf("git push %s %s failed: %w", remote, refspec, perr)
			} else {
				pushErr = fmt.Errorf("git push %s %s failed (exit %d): %s", remote, refspec, pCode, strings.TrimSpace(pErr))
			}
			if committed {
				postErr := fmt.Errorf("commit %s succeeded on %s, but %v", commitSHA, destRef, pushErr)
				partialRes, saveErr := persistPublicationResult(true, false, liveReconciled, livePreserved, commitSHA, treeSHA, postErr.Error())
				if saveErr != nil {
					return partialRes, fmt.Errorf("%w (also failed to persist publication record: %v)", postErr, saveErr)
				}
				return partialRes, postErr
			}
			return nil, pushErr
		}
		pushed = true
	}

	// 9. Persist digest-verified PublicationRecord with exact recovery commands.
	msg := fmt.Sprintf("published %s (commit=%s, committed=%t, pushed=%t)",
		destRef, commitSHA[:min(12, len(commitSHA))], committed, pushed)
	res, saveErr := persistPublicationResult(committed, pushed, liveReconciled, livePreserved, commitSHA, treeSHA, msg)
	if saveErr != nil {
		if committed || pushed {
			return res, fmt.Errorf("publication succeeded (committed=%t, pushed=%t, commit=%s on %s), but persisting publication record failed: %w",
				committed, pushed, commitSHA, destRef, saveErr)
		}
		return nil, fmt.Errorf("persist publication record: %w", saveErr)
	}
	return res, nil
}

func verifyLockedHeadIdentity(ctx context.Context, gctx publishGitContext, expectedHeadSHA, expectedFullRef string) error {
	liveHeadOut, liveHeadErr, liveHeadCode, lherr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "rev-parse", "--verify", "HEAD^{commit}")
	if lherr != nil || liveHeadCode != 0 {
		return fmt.Errorf("re-verify HEAD commit under index lock: %s (%v)", strings.TrimSpace(liveHeadErr), lherr)
	}
	if liveHead := strings.TrimSpace(liveHeadOut); liveHead != expectedHeadSHA {
		return fmt.Errorf("HEAD commit changed during publication (%s != %s); aborting before modifying refs or live index",
			liveHead[:min(12, len(liveHead))], expectedHeadSHA[:min(12, len(expectedHeadSHA))])
	}
	liveFullRef := ""
	liveSymOut, _, liveSymCode, liveSymErr := sandbox.RunHardenedGit(ctx, gctx.repoRoot, "symbolic-ref", "--quiet", "HEAD")
	if liveSymErr == nil && liveSymCode == 0 {
		liveFullRef = strings.TrimSpace(liveSymOut)
	}
	if liveFullRef != expectedFullRef {
		return fmt.Errorf("HEAD checkout changed during publication (from %q to %q); aborting before modifying refs or live index",
			expectedFullRef, liveFullRef)
	}
	return nil
}
