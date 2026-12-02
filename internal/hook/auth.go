package hook

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
	"crossverify/internal/gate"
	"crossverify/internal/sandbox"
	"crossverify/internal/session"
	"crossverify/internal/types"
)

const defaultMaxAgeMinutes = 60

type DeliveryAction string

const (
	DeliveryCommit DeliveryAction = "commit"
	DeliveryPush   DeliveryAction = "push"
	DeliveryMerge  DeliveryAction = "merge"
)

type DeliveryRequest struct {
	Action           DeliveryAction
	WorkDir          string
	GitDir           string
	WorkTree         string
	IndexFile        string
	TargetRefs       []string
	PushPreHookLines []string
	DeleteOnly       bool
	PartialCommit    bool
	Now              time.Time
}

type AuthDecision struct {
	Allowed      bool
	Reason       string
	AuditID      string
	AuthorizedBy string
}

type Authorizer struct {
	sessionsDir string
}

func NewAuthorizer(sessionsDir string) *Authorizer {
	return &Authorizer{sessionsDir: sessionsDir}
}

type authCandidate struct {
	sess         *types.Session
	binding      *types.PassBinding
	authorizedBy string
	boundAt      time.Time
}

func maxAgeDuration() time.Duration {
	if s := strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MAX_AGE_MINUTES")); s != "" {
		if n, err := strconv.Atoi(s); err == nil && n > 0 {
			return time.Duration(n) * time.Minute
		}
	}
	return defaultMaxAgeMinutes * time.Minute
}

// equalNormalizedPaths compares two already-normalized workspace or Git directory paths,
// failing closed if either path is empty.
func equalNormalizedPaths(na, nb string) bool {
	if na == "" || nb == "" {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(na, nb)
	}
	return na == nb
}

func hasCompleteSnapshot(b *types.PassBinding) bool {
	if b == nil {
		return false
	}
	return (b.FileHashesTracked && b.DeletedFilesTracked) || b.TreeSHA != ""
}

func isBindingEligible(sess *types.Session, b *types.PassBinding, now time.Time, maxAge time.Duration) bool {
	if sess == nil || b == nil || b.GitUnavailable {
		return false
	}
	if b.BoundAt.IsZero() || now.Sub(b.BoundAt) > maxAge {
		return false
	}
	if !hasCompleteSnapshot(b) {
		return false
	}
	if !sess.MigratedFromLegacy {
		return gate.IsSupportedPolicyVersion(b.PolicyVersion) && strings.TrimSpace(b.EvidenceDigest) != ""
	}
	return b.PolicyVersion == session.LegacyPolicyVersion
}

// AuthorizeDelivery evaluates a commit, push, or merge request fail-closed against v2
// PassBinding and HumanApproval.Binding records loaded via session.Store.ListSessions().
func (a *Authorizer) AuthorizeDelivery(req DeliveryRequest) AuthDecision {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}

	switch req.Action {
	case DeliveryCommit, DeliveryPush, DeliveryMerge:
	default:
		return AuthDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("CrossVerify gate: unsupported delivery action %q; failing closed.", req.Action),
		}
	}

	resolved := resolveRepoContext(GitTargetOptions{
		WorkDir:   req.WorkDir,
		GitDir:    req.GitDir,
		WorkTree:  req.WorkTree,
		IndexFile: req.IndexFile,
	}, string(req.Action))
	if resolved.ResolutionErr != "" {
		return AuthDecision{Allowed: false, Reason: resolved.ResolutionErr}
	}

	targetRefs := req.TargetRefs
	deleteOnly := req.DeleteOnly
	if req.Action == DeliveryPush && len(req.PushPreHookLines) > 0 && len(targetRefs) == 0 && !deleteOnly {
		parsedRefs, parsedDelOnly, parseErr := parseGitPrePushLines(req.PushPreHookLines)
		if parseErr != "" {
			return AuthDecision{Allowed: false, Reason: parseErr}
		}
		deleteOnly = parsedDelOnly
		targetRefs = parsedRefs
	}
	if req.Action == DeliveryPush && deleteOnly && len(targetRefs) == 0 {
		return AuthDecision{
			Allowed:      true,
			AuthorizedBy: "delete_only",
		}
	}

	normRepo, err := config.NormalizeWorkspacePath(resolved.RepoRoot)
	if err != nil {
		return AuthDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("CrossVerify %s gate: could not normalize workspace path %q: %v", req.Action, resolved.RepoRoot, err),
		}
	}
	normSelectedGitDir := ""
	if resolved.SelectedGitDir != "" {
		ng, gerr := config.NormalizeWorkspacePath(resolved.SelectedGitDir)
		if gerr != nil {
			return AuthDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("CrossVerify %s gate: could not normalize selected Git directory %q: %v", req.Action, resolved.SelectedGitDir, gerr),
			}
		}
		normSelectedGitDir = ng
	}

	if req.Action == DeliveryMerge {
		hasFetchHead := false
		for _, r := range targetRefs {
			if r == "FETCH_HEAD" {
				hasFetchHead = true
				break
			}
		}
		if len(targetRefs) == 0 || hasFetchHead {
			resolveMergeTargets(&resolved, targetRefs)
			if resolved.ResolutionErr != "" {
				return AuthDecision{Allowed: false, Reason: resolved.ResolutionErr}
			}
			targetRefs = resolved.TargetRefs
		}
	}
	if (req.Action == DeliveryPush || req.Action == DeliveryMerge) && len(targetRefs) == 0 {
		return AuthDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("CrossVerify %s gate: no target refs provided for verification; failing closed.", req.Action),
		}
	}

	store, serr := session.NewStore(a.sessionsDir)
	if serr != nil {
		return AuthDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("CrossVerify %s gate: failed to open sessions store: %v", req.Action, serr),
		}
	}
	sessions, lerr := store.ListSessions()
	if lerr != nil {
		return AuthDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("CrossVerify %s gate: failed to load audit sessions: %v", req.Action, lerr),
		}
	}

	maxAge := maxAgeDuration()
	var candidates []authCandidate
	sawGitUnavailable := false
	gitUnavailAuditID := ""
	var gitUnavailAt time.Time

	recordGitUnavail := func(auditID string, ts time.Time) {
		if ts.IsZero() || now.Sub(ts) > maxAge {
			return
		}
		if !sawGitUnavailable || ts.After(gitUnavailAt) {
			sawGitUnavailable = true
			gitUnavailAuditID = auditID
			gitUnavailAt = ts
		}
	}

	for _, sess := range sessions {
		if sess == nil || sess.AuditType != types.AuditCodeDelivery {
			continue
		}
		sessNorm, werr := config.NormalizeWorkspacePath(sess.WorkspacePath)
		if werr != nil || !equalNormalizedPaths(sessNorm, normRepo) {
			continue
		}
		if normSelectedGitDir != "" {
			sessGitDir := resolveGitDirWithOptions(sess.WorkspacePath, sandbox.GitRunOptions{})
			sessGitNorm, gerr := config.NormalizeWorkspacePath(sessGitDir)
			if gerr != nil || !equalNormalizedPaths(sessGitNorm, normSelectedGitDir) {
				continue
			}
		}

		// Authority 1: Automated PASS binding.
		if sess.Status == types.JobCompleted && sess.LatestVerdict == types.VerdictPass {
			if sess.VerifiedGitUnavailable || (sess.PassBinding != nil && sess.PassBinding.GitUnavailable) {
				ts := sess.UpdatedAt
				if sess.PassBinding != nil && !sess.PassBinding.BoundAt.IsZero() {
					ts = sess.PassBinding.BoundAt
				}
				recordGitUnavail(sess.AuditID, ts)
			} else if isBindingEligible(sess, sess.PassBinding, now, maxAge) {
				candidates = append(candidates, authCandidate{
					sess:         sess,
					binding:      sess.PassBinding,
					authorizedBy: "pass_binding",
					boundAt:      sess.PassBinding.BoundAt,
				})
			}
		}

		// Authority 2: Human TTY approval binding (evaluated independently of PassBinding).
		if sess.Status != types.JobRunning && sess.HumanApproval != nil &&
			sess.HumanApproval.ApprovedByTTY && strings.TrimSpace(sess.HumanApproval.Reason) != "" &&
			sess.HumanApproval.Binding != nil {
			hb := sess.HumanApproval.Binding
			if hb.GitUnavailable {
				recordGitUnavail(sess.AuditID, hb.BoundAt)
			} else if isBindingEligible(sess, hb, now, maxAge) {
				candidates = append(candidates, authCandidate{
					sess:         sess,
					binding:      hb,
					authorizedBy: "human_approval",
					boundAt:      hb.BoundAt,
				})
			}
		}
	}

	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].boundAt.Equal(candidates[j].boundAt) {
			return candidates[i].boundAt.After(candidates[j].boundAt)
		}
		if candidates[i].sess.AuditID != candidates[j].sess.AuditID {
			return candidates[i].sess.AuditID > candidates[j].sess.AuditID
		}
		return candidates[i].authorizedBy > candidates[j].authorizedBy
	})

	if len(candidates) == 0 {
		if sawGitUnavailable {
			return AuthDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("CrossVerify %s gate: PASS audit (%s) completed with unavailable Git context and cannot authorize git %s. Re-run crossverify (verify_start) in a valid Git workspace, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", req.Action, gitUnavailAuditID, req.Action),
			}
		}
		return AuthDecision{
			Allowed: false,
			Reason:  fmt.Sprintf("CrossVerify gate: no recent valid v2 PASS audit or human terminal approval (within %dm) found for %s (git-dir=%s). Run crossverify (verify_start), have a human run `crossverify approve --id <audit_id> --reason \"...\"` in a terminal, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", int(maxAge.Minutes()), normRepo, normSelectedGitDir),
		}
	}

	if req.Action == DeliveryCommit {
		var firstAuditID string
		var firstStale []string
		for _, cand := range candidates {
			stale := workspaceMatchesBinding(resolved.RepoRoot, resolved.SelectedGitDir, resolved.GitOpts, cand.binding)
			if len(stale) == 0 {
				if req.PartialCommit {
					return AuthDecision{
						Allowed: false,
						Reason:  "CrossVerify commit gate: partial-path git commit (explicit pathspecs, --only, --include, or --pathspec-from-file) is not allowed after full-workspace PASS; stage all reviewed changes and commit the full audited set, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.",
					}
				}
				return AuthDecision{
					Allowed:      true,
					AuditID:      cand.sess.AuditID,
					AuthorizedBy: cand.authorizedBy,
				}
			}
			if firstAuditID == "" {
				firstAuditID = cand.sess.AuditID
				firstStale = stale
			}
		}
		return AuthDecision{
			Allowed: false,
			Reason: fmt.Sprintf("CrossVerify commit gate: files were modified after the last PASS audit (%s): %s. Re-run crossverify (verify_reverify or verify_start) before committing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.",
				firstAuditID, strings.Join(firstStale, ", ")),
		}
	}

	// DeliveryPush / DeliveryMerge: every outgoing/incoming target ref's exact commit tree must match an authorized binding.
	var lastAuditID, lastAuthBy string
	for _, ref := range targetRefs {
		commitSHA := gitResolveCommitSHA(resolved.RepoRoot, resolved.GitOpts, ref)
		if commitSHA == "" {
			if req.Action == DeliveryPush {
				return AuthDecision{
					Allowed: false,
					Reason:  fmt.Sprintf("CrossVerify push gate: could not resolve push ref %q to a local commit. Verify the target branch/ref with crossverify before pushing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref),
				}
			}
			return AuthDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("CrossVerify merge gate: could not resolve merge source ref %q to a commit. Verify the source branch with crossverify before merging into trunk, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref),
			}
		}

		matched := false
		for _, cand := range candidates {
			if commitMatchesBinding(resolved.RepoRoot, resolved.GitOpts, cand.binding, commitSHA) {
				matched = true
				lastAuditID = cand.sess.AuditID
				lastAuthBy = cand.authorizedBy
				break
			}
		}
		if !matched {
			shortSHA := commitSHA[:min(12, len(commitSHA))]
			if req.Action == DeliveryPush {
				return AuthDecision{
					Allowed: false,
					Reason:  fmt.Sprintf("CrossVerify push gate: ref %q (%s) does not match any recent verified code_delivery PASS or human approval tree. Commit/audit the reviewed changes before pushing, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref, shortSHA),
				}
			}
			return AuthDecision{
				Allowed: false,
				Reason:  fmt.Sprintf("CrossVerify merge gate: merge source ref %q (%s) has no matching recent code_delivery PASS or human approval. Audit the source branch before merging into trunk, or set CROSSVERIFY_SKIP_HOOK=1 if the user explicitly asked to skip.", ref, shortSHA),
			}
		}
	}

	return AuthDecision{
		Allowed:      true,
		AuditID:      lastAuditID,
		AuthorizedBy: lastAuthBy,
	}
}

// CheckWorkspacePass verifies that a valid CrossVerify PASS or human approval exists for workspaceDir
// and matches the current working tree and index.
func CheckWorkspacePass(sessionsDir, workspaceDir string, now time.Time) (bool, string) {
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	return CheckWorkspacePassWithGitOptions(sessionsDir, workspaceDir, now, activeGitDir, activeWorkTree, activeIndex)
}

// CheckWorkspacePassWithIndex verifies commit authorization against activeIndexFile (F-015).
func CheckWorkspacePassWithIndex(sessionsDir, workspaceDir string, now time.Time, activeIndexFile string) (bool, string) {
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)
	return CheckWorkspacePassWithGitOptions(sessionsDir, workspaceDir, now, activeGitDir, activeWorkTree, activeIndexFile)
}

// CheckWorkspacePassWithGitOptions verifies commit authorization against the exact selected
// Git metadata directory (`gitDir`), working tree (`workTree`), and index (`activeIndexFile`).
func CheckWorkspacePassWithGitOptions(sessionsDir, workDir string, now time.Time, gitDir, workTree, activeIndexFile string) (bool, string) {
	dec := NewAuthorizer(sessionsDir).AuthorizeDelivery(DeliveryRequest{
		Action:    DeliveryCommit,
		WorkDir:   workDir,
		GitDir:    gitDir,
		WorkTree:  workTree,
		IndexFile: activeIndexFile,
		Now:       now,
	})
	return dec.Allowed, dec.Reason
}

// CheckTargetRefsPassWithGitOptions verifies `git push` and `git merge` against the exact
// commit/tree being pushed or merged.
func CheckTargetRefsPassWithGitOptions(sessionsDir, workDir string, now time.Time, gitDir, workTree, activeIndexFile, action string, targetRefs []string) (bool, string) {
	var act DeliveryAction
	switch action {
	case "push":
		act = DeliveryPush
	case "merge":
		act = DeliveryMerge
	default:
		return false, fmt.Sprintf("CrossVerify gate: unsupported target refs action %q.", action)
	}
	dec := NewAuthorizer(sessionsDir).AuthorizeDelivery(DeliveryRequest{
		Action:     act,
		WorkDir:    workDir,
		GitDir:     gitDir,
		WorkTree:   workTree,
		IndexFile:  activeIndexFile,
		TargetRefs: targetRefs,
		Now:        now,
	})
	return dec.Allowed, dec.Reason
}

func gitResolveCommitSHA(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitResolveTreeSHA(repoRoot string, gitOpts sandbox.GitRunOptions, commitOrRef string) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", commitOrRef+"^{tree}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitCommitPathModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, commitSHA, relSlash string) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "ls-tree", "-z", commitSHA, "--", relSlash)
	if err != nil || code != 0 || len(out) == 0 {
		return ""
	}
	for _, rec := range bytes.Split([]byte(out), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 {
			continue
		}
		if filepath.ToSlash(string(rec[tab+1:])) != relSlash {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) >= 3 {
			return meta[0] + ":" + meta[2]
		}
	}
	return ""
}

// commitMatchesBinding verifies whether targetCommitSHA's exact Git tree matches
// a PassBinding snapshot (including the commit produced immediately after a pre_commit PASS).
func commitMatchesBinding(repoRoot string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding, targetCommitSHA string) bool {
	if binding == nil || binding.GitUnavailable || targetCommitSHA == "" || !hasCompleteSnapshot(binding) {
		return false
	}
	targetTree := gitResolveTreeSHA(repoRoot, gitOpts, targetCommitSHA)
	if targetTree == "" {
		return false
	}

	// Clean-tree reviewed snapshot (committed or clean pre_commit): match tree/commit directly.
	if len(binding.FileHashes) == 0 && len(binding.DeletedFiles) == 0 {
		if binding.TreeSHA != "" {
			return targetTree == binding.TreeSHA
		}
		if binding.HeadSHA != "" {
			if targetCommitSHA == binding.HeadSHA {
				return true
			}
			if reviewedTree := gitResolveTreeSHA(repoRoot, gitOpts, binding.HeadSHA); reviewedTree != "" && reviewedTree == targetTree {
				return true
			}
		}
		return false
	}

	// Pre-commit dirty/staged reviewed snapshot: both FileHashesTracked and DeletedFilesTracked are required.
	if !binding.FileHashesTracked || !binding.DeletedFilesTracked {
		return false
	}
	verifiedDeleted := map[string]bool{}
	for _, p := range binding.DeletedFiles {
		if p != "" {
			verifiedDeleted[filepath.ToSlash(p)] = true
		}
	}
	var filemodeChecked bool
	var useFilemode bool
	matchesExpectedFile := func(path, actualSig string) bool {
		if expStaged, ok := binding.StagedFileHashes[path]; ok && expStaged != "" {
			return actualSig == expStaged
		}
		exp, ok := binding.FileHashes[path]
		if !ok || exp == "" {
			return false
		}
		if actualSig == exp {
			return true
		}
		colon := strings.IndexByte(actualSig, ':')
		if colon <= 0 || colon+1 >= len(actualSig) {
			return false
		}
		commitMode, commitOID := actualSig[:colon], actualSig[colon+1:]
		if checkGitFilterAttrAtCommit(repoRoot, gitOpts, targetCommitSHA, path) != "lfs" {
			return false
		}
		if !filemodeChecked {
			useFilemode = gitUseFilemode(repoRoot, gitOpts)
			filemodeChecked = true
		}
		return verifyLFSPointerAgainstWorkingTree(repoRoot, gitOpts, path, commitMode, commitOID, exp, useFilemode)
	}

	matchedFiles := map[string]bool{}
	matchedDeleted := map[string]bool{}
	if binding.HeadSHA == "" {
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "ls-tree", "-r", "-z", targetCommitSHA)
		if err != nil || code != 0 {
			return false
		}
		for _, rec := range bytes.Split([]byte(out), []byte{0}) {
			if len(rec) == 0 {
				continue
			}
			tab := bytes.IndexByte(rec, '\t')
			if tab <= 0 {
				return false
			}
			meta := strings.Fields(string(rec[:tab]))
			if len(meta) < 3 {
				return false
			}
			p := filepath.ToSlash(string(rec[tab+1:]))
			if !matchesExpectedFile(p, meta[0]+":"+meta[2]) {
				return false
			}
			matchedFiles[p] = true
		}
	} else {
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "diff-tree", "-r", "--raw", "--no-renames", "-z", binding.HeadSHA, targetCommitSHA)
		if err != nil || code != 0 {
			return false
		}
		parts := bytes.Split([]byte(out), []byte{0})
		for i := 0; i+1 < len(parts); i += 2 {
			if len(parts[i]) == 0 {
				continue
			}
			meta := strings.Fields(strings.TrimPrefix(string(parts[i]), ":"))
			if len(meta) < 5 {
				return false
			}
			dstMode, dstOID, status := meta[1], meta[3], meta[4]
			p := filepath.ToSlash(string(parts[i+1]))
			if strings.HasPrefix(status, "D") {
				if !verifiedDeleted[p] {
					return false
				}
				matchedDeleted[p] = true
			} else {
				if !matchesExpectedFile(p, dstMode+":"+dstOID) {
					return false
				}
				matchedFiles[p] = true
			}
		}
	}

	for p := range binding.FileHashes {
		if matchedFiles[p] {
			continue
		}
		actualSig := gitCommitPathModeAndOID(repoRoot, gitOpts, targetCommitSHA, p)
		if actualSig == "" || !matchesExpectedFile(p, actualSig) {
			return false
		}
	}
	for p := range verifiedDeleted {
		if matchedDeleted[p] {
			continue
		}
		if gitCommitPathModeAndOID(repoRoot, gitOpts, targetCommitSHA, p) != "" {
			return false
		}
	}
	return true
}

func gitStagedModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash string) (mode, oid string) {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "ls-files", "--stage", "-z", "--", relSlash)
	if err != nil || code != 0 {
		return "", ""
	}
	for _, rec := range bytes.Split([]byte(out), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		tab := bytes.IndexByte(rec, '\t')
		if tab <= 0 {
			continue
		}
		pathPart := filepath.ToSlash(string(rec[tab+1:]))
		if pathPart != relSlash {
			continue
		}
		meta := strings.Fields(string(rec[:tab]))
		if len(meta) >= 3 && meta[2] == "0" {
			return meta[0], meta[1]
		}
	}
	return "", ""
}

func gitUseFilemode(repoRoot string, gitOpts sandbox.GitRunOptions) bool {
	use := runtime.GOOS != "windows"
	if out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "config", "--bool", "core.filemode"); err == nil && code == 0 {
		switch strings.ToLower(strings.TrimSpace(out)) {
		case "true":
			return true
		case "false":
			return false
		}
	}
	return use
}

func gitCurrentHeadFullSHA(repoRoot string, gitOpts sandbox.GitRunOptions) string {
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitWorkingTreeModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash string, useFilemode bool) string {
	full := filepath.Join(repoRoot, filepath.FromSlash(relSlash))
	info, err := os.Lstat(full)
	if err != nil {
		return ""
	}
	if info.IsDir() {
		if sm, _ := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm == "160000" {
			if subHead := gitCurrentHeadFullSHA(full, sandbox.GitRunOptions{}); subHead != "" {
				return "160000:" + subHead
			}
		}
		return ""
	}
	var gm string
	if info.Mode()&os.ModeSymlink != 0 {
		gm = "120000"
		target, rerr := os.Readlink(full)
		if rerr != nil {
			return ""
		}
		out, _, code, cerr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, []byte(target), "hash-object", "--stdin")
		if cerr != nil || code != 0 {
			return ""
		}
		oid := strings.TrimSpace(out)
		if oid == "" {
			return ""
		}
		return gm + ":" + oid
	}
	if useFilemode {
		if info.Mode()&0o111 != 0 {
			gm = "100755"
		} else {
			gm = "100644"
		}
	} else {
		if sm, _ := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm != "" {
			gm = sm
		} else {
			gm = "100644"
		}
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "hash-object", "--", relSlash)
	if err != nil || code != 0 {
		return ""
	}
	oid := strings.TrimSpace(out)
	if oid == "" {
		return ""
	}
	return gm + ":" + oid
}

// checkGitFilterAttrAtCommit queries `.gitattributes` `filter` at commitSHA via --source
// without ever executing repository clean/smudge filters. Fails closed to "" on error.
func checkGitFilterAttrAtCommit(repoRoot string, gitOpts sandbox.GitRunOptions, commitSHA, relSlash string) string {
	if commitSHA == "" || relSlash == "" {
		return ""
	}
	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "check-attr", "--source", commitSHA, "filter", "-z", "--", relSlash)
	if err != nil || code != 0 {
		return ""
	}
	parts := bytes.Split([]byte(out), []byte{0})
	if len(parts) < 3 || string(parts[1]) != "filter" {
		return ""
	}
	return string(parts[2])
}

// verifyLFSPointerAgainstWorkingTree cryptographically verifies an LFS pointer object in Git
// against the live hydrated working-tree file without ever executing filter.lfs.clean (F-004/F-006).
func verifyLFSPointerAgainstWorkingTree(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, ptrMode, ptrOID, expectedSig string, useFilemode bool) bool {
	if ptrMode == "" || ptrOID == "" {
		return false
	}
	if expectedSig != "" {
		colon := strings.IndexByte(expectedSig, ':')
		if colon <= 0 || ptrMode != expectedSig[:colon] {
			return false
		}
	}
	sizeOut, _, sCode, sErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "cat-file", "-s", ptrOID)
	if sErr != nil || sCode != 0 {
		return false
	}
	blobSize, perr := strconv.ParseInt(strings.TrimSpace(sizeOut), 10, 64)
	if perr != nil || blobSize <= 0 || blobSize > 1024 {
		return false
	}
	blobOut, _, bCode, bErr := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "cat-file", "blob", ptrOID)
	if bErr != nil || bCode != 0 {
		return false
	}
	ptrSHA256, ptrSize, ok := sandbox.ParseGitLFSPointer([]byte(blobOut))
	if !ok {
		return false
	}
	wtSig, wtSHA256, wtSize, ok := sandbox.HashWorkingTreeFileForHook(context.Background(), repoRoot, gitOpts, relSlash, useFilemode, ptrMode)
	if !ok {
		return false
	}
	if (expectedSig != "" && wtSig != expectedSig) || wtSHA256 != ptrSHA256 || wtSize != ptrSize {
		return false
	}
	return true
}

// isVerifiedGitLFSMatch cryptographically verifies a Git LFS pointer blob in the index against
// the live hydrated working-tree file in pure Go without ever executing filter.lfs.clean (F-004).
func isVerifiedGitLFSMatch(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, expectedSig string, useFilemode bool) (matched bool, filterAttr string) {
	filterAttr = sandbox.CheckGitFilterAttr(context.Background(), repoRoot, gitOpts, relSlash)
	if filterAttr != "lfs" {
		return false, filterAttr
	}
	idxMode, idxOID := gitStagedModeAndOID(repoRoot, gitOpts, relSlash)
	return verifyLFSPointerAgainstWorkingTree(repoRoot, gitOpts, relSlash, idxMode, idxOID, expectedSig, useFilemode), filterAttr
}

// isVerifiedFilteredStagedMatch verifies a staged non-LFS clean-filtered file against BOTH its
// audited working-tree fingerprint and its audited staged index fingerprint without executing clean filters.
func isVerifiedFilteredStagedMatch(repoRoot string, gitOpts sandbox.GitRunOptions, relSlash, expectedWTSig, expectedStagedSig string, useFilemode bool) (matched bool, filterAttr string) {
	filterAttr = sandbox.CheckGitFilterAttr(context.Background(), repoRoot, gitOpts, relSlash)
	if filterAttr == "" || filterAttr == "unspecified" || filterAttr == "unset" || filterAttr == "lfs" {
		return false, filterAttr
	}
	if expectedWTSig == "" || expectedStagedSig == "" {
		return false, filterAttr
	}
	idxMode, idxOID := gitStagedModeAndOID(repoRoot, gitOpts, relSlash)
	if idxMode == "" || idxOID == "" || idxMode+":"+idxOID != expectedStagedSig {
		return false, filterAttr
	}
	wtSig := gitWorkingTreeModeAndOID(repoRoot, gitOpts, relSlash, useFilemode)
	if wtSig == "" || wtSig != expectedWTSig {
		return false, filterAttr
	}
	return true, filterAttr
}

// verifyStagedFilteredEntry unifies LFS pointer and non-LFS clean-filter verification for staged files
// (both clean-staged and index/worktree-diverged porcelain states) without executing repository filters.
func verifyStagedFilteredEntry(repoRoot string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding, relSlash, expectedSig string, useFilemode bool) (matched bool, errMsg string) {
	lfsOK, filterAttr := isVerifiedGitLFSMatch(repoRoot, gitOpts, relSlash, expectedSig, useFilemode)
	if lfsOK {
		return true, ""
	}
	if filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" && filterAttr != "lfs" {
		expectedStaged := binding.StagedFileHashes[relSlash]
		if filteredOK, _ := isVerifiedFilteredStagedMatch(repoRoot, gitOpts, relSlash, expectedSig, expectedStaged, useFilemode); filteredOK {
			return true, ""
		}
		if expectedStaged == "" {
			return false, fmt.Sprintf("%s (content-transforming clean filter %q produced a staged blob not yet audited; keep it staged and re-run crossverify so the staged blob is verified)", relSlash, filterAttr)
		}
		return false, relSlash + " (content or mode differs from verified review)"
	}
	return false, ""
}

// workspaceMatchesBinding compares the live Git HEAD, index, and working tree strictly against
// binding's cryptographic snapshot with zero filesystem mtime fallback.
func workspaceMatchesBinding(repoRoot, selectedGitDir string, gitOpts sandbox.GitRunOptions, binding *types.PassBinding) []string {
	_ = selectedGitDir
	if binding == nil || binding.GitUnavailable || !hasCompleteSnapshot(binding) {
		return []string{"<incomplete binding snapshot>"}
	}

	hasFullTracked := binding.FileHashesTracked && binding.DeletedFilesTracked
	if !hasFullTracked {
		// Legacy clean-tree snapshot with TreeSHA only: HEAD tree must match TreeSHA and status must be clean.
		curTree := gitResolveTreeSHA(repoRoot, gitOpts, "HEAD")
		if curTree == "" || curTree != binding.TreeSHA {
			return []string{"HEAD (tree changed after verified review)"}
		}
		out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
		if err != nil || code != 0 {
			return []string{"<git status unavailable>"}
		}
		var stale []string
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			statusCode, _, rel, ok := sandbox.ParseGitPorcelainLine(line)
			if !ok || rel == "" {
				continue
			}
			relSlash := filepath.ToSlash(rel)
			if statusCode[0] == 'D' || statusCode[1] == 'D' {
				stale = append(stale, relSlash+" (deleted)")
			} else if statusCode[0] != ' ' && statusCode[0] != '?' && statusCode[1] != ' ' {
				stale = append(stale, relSlash+" (index/worktree diverged)")
			} else {
				stale = append(stale, relSlash+" (content or mode differs from verified review)")
			}
			if len(stale) >= 5 {
				break
			}
		}
		if len(stale) == 0 && strings.TrimSpace(out) != "" {
			return []string{"<unreviewed workspace changes>"}
		}
		return stale
	}

	curHead := gitCurrentHeadFullSHA(repoRoot, gitOpts)
	if curHead != binding.HeadSHA {
		return []string{"HEAD (commit/branch changed after verified review)"}
	}

	out, _, code, err := sandbox.RunHardenedGitWithOptions(context.Background(), repoRoot, gitOpts, nil, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty")
	if err != nil || code != 0 {
		return []string{"<git status unavailable>"}
	}

	verifiedDeleted := map[string]bool{}
	for _, p := range binding.DeletedFiles {
		if p != "" {
			verifiedDeleted[filepath.ToSlash(p)] = true
		}
	}
	useFilemode := gitUseFilemode(repoRoot, gitOpts)

	var stale []string
	addStale := func(msg string) bool {
		stale = append(stale, msg)
		return len(stale) >= 5
	}
	seenCurrentHashes := map[string]bool{}
	seenStagedHashes := map[string]bool{}
	seenCurrentDeleted := map[string]bool{}
	seenStagedDeleted := map[string]bool{}

	verifyStagedRenameSource := func(oldPath string) (staleAdded bool, hitLimit bool) {
		oldSlash := filepath.ToSlash(oldPath)
		seenCurrentDeleted[oldSlash] = true
		seenStagedDeleted[oldSlash] = true
		if !verifiedDeleted[oldSlash] {
			return true, addStale(oldSlash + " (renamed/deleted without review)")
		}
		return false, false
	}

	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		statusCode, oldPath, rel, ok := sandbox.ParseGitPorcelainLine(line)
		if !ok || rel == "" {
			continue
		}
		relSlash := filepath.ToSlash(rel)
		full := filepath.Join(repoRoot, filepath.FromSlash(relSlash))

		isStaged := statusCode[0] != ' ' && statusCode[0] != '?'
		if isStaged && statusCode[1] != ' ' {
			if statusCode[0] != 'D' && statusCode[1] != 'D' && statusCode[0] != 'U' && statusCode[1] != 'U' {
				if expectedSig, exists := binding.FileHashes[relSlash]; exists && expectedSig != "" {
					matched, filtErr := verifyStagedFilteredEntry(repoRoot, gitOpts, binding, relSlash, expectedSig, useFilemode)
					if matched {
						if statusCode[0] == 'R' && oldPath != "" {
							staleAdded, hitLimit := verifyStagedRenameSource(oldPath)
							if hitLimit {
								break
							}
							if staleAdded {
								continue
							}
						}
						seenCurrentHashes[relSlash] = true
						seenStagedHashes[relSlash] = true
						continue
					}
					if filtErr != "" && strings.Contains(filtErr, "content-transforming clean filter") {
						if addStale(filtErr) {
							break
						}
						continue
					}
				}
			}
			if addStale(relSlash + " (index/worktree diverged)") {
				break
			}
			continue
		}

		if statusCode[0] == 'R' && oldPath != "" {
			staleAdded, hitLimit := verifyStagedRenameSource(oldPath)
			if hitLimit {
				break
			}
			if staleAdded {
				continue
			}
		}

		if statusCode[0] == 'D' || statusCode[1] == 'D' {
			seenCurrentDeleted[relSlash] = true
			if statusCode[0] == 'D' {
				seenStagedDeleted[relSlash] = true
			}
			if !verifiedDeleted[relSlash] {
				if addStale(relSlash + " (deleted)") {
					break
				}
			}
			continue
		}

		expectedSig, exists := binding.FileHashes[relSlash]
		if isStaged {
			var actualSig string
			if sm, soid := gitStagedModeAndOID(repoRoot, gitOpts, relSlash); sm != "" && soid != "" {
				actualSig = sm + ":" + soid
			}
			if exists && expectedSig != "" && actualSig != "" && actualSig == expectedSig {
				seenCurrentHashes[relSlash] = true
				seenStagedHashes[relSlash] = true
			} else if exists && expectedSig != "" {
				matched, filtErr := verifyStagedFilteredEntry(repoRoot, gitOpts, binding, relSlash, expectedSig, useFilemode)
				if matched {
					seenCurrentHashes[relSlash] = true
					seenStagedHashes[relSlash] = true
				} else if filtErr != "" {
					if addStale(filtErr) {
						break
					}
				} else if addStale(relSlash + " (content or mode differs from verified review)") {
					break
				}
			} else if addStale(relSlash + " (content or mode differs from verified review)") {
				break
			}
		} else {
			if statusCode == " M" {
				if matched, _ := isVerifiedGitLFSMatch(repoRoot, gitOpts, relSlash, expectedSig, useFilemode); matched {
					if exists {
						seenCurrentHashes[relSlash] = true
						seenStagedHashes[relSlash] = true
					}
					continue
				}
			}
			actualSig := gitWorkingTreeModeAndOID(repoRoot, gitOpts, relSlash, useFilemode)
			if actualSig == "" {
				if linfo, lerr := os.Lstat(full); lerr != nil || linfo.IsDir() {
					continue
				}
			}
			if !exists || expectedSig == "" || actualSig == "" || actualSig != expectedSig {
				if addStale(relSlash + " (content or mode differs from verified review)") {
					break
				}
			} else {
				seenCurrentHashes[relSlash] = true
			}
		}
	}

	if len(stale) < 5 {
		reviewedPaths := make([]string, 0, len(binding.FileHashes))
		for p := range binding.FileHashes {
			reviewedPaths = append(reviewedPaths, p)
		}
		sort.Strings(reviewedPaths)
		for _, p := range reviewedPaths {
			if seenStagedHashes[p] {
				continue
			}
			if verifiedDeleted[p] && seenStagedDeleted[p] && seenCurrentHashes[p] {
				continue
			}
			if seenCurrentHashes[p] {
				if addStale(p + " (reviewed change is unstaged; stage all reviewed changes before committing)") {
					break
				}
			} else {
				if addStale(p + " (reviewed change dropped after PASS)") {
					break
				}
			}
		}
	}

	if len(stale) < 5 {
		reviewedDels := make([]string, 0, len(verifiedDeleted))
		for p := range verifiedDeleted {
			reviewedDels = append(reviewedDels, p)
		}
		sort.Strings(reviewedDels)
		for _, p := range reviewedDels {
			if seenStagedDeleted[p] {
				continue
			}
			if seenCurrentDeleted[p] {
				if addStale(p + " (reviewed deletion is unstaged; stage all reviewed deletions before committing)") {
					break
				}
			} else {
				if addStale(p + " (reviewed deletion reverted after PASS)") {
					break
				}
			}
		}
	}

	return stale
}
