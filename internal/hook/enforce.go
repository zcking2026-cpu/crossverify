package hook

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"crossverify/internal/config"
)

func gitTargetOptionsCacheKey(opts GitTargetOptions) string {
	var b strings.Builder
	b.WriteString(encodeRepoKeyPart(opts.WorkDir))
	b.WriteString(strconv.Itoa(len(opts.GitCSteps)))
	b.WriteByte(':')
	for _, step := range opts.GitCSteps {
		b.WriteString(encodeRepoKeyPart(step))
	}
	b.WriteString(encodeRepoKeyPart(opts.GitDir))
	b.WriteString(encodeRepoKeyPart(opts.WorkTree))
	b.WriteString(encodeRepoKeyPart(opts.IndexFile))
	b.WriteString(strconv.Itoa(len(opts.ConfigOverrides)))
	b.WriteByte(':')
	for _, ov := range opts.ConfigOverrides {
		b.WriteString(encodeRepoKeyPart(ov))
	}
	if len(opts.ConfigEnvOverrides) > 0 {
		keys := make([]string, 0, len(opts.ConfigEnvOverrides))
		for k := range opts.ConfigEnvOverrides {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString(strconv.Itoa(len(keys)))
		b.WriteByte(':')
		for _, k := range keys {
			b.WriteString(encodeRepoKeyPart(k))
			b.WriteString(encodeRepoKeyPart(opts.ConfigEnvOverrides[k]))
		}
	} else {
		b.WriteString("0:")
	}
	if len(opts.ConfigEnvUnset) > 0 {
		keys := make([]string, 0, len(opts.ConfigEnvUnset))
		for k, v := range opts.ConfigEnvUnset {
			if v {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		b.WriteString(strconv.Itoa(len(keys)))
		b.WriteByte(':')
		for _, k := range keys {
			b.WriteString(encodeRepoKeyPart(k))
		}
	} else {
		b.WriteString("0:")
	}
	if opts.ConfigEnvIgnoreProc {
		b.WriteString("1:")
	} else {
		b.WriteString("0:")
	}
	b.WriteString(encodeRepoKeyPart(opts.ConfigEnvErr))
	return b.String()
}

// HookOptions configures PreToolUse, pre-commit, and pre-push hook execution.
type HookOptions struct {
	SessionsDir      string
	OverrideAuthPath string
	Format           PreToolFormat
	PolicyConfigPath string
}

// isStrictCommitGateMode reports whether every-commit gating (on all branches, including feature/WIP
// branches) is explicitly enabled via CROSSVERIFY_HOOK_MODE=strict or CROSSVERIFY_STRICT_COMMIT_GATE=1.
func isStrictCommitGateMode() bool {
	if strings.EqualFold(strings.TrimSpace(os.Getenv("CROSSVERIFY_HOOK_MODE")), "strict") {
		return true
	}
	return strings.TrimSpace(os.Getenv("CROSSVERIFY_STRICT_COMMIT_GATE")) == "1"
}

// RunPreTool handles PreToolUse hook payloads from Antigravity, Codex, and Claude Code.
// Resolves optional CROSSVERIFY_PRETOOL_FORMAT (defaulting to PreToolFormatAuto when unset),
// failing closed if CROSSVERIFY_PRETOOL_FORMAT is set to an invalid value.
func RunPreTool(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	return RunPreToolWithOverrideAuth(stdin, stdout, stderr, sessionsDir, "")
}

// RunPreToolWithFormat handles PreToolUse hook payloads using an explicit launcher-configured
// PreToolFormat wire protocol.
func RunPreToolWithFormat(stdin io.Reader, stdout, stderr io.Writer, sessionsDir string, format PreToolFormat) int {
	return RunPreToolWithOverrideAuthAndFormat(stdin, stdout, stderr, sessionsDir, "", format)
}

// RunPreToolWithOverrideAuth handles PreToolUse hook payloads using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
// Resolves optional CROSSVERIFY_PRETOOL_FORMAT (defaulting to PreToolFormatAuto when unset),
// failing closed if CROSSVERIFY_PRETOOL_FORMAT is set to an invalid value.
func RunPreToolWithOverrideAuth(stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
	format, err := ParsePreToolFormat(os.Getenv("CROSSVERIFY_PRETOOL_FORMAT"))
	if err != nil {
		if stderr != nil {
			fmt.Fprintf(stderr, "CrossVerify PreToolUse gate: %s; failing closed.\n", RedactSensitiveTokens(err.Error()))
		}
		return 2
	}
	return RunPreToolWithOverrideAuthAndFormat(stdin, stdout, stderr, sessionsDir, overrideAuthPath, format)
}

// RunPreToolWithOverrideAuthAndFormat handles PreToolUse hook payloads using an explicit
// overrideAuthPath and launcher-configured PreToolFormat wire protocol.
func RunPreToolWithOverrideAuthAndFormat(stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string, format PreToolFormat) int {
	return RunPreToolWithOptions(stdin, stdout, stderr, HookOptions{
		SessionsDir:      sessionsDir,
		OverrideAuthPath: overrideAuthPath,
		Format:           format,
	})
}

// RunPreToolWithOptions handles PreToolUse hook payloads using explicit HookOptions,
// including optional operator PolicyConfigPath resolution.
func RunPreToolWithOptions(stdin io.Reader, stdout, stderr io.Writer, opts HookOptions) int {
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	normalizedFormat, err := ParsePreToolFormat(string(opts.Format))
	if err != nil {
		fmt.Fprintf(stderr, "CrossVerify PreToolUse gate: %s; failing closed.\n", RedactSensitiveTokens(err.Error()))
		return 2
	}

	payload, cmdLine, isAntigravity, denialCode, denialReason := parsePreToolInput(stdin, normalizedFormat)
	reply := func(allow bool, reason string) int {
		reason = RedactSensitiveTokens(reason)
		if isAntigravity {
			resp := map[string]string{"decision": "allow"}
			if !allow {
				resp["decision"] = "deny"
				resp["reason"] = reason
			}
			b, _ := json.Marshal(resp)
			_, _ = stdout.Write(append(b, '\n'))
			return 0
		}
		if !allow {
			fmt.Fprintln(stderr, reason)
			return 2
		}
		return 0
	}

	if denialCode != DenialNone {
		reason := strings.TrimSpace(denialReason)
		if reason == "" {
			reason = fmt.Sprintf("CrossVerify PreToolUse gate [%s]: invalid hook payload; failing closed.", denialCode)
		}
		return reply(false, reason)
	}

	if strings.TrimSpace(cmdLine) == "" {
		return reply(true, "")
	}

	baseDir := extractWorkDir(&payload)
	hostDialect := hostDialectFromToolName(extractToolName(&payload))
	parseRes := ParseCommandWithContext(cmdLine, ParseContext{
		BaseDir:         baseDir,
		HostDialect:     hostDialect,
		RepoKeyResolver: resolveRepoKeysAdapter,
	})

	// Unconditionally block agents from self-approving, self-confirming, self-rolling-back, self-overriding,
	// self-attesting human evaluations, self-issuing objective grants, forging host user-prompt lifecycle hooks,
	// or self-granting workspace writes/unconfined test execution via `crossverify approve`, `crossverify override`,
	// `crossverify authorize`, `crossverify tasks approve|confirm|rollback`, `crossverify eval human attest`,
	// `crossverify hook user-prompt|pre-invocation`, or write-granting `crossverify init` flags
	// (even through shell wrappers or `go run ./cmd/crossverify` and even in advisory or protected mode).
	if parseRes.ForbiddenCmd != "" {
		lowForb := strings.ToLower(parseRes.ForbiddenCmd)
		switch {
		case strings.Contains(lowForb, "override"):
			return reply(false, "CrossVerify policy: 'crossverify override' is restricted to interactive human sign-off in a local terminal. Agents must not self-approve or self-override audits.")
		case lowForb == "crossverify authorize":
			return reply(false, "CrossVerify policy: 'crossverify authorize' is restricted to interactive human operator authorization in a local terminal (TTY). Agents must not self-issue objective grants.")
		case lowForb == "crossverify hook user-prompt":
			return reply(false, "CrossVerify policy: 'crossverify hook user-prompt' is reserved for host-native prompt lifecycle hooks. Agents must not forge user-prompt lifecycle hooks.")
		case lowForb == "crossverify hook pre-invocation":
			return reply(false, "CrossVerify policy: 'crossverify hook pre-invocation' is reserved for host-native pre-invocation lifecycle hooks. Agents must not forge host pre-invocation hooks.")
		case strings.HasPrefix(lowForb, "crossverify init"):
			return reply(false, fmt.Sprintf("CrossVerify policy: '%s' grants operator write or execution permissions and is restricted to the human operator in a local terminal. Agents must not self-grant workspace writes or unconfined test execution.", parseRes.ForbiddenCmd))
		case lowForb == "crossverify tasks approve":
			return reply(false, "CrossVerify policy: 'crossverify tasks approve' is restricted to interactive human approval in a local terminal. Agents must not self-approve task execution plans.")
		case lowForb == "crossverify tasks confirm":
			return reply(false, "CrossVerify policy: 'crossverify tasks confirm' is restricted to interactive human confirmation in a local terminal. Agents must not self-confirm task promotions.")
		case lowForb == "crossverify tasks rollback":
			return reply(false, "CrossVerify policy: 'crossverify tasks rollback' is restricted to interactive human operator rollback in a local terminal. Agents must not invoke CLI rollback directly; use verify_tasks(action=\"rollback\") instead (which respects operator autonomy/write policy).")
		case lowForb == "crossverify eval human attest":
			return reply(false, "CrossVerify policy: 'crossverify eval human attest' is restricted to interactive human operator attestation in a local terminal. Agents must not self-attest human evaluation submissions.")
		default:
			return reply(false, "CrossVerify policy: 'crossverify approve' is restricted to interactive human sign-off in a local terminal. Agents must not self-approve audits.")
		}
	}

	if parseRes.Status == ParseUnsupported {
		code := parseRes.UnsupportedCode
		if code == DenialNone {
			code = DenialUnsupportedSyntax
		}
		msg := strings.TrimSpace(parseRes.UnsupportedErr)
		if msg == "" {
			msg = "unsupported or ambiguous shell syntax; failing closed"
		}
		return reply(false, fmt.Sprintf("CrossVerify gate [%s]: %s", code, msg))
	}

	if parseRes.Status == ParseOKNonGated || len(parseRes.Targets) == 0 {
		return reply(true, "")
	}

	policyPath, pathCode, pathErr := resolvePolicyConfigPathForHook(opts.SessionsDir, opts.PolicyConfigPath)
	if pathCode != DenialNone {
		return reply(false, pathErr)
	}
	policy, policyCode, policyErr := ResolveEffectiveHookPolicy(policyPath)
	if policyCode != DenialNone {
		return reply(false, policyErr)
	}
	if policy.Mode == config.GitPolicyModeAdvisory {
		return reply(true, "")
	}

	now := time.Now().UTC()
	auth := NewAuthorizerWithOverrideAuth(opts.SessionsDir, opts.OverrideAuthPath)
	repoCtxCache := make(map[string]ResolvedGitTarget)

	for _, tgt := range parseRes.Targets {
		action := DeliveryAction(tgt.action)
		if action == DeliveryPush && tgt.mutatedBeforePush {
			return reply(false, chainedMutationDenial(DeliveryPush).Reason)
		}
		if action == DeliveryCommit && tgt.configEnvErr != "" {
			return reply(false, tgt.configEnvErr)
		}
		targetOpts := GitTargetOptions{
			WorkDir:             tgt.workDir,
			GitCSteps:           tgt.gitCSteps,
			GitDir:              tgt.gitDir,
			WorkTree:            tgt.workTree,
			IndexFile:           tgt.indexFile,
			ConfigOverrides:     tgt.configOverrides,
			ConfigEnvOverrides:  tgt.configEnvOverrides,
			ConfigEnvUnset:      tgt.configEnvUnset,
			ConfigEnvIgnoreProc: tgt.configEnvIgnoreProc,
			ConfigEnvErr:        tgt.configEnvErr,
		}
		ctxKey := gitTargetOptionsCacheKey(targetOpts)
		baseCtx, cached := repoCtxCache[ctxKey]
		if !cached {
			actionLabel := string(action)
			if actionLabel == "" {
				actionLabel = "delivery"
			}
			baseCtx = resolveRepoContext(targetOpts, actionLabel)
			repoCtxCache[ctxKey] = baseCtx
		}
		resolved := resolveGitTargetWithContext(baseCtx, targetOpts, action, tgt.pushSpec, tgt.targetRefs, tgt.branchHint, tgt.branchHintCreated, tgt.branchHintDetached)

		gated := false
		deleteProtected := false
		switch action {
		case DeliveryPush:
			if resolved.ResolutionErr == "" &&
				((policy.Mode == config.GitPolicyModeProtected && policy.GateNonProtectedForcePush) ||
					((policy.Mode == config.GitPolicyModeProtected || policy.Mode == config.GitPolicyModeStrict) && len(resolved.DeletedRefSpecs) > 0)) {
				populatePreToolPushAncestry(&resolved)
			}
			gated, deleteProtected = evaluatePushPolicy(policy, &resolved)
		case DeliveryCommit:
			gated = shouldGateCommit(policy, &resolved)
		case DeliveryMerge:
			gated = shouldGateMerge(policy, &resolved)
		}
		if !gated {
			continue
		}
		if resolved.ResolutionErr != "" {
			return reply(false, resolved.ResolutionErr)
		}

		if action == DeliveryPush {
			if policy.Mode == config.GitPolicyModeProtected || policy.Mode == config.GitPolicyModeStrict {
				if resolved.HasMirrorOrPrune {
					return reply(false, "CrossVerify push gate: --mirror / --prune pushes can delete remote refs that cannot be statically enumerated before push; failing closed. Specify explicit refspecs instead, or run the mirror/prune push outside agent automation.")
				}
				for _, d := range resolved.DeletedRefSpecs {
					if d.UnqualifiedDeleteDest {
						return reply(false, fmt.Sprintf("CrossVerify push gate: non-canonical delete destination %q depends on remote refs (branch vs tag) and cannot be verified statically; specify a canonical refs/... destination (for example refs/heads/%s or refs/tags/%s).", d.RawDeleteDest, d.RawDeleteDest, d.RawDeleteDest))
					}
				}
			}
			if gatedDeleted := gatedDeletedPushRefs(policy, &resolved); len(gatedDeleted) > 0 {
				delDec := auth.authorizeDeletedPushRefs(resolved, gatedDeleted, deleteProtected, tgt.overrideToken, true, now)
				if !delDec.Allowed {
					return reply(false, delDec.Reason)
				}
				if len(resolved.TargetRefSpecs) == 0 {
					continue
				}
			}
		}

		var branchState TargetBranchState
		targetBranch := ""
		if action == DeliveryMerge {
			if tgt.branchHintDetached || !resolved.BranchKnown || strings.TrimSpace(resolved.Branch) == "" {
				branchState = BranchStateShellUnknown
			} else {
				branchState = BranchStateShellKnown
				targetBranch = "refs/heads/" + resolved.Branch
			}
		}

		dec := auth.authorizeDeliveryWithResolved(DeliveryRequest{
			Action:              action,
			WorkDir:             tgt.workDir,
			GitCSteps:           tgt.gitCSteps,
			GitDir:              tgt.gitDir,
			WorkTree:            tgt.workTree,
			IndexFile:           tgt.indexFile,
			TargetRefs:          resolved.TargetRefs,
			TargetRefSpecs:      resolved.TargetRefSpecs,
			TargetBranchState:   branchState,
			TargetBranch:        targetBranch,
			MutatedBeforePush:   tgt.mutatedBeforePush,
			MutatedBeforeMerge:  tgt.mutatedBeforeMerge,
			DeleteOnly:          resolved.DeleteOnly,
			PartialCommit:       tgt.partialPathspecs,
			AutoStageAll:        tgt.autoStageAll,
			OverrideToken:       tgt.overrideToken,
			ConfigOverrides:     tgt.configOverrides,
			ConfigEnvOverrides:  tgt.configEnvOverrides,
			ConfigEnvUnset:      tgt.configEnvUnset,
			ConfigEnvIgnoreProc: tgt.configEnvIgnoreProc,
			ConfigEnvErr:        tgt.configEnvErr,
			PassTTL:             policy.PassTTL,
			HumanApprovalTTL:    policy.HumanApprovalTTL,
			Now:                 now,
		}, &resolved)
		if !dec.Allowed {
			return reply(false, dec.Reason)
		}
	}
	return reply(true, "")
}

// RunGitPreCommit implements a universal Git pre-commit hook check (exit 0 allow, exit 1 block).
// Preserves verbatim active GIT_INDEX_FILE, GIT_DIR, and GIT_WORK_TREE passed by Git.
func RunGitPreCommit(workspaceDir string, stdout, stderr io.Writer, sessionsDir string) int {
	return RunGitPreCommitWithOverrideAuth(workspaceDir, stdout, stderr, sessionsDir, "")
}

// RunGitPreCommitWithOverrideAuth enforces the commit gate using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
func RunGitPreCommitWithOverrideAuth(workspaceDir string, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
	return RunGitPreCommitWithOptions(workspaceDir, stdout, stderr, HookOptions{
		SessionsDir:      sessionsDir,
		OverrideAuthPath: overrideAuthPath,
	})
}

// RunGitPreCommitWithOptions enforces the Git pre-commit hook using explicit HookOptions,
// including optional operator PolicyConfigPath resolution.
func RunGitPreCommitWithOptions(workspaceDir string, stdout, stderr io.Writer, opts HookOptions) int {
	_ = stdout
	if stderr == nil {
		stderr = io.Discard
	}
	policyPath, pathCode, pathErr := resolvePolicyConfigPathForHook(opts.SessionsDir, opts.PolicyConfigPath)
	if pathCode != DenialNone {
		fmt.Fprintln(stderr, RedactSensitiveTokens(pathErr))
		return 1
	}
	policy, policyCode, policyErr := ResolveEffectiveHookPolicy(policyPath)
	if policyCode != DenialNone {
		fmt.Fprintln(stderr, RedactSensitiveTokens(policyErr))
		return 1
	}
	if policy.Mode == config.GitPolicyModeAdvisory {
		return 0
	}

	if strings.TrimSpace(workspaceDir) == "" {
		wd, err := os.Getwd()
		if err != nil || strings.TrimSpace(wd) == "" {
			fmt.Fprintln(stderr, "CrossVerify commit gate: could not determine workspace directory; failing closed.")
			return 1
		}
		workspaceDir = wd
	}
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)

	resolved := ResolveGitTarget(GitTargetOptions{
		WorkDir:   workspaceDir,
		GitDir:    activeGitDir,
		WorkTree:  activeWorkTree,
		IndexFile: activeIndex,
	}, DeliveryCommit, pushTargetSpec{}, nil, "", false, false)

	if !shouldGateCommit(policy, &resolved) {
		return 0
	}
	if resolved.ResolutionErr != "" {
		fmt.Fprintln(stderr, RedactSensitiveTokens(resolved.ResolutionErr))
		return 1
	}

	dec := NewAuthorizerWithOverrideAuth(opts.SessionsDir, opts.OverrideAuthPath).authorizeDeliveryWithResolved(DeliveryRequest{
		Action:           DeliveryCommit,
		WorkDir:          workspaceDir,
		GitDir:           activeGitDir,
		WorkTree:         activeWorkTree,
		IndexFile:        activeIndex,
		OverrideToken:    strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN")),
		PassTTL:          policy.PassTTL,
		HumanApprovalTTL: policy.HumanApprovalTTL,
		Now:              time.Now().UTC(),
	}, &resolved)
	if !dec.Allowed {
		fmt.Fprintln(stderr, RedactSensitiveTokens(dec.Reason))
		return 1
	}
	return 0
}

const maxPrePushBytes = 2 * 1024 * 1024

// RunGitPrePush implements a universal Git pre-push hook check (exit 0 allow, exit 1 block).
// Reads `<local_ref> <local_sha> <remote_ref> <remote_sha>` lines from stdin and enforces the
// authoritative v2 Authorizer on every non-delete outgoing commit SHA.
func RunGitPrePush(workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, sessionsDir string) int {
	return RunGitPrePushWithOverrideAuth(workspaceDir, stdin, stdout, stderr, sessionsDir, "")
}

// RunGitPrePushWithOverrideAuth enforces the push gate using an explicit overrideAuthPath
// (empty overrideAuthPath resolves the OS-homed DefaultOverrideAuthPath in production).
func RunGitPrePushWithOverrideAuth(workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, sessionsDir, overrideAuthPath string) int {
	return RunGitPrePushWithOptions(workspaceDir, stdin, stdout, stderr, HookOptions{
		SessionsDir:      sessionsDir,
		OverrideAuthPath: overrideAuthPath,
	})
}

// RunGitPrePushWithOptions enforces the Git pre-push hook using explicit HookOptions,
// including optional operator PolicyConfigPath resolution and shared push policy evaluation.
func RunGitPrePushWithOptions(workspaceDir string, stdin io.Reader, stdout, stderr io.Writer, opts HookOptions) int {
	_ = stdout
	if stderr == nil {
		stderr = io.Discard
	}
	policyPath, pathCode, pathErr := resolvePolicyConfigPathForHook(opts.SessionsDir, opts.PolicyConfigPath)
	if pathCode != DenialNone {
		fmt.Fprintln(stderr, RedactSensitiveTokens(pathErr))
		return 1
	}
	policy, policyCode, policyErr := ResolveEffectiveHookPolicy(policyPath)
	if policyCode != DenialNone {
		fmt.Fprintln(stderr, RedactSensitiveTokens(policyErr))
		return 1
	}

	var raw []byte
	if stdin != nil {
		var err error
		raw, err = io.ReadAll(io.LimitReader(stdin, maxPrePushBytes+1))
		if err != nil {
			fmt.Fprintf(stderr, "CrossVerify push gate: failed reading git pre-push stdin: %s\n", RedactSensitiveTokens(err.Error()))
			return 1
		}
		if len(raw) > maxPrePushBytes {
			fmt.Fprintln(stderr, "CrossVerify push gate: git pre-push stdin exceeds maximum size limit; failing closed.")
			return 1
		}
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	specs, deleted, deleteOnly, parseErr := parseGitPrePushLinesDetailed(lines)
	if parseErr != "" {
		fmt.Fprintln(stderr, RedactSensitiveTokens(parseErr))
		return 1
	}
	// Git passes empty stdin to pre-push when 0 refs need updating (already up-to-date).
	if len(specs) == 0 && len(deleted) == 0 && !deleteOnly {
		return 0
	}
	if policy.Mode == config.GitPolicyModeAdvisory {
		return 0
	}

	if strings.TrimSpace(workspaceDir) == "" {
		wd, err := os.Getwd()
		if err != nil || strings.TrimSpace(wd) == "" {
			fmt.Fprintln(stderr, "CrossVerify push gate: could not determine workspace directory; failing closed.")
			return 1
		}
		workspaceDir = wd
	}
	activeIndex := resolveActiveGitIndexPath(os.Getenv("GIT_INDEX_FILE"), workspaceDir)
	activeGitDir := resolveActiveGitIndexPath(os.Getenv("GIT_DIR"), workspaceDir)
	activeWorkTree := resolveActiveGitIndexPath(os.Getenv("GIT_WORK_TREE"), workspaceDir)

	resolved := resolveRepoContext(GitTargetOptions{
		WorkDir:   workspaceDir,
		GitDir:    activeGitDir,
		WorkTree:  activeWorkTree,
		IndexFile: activeIndex,
	}, string(DeliveryPush))
	resolved.TargetRefSpecs = specs
	resolved.DeletedRefSpecs = deleted
	resolved.DeleteOnly = deleteOnly

	if policy.Mode == config.GitPolicyModeProtected && policy.GateNonProtectedForcePush && resolved.ResolutionErr == "" {
		populatePrePushStdinAncestry(&resolved)
	}

	gated, deleteProtected := evaluatePushPolicy(policy, &resolved)
	if !gated {
		return 0
	}
	if resolved.ResolutionErr != "" {
		fmt.Fprintln(stderr, RedactSensitiveTokens(resolved.ResolutionErr))
		return 1
	}

	now := time.Now().UTC()
	overrideToken := strings.TrimSpace(os.Getenv("CROSSVERIFY_OVERRIDE_TOKEN"))
	auth := NewAuthorizerWithOverrideAuth(opts.SessionsDir, opts.OverrideAuthPath)

	if gatedDeleted := gatedDeletedPushRefs(policy, &resolved); len(gatedDeleted) > 0 {
		delDec := auth.authorizeDeletedPushRefs(resolved, gatedDeleted, deleteProtected, overrideToken, false, now)
		if !delDec.Allowed {
			fmt.Fprintln(stderr, RedactSensitiveTokens(delDec.Reason))
			return 1
		}
		if len(resolved.TargetRefSpecs) == 0 {
			return 0
		}
	}

	dec := auth.authorizeDeliveryWithResolved(DeliveryRequest{
		Action:           DeliveryPush,
		WorkDir:          workspaceDir,
		GitDir:           activeGitDir,
		WorkTree:         activeWorkTree,
		IndexFile:        activeIndex,
		TargetRefSpecs:   resolved.TargetRefSpecs,
		DeleteOnly:       resolved.DeleteOnly,
		OverrideToken:    overrideToken,
		PassTTL:          policy.PassTTL,
		HumanApprovalTTL: policy.HumanApprovalTTL,
		Now:              now,
	}, &resolved)
	if !dec.Allowed {
		fmt.Fprintln(stderr, RedactSensitiveTokens(dec.Reason))
		return 1
	}
	return 0
}
