package hook

import (
	"bytes"
	"context"
	"fmt"
	"path/filepath"
	"strings"

	"crossverify/internal/sandbox"
	"crossverify/internal/session"
)

var gitExecGuardHook func(op string)

func guardGitExec(op string) {
	if gitExecGuardHook != nil {
		gitExecGuardHook(op)
	}
}

func runHardenedGit(op, dir string, opts sandbox.GitRunOptions, stdin []byte, args ...string) (string, string, int, error) {
	guardGitExec(op)
	return sandbox.RunHardenedGitWithOptions(context.Background(), dir, opts, stdin, args...)
}

func gitResolveCommitSHA(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	out, _, code, err := runHardenedGit("gitResolveCommitSHA", repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", ref+"^{commit}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitResolveRefOID(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	out, _, code, err := runHardenedGit("gitResolveRefOID", repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", ref)
	if err != nil || code != 0 {
		return ""
	}
	oid := strings.TrimSpace(out)
	if !isValidHexOID(oid) {
		return ""
	}
	return oid
}

func gitResolveTreeSHA(repoRoot string, gitOpts sandbox.GitRunOptions, commitOrRef string) string {
	out, _, code, err := runHardenedGit("gitResolveTreeSHA", repoRoot, gitOpts, nil, "rev-parse", "--verify", "--quiet", commitOrRef+"^{tree}")
	if err != nil || code != 0 {
		return ""
	}
	return strings.TrimSpace(out)
}

func gitCommitPathModeAndOID(repoRoot string, gitOpts sandbox.GitRunOptions, commitSHA, relSlash string) string {
	out, _, code, err := runHardenedGit("gitCommitPathModeAndOID", repoRoot, gitOpts, nil, "ls-tree", "-z", commitSHA, "--", relSlash)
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

func gitShowRefExists(repoRoot string, gitOpts sandbox.GitRunOptions, fullRef string) bool {
	if strings.TrimSpace(repoRoot) == "" || strings.TrimSpace(fullRef) == "" {
		return false
	}
	_, _, code, err := runHardenedGit("gitShowRefExists", repoRoot, gitOpts, nil, "show-ref", "--verify", "--quiet", fullRef)
	return err == nil && code == 0
}

func gitResolveSymbolicHEAD(repoRoot string, gitOpts sandbox.GitRunOptions) string {
	if strings.TrimSpace(repoRoot) == "" {
		return ""
	}
	out, _, code, err := runHardenedGit("gitResolveSymbolicHEAD", repoRoot, gitOpts, nil, "symbolic-ref", "--quiet", "HEAD")
	if err != nil || code != 0 {
		return ""
	}
	s := strings.TrimSpace(out)
	if strings.HasPrefix(s, "refs/") {
		return s
	}
	return ""
}

func gitResolveSymbolicFullRef(repoRoot string, gitOpts sandbox.GitRunOptions, ref string) string {
	if strings.TrimSpace(ref) == "" {
		return ""
	}
	out, _, code, err := runHardenedGit("gitResolveSymbolicFullRef", repoRoot, gitOpts, nil, "rev-parse", "--symbolic-full-name", ref)
	if err != nil || code != 0 {
		return ""
	}
	s := strings.TrimSpace(out)
	if strings.HasPrefix(s, "refs/") {
		return s
	}
	return ""
}

func gitLocalBranchExists(dir string, opts sandbox.GitRunOptions, branch string) bool {
	if strings.TrimSpace(dir) == "" || strings.TrimSpace(branch) == "" {
		return false
	}
	_, _, code, err := runHardenedGit("gitLocalBranchExists", dir, opts, nil, "show-ref", "--verify", "--quiet", "refs/heads/"+branch)
	return err == nil && code == 0
}

// gitIsAncestor reports whether ancestorOID is an ancestor of descendantOID.
// Returns (isAncestor, known); when git cannot inspect either commit (e.g. missing object), known is false.
func gitIsAncestor(repoRoot string, gitOpts sandbox.GitRunOptions, ancestorOID, descendantOID string) (bool, bool) {
	if strings.TrimSpace(repoRoot) == "" || strings.TrimSpace(ancestorOID) == "" || strings.TrimSpace(descendantOID) == "" {
		return false, false
	}
	_, _, code, err := runHardenedGit("gitIsAncestor", repoRoot, gitOpts, nil, "merge-base", "--is-ancestor", ancestorOID, descendantOID)
	if err != nil {
		return false, false
	}
	switch code {
	case 0:
		return true, true
	case 1:
		return false, true
	default:
		return false, false
	}
}

func isValidHexOID(s string) bool {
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

func isAllZeroOID(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] != '0' {
			return false
		}
	}
	return true
}

func isValidPrePushRemoteRef(ref string) bool {
	return session.IsValidCanonicalGitRef(ref)
}

func parseGitPrePushLines(lines []string) (specs []TargetRefSpec, deleteOnly bool, errMsg string) {
	specs, _, deleteOnly, errMsg = parseGitPrePushLinesDetailed(lines)
	return specs, deleteOnly, errMsg
}

func parseGitPrePushLinesDetailed(lines []string) (specs []TargetRefSpec, deleted []TargetRefSpec, deleteOnly bool, errMsg string) {
	sawDelete := false
	expectedOIDLen := 0
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) != 4 {
			return nil, nil, false, "CrossVerify push gate: malformed git pre-push stdin line (expected '<local_ref> <local_sha> <remote_ref> <remote_sha>'); failing closed."
		}
		localRef, localSHA, remoteRef, remoteSHA := fields[0], fields[1], fields[2], fields[3]
		if !isValidHexOID(localSHA) || !isValidHexOID(remoteSHA) || len(localSHA) != len(remoteSHA) {
			return nil, nil, false, "CrossVerify push gate: invalid or mismatched object SHA in git pre-push stdin; failing closed."
		}
		if expectedOIDLen == 0 {
			expectedOIDLen = len(localSHA)
		} else if len(localSHA) != expectedOIDLen {
			return nil, nil, false, "CrossVerify push gate: inconsistent object SHA width in git pre-push stdin; failing closed."
		}
		if !isValidPrePushRemoteRef(remoteRef) {
			return nil, nil, false, fmt.Sprintf("CrossVerify push gate: invalid remote ref %q in git pre-push stdin; failing closed.", RedactSensitiveTokens(remoteRef))
		}
		localZero := isAllZeroOID(localSHA)
		if localRef == "(delete)" {
			if !localZero {
				return nil, nil, false, "CrossVerify push gate: malformed delete entry with non-zero local SHA in git pre-push stdin; failing closed."
			}
			sawDelete = true
			deleted = append(deleted, TargetRefSpec{
				RemoteRef: remoteRef,
				RemoteOID: remoteSHA,
				IsDelete:  true,
			})
			continue
		}
		if localZero {
			return nil, nil, false, fmt.Sprintf("CrossVerify push gate: zero local SHA with non-delete local ref %q in git pre-push stdin; failing closed.", RedactSensitiveTokens(localRef))
		}
		canonicalRef := ""
		if strings.HasPrefix(localRef, "refs/") {
			canonicalRef = localRef
		} else if localRef == "HEAD" {
			canonicalRef = "HEAD"
		}
		specs = append(specs, TargetRefSpec{
			Ref:       canonicalRef,
			RemoteRef: remoteRef,
			CommitSHA: localSHA,
			RemoteOID: remoteSHA,
		})
	}
	if len(specs) == 0 && sawDelete {
		return nil, deleted, true, ""
	}
	return specs, deleted, false, ""
}
