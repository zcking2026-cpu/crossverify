package orchestrator

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"crossverify/internal/pathutil"
	"crossverify/internal/persistence"
	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

func isCommonLockfilePath(p string) bool {
	switch strings.ToLower(filepath.Base(filepath.ToSlash(p))) {
	case "pnpm-lock.yaml", "package-lock.json", "yarn.lock", "go.sum",
		"cargo.lock", "poetry.lock", "bun.lockb", "bun.lock",
		"composer.lock", "gemfile.lock", "uv.lock":
		return true
	default:
		return false
	}
}

// computeCandidateHash hashes candidate options, inline revision, and precomputed disk artifact digests
// from hashScopeDiskArtifacts so candidate cache keys and post-round evidence verification always bind
// to the exact same single file capture (F-016).
func computeCandidateHash(opts []types.CandidateOption, artifactPaths []string, artifactHashes map[string]string, unhashableArtifacts map[string]bool, inlineRev *types.InlineArtifactRev) (string, error) {
	h := sha256.New()
	encOpts, _ := json.Marshal(opts)
	h.Write(encOpts)
	h.Write([]byte("|"))
	if inlineRev != nil {
		h.Write([]byte(inlineRev.SHA256))
	}
	for _, p := range artifactPaths {
		if p == "" {
			continue
		}
		h.Write([]byte("|path:"))
		h.Write([]byte(p))
		if unhashableArtifacts[p] {
			return "", fmt.Errorf("candidate artifact %q could not be hashed", p)
		}
		digest, ok := artifactHashes[p]
		if !ok || digest == "" {
			return "", fmt.Errorf("missing precomputed hash for candidate artifact %q", p)
		}
		h.Write([]byte("="))
		h.Write([]byte(digest))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isUnderAnyDir(relPath string, dirs []string) bool {
	for _, d := range dirs {
		d = strings.TrimSuffix(d, "/")
		if d == "" {
			continue
		}
		if relPath == d || strings.HasPrefix(relPath, d+"/") {
			return true
		}
	}
	return false
}

func hashWorkspaceFileOrMissing(sb *sandbox.Sandbox, relPath string) string {
	if sb == nil {
		return ""
	}
	h, err := sb.HashWorkspaceFile(relPath)
	if err == nil {
		return h
	}
	if errors.Is(err, os.ErrNotExist) {
		return "<missing>"
	}
	return ""
}

// evidenceMatchesArtifactHash checks whether evs inspected rawPath AND whether every delivered
// evidence entry for that canonical path matches the pre-round expectedSHA (F-016).
func evidenceMatchesArtifactHash(evs []types.FileEvidence, rawPath, workspaceRoot, expectedSHA string) (covered bool, consistent bool) {
	_, rel, _, err := pathutil.ResolveWorkspacePath(rawPath, workspaceRoot, false)
	if err != nil || rel == "" {
		return false, true
	}
	consistent = true
	for _, ev := range evs {
		if ev.Path == "" {
			continue
		}
		evRel := ""
		native := filepath.FromSlash(ev.Path)
		if !filepath.IsAbs(native) {
			p := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(native)), "./")
			if p != "" && p != "." && p != ".." && !strings.HasPrefix(p, "../") {
				evRel = p
			}
		} else if _, r, _, rerr := pathutil.ResolveWorkspacePath(ev.Path, workspaceRoot, false); rerr == nil {
			evRel = r
		}
		if evRel != rel {
			continue
		}
		covered = true
		if ev.IsDeletion || expectedSHA == "" || ev.ContentSHA256 == "" || ev.ContentSHA256 != expectedSHA {
			consistent = false
		}
	}
	return covered, consistent
}

func buildWorktreeStateMap(gitCtx *types.TrustedGitContext) map[string]string {
	if gitCtx == nil || !gitCtx.Available {
		return nil
	}
	out := make(map[string]string, len(gitCtx.FileHashes)+len(gitCtx.DeletedFiles)+1)
	if gitCtx.HeadFullSHA != "" {
		out["<HEAD>"] = gitCtx.HeadFullSHA
	}
	for k, v := range gitCtx.FileHashes {
		out[k] = v
	}
	for _, p := range gitCtx.DeletedFiles {
		out[p] = "<deleted>"
	}
	return out
}

func writeSortedHashLines(h hash.Hash, prefix string, items []string) {
	if len(items) == 0 {
		return
	}
	sorted := slices.Clone(items)
	slices.Sort(sorted)
	for _, item := range sorted {
		h.Write([]byte(prefix + item + "\n"))
	}
}

func computeCodeRevHash(sb *sandbox.Sandbox, gitCtx *types.TrustedGitContext, mode types.DeliveryMode, artifactHashes map[string]string, unhashableArtifacts map[string]bool, inlineRev *types.InlineArtifactRev) (string, error) {
	if len(unhashableArtifacts) > 0 {
		return "", errors.New("one or more scope disk artifacts could not be hashed")
	}
	h := sha256.New()
	h.Write([]byte("mode:" + string(mode) + "\n"))
	if inlineRev != nil {
		h.Write([]byte("inline:" + inlineRev.SHA256 + "\n"))
	}
	artKeys := make([]string, 0, len(artifactHashes))
	for k := range artifactHashes {
		artKeys = append(artKeys, k)
	}
	slices.Sort(artKeys)
	for _, k := range artKeys {
		h.Write([]byte("art:" + k + "=" + artifactHashes[k] + "\n"))
	}
	if gitCtx != nil && gitCtx.Available {
		if !gitCtx.InventoryComplete {
			return "", errors.New("git inventory is incomplete")
		}
		h.Write([]byte("git_head:" + gitCtx.HeadFullSHA + "\n"))
		fhKeys := make([]string, 0, len(gitCtx.FileHashes))
		for k := range gitCtx.FileHashes {
			fhKeys = append(fhKeys, k)
		}
		slices.Sort(fhKeys)
		for _, k := range fhKeys {
			h.Write([]byte("fh:" + k + "=" + gitCtx.FileHashes[k] + "\n"))
		}
		if len(gitCtx.StagedFileHashes) > 0 {
			sfKeys := make([]string, 0, len(gitCtx.StagedFileHashes))
			for k := range gitCtx.StagedFileHashes {
				sfKeys = append(sfKeys, k)
			}
			slices.Sort(sfKeys)
			for _, k := range sfKeys {
				h.Write([]byte("sfh:" + k + "=" + gitCtx.StagedFileHashes[k] + "\n"))
			}
		}
		writeSortedHashLines(h, "del:", gitCtx.DeletedFiles)
		writeSortedHashLines(h, "chg:", gitCtx.ChangedFiles)
		writeSortedHashLines(h, "drt:", gitCtx.DirtyFiles)
		return hex.EncodeToString(h.Sum(nil)), nil
	}
	if sb == nil {
		return "", errors.New("sandbox unavailable")
	}
	treeDigest, err := sb.ComputeWorkspaceFingerprint(sandbox.WorkspaceFingerprintOptions{ExcludeSensitive: true})
	if err != nil {
		return "", err
	}
	h.Write([]byte("tree:" + treeDigest + "\n"))
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashScopeDiskArtifacts(sb *sandbox.Sandbox, req persistence.PersistedAuditSpec) (allPaths []string, hashes map[string]string, unhashable map[string]bool) {
	seen := map[string]bool{}
	hashes = map[string]string{}
	unhashable = map[string]bool{}
	add := func(p string) {
		// F-008: Preserve literal boundary whitespace on structured artifact/plan paths to match
		// pathutil.ResolveWorkspacePath(..., false) identity semantics.
		if p == "" || seen[p] {
			return
		}
		seen[p] = true
		allPaths = append(allPaths, p)
		if sb == nil {
			unhashable[p] = true
			return
		}
		if d, err := sb.HashWorkspaceFile(p); err == nil {
			hashes[p] = d
		} else {
			unhashable[p] = true
		}
	}
	if req.PlanPath != "" {
		add(req.PlanPath)
	}
	for _, p := range req.ArtifactPaths {
		add(p)
	}
	return allPaths, hashes, unhashable
}
