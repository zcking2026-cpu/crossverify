package pathutil

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// CanonicalizeRoot resolves workspaceRoot to an absolute, cleaned, symlink-resolved root path.
func CanonicalizeRoot(workspaceRoot string) (string, error) {
	absRoot, err := filepath.Abs(filepath.FromSlash(workspaceRoot))
	if err != nil {
		return "", err
	}
	if evalRoot, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = evalRoot
	}
	return filepath.Clean(absRoot), nil
}

// IsWithinCanonicalRoot reports whether target is contained inside canonRoot.
// On Windows it compares volumes case-insensitively while preserving exact component
// casing (plus os.SameFile fallback for case-insensitive existing directories).
func IsWithinCanonicalRoot(canonRoot, target string) bool {
	if canonRoot == "" || target == "" {
		return false
	}
	rootClean := filepath.Clean(canonRoot)
	candClean := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		rv := filepath.VolumeName(rootClean)
		cv := filepath.VolumeName(candClean)
		if !strings.EqualFold(rv, cv) {
			return false
		}
		rootRest := rootClean[len(rv):]
		candRest := candClean[len(cv):]
		rel, err := filepath.Rel(rootRest, candRest)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return true
		}
		if fiR, errR := os.Stat(rootClean); errR == nil {
			if fiC, errC := os.Stat(candClean); errC == nil && os.SameFile(fiR, fiC) {
				return true
			}
			cur := candClean
			for {
				parent := filepath.Dir(cur)
				if parent == cur {
					break
				}
				if fiP, errP := os.Stat(parent); errP == nil && os.SameFile(fiR, fiP) {
					return true
				}
				cur = parent
			}
		}
		return false
	}
	rel, err := filepath.Rel(rootClean, candClean)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

// ResolveWorkspacePath is the single shared workspace containment & canonical path identity
// implementation used by both sandbox reads and gate evidence attribution (F-009).
//   - Relative paths must stay inside canonRoot both before and after symlink resolution.
//   - Absolute paths (including paths through symlinked workspace root aliases) have symlinks
//     resolved first (or via deepest existing ancestor if missing) and are then verified against canonRoot.
//   - When stripModelPunct is true (for LLM prose citations), surrounding whitespace and quotes/backticks are trimmed.
//   - When stripModelPunct is false (for structured sandbox/artifact paths), literal punctuation and boundary whitespace are preserved.
func ResolveWorkspacePath(rawPath, workspaceRoot string, stripModelPunct bool) (resolvedAbs, relSlash string, missingOnDisk bool, err error) {
	if stripModelPunct {
		rawPath = strings.TrimSpace(rawPath)
		rawPath = strings.Trim(rawPath, "`\"'")
	}
	if rawPath == "" {
		return "", "", false, fmt.Errorf("empty workspace path")
	}

	if strings.TrimSpace(workspaceRoot) == "" {
		p := filepath.ToSlash(filepath.Clean(filepath.FromSlash(rawPath)))
		p = strings.TrimPrefix(p, "./")
		if p == "" || p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.HasPrefix(p, "/") || (len(p) >= 2 && p[1] == ':') {
			return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
		}
		return p, p, false, nil
	}

	canonRoot, err := CanonicalizeRoot(workspaceRoot)
	if err != nil {
		return "", "", false, err
	}

	native := filepath.FromSlash(rawPath)
	isAbsInput := filepath.IsAbs(native)
	var candidate string
	if isAbsInput {
		candidate = filepath.Clean(native)
	} else {
		candidate = filepath.Clean(filepath.Join(canonRoot, native))
		if !IsWithinCanonicalRoot(canonRoot, candidate) {
			return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
		}
	}

	if resolved, eerr := filepath.EvalSymlinks(candidate); eerr == nil {
		if !IsWithinCanonicalRoot(canonRoot, resolved) {
			if isAbsInput {
				return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
			}
			return "", "", false, fmt.Errorf("symlink escapes workspace root: %s", rawPath)
		}
		rel, rerr := filepath.Rel(canonRoot, resolved)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
		}
		return resolved, filepath.ToSlash(rel), false, nil
	} else if !os.IsNotExist(eerr) {
		return "", "", false, eerr
	}

	// Target does not exist on disk: walk upward to the deepest existing ancestor to verify containment.
	var tail []string
	cur := candidate
	for {
		parent := filepath.Dir(cur)
		base := filepath.Base(cur)
		if base == ".." {
			return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
		}
		tail = append([]string{base}, tail...)
		if parent == cur {
			return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
		}
		cur = parent
		if resolvedAnc, aerr := filepath.EvalSymlinks(cur); aerr == nil {
			if !IsWithinCanonicalRoot(canonRoot, resolvedAnc) {
				return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
			}
			relAnc, rerr := filepath.Rel(canonRoot, resolvedAnc)
			if rerr != nil || relAnc == ".." || strings.HasPrefix(relAnc, ".."+string(os.PathSeparator)) {
				return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
			}
			joinedRel := filepath.Clean(filepath.Join(append([]string{relAnc}, tail...)...))
			if joinedRel == ".." || strings.HasPrefix(joinedRel, ".."+string(os.PathSeparator)) {
				return "", "", false, fmt.Errorf("path %q escapes workspace root", rawPath)
			}
			return filepath.Join(canonRoot, joinedRel), filepath.ToSlash(joinedRel), true, nil
		}
	}
}

// IsDevNullPath reports whether p refers to the OS null device (/dev/null or, on Windows, NUL).
func IsDevNullPath(p string) bool {
	t := strings.TrimSpace(p)
	if t == "" {
		return false
	}
	if t == os.DevNull || t == "/dev/null" {
		return true
	}
	return runtime.GOOS == "windows" && strings.EqualFold(t, "NUL")
}

