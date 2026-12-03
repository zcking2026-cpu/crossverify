package hook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"unicode/utf8"
)

func resolveDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) || isWindowsDriveAbs(step) {
		return step
	}
	if runtime.GOOS == "windows" {
		if strings.HasPrefix(step, `\`) || strings.HasPrefix(step, `/`) {
			if vol := filepath.VolumeName(base); vol != "" {
				return vol + step
			}
			return step
		}
		if vol := filepath.VolumeName(step); vol != "" {
			return step
		}
	}
	if base == "" {
		return step
	}
	vol := ""
	if runtime.GOOS == "windows" {
		vol = filepath.VolumeName(base)
	}
	rest := base[len(vol):]
	trimmedRest := strings.TrimRight(rest, `/\`)
	if trimmedRest == "" {
		if rest != "" {
			return vol + rest[:1] + step
		}
		return vol + step
	}
	return vol + trimmedRest + string(os.PathSeparator) + step
}

func resolveLogicalDirStep(base, step string) string {
	if step == "" {
		return base
	}
	if filepath.IsAbs(step) || isWindowsDriveAbs(step) {
		return filepath.Clean(step)
	}
	if base != "" {
		return filepath.Clean(resolveDirStep(base, step))
	}
	return filepath.Clean(step)
}

func canSafelyEvalSymlinks(path string) bool {
	if path == "" || !utf8.ValidString(path) || strings.ContainsRune(path, 0) {
		return false
	}
	if runtime.GOOS == "windows" {
		if vol := filepath.VolumeName(path); vol != "" {
			// Go's Windows filepath.EvalSymlinks calls strings.ToUpper(vol) and slices path[len(upperVol):],
			// which panics if invalid UTF-8 or a multi-byte rune expands in UTF-8 byte length (e.g. "\x9f:" or "\\\\ȿ\\share").
			if len(strings.ToUpper(vol)) != len(vol) || len(vol) > len(path) {
				return false
			}
			for i := 0; i < len(vol); i++ {
				if vol[i] >= 0x80 {
					return false
				}
			}
		}
	}
	return true
}

func resolvePhysicalDirStep(base, step string) string {
	phys := resolveDirStep(base, step)
	if phys == "" || !canSafelyEvalSymlinks(phys) {
		return phys
	}
	if real, err := filepath.EvalSymlinks(phys); err == nil && strings.TrimSpace(real) != "" {
		return real
	}
	return phys
}
