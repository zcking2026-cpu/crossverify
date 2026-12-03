package hook

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func resolvePhysicalDirStep(base, step string) string {
	phys := resolveDirStep(base, step)
	if phys == "" {
		return ""
	}
	if real, err := filepath.EvalSymlinks(phys); err == nil && strings.TrimSpace(real) != "" {
		return real
	}
	return phys
}
