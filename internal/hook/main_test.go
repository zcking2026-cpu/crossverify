package hook

import (
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"crossverify/internal/session"
)

var (
	hookSeedBaseEnv        []string
	hookEmptyGlobalCfgPath string

	hookSeedRootMu sync.Mutex
	hookSeedRoot   string

	seedGitRepoOnce sync.Once
	seedGitRepoDir  string
	seedGitRepoErr  error

	seedOverrideAuthOnce  sync.Once
	seedOverrideAuthBytes []byte
	seedOverrideAuthErr   error

	legacyPolicyCfgOnce sync.Once
	legacyPolicyCfgPath string
	legacyPolicyCfgErr  error
)

var hookBaselineUnsetEnvKeys = []string{
	"CROSSVERIFY_HOOK_MODE",
	"CROSSVERIFY_STRICT_COMMIT_GATE",
	"CROSSVERIFY_PROTECTED_BRANCHES",
	"CROSSVERIFY_HOOK_MAX_AGE_MINUTES",
	"CROSSVERIFY_OVERRIDE_TOKEN",
	"CROSSVERIFY_SKIP_HOOK",
	"CROSSVERIFY_PRETOOL_FORMAT",
}

func TestMain(m *testing.M) {
	if os.Getenv("CROSSVERIFY_HOOK_TEST_HELPER_PRE_PUSH") != "1" {
		if root, err := ensureHookSeedRoot(); err == nil {
			emptyCfg := filepath.Join(root, "empty_global_gitconfig")
			if err := os.WriteFile(emptyCfg, []byte(""), 0o600); err == nil {
				hookEmptyGlobalCfgPath = emptyCfg
				_ = os.Setenv("GIT_CONFIG_GLOBAL", emptyCfg)
				_ = os.Setenv("GIT_CONFIG_SYSTEM", os.DevNull)
			}
		}
		for _, key := range hookBaselineUnsetEnvKeys {
			_ = os.Unsetenv(key)
		}
	}
	hookSeedBaseEnv = buildCleanGitSeedEnv(os.Environ())
	code := m.Run()
	hookSeedRootMu.Lock()
	root := hookSeedRoot
	hookSeedRoot = ""
	hookSeedRootMu.Unlock()
	if root != "" {
		removeAllWritable(root)
	}
	os.Exit(code)
}

// assertCleanHookTestEnv verifies (read-only, without mutating process env) that
// the TestMain hermetic baseline is active so parallel hook tests never depend on
// host ~/.gitconfig or ambient CROSSVERIFY_* environment variables.
func assertCleanHookTestEnv(t *testing.T) {
	t.Helper()
	for _, key := range hookBaselineUnsetEnvKeys {
		if v := os.Getenv(key); v != "" {
			t.Fatalf("expected clean hook baseline env with %s unset, got %q", key, v)
		}
	}
	if hookEmptyGlobalCfgPath != "" && os.Getenv("GIT_CONFIG_GLOBAL") != hookEmptyGlobalCfgPath {
		t.Fatalf("expected GIT_CONFIG_GLOBAL=%q, got %q", hookEmptyGlobalCfgPath, os.Getenv("GIT_CONFIG_GLOBAL"))
	}
	if os.Getenv("GIT_CONFIG_SYSTEM") != os.DevNull {
		t.Fatalf("expected GIT_CONFIG_SYSTEM=%q, got %q", os.DevNull, os.Getenv("GIT_CONFIG_SYSTEM"))
	}
}

func buildCleanGitSeedEnv(base []string) []string {
	stripped := make([]string, 0, len(base)+3)
	for _, kv := range base {
		k, _, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		upper := strings.ToUpper(k)
		switch upper {
		case "GIT_DIR",
			"GIT_WORK_TREE",
			"GIT_INDEX_FILE",
			"GIT_COMMON_DIR",
			"GIT_OBJECT_DIRECTORY",
			"GIT_ALTERNATE_OBJECT_DIRECTORIES",
			"GIT_CONFIG",
			"GIT_CONFIG_GLOBAL",
			"GIT_CONFIG_SYSTEM",
			"GIT_CONFIG_NOSYSTEM",
			"GIT_CONFIG_PARAMETERS",
			"GIT_CONFIG_COUNT":
			continue
		}
		if strings.HasPrefix(upper, "GIT_CONFIG_KEY_") || strings.HasPrefix(upper, "GIT_CONFIG_VALUE_") {
			continue
		}
		stripped = append(stripped, kv)
	}
	stripped = append(stripped,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
	)
	return stripped
}

func ensureHookSeedRoot() (string, error) {
	hookSeedRootMu.Lock()
	defer hookSeedRootMu.Unlock()
	if hookSeedRoot != "" {
		return hookSeedRoot, nil
	}
	dir, err := os.MkdirTemp("", "crossverify-hook-seeds-*")
	if err != nil {
		return "", err
	}
	_ = os.Chmod(dir, 0o700)
	hookSeedRoot = dir
	return dir, nil
}

func removeAllWritable(root string) {
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			_ = os.Chmod(path, 0o700)
		} else {
			_ = os.Chmod(path, 0o600)
		}
		return nil
	})
	_ = os.RemoveAll(root)
}

func ensureSeedGitRepo(t *testing.T) string {
	t.Helper()
	seedGitRepoOnce.Do(func() {
		root, err := ensureHookSeedRoot()
		if err != nil {
			seedGitRepoErr = err
			return
		}
		dir := filepath.Join(root, "seed-repo")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			seedGitRepoErr = err
			return
		}
		run := func(args ...string) error {
			cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
			if len(hookSeedBaseEnv) > 0 {
				cmd.Env = hookSeedBaseEnv
			} else {
				cmd.Env = buildCleanGitSeedEnv(os.Environ())
			}
			if out, err := cmd.CombinedOutput(); err != nil {
				return &seedGitErr{args: args, err: err, out: string(out)}
			}
			return nil
		}
		if err := run("init", "-b", "main"); err != nil {
			seedGitRepoErr = err
			return
		}
		if err := run("config", "user.name", "test"); err != nil {
			seedGitRepoErr = err
			return
		}
		if err := run("config", "user.email", "test@example.com"); err != nil {
			seedGitRepoErr = err
			return
		}
		if err := os.WriteFile(filepath.Join(dir, "app.go"), []byte("package app\n"), 0o600); err != nil {
			seedGitRepoErr = err
			return
		}
		if err := run("add", "."); err != nil {
			seedGitRepoErr = err
			return
		}
		if err := run("commit", "-m", "initial"); err != nil {
			seedGitRepoErr = err
			return
		}
		// Strip unused sample hook templates once in the seed so per-test copies avoid redundant I/O.
		if hookEntries, rerr := os.ReadDir(filepath.Join(dir, ".git", "hooks")); rerr == nil {
			for _, entry := range hookEntries {
				if strings.HasSuffix(entry.Name(), ".sample") {
					_ = os.Remove(filepath.Join(dir, ".git", "hooks", entry.Name()))
				}
			}
		}
		// Normalize owner write bits so cross-platform copies and cleanup never trip read-only git object files.
		_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			info, statErr := d.Info()
			if statErr != nil {
				return nil
			}
			perm := info.Mode().Perm()
			if d.IsDir() {
				_ = os.Chmod(path, perm|0o700)
			} else {
				_ = os.Chmod(path, perm|0o200)
			}
			return nil
		})
		seedGitRepoDir = dir
	})
	if seedGitRepoErr != nil {
		t.Fatalf("build seed git repo: %v", seedGitRepoErr)
	}
	return seedGitRepoDir
}

type seedGitErr struct {
	args []string
	err  error
	out  string
}

func (e *seedGitErr) Error() string {
	return "git " + strings.Join(e.args, " ") + ": " + e.err.Error() + "\n" + e.out
}

func copyDirRecursive(t *testing.T, src, dst string) {
	t.Helper()
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", src, err)
	}
	for _, entry := range entries {
		srcPath := filepath.Join(src, entry.Name())
		dstPath := filepath.Join(dst, entry.Name())
		info, err := entry.Info()
		if err != nil {
			t.Fatalf("entry.Info(%s): %v", srcPath, err)
		}
		if entry.IsDir() {
			if err := os.MkdirAll(dstPath, info.Mode().Perm()|0o700); err != nil {
				t.Fatalf("MkdirAll(%s): %v", dstPath, err)
			}
			copyDirRecursive(t, srcPath, dstPath)
			continue
		}
		data, err := os.ReadFile(srcPath)
		if err != nil {
			t.Fatalf("ReadFile(%s): %v", srcPath, err)
		}
		if err := os.WriteFile(dstPath, data, info.Mode().Perm()|0o200); err != nil {
			t.Fatalf("WriteFile(%s): %v", dstPath, err)
		}
	}
}

// seedOverrideAuthFile copies a real 600k-iteration PBKDF2 override_auth.json
// generated lazily once per test binary into a private 0600 destination file.
func seedOverrideAuthFile(t *testing.T, dstPath string) {
	t.Helper()
	seedOverrideAuthOnce.Do(func() {
		root, err := ensureHookSeedRoot()
		if err != nil {
			seedOverrideAuthErr = err
			return
		}
		seedPath := filepath.Join(root, "override_auth_seed.json")
		seedNow := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
		if err := session.InitHumanOverrideAuth(seedPath, "crossverify-hook-test-seed-passphrase", seedNow); err != nil {
			seedOverrideAuthErr = err
			return
		}
		data, err := os.ReadFile(seedPath)
		if err != nil {
			seedOverrideAuthErr = err
			return
		}
		seedOverrideAuthBytes = data
	})
	if seedOverrideAuthErr != nil {
		t.Fatalf("seedOverrideAuthFile: %v", seedOverrideAuthErr)
	}
	if err := os.MkdirAll(filepath.Dir(dstPath), 0o700); err != nil {
		t.Fatalf("mkdir override auth dir: %v", err)
	}
	if err := os.WriteFile(dstPath, seedOverrideAuthBytes, 0o600); err != nil {
		t.Fatalf("write override auth seed to %s: %v", dstPath, err)
	}
}

// legacyPolicyConfigPath returns a lazy package-lifetime private operator config.yaml
// declaring git_policy.mode=legacy, allowing runPreToolJSON to evaluate legacy mode
// via HookOptions.PolicyConfigPath without mutating process environment variables.
func legacyPolicyConfigPath(t *testing.T) string {
	t.Helper()
	legacyPolicyCfgOnce.Do(func() {
		root, err := ensureHookSeedRoot()
		if err != nil {
			legacyPolicyCfgErr = err
			return
		}
		cfgPath := filepath.Join(root, "legacy_policy_config.yaml")
		if err := os.WriteFile(cfgPath, []byte("git_policy:\n  mode: legacy\n"), 0o600); err != nil {
			legacyPolicyCfgErr = err
			return
		}
		legacyPolicyCfgPath = cfgPath
	})
	if legacyPolicyCfgErr != nil {
		t.Fatalf("legacyPolicyConfigPath: %v", legacyPolicyCfgErr)
	}
	return legacyPolicyCfgPath
}

func TestSeedRepoMatchesFreshInit(t *testing.T) {
	t.Parallel()
	copied := initTestRepo(t)
	seedDir := ensureSeedGitRepo(t)

	runIn := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
		cmd.Env = buildCleanGitSeedEnv(os.Environ())
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git -C %s %v: %v\n%s", dir, args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	if got, want := runIn(copied, "rev-parse", "HEAD"), runIn(seedDir, "rev-parse", "HEAD"); got != want {
		t.Fatalf("copied HEAD = %q, want seed HEAD %q", got, want)
	}
	if got := runIn(copied, "symbolic-ref", "--short", "HEAD"); got != "main" {
		t.Fatalf("copied branch = %q, want main", got)
	}
	if got := runIn(copied, "status", "--porcelain"); got != "" {
		t.Fatalf("copied repo must be clean, got status %q", got)
	}
	gotBytes, err := os.ReadFile(filepath.Join(copied, "app.go"))
	if err != nil {
		t.Fatalf("read copied app.go: %v", err)
	}
	if !bytes.Equal(gotBytes, []byte("package app\n")) {
		t.Fatalf("copied app.go = %q, want %q", string(gotBytes), "package app\n")
	}
	if got := runIn(copied, "config", "user.name"); got != "test" {
		t.Fatalf("copied user.name = %q, want %q", got, "test")
	}
	if got := runIn(copied, "config", "user.email"); got != "test@example.com" {
		t.Fatalf("copied user.email = %q, want %q", got, "test@example.com")
	}
	if got := runIn(copied, "log", "-1", "--format=%an <%ae>"); got != "test <test@example.com>" {
		t.Fatalf("copied commit author = %q, want %q", got, "test <test@example.com>")
	}
	// Mutating one copied repository must not affect a separate copy from the same seed.
	if err := os.WriteFile(filepath.Join(copied, "app.go"), []byte("package app\n// mutated\n"), 0o600); err != nil {
		t.Fatalf("mutate copied app.go: %v", err)
	}
	copied2 := initTestRepo(t)
	gotBytes2, err := os.ReadFile(filepath.Join(copied2, "app.go"))
	if err != nil {
		t.Fatalf("read second copied app.go: %v", err)
	}
	if !bytes.Equal(gotBytes2, []byte("package app\n")) {
		t.Fatalf("second copy app.go mutated: got %q, want %q", string(gotBytes2), "package app\n")
	}
	if got := runIn(copied2, "status", "--porcelain"); got != "" {
		t.Fatalf("second copy must remain clean, got status %q", got)
	}
}
