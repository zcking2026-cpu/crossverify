package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"crossverify/internal/pathutil"
	"crossverify/internal/types"
)

type GitResult struct {
	Available bool   `json:"available"`
	Output    string `json:"output,omitempty"`
	Message   string `json:"message,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

var blockedGitEnvVars = map[string]bool{
	"GIT_DIR":                          true,
	"GIT_COMMON_DIR":                   true,
	"GIT_WORK_TREE":                    true,
	"GIT_INDEX_FILE":                   true,
	"GIT_OBJECT_DIRECTORY":             true,
	"GIT_ALTERNATE_OBJECT_DIRECTORIES": true,
	"GIT_EXTERNAL_DIFF":                true,
	"GIT_PAGER":                        true,
	"GIT_SSH_COMMAND":                  true,
	"GIT_SSH":                          true,
	"GIT_CONFIG":                       true,
	"GIT_CONFIG_PARAMETERS":            true,
	"GIT_CONFIG_COUNT":                 true,
	"GIT_CONFIG_GLOBAL":                true,
	"GIT_CONFIG_SYSTEM":                true,
	"GIT_CONFIG_NOSYSTEM":              true,
	"GIT_LITERAL_PATHSPECS":            true,
	"GIT_GLOB_PATHSPECS":               true,
	"GIT_NOGLOB_PATHSPECS":             true,
	"GIT_ICASE_PATHSPECS":              true,
	"GIT_NO_LAZY_FETCH":                true,
	"GIT_ALLOW_PROTOCOL":               true,
	"GIT_PROTOCOL_FROM_USER":           true,
	"GIT_ASKPASS":                      true,
	"SSH_ASKPASS":                      true,
	"GIT_PROXY_COMMAND":                true,
	"GIT_NO_REPLACE_OBJECTS":           true,
}

func sanitizedGitBaseEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		eq := strings.IndexByte(kv, '=')
		if eq <= 0 {
			continue
		}
		key := strings.ToUpper(kv[:eq])
		if blockedGitEnvVars[key] || strings.HasPrefix(key, "GIT_CONFIG_KEY_") || strings.HasPrefix(key, "GIT_CONFIG_VALUE_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_LITERAL_PATHSPECS=1",
		"GIT_NO_LAZY_FETCH=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_ALLOW_PROTOCOL=",
		"GIT_PROTOCOL_FROM_USER=0",
	)
}

func sanitizedGitEnv() []string {
	return append(sanitizedGitBaseEnv(),
		"GIT_CONFIG_GLOBAL="+os.DevNull,
		"GIT_CONFIG_SYSTEM="+os.DevNull,
	)
}

// SnapshotConfigBaselineEnv returns the exact read-only Git configuration environment
// used by hardened shadow-config snapshot loading. It strips arbitrary config overrides
// (non-empty, non-devnull GIT_CONFIG_GLOBAL/GIT_CONFIG_SYSTEM, GIT_CONFIG_PARAMETERS,
// GIT_CONFIG_COUNT, GIT_CONFIG_KEY_*, GIT_CONFIG_VALUE_*) while preserving safe ambient
// config-suppression settings (GIT_CONFIG_NOSYSTEM and empty/devnull GIT_CONFIG_GLOBAL/
// GIT_CONFIG_SYSTEM) so invocation validation and hardened snapshot reads share one identical baseline.
func SnapshotConfigBaselineEnv(gitDir string) []string {
	var env []string
	for _, kv := range sanitizedGitBaseEnv() {
		if strings.HasPrefix(kv, "GIT_CONFIG_NOSYSTEM=") {
			continue
		}
		env = append(env, kv)
	}
	if v, ok := os.LookupEnv("GIT_CONFIG_NOSYSTEM"); ok && strings.TrimSpace(v) != "" {
		env = append(env, "GIT_CONFIG_NOSYSTEM="+v)
	}
	if v, ok := os.LookupEnv("GIT_CONFIG_SYSTEM"); ok && (v == "" || pathutil.IsDevNullPath(v)) {
		if v == "" {
			env = append(env, "GIT_CONFIG_SYSTEM=")
		} else {
			env = append(env, "GIT_CONFIG_SYSTEM="+os.DevNull)
		}
	}
	if v, ok := os.LookupEnv("GIT_CONFIG_GLOBAL"); ok && (v == "" || pathutil.IsDevNullPath(v)) {
		if v == "" {
			env = append(env, "GIT_CONFIG_GLOBAL=")
		} else {
			env = append(env, "GIT_CONFIG_GLOBAL="+os.DevNull)
		}
	}
	env = append(env, "GIT_PAGER=cat")
	if gitDir != "" {
		env = append(env, "GIT_DIR="+gitDir)
	}
	return env
}

// GitRunOptions configures explicit Git metadata/worktree/index/directory overrides for hardened hook commands.
type GitRunOptions struct {
	IndexFile string
	GitDir    string
	WorkTree  string
	CSteps    []string
}

// allowedShadowGitConfigKeys is the strict allowlist of non-executable repository settings copied
// into the immutable per-command shadow GIT_DIR config (F-002). Executable/helper/include keys
// (filter.*, diff.*, include.*, includeIf.*, core.fsmonitor, core.hooksPath, core.pager,
// credential.*, protocol.*, gpg.*, remote.*, submodule.*, alias.*, url.*) are NEVER copied.
var allowedShadowGitConfigKeys = map[string]bool{
	"core.repositoryformatversion": true,
	"core.filemode":                true,
	"core.bare":                    true,
	"core.symlinks":                true,
	"core.ignorecase":              true,
	"core.precomposeunicode":       true,
	"core.autocrlf":                true,
	"core.eol":                     true,
	"core.safecrlf":                true,
	"core.longpaths":               true,
	"core.protecthfs":              true,
	"core.protectntfs":             true,
	"core.sparsecheckout":          true,
	"core.sparsecheckoutcone":      true,
	"core.excludesfile":            true,
	"core.attributesfile":          true,
	"extensions.objectformat":      true,
	"extensions.refstorage":        true,
	"extensions.preciousobjects":   true,
	"extensions.noop":              true,
}

func quoteGitConfigValue(val string) (string, bool) {
	if strings.ContainsRune(val, 0) {
		return "", false
	}
	var b strings.Builder
	b.Grow(len(val) + 2)
	b.WriteByte('"')
	for i := 0; i < len(val); i++ {
		switch val[i] {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		case '\b':
			b.WriteString(`\b`)
		case '\r':
			// Git config values cannot contain raw CR cleanly; skip.
			continue
		default:
			b.WriteByte(val[i])
		}
	}
	b.WriteByte('"')
	return b.String(), true
}

func isGitPathDiscoveryArgs(args []string) bool {
	if len(args) < 2 || args[0] != "rev-parse" {
		return false
	}
	for _, a := range args[1:] {
		switch a {
		case "--git-dir", "--absolute-git-dir", "--git-common-dir", "--show-toplevel", "--git-path":
			return true
		}
	}
	return false
}

func hardenedGitBaseFlags() []string {
	return []string{
		"--no-optional-locks",
		"--no-replace-objects",
		"-c", "core.quotepath=false",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-c", "core.hooksPath=",
		"-c", "core.sshCommand=false",
		"-c", "core.askPass=",
		"-c", "core.gitProxy=",
		"-c", "credential.helper=",
		"-c", "protocol.allow=never",
		"-c", "log.showSignature=false",
		"-c", "gpg.program=false",
		"-c", "gpg.ssh.program=false",
		"-c", "gpg.x509.program=false",
		"-c", "gpg.openpgp.program=false",
		"-c", "diff.external=",
		"-c", "diff.noprefix=false",
		"-c", "diff.mnemonicPrefix=false",
		"-c", "diff.context=3",
		"-c", "diff.ignoreSubmodules=dirty",
		"-c", "status.submoduleSummary=false",
		"-c", "filter.lfs.clean=",
		"-c", "filter.lfs.smudge=",
		"-c", "filter.lfs.process=",
		"-c", "filter.lfs.required=false",
	}
}

func appendGitCSteps(args []string, steps []string) []string {
	for _, step := range steps {
		args = append(args, "-C", step)
	}
	return args
}

func buildDiscoveryGitEnv(opts GitRunOptions) []string {
	env := SnapshotConfigBaselineEnv(opts.GitDir)
	if opts.WorkTree != "" {
		env = append(env, "GIT_WORK_TREE="+opts.WorkTree)
	}
	if opts.IndexFile != "" {
		env = append(env, "GIT_INDEX_FILE="+opts.IndexFile)
	}
	return env
}

func execHardenedGitCmd(ctx context.Context, workDir string, env []string, stdinData []byte, fullArgs []string) (string, string, int, error) {
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	if workDir != "" {
		cmd.Dir = workDir
	}
	cmd.Env = env
	if stdinData != nil {
		cmd.Stdin = bytes.NewReader(stdinData)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			code = exitErr.ExitCode()
		} else {
			return "", stderr.String(), -1, err
		}
	}
	return stdout.String(), stderr.String(), code, nil
}

const defaultShadowIndexMaxBytes int64 = 64 * 1024 * 1024

var shadowIndexMaxBytes = defaultShadowIndexMaxBytes

// copyShadowIndexFile copies an existing regular Git index file into dst using a single open
// file descriptor for both Stat (size, type, mtime) and content reads, preserving exact mtime
// so Git's racy-git stat detection matches the live index bit-for-bit. Returns (false, nil)
// without creating dst when src does not exist (unborn repo or absent candidate). Fails closed
// on non-regular files, oversized indexes, I/O errors, or timestamp failures so the live index
// is never passed to Git.
func copyShadowIndexFile(src, dst string, maxBytes int64) (bool, error) {
	linfo, lerr := os.Lstat(src)
	if lerr != nil {
		if os.IsNotExist(lerr) {
			return false, nil
		}
		return false, fmt.Errorf("lstat git index %q for shadow copy: %w", src, lerr)
	}
	if !linfo.Mode().IsRegular() {
		return false, fmt.Errorf("git index %q is not a regular file (mode=%s)", src, linfo.Mode())
	}
	in, err := os.Open(src)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("open git index %q for shadow copy: %w", src, err)
	}
	defer in.Close()

	info, err := in.Stat()
	if err != nil {
		return false, fmt.Errorf("stat open git index %q: %w", src, err)
	}
	if !info.Mode().IsRegular() {
		return false, fmt.Errorf("git index %q is not a regular file (mode=%s)", src, info.Mode())
	}
	if info.Size() > maxBytes {
		return false, fmt.Errorf("git index %q exceeds shadow copy limit (%d > %d bytes)", src, info.Size(), maxBytes)
	}

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return false, fmt.Errorf("create shadow git index %q: %w", dst, err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(in, maxBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		_ = os.Remove(dst)
		return false, fmt.Errorf("copy git index %q into shadow dir: %w", src, copyErr)
	}
	if closeErr != nil {
		_ = os.Remove(dst)
		return false, fmt.Errorf("close shadow git index %q: %w", dst, closeErr)
	}
	if n > maxBytes {
		_ = os.Remove(dst)
		return false, fmt.Errorf("git index %q grew past shadow copy limit (%d bytes)", src, maxBytes)
	}
	if err := os.Chtimes(dst, info.ModTime(), info.ModTime()); err != nil {
		_ = os.Remove(dst)
		return false, fmt.Errorf("preserve shadow git index mtime for %q: %w", dst, err)
	}
	return true, nil
}

// parseGitSplitIndexBaseOID inspects a copied Git index file (v2, v3, or v4; SHA-1 or SHA-256)
// in O(1) memory and returns the lowercase hex OID referenced by its "link" split-index extension,
// or "" when the index is non-split, uses the all-zero null base OID, or cannot be parsed.
func parseGitSplitIndexBaseOID(indexPath string, hashSize int) (string, error) {
	if hashSize != 20 && hashSize != 32 {
		return "", fmt.Errorf("unsupported git hash size %d", hashSize)
	}
	f, err := os.Open(indexPath)
	if err != nil {
		return "", err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return "", err
	}
	if info.Size() < int64(12+hashSize) {
		return "", nil
	}
	end := info.Size() - int64(hashSize)
	br := bufio.NewReader(f)
	var pos int64

	readFull := func(buf []byte) bool {
		if pos+int64(len(buf)) > end {
			return false
		}
		if _, rerr := io.ReadFull(br, buf); rerr != nil {
			return false
		}
		pos += int64(len(buf))
		return true
	}
	discard := func(n int64) bool {
		if n < 0 || pos+n > end {
			return false
		}
		if n == 0 {
			return true
		}
		copied, derr := io.CopyN(io.Discard, br, n)
		pos += copied
		return derr == nil && copied == n
	}
	readByte := func() (byte, bool) {
		if pos >= end {
			return 0, false
		}
		b, rerr := br.ReadByte()
		if rerr != nil {
			return 0, false
		}
		pos++
		return b, true
	}

	var hdr [12]byte
	if !readFull(hdr[:]) || string(hdr[:4]) != "DIRC" {
		return "", nil
	}
	version := binary.BigEndian.Uint32(hdr[4:8])
	numEntries := binary.BigEndian.Uint32(hdr[8:12])
	if version < 2 || version > 4 {
		return "", nil
	}

	fixedPrefix := int64(40 + hashSize)
	var flagsBuf [2]byte
	for i := uint32(0); i < numEntries; i++ {
		entryStart := pos
		if !discard(fixedPrefix) || !readFull(flagsBuf[:]) {
			return "", nil
		}
		flags := binary.BigEndian.Uint16(flagsBuf[:])
		if version >= 3 && (flags&0x4000) != 0 {
			if !discard(2) {
				return "", nil
			}
		}
		if version == 4 {
			for {
				b, ok := readByte()
				if !ok {
					return "", nil
				}
				if b&0x80 == 0 {
					break
				}
			}
			for {
				b, ok := readByte()
				if !ok {
					return "", nil
				}
				if b == 0 {
					break
				}
			}
		} else {
			for {
				b, ok := readByte()
				if !ok {
					return "", nil
				}
				if b == 0 {
					break
				}
			}
			if rem := (pos - entryStart) % 8; rem != 0 {
				if !discard(8 - rem) {
					return "", nil
				}
			}
		}
	}

	var extHdr [8]byte
	for pos < end {
		if !readFull(extHdr[:]) {
			return "", nil
		}
		extSize := int64(binary.BigEndian.Uint32(extHdr[4:8]))
		if pos+extSize > end {
			return "", nil
		}
		if string(extHdr[:4]) == "link" {
			if extSize < int64(hashSize) {
				return "", nil
			}
			baseOID := make([]byte, hashSize)
			if !readFull(baseOID) {
				return "", nil
			}
			allZero := true
			for _, b := range baseOID {
				if b != 0 {
					allZero = false
					break
				}
			}
			if allZero {
				return "", nil
			}
			return hex.EncodeToString(baseOID), nil
		}
		if !discard(extSize) {
			return "", nil
		}
	}
	return "", nil
}

func copyRegularFileBounded(src, dst string, maxBytes int64) error {
	linfo, err := os.Lstat(src)
	if err != nil || !linfo.Mode().IsRegular() || linfo.Size() > maxBytes {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	data, err := io.ReadAll(io.LimitReader(in, maxBytes+1))
	if err != nil || int64(len(data)) > maxBytes {
		return err
	}
	return os.WriteFile(dst, data, 0o600)
}

func copyDirBounded(src, dst string, maxFiles int) error {
	count := 0
	return filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		rel, rerr := filepath.Rel(src, p)
		if rerr != nil {
			return rerr
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		count++
		if count > maxFiles {
			return fmt.Errorf("shadow refs copy exceeded %d files", maxFiles)
		}
		return copyRegularFileBounded(p, target, 1024*1024)
	})
}

// prepareIsolatedGitEnv constructs an immutable temporary shadow GIT_DIR containing ONLY strictly
// allowlisted non-executable config keys and read-only metadata/refs pointers, so the target Git
// subprocess NEVER opens the live repository .git/config, config.worktree, or any include.path file
// — eliminating config-mutation TOCTOU windows completely (F-002).
func (s *Sandbox) prepareIsolatedGitEnv(ctx context.Context, opts GitRunOptions) ([]string, func(), string, int, error) {
	noop := func() {}
	tctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	// 1. Discover real git-dir, git-common-dir, and (when inside a worktree) toplevel via read-only rev-parse.
	discEnv := sanitizedGitEnv()
	if opts.GitDir != "" {
		discEnv = append(discEnv, "GIT_DIR="+opts.GitDir)
	}
	if opts.WorkTree != "" {
		discEnv = append(discEnv, "GIT_WORK_TREE="+opts.WorkTree)
	}
	runRevParseEnv := func(env []string, rpArgs ...string) (string, string, int, error) {
		args := []string{
			"--no-optional-locks",
			"--no-replace-objects",
			"-c", "core.fsmonitor=false",
			"-c", "core.pager=cat",
			"-c", "core.hooksPath=",
			"-C", s.root,
		}
		args = appendGitCSteps(args, opts.CSteps)
		args = append(args, "rev-parse")
		args = append(args, rpArgs...)
		c := exec.CommandContext(tctx, "git", args...)
		c.Env = env
		var outB, errB bytes.Buffer
		c.Stdout = &outB
		c.Stderr = &errB
		if err := c.Run(); err != nil {
			if exitErr, ok := err.(*exec.ExitError); ok {
				return outB.String(), errB.String(), exitErr.ExitCode(), nil
			}
			return outB.String(), errB.String(), -1, err
		}
		return outB.String(), errB.String(), 0, nil
	}
	runRevParse := func(rpArgs ...string) (string, string, int, error) {
		return runRevParseEnv(discEnv, rpArgs...)
	}

	var realGitDir, realCommonDir, realWorkTree string
	if opts.WorkTree != "" {
		rpOut, rpErr, rpCode, err := runRevParse("--absolute-git-dir", "--git-common-dir")
		if err != nil {
			return nil, noop, rpErr, -1, err
		}
		if rpCode != 0 {
			return nil, noop, rpErr, rpCode, nil
		}
		rpLines := strings.Split(strings.TrimRight(strings.ReplaceAll(rpOut, "\r\n", "\n"), "\n"), "\n")
		if len(rpLines) < 2 || strings.TrimSpace(rpLines[0]) == "" || strings.TrimSpace(rpLines[1]) == "" {
			return nil, noop, "invalid rev-parse output", 128, nil
		}
		realGitDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(rpLines[0])))
		realCommonDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(rpLines[1])))
		wt := filepath.FromSlash(opts.WorkTree)
		if !filepath.IsAbs(wt) {
			wt = filepath.Join(s.root, wt)
		}
		realWorkTree = filepath.Clean(wt)
	} else {
		rpOut, rpErr, rpCode, err := runRevParse("--absolute-git-dir", "--git-common-dir", "--show-toplevel")
		if err != nil {
			return nil, noop, rpErr, -1, err
		}
		if rpCode == 0 {
			rpLines := strings.Split(strings.TrimRight(strings.ReplaceAll(rpOut, "\r\n", "\n"), "\n"), "\n")
			if len(rpLines) >= 3 && strings.TrimSpace(rpLines[0]) != "" && strings.TrimSpace(rpLines[1]) != "" {
				realGitDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(rpLines[0])))
				realCommonDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(rpLines[1])))
				if top := strings.TrimSpace(rpLines[2]); top != "" {
					realWorkTree = filepath.Clean(filepath.FromSlash(top))
				}
			}
		}
		if realGitDir == "" {
			// Fallback for bare repositories (no --show-toplevel).
			rpOut2, rpErr2, rpCode2, err2 := runRevParse("--absolute-git-dir", "--git-common-dir")
			if err2 != nil {
				return nil, noop, rpErr2, -1, err2
			}
			if rpCode2 != 0 {
				return nil, noop, rpErr2, rpCode2, nil
			}
			rpLines := strings.Split(strings.TrimRight(strings.ReplaceAll(rpOut2, "\r\n", "\n"), "\n"), "\n")
			if len(rpLines) < 2 || strings.TrimSpace(rpLines[0]) == "" || strings.TrimSpace(rpLines[1]) == "" {
				return nil, noop, "invalid rev-parse output", 128, nil
			}
			realGitDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(rpLines[0])))
			realCommonDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(rpLines[1])))
		}
	}
	if !filepath.IsAbs(realCommonDir) {
		// Mirror Git's get_common_dir_noenv without spawning an extra git subprocess on every call:
		// a worktree stores its relative/absolute common dir in <realGitDir>/commondir; standard,
		// bare, and submodule repositories have no commondir file and use realGitDir directly.
		if rawCD, rerr := os.ReadFile(filepath.Join(realGitDir, "commondir")); rerr == nil && strings.TrimSpace(string(rawCD)) != "" {
			cdVal := filepath.FromSlash(strings.TrimSpace(string(rawCD)))
			if filepath.IsAbs(cdVal) {
				realCommonDir = filepath.Clean(cdVal)
			} else {
				realCommonDir = filepath.Clean(filepath.Join(realGitDir, cdVal))
			}
		} else if os.IsNotExist(rerr) {
			realCommonDir = realGitDir
		} else if cdOut, _, cdCode, cdErr := runRevParse("--path-format=absolute", "--git-common-dir"); cdErr == nil && cdCode == 0 && strings.TrimSpace(cdOut) != "" {
			realCommonDir = filepath.Clean(filepath.FromSlash(strings.TrimSpace(cdOut)))
		} else {
			realCommonDir = realGitDir
		}
	}

	// 2. Snapshot ONLY allowlisted safe config keys via read-only `git config --includes --list -z`.
	// Read effective system/global/local config here so platform defaults (such as Git for Windows
	// core.autocrlf=true) are preserved accurately in shadow/config, while EVERY executable/helper
	// key is stripped by allowedShadowGitConfigKeys and target execution isolates via empty system/global configs.
	cfgArgs := []string{
		"--no-optional-locks",
		"--no-replace-objects",
		"-c", "core.fsmonitor=false",
		"-c", "core.pager=cat",
		"-C", s.root,
	}
	cfgArgs = appendGitCSteps(cfgArgs, opts.CSteps)
	cfgArgs = append(cfgArgs, "config", "--includes", "--list", "-z")
	cfgCmd := exec.CommandContext(tctx, "git", cfgArgs...)
	cfgCmd.Env = SnapshotConfigBaselineEnv(opts.GitDir)
	var cfgOut, cfgErr bytes.Buffer
	cfgCmd.Stdout = &cfgOut
	cfgCmd.Stderr = &cfgErr
	if err := cfgCmd.Run(); err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			if exitErr.ExitCode() != 1 {
				return nil, noop, "", -1, fmt.Errorf("git config inspection failed (exit %d): %s", exitErr.ExitCode(), strings.TrimSpace(cfgErr.String()))
			}
		} else {
			return nil, noop, "", -1, err
		}
	}

	type kv struct{ k, v string }
	var coreEntries, extEntries []kv
	repoFormatVer := ""
	for _, rec := range bytes.Split(cfgOut.Bytes(), []byte{0}) {
		if len(rec) == 0 {
			continue
		}
		rawKey := string(rec)
		rawVal := "true"
		if nl := bytes.IndexByte(rec, '\n'); nl >= 0 {
			rawKey = string(rec[:nl])
			rawVal = string(rec[nl+1:])
		}
		lowKey := strings.ToLower(rawKey)
		if !allowedShadowGitConfigKeys[lowKey] {
			continue
		}
		if lowKey == "core.repositoryformatversion" {
			repoFormatVer = strings.TrimSpace(rawVal)
			continue
		}
		dot := strings.IndexByte(lowKey, '.')
		if dot <= 0 || dot+1 >= len(lowKey) {
			continue
		}
		sec := lowKey[:dot]
		subKey := lowKey[dot+1:]
		if sec == "core" {
			coreEntries = append(coreEntries, kv{k: subKey, v: rawVal})
		} else if sec == "extensions" {
			extEntries = append(extEntries, kv{k: subKey, v: rawVal})
		}
	}

	var cfgBuf bytes.Buffer
	cfgBuf.WriteString("[core]\n")
	if len(extEntries) > 0 && repoFormatVer == "1" {
		cfgBuf.WriteString("\trepositoryformatversion = 1\n")
	} else {
		cfgBuf.WriteString("\trepositoryformatversion = 0\n")
	}
	for _, e := range coreEntries {
		if qv, ok := quoteGitConfigValue(e.v); ok {
			cfgBuf.WriteString("\t" + e.k + " = " + qv + "\n")
		}
	}
	if len(extEntries) > 0 {
		cfgBuf.WriteString("[extensions]\n")
		for _, e := range extEntries {
			if qv, ok := quoteGitConfigValue(e.v); ok {
				cfgBuf.WriteString("\t" + e.k + " = " + qv + "\n")
			}
		}
	}

	// 3. Populate temporary shadow GIT_DIR (never copying commondir or live repo config!).
	shadowDir, err := os.MkdirTemp("", "crossverify-gitshadow-*")
	if err != nil {
		return nil, noop, "", -1, fmt.Errorf("create shadow git dir: %w", err)
	}
	var linkedDirs []string
	cleanup := func() {
		// Remove junction/symlink reparse points BEFORE os.RemoveAll so target repo refs are never touched.
		for _, lp := range linkedDirs {
			_ = os.Remove(lp)
		}
		_ = os.RemoveAll(shadowDir)
	}
	if err := os.WriteFile(filepath.Join(shadowDir, "config"), cfgBuf.Bytes(), 0o600); err != nil {
		cleanup()
		return nil, noop, "", -1, err
	}
	emptyCfgPath := filepath.Join(shadowDir, "empty.gitconfig")
	if err := os.WriteFile(emptyCfgPath, nil, 0o600); err != nil {
		cleanup()
		return nil, noop, "", -1, err
	}

	// Copy HEAD and any *_HEAD files from realGitDir (regular files only).
	if ents, rerr := os.ReadDir(realGitDir); rerr == nil {
		for _, ent := range ents {
			name := ent.Name()
			if name == "HEAD" || strings.HasSuffix(name, "_HEAD") {
				_ = copyRegularFileBounded(filepath.Join(realGitDir, name), filepath.Join(shadowDir, name), 1024*1024)
			}
		}
	}
	// Copy packed-refs and shallow from realCommonDir (regular files only).
	_ = copyRegularFileBounded(filepath.Join(realCommonDir, "packed-refs"), filepath.Join(shadowDir, "packed-refs"), 32*1024*1024)
	_ = copyRegularFileBounded(filepath.Join(realCommonDir, "shallow"), filepath.Join(shadowDir, "shallow"), 4*1024*1024)

	// Copy safe read-only info files (exclude, attributes, sparse-checkout).
	shadowInfo := filepath.Join(shadowDir, "info")
	_ = os.Mkdir(shadowInfo, 0o700)
	_ = copyRegularFileBounded(filepath.Join(realCommonDir, "info", "exclude"), filepath.Join(shadowInfo, "exclude"), 2*1024*1024)
	_ = copyRegularFileBounded(filepath.Join(realCommonDir, "info", "attributes"), filepath.Join(shadowInfo, "attributes"), 2*1024*1024)
	if err := copyRegularFileBounded(filepath.Join(realGitDir, "info", "sparse-checkout"), filepath.Join(shadowInfo, "sparse-checkout"), 2*1024*1024); err != nil {
		_ = copyRegularFileBounded(filepath.Join(realCommonDir, "info", "sparse-checkout"), filepath.Join(shadowInfo, "sparse-checkout"), 2*1024*1024)
	}

	// Link refs / reftable from realCommonDir via NTFS junction (Windows) or symlink (Unix), with bounded copy fallback.
	for _, dirName := range []string{"refs", "reftable"} {
		srcDir := filepath.Join(realCommonDir, dirName)
		if fi, serr := os.Stat(srcDir); serr == nil && fi.IsDir() {
			dstDir := filepath.Join(shadowDir, dirName)
			if lerr := linkShadowDir(srcDir, dstDir); lerr == nil {
				linkedDirs = append(linkedDirs, dstDir)
			} else if cerr := copyDirBounded(srcDir, dstDir, 4096); cerr != nil {
				cleanup()
				return nil, noop, "", -1, fmt.Errorf("mirror %s into shadow git dir: %w", dirName, cerr)
			}
		}
	}

	hashSize := 20
	for _, e := range extEntries {
		if e.k == "objectformat" && strings.EqualFold(strings.TrimSpace(e.v), "sha256") {
			hashSize = 32
		}
	}

	indexFile := strings.TrimSpace(opts.IndexFile)
	if indexFile == "" {
		indexFile = filepath.Join(realGitDir, "index")
	} else {
		nativeIdx := filepath.FromSlash(indexFile)
		if filepath.IsAbs(nativeIdx) {
			indexFile = filepath.Clean(nativeIdx)
		} else {
			// Resolve relative GIT_INDEX_FILE through Git path discovery with the exact ordered
			// -C steps so POSIX symlink traversal matches Git's own directory resolution (F-002).
			idxEnv := append(append([]string(nil), discEnv...), "GIT_INDEX_FILE="+indexFile)
			idxOut, idxErrOut, idxCode, idxErr := runRevParseEnv(idxEnv, "--path-format=absolute", "--git-path", "index")
			if idxErr == nil && idxCode == 0 {
				resolved := strings.TrimRight(idxOut, "\r\n")
				if resolved == "" {
					cleanup()
					return nil, noop, "", -1, fmt.Errorf("resolve relative git index %q: empty --git-path output", opts.IndexFile)
				}
				indexFile = filepath.Clean(filepath.FromSlash(resolved))
			} else if idxErr == nil && strings.Contains(idxErrOut, "path-format") {
				// Fallback for Git < 2.31 without --path-format=absolute.
				relOut, relErrOut, relCode, relErr := runRevParseEnv(idxEnv, "--git-path", "index")
				if relErr != nil || relCode != 0 {
					cleanup()
					return nil, noop, "", -1, fmt.Errorf("resolve relative git index %q: code=%d err=%v stderr=%s", opts.IndexFile, relCode, relErr, strings.TrimSpace(relErrOut))
				}
				rel := filepath.FromSlash(strings.TrimRight(relOut, "\r\n"))
				if rel == "" {
					cleanup()
					return nil, noop, "", -1, fmt.Errorf("resolve relative git index %q: empty --git-path output", opts.IndexFile)
				}
				if filepath.IsAbs(rel) {
					indexFile = filepath.Clean(rel)
				} else if realWorkTree != "" {
					prefOut, prefErrOut, prefCode, prefErr := runRevParseEnv(idxEnv, "--show-prefix")
					if prefErr != nil || prefCode != 0 {
						cleanup()
						return nil, noop, "", -1, fmt.Errorf("resolve relative git index %q prefix: code=%d err=%v stderr=%s", opts.IndexFile, prefCode, prefErr, strings.TrimSpace(prefErrOut))
					}
					pref := filepath.FromSlash(strings.TrimRight(prefOut, "\r\n"))
					baseCwd := realWorkTree
					if pref != "" {
						baseCwd = filepath.Join(realWorkTree, pref)
					}
					indexFile = filepath.Clean(filepath.Join(baseCwd, rel))
				} else if len(opts.CSteps) == 0 {
					indexFile = filepath.Clean(filepath.Join(s.root, rel))
				} else {
					cleanup()
					return nil, noop, "", -1, fmt.Errorf("resolve relative git index %q with -C steps without --path-format=absolute", opts.IndexFile)
				}
			} else {
				cleanup()
				return nil, noop, "", -1, fmt.Errorf("resolve relative git index %q: code=%d err=%v stderr=%s", opts.IndexFile, idxCode, idxErr, strings.TrimSpace(idxErrOut))
			}
		}
	}
	shadowIdx := filepath.Join(shadowDir, "index")
	copiedIdx, cerr := copyShadowIndexFile(indexFile, shadowIdx, shadowIndexMaxBytes)
	if cerr != nil {
		cleanup()
		return nil, noop, "", -1, fmt.Errorf("prepare isolated shadow git index: %w", cerr)
	}
	if copiedIdx {
		baseOID, perr := parseGitSplitIndexBaseOID(shadowIdx, hashSize)
		if perr != nil {
			cleanup()
			return nil, noop, "", -1, fmt.Errorf("inspect shadow git index for split-index base: %w", perr)
		}
		if baseOID != "" {
			sharedName := "sharedindex." + baseOID
			sharedDst := filepath.Join(shadowDir, sharedName)
			copiedShared, serr := copyShadowIndexFile(filepath.Join(realGitDir, sharedName), sharedDst, shadowIndexMaxBytes)
			if serr != nil {
				cleanup()
				return nil, noop, "", -1, fmt.Errorf("prepare isolated shadow shared index %s: %w", sharedName, serr)
			}
			if !copiedShared && filepath.Clean(filepath.Dir(indexFile)) != filepath.Clean(realGitDir) {
				if _, serr2 := copyShadowIndexFile(filepath.Join(filepath.Dir(indexFile), sharedName), sharedDst, shadowIndexMaxBytes); serr2 != nil {
					cleanup()
					return nil, noop, "", -1, fmt.Errorf("prepare isolated shadow shared index %s: %w", sharedName, serr2)
				}
			}
		}
	}

	env := sanitizedGitBaseEnv()
	env = append(env,
		"GIT_CONFIG_GLOBAL="+emptyCfgPath,
		"GIT_CONFIG_SYSTEM="+emptyCfgPath,
		"GIT_DIR="+shadowDir,
		"GIT_OBJECT_DIRECTORY="+filepath.Join(realCommonDir, "objects"),
		"GIT_INDEX_FILE="+shadowIdx,
	)
	if realWorkTree != "" {
		env = append(env, "GIT_WORK_TREE="+realWorkTree)
	}
	return env, cleanup, "", 0, nil
}

// HardenedGitEnv returns the sanitized environment used for all read-only Git subprocesses.
func HardenedGitEnv() []string {
	return sanitizedGitEnv()
}

// RunHardenedGit runs a read-only Git command inside repoRoot using the exact same hardened
// helper/filter/protocol/signature/replace-object disabling policy as Sandbox (F-005, F-018).
func RunHardenedGit(ctx context.Context, repoRoot string, args ...string) (string, string, int, error) {
	return RunHardenedGitWithIndex(ctx, repoRoot, "", args...)
}

// RunHardenedGitWithIndex runs a hardened read-only Git command inside repoRoot, optionally
// preserving an active GIT_INDEX_FILE supplied by Git to a native pre-commit hook (F-015).
func RunHardenedGitWithIndex(ctx context.Context, repoRoot, indexFile string, args ...string) (string, string, int, error) {
	return RunHardenedGitWithOptions(ctx, repoRoot, GitRunOptions{IndexFile: indexFile}, nil, args...)
}

// RunHardenedGitWithStdin runs a hardened read-only Git command inside repoRoot with stdin bytes.
func RunHardenedGitWithStdin(ctx context.Context, repoRoot, indexFile string, stdinData []byte, args ...string) (string, string, int, error) {
	return RunHardenedGitWithOptions(ctx, repoRoot, GitRunOptions{IndexFile: indexFile}, stdinData, args...)
}

func joinUncleanedDir(base, rel string) string {
	if runtime.GOOS == "windows" {
		return strings.TrimRight(base, "/\\") + string(os.PathSeparator) + rel
	}
	return strings.TrimRight(base, "/") + "/" + rel
}

func resolveDiscoveryWorkDir(baseDir string) (string, error) {
	if strings.TrimSpace(baseDir) == "" {
		return "", fmt.Errorf("workspace_path is required")
	}
	rawDir := filepath.FromSlash(baseDir)
	if filepath.IsAbs(rawDir) {
		return rawDir, nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", fmt.Errorf("resolve workspace_path: %w", err)
	}
	if runtime.GOOS == "windows" {
		if len(rawDir) > 0 && (rawDir[0] == '\\' || rawDir[0] == '/') {
			return filepath.VolumeName(wd) + rawDir, nil
		}
		if vol := filepath.VolumeName(rawDir); vol != "" {
			if strings.EqualFold(vol, filepath.VolumeName(wd)) {
				rest := rawDir[len(vol):]
				if rest == "" {
					return wd, nil
				}
				return joinUncleanedDir(wd, rest), nil
			}
			return rawDir, nil
		}
	}
	return joinUncleanedDir(wd, rawDir), nil
}

// runHardenedGitDiscovery executes read-only metadata discovery (`git rev-parse ...`) with
// cmd.Dir set to the unresolved baseDir (preserving symlinks/junctions and exact -C traversal),
// ordered opts.CSteps, and verbatim GIT_DIR/GIT_WORK_TREE/GIT_INDEX_FILE.
func runHardenedGitDiscovery(ctx context.Context, baseDir string, opts GitRunOptions, stdinData []byte, args ...string) (string, string, int, error) {
	workDir, err := resolveDiscoveryWorkDir(baseDir)
	if err != nil {
		return "", err.Error(), -1, err
	}
	info, err := os.Stat(workDir)
	if err != nil || !info.IsDir() {
		derr := fmt.Errorf("workspace_path is not a directory: %s", workDir)
		return "", derr.Error(), -1, derr
	}
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	fullArgs := appendGitCSteps(hardenedGitBaseFlags(), opts.CSteps)
	fullArgs = append(fullArgs, args...)
	return execHardenedGitCmd(tctx, workDir, buildDiscoveryGitEnv(opts), stdinData, fullArgs)
}

// RunHardenedGitWithOptions runs a hardened read-only Git command inside repoRoot with explicit
// hook-supplied GIT_DIR, GIT_WORK_TREE, and/or GIT_INDEX_FILE overrides while still neutralizing
// all configured filters, diff helpers, protocols, hooks, and replace objects (F-001).
func RunHardenedGitWithOptions(ctx context.Context, repoRoot string, opts GitRunOptions, stdinData []byte, args ...string) (string, string, int, error) {
	if isGitPathDiscoveryArgs(args) {
		return runHardenedGitDiscovery(ctx, repoRoot, opts, stdinData, args...)
	}
	sb, err := New(repoRoot, nil, nil)
	if err != nil {
		return "", err.Error(), -1, err
	}
	return sb.runGitWithOptions(ctx, opts, stdinData, args...)
}

func (s *Sandbox) runGit(ctx context.Context, args ...string) (string, string, int, error) {
	return s.runGitWithOptions(ctx, GitRunOptions{}, nil, args...)
}

func (s *Sandbox) runGitWithStdin(ctx context.Context, stdinData []byte, args ...string) (string, string, int, error) {
	return s.runGitWithOptions(ctx, GitRunOptions{}, stdinData, args...)
}

func (s *Sandbox) runGitWithOptions(ctx context.Context, opts GitRunOptions, stdinData []byte, args ...string) (string, string, int, error) {
	tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()

	var env []string
	if isGitPathDiscoveryArgs(args) {
		// Metadata path discovery (rev-parse --git-dir / --show-toplevel / --git-path) never runs filters,
		// diff helpers, textconv, or hooks, and must return real repository paths rather than shadow paths.
		env = buildDiscoveryGitEnv(opts)
	} else {
		var cleanupShadow func()
		var nonGitStderr string
		var nonGitCode int
		var isoErr error
		env, cleanupShadow, nonGitStderr, nonGitCode, isoErr = s.prepareIsolatedGitEnv(tctx, opts)
		if isoErr != nil {
			return "", isoErr.Error(), -1, isoErr
		}
		if nonGitCode != 0 {
			return "", nonGitStderr, nonGitCode, nil
		}
		defer cleanupShadow()
		if s.onBeforeIsolatedGitExec != nil {
			s.onBeforeIsolatedGitExec()
		}
	}

	baseArgs := append(hardenedGitBaseFlags(), "-C", s.root)
	baseArgs = appendGitCSteps(baseArgs, opts.CSteps)
	fullArgs := append(baseArgs, args...)
	return execHardenedGitCmd(tctx, "", env, stdinData, fullArgs)
}

func (s *Sandbox) gitRepoPrefix(ctx context.Context) (string, error) {
	out, errOut, code, err := s.runGit(ctx, "rev-parse", "--show-prefix")
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("git rev-parse --show-prefix exited %d: %s", code, strings.TrimSpace(errOut))
	}
	// Preserve leading spaces and verbatim subdirectory names; strip only trailing line endings.
	p := strings.TrimRight(out, "\r\n")
	if runtime.GOOS == "windows" {
		p = strings.ReplaceAll(p, "\\", "/")
	}
	p = strings.TrimPrefix(p, "./")
	if p != "" && !strings.HasSuffix(p, "/") {
		p += "/"
	}
	return p, nil
}

// resolveGitWorkspacePath validates a Git path argument strictly inside s.root (blocking
// pathspec magic, parent traversal, outward symlinks, and sensitive files) and returns both
// the workspace-relative slash path and the git-repository-root-relative slash path.
// Fails closed if gitRepoPrefix cannot be determined.
func (s *Sandbox) resolveGitWorkspacePath(ctx context.Context, raw string) (wsRelSlash string, repoRelSlash string, sensitive bool, nonGit bool, err error) {
	if raw == "" {
		return "", "", false, false, fmt.Errorf("empty git path")
	}
	if strings.HasPrefix(raw, "-") || strings.HasPrefix(raw, ":") || strings.ContainsRune(raw, 0) {
		return "", "", false, false, fmt.Errorf("invalid git path %q", raw)
	}
	// Block Unix-style root-relative specs like "/sibling.txt" on Windows unless truly absolute inside workspace.
	native := filepath.FromSlash(raw)
	if !filepath.IsAbs(native) && (strings.HasPrefix(raw, "/") || (runtime.GOOS == "windows" && strings.HasPrefix(raw, `\`))) {
		return "", "", false, false, fmt.Errorf("path %q escapes workspace root", raw)
	}
	_, rel, _, rerr := s.resolveSafePathAllowMissing(raw)
	if rerr != nil {
		return "", "", false, false, rerr
	}
	if s.isSensitive(rel) {
		return rel, "", true, false, fmt.Errorf("access denied: %q matches sensitive file denylist", rel)
	}
	prefix, perr := s.gitRepoPrefix(ctx)
	if perr != nil {
		if isNonGitOrUnborn(perr.Error()) {
			return "", "", false, true, perr
		}
		return "", "", false, false, fmt.Errorf("cannot verify git workspace prefix: %w", perr)
	}
	if rel == "." || rel == "" {
		repoRel := strings.TrimSuffix(prefix, "/")
		if repoRel == "" {
			repoRel = "."
		}
		return ".", repoRel, false, false, nil
	}
	return rel, prefix + rel, false, false, nil
}

// ParseGitPorcelainLine decodes a single `git status --porcelain=v1` line, honoring Git C-quoted
// filenames and splitting rename/copy `old -> new` separators ONLY for R/C status codes.
func ParseGitPorcelainLine(line string) (statusCode, oldPath, newPath string, ok bool) {
	if len(line) < 4 || line[2] != ' ' {
		return "", "", "", false
	}
	statusCode = line[:2]
	rest := line[3:]
	decodeOne := func(s string) (string, string, bool) {
		if strings.HasPrefix(s, `"`) {
			return parseGitQuotedToken(s)
		}
		return s, "", true
	}
	isRenameOrCopy := statusCode[0] == 'R' || statusCode[0] == 'C'
	if isRenameOrCopy {
		if strings.HasPrefix(rest, `"`) {
			p1, after, ok1 := parseGitQuotedToken(rest)
			if !ok1 || !strings.HasPrefix(after, " -> ") {
				return "", "", "", false
			}
			p2Raw := after[4:]
			p2, _, ok2 := decodeOne(p2Raw)
			if !ok2 {
				return "", "", "", false
			}
			return statusCode, p1, p2, true
		}
		if idx := strings.Index(rest, " -> "); idx >= 0 {
			p1 := rest[:idx]
			p2Raw := rest[idx+4:]
			p2, _, ok2 := decodeOne(p2Raw)
			if !ok2 {
				return "", "", "", false
			}
			return statusCode, p1, p2, true
		}
	}
	p, _, okP := decodeOne(rest)
	if !okP || p == "" {
		return "", "", "", false
	}
	return statusCode, "", p, true
}

func isDocFileExtLocal(p string) bool {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".md", ".txt", ".rst", ".adoc":
		return true
	default:
		return false
	}
}

type gitStageEntry struct {
	mode string
	oid  string
}

func (s *Sandbox) gitStageModes(ctx context.Context) map[string]string {
	entries := s.gitStageEntries(ctx)
	modes := make(map[string]string, len(entries))
	for k, v := range entries {
		modes[k] = v.mode
	}
	return modes
}

func (s *Sandbox) gitStageEntries(ctx context.Context) map[string]gitStageEntry {
	entries := map[string]gitStageEntry{}
	out, _, code, err := s.runGit(ctx, "ls-files", "--stage", "--", ".")
	if err != nil || code != 0 {
		return entries
	}
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		tab := strings.IndexByte(line, '\t')
		if tab <= 0 {
			continue
		}
		meta := strings.Fields(line[:tab])
		if len(meta) < 3 || meta[2] != "0" {
			continue
		}
		p := line[tab+1:]
		if strings.HasPrefix(p, `"`) {
			if unq, _, ok := parseGitQuotedToken(p); ok {
				p = unq
			}
		}
		if p != "" {
			entries[p] = gitStageEntry{mode: meta[0], oid: meta[1]}
		}
	}
	return entries
}

func (s *Sandbox) checkGitFilterAttrLocal(ctx context.Context, relSlash string) string {
	out, _, code, err := s.runGit(ctx, "check-attr", "filter", "-z", "--", relSlash)
	if err != nil || code != 0 {
		return ""
	}
	parts := bytes.Split([]byte(out), []byte{0})
	if len(parts) < 3 {
		return ""
	}
	return string(parts[2])
}

// ParseGitLFSPointer parses a canonical Git LFS v1 pointer blob in pure Go (zero subprocess or
// filter execution) and returns its expected raw content SHA-256 hex digest and byte length (F-004).
func ParseGitLFSPointer(blob []byte) (sha256Hex string, size int64, ok bool) {
	if len(blob) == 0 || len(blob) > 1024 || bytes.ContainsRune(blob, '\r') || bytes.ContainsRune(blob, 0) {
		return "", 0, false
	}
	text := string(blob)
	lines := strings.Split(text, "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	if len(lines) < 3 {
		return "", 0, false
	}
	if lines[0] != "version https://git-lfs.github.com/spec/v1" {
		return "", 0, false
	}
	sawOID := false
	sawSize := false
	for _, line := range lines[1:] {
		sp := strings.IndexByte(line, ' ')
		if sp <= 0 || sp+1 >= len(line) {
			return "", 0, false
		}
		k := line[:sp]
		v := line[sp+1:]
		switch k {
		case "oid":
			if sawOID || !strings.HasPrefix(v, "sha256:") {
				return "", 0, false
			}
			hexPart := v[len("sha256:"):]
			if len(hexPart) != 64 {
				return "", 0, false
			}
			for i := 0; i < 64; i++ {
				c := hexPart[i]
				if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
					return "", 0, false
				}
			}
			sha256Hex = hexPart
			sawOID = true
		case "size":
			if sawSize {
				return "", 0, false
			}
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 0 {
				return "", 0, false
			}
			size = n
			sawSize = true
		default:
			if !strings.HasPrefix(k, "ext-") {
				return "", 0, false
			}
		}
	}
	if !sawOID || !sawSize {
		return "", 0, false
	}
	return sha256Hex, size, true
}

// CheckGitFilterAttr queries the effective gitattributes `filter` attribute for relSlash via
// shadow-isolated read-only `git check-attr` (never executes any filter program) (F-004).
func CheckGitFilterAttr(ctx context.Context, repoRoot string, opts GitRunOptions, relSlash string) string {
	out, _, code, err := RunHardenedGitWithOptions(ctx, repoRoot, opts, nil, "check-attr", "filter", "-z", "--", relSlash)
	if err != nil || code != 0 {
		return ""
	}
	parts := bytes.Split([]byte(out), []byte{0})
	if len(parts) < 3 {
		return ""
	}
	return string(parts[2])
}

// HashWorkingTreeFileForHook computes BOTH the filter-free "<gitMode>:<blobOID>" fingerprint AND
// the exact raw SHA-256 + byte size of a regular working-tree file (supporting arbitrarily large
// Git LFS files via streaming SHA-256 without executing repo clean filters) (F-004).
func HashWorkingTreeFileForHook(ctx context.Context, repoRoot string, opts GitRunOptions, relSlash string, useFilemode bool, stagedMode string) (modeOID string, rawSHA256 string, rawSize int64, ok bool) {
	full := filepath.Join(repoRoot, filepath.FromSlash(relSlash))
	info, err := os.Lstat(full)
	if err != nil || !info.Mode().IsRegular() {
		return "", "", 0, false
	}
	gm := "100644"
	if useFilemode {
		if info.Mode()&0o111 != 0 {
			gm = "100755"
		}
	} else if stagedMode != "" {
		gm = stagedMode
	}
	f, err := os.Open(full)
	if err != nil {
		return "", "", 0, false
	}
	defer f.Close()
	rawBytes, rerr := io.ReadAll(io.LimitReader(f, MaxReadFileBytes+1))
	if rerr != nil {
		return "", "", 0, false
	}
	if len(rawBytes) <= MaxReadFileBytes {
		sum := sha256.Sum256(rawBytes)
		out, _, code, herr := RunHardenedGitWithOptions(ctx, repoRoot, opts, rawBytes, "hash-object", "--stdin", "--path", relSlash)
		if herr != nil || code != 0 {
			return "", "", 0, false
		}
		oid := strings.TrimSpace(out)
		if oid == "" {
			return "", "", 0, false
		}
		return gm + ":" + oid, hex.EncodeToString(sum[:]), int64(len(rawBytes)), true
	}
	// Large (>10MB) file: stream exact SHA-256 + size and run shadow-isolated hash-object.
	h := sha256.New()
	_, _ = h.Write(rawBytes)
	extra, cerr := io.Copy(h, f)
	if cerr != nil {
		return "", "", 0, false
	}
	totalSize := int64(len(rawBytes)) + extra
	out, _, code, herr := RunHardenedGitWithOptions(ctx, repoRoot, opts, nil, "hash-object", "--", relSlash)
	if herr != nil || code != 0 {
		return "", "", 0, false
	}
	oid := strings.TrimSpace(out)
	if oid == "" {
		return "", "", 0, false
	}
	return gm + ":" + oid, hex.EncodeToString(h.Sum(nil)), totalSize, true
}

// hashGitWorkingTreeFiles computes exact "<gitMode>:<blobOID>" fingerprints (respecting
// core.autocrlf/eol and core.filemode while keeping external filters disabled via runGit)
// for workspace-relative working-tree paths.
// hashGitWorkingTreeFilesAndSHAs captures BOTH the Git "mode:oid" fingerprint (for commit-hook
// authorization) AND the raw file SHA-256 (for pre_commit evidence verification) from a SINGLE
// atomic file read per regular file so review and authorization can never bind to different bytes (F-001).
func (s *Sandbox) hashGitWorkingTreeFilesAndSHAs(ctx context.Context, relPaths []string, stageModes map[string]string) (map[string]string, map[string]string) {
	hashes := map[string]string{}
	contentSHAs := map[string]string{}
	if len(relPaths) == 0 {
		return hashes, contentSHAs
	}
	useFilemode := runtime.GOOS != "windows"
	if fmOut, _, fmCode, fmErr := s.runGit(ctx, "config", "--bool", "core.filemode"); fmErr == nil && fmCode == 0 {
		switch strings.ToLower(strings.TrimSpace(fmOut)) {
		case "true":
			useFilemode = true
		case "false":
			useFilemode = false
		}
	}

	modeFor := func(rel string, info os.FileInfo) string {
		if info.Mode()&os.ModeSymlink != 0 {
			return "120000"
		}
		if useFilemode {
			if info.Mode()&0o111 != 0 {
				return "100755"
			}
			return "100644"
		}
		if m := stageModes[rel]; m != "" {
			return m
		}
		return "100644"
	}

	for _, rel := range relPaths {
		if rel == "" {
			continue
		}
		full := filepath.Join(s.root, filepath.FromSlash(rel))
		info, err := os.Lstat(full)
		if err != nil {
			continue
		}
		if info.IsDir() {
			// F-001 & F-016: Record gitlink/submodule HEAD commit OID as "160000:<commit>" via its
			// own canonical, shadow-isolated Sandbox (never following outward symlinks!).
			if stageModes[rel] == "160000" {
				if evalSub, eerr := filepath.EvalSymlinks(full); eerr == nil && pathutil.IsWithinCanonicalRoot(s.root, evalSub) {
					if subSB, serr := New(evalSub, nil, nil); serr == nil && pathutil.IsWithinCanonicalRoot(s.root, subSB.root) {
						if out, _, sc, se := subSB.runGit(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}"); se == nil && sc == 0 {
							if oid := strings.TrimSpace(out); oid != "" {
								hashes[rel] = "160000:" + oid
							}
						}
					}
				}
			}
			continue
		}
		gm := modeFor(rel, info)
		if info.Mode()&os.ModeSymlink != 0 {
			target, rerr := os.Readlink(full)
			if rerr != nil {
				continue
			}
			// Git stores symlink targets verbatim (without trailing newline) as blob objects.
			out, _, code, cerr := s.runGitWithStdin(ctx, []byte(target), "hash-object", "--stdin")
			if cerr == nil && code == 0 {
				if oid := strings.TrimSpace(out); oid != "" {
					hashes[rel] = gm + ":" + oid
				}
			}
			continue
		}
		// F-001: Single atomic open+read produces BOTH raw SHA-256 and Git blob OID from identical bytes!
		f, oerr := os.Open(full)
		if oerr != nil {
			continue
		}
		rawBytes, rerr := io.ReadAll(io.LimitReader(f, MaxReadFileBytes+1))
		_ = f.Close()
		if rerr != nil {
			continue
		}
		if len(rawBytes) <= MaxReadFileBytes {
			sum := sha256.Sum256(rawBytes)
			rawHex := hex.EncodeToString(sum[:])
			out, _, code, herr := s.runGitWithStdin(ctx, rawBytes, "hash-object", "--stdin", "--path", rel)
			if herr == nil && code == 0 {
				if oid := strings.TrimSpace(out); oid != "" {
					hashes[rel] = gm + ":" + oid
					if !s.isSensitive(rel) {
						contentSHAs[rel] = rawHex
					}
				}
			}
		} else {
			// Oversized (>10MB) files cannot be read by read_file; record Git OID for hook only.
			out, _, code, herr := s.runGit(ctx, "hash-object", "--", rel)
			if herr == nil && code == 0 {
				if oid := strings.TrimSpace(out); oid != "" {
					hashes[rel] = gm + ":" + oid
				}
			}
		}
	}
	return hashes, contentSHAs
}

func (s *Sandbox) rangeEndsAtHead(ctx context.Context, baseTrim, headFullSHA string) bool {
	if headFullSHA == "" {
		return false
	}
	rhs := ""
	if idx := strings.LastIndex(baseTrim, ".."); idx >= 0 {
		rhs = strings.TrimSpace(baseTrim[idx+2:])
	}
	if rhs == "" {
		return true
	}
	rhsOut, _, rCode, rErr := s.runGit(ctx, "rev-parse", "--verify", "--quiet", rhs+"^{commit}")
	return rErr == nil && rCode == 0 && strings.TrimSpace(rhsOut) == headFullSHA
}

// PathExistsInCommit reports whether wsRelPath exists in the tree of commitSHA (F-003).
// Returns (exists, ok); ok is false on Git/path errors so callers can fail closed.
func (s *Sandbox) PathExistsInCommit(ctx context.Context, commitSHA, wsRelPath string) (bool, bool) {
	if commitSHA == "" || wsRelPath == "" {
		return false, false
	}
	_, repoRel, _, _, perr := s.resolveGitWorkspacePath(ctx, wsRelPath)
	if perr != nil || repoRel == "" || repoRel == "." {
		return false, false
	}
	_, _, code, err := s.runGit(ctx, "cat-file", "-e", commitSHA+":"+repoRel)
	if err != nil {
		return false, false
	}
	if code == 0 {
		return true, true
	}
	// Confirm commitSHA's tree itself is valid so broken Git/bad SHA fails closed.
	_, _, treeCode, treeErr := s.runGit(ctx, "cat-file", "-e", commitSHA+"^{tree}")
	if treeErr != nil || treeCode != 0 {
		return false, false
	}
	return false, true
}

// IsGitIgnored reports whether wsRelPath is ignored by Git rules within this workspace.
// Uses `git status --porcelain=v1 -uall --ignored=matching` so it works cleanly under GIT_LITERAL_PATHSPECS=1.
func (s *Sandbox) IsGitIgnored(ctx context.Context, wsRelPath string) bool {
	if wsRelPath == "" {
		return false
	}
	wsRel, _, _, _, perr := s.resolveGitWorkspacePath(ctx, wsRelPath)
	if perr != nil || wsRel == "" || wsRel == "." {
		return false
	}
	out, _, code, err := s.runGit(ctx, "status", "--porcelain=v1", "-uall", "--ignored=matching", "--ignore-submodules=dirty", "--", wsRel)
	if err != nil || code != 0 {
		return false
	}
	foundIgnored := false
	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "!! ") {
			return false
		}
		foundIgnored = true
	}
	return foundIgnored
}

// DiffNamesBetween returns workspace-relative file paths changed between two commits.
func (s *Sandbox) DiffNamesBetween(ctx context.Context, fromCommit, toCommit string) ([]string, bool) {
	if fromCommit == "" || toCommit == "" {
		return nil, false
	}
	out, _, code, err := s.runGit(ctx, "diff", "--name-only", "--no-renames", "--relative", "-z", fromCommit, toCommit, "--", ".")
	if err != nil || code != 0 {
		return nil, false
	}
	var paths []string
	for _, p := range strings.Split(out, "\x00") {
		p = filepath.ToSlash(strings.TrimPrefix(p, "./"))
		if p == "" || p == "." {
			continue
		}
		paths = append(paths, p)
	}
	return paths, true
}

// RecentCodeChangeSnapshot returns a fast, read-only, deny-filtered snapshot of the
// repository's Git HEAD commit and current working-tree dirty files for Knowledge Graph
// code-change tracking. Returns ok=false cleanly when the workspace is not a Git repository
// or has no committed HEAD yet.
func (s *Sandbox) RecentCodeChangeSnapshot(ctx context.Context) (headSHA, headFullSHA, branch string, committedPaths []string, dirtyPaths []string, ok bool) {
	if s == nil {
		return "", "", "", nil, nil, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	// Fast O(depth) check for a .git entry so non-Git workspaces return immediately
	// without spawning any git subprocesses.
	hasGitMarker := false
	dir := s.root
	for i := 0; i < 64 && dir != ""; i++ {
		if _, serr := os.Stat(filepath.Join(dir, ".git")); serr == nil {
			hasGitMarker = true
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	if !hasGitMarker {
		return "", "", "", nil, nil, false
	}
	shortOut, _, code, err := s.runGit(ctx, "rev-parse", "--short", "HEAD")
	if err != nil || code != 0 {
		return "", "", "", nil, nil, false
	}
	headSHA = strings.TrimSpace(shortOut)
	if headSHA == "" {
		return "", "", "", nil, nil, false
	}
	if fullOut, _, fCode, fErr := s.runGit(ctx, "rev-parse", "HEAD"); fErr == nil && fCode == 0 {
		headFullSHA = strings.TrimSpace(fullOut)
	}
	if brOut, _, bCode, bErr := s.runGit(ctx, "rev-parse", "--abbrev-ref", "HEAD"); bErr == nil && bCode == 0 {
		branch = strings.TrimSpace(brOut)
	}

	prefix, _ := s.gitRepoPrefix(ctx)
	normRel := func(raw string) string {
		clean := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(raw), "./"))
		if clean == "" || clean == "." {
			return ""
		}
		if prefix != "" {
			if clean == prefix {
				return ""
			}
			if strings.HasPrefix(clean, prefix+"/") {
				clean = strings.TrimPrefix(clean, prefix+"/")
			}
		}
		clean = filepath.ToSlash(strings.TrimPrefix(clean, "./"))
		if clean == "" || clean == "." || strings.HasPrefix(clean, "../") || clean == ".." {
			return ""
		}
		if s.IsSensitivePath(clean) {
			return ""
		}
		return clean
	}

	// Files touched in the HEAD commit (including root initial commit via --root).
	if treeOut, _, tCode, tErr := s.runGit(ctx, "diff-tree", "--no-commit-id", "--name-only", "--root", "--relative", "-r", "-z", "HEAD", "--", "."); tErr == nil && tCode == 0 {
		seen := map[string]bool{}
		for _, raw := range strings.Split(treeOut, "\x00") {
			p := filepath.ToSlash(strings.TrimPrefix(strings.TrimSpace(raw), "./"))
			if p == "" || p == "." || s.IsSensitivePath(p) || seen[p] {
				continue
			}
			seen[p] = true
			committedPaths = append(committedPaths, p)
		}
		sort.Strings(committedPaths)
	}

	// Current uncommitted/staged dirty files inside the workspace.
	if statusOut, _, sCode, sErr := s.runGit(ctx, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty", "--", "."); sErr == nil && sCode == 0 {
		seen := map[string]bool{}
		for _, line := range strings.Split(strings.ReplaceAll(statusOut, "\r\n", "\n"), "\n") {
			if strings.TrimSpace(line) == "" {
				continue
			}
			_, oldRaw, newRaw, parsed := ParseGitPorcelainLine(line)
			if !parsed {
				continue
			}
			for _, raw := range []string{oldRaw, newRaw} {
				if p := normRel(raw); p != "" && !seen[p] {
					seen[p] = true
					dirtyPaths = append(dirtyPaths, p)
				}
			}
		}
		sort.Strings(dirtyPaths)
	}

	return headSHA, headFullSHA, branch, committedPaths, dirtyPaths, true
}

// MatchCommittedBlob verifies that wsRelPath exists as a committed file at headFullSHA and
// its exact committed blob SHA-256 matches the tool-time fingerprint (rawSHA, or lfSHA on
// Windows when core.autocrlf=true and the committed blob has LF endings).
func (s *Sandbox) MatchCommittedBlob(ctx context.Context, headFullSHA, wsRelPath, rawSHA, lfSHA string) bool {
	if headFullSHA == "" || wsRelPath == "" || (rawSHA == "" && lfSHA == "") {
		return false
	}
	_, repoRel, _, _, perr := s.resolveGitWorkspacePath(ctx, wsRelPath)
	if perr != nil || repoRel == "" || repoRel == "." {
		return false
	}
	out, _, code, err := s.runGit(ctx, "cat-file", "blob", headFullSHA+":"+repoRel)
	if err != nil || code != 0 {
		return false
	}
	blobBytes := []byte(out)
	sum := sha256.Sum256(blobBytes)
	blobHex := hex.EncodeToString(sum[:])
	if rawSHA != "" && blobHex == rawSHA {
		return true
	}
	if runtime.GOOS == "windows" && lfSHA != "" && !bytes.ContainsRune(blobBytes, '\r') && blobHex == lfSHA {
		if acOut, _, acCode, acErr := s.runGit(ctx, "config", "--bool", "core.autocrlf"); acErr == nil && acCode == 0 && strings.EqualFold(strings.TrimSpace(acOut), "true") {
			return true
		}
	}
	return false
}

// CollectTrustedGitContext collects read-only, server-verified Git state for Trusted Harness
// Context injection (pre_commit / committed) and deterministic gate verification.
// In delivery_mode=committed, checkout cleanliness (status, hidden index flags, and submodules)
// is verified across the ENTIRE Git repository checkout (even when s.root is a nested package
// subdirectory) while committed diff inventory stays scoped to s.root (F-005).
func (s *Sandbox) CollectTrustedGitContext(ctx context.Context, diffBase string, mode types.DeliveryMode) types.TrustedGitContext {
	// F-010: Use --ignore-submodules=dirty on superproject status so Git never spawns unhardened
	// child worktree scans inside submodules; tracked 160000 submodules are inspected separately via
	// their own hardened Sandbox instances below.
	statusArgs := []string{"status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty", "--", "."}
	if mode == types.DeliveryCommitted {
		// F-005: Committed mode requires the entire repository checkout to be clean, including sibling packages.
		statusArgs = []string{"status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty"}
	}
	statusOut, _, code, err := s.runGit(ctx, statusArgs...)
	if err != nil || code != 0 {
		return types.TrustedGitContext{Available: false}
	}
	prefix, _ := s.gitRepoPrefix(ctx)
	repoTop := s.root
	if mode == types.DeliveryCommitted {
		if topOut, _, tCode, tErr := s.runGit(ctx, "rev-parse", "--show-toplevel"); tErr == nil && tCode == 0 {
			if top := strings.TrimSpace(topOut); top != "" {
				if evalTop, eerr := filepath.EvalSymlinks(filepath.Clean(filepath.FromSlash(top))); eerr == nil {
					repoTop = evalTop
				} else {
					repoTop = filepath.Clean(filepath.FromSlash(top))
				}
			}
		}
	}
	branchOut, _, bCode, bErr := s.runGit(ctx, "rev-parse", "--abbrev-ref", "HEAD")
	branch := ""
	if bErr == nil && bCode == 0 {
		branch = strings.TrimSpace(branchOut)
	}
	shaOut, _, sCode, sErr := s.runGit(ctx, "rev-parse", "--short", "HEAD")
	headSHA := ""
	if sErr == nil && sCode == 0 {
		headSHA = strings.TrimSpace(shaOut)
	}
	fullShaOut, _, fsCode, fsErr := s.runGit(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{commit}")
	headFullSHA := ""
	if fsErr == nil && fsCode == 0 {
		headFullSHA = strings.TrimSpace(fullShaOut)
	}
	treeShaOut, _, tsCode, tsErr := s.runGit(ctx, "rev-parse", "--verify", "--quiet", "HEAD^{tree}")
	headTreeSHA := ""
	if tsErr == nil && tsCode == 0 {
		headTreeSHA = strings.TrimSpace(treeShaOut)
	}

	normRel := func(p string) string {
		if runtime.GOOS == "windows" {
			p = strings.ReplaceAll(p, "\\", "/")
		}
		if prefix != "" && strings.HasPrefix(p, prefix) {
			p = strings.TrimPrefix(p, prefix)
		}
		p = strings.TrimPrefix(p, "./")
		if p == "." {
			return ""
		}
		return p
	}

	changedSet := map[string]bool{}
	deletedSet := map[string]bool{}
	dirtySet := map[string]bool{}
	hashTargetsSet := map[string]bool{}
	stagedSet := map[string]bool{}
	docsOnlyOK := true

	for _, line := range strings.Split(strings.ReplaceAll(statusOut, "\r\n", "\n"), "\n") {
		statusCode, oldRaw, newRaw, ok := ParseGitPorcelainLine(line)
		if !ok {
			continue
		}
		oldRel := normRel(oldRaw)
		newRel := normRel(newRaw)
		if oldRel != "" {
			dirtySet[oldRel] = true
		}
		if newRel != "" {
			dirtySet[newRel] = true
		}
		if mode != types.DeliveryCommitted {
			// Include BOTH rename source and destination so renaming code -> docs never hides code removal.
			if oldRel != "" {
				changedSet[oldRel] = true
				if statusCode[0] == 'R' {
					// Staged rename removes oldRel from index/tree; record it in deletedSet for F-001 hook parity.
					deletedSet[oldRel] = true
				}
			}
			if newRel != "" {
				changedSet[newRel] = true
			}
			if strings.Contains(statusCode, "D") {
				if newRel != "" {
					deletedSet[newRel] = true
				}
			} else if newRel != "" {
				hashTargetsSet[newRel] = true
				if statusCode[0] != ' ' && statusCode[0] != '?' {
					stagedSet[newRel] = true
				}
			}
		}
	}

	stageEntries := s.gitStageEntries(ctx)
	stageModes := make(map[string]string, len(stageEntries))
	for k, v := range stageEntries {
		stageModes[k] = v.mode
	}

	hashTargets := make([]string, 0, len(hashTargetsSet))
	for p := range hashTargetsSet {
		hashTargets = append(hashTargets, p)
	}
	sort.Strings(hashTargets)
	fileHashes, fileContentSHAs := s.hashGitWorkingTreeFilesAndSHAs(ctx, hashTargets, stageModes)

	// F-004: Record exact staged index "<mode>:<oid>" for staged files transformed by a non-LFS
	// clean filter (whose index blob differs from the filter-free working-tree OID). The gate requires
	// explicit git_diff(base="staged") inspection of these paths before PASS unlocks git commit.
	var stagedFileHashes map[string]string
	var filteredStagedFiles []string
	var displayFilteredStagedFiles []string
	if mode != types.DeliveryCommitted && len(stagedSet) > 0 {
		stagedList := make([]string, 0, len(stagedSet))
		for p := range stagedSet {
			stagedList = append(stagedList, p)
		}
		sort.Strings(stagedList)
		for _, p := range stagedList {
			wtSig := fileHashes[p]
			se, hasSE := stageEntries[p]
			if wtSig == "" || !hasSE || se.mode == "" || se.oid == "" {
				continue
			}
			idxSig := se.mode + ":" + se.oid
			if idxSig == wtSig {
				continue
			}
			filterAttr := s.checkGitFilterAttrLocal(ctx, p)
			if filterAttr != "" && filterAttr != "unspecified" && filterAttr != "unset" && filterAttr != "lfs" {
				if stagedFileHashes == nil {
					stagedFileHashes = map[string]string{}
				}
				stagedFileHashes[p] = idxSig
				filteredStagedFiles = append(filteredStagedFiles, p)
				if s.isSensitive(p) {
					displayFilteredStagedFiles = append(displayFilteredStagedFiles, "[sensitive-file]")
				} else {
					displayFilteredStagedFiles = append(displayFilteredStagedFiles, p)
				}
				docsOnlyOK = false
			}
		}
	}

	inventoryComplete := true

	// F-003 & F-005: Detect assume-unchanged (lowercase status prefix) and skip-worktree ('S') index flags
	// in both superproject and any tracked submodules (mode 160000). In delivery_mode=committed, run
	// ls-files from canonical repoTop (not nested s.root) so sibling packages and sibling submodules are
	// never omitted by Git's CWD scoping!
	hasHiddenIndexFlags := func(out string) bool {
		for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
			if len(line) < 2 {
				continue
			}
			tag := line[0]
			if tag == 'S' || (tag >= 'a' && tag <= 'z') {
				return true
			}
		}
		return false
	}
	subContainRoot := s.root
	subBaseDir := s.root
	subStageModes := stageModes
	lsSandbox := s
	if mode == types.DeliveryCommitted {
		subContainRoot = repoTop
		subBaseDir = repoTop
		if repoTop != "" && repoTop != s.root {
			if rsb, rerr := New(repoTop, nil, nil); rerr == nil {
				lsSandbox = rsb
			} else {
				inventoryComplete = false
			}
		}
		subStageModes = lsSandbox.gitStageModes(ctx)
	}
	if lsOut, _, lsCode, lsErr := lsSandbox.runGit(ctx, "ls-files", "-v", "--", "."); lsErr != nil || lsCode != 0 || hasHiddenIndexFlags(lsOut) {
		inventoryComplete = false
	}
	var nonDocModePaths []string
	visitedSubs := map[string]bool{s.root: true, repoTop: true}
	var inspectSubmoduleTree func(subRoot string, depth int) (dirty bool, complete bool)
	inspectSubmoduleTree = func(subRoot string, depth int) (bool, bool) {
		if depth > 8 {
			return false, false
		}
		// F-016: Verify the gitlink entry itself is a real directory contained within subContainRoot
		// (never following a worktree symlink pointing outside the audited root!).
		linfo, lerr := os.Lstat(subRoot)
		if lerr != nil {
			return false, false
		}
		if linfo.Mode()&os.ModeSymlink != 0 {
			return true, false
		}
		if !linfo.IsDir() {
			return false, false
		}
		evalSub, eerr := filepath.EvalSymlinks(subRoot)
		if eerr != nil || !pathutil.IsWithinCanonicalRoot(subContainRoot, evalSub) {
			return true, false
		}
		subSB, serr := New(evalSub, nil, nil)
		if serr != nil {
			return false, false
		}
		if !pathutil.IsWithinCanonicalRoot(subContainRoot, subSB.root) {
			return true, false
		}
		if visitedSubs[subSB.root] {
			return false, true
		}
		visitedSubs[subSB.root] = true
		comp := true
		isDirty := false
		if subLS, _, sc, se := subSB.runGit(ctx, "ls-files", "-v", "--", "."); se != nil || sc != 0 || hasHiddenIndexFlags(subLS) {
			comp = false
		}
		if subSt, _, stc, ste := subSB.runGit(ctx, "status", "--porcelain=v1", "-uall", "--ignore-submodules=dirty", "--", "."); ste != nil || stc != 0 {
			comp = false
		} else if strings.TrimSpace(subSt) != "" {
			isDirty = true
		}
		for np, nsm := range subSB.gitStageModes(ctx) {
			if nsm == "160000" {
				nd, nc := inspectSubmoduleTree(filepath.Join(subSB.root, filepath.FromSlash(np)), depth+1)
				if nd {
					isDirty = true
				}
				if !nc {
					comp = false
				}
			}
		}
		return isDirty, comp
	}
	for p, sm := range stageModes {
		if sm != "100644" {
			nonDocModePaths = append(nonDocModePaths, p)
		}
	}
	for p, sm := range subStageModes {
		if sm == "160000" {
			subFull := filepath.Join(subBaseDir, filepath.FromSlash(p))
			subDirty, subComplete := inspectSubmoduleTree(subFull, 1)
			if !subComplete {
				inventoryComplete = false
			}
			if subDirty {
				dirtySet[p] = true
				if mode != types.DeliveryCommitted {
					changedSet[p] = true
				}
				docsOnlyOK = false
			}
		}
	}
	sort.Strings(nonDocModePaths)

	baseTrim := strings.TrimSpace(diffBase)
	lowBase := strings.ToLower(baseTrim)

	addDiffRawLines := func(rawOut string) {
		for _, line := range strings.Split(strings.ReplaceAll(rawOut, "\r\n", "\n"), "\n") {
			line = strings.TrimRight(line, "\r\n")
			if !strings.HasPrefix(line, ":") {
				continue
			}
			tab := strings.IndexByte(line, '\t')
			if tab <= 0 {
				continue
			}
			meta := strings.Fields(line[:tab])
			if len(meta) < 5 {
				continue
			}
			oldMode := strings.TrimPrefix(meta[0], ":")
			newMode := meta[1]
			p := line[tab+1:]
			if strings.HasPrefix(p, `"`) {
				if unq, _, ok := parseGitQuotedToken(p); ok {
					p = unq
				}
			}
			if p == "" {
				continue
			}
			changedSet[p] = true
			if !isDocFileExtLocal(p) ||
				(oldMode != "000000" && oldMode != "100644") ||
				(newMode != "000000" && newMode != "100644") {
				docsOnlyOK = false
			}
		}
	}

	if mode == types.DeliveryCommitted {
		// Committed mode compares committed branch history ending at HEAD (not live dirty working tree).
		if headFullSHA == "" {
			inventoryComplete = false
		}
		var diffArgs []string
		if baseTrim == "" || lowBase == "uncommitted" || lowBase == "staged" {
			// Compare HEAD against its parent when available; otherwise list files in HEAD commit.
			if _, _, pCode, pErr := s.runGit(ctx, "rev-parse", "--verify", "--quiet", "HEAD~1^{commit}"); pErr == nil && pCode == 0 {
				diffArgs = []string{"diff", "--raw", "--no-renames", "--relative", "--ignore-submodules=dirty", "HEAD~1..HEAD", "--", "."}
			} else if headOut, _, hCode, hErr := s.runGit(ctx, "diff-tree", "--raw", "--no-commit-id", "--no-renames", "--relative", "-r", "--root", "HEAD", "--", "."); hErr == nil && hCode == 0 {
				addDiffRawLines(headOut)
			} else {
				inventoryComplete = false
			}
		} else if strings.HasPrefix(baseTrim, "-") || strings.HasPrefix(baseTrim, ":") || strings.ContainsAny(baseTrim, ": \t\r\n\x00") {
			inventoryComplete = false
		} else if strings.Contains(baseTrim, "..") {
			// F-004: Committed range endpoint MUST resolve to HEAD so checkout files match the reviewed range!
			if !s.rangeEndsAtHead(ctx, baseTrim, headFullSHA) {
				inventoryComplete = false
			} else {
				diffArgs = []string{"diff", "--raw", "--no-renames", "--relative", "--ignore-submodules=dirty", baseTrim, "--", "."}
			}
		} else {
			diffArgs = []string{"diff", "--raw", "--no-renames", "--relative", "--ignore-submodules=dirty", baseTrim + "..HEAD", "--", "."}
		}
		if len(diffArgs) > 0 {
			if rawOut, _, dCode, dErr := s.runGit(ctx, diffArgs...); dErr == nil && dCode == 0 {
				addDiffRawLines(rawOut)
			} else {
				inventoryComplete = false
			}
		}
	} else {
		// F-007: Inspect BOTH staged (--cached) AND HEAD-to-worktree raw diffs so a newly staged
		// executable/symlink that was later deleted from the working tree (status AD/MD) cannot escape mode checks!
		if headFullSHA != "" {
			if rawCached, _, cCode, cErr := s.runGit(ctx, "diff", "--raw", "--cached", "--no-renames", "--relative", "--ignore-submodules=dirty", "HEAD", "--", "."); cErr == nil && cCode == 0 {
				addDiffRawLines(rawCached)
			}
			if rawOut, _, dCode, dErr := s.runGit(ctx, "diff", "--raw", "--no-renames", "--relative", "--ignore-submodules=dirty", "HEAD", "--", "."); dErr == nil && dCode == 0 {
				addDiffRawLines(rawOut)
			}
		} else {
			if rawCached, _, cCode, cErr := s.runGit(ctx, "diff", "--raw", "--cached", "--no-renames", "--relative", "--ignore-submodules=dirty", "--", "."); cErr == nil && cCode == 0 {
				addDiffRawLines(rawCached)
			}
		}
		if baseTrim != "" && lowBase != "uncommitted" && lowBase != "staged" {
			if strings.HasPrefix(baseTrim, "-") || strings.HasPrefix(baseTrim, ":") || strings.ContainsAny(baseTrim, ": \t\r\n\x00") {
				inventoryComplete = false
			} else if strings.Contains(baseTrim, "..") && !s.rangeEndsAtHead(ctx, baseTrim, headFullSHA) {
				// F-021: Reject historical ranges ending before HEAD in pre_commit mode so intervening
				// commits between B and HEAD can never be omitted from a complete/docs-only inventory!
				inventoryComplete = false
			} else if rawOut, _, dCode, dErr := s.runGit(ctx, "diff", "--raw", "--no-renames", "--relative", "--ignore-submodules=dirty", baseTrim, "--", "."); dErr == nil && dCode == 0 {
				addDiffRawLines(rawOut)
			} else {
				// Failed requested diff_base lookup must disable docs-only exemption!
				inventoryComplete = false
			}
		}
	}

	changed := make([]string, 0, len(changedSet))
	for p := range changedSet {
		changed = append(changed, p)
	}
	sort.Strings(changed)

	// F-016 & F-007: Final docs-only eligibility verification across ALL changed paths
	// (always checking staged index mode even for AD/MD paths marked in deletedSet!).
	docsOnlyEligible := inventoryComplete && docsOnlyOK && len(changed) > 0
	if docsOnlyEligible {
		for _, p := range changed {
			if !isDocFileExtLocal(p) {
				docsOnlyEligible = false
				break
			}
			if mode != types.DeliveryCommitted {
				if sm := stageModes[p]; sm != "" && sm != "100644" {
					docsOnlyEligible = false
					break
				}
				// F-007: Always validate working-tree mode and Lstat even when deletedSet[p] is true
				// (catches staged deletion `D ` followed by same-path untracked executable/symlink `??`!).
				if mh := fileHashes[p]; mh != "" && !strings.HasPrefix(mh, "100644:") {
					docsOnlyEligible = false
					break
				}
				full := filepath.Join(s.root, filepath.FromSlash(p))
				if linfo, lerr := os.Lstat(full); lerr == nil {
					if !linfo.Mode().IsRegular() || (runtime.GOOS != "windows" && linfo.Mode()&0o111 != 0) {
						docsOnlyEligible = false
						break
					}
				}
			}
		}
	}

	display := make([]string, 0, len(changed))
	for _, p := range changed {
		if s.isSensitive(p) {
			display = append(display, "[sensitive-file]")
		} else {
			display = append(display, p)
		}
	}

	deleted := make([]string, 0, len(deletedSet))
	for p := range deletedSet {
		deleted = append(deleted, p)
	}
	sort.Strings(deleted)

	dirty := make([]string, 0, len(dirtySet))
	for p := range dirtySet {
		dirty = append(dirty, p)
	}
	sort.Strings(dirty)

	displayDirty := make([]string, 0, len(dirty))
	for _, p := range dirty {
		if s.isSensitive(p) {
			displayDirty = append(displayDirty, "[sensitive-file]")
		} else {
			displayDirty = append(displayDirty, p)
		}
	}

	var ignoredFileSHAs map[string]string
	var ignoredSkippedDirs []string
	var ignoredCapExceeded, ignoredStatusFailed bool
	if mode != types.DeliveryCommitted {
		ignoredFileSHAs, ignoredSkippedDirs, ignoredCapExceeded, ignoredStatusFailed = s.collectPreRoundIgnoredFileSHAs(ctx, normRel)
	}

	return types.TrustedGitContext{
		Available:                  true,
		InventoryComplete:          inventoryComplete,
		DocsOnlyEligible:           docsOnlyEligible,
		Branch:                     branch,
		HeadSHA:                    headSHA,
		HeadFullSHA:                headFullSHA,
		HeadTreeSHA:                headTreeSHA,
		ChangedFiles:               changed,
		DisplayChangedFiles:        display,
		DeletedFiles:               deleted,
		DirtyFiles:                 dirty,
		DisplayDirtyFiles:          displayDirty,
		NonDocModePaths:            nonDocModePaths,
		FileHashes:                 fileHashes,
		StagedFileHashes:           stagedFileHashes,
		FilteredStagedFiles:        filteredStagedFiles,
		DisplayFilteredStagedFiles: displayFilteredStagedFiles,
		FileContentSHAs:            fileContentSHAs,
		IgnoredFileSHAs:            ignoredFileSHAs,
		IgnoredSkippedDirs:         ignoredSkippedDirs,
		IgnoredCapExceeded:         ignoredCapExceeded,
		IgnoredStatusFailed:        ignoredStatusFailed,
	}
}

// collectPreRoundIgnoredFileSHAs captures a bounded pre-round SHA-256 snapshot of existing
// non-sensitive gitignored regular files within s.root (and records skipped heavy dirs /
// non-regular presence markers / caps) so delivery_mode=pre_commit never accepts ignored files
// created, mutated, or deleted after the audit starts (F-003).
func (s *Sandbox) collectPreRoundIgnoredFileSHAs(ctx context.Context, normRel func(string) string) (map[string]string, []string, bool, bool) {
	const (
		maxIgnoredFiles      = 500
		maxIgnoredTotalBytes = 50 * 1024 * 1024
	)
	out, _, code, err := s.runGit(ctx, "status", "--porcelain=v1", "--ignored=matching", "--ignore-submodules=dirty", "--", ".")
	if err != nil || code != 0 {
		return nil, nil, false, true
	}
	shas := map[string]string{}
	var skippedDirs []string
	capExceeded := false
	var totalBytes int64
	recordFile := func(relSlash string) bool {
		if relSlash == "" || relSlash == "." {
			return true
		}
		if _, seen := shas[relSlash]; seen {
			return true
		}
		if len(shas) >= maxIgnoredFiles {
			capExceeded = true
			return false
		}
		if s.isSensitive(relSlash) {
			// Record non-hash presence sentinel so mid-round deletion cannot pass as absent while reads stay blocked.
			shas[relSlash] = "<nonregular>"
			return true
		}
		resolved, canonRel, rerr := s.resolveSafePath(relSlash)
		if rerr != nil || canonRel == "" || canonRel == "." || s.isSensitive(canonRel) {
			shas[relSlash] = "<nonregular>"
			return true
		}
		info, serr := os.Stat(resolved)
		if serr != nil || !info.Mode().IsRegular() || info.Size() > MaxReadFileBytes {
			shas[relSlash] = "<nonregular>"
			return true
		}
		if totalBytes+info.Size() > maxIgnoredTotalBytes {
			capExceeded = true
			return false
		}
		digest, herr := s.HashWorkspaceFile(canonRel)
		if herr != nil {
			shas[relSlash] = "<nonregular>"
			return true
		}
		shas[canonRel] = digest
		if canonRel != relSlash {
			shas[relSlash] = "<nonregular>"
		}
		totalBytes += info.Size()
		return true
	}

	for _, line := range strings.Split(strings.ReplaceAll(out, "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(line, "!! ") {
			continue
		}
		statusCode, _, newRaw, ok := ParseGitPorcelainLine(line)
		if !ok || statusCode != "!!" {
			continue
		}
		rel := normRel(newRaw)
		cleanRel := strings.TrimSuffix(rel, "/")
		if cleanRel == "" || cleanRel == "." {
			continue
		}
		full := filepath.Join(s.root, filepath.FromSlash(cleanRel))
		linfo, lerr := os.Lstat(full)
		if lerr != nil {
			continue
		}
		if linfo.IsDir() {
			if defaultSkipDirs[filepath.Base(cleanRel)] {
				if filepath.Base(cleanRel) != ".git" {
					skippedDirs = append(skippedDirs, cleanRel)
				}
				continue
			}
			_ = filepath.WalkDir(full, func(p string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				if d.IsDir() {
					if p != full && defaultSkipDirs[d.Name()] {
						if d.Name() != ".git" {
							if r, rerr := filepath.Rel(s.root, p); rerr == nil {
								skippedDirs = append(skippedDirs, filepath.ToSlash(r))
							}
						}
						return filepath.SkipDir
					}
					return nil
				}
				r, rerr := filepath.Rel(s.root, p)
				if rerr != nil {
					return nil
				}
				relSlash := filepath.ToSlash(r)
				if d.Type()&os.ModeSymlink != 0 {
					if len(shas) >= maxIgnoredFiles {
						capExceeded = true
						return fs.SkipAll
					}
					shas[relSlash] = "<nonregular>"
					return nil
				}
				if !recordFile(relSlash) {
					return fs.SkipAll
				}
				return nil
			})
			if capExceeded {
				break
			}
			continue
		}
		if !recordFile(cleanRel) {
			break
		}
	}
	if len(shas) == 0 {
		shas = nil
	}
	sort.Strings(skippedDirs)
	return shas, skippedDirs, capExceeded, false
}

func isNonGitOrUnborn(stderr string) bool {
	low := strings.ToLower(stderr)
	return strings.Contains(low, "not a git repository") ||
		strings.Contains(low, "does not have any commits") ||
		strings.Contains(low, "needed a single revision") ||
		strings.Contains(low, "ambiguous argument 'head'") ||
		strings.Contains(low, "unknown revision or path not in the working tree") ||
		strings.Contains(low, "bad revision 'head'")
}

func trimHeadUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func trimTailUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func capText(s string, maxBytes int, hint string) (string, bool) {
	if len(s) <= maxBytes {
		return s, false
	}
	half := maxBytes / 2
	head := trimHeadUTF8(s, half)
	if nl := strings.LastIndexByte(head, '\n'); nl >= 0 {
		head = head[:nl]
	}
	tail := trimTailUTF8(s, half)
	if nl := strings.IndexByte(tail, '\n'); nl >= 0 && nl+1 < len(tail) {
		tail = tail[nl+1:]
	}
	return head + "\n... [truncated; " + hint + "] ...\n" + tail, true
}

// parseGitQuotedToken parses a Git C-quoted string starting with '"' and returns
// (unquotedString, remainingAfterClosingQuote, ok).
func parseGitQuotedToken(s string) (string, string, bool) {
	if len(s) < 2 || s[0] != '"' {
		return "", "", false
	}
	var out []byte
	i := 1
	for i < len(s) {
		ch := s[i]
		if ch == '"' {
			return string(out), s[i+1:], true
		}
		if ch == '\\' {
			if i+1 >= len(s) {
				return "", "", false
			}
			i++
			esc := s[i]
			switch esc {
			case '"', '\\':
				out = append(out, esc)
			case 'a':
				out = append(out, '\a')
			case 'b':
				out = append(out, '\b')
			case 'f':
				out = append(out, '\f')
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case 'v':
				out = append(out, '\v')
			default:
				if esc >= '0' && esc <= '7' && i+2 < len(s) &&
					s[i+1] >= '0' && s[i+1] <= '7' &&
					s[i+2] >= '0' && s[i+2] <= '7' {
					val := (esc-'0')*64 + (s[i+1]-'0')*8 + (s[i+2] - '0')
					out = append(out, byte(val))
					i += 2
				} else {
					out = append(out, esc)
				}
			}
			i++
			continue
		}
		out = append(out, ch)
		i++
	}
	return "", "", false
}

// parseGitDiffHeaderPaths extracts (pathA, pathB) from a "diff --git ..." header,
// supporting both unquoted and C-quoted Git paths (including tabs, quotes, spaces, and octal escapes).
func parseGitDiffHeaderPaths(header string) (string, string, bool) {
	if !strings.HasPrefix(header, "diff --git ") {
		return "", "", false
	}
	rest := strings.TrimPrefix(header, "diff --git ")
	stripPrefix := func(tok, pfx string) (string, bool) {
		if strings.HasPrefix(tok, pfx) {
			return tok[len(pfx):], true
		}
		return "", false
	}

	var rawA, rawB string
	if strings.HasPrefix(rest, `"`) {
		tokA, afterA, ok := parseGitQuotedToken(rest)
		if !ok || !strings.HasPrefix(afterA, " ") {
			return "", "", false
		}
		rawA = tokA
		rem := afterA[1:]
		if strings.HasPrefix(rem, `"`) {
			tokB, afterB, okB := parseGitQuotedToken(rem)
			if !okB || strings.TrimSpace(afterB) != "" {
				return "", "", false
			}
			rawB = tokB
		} else {
			rawB = rem
		}
	} else {
		// Unquoted A; B may be quoted (e.g. a/old "b/new\tname") or unquoted (a/old b/new).
		if idx := strings.Index(rest, ` "b/`); idx >= 0 {
			rawA = rest[:idx]
			tokB, afterB, okB := parseGitQuotedToken(rest[idx+1:])
			if !okB || strings.TrimSpace(afterB) != "" {
				return "", "", false
			}
			rawB = tokB
		} else {
			// Scan candidate " b/" split positions; prefer identical pathA==pathB when possible.
			found := false
			for searchFrom := 0; searchFrom < len(rest); {
				relIdx := strings.Index(rest[searchFrom:], " b/")
				if relIdx < 0 {
					break
				}
				idx := searchFrom + relIdx
				candA := rest[:idx]
				candB := rest[idx+1:]
				if pa, okA := stripPrefix(candA, "a/"); okA {
					if pb, okB := stripPrefix(candB, "b/"); okB {
						rawA, rawB = candA, candB
						found = true
						if pa == pb {
							break
						}
					}
				}
				searchFrom = idx + 3
			}
			if !found {
				return "", "", false
			}
		}
	}

	pathA, okA := stripPrefix(rawA, "a/")
	pathB, okB := stripPrefix(rawB, "b/")
	if !okA || !okB {
		return "", "", false
	}
	return pathA, pathB, true
}

// parseDiffFileHeaderPath parses a "--- " or "+++ " header body into an unquoted path
// with expected prefix ("a/" or "b/"), handling Git C-quoted filenames.
func parseDiffFileHeaderPath(rest, prefix string) (string, bool) {
	rest = strings.TrimSpace(rest)
	if rest == "" || rest == "/dev/null" {
		return "", false
	}
	var unq string
	if strings.HasPrefix(rest, `"`) {
		tok, _, ok := parseGitQuotedToken(rest)
		if !ok {
			return "", false
		}
		unq = tok
	} else {
		if tab := strings.IndexByte(rest, '\t'); tab >= 0 {
			rest = rest[:tab]
		}
		unq = rest
	}
	if !strings.HasPrefix(unq, prefix) {
		return "", false
	}
	return unq[len(prefix):], true
}

// filterSensitiveDiffSections strips any unified diff file section touching a sensitive file path.
func (s *Sandbox) filterSensitiveDiffSections(out string) string {
	if !strings.Contains(out, "diff --git ") {
		return out
	}
	var b strings.Builder
	sc := bufio.NewScanner(strings.NewReader(out))
	sc.Buffer(make([]byte, 64*1024), 4*1024*1024)
	skipping := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "diff --git ") {
			skipping = s.diffHeaderIsSensitive(line)
			if skipping {
				b.WriteString("[sensitive file diff omitted]\n")
				continue
			}
		}
		if !skipping {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func (s *Sandbox) diffHeaderIsSensitive(header string) bool {
	pathA, pathB, ok := parseGitDiffHeaderPaths(header)
	if !ok {
		// Fail closed on malformed/unparseable diff headers so denylisted files cannot bypass filtering.
		return true
	}
	return s.isSensitive(pathA) || s.isSensitive(pathB)
}

func (s *Sandbox) maskSensitiveStatusOutput(ctx context.Context, out string) string {
	if out == "" {
		return out
	}
	prefix, _ := s.gitRepoPrefix(ctx)
	isSens := func(p string) bool {
		if s.isSensitive(p) {
			return true
		}
		if prefix != "" && strings.HasPrefix(p, prefix) {
			if s.isSensitive(strings.TrimPrefix(p, prefix)) {
				return true
			}
		}
		return false
	}

	var b strings.Builder
	b.Grow(len(out))
	offset := 0
	for offset < len(out) {
		relNL := strings.IndexByte(out[offset:], '\n')
		var contentEnd, nextOffset int
		var lineEnding string
		if relNL < 0 {
			contentEnd = len(out)
			nextOffset = len(out)
		} else {
			contentEnd = offset + relNL
			nextOffset = contentEnd + 1
			lineEnding = "\n"
			if contentEnd > offset && out[contentEnd-1] == '\r' {
				contentEnd--
				lineEnding = "\r\n"
			}
		}
		line := out[offset:contentEnd]
		if line == "" {
			b.WriteString(lineEnding)
			offset = nextOffset
			continue
		}
		statusCode, oldPath, newPath, ok := ParseGitPorcelainLine(line)
		if !ok {
			// Fail closed on unparseable porcelain lines so sensitive filenames cannot bypass masking.
			b.WriteString("[sensitive file omitted]")
			b.WriteString(lineEnding)
			offset = nextOffset
			continue
		}
		if oldPath != "" {
			oldSens := isSens(oldPath)
			newSens := isSens(newPath)
			if oldSens || newSens {
				dispOld := oldPath
				if oldSens {
					dispOld = "[sensitive file omitted]"
				} else {
					dispOld, _ = RedactSecrets(dispOld)
				}
				dispNew := newPath
				if newSens {
					dispNew = "[sensitive file omitted]"
				} else {
					dispNew, _ = RedactSecrets(dispNew)
				}
				b.WriteString(statusCode)
				b.WriteByte(' ')
				b.WriteString(dispOld)
				b.WriteString(" -> ")
				b.WriteString(dispNew)
			} else {
				redLine, _ := RedactSecrets(line)
				b.WriteString(redLine)
			}
		} else if isSens(newPath) {
			b.WriteString(statusCode)
			b.WriteString(" [sensitive file omitted]")
		} else {
			redLine, _ := RedactSecrets(line)
			b.WriteString(redLine)
		}
		b.WriteString(lineEnding)
		offset = nextOffset
	}
	return b.String()
}

func (s *Sandbox) GitStatus(ctx context.Context) (GitResult, error) {
	// F-010: Never spawn unhardened child status checks inside submodule working trees.
	out, errOut, code, err := s.runGit(ctx, "status", "--porcelain=v1", "--ignore-submodules=dirty", "--", ".")
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git status exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	masked := s.maskSensitiveStatusOutput(ctx, out)
	capped, trunc := capText(masked, MaxOutputBytes, "narrow with path filters")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

func (s *Sandbox) GitDiff(ctx context.Context, base string, paths []string) (GitResult, error) {
	base = strings.TrimSpace(base)
	args := []string{"diff", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty", "--relative"}
	switch strings.ToLower(base) {
	case "", "uncommitted":
		// Unstaged + staged relative to HEAD if HEAD exists; check HEAD first.
		if _, errOut, code, err := s.runGit(ctx, "rev-parse", "--verify", "HEAD"); err != nil {
			return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
		} else if code != 0 {
			if isNonGitOrUnborn(errOut) {
				return GitResult{Available: false, Message: "git repository has no commits yet (unborn HEAD) or is not a git repository"}, nil
			}
		}
		args = append(args, "HEAD")
	case "staged":
		args = append(args, "--cached")
	default:
		if strings.HasPrefix(base, "-") || strings.HasPrefix(base, ":") || strings.ContainsAny(base, ": \t\r\n\x00") {
			return GitResult{}, fmt.Errorf("invalid diff base %q", base)
		}
		args = append(args, base)
	}

	var safePaths []string
	hadRequestedPaths := false
	for _, p := range paths {
		if p == "" {
			continue
		}
		hadRequestedPaths = true
		wsRel, _, isSens, isNonGit, perr := s.resolveGitWorkspacePath(ctx, p)
		if perr != nil {
			if isSens {
				continue
			}
			if isNonGit {
				return GitResult{Available: false, Message: strings.TrimSpace(perr.Error())}, nil
			}
			return GitResult{}, perr
		}
		safePaths = append(safePaths, wsRel)
	}
	if hadRequestedPaths && len(safePaths) == 0 {
		return GitResult{}, fmt.Errorf("access denied: all requested diff paths match sensitive file denylist")
	}
	if len(safePaths) > 0 {
		args = append(args, "--")
		args = append(args, safePaths...)
	} else {
		// Constrain diff strictly to the selected workspace root (never exposing sibling directories
		// when workspace_path points to a subdirectory of a larger git repository).
		args = append(args, "--", ".")
	}

	out, errOut, code, err := s.runGit(ctx, args...)
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git diff exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	filtered := s.filterSensitiveDiffSections(out)
	redacted, _ := RedactSecrets(filtered)
	capped, trunc := capText(redacted, MaxOutputBytes, "pass specific paths to git_diff")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

func (s *Sandbox) GitLog(ctx context.Context, limit int, path string) (GitResult, error) {
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	args := []string{"log", "--no-show-signature", "-n", strconv.Itoa(limit), "--oneline"}
	path = strings.TrimSpace(path)
	if path != "" {
		wsRel, _, _, isNonGit, perr := s.resolveGitWorkspacePath(ctx, path)
		if perr != nil {
			if isNonGit {
				return GitResult{Available: false, Message: strings.TrimSpace(perr.Error())}, nil
			}
			return GitResult{}, perr
		}
		args = append(args, "--", wsRel)
	} else {
		args = append(args, "--", ".")
	}
	out, errOut, code, err := s.runGit(ctx, args...)
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git log exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	redacted, _ := RedactSecrets(out)
	capped, trunc := capText(redacted, MaxOutputBytes, "reduce limit")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

func (s *Sandbox) GitShow(ctx context.Context, rev, path string) (GitResult, error) {
	rev = strings.TrimSpace(rev)
	if rev == "" {
		rev = "HEAD"
	}
	if strings.HasPrefix(rev, "-") || strings.HasPrefix(rev, ":") || strings.ContainsAny(rev, " \t\r\n\x00") {
		return GitResult{}, fmt.Errorf("invalid revision %q", rev)
	}
	path = strings.TrimSpace(path)
	if colon := strings.Index(rev, ":"); colon >= 0 {
		if path != "" {
			return GitResult{}, fmt.Errorf("ambiguous git_show target: rev %q already contains path and path %q was also provided", rev, path)
		}
		path = strings.TrimSpace(rev[colon+1:])
		rev = strings.TrimSpace(rev[:colon])
		if rev == "" || strings.HasPrefix(rev, "-") {
			return GitResult{}, fmt.Errorf("invalid revision %q", rev)
		}
		if path == "" {
			return GitResult{}, fmt.Errorf("empty path in revision spec")
		}
	}

	var out, errOut string
	var code int
	var err error
	if path != "" {
		_, repoRel, _, isNonGit, perr := s.resolveGitWorkspacePath(ctx, path)
		if perr != nil {
			if isNonGit {
				return GitResult{Available: false, Message: strings.TrimSpace(perr.Error())}, nil
			}
			return GitResult{}, perr
		}
		spec := rev + ":" + repoRel
		out, errOut, code, err = s.runGit(ctx, "show", "--no-ext-diff", "--no-textconv", spec)
	} else {
		// Commit/tag inspection scoped strictly to the workspace root so sibling directories
		// (and raw blob/tree SHAs that ignore pathspecs) cannot leak outside s.root.
		if _, errOutRev, codeRev, errRev := s.runGit(ctx, "rev-parse", "--verify", "--quiet", rev+"^{commit}"); errRev != nil {
			return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", errRev)}, nil
		} else if codeRev != 0 {
			if isNonGitOrUnborn(errOutRev) {
				return GitResult{Available: false, Message: strings.TrimSpace(errOutRev)}, nil
			}
			return GitResult{}, fmt.Errorf("git_show without path requires a commit revision (got %q)", rev)
		}
		out, errOut, code, err = s.runGit(ctx, "show", "--no-show-signature", "--no-ext-diff", "--no-textconv", "--ignore-submodules=dirty", "--relative", rev+"^{commit}", "--", ".")
	}
	if err != nil {
		return GitResult{Available: false, Message: fmt.Sprintf("git unavailable: %v", err)}, nil
	}
	if code != 0 {
		if isNonGitOrUnborn(errOut) {
			return GitResult{Available: false, Message: strings.TrimSpace(errOut)}, nil
		}
		return GitResult{Available: false, Message: fmt.Sprintf("git show exited %d: %s", code, strings.TrimSpace(errOut))}, nil
	}
	filtered := s.filterSensitiveDiffSections(out)
	redacted, _ := RedactSecrets(filtered)
	capped, trunc := capText(redacted, MaxOutputBytes, "inspect specific file via read_file")
	return GitResult{Available: true, Output: capped, Truncated: trunc}, nil
}

// isEligibleWorkingTreeDiffBase checks whether git_diff(base) compares directly against
// the live working tree (so its visible hunks count as Rule 1 fresh evidence).
// Staged-only (--cached) and two-commit ranges (A..B / A...B) are excluded.
func (s *Sandbox) isEligibleWorkingTreeDiffBase(ctx context.Context, base string) bool {
	b := strings.TrimSpace(base)
	switch strings.ToLower(b) {
	case "", "uncommitted":
		return true
	case "staged":
		return false
	default:
		if strings.HasPrefix(b, "-") || strings.Contains(b, "..") {
			return false
		}
		_, _, code, err := s.runGit(ctx, "rev-parse", "--verify", "--quiet", b+"^{commit}")
		return err == nil && code == 0
	}
}

var hunkHeaderRe = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// ExtractDiffEvidence derives honest range-aware FileEvidence strictly from the continuous,
// untruncated visible diff lines delivered to the reviewer.
func ExtractDiffEvidence(deliveredDiff, workspaceRoot string) []types.FileEvidence {
	evs, _ := ExtractDiffEvidenceWithLines(deliveredDiff, workspaceRoot)
	return evs
}

// ExtractDiffEvidenceWithLines returns both range-aware FileEvidence and the exact visible
// new-side line text per file so callers can verify the open file matches delivered diff lines.
func ExtractDiffEvidenceWithLines(deliveredDiff, workspaceRoot string) ([]types.FileEvidence, map[string]map[int]string) {
	evs, lines, _, _ := ExtractDiffEvidenceWithMeta(deliveredDiff, workspaceRoot)
	return evs, lines
}

// ExtractDiffEvidenceWithMeta returns range-aware FileEvidence, visible new-side lines per file,
// and pure-deletion metadata (emptied 0-byte files via +0,0 hunks and non-empty pure-deletion anchors)
// so valid pure-deletion hunks retain fingerprint credit in delivery modes (F-006).
func ExtractDiffEvidenceWithMeta(deliveredDiff, workspaceRoot string) ([]types.FileEvidence, map[string]map[int]string, map[string]bool, map[string]int) {
	var out []types.FileEvidence
	visibleLinesByFile := map[string]map[int]string{}
	pureEmptyFiles := map[string]bool{}
	pureDelAnchors := map[string]int{}
	recordVisibleLine := func(file string, lineNo int, content string) {
		if file == "" || lineNo <= 0 {
			return
		}
		f := filepath.ToSlash(file)
		m := visibleLinesByFile[f]
		if m == nil {
			m = map[int]string{}
			visibleLinesByFile[f] = m
		}
		m[lineNo] = strings.TrimSuffix(content, "\r")
	}
	var checkSB *Sandbox
	if strings.TrimSpace(workspaceRoot) != "" {
		if sb, err := New(workspaceRoot, nil, nil); err == nil {
			checkSB = sb
		}
	}

	var curFile string
	var pendingOld string
	var headerOldPath string
	emittedDeletionForHeader := false
	isSymlinkFile := false
	inHunk := false
	curNewLine := 0
	hunkNewStart := 0
	declaredNewCount := 0
	remOld := 0
	remNew := 0
	hunkMin, hunkMax := 0, 0
	var hunkVisible, hunkRedacted []types.LineRange
	sawVisibleDel := false

	flushHunk := func() {
		if !inHunk || curFile == "" || isSymlinkFile {
			inHunk = false
			hunkMin, hunkMax = 0, 0
			hunkVisible, hunkRedacted = nil, nil
			remOld, remNew = 0, 0
			declaredNewCount = 0
			sawVisibleDel = false
			return
		}
		if hunkMin > 0 && hunkMax >= hunkMin {
			ev := types.FileEvidence{
				Path:      filepath.ToSlash(curFile),
				StartLine: hunkMin,
				EndLine:   hunkMax,
				Source:    "git_diff",
			}
			if len(hunkRedacted) > 0 {
				ev.VisibleLineRanges = hunkVisible
				ev.RedactedLineRanges = hunkRedacted
			}
			out = append(out, ev)
		} else if sawVisibleDel && declaredNewCount == 0 {
			// Only genuine pure-deletion hunks (newCount == 0) earn deletion-anchor range credit.
			f := filepath.ToSlash(curFile)
			if hunkNewStart == 0 {
				pureEmptyFiles[f] = true
			} else if hunkNewStart > pureDelAnchors[f] {
				pureDelAnchors[f] = hunkNewStart
			}
			ln := hunkNewStart
			if ln <= 0 {
				ln = 1
			}
			out = append(out, types.FileEvidence{
				Path:      f,
				StartLine: ln,
				EndLine:   ln,
				Source:    "git_diff",
			})
		}
		inHunk = false
		hunkMin, hunkMax = 0, 0
		hunkVisible, hunkRedacted = nil, nil
		remOld, remNew = 0, 0
		declaredNewCount = 0
		sawVisibleDel = false
	}

	sc := bufio.NewScanner(strings.NewReader(deliveredDiff))
	sc.Buffer(make([]byte, 32*1024), 4*1024*1024)
	for sc.Scan() {
		line := sc.Text()
		// Stop counting hunk lines once a head/tail truncation splice marker appears so
		// post-splice tail lines cannot inherit stale line numbers.
		if strings.HasPrefix(line, "... [truncated;") {
			flushHunk()
			break
		}
		// While actively consuming declared hunk body lines, treat '-' / '+' / ' ' lines strictly as
		// hunk content (preventing content lines starting with "--- " or "+++ " from masquerading as file headers).
		if inHunk && (remOld > 0 || remNew > 0) {
			if strings.HasPrefix(line, "diff --git ") {
				flushHunk()
				curFile = ""
				pendingOld = ""
				headerOldPath = ""
				emittedDeletionForHeader = false
				isSymlinkFile = false
				if pa, _, ok := parseGitDiffHeaderPaths(line); ok {
					headerOldPath = pa
				}
				continue
			}
			if strings.HasPrefix(line, "+") {
				if curNewLine > 0 {
					if hunkMin == 0 || curNewLine < hunkMin {
						hunkMin = curNewLine
					}
					if curNewLine > hunkMax {
						hunkMax = curNewLine
					}
					if containsRedactionMarker(line) {
						hunkRedacted = appendMergedLineRange(hunkRedacted, curNewLine)
					} else {
						hunkVisible = appendMergedLineRange(hunkVisible, curNewLine)
						if !isSymlinkFile {
							recordVisibleLine(curFile, curNewLine, line[1:])
						}
					}
				}
				curNewLine++
				if remNew > 0 {
					remNew--
				}
				continue
			}
			if strings.HasPrefix(line, " ") {
				if curNewLine > 0 {
					if hunkMin == 0 || curNewLine < hunkMin {
						hunkMin = curNewLine
					}
					if curNewLine > hunkMax {
						hunkMax = curNewLine
					}
					if containsRedactionMarker(line) {
						hunkRedacted = appendMergedLineRange(hunkRedacted, curNewLine)
					} else {
						hunkVisible = appendMergedLineRange(hunkVisible, curNewLine)
						if !isSymlinkFile {
							recordVisibleLine(curFile, curNewLine, line[1:])
						}
					}
				}
				curNewLine++
				if remOld > 0 {
					remOld--
				}
				if remNew > 0 {
					remNew--
				}
				continue
			}
			if strings.HasPrefix(line, "-") {
				sawVisibleDel = true
				if remOld > 0 {
					remOld--
				}
				continue
			}
			if strings.HasPrefix(line, `\ No newline`) {
				continue
			}
			flushHunk()
		}

		if strings.HasPrefix(line, "diff --git ") {
			flushHunk()
			curFile = ""
			pendingOld = ""
			headerOldPath = ""
			emittedDeletionForHeader = false
			isSymlinkFile = false
			if pa, _, ok := parseGitDiffHeaderPaths(line); ok {
				headerOldPath = pa
			}
			continue
		}
		// F-021: Record IsDeletion for ANY deleted file mode (including empty files without +++ /dev/null
		// and deleted symlinks mode 120000, while still excluding symlink content hunks as line evidence).
		if strings.HasPrefix(line, "deleted file mode ") {
			if strings.HasPrefix(line, "deleted file mode 120000") {
				isSymlinkFile = true
			}
			if !emittedDeletionForHeader && headerOldPath != "" && checkSB != nil {
				if _, canonicalRel, missing, err := checkSB.resolveSafePathAllowMissing(headerOldPath); err == nil && missing {
					out = append(out, types.FileEvidence{
						Path:       canonicalRel,
						IsDeletion: true,
						Source:     "git_diff",
					})
					emittedDeletionForHeader = true
				}
			}
			continue
		}
		// Never credit Git symlink patches (mode 120000) as line evidence of their target file.
		if strings.HasPrefix(line, "old mode 120000") ||
			strings.HasPrefix(line, "new mode 120000") ||
			strings.HasPrefix(line, "new file mode 120000") ||
			(strings.HasPrefix(line, "index ") && strings.HasSuffix(strings.TrimSpace(line), " 120000")) {
			isSymlinkFile = true
			continue
		}
		if strings.HasPrefix(line, "--- ") {
			flushHunk()
			if p, ok := parseDiffFileHeaderPath(strings.TrimPrefix(line, "--- "), "a/"); ok {
				pendingOld = p
			} else {
				pendingOld = ""
			}
			continue
		}
		if strings.HasPrefix(line, "+++ ") {
			flushHunk()
			target := strings.TrimSpace(strings.TrimPrefix(line, "+++ "))
			if target == "/dev/null" {
				if !emittedDeletionForHeader && pendingOld != "" && checkSB != nil {
					if _, canonicalRel, missing, err := checkSB.resolveSafePathAllowMissing(pendingOld); err == nil && missing {
						out = append(out, types.FileEvidence{
							Path:       canonicalRel,
							IsDeletion: true,
							Source:     "git_diff",
						})
						emittedDeletionForHeader = true
					}
				}
				curFile = ""
				continue
			}
			if p, ok := parseDiffFileHeaderPath(target, "b/"); ok {
				curFile = p
			}
			continue
		}
		if m := hunkHeaderRe.FindStringSubmatch(line); m != nil {
			flushHunk()
			if curFile == "" {
				continue
			}
			oldCount := 1
			if m[2] != "" {
				if v, err := strconv.Atoi(m[2]); err == nil {
					oldCount = v
				}
			}
			start, err := strconv.Atoi(m[3])
			if err != nil {
				continue
			}
			newCount := 1
			if m[4] != "" {
				if v, err := strconv.Atoi(m[4]); err == nil {
					newCount = v
				}
			}
			inHunk = true
			hunkNewStart = start
			curNewLine = start
			declaredNewCount = newCount
			remOld = oldCount
			remNew = newCount
			continue
		}
	}
	flushHunk()
	return out, visibleLinesByFile, pureEmptyFiles, pureDelAnchors
}

type deliveredStagedSection struct {
	pathA               string
	pathB               string
	rawSection          string
	cutByTruncation     bool
	afterTruncation     bool
	hasHunk             bool
	hasRedactedLine     bool
	hasMetadataHeader   bool
	hasFilePatchHeaders bool
}

func (sec deliveredStagedSection) eligibleForCredit() bool {
	if sec.cutByTruncation || sec.hasRedactedLine {
		return false
	}
	if sec.hasHunk {
		return true
	}
	return sec.hasMetadataHeader && !sec.hasFilePatchHeaders
}

func isStagedTruncationMarkerLine(line string) bool {
	return strings.HasPrefix(line, "... [truncated") ||
		strings.HasPrefix(line, "[grace-turn cap]") ||
		strings.HasSuffix(line, "... [truncated]") ||
		strings.HasSuffix(line, "... [truncated] ...")
}

func isStagedMetadataHeaderLine(line string) bool {
	return strings.HasPrefix(line, "rename from ") ||
		strings.HasPrefix(line, "rename to ") ||
		strings.HasPrefix(line, "copy from ") ||
		strings.HasPrefix(line, "copy to ") ||
		strings.HasPrefix(line, "old mode ") ||
		strings.HasPrefix(line, "new mode ") ||
		strings.HasPrefix(line, "new file mode ") ||
		strings.HasPrefix(line, "deleted file mode ") ||
		strings.HasPrefix(line, "Binary files ") ||
		line == "GIT binary patch" ||
		strings.HasPrefix(line, "similarity index ")
}

// parseDeliveredStagedDiffSections splits final delivered (post-redaction, post-truncation)
// git_diff(base="staged") output into per-file sections with truncation, redaction, hunk,
// and metadata-header classification.
func parseDeliveredStagedDiffSections(deliveredDiff string) []deliveredStagedSection {
	if strings.TrimSpace(deliveredDiff) == "" {
		return nil
	}
	var sections []deliveredStagedSection
	inSec := false
	secStart := -1
	var cur deliveredStagedSection
	sawTruncation := false

	flush := func(secEnd int, cutByTrunc bool) {
		if !inSec || secStart < 0 || secEnd <= secStart {
			inSec = false
			secStart = -1
			cur = deliveredStagedSection{}
			return
		}
		if cutByTrunc {
			cur.cutByTruncation = true
		}
		cur.rawSection = deliveredDiff[secStart:secEnd]
		sections = append(sections, cur)
		inSec = false
		secStart = -1
		cur = deliveredStagedSection{}
	}

	offset := 0
	for offset < len(deliveredDiff) {
		relNL := strings.IndexByte(deliveredDiff[offset:], '\n')
		var lineEnd, nextOffset int
		if relNL < 0 {
			lineEnd = len(deliveredDiff)
			nextOffset = len(deliveredDiff)
		} else {
			lineEnd = offset + relNL
			nextOffset = lineEnd + 1
		}
		line := strings.TrimRight(deliveredDiff[offset:lineEnd], "\r")

		if isStagedTruncationMarkerLine(line) {
			if strings.HasPrefix(line, "... [truncated") || strings.HasPrefix(line, "[grace-turn cap]") {
				flush(offset, true)
			} else {
				// Inline truncation suffix on a content line belonging to the current section.
				flush(nextOffset, true)
			}
			sawTruncation = true
			offset = nextOffset
			continue
		}
		if line == "[sensitive file diff omitted]" {
			flush(offset, false)
			offset = nextOffset
			continue
		}
		if strings.HasPrefix(line, "diff --git ") {
			flush(offset, false)
			if pa, pb, ok := parseGitDiffHeaderPaths(line); ok {
				inSec = true
				secStart = offset
				cur = deliveredStagedSection{
					pathA:           pa,
					pathB:           pb,
					afterTruncation: sawTruncation,
					hasRedactedLine: containsRedactionMarker(line),
				}
			}
			offset = nextOffset
			continue
		}
		if inSec {
			if containsRedactionMarker(line) {
				cur.hasRedactedLine = true
			}
			if hunkHeaderRe.MatchString(line) {
				cur.hasHunk = true
			} else if !cur.hasHunk {
				if strings.HasPrefix(line, "--- ") || strings.HasPrefix(line, "+++ ") {
					cur.hasFilePatchHeaders = true
				}
				if isStagedMetadataHeaderLine(line) {
					cur.hasMetadataHeader = true
				}
			}
		}
		offset = nextOffset
	}
	flush(len(deliveredDiff), false)
	return sections
}

// ExtractDiffStagedPaths extracts canonical workspace-relative paths whose staged diff sections
// were completely delivered (untruncated and unredacted, with content hunks or genuine git
// metadata-only headers) before any truncation splice in `git_diff(base="staged")` output (F-004).
func ExtractDiffStagedPaths(deliveredDiff, workspaceRoot string) []string {
	if strings.TrimSpace(deliveredDiff) == "" {
		return nil
	}
	seen := map[string]bool{}
	var paths []string
	addPath := func(raw string) {
		if raw == "" || raw == "/dev/null" {
			return
		}
		if workspaceRoot != "" {
			if _, rel, _, err := pathutil.ResolveWorkspacePath(raw, workspaceRoot, false); err == nil && rel != "" {
				raw = rel
			}
		}
		raw = filepath.ToSlash(raw)
		if raw != "" && !seen[raw] {
			seen[raw] = true
			paths = append(paths, raw)
		}
	}
	for _, sec := range parseDeliveredStagedDiffSections(deliveredDiff) {
		if sec.afterTruncation || !sec.eligibleForCredit() {
			continue
		}
		addPath(sec.pathB)
		if sec.pathA != "" && sec.pathA != sec.pathB {
			addPath(sec.pathA)
		}
	}
	return paths
}
