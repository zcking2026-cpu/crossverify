package sandbox

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"unicode/utf8"

	"crossverify/internal/types"
)

const (
	MaxReadLines   = 250
	MaxOutputBytes = 32 * 1024
)

var defaultDenyPatterns = []string{
	".env",
	".env.*",
	"*.pem",
	"*.key",
	"*secret*",
	"*credentials*",
	"id_rsa*",
}

var defaultSkipDirs = map[string]bool{
	".git":         true,
	"node_modules": true,
	"vendor":       true,
	".venv":        true,
	"__pycache__":  true,
	".superpowers": true,
}

type GrepMatch struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Text string `json:"text"`
}

type Sandbox struct {
	root        string
	trustedCmds map[string]types.VerifyCommand
	denyGlobs   []string
	gitIgnore   []string
}

func New(workspacePath string, trustedCmds map[string]types.VerifyCommand, extraDenyGlobs []string) (*Sandbox, error) {
	if strings.TrimSpace(workspacePath) == "" {
		return nil, errors.New("workspace_path is required")
	}
	abs, err := filepath.Abs(filepath.FromSlash(workspacePath))
	if err != nil {
		return nil, fmt.Errorf("resolve workspace_path: %w", err)
	}
	eval, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return nil, fmt.Errorf("workspace_path does not exist or cannot be resolved: %w", err)
	}
	info, err := os.Stat(eval)
	if err != nil || !info.IsDir() {
		return nil, fmt.Errorf("workspace_path is not a directory: %s", eval)
	}

	deny := append([]string{}, defaultDenyPatterns...)
	for _, g := range extraDenyGlobs {
		if g = strings.TrimSpace(g); g != "" {
			deny = append(deny, g)
		}
	}

	cmds := map[string]types.VerifyCommand{}
	for k, v := range trustedCmds {
		cmds[k] = v
	}

	sb := &Sandbox{
		root:        filepath.Clean(eval),
		trustedCmds: cmds,
		denyGlobs:   deny,
		gitIgnore:   loadSimpleGitIgnore(eval),
	}
	return sb, nil
}

func (s *Sandbox) Root() string {
	return s.root
}

func (s *Sandbox) TrustedCommandIDs() []string {
	ids := make([]string, 0, len(s.trustedCmds))
	for k := range s.trustedCmds {
		ids = append(ids, k)
	}
	sort.Strings(ids)
	return ids
}

func loadSimpleGitIgnore(root string) []string {
	data, err := os.ReadFile(filepath.Join(root, ".gitignore"))
	if err != nil {
		return nil
	}
	var pats []string
	sc := bufio.NewScanner(strings.NewReader(string(data)))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "!") {
			continue
		}
		pats = append(pats, strings.TrimRight(line, "/"))
	}
	return pats
}

func (s *Sandbox) resolveSafePath(relPath string) (string, string, error) {
	cleaned := strings.TrimSpace(relPath)
	var candidate string
	if cleaned == "" || cleaned == "." {
		candidate = s.root
	} else {
		p := filepath.FromSlash(cleaned)
		if filepath.IsAbs(p) {
			candidate = filepath.Clean(p)
		} else {
			candidate = filepath.Join(s.root, p)
		}
	}

	if err := s.assertWithinRoot(candidate); err != nil {
		return "", "", err
	}

	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", "", err
	}
	if err := s.assertWithinRoot(resolved); err != nil {
		return "", "", fmt.Errorf("symlink escapes workspace root: %s", relPath)
	}
	rel, err := filepath.Rel(s.root, resolved)
	if err != nil {
		return "", "", err
	}
	return resolved, filepath.ToSlash(rel), nil
}

func (s *Sandbox) assertWithinRoot(target string) error {
	root := filepath.Clean(s.root)
	cand := filepath.Clean(target)
	if runtime.GOOS == "windows" {
		rootLow := strings.ToLower(root)
		candLow := strings.ToLower(cand)
		rel, err := filepath.Rel(rootLow, candLow)
		if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
			return fmt.Errorf("path %q escapes workspace root", target)
		}
		return nil
	}
	rel, err := filepath.Rel(root, cand)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("path %q escapes workspace root", target)
	}
	return nil
}

func (s *Sandbox) isSensitive(relPath string) bool {
	slashed := filepath.ToSlash(strings.TrimSpace(relPath))
	cleaned := path.Clean(strings.ReplaceAll(slashed, "\\", "/"))
	low := strings.ToLower(strings.TrimPrefix(cleaned, "./"))
	low = strings.TrimPrefix(low, "/")
	if low == "" || low == "." {
		return false
	}
	segments := strings.Split(low, "/")
	for _, pat := range s.denyGlobs {
		p := strings.ToLower(strings.TrimSpace(pat))
		if p == "" {
			continue
		}
		if matchGlob(p, low) {
			return true
		}
		for _, seg := range segments {
			if ok, _ := path.Match(p, seg); ok {
				return true
			}
		}
	}
	return false
}

func (s *Sandbox) shouldSkipDir(relSlash, name string) bool {
	if defaultSkipDirs[name] {
		return true
	}
	for _, pat := range s.gitIgnore {
		if pat == name || pat == relSlash {
			return true
		}
		if ok, _ := path.Match(pat, name); ok {
			return true
		}
	}
	return false
}

func (s *Sandbox) ReadFile(relPath string, startLine, endLine int) (string, bool, error) {
	resolved, relSlash, err := s.resolveSafePath(relPath)
	if err != nil {
		return "", false, err
	}
	if s.isSensitive(relSlash) {
		return "", false, fmt.Errorf("access denied: %q matches sensitive file denylist", relSlash)
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", false, err
	}
	if info.IsDir() {
		return "", false, fmt.Errorf("%q is a directory, use list_dir", relSlash)
	}
	if !info.Mode().IsRegular() {
		return "", false, fmt.Errorf("access denied: %q is not a regular file", relSlash)
	}

	raw, err := os.ReadFile(resolved)
	if err != nil {
		return "", false, err
	}
	if !utf8.Valid(raw) && len(raw) > 0 {
		// Detect likely binary content (NUL bytes).
		for _, b := range raw[:min(len(raw), 512)] {
			if b == 0 {
				return "", false, fmt.Errorf("file %q appears to be binary (%d bytes)", relSlash, len(raw))
			}
		}
	}

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	if len(lines) > 0 && lines[len(lines)-1] == "" {
		lines = lines[:len(lines)-1]
	}
	total := len(lines)
	if startLine <= 0 {
		startLine = 1
	}
	if endLine <= 0 || endLine > total {
		endLine = total
	}
	if startLine > total && total > 0 {
		return fmt.Sprintf("[file %s has %d lines; start_line=%d is past EOF]", relSlash, total, startLine), false, nil
	}

	truncated := false
	if endLine-startLine+1 > MaxReadLines {
		endLine = startLine + MaxReadLines - 1
		truncated = true
	}

	var out strings.Builder
	lastWritten := startLine - 1
	for i := startLine; i <= endLine && i <= total; i++ {
		entry := fmt.Sprintf("%d: %s\n", i, lines[i-1])
		if out.Len()+len(entry) > MaxOutputBytes {
			truncated = true
			break
		}
		out.WriteString(entry)
		lastWritten = i
	}
	if truncated && lastWritten < total {
		out.WriteString(fmt.Sprintf("[truncated at line %d of %d; call read_file with start_line=%d end_line=%d]\n",
			lastWritten, total, lastWritten+1, min(total, lastWritten+MaxReadLines)))
	}
	return out.String(), truncated, nil
}

func (s *Sandbox) ListDir(relPath string, maxDepth int) ([]string, error) {
	if maxDepth <= 0 {
		maxDepth = 3
	}
	resolved, baseRel, err := s.resolveSafePath(relPath)
	if err != nil {
		return nil, err
	}
	var entries []string
	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if p == resolved {
			return nil
		}
		relFromStart, err := filepath.Rel(resolved, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(relFromStart)
		depth := strings.Count(relSlash, "/") + 1
		fullRel := relSlash
		if baseRel != "." && baseRel != "" {
			fullRel = baseRel + "/" + relSlash
		}
		if d.IsDir() {
			if s.shouldSkipDir(fullRel, d.Name()) {
				return filepath.SkipDir
			}
			entries = append(entries, fullRel+"/")
			if depth >= maxDepth {
				return filepath.SkipDir
			}
			return nil
		}
		if s.isSensitive(fullRel) {
			return nil
		}
		entries = append(entries, fullRel)
		if len(entries) >= 500 {
			return fs.SkipAll
		}
		return nil
	})
	sort.Strings(entries)
	return entries, err
}

func matchGlob(pattern, relSlash string) bool {
	pattern = filepath.ToSlash(strings.TrimSpace(pattern))
	if pattern == "" || pattern == "*" || pattern == "**/*" {
		return true
	}
	if strings.Contains(pattern, "**") {
		// Support "**/*.ext" and "dir/**/*.ext"
		parts := strings.Split(pattern, "**")
		prefix := strings.TrimSuffix(parts[0], "/")
		suffix := strings.TrimPrefix(parts[len(parts)-1], "/")
		if prefix != "" && !strings.HasPrefix(relSlash, prefix+"/") && relSlash != prefix {
			return false
		}
		if suffix == "" {
			return true
		}
		if ok, _ := path.Match(suffix, path.Base(relSlash)); ok {
			return true
		}
		if ok, _ := path.Match(suffix, relSlash); ok {
			return true
		}
		return false
	}
	if ok, _ := path.Match(pattern, relSlash); ok {
		return true
	}
	if !strings.Contains(pattern, "/") {
		if ok, _ := path.Match(pattern, path.Base(relSlash)); ok {
			return true
		}
	}
	return false
}

func (s *Sandbox) GlobFiles(pattern string) ([]string, error) {
	var matches []string
	err := filepath.WalkDir(s.root, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || p == s.root {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if s.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		if s.isSensitive(relSlash) {
			return nil
		}
		if matchGlob(pattern, relSlash) {
			matches = append(matches, relSlash)
			if len(matches) >= 500 {
				return fs.SkipAll
			}
		}
		return nil
	})
	sort.Strings(matches)
	return matches, err
}

func (s *Sandbox) GrepSearch(pattern, relPath, fileGlob string, maxMatches int) ([]GrepMatch, bool, error) {
	if strings.TrimSpace(pattern) == "" {
		return nil, false, errors.New("grep pattern is required")
	}
	if maxMatches <= 0 {
		maxMatches = 100
	}
	if maxMatches > 300 {
		maxMatches = 300
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		re = regexp.MustCompile(regexp.QuoteMeta(pattern))
	}

	resolved, _, err := s.resolveSafePath(relPath)
	if err != nil {
		return nil, false, err
	}

	var matches []GrepMatch
	truncated := false

	scanFile := func(fullPath, relSlash string) error {
		if s.isSensitive(relSlash) {
			return nil
		}
		// Resolve symlinks per file so symlinks pointing outside workspace or to sensitive files cannot bypass jail.
		safeFull, safeRel, err := s.resolveSafePath(relSlash)
		if err != nil || s.isSensitive(safeRel) {
			return nil
		}
		if fileGlob != "" && !matchGlob(fileGlob, relSlash) {
			return nil
		}
		info, err := os.Stat(safeFull)
		if err != nil || info.IsDir() || !info.Mode().IsRegular() || info.Size() > 2*1024*1024 {
			return nil
		}
		f, err := os.Open(safeFull)
		if err != nil {
			return nil
		}
		defer f.Close()

		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 64*1024), 1024*1024)
		lineNo := 0
		for sc.Scan() {
			lineNo++
			line := sc.Text()
			if strings.IndexByte(line, 0) >= 0 {
				return nil // skip binary file
			}
			if re.MatchString(line) {
				txt := strings.TrimSpace(line)
				if len(txt) > 300 {
					txt = txt[:300] + "..."
				}
				matches = append(matches, GrepMatch{Path: relSlash, Line: lineNo, Text: txt})
				if len(matches) >= maxMatches {
					truncated = true
					return fs.SkipAll
				}
			}
		}
		return nil
	}

	info, err := os.Stat(resolved)
	if err != nil {
		return nil, false, err
	}
	if !info.IsDir() {
		rel, _ := filepath.Rel(s.root, resolved)
		_ = scanFile(resolved, filepath.ToSlash(rel))
		return matches, truncated, nil
	}

	err = filepath.WalkDir(resolved, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil || p == resolved {
			return nil
		}
		rel, err := filepath.Rel(s.root, p)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)
		if d.IsDir() {
			if s.shouldSkipDir(relSlash, d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		return scanFile(p, relSlash)
	})
	if errors.Is(err, fs.SkipAll) {
		err = nil
	}
	return matches, truncated, err
}

// ExecuteTool dispatches reviewer tool calls by name and returns (outputText, inspectedPaths, error).
func (s *Sandbox) ExecuteTool(ctx context.Context, name string, argsJSON string) (string, []string, error) {
	if strings.TrimSpace(argsJSON) == "" {
		argsJSON = "{}"
	}
	var rawArgs map[string]any
	if err := json.Unmarshal([]byte(argsJSON), &rawArgs); err != nil {
		return "", nil, fmt.Errorf("invalid JSON arguments for tool %s: %w", name, err)
	}

	strArg := func(key string) string {
		if v, ok := rawArgs[key]; ok {
			if s, ok := v.(string); ok {
				return s
			}
		}
		return ""
	}
	intArg := func(key string) int {
		if v, ok := rawArgs[key]; ok {
			if f, ok := v.(float64); ok {
				return int(f)
			}
		}
		return 0
	}
	strSliceArg := func(key string) []string {
		v, ok := rawArgs[key]
		if !ok || v == nil {
			return nil
		}
		arr, ok := v.([]any)
		if !ok {
			return nil
		}
		var out []string
		for _, item := range arr {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	}

	switch name {
	case "read_file":
		p := strArg("path")
		content, _, err := s.ReadFile(p, intArg("start_line"), intArg("end_line"))
		if err != nil {
			return "", nil, err
		}
		_, relSlash, _ := s.resolveSafePath(p)
		return content, []string{relSlash}, nil

	case "list_dir":
		entries, err := s.ListDir(strArg("path"), intArg("max_depth"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(entries)
		return string(b), nil, nil

	case "glob_files":
		matches, err := s.GlobFiles(strArg("pattern"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(matches)
		return string(b), nil, nil

	case "grep_search":
		matches, truncated, err := s.GrepSearch(strArg("pattern"), strArg("path"), strArg("glob"), intArg("max_matches"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(map[string]any{"matches": matches, "truncated": truncated})
		return string(b), nil, nil

	case "git_status":
		res, err := s.GitStatus(ctx)
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	case "git_diff":
		res, err := s.GitDiff(ctx, strArg("base"), strSliceArg("paths"))
		if err != nil {
			return "", nil, err
		}
		inspected := extractDiffPaths(res.Output)
		b, _ := json.Marshal(res)
		return string(b), inspected, nil

	case "git_log":
		res, err := s.GitLog(ctx, intArg("limit"), strArg("path"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	case "git_show":
		p := strArg("path")
		res, err := s.GitShow(ctx, strArg("rev"), p)
		if err != nil {
			return "", nil, err
		}
		var inspected []string
		if p != "" && res.Available {
			inspected = []string{filepath.ToSlash(filepath.Clean(p))}
		}
		b, _ := json.Marshal(res)
		return string(b), inspected, nil

	case "run_verify_command":
		res, err := s.RunVerifyCommand(ctx, strArg("command_id"))
		if err != nil {
			return "", nil, err
		}
		b, _ := json.Marshal(res)
		return string(b), nil, nil

	default:
		return "", nil, fmt.Errorf("unknown tool %q", name)
	}
}

func extractDiffPaths(diffOut string) []string {
	seen := map[string]bool{}
	var paths []string
	sc := bufio.NewScanner(strings.NewReader(diffOut))
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "+++ b/") {
			p := strings.TrimSpace(strings.TrimPrefix(line, "+++ b/"))
			if p != "" && p != "/dev/null" && !seen[p] {
				seen[p] = true
				paths = append(paths, filepath.ToSlash(p))
			}
		}
	}
	return paths
}
