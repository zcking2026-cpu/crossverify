package intel

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/constant"
	"go/format"
	"go/parser"
	"go/token"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"crossverify/internal/sandbox"
	"crossverify/internal/types"
)

const (
	ExtractorGoAST          = "go_ast"
	ExtractorTSJSParser     = "ts_js_lexical_parser"
	ExtractorPythonParser   = "python_indent_parser"
	ExtractorRegexHeuristic = "regex_heuristic"
	ExtractorManifest       = "manifest"
	ExtractorMarkdown       = "markdown"
	ExtractorMetadataOnly   = "metadata_only"

	maxExtractedSummaryBytes    = 512
	maxExtractedSignatureBytes  = 512
	maxMarkdownRequirements     = 200
	pythonSpecProvenanceVersion = "v2"
)

// ExtractedFile captures the structural graph artifacts produced from a single
// in-memory byte slice of a workspace file (never re-reading disk).
type ExtractedFile struct {
	Path          string
	Language      string
	ExtractorKind string
	Module        string
	Nodes         []types.KnowledgeNode
	Edges         []types.KnowledgeEdge
	Warnings      []string
}

func normalizeSlashPath(p string) string {
	s := strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if s == "" {
		return ""
	}
	c := path.Clean(s)
	c = strings.TrimPrefix(c, "./")
	if c == "" {
		return "."
	}
	return c
}

func normalizeSourcePaths(paths ...string) []string {
	if len(paths) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, raw := range paths {
		p := normalizeSlashPath(raw)
		if p == "" || p == "." {
			continue
		}
		if _, dup := seen[p]; dup {
			continue
		}
		seen[p] = struct{}{}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil
	}
	sort.Strings(out)
	return out
}

func mergeSourcePaths(a, b []string) []string {
	if len(a) == 0 && len(b) == 0 {
		return nil
	}
	combined := make([]string, 0, len(a)+len(b))
	combined = append(combined, a...)
	combined = append(combined, b...)
	return normalizeSourcePaths(combined...)
}

func moduleDirForPath(relPath string) string {
	norm := normalizeSlashPath(relPath)
	d := path.Dir(norm)
	if d == "" || d == "." || d == "/" {
		return "."
	}
	return d
}

func redactText(s string) string {
	if s == "" {
		return ""
	}
	redacted, _ := sandbox.RedactSecrets(s)
	return redacted
}

func sanitizeIdentifier(s string) string {
	if s == "" {
		return ""
	}
	return strings.Join(strings.Fields(redactText(s)), " ")
}

func canonicalGoModuleContext(goModulePath string) string {
	clean := sanitizeText(goModulePath, maxExtractedSummaryBytes-4)
	if clean == "" {
		return "none"
	}
	return "mod:" + clean
}

func canonicalGoModuleContextWithReplaces(goModulePath string, localReplaces map[string]string) string {
	base := canonicalGoModuleContext(goModulePath)
	if len(localReplaces) == 0 {
		return base
	}
	keys := make([]string, 0, len(localReplaces))
	for k := range localReplaces {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	h := sha256.New()
	_, _ = h.Write([]byte("crossverify:gomod_local_replaces:v1\n"))
	for _, k := range keys {
		v := localReplaces[k]
		_, _ = fmt.Fprintf(h, "%d:%s=>%d:%s\n", len(k), k, len(v), v)
	}
	digest := hex.EncodeToString(h.Sum(nil)[:8])
	return base + "|replaces:" + digest
}

func sanitizeText(s string, maxBytes int) string {
	if s == "" {
		return ""
	}
	redacted := redactText(s)
	collapsed := strings.Join(strings.Fields(redacted), " ")
	if maxBytes > 0 && len(collapsed) > maxBytes {
		return strings.TrimSpace(collapsed[:maxBytes]) + "..."
	}
	return collapsed
}

func isGoIdentitySignatureMetadataKey(k string) bool {
	return k == "signature" || strings.HasPrefix(k, "method_sig:")
}

func sanitizeMetadata(meta map[string]string) map[string]string {
	if len(meta) == 0 {
		return nil
	}
	out := make(map[string]string, len(meta))
	for k, v := range meta {
		sanitized := sanitizeText(v, maxExtractedSummaryBytes)
		if isGoIdentitySignatureMetadataKey(k) && v != "" && sanitized != v {
			// Never silently truncate or mutate identity-bearing Go method signatures
			// into a shortened prefix that could falsely match another signature (F-002).
			// Clear to empty string so semantic linking fails closed (non-authoritative).
			out[k] = ""
			continue
		}
		out[k] = sanitized
	}
	return out
}

func makeEdgeID(kind types.GraphEdgeKind, fromID, toID string) string {
	return fmt.Sprintf("edge:%s:%s->%s", kind, redactText(fromID), redactText(toID))
}

func makeEdge(kind types.GraphEdgeKind, fromID, toID string, relPath string, confidence float64, meta map[string]string) types.KnowledgeEdge {
	safeFrom := redactText(fromID)
	safeTo := redactText(toID)
	return types.KnowledgeEdge{
		ID:          makeEdgeID(kind, safeFrom, safeTo),
		Kind:        kind,
		FromID:      safeFrom,
		ToID:        safeTo,
		SourcePaths: normalizeSourcePaths(relPath),
		Confidence:  confidence,
		Metadata:    sanitizeMetadata(meta),
	}
}

func makeRelativeImportEdge(fromID, toID, relPath string, confidence float64, importPath, baseImportPath string) types.KnowledgeEdge {
	safeFrom := redactText(fromID)
	safeTo := redactText(toID)
	safeSpec := sanitizeText(importPath, 256)
	meta := map[string]string{
		"import_path": safeSpec,
		"internal":    "true",
	}
	if base := sanitizeText(baseImportPath, 256); base != "" && base != safeSpec {
		meta["base_import_path"] = base
	}
	edgeID := makeEdgeID(types.EdgeImports, safeFrom, safeTo)
	if safeSpec != "" {
		edgeID += ":" + safeSpec
	}
	return types.KnowledgeEdge{
		ID:          edgeID,
		Kind:        types.EdgeImports,
		FromID:      safeFrom,
		ToID:        safeTo,
		SourcePaths: normalizeSourcePaths(relPath),
		Confidence:  confidence,
		Metadata:    sanitizeMetadata(meta),
	}
}

func makePythonImportEdge(fromID, depID, relPath string, confidence float64, importPath, baseImportPath string) types.KnowledgeEdge {
	safeFrom := redactText(fromID)
	safeTo := redactText(depID)
	safeSpec := sanitizeText(importPath, 256)
	meta := map[string]string{
		"import_path":            safeSpec,
		"python_spec_provenance": pythonSpecProvenanceVersion,
	}
	if base := sanitizeText(baseImportPath, 256); base != "" && base != safeSpec {
		meta["base_import_path"] = base
	}
	top := strings.TrimPrefix(safeTo, "dep:python:")
	edgeID := makeEdgeID(types.EdgeImports, safeFrom, safeTo)
	if safeSpec != "" && safeSpec != top {
		edgeID += ":" + safeSpec
	}
	return types.KnowledgeEdge{
		ID:          edgeID,
		Kind:        types.EdgeImports,
		FromID:      safeFrom,
		ToID:        safeTo,
		SourcePaths: normalizeSourcePaths(relPath),
		Confidence:  confidence,
		Metadata:    sanitizeMetadata(meta),
	}
}

func decodeEscapedLiteral(raw string) string {
	if raw == "" || !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))
	parseHex := func(s string, maxDigits int) (rune, int, bool) {
		if len(s) < maxDigits {
			return 0, 0, false
		}
		v, err := strconv.ParseUint(s[:maxDigits], 16, 32)
		if err != nil {
			return 0, 0, false
		}
		return rune(v), maxDigits, true
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' || i+1 >= len(raw) {
			b.WriteByte(raw[i])
			continue
		}
		next := raw[i+1]
		switch next {
		case '\\', '\'', '"':
			b.WriteByte(next)
			i++
		case 'n', 'r', 't':
			b.WriteByte(' ')
			i++
		case 'x', 'X':
			if r, n, ok := parseHex(raw[i+2:], 2); ok && utf8.ValidRune(r) {
				b.WriteRune(r)
				i += 1 + n
			} else {
				b.WriteByte(raw[i])
			}
		case 'u':
			if i+2 < len(raw) && raw[i+2] == '{' {
				if end := strings.IndexByte(raw[i+3:], '}'); end > 0 && end <= 6 {
					if v, err := strconv.ParseUint(raw[i+3:i+3+end], 16, 32); err == nil && utf8.ValidRune(rune(v)) {
						b.WriteRune(rune(v))
						i += 3 + end
						continue
					}
				}
			}
			if r, n, ok := parseHex(raw[i+2:], 4); ok && utf8.ValidRune(r) {
				b.WriteRune(r)
				i += 1 + n
			} else {
				b.WriteByte(raw[i])
			}
		case 'U':
			if r, n, ok := parseHex(raw[i+2:], 8); ok && utf8.ValidRune(r) {
				b.WriteRune(r)
				i += 1 + n
			} else {
				b.WriteByte(raw[i])
			}
		default:
			if next >= '0' && next <= '7' {
				end := i + 2
				for end < len(raw) && end < i+4 && raw[end] >= '0' && raw[end] <= '7' {
					end++
				}
				if v, err := strconv.ParseUint(raw[i+1:end], 8, 32); err == nil && utf8.ValidRune(rune(v)) {
					b.WriteRune(rune(v))
					i = end - 1
					continue
				}
			}
			b.WriteByte(raw[i])
		}
	}
	return b.String()
}

func sanitizeLiteralArg(raw string, maxBytes int) string {
	return sanitizeText(decodeEscapedLiteral(raw), maxBytes)
}

func isASCIIHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func parseASCIIHexUint(s string) (uint64, bool) {
	if len(s) == 0 {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIHexDigit(s[i]) {
			return 0, false
		}
	}
	trimmed := strings.TrimLeft(s, "0")
	if trimmed == "" {
		return 0, true
	}
	if len(trimmed) > 6 {
		return 0, false
	}
	v, err := strconv.ParseUint(trimmed, 16, 32)
	if err != nil {
		return 0, false
	}
	return v, true
}

func parseJSTSLowSurrogate(s string) (rune, int, bool) {
	if len(s) < 6 || s[0] != '\\' || s[1] != 'u' {
		return 0, 0, false
	}
	if s[2] == '{' {
		end := strings.IndexByte(s[3:], '}')
		if end <= 0 {
			return 0, 0, false
		}
		v, ok := parseASCIIHexUint(s[3 : 3+end])
		if ok && v >= 0xDC00 && v <= 0xDFFF {
			return rune(v), 4 + end, true
		}
		return 0, 0, false
	}
	v, ok := parseASCIIHexUint(s[2:6])
	if ok && v >= 0xDC00 && v <= 0xDFFF {
		return rune(v), 6, true
	}
	return 0, 0, false
}

// decodeJSTSStringLiteral decodes JavaScript/TypeScript string-literal escape sequences:
// \xHH, \uHHHH (with UTF-16 surrogate pairs), \u{H...}, \\, \', \", \`, \/, \b, \f, \n,
// \r, \t, \v, line continuations, legacy octal escapes, and identity escapes (\<c> -> <c>).
func decodeJSTSStringLiteral(raw string) string {
	if raw == "" || !strings.ContainsRune(raw, '\\') {
		return raw
	}
	var b strings.Builder
	b.Grow(len(raw))

	for i := 0; i < len(raw); {
		if raw[i] != '\\' {
			b.WriteByte(raw[i])
			i++
			continue
		}
		if i+1 >= len(raw) {
			b.WriteByte('\\')
			i++
			continue
		}

		next := raw[i+1]
		if next == '\n' {
			i += 2
			continue
		}
		if next == '\r' {
			if i+2 < len(raw) && raw[i+2] == '\n' {
				i += 3
			} else {
				i += 2
			}
			continue
		}
		if next >= utf8.RuneSelf {
			if r, size := utf8.DecodeRuneInString(raw[i+1:]); r == '\u2028' || r == '\u2029' {
				i += 1 + size
				continue
			}
		}

		switch next {
		case '\\', '\'', '"', '`', '/':
			b.WriteByte(next)
			i += 2
		case 'b':
			b.WriteByte('\b')
			i += 2
		case 'f':
			b.WriteByte('\f')
			i += 2
		case 'n':
			b.WriteByte('\n')
			i += 2
		case 'r':
			b.WriteByte('\r')
			i += 2
		case 't':
			b.WriteByte('\t')
			i += 2
		case 'v':
			b.WriteByte('\v')
			i += 2
		case 'x':
			if i+4 <= len(raw) {
				if v, ok := parseASCIIHexUint(raw[i+2 : i+4]); ok {
					b.WriteRune(rune(v))
					i += 4
					continue
				}
			}
			b.WriteByte('\\')
			i++
		case 'u':
			if i+2 < len(raw) && raw[i+2] == '{' {
				if end := strings.IndexByte(raw[i+3:], '}'); end > 0 {
					if v, ok := parseASCIIHexUint(raw[i+3 : i+3+end]); ok && v <= utf8.MaxRune {
						r := rune(v)
						nextIdx := i + 4 + end
						if r >= 0xD800 && r <= 0xDBFF {
							if r2, adv, okPair := parseJSTSLowSurrogate(raw[nextIdx:]); okPair {
								b.WriteRune(utf16.DecodeRune(r, r2))
								i = nextIdx + adv
								continue
							}
							b.WriteRune(utf8.RuneError)
						} else if utf8.ValidRune(r) {
							b.WriteRune(r)
						} else {
							b.WriteRune(utf8.RuneError)
						}
						i = nextIdx
						continue
					}
				}
			}
			if i+6 <= len(raw) {
				if v, ok := parseASCIIHexUint(raw[i+2 : i+6]); ok {
					r := rune(v)
					nextIdx := i + 6
					if r >= 0xD800 && r <= 0xDBFF {
						if r2, adv, okPair := parseJSTSLowSurrogate(raw[nextIdx:]); okPair {
							b.WriteRune(utf16.DecodeRune(r, r2))
							i = nextIdx + adv
							continue
						}
						b.WriteRune(utf8.RuneError)
					} else if utf8.ValidRune(r) {
						b.WriteRune(r)
					} else {
						b.WriteRune(utf8.RuneError)
					}
					i = nextIdx
					continue
				}
			}
			b.WriteByte('\\')
			i++
		case '0', '1', '2', '3', '4', '5', '6', '7':
			maxDigits := 3
			if next >= '4' {
				maxDigits = 2
			}
			end := i + 2
			for end < len(raw) && end < i+1+maxDigits && raw[end] >= '0' && raw[end] <= '7' {
				end++
			}
			if v, err := strconv.ParseUint(raw[i+1:end], 8, 32); err == nil {
				b.WriteRune(rune(v))
				i = end
				continue
			}
			b.WriteByte('\\')
			i++
		default:
			r, size := utf8.DecodeRuneInString(raw[i+1:])
			b.WriteRune(r)
			i += 1 + size
		}
	}
	return b.String()
}

var redactedTokenTailRe = regexp.MustCompile(regexp.QuoteMeta(sandbox.RedactionMarker) + `[A-Za-z0-9_\-]+`)

func sanitizeJSTSLiteral(raw string, maxBytes int) string {
	decoded := decodeJSTSStringLiteral(raw)
	if strings.Contains(raw, sandbox.RedactionMarker+`\`) {
		decoded = redactedTokenTailRe.ReplaceAllString(decoded, sandbox.RedactionMarker)
	}
	return sanitizeText(decoded, maxBytes)
}

func firstNonEmptySubmatch(m []string, startIdx int) string {
	for i := startIdx; i < len(m); i++ {
		if m[i] != "" {
			return m[i]
		}
	}
	return ""
}

func redactedLines(data []byte) []string {
	redacted := redactText(string(data))
	return strings.Split(strings.ReplaceAll(redacted, "\r\n", "\n"), "\n")
}

// ParseGoModModulePath extracts the declared Go module path from go.mod bytes.
func ParseGoModModulePath(data []byte) string {
	lines := redactedLines(data)
	for _, line := range lines {
		trimmed := strings.TrimSpace(stripLineComment(line, "//"))
		if !strings.HasPrefix(trimmed, "module ") && !strings.HasPrefix(trimmed, "module\t") {
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) >= 2 {
			mod := sanitizeIdentifier(strings.Trim(fields[1], `"'`))
			if mod != "" {
				return mod
			}
		}
	}
	return ""
}

// ParseGoModLocalReplaces extracts single-level in-workspace local directory `replace`
// directives from a root go.mod file, mapping replaced Go module path -> clean
// workspace-relative slash directory. Non-local module replacements, absolute paths,
// and targets escaping the workspace root (`..`) are rejected fail-safely.
func ParseGoModLocalReplaces(data []byte) map[string]string {
	lines := redactedLines(data)
	replaces := make(map[string]string)
	inReplaceBlock := false

	parseEntry := func(entry string) {
		parts := strings.Split(entry, "=>")
		if len(parts) != 2 {
			return
		}
		lhsFields := strings.Fields(strings.TrimSpace(parts[0]))
		if len(lhsFields) < 1 || len(lhsFields) > 2 {
			return
		}
		rhsFields := strings.Fields(strings.TrimSpace(parts[1]))
		if len(rhsFields) != 1 {
			return
		}
		oldMod := sanitizeIdentifier(strings.Trim(lhsFields[0], "\"'`"))
		if oldMod == "" || strings.HasPrefix(oldMod, ".") || strings.Contains(oldMod, "..") {
			return
		}
		rawTarget := strings.Trim(rhsFields[0], "\"'`")
		if rawTarget == "" {
			return
		}
		// Reject absolute POSIX/UNC paths, Windows volume paths, and non-local module targets.
		if strings.HasPrefix(rawTarget, "/") || strings.HasPrefix(rawTarget, "\\") || (len(rawTarget) >= 2 && rawTarget[1] == ':') {
			return
		}
		if rawTarget != "." && !strings.HasPrefix(rawTarget, "./") && !strings.HasPrefix(rawTarget, ".\\") {
			return
		}
		cleanTarget := normalizeSlashPath(rawTarget)
		if cleanTarget == "" || cleanTarget == ".." || strings.HasPrefix(cleanTarget, "../") || strings.HasPrefix(cleanTarget, "/") {
			return
		}
		replaces[oldMod] = cleanTarget
	}

	for _, rawLine := range lines {
		line := strings.TrimSpace(stripLineComment(rawLine, "//"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "replace (") || line == "replace(" {
			inReplaceBlock = true
			continue
		}
		if inReplaceBlock {
			if line == ")" {
				inReplaceBlock = false
				continue
			}
			parseEntry(line)
			continue
		}
		if strings.HasPrefix(line, "replace ") || strings.HasPrefix(line, "replace\t") {
			parseEntry(strings.TrimSpace(line[len("replace"):]))
		}
	}
	if len(replaces) == 0 {
		return nil
	}
	return replaces
}

func resolveGoLocalReplaceImport(impPath string, localReplaces map[string]string) (targetMod string, replacedMod string, ok bool) {
	if impPath == "" || len(localReplaces) == 0 {
		return "", "", false
	}
	bestMod := ""
	for repMod := range localReplaces {
		if impPath != repMod && !strings.HasPrefix(impPath, repMod+"/") {
			continue
		}
		if len(repMod) > len(bestMod) || (len(repMod) == len(bestMod) && repMod < bestMod) {
			bestMod = repMod
		}
	}
	if bestMod == "" {
		return "", "", false
	}
	repDir := normalizeSlashPath(localReplaces[bestMod])
	if repDir == "" || repDir == ".." || strings.HasPrefix(repDir, "../") || strings.HasPrefix(repDir, "/") {
		return "", "", false
	}
	if impPath == bestMod {
		return repDir, bestMod, true
	}
	sub := strings.TrimPrefix(impPath, bestMod+"/")
	var joined string
	if repDir == "." {
		joined = normalizeSlashPath(sub)
	} else {
		joined = normalizeSlashPath(path.Join(repDir, sub))
	}
	if joined == "" || joined == ".." || strings.HasPrefix(joined, "../") || strings.HasPrefix(joined, "/") {
		return "", "", false
	}
	return joined, bestMod, true
}

// ExtractFile extracts structural nodes and edges from an already-read file buffer.
// It NEVER performs filesystem I/O and always passes extracted text through sandbox.RedactSecrets.
func ExtractFile(relPath string, data []byte, goModulePath string) ExtractedFile {
	return extractFileWithGoContext(relPath, data, goModulePath, nil)
}

func extractFileWithGoContext(relPath string, data []byte, goModulePath string, goLocalReplaces map[string]string) ExtractedFile {
	return extractFileWithContext(relPath, data, WorkspaceResolutionContext{
		GoModPath:       goModulePath,
		GoLocalReplaces: goLocalReplaces,
	})
}

func extractFileWithContext(relPath string, data []byte, wsCtx WorkspaceResolutionContext) ExtractedFile {
	norm := normalizeSlashPath(relPath)
	base := path.Base(norm)
	lowBase := strings.ToLower(base)
	ext := strings.ToLower(path.Ext(base))

	switch lowBase {
	case "go.mod":
		return extractGoMod(norm, data)
	case "go.work":
		return extractGoWork(norm, data)
	case "package.json":
		return extractPackageJSON(norm, data)
	case "cargo.toml":
		return extractCargoTOML(norm, data)
	case "pyproject.toml":
		return extractPyProjectTOML(norm, data)
	}
	if strings.HasPrefix(lowBase, "requirements") && strings.HasSuffix(lowBase, ".txt") {
		return extractRequirementsTxt(norm, data)
	}

	switch ext {
	case ".go":
		mergedReplaces := mergeGoReplacesAndWork(wsCtx.GoLocalReplaces, wsCtx.GoWorkModules)
		return extractGo(norm, data, wsCtx.GoModPath, mergedReplaces)
	case ".js", ".jsx", ".mjs", ".cjs":
		return extractJSTSWithContext(norm, data, "javascript", wsCtx.TSJS)
	case ".ts", ".tsx", ".mts", ".cts":
		return extractJSTSWithContext(norm, data, "typescript", wsCtx.TSJS)
	case ".py":
		return extractPythonIndentParser(norm, data)
	case ".rs":
		return extractRust(norm, data)
	case ".java":
		return extractJava(norm, data)
	case ".sql":
		return extractSQL(norm, data)
	case ".md", ".markdown":
		return extractMarkdown(norm, data)
	default:
		return extractMetadataOnly(norm, ext)
	}
}

func mergeGoReplacesAndWork(replaces, workMods map[string]string) map[string]string {
	if len(replaces) == 0 && len(workMods) == 0 {
		return nil
	}
	out := make(map[string]string, len(replaces)+len(workMods))
	for k, v := range workMods {
		out[k] = v
	}
	for k, v := range replaces {
		out[k] = v
	}
	return out
}

func extractGoWork(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath
	projID := "project:go:work:" + relPath
	useDirs := ParseGoWorkUseDirs(data)
	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "manifest", "manifest_kind": "go_work"}),
		},
		{
			ID:          projID,
			Kind:        types.NodeProject,
			Name:        "go.work",
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "go", "manifest_kind": "go_work", "use_dirs": strings.Join(useDirs, ",")}),
		},
	}
	edges := []types.KnowledgeEdge{
		makeEdge(types.EdgeDefines, fileID, projID, relPath, 1.0, map[string]string{"extractor": ExtractorManifest}),
	}
	return ExtractedFile{
		Path:          relPath,
		Language:      "manifest",
		ExtractorKind: ExtractorManifest,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractMetadataOnly(relPath, ext string) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	lang := strings.TrimPrefix(ext, ".")
	fileNode := types.KnowledgeNode{
		ID:          "file:" + relPath,
		Kind:        types.NodeFile,
		Name:        path.Base(relPath),
		Module:      modDir,
		Path:        relPath,
		SourcePaths: normalizeSourcePaths(relPath),
		Metadata:    sanitizeMetadata(map[string]string{"language": lang, "extractor": ExtractorMetadataOnly}),
	}
	return ExtractedFile{
		Path:          relPath,
		Language:      lang,
		ExtractorKind: ExtractorMetadataOnly,
		Module:        modDir,
		Nodes:         []types.KnowledgeNode{fileNode},
	}
}

func isExecutableGoMainDecl(fn *ast.FuncDecl) bool {
	if fn == nil || fn.Name == nil || fn.Name.Name != "main" || fn.Type == nil {
		return false
	}
	if fn.Recv != nil && len(fn.Recv.List) > 0 {
		return false
	}
	if fn.Type.TypeParams != nil && len(fn.Type.TypeParams.List) > 0 {
		return false
	}
	if fn.Type.Params != nil && len(fn.Type.Params.List) > 0 {
		return false
	}
	if fn.Type.Results != nil && len(fn.Type.Results.List) > 0 {
		return false
	}
	return true
}

func extractGo(relPath string, data []byte, goModulePath string, goLocalReplaces map[string]string) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath
	isTestFile := strings.HasSuffix(relPath, "_test.go")
	goModulePath = sanitizeIdentifier(goModulePath)
	goModCtx := canonicalGoModuleContextWithReplaces(goModulePath, goLocalReplaces)

	rawSrc := string(data)
	redactedSrc := redactText(rawSrc)
	fset := token.NewFileSet()
	astFile, err := parser.ParseFile(fset, relPath, redactedSrc, parser.ParseComments)
	if err != nil && redactedSrc != rawSrc {
		rawFset := token.NewFileSet()
		if rawAST, rawErr := parser.ParseFile(rawFset, relPath, data, parser.ParseComments); rawErr == nil {
			fset = rawFset
			astFile = rawAST
			err = nil
		}
	}
	if err != nil {
		modNode := types.KnowledgeNode{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "go"}),
		}
		fileNode := types.KnowledgeNode{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata: sanitizeMetadata(map[string]string{
				"language":          "go",
				"is_test":           strconv.FormatBool(isTestFile),
				"parse":             "error",
				"go_module_context": goModCtx,
			}),
		}
		return ExtractedFile{
			Path:          relPath,
			Language:      "go",
			ExtractorKind: ExtractorMetadataOnly,
			Module:        modDir,
			Nodes:         []types.KnowledgeNode{modNode, fileNode},
			Edges:         []types.KnowledgeEdge{makeEdge(types.EdgeDefines, modID, fileID, relPath, 1.0, nil)},
			Warnings:      []string{fmt.Sprintf("go parse failed for %s: %s; downgraded to metadata_only", relPath, sanitizeText(err.Error(), 256))},
		}
	}

	pkgName := ""
	if astFile.Name != nil {
		pkgName = sanitizeIdentifier(astFile.Name.Name)
	}
	canonicalPkg := strings.TrimSuffix(pkgName, "_test")

	hasGoFuncMain := false
	if pkgName == "main" && !isTestFile {
		for _, decl := range astFile.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && isExecutableGoMainDecl(fn) {
				hasGoFuncMain = true
				break
			}
		}
	}

	nodes := make([]types.KnowledgeNode, 0, 16)
	edges := make([]types.KnowledgeEdge, 0, 24)

	modNode := types.KnowledgeNode{
		ID:          modID,
		Kind:        types.NodeModule,
		Name:        modDir,
		Module:      modDir,
		Path:        modDir,
		SourcePaths: normalizeSourcePaths(relPath),
		Metadata: sanitizeMetadata(map[string]string{
			"language": "go",
			"package":  canonicalPkg,
		}),
	}
	fileMeta := map[string]string{
		"language":          "go",
		"package":           pkgName,
		"is_test":           strconv.FormatBool(isTestFile),
		"go_module_context": goModCtx,
	}
	if hasGoFuncMain {
		fileMeta["has_go_func_main"] = "true"
	}
	fileNode := types.KnowledgeNode{
		ID:          fileID,
		Kind:        types.NodeFile,
		Name:        path.Base(relPath),
		Module:      modDir,
		Path:        relPath,
		Summary:     goDocSummary(astFile.Doc),
		SourcePaths: normalizeSourcePaths(relPath),
		Metadata:    sanitizeMetadata(fileMeta),
	}
	nodes = append(nodes, modNode, fileNode)
	edges = append(edges, makeEdge(types.EdgeDefines, modID, fileID, relPath, 1.0, nil))

	seenDeps := map[string]struct{}{}
	fileImports := map[string]string{}
	hasDotImport := false
	for _, imp := range astFile.Imports {
		impPath, uerr := strconv.Unquote(imp.Path.Value)
		if uerr != nil {
			continue
		}
		impPath = sanitizeIdentifier(impPath)
		if impPath == "" {
			continue
		}
		importAlias := ""
		if imp.Name != nil {
			alias := sanitizeIdentifier(imp.Name.Name)
			if alias == "." {
				hasDotImport = true
			} else if alias != "" && alias != "_" {
				importAlias = alias
				fileImports[alias] = impPath
			}
		} else {
			if qual := sanitizeIdentifier(path.Base(impPath)); qual != "" {
				fileImports[qual] = impPath
			}
		}
		if targetMod, replacedMod, ok := resolveGoLocalReplaceImport(impPath, goLocalReplaces); ok {
			targetModID := "module:" + targetMod
			impMeta := map[string]string{
				"import_path":     impPath,
				"internal":        "true",
				"replaced_module": replacedMod,
			}
			if importAlias != "" {
				impMeta["import_alias"] = importAlias
			}
			edges = append(edges, makeEdge(types.EdgeImports, modID, targetModID, relPath, 1.0, impMeta))
		} else if goModulePath != "" && (impPath == goModulePath || strings.HasPrefix(impPath, goModulePath+"/")) {
			targetMod := "."
			if impPath != goModulePath {
				targetMod = sanitizeIdentifier(strings.TrimPrefix(impPath, goModulePath+"/"))
				if targetMod == "" {
					targetMod = "."
				}
			}
			targetModID := "module:" + targetMod
			impMeta := map[string]string{
				"import_path": impPath,
				"internal":    "true",
			}
			if importAlias != "" {
				impMeta["import_alias"] = importAlias
			}
			edges = append(edges, makeEdge(types.EdgeImports, modID, targetModID, relPath, 1.0, impMeta))
		} else if isExternalGoImport(impPath) {
			depID := "dep:go:" + impPath
			if _, ok := seenDeps[depID]; !ok {
				seenDeps[depID] = struct{}{}
				nodes = append(nodes, types.KnowledgeNode{
					ID:          depID,
					Kind:        types.NodeDependency,
					Name:        sanitizeText(impPath, 256),
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "go"}),
				})
			}
			impMeta := map[string]string{
				"import_path": impPath,
				"internal":    "false",
			}
			if importAlias != "" {
				impMeta["import_alias"] = importAlias
			}
			edges = append(edges, makeEdge(types.EdgeImports, modID, depID, relPath, 1.0, impMeta))
		}
	}

	seenAPIs := map[string]struct{}{}
	recordAPI := func(apiKind, name, sig string, line int, extraMeta map[string]string) {
		cleanName := sanitizeText(name, 256)
		if cleanName == "" {
			return
		}
		apiID := fmt.Sprintf("api:%s:%s:%s@L%d", relPath, apiKind, cleanName, line)
		if _, dup := seenAPIs[apiID]; dup {
			return
		}
		seenAPIs[apiID] = struct{}{}
		meta := map[string]string{"api_kind": apiKind, "language": "go"}
		for k, v := range extraMeta {
			meta[k] = v
		}
		nodes = append(nodes, types.KnowledgeNode{
			ID:          apiID,
			Kind:        types.NodeAPI,
			Name:        cleanName,
			Module:      modDir,
			Path:        relPath,
			Line:        line,
			Signature:   sanitizeText(sig, maxExtractedSignatureBytes),
			Exported:    true,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(meta),
		})
		edges = append(edges,
			makeEdge(types.EdgeDefines, fileID, apiID, relPath, 1.0, nil),
			makeEdge(types.EdgeExposes, modID, apiID, relPath, 1.0, map[string]string{"api_kind": apiKind}),
		)
	}

	inspectForGoAPIs := func(node ast.Node) {
		if node == nil {
			return
		}
		ast.Inspect(node, func(n ast.Node) bool {
			switch expr := n.(type) {
			case *ast.CallExpr:
				selName := callSelectorName(expr.Fun)
				cleanSel := sanitizeIdentifier(selName)
				line := fset.Position(expr.Pos()).Line
				switch selName {
				case "HandleFunc", "Handle", "GET", "POST", "PUT", "DELETE", "PATCH", "Route":
					if len(expr.Args) >= 1 {
						if route, ok := stringLiteralValue(expr.Args[0]); ok && route != "" {
							cleanRoute := sanitizeText(route, 256)
							if cleanRoute != "" {
								meta := map[string]string{
									"handler_call": cleanSel,
									"route":        normalizeHTTPServiceRoute(cleanRoute),
									"extractor":    ExtractorGoAST,
								}
								if len(expr.Args) >= 2 {
									if hSym := goExprSymbolName(expr.Args[len(expr.Args)-1]); hSym != "" {
										meta["handler_symbol"] = hSym
									}
								}
								recordAPI("http", cleanRoute, fmt.Sprintf("%s(%s)", cleanSel, cleanRoute), line, meta)
							}
						}
					}
				case "AddTool", "RegisterTool", "NewTool":
					if len(expr.Args) >= 1 {
						if toolName, ok := extractToolNameArg(expr.Args); ok {
							cleanName := sanitizeText(toolName, 256)
							if cleanName != "" {
								recordAPI("mcp_tool", cleanName, fmt.Sprintf("%s(%s)", cleanSel, cleanName), line, map[string]string{"registration": cleanSel})
							}
						}
					}
				case "NewFlagSet":
					if len(expr.Args) >= 1 {
						if subcmd, ok := stringLiteralValue(expr.Args[0]); ok && subcmd != "" {
							cleanSubcmd := sanitizeText(subcmd, 256)
							if cleanSubcmd != "" {
								recordAPI("cli_subcommand", cleanSubcmd, fmt.Sprintf("%s(%s)", cleanSel, cleanSubcmd), line, map[string]string{"registration": cleanSel})
							}
						}
					}
				case "AddCommand", "RegisterCommand":
					if len(expr.Args) >= 1 {
						if subcmd, ok := stringLiteralValue(expr.Args[0]); ok && subcmd != "" {
							cleanSubcmd := sanitizeText(subcmd, 256)
							if cleanSubcmd != "" {
								recordAPI("cli_subcommand", cleanSubcmd, fmt.Sprintf("%s(%s)", cleanSel, cleanSubcmd), line, map[string]string{"registration": cleanSel})
							}
						}
					}
				}
			case *ast.CompositeLit:
				typeName := compositeTypeName(expr.Type)
				cleanType := sanitizeIdentifier(typeName)
				line := fset.Position(expr.Pos()).Line
				switch typeName {
				case "Tool", "MCPTool", "ToolDefinition":
					if name, ok := compositeStringField(expr, "Name"); ok && name != "" {
						cleanName := sanitizeText(name, 256)
						if cleanName != "" {
							recordAPI("mcp_tool", cleanName, fmt.Sprintf("%s{Name: %s}", cleanType, cleanName), line, map[string]string{"struct": cleanType})
						}
					}
				case "Command":
					if use, ok := compositeStringField(expr, "Use"); ok && use != "" {
						cleanUse := sanitizeText(use, 256)
						if fields := strings.Fields(cleanUse); len(fields) > 0 {
							recordAPI("cli_subcommand", fields[0], fmt.Sprintf("%s{Use: %s}", cleanType, cleanUse), line, map[string]string{"struct": cleanType})
						}
					}
				}
			}
			return true
		})
	}

	for _, decl := range astFile.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if d.Name == nil {
				continue
			}
			rawName := d.Name.Name
			name := sanitizeIdentifier(rawName)
			if name == "" {
				continue
			}
			line := fset.Position(d.Pos()).Line
			recv := formatGoReceiver(fset, d.Recv)
			sig := formatGoFuncSignature(fset, d)
			summary := goDocSummary(d.Doc)
			exported := ast.IsExported(rawName)

			isTestFunc := isTestFile && recv == "" &&
				(strings.HasPrefix(rawName, "Test") || strings.HasPrefix(rawName, "Benchmark") || strings.HasPrefix(rawName, "Fuzz"))

			if isTestFunc {
				testID := fmt.Sprintf("test:%s:%s", relPath, name)
				tMeta := map[string]string{"language": "go", "test_kind": goTestKind(rawName), "extractor": ExtractorGoAST}
				if d.Body != nil {
					tCalls, _, _, _ := inspectGoFuncBody(d.Body, "", rawName)
					if len(tCalls) > 0 {
						tMeta["test_calls"] = strings.Join(tCalls, ",")
					}
				}
				nodes = append(nodes, types.KnowledgeNode{
					ID:          testID,
					Kind:        types.NodeTest,
					Name:        sanitizeText(name, 256),
					Module:      modDir,
					Path:        relPath,
					Line:        line,
					Signature:   sig,
					Exported:    exported,
					Summary:     summary,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(tMeta),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, testID, relPath, 1.0, map[string]string{"extractor": ExtractorGoAST}),
					makeEdge(types.EdgeTests, testID, modID, relPath, 1.0, map[string]string{"extractor": ExtractorGoAST}),
				)
			} else {
				funcID := fmt.Sprintf("func:%s:%s", relPath, name)
				if recv != "" {
					funcID = fmt.Sprintf("func:%s:(%s).%s", relPath, recv, name)
				} else if name == "init" || name == "_" {
					funcID = fmt.Sprintf("func:%s:%s@L%d", relPath, name, line)
				}
				meta := map[string]string{
					"language":  "go",
					"package":   pkgName,
					"extractor": ExtractorGoAST,
				}
				if recv != "" {
					meta["receiver"] = recv
					meta["receiver_ptr"] = strconv.FormatBool(isGoPointerReceiver(d.Recv))
					if canonSig := formatGoCanonicalFuncSig(d.Type); canonSig != "" {
						meta["signature"] = canonSig
						recordGoSigImports(meta, canonSig, fileImports, hasDotImport)
					} else if hasDotImport {
						meta["has_dot_import"] = "true"
					}
				}
				if d.Body != nil {
					recvIdent := goReceiverIdentName(d.Recv)
					rawCalls, indirectCalls, stateTargets, httpTargets := inspectGoFuncBody(d.Body, recvIdent, rawName)
					if len(rawCalls) > 0 {
						meta["raw_calls"] = strings.Join(rawCalls, ",")
					}
					if len(indirectCalls) > 0 {
						meta["indirect_calls"] = strings.Join(indirectCalls, ",")
					}
					if len(stateTargets) > 0 {
						meta["state_targets"] = strings.Join(stateTargets, ",")
					}
					if len(httpTargets) > 0 {
						meta["http_client_targets"] = strings.Join(httpTargets, ",")
					}
				}
				nodes = append(nodes, types.KnowledgeNode{
					ID:          funcID,
					Kind:        types.NodeFunction,
					Name:        sanitizeText(name, 256),
					Module:      modDir,
					Path:        relPath,
					Line:        line,
					Signature:   sig,
					Exported:    exported,
					Summary:     summary,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(meta),
				})
				edges = append(edges, makeEdge(types.EdgeDefines, fileID, funcID, relPath, 1.0, map[string]string{"extractor": ExtractorGoAST}))
			}

			if !isTestFile && d.Body != nil {
				inspectForGoAPIs(d.Body)
			}

		case *ast.GenDecl:
			switch d.Tok {
			case token.TYPE:
				for _, spec := range d.Specs {
					ts, ok := spec.(*ast.TypeSpec)
					if !ok || ts.Name == nil || !ast.IsExported(ts.Name.Name) {
						continue
					}
					exportedType := true
					typeKind := ""
					tMeta := map[string]string{
						"language":  "go",
						"package":   pkgName,
						"extractor": ExtractorGoAST,
					}
					hasTypeParams := ts.TypeParams != nil && len(ts.TypeParams.List) > 0
					if hasTypeParams {
						tMeta["has_type_params"] = "true"
					}
					switch tt := ts.Type.(type) {
					case *ast.StructType:
						typeKind = "struct"
						fields, embedded := extractGoStructDetails(tt)
						if len(fields) > 0 {
							tMeta["fields"] = strings.Join(fields, ",")
						}
						if len(embedded) > 0 {
							tMeta["embedded_types"] = strings.Join(embedded, ",")
							recordGoEmbedImports(tMeta, embedded, fileImports)
						}
						if hasDotImport {
							tMeta["has_dot_import"] = "true"
						}
					case *ast.InterfaceType:
						typeKind = "interface"
						methods, methodSigs, embedded, hasUnresolvedConstraint := extractGoInterfaceDetails(tt)
						if hasTypeParams {
							hasUnresolvedConstraint = true
						}
						if len(methods) > 0 {
							tMeta["methods"] = strings.Join(methods, ",")
						}
						for mName, mSig := range methodSigs {
							tMeta["method_sig:"+mName] = mSig
							recordGoSigImports(tMeta, mSig, fileImports, hasDotImport)
						}
						if len(embedded) > 0 {
							tMeta["embedded_types"] = strings.Join(embedded, ",")
							tMeta["embedded_interfaces"] = strings.Join(embedded, ",")
							recordGoEmbedImports(tMeta, embedded, fileImports)
						}
						if hasUnresolvedConstraint {
							tMeta["has_unresolved_embed"] = "true"
						}
						if hasDotImport {
							tMeta["has_dot_import"] = "true"
						}
					default:
						if !exportedType {
							continue
						}
						if ts.Assign.IsValid() {
							typeKind = "type_alias"
						} else {
							continue
						}
					}
					typeName := sanitizeIdentifier(ts.Name.Name)
					if typeName == "" {
						continue
					}
					tMeta["type_kind"] = typeKind
					line := fset.Position(ts.Pos()).Line
					doc := ts.Doc
					if doc == nil {
						doc = d.Doc
					}
					modelID := fmt.Sprintf("model:%s:%s", relPath, typeName)
					nodes = append(nodes, types.KnowledgeNode{
						ID:          modelID,
						Kind:        types.NodeDataModel,
						Name:        sanitizeText(typeName, 256),
						Module:      modDir,
						Path:        relPath,
						Line:        line,
						Signature:   formatGoTypeSignature(typeName, ts.Type),
						Exported:    exportedType,
						Summary:     goDocSummary(doc),
						SourcePaths: normalizeSourcePaths(relPath),
						Metadata:    sanitizeMetadata(tMeta),
					})
					edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 1.0, map[string]string{"extractor": ExtractorGoAST}))
				}
			case token.VAR:
				if !isTestFile {
					inspectForGoAPIs(d)
				}
			}
		}
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "go",
		ExtractorKind: ExtractorGoAST,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func isExternalGoImport(impPath string) bool {
	if impPath == "" {
		return false
	}
	first := impPath
	if idx := strings.IndexByte(impPath, '/'); idx >= 0 {
		first = impPath[:idx]
	}
	return strings.Contains(first, ".")
}

func goDocSummary(doc *ast.CommentGroup) string {
	if doc == nil {
		return ""
	}
	return sanitizeText(doc.Text(), maxExtractedSummaryBytes)
}

func goReceiverIdentName(recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 || len(recv.List[0].Names) == 0 {
		return ""
	}
	return recv.List[0].Names[0].Name
}

func goExprSymbolName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return sanitizeIdentifier(e.Name)
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok {
			return sanitizeIdentifier(x.Name + "." + e.Sel.Name)
		}
		return sanitizeIdentifier(e.Sel.Name)
	case *ast.StarExpr:
		return goExprSymbolName(e.X)
	case *ast.IndexExpr:
		return goExprSymbolName(e.X)
	case *ast.IndexListExpr:
		return goExprSymbolName(e.X)
	default:
		return ""
	}
}

func extractGoStructDetails(st *ast.StructType) (fields []string, embedded []string) {
	if st == nil || st.Fields == nil {
		return nil, nil
	}
	fieldSeen := map[string]bool{}
	embSeen := map[string]bool{}
	for _, f := range st.Fields.List {
		if len(f.Names) == 0 {
			if emb := goExprSymbolName(f.Type); emb != "" && !embSeen[emb] {
				embSeen[emb] = true
				embedded = append(embedded, emb)
			}
			continue
		}
		for _, n := range f.Names {
			if name := sanitizeIdentifier(n.Name); name != "" && !fieldSeen[name] {
				fieldSeen[name] = true
				fields = append(fields, name)
			}
		}
	}
	sort.Strings(fields)
	sort.Strings(embedded)
	if len(fields) > 24 {
		fields = fields[:24]
	}
	return fields, embedded
}

func extractGoEmbeddedInterfaceElem(expr ast.Expr) (string, bool) {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return sanitizeIdentifier(e.Name), false
	case *ast.SelectorExpr:
		if x, ok := e.X.(*ast.Ident); ok && e.Sel != nil {
			return sanitizeIdentifier(x.Name + "." + e.Sel.Name), false
		}
		if e.Sel != nil {
			return sanitizeIdentifier(e.Sel.Name), true
		}
		return "", true
	case *ast.IndexExpr, *ast.IndexListExpr:
		// Preserve raw instantiated spelling (e.g. Inner[int], Mapper[string,int]) and
		// mark unresolved so type arguments are never stripped to match base interfaces.
		return sanitizeIdentifier(formatGoCanonicalType(e)), true
	case *ast.BinaryExpr, *ast.UnaryExpr:
		// Type-set unions (int | string) or approximation terms (~T) are generic constraints.
		return "", true
	default:
		return "", true
	}
}

func extractGoInterfaceDetails(it *ast.InterfaceType) (methods []string, methodSigs map[string]string, embedded []string, hasUnresolvedConstraint bool) {
	if it == nil || it.Methods == nil {
		return nil, nil, nil, false
	}
	methSeen := map[string]bool{}
	embSeen := map[string]bool{}
	methodSigs = map[string]string{}
	for _, m := range it.Methods.List {
		if len(m.Names) == 0 {
			emb, unresolved := extractGoEmbeddedInterfaceElem(m.Type)
			if unresolved {
				hasUnresolvedConstraint = true
			}
			if emb != "" && !embSeen[emb] {
				embSeen[emb] = true
				embedded = append(embedded, emb)
			}
			continue
		}
		for _, n := range m.Names {
			if name := sanitizeIdentifier(n.Name); name != "" && !methSeen[name] {
				methSeen[name] = true
				methods = append(methods, name)
				if ft, ok := m.Type.(*ast.FuncType); ok {
					if sig := formatGoCanonicalFuncSig(ft); sig != "" {
						methodSigs[name] = sig
					}
				}
			}
		}
	}
	sort.Strings(methods)
	sort.Strings(embedded)
	return methods, methodSigs, embedded, hasUnresolvedConstraint
}

func isGoPointerReceiver(recv *ast.FieldList) bool {
	if recv == nil || len(recv.List) == 0 {
		return false
	}
	expr := recv.List[0].Type
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	_, isPtr := expr.(*ast.StarExpr)
	return isPtr
}

func formatGoCanonicalFuncSig(ft *ast.FuncType) string {
	if ft == nil {
		return ""
	}
	params := formatGoCanonicalFieldList(ft.Params)
	if params == "" {
		return ""
	}
	results := formatGoCanonicalFieldList(ft.Results)
	if results == "" {
		return ""
	}
	return params + "->" + results
}

func formatGoCanonicalFieldList(fl *ast.FieldList) string {
	if fl == nil || len(fl.List) == 0 {
		return "()"
	}
	parts := make([]string, 0, len(fl.List))
	for _, f := range fl.List {
		typ := formatGoCanonicalType(f.Type)
		if typ == "" {
			return ""
		}
		count := len(f.Names)
		if count == 0 {
			count = 1
		}
		for i := 0; i < count; i++ {
			parts = append(parts, typ)
		}
	}
	return "(" + strings.Join(parts, ",") + ")"
}

// evalGoLiteralArrayLen evaluates pure compile-time non-negative integer constant expressions
// for Go array type lengths (preserving AST operator precedence and parentheses via go/constant).
// Any identifier, selector, function call, negative result, or uint64 overflow fails closed so
// unresolved array-length type identities can never produce false authoritative matches (F-007).
func evalGoLiteralArrayLen(expr ast.Expr) (uint64, bool) {
	val, ok := evalGoPureIntConst(expr)
	if !ok || val.Kind() != constant.Int {
		return 0, false
	}
	u, exact := constant.Uint64Val(val)
	if !exact {
		return 0, false
	}
	return u, true
}

func evalGoPureIntConst(expr ast.Expr) (constant.Value, bool) {
	if expr == nil {
		return nil, false
	}
	switch e := expr.(type) {
	case *ast.ParenExpr:
		return evalGoPureIntConst(e.X)
	case *ast.BasicLit:
		if e.Kind != token.INT && e.Kind != token.CHAR {
			return nil, false
		}
		v := constant.MakeFromLiteral(e.Value, e.Kind, 0)
		if v.Kind() != constant.Int {
			return nil, false
		}
		return v, true
	case *ast.UnaryExpr:
		x, ok := evalGoPureIntConst(e.X)
		if !ok {
			return nil, false
		}
		switch e.Op {
		case token.ADD, token.SUB, token.XOR:
			v := constant.UnaryOp(e.Op, x, 0)
			if v.Kind() != constant.Int {
				return nil, false
			}
			return v, true
		default:
			return nil, false
		}
	case *ast.BinaryExpr:
		x, ok := evalGoPureIntConst(e.X)
		if !ok {
			return nil, false
		}
		y, ok := evalGoPureIntConst(e.Y)
		if !ok {
			return nil, false
		}
		switch e.Op {
		case token.ADD, token.SUB, token.MUL, token.AND, token.OR, token.XOR, token.AND_NOT:
			v := constant.BinaryOp(x, e.Op, y)
			if v.Kind() != constant.Int {
				return nil, false
			}
			return v, true
		case token.QUO:
			if constant.Sign(y) == 0 {
				return nil, false
			}
			// Go constant integer division uses token.QUO_ASSIGN in go/constant.
			v := constant.BinaryOp(x, token.QUO_ASSIGN, y)
			if v.Kind() != constant.Int {
				return nil, false
			}
			return v, true
		case token.REM:
			if constant.Sign(y) == 0 {
				return nil, false
			}
			v := constant.BinaryOp(x, token.REM, y)
			if v.Kind() != constant.Int {
				return nil, false
			}
			return v, true
		case token.SHL, token.SHR:
			s, exact := constant.Uint64Val(y)
			if !exact || s > 63 {
				return nil, false
			}
			v := constant.Shift(x, e.Op, uint(s))
			if v.Kind() != constant.Int {
				return nil, false
			}
			return v, true
		default:
			return nil, false
		}
	default:
		return nil, false
	}
}

func formatGoCanonicalType(expr ast.Expr) string {
	if expr == nil {
		return ""
	}
	switch e := expr.(type) {
	case *ast.Ident:
		return sanitizeIdentifier(e.Name)
	case *ast.SelectorExpr:
		x := formatGoCanonicalType(e.X)
		if e.Sel == nil {
			return x
		}
		sel := sanitizeIdentifier(e.Sel.Name)
		if x != "" && sel != "" {
			return x + "." + sel
		}
		return sel
	case *ast.StarExpr:
		inner := formatGoCanonicalType(e.X)
		if inner == "" {
			return ""
		}
		return "*" + inner
	case *ast.ParenExpr:
		return formatGoCanonicalType(e.X)
	case *ast.ArrayType:
		elt := formatGoCanonicalType(e.Elt)
		if elt == "" {
			return ""
		}
		if e.Len == nil {
			return "[]" + elt
		}
		arrLen, ok := evalGoLiteralArrayLen(e.Len)
		if !ok {
			return ""
		}
		return "[" + strconv.FormatUint(arrLen, 10) + "]" + elt
	case *ast.Ellipsis:
		elt := formatGoCanonicalType(e.Elt)
		if elt == "" {
			return ""
		}
		return "..." + elt
	case *ast.MapType:
		k := formatGoCanonicalType(e.Key)
		v := formatGoCanonicalType(e.Value)
		if k == "" || v == "" {
			return ""
		}
		return "map[" + k + "]" + v
	case *ast.ChanType:
		val := formatGoCanonicalType(e.Value)
		if val == "" {
			return ""
		}
		switch e.Dir {
		case ast.SEND:
			return "chan<- " + val
		case ast.RECV:
			return "<-chan " + val
		default:
			return "chan " + val
		}
	case *ast.FuncType:
		sig := formatGoCanonicalFuncSig(e)
		if sig == "" {
			return ""
		}
		return "func" + sig
	case *ast.InterfaceType:
		if e.Methods == nil || len(e.Methods.List) == 0 {
			return "interface{}"
		}
		var elems []string
		for _, m := range e.Methods.List {
			if len(m.Names) == 0 {
				t := formatGoInterfaceElemType(m.Type)
				if t == "" {
					return ""
				}
				elems = append(elems, t)
				continue
			}
			t := formatGoCanonicalType(m.Type)
			if t == "" {
				return ""
			}
			for _, n := range m.Names {
				name := sanitizeIdentifier(n.Name)
				if name == "" {
					return ""
				}
				elems = append(elems, name+":"+t)
			}
		}
		sort.Strings(elems)
		return "interface{" + strings.Join(elems, ";") + "}"
	case *ast.StructType:
		if e.Fields == nil || len(e.Fields.List) == 0 {
			return "struct{}"
		}
		var fields []string
		for _, f := range e.Fields.List {
			t := formatGoCanonicalType(f.Type)
			if t == "" {
				return ""
			}
			tagSuffix := ""
			if f.Tag != nil && strings.TrimSpace(f.Tag.Value) != "" {
				unquoted, err := strconv.Unquote(f.Tag.Value)
				if err != nil {
					return ""
				}
				if unquoted != "" {
					// Preserve spaces inside struct tags across sanitizeText whitespace collapsing.
					tagSuffix = " " + strings.ReplaceAll(strconv.Quote(unquoted), " ", `\x20`)
				}
			}
			if len(f.Names) == 0 {
				fields = append(fields, t+tagSuffix)
				continue
			}
			for _, n := range f.Names {
				name := sanitizeIdentifier(n.Name)
				if name == "" {
					return ""
				}
				fields = append(fields, name+":"+t+tagSuffix)
			}
		}
		return "struct{" + strings.Join(fields, ";") + "}"
	case *ast.IndexExpr:
		x := formatGoCanonicalType(e.X)
		idx := formatGoCanonicalType(e.Index)
		if x == "" || idx == "" {
			return ""
		}
		return x + "[" + idx + "]"
	case *ast.IndexListExpr:
		x := formatGoCanonicalType(e.X)
		if x == "" {
			return ""
		}
		idxs := make([]string, 0, len(e.Indices))
		for _, ie := range e.Indices {
			idx := formatGoCanonicalType(ie)
			if idx == "" {
				return ""
			}
			idxs = append(idxs, idx)
		}
		return x + "[" + strings.Join(idxs, ",") + "]"
	case *ast.BasicLit:
		return sanitizeIdentifier(e.Value)
	case *ast.BinaryExpr:
		x := formatGoCanonicalType(e.X)
		y := formatGoCanonicalType(e.Y)
		if x == "" || y == "" {
			return ""
		}
		return x + e.Op.String() + y
	case *ast.UnaryExpr:
		x := formatGoCanonicalType(e.X)
		if x == "" {
			return ""
		}
		return e.Op.String() + x
	case *ast.BadExpr:
		return ""
	default:
		return strings.Join(strings.Fields(formatGoExpr(token.NewFileSet(), expr)), " ")
	}
}

func formatGoInterfaceElemType(expr ast.Expr) string {
	for {
		p, ok := expr.(*ast.ParenExpr)
		if !ok {
			break
		}
		expr = p.X
	}
	if be, ok := expr.(*ast.BinaryExpr); ok && be.Op == token.OR {
		var terms []string
		var collect func(ast.Expr) bool
		collect = func(cur ast.Expr) bool {
			for {
				p, ok := cur.(*ast.ParenExpr)
				if !ok {
					break
				}
				cur = p.X
			}
			if b, isOr := cur.(*ast.BinaryExpr); isOr && b.Op == token.OR {
				return collect(b.X) && collect(b.Y)
			}
			t := formatGoCanonicalType(cur)
			if t == "" {
				return false
			}
			terms = append(terms, t)
			return true
		}
		if !collect(be) || len(terms) == 0 {
			return ""
		}
		sort.Strings(terms)
		return strings.Join(terms, "|")
	}
	return formatGoCanonicalType(expr)
}

func recordGoSigImports(meta map[string]string, sig string, fileImports map[string]string, hasDotImport bool) {
	if meta == nil {
		return
	}
	if hasDotImport {
		meta["has_dot_import"] = "true"
	}
	if sig == "" || len(fileImports) == 0 {
		return
	}
	for _, qual := range extractGoSigQualifiers(sig) {
		if impPath, ok := fileImports[qual]; ok && impPath != "" {
			meta["imp_pkg:"+qual] = impPath
		}
	}
}

func recordGoEmbedImports(meta map[string]string, embedded []string, fileImports map[string]string) {
	if meta == nil || len(embedded) == 0 || len(fileImports) == 0 {
		return
	}
	for _, emb := range embedded {
		prefix := emb
		if br := strings.IndexByte(prefix, '['); br >= 0 {
			prefix = prefix[:br]
		}
		if dot := strings.IndexByte(prefix, '.'); dot > 0 {
			qual := prefix[:dot]
			if impPath, ok := fileImports[qual]; ok && impPath != "" {
				meta["imp_pkg:"+qual] = impPath
			}
		}
	}
}

var goBuiltinSkip = map[string]bool{
	"append": true, "cap": true, "clear": true, "close": true, "complex": true, "copy": true,
	"delete": true, "imag": true, "len": true, "make": true, "max": true, "min": true,
	"new": true, "panic": true, "print": true, "println": true, "real": true, "recover": true,
	"string": true, "byte": true, "rune": true, "int": true, "int64": true, "uint64": true,
	"float64": true, "bool": true, "error": true, "any": true,
}

func inspectGoFuncBody(body *ast.BlockStmt, recvIdent, selfName string) (calls, indirectCalls, stateTargets, httpTargets []string) {
	if body == nil {
		return nil, nil, nil, nil
	}
	callSeen := map[string]bool{}
	indSeen := map[string]bool{}
	stateSeen := map[string]bool{}
	httpSeen := map[string]bool{}

	ast.Inspect(body, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			sym := goExprSymbolName(node.Fun)
			if sym != "" && sym != selfName && !goBuiltinSkip[sym] {
				callSeen[sym] = true
			}
			// Outbound HTTP client calls (http.Get/Post/Head/NewRequest/NewRequestWithContext).
			sel := callSelectorName(node.Fun)
			switch sel {
			case "Get", "Post", "PostForm", "Head":
				if len(node.Args) >= 1 {
					if rawURL, ok := stringLiteralValue(node.Args[0]); ok {
						if norm := normalizeHTTPServiceRoute(rawURL); norm != "" {
							httpSeen[norm] = true
						}
					}
				}
			case "NewRequest":
				if len(node.Args) >= 2 {
					if rawURL, ok := stringLiteralValue(node.Args[1]); ok {
						if norm := normalizeHTTPServiceRoute(rawURL); norm != "" {
							httpSeen[norm] = true
						}
					}
				}
			case "NewRequestWithContext":
				if len(node.Args) >= 3 {
					if rawURL, ok := stringLiteralValue(node.Args[2]); ok {
						if norm := normalizeHTTPServiceRoute(rawURL); norm != "" {
							httpSeen[norm] = true
						}
					}
				}
			}
			// Callback/function-value indirect arguments (e.g. HandleFunc("/x", fn), Do(cb)).
			for _, arg := range node.Args {
				if argSym := goExprSymbolName(arg); argSym != "" && argSym != selfName && !goBuiltinSkip[argSym] {
					if _, isIdent := arg.(*ast.Ident); isIdent && len(argSym) >= 2 && argSym[0] >= 'A' && argSym[0] <= 'Z' {
						indSeen[argSym] = true
					} else if selArg, ok := arg.(*ast.SelectorExpr); ok && selArg.Sel != nil && ast.IsExported(selArg.Sel.Name) {
						indSeen[argSym] = true
					}
				}
			}
		case *ast.AssignStmt:
			if node.Tok == token.ASSIGN || node.Tok == token.ADD_ASSIGN || node.Tok == token.SUB_ASSIGN {
				for _, lhs := range node.Lhs {
					switch l := lhs.(type) {
					case *ast.SelectorExpr:
						if recvIdent != "" {
							if x, ok := l.X.(*ast.Ident); ok && x.Name == recvIdent && l.Sel != nil {
								stateSeen[l.Sel.Name] = true
							}
						} else if l.Sel != nil {
							stateSeen[l.Sel.Name] = true
						}
					case *ast.IndexExpr:
						if sel, ok := l.X.(*ast.SelectorExpr); ok && sel.Sel != nil {
							stateSeen[sel.Sel.Name] = true
						}
					}
				}
			}
		}
		return true
	})

	for k := range callSeen {
		calls = append(calls, k)
	}
	for k := range indSeen {
		if !callSeen[k] {
			indirectCalls = append(indirectCalls, k)
		}
	}
	for k := range stateSeen {
		stateTargets = append(stateTargets, k)
	}
	for k := range httpSeen {
		httpTargets = append(httpTargets, k)
	}
	sort.Strings(calls)
	sort.Strings(indirectCalls)
	sort.Strings(stateTargets)
	sort.Strings(httpTargets)
	if len(calls) > 24 {
		calls = calls[:24]
	}
	if len(indirectCalls) > 12 {
		indirectCalls = indirectCalls[:12]
	}
	if len(stateTargets) > 12 {
		stateTargets = stateTargets[:12]
	}
	return calls, indirectCalls, stateTargets, httpTargets
}

func goTestKind(name string) string {
	switch {
	case strings.HasPrefix(name, "Benchmark"):
		return "benchmark"
	case strings.HasPrefix(name, "Fuzz"):
		return "fuzz"
	default:
		return "unit"
	}
}

func formatGoExpr(fset *token.FileSet, node ast.Node) string {
	var buf bytes.Buffer
	if err := format.Node(&buf, fset, node); err != nil {
		return ""
	}
	return sanitizeText(buf.String(), maxExtractedSignatureBytes)
}

func formatGoReceiver(fset *token.FileSet, recv *ast.FieldList) string {
	if recv == nil || len(recv.List) == 0 {
		return ""
	}
	return formatGoExpr(fset, recv.List[0].Type)
}

func formatGoFuncSignature(fset *token.FileSet, fn *ast.FuncDecl) string {
	stub := &ast.FuncDecl{
		Recv: fn.Recv,
		Name: fn.Name,
		Type: fn.Type,
	}
	sig := formatGoExpr(fset, stub)
	if strings.ContainsRune(sig, '\\') {
		sig = sanitizeText(decodeEscapedLiteral(sig), maxExtractedSignatureBytes)
	}
	return sig
}

func formatGoTypeSignature(name string, expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.StructType:
		fieldCount := 0
		if t.Fields != nil {
			fieldCount = len(t.Fields.List)
		}
		return sanitizeText(fmt.Sprintf("type %s struct { /* %d fields */ }", name, fieldCount), maxExtractedSignatureBytes)
	case *ast.InterfaceType:
		methodCount := 0
		if t.Methods != nil {
			methodCount = len(t.Methods.List)
		}
		return sanitizeText(fmt.Sprintf("type %s interface { /* %d methods */ }", name, methodCount), maxExtractedSignatureBytes)
	default:
		return sanitizeText("type "+name, maxExtractedSignatureBytes)
	}
}

func callSelectorName(fun ast.Expr) string {
	switch f := fun.(type) {
	case *ast.SelectorExpr:
		if f.Sel != nil {
			return f.Sel.Name
		}
	case *ast.Ident:
		return f.Name
	}
	return ""
}

func stringLiteralValue(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	v, err := strconv.Unquote(lit.Value)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(v), true
}

func compositeTypeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.SelectorExpr:
		if t.Sel != nil {
			return t.Sel.Name
		}
	}
	return ""
}

func compositeStringField(lit *ast.CompositeLit, fieldName string) (string, bool) {
	for _, elt := range lit.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		ident, ok := kv.Key.(*ast.Ident)
		if !ok || ident.Name != fieldName {
			continue
		}
		return stringLiteralValue(kv.Value)
	}
	return "", false
}

func extractToolNameArg(args []ast.Expr) (string, bool) {
	for _, arg := range args {
		if s, ok := stringLiteralValue(arg); ok && s != "" {
			return s, true
		}
		if cl, ok := arg.(*ast.CompositeLit); ok {
			if s, ok := compositeStringField(cl, "Name"); ok && s != "" {
				return s, true
			}
		}
		if unary, ok := arg.(*ast.UnaryExpr); ok {
			if cl, ok := unary.X.(*ast.CompositeLit); ok {
				if s, ok := compositeStringField(cl, "Name"); ok && s != "" {
					return s, true
				}
			}
		}
	}
	return "", false
}

const (
	jsQuotedStringPattern    = `(?:"((?:\\[\s\S]|[^"\\\n])+)"|'((?:\\[\s\S]|[^'\\\n])+)')`
	jsCallStringPattern      = `(?:"((?:\\[\s\S]|[^"\\\n])+)"|'((?:\\[\s\S]|[^'\\\n])+)'|` + "`" + `((?:\\[\s\S]|[^` + "`" + `\\$])+)` + "`" + `)`
	jsTestTitleStringPattern = `(?:"((?:\\[\s\S]|[^"\\\n])+)"|'((?:\\[\s\S]|[^'\\\n])+)'|` + "`" + `((?:\\[\s\S]|[^` + "`" + `\\])+)` + "`" + `)`
)

// Multi-language regex patterns for deterministic heuristic extraction.
var (
	jsImportFromRe    = regexp.MustCompile(`(?m)^\s*import(?:(?:\s+type)?\s*\{[^}]*\}\s*|\s+(?:type\s+)?(?:[A-Za-z_$][A-Za-z0-9_$]*\s*,\s*\{[^}]*\}\s*|[^'"\n;]+?)|\s*\*\s*as\s+[A-Za-z_$][A-Za-z0-9_$]*\s+)\bfrom\s*` + jsQuotedStringPattern)
	jsImportBareRe    = regexp.MustCompile(`(?m)^\s*import\s*` + jsQuotedStringPattern)
	jsExportFromRe    = regexp.MustCompile(`(?m)^\s*export(?:(?:\s+type)?\s*(?:\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|\{[^}]*\}))\s*\bfrom\s*` + jsQuotedStringPattern)
	jsRequireRe       = regexp.MustCompile(`\brequire(?:\.resolve)?\s*\(\s*` + jsCallStringPattern + `\s*(?:\)|,)`)
	jsDynamicImportRe = regexp.MustCompile(`(?m)(?:^|[^A-Za-z0-9_$.])import\s*\(\s*` + jsCallStringPattern + `\s*(?:\)|,)`)
	jsExportFuncRe    = regexp.MustCompile(`^\s*export\s+(?:default\s+)?(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	jsExportConstRe   = regexp.MustCompile(`^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:async\s*)?(?:\([^)]*\)|[A-Za-z_$][A-Za-z0-9_$]*)\s*=>`)
	jsExportClassRe   = regexp.MustCompile(`^\s*export\s+(?:default\s+)?(?:abstract\s+)?(class|interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)`)
	jsTestCallRe      = regexp.MustCompile(`^\s*(?:test|it)\(\s*` + jsTestTitleStringPattern)
	jsRouteRe         = regexp.MustCompile(`\b(?:app|router|server)\.(get|post|put|delete|patch|use)\(\s*` + jsCallStringPattern)

	pyImportRe    = regexp.MustCompile(`^\s*import\s+([A-Za-z0-9_.,\s]+)`)
	pyFromImpRe   = regexp.MustCompile(`^\s*from\s+(\.+[A-Za-z0-9_.]*|[A-Za-z0-9_.]+)\s+import\s+`)
	pyIdentRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	pyDefRe       = regexp.MustCompile(`^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	pyClassRe     = regexp.MustCompile(`^class\s+([A-Za-z_][A-Za-z0-9_]*)`)
	pyRouteDecoRe = regexp.MustCompile(`^\s*@[A-Za-z_][A-Za-z0-9_]*\.(?:get|post|put|delete|patch|route)\(\s*['"]([^'"]+)['"]`)

	rsUseRe      = regexp.MustCompile(`^\s*(?:pub\s+)?use\s+([A-Za-z0-9_:]+)`)
	rsPubFnRe    = regexp.MustCompile(`^\s*pub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rsFnRe       = regexp.MustCompile(`^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rsPubTypeRe  = regexp.MustCompile(`^\s*pub(?:\([^)]*\))?\s+(struct|enum|trait)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	rsTestAttrRe = regexp.MustCompile(`^\s*#\[(?:tokio::)?test\]`)

	javaImportRe  = regexp.MustCompile(`^\s*import\s+(?:static\s+)?([A-Za-z0-9_.]+)\s*;`)
	javaTypeRe    = regexp.MustCompile(`^\s*public\s+(?:abstract\s+|final\s+|sealed\s+)?(class|interface|enum|record)\s+([A-Za-z_][A-Za-z0-9_]*)`)
	javaMethodRe  = regexp.MustCompile(`^\s*public\s+(?:static\s+|synchronized\s+|final\s+)*[A-Za-z0-9_<>\[\], ?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(`)
	javaTestAnnRe = regexp.MustCompile(`^\s*@Test\b`)
	javaRouteRe   = regexp.MustCompile(`^\s*@(?:Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?["']([^"']+)["']`)

	sqlTableRe = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?(TABLE|VIEW)\s+(?:IF\s+NOT\s+EXISTS\s+)?["` + "`" + `]?([A-Za-z_][A-Za-z0-9_.]*)["` + "`" + `]?`)
	sqlFuncRe  = regexp.MustCompile(`(?i)^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(FUNCTION|PROCEDURE)\s+["` + "`" + `]?([A-Za-z_][A-Za-z0-9_.]*)["` + "`" + `]?`)
)

func isHeuristicTestFile(relPath string) bool {
	return isTestFocusPath(relPath)
}

func stripModuleURLQueryFragment(spec string) string {
	if idx := strings.IndexAny(spec, "?#"); idx >= 0 {
		return spec[:idx]
	}
	return spec
}

func resolveRelativeImportDir(modDir, importSpec string) string {
	specClean := strings.TrimSpace(stripModuleURLQueryFragment(strings.ReplaceAll(importSpec, "\\", "/")))
	if specClean == "" {
		return ""
	}
	clean := path.Clean(path.Join(modDir, specClean))
	if clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	if path.Ext(clean) != "" {
		clean = path.Dir(clean)
	}
	if clean == "" || clean == "/" {
		return "."
	}
	return clean
}

func extractJSTS(relPath string, data []byte, lang string) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath
	isTest := isHeuristicTestFile(relPath)

	nodes := []types.KnowledgeNode{
		{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": lang}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": lang, "is_test": strconv.FormatBool(isTest)}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.8, nil)}

	seenDeps := map[string]struct{}{}
	addImport := func(rawSpec string) {
		spec := sanitizeJSTSLiteral(rawSpec, 256)
		if spec == "" {
			return
		}
		if strings.HasPrefix(spec, ".") {
			if targetDir := resolveRelativeImportDir(modDir, spec); targetDir != "" {
				edges = append(edges, makeRelativeImportEdge(modID, "module:"+sanitizeIdentifier(targetDir), relPath, 0.7, spec, ""))
			}
			return
		}
		depID := "dep:npm:" + spec
		if _, dup := seenDeps[depID]; !dup {
			seenDeps[depID] = struct{}{}
			nodes = append(nodes, types.KnowledgeNode{
				ID:          depID,
				Kind:        types.NodeDependency,
				Name:        spec,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "npm"}),
			})
		}
		edges = append(edges, makeEdge(types.EdgeImports, modID, depID, relPath, 0.7, map[string]string{"import_path": spec, "internal": "false"}))
	}

	text := strings.ReplaceAll(redactText(string(data)), "\r\n", "\n")
	for _, m := range jsImportFromRe.FindAllStringSubmatch(text, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsImportBareRe.FindAllStringSubmatch(text, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsExportFromRe.FindAllStringSubmatch(text, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsRequireRe.FindAllStringSubmatch(text, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}
	for _, m := range jsDynamicImportRe.FindAllStringSubmatch(text, -1) {
		addImport(firstNonEmptySubmatch(m, 1))
	}

	lines := strings.Split(text, "\n")
	testCount := 0
	for i, line := range lines {
		lineNo := i + 1
		if m := jsExportFuncRe.FindStringSubmatch(line); m != nil {
			fnName := sanitizeText(m[1], 256)
			fnID := fmt.Sprintf("func:%s:%s", relPath, fnName)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          fnID,
				Kind:        types.NodeFunction,
				Name:        fnName,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText("export function "+fnName, maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": lang}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, fnID, relPath, 0.75, nil))
		} else if m := jsExportConstRe.FindStringSubmatch(line); m != nil {
			fnName := sanitizeText(m[1], 256)
			fnID := fmt.Sprintf("func:%s:%s", relPath, fnName)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          fnID,
				Kind:        types.NodeFunction,
				Name:        fnName,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText("export const "+fnName, maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": lang}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, fnID, relPath, 0.75, nil))
		} else if m := jsExportClassRe.FindStringSubmatch(line); m != nil {
			declKind := sanitizeIdentifier(m[1])
			modelName := sanitizeText(m[2], 256)
			modelID := fmt.Sprintf("model:%s:%s", relPath, modelName)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          modelID,
				Kind:        types.NodeDataModel,
				Name:        modelName,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText(fmt.Sprintf("export %s %s", declKind, modelName), maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": lang}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.75, nil))
		}

		if m := jsRouteRe.FindStringSubmatch(line); m != nil && !isTest {
			method := strings.ToLower(m[1])
			route := sanitizeJSTSLiteral(firstNonEmptySubmatch(m, 2), 256)
			if route != "" {
				apiID := fmt.Sprintf("api:%s:http:%s@L%d", relPath, route, lineNo)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          apiID,
					Kind:        types.NodeAPI,
					Name:        route,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText(fmt.Sprintf("%s(%s)", method, route), maxExtractedSignatureBytes),
					Exported:    true,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": lang, "api_kind": "http", "method": strings.ToUpper(m[1])}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, apiID, relPath, 0.7, nil),
					makeEdge(types.EdgeExposes, modID, apiID, relPath, 0.7, nil),
				)
			}
		}

		if isTest {
			if m := jsTestCallRe.FindStringSubmatch(line); m != nil {
				testCount++
				tName := sanitizeJSTSLiteral(firstNonEmptySubmatch(m, 1), 256)
				testID := fmt.Sprintf("test:%s:L%d", relPath, lineNo)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          testID,
					Kind:        types.NodeTest,
					Name:        tName,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText(fmt.Sprintf("test(%s)", tName), maxExtractedSignatureBytes),
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": lang}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.75, nil),
					makeEdge(types.EdgeTests, testID, modID, relPath, 0.75, nil),
				)
			}
		}
	}

	if isTest && testCount == 0 {
		testID := "test:" + relPath
		nodes = append(nodes, types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": lang}),
		})
		edges = append(edges,
			makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.7, nil),
			makeEdge(types.EdgeTests, testID, modID, relPath, 0.7, nil),
		)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      lang,
		ExtractorKind: ExtractorRegexHeuristic,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func parsePythonFromImportNames(lines []string, startIdx int, afterImport string) (names []string, nextIdx int) {
	nextIdx = startIdx
	stripPyComment := func(s string) string {
		if idx := strings.IndexByte(s, '#'); idx >= 0 {
			return s[:idx]
		}
		return s
	}

	rawClause := strings.TrimSpace(stripPyComment(afterImport))
	if strings.HasPrefix(rawClause, "(") {
		var buf strings.Builder
		rest := rawClause[1:]
		if closeIdx := strings.IndexByte(rest, ')'); closeIdx >= 0 {
			buf.WriteString(rest[:closeIdx])
		} else {
			buf.WriteString(rest)
			for j := startIdx + 1; j < len(lines); j++ {
				part := stripPyComment(lines[j])
				if cIdx := strings.IndexByte(part, ')'); cIdx >= 0 {
					buf.WriteByte(',')
					buf.WriteString(part[:cIdx])
					nextIdx = j
					break
				}
				trimmed := strings.TrimSpace(part)
				if strings.HasPrefix(trimmed, "def ") || strings.HasPrefix(trimmed, "class ") ||
					strings.HasPrefix(trimmed, "from ") || strings.HasPrefix(trimmed, "import ") {
					break
				}
				buf.WriteByte(',')
				buf.WriteString(part)
				nextIdx = j
			}
		}
		rawClause = buf.String()
	} else {
		for strings.HasSuffix(rawClause, `\`) && nextIdx+1 < len(lines) {
			rawClause = strings.TrimSpace(strings.TrimSuffix(rawClause, `\`))
			nextIdx++
			rawClause += " " + strings.TrimSpace(stripPyComment(lines[nextIdx]))
		}
	}

	seen := make(map[string]struct{})
	for _, token := range strings.Split(rawClause, ",") {
		fields := strings.Fields(strings.TrimSpace(token))
		if len(fields) == 0 {
			continue
		}
		name := sanitizeIdentifier(fields[0])
		if name == "" || name == "*" || !pyIdentRe.MatchString(name) {
			continue
		}
		if _, dup := seen[name]; dup {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	return names, nextIdx
}

func extractPython(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath
	isTest := isHeuristicTestFile(relPath)

	nodes := []types.KnowledgeNode{
		{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "python"}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata: sanitizeMetadata(map[string]string{
				"language":               "python",
				"is_test":                strconv.FormatBool(isTest),
				"python_spec_provenance": pythonSpecProvenanceVersion,
			}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.8, nil)}

	seenDeps := map[string]struct{}{}
	lines := redactedLines(data)
	testCount := 0
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		lineNo := i + 1
		if loc := pyFromImpRe.FindStringSubmatchIndex(line); loc != nil {
			spec := sanitizeText(line[loc[2]:loc[3]], 256)
			names, nextIdx := parsePythonFromImportNames(lines, i, line[loc[1]:])
			i = nextIdx
			if strings.HasPrefix(spec, ".") {
				if len(names) > 0 {
					bareDots := strings.TrimLeft(spec, ".") == ""
					for _, impName := range names {
						targetSpec := spec + "." + impName
						if bareDots {
							targetSpec = spec + impName
						}
						edges = append(edges, makeRelativeImportEdge(modID, modID, relPath, 0.6, targetSpec, spec))
					}
				} else {
					edges = append(edges, makeRelativeImportEdge(modID, modID, relPath, 0.6, spec, ""))
				}
			} else if spec != "" {
				top := sanitizeText(strings.Split(spec, ".")[0], 256)
				if top != "" {
					depID := "dep:python:" + top
					if _, dup := seenDeps[depID]; !dup {
						seenDeps[depID] = struct{}{}
						nodes = append(nodes, types.KnowledgeNode{
							ID:          depID,
							Kind:        types.NodeDependency,
							Name:        top,
							SourcePaths: normalizeSourcePaths(relPath),
							Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python"}),
						})
					}
					if len(names) > 0 {
						for _, impName := range names {
							targetSpec := sanitizeText(spec+"."+impName, 256)
							edges = append(edges, makePythonImportEdge(modID, depID, relPath, 0.7, targetSpec, spec))
						}
					} else {
						edges = append(edges, makePythonImportEdge(modID, depID, relPath, 0.7, spec, ""))
					}
				}
			}
			continue
		}
		if m := pyImportRe.FindStringSubmatch(line); m != nil {
			for _, part := range strings.Split(m[1], ",") {
				fields := strings.Fields(strings.TrimSpace(part))
				if len(fields) == 0 {
					continue
				}
				impSpec := sanitizeText(fields[0], 256)
				top := sanitizeText(strings.Split(impSpec, ".")[0], 256)
				if top == "" {
					continue
				}
				depID := "dep:python:" + top
				if _, dup := seenDeps[depID]; !dup {
					seenDeps[depID] = struct{}{}
					nodes = append(nodes, types.KnowledgeNode{
						ID:          depID,
						Kind:        types.NodeDependency,
						Name:        top,
						SourcePaths: normalizeSourcePaths(relPath),
						Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python"}),
					})
				}
				edges = append(edges, makePythonImportEdge(modID, depID, relPath, 0.7, impSpec, ""))
			}
			continue
		}
		if m := pyRouteDecoRe.FindStringSubmatch(line); m != nil && !isTest {
			route := sanitizeLiteralArg(m[1], 256)
			if route != "" {
				apiID := fmt.Sprintf("api:%s:http:%s@L%d", relPath, route, lineNo)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          apiID,
					Kind:        types.NodeAPI,
					Name:        route,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText(fmt.Sprintf("@route(%s)", route), maxExtractedSignatureBytes),
					Exported:    true,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "python", "api_kind": "http"}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, apiID, relPath, 0.7, nil),
					makeEdge(types.EdgeExposes, modID, apiID, relPath, 0.7, nil),
				)
			}
			continue
		}
		if m := pyDefRe.FindStringSubmatch(line); m != nil {
			rawName := m[1]
			name := sanitizeText(rawName, 256)
			if name == "" {
				continue
			}
			if isTest && strings.HasPrefix(rawName, "test_") {
				testCount++
				testID := fmt.Sprintf("test:%s:%s", relPath, name)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          testID,
					Kind:        types.NodeTest,
					Name:        name,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText("def "+name, maxExtractedSignatureBytes),
					Exported:    true,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "python"}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.75, nil),
					makeEdge(types.EdgeTests, testID, modID, relPath, 0.75, nil),
				)
			} else {
				fnID := fmt.Sprintf("func:%s:%s", relPath, name)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          fnID,
					Kind:        types.NodeFunction,
					Name:        name,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText("def "+name, maxExtractedSignatureBytes),
					Exported:    !strings.HasPrefix(rawName, "_"),
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "python"}),
				})
				edges = append(edges, makeEdge(types.EdgeDefines, fileID, fnID, relPath, 0.75, nil))
			}
			continue
		}
		if m := pyClassRe.FindStringSubmatch(line); m != nil {
			rawName := m[1]
			name := sanitizeText(rawName, 256)
			if name == "" {
				continue
			}
			modelID := fmt.Sprintf("model:%s:%s", relPath, name)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          modelID,
				Kind:        types.NodeDataModel,
				Name:        name,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText("class "+name, maxExtractedSignatureBytes),
				Exported:    !strings.HasPrefix(rawName, "_"),
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": "python", "type_kind": "class"}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.75, nil))
		}
	}

	if isTest && testCount == 0 {
		testID := "test:" + relPath
		nodes = append(nodes, types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "python"}),
		})
		edges = append(edges,
			makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.7, nil),
			makeEdge(types.EdgeTests, testID, modID, relPath, 0.7, nil),
		)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "python",
		ExtractorKind: ExtractorRegexHeuristic,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractRust(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath
	isTest := isHeuristicTestFile(relPath)

	nodes := []types.KnowledgeNode{
		{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "rust"}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "rust", "is_test": strconv.FormatBool(isTest)}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.8, nil)}

	seenDeps := map[string]struct{}{}
	lines := redactedLines(data)
	nextIsTest := false
	testCount := 0
	for i, line := range lines {
		lineNo := i + 1
		if rsTestAttrRe.MatchString(line) {
			nextIsTest = true
			continue
		}
		if m := rsUseRe.FindStringSubmatch(line); m != nil {
			spec := sanitizeText(m[1], 256)
			first := sanitizeText(strings.Split(spec, "::")[0], 256)
			if first != "" && first != "crate" && first != "self" && first != "super" && first != "std" && first != "core" {
				depID := "dep:cargo:" + first
				if _, dup := seenDeps[depID]; !dup {
					seenDeps[depID] = struct{}{}
					nodes = append(nodes, types.KnowledgeNode{
						ID:          depID,
						Kind:        types.NodeDependency,
						Name:        first,
						SourcePaths: normalizeSourcePaths(relPath),
						Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "cargo"}),
					})
				}
				edges = append(edges, makeEdge(types.EdgeImports, modID, depID, relPath, 0.7, map[string]string{"import_path": spec}))
			}
			continue
		}
		if nextIsTest {
			if m := rsFnRe.FindStringSubmatch(line); m != nil {
				testCount++
				tName := sanitizeText(m[1], 256)
				testID := fmt.Sprintf("test:%s:%s", relPath, tName)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          testID,
					Kind:        types.NodeTest,
					Name:        tName,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText("fn "+tName, maxExtractedSignatureBytes),
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "rust"}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.75, nil),
					makeEdge(types.EdgeTests, testID, modID, relPath, 0.75, nil),
				)
				nextIsTest = false
				continue
			}
		}
		if m := rsPubFnRe.FindStringSubmatch(line); m != nil {
			fnName := sanitizeText(m[1], 256)
			fnID := fmt.Sprintf("func:%s:%s", relPath, fnName)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          fnID,
				Kind:        types.NodeFunction,
				Name:        fnName,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText("pub fn "+fnName, maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": "rust"}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, fnID, relPath, 0.75, nil))
			continue
		}
		if m := rsPubTypeRe.FindStringSubmatch(line); m != nil {
			typeKind := sanitizeIdentifier(m[1])
			typeName := sanitizeText(m[2], 256)
			modelID := fmt.Sprintf("model:%s:%s", relPath, typeName)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          modelID,
				Kind:        types.NodeDataModel,
				Name:        typeName,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText(fmt.Sprintf("pub %s %s", typeKind, typeName), maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": "rust", "type_kind": typeKind}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.75, nil))
		}
	}

	if isTest && testCount == 0 {
		testID := "test:" + relPath
		nodes = append(nodes, types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "rust"}),
		})
		edges = append(edges,
			makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.7, nil),
			makeEdge(types.EdgeTests, testID, modID, relPath, 0.7, nil),
		)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "rust",
		ExtractorKind: ExtractorRegexHeuristic,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractJava(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath
	isTest := isHeuristicTestFile(relPath) || strings.HasSuffix(strings.ToLower(path.Base(relPath)), "test.java")

	nodes := []types.KnowledgeNode{
		{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "java"}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "java", "is_test": strconv.FormatBool(isTest)}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.8, nil)}

	seenDeps := map[string]struct{}{}
	lines := redactedLines(data)
	nextIsTest := false
	testCount := 0
	for i, line := range lines {
		lineNo := i + 1
		if javaTestAnnRe.MatchString(line) {
			nextIsTest = true
			continue
		}
		if m := javaImportRe.FindStringSubmatch(line); m != nil {
			spec := sanitizeText(m[1], 256)
			if spec != "" && !strings.HasPrefix(spec, "java.") && !strings.HasPrefix(spec, "javax.") {
				depID := "dep:java:" + spec
				if _, dup := seenDeps[depID]; !dup {
					seenDeps[depID] = struct{}{}
					nodes = append(nodes, types.KnowledgeNode{
						ID:          depID,
						Kind:        types.NodeDependency,
						Name:        spec,
						SourcePaths: normalizeSourcePaths(relPath),
						Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "java"}),
					})
				}
				edges = append(edges, makeEdge(types.EdgeImports, modID, depID, relPath, 0.7, map[string]string{"import_path": spec}))
			}
			continue
		}
		if m := javaRouteRe.FindStringSubmatch(line); m != nil && !isTest {
			route := sanitizeLiteralArg(m[1], 256)
			if route != "" {
				apiID := fmt.Sprintf("api:%s:http:%s@L%d", relPath, route, lineNo)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          apiID,
					Kind:        types.NodeAPI,
					Name:        route,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText(fmt.Sprintf("@Mapping(%s)", route), maxExtractedSignatureBytes),
					Exported:    true,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "java", "api_kind": "http"}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, apiID, relPath, 0.7, nil),
					makeEdge(types.EdgeExposes, modID, apiID, relPath, 0.7, nil),
				)
			}
			continue
		}
		if m := javaTypeRe.FindStringSubmatch(line); m != nil {
			typeKind := sanitizeIdentifier(m[1])
			typeName := sanitizeText(m[2], 256)
			modelID := fmt.Sprintf("model:%s:%s", relPath, typeName)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          modelID,
				Kind:        types.NodeDataModel,
				Name:        typeName,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText(fmt.Sprintf("public %s %s", typeKind, typeName), maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": "java", "type_kind": typeKind}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.75, nil))
			continue
		}
		if m := javaMethodRe.FindStringSubmatch(line); m != nil {
			name := sanitizeText(m[1], 256)
			if name == "" {
				continue
			}
			if nextIsTest {
				testCount++
				testID := fmt.Sprintf("test:%s:%s", relPath, name)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          testID,
					Kind:        types.NodeTest,
					Name:        name,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText("public "+name, maxExtractedSignatureBytes),
					Exported:    true,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "java"}),
				})
				edges = append(edges,
					makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.75, nil),
					makeEdge(types.EdgeTests, testID, modID, relPath, 0.75, nil),
				)
				nextIsTest = false
			} else {
				fnID := fmt.Sprintf("func:%s:%s@L%d", relPath, name, lineNo)
				nodes = append(nodes, types.KnowledgeNode{
					ID:          fnID,
					Kind:        types.NodeFunction,
					Name:        name,
					Module:      modDir,
					Path:        relPath,
					Line:        lineNo,
					Signature:   sanitizeText("public "+name, maxExtractedSignatureBytes),
					Exported:    true,
					SourcePaths: normalizeSourcePaths(relPath),
					Metadata:    sanitizeMetadata(map[string]string{"language": "java"}),
				})
				edges = append(edges, makeEdge(types.EdgeDefines, fileID, fnID, relPath, 0.75, nil))
			}
		}
	}

	if isTest && testCount == 0 {
		testID := "test:" + relPath
		nodes = append(nodes, types.KnowledgeNode{
			ID:          testID,
			Kind:        types.NodeTest,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "java"}),
		})
		edges = append(edges,
			makeEdge(types.EdgeDefines, fileID, testID, relPath, 0.7, nil),
			makeEdge(types.EdgeTests, testID, modID, relPath, 0.7, nil),
		)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "java",
		ExtractorKind: ExtractorRegexHeuristic,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractSQL(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	modID := "module:" + modDir
	fileID := "file:" + relPath

	nodes := []types.KnowledgeNode{
		{
			ID:          modID,
			Kind:        types.NodeModule,
			Name:        modDir,
			Module:      modDir,
			Path:        modDir,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "sql"}),
		},
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "sql"}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, modID, fileID, relPath, 0.8, nil)}

	lines := redactedLines(data)
	for i, line := range lines {
		lineNo := i + 1
		if m := sqlTableRe.FindStringSubmatch(line); m != nil {
			kind := strings.ToLower(m[1])
			name := sanitizeText(m[2], 256)
			modelID := fmt.Sprintf("model:%s:%s", relPath, name)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          modelID,
				Kind:        types.NodeDataModel,
				Name:        name,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText(fmt.Sprintf("CREATE %s %s", strings.ToUpper(kind), name), maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": "sql", "type_kind": kind}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, modelID, relPath, 0.75, nil))
			continue
		}
		if m := sqlFuncRe.FindStringSubmatch(line); m != nil {
			routineKind := strings.ToLower(m[1])
			name := sanitizeText(m[2], 256)
			fnID := fmt.Sprintf("func:%s:%s", relPath, name)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          fnID,
				Kind:        types.NodeFunction,
				Name:        name,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Signature:   sanitizeText(fmt.Sprintf("CREATE %s %s", strings.ToUpper(routineKind), name), maxExtractedSignatureBytes),
				Exported:    true,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata:    sanitizeMetadata(map[string]string{"language": "sql", "routine_kind": routineKind}),
			})
			edges = append(edges, makeEdge(types.EdgeDefines, fileID, fnID, relPath, 0.75, nil))
		}
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "sql",
		ExtractorKind: ExtractorRegexHeuristic,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func stripLineComment(line, marker string) string {
	if idx := strings.Index(line, marker); idx >= 0 {
		return line[:idx]
	}
	return line
}

func extractGoMod(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath
	modPath := ParseGoModModulePath(data)
	projName := sanitizeText(modPath, 256)
	if projName == "" {
		projName = modDir
	}
	projID := "project:" + projName

	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "gomod", "extractor": ExtractorManifest}),
		},
		{
			ID:          projID,
			Kind:        types.NodeProject,
			Name:        sanitizeText(projName, 256),
			Module:      modDir,
			Path:        relPath,
			Exported:    true,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "go", "module_path": modPath}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, fileID, projID, relPath, 1.0, nil)}

	lines := redactedLines(data)
	inRequire := false
	seenDeps := map[string]struct{}{}
	for _, rawLine := range lines {
		line := strings.TrimSpace(stripLineComment(rawLine, "//"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "require (") || line == "require(" {
			inRequire = true
			continue
		}
		if inRequire {
			if line == ")" {
				inRequire = false
				continue
			}
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				depName := strings.Trim(fields[0], `"'`)
				depVer := strings.Trim(fields[1], `"'`)
				addManifestDep(&nodes, &edges, seenDeps, projID, "go", depName, depVer, "require", relPath)
			}
			continue
		}
		if strings.HasPrefix(line, "require ") || strings.HasPrefix(line, "require\t") {
			fields := strings.Fields(line)
			if len(fields) >= 3 {
				depName := strings.Trim(fields[1], `"'`)
				depVer := strings.Trim(fields[2], `"'`)
				addManifestDep(&nodes, &edges, seenDeps, projID, "go", depName, depVer, "require", relPath)
			}
		}
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "gomod",
		ExtractorKind: ExtractorManifest,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractPackageJSON(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath

	var pkg struct {
		Name             string            `json:"name"`
		Version          string            `json:"version"`
		Dependencies     map[string]string `json:"dependencies"`
		DevDependencies  map[string]string `json:"devDependencies"`
		PeerDependencies map[string]string `json:"peerDependencies"`
	}
	redactedJSON := redactText(string(data))
	if err := json.Unmarshal([]byte(redactedJSON), &pkg); err != nil {
		if rawErr := json.Unmarshal(data, &pkg); rawErr != nil {
			out := extractMetadataOnly(relPath, ".json")
			out.Warnings = []string{fmt.Sprintf("package.json parse failed for %s: %s", relPath, sanitizeText(err.Error(), 256))}
			return out
		}
	}

	projName := sanitizeText(pkg.Name, 256)
	if projName == "" {
		projName = modDir
	}
	projID := "project:" + projName

	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "json", "extractor": ExtractorManifest}),
		},
		{
			ID:          projID,
			Kind:        types.NodeProject,
			Name:        sanitizeText(projName, 256),
			Module:      modDir,
			Path:        relPath,
			Exported:    true,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "npm", "version": pkg.Version}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, fileID, projID, relPath, 1.0, nil)}

	seenDeps := map[string]struct{}{}
	addMap := func(m map[string]string, scope string) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			addManifestDep(&nodes, &edges, seenDeps, projID, "npm", k, m[k], scope, relPath)
		}
	}
	addMap(pkg.Dependencies, "dependencies")
	addMap(pkg.DevDependencies, "devDependencies")
	addMap(pkg.PeerDependencies, "peerDependencies")

	return ExtractedFile{
		Path:          relPath,
		Language:      "json",
		ExtractorKind: ExtractorManifest,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractCargoTOML(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath

	lines := redactedLines(data)
	section := ""
	projName := ""
	type depItem struct {
		name  string
		ver   string
		scope string
	}
	var deps []depItem
	for _, rawLine := range lines {
		line := strings.TrimSpace(stripLineComment(rawLine, "#"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		v := strings.Trim(strings.TrimSpace(line[eq+1:]), `"'`)
		if section == "package" && k == "name" && projName == "" {
			projName = v
		} else if section == "dependencies" || section == "dev-dependencies" || section == "build-dependencies" {
			deps = append(deps, depItem{name: k, ver: v, scope: section})
		}
	}

	projName = sanitizeText(projName, 256)
	if projName == "" {
		projName = modDir
	}
	projID := "project:" + projName

	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "toml", "extractor": ExtractorManifest}),
		},
		{
			ID:          projID,
			Kind:        types.NodeProject,
			Name:        projName,
			Module:      modDir,
			Path:        relPath,
			Exported:    true,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "cargo"}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, fileID, projID, relPath, 1.0, nil)}
	seenDeps := map[string]struct{}{}
	for _, d := range deps {
		addManifestDep(&nodes, &edges, seenDeps, projID, "cargo", d.name, d.ver, d.scope, relPath)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "toml",
		ExtractorKind: ExtractorManifest,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

var pyDepSpecRe = regexp.MustCompile(`^([A-Za-z0-9_.\-]+)`)

func extractPyProjectTOML(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath

	lines := redactedLines(data)
	section := ""
	projName := ""
	inDepArray := false
	type depItem struct {
		name  string
		ver   string
		scope string
	}
	var deps []depItem
	for _, rawLine := range lines {
		line := strings.TrimSpace(stripLineComment(rawLine, "#"))
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.TrimSpace(line[1 : len(line)-1])
			inDepArray = false
			continue
		}
		if inDepArray {
			if strings.Contains(line, "]") {
				inDepArray = false
			}
			for _, token := range extractQuotedStrings(line) {
				if m := pyDepSpecRe.FindStringSubmatch(strings.TrimSpace(token)); m != nil {
					deps = append(deps, depItem{name: m[1], ver: token, scope: section})
				}
			}
			continue
		}
		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			continue
		}
		k := strings.TrimSpace(line[:eq])
		valRaw := strings.TrimSpace(line[eq+1:])
		v := strings.Trim(valRaw, `"'`)
		if (section == "project" || section == "tool.poetry") && k == "name" && projName == "" {
			projName = v
		} else if section == "project" && k == "dependencies" {
			if strings.HasPrefix(valRaw, "[") {
				if !strings.Contains(valRaw, "]") {
					inDepArray = true
				}
				for _, token := range extractQuotedStrings(valRaw) {
					if m := pyDepSpecRe.FindStringSubmatch(strings.TrimSpace(token)); m != nil {
						deps = append(deps, depItem{name: m[1], ver: token, scope: section})
					}
				}
			}
		} else if section == "tool.poetry.dependencies" || section == "tool.poetry.dev-dependencies" {
			if strings.ToLower(k) != "python" {
				deps = append(deps, depItem{name: k, ver: v, scope: section})
			}
		}
	}

	projName = sanitizeText(projName, 256)
	if projName == "" {
		projName = modDir
	}
	projID := "project:" + projName

	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "toml", "extractor": ExtractorManifest}),
		},
		{
			ID:          projID,
			Kind:        types.NodeProject,
			Name:        projName,
			Module:      modDir,
			Path:        relPath,
			Exported:    true,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": "python"}),
		},
	}
	edges := []types.KnowledgeEdge{makeEdge(types.EdgeDefines, fileID, projID, relPath, 1.0, nil)}
	seenDeps := map[string]struct{}{}
	for _, d := range deps {
		addManifestDep(&nodes, &edges, seenDeps, projID, "python", d.name, d.ver, d.scope, relPath)
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "toml",
		ExtractorKind: ExtractorManifest,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}

func extractQuotedStrings(s string) []string {
	var out []string
	var quote byte
	start := -1
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote == 0 {
			if c == '"' || c == '\'' {
				quote = c
				start = i + 1
			}
		} else if c == quote {
			if start >= 0 && i > start {
				out = append(out, s[start:i])
			}
			quote = 0
			start = -1
		}
	}
	return out
}

func addManifestDep(
	nodes *[]types.KnowledgeNode,
	edges *[]types.KnowledgeEdge,
	seen map[string]struct{},
	projID, ecosystem, name, version, scope, relPath string,
) {
	cleanName := sanitizeText(name, 256)
	if cleanName == "" {
		return
	}
	cleanEco := sanitizeIdentifier(ecosystem)
	safeProjID := redactText(projID)
	depID := fmt.Sprintf("dep:%s:%s", cleanEco, cleanName)
	if _, dup := seen[depID]; !dup {
		seen[depID] = struct{}{}
		*nodes = append(*nodes, types.KnowledgeNode{
			ID:          depID,
			Kind:        types.NodeDependency,
			Name:        cleanName,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"ecosystem": cleanEco, "version": version, "scope": scope}),
		})
	}
	*edges = append(*edges, makeEdge(types.EdgeDependsOn, safeProjID, depID, relPath, 1.0, map[string]string{"ecosystem": cleanEco, "scope": scope}))
}

var (
	mdHeadingRe = regexp.MustCompile(`^(#{1,6})\s+(.+?)\s*#*$`)
	mdBulletRe  = regexp.MustCompile(`^\s*(?:[-*+]|\d+\.)\s+(.+)$`)
)

func isNonRequirementMarkdownPath(relPath string) bool {
	base := strings.ToLower(strings.TrimSpace(path.Base(relPath)))
	switch base {
	case "license", "license.md", "license.txt",
		"copying", "copying.md", "copying.txt",
		"notice", "notice.md", "notice.txt",
		"third_party_licenses.md", "third_party_notices.md",
		"code_of_conduct.md", "changelog.md", "changes.md",
		"security.md", "contributing.md", "authors.md":
		return true
	default:
		return false
	}
}

func extractMarkdown(relPath string, data []byte) ExtractedFile {
	modDir := moduleDirForPath(relPath)
	fileID := "file:" + relPath

	nodes := []types.KnowledgeNode{
		{
			ID:          fileID,
			Kind:        types.NodeFile,
			Name:        path.Base(relPath),
			Module:      modDir,
			Path:        relPath,
			SourcePaths: normalizeSourcePaths(relPath),
			Metadata:    sanitizeMetadata(map[string]string{"language": "markdown", "extractor": ExtractorMarkdown}),
		},
	}
	edges := make([]types.KnowledgeEdge, 0, 16)
	if isNonRequirementMarkdownPath(relPath) {
		return ExtractedFile{
			Path:          relPath,
			Language:      "markdown",
			ExtractorKind: ExtractorMarkdown,
			Module:        modDir,
			Nodes:         nodes,
			Edges:         edges,
		}
	}

	lines := redactedLines(data)
	inFence := false
	fenceChar := byte(0)
	currentSection := ""
	emittedReqs := 0

	for i, rawLine := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(rawLine)
		if strings.HasPrefix(trimmed, "```") || strings.HasPrefix(trimmed, "~~~") {
			ch := trimmed[0]
			if !inFence {
				inFence = true
				fenceChar = ch
			} else if ch == fenceChar {
				inFence = false
				fenceChar = 0
			}
			continue
		}
		if inFence || trimmed == "" {
			continue
		}
		if emittedReqs >= maxMarkdownRequirements {
			break
		}

		if m := mdHeadingRe.FindStringSubmatch(trimmed); m != nil {
			title := sanitizeText(m[2], 256)
			if title == "" {
				continue
			}
			currentSection = title
			reqID := fmt.Sprintf("req:%s:L%d", relPath, lineNo)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          reqID,
				Kind:        types.NodeRequirement,
				Name:        title,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Summary:     sanitizeText(trimmed, maxExtractedSummaryBytes),
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata: sanitizeMetadata(map[string]string{
					"source_kind":   "documentation",
					"kind":          "heading",
					"level":         strconv.Itoa(len(m[1])),
					"epistemic_cap": string(types.EpistemicInferred),
				}),
			})
			edges = append(edges, makeEdge(types.EdgeDocumentedBy, reqID, fileID, relPath, 0.7, map[string]string{"source_kind": "documentation"}))
			emittedReqs++
			continue
		}

		if m := mdBulletRe.FindStringSubmatch(rawLine); m != nil {
			item := sanitizeText(m[1], maxExtractedSummaryBytes)
			if len(item) < 6 {
				continue
			}
			name := item
			if len(name) > 96 {
				name = strings.TrimSpace(name[:96]) + "..."
			}
			reqID := fmt.Sprintf("req:%s:L%d", relPath, lineNo)
			nodes = append(nodes, types.KnowledgeNode{
				ID:          reqID,
				Kind:        types.NodeRequirement,
				Name:        name,
				Module:      modDir,
				Path:        relPath,
				Line:        lineNo,
				Summary:     item,
				SourcePaths: normalizeSourcePaths(relPath),
				Metadata: sanitizeMetadata(map[string]string{
					"source_kind":   "documentation",
					"kind":          "bullet",
					"section":       currentSection,
					"epistemic_cap": string(types.EpistemicInferred),
				}),
			})
			edges = append(edges, makeEdge(types.EdgeDocumentedBy, reqID, fileID, relPath, 0.65, map[string]string{"source_kind": "documentation"}))
			emittedReqs++
		}
	}

	return ExtractedFile{
		Path:          relPath,
		Language:      "markdown",
		ExtractorKind: ExtractorMarkdown,
		Module:        modDir,
		Nodes:         nodes,
		Edges:         edges,
	}
}
